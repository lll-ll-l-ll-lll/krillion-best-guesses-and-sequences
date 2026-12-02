"""Publication adapter checks without historical checkpoints or full-index scoring."""
import json
from pathlib import Path
import tempfile
import unittest

import score_with_workers as adapter


class FakePool:
    fail_on_call = None
    fail_close = False
    bad_mask = False
    instances = []

    def __init__(self, workers, index, native):
        self.calls = 0
        self.closed = False
        self.workers = workers
        self.prompt_count = 7
        type(self).instances.append(self)

    def score_many(self, raws):
        self.calls += 1
        if self.calls == type(self).fail_on_call:
            raise TimeoutError('fixture worker deadline')
        return [{'raw': raw, 'core': adapter.validate_guess(raw, 'compact')[0],
                 'budget': adapter.validate_guess(raw, 'compact')[1], 'profile': 'compact',
                 'typed_length': len(raw), 'prompt_ids': [1], 'coverage_count': 2 if type(self).bad_mask else 1,
                 'matched_target_count': 1, 'worker_id': 0, 'python_pid': 10, 'native_pid': 11}
                for raw in raws]

    def stats(self):
        return {'closed': self.closed, 'worker_stats': [{'worker_id': i, 'python_pid': 10 + 2*i,
                    'native_pid': 11 + 2*i, 'cleanup': {'python_exited': self.closed, 'native_exited': self.closed}}
                    for i in range(self.workers)]}

    def close(self):
        self.closed = True
        if type(self).fail_close:
            raise RuntimeError('fixture cleanup failure')


class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='publication-adapter-')
        self.folder = Path(self.temp.name)
        self.index = self.folder / 'index'
        self.index.mkdir()
        (self.index / 'metadata.json').write_text('{}', encoding='utf-8')
        self.native = self.folder / 'fake-native'
        self.native.write_bytes(b'fixture')
        FakePool.fail_on_call = None
        FakePool.fail_close = FakePool.bad_mask = False
        FakePool.instances.clear()

    def tearDown(self):
        self.temp.cleanup()

    def run_adapter(self, raws):
        return adapter.run(raws, index=self.index, native=self.native, output=self.folder / 'output',
                           chunk_size=1, pool_factory=FakePool)

    def test_equivalent_key_deduplication_retains_distinct_budgets(self):
        receipt = self.run_adapter(['abcde', 'abcdes', 'abcd', 'abcds'])
        self.assertEqual(receipt['completed'], 3)
        rows = [json.loads(line) for line in (self.folder / 'output/results.jsonl').read_text().splitlines()]
        self.assertEqual([r['raw'] for r in rows], ['abcde', 'abcd', 'abcds'])
        self.assertEqual([r['first_input_position'] for r in rows], [0, 2, 3])
        self.assertTrue(FakePool.instances[0].closed)
        self.assertEqual(receipt['status'], 'complete')
        with self.assertRaises(FileExistsError):
            self.run_adapter(['james'])

    def test_failed_call_has_no_chunk_or_false_completion(self):
        FakePool.fail_on_call = 2
        with self.assertRaises(TimeoutError):
            self.run_adapter(['james', 'maras'])
        output = self.folder / 'output'
        receipt = json.loads((output / 'run.json').read_text())
        self.assertEqual(receipt['status'], 'failed')
        self.assertEqual(receipt['completed'], 1)
        self.assertEqual(len(list((output / 'chunks').glob('*.jsonl'))), 1)
        self.assertFalse((output / 'results.jsonl').exists())
        self.assertTrue(FakePool.instances[0].closed)

    def test_invalid_input_precedes_output_and_process_creation(self):
        with self.assertRaises(ValueError):
            self.run_adapter(['james', 'INVALID'])
        self.assertFalse((self.folder / 'output').exists())
        self.assertEqual(FakePool.instances, [])

    def test_cleanup_failure_never_claims_completion(self):
        FakePool.fail_close = True
        with self.assertRaisesRegex(RuntimeError, 'cleanup failure'):
            self.run_adapter(['james'])
        output = self.folder / 'output'
        receipt = json.loads((output / 'run.json').read_text())
        self.assertEqual(receipt['status'], 'failed')
        self.assertIn('cleanup failure', receipt['error'])
        self.assertFalse((output / 'results.jsonl').exists())

    def test_malformed_mask_is_rejected_before_chunk_write(self):
        FakePool.bad_mask = True
        with self.assertRaisesRegex(RuntimeError, 'mask or count'):
            self.run_adapter(['james'])
        output = self.folder / 'output'
        self.assertEqual(list((output / 'chunks').glob('*.jsonl')), [])
        self.assertEqual(json.loads((output / 'run.json').read_text())['status'], 'failed')


if __name__ == '__main__':
    unittest.main(verbosity=2)
