"""Central SQLite checkpoint safety with an injected persistent pool."""
import contextlib
import copy
import io
import json
from pathlib import Path
import shutil
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import run_parallel_promising_batch as runner
from anchor_score_cache import AnchorScoreCache
from global_deepcut_cache import MODEL_VERSION, RULES, validate_guess


def make_candidates():
    alphabet = 'abcdefghijklmnopqrstuvwy'
    def encode(value):
        chars = ''
        while value:
            value, digit = divmod(value, len(alphabet)); chars = alphabet[digit]+chars
        return chars.rjust(7, 'a')
    result = []
    for length, count in ((7, 8000), (8, 2000)):
        for i in range(count):
            core = encode(i) + ('a' if length == 8 else '')
            result.append({'candidate_id': len(result), 'core': core, 'core_length': length,
                'raw': core+'s' if length == 7 else core, 'budget': 2,
                'proposal_method': 'fixture', 'heuristic_score': -float(i)})
    return result


def worker_result(raw, worker_id=0):
    core, budget = validate_guess(raw, 'compact')
    return {'raw': raw, 'core': core, 'budget': budget, 'profile': 'compact', 'typed_length': len(raw),
        'coverage_count': 1, 'matched_target_count': 1, 'prompt_ids': [17],
        'original_compute_seconds': .01, 'original_native_seconds': .008, 'native_stats': None,
        'elapsed_seconds': .01, 'worker_id': worker_id, 'python_pid': 1000+worker_id,
        'native_pid': 2000+worker_id}


class ParallelControllerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.candidates = make_candidates()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='parallel-controller-audit-')
        self.root = Path(self.temp.name)
        self.output = self.root/'pilot'; self.output.mkdir()
        self.old = self.root/'old'; (self.old/'index').mkdir(parents=True)
        self.anchor = self.root/'anchor'; self.anchor.mkdir()
        self.positional = self.root/'positional'; self.positional.mkdir()
        self.metadata = {'source_sha256': 'a'*64, 'index_identity': 'b'*64,
                         'model_version': MODEL_VERSION, 'rules': RULES, 'prompt_count': 993, 'files': {}}
        (self.old/'index/metadata.json').write_text(json.dumps(self.metadata))
        identity = runner.PrefetchedScorer(self.metadata).identity
        baseline = self.anchor/'baseline.sqlite'
        with sqlite3.connect(baseline) as db:
            db.executescript('''CREATE TABLE metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL);
                CREATE TABLE queries(raw TEXT,profile TEXT,core TEXT,budget INTEGER,mask BLOB,
                  coverage_count INTEGER,matched_target_count INTEGER,compute_seconds REAL,native_seconds REAL,created_utc TEXT);
                CREATE INDEX query_equivalence ON queries(core,budget);''')
            db.executemany('INSERT INTO metadata VALUES (?,?)', [(k, json.dumps(v)) for k, v in identity.items()])
            mask = ((1 << 154)-1).to_bytes(125, 'little')
            db.execute('INSERT INTO queries VALUES (?,?,?,?,?,?,?,?,?,?)',
                       ('maras', 'compact', 'mara', 1, mask, 154, 130, .01, .008, 'fixture'))
        db.close()
        for path in (self.old/'coverage-cache.sqlite', self.anchor/'scores.sqlite', self.positional/'scores.sqlite'):
            shutil.copyfile(baseline, path)
        self.prior_hashes = {p: runner.sha(p) for p in (baseline, self.old/'coverage-cache.sqlite',
                                                     self.anchor/'scores.sqlite', self.positional/'scores.sqlite')}
        path = self.output/'candidates.jsonl'
        path.write_text(''.join(json.dumps(r)+'\n' for r in self.candidates), encoding='utf-8')
        generation = {**self.metadata, 'candidate_count': 10000, 'candidates_sha256': runner.sha(path),
                      'profile': 'compact_without_x_or_z'}
        (self.output/'generation.json').write_text(json.dumps(generation))
        self.instances = []
        owner = self
        class FakePool:
            fail_on_call = None
            error_type = RuntimeError
            def __init__(self, **kwargs):
                self.workers = kwargs['workers']; self.calls = []; self.closed = False
                self.identity = identity.copy(); self.metadata = owner.metadata; self.prompt_count = 993
                owner.instances.append(self)
            def score_many(self, raws):
                self.calls.append(list(raws))
                if self.fail_on_call == len(self.calls):
                    raise self.error_type('injected pool failure')
                return [worker_result(raw, (i//32) % self.workers) for i, raw in enumerate(raws)]
            def stats(self):
                return {'workers': self.workers, 'submitted_queries': sum(map(len, self.calls)),
                    'broken': False, 'closed': self.closed,
                    'last_call': {'status': 'complete', 'input_count': len(self.calls[-1]),
                                  'returned_query_count': len(self.calls[-1])},
                    'worker_stats': [{'worker_id': w, 'python_pid': 1000+w, 'native_pid': 2000+w,
                                      'cleanup': {'python_exited': self.closed, 'native_exited': self.closed}}
                                     for w in range(self.workers)]}
            def close(self): self.closed = True
        self.pool = FakePool
        self.patches = contextlib.ExitStack()
        self.patches.enter_context(patch.object(runner, 'OUTPUT', self.old))
        self.patches.enter_context(patch.object(runner, 'ANCHOR', self.anchor))
        self.patches.enter_context(patch.object(runner, 'POSITIONAL', self.positional))
        self.patches.enter_context(patch('anchor_score_cache.DirectScorer', side_effect=AssertionError('unplanned eighth native scorer')))
        self.patches.enter_context(contextlib.redirect_stdout(io.StringIO()))

    def tearDown(self):
        self.patches.close()
        self.temp.cleanup()

    def cache_rows(self):
        db = sqlite3.connect(self.output/'scores.sqlite')
        try:
            return db.execute('SELECT count(*) FROM scores').fetchone()[0]
        finally:
            db.close()

    def assert_priors_unchanged(self):
        for path, expected in self.prior_hashes.items(): self.assertEqual(runner.sha(path), expected)

    def test_prefetched_adapter_refuses_serial_fallback_and_wrong_order(self):
        adapter = runner.PrefetchedScorer(self.metadata)
        raws = [r['raw'] for r in self.candidates[:2]]
        with self.assertRaisesRegex(ValueError, 'Missing prefetched'):
            adapter.score(raws[0])
        with self.assertRaises(ValueError):
            adapter.load(raws, [worker_result(raws[1]), worker_result(raws[0])])
        adapter.close(); adapter.load(raws, [worker_result(raw) for raw in raws])
        self.assertEqual(adapter.score(raws[0])['raw'], raws[0])
        with self.assertRaises(ValueError): adapter.score(raws[0])
        with self.assertRaises(ValueError): adapter.load([], [])
        self.assertEqual(adapter.score(raws[1])['raw'], raws[1])
        self.assertEqual(adapter.pending, {})

    def test_persistent_single_pool_and_exact_chunk_tamper_checks(self):
        result = runner.run(self.output, workers=7, max_chunks=2, pool_factory=self.pool)
        self.assertEqual(len(self.instances), 1)
        self.assertEqual([len(c) for c in self.instances[0].calls], [448, 448])
        self.assertTrue(self.instances[0].closed)
        self.assertEqual(self.cache_rows(), 896)
        self.assertEqual(result['completed_candidates'], 896)
        path = self.output/'score-chunks/00000.json'; chunk = json.loads(path.read_text())
        plan_sha = runner.sha(self.output/'score-plan.json')
        runner.validate_chunk(chunk, plan_sha, self.candidates, 0)
        for kind in ('range', 'mask', 'missing', 'worker', 'pid', 'cacheflag', 'freshcount', 'provenance'):
            bad = copy.deepcopy(chunk)
            if kind == 'range': bad['end'] -= 1
            elif kind == 'mask': bad['scores'][0]['mask_hex'] = '00'*125
            elif kind == 'missing': bad['scores'].pop()
            elif kind == 'worker': bad['scores'][0]['worker_id'] = 7
            elif kind == 'pid': bad['scores'][0]['native_pid'] = -1
            elif kind == 'cacheflag': bad['scores'][0]['cache_hit'] = 'false'
            elif kind == 'freshcount': bad['fresh_worker_results'] -= 1
            else: bad['scores'][0]['proposal_method'] = 'wrong'
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                runner.validate_chunk(bad, plan_sha, self.candidates, 0)
        self.assert_priors_unchanged()

    def test_pool_failure_and_resume_preserve_prior_committed_chunk(self):
        self.pool.fail_on_call = 2
        self.pool.error_type = TimeoutError
        with self.assertRaisesRegex(TimeoutError, 'injected pool failure'):
            runner.run(self.output, workers=7, max_chunks=2, pool_factory=self.pool)
        first = self.output/'score-chunks/00000.json'; first_hash = runner.sha(first)
        self.assertFalse((self.output/'score-chunks/00448.json').exists())
        self.assertFalse((self.output/'result.json').exists())
        self.assertEqual(self.cache_rows(), 448)
        self.assertTrue(self.instances[0].closed)
        self.pool.fail_on_call = None
        receipt = runner.run(self.output, workers=7, max_chunks=1, pool_factory=self.pool)
        self.assertEqual(receipt['completed_candidates'], 896)
        self.assertEqual(runner.sha(first), first_hash)
        self.assertEqual(self.instances[1].calls, [[r['raw'] for r in self.candidates[448:896]]])
        self.assertEqual(self.cache_rows(), 896)
        self.assertTrue(self.instances[1].closed)
        self.assert_priors_unchanged()

    def test_partial_central_store_failure_is_reused_without_false_checkpoint(self):
        failure = [True]; bad_raw = self.candidates[100]['raw']
        class FailOnceCache(AnchorScoreCache):
            def score(self, raw, profile='compact'):
                if raw == bad_raw and failure[0]:
                    failure[0] = False
                    raise RuntimeError('injected central score validation failure')
                return super().score(raw, profile)
        with patch.object(runner, 'AnchorScoreCache', FailOnceCache):
            with self.assertRaisesRegex(RuntimeError, 'injected central'):
                runner.run(self.output, workers=7, max_chunks=1, pool_factory=self.pool)
        self.assertFalse((self.output/'score-chunks/00000.json').exists())
        self.assertEqual(self.cache_rows(), 100)
        self.assertTrue(self.instances[0].closed)
        receipt = runner.run(self.output, workers=7, max_chunks=1, pool_factory=self.pool)
        self.assertEqual(receipt['completed_candidates'], 448)
        self.assertEqual(self.instances[1].calls, [[r['raw'] for r in self.candidates[100:448]]])
        chunk = json.loads((self.output/'score-chunks/00000.json').read_text())
        self.assertEqual(chunk['fresh_worker_results'], 348)
        self.assertTrue(all(r['cache_hit'] and r['worker_id'] is None and r['native_pid'] is None
                            for r in chunk['scores'][:100]))
        self.assertTrue(all(not r['cache_hit'] for r in chunk['scores'][100:]))
        self.assertEqual(self.cache_rows(), 448)
        self.assert_priors_unchanged()

    def test_pool_closed_even_if_central_cache_close_raises(self):
        class CloseFailsCache(AnchorScoreCache):
            def close(self):
                super().close()
                raise RuntimeError('injected close failure')
        with patch.object(runner, 'AnchorScoreCache', CloseFailsCache):
            with self.assertRaisesRegex(RuntimeError, 'injected close'):
                runner.run(self.output, workers=7, max_chunks=1, pool_factory=self.pool)
        self.assertTrue(self.instances[0].closed)
        self.assertTrue((self.output/'score-chunks/00000.json').exists())
        self.assertEqual(self.cache_rows(), 448)
        self.assertFalse((self.output/'result.json').exists())


if __name__ == '__main__':
    unittest.main()
