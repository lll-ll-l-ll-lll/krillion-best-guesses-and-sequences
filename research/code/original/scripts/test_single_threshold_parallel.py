"""Parallel threshold jobs must preserve replayable coverage and failed parents."""
from contextlib import redirect_stdout
from copy import deepcopy
import io
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import run_single_threshold_search as c
from test_single_threshold_controller import fixture


class Scenario:
    def __init__(self, folder, failure=None):
        self.folder = folder
        self.cache, self.weights, self.identity, self.template = fixture(folder)
        self.cache.rows['bbbbbbbs'] = [1, 2, 4]
        self.cache.close = lambda: None
        original_score = self.cache.score
        self.owner = threading.get_ident()

        def owner_score(raw, profile):
            if threading.get_ident() != self.owner:
                raise AssertionError('Cache scoring escaped the serial owner thread')
            return original_score(raw, profile)

        self.cache.score = owner_score
        self.failure = failure
        self.lock = threading.Lock()
        self.active = 0
        self.peak = 0
        self.started = []

    def events(self, prefix):
        ready = deepcopy(self.template[0])
        ready['prefix_hex'] = prefix.encode().hex()
        end = deepcopy(self.template[-1])
        end['prefix_hex'] = ready['prefix_hex']
        if not prefix:
            found = []
            end.update(exception_count=0, maximum_exception_score=None, complete=False,
                       frontier=[{'prefix_hex': text.encode().hex(), 'upper_bound': 3}
                                 for text in ('a', 'b')], certified_upper_bound=3)
        elif prefix == 'a':
            found = deepcopy(self.template[1:-1])
        elif prefix == 'b':
            raw = 'bbbbbbbs'
            positive = [qid for qid in self.cache.rows[raw] if self.weights[qid]]
            found = [{'event': 'exception', 'raw_hex': raw.encode().hex(),
                      'core_hex': raw[:-1].encode().hex(), 'score': len(positive),
                      'coverage_count': len(positive), 'prompt_ids': positive,
                      'typed_length': 8, 'budget': 2}]
            end.update(exception_count=1, maximum_exception_score=2, complete=True,
                       frontier=[], certified_upper_bound=2)
        else:
            raise AssertionError(prefix)
        return [ready, *found, end]

    def execute(self, command, out, err, timeout):
        options = dict(zip(command[1::2], command[2::2]))
        prefix = bytes.fromhex(options['--prefix-hex']).decode()
        with self.lock:
            self.active += 1
            self.peak = max(self.peak, self.active)
            self.started.append(prefix)
        try:
            if prefix:
                # The complete path commits b before a. Failure paths fail a
                # first and require waiting for and preserving b's later work.
                delay = (0.01 if prefix == 'a' else 0.06) if self.failure else (0.06 if prefix == 'a' else 0.01)
                time.sleep(delay)
            events = self.events(prefix)
            success = True
            if prefix == 'a' and self.failure == 'raise':
                Path(out).write_text('')
                Path(err).write_text('synthetic launch/read failure')
                raise OSError('synthetic native execution failure')
            if prefix == 'a' and self.failure == 'timeout':
                events = events[:2]
                success = False
            if prefix == 'a' and self.failure == 'invalid':
                events[-1]['certified_upper_bound'] = 0
            Path(out).write_text(''.join(json.dumps(event) + '\n' for event in events))
            Path(err).write_text('')
            return {'events': events, 'returncode': 0 if success else -1,
                    'timed_out': not success, 'seconds': 0.1}
        finally:
            with self.lock:
                self.active -= 1

    def run(self, output, workers, jobs=8):
        with patch.object(c, 'CoverageCache', lambda **kwargs: self.cache), \
             patch.object(c, 'prepare', lambda *args, **kwargs: (self.identity, self.weights)), \
             patch.object(c, 'execute_native', self.execute), redirect_stdout(io.StringIO()):
            return c.run(output, self.folder / 'old-state.json', 7, 1,
                         self.folder / 'audit.json', jobs=jobs, seconds=1, workers=workers)


class ParallelThresholdTests(unittest.TestCase):
    def test_parallel_and_serial_produce_equal_proofs_despite_out_of_order_completion(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            parallel = Scenario(folder)
            state = parallel.run(folder / 'parallel', workers=4)
            self.assertGreaterEqual(parallel.peak, 2)
            self.assertEqual(parallel.active, 0)
            self.assertEqual(parallel.started, ['', 'a', 'b'])
            receipts = [c.read(folder / 'parallel' / ref['path']) for ref in state['receipts']]
            self.assertEqual([bytes.fromhex(row['parent']['prefix_hex']).decode() for row in receipts], ['', 'b', 'a'])
            self.assertEqual(len({ref['path'] for ref in state['receipts']}), 3)
            c.replay(state, folder / 'parallel', parallel.cache, parallel.weights)
            serial = Scenario(folder)
            other = serial.run(folder / 'serial', workers=1)
            self.assertEqual(other['exceptions'], state['exceptions'])
            self.assertEqual(other['frontier'], state['frontier'])
            self.assertEqual(other['bounds'], state['bounds'])
            self.assertTrue(state['bounds']['complete'])

    def test_timeout_retains_parent_but_drains_and_commits_successful_sibling(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            scenario = Scenario(folder, failure='timeout')
            state = scenario.run(folder / 'search', workers=4, jobs=20)
            self.assertEqual(scenario.active, 0)
            self.assertEqual(scenario.started, ['', 'a', 'b'])
            self.assertEqual(state['frontier'], [{'prefix_hex': '61', 'upper_bound': 3}])
            self.assertIn('bbbbbbbs', state['exceptions'])
            self.assertIn('aaaaaaas', state['exceptions'])
            self.assertEqual(len(state['receipts']), 3)
            c.replay(state, folder / 'search', scenario.cache, scenario.weights)

    def test_execution_or_validation_failure_preserves_parent_and_good_siblings_and_resumes(self):
        for failure in ('raise', 'invalid'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as temporary:
                folder = Path(temporary)
                scenario = Scenario(folder, failure=failure)
                with self.assertRaisesRegex(RuntimeError, 'verified siblings were saved'):
                    scenario.run(folder / 'search', workers=4, jobs=20)
                self.assertEqual(scenario.active, 0)
                self.assertEqual(scenario.started, ['', 'a', 'b'])
                state = c.read(folder / 'search/state.json')
                self.assertEqual(state['frontier'], [{'prefix_hex': '61', 'upper_bound': 3}])
                self.assertEqual(len(state['receipts']), 2)
                self.assertIn('bbbbbbbs', state['exceptions'])
                c.replay(state, folder / 'search', scenario.cache, scenario.weights)
                previous = {ref['path']: ref['sha256'] for ref in state['receipts']}
                scenario.failure = None
                finished = scenario.run(folder / 'search', workers=4)
                self.assertTrue(finished['bounds']['complete'])
                for ref in finished['receipts'][:2]:
                    self.assertEqual(ref['sha256'], previous[ref['path']])
                self.assertEqual(len({ref['path'] for ref in finished['receipts']}), 3)

    def test_job_budget_caps_attempts_not_number_of_batches(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            scenario = Scenario(folder)
            state = scenario.run(folder / 'search', workers=4, jobs=2)
            self.assertEqual(scenario.started, ['', 'a'])
            self.assertEqual(state['frontier'], [{'prefix_hex': '62', 'upper_bound': 3}])
            c.replay(state, folder / 'search', scenario.cache, scenario.weights)

    def test_invalid_worker_counts_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            for workers in (0, 5, True, 1.5):
                with self.assertRaises(ValueError):
                    Scenario(folder).run(folder / 'search', workers=workers)


if __name__ == '__main__':
    unittest.main()
