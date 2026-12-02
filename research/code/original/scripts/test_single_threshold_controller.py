"""Focused proof-accounting regressions for fixed-threshold enumeration."""
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

import run_single_threshold_search as c


class FakeCache:
    prompt_count = 5
    metadata = {'length_histogram': {'7': 3}, 'target_count': 3}

    def __init__(self, folder):
        self.index = folder / 'index'
        self.rows = {
            'maras': [0, 1, 3, 4],
            'aaaaaaas': [0, 1, 2, 3],
            'aaaaaabs': [0, 1, 3, 4],
        }

    def score(self, raw, profile):
        assert profile == 'compact'
        ids = self.rows[raw]
        return {'raw': raw, 'prompt_ids': ids, 'coverage_count': len(ids)}

    def close(self):
        pass


def fixture(folder):
    cache = FakeCache(folder)
    weights = [1, 1, 1, 0, 0]
    identity = {'engine_version': 'single-threshold-search-v1', 'core_length': 7,
                'profile': 'compact', 'threshold': 1, 'ignored_prompts': 2,
                'prompt_count': 5, 'max_raw_length': 8, 'native_sha256': 'fixture-engine',
                'bounds_files': {'bounds.tsv': 'fixture-bounds'},
                'root_region': {'prefix_hex': '', 'upper_bound': 3}}
    ready = {'event': 'ready', 'engine_version': identity['engine_version'],
             'core_length': 7, 'profile': 'compact', 'fixed_threshold': 1,
             'prefix_hex': '', 'character_bounds_sha256': 'fixture-bounds',
             'full_global_alphabet': True, 'max_raw_length': 8, 'prompt_count': 5,
             'alphabet_hex': 'abs'.encode().hex(), 'alphabet_size': 3,
             'source_target_count': 3, 'length_eligible_target_count': 3}
    events = [ready]
    for raw in ('aaaaaaas', 'aaaaaabs'):
        positive = [q for q in cache.rows[raw] if weights[q]]
        events.append({'event': 'exception', 'raw_hex': raw.encode().hex(),
                       'core_hex': raw[:-1].encode().hex(), 'score': len(positive),
                       'coverage_count': len(positive), 'prompt_ids': positive,
                       'typed_length': 8, 'budget': 2})
    events.append({'event': 'result', 'engine_version': identity['engine_version'],
                   'core_length': 7, 'profile': 'compact', 'fixed_threshold': 1,
                   'prefix_hex': '', 'character_bounds_sha256': 'fixture-bounds',
                   'exception_count': 2, 'maximum_exception_score': 3,
                   'frontier': [], 'complete': True, 'certified_upper_bound': 3})
    return cache, weights, identity, events


def saved_job(folder, success=True):
    cache, weights, identity, events = fixture(folder)
    parent = identity['root_region']
    if not success:
        events = events[:2]
    children, found, alphabet = c.validate_events(events, success, parent, identity,
                                                 weights, cache, folder)
    frontier = [] if success else [parent]
    job = folder / 'jobs' / '000000'
    job.mkdir(parents=True)
    encoded = ''.join(json.dumps(event) + '\n' for event in events).encode()
    # A killed process may leave a partial final JSON line. This is explicitly
    # permitted only for failed executions, with the parent region retained.
    if not success:
        encoded += b'{"event":"except'
    (job / 'native.jsonl').write_bytes(encoded)
    (job / 'native.stderr.txt').write_bytes(b'')
    command = [str(c.NATIVE), '--targets', str(cache.index / 'targets.bin'),
               '--memberships', str(cache.index / 'memberships.bin'),
               '--weights', str(folder / 'bounds/weights.txt'),
               '--character-bounds', str(folder / 'bounds/bounds.tsv'),
               '--core-length', '7', '--max-raw-length', '8', '--profile', 'compact',
               '--prefix-hex', '', '--threshold', '1', '--time-limit', '1']
    receipt = {'parent': parent, 'command': command, 'seconds_limit': 1,
               'exceptions': found, 'native_sha256': identity['native_sha256'],
               'before_frontier_sha256': c.frontier_digest([parent]),
               'after_frontier_sha256': c.frontier_digest(frontier),
               'stdout_sha256': c.sha(job / 'native.jsonl'),
               'stderr_sha256': c.sha(job / 'native.stderr.txt'),
               'returncode': 0 if success else -1, 'timed_out': not success}
    c.save(job / 'receipt.json', receipt)
    state = {'identity': identity, 'baseline': cache.score('maras', 'compact'),
             'frontier': frontier, 'exceptions': {e['raw']: e for e in found},
             'receipts': [{'path': 'jobs/000000/receipt.json',
                           'sha256': c.sha(job / 'receipt.json')}]}
    state['bounds'] = c.bounds(state)
    return cache, weights, state, job


class ThresholdControllerTests(unittest.TestCase):
    def test_lower_scoring_exception_after_higher_one_is_not_pruned(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            cache, weights, identity, events = fixture(folder)
            children, found, _ = c.validate_events(events, True, identity['root_region'],
                                                   identity, weights, cache, folder)
            self.assertEqual(children, [])
            self.assertEqual([e['residual_coverage'] for e in found], [3, 2])
            self.assertEqual(identity['threshold'], 1)
            for index in (0, -1):
                changed = deepcopy(events)
                changed[index]['fixed_threshold'] = 2
                with self.assertRaisesRegex(ValueError, 'Native identity differs'):
                    c.validate_events(changed, True, identity['root_region'], identity,
                                      weights, cache, folder)

    def test_full_bound_uses_verified_exception_coverage_not_residual_plus_ignored(self):
        with tempfile.TemporaryDirectory() as temporary:
            cache, weights, state, _ = saved_job(Path(temporary))
            self.assertEqual(state['bounds']['certified_fixed_length_upper_bound'], 4)
            self.assertNotEqual(state['bounds']['certified_fixed_length_upper_bound'], 3 + 2)
            self.assertTrue(state['bounds']['complete'])
            c.replay(state, Path(temporary), cache, weights)

    def test_failed_partial_log_retains_parent_and_verified_exception(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            cache, weights, state, _ = saved_job(folder, success=False)
            c.replay(state, folder, cache, weights)
            self.assertEqual(state['frontier'], [state['identity']['root_region']])
            self.assertEqual(state['bounds']['exception_count'], 1)
            self.assertEqual(state['bounds']['certified_fixed_length_upper_bound'], 5)
            lost = deepcopy(state)
            lost['frontier'] = []
            lost['bounds'] = c.bounds(lost)
            with self.assertRaisesRegex(ValueError, 'State does not replay'):
                c.replay(lost, folder, cache, weights)

    def test_log_and_summary_tampering_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            cache, weights, state, job = saved_job(folder)
            changed = deepcopy(state)
            changed['bounds']['certified_fixed_length_upper_bound'] = 3
            with self.assertRaisesRegex(ValueError, 'Summary bound mismatch'):
                c.replay(changed, folder, cache, weights)
            (job / 'native.jsonl').write_bytes((job / 'native.jsonl').read_bytes() + b'\n')
            with self.assertRaisesRegex(ValueError, 'Log changed'):
                c.replay(state, folder, cache, weights)

    def test_incomplete_region_and_native_score_inconsistencies_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            cache, weights, identity, events = fixture(folder)
            for mutate in ('threshold-score', 'full-mask', 'missing-frontier', 'mutable-incumbent'):
                changed = deepcopy(events)
                if mutate == 'threshold-score':
                    changed[1]['score'] = 1
                elif mutate == 'full-mask':
                    changed[1]['prompt_ids'] = [0, 1, 2, 3]
                elif mutate == 'missing-frontier':
                    changed[-1]['complete'] = False
                else:
                    changed[1]['event'] = 'incumbent'
                with self.assertRaises(ValueError, msg=mutate):
                    c.validate_events(changed, True, identity['root_region'], identity,
                                      weights, cache, folder)

    def check_parallel(self, folder, fail_first=False):
        cache, weights, identity, template = fixture(folder)
        first_started, second_verified = threading.Event(), threading.Event()
        original_validate = c.validate_events

        def validate(*args, **kwargs):
            result = original_validate(*args, **kwargs)
            if args[2]['prefix_hex'] == 'aaaaaab'.encode().hex():
                second_verified.set()
            return result

        def execute(command, stdout, stderr, timeout):
            options = dict(zip(command[1::2], command[2::2]))
            self.assertEqual(options['--threshold'], '1')
            prefix = bytes.fromhex(options['--prefix-hex']).decode()
            ready, result = deepcopy(template[0]), deepcopy(template[-1])
            ready['prefix_hex'] = result['prefix_hex'] = prefix.encode().hex()
            if not prefix:
                result.update({'exception_count': 0, 'maximum_exception_score': None,
                               'complete': False, 'frontier': [
                                   {'prefix_hex': p.encode().hex(), 'upper_bound': 3}
                                   for p in ('aaaaaaa', 'aaaaaab')]})
                events = [ready, result]
            else:
                if prefix == 'aaaaaaa':
                    first_started.set()
                    self.assertTrue(second_verified.wait(5), 'Sibling must finish and validate independently')
                    if fail_first:
                        raise RuntimeError('Synthetic native launch failure')
                    exception = deepcopy(template[1])
                else:
                    self.assertTrue(first_started.wait(5), 'Jobs must overlap')
                    exception = deepcopy(template[2])
                result.update({'exception_count': 1, 'maximum_exception_score': exception['score'],
                               'certified_upper_bound': exception['score'], 'frontier': [],
                               'complete': True})
                events = [ready, exception, result]
            Path(stdout).write_text(''.join(json.dumps(e) + '\n' for e in events))
            Path(stderr).write_text('')
            return {'events': events, 'returncode': 0, 'timed_out': False, 'seconds': 0.01}

        with patch.object(c, 'CoverageCache', return_value=cache), \
             patch.object(c, 'prepare', return_value=(identity, weights)), \
             patch.object(c, 'execute_native', side_effect=execute), \
             patch.object(c, 'validate_events', side_effect=validate):
            if fail_first:
                with self.assertRaisesRegex(RuntimeError, 'failed parents retained'):
                    c.run(folder, folder / 'old.json', 7, 1, folder / 'audit.json',
                          jobs=3, seconds=1, workers=2)
                state = c.read(folder / 'state.json')
            else:
                state = c.run(folder, folder / 'old.json', 7, 1, folder / 'audit.json',
                              jobs=3, seconds=1, workers=2)
        c.replay(state, folder, cache, weights)
        parents = [bytes.fromhex(c.read(folder / r['path'])['parent']['prefix_hex']).decode()
                   for r in state['receipts']]
        return state, parents

    def test_parallel_out_of_order_results_commit_a_valid_proof_chain(self):
        with tempfile.TemporaryDirectory() as temporary:
            state, parents = self.check_parallel(Path(temporary))
            self.assertEqual(parents, ['', 'aaaaaab', 'aaaaaaa'])
            self.assertEqual(state['frontier'], [])
            self.assertEqual(state['bounds']['exception_count'], 2)
            self.assertEqual(state['bounds']['certified_fixed_length_upper_bound'], 4)

    def test_parallel_failure_preserves_parent_and_commits_successful_sibling(self):
        with tempfile.TemporaryDirectory() as temporary:
            state, parents = self.check_parallel(Path(temporary), fail_first=True)
            self.assertEqual(parents, ['', 'aaaaaab'])
            self.assertEqual(state['frontier'], [{'prefix_hex': 'aaaaaaa'.encode().hex(), 'upper_bound': 3}])
            self.assertEqual(state['bounds']['exception_count'], 1)
            self.assertEqual(state['bounds']['certified_fixed_length_upper_bound'], 5)


if __name__ == '__main__':
    unittest.main()
