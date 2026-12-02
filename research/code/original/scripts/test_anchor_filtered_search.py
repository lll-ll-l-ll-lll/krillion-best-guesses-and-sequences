"""Cursor commit, cache retry and compact no-XZ controller regressions."""
from copy import deepcopy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import run_anchor_filtered_search as c


def query(raw, count):
    core = raw[:-1] if raw.endswith('s') else raw
    return {'raw': raw, 'core': core, 'budget': 1 if len(raw) <= 7 else 2,
            'coverage_count': count, 'prompt_ids': list(range(count)),
            'matched_target_count': count}


class Scenario:
    def __init__(self, folder):
        self.folder = folder
        self.case = {'case_id': 'L7-T7-1', 'core_length': 7, 'target_id': 1, 'target': 'aaaaaaa'}
        self.catalog = {self.case['case_id']: self.case}
        alphabet = 'absxz'
        self.domain = {'alphabet': folder / 'alphabet.txt', 'table': folder / 'bounds.tsv', 'alphabet_hex': alphabet.encode().hex()}
        self.table = {(p, s): 100 for p in range(7) for s in alphabet}
        self.plan = {'index': str(folder / 'index'), 'baseline_snapshot': {'path': str(folder / 'baseline.sqlite'), 'sha256': 'fake'},
                     'cache_main_file_limit_bytes': 65536, 'benchmark_cases': [self.case], 'full_catalog_anchor_count': 1}
        c.save(folder / 'plan.json', self.plan)
        (folder / 'coverage-cache.sqlite').write_bytes(b'original shared cache')
        self.persisted = {'maras': query('maras', 154)}
        self.fail_raw = None
        self.hits = []
        self.computed = []
        self.commits = 0
        self.count_only = False
        self.native = {'engine_version': 'anchor-filtered-stream-v1', 'target_hex': self.case['target'].encode().hex(),
            'target_length': 7, 'core_length': 7, 'raw_length': 8, 'edit_budget': 2,
            'excluded_final_characters': 'xz', 'fixed_residual_cutoff': 79,
            'alphabet_hex': self.domain['alphabet_hex'], 'character_bound_entries': len(self.table),
            'count_only': False, 'start_cursor': 0, 'next_cursor': 3,
            'complete': True, 'stop_reason': None, 'new_paths': 3, 'new_paths_by_depth': [1, 1, 1],
            'passed_filter_emissions': 2, 'duplicate_survivor_emissions': 0, 'survivor_count': 2,
            'final_length_emissions': 2, 'canonical_rejected': 0, 'xz_rejected': 0, 'bound_rejected': 0,
            'survivors': [{'raw_hex': raw.encode().hex(), 'core_hex': raw[:-1].encode().hex(),
                           'path_cursor': i, 'position_upper_bound': 100}
                          for i, raw in enumerate(('aaaaaaas', 'aaaaaabs'), 1)]}

    def execute(self, command):
        native = deepcopy(self.native)
        if self.count_only:
            native['count_only'] = True
            native['survivors'] = []
        return {'native': native, 'wall_seconds': .01}

    def cache(self, **kwargs):
        owner = self
        class FakeCache:
            def score(self, raw):
                if raw == owner.fail_raw:
                    owner.fail_raw = None
                    raise RuntimeError('deliberate score failure')
                if raw in owner.persisted:
                    owner.hits.append(raw)
                    return {**owner.persisted[raw], 'cache_kind': 'survivor_core_and_budget'}
                owner.computed.append(raw)
                row = query(raw, 156 if raw == 'aaaaaaas' else 160)
                owner.persisted[raw] = row
                return {**row, 'cache_kind': None}
            def commit(self):
                owner.commits += 1
            def stats(self):
                return {'retained_rows': len(owner.persisted)}
            def close(self):
                self.commit()
        return FakeCache()

    def run(self):
        with patch.object(c, 'OUTPUT', self.folder), patch.object(c, 'AnchorScoreCache', side_effect=self.cache), \
             patch.object(c, 'execute', side_effect=self.execute):
            return c.run_chunks(self.folder, self.plan, {7: self.table}, {7: self.domain},
                                self.catalog, 'benchmark', 1, 5, 128)


class FilteredControllerTests(unittest.TestCase):
    def test_score_failure_keeps_cursor_and_retry_reuses_cached_partial_results(self):
        with tempfile.TemporaryDirectory() as tmp:
            s = Scenario(Path(tmp))
            s.fail_raw = 'aaaaaabs'
            with self.assertRaisesRegex(RuntimeError, 'deliberate'):
                s.run()
            before = c.read(s.folder / 'state.json')
            self.assertEqual(before['anchors'], {})
            self.assertEqual(before['receipts'], [])
            self.assertEqual(before['best']['coverage_count'], 154)
            self.assertIn('aaaaaaas', s.persisted)
            s.run()
            after = c.read(s.folder / 'state.json')
            self.assertEqual(after['anchors'], {s.case['case_id']: {'cursor': 3, 'complete': True}})
            self.assertEqual(after['best']['coverage_count'], 160)
            self.assertEqual(s.computed.count('aaaaaaas'), 1)
            self.assertIn('aaaaaaas', s.hits)
            c.replay_state(s.folder, after, s.plan, s.catalog)

    def test_count_only_cannot_commit_scored_cursor(self):
        with tempfile.TemporaryDirectory() as tmp:
            s = Scenario(Path(tmp))
            s.count_only = True
            with self.assertRaises(AssertionError):
                s.run()
            state = c.read(s.folder / 'state.json')
            self.assertEqual(state['anchors'], {})
            self.assertEqual(state['receipts'], [])
            self.assertEqual(s.computed, [])

    def test_tampered_receipt_cursor_completion_and_missing_witness_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            s = Scenario(Path(tmp))
            s.run()
            state = c.read(s.folder / 'state.json')
            path = Path(state['receipts'][0]['path'])
            original = c.read(path)
            variants = [dict(original, start_cursor=1), dict(original, complete=False),
                        dict(original, count_only=True), dict(original, audit_samples=[]),
                        dict(original, case_id='not-in-catalog')]
            for receipt in variants:
                with self.subTest(receipt=next(k for k in receipt if receipt[k] != original[k])):
                    c.save(path, receipt)
                    changed = deepcopy(state)
                    changed['receipts'][0] = c.ref(path)
                    with self.assertRaises(AssertionError):
                        c.replay_state(s.folder, changed, s.plan, s.catalog)
            c.save(path, original)
            state['receipts'][0] = c.ref(path)
            path.write_bytes(path.read_bytes() + b' ')
            with self.assertRaisesRegex(ValueError, 'Bound input changed'):
                c.replay_state(s.folder, state, s.plan, s.catalog)

    def test_no_xz_canonical_and_final_bound_validators(self):
        with tempfile.TemporaryDirectory() as tmp:
            s = Scenario(Path(tmp))
            c.validate_native(s.native, s.case, s.domain, s.table, 0, False)
            for raw, core in [('aaaaaaxs', 'aaaaaax'), ('aaaaaazs', 'aaaaaaz'),
                              ('aaaaaaas', 'aaaaaas')]:
                changed = deepcopy(s.native)
                changed['survivors'][0].update(raw_hex=raw.encode().hex(), core_hex=core.encode().hex())
                with self.assertRaises(AssertionError):
                    c.validate_native(changed, s.case, s.domain, s.table, 0, False)
            changed_table = dict(s.table)
            changed_table[0, 'a'] = 79
            with self.assertRaises(AssertionError):
                c.validate_native(s.native, s.case, s.domain, changed_table, 0, False)
            for raw in ('aaaaaaxs', 'aaaaaazs'):
                with self.assertRaises(AssertionError):
                    c.scoring_record(query(raw, 1))


if __name__ == '__main__':
    unittest.main()
