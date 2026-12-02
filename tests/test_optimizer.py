"""Portable warm-start identity and mask validation, using a tiny pool."""
from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from optimize_global_candidate_pool import MODEL_VERSION, choose_warm_start


class PortableWarmStartTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        (self.root / 'solver').mkdir()
        self.path = self.root / 'pool-result.json'
        self.groups = [
            {'group_id': 0, 'guess': 'alpha', 'coverage': [0, 1], '_mask': 3},
            {'group_id': 1, 'guess': 'beta', 'coverage': [2], '_mask': 4}]
        self.provenance = {'cache_metadata': {'model_version': MODEL_VERSION, 'index_identity': 'test-index'},
                           'logical_snapshot_sha256': 'a' * 64, 'snapshot_row_count': 2}
        self.prior = {'snapshot_sha256': 'a' * 64, 'input_cache_rows': 2}
        self.solver = {'model': MODEL_VERSION, 'profile': 'compact', 'coverage_count': 3,
                       'selected_groups': [{'guess': 'alpha', 'coverage': [0, 1]},
                                           {'guess': 'beta', 'coverage': [2]}]}
        self.write_inputs()

    def write_inputs(self):
        self.path.write_text(json.dumps(self.prior), encoding='utf-8')
        (self.root / 'solver/result.json').write_text(json.dumps(self.solver), encoding='utf-8')

    def choose(self):
        return choose_warm_start(self.groups, 2, self.path, self.provenance, 'compact')

    def test_exact_portable_snapshot_is_accepted(self):
        indices, receipt = self.choose()
        self.assertEqual(indices, [0, 1])
        self.assertEqual(receipt['chosen_coverage'], 3)
        self.assertEqual(receipt['prior']['identity_method'], 'exact_current_pool_logical_snapshot')
        self.assertNotIn('snapshot_sha256', receipt['prior'])

    def test_changed_logical_digest_is_rejected(self):
        self.prior['snapshot_sha256'] = 'b' * 64
        self.write_inputs()
        with self.assertRaisesRegex(ValueError, 'exact logical cache snapshot'):
            self.choose()

    def test_missing_logical_identity_is_rejected(self):
        del self.prior['snapshot_sha256']
        self.write_inputs()
        with self.assertRaisesRegex(ValueError, 'exact logical cache snapshot'):
            self.choose()

    def test_changed_candidate_count_is_rejected(self):
        self.prior['input_cache_rows'] = 3
        self.write_inputs()
        with self.assertRaisesRegex(ValueError, 'exact logical cache snapshot'):
            self.choose()

    def test_unsupported_selected_mask_is_rejected(self):
        self.solver['selected_groups'][1]['coverage'] = [9]
        self.write_inputs()
        with self.assertRaisesRegex(ValueError, 'No current retained mask'):
            self.choose()

    def test_wrong_selected_union_count_is_rejected(self):
        self.solver['coverage_count'] = 4
        self.write_inputs()
        with self.assertRaisesRegex(ValueError, 'selected-mask union'):
            self.choose()

    def test_full_snapshot_metadata_route_remains_supported(self):
        (self.root / 'snapshot.json').write_text(json.dumps({'provenance': self.provenance}), encoding='utf-8')
        _, receipt = self.choose()
        self.assertEqual(receipt['prior']['identity_method'], 'original_snapshot_cache_metadata')
        self.assertIn('snapshot_sha256', receipt['prior'])

    def test_full_snapshot_identity_mismatch_is_rejected(self):
        (self.root / 'snapshot.json').write_text(json.dumps({'provenance': {'cache_metadata': {}}}), encoding='utf-8')
        with self.assertRaisesRegex(ValueError, 'source/index/model identity'):
            self.choose()


if __name__ == '__main__':
    unittest.main()
