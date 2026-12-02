"""Atomic shared-prefix transition and failed-pass proof accounting."""
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import run_single_frontier_proof as c
from test_single_threshold_controller import fixture


def scenario(folder):
    cache, weights, ident, old = fixture(folder)
    frontier = [{'prefix_hex': 'aaaaaa'.encode().hex(), 'upper_bound': 3},
                {'prefix_hex': 'bbbb'.encode().hex(), 'upper_bound': 3}]
    bindings = {'native_sha256': ident['native_sha256'], 'full_alphabet_hex': 'abs'.encode().hex(),
                'character_bounds_sha256': 'table', 'weights_sha256': 'weights'}
    state = {'identity': ident, 'bindings': bindings, 'baseline': cache.score('maras', 'compact'),
             'exceptions': {}, 'frontier': frontier, 'receipts': []}
    state['bounds'] = c.bounds(state)
    ready = dict(old[0], engine_version='single-frontier-expander-v1', frontier_sha256='frontier',
                 weights_sha256='weights', character_bounds_sha256='table', input_regions=2,
                 local_absent_equivalence_skipping=False)
    events = [ready,
              {'event': 'parent', 'parent_id': 0, **frontier[0], 'inherited_upper': 3, 'parent_upper': 3,
               'processed': True, 'children': [], 'exceptions': old[1:-1]},
              {'event': 'parent', 'parent_id': 1, **frontier[1], 'inherited_upper': 3, 'parent_upper': 3,
               'processed': False, 'children': [], 'exceptions': []},
              {'event': 'result', 'engine_version': 'single-frontier-expander-v1', 'fixed_threshold': 1,
               'core_length': 7, 'input_regions': 2, 'processed_parents': 1, 'retained_parents': 1,
               'output_regions': 1, 'exception_count': 2, 'all_parents_processed': False,
               'output_frontier_empty': False}]
    return cache, weights, state, events


class FrontierControllerTests(unittest.TestCase):
    def test_atomic_success_and_retention_with_lower_later_exception(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache, weights, state, events = scenario(Path(tmp))
            pending, found = c.validate(events, state['frontier'], state, weights, cache, 'frontier')
            self.assertEqual(pending, [state['frontier'][1]])
            self.assertEqual([e['residual_coverage'] for e in found], [3, 2])
            self.assertEqual(found[0]['prompt_ids'], [0, 1, 2, 3])
            self.assertEqual(state['identity']['threshold'], 1)

    def test_missing_duplicate_or_changed_parent_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache, weights, state, events = scenario(Path(tmp))
            changed = deepcopy(events)
            changed.pop(2)
            with self.assertRaisesRegex(ValueError, 'every input parent'):
                c.validate(changed, state['frontier'], state, weights, cache, 'frontier')
            changed = deepcopy(events)
            changed[2]['parent_id'] = 0
            with self.assertRaisesRegex(ValueError, 'Duplicated'):
                c.validate(changed, state['frontier'], state, weights, cache, 'frontier')
            changed = deepcopy(events)
            changed[2]['inherited_upper'] = 2
            with self.assertRaisesRegex(ValueError, 'Parent identity'):
                c.validate(changed, state['frontier'], state, weights, cache, 'frontier')

    def test_retained_parent_cannot_publish_partial_children(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache, weights, state, events = scenario(Path(tmp))
            events[2]['children'] = [{'prefix_hex': 'bbbba'.encode().hex(), 'upper_bound': 2}]
            with self.assertRaisesRegex(ValueError, 'partial replacement'):
                c.validate(events, state['frontier'], state, weights, cache, 'frontier')

    def test_threshold_alphabet_and_exception_tamper_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache, weights, state, events = scenario(Path(tmp))
            for index in (0, -1):
                changed = deepcopy(events)
                changed[index]['fixed_threshold'] = 3
                with self.assertRaisesRegex(ValueError, 'scope changed'):
                    c.validate(changed, state['frontier'], state, weights, cache, 'frontier')
            changed = deepcopy(events)
            changed[0]['alphabet_hex'] = 'ab'.encode().hex()
            with self.assertRaisesRegex(ValueError, 'alphabet changed'):
                c.validate(changed, state['frontier'], state, weights, cache, 'frontier')
            changed = deepcopy(events)
            changed[1]['exceptions'][0]['prompt_ids'] = [0]
            with self.assertRaisesRegex(ValueError, 'full-bank scoring'):
                c.validate(changed, state['frontier'], state, weights, cache, 'frontier')

    def test_failed_whole_pass_retains_frontier_and_replays(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            cache, weights, initial, events = scenario(folder)
            def failed(command, stdout, stderr, limit):
                stdout.write_bytes(b'{"event":"ready"}\n{"event":')
                stderr.write_bytes(b'terminated')
                return {'events': [], 'returncode': -1, 'timed_out': True, 'seconds': 1}
            with patch.object(c, 'CoverageCache', return_value=cache), \
                 patch.object(c, 'prepare', return_value=(initial, weights)), \
                 patch.object(c, 'execute_native', side_effect=failed):
                result = c.run(folder, Path('source-audit'), Path('native-audit'), passes=2, seconds=1)
            self.assertEqual(len(result['receipts']), 1)
            self.assertEqual(result['frontier'], initial['frontier'])
            self.assertEqual(result['exceptions'], {})
            c.replay(result, initial, folder, cache, weights)
            # Pre-selection receipts have no selected_count and mean the whole cover.
            receipt_path = folder / result['receipts'][0]['path']
            receipt = c.read(receipt_path)
            receipt.pop('selected_count')
            c.save(receipt_path, receipt)
            result['receipts'][0]['sha256'] = c.sha(receipt_path)
            c.replay(result, initial, folder, cache, weights)
            altered = deepcopy(result)
            altered['frontier'] = []
            with self.assertRaisesRegex(ValueError, 'State does not replay'):
                c.replay(altered, initial, folder, cache, weights)

    def test_selected_parent_success_keeps_all_unselected_and_rejects_count_tamper(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            cache, weights, initial, events = scenario(folder)
            selected_events = [events[0], events[1], events[-1]]
            selected_events[0]['input_regions'] = 1
            selected_events[-1].update(input_regions=1, retained_parents=0, output_regions=0,
                                      all_parents_processed=True, output_frontier_empty=True)
            def succeeded(command, stdout, stderr, limit):
                selected_events[0]['frontier_sha256'] = c.sha(stdout.parent / 'frontier.tsv')
                stdout.write_text(''.join(json.dumps(e) + '\n' for e in selected_events), encoding='utf-8')
                stderr.write_bytes(b'')
                return {'events': selected_events, 'returncode': 0, 'timed_out': False, 'seconds': 1}
            with patch.object(c, 'CoverageCache', return_value=cache), \
                 patch.object(c, 'prepare', return_value=(initial, weights)), \
                 patch.object(c, 'execute_native', side_effect=succeeded):
                result = c.run(folder, Path('source-audit'), Path('native-audit'), passes=1,
                               seconds=1, max_parents=1)
            self.assertEqual(result['frontier'], [initial['frontier'][1]])
            self.assertEqual(len(result['exceptions']), 2)
            c.replay(result, initial, folder, cache, weights)
            receipt_path = folder / result['receipts'][0]['path']
            receipt = c.read(receipt_path)
            self.assertEqual(receipt['selected_count'], 1)
            for value in (0, True, 3):
                changed = dict(receipt, selected_count=value)
                c.save(receipt_path, changed)
                result['receipts'][0]['sha256'] = c.sha(receipt_path)
                with self.assertRaisesRegex(ValueError, 'selected-parent count'):
                    c.replay(result, initial, folder, cache, weights)
            c.save(receipt_path, dict(receipt, selected_count=2))
            result['receipts'][0]['sha256'] = c.sha(receipt_path)
            with self.assertRaisesRegex(ValueError, 'Pass frontier differs'):
                c.replay(result, initial, folder, cache, weights)

    def test_selected_children_merge_without_consuming_unselected_regions(self):
        rows = [{'prefix_hex': p.encode().hex(), 'upper_bound': n}
                for p, n in [('a', 9), ('b', 8), ('c', 7)]]
        children = [{'prefix_hex': 'aa'.encode().hex(), 'upper_bound': 6},
                    {'prefix_hex': 'ab'.encode().hex(), 'upper_bound': 5}]
        merged = c.merge_selected(rows, 1, children)
        self.assertEqual(merged, rows[1:] + children)
        self.assertEqual(rows[0]['prefix_hex'], 'a'.encode().hex())
        with self.assertRaisesRegex(ValueError, 'overlap'):
            c.merge_selected(rows, 1, [rows[1]])


if __name__ == '__main__':
    unittest.main()
