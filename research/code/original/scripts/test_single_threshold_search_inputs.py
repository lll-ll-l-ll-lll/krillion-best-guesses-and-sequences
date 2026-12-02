"""Equivalent search inputs must preserve old receipts and full-index scoring."""
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest

import run_single_threshold_search_v2 as c
import single_threshold_search_inputs as registry
import test_single_threshold_controller as fixtures
from audit_single_threshold_state import independent_search_input


def evidence(folder, identity):
    source = folder / 'derived'
    source.mkdir()
    identity.update(source_sha256='source', index_identity='index', index_file_hashes={},
                    model_version='model', rules={}, weights_sha256='weights')
    fields = ('source_sha256', 'index_identity', 'index_file_hashes', 'model_version',
              'rules', 'weights_sha256', 'prompt_count', 'core_length')
    manifest = {k: identity[k] for k in fields}
    manifest.update(allowance=2, max_raw_length=8, profile='compact', derived_target_count=2,
                    positive_target_count=1, original_relevant_target_count=3,
                    full_alphabet_hex='abs'.encode().hex(), files={})
    for name in ('targets.bin', 'memberships.bin', 'source-ids.u32'):
        path = source / name
        path.write_bytes(name.encode())
        manifest['files'][name] = {'bytes': path.stat().st_size, 'sha256': c.sha(path)}
    c.save(source / 'manifest.json', manifest)
    audit = deepcopy(manifest)
    audit.update(status='passed', manifest_sha256=c.sha(source / 'manifest.json'))
    for key in ('every_positive_relevant_target_preserved', 'original_record_and_posting_bytes_preserved',
                'full_relevant_alphabet_preserved', 'source_order_preserved'):
        audit[key] = True
    c.save(source / 'audit.json', audit)
    return source


class SearchInputsTests(unittest.TestCase):
    def test_mixed_original_failed_and_derived_completed_receipts(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            cache, weights, state, old_job = fixtures.saved_job(folder, success=False)
            source = evidence(folder, state['identity'])
            selected = registry.register_inputs(folder, state['identity'], source / 'manifest.json', source / 'audit.json')
            _, _, _, events = fixtures.fixture(folder)
            events[0].update(source_target_count=2, length_eligible_target_count=2, relevant_target_count=1)
            children, found, _ = c.validate_events(events, True, state['identity']['root_region'],
                                                   state['identity'], weights, cache, folder, None, selected)
            job = folder / 'jobs/000001'
            job.mkdir()
            (job / 'native.jsonl').write_text(''.join(json.dumps(e) + '\n' for e in events), encoding='utf-8')
            (job / 'native.stderr.txt').write_bytes(b'')
            receipt = c.read(old_job / 'receipt.json')
            receipt.update(search_input=selected['reference'], exceptions=found, returncode=0, timed_out=False,
                           stdout_sha256=c.sha(job / 'native.jsonl'), after_frontier_sha256=c.frontier_digest([]))
            receipt['command'][2] = str(selected['targets'])
            receipt['command'][4] = str(selected['memberships'])
            c.save(job / 'receipt.json', receipt)
            state['receipts'].append({'path': 'jobs/000001/receipt.json', 'sha256': c.sha(job / 'receipt.json')})
            state['exceptions'] = {r['raw']: r for r in found}
            state['frontier'] = children
            state['bounds'] = c.bounds(state)
            self.assertEqual(c.replay(state, folder, cache, weights), 'abs')
            self.assertEqual(state['exceptions']['aaaaaaas']['prompt_ids'], [0, 1, 2, 3])
            self.assertEqual(state['exceptions']['aaaaaaas']['residual_coverage'], 3)
            independent_search_input(folder, state['identity'], selected['reference'])
            # Removing the auxiliary reference makes the native paths/counts incompatible.
            receipt.pop('search_input')
            c.save(job / 'receipt.json', receipt)
            state['receipts'][-1]['sha256'] = c.sha(job / 'receipt.json')
            with self.assertRaisesRegex(ValueError, 'Command differs'):
                c.replay(state, folder, cache, weights)

    def test_payload_tampering_rejected_by_both_verifiers(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            _, _, ident, _ = fixtures.fixture(folder)
            source = evidence(folder, ident)
            selected = registry.register_inputs(folder, ident, source / 'manifest.json', source / 'audit.json')
            selected['targets'].write_bytes(b'tampered')
            with self.assertRaisesRegex(ValueError, 'payload changed'):
                registry.verify_inputs(folder, ident, selected['reference'])
            with self.assertRaises(AssertionError):
                independent_search_input(folder, ident, selected['reference'])

    def test_missing_equivalence_premise_and_model_change_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            _, _, ident, _ = fixtures.fixture(folder)
            source = evidence(folder, ident)
            manifest, audit = c.read(source / 'manifest.json'), c.read(source / 'audit.json')
            audit['every_positive_relevant_target_preserved'] = False
            with self.assertRaisesRegex(ValueError, 'equivalence premise'):
                registry.check(manifest, audit, ident, c.sha(source / 'manifest.json'))
            audit['every_positive_relevant_target_preserved'] = True
            ident['rules'] = {'distance': 'different'}
            with self.assertRaisesRegex(ValueError, 'identity differs'):
                registry.check(manifest, audit, ident, c.sha(source / 'manifest.json'))

    def test_derived_header_cannot_claim_original_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            cache, weights, ident, events = fixtures.fixture(folder)
            source = evidence(folder, ident)
            selected = registry.register_inputs(folder, ident, source / 'manifest.json', source / 'audit.json')
            events[0]['relevant_target_count'] = 1
            with self.assertRaisesRegex(ValueError, 'target domain'):
                c.validate_events(events, True, ident['root_region'], ident, weights, cache, folder, None, selected)


if __name__ == '__main__':
    unittest.main()
