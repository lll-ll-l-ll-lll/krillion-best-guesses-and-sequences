"""Focused failure/replay and identity tests for the bounded candidate scorer."""
import contextlib
import copy
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import run_positional_candidate_pilot as scorer


def candidates():
    alphabet = 'abcdefghijklmnopqrstuvwy'
    def encoded(value, length):
        result = ''
        while value:
            value, remainder = divmod(value, len(alphabet))
            result = alphabet[remainder] + result
        return result.rjust(length, 'a')
    rows = []
    for length in (7, 8):
        for i in range(5000):
            core = encoded(i, 7) if length == 7 else encoded(i, 7) + 'a'
            rows.append({'candidate_id': len(rows), 'raw': core + 's' if length == 7 else core,
                'core': core, 'core_length': length, 'budget': 2,
                'proposal_method': 'fixture', 'heuristic_score': -float(i)})
    return rows


def score(candidate):
    return {**candidate, 'coverage_count': 1, 'matched_target_count': 1, 'prompt_ids': [17],
            'mask_hex': (1 << 17).to_bytes(125, 'little').hex(), 'cache_hit': False,
            'cache_kind': None, 'elapsed_seconds': 0.01,
            'original_compute_seconds': 0.01, 'original_native_seconds': 0.001}


class CandidateScoringTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = candidates()

    def test_valid_canonical_quotas_and_invalid_normalization(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'candidates.jsonl'
            def write(rows):
                path.write_text(''.join(json.dumps(r) + '\n' for r in rows), encoding='utf-8')
            write(self.rows)
            self.assertEqual(scorer.load_candidates(path), self.rows)
            self.assertTrue(any(r['core'].endswith('s') and r['raw'].endswith('ss') for r in self.rows[:5000]))
            for kind in ('xz', 'duplicate', 'uppercase', 'id', 'quota'):
                bad = copy.deepcopy(self.rows)
                if kind == 'xz':
                    bad[0]['core'] = 'xaaaaaa'; bad[0]['raw'] = 'xaaaaaas'
                elif kind == 'duplicate':
                    bad[1].update(core=bad[0]['core'], raw=bad[0]['raw'])
                elif kind == 'uppercase':
                    bad[0]['raw'] = bad[0]['raw'].upper()
                elif kind == 'id':
                    bad[0]['candidate_id'] = 2
                else:
                    bad = bad[:-1]
                write(bad)
                with self.subTest(kind=kind), self.assertRaises(ValueError):
                    scorer.load_candidates(path)

    def test_score_rejects_provenance_and_mask_tampering(self):
        candidate = self.rows[17]; valid = score(candidate)
        scorer.check_score(valid, candidate)
        for field, value in [('matched_target_count', -1), ('matched_target_count', 0),
                ('proposal_method', 'other'), ('heuristic_score', 99),
                ('mask_hex', '00' * 125), ('prompt_ids', [993]), ('candidate_id', 100),
                ('core_length', 8), ('coverage_count', 2)]:
            bad = {**valid, field: value}
            with self.subTest(field=field), self.assertRaises(ValueError):
                scorer.check_score(bad, candidate)
        empty_negative = {**valid, 'matched_target_count': -1, 'coverage_count': 0,
                          'prompt_ids': [], 'mask_hex': '00' * 125}
        with self.assertRaises(ValueError):
            scorer.check_score(empty_negative, candidate)

    def test_chunk_replay_requires_complete_exact_candidate_interval(self):
        batch = self.rows[:250]
        valid = {'format': scorer.FORMAT, 'plan_sha256': 'plan', 'start': 0, 'end': 250,
                 'candidate_digest': scorer.candidate_digest(batch), 'scores': [score(r) for r in batch]}
        scorer.validate_chunk(valid, 'plan', self.rows, 0)
        for kind in ('plan', 'start', 'end', 'digest', 'missing', 'reordered'):
            bad = copy.deepcopy(valid)
            if kind == 'plan': bad['plan_sha256'] = 'other'
            elif kind == 'start': bad['start'] = 1
            elif kind == 'end': bad['end'] = 249
            elif kind == 'digest': bad['candidate_digest'] = 'other'
            elif kind == 'missing': bad['scores'].pop()
            else: bad['scores'][0], bad['scores'][1] = bad['scores'][1], bad['scores'][0]
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                scorer.validate_chunk(bad, 'plan', self.rows, 0)

    def test_partial_score_failure_preserves_committed_chunk_and_reuses_retry(self):
        rows = self.rows
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); output = root / 'pilot'; output.mkdir()
            old = root / 'old'; old.mkdir(); prior = root / 'prior'; prior.mkdir()
            (old / 'index').mkdir()
            metadata = {'source_sha256': 'source', 'index_identity': 'index', 'model_version': 'model',
                        'rules': {'fixture': True}, 'prompt_count': 993}
            (old / 'index/metadata.json').write_text(json.dumps(metadata))
            for path in (old / 'coverage-cache.sqlite', prior / 'baseline.sqlite', prior / 'scores.sqlite'):
                path.write_bytes(b'immutable fixture')
            native = root / 'native.exe'; native.write_bytes(b'native fixture')
            path = output / 'candidates.jsonl'
            path.write_text(''.join(json.dumps(r) + '\n' for r in rows))
            generation = {**metadata, 'candidate_count': len(rows), 'candidates_sha256': scorer.sha(path),
                          'profile': 'compact_without_x_or_z'}
            (output / 'generation.json').write_text(json.dumps(generation))
            retained = {}; failure = [True]; requests = []; commits = []
            class FakeCache:
                def __init__(self, **kwargs): pass
                def score(self, raw):
                    requests.append(raw)
                    if raw == 'maras':
                        return {'raw': raw, 'core': 'mara', 'budget': 1, 'coverage_count': 154,
                                'matched_target_count': 130, 'prompt_ids': list(range(154))}
                    if raw == rows[251]['raw'] and failure[0]:
                        failure[0] = False
                        raise RuntimeError('injected score failure')
                    candidate = by_raw[raw]
                    hit = raw in retained
                    result = score(candidate)
                    result.update(cache_hit=hit, cache_kind='survivor_core_and_budget' if hit else None)
                    retained[raw] = result
                    return result
                def commit(self): commits.append(len(retained))
                def close(self): self.commit()
                def stats(self): return {'retained_rows': len(retained)}
            by_raw = {r['raw']: r for r in rows}
            with patch.object(scorer, 'OUTPUT', old), patch.object(scorer, 'PRIOR', prior), \
                    patch.object(scorer, 'NATIVE', native), patch.object(scorer, 'AnchorScoreCache', FakeCache), \
                    contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(RuntimeError, 'injected score failure'):
                    scorer.run(output)
                self.assertTrue((output / 'score-chunks/00000.json').exists())
                self.assertFalse((output / 'score-chunks/00250.json').exists())
                self.assertFalse((output / 'result.json').exists())
                first_chunk_hash = scorer.sha(output / 'score-chunks/00000.json')
                result = scorer.run(output)
            self.assertEqual(scorer.sha(output / 'score-chunks/00000.json'), first_chunk_hash)
            self.assertEqual(result['candidate_count'], 10000)
            self.assertEqual(len(list((output / 'score-chunks').glob('*.json'))), 40)
            self.assertEqual(requests.count(rows[0]['raw']), 1)
            self.assertEqual(requests.count(rows[250]['raw']), 2)
            self.assertEqual(result['cache_reuses_in_receipts'], 1)
            self.assertIn(250, commits)
            self.assertEqual(result['best_known']['coverage_count'], 154)


if __name__ == '__main__':
    unittest.main()
