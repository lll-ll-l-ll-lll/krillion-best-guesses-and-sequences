"""Focused follow-up proposal tests; no production scoring or cache mutation."""
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import build_promising_followup as b
from build_positional_candidate_pilot import build_feature_model


class ProposalTests(unittest.TestCase):
    def test_canonical_raw_length_and_normalization(self):
        self.assertEqual(b.canonical('marlingss'), None)
        self.assertEqual(b.canonical('marlings'), None)
        self.assertEqual(b.canonical('marring'), 'marrings')
        self.assertEqual(b.canonical('martiner'), 'martiner')
        self.assertIsNone(b.canonical('a b cde'))
        self.assertIsNone(b.canonical('ABCDEFG'))

    def test_mutations_reconstruct_all_one_edit_families(self):
        methods = set()
        for length in (7, 8):
            for source in ('abcdefg', 'abcdefgh'):
                for core, method, edits in b.one_edit_neighbors(source, length):
                    methods.add(method)
                    self.assertEqual(len(core), length)
                    self.assertEqual(b.apply_mutation(source, edits), core)
        self.assertEqual(methods, {'one_substitution', 'adjacent_swap',
                                  'cross_length_deletion', 'cross_length_insertion'})
        with self.assertRaises(AssertionError):
            b.apply_mutation('abcdefg', [dict(operation='substitute', position=0, before='b', after='d')])

    def test_diverse_parent_ranking_and_cap_relaxation(self):
        rows = [{'core': c, 'coverage_count': s} for c, s in
                [('aaaaaaa', 10), ('aaaaaab', 9), ('bbbbbbb', 8), ('ccccccc', 7)]]
        selected, stages = b.diverse_parents(rows, 4, (1, None))
        self.assertEqual([p['core'] for p in selected], ['aaaaaaa', 'bbbbbbb', 'ccccccc', 'aaaaaab'])
        self.assertEqual([s['added'] for s in stages], [3, 1])

    def test_proposal_novelty_lineage_determinism_and_strongest_parent(self):
        models = {7: build_feature_model([('aaaaaaa', (0,)), ('baaaaaa', (1,))], 7, 2)}
        # Intentionally visit weaker parent first: shared neighbors must retain stronger provenance.
        parents = [{'core': c, 'core_length': 7, 'coverage_count': n, 'parent_id': i}
                   for i, (c, n) in enumerate([('aaaaaaa', 5), ('baaaaaa', 9)])]
        prior = {('caaaaaa', 2), ('aaaaaba', 2)}
        kwargs = dict(two_edit_draws=12, fallback_draws=0)
        rows, stats = b.propose_length(7, 220, parents, models, prior, 123, **kwargs)
        again, again_stats = b.propose_length(7, 220, parents, models, prior, 123, **kwargs)
        self.assertEqual(rows, again)
        self.assertEqual(len({r['core'] for r in rows}), 220)
        self.assertTrue(stats['duplicate_pool_proposals'] > 0)
        overlap = [r for r in rows if set(r['observed_parent_ids']) == {0, 1}]
        self.assertTrue(overlap)
        for row in rows:
            self.assertNotIn((row['core'], 2), prior)
            self.assertTrue(set(row['core']) <= b.ALLOWED)
            self.assertEqual(b.apply_mutation(row['parent_core'], row['mutation']), row['core'])
            self.assertEqual(row['raw'], row['core'] + 's')
        self.assertTrue(all(r['parent_id'] == 1 and r['parent_coverage'] == 9 for r in overlap))
        self.assertEqual({k: v for k, v in stats.items() if k != 'elapsed_seconds'},
                         {k: v for k, v in again_stats.items() if k != 'elapsed_seconds'})

    def test_fallback_is_explicit_and_final_s_disallowed(self):
        models = {8: build_feature_model([('abcdefgh', (0,))], 8, 1)}
        rows, _ = b.propose_length(8, 20, [], models, set(), 777, two_edit_draws=0, fallback_draws=1500)
        self.assertEqual(len(rows), 20)
        for row in rows:
            self.assertIsNone(row['parent_id'])
            self.assertEqual(row['proposal_method'], 'fresh_conditional_fallback')
            self.assertEqual(row['mutation'], [])
            self.assertFalse(row['core'].endswith('s'))
            self.assertEqual(row['raw'], row['core'])

    def test_bounded_failure_does_not_silently_return_partial_batch(self):
        models = {7: build_feature_model([('abcdefg', (0,))], 7, 1)}
        with self.assertRaisesRegex(RuntimeError, 'only 0'):
            b.propose_length(7, 1, [], models, set(), 1, fallback_draws=0)


class CacheTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.meta = dict(source_sha256='source', index_identity='index', model_version='model',
                         rules={'a': 1}, prompt_count=993)
        self.identity = dict(self.meta, engine_sha256=b.sha(b.NATIVE), max_raw_length=8)

    def cache(self, name, rows, *, identity=None, survivor=False, corrupt=False):
        path = self.root / name
        db = sqlite3.connect(path)
        db.execute('CREATE TABLE metadata(key TEXT PRIMARY KEY,value TEXT)')
        db.executemany('INSERT INTO metadata VALUES (?,?)',
                       [(k, json.dumps(v)) for k, v in (identity or self.identity).items()])
        if survivor:
            db.execute('CREATE TABLE scores(core TEXT,budget INTEGER,mask BLOB,matched_target_count INTEGER,compute_seconds REAL,native_seconds REAL,checksum BLOB)')
        else:
            db.execute('CREATE TABLE queries(raw TEXT,profile TEXT,core TEXT,budget INTEGER,mask BLOB,coverage_count INTEGER,matched_target_count INTEGER)')
        for core, raw, profile, mask_value in rows:
            mask = mask_value.to_bytes(125, 'little'); count = mask_value.bit_count()
            if survivor:
                checksum = b.payload_checksum(core, 2, mask, count, .1, .05)
                if corrupt: checksum = bytes(32)
                db.execute('INSERT INTO scores VALUES(?,?,?,?,?,?,?)', (core, 2, mask, count, .1, .05, checksum))
            else:
                db.execute('INSERT INTO queries VALUES(?,?,?,?,?,?,?)', (raw, profile, core, 2, mask, count, count))
        db.commit(); db.close()
        return path

    def test_prior_keys_include_nonparent_and_conditional_profiles_without_writes(self):
        path = self.cache('queries.sqlite', [('a', 'the    a', 'ideal_normalization', 1),
                                              ('abcdefg', 'abcdefgs', 'compact', 3)])
        other = self.cache('scores.sqlite', [('abcdefg', None, None, 3)], survivor=True)
        before = [b.sha(p) for p in (path, other)]
        keys, parents, refs = b.load_prior([path, other], self.meta)
        self.assertEqual(keys, {('a', 2), ('abcdefg', 2)})
        self.assertEqual(len(parents), 1)
        self.assertEqual(len(parents[0]['cache_sources']), 2)
        self.assertEqual(parents[0]['prompt_ids'], [0, 1])
        self.assertEqual(before, [b.sha(p) for p in (path, other)])
        self.assertEqual([r['budget2_rows_read'] for r in refs], [2, 1])

    def test_conflicting_nonparent_payload_rejected(self):
        a = self.cache('a.sqlite', [('a', 'the    a', 'ideal_normalization', 1)])
        c = self.cache('c.sqlite', [('a', 'the    a', 'ideal_normalization', 2)])
        with self.assertRaisesRegex(AssertionError, 'Conflicting cached'):
            b.load_prior([a, c], self.meta)

    def test_identity_and_checksum_failure_rejected(self):
        wrong = self.cache('wrong.sqlite', [], identity=dict(self.identity, index_identity='wrong'))
        with self.assertRaisesRegex(AssertionError, 'identity differs'):
            b.load_prior([wrong], self.meta)
        corrupt = self.cache('corrupt.sqlite', [('abcdefg', None, None, 1)], survivor=True, corrupt=True)
        with self.assertRaises(AssertionError):
            b.load_prior([corrupt], self.meta)


if __name__ == '__main__':
    unittest.main()
