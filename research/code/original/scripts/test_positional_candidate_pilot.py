"""Focused proposal-model tests; exact coverage is a separate scoring stage."""
import math
import unittest

from build_positional_candidate_pilot import (
    ALPHABET, ProposalScorer, build_feature_model, build_models, propose,
)
from global_deepcut_cache import validate_guess


class FeatureTests(unittest.TestCase):
    def test_prompt_balance_and_mass_conservation(self):
        records = [('aaaaa'+c, (0,)) for c in 'bcdefghijk'] + [('bbbbbb', (1,))]
        m = build_feature_model(records, 7, 3)
        self.assertEqual(m['eligible_prompt_target_counts'], [10, 1, 0])
        self.assertEqual(m['nonempty_eligible_prompts'], 2)
        self.assertAlmostEqual(m['weight_sum'], 2)
        for mass in m['feature_mass'].values(): self.assertAlmostEqual(mass, 2)
        b_mass = sum(row.get('b', 0) for row in m['position_counts'])
        a_mass = sum(row.get('a', 0) for row in m['position_counts'])
        self.assertAlmostEqual(b_mass, 1+0.1/6)
        self.assertAlmostEqual(a_mass, 5/6)

    def test_joint_grams_come_from_one_target(self):
        m = build_feature_model([('aaaaaaa', (0,)), ('bbbbbbb', (0,))], 7, 1)
        self.assertTrue(all(set(row) <= {'aa', 'bb'} for row in m['bigram_counts']))
        self.assertTrue(all(set(row) <= {'aaa', 'bbb'} for row in m['trigram_counts']))
        self.assertTrue(any(row.get('a') and row.get('b') for row in m['position_counts']))
        self.assertEqual(sum(m['bigram_other_mass']), 0)

    def test_xz_and_unicode_targets_are_not_dropped(self):
        m = build_feature_model([('aaxzéaa', (0,))], 7, 1)
        self.assertEqual(m['eligible_target_count'], 1)
        for c in 'xzé': self.assertGreater(sum(r.get(c, 0) for r in m['position_counts']), 0)
        self.assertGreater(sum(m['bigram_other_mass']), 0)
        self.assertGreater(sum(m['trigram_other_mass']), 0)
        self.assertTrue(any('O' in token for row in m['cv_bigram_counts'] for token in row))
        for mass in m['feature_mass'].values(): self.assertAlmostEqual(mass, 1)

    def test_shift_kernel_respects_source_position(self):
        m = build_feature_model([('abcde', (0,))], 7, 1)
        self.assertAlmostEqual(m['position_counts'][0]['a'], (1/5)*3/6)
        self.assertAlmostEqual(m['position_counts'][1]['a'], (1/5)*2/6)
        self.assertAlmostEqual(m['position_counts'][2]['a'], (1/5)*1/6)
        self.assertEqual(m['position_counts'][3].get('a', 0), 0)
        self.assertEqual(m['position_counts'][0].get('d', 0), 0)

    def test_eligibility_differs_by_core_length(self):
        records = [('aaaaa', (0,)), ('bbbbbbbbbb', (1,)), ('ccccccccccc', (2,))]
        models = build_models(lambda: iter(records), prompt_count=3)
        self.assertEqual(models[7]['eligible_prompt_target_counts'], [1, 0, 0])
        self.assertEqual(models[8]['eligible_prompt_target_counts'], [0, 1, 0])

    def test_cooccurrence_changes_conditional_scores_and_cv_is_soft(self):
        m = build_feature_model([('abababa', (0,)), ('bababab', (0,))], 7, 1)
        scorer = ProposalScorer(m)
        scores = {c: score for c, score, _ in scorer.next_steps('ab')}
        self.assertGreater(scores['a'], scores['b'])
        self.assertTrue(math.isfinite(scorer.evaluate('bcdfghj')[0]))
        self.assertTrue(math.isfinite(scorer.evaluate('aaaaaaa')[0]))


class ProposalTests(unittest.TestCase):
    def test_deterministic_novel_canonical_proposals(self):
        for length in (7, 8):
            m = build_feature_model([('mariana', (0,)), ('martina', (1,)), ('caroline', (2,))], length, 3)
            prior = {('mariana', 2), ('martina', 2), ('caroline', 2)}
            a, sa = propose(m, prior, 42, 50, beam_width=3, sampling_attempts=500, pool_limit=2000)
            b, sb = propose(m, prior, 42, 50, beam_width=3, sampling_attempts=500, pool_limit=2000)
            self.assertEqual(a, b)
            self.assertEqual({k:v for k,v in sa.items() if k!='elapsed_seconds'},
                             {k:v for k,v in sb.items() if k!='elapsed_seconds'})
            self.assertEqual(len({r['core'] for r in a}), 50)
            for row in a:
                self.assertEqual(validate_guess(row['raw'], 'compact'), (row['core'], 2))
                self.assertEqual(len(row['raw']), 8)
                self.assertTrue(set(row['core']) <= set(ALPHABET))
                self.assertNotIn((row['core'], 2), prior)
                if length == 8: self.assertFalse(row['core'].endswith('s'))
            self.assertEqual(sa['conditioned_prefixes'], 96)

    def test_bounded_pool_failure_is_explicit(self):
        m = build_feature_model([('aaaaaaa', (0,))], 7, 1)
        with self.assertRaisesRegex(RuntimeError, 'only'):
            propose(m, set(), 9, 20, beam_width=1, sampling_attempts=0, pool_limit=10)


if __name__ == '__main__':
    unittest.main()
