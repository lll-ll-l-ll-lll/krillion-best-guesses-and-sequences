"""Focused checks for complete bank selection and input-integrity failures."""
import itertools
import struct
import unittest

from build_anchor_search_inputs import Target, parse_targets, select_banks


def encoded(rows, prompts=5):
    t = bytearray(b'KRDCI001' + struct.pack('<I', len(rows)))
    m = bytearray(b'KRDCP001' + struct.pack('<II', len(rows), prompts))
    for text, qids in rows:
        value = text.encode()
        t.extend(struct.pack('<H', len(value)) + value)
        m.extend(struct.pack('<H', len(qids)) + struct.pack('<' + str(len(qids)) + 'H', *qids))
    meta = {'target_count': len(rows), 'prompt_count': prompts,
            'target_prompt_memberships': sum(len(qids) for _, qids in rows)}
    return bytes(t), bytes(m), meta


class AnchorInputTests(unittest.TestCase):
    def test_ties_union_dedup_and_omitted_global_alphabet(self):
        rows = [Target(0, 'aaaaa', (0, 1)), Target(1, 'bbbbb', (2,)),
                Target(2, 'ccccccc', (3,)), Target(3, 'ωωωωωωω', (4,))]
        relevant, anchors, counts, ranking, selected, alphabet = select_banks(rows, 7, 5, 2)
        self.assertEqual(counts, [1] * 5)
        self.assertEqual(ranking, list(range(5)))
        self.assertEqual(selected, {0, 1, 2})
        self.assertEqual([t.source_id for t in anchors], [0, 1])
        self.assertIn('ω', alphabet)
        self.assertEqual(len(relevant), 4)
        # Every strict improvement must intersect the selected banks.
        for coverage in itertools.combinations(range(5), 3):
            self.assertTrue(selected.intersection(coverage))

    def test_inclusive_length_boundaries(self):
        rows = [Target(i, text, (0,)) for i, text in enumerate(('a' * 5, 'a' * 6, 'a' * 9, 'a' * 10))]
        self.assertEqual([t.source_id for t in select_banks(rows, 7, 1, 0)[1]], [0, 1, 2])
        self.assertEqual([t.source_id for t in select_banks(rows, 8, 1, 0)[1]], [1, 2, 3])

    def test_parser_keeps_original_ids_after_length_filter(self):
        data = encoded([('a', (0,)), ('aaaaa', (0, 1)), ('bbbbbbbbbb', (4,))])
        rows = parse_targets(*data)
        self.assertEqual([(t.source_id, t.text, t.qids) for t in rows],
                         [(1, 'aaaaa', (0, 1)), (2, 'bbbbbbbbbb', (4,))])

    def test_parser_rejects_invalid_memberships(self):
        for ids in ((), (0, 0), (2, 1), (5,)):
            with self.subTest(ids=ids), self.assertRaises(ValueError):
                parse_targets(*encoded([('aaaaa', ids)]))

    def test_parser_rejects_duplicate_targets_and_trailing_bytes(self):
        with self.assertRaises(ValueError):
            parse_targets(*encoded([('aaaaa', (0,)), ('aaaaa', (1,))]))
        target, members, meta = encoded([('aaaaa', (0,))])
        for t, m in ((target + b'x', members), (target, members + b'x')):
            with self.assertRaises(ValueError):
                parse_targets(t, m, meta)

    def test_parser_rejects_wrong_counts_and_noncompact_targets(self):
        target, members, meta = encoded([('aaaaa', (0,))])
        for change in ({'target_count': 2}, {'prompt_count': 6}, {'target_prompt_memberships': 2}):
            with self.assertRaises(ValueError):
                parse_targets(target, members, {**meta, **change})
        for text in ('AAAAA', 'aa aa'):
            with self.assertRaises(ValueError):
                parse_targets(*encoded([(text, (0,))]))

    def test_invalid_baseline_or_length_fails(self):
        for length, baseline in ((6, 2), (7, -1), (7, 5)):
            with self.assertRaises(ValueError):
                select_banks([], length, 5, baseline)


if __name__ == '__main__':
    unittest.main()
