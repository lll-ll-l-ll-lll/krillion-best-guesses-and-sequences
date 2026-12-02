"""Order a selected set of up to ten strings and prepare a source audit.

Ordering maximizes the sum of cumulative prompt coverage after each attempt.
It is exhaustive within the selected set, not a joint set/order optimum.
"""
from __future__ import annotations

import argparse
import itertools
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def save(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')


def best_order(rows):
    masks = [sum(1 << q for q in row['coverage']) for row in rows]
    best = None
    checked = 0
    for permutation in itertools.permutations(range(len(rows))):
        mask = 0
        prefixes = []
        for index in permutation:
            mask |= masks[index]
            prefixes.append(mask.bit_count())
        score = sum(prefixes), tuple(prefixes)
        names = tuple(rows[index]['guess'] for index in permutation)
        checked += 1
        if best is None or score > best[0] or (score == best[0] and names < best[1]):
            best = score, names, permutation
    covered = set()
    steps = []
    for index in best[2]:
        row = rows[index]
        added = set(row['coverage']) - covered
        covered.update(added)
        steps.append({'guess': row['guess'], 'group_id': row['group_id'],
            'individual_coverage': len(row['coverage']), 'additional_coverage': len(added),
            'cumulative_coverage': len(covered), 'new_question_ids': sorted(added)})
    return {'permutations_checked': checked, 'prefix_coverage_sum': best[0][0],
        'steps': steps, 'covered_question_ids': sorted(covered), 'coverage': len(covered)}
