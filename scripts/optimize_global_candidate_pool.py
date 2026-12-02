"""Optimize saved global masks, and export a restricted-master LP pricing dual.

This script never scores a string or modifies the cache. An optimum here is
only an optimum over the evaluated candidate pool, not the whole raw universe.
"""
from __future__ import annotations

import argparse
from array import array
from datetime import datetime, timezone
from fractions import Fraction
import hashlib
import json
import math
from pathlib import Path
import sqlite3
import time

from model import MODEL_VERSION, RULES, validate_guess, sha, save
from optimize_coverage_groups import highspy, np, solve
from order_optimized_sequence import best_order

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CACHE = ROOT / 'data/coverage-cache.sqlite'


def fraction_record(value):
    return {'numerator': value.numerator, 'denominator': value.denominator,
            'approximate': float(value)}


def mask_ids(mask):
    while mask:
        low = mask & -mask
        yield low.bit_length() - 1
        mask ^= low


def read_snapshot(path, profile):
    """Read an internally consistent SQLite snapshot without writing it.

    The ideal input model includes compact inputs. The source row's profile is
    retained in provenance; rows are never relabeled or inserted in the cache.
    """
    path = Path(path).resolve()
    before_hash = sha(path)
    db = sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)
    db.row_factory = sqlite3.Row
    try:
        db.execute('PRAGMA query_only=ON')
        db.execute('BEGIN')
        metadata = {r['key']: json.loads(r['value']) for r in db.execute('SELECT * FROM metadata')}
        if metadata.get('model_version') != MODEL_VERSION or metadata.get('rules') != RULES:
            raise ValueError('The cache does not use the expected full-rule model.')
        prompt_count = metadata['prompt_count']
        records = []
        digest = hashlib.sha256()
        digest.update(json.dumps(metadata, sort_keys=True, separators=(',', ':')).encode())
        for row in db.execute('SELECT * FROM queries ORDER BY raw,profile'):
            if profile == 'compact' and row['profile'] != 'compact':
                continue
            core, budget = validate_guess(row['raw'], profile)
            if core != row['core'] or budget != row['budget']:
                raise ValueError('Cached normalized core or budget disagrees with the model.')
            mask = bytes(row['mask'])
            bits = int.from_bytes(mask, 'little')
            if len(mask) != (prompt_count + 7) // 8 or bits.bit_length() > prompt_count:
                raise ValueError('Invalid cached prompt mask.')
            if bits.bit_count() != row['coverage_count']:
                raise ValueError('Cached coverage count disagrees with its mask.')
            record = {'raw': row['raw'], 'source_profile': row['profile'],
                'core': core, 'budget': budget, 'mask_hex': mask.hex(),
                'coverage_count': row['coverage_count'],
                'matched_target_count': row['matched_target_count']}
            digest.update(json.dumps(record, ensure_ascii=True, sort_keys=True,
                                     separators=(',', ':')).encode() + b'\n')
            records.append(record)
        db.rollback()
    finally:
        db.close()
    after_hash = sha(path)
    provenance = {'cache_path': str(path), 'cache_metadata': metadata,
        'profile': profile, 'snapshot_row_count': len(records),
        'logical_snapshot_sha256': digest.hexdigest(),
        'cache_file_sha256_before_read': before_hash,
        'cache_file_sha256_after_read': after_hash,
        'cache_file_unchanged_during_read': before_hash == after_hash,
        'profile_membership': 'compact cache rows only' if profile == 'compact' else
            'all cached inputs, including compact inputs valid in ideal_normalization',
        'snapshot_consistency': 'All metadata and query rows read in one read-only SQLite transaction.'}
    return records, provenance


def group_candidates(records):
    by_mask = {}
    zero = 0
    for row in records:
        mask = int.from_bytes(bytes.fromhex(row['mask_hex']), 'little')
        if not mask:
            zero += 1
            continue
        old = by_mask.get(mask)
        key = (len(row['raw']), row['raw'], row['source_profile'])
        if old is None:
            by_mask[mask] = {'row': row, 'representative_key': key, 'count': 1}
        else:
            old['count'] += 1
            if key < old['representative_key']:
                old['row'], old['representative_key'] = row, key
    groups = []
    ordered = sorted(by_mask.items(), key=lambda item: (
        -item[0].bit_count(), item[1]['representative_key'], item[0]))
    for index, (mask, value) in enumerate(ordered):
        row = value['row']
        groups.append({'group_id': index, 'guess': row['raw'],
            'source_profile': row['source_profile'], 'core': row['core'],
            'budget': row['budget'], 'coverage': list(mask_ids(mask)),
            'indexed_string_count': value['count'], '_mask': mask})
    return groups, zero


def reduce_groups(groups, prompt_count):
    """Exact inclusion dominance for equal-cost union coverage only."""
    kept, witnesses = [], []
    postings = [[] for _ in range(prompt_count)]
    for group in sorted(groups, key=lambda r: (-len(r['coverage']), r['group_id'])):
        rare = min(group['coverage'], key=lambda q: len(postings[q]))
        witness = next((kept[i] for i in postings[rare]
                        if group['_mask'] & kept[i]['_mask'] == group['_mask']), None)
        if witness is not None:
            assert group['_mask'] != witness['_mask']
            witnesses.append({'removed_group_id': group['group_id'],
                              'retained_superset_group_id': witness['group_id']})
        else:
            index = len(kept)
            kept.append(group)
            for qid in group['coverage']:
                postings[qid].append(index)
    return kept, witnesses


def greedy_indices(groups, k):
    selected, covered = [], 0
    for _ in range(k):
        index = max(range(len(groups)), key=lambda i: (
            (groups[i]['_mask'] & ~covered).bit_count(), -i))
        if not groups[index]['_mask'] & ~covered:
            break
        selected.append(index)
        covered |= groups[index]['_mask']
    return selected


def union_of_indices(groups, indices):
    mask = 0
    for index in indices:
        mask |= groups[index]['_mask']
    return mask


def map_prior_selection(groups, selected, k):
    """Map every prior mask to a retained superset, then fill spare slots."""
    if len(selected) > k:
        raise ValueError('The prior sequence exceeds this selection budget')
    indices, mappings, old_union = [], [], 0
    for old in selected:
        coverage = old['coverage']
        if coverage != sorted(set(coverage)):
            raise ValueError('Malformed prior candidate coverage')
        old_mask = sum(1 << q for q in coverage)
        if not old_mask:
            continue
        old_union |= old_mask
        candidates = [i for i, row in enumerate(groups)
                      if old_mask & row['_mask'] == old_mask]
        if not candidates:
            raise ValueError(f'No current retained mask preserves prior input {old["guess"]!r}')
        index = max(candidates, key=lambda i: (
            groups[i]['_mask'].bit_count(), groups[i]['guess'] == old['guess'], -i))
        if index not in indices:
            indices.append(index)
        mappings.append({'prior_guess': old['guess'], 'prior_coverage_count': old_mask.bit_count(),
            'retained_group_id': groups[index]['group_id'], 'retained_guess': groups[index]['guess'],
            'retained_coverage_count': groups[index]['_mask'].bit_count(),
            'relation': 'identical_mask' if old_mask == groups[index]['_mask'] else 'strict_superset'})
    covered = union_of_indices(groups, indices)
    assert old_union & covered == old_union
    while len(indices) < k:
        best = max(range(len(groups)), key=lambda i: ((groups[i]['_mask'] & ~covered).bit_count(), -i))
        if not groups[best]['_mask'] & ~covered:
            break
        indices.append(best)
        covered |= groups[best]['_mask']
    return indices, {'prior_actual_union_coverage': old_union.bit_count(),
        'mapped_and_augmented_coverage': covered.bit_count(), 'mappings': mappings}


def choose_warm_start(groups, k, prior_path=None, provenance=None, profile='compact'):
    greedy = greedy_indices(groups, k)
    greedy_coverage = union_of_indices(groups, greedy).bit_count()
    receipt = {'source': 'greedy', 'greedy_coverage': greedy_coverage,
               'chosen_coverage': greedy_coverage, 'selected_group_ids': [groups[i]['group_id'] for i in greedy]}
    if prior_path is None:
        return greedy, receipt
    prior_path = Path(prior_path).resolve()
    prior = json.loads(prior_path.read_text(encoding='utf-8'))
    solver_path = prior_path if 'selected_groups' in prior else prior_path.parent / 'solver/result.json'
    prior_solver = json.loads(solver_path.read_text(encoding='utf-8'))
    prior_snapshot_path = solver_path.parent.parent / 'snapshot.json'
    if provenance is None:
        raise ValueError('Prior incumbent requires current cache provenance')
    if prior_snapshot_path.exists():
        prior_snapshot = json.loads(prior_snapshot_path.read_text(encoding='utf-8'))
        if prior_snapshot['provenance']['cache_metadata'] != provenance['cache_metadata']:
            raise ValueError('Prior incumbent source/index/model identity does not match this pool')
        identity_receipt = {'identity_method': 'original_snapshot_cache_metadata',
                            'snapshot_sha256': sha(prior_snapshot_path)}
    else:
        # The lean publication omits the duplicate full snapshot. Its top-level
        # result still carries the logical digest computed from cache metadata
        # and every eligible candidate. Accept it only for that exact pool.
        logical_digest = provenance.get('logical_snapshot_sha256')
        if (not logical_digest or prior.get('snapshot_sha256') != logical_digest
                or prior.get('input_cache_rows') != provenance.get('snapshot_row_count')):
            raise ValueError('Without snapshot.json, the prior result must match this exact logical cache snapshot')
        identity_receipt = {'identity_method': 'exact_current_pool_logical_snapshot',
                            'logical_snapshot_sha256': logical_digest,
                            'snapshot_row_count': provenance['snapshot_row_count']}
    if prior_solver['model'] != MODEL_VERSION:
        raise ValueError('Prior incumbent uses a different matching model')
    if prior_solver['profile'] != profile and not (profile == 'ideal_normalization' and prior_solver['profile'] == 'compact'):
        raise ValueError('Prior incumbent profile is not eligible in this pool')
    mapped, prior_receipt = map_prior_selection(groups, prior_solver['selected_groups'], k)
    if prior_receipt['prior_actual_union_coverage'] != prior_solver['coverage_count']:
        raise ValueError('Prior reported coverage does not equal its selected-mask union')
    receipt['prior'] = {'path': str(solver_path), 'sha256': sha(solver_path),
        **identity_receipt, **prior_receipt}
    if prior_receipt['mapped_and_augmented_coverage'] >= greedy_coverage:
        receipt.update({'source': 'verified_prior_mapped_to_current_supersets',
            'chosen_coverage': prior_receipt['mapped_and_augmented_coverage'],
            'selected_group_ids': [groups[i]['group_id'] for i in mapped]})
        return mapped, receipt
    return greedy, receipt


def retain_best_feasible(solved, groups, warm):
    """A timed-out solver must never make a known feasible result regress."""
    warm_mask = union_of_indices(groups, warm)
    warm_coverage = warm_mask.bit_count()
    if solved['feasible_solution'] and solved['coverage_count'] >= warm_coverage:
        solved['selected_solution_source'] = 'solver'
        return solved
    upper = solved['integer_upper_bound']
    if upper is not None and upper < warm_coverage:
        raise ValueError('Solver bound contradicts the independently verified warm start')
    selected = [{key: value for key, value in groups[i].items() if not key.startswith('_')} for i in warm]
    qids = list(mask_ids(warm_mask))
    solved.update({'solver_returned_feasible': solved['feasible_solution'],
        'solver_returned_coverage_count': solved['coverage_count'],
        'selected_solution_source': 'verified_warm_start_preserved_after_weaker_solver_result',
        'feasible_solution': True, 'coverage_count': warm_coverage,
        'objective_coverage': warm_coverage, 'covered_question_ids': qids,
        'selected_groups': selected, 'chosen_groups': selected,
        'selected_group_ids': [r['group_id'] for r in selected],
        'selected_guesses': [r['guess'] for r in selected],
        'proven_optimal': upper == warm_coverage,
        'optimality_certified_for_input_groups': upper == warm_coverage,
        'remaining_integer_gap': None if upper is None else upper - warm_coverage,
        'saved_solution_relative_gap': None if upper is None else (upper - warm_coverage) / max(1, warm_coverage),
        'solution_note': 'Solver objective/status fields describe its own returned solution. Saved selected groups use the stronger independently verified supplied feasible incumbent.'})
    return solved


def solve_lp(groups, prompt_count, k, output=None):
    """Export nonnegative weights and a pool-feasible exact rational dual.

    Primal: max sum(y), Ax-y>=0, sum(x)<=k, x>=0, 0<=y<=1.
    Its dual: min k*alpha+sum(z), alpha>=sum(A_col*w),
    w+z>=1, and alpha,w,z>=0. No x<=1 rows are needed: clipping
    an x>1 to 1 preserves a feasible coverage optimum because y<=1.
    """
    start = time.perf_counter()
    n = len(groups)
    starts, indices, values = array('q', [0]), array('i'), array('d')
    for row in groups:
        indices.append(0)
        values.append(1.0)
        for qid in row['coverage']:
            indices.append(qid + 1)
            values.append(1.0)
        starts.append(len(indices))
    for qid in range(prompt_count):
        indices.append(qid + 1)
        values.append(-1.0)
        starts.append(len(indices))
    lp = highspy.HighsLp()
    lp.model_name_ = 'krillion_restricted_global_coverage_lp'
    lp.num_col_, lp.num_row_ = n + prompt_count, prompt_count + 1
    lp.col_cost_ = np.concatenate((np.zeros(n), np.ones(prompt_count)))
    lp.col_lower_ = np.zeros(n + prompt_count)
    lp.col_upper_ = np.concatenate((np.full(n, highspy.kHighsInf), np.ones(prompt_count)))
    lp.row_lower_ = np.concatenate(([-highspy.kHighsInf], np.zeros(prompt_count)))
    lp.row_upper_ = np.concatenate(([float(k)], np.full(prompt_count, highspy.kHighsInf)))
    lp.sense_ = highspy.ObjSense.kMaximize
    lp.a_matrix_.format_ = highspy.MatrixFormat.kColwise
    lp.a_matrix_.start_ = np.asarray(starts, dtype=np.int64)
    lp.a_matrix_.index_ = np.asarray(indices, dtype=np.int32)
    lp.a_matrix_.value_ = np.asarray(values, dtype=np.float64)
    solver = highspy.Highs()
    solver.setOptionValue('output_flag', False)
    solver.setOptionValue('threads', 1)
    solver.setOptionValue('random_seed', 0)
    if solver.passModel(lp) != highspy.HighsStatus.kOk:
        raise RuntimeError('Invalid restricted coverage LP.')
    solver.run()
    if solver.getModelStatus() != highspy.HighsModelStatus.kOptimal:
        raise RuntimeError('Restricted coverage LP was not solved to optimality.')
    solution = solver.getSolution()
    dual = list(solution.row_dual)
    if dual[0] < -1e-7 or min(-v for v in dual[1:]) < -1e-7:
        raise ValueError('Unexpected LP dual signs.')
    # A weight above1 leaves its coverage-cap deficit at0 while making the
    # global pricing oracle harder. Clipping to1 preserves dual feasibility
    # with the old alpha and cannot worsen the bound, including unseen columns.
    weights = [Fraction.from_float(min(1.0, max(0.0, -v))) for v in dual[1:]]
    raw_alpha = Fraction.from_float(max(0.0, dual[0]))
    column_weights = [sum((weights[q] for q in g['coverage']), Fraction()) for g in groups]
    alpha = max([raw_alpha] + column_weights)
    z = [max(Fraction(), 1 - w) for w in weights]
    bound = k * alpha + sum(z, Fraction())
    assert all(alpha >= score for score in column_weights)
    assert all(w >= 0 and zi >= 0 and w + zi >= 1 for w, zi in zip(weights, z))
    objective = solver.getObjectiveValue()
    if abs(float(bound) - objective) > 1e-6 * max(1.0, abs(objective)):
        raise ValueError('LP primal and repaired dual objectives disagree.')
    integer_scale = 1_000_000
    integer_weights = [math.ceil(w * integer_scale) for w in weights]
    integer_price = max(sum(integer_weights[q] for q in g['coverage']) for g in groups)
    integer_z_sum = sum(max(0, integer_scale - w) for w in integer_weights)
    integer_bound = Fraction(k * integer_price + integer_z_sum, integer_scale)
    assert all(0 <= w < 2**64 for w in integer_weights)
    assert sum(integer_weights) < 2**64
    result = {'status': 'optimal_restricted_lp', 'solver': 'HiGHS',
        'solver_version': solver.version(), 'k': k, 'prompt_count': prompt_count,
        'group_count': n, 'lp_objective': objective,
        'prompt_weights': [float(w) for w in weights],
        'prompt_weights_exact': [fraction_record(w) for w in weights],
        'cardinality_price': float(alpha), 'cardinality_price_exact': fraction_record(alpha),
        'raw_solver_cardinality_price': float(raw_alpha),
        'pool_maximum_candidate_weight': float(max(column_weights)),
        'coverage_cap_dual_z': [float(v) for v in z],
        'pool_dual_upper_bound_exact': fraction_record(bound),
        'pool_integer_upper_bound': bound.numerator // bound.denominator,
        'integer_oracle_scale': integer_scale,
        'integer_oracle_weights': integer_weights,
        'integer_pool_cardinality_price': integer_price,
        'integer_oracle_z_sum': integer_z_sum,
        'integer_repaired_pool_bound_exact': fraction_record(integer_bound),
        'integer_oracle_rounding': 'Ceil each exact rational dual prompt weight times scale, then recompute pool price and coverage-cap duals with exact integers.',
        'global_bound_from_oracle': '(k*U + integer_oracle_z_sum)/integer_oracle_scale, where U is a certified upper bound on maximum weighted coverage of every eligible string, not just a pool maximum.',
        'dual_repair': 'Clip prompt weights to[0,1], then increase cardinality price to the exact maximum pool-column weight if necessary. Clipping above1 leaves coverage-cap deficits unchanged and cannot worsen global pricing bounds.',
        'pricing_gain': 'sum(prompt_weights[q] for covered q) - cardinality_price',
        'global_bound_certified': False,
        'scope': 'Exact rational feasible dual for supplied pool only. It becomes a whole-universe upper bound only after a complete weighted search proves every eligible candidate weight <= cardinality_price.',
        'seconds': time.perf_counter() - start}
    if output is not None:
        save(output, result)
        Path(output).with_suffix('.weights.txt').write_text(
            ''.join(f'{w}\n' for w in integer_weights), encoding='ascii')
    return result


def run(cache, output, profile='compact', k=6, time_limit=180, incumbent_path=None, presolve=None):
    started = time.perf_counter()
    output = Path(output)
    if (output / 'result.json').exists():
        raise FileExistsError('Choose a new round directory; completed pool results are immutable.')
    output.mkdir(parents=True, exist_ok=True)
    records, provenance = read_snapshot(cache, profile)
    groups, zero = group_candidates(records)
    if not groups:
        raise ValueError('The selected profile has no positive-coverage candidates.')
    prompt_count = provenance['cache_metadata']['prompt_count']
    kept, witnesses = reduce_groups(groups, prompt_count)
    save(output / 'snapshot.json', {'provenance': provenance, 'candidates': records})
    save(output / 'groups.json', [{key: value for key, value in g.items() if key != '_mask'}
                                 for g in groups])
    save(output / 'dominance.json', {'input_groups': len(groups), 'retained_groups': len(kept),
        'removed_groups': len(witnesses), 'witnesses': witnesses,
        'scope': 'Preserves equal-cost maximum union coverage. Does not preserve literal-collision, typing-cost or tie preference constraints.'})
    # Use one solver thread throughout this process to avoid the global HiGHS
    # scheduler retaining a conflicting thread count between LP and MILP calls.
    lp = solve_lp(kept, prompt_count, k, output / 'pricing.json')
    warm, warm_receipt = choose_warm_start(kept, k, incumbent_path, provenance, profile)
    save(output / 'warm-start.json', warm_receipt)
    solved = solve(kept, prompt_count, k, time_limit, 1, output / 'solver', warm, presolve=presolve)
    solved = retain_best_feasible(solved, kept, warm)
    if not solved['feasible_solution']:
        raise RuntimeError('The MILP returned no feasible sequence; the partial LP and snapshot remain saved.')
    solved['model'] = MODEL_VERSION
    solved['profile'] = profile
    solved['global_optimum_certified'] = False
    solved['scope_limit'] = 'Exact or bounded result for this saved candidate pool only; no proof that omitted strings cannot improve coverage.'
    save(output / 'solver/result.json', solved)
    order = best_order(solved['selected_groups'])
    order['scope'] = 'Best prefix-sum order of the selected set; not a joint set/order optimum across all eligible strings.'
    save(output / 'sequence-order.json', order)
    result = {'status': 'complete_candidate_pool_optimization',
        'created_utc': datetime.now(timezone.utc).isoformat(), 'model': MODEL_VERSION,
        'profile': profile, 'prompt_count': prompt_count, 'k': k,
        'input_cache_rows': len(records), 'zero_coverage_rows': zero,
        'distinct_global_masks': len(groups), 'nondominated_global_masks': len(kept),
        'snapshot_sha256': provenance['logical_snapshot_sha256'],
        'implementation_sha256': {name: sha(ROOT / 'scripts' / name) for name in (
            'optimize_global_candidate_pool.py', 'optimize_coverage_groups.py',
            'order_optimized_sequence.py', 'model.py')},
        'best_single': {key: value for key, value in groups[0].items() if key != '_mask'},
        'top_strings': [{key: value for key, value in g.items() if key != '_mask'} for g in groups[:25]],
        'sequence': order, 'coverage_count': solved['coverage_count'],
        'pool_sequence_optimum_certified': solved['proven_optimal'],
        'pool_milp_upper_bound': solved['integer_upper_bound'],
        'pool_lp_upper_bound': lp['pool_integer_upper_bound'],
        'whole_universe_optimum_certified': False,
        'warm_start': warm_receipt,
        'scope': 'All masks cover the whole indexed dataset. Candidate discovery is incomplete; optimality is restricted to the evaluated input pool.',
        'elapsed_seconds': time.perf_counter() - started}
    save(output / 'result.json', result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cache', type=Path, default=DEFAULT_CACHE)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--profile', choices=['compact', 'ideal_normalization'], default='compact')
    parser.add_argument('--k', type=int, default=6)
    parser.add_argument('--time-limit', type=float, default=180)
    parser.add_argument('--incumbent', type=Path,
                        help='Prior pool result.json or solver/result.json whose feasible sequence must be preserved')
    parser.add_argument('--presolve', choices=['on', 'off', 'choose'], default=None,
                        help='Optional HiGHS presolve override; omission retains the solver default')
    args = parser.parse_args()
    if not 1 <= args.k <= 8:
        parser.error('k must be 1..8; ordering enumerates all k! permutations.')
    result = run(args.cache, args.output, args.profile, args.k, args.time_limit, args.incumbent, args.presolve)
    print(json.dumps({'output': str(args.output), 'profile': args.profile,
        'best_single': [result['best_single']['guess'], len(result['best_single']['coverage'])],
        'sequence_coverage': result['coverage_count'],
        'pool_optimal': result['pool_sequence_optimum_certified'],
        'global_optimal': False}), flush=True)


if __name__ == '__main__':
    main()
