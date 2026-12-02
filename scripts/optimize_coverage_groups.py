"""Bounded joint maximum-coverage optimization of existing guess groups.

No spelling variants are generated. The model selects at most k existing
coverage groups; binary prompt variables identify their union. All objectives
are potential matches in the chosen offline model, not live game outcomes.
"""
from __future__ import annotations

import argparse
from array import array
import hashlib
import itertools
import json
import math
from pathlib import Path
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
import highspy
import numpy as np


def mask_of(qids):
    result = 0
    for qid in qids:
        result |= 1 << qid
    return result


def load_groups(path, questions, max_groups):
    groups = []
    ids = set()
    masks = set()
    digest = hashlib.sha256()
    with path.open('rb') as handle:
        for line in handle:
            digest.update(line)
            row = json.loads(line)
            coverage = row['coverage']
            if coverage != sorted(set(coverage)) or not coverage or coverage[0] < 0 or coverage[-1] >= questions:
                raise ValueError('Invalid question IDs in coverage group')
            group_id = row['group_id']
            if group_id in ids:
                raise ValueError('Duplicate group ID')
            ids.add(group_id)
            mask = mask_of(coverage)
            if mask in masks:
                raise ValueError('Duplicate coverage masks: input must contain grouped candidates')
            masks.add(mask)
            row['_mask'] = mask
            groups.append(row)
            if len(groups) > max_groups:
                raise ValueError(f'Input exceeds bounded model limit of {max_groups:,} groups; apply exact dominance reduction first')
    return groups, digest.hexdigest()


def load_incumbent(groups, guesses, audit_path):
    if not guesses:
        return [], {'requested_guesses': [], 'covered': 0}
    audit = json.loads(audit_path.read_text(encoding='utf-8'))
    if audit['status'] != 'passed':
        raise ValueError('Warm-start source audit did not pass')
    audit_rows = {row['guess']: row for row in audit['candidates']}
    by_mask = {row['_mask']: i for i, row in enumerate(groups)}
    indices = []
    mappings = []
    for guess in guesses:
        original = mask_of(audit_rows[guess]['coverage'])
        index = by_mask.get(original)
        relation = 'identical coverage'
        if index is None:
            # Exact dominance reduction may remove the original mask. Replacing
            # it with a retained superset preserves/improves feasibility.
            supersets = [i for i, row in enumerate(groups) if original & row['_mask'] == original]
            if not supersets:
                raise ValueError(f'Warm-start coverage for {guess!r} missing from grouped universe')
            index = min(supersets, key=lambda i: (-groups[i]['_mask'].bit_count(), len(groups[i]['guess']), groups[i]['guess']))
            relation = 'retained superset after dominance'
        if index not in indices:
            indices.append(index)
        mappings.append({'requested': guess, 'representative': groups[index]['guess'], 'group_id': groups[index]['group_id'], 'relation': relation})
    combined = 0
    for index in indices:
        combined |= groups[index]['_mask']
    return indices, {'requested_guesses': guesses, 'mapped_groups': mappings, 'covered': combined.bit_count()}


def remove_dominated(groups, questions, output):
    """Retain all inclusion-maximal masks, with a direct witness per removal.

    This is exact for the equal-cost, coverage-only objective. Groups are
    processed largest first, so a retained group can never be removed later.
    The least-populated question posting minimizes prospective supersets.
    """
    started = time.monotonic()
    output.mkdir(parents=True, exist_ok=True)
    ordered = sorted(groups, key=lambda row: (-len(row['coverage']), row['group_id']))
    retained = []
    postings = [[] for _ in range(questions)]
    checks = 0
    removed = 0
    witness_digest = hashlib.sha256()
    with (output / 'dominance-witnesses.jsonl').open('wb') as witnesses:
        for number, row in enumerate(ordered, 1):
            rare_qid = min(row['coverage'], key=lambda qid: len(postings[qid]))
            witness = None
            for index in postings[rare_qid]:
                superset = retained[index]
                if len(superset['coverage']) <= len(row['coverage']):
                    continue
                checks += 1
                if row['_mask'] & superset['_mask'] == row['_mask']:
                    witness = superset
                    break
            if witness is None:
                index = len(retained)
                retained.append(row)
                for qid in row['coverage']:
                    postings[qid].append(index)
            else:
                removed += 1
                record = {'removed_group_id': row['group_id'], 'retained_superset_group_id': witness['group_id']}
                payload = (json.dumps(record, separators=(',', ':')) + '\n').encode('utf-8')
                witness_digest.update(payload)
                witnesses.write(payload)
            if number % 20000 == 0:
                print(json.dumps({'phase': 'dominance', 'processed': number, 'retained': len(retained),
                                  'removed': removed, 'seconds': time.monotonic() - started}), flush=True)
    retained_digest = hashlib.sha256()
    with (output / 'nondominated-groups.jsonl').open('wb') as handle:
        for row in retained:
            payload = (json.dumps({key: value for key, value in row.items() if not key.startswith('_')}, ensure_ascii=False,
                                  separators=(',', ':')) + '\n').encode('utf-8')
            retained_digest.update(payload)
            handle.write(payload)
    summary = {'method': 'Exact strict-subset removal, descending cardinality and rare-question inverted postings',
               'input_groups': len(groups), 'retained_groups': len(retained), 'removed_groups': removed,
               'subset_checks': checks, 'seconds': time.monotonic() - started,
               'witnesses_sha256': witness_digest.hexdigest(), 'retained_groups_sha256': retained_digest.hexdigest(),
               'objective_preserved': 'Maximum union coverage with at most k equal-cost groups. No risk, length or normalized-coverage constraint is imposed.'}
    (output / 'dominance-summary.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8')
    return retained, summary


def solve(groups, question_count, k, time_limit, threads, output, warm_indices=None, presolve=None):
    started = time.monotonic()
    count = len(groups)
    variables = count + question_count
    if not count:
        raise ValueError('No coverage groups')
    if k < 1:
        raise ValueError('k must be positive')
    output.mkdir(parents=True, exist_ok=True)
    # CSC: budget is row0; each prompt has sum(covering x)-y >=0.
    starts = array('q', [0])
    indices = array('i')
    values = array('d')
    for row in groups:
        indices.append(0); values.append(1.0)
        for qid in row['coverage']:
            indices.append(qid + 1); values.append(1.0)
        starts.append(len(indices))
    for qid in range(question_count):
        indices.append(qid + 1); values.append(-1.0)
        starts.append(len(indices))
    lp = highspy.HighsLp()
    lp.model_name_ = 'krillion_maximum_potential_deepcut_coverage'
    lp.num_col_ = variables
    lp.num_row_ = question_count + 1
    lp.col_cost_ = np.concatenate((np.zeros(count), np.ones(question_count)))
    lp.col_lower_ = np.zeros(variables)
    lp.col_upper_ = np.ones(variables)
    lp.row_lower_ = np.zeros(question_count + 1)
    lp.row_upper_ = np.concatenate(([float(k)], np.full(question_count, highspy.kHighsInf)))
    lp.sense_ = highspy.ObjSense.kMaximize
    lp.integrality_ = [highspy.HighsVarType.kInteger] * variables
    lp.a_matrix_.format_ = highspy.MatrixFormat.kColwise
    lp.a_matrix_.start_ = np.asarray(starts, dtype=np.int64)
    lp.a_matrix_.index_ = np.asarray(indices, dtype=np.int32)
    lp.a_matrix_.value_ = np.asarray(values, dtype=np.float64)
    matrix_bytes = len(starts) * 8 + len(indices) * 4 + len(values) * 8
    solver = highspy.Highs()
    settings = {'threads': threads, 'time_limit': float(time_limit), 'mip_rel_gap': 0.0, 'mip_abs_gap': 0.0,
                'random_seed': 0, 'log_file': str(output / 'solver.log'), 'log_to_console': False,
                'mip_min_logging_interval': 10.0}
    if presolve is not None:
        if presolve not in ('on', 'off', 'choose'):
            raise ValueError('presolve must be on, off or choose')
        settings['presolve'] = presolve
    for key, value in settings.items():
        status = solver.setOptionValue(key, value)
        if status != highspy.HighsStatus.kOk:
            raise ValueError(f'Failed setting {key}: {status}')
    status = solver.passModel(lp)
    if status != highspy.HighsStatus.kOk:
        raise ValueError(f'Invalid MILP model: {status}')
    warm_indices = list(warm_indices or [])
    if len(warm_indices) > k:
        raise ValueError('Warm start exceeds selection budget')
    if warm_indices:
        start = highspy.HighsSolution()
        vector = np.zeros(variables)
        warm_coverage = set()
        for index in warm_indices:
            vector[index] = 1
            warm_coverage.update(groups[index]['coverage'])
        for qid in warm_coverage:
            vector[count + qid] = 1
        start.col_value = vector
        start.value_valid = True
        status = solver.setSolution(start)
        if status != highspy.HighsStatus.kOk:
            raise ValueError(f'Warm-start rejected: {status}')
    print(json.dumps({'phase': 'solve', 'groups': count, 'binary_variables': variables,
                      'constraints': question_count + 1, 'nonzero_coefficients': len(indices),
                      'sparse_array_bytes': matrix_bytes, 'time_limit': time_limit, 'threads': threads}), flush=True)
    model_build_seconds = time.monotonic() - started
    run_status = solver.run()
    info = solver.getInfo()
    model_status = solver.getModelStatus()
    solution = solver.getSolution()
    status_name = solver.modelStatusToString(model_status)
    selected_indices = []
    coverage = set()
    if solution.value_valid:
        for index, value in enumerate(solution.col_value[:count]):
            if abs(value - round(value)) > 1e-5:
                raise ValueError('Returned group selection is not integral')
            if value > .5:
                selected_indices.append(index)
                coverage.update(groups[index]['coverage'])
        if len(selected_indices) > k:
            raise ValueError('Returned selection exceeds budget')
        active_y = {qid for qid, value in enumerate(solution.col_value[count:]) if value > .5}
        if not active_y.issubset(coverage):
            raise ValueError('Solver marks uncovered prompt as covered')
        if abs(info.objective_function_value - len(active_y)) > 1e-5:
            raise ValueError('Solver objective does not equal independently recounted y variables')
        if abs(info.objective_function_value - len(coverage)) > 1e-5:
            # Even a suboptimal incumbent could leave a covered y at0. Its true
            # set-union value remains a valid feasible objective, recorded below.
            y_tight = False
        else:
            y_tight = True
    else:
        y_tight = False
    feasible = bool(solution.value_valid)
    bound = info.mip_dual_bound if math.isfinite(info.mip_dual_bound) else None
    integer_upper = math.floor(bound + 1e-6) if bound is not None else None
    if integer_upper is not None and feasible and integer_upper < len(coverage):
        raise ValueError('Upper bound below independently verified feasible coverage')
    solver_optimal = model_status == highspy.HighsModelStatus.kOptimal
    certified = feasible and (solver_optimal or integer_upper == len(coverage))
    result = {
        'model': 'deepcut-no-substitution-v2', 'objective': 'Maximum distinct potential Deep-cut prompt coverage with at most k strings',
        'k': k, 'question_count': question_count, 'group_count': count, 'solver': 'HiGHS', 'solver_version': solver.version(),
        'solver_run_status': str(run_status), 'solver_model_status': status_name, 'solver_settings': settings,
        'feasible_solution': feasible, 'optimality_certified_for_input_groups': certified,
        'coverage_count': len(coverage) if feasible else None, 'covered_question_ids': sorted(coverage),
        'selected_groups': [{key: value for key, value in groups[index].items() if not key.startswith('_')} for index in selected_indices],
        'solver_objective': info.objective_function_value if feasible else None,
        'all_covered_y_variables_tight': y_tight, 'solver_upper_bound': bound, 'integer_upper_bound': integer_upper,
        'remaining_integer_gap': integer_upper - len(coverage) if feasible and integer_upper is not None else None,
        'solver_relative_gap': info.mip_gap if math.isfinite(info.mip_gap) else None,
        'mip_nodes': info.mip_node_count, 'matrix_nonzeros': len(indices), 'sparse_array_bytes': matrix_bytes,
        'model_build_seconds': model_build_seconds, 'total_elapsed_seconds': time.monotonic() - started,
        'independent_union_validation': True,
        'scope_limit': 'Optimality, when certified, applies to the supplied coverage-group universe and the stated offline matching model; no live outcome claim.'
    }
    result.update({'chosen_groups': result['selected_groups'], 'selected_group_ids': [groups[i]['group_id'] for i in selected_indices],
                   'selected_guesses': [groups[i]['guess'] for i in selected_indices], 'objective_coverage': result['coverage_count'],
                   'best_upper_bound': integer_upper, 'proven_optimal': certified, 'solver_status': status_name,
                   'relative_gap': result['solver_relative_gap']})
    return result


def self_test(output):
    test_sets = [(0,1,2,3), (0,1,4), (2,3,5), (6,), (4,5), (0,6)]
    groups = [{'group_id': i, 'guess': f'g{i}', 'coverage': list(q), 'normalized': [], 'literal': [],
               'indexed_string_count': 1, '_mask': mask_of(q)} for i, q in enumerate(test_sets)]
    expected = max(len(set().union(*(set(test_sets[i]) for i in choice)))
                   for n in range(1,3) for choice in itertools.combinations(range(len(test_sets)), n))
    result = solve(groups, 7, 2, 10, 2, output, [0,3])
    assert result['optimality_certified_for_input_groups']
    assert result['coverage_count'] == expected == 6
    assert result['integer_upper_bound'] == expected
    retained, dominance = remove_dominated(groups, 7, output)
    expected_retained = max(len(set().union(*(set(row['coverage']) for row in choice)))
                            for n in range(1,3) for choice in itertools.combinations(retained, n))
    assert expected_retained == expected
    by_id = {row['group_id']: set(row['coverage']) for row in groups}
    kept_ids = {row['group_id'] for row in retained}
    with (output / 'dominance-witnesses.jsonl').open(encoding='utf-8') as handle:
        for line in handle:
            witness = json.loads(line)
            assert witness['retained_superset_group_id'] in kept_ids
            assert by_id[witness['removed_group_id']] < by_id[witness['retained_superset_group_id']]
    result['exhaustive_toy_optimum'] = expected
    result['dominance_validation'] = dominance
    (output / 'self-test.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({'self_test': 'passed', 'exact_optimum': expected}), flush=True)
