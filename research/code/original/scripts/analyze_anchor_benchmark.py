"""Analyze saved anchor-benchmark receipts; never generate or score guesses."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import hashlib
import json
from math import ceil, comb
from pathlib import Path
import statistics
import time

from global_deepcut_cache import ROOT, read, save, sha, utc, validate_guess


def binding(path):
    return {'path': str(Path(path).resolve()), 'sha256': sha(path)}


def checked(reference):
    path = Path(reference['path'])
    if sha(path) != reference['sha256']:
        raise ValueError('Bound input changed: ' + str(path))
    return path


def times(values):
    values = sorted(values)
    if not values:
        return {'count': 0, 'sum_seconds': 0}
    return {'count': len(values), 'sum_seconds': sum(values), 'minimum_seconds': values[0],
            'median_seconds': statistics.median(values), 'mean_seconds': statistics.mean(values),
            'p95_nearest_rank_seconds': values[ceil(.95 * len(values)) - 1], 'maximum_seconds': values[-1]}


def aggregate_generation(rows):
    fields = ('visited_edit_paths', 'length_pruned_edit_paths', 'eligible_emissions',
              'distinct_candidates', 'duplicate_emissions', 'invalid_terminal_s_emissions')
    return {'cases': len(rows), 'complete_cases': sum(r['complete'] for r in rows),
        'capped_cases': sum(not r['complete'] for r in rows),
        'stop_reasons': dict(sorted(Counter(r['stop_reason'] or 'complete' for r in rows).items())),
        **{f + '_sum': sum(r[f] for r in rows) for f in fields},
        'native_generation_seconds_sum': sum(r['generation_seconds'] for r in rows),
        'native_loading_seconds_sum': sum(r['loading_seconds'] for r in rows),
        'native_elapsed_seconds_sum': sum(r['elapsed_seconds'] for r in rows),
        'process_wall_seconds_sum': sum(r['wall_seconds'] for r in rows),
        'maximum_native_peak_working_set_bytes': max(r['native_peak_working_set_bytes'] for r in rows),
        'scope': 'Distinct candidate counts are summed per anchor; the same candidate may occur in multiple anchors. Complete/capped refers only to each selected neighborhood. Process memory maxima are separate lifetime peaks, not simultaneous combined memory.'}


def workload_floor(inputs):
    domains = []
    for d in inputs['domains']:
        manifest_path = checked(d['manifest']); m = read(manifest_path); folder = manifest_path.parent
        for name, item in m['files'].items():
            if sha(folder / name) != item['sha256']:
                raise ValueError('Anchor input changed')
        length, a = m['core_length'], m['alphabet_size']
        texts = [line.split('\t', 1)[1] for line in (folder / 'anchors.tsv').read_text(encoding='utf-8').splitlines()]
        same = [s for s in texts if len(s) == length]
        ending = sum(s.endswith('s') for s in same)
        if length == 7:
            ordinary = final_s = comb(7, 2) * (a - 1) ** 2
        elif length == 8:
            ordinary = comb(7, 2) * (a - 1) ** 2 + 7 * (a - 1) * (a - 2)
            final_s = 7 * (a - 1) ** 2
        else:
            raise ValueError('Unexpected core length')
        # Independent summation over position pairs, not candidate strings.
        for ends_s, expected in ((False, ordinary), (True, final_s)):
            actual = 0
            for i in range(length):
                for j in range(i + 1, length):
                    if length == 8 and ends_s and j != 7:
                        continue
                    actual += (a - 1) * (a - 2) if length == 8 and not ends_s and j == 7 else (a - 1) ** 2
            if actual != expected:
                raise ValueError('Position-pair count disagrees with formula')
        domains.append({'core_length': length, 'alphabet_size': a, 'same_length_anchors': len(same),
            'same_length_anchors_ending_s': ending, 'same_length_anchors_not_ending_s': len(same) - ending,
            'per_anchor_ending_s': final_s, 'per_anchor_not_ending_s': ordinary,
            'per_anchor_candidate_visits': ending * final_s + (len(same) - ending) * ordinary,
            'formula': 'C(7,2)*(A-1)^2' if length == 7 else
                       'ending_s:7*(A-1)^2; otherwise:C(7,2)*(A-1)^2+7*(A-1)*(A-2)'})
    return {'domains': domains, 'summed_per_anchor_candidate_visits': sum(d['per_anchor_candidate_visits'] for d in domains),
        'counted_family': 'Same-length anchor targets only; resulting cores differ in exactly two positions. Every result is within unrestricted Damerau distance2, sometimes distance1. L7 uses core+s; L8 excludes resulting terminal-s cores.',
        'scope': 'Exact operation-family workload floor for independently enumerating every anchor neighborhood before cross-anchor deduplication or certified pruning. Distinct within each anchor family; overlap between anchors is allowed. Not a lower bound on globally unique candidates or runtime. Excludes other-length anchors and other edit families.'}


def load_bounds(folder, inputs, result):
    audit_path = ROOT / 'outputs/global-search-max8/validation/single-threshold-bounds-audit-001.json'
    audit = read(audit_path); manifest_path = folder / 'manifest.json'; manifest = read(manifest_path)
    if audit['status'] != 'passed' or audit['manifest_sha256'] != sha(manifest_path):
        raise ValueError('Character-bound independent audit mismatch')
    if Path(audit['manifest_path']).resolve() != manifest_path.resolve():
        raise ValueError('Character-bound manifest path mismatch')
    for key in ('source_sha256', 'index_identity'):
        if not audit[key] == manifest[key] == inputs[key] == result[key]:
            raise ValueError('Character-bound source/index scope differs')
    if audit['index_file_hashes'] != manifest['index_file_hashes'] or manifest['index_file_hashes'] != inputs['index_file_hashes']:
        raise ValueError('Character-bound index file bindings differ')
    weights_path = Path(manifest['weights_path'])
    if not sha(weights_path) == audit['weights_sha256'] == manifest['weights_sha256']:
        raise ValueError('Character-bound weights changed')
    weights = [int(s) for s in weights_path.read_text().split()]
    if len(weights) != 993 or not set(weights) <= {0, 1} or weights.count(0) != 75:
        raise ValueError('Unexpected binary residual weight system')
    if manifest['ignored_prompt_count'] != 75 or manifest['fixed_threshold'] != 79:
        raise ValueError('Character-bound threshold differs')
    tables, references = {}, []
    for domain in inputs['domains']:
        lm = read(checked(domain['manifest'])); length = lm['core_length']
        spec = next(t for t in manifest['main_tables'] if t['core_length'] == length)
        audited = next(t for t in audit['tables'] if t['core_length'] == length)
        path = Path(spec['path'])
        if not sha(path) == spec['sha256'] == audited['table_sha256']:
            raise ValueError('Character-bound table bytes changed')
        if spec['full_alphabet_hex'] != lm['alphabet_hex'] or spec['relevant_target_lengths'] != lm['eligible_target_lengths']:
            raise ValueError('Character-bound alphabet/length scope differs')
        table = {}
        for line in path.read_text().splitlines():
            p, code, upper = map(int, line.split('\t'))
            key = (p, chr(code))
            if key in table or upper < 0:
                raise ValueError('Duplicate or negative character bound')
            table[key] = upper
        alphabet = bytes.fromhex(lm['alphabet_hex']).decode()
        if set(table) != {(p, c) for p in range(length) for c in alphabet}:
            raise ValueError('Character-bound table does not cover full position/alphabet domain')
        if len(table) != audited['rows_checked']:
            raise ValueError('Audited character-table row count differs')
        tables[length] = table
        references.append(binding(path))
    return tables, weights, {'manifest': binding(manifest_path), 'independent_audit': binding(audit_path),
                             'weights': binding(weights_path), 'tables': references}


def analyze(directory, bound_folder, output):
    started = time.perf_counter(); directory = Path(directory).resolve(); output = Path(output).resolve()
    if output.exists():
        raise FileExistsError('Analysis receipts are immutable; choose a new output path')
    result_path = directory / 'result.json'; result = read(result_path)
    plan_path = checked(result['plan']); plan = read(plan_path)
    input_path = checked(plan['inputs_manifest']); inputs = read(input_path)
    sample_path = checked(result['scoring_inputs']); sample_inputs = read(sample_path)
    for key in ('source_sha256', 'index_identity', 'model_version', 'prompt_count'):
        if not result[key] == plan[key] == inputs[key]:
            raise ValueError('Benchmark/source identity mismatch')
    for key in ('generator', 'scorer', 'implementation'):
        checked(plan[key])
    cases = {c['case_id']: c for c in plan['cases']}
    rows, receipt_refs = [], []
    for item in result['generation']:
        p = checked(item['receipt']); r = read(p); n = r['native']; case = r['case']
        if case != cases[item['case_id']] or r['generator_sha256'] != plan['generator']['sha256']:
            raise ValueError('Generation receipt identity differs')
        if n['eligible_emissions'] != n['distinct_candidates'] + n['duplicate_emissions']:
            raise ValueError('Within-anchor deduplication counts do not reconcile')
        if sum(n['edit_paths_by_depth']) != n['visited_edit_paths']:
            raise ValueError('Edit-path depth counts differ')
        rows.append({'case_id': case['case_id'], 'core_length': n['core_length'], 'target_length': n['target_length'],
            'target_id': case['target_id'], 'target': case['target'],
            **{k: n[k] for k in ('complete', 'stop_reason', 'visited_edit_paths', 'length_pruned_edit_paths',
                'eligible_emissions', 'distinct_candidates', 'duplicate_emissions', 'invalid_terminal_s_emissions',
                'generation_seconds', 'loading_seconds', 'elapsed_seconds')},
            'wall_seconds': r['wall_seconds'], 'saved_samples': len(n['samples']),
            'native_peak_working_set_bytes': n['peak_working_set_bytes']})
        receipt_refs.append(binding(p))
    if {r['case_id'] for r in rows} != set(cases) or len(rows) != len(cases):
        raise ValueError('Missing/duplicated generation cases')
    strata = defaultdict(list)
    for r in rows:
        strata[r['core_length'], r['target_length']].append(r)
    generation = {'aggregate': aggregate_generation(rows),
        'strata': [{'core_length': l, 'target_length': t, **aggregate_generation(rs)} for (l, t), rs in sorted(strata.items())],
        'cases': rows, 'sample_occurrences': sum(r['saved_samples'] for r in rows)}
    if abs(generation['aggregate']['process_wall_seconds_sum'] - result['generation_wall_seconds_sum']) > 1e-9:
        raise ValueError('Generation wall time does not reconcile')
    queries = result['queries']; by_raw = {q['raw']: q for q in queries}
    if len(by_raw) != len(queries) or {q['raw']: q['cases'] for q in sample_inputs['queries']} != {q['raw']: q['cases'] for q in queries}:
        raise ValueError('Scored and selected samples differ')
    if len(queries) != result['distinct_sampled_inputs'] or generation['sample_occurrences'] != result['sample_occurrences']:
        raise ValueError('Sample counts differ')
    tables, weights, bound_refs = load_bounds(Path(bound_folder).resolve(), inputs, result)
    sample_rows = []
    for q in queries:
        core, budget = validate_guess(q['raw'], 'compact')
        if core != q['core'] or len(core) not in tables or budget != 2:
            raise ValueError('Scored sample falls outside the fixed-length table domain')
        upper = min(tables[len(core)][p, c] for p, c in enumerate(core))
        full_upper = min(result['prompt_count'], upper + 75)
        actual_residual = sum(weights[p] for p in q['prompt_ids'])
        if actual_residual > upper or q['coverage_count'] > full_upper:
            raise ValueError('Audited bound is below a measured coverage')
        sample_rows.append({'raw': q['raw'], 'core_length': len(core), 'cases': q['cases'],
            'residual_upper_bound': upper, 'full_upper_bound': full_upper,
            'safe_to_skip_for_improvement_on154': full_upper <= 154,
            'measured_full_coverage': q['coverage_count'], 'measured_residual_coverage': actual_residual,
            'observed_query_seconds': q['elapsed_seconds']})
    def prune_summary(selected):
        pruned = [s for s in selected if s['safe_to_skip_for_improvement_on154']]
        retained = [s for s in selected if not s['safe_to_skip_for_improvement_on154']]
        return {'scored_samples': len(selected), 'safely_prunable_samples': len(pruned),
            'retained_samples': len(retained), 'sample_prune_fraction': len(pruned) / len(selected) if selected else None,
            'all_observed_query_times': times([s['observed_query_seconds'] for s in selected]),
            'pruned_observed_query_times': times([s['observed_query_seconds'] for s in pruned]),
            'retained_observed_query_times': times([s['observed_query_seconds'] for s in retained]),
            'maximum_scored_coverage': max((s['measured_full_coverage'] for s in selected), default=0)}
    analysis = {'format': 'anchor-benchmark-analysis-v1', 'status': 'derived_pending_independent_audit',
        'created_utc': utc(), 'implementation': binding(__file__),
        'bindings': {'benchmark_result': binding(result_path), 'plan': binding(plan_path),
            'inputs': binding(input_path), 'scoring_inputs': binding(sample_path),
            'generation_receipts': receipt_refs, 'certified_character_bounds': bound_refs,
            'generator': plan['generator'], 'scorer': plan['scorer'], 'benchmark_controller': plan['implementation']},
        **{k: result[k] for k in ('source_sha256', 'index_identity', 'model_version', 'prompt_count')},
        'generation': generation, 'operation_workload_floor': workload_floor(inputs),
        'scoring': {**result['scoring'], 'sample_occurrences': result['sample_occurrences'],
                    'distinct_sampled_inputs': len(queries),
                    'sampled_cross_anchor_duplicate_occurrences': result['sampled_cross_anchor_duplicate_occurrences'],
                    'global_cross_anchor_duplicate_rate': None, 'score_histogram': dict(sorted(Counter(q['coverage_count'] for q in queries).items()))},
        'memory': {'generation_maximum_native_peak_working_set_bytes': generation['aggregate']['maximum_native_peak_working_set_bytes'],
                   'scoring_processes': result['memory'], 'scope': 'Separate process lifetime peaks; no combined simultaneous memory claim.'},
        'sample_pruning': {'rule': 'min_position certified residual bound +75 <=154 => candidate cannot improve current single incumbent.',
            **prune_summary(sample_rows), 'by_core_length': [{'core_length': length, **prune_summary([s for s in sample_rows if s['core_length'] == length])} for length in (7, 8)],
            'samples': sample_rows,
            'scope': 'Post hoc application of preexisting certified bounds to the saved scored samples only. Samples come from visited portions of20 selected neighborhoods. This is not a population pruning estimate, a runtime projection, or proof of global search progress.'},
        'recommendation': 'Do not scale naive generate-and-globally-score-every-variant. A later bounded benchmark combining selected-bank generation with existing certified pruning is justified; cross-anchor reuse and remaining scoring cost still need measurement.',
        'no_new_generation_or_scoring': True, 'whole_dataset_runtime_projection': None,
        'best_verified_single': {'raw': 'maras', 'coverage': 154}, 'certified_global_upper_bound_unchanged': 758,
        'global_optimality_proven': False, 'elapsed_analysis_seconds': time.perf_counter() - started}
    save(output, analysis)
    return analysis


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=Path, default=ROOT / 'outputs/global-search-max8/anchor-benchmark-001')
    parser.add_argument('--bounds', type=Path, default=ROOT / 'outputs/global-search-max8/single-threshold-bounds-001')
    parser.add_argument('--output', type=Path, default=ROOT / 'outputs/global-search-max8/anchor-benchmark-001/analysis.json')
    args = parser.parse_args(); result = analyze(args.directory, args.bounds, args.output)
    print(json.dumps({'output': str(args.output), 'generation': result['generation']['aggregate'],
        'workload_floor': result['operation_workload_floor']['summed_per_anchor_candidate_visits'],
        'pruning': {k: v for k, v in result['sample_pruning'].items() if k not in ('samples', 'by_core_length')}}))
