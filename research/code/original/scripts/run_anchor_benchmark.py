"""Bounded, results-only feasibility benchmark for selected-bank neighborhoods.

Generation counts can be partial. Only fixed-size samples are globally scored;
neither a sampled maximum nor a completed individual ball is a global proof.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import hashlib
import json
import os
from pathlib import Path
import statistics
import subprocess
import threading
import time

from rapidfuzz.distance import DamerauLevenshtein
from benchmark_global_deepcut_cache import process_memory
from global_deepcut_cache import CoverageCache, OUTPUT, ROOT, read, save, sha, utc, validate_guess

BASE = ROOT / 'outputs/global-search-max8/anchor-benchmark-001'
GENERATOR = ROOT / 'scripts/anchor_variant_benchmark.exe'
SCORER = ROOT / 'scripts/global_deepcut_scorer.exe'
SEED = 2026120201


def reference(path):
    return {'path': str(Path(path).resolve()), 'sha256': sha(path)}


def rank(seed, length, target_id):
    return hashlib.sha256(f'{seed}:{length}:{target_id}'.encode()).digest()


def prepare(folder, per_stratum=2, seconds=5, max_unique=100000, max_paths=5000000, sample_size=128):
    inputs = folder / 'inputs'
    meta = read(OUTPUT / 'index/metadata.json')
    parent = read(inputs / 'manifest.json')
    assert parent['index_identity'] == meta['index_identity']
    cases, strata, domains = [], [], []
    for length in (7, 8):
        directory = inputs / f'L{length}'
        manifest = read(directory / 'manifest.json')
        assert manifest['core_length'] == length
        assert manifest['source_sha256'] == meta['source_sha256']
        assert manifest['index_identity'] == meta['index_identity']
        assert manifest['rules'] == meta['rules']
        assert manifest['selected_bank_count'] == 839 and manifest['omitted_bank_count'] == 154
        for name, item in manifest['files'].items():
            assert sha(directory / name) == item['sha256']
        groups = defaultdict(list)
        for line in (directory / 'anchors.tsv').read_text(encoding='utf-8').splitlines():
            number, target = line.split('\t')
            groups[len(target)].append((int(number), target))
        assert sum(map(len, groups.values())) == manifest['anchor_target_count']
        domains.append({'core_length': length, 'manifest': reference(directory / 'manifest.json'),
                        'anchor_count': manifest['anchor_target_count'],
                        'global_eligible_count': manifest['global_eligible_target_count'],
                        'alphabet_size': manifest['alphabet_size']})
        for target_length in range(length - 2, length + 3):
            population = sorted(groups[target_length], key=lambda x: rank(SEED, length, x[0]))
            selected = population[:per_stratum]
            strata.append({'core_length': length, 'target_length': target_length,
                           'population': len(population), 'selected': len(selected)})
            for target_id, target in selected:
                cases.append({'case_id': f'L{length}-T{target_length}-{target_id}',
                    'core_length': length, 'target_length': target_length,
                    'target_id': target_id, 'target': target,
                    'alphabet': reference(directory / 'alphabet.txt'),
                    'sample_seed': SEED + length * 10000000 + target_id})
    plan = {'format': 'anchor-benchmark-plan-v1', 'created_utc': utc(),
        'index': str((OUTPUT / 'index').resolve()), 'source_sha256': meta['source_sha256'],
        'index_identity': meta['index_identity'], 'model_version': meta['model_version'],
        'rules': meta['rules'], 'prompt_count': meta['prompt_count'],
        'inputs_manifest': reference(inputs / 'manifest.json'), 'domains': domains,
        'generator': reference(GENERATOR), 'scorer': reference(SCORER),
        'implementation': reference(Path(__file__)), 'selection_seed': SEED,
        'selection': 'Before scoring: smallest SHA256(seed:core_length:original_target_id), two per target-length stratum.',
        'limits': {'seconds': seconds, 'max_unique': max_unique, 'max_paths': max_paths, 'sample_size': sample_size},
        'strata': strata, 'cases': cases,
        'scope': 'Engineering benchmark only. Samples are selected from visited unique candidates, not necessarily complete balls; no population-success or optimum inference.'}
    if (folder / 'plan.json').exists():
        raise FileExistsError('Preserve existing benchmark plan; use another output directory.')
    save(folder / 'plan.json', plan)
    return plan


def execute(command):
    began = time.perf_counter()
    proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, encoding='utf-8')
    stop = threading.Event()
    peaks = {'observed_peak_working_set_bytes': 0, 'observed_peak_private_bytes': 0, 'samples': 0}
    def monitor():
        while not stop.is_set():
            memory = process_memory(proc.pid)
            if memory and 'error' not in memory:
                peaks['samples'] += 1
                peaks['observed_peak_working_set_bytes'] = max(peaks['observed_peak_working_set_bytes'], memory['peak_working_set_bytes'])
                peaks['observed_peak_private_bytes'] = max(peaks['observed_peak_private_bytes'], memory['private_bytes'])
            stop.wait(.01)
    thread = threading.Thread(target=monitor, daemon=True)
    thread.start()
    try:
        stdout, stderr = proc.communicate(timeout=45)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate(timeout=10)
        raise TimeoutError('Native generator exceeded the external 45-second guard.')
    finally:
        stop.set()
        thread.join(timeout=2)
    if proc.returncode != 0:
        raise RuntimeError(f'Generator failed ({proc.returncode}): {stderr[:2000]}')
    return {'command': command, 'wall_seconds': time.perf_counter() - began,
            'native': json.loads(stdout), 'stderr': stderr, 'memory': peaks,
            'memory_note': '10ms polling of OS lifetime peak working set; observations can miss the final interval and are lower bounds.'}


def validate_record(record, case, plan):
    n = record['native']
    alphabet = ''.join(Path(case['alphabet']['path']).read_text(encoding='utf-8').splitlines())
    limits = plan['limits']
    assert record['case'] == case and record['generator_sha256'] == plan['generator']['sha256']
    assert n['engine_version'] == 'anchor-variant-benchmark-v1'
    assert n['target_hex'] == case['target'].encode().hex()
    assert n['target_length'] == len(case['target'])
    assert n['core_length'] == case['core_length'] and n['raw_length'] == 8 and n['edit_budget'] == 2
    assert n['alphabet_hex'] == alphabet.encode().hex() and n['alphabet_size'] == len(alphabet)
    for name in ('max_unique', 'max_paths'):
        assert n[name] == limits[name]
    assert n['seconds_limit'] == limits['seconds'] and n['sample_size_limit'] == limits['sample_size']
    assert n['seed'] == case['sample_seed']
    assert type(n['complete']) is bool
    assert n['complete'] == (n['stop_reason'] is None)
    assert n['stop_reason'] in (None, 'unique_limit', 'path_limit', 'time_limit')
    assert 0 <= n['distinct_candidates'] <= limits['max_unique']
    assert 0 <= n['visited_edit_paths'] <= limits['max_paths']
    assert sum(n['edit_paths_by_depth']) == n['visited_edit_paths']
    assert n['eligible_emissions'] >= n['distinct_candidates']
    assert n['duplicate_emissions'] == n['eligible_emissions'] - n['distinct_candidates']
    assert len(n['samples']) == min(limits['sample_size'], n['distinct_candidates'])
    if n['stop_reason'] == 'unique_limit':
        assert n['distinct_candidates'] == limits['max_unique']
    if n['stop_reason'] == 'path_limit':
        assert n['visited_edit_paths'] == limits['max_paths']
    if n['stop_reason'] == 'time_limit':
        assert n['generation_seconds'] + 1e-8 >= limits['seconds']


def generate(folder, plan):
    assert sha(GENERATOR) == plan['generator']['sha256']
    records = []
    for case in plan['cases']:
        path = folder / 'generation' / (case['case_id'] + '.json')
        assert sha(case['alphabet']['path']) == case['alphabet']['sha256']
        limits = plan['limits']
        command = [str(GENERATOR), '--target-hex', case['target'].encode().hex(),
            '--alphabet', case['alphabet']['path'], '--core-length', str(case['core_length']),
            '--seconds', str(limits['seconds']), '--max-unique', str(limits['max_unique']),
            '--max-paths', str(limits['max_paths']), '--sample-size', str(limits['sample_size']),
            '--seed', str(case['sample_seed'])]
        if path.exists():
            record = read(path)
            assert record['command'] == command and record['case'] == case
            assert record['generator_sha256'] == plan['generator']['sha256']
        else:
            record = execute(command)
            record.update(case=case, generator_sha256=plan['generator']['sha256'], created_utc=utc())
            validate_record(record, case, plan)
            save(path, record)
        validate_record(record, case, plan)
        records.append(record)
        print(json.dumps({'generated': case['case_id'], 'complete': record['native'].get('complete'),
                          'wall_seconds': record['wall_seconds']}), flush=True)
    return records


def collect_samples(records):
    candidates = {}
    sample_occurrences = 0
    for record in records:
        case = record['case']
        alphabet = set(Path(case['alphabet']['path']).read_text(encoding='utf-8').splitlines())
        local = set()
        for item in record['native']['samples']:
            core = bytes.fromhex(item['core_hex']).decode('utf-8')
            raw = bytes.fromhex(item['raw_hex']).decode('utf-8')
            assert len(core) == case['core_length'] and set(core) <= alphabet
            assert raw == (core + 's' if len(core) == 7 else core)
            assert validate_guess(raw, 'compact') == (core, 2)
            assert DamerauLevenshtein.distance(core, case['target']) <= 2
            assert raw not in local
            local.add(raw)
            candidates.setdefault(raw, []).append(case['case_id'])
            sample_occurrences += 1
    return candidates, sample_occurrences


def score(folder, plan, records):
    assert sha(SCORER) == plan['scorer']['sha256']
    assert len(records) == len(plan['cases'])
    for record, case in zip(records, plan['cases']):
        validate_record(record, case, plan)
    candidates, occurrences = collect_samples(records)
    selection = [{'raw': raw, 'cases': provenance} for raw, provenance in sorted(candidates.items())]
    save(folder / 'scoring-inputs.json', {'selected_before_scoring': True, 'sample_occurrences': occurrences,
         'distinct_sampled_inputs': len(selection), 'duplicates_within_saved_samples': occurrences - len(selection),
         'dedup_scope': 'Exact among saved samples only; full cross-anchor duplicate rate is unmeasured.',
         'queries': selection, 'controls': ['maras', 'marianas']})
    shared_cache = OUTPUT / 'coverage-cache.sqlite'
    cache_before = sha(shared_cache)
    start = time.perf_counter()
    cache = CoverageCache(index=Path(plan['index']), cache=':memory:')
    init_seconds = time.perf_counter() - start
    assert all(row[2] == '' for row in cache.db.execute('PRAGMA database_list'))
    rows, controls = [], []
    try:
        cache.start()
        load_seconds = cache.startup_seconds
        began = time.perf_counter()
        for i, item in enumerate(selection):
            row = cache.score(item['raw'])
            row['cases'] = item['cases']
            rows.append(row)
            if (i + 1) % 256 == 0:
                print(json.dumps({'globally_scored_samples': i + 1, 'of': len(selection)}), flush=True)
        score_seconds = time.perf_counter() - began
        controls = [cache.score(raw) for raw in ('maras', 'marianas')]
        assert controls[0]['coverage_count'] == 154 and controls[1]['coverage_count'] == 149
        memory = {'python': process_memory(os.getpid()), 'scorer': process_memory(cache.process.pid)}
    finally:
        cache.close()
    assert cache_before == sha(shared_cache), 'Shared coverage cache changed during isolated benchmark'
    best = max((r['coverage_count'] for r in rows), default=0)
    result = {'format': 'anchor-benchmark-result-v1', 'status': 'completed_bounded_benchmark_pending_audit',
        'created_utc': utc(), 'plan': reference(folder / 'plan.json'),
        'scoring_inputs': reference(folder / 'scoring-inputs.json'),
        'source_sha256': plan['source_sha256'], 'index_identity': plan['index_identity'],
        'model_version': plan['model_version'], 'prompt_count': plan['prompt_count'],
        'generation': [{'case_id': r['case']['case_id'], 'receipt': reference(folder / 'generation' / (r['case']['case_id'] + '.json'))} for r in records],
        'generation_wall_seconds_sum': sum(r['wall_seconds'] for r in records),
        'sample_occurrences': occurrences, 'distinct_sampled_inputs': len(rows),
        'sampled_cross_anchor_duplicate_occurrences': occurrences - len(rows),
        'scoring': {'initialization_hashes_seconds': init_seconds, 'engine_membership_load_seconds': load_seconds,
                    'sample_batch_seconds': score_seconds, 'samples_per_second': len(rows) / score_seconds,
                    'median_query_seconds': statistics.median(r['elapsed_seconds'] for r in rows),
                    'mean_query_seconds': statistics.mean(r['elapsed_seconds'] for r in rows),
                    'includes': 'Exact full-index matching, prompt union, bounded in-memory SQLite insert; no on-disk cache writes.'},
        'memory': memory, 'existing_cache_sha256_unchanged': cache_before,
        'best_scored_sample_coverage': best,
        'best_scored_samples': [r['raw'] for r in rows if r['coverage_count'] == best][:20],
        'best_verified_single_including_baseline': max(154, best),
        'previous_certified_global_upper_bound': 758,
        'new_global_upper_bound_produced': False, 'global_optimality_proven': False,
        'full_variant_archive_saved': False, 'controls': controls, 'queries': rows,
        'limitations': ['Only bounded hash samples of visited candidates were globally scored.',
                       'A capped run is not a completed target neighborhood.',
                       'No whole-dataset runtime or duplicate rate is inferred from a tiny unweighted mean.',
                       'Per-process memory peaks are not a simultaneous combined peak.']}
    save(folder / 'result.json', result)
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output', type=Path, default=BASE)
    p.add_argument('--phase', choices=['prepare', 'generate', 'score', 'all'], default='all')
    a = p.parse_args()
    folder = a.output.resolve()
    if (folder / 'result.json').exists():
        raise FileExistsError('Completed benchmark is immutable; use another output directory.')
    if a.phase == 'prepare' or not (folder / 'plan.json').exists():
        plan = prepare(folder)
    else:
        plan = read(folder / 'plan.json')
    assert sha(__file__) == plan['implementation']['sha256'], 'Controller changed since the fixed plan was prepared'
    if a.phase in ('all', 'generate'):
        records = generate(folder, plan)
    elif a.phase == 'score':
        records = [read(folder / 'generation' / (c['case_id'] + '.json')) for c in plan['cases']]
    if a.phase in ('all', 'score'):
        result = score(folder, plan, records)
        print(json.dumps({k: result[k] for k in ('status', 'distinct_sampled_inputs', 'best_scored_sample_coverage', 'scoring')}))


if __name__ == '__main__':
    main()
