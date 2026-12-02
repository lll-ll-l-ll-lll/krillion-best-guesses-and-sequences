"""Exact, resumable no-x/no-z anchor search with bounded score memoization.

The benchmark schedule covers fixed anchors only. All-answer scoring is exact;
the whole restricted universe remains open until every catalog anchor closes.
Count-only measurements never advance scored-search checkpoints.
"""
from __future__ import annotations
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import time

from rapidfuzz.distance import DamerauLevenshtein
from global_deepcut_cache import OUTPUT, ROOT, read, save, sha, utc, validate_guess
from run_global_bound_search import exclusive_lock
from run_anchor_benchmark import execute
from analyze_anchor_benchmark import load_bounds
from anchor_score_cache import AnchorScoreCache, freeze_baseline

BASE = ROOT / 'outputs/global-search-max8/anchor-filtered-no-xz-001'
OLD = ROOT / 'outputs/global-search-max8/anchor-benchmark-001'
NATIVE = ROOT / 'scripts/anchor_filtered_stream.exe'
BOUND_FOLDER = ROOT / 'outputs/global-search-max8/single-threshold-bounds-001'


def ref(path):
    return {'path': str(Path(path).resolve()), 'sha256': sha(path)}


def checked(item):
    path = Path(item['path'])
    if sha(path) != item['sha256']:
        raise ValueError('Bound input changed: ' + str(path))
    return path


def digest(value):
    return hashlib.sha256(json.dumps(value, ensure_ascii=True, sort_keys=True,
                                    separators=(',', ':')).encode('ascii')).hexdigest()


def prepare(folder):
    if (folder / 'plan.json').exists():
        raise FileExistsError('Existing search plan is immutable.')
    inputs = read(OLD / 'inputs/manifest.json')
    metadata = read(OUTPUT / 'index/metadata.json')
    assert inputs['index_identity'] == metadata['index_identity']
    input_audit = read(OLD / 'validation/inputs-independent.json')
    assert input_audit['status'] == 'passed'
    assert input_audit['inputs']['manifest_sha256'] == sha(OLD / 'inputs/manifest.json')
    tables, weights, bindings = load_bounds(BOUND_FOLDER, inputs, metadata)
    native_audit = folder / 'validation/stream-independent.json'
    audit = read(native_audit)
    assert audit['status'] == 'passed'
    assert audit['native_sha256'] == sha(NATIVE), 'Native binary not bound in its independent audit'
    baseline_path = folder / 'baseline.sqlite'
    freeze_baseline(OUTPUT / 'coverage-cache.sqlite', baseline_path)
    old_plan = read(OLD / 'plan.json')
    plan = {'format': 'anchor-filtered-no-xz-plan-v1', 'created_utc': utc(),
        'source_sha256': metadata['source_sha256'], 'index_identity': metadata['index_identity'],
        'model_version': metadata['model_version'], 'rules': metadata['rules'],
        'prompt_count': 993, 'profile': 'compact_without_x_or_z',
        'excluded_final_characters': 'xz', 'raw_character_cap': 8,
        'objective': 'Best single guess without x or z, counting distinct historical Deep-cut prompt matches.',
        'baseline_coverage': 154, 'ignored_prompt_count': 75, 'fixed_residual_cutoff': 79,
        'index': str((OUTPUT / 'index').resolve()), 'inputs': ref(OLD / 'inputs/manifest.json'),
        'input_audit': ref(OLD / 'validation/inputs-independent.json'),
        'bounds': bindings, 'native': ref(NATIVE), 'native_audit': ref(native_audit),
        'controller': ref(__file__), 'cache_implementation': ref(ROOT / 'scripts/anchor_score_cache.py'),
        'scorer': ref(ROOT / 'scripts/global_deepcut_scorer.exe'),
        'baseline_snapshot': ref(baseline_path), 'cache_main_file_limit_bytes': 50 * 1024 * 1024,
        'original_cache_sha256_at_start': sha(OUTPUT / 'coverage-cache.sqlite'),
        'benchmark_cases': old_plan['cases'], 'benchmark_selection': ref(OLD / 'plan.json'),
        'full_catalog_anchor_count': sum(d['anchor_target_count'] for d in inputs['domains']),
        'short_length_certificate': ref(ROOT / 'outputs/global-search-max8/validation/mixed-length-single-certificate.json'),
        'scope': 'No x/z in final guesses only; original answer banks and global generation alphabet remain unchanged. Exhausting the fixed benchmark schedule is not whole-domain completion.'}
    save(folder / 'plan.json', plan)
    return plan


def load_plan(folder):
    plan = read(folder / 'plan.json')
    for name in ('inputs', 'input_audit', 'native', 'native_audit', 'controller',
                 'cache_implementation', 'scorer', 'baseline_snapshot', 'short_length_certificate'):
        checked(plan[name])
    assert sha(__file__) == plan['controller']['sha256']
    metadata = read(Path(plan['index']) / 'metadata.json')
    for name, item in metadata['files'].items():
        assert sha(Path(plan['index']) / name) == item['sha256']
    assert plan['index_identity'] == metadata['index_identity']
    inputs = read(checked(plan['inputs']))
    tables, weights, bound_refs = load_bounds(BOUND_FOLDER, inputs, metadata)
    assert bound_refs == plan['bounds']
    catalog = {}
    domains = {}
    for item in inputs['domains']:
        mpath = checked(item['manifest']); m = read(mpath); length = m['core_length']
        for name, binding in m['files'].items():
            assert sha(mpath.parent / name) == binding['sha256']
        domains[length] = {'alphabet': mpath.parent / 'alphabet.txt',
            'alphabet_hex': m['alphabet_hex'], 'table': next(Path(p['path']) for p in bound_refs['tables']
                if Path(p['path']).name == f'effective-L{length}.tsv')}
        for line in (mpath.parent / 'anchors.tsv').read_text(encoding='utf-8').splitlines():
            tid, target = line.split('\t'); tid = int(tid)
            key = f'L{length}-T{len(target)}-{tid}'
            catalog[key] = {'case_id': key, 'core_length': length, 'target_id': tid, 'target': target}
    assert len(catalog) == plan['full_catalog_anchor_count']
    assert all(catalog[c['case_id']]['target'] == c['target'] for c in plan['benchmark_cases'])
    return plan, tables, domains, catalog


def command(case, domain, cursor, *, count_only=False, end=None, max_survivors=128,
            max_paths=5000000, seconds=5):
    args = [str(NATIVE), '--target-hex', case['target'].encode().hex(),
        '--alphabet', str(domain['alphabet']), '--character-bounds', str(domain['table']),
        '--core-length', str(case['core_length']), '--cursor', str(cursor),
        '--max-survivors', str(max_survivors), '--max-paths', str(max_paths), '--seconds', str(seconds)]
    if count_only:
        args.append('--count-only')
    if end is not None:
        args += ['--end-cursor', str(end)]
    return args


def validate_native(n, case, domain, table, cursor, count_only):
    assert n['engine_version'] == 'anchor-filtered-stream-v1'
    assert n['target_hex'] == case['target'].encode().hex()
    assert n['target_length'] == len(case['target']) and n['core_length'] == case['core_length']
    assert n['raw_length'] == 8 and n['edit_budget'] == 2
    assert n['excluded_final_characters'] == 'xz' and n['fixed_residual_cutoff'] == 79
    assert n['alphabet_hex'] == domain['alphabet_hex'] and n['character_bound_entries'] == len(table)
    assert n['count_only'] is count_only and n['start_cursor'] == cursor
    assert type(n['complete']) is bool and n['complete'] == (n['stop_reason'] is None)
    assert n['stop_reason'] in (None, 'survivor_limit', 'path_limit', 'time_limit', 'end_cursor')
    assert n['next_cursor'] >= cursor and n['new_paths'] == n['next_cursor'] - cursor
    assert sum(n['new_paths_by_depth']) == n['new_paths']
    assert n['passed_filter_emissions'] == n['duplicate_survivor_emissions'] + n['survivor_count']
    assert n['final_length_emissions'] == sum(n[k] for k in ('canonical_rejected', 'xz_rejected', 'bound_rejected', 'passed_filter_emissions'))
    assert len(n['survivors']) == (0 if count_only else n['survivor_count'])
    seen, previous = set(), cursor - 1
    for item in n['survivors']:
        raw = bytes.fromhex(item['raw_hex']).decode(); core = bytes.fromhex(item['core_hex']).decode()
        assert len(core) == case['core_length'] and not set(core).intersection('xz')
        assert validate_guess(raw, 'compact') == (core, 2)
        assert raw == (core + 's' if len(core) == 7 else core)
        assert previous < item['path_cursor'] < n['next_cursor']; previous = item['path_cursor']
        bound = min(table[i, c] for i, c in enumerate(core))
        assert bound > 79 and bound == item['position_upper_bound']
        assert DamerauLevenshtein.distance(core, case['target']) <= 2
        assert raw not in seen; seen.add(raw)


def measure_counts(folder, plan, tables, domains, catalog):
    receipts = []
    for selected in plan['benchmark_cases']:
        case = catalog[selected['case_id']]; domain = domains[case['core_length']]
        path = folder / 'counts' / (case['case_id'] + '.json')
        args = command(case, domain, 0, count_only=True, max_survivors=1000000,
                       max_paths=100000000, seconds=10)
        if path.exists():
            record = read(path); assert record['command'] == args and record['plan_sha256'] == sha(folder / 'plan.json')
        else:
            record = execute(args)
            record.update(case=case, created_utc=utc(), plan_sha256=sha(folder / 'plan.json'))
            validate_native(record['native'], case, domain, tables[case['core_length']], 0, True)
            save(path, record)
        receipts.append(ref(path))
        print(json.dumps({'counted': case['case_id'], 'complete': record['native']['complete'],
                          'survivors': record['native']['survivor_count']}), flush=True)
    save(folder / 'counts-summary.json', {'status': 'bounded_generation_measurements', 'created_utc': utc(),
        'plan': ref(folder / 'plan.json'), 'receipts': receipts,
        'scope': 'Generation-only measurements. No scored-search cursor advances, and no survivor variants are saved.'})


def scoring_record(row):
    qids = row['prompt_ids']
    assert validate_guess(row['raw'], 'compact') == (row['core'], row['budget'])
    assert not set(row['raw']).intersection('xz')
    assert qids == sorted(set(qids)) and all(0 <= q < 993 for q in qids)
    assert len(qids) == row['coverage_count']
    return {'raw': row['raw'], 'core': row['core'], 'budget': row['budget'],
            'coverage_count': row['coverage_count'], 'prompt_ids': qids,
            'matched_target_count': row['matched_target_count']}


def replay_state(folder, state, plan, catalog):
    assert state['plan_sha256'] == sha(folder / 'plan.json')
    anchors = {}; best = state['baseline']
    assert best['raw'] == 'maras' and best['coverage_count'] == 154
    for item in state['receipts']:
        r = read(checked(item))
        assert r['plan_sha256'] == state['plan_sha256'] and r['count_only'] is False
        key = r['case_id']; before = anchors.get(key, {'cursor': 0, 'complete': False})
        assert key in catalog and r['case'] == catalog[key]
        n = r['native_summary']; case = catalog[key]
        assert n['engine_version'] == 'anchor-filtered-stream-v1'
        assert n['target_hex'] == case['target'].encode().hex() and n['target_length'] == len(case['target'])
        assert n['core_length'] == case['core_length'] and n['raw_length'] == 8 and n['edit_budget'] == 2
        assert n['excluded_final_characters'] == 'xz' and n['fixed_residual_cutoff'] == 79
        assert not before['complete'] and before['cursor'] == r['start_cursor']
        assert n['start_cursor'] == r['start_cursor']
        assert n['new_paths'] == r['next_cursor'] - r['start_cursor']
        assert type(r['complete']) is bool and r['complete'] == n['complete']
        assert r['complete'] == (n['stop_reason'] is None)
        assert r['scored_survivors'] == r['native_summary']['survivor_count']
        assert r['next_cursor'] == r['native_summary']['next_cursor'] >= before['cursor']
        assert r['native_summary']['count_only'] is False
        assert scoring_record(r['best_after']) == r['best_after']
        if r['best_after']['coverage_count'] > best['coverage_count']:
            assert r['best_after'] in r['audit_samples']
            best = r['best_after']
        else:
            assert r['best_after'] == best
        anchors[key] = {'cursor': r['next_cursor'], 'complete': r['complete']}
    assert state['anchors'] == anchors and state['best'] == best
    assert not state['whole_domain_complete'] or sum(x['complete'] for x in anchors.values()) == plan['full_catalog_anchor_count']


def run_chunks(folder, plan, tables, domains, catalog, schedule, max_chunks, wall_seconds, chunk_size):
    shared_cache_sha = sha(OUTPUT / 'coverage-cache.sqlite')
    cache = AnchorScoreCache(index=Path(plan['index']), cache_path=folder / 'scores.sqlite',
        baseline_snapshot=Path(plan['baseline_snapshot']['path']), baseline_sha256=plan['baseline_snapshot']['sha256'],
        max_cache_bytes=plan['cache_main_file_limit_bytes'])
    began = time.perf_counter(); path = folder / 'state.json'
    try:
        if path.exists():
            state = read(path); replay_state(folder, state, plan, catalog)
        else:
            baseline = scoring_record(cache.score('maras')); assert baseline['coverage_count'] == 154
            state = {'format': 'anchor-filtered-no-xz-state-v1', 'created_utc': utc(),
                'plan_sha256': sha(folder / 'plan.json'), 'baseline': baseline, 'best': baseline,
                'anchors': {}, 'receipts': [], 'schedule_positions': {}, 'whole_domain_complete': False}
            save(path, state)
        keys = ([c['case_id'] for c in plan['benchmark_cases']] if schedule == 'benchmark' else list(catalog))
        position = state['schedule_positions'].get(schedule, 0) % len(keys)
        completed_chunks = 0
        while completed_chunks < max_chunks and time.perf_counter() - began < wall_seconds:
            candidates = [(position + delta) % len(keys) for delta in range(len(keys))
                          if not state['anchors'].get(keys[(position + delta) % len(keys)], {}).get('complete', False)]
            if not candidates:
                break
            index = candidates[0]; key = keys[index]; case = catalog[key]; length = case['core_length']
            cursor = state['anchors'].get(key, {}).get('cursor', 0)
            args = command(case, domains[length], cursor, max_survivors=chunk_size, seconds=5)
            generated = execute(args); n = generated['native']
            validate_native(n, case, domains[length], tables[length], cursor, False)
            if n['next_cursor'] == cursor and not n['complete']:
                print(json.dumps({'retained_zero_progress_cursor': key}), flush=True)
                break
            rows = []; hit_kinds = Counter(); score_started = time.perf_counter()
            best = state['best']
            for item in n['survivors']:
                raw = bytes.fromhex(item['raw_hex']).decode()
                row = cache.score(raw); scored = scoring_record(row); rows.append(scored)
                hit_kinds[row.get('cache_kind') or 'computed'] += 1
                if scored['coverage_count'] > best['coverage_count']:
                    best = scored
            cache.commit()
            score_seconds = time.perf_counter() - score_started
            sample = sorted(rows, key=lambda r: hashlib.sha256(r['raw'].encode()).digest())[:3]
            if best != state['best'] and best not in sample:
                sample.append(best)
            summary = {k: v for k, v in n.items() if k != 'survivors'}
            receipt = {'format': 'anchor-filtered-no-xz-chunk-v1', 'created_utc': utc(),
                'plan_sha256': state['plan_sha256'], 'case_id': key, 'case': case, 'command': args,
                'count_only': False, 'start_cursor': cursor, 'next_cursor': n['next_cursor'],
                'complete': n['complete'], 'native_summary': summary,
                'survivor_digest': digest(n['survivors']), 'score_digest': digest(rows),
                'scored_survivors': len(rows), 'score_cache_kinds': dict(hit_kinds),
                'scoring_seconds': score_seconds, 'generation_wall_seconds': generated['wall_seconds'],
                'audit_samples': sample, 'best_after': best,
                'scope': 'All emitted survivors scored or identity-matched cache reused before cursor advance. Only digests and bounded score witnesses retained; full independent validation requires deterministic replay.'}
            rpath = folder / 'chunks' / f'{len(state["receipts"]):07d}.json'
            if rpath.exists():
                rpath = rpath.with_name(f'{rpath.stem}-retry-{time.time_ns()}.json')
            save(rpath, receipt)
            state['anchors'][key] = {'cursor': n['next_cursor'], 'complete': n['complete']}
            state['best'] = best; state['receipts'].append(ref(rpath)); position = (index + 1) % len(keys)
            state['schedule_positions'][schedule] = position
            state['whole_domain_complete'] = sum(x['complete'] for x in state['anchors'].values()) == plan['full_catalog_anchor_count']
            state['updated_utc'] = utc(); save(path, state)
            completed_chunks += 1
            print(json.dumps({'chunk': len(state['receipts']), 'case': key, 'scored': len(rows),
                'reused': sum(v for k, v in hit_kinds.items() if k != 'computed'),
                'anchor_complete': n['complete'], 'best': best['coverage_count']}), flush=True)
        cache.commit(); replay_state(folder, state, plan, catalog)
        run_receipt = {'created_utc': utc(), 'state': ref(path), 'schedule': schedule,
            'new_chunks': completed_chunks, 'elapsed_seconds': time.perf_counter() - began,
            'cache_stats': cache.stats(), 'benchmark_anchors_complete': sum(state['anchors'].get(k, {}).get('complete', False)
                for k in [c['case_id'] for c in plan['benchmark_cases']]),
            'all_catalog_anchors': plan['full_catalog_anchor_count'], 'whole_domain_complete': state['whole_domain_complete'],
            'best': state['best'], 'new_global_upper_bound': None}
        run_path = folder / 'runs' / f'{time.time_ns()}.json'; save(run_path, run_receipt)
        return run_receipt
    finally:
        cache.close()
        assert sha(OUTPUT / 'coverage-cache.sqlite') == shared_cache_sha


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output', type=Path, default=BASE)
    p.add_argument('--phase', choices=['prepare', 'counts', 'run'], required=True)
    p.add_argument('--schedule', choices=['benchmark', 'all'], default='benchmark')
    p.add_argument('--max-chunks', type=int, default=40)
    p.add_argument('--wall-seconds', type=float, default=90)
    p.add_argument('--chunk-size', type=int, default=128)
    a = p.parse_args(); folder = a.output.resolve(); folder.mkdir(parents=True, exist_ok=True)
    assert 1 <= a.max_chunks <= 1000000 and 0 < a.wall_seconds <= 3600 and 1 <= a.chunk_size <= 10000
    with exclusive_lock(folder / 'controller.lock'):
        if a.phase == 'prepare':
            prepare(folder)
        else:
            plan, tables, domains, catalog = load_plan(folder)
            if a.phase == 'counts':
                measure_counts(folder, plan, tables, domains, catalog)
            else:
                result = run_chunks(folder, plan, tables, domains, catalog, a.schedule, a.max_chunks, a.wall_seconds, a.chunk_size)
                print(json.dumps({k: result[k] for k in ('new_chunks', 'elapsed_seconds', 'benchmark_anchors_complete', 'whole_domain_complete')}))


if __name__ == '__main__':
    main()
