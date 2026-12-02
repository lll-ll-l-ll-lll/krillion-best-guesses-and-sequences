"""Independent replay of bounded no-x/no-z search receipts and triangle bounds.

Imports only independent binary readers, never the production controller/cache.
Regenerated candidates and reconstructed score arrays remain in memory.
"""
import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
import struct
import subprocess
import time

from rapidfuzz import process
from rapidfuzz.distance import DamerauLevenshtein
from validate_anchor_benchmark import ROOT, read, sha, records, decode

BASE = ROOT / 'outputs/global-search-max8/anchor-filtered-no-xz-001'


def digest(value):
    return hashlib.sha256(json.dumps(value, ensure_ascii=True, sort_keys=True,
                                    separators=(',', ':')).encode('ascii')).hexdigest()


def ref(path):
    return {'path': str(Path(path).resolve()), 'sha256': sha(path)}


def checked(item):
    path = Path(item['path'])
    assert sha(path) == item['sha256'], path
    return path


def ids(mask):
    return [qid for qid in range(993) if mask >> qid & 1]


def compact(raw):
    assert 1 <= len(raw) <= 8 and raw == raw.lower()
    assert not any(c.isspace() for c in raw) and not set(raw).intersection('xz')
    return (raw[:-1] if raw.endswith('s') else raw), (0 if len(raw) <= 4 else 1 if len(raw) <= 7 else 2)


def score_record(raw, mask, matched):
    core, budget = compact(raw)
    assert mask.bit_length() <= 993 and matched >= 0
    return {'raw': raw, 'core': core, 'budget': budget, 'coverage_count': mask.bit_count(),
            'prompt_ids': ids(mask), 'matched_target_count': matched}


def readonly(path):
    db = sqlite3.connect(Path(path).resolve().as_uri() + '?mode=ro&immutable=1', uri=True)
    db.row_factory = sqlite3.Row
    db.execute('PRAGMA query_only=ON')
    assert db.execute('PRAGMA quick_check').fetchone()[0] == 'ok'
    return db


def cached_score(raw, scores, baseline):
    core, budget = compact(raw)
    row = scores.execute('SELECT * FROM scores WHERE core=? AND budget=?', (core, budget)).fetchone()
    if row is None:
        row = baseline.execute('SELECT * FROM queries WHERE core=? AND budget=? LIMIT 1', (core, budget)).fetchone()
        assert row is not None, 'Required score evicted: full rescoring needed for ' + raw
        assert len(row['mask']) == 125
        mask = int.from_bytes(row['mask'], 'little')
        assert mask.bit_count() == row['coverage_count']
    else:
        assert len(row['mask']) == 125
        payload = struct.pack('<II', len(core.encode()), budget) + core.encode() + bytes(row['mask'])
        payload += struct.pack('<Qdd', row['matched_target_count'], row['compute_seconds'], row['native_seconds'])
        assert hashlib.sha256(payload).digest() == bytes(row['checksum'])
        mask = int.from_bytes(row['mask'], 'little')
    return score_record(raw, mask, row['matched_target_count'])


def invoke(command):
    p = subprocess.run(command, check=True, capture_output=True, text=True, timeout=45)
    return json.loads(p.stdout)


def check_native(n, case, alphabet, table, start, count_only):
    assert n['engine_version'] == 'anchor-filtered-stream-v1'
    assert n['count_only'] is count_only and n['target_hex'] == case['target'].encode().hex()
    assert n['target_length'] == len(case['target']) and n['core_length'] == case['core_length']
    assert n['raw_length'] == 8 and n['edit_budget'] == 2
    assert n['excluded_final_characters'] == 'xz' and n['fixed_residual_cutoff'] == 79
    assert n['alphabet_hex'] == alphabet.encode().hex() and n['alphabet_size'] == len(alphabet)
    assert n['character_bound_entries'] == len(table) and n['start_cursor'] == start
    assert type(n['complete']) is bool and n['complete'] == (n['stop_reason'] is None)
    assert n['stop_reason'] in (None, 'survivor_limit', 'path_limit', 'time_limit', 'end_cursor')
    assert n['new_paths'] == n['next_cursor'] - start >= 0
    assert sum(n['new_paths_by_depth']) == n['new_paths']
    assert n['passed_filter_emissions'] == n['survivor_count'] + n['duplicate_survivor_emissions']
    assert n['final_length_emissions'] == sum(n[k] for k in
        ('canonical_rejected', 'xz_rejected', 'bound_rejected', 'passed_filter_emissions'))
    if 'survivors' in n:
        assert len(n['survivors']) == (0 if count_only else n['survivor_count'])
        seen, previous = set(), start - 1
        for row in n['survivors']:
            core, raw = decode(row['core_hex']), decode(row['raw_hex'])
            assert len(core) == case['core_length'] and set(core) <= set(alphabet)
            assert compact(raw) == (core, 2)
            assert raw == (core + 's' if len(core) == 7 else core)
            assert previous < row['path_cursor'] < n['next_cursor']; previous = row['path_cursor']
            assert core not in seen; seen.add(core)
            bound = min(table[i, c] for i, c in enumerate(core))
            assert row['position_upper_bound'] == bound > 79
            assert DamerauLevenshtein.distance(core, case['target']) <= 2


COUNTERS = ('next_cursor', 'new_paths', 'new_paths_by_depth', 'final_length_emissions',
            'canonical_rejected', 'xz_rejected', 'bound_rejected', 'passed_filter_emissions',
            'duplicate_survivor_emissions', 'survivor_count')


def audit(folder, output):
    started = time.perf_counter()
    assert not output.exists(), 'Choose a fresh audit filename'
    state_path, plan_path = folder / 'state.json', folder / 'plan.json'
    state_bytes = state_path.read_bytes(); state = json.loads(state_bytes); plan = read(plan_path)
    state_hash = hashlib.sha256(state_bytes).hexdigest(); plan_hash = sha(plan_path)
    assert state['plan_sha256'] == plan_hash
    for key in ('inputs', 'input_audit', 'native', 'native_audit', 'controller', 'cache_implementation',
                'scorer', 'baseline_snapshot', 'benchmark_selection', 'short_length_certificate'):
        checked(plan[key])
    assert plan['profile'] == 'compact_without_x_or_z' and plan['excluded_final_characters'] == 'xz'
    assert (plan['raw_character_cap'], plan['baseline_coverage'], plan['ignored_prompt_count'],
            plan['fixed_residual_cutoff']) == (8, 154, 75, 79)
    assert read(checked(plan['input_audit']))['inputs']['manifest_sha256'] == plan['inputs']['sha256']
    assert read(checked(plan['input_audit']))['status'] == 'passed'
    fixture = read(checked(plan['native_audit']))
    assert fixture['status'] == 'passed' and fixture['native_sha256'] == plan['native']['sha256']
    tests_path = folder / 'validation/controller-cache-tests.json'; tests = read(tests_path)
    assert tests['status'] == 'passed' and tests['controller_sha256'] == plan['controller']['sha256']
    assert tests['cache_sha256'] == plan['cache_implementation']['sha256']
    assert tests['native_sha256'] == plan['native']['sha256']
    assert tests['native_fixture_audit_sha256'] == plan['native_audit']['sha256']
    for name, expected in tests['test_files'].items():
        assert sha(ROOT / 'scripts' / name) == expected
    index = Path(plan['index']); metadata = read(index / 'metadata.json')
    for key in ('source_sha256', 'index_identity', 'model_version', 'rules', 'prompt_count'):
        assert metadata[key] == plan[key]
    assert sha(metadata['source_path']) == plan['source_sha256']
    for name, row in metadata['files'].items():
        assert sha(index / name) == row['sha256']
    bound = plan['bounds']; bm = read(checked(bound['manifest'])); ba = read(checked(bound['independent_audit']))
    assert ba['status'] == 'passed' and ba['manifest_sha256'] == bound['manifest']['sha256']
    assert ba['source_sha256'] == plan['source_sha256'] and ba['index_identity'] == plan['index_identity']
    assert ba['weights_sha256'] == bound['weights']['sha256']
    weights = [int(v) for v in checked(bound['weights']).read_text().split()]
    assert len(weights) == 993 and set(weights) == {0, 1} and weights.count(0) == 75
    tables = {}
    for item in bound['tables']:
        path = checked(item); length = int(path.stem[-1]); table = {}
        for line in path.read_text().splitlines():
            position, cp, upper = map(int, line.split('\t'))
            assert (position, chr(cp)) not in table
            table[position, chr(cp)] = upper
        assert next(r for r in ba['tables'] if r['core_length'] == length)['table_sha256'] == item['sha256']
        tables[length] = table
    inputs = read(checked(plan['inputs'])); domains, catalog = {}, {}
    for row in inputs['domains']:
        mpath = checked(row['manifest']); m = read(mpath); length = m['core_length']
        for name, expected in m['files'].items():
            assert sha(mpath.parent / name) == expected['sha256']
        alphabet = ''.join((mpath.parent / 'alphabet.txt').read_text(encoding='utf-8').splitlines())
        assert decode(m['alphabet_hex']) == alphabet and 'x' in alphabet and 'z' in alphabet
        assert set(tables[length]) == {(i, c) for i in range(length) for c in alphabet}
        domains[length] = {'alphabet': alphabet, 'path': mpath.parent / 'alphabet.txt',
            'table': next(Path(r['path']) for r in bound['tables'] if Path(r['path']).stem == f'effective-L{length}')}
        for line in (mpath.parent / 'anchors.tsv').read_text(encoding='utf-8').splitlines():
            tid, target = line.split('\t'); key = f'L{length}-T{len(target)}-{int(tid)}'
            assert key not in catalog
            catalog[key] = {'case_id': key, 'core_length': length, 'target_id': int(tid), 'target': target}
    assert len(catalog) == plan['full_catalog_anchor_count'] == 116350
    assert plan['benchmark_cases'] == read(checked(plan['benchmark_selection']))['cases']
    shared = ROOT / 'outputs/global-deepcut-max8/coverage-cache.sqlite'
    assert sha(shared) == plan['original_cache_sha256_at_start'] == plan['baseline_snapshot']['sha256']
    cache_path = folder / 'scores.sqlite'; cache_hash = sha(cache_path)
    assert cache_path.stat().st_size <= plan['cache_main_file_limit_bytes']
    scores = readonly(cache_path); baseline = readonly(checked(plan['baseline_snapshot']))
    meta = lambda db: {r['key']: json.loads(r['value']) for r in db.execute('SELECT * FROM metadata')}
    score_meta, baseline_meta = meta(scores), meta(baseline)
    assert score_meta.pop('cache_format') == 'anchor-score-cache-v1' and score_meta == baseline_meta
    assert baseline_meta['source_sha256'] == plan['source_sha256']
    assert baseline_meta['index_identity'] == plan['index_identity']
    baseline_score = cached_score('maras', scores, baseline)
    assert state['baseline'] == baseline_score and baseline_score['coverage_count'] == 154
    best = baseline_score; anchors = {}; saved_samples = {}; all_rows = {}; chunks = []; total = 0
    for receipt_ref in state['receipts']:
        receipt_path = checked(receipt_ref); r = read(receipt_path)
        assert r['format'] == 'anchor-filtered-no-xz-chunk-v1' and r['plan_sha256'] == plan_hash
        assert r['count_only'] is False and r['case'] == catalog[r['case_id']]
        case = r['case']; length = case['core_length']; d = domains[length]
        before = anchors.get(r['case_id'], {'cursor': 0, 'complete': False})
        assert not before['complete'] and r['start_cursor'] == before['cursor']
        n = r['native_summary']; check_native(n, case, d['alphabet'], tables[length], before['cursor'], False)
        assert r['next_cursor'] == n['next_cursor'] and r['complete'] == n['complete']
        assert r['scored_survivors'] == n['survivor_count'] == sum(r['score_cache_kinds'].values())
        expected = [plan['native']['path'], '--target-hex', case['target'].encode().hex(),
            '--alphabet', str(d['path']), '--character-bounds', str(d['table']), '--core-length', str(length),
            '--cursor', str(r['start_cursor']), '--max-survivors', str(n['max_survivors']),
            '--max-paths', str(n['max_paths']), '--seconds', str(n['seconds_limit'])]
        assert r['command'] == expected
        replay = expected.copy()
        replay[replay.index('--max-survivors') + 1] = '100000'
        replay[replay.index('--max-paths') + 1] = str(max(1, n['new_paths'] + 1))
        replay[replay.index('--seconds') + 1] = '30'
        if not n['complete']:
            replay += ['--end-cursor', str(n['next_cursor'])]
        rerun = invoke(replay); check_native(rerun, case, d['alphabet'], tables[length], r['start_cursor'], False)
        for key in COUNTERS:
            assert rerun[key] == n[key], (r['case_id'], key, rerun[key], n[key])
        assert not n['complete'] or rerun['complete']
        assert digest(rerun['survivors']) == r['survivor_digest']
        rows = [cached_score(decode(v['raw_hex']), scores, baseline) for v in rerun['survivors']]
        assert digest(rows) == r['score_digest']
        previous_best = best
        for row in rows:
            raw = row['raw']
            assert raw not in all_rows or all_rows[raw] == row
            all_rows[raw] = row
            assert sum(weights[q] for q in row['prompt_ids']) <= min(tables[length][i, c] for i, c in enumerate(row['core']))
            if row['coverage_count'] > best['coverage_count']:
                best = row
        sample = sorted(rows, key=lambda row: hashlib.sha256(row['raw'].encode()).digest())[:3]
        if best != previous_best and best not in sample:
            sample.append(best)
        assert r['audit_samples'] == sample and r['best_after'] == best
        for row in sample:
            saved_samples[row['raw']] = row
        anchors[r['case_id']] = {'cursor': r['next_cursor'], 'complete': r['complete']}
        total += len(rows)
        chunks.append({'receipt': receipt_ref, 'case_id': r['case_id'], 'start': r['start_cursor'],
                       'next': r['next_cursor'], 'complete': r['complete'], 'scores_reconstructed': len(rows)})
    assert state['anchors'] == anchors and state['best'] == best
    assert state['whole_domain_complete'] == (sum(v['complete'] for v in anchors.values()) == len(catalog))
    scores.close(); baseline.close()
    print(json.dumps({'replayed_chunks': len(chunks), 'score_rows_reconstructed': total}), flush=True)

    # Independently recheck four complete generation-only measurements; these do not advance state.
    counts = read(folder / 'counts-summary.json'); assert checked(counts['plan']) == plan_path
    count_rows = []; count_replayed = []
    selected_count_cases = {plan['benchmark_cases'][i]['case_id'] for i in (0, 9, 10, 19)}
    for item in counts['receipts']:
        r = read(checked(item)); case = catalog[r['case']['case_id']]; length = case['core_length']; d = domains[length]
        assert r['plan_sha256'] == plan_hash and r['case'] == case
        n = r['native']; check_native(n, case, d['alphabet'], tables[length], 0, True)
        assert '--count-only' in r['command'] and n['complete']
        if case['case_id'] in selected_count_cases:
            rerun = invoke(r['command']); check_native(rerun, case, d['alphabet'], tables[length], 0, True)
            assert rerun['complete']
            for key in COUNTERS:
                assert rerun[key] == n[key]
            count_replayed.append(case['case_id'])
        count_rows.append({'case_id': case['case_id'], 'survivors': n['survivor_count'], 'receipt': item})
    assert {r['case_id'] for r in count_rows} == {r['case_id'] for r in plan['benchmark_cases']}

    # Fresh independent original-index read. Full banks, including x/z targets, remain intact.
    buckets = defaultdict(list)
    for target_id, target, qids in records(index, metadata):
        if 3 <= len(target) <= 10:
            buckets[len(target)].append((target_id, target, sum(1 << q for q in qids)))
    domains_by_length = {}
    for length in (4, 7, 8):
        radius = 1 if length == 4 else 2
        domain = [r for n in range(length - radius, length + radius + 1) for r in buckets[n]]
        domains_by_length[length] = (domain, [r[1] for r in domain])
    ranked = sorted(saved_samples.values(), key=lambda r: hashlib.sha256(('audit:' + r['raw']).encode()).digest())[:64]
    checks = {r['raw']: r for r in ranked}; checks['maras'] = baseline_score; checks[best['raw']] = best
    rescored = []
    for row in checks.values():
        domain, words = domains_by_length[len(row['core'])]; mask, matched = 0, 0
        for _, distance, i in process.extract_iter(row['core'], words,
                scorer=DamerauLevenshtein.distance, score_cutoff=row['budget']):
            mask |= domain[i][2]; matched += 1
        actual = score_record(row['raw'], mask, matched)
        assert actual == row, row['raw']
        rescored.append({'raw': row['raw'], 'coverage_count': row['coverage_count'], 'matched_target_count': matched})
    print(json.dumps({'full_index_queries_independently_rescored': len(rescored)}), flush=True)

    triangle_path = folder / 'triangle-bounds.json'; triangle = read(triangle_path)
    assert checked(triangle['plan']) == plan_path and checked(triangle['original20_case_plan']) == checked(plan['benchmark_selection'])
    checked(triangle['implementation']); checked(triangle['distance_implementation']['binary'])
    assert triangle['source_sha256'] == plan['source_sha256'] and triangle['index_identity'] == plan['index_identity']
    assert triangle['all_answers_including_xz_retained'] and triangle['generated_variants'] == triangle['scored_guesses'] == 0
    triangle_rows = []
    assert len(triangle['cases']) == 20
    for row in triangle['cases']:
        case = catalog[row['case_id']]; length = case['core_length']; domain, words = domains_by_length[length]
        assert row['anchor_target'] == case['target'] and row['target_id'] == case['target_id']
        assert row['eligible_target_lengths'] == [length - 2, length + 2]
        assert row['global_targets_checked'] == len(domain)
        mask, matched, histogram, h = 0, 0, Counter(), hashlib.sha256()
        for _, dist, i in process.extract_iter(case['target'], words,
                scorer=DamerauLevenshtein.distance, score_cutoff=4):
            tid, _, postings = domain[i]; mask |= postings; matched += 1; histogram[dist] += 1
            h.update(struct.pack('<IB', tid, dist))
        assert ids(mask) == row['prompt_ids'] and mask.to_bytes(125, 'little').hex() == row['prompt_mask_hex']
        assert matched == row['targets_within_distance4'] and {str(k): v for k, v in histogram.items()} == row['target_distance_histogram']
        assert h.hexdigest() == row['matched_target_id_distance_sha256']
        assert mask.bit_count() == row['whole_anchor_ball_coverage_upper_bound']
        assert row['closes_against_improvement_on154'] == (mask.bit_count() <= 154)
        triangle_rows.append({'case_id': row['case_id'], 'upper': mask.bit_count(), 'closes': mask.bit_count() <= 154})
    assert {r['case_id'] for r in triangle_rows} == {r['case_id'] for r in plan['benchmark_cases']}
    assert sum(r['closes'] for r in triangle_rows) == triangle['closed_anchor_count']
    assert sha(cache_path) == cache_hash and sha(shared) == plan['original_cache_sha256_at_start']
    assert state_path.read_bytes() == state_bytes and sha(plan_path) == plan_hash
    snapshot = output.with_suffix('.state.json'); snapshot.write_bytes(state_bytes)
    result = {'status': 'passed', 'created_utc': datetime.now(timezone.utc).isoformat(),
        'implementation': ref(__file__), 'independent_binary_reader': ref(ROOT / 'scripts/validate_anchor_benchmark.py'),
        'plan': ref(plan_path), 'state_sha256': state_hash, 'state_snapshot': ref(snapshot),
        'native_audit': plan['native_audit'], 'controller_cache_tests': ref(tests_path),
        'source_sha256': plan['source_sha256'], 'index_identity': plan['index_identity'],
        'chunks': chunks, 'replayed_chunks': len(chunks), 'score_rows_reconstructed': total,
        'distinct_scored_inputs': len(all_rows), 'saved_samples_available': len(saved_samples),
        'independent_full_index_rescores': rescored, 'independent_full_index_rescore_count': len(rescored),
        'whole_anchor_count_measurements': count_rows, 'count_only_cases_replayed': count_replayed,
        'triangle_receipt': ref(triangle_path), 'triangle_cases_independently_recomputed': triangle_rows,
        'triangle_closed_balls': sum(r['closes'] for r in triangle_rows),
        'anchors_touched': len(anchors), 'anchors_completed_by_scored_search': sum(v['complete'] for v in anchors.values()),
        'catalog_anchors': len(catalog), 'best': best, 'whole_domain_complete': state['whole_domain_complete'],
        'survivor_cache': ref(cache_path), 'survivor_cache_bytes': cache_path.stat().st_size,
        'baseline_snapshot': plan['baseline_snapshot'], 'original_cache_sha256_unchanged': sha(shared),
        'elapsed_seconds': time.perf_counter() - started,
        'scope': 'Every saved candidate interval replayed exactly, all score digests reconstructed from identity-pinned retained cache rows, and bounded deterministic saved witnesses independently rescored against the full index. All20 triangle bounds independently recomputed; triangle closures were not applied to search state. The pilot does not complete the116350-anchor restricted universe or improve any unrestricted global bound.'}
    output.write_text(json.dumps(result, ensure_ascii=True, indent=2) + '\n', encoding='utf-8')
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=Path, default=BASE)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = audit(args.directory.resolve(), args.output.resolve())
    print(json.dumps({key: result[key] for key in ('status', 'replayed_chunks', 'distinct_scored_inputs',
        'independent_full_index_rescore_count', 'triangle_closed_balls', 'elapsed_seconds')}))
