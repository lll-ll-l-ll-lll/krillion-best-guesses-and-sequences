"""Independent final audit of the seven-worker promising-candidate batch."""
import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import statistics
import struct
import time

from rapidfuzz import process
from rapidfuzz.distance import DamerauLevenshtein
from audit_positional_candidate_pilot import (ROOT, checked, read, sha, ref, read_db, jsonl,
    check_score, canonical_digest, brief_score)
from audit_parallel_promising_inputs import BASE, candidates_checked
from validate_anchor_benchmark import records


def equal_float(actual, expected):
    assert math.isfinite(actual) and math.isclose(actual, expected, rel_tol=1e-12, abs_tol=1e-12)


def audit(folder, output):
    began = time.perf_counter(); assert not output.exists()
    result_path = folder/'result.json'; result_hash = sha(result_path); result = read(result_path)
    plan_path = checked(result['evidence']['score_plan']); plan = read(plan_path); plan_hash = sha(plan_path)
    assert result['format'] == plan['format'] == 'parallel-promising-batch-v1'
    assert result['status'] == 'scoring_complete' and result['workers'] == plan['workers'] == 7
    assert not result['whole_domain_complete'] and not result['whole_domain_optimality_proven']
    assert plan['chunk_size'] == 448 and plan['task_size'] == 32
    candidates_path = checked(result['evidence']['candidates']); candidates = jsonl(candidates_path)
    candidates_checked(candidates)
    generation_path = checked(result['evidence']['generation']); generation = read(generation_path)
    assert checked(plan['generation']) == generation_path and checked(plan['candidates']) == candidates_path
    generation_audit_path = folder/'validation/generation-independent.json'; ga = read(generation_audit_path)
    assert ga['status'] == 'passed' and ga['generation_sha256'] == sha(generation_path)
    assert ga['candidates_sha256'] == sha(candidates_path)
    metadata_path = checked(plan['index_metadata']); metadata = read(metadata_path); index = metadata_path.parent
    for field in ('source_sha256', 'index_identity', 'model_version'):
        assert result[field] == generation[field] == plan[field] == metadata[field]
    assert plan['rules'] == generation['rules'] == metadata['rules']
    assert plan['prompt_count'] == result['prompt_count'] == 993
    for name, item in metadata['files'].items(): assert sha(index/name) == item['sha256']
    for item in plan['implementations']: checked(item)
    native = checked(plan['native'])
    prior_hashes = {str(checked(item)): item['sha256'] for item in plan['prior_immutable_files']}
    test_refs = {}
    for name in ('controller-tests.json', 'pool-tests.json'):
        path = folder/'validation'/name; tests = read(path); assert tests['status'] == 'passed'
        test_refs[name] = ref(path)
        for file, expected in tests.get('bindings', {}).items():
            if isinstance(expected, dict): checked(expected)
            else: assert sha(ROOT/file) == expected
    expected_identity = {k: metadata[k] for k in ('source_sha256', 'index_identity', 'model_version', 'rules', 'prompt_count')}
    expected_identity.update(engine_sha256=sha(native), max_raw_length=8)
    scores_path = checked(result['evidence']['scores']); scores = jsonl(scores_path)
    assert len(scores) == result['candidate_count'] == 10000
    flattened = []; elapsed = 0.0; cumulative_queries = Counter(); cumulative_tasks = Counter()
    worker_identities = None; session = None; snapshots = []
    assert len(result['evidence']['chunks']) == 23
    for call, binding in enumerate(result['evidence']['chunks'], 1):
        chunk = read(checked(binding)); start = (call-1)*448; end = min(start+448, 10000)
        assert chunk['format'] == plan['format'] and chunk['plan_sha256'] == plan_hash
        assert chunk['configured_workers'] == 7 and (chunk['start'], chunk['end']) == (start, end)
        assert len(chunk['scores']) == end-start and chunk['candidate_digest'] == canonical_digest(candidates[start:end])
        if session is None: session = chunk['session_id']
        assert chunk['session_id'] == session, 'This final receipt validates one persistent production session'
        pool = chunk['pool_stats']; assert pool['pool_version'] == 'persistent-deepcut-pool-v1'
        assert pool['workers'] == 7 and pool['task_size'] == 32 and pool['identity'] == expected_identity
        assert not pool['closed'] and not pool['broken'] and pool['failed_call_count'] == 0
        assert pool['score_call_count'] == pool['successful_call_count'] == call
        assert pool['available_ram_bytes_before'] >= pool['required_available_ram_bytes']
        current_ids = {r['worker_id']: (r['python_pid'], r['native_pid']) for r in pool['worker_stats']}
        assert sorted(current_ids) == list(range(7))
        assert len({p[0] for p in current_ids.values()}) == len({p[1] for p in current_ids.values()}) == 7
        if worker_identities is None: worker_identities = current_ids
        assert current_ids == worker_identities
        assert pool['python_pids'] == [current_ids[w][0] for w in range(7)]
        assert pool['native_pids'] == [current_ids[w][1] for w in range(7)]
        current_queries = Counter()
        for row, candidate in zip(chunk['scores'], candidates[start:end]):
            check_score(row, candidate)
            assert row['cache_hit'] is False and row['cache_kind'] is None
            assert current_ids[row['worker_id']] == (row['python_pid'], row['native_pid'])
            current_queries[row['worker_id']] += 1
        current_tasks = Counter()
        for i in range(0, len(chunk['scores']), 32):
            task = chunk['scores'][i:i+32]; owners = {r['worker_id'] for r in task}
            assert len(owners) == 1; current_tasks[next(iter(owners))] += 1
        last = pool['last_call']
        assert last['call_id'] == call and last['status'] == 'complete' and last['error'] is None
        assert last['input_count'] == last['returned_query_count'] == chunk['fresh_worker_results'] == end-start
        assert last['task_count'] == last['completed_task_count'] == math.ceil((end-start)/32)
        assert chunk['elapsed_seconds'] >= last['elapsed_seconds'] > 0
        for worker in last['workers']:
            w = worker['worker_id']
            assert worker['query_count'] == current_queries[w] and worker['task_count'] == current_tasks[w]
        cumulative_queries.update(current_queries); cumulative_tasks.update(current_tasks)
        for worker in pool['worker_stats']:
            w = worker['worker_id']; ready = worker['ready']
            assert worker['query_count'] == cumulative_queries[w] and worker['task_count'] == cumulative_tasks[w]
            assert ready['identity'] == expected_identity and ready['private_metadata_only'] is True
            assert ready['native_ready']['target_count'] == metadata['target_count']
            assert (ready['python_pid'], ready['native_pid']) == current_ids[w] and ready['worker_id'] == w
            equal_float(worker['native_scoring_cpu_seconds'], max(0, worker['native_cpu_seconds']-worker['native_startup_cpu_seconds']))
        assert pool['query_count'] == pool['returned_query_count'] == end
        assert pool['task_count'] == sum(cumulative_tasks.values())
        if call == 1:
            checked(pool['bindings']['index_metadata']); checked(pool['bindings']['native'])
            for item in pool['bindings']['index_files'].values(): checked(item)
        flattened.extend(chunk['scores']); elapsed += chunk['elapsed_seconds']
        snapshots.append({'call': call, 'start': start, 'end': end, 'worker_query_counts': dict(current_queries), 'receipt': binding})
    assert flattened == scores and sum(cumulative_queries.values()) == 10000 and sum(cumulative_tasks.values()) == 313
    assert set(cumulative_queries) == set(range(7)) and all(v > 0 for v in cumulative_queries.values())
    equal_float(result['score_stage_seconds'], elapsed)
    equal_float(result['score_rows_per_second'], 10000/elapsed)
    assert result['fresh_scores_in_receipts'] == 10000 and result['cache_reuses_in_receipts'] == 0
    assert len(result['evidence']['runs']) == 1
    run = read(checked(result['evidence']['runs'][0]))
    assert run['session_id'] == session and run['plan_sha256'] == plan_hash
    assert run['workers'] == 7 and run['new_chunks'] == 23 and run['completed_candidates'] == 10000
    assert run['pool_closed'] and run['prior_caches_unchanged']
    equal_float(result['session_elapsed_seconds_including_pool_lifecycle'], run['elapsed_seconds'])
    assert run['elapsed_seconds'] > elapsed
    final_pool = run['pool_shutdown_stats']
    assert final_pool['closed'] and not final_pool['broken']
    assert final_pool['query_count'] == final_pool['returned_query_count'] == 10000
    assert final_pool['task_count'] == 313 and final_pool['successful_call_count'] == 23
    for worker in final_pool['worker_stats']:
        w = worker['worker_id']; assert (worker['python_pid'], worker['native_pid']) == worker_identities[w]
        assert worker['query_count'] == cumulative_queries[w] and worker['task_count'] == cumulative_tasks[w]
        assert worker['cleanup']['python_exited'] and worker['cleanup']['native_exited']
        assert not worker['cleanup']['forced'] and worker['cleanup']['python_exitcode'] == 0
    cache_path = folder/'scores.sqlite'; cache_hash = sha(cache_path); db = read_db(cache_path)
    meta = {r['key']: json.loads(r['value']) for r in db.execute('SELECT * FROM metadata')}
    assert meta.pop('cache_format') == 'anchor-score-cache-v1' and meta == expected_identity
    assert cache_path.stat().st_size <= plan['cache_limit_bytes'] == 50*1024*1024
    assert db.execute('SELECT count(*) FROM scores').fetchone()[0] == 10000
    for row in scores:
        saved = db.execute('SELECT * FROM scores WHERE core=? AND budget=2', (row['core'],)).fetchone()
        assert saved is not None and bytes(saved['mask']).hex() == row['mask_hex']
        assert saved['matched_target_count'] == row['matched_target_count']
        assert saved['compute_seconds'] == row['original_compute_seconds'] and saved['native_seconds'] == row['original_native_seconds']
        core = row['core'].encode(); data = struct.pack('<II', len(core), 2)+core+bytes(saved['mask'])
        data += struct.pack('<Qdd', saved['matched_target_count'], saved['compute_seconds'], saved['native_seconds'])
        assert hashlib.sha256(data).digest() == bytes(saved['checksum'])
    db.close()
    ranked = sorted(scores, key=lambda r: (-r['coverage_count'], r['raw']))
    assert ranked[:20] == result['top_20'] and ranked[0] == result['batch_best']
    assert result['above_incumbent'] == sum(r['coverage_count'] > 154 for r in scores)
    baseline = result['baseline']; assert (baseline['raw'], baseline['core'], baseline['budget']) == ('maras', 'mara', 1)
    assert baseline['coverage_count'] == 154
    assert result['best_known'] == (ranked[0] if ranked[0]['coverage_count'] > 154 else baseline)
    for group in result['per_core_length']:
        rows = [r for r in ranked if r['core_length'] == group['core_length']]; counts = [r['coverage_count'] for r in rows]
        assert group['candidate_count'] == len(rows) and group['best'] == rows[0]
        assert group['mean_coverage'] == statistics.mean(counts) and group['median_coverage'] == statistics.median(counts)
        assert group['at_least_100'] == sum(c >= 100 for c in counts) and group['above_incumbent'] == sum(c > 154 for c in counts)
    print(json.dumps({'all_scores_verified': 10000, 'persistent_workers_verified': 7}), flush=True)
    selected = {r['raw']: r for r in ranked[:10]}
    sample = sorted(scores, key=lambda r: hashlib.sha256(('parallel-promising-audit-002:'+r['raw']).encode()).digest())[:40]
    selected.update({r['raw']: r for r in sample})
    supplements = []
    for worker_id in range(7):
        if not any(r['worker_id'] == worker_id for r in selected.values()):
            row = min((r for r in scores if r['worker_id'] == worker_id), key=lambda r: hashlib.sha256(r['raw'].encode()).digest())
            selected[row['raw']] = row; supplements.append(row['candidate_id'])
    selected['maras'] = baseline
    buckets = defaultdict(list)
    for _, target, qids in records(index, metadata):
        if 3 <= len(target) <= 10: buckets[len(target)].append((target, sum(1 << q for q in qids)))
    domains = {}
    for length, budget in ((4, 1), (7, 2), (8, 2)):
        domain = [row for n in range(length-budget, length+budget+1) for row in buckets[n]]
        domains[length] = domain, [r[0] for r in domain]
    rescored = []; covered_workers = set()
    for row in selected.values():
        domain, words = domains[len(row['core'])]; mask = matched = 0
        for _, distance, i in process.extract_iter(row['core'], words, scorer=DamerauLevenshtein.distance, score_cutoff=row['budget']):
            mask |= domain[i][1]; matched += 1
        actual = brief_score(row['raw'], row['core'], row['budget'], mask, matched)
        assert all(row[k] == v for k, v in actual.items()), row['raw']
        actual['worker_id'] = row.get('worker_id')
        if row.get('worker_id') is not None: covered_workers.add(row['worker_id'])
        rescored.append(actual)
    assert covered_workers == set(range(7))
    assert sha(cache_path) == cache_hash and sha(result_path) == result_hash
    assert all(sha(path) == expected for path, expected in prior_hashes.items())
    receipt = {'status': 'passed', 'created_utc': datetime.now(timezone.utc).isoformat(),
        'implementation': ref(__file__), 'independent_helpers': [ref(ROOT/'scripts/audit_positional_candidate_pilot.py'),
            ref(ROOT/'scripts/audit_parallel_promising_inputs.py'), ref(ROOT/'scripts/validate_anchor_benchmark.py')],
        'result': ref(result_path), 'score_plan': ref(plan_path), 'generation_audit': ref(generation_audit_path),
        'tests': test_refs, 'candidate_count': 10000, 'source_sha256': metadata['source_sha256'],
        'index_identity': metadata['index_identity'], 'all_scores_masks_and_cache_payloads_verified': True,
        'worker_identity_checks': {'session_id': session, 'persistent_worker_count': 7,
            'worker_identities': {str(w): {'python_pid': p[0], 'native_pid': p[1]} for w, p in worker_identities.items()},
            'query_counts': dict(cumulative_queries), 'task_counts': dict(cumulative_tasks),
            'calls': 23, 'tasks': 313, 'clean_shutdown_all_workers': True},
        'chunk_checks': snapshots, 'cache': ref(cache_path), 'cache_bytes': cache_path.stat().st_size,
        'prior_caches_unchanged': True, 'independent_full_index_rescore_count': len(rescored),
        'independent_full_index_rescores': rescored, 'production_workers_covered': sorted(covered_workers),
        'worker_coverage_supplement_candidate_ids': supplements,
        'rescore_selection': 'Baseline, top10 exact scores and40 fixed SHA256-ranked candidates; add a deterministic candidate only for any otherwise unrepresented production worker.',
        'batch_best': result['batch_best'], 'best_known': result['best_known'], 'elapsed_seconds': time.perf_counter()-began,
        'scope': 'Every saved candidate score, mask, chunk and retained checksum reconciled; all seven stable Python/native identities and their10000 queries/313tasks tracked across23 calls through clean shutdown. The listed subset is independently rescored over the full original index and covers every worker. This is not an independent all10000-query rescore, a rerun of performance timings, or a global optimality proof.'}
    output.write_text(json.dumps(receipt, ensure_ascii=True, indent=2)+'\n', encoding='utf-8')
    return receipt


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__); parser.add_argument('--directory', type=Path, default=BASE)
    parser.add_argument('--output', type=Path, required=True); args = parser.parse_args()
    result = audit(args.directory.resolve(), args.output.resolve())
    print(json.dumps({k: result[k] for k in ('status', 'candidate_count', 'independent_full_index_rescore_count', 'elapsed_seconds')}))
