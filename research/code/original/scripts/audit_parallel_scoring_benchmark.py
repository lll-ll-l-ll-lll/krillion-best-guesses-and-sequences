"""Read-only identity, digest, shard and arithmetic audit; no scoring rerun."""
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import statistics

ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / 'outputs/global-search-max8/parallel-scoring-benchmark-001'


def read(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def sha(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(4*1024*1024), b''):
            h.update(block)
    return h.hexdigest()


def ref(path):
    return {'path': str(Path(path).resolve()), 'sha256': sha(path)}


def checked(binding):
    path = Path(binding['path']); assert sha(path) == binding['sha256'], path
    return path


def close(a, b):
    assert math.isfinite(a) and math.isclose(a, b, rel_tol=1e-12, abs_tol=1e-12), (a, b)


def digest(rows):
    text = ''.join(str(row['candidate_id']) + '\t' + row['raw'] + '\t' + row['mask_hex'] + '\t' +
                   str(row['matched_target_count']) + '\n' for row in sorted(rows, key=lambda r: r['candidate_id']))
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def main():
    result_path = FOLDER / 'result.json'; initial = sha(result_path); result = read(result_path)
    plan_path = checked(result['plan']); plan = read(plan_path)
    assert result['format'] == plan['format'] == 'parallel-scoring-benchmark-v1'
    assert result['status'] == 'benchmark_complete' and result['new_candidates_evaluated'] == 0
    assert result['saved_scores_and_caches_unchanged'] is True
    assert plan['logical_processors'] == 8 and plan['trial_order'] == [1, 2, 4, 8, 8, 4, 2, 1]
    for key in ('implementation', 'scorer', 'direct_scorer_implementation'):
        checked(plan[key])
    source_audit = read(checked(plan['source_audit'])); assert source_audit['status'] == 'passed'
    source_paths = [checked(row) for row in plan['source_bindings']]
    source_result_path = next(p for p in source_paths if p.name == 'result.json')
    source_result = read(source_result_path)
    assert source_audit['result']['sha256'] == sha(source_result_path)
    score_path = next(p for p in source_paths if p.name == 'scores.jsonl')
    assert source_result['evidence']['scores']['sha256'] == sha(score_path)
    metadata_path = checked(plan['index_metadata']); metadata = read(metadata_path)
    for key in ('source_sha256', 'index_identity', 'model_version'):
        assert source_result[key] == metadata[key]
    for binding in plan['index_files']:
        path = checked(binding)
        assert metadata['files'][path.name]['sha256'] == binding['sha256']
    source_rows = [json.loads(line) for line in score_path.read_text(encoding='utf-8').splitlines() if line]
    assert len(source_rows) == 10000
    groups = {}
    for length in (7, 8):
        possible = [r for r in source_rows if r['core_length'] == length]
        groups[length] = sorted(possible, key=lambda r: hashlib.sha256(
            ('parallel-scoring-001:' + r['raw']).encode('utf-8')).digest())[:512]
    pairs = list(zip(groups[7], groups[8])); selected = [r for pair in pairs for r in pair]
    assert len(selected) == len({r['candidate_id'] for r in selected}) == plan['candidate_count'] == 1024
    assert plan['candidate_ids'] == [r['candidate_id'] for r in selected]
    assert plan['core_length_counts'] == {'7': 512, '8': 512} and plan['expected_digest'] == digest(selected)
    for row in selected:
        assert row['budget'] == 2 and len(bytes.fromhex(row['mask_hex'])) == 125
        assert int(row['mask_hex'][-2:], 16) <= 1  # prompt domain is0..992
        mask = int.from_bytes(bytes.fromhex(row['mask_hex']), 'little')
        assert mask.bit_count() == row['coverage_count'] == len(row['prompt_ids'])
        assert mask == sum(1 << q for q in row['prompt_ids'])
    trials = []; digests_checked = 0; timed = 0; warmups = 0
    assert len(result['trials']) == 8
    for trial_id, (binding, worker_count) in enumerate(zip(result['trials'], plan['trial_order'])):
        trial = read(checked(binding)); trials.append(trial)
        assert trial['status'] == 'passed' and trial['trial_id'] == trial_id and trial['workers'] == worker_count
        assert trial['candidate_count'] == 1024 and trial['validated_every_result'] is True
        assert trial['cache_reuse'] is False
        assert trial['available_ram_bytes_before'] >= (1536 + 350*worker_count)*1024**2
        assert trial['startup_and_warmup_seconds'] > 0 and trial['scoring_seconds'] > 0
        assert trial['end_to_end_seconds'] >= trial['startup_and_warmup_seconds'] + trial['scoring_seconds']
        assert [r['worker_id'] for r in trial['ready']] == list(range(worker_count))
        assert [r['worker_id'] for r in trial['worker_results']] == list(range(worker_count))
        covered = []; cpu = 0.0
        for worker_id in range(worker_count):
            shard = [row for pair in pairs[worker_id::worker_count] for row in pair]
            assert Counter(r['core_length'] for r in shard) == {7: 512//worker_count, 8: 512//worker_count}
            assert [r['core_length'] for r in shard[:2]] == [7, 8]
            covered.extend(r['candidate_id'] for r in shard)
            saved = trial['worker_results'][worker_id]; ready = trial['ready'][worker_id]
            assert saved['event'] == 'done' and ready['event'] == 'ready'
            assert saved['candidate_count'] == len(shard) and saved['result_digest'] == digest(shard)
            assert 0 < saved['wall_seconds'] <= trial['scoring_seconds']
            assert 0 < ready['load_and_warmup_seconds'] <= trial['startup_and_warmup_seconds']
            assert saved['python_cpu_seconds'] >= 0 and saved['native_cpu_seconds'] > 0
            cpu += saved['python_cpu_seconds'] + saved['native_cpu_seconds']
            digests_checked += 1; timed += len(shard); warmups += 2
        assert sorted(covered) == sorted(plan['candidate_ids'])
        close(trial['scoring_cpu_seconds_all_workers'], cpu)
        close(trial['average_cpu_cores_used_in_scoring'], cpu/trial['scoring_seconds'])
        close(trial['logical_cpu_capacity_fraction'], cpu/trial['scoring_seconds']/8)
        close(trial['scoring_candidates_per_second'], 1024/trial['scoring_seconds'])
        close(trial['end_to_end_candidates_per_second'], 1024/trial['end_to_end_seconds'])
    baseline = next(r for r in result['summary'] if r['workers'] == 1)
    summaries = []
    assert [r['workers'] for r in result['summary']] == [1, 2, 4, 8]
    for summary in result['summary']:
        group = [r for r in trials if r['workers'] == summary['workers']]
        assert len(group) == summary['completed_trials'] == 2
        scoring = statistics.mean(r['scoring_seconds'] for r in group)
        end_to_end = statistics.mean(r['end_to_end_seconds'] for r in group)
        close(summary['mean_scoring_seconds'], scoring)
        close(summary['mean_end_to_end_seconds'], end_to_end)
        close(summary['scoring_candidates_per_second'], 1024/scoring)
        close(summary['mean_cpu_cores_used'], statistics.mean(r['average_cpu_cores_used_in_scoring'] for r in group))
        close(summary['scoring_speedup'], baseline['mean_scoring_seconds']/scoring)
        close(summary['end_to_end_speedup'], baseline['mean_end_to_end_seconds']/end_to_end)
        summaries.append(summary)
    assert timed == 8192 and warmups == 60 and digests_checked == 30
    native_source = ROOT / 'scripts/global_deepcut_scorer.rs'
    text = native_source.read_text(encoding='utf-8')
    assert 'for line in io::stdin().lock().lines()' in text
    assert 'let result=index.query(&core,budget)' in text
    assert 'for target in targets' in text and 'rayon' not in text and 'thread::' not in text
    assert sha(result_path) == initial
    for binding in plan['source_bindings']: checked(binding)
    receipt = {'status': 'passed', 'created_utc': datetime.now(timezone.utc).isoformat(),
        'implementation': ref(Path(__file__).resolve()), 'result': ref(result_path), 'plan': ref(plan_path),
        'source_audit': plan['source_audit'], 'native_source_reviewed': ref(native_source),
        'fixed_selected_queries': 1024, 'balanced_core_lengths': {'7': 512, '8': 512},
        'trials': 8, 'worker_shard_digests_checked': digests_checked,
        'timed_comparisons_accounted': timed, 'additional_warmup_comparisons_accounted': warmups,
        'new_scoring_performed_by_auditor': 0, 'new_candidates_evaluated': 0,
        'source_and_cache_bindings_unchanged': True, 'summary_arithmetic_verified': summaries,
        'static_review': 'Native query scans eligible targets serially and its stdin loop completes each query before reading the next. DirectScorer submits one request then waits for its response. Benchmark creates independent Python/Rust pairs, balances each shard by length, gates timing after load/warmup, captures child CPU before close, and includes cleanup in end-to-end time.',
        'scope': 'Independent readback verifies frozen identities, deterministic selection and all30 shard digests representing8192 timed outputs, plus recorded CPU/throughput/speedup arithmetic. It does not rerun scoring or independently measure wall/CPU clocks. Sixty additional warmup comparisons are accounted from the validated worker protocol. CPU excludes controller and other applications. Two warm-filesystem trials per configuration do not establish a universal scaling factor; no peak RAM measurement is claimed.'}
    output = FOLDER / 'validation.json'; assert not output.exists()
    output.write_text(json.dumps(receipt, ensure_ascii=True, indent=2)+'\n', encoding='utf-8')
    print(json.dumps({'status': 'passed', 'validation_sha256': sha(output), 'timed': timed, 'warmups': warmups}))


if __name__ == '__main__':
    main()
