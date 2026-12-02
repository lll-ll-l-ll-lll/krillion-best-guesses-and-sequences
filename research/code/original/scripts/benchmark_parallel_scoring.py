"""Fixed-input, cache-bypassing process-scaling benchmark; no new search."""
from __future__ import annotations

import argparse
import ctypes
from ctypes import wintypes
import hashlib
import json
import multiprocessing as mp
from pathlib import Path
import queue
import statistics
import time
import traceback

from anchor_score_cache import DirectScorer
from global_deepcut_cache import NATIVE, OUTPUT, ROOT, read, sha, utc

SOURCE = ROOT / 'outputs/global-search-max8/positional-candidates-no-xz-001'
DEST = ROOT / 'outputs/global-search-max8/parallel-scoring-benchmark-001'


def save(path, value):
    path = Path(path)
    temp = path.with_suffix(path.suffix + '.tmp')
    temp.write_text(json.dumps(value, indent=2) + '\n', encoding='utf-8')
    temp.replace(path)


def ref(path):
    return {'path': str(Path(path).resolve()), 'sha256': sha(path)}


class MemoryStatus(ctypes.Structure):
    _fields_ = [('length', wintypes.DWORD), ('load', wintypes.DWORD)] + [
        (name, ctypes.c_ulonglong) for name in ('total_phys', 'avail_phys', 'total_page', 'avail_page',
                                             'total_virtual', 'avail_virtual', 'avail_extended')]


def available_ram():
    value = MemoryStatus(); value.length = ctypes.sizeof(value)
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(value)):
        raise ctypes.WinError()
    return value.avail_phys


def native_cpu_seconds(pid):
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4
    kernel.GetProcessTimes.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = kernel.OpenProcess(0x1000, False, pid)
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        values = [wintypes.FILETIME() for _ in range(4)]
        if not kernel.GetProcessTimes(handle, *(ctypes.byref(v) for v in values)):
            raise ctypes.WinError(ctypes.get_last_error())
        return sum((v.dwHighDateTime << 32) + v.dwLowDateTime for v in values[2:]) / 10_000_000
    finally:
        kernel.CloseHandle(handle)


def canonical_digest(rows):
    h = hashlib.sha256()
    for row in sorted(rows, key=lambda r: r['candidate_id']):
        h.update(f"{row['candidate_id']}\t{row['raw']}\t{row['mask_hex']}\t{row['matched_target_count']}\n".encode())
    return h.hexdigest()


def retain_child_handle(pid):
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    handle = kernel.OpenProcess(0x1001, False, pid)  # Query and terminate this owned child only.
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    return handle


def release_child_handle(handle, terminate=False):
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    try:
        if terminate:
            kernel.TerminateProcess(handle, 1)
    finally:
        kernel.CloseHandle(handle)


def verify_score(result, expected):
    actual_mask = sum(1 << q for q in result['prompt_ids']).to_bytes(125, 'little').hex()
    if (result['core'] != expected['core'] or result['budget'] != 2
            or result['coverage_count'] != expected['coverage_count']
            or result['matched_target_count'] != expected['matched_target_count']
            or actual_mask != expected['mask_hex']):
        raise ValueError(f"Parallel score mismatch: {expected['candidate_id']}")
    return {'candidate_id': expected['candidate_id'], 'raw': result['raw'],
            'mask_hex': actual_mask, 'matched_target_count': result['matched_target_count']}


def worker(worker_id, rows, events, start_event, stop_event):
    scorer = None
    try:
        started = time.perf_counter()
        scorer = DirectScorer(OUTPUT / 'index', NATIVE, 60)
        scorer.engine.start()
        events.put({'event': 'started', 'worker_id': worker_id, 'native_pid': scorer.engine.process.pid})
        # One query at each core length primes the worker outside timed scoring.
        for row in rows[:2]:
            verify_score(scorer.score(row['raw']), row)
        events.put({'event': 'ready', 'worker_id': worker_id,
                    'load_and_warmup_seconds': time.perf_counter() - started})
        if not start_event.wait(120):
            raise TimeoutError('Controller did not start scoring')
        started = time.perf_counter()
        python_cpu = time.process_time()
        native_cpu = native_cpu_seconds(scorer.engine.process.pid)
        output = []
        for row in rows:
            if stop_event.is_set():
                raise RuntimeError('Benchmark cancelled')
            output.append(verify_score(scorer.score(row['raw']), row))
        result = {'event': 'done', 'worker_id': worker_id, 'candidate_count': len(output),
                  'wall_seconds': time.perf_counter() - started,
                  'python_cpu_seconds': time.process_time() - python_cpu,
                  'native_cpu_seconds': native_cpu_seconds(scorer.engine.process.pid) - native_cpu,
                  'result_digest': canonical_digest(output)}
        events.put(result)
        if not stop_event.wait(120):
            raise TimeoutError('Controller did not release worker')
    except BaseException:
        events.put({'event': 'error', 'worker_id': worker_id, 'traceback': traceback.format_exc()})
    finally:
        if scorer is not None:
            scorer.close()


def run_trial(context, rows_by_length, workers, trial_id):
    pairs = list(zip(rows_by_length[7], rows_by_length[8]))
    shards = [[row for pair in pairs[w::workers] for row in pair] for w in range(workers)]
    free = available_ram()
    required = (1536 + 350 * workers) * 1024**2
    if free < required:
        return {'status': 'skipped_memory_guard', 'trial_id': trial_id, 'workers': workers,
                'available_ram_bytes': free, 'required_available_ram_bytes': required}
    events = context.Queue(); start_event = context.Event(); stop_event = context.Event()
    processes = [context.Process(target=worker, args=(w, shard, events, start_event, stop_event))
                 for w, shard in enumerate(shards)]
    started = time.perf_counter(); ready = {}; done = {}; child_handles = {}; completed = False
    try:
        for process in processes:
            process.start()
        while len(ready) < workers:
            item = events.get(timeout=120)
            if item['event'] == 'started':
                child_handles[item['worker_id']] = retain_child_handle(item['native_pid'])
                continue
            if item['event'] == 'error':
                raise RuntimeError(item['traceback'])
            assert item['event'] == 'ready' and item['worker_id'] not in ready
            ready[item['worker_id']] = item
        startup_seconds = time.perf_counter() - started
        scoring_started = time.perf_counter(); start_event.set()
        while len(done) < workers:
            item = events.get(timeout=120)
            if item['event'] == 'error':
                raise RuntimeError(item['traceback'])
            assert item['event'] == 'done' and item['worker_id'] not in done
            w = item['worker_id']
            assert item['candidate_count'] == len(shards[w])
            assert item['result_digest'] == canonical_digest(shards[w])
            done[w] = item
        scoring_seconds = time.perf_counter() - scoring_started
        stop_event.set()
        for process in processes:
            process.join(timeout=60)
            assert process.exitcode == 0, f'Worker failed or did not stop: {process.exitcode}'
        end_to_end_seconds = time.perf_counter() - started
        completed = True
    finally:
        start_event.set(); stop_event.set()
        for handle in child_handles.values():
            release_child_handle(handle, terminate=not completed)
        for process in processes:
            if process.pid is not None:
                process.join(timeout=3)
                if process.is_alive():
                    process.terminate(); process.join(timeout=3)
        events.close(); events.join_thread()
    cpu_seconds = sum(r['native_cpu_seconds'] + r['python_cpu_seconds'] for r in done.values())
    count = sum(len(shard) for shard in shards)
    return {'status': 'passed', 'trial_id': trial_id, 'workers': workers, 'candidate_count': count,
            'available_ram_bytes_before': free, 'startup_and_warmup_seconds': startup_seconds,
            'scoring_seconds': scoring_seconds, 'end_to_end_seconds': end_to_end_seconds,
            'scoring_candidates_per_second': count / scoring_seconds,
            'end_to_end_candidates_per_second': count / end_to_end_seconds,
            'scoring_cpu_seconds_all_workers': cpu_seconds,
            'average_cpu_cores_used_in_scoring': cpu_seconds / scoring_seconds,
            'logical_cpu_capacity_fraction': cpu_seconds / scoring_seconds / mp.cpu_count(),
            'ready': [ready[w] for w in sorted(ready)], 'worker_results': [done[w] for w in sorted(done)],
            'validated_every_result': True, 'cache_reuse': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=DEST)
    args = parser.parse_args(); output = args.output.resolve()
    if output.exists():
        raise FileExistsError('Use a fresh benchmark directory')
    output.mkdir(parents=True)
    source_result = read(SOURCE / 'result.json')
    source_audit = read(SOURCE / 'validation/production-independent.json')
    assert source_audit['status'] == 'passed' and source_result['candidate_count'] == 10000
    assert sha(SOURCE / 'result.json') == source_audit['result']['sha256']
    assert sha(SOURCE / 'scores.jsonl') == source_result['evidence']['scores']['sha256']
    metadata = read(OUTPUT / 'index/metadata.json')
    assert all(source_result[k] == metadata[k] for k in ('source_sha256', 'index_identity', 'model_version'))
    source_rows = [json.loads(line) for line in (SOURCE / 'scores.jsonl').read_text().splitlines() if line]
    groups = {}
    for length in (7, 8):
        eligible = [r for r in source_rows if r['core_length'] == length]
        groups[length] = sorted(eligible, key=lambda r: hashlib.sha256(
            ('parallel-scoring-001:' + r['raw']).encode()).hexdigest())[:512]
    rows = [row for pair in zip(groups[7], groups[8]) for row in pair]
    assert len(rows) == len({r['candidate_id'] for r in rows}) == 1024
    protected = [SOURCE / name for name in ('result.json', 'scores.jsonl', 'scores.sqlite')]
    protected += [OUTPUT / 'coverage-cache.sqlite',
                  ROOT / 'outputs/global-search-max8/anchor-filtered-no-xz-001/scores.sqlite']
    bindings = [ref(p) for p in protected]
    order = [1, 2, 4, 8, 8, 4, 2, 1]
    manifest = {'format': 'parallel-scoring-benchmark-v1', 'created_utc': utc(), 'logical_processors': mp.cpu_count(),
                'candidate_count': len(rows), 'core_length_counts': {'7': 512, '8': 512}, 'trial_order': order,
                'selection': 'Smallest SHA256(parallel-scoring-001:raw) per core length; pair-interleaved shards.',
                'candidate_ids': [r['candidate_id'] for r in rows], 'expected_digest': canonical_digest(rows),
                'source_bindings': bindings, 'source_audit': ref(SOURCE / 'validation/production-independent.json'),
                'index_metadata': ref(OUTPUT / 'index/metadata.json'),
                'index_files': [ref(OUTPUT / 'index' / name) for name in metadata['files']],
                'implementation': ref(__file__), 'scorer': ref(NATIVE),
                'direct_scorer_implementation': ref(Path(__file__).with_name('anchor_score_cache.py')),
                'method': 'Fresh independent Python and Rust processes per worker/trial; read-only index, in-memory metadata only; no saved score cache. Two warmup queries/worker excluded from scoring timer, included in end-to-end. Start gate opens after all workers are ready; every mask and matched-target count is compared to the audited saved score.'}
    save(output / 'plan.json', manifest)
    trials = []; context = mp.get_context('spawn')
    for i, workers in enumerate(order):
        trial = run_trial(context, groups, workers, i)
        save(output / f'trial-{i:02d}.json', trial); trials.append(trial)
        print(json.dumps({k: trial[k] for k in ('trial_id', 'workers', 'status', 'scoring_seconds',
                                               'end_to_end_seconds', 'average_cpu_cores_used_in_scoring') if k in trial}), flush=True)
    summary = []
    for workers in sorted(set(order)):
        completed = [r for r in trials if r['workers'] == workers and r['status'] == 'passed']
        if not completed:
            continue
        seconds = statistics.mean(r['scoring_seconds'] for r in completed)
        total = statistics.mean(r['end_to_end_seconds'] for r in completed)
        summary.append({'workers': workers, 'completed_trials': len(completed),
                        'mean_scoring_seconds': seconds, 'mean_end_to_end_seconds': total,
                        'scoring_candidates_per_second': len(rows) / seconds,
                        'mean_cpu_cores_used': statistics.mean(r['average_cpu_cores_used_in_scoring'] for r in completed)})
    baseline = next(r for r in summary if r['workers'] == 1)
    for row in summary:
        row['scoring_speedup'] = baseline['mean_scoring_seconds'] / row['mean_scoring_seconds']
        row['end_to_end_speedup'] = baseline['mean_end_to_end_seconds'] / row['mean_end_to_end_seconds']
    assert all(sha(ref['path']) == ref['sha256'] for ref in bindings)
    result = {'format': manifest['format'], 'status': 'benchmark_complete', 'created_utc': utc(),
              'plan': ref(output / 'plan.json'), 'trials': [ref(output / f'trial-{i:02d}.json') for i in range(len(trials))],
              'summary': summary, 'saved_scores_and_caches_unchanged': True,
              'new_candidates_evaluated': 0,
              'limitations': ['Two trials per configuration, warm OS filesystem cache, no control of background workload or temperature.',
                              'CPU utilization is benchmark worker Python plus native process CPU time, not whole-computer utilization.',
                              'Scaling applies to this fixed 1,024-query batch; it does not predict every candidate family or a full search.',
                              'No shared SQLite writers; each worker uses private in-memory metadata and no persistent result cache.']}
    save(output / 'result.json', result)
    print(json.dumps({'status': result['status'], 'summary': summary}), flush=True)


if __name__ == '__main__':
    mp.freeze_support()
    main()
