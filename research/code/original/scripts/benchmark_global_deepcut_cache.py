"""Small fixed-query global benchmark. Does not search the candidate universe."""
from __future__ import annotations

import ctypes
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import statistics
import time

from global_deepcut_cache import CoverageCache, OUTPUT, ROOT, save


def process_memory(pid):
    """Windows OS working-set measurements, not an allocation estimate."""
    if os.name != 'nt':
        return None
    from ctypes import wintypes
    class Counters(ctypes.Structure):
        _fields_ = [('cb', wintypes.DWORD), ('PageFaultCount', wintypes.DWORD)] + [
            (name, ctypes.c_size_t) for name in ('PeakWorkingSetSize','WorkingSetSize',
                'QuotaPeakPagedPoolUsage','QuotaPagedPoolUsage','QuotaPeakNonPagedPoolUsage',
                'QuotaNonPagedPoolUsage','PagefileUsage','PeakPagefileUsage','PrivateUsage')]
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    psapi = ctypes.WinDLL('psapi', use_last_error=True)
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD]
    handle = kernel.OpenProcess(0x0400 | 0x0010, False, pid)
    if not handle:
        return {'error': ctypes.get_last_error()}
    try:
        counters = Counters()
        counters.cb = ctypes.sizeof(counters)
        if not psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
            return {'error': ctypes.get_last_error()}
        return {'working_set_bytes': counters.WorkingSetSize,
                'peak_working_set_bytes': counters.PeakWorkingSetSize,
                'private_bytes': counters.PrivateUsage}
    finally:
        kernel.CloseHandle(handle)


def candidates():
    compact = ['maras','angos','karas','manas','armas','salas','maris','annas','sanas','palas',
        'andys','blackcks','malas','ollys','comro','camps','arons','james','jame','tames','tame',
        'laras','graclers','mabrinas','malius','sakarais','dades','barndies','loudball',
        '&-rooves','&allouts','&tasters','rurns','cd-gs','aisingle','betataes','cvideocs',
        'dinldisc','hacds','magntius','-goroves','teesheot','cd-ir','hdqcd',
        'zzzzzzzz','abcdefgh','ca','abc']
    ideal = ['the  aes','the  sae','the   cd','the  oes','b etatae','s   pren','İ' * 8,'JAMES']
    return ([{'raw': raw, 'profile': 'compact'} for raw in compact]
            + [{'raw': raw, 'profile': 'ideal_normalization'} for raw in ideal])


def main():
    started = time.perf_counter()
    folder = OUTPUT / 'benchmark'
    folder.mkdir(parents=True, exist_ok=True)
    if (folder / 'result.json').exists():
        raise FileExistsError('Preserve the completed benchmark; use a new benchmark folder for another run.')
    queries = candidates()
    assert len({(q['raw'],q['profile']) for q in queries}) == len(queries)
    save(folder / 'candidates.json', {'selected_before_scoring': True, 'queries': queries,
        'selection': 'Fixed existing universal and pilot strings, short/long controls, and eight explicitly separate ideal-normalization cases. No result-based selection.',
        'objective': 'Benchmark exact global scoring and cache reuse, not search or optimization.'})
    cache_started = time.perf_counter()
    cache = CoverageCache()
    initialization = time.perf_counter() - cache_started
    try:
        assert cache.db.execute('SELECT COUNT(*) FROM queries').fetchone()[0] == 0, 'Cold benchmark needs an empty cache'
        engine_started = time.perf_counter()
        cache.start()
        startup = time.perf_counter() - engine_started
        rows = []
        batch_started = time.perf_counter()
        for query in queries:
            row = cache.score(**query)
            rows.append(row)
        cold_seconds = time.perf_counter() - batch_started
        batch_started = time.perf_counter()
        warmed = [cache.score(**query) for query in queries]
        warm_seconds = time.perf_counter() - batch_started
        assert all(r['cache_hit'] and r['cache_kind'] == 'exact' for r in warmed)
        for cold, warm in zip(rows, warmed):
            for key in ('raw','profile','core','budget','prompt_ids','coverage_count','matched_target_count'):
                assert cold[key] == warm[key]
        memory = {'python': process_memory(os.getpid()),
                  'native': process_memory(cache.process.pid),
                  'note': 'Per-process OS peak working sets; do not interpret their sum as measured simultaneous peak.'}
        readiness = cache.ready
    finally:
        cache.close()
    # Reopen the persisted cache: hits must not launch or load the native index.
    reopened_started = time.perf_counter()
    reopened = CoverageCache()
    reopen_initialize_seconds = time.perf_counter() - reopened_started
    try:
        hits_started = time.perf_counter()
        persisted = [reopened.score(**query) for query in queries]
        reopen_hits_seconds = time.perf_counter() - hits_started
        assert all(r['cache_hit'] for r in persisted) and reopened.process is None
        for original, again in zip(rows, persisted):
            assert original['prompt_ids'] == again['prompt_ids']
    finally:
        reopened.close()
    newly_computed = [r for r in rows if not r['cache_hit']]
    result = {'status': 'complete', 'created_utc': datetime.now(timezone.utc).isoformat(),
        'source_sha256': cache.metadata['source_sha256'], 'index_identity': cache.metadata['index_identity'],
        'candidate_count': len(rows), 'compact_count': sum(r['profile']=='compact' for r in rows),
        'ideal_normalization_count': sum(r['profile']=='ideal_normalization' for r in rows),
        'new_exact_evaluations': len(newly_computed), 'equivalent_input_reuses': len(rows)-len(newly_computed),
        'prompt_count': cache.prompt_count, 'max_raw_length': 8,
        'timing': {'cache_initialization_and_hashes_seconds': initialization,
            'native_and_membership_startup_seconds': startup, 'cold_batch_seconds': cold_seconds,
            'mean_new_query_seconds': statistics.mean(r['elapsed_seconds'] for r in newly_computed),
            'median_new_query_seconds': statistics.median(r['elapsed_seconds'] for r in newly_computed),
            'max_new_query_seconds': max(r['elapsed_seconds'] for r in newly_computed),
            'warm_batch_seconds': warm_seconds, 'reopen_initialization_seconds': reopen_initialize_seconds,
            'reopened_cached_batch_seconds': reopen_hits_seconds,
            'benchmark_elapsed_seconds': time.perf_counter()-started},
        'memory': memory, 'native_startup': readiness, 'queries': rows,
        'cache_bytes': (OUTPUT / 'coverage-cache.sqlite').stat().st_size,
        'warm_masks_identical': True, 'persisted_masks_identical': True,
        'persisted_cache_did_not_start_native': True, 'generated_variants': 0,
        'limits': 'Fixed candidate benchmark across all prompts. It neither enumerates possible guesses nor proves a best universal string/sequence. Timings exclude independent validation and index construction.'}
    save(folder / 'result.json', result)
    print(json.dumps({key: result[key] for key in ('status','candidate_count','new_exact_evaluations','timing','memory','cache_bytes')}))


if __name__ == '__main__':
    main()
