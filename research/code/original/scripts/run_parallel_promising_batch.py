"""Production candidate scoring with persistent workers and one cache writer.

Existing batch artifacts and scorer implementations remain immutable. A chunk
is marked complete only after every score has been checked and committed.
"""
from __future__ import annotations

import argparse
from collections import Counter
import json
import math
from pathlib import Path
import statistics
import time

from anchor_score_cache import AnchorScoreCache, readonly
from global_deepcut_cache import NATIVE, OUTPUT, ROOT, read, sha, utc, validate_guess
from run_positional_candidate_pilot import atomic_json, candidate_digest, compact_score, check_score
from persistent_deepcut_pool import PersistentDeepcutPool

DEFAULT = ROOT / 'outputs/global-search-max8/promising-parallel-no-xz-002'
ANCHOR = ROOT / 'outputs/global-search-max8/anchor-filtered-no-xz-001'
POSITIONAL = ROOT / 'outputs/global-search-max8/positional-candidates-no-xz-001'
FORMAT = 'parallel-promising-batch-v1'
CHUNK_SIZE = 448


def require(condition, message):
    if not condition:
        raise ValueError(message)


def ref(path):
    return {'path': str(Path(path).resolve()), 'sha256': sha(path)}


class PrefetchedScorer:
    """Pass validated worker results into the existing single-writer cache."""
    def __init__(self, metadata, native=NATIVE):
        self.metadata = metadata
        self.prompt_count = metadata['prompt_count']
        self.startup_seconds = 0.0
        self.identity = {k: metadata[k] for k in ('source_sha256', 'index_identity', 'model_version', 'rules', 'prompt_count')}
        self.identity.update(engine_sha256=sha(native), max_raw_length=8)
        self.pending = {}

    def load(self, raws, results):
        require(not self.pending, 'Unconsumed prefetched results')
        require(len(raws) == len(results), 'Worker result count differs')
        for raw, result in zip(raws, results):
            core, budget = validate_guess(raw, 'compact')
            require(result['raw'] == raw and result['core'] == core and result['budget'] == budget,
                    'Worker output order or query identity differs')
            require(raw not in self.pending, 'Duplicate prefetch raw input')
            self.pending[raw] = result

    def score(self, raw):
        require(raw in self.pending, 'Missing prefetched score; refusing an unplanned serial evaluation')
        return self.pending.pop(raw)

    def close(self):
        self.pending.clear()


def load_candidates(path):
    rows = [json.loads(line) for line in Path(path).read_text(encoding='utf-8').splitlines() if line]
    keys = set()
    for i, row in enumerate(rows):
        raw, core = row['raw'], row['core']
        require(type(row['candidate_id']) is int and row['candidate_id'] == i, 'Candidate IDs differ')
        require(validate_guess(raw, 'compact') == (core, 2), 'Candidate normalization or budget differs')
        require(len(raw) == 8 and set(raw) <= set('abcdefghijklmnopqrstuvwy'), 'Candidate alphabet or raw length differs')
        length = row['core_length']
        require(length == len(core) and length in (7, 8), 'Core length differs')
        require(raw == (core + 's' if length == 7 else core), 'Noncanonical raw spelling')
        require(row['budget'] == 2 and (core, 2) not in keys, 'Duplicate key or invalid budget')
        require(math.isfinite(row['heuristic_score']) and bool(row['proposal_method']), 'Invalid proposal provenance')
        keys.add((core, 2))
    require(len(rows) == 10000 and Counter(r['core_length'] for r in rows) == {7: 8000, 8: 2000}, 'Batch quota differs')
    return rows


def old_keys_and_bindings():
    paths = [OUTPUT / 'coverage-cache.sqlite', ANCHOR / 'scores.sqlite', POSITIONAL / 'scores.sqlite', ANCHOR / 'baseline.sqlite']
    keys = set(); refs = []
    for path in paths:
        before = ref(path)
        db = readonly(path, immutable=True)
        try:
            tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            table = 'queries' if 'queries' in tables else 'scores'
            keys.update(tuple(row) for row in db.execute(f'SELECT DISTINCT core,budget FROM {table}'))
        finally:
            db.close()
        require(sha(path) == before['sha256'], 'Prior cache changed during read')
        refs.append(before)
    return keys, refs


def validate_chunk(chunk, plan_sha, candidates, start):
    expected = candidates[start:start + CHUNK_SIZE]
    require(chunk['format'] == FORMAT and chunk['plan_sha256'] == plan_sha, 'Chunk identity differs')
    require((chunk['start'], chunk['end']) == (start, start + len(expected)), 'Chunk range differs')
    require(chunk['candidate_digest'] == candidate_digest(expected), 'Chunk candidate digest differs')
    require(len(chunk['scores']) == len(expected), 'Incomplete chunk')
    require(chunk['configured_workers'] in (6, 7), 'Invalid configured worker count')
    require(chunk['fresh_worker_results'] == sum(not row['cache_hit'] for row in chunk['scores']),
            'Fresh worker result count differs')
    identities = {}
    if chunk['pool_stats'] is not None:
        stats = chunk['pool_stats']
        require(stats['workers'] == chunk['configured_workers'] and not stats['broken'] and not stats['closed'],
                'Pool configuration or health differs')
        identities = {r['worker_id']: (r['python_pid'], r['native_pid']) for r in stats['worker_stats']}
        require(sorted(identities) == list(range(chunk['configured_workers'])), 'Incomplete pool identities')
        if chunk['fresh_worker_results']:
            require(stats['last_call']['status'] == 'complete'
                    and stats['last_call']['input_count'] == stats['last_call']['returned_query_count'] == chunk['fresh_worker_results'],
                    'Pool did not complete this chunk of new queries')
    for row, candidate in zip(chunk['scores'], expected):
        check_score(row, candidate)
        require(type(row['cache_hit']) is bool, 'Invalid cache-hit flag')
        if not row['cache_hit']:
            require(type(row['worker_id']) is int and 0 <= row['worker_id'] < chunk['configured_workers']
                    and type(row['native_pid']) is int and row['native_pid'] > 0
                    and type(row['python_pid']) is int and row['python_pid'] > 0,
                    'Fresh result lacks worker provenance')
            require(identities.get(row['worker_id']) == (row['python_pid'], row['native_pid']),
                    'Score worker identity differs from the persistent pool')
        else:
            require(all(row[key] is None for key in ('worker_id', 'native_pid', 'python_pid')),
                    'Cached result misattributes current worker participation')


def run(output, workers=7, max_chunks=None, pool_factory=PersistentDeepcutPool):
    output = Path(output).resolve()
    require(workers in (6, 7), 'This production configuration supports six or seven workers')
    candidates_path = output / 'candidates.jsonl'; generation_path = output / 'generation.json'
    candidates = load_candidates(candidates_path); generation = read(generation_path)
    metadata = read(OUTPUT / 'index/metadata.json')
    for key in ('source_sha256', 'index_identity', 'model_version', 'rules', 'prompt_count'):
        require(generation[key] == metadata[key], f'Generation/index {key} differs')
    require(metadata['prompt_count'] == 993 and generation['profile'] == 'compact_without_x_or_z', 'Profile or prompt count differs')
    require(generation['candidate_count'] == len(candidates) and generation['candidates_sha256'] == sha(candidates_path),
            'Generation receipt differs')
    for name, item in metadata['files'].items():
        require(sha(OUTPUT / 'index' / name) == item['sha256'], 'Index bytes differ')
    old_keys, prior_refs = old_keys_and_bindings()
    require(not old_keys.intersection((c['core'], 2) for c in candidates), 'Batch contains an earlier evaluated key')
    implementations = [Path(__file__), Path(__file__).with_name('persistent_deepcut_pool.py'),
                       Path(__file__).with_name('anchor_score_cache.py'), Path(__file__).with_name('global_deepcut_cache.py'),
                       Path(__file__).with_name('run_positional_candidate_pilot.py')]
    binding = {'format': FORMAT, 'workers': workers, 'task_size': 32, 'chunk_size': CHUNK_SIZE,
               'candidate_count': len(candidates), 'source_sha256': metadata['source_sha256'],
               'index_identity': metadata['index_identity'], 'model_version': metadata['model_version'],
               'rules': metadata['rules'], 'prompt_count': 993, 'profile': generation['profile'],
               'generation': ref(generation_path), 'candidates': ref(candidates_path),
               'implementations': [ref(p) for p in implementations], 'native': ref(NATIVE),
               'index_metadata': ref(OUTPUT / 'index/metadata.json'),
               'prior_immutable_files': prior_refs, 'cache_limit_bytes': 50 * 1024**2}
    plan_path = output / 'score-plan.json'
    if plan_path.exists():
        require(read(plan_path) == binding, 'Inputs/configuration/code changed; choose a fresh output folder')
    else:
        atomic_json(plan_path, binding)
    plan_sha = sha(plan_path)
    chunk_dir = output / 'score-chunks'; chunk_dir.mkdir(exist_ok=True)
    session_id = str(time.time_ns()); runs_dir = output / 'runs'; runs_dir.mkdir(exist_ok=True)
    started = time.perf_counter(); scores = []; chunks = []; pool = None; new_chunks = 0
    adapter = PrefetchedScorer(metadata)
    cache = AnchorScoreCache(cache_path=output / 'scores.sqlite', scorer=adapter,
                             baseline_snapshot=ANCHOR / 'baseline.sqlite', baseline_sha256=prior_refs[-1]['sha256'],
                             max_cache_bytes=binding['cache_limit_bytes'])
    try:
        baseline = cache.score('maras')
        require(baseline['coverage_count'] == 154, 'Baseline verification differs')
        for start in range(0, len(candidates), CHUNK_SIZE):
            path = chunk_dir / f'{start:05d}.json'
            if path.exists():
                chunk = read(path); validate_chunk(chunk, plan_sha, candidates, start)
            else:
                if max_chunks is not None and new_chunks >= max_chunks:
                    break
                batch = candidates[start:start + CHUNK_SIZE]
                missing = [c['raw'] for c in batch if cache.db.execute(
                    'SELECT 1 FROM scores WHERE core=? AND budget=?', (c['core'], 2)).fetchone() is None]
                if missing and pool is None:
                    pool = pool_factory(workers=workers, index=OUTPUT / 'index', native=NATIVE, task_size=32)
                    require(pool.identity == adapter.identity, 'Pool source/model/native identity differs')
                timer = time.perf_counter()
                computed = pool.score_many(missing) if missing else []
                adapter.load(missing, computed)
                computed_by_raw = {r['raw']: r for r in computed}
                rows = []
                for candidate in batch:
                    row = compact_score(cache.score(candidate['raw']), candidate)
                    worker = computed_by_raw.get(candidate['raw'], {})
                    row.update(worker_id=worker.get('worker_id'), python_pid=worker.get('python_pid'),
                               native_pid=worker.get('native_pid'))
                    rows.append(row)
                require(not adapter.pending, 'Not every worker result was committed through the cache')
                cache.commit()
                chunk = {'format': FORMAT, 'created_utc': utc(), 'plan_sha256': plan_sha, 'session_id': session_id,
                         'configured_workers': workers,
                         'start': start, 'end': start + len(batch), 'candidate_digest': candidate_digest(batch),
                         'elapsed_seconds': time.perf_counter() - timer, 'scores': rows,
                         'fresh_worker_results': len(computed), 'pool_stats': pool.stats() if pool else None}
                validate_chunk(chunk, plan_sha, candidates, start)
                atomic_json(path, chunk); new_chunks += 1
            scores.extend(chunk['scores']); chunks.append(ref(path))
            print(json.dumps({'completed': len(scores), 'candidate_count': len(candidates),
                              'best_so_far': max(r['coverage_count'] for r in scores),
                              'workers': workers, 'session_seconds': time.perf_counter() - started}), flush=True)
        cache.commit(); cache_stats = cache.stats(); pool_stats = pool.stats() if pool else None
    finally:
        try:
            cache.close()
        finally:
            if pool is not None:
                pool.close()
    shutdown_stats = pool.stats() if pool else None
    if shutdown_stats is not None:
        require(shutdown_stats['closed'] and all(row['cleanup']['python_exited'] and row['cleanup']['native_exited']
                                                 for row in shutdown_stats['worker_stats']),
                'A persistent worker did not shut down')
    elapsed = time.perf_counter() - started
    for item in prior_refs:
        require(sha(item['path']) == item['sha256'], 'Prior cache changed')
    run_receipt = {'format': FORMAT, 'session_id': session_id, 'created_utc': utc(), 'plan_sha256': plan_sha,
                   'workers': workers, 'new_chunks': new_chunks, 'completed_candidates': len(scores),
                   'elapsed_seconds': elapsed, 'pool_stats': pool_stats, 'cache_stats': cache_stats,
                   'pool_shutdown_stats': shutdown_stats,
                   'pool_closed': True, 'prior_caches_unchanged': True}
    atomic_json(runs_dir / f'{session_id}.json', run_receipt)
    if len(scores) < len(candidates):
        print(json.dumps({'status': 'bounded_run_saved', 'completed_candidates': len(scores)}), flush=True)
        return run_receipt
    score_path = output / 'scores.jsonl'; temp = score_path.with_suffix('.jsonl.tmp')
    temp.write_text(''.join(json.dumps(r, separators=(',', ':')) + '\n' for r in scores), encoding='utf-8')
    temp.replace(score_path)
    ranking = sorted(scores, key=lambda r: (-r['coverage_count'], r['raw']))
    per_length = []
    for length in (7, 8):
        group = [r for r in ranking if r['core_length'] == length]
        values = [r['coverage_count'] for r in group]
        per_length.append({'core_length': length, 'candidate_count': len(group), 'best': group[0],
                           'mean_coverage': statistics.mean(values), 'median_coverage': statistics.median(values),
                           'at_least_100': sum(v >= 100 for v in values), 'above_incumbent': sum(v > 154 for v in values)})
    seconds = sum(read(item['path'])['elapsed_seconds'] for item in chunks)
    result = {'format': FORMAT, 'created_utc': utc(), 'status': 'scoring_complete', 'workers': workers,
              'source_sha256': metadata['source_sha256'], 'index_identity': metadata['index_identity'],
              'model_version': metadata['model_version'], 'profile': generation['profile'], 'prompt_count': 993,
              'candidate_count': len(scores), 'baseline': baseline, 'batch_best': ranking[0],
              'best_known': ranking[0] if ranking[0]['coverage_count'] > 154 else baseline,
              'above_incumbent': sum(r['coverage_count'] > 154 for r in scores), 'top_20': ranking[:20],
              'per_core_length': per_length, 'score_stage_seconds': seconds,
              'score_rows_per_second': len(scores) / seconds, 'session_elapsed_seconds_including_pool_lifecycle': elapsed,
              'fresh_scores_in_receipts': sum(not r['cache_hit'] for r in scores),
              'cache_reuses_in_receipts': sum(r['cache_hit'] for r in scores),
              'whole_domain_complete': False, 'whole_domain_optimality_proven': False, 'prior_caches_unchanged': True,
              'evidence': {'generation': ref(generation_path), 'candidates': ref(candidates_path),
                           'scores': ref(score_path), 'score_plan': ref(plan_path), 'chunks': chunks,
                           'runs': [ref(p) for p in sorted(runs_dir.glob('*.json'))]},
              'limitations': ['Bounded heuristic discovery, not a full-domain search or optimality proof.',
                              'Score-stage timing excludes pool startup and shutdown; session timing includes both.',
                              'Coverage is potential historical Deep-cut matching under the declared offline model.']}
    atomic_json(output / 'result.json', result)
    print(json.dumps({'status': result['status'], 'batch_best': ranking[0]['raw'],
                      'batch_coverage': ranking[0]['coverage_count'], 'score_seconds': seconds,
                      'best_known': result['best_known']['raw'], 'best_known_coverage': result['best_known']['coverage_count']}), flush=True)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=DEFAULT)
    parser.add_argument('--workers', type=int, choices=(6, 7), default=7)
    parser.add_argument('--max-chunks', type=int)
    args = parser.parse_args()
    require(args.max_chunks is None or args.max_chunks > 0, 'max-chunks must be positive')
    import msvcrt
    args.output.mkdir(parents=True, exist_ok=True)
    with (args.output / 'score-controller.lock').open('a+b') as lock:
        lock.seek(0)
        if not lock.read(1):
            lock.write(b'0'); lock.flush()
        lock.seek(0); msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        try:
            run(args.output, args.workers, args.max_chunks)
        finally:
            lock.seek(0); msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)


if __name__ == '__main__':
    main()
