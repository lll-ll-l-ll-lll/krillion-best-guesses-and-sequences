"""Score a bounded positional proposal batch against every archived prompt.

The proposer is heuristic; every saved coverage mask is an exact full-index
evaluation under the existing model. Completed chunks are immutable receipts.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import statistics
import time

from anchor_score_cache import AnchorScoreCache
from global_deepcut_cache import NATIVE, OUTPUT, ROOT, read, sha, utc, validate_guess

DEFAULT = ROOT / 'outputs/global-search-max8/positional-candidates-no-xz-001'
PRIOR = ROOT / 'outputs/global-search-max8/anchor-filtered-no-xz-001'
FORMAT = 'positional-candidate-score-v1'
CHUNK_SIZE = 250


def require(condition, message):
    if not condition:
        raise ValueError(message)


def atomic_json(path, value):
    path = Path(path)
    temporary = path.with_suffix(path.suffix + '.tmp')
    temporary.write_text(json.dumps(value, ensure_ascii=True, indent=2) + '\n', encoding='utf-8')
    temporary.replace(path)


def candidate_digest(rows):
    data = '\n'.join(json.dumps(row, sort_keys=True, ensure_ascii=True, separators=(',', ':')) for row in rows)
    return hashlib.sha256(data.encode()).hexdigest()


def load_candidates(path):
    rows = [json.loads(line) for line in Path(path).read_text(encoding='utf-8').splitlines() if line]
    seen = set()
    for i, row in enumerate(rows):
        raw, core = row['raw'], row['core']
        require(row['candidate_id'] == i, 'Candidate IDs must be contiguous zero-based indices')
        require(validate_guess(raw, 'compact') == (core, 2), 'Candidate normalization or allowance differs')
        require(len(raw) == 8 and not any(c in raw for c in 'xz'), 'Candidate violates raw length or no-x/z scope')
        length = len(core)
        require(length == row['core_length'] and length in (7, 8), 'Unexpected core length')
        require(raw == (core + 's' if length == 7 else core), 'Noncanonical candidate spelling')
        require(row['budget'] == 2 and (core, 2) not in seen, 'Duplicate candidate key or budget')
        seen.add((core, 2))
    require(len(rows) == 10000, 'Pilot requires exactly 10,000 candidate guesses')
    require(Counter(r['core_length'] for r in rows) == {7: 5000, 8: 5000}, 'Pilot length quotas differ')
    return rows


def check_score(score, candidate):
    require(score['candidate_id'] == candidate['candidate_id'] and score['raw'] == candidate['raw']
            and score['core'] == candidate['core'], 'Saved score belongs to another candidate')
    require(score['budget'] == 2 and score['core_length'] == candidate['core_length'], 'Score model key differs')
    require(score['proposal_method'] == candidate['proposal_method']
            and score['heuristic_score'] == candidate['heuristic_score'], 'Saved proposal provenance differs')
    ids = score['prompt_ids']
    require(ids == sorted(set(ids)) and all(type(q) is int and 0 <= q < 993 for q in ids), 'Invalid prompt set')
    require(len(ids) == score['coverage_count'], 'Score count differs from prompt set')
    mask = bytes.fromhex(score['mask_hex'])
    require(len(mask) == 125 and int.from_bytes(mask, 'little') == sum(1 << q for q in ids), 'Score mask differs')
    require(type(score['matched_target_count']) is int and score['matched_target_count'] >= 0
            and (score['matched_target_count'] == 0) == (len(ids) == 0),
            'Invalid matched-target count')


def compact_score(result, candidate):
    fields = ['raw', 'core', 'budget', 'coverage_count', 'matched_target_count', 'prompt_ids',
              'cache_hit', 'cache_kind', 'elapsed_seconds', 'original_compute_seconds', 'original_native_seconds']
    row = {key: result[key] for key in fields}
    row.update(candidate_id=candidate['candidate_id'], core_length=candidate['core_length'],
               proposal_method=candidate['proposal_method'], heuristic_score=candidate['heuristic_score'],
               mask_hex=sum(1 << q for q in result['prompt_ids']).to_bytes(125, 'little').hex())
    check_score(row, candidate)
    return row


def validate_chunk(chunk, plan_sha, candidates, start):
    expected = candidates[start:start + CHUNK_SIZE]
    require(chunk['format'] == FORMAT and chunk['plan_sha256'] == plan_sha, 'Chunk plan mismatch')
    require(chunk['start'] == start and chunk['end'] == start + len(expected), 'Chunk interval mismatch')
    require(chunk['candidate_digest'] == candidate_digest(expected), 'Chunk candidate identities changed')
    require(len(chunk['scores']) == len(expected), 'Incomplete saved chunk')
    for score, candidate in zip(chunk['scores'], expected):
        check_score(score, candidate)


def run(output):
    output = Path(output).resolve()
    candidates_path = output / 'candidates.jsonl'
    generation_path = output / 'generation.json'
    candidates = load_candidates(candidates_path)
    generation = read(generation_path)
    metadata = read(OUTPUT / 'index/metadata.json')
    for field in ('source_sha256', 'index_identity', 'model_version'):
        require(generation[field] == metadata[field], f'Generation/index {field} mismatch')
    require(generation['rules'] == metadata['rules'] and generation['prompt_count'] == metadata['prompt_count'] == 993,
            'Generation rules or prompt domain differs')
    require(generation['profile'] == 'compact_without_x_or_z', 'Generation profile differs')
    require(generation['candidate_count'] == len(candidates) and generation['candidates_sha256'] == sha(candidates_path),
            'Generation receipt does not identify this batch')
    prior_files = [OUTPUT / 'coverage-cache.sqlite', PRIOR / 'baseline.sqlite', PRIOR / 'scores.sqlite']
    prior_refs = [{'path': str(p), 'sha256': sha(p)} for p in prior_files]
    binding = {'format': FORMAT, 'candidate_count': len(candidates), 'chunk_size': CHUNK_SIZE,
        'source_sha256': metadata['source_sha256'], 'index_identity': metadata['index_identity'],
        'model_version': metadata['model_version'], 'profile': 'compact_without_x_or_z',
        'objective': 'Count each historical prompt once when any official Deep-cut target matches.',
        'candidates_sha256': sha(candidates_path), 'generation_sha256': sha(generation_path),
        'implementation_sha256': sha(__file__), 'cache_implementation_sha256': sha(Path(__file__).with_name('anchor_score_cache.py')),
        'native_sha256': sha(NATIVE), 'prior_immutable_files': prior_refs,
        'cache_limit_bytes': 50 * 1024 * 1024, 'optimality_claim': False}
    plan_path = output / 'score-plan.json'
    if plan_path.exists():
        require(read(plan_path) == binding, 'Scoring inputs or implementation changed; use a new run folder')
    else:
        atomic_json(plan_path, binding)
    plan_sha = sha(plan_path)
    chunk_dir = output / 'score-chunks'
    chunk_dir.mkdir(exist_ok=True)
    started = time.perf_counter()
    scores = []
    chunk_refs = []
    cache = AnchorScoreCache(cache_path=output / 'scores.sqlite', baseline_snapshot=PRIOR / 'baseline.sqlite',
                             baseline_sha256=prior_refs[1]['sha256'], max_cache_bytes=binding['cache_limit_bytes'])
    try:
        baseline = cache.score('maras')
        require(baseline['coverage_count'] == 154, 'Existing baseline changed')
        for start in range(0, len(candidates), CHUNK_SIZE):
            path = chunk_dir / f'{start:05d}.json'
            if path.exists():
                chunk = read(path)
                validate_chunk(chunk, plan_sha, candidates, start)
            else:
                batch = candidates[start:start + CHUNK_SIZE]
                timer = time.perf_counter()
                rows = [compact_score(cache.score(c['raw']), c) for c in batch]
                cache.commit()
                chunk = {'format': FORMAT, 'created_utc': utc(), 'plan_sha256': plan_sha,
                         'start': start, 'end': start + len(batch), 'candidate_digest': candidate_digest(batch),
                         'elapsed_seconds': time.perf_counter() - timer, 'scores': rows}
                validate_chunk(chunk, plan_sha, candidates, start)
                atomic_json(path, chunk)
            scores.extend(chunk['scores'])
            chunk_refs.append({'path': str(path), 'sha256': sha(path)})
            if len(scores) % 1000 == 0:
                print(json.dumps({'completed': len(scores), 'candidate_count': len(candidates),
                                  'batch_best': max(r['coverage_count'] for r in scores),
                                  'session_elapsed_seconds': time.perf_counter() - started}), flush=True)
        cache.commit()
        cache_stats = cache.stats()
    finally:
        cache.close()
    for ref in prior_refs:
        require(sha(ref['path']) == ref['sha256'], 'A prior cache changed during the pilot')
    ranking = sorted(scores, key=lambda r: (-r['coverage_count'], r['raw']))
    score_path = output / 'scores.jsonl'
    temporary = score_path.with_suffix('.jsonl.tmp')
    temporary.write_text(''.join(json.dumps(row, ensure_ascii=True, separators=(',', ':')) + '\n' for row in scores), encoding='utf-8')
    temporary.replace(score_path)
    per_length = []
    for length in (7, 8):
        group = [r for r in ranking if r['core_length'] == length]
        values = [r['coverage_count'] for r in group]
        per_length.append({'core_length': length, 'candidate_count': len(group), 'best': group[0],
                           'mean_coverage': statistics.mean(values), 'median_coverage': statistics.median(values),
                           'at_least_100': sum(v >= 100 for v in values), 'above_incumbent': sum(v > 154 for v in values)})
    batch_seconds = sum(read(ref['path'])['elapsed_seconds'] for ref in chunk_refs)
    result = {'format': FORMAT, 'created_utc': utc(), 'status': 'scoring_complete',
              'source_sha256': metadata['source_sha256'], 'index_identity': metadata['index_identity'],
              'model_version': metadata['model_version'], 'profile': binding['profile'], 'prompt_count': 993,
              'candidate_count': len(scores), 'whole_domain_complete': False, 'whole_domain_optimality_proven': False,
              'baseline': baseline, 'batch_best': ranking[0], 'best_known': ranking[0] if ranking[0]['coverage_count'] > 154 else baseline,
              'above_incumbent': sum(r['coverage_count'] > 154 for r in scores),
              'top_20': ranking[:20], 'per_core_length': per_length,
              'score_stage_seconds': batch_seconds, 'score_rows_per_second': len(scores) / batch_seconds,
              'session_elapsed_seconds': time.perf_counter() - started,
              'fresh_scores_in_receipts': sum(not r['cache_hit'] for r in scores),
              'cache_reuses_in_receipts': sum(r['cache_hit'] for r in scores),
              'cache_stats_current_session': cache_stats, 'prior_caches_unchanged': True,
              'evidence': {'generation': {'path': str(generation_path), 'sha256': sha(generation_path)},
                           'score_plan': {'path': str(plan_path), 'sha256': plan_sha},
                           'candidates': {'path': str(candidates_path), 'sha256': sha(candidates_path)},
                           'scores': {'path': str(score_path), 'sha256': sha(score_path)}, 'chunks': chunk_refs},
              'limitations': ['Heuristic candidate discovery; not an exhaustive search or an optimality proof.',
                              'Coverage is potential Deep-cut matching under the chosen model, not observed server outcomes.',
                              'Feature-model and proposal construction time is separate from score-stage time.']}
    atomic_json(output / 'result.json', result)
    print(json.dumps({'status': result['status'], 'candidate_count': len(scores),
                      'batch_best': ranking[0]['raw'], 'batch_coverage': ranking[0]['coverage_count'],
                      'best_known': result['best_known']['raw'], 'best_known_coverage': result['best_known']['coverage_count'],
                      'score_stage_seconds': batch_seconds}), flush=True)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=DEFAULT)
    args = parser.parse_args()
    # A process-held Windows byte lock prevents concurrent checkpoint writers.
    import msvcrt
    args.output.mkdir(parents=True, exist_ok=True)
    with (args.output / 'score-controller.lock').open('a+b') as lock:
        lock.seek(0)
        if not lock.read(1):
            lock.write(b'0'); lock.flush()
        lock.seek(0)
        msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        try:
            run(args.output)
        finally:
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)


if __name__ == '__main__':
    main()
