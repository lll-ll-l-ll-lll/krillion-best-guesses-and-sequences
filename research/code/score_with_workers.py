"""Score explicit compact guesses with the published persistent Windows pool.

This publication adapter starts no candidate search and reads no historical
score cache. It writes fresh centrally coordinated results in a new directory.
The byte-identical original production controller is retained separately.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import sys
import time

CODE = Path(__file__).resolve().parent
REPOSITORY = CODE.parents[1]
ORIGINAL = CODE / 'original/scripts'
sys.path.insert(0, str(ORIGINAL))

from global_deepcut_cache import sha, utc, validate_guess
from persistent_deepcut_pool import PersistentDeepcutPool


def atomic_json(path, value):
    path = Path(path)
    temporary = path.with_suffix(path.suffix + '.tmp')
    temporary.write_text(json.dumps(value, ensure_ascii=True, indent=2) + '\n', encoding='utf-8')
    temporary.replace(path)


def unique_inputs(raws):
    result, keys = [], set()
    for original_position, raw in enumerate(raws):
        key = validate_guess(raw, 'compact')
        if key not in keys:
            keys.add(key)
            result.append({'input_id': len(result), 'first_input_position': original_position,
                           'raw': raw, 'core': key[0], 'budget': key[1]})
    if not result:
        raise ValueError('At least one valid compact input is required')
    return result


def run(raws, *, index, native, output, workers=7, chunk_size=448,
        pool_factory=PersistentDeepcutPool):
    """Write complete chunks only; an interrupted output directory is not resumable."""
    if workers not in (6, 7):
        raise ValueError('Choose six or seven workers')
    if not 1 <= chunk_size <= 448:
        raise ValueError('Chunk size must be between 1 and 448')
    raws = list(raws)
    inputs = unique_inputs(raws)  # Validate before creating any output or process.
    index, native, output = Path(index).resolve(), Path(native).resolve(), Path(output).resolve()
    if not index.is_dir() or not native.is_file():
        raise FileNotFoundError('Supply the index directory and a locally compiled native scorer')
    output.mkdir(parents=True, exist_ok=False)
    (output / 'chunks').mkdir()
    atomic_json(output / 'inputs.json', inputs)
    plan = {'format': 'published-persistent-scoring-v1', 'created_utc': utc(),
            'input_count': len(raws), 'unique_evaluation_count': len(inputs),
            'equivalent_inputs_skipped': len(raws) - len(inputs), 'profile': 'compact',
            'workers': workers, 'chunk_size': chunk_size, 'native_task_size': 32,
            'index': str(index), 'native': str(native), 'native_sha256': sha(native),
            'index_metadata_sha256': sha(index / 'metadata.json'),
            'inputs_sha256': sha(output / 'inputs.json'),
            'code': {name: sha(path) for name, path in (
                ('score_with_workers.py', Path(__file__)),
                ('persistent_deepcut_pool.py', ORIGINAL / 'persistent_deepcut_pool.py'),
                ('global_deepcut_cache.py', ORIGINAL / 'global_deepcut_cache.py'),
                ('anchor_score_cache.py', ORIGINAL / 'anchor_score_cache.py'))},
            'historical_cache_reused': False, 'resumable': False}
    atomic_json(output / 'plan.json', plan)
    pool = None
    chunks = []
    completed = 0
    started = time.perf_counter()
    error = None
    shutdown_stats = None
    try:
        pool = pool_factory(workers=workers, index=index, native=native)
        for start in range(0, len(inputs), chunk_size):
            group = inputs[start:start + chunk_size]
            values = pool.score_many([row['raw'] for row in group])
            if len(values) != len(group):
                raise RuntimeError('Worker result count differs from submitted input count')
            worker_records = {w['worker_id']: w for w in pool.stats()['worker_stats']}
            for row, value in zip(group, values):
                if any(value[key] != row[key] for key in ('raw', 'core', 'budget')):
                    raise RuntimeError('Worker result order or identity differs')
                record = worker_records.get(value['worker_id'])
                if record is None or any(value[key] != record[key] for key in ('python_pid', 'native_pid')):
                    raise RuntimeError('Worker process identity differs')
                ids = value['prompt_ids']
                if (not isinstance(ids, list) or ids != sorted(set(ids))
                        or not all(type(q) is int and 0 <= q < pool.prompt_count for q in ids)
                        or value['coverage_count'] != len(ids)
                        or type(value['matched_target_count']) is not int or value['matched_target_count'] < 0):
                    raise RuntimeError('Worker prompt mask or count differs')
            chunk_path = output / 'chunks' / f'{len(chunks):06d}.jsonl'
            temporary = chunk_path.with_suffix('.jsonl.tmp')
            with temporary.open('w', encoding='utf-8', newline='\n') as handle:
                for row, value in zip(group, values):
                    handle.write(json.dumps({**row, **value}, ensure_ascii=True, separators=(',', ':')) + '\n')
            temporary.replace(chunk_path)
            completed += len(values)
            chunks.append({'path': str(chunk_path.relative_to(output)), 'sha256': sha(chunk_path),
                           'count': len(values), 'pool_stats': pool.stats()})
            atomic_json(output / 'progress.json', {'status': 'in_progress', 'completed': completed,
                                                  'total': len(inputs), 'chunks': chunks})
    except BaseException as caught:
        error = f'{type(caught).__name__}: {caught}'
        raise
    finally:
        try:
            if pool is not None:
                pool.close()
                shutdown_stats = pool.stats()
                records = shutdown_stats['worker_stats']
                if (not shutdown_stats['closed'] or len(records) != workers
                        or any(not row['cleanup']['python_exited'] or not row['cleanup']['native_exited']
                               for row in records)):
                    raise RuntimeError('A persistent worker did not shut down')
        except BaseException as caught:
            error = f'{type(caught).__name__}: {caught}'
            raise
        finally:
            complete = error is None and completed == len(inputs)
            receipt = {'format': plan['format'], 'status': 'scores_complete' if complete else 'failed',
                       'plan_sha256': sha(output / 'plan.json'), 'completed': completed,
                       'total': len(inputs), 'error': error, 'elapsed_seconds': time.perf_counter() - started,
                       'pool_stats': shutdown_stats, 'chunks': chunks, 'historical_cache_reused': False,
                       'resumable': False, 'whole_domain_complete': False}
            atomic_json(output / 'run.json', receipt)
    try:
        temporary = output / 'results.jsonl.tmp'
        with temporary.open('wb') as destination:
            for chunk in chunks:
                with (output / chunk['path']).open('rb') as source:
                    shutil.copyfileobj(source, destination)
        temporary.replace(output / 'results.jsonl')
        receipt['results_sha256'] = sha(output / 'results.jsonl')
    except BaseException as caught:
        receipt.update(status='failed', error=f'{type(caught).__name__}: {caught}')
        atomic_json(output / 'run.json', receipt)
        raise
    receipt['status'] = 'complete'
    atomic_json(output / 'run.json', receipt)
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument('--guess', action='append', help='Repeat for multiple explicit guesses')
    inputs.add_argument('--candidates', type=Path, help='JSONL file with a raw string in each record')
    parser.add_argument('--index', type=Path, default=REPOSITORY / 'data/index')
    parser.add_argument('--native', type=Path, required=True, help='Locally compiled global_deepcut_scorer.exe')
    parser.add_argument('--output', type=Path, required=True, help='New output directory, preferably under runs/')
    parser.add_argument('--workers', type=int, choices=(6, 7), default=7)
    args = parser.parse_args()
    raws = args.guess
    if args.candidates:
        with args.candidates.open(encoding='utf-8') as handle:
            raws = [json.loads(line)['raw'] for line in handle if line.strip()]
    receipt = run(raws, index=args.index, native=args.native, output=args.output, workers=args.workers)
    print(json.dumps({'status': receipt['status'], 'scored': receipt['completed'],
                      'elapsed_seconds': receipt['elapsed_seconds'], 'output': str(args.output.resolve())}))


if __name__ == '__main__':
    main()
