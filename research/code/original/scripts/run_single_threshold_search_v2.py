"""Resume a complete search of exceptions to a fixed residual-coverage cutoff.

For binary prompt weights, full coverage is at most residual coverage plus the
number of zero-weight prompts. Enumerate every core above the fixed cutoff,
score each exception against the full bank, and retain unfinished prefix regions.
The pruning cutoff never follows an exception's score. No variant archive is made.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil

from global_deepcut_cache import CoverageCache, ROOT, read, save, sha, utc, validate_guess
from run_global_bound_search import (
    decode_hex, exclusive_lock, execute_native, frontier_digest, prefix_free,
    replace_region, safe_output_path, weighted_score,
)
from run_character_bound_search import verify_bound_bundle
from single_threshold_search_inputs import register_inputs, verify_inputs

NATIVE = ROOT / 'scripts/single_threshold_search.exe'
VERSION = 'single-threshold-controller-v1'
# Pin the module bytes once, before jobs start. Receipt attribution must not
# silently follow a later on-disk source edit while this process is running.
LOADED_CONTROLLER_SHA256 = sha(Path(__file__))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def effective_table(output, identity):
    return output / 'bounds' / ('effective.tsv' if 'extension' in identity else 'bounds.tsv')


def prepare(output, old_state_path, length, threshold, cache, native_audit,
            extended_bounds=None, extension_audit=None):
    old = read(old_state_path)
    old_identity = old['identity']
    require(old_identity['core_length'] == length, 'Wrong bound-table length')
    original_bundle = old_state_path.parent / 'bounds' / old['active_bounds']['version']
    verify_bound_bundle(original_bundle, old_identity)
    bundle = output / 'bounds'
    bundle.mkdir(exist_ok=True)
    for name, digest in old['active_bounds']['files'].items():
        require(sha(original_bundle / name) == digest, 'Original bound bundle changed')
        target = bundle / name
        if target.exists():
            require(sha(target) == digest, 'Copied bound bundle changed')
        else:
            shutil.copyfile(original_bundle / name, target)
    verify_bound_bundle(bundle, old_identity)
    weights = [int(v) for v in (bundle / 'weights.txt').read_text().split()]
    require(len(weights) == cache.prompt_count and all(v in (0, 1) for v in weights),
            'This full-coverage conversion requires binary weights')
    audit = read(native_audit)
    require(audit['status'] == 'passed' and audit['native_sha256'] == sha(NATIVE),
            'Threshold engine lacks a matching passed audit')
    audit_target = output / 'native-audit.json'
    if audit_target.exists():
        require(sha(audit_target) == sha(native_audit), 'Native audit changed')
    else:
        shutil.copyfile(native_audit, audit_target)
    meta = cache.metadata
    require(meta['index_identity'] == old_identity['index_identity']
            and meta['source_sha256'] == old_identity['source_sha256'], 'Bound source mismatch')
    require(meta['model_version'] == old_identity['model_version']
            and meta['rules'] == old_identity['rules']
            and {k: v['sha256'] for k, v in meta['files'].items()} == old_identity['index_file_hashes']
            and sha(cache.native) == old_identity['scorer_sha256'], 'Bound model/index/scorer mismatch')
    require(sha(Path(meta['source_path'])) == meta['source_sha256'], 'Source changed')
    identity = {
        'controller_format': VERSION, 'engine_version': 'single-threshold-search-v1',
        'native_sha256': sha(NATIVE), 'native_audit_sha256': sha(audit_target),
        'source_sha256': meta['source_sha256'], 'index_identity': meta['index_identity'],
        'index_file_hashes': {k: v['sha256'] for k, v in meta['files'].items()},
        'model_version': meta['model_version'], 'rules': meta['rules'],
        'scorer_sha256': sha(cache.native), 'core_length': length,
        'max_raw_length': 8, 'profile': 'compact', 'threshold': threshold,
        'ignored_prompts': weights.count(0), 'prompt_count': cache.prompt_count,
        'weights_sha256': sha(bundle / 'weights.txt'),
        'bounds_files': {name: sha(bundle / name) for name in old['active_bounds']['files']},
        'bound_proof_identity': old_identity,
        'root_region': {'prefix_hex': '', 'upper_bound': sum(weights)},
    }
    require((extended_bounds is None) == (extension_audit is None),
            'Extended bounds and their independent audit are required together')
    if extended_bounds is not None:
        manifest, audit_path = Path(extended_bounds).resolve(), Path(extension_audit).resolve()
        extension, checked = read(manifest), read(audit_path)
        require(checked['status'] == 'passed' and checked['manifest_sha256'] == sha(manifest),
                'Extended bounds lack a matching independent audit')
        for key in ('source_sha256', 'index_identity', 'index_file_hashes', 'weights_sha256'):
            require(extension[key] == identity[key], 'Extended bound identity differs: ' + key)
        row = next(r for r in extension['main_tables'] if r['core_length'] == length)
        require(row['base_bounds_sha256'] == identity['bounds_files']['bounds.tsv']
                and row['base_manifest_sha256'] == identity['bounds_files']['manifest.json']
                and row['base_input_audit_sha256'] == identity['bounds_files']['input-audit.json'],
                'Extended bounds use a different original proof bundle')
        require(sha(Path(row['path'])) == row['sha256'], 'Extended table bytes changed')
        for destination, source in ((bundle / 'effective.tsv', Path(row['path'])),
                                    (bundle / 'extension-manifest.json', manifest),
                                    (bundle / 'extension-audit.json', audit_path)):
            if destination.exists():
                require(sha(destination) == sha(source), 'Copied extension evidence changed')
            else:
                shutil.copyfile(source, destination)
        identity['extension'] = {'manifest_sha256': sha(manifest), 'audit_sha256': sha(audit_path),
                                 'table_sha256': row['sha256']}
    return identity, weights


def verify_exception(event, parent, identity, weights, cache):
    raw, core = decode_hex(event['raw_hex']), decode_hex(event['core_hex'])
    normalized, budget = validate_guess(raw, 'compact')
    require(normalized == core and len(core) == identity['core_length']
            and core.startswith(decode_hex(parent['prefix_hex'])), 'Exception outside region')
    require(event['typed_length'] == len(raw) and event['budget'] == budget,
            'Exception raw length/allowance mismatch')
    result = cache.score(raw, 'compact')
    positive = [q for q in result['prompt_ids'] if weights[q]]
    residual = weighted_score(result['prompt_ids'], weights)
    require(event['prompt_ids'] == positive and event['coverage_count'] == len(positive)
            and event['score'] == residual, 'Exception disagrees with full-bank scoring')
    require(identity['threshold'] < residual <= parent['upper_bound'],
            'Exception violates threshold or inherited bound')
    return {'raw': raw, 'core': core, 'residual_coverage': residual,
            'coverage_count': result['coverage_count'], 'prompt_ids': result['prompt_ids']}


def validate_events(events, success, parent, identity, weights, cache, output, alphabet=None,
                    search_input=None):
    exceptions, seen = [], set()
    for event in events:
        require(event.get('event') != 'incumbent', 'Mutable incumbent event forbidden')
        if event.get('event') == 'exception':
            require(event['raw_hex'] not in seen, 'Duplicate exception within a job')
            seen.add(event['raw_hex'])
            exceptions.append(verify_exception(event, parent, identity, weights, cache))
    if not success:
        return None, exceptions, alphabet
    ready = [e for e in events if e.get('event') == 'ready']
    results = [e for e in events if e.get('event') == 'result']
    require(len(ready) == len(results) == 1 and ready[0] is events[0]
            and results[0] is events[-1], 'Missing initial/final evidence')
    ready, result = ready[0], results[0]
    for event in (ready, result):
        for key in ('engine_version', 'core_length', 'profile', 'fixed_threshold'):
            expected = identity['threshold'] if key == 'fixed_threshold' else identity[key]
            require(event[key] == expected, 'Native identity differs: ' + key)
        require(event['prefix_hex'] == parent['prefix_hex'], 'Native prefix differs')
        table_hash = identity.get('extension', {}).get('table_sha256', identity['bounds_files']['bounds.tsv'])
        require(event['character_bounds_sha256'] == table_hash,
                'Native used different character bounds')
    require(ready['full_global_alphabet'] is True and ready['max_raw_length'] == 8
            and ready['prompt_count'] == cache.prompt_count, 'Native universe differs')
    declared = decode_hex(ready['alphabet_hex'])
    require(list(declared) == sorted(set(declared)) and len(declared) == ready['alphabet_size'],
            'Invalid native alphabet')
    require(alphabet is None or declared == alphabet, 'Alphabet changed across jobs')
    expected_source_count = cache.metadata['target_count']
    expected_count = sum(count for size, count in cache.metadata['length_histogram'].items()
                         if abs(int(size) - identity['core_length']) <= 2)
    if search_input is not None:
        expected_source_count = search_input['source_target_count']
        expected_count = search_input['length_eligible_target_count']
        require(ready['alphabet_hex'] == search_input['full_alphabet_hex']
                and ready['relevant_target_count'] == search_input['positive_target_count'],
                'Equivalent input changed the full alphabet or positive target set')
    require(ready['source_target_count'] == expected_source_count
            and ready['length_eligible_target_count'] == expected_count,
            'Native target domain differs')
    require(result['exception_count'] == len(exceptions), 'Exception count mismatch')
    maximum = max((e['residual_coverage'] for e in exceptions), default=None)
    require(result['maximum_exception_score'] == maximum, 'Exception maximum mismatch')
    children = result['frontier']
    prefix_free(children, identity['core_length'])
    p = decode_hex(parent['prefix_hex'])
    for child in children:
        c = decode_hex(child['prefix_hex'])
        require(c.startswith(p) and len(c) > len(p) and all(x in declared for x in c),
                'Invalid unfinished descendant')
        require(identity['threshold'] < child['upper_bound'] <= sum(weights),
                'Invalid unfinished bound')
    require(type(result['complete']) is bool and result['complete'] == (not children),
            'Completion and frontier disagree')
    expected_upper = max([identity['threshold'], maximum or 0]
                         + [c['upper_bound'] for c in children])
    require(result['certified_upper_bound'] == expected_upper, 'Residual bound mismatch')
    return ([{'prefix_hex': c['prefix_hex'],
              'upper_bound': min(c['upper_bound'], parent['upper_bound'])} for c in children],
            exceptions, declared)


def bounds(state):
    identity = state['identity']
    known = max([state['baseline']['coverage_count']]
                + [e['coverage_count'] for e in state['exceptions'].values()])
    exception_max = max((e['coverage_count'] for e in state['exceptions'].values()), default=0)
    closed = identity['threshold'] + identity['ignored_prompts']
    pending = max((r['upper_bound'] + identity['ignored_prompts']
                   for r in state['frontier']), default=0)
    return {'best_verified_full_coverage': known,
            'certified_fixed_length_upper_bound': max(closed, exception_max, pending),
            'exception_count': len(state['exceptions']),
            'pending_regions': len(state['frontier']),
            'complete': not state['frontier'],
            'scope': 'One fixed normalized length, compact inputs only; combine with other length certificates.'}


def replay(state, output, cache, weights):
    identity = state['identity']
    baseline = cache.score(state['baseline']['raw'], 'compact')
    require(baseline['coverage_count'] == state['baseline']['coverage_count']
            and baseline['prompt_ids'] == state['baseline']['prompt_ids'], 'Baseline mismatch')
    frontier = [identity['root_region']]
    exceptions, alphabet, seen = {}, None, set()
    verified_inputs = {}
    for reference in state['receipts']:
        require(reference['path'] not in seen, 'Duplicate receipt')
        seen.add(reference['path'])
        p = safe_output_path(output, reference['path'])
        require(sha(p) == reference['sha256'], 'Receipt bytes changed')
        r = read(p)
        require(r['before_frontier_sha256'] == frontier_digest(frontier)
                and frontier.count(r['parent']) == 1, 'Transition parent mismatch')
        require(r['native_sha256'] == identity['native_sha256'], 'Engine identity changed')
        require(sha(p.parent / 'native.jsonl') == r['stdout_sha256']
                and sha(p.parent / 'native.stderr.txt') == r['stderr_sha256'], 'Log changed')
        job_input = None
        if r.get('search_input') is not None:
            key = json.dumps(r['search_input'], sort_keys=True)
            if key not in verified_inputs:
                verified_inputs[key] = verify_inputs(output, identity, r['search_input'])
            job_input = verified_inputs[key]
        target_path = job_input['targets'] if job_input else cache.index / 'targets.bin'
        membership_path = job_input['memberships'] if job_input else cache.index / 'memberships.bin'
        command = r['command']
        require(len(command) % 2 == 1 and Path(command[0]).resolve() == NATIVE.resolve(),
                'Unexpected native command')
        opts = dict(zip(command[1::2], command[2::2]))
        require(len(opts) == (len(command) - 1) // 2 and opts == {
            '--targets': str(target_path),
            '--memberships': str(membership_path),
            '--weights': str(output / 'bounds/weights.txt'),
            '--character-bounds': str(effective_table(output, identity)),
            '--core-length': str(identity['core_length']), '--max-raw-length': '8',
            '--profile': 'compact', '--prefix-hex': r['parent']['prefix_hex'],
            '--threshold': str(identity['threshold']), '--time-limit': str(r['seconds_limit']),
        }, 'Command differs from pinned identity')
        require(0 < r['seconds_limit'] <= 60, 'Invalid time budget')
        events = []
        lines = (p.parent / 'native.jsonl').read_bytes().splitlines()
        success = r['returncode'] == 0 and not r['timed_out']
        for i, line in enumerate(lines):
            try:
                events.append(json.loads(line))
            except (ValueError, UnicodeDecodeError):
                require(not success and i == len(lines) - 1, 'Malformed native evidence')
        children, found, alphabet = validate_events(events, success, r['parent'], identity,
                                                    weights, cache, output, alphabet, job_input)
        require(found == r['exceptions'], 'Saved exception evidence differs')
        for e in found:
            require(e['raw'] not in exceptions or exceptions[e['raw']] == e,
                    'Exception changed across retries')
            exceptions[e['raw']] = e
        if children is not None:
            frontier, _ = replace_region(frontier, r['parent'], children, identity['threshold'])
        require(r['after_frontier_sha256'] == frontier_digest(frontier), 'Transition result mismatch')
    require(frontier == state['frontier'] and exceptions == state['exceptions'],
            'State does not replay from evidence')
    require(state['bounds'] == bounds(state), 'Summary bound mismatch')
    return alphabet


def run(output, old_state, length, threshold, native_audit, jobs=1, seconds=10, workers=1,
        extended_bounds=None, extension_audit=None, search_manifest=None, search_audit=None):
    from concurrent.futures import ThreadPoolExecutor, as_completed
    output, old_state, native_audit = (Path(p).resolve() for p in (output, old_state, native_audit))
    require(length in (7, 8) and type(threshold) is int and threshold >= 0,
            'Only the unresolved length-seven/eight domains are supported')
    require(jobs >= 0 and 0 < seconds <= 60 and type(workers) is int and 1 <= workers <= 4,
            'Invalid bounded job controls')
    output.mkdir(parents=True, exist_ok=True)
    with exclusive_lock(output / 'controller.lock'):
        cache = CoverageCache(cache=output / 'exceptions.sqlite')
        try:
            identity, weights = prepare(output, old_state, length, threshold, cache, native_audit,
                                        extended_bounds, extension_audit)
            selected_input = register_inputs(output, identity, search_manifest, search_audit)
            target_path = selected_input['targets'] if selected_input else cache.index / 'targets.bin'
            membership_path = selected_input['memberships'] if selected_input else cache.index / 'memberships.bin'
            path = output / 'state.json'
            if path.exists():
                state = read(path)
                require(state['identity'] == identity, 'Immutable enumeration identity changed')
                alphabet = replay(state, output, cache, weights)
            else:
                baseline = cache.score('maras', 'compact')
                state = {'identity': identity, 'created_utc': utc(), 'frontier': [identity['root_region']],
                         'baseline': {k: baseline[k] for k in ('raw', 'coverage_count', 'prompt_ids')},
                         'exceptions': {}, 'receipts': []}
                state['bounds'] = bounds(state)
                save(path, state)
                alphabet = None
            submitted = 0
            first_number = len(state['receipts'])
            stop_after_batch = False
            failures = []
            # Native jobs alone run concurrently. Full-mask scoring, validation,
            # receipt replay and checkpoint commits stay on this owner thread.
            # The fixed threshold is immutable, so disjoint parents can finish
            # in any order without invalidating another job's pruning decisions.
            with ThreadPoolExecutor(max_workers=workers) as executor:
                while submitted < jobs and state['frontier'] and not stop_after_batch:
                    parents = [dict(row) for row in state['frontier'][:min(workers, jobs - submitted)]]
                    prefix_free(parents, length)
                    prepared = []
                    for parent in parents:
                        number = first_number + submitted
                        folder = output / 'jobs' / f'{number:06d}'
                        retry = 0
                        while folder.exists():
                            retry += 1
                            folder = output / 'jobs' / f'{number:06d}-retry{retry}'
                        folder.mkdir(parents=True)
                        command = [str(NATIVE), '--targets', str(target_path),
                                   '--memberships', str(membership_path),
                                   '--weights', str(output / 'bounds/weights.txt'),
                                   '--character-bounds', str(effective_table(output, identity)),
                                   '--core-length', str(length), '--max-raw-length', '8',
                                   '--profile', 'compact', '--prefix-hex', parent['prefix_hex'],
                                   '--threshold', str(threshold), '--time-limit', str(seconds)]
                        save(folder / 'attempt.json', {'command': command, 'parent': parent,
                            'started_utc': utc(), 'workers': workers,
                            'search_input': selected_input['reference'] if selected_input else None,
                            'controller_sha256': LOADED_CONTROLLER_SHA256,
                            'before_frontier_sha256': frontier_digest(state['frontier'])})
                        prepared.append((parent, folder, command))
                        submitted += 1
                    futures = {executor.submit(execute_native, command, folder / 'native.jsonl',
                                folder / 'native.stderr.txt', seconds + 30): (parent, folder, command)
                               for parent, folder, command in prepared}
                    for future in as_completed(futures):
                        parent, folder, command = futures[future]
                        try:
                            execution = future.result()
                            require(state['frontier'].count(parent) == 1,
                                    'Concurrent parent was consumed or changed')
                            children, found, next_alphabet = validate_events(
                                execution['events'], execution['returncode'] == 0 and not execution['timed_out'],
                                parent, identity, weights, cache, output, alphabet, selected_input)
                            next_exceptions = dict(state['exceptions'])
                            for exception in found:
                                require(exception['raw'] not in next_exceptions
                                        or next_exceptions[exception['raw']] == exception,
                                        'Exception evidence changed across jobs')
                                next_exceptions[exception['raw']] = exception
                            next_frontier = state['frontier']
                            if children is not None:
                                next_frontier, _ = replace_region(next_frontier, parent, children, threshold)
                            receipt = {'parent': parent, 'command': command, 'seconds_limit': seconds,
                                'exceptions': found, 'native_sha256': identity['native_sha256'],
                                'search_input': selected_input['reference'] if selected_input else None,
                                'before_frontier_sha256': frontier_digest(state['frontier']),
                                'after_frontier_sha256': frontier_digest(next_frontier),
                                'stdout_sha256': sha(folder / 'native.jsonl'),
                                'stderr_sha256': sha(folder / 'native.stderr.txt'),
                                'returncode': execution['returncode'], 'timed_out': execution['timed_out'],
                                'elapsed_seconds': execution['seconds'], 'created_utc': utc(),
                                'controller_sha256': LOADED_CONTROLLER_SHA256}
                            receipt_path = folder / 'receipt.json'
                            save(receipt_path, receipt)
                            next_state = {**state, 'frontier': next_frontier, 'exceptions': next_exceptions,
                                'receipts': state['receipts'] + [{'path': str(receipt_path.relative_to(output)),
                                                              'sha256': sha(receipt_path)}],
                                'updated_utc': utc()}
                            next_state['bounds'] = bounds(next_state)
                            save(path, next_state)
                            state, alphabet = next_state, next_alphabet
                            print(json.dumps({'job': len(state['receipts']), **state['bounds']}), flush=True)
                            if execution['returncode'] != 0 or execution['timed_out']:
                                stop_after_batch = True
                        except Exception as error:
                            # Do not consume a parent whose execution or evidence
                            # failed. Drain and commit all already-started siblings
                            # before propagating the error; no new batch is started.
                            failures.append(error)
                            stop_after_batch = True
                            save(folder / 'attempt-error.json', {'parent': parent,
                                'error_type': type(error).__name__, 'error': str(error),
                                'parent_retained': True, 'created_utc': utc()})
            replay(state, output, cache, weights)
            if failures:
                raise RuntimeError(f'{len(failures)} native job(s) failed; verified siblings were saved and failed parents retained') from failures[0]
            return state
        finally:
            cache.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--old-state', type=Path, required=True)
    parser.add_argument('--core-length', type=int, choices=(7, 8), required=True)
    parser.add_argument('--native-audit', type=Path, required=True)
    parser.add_argument('--threshold', type=int, default=79)
    parser.add_argument('--jobs', type=int, default=1)
    parser.add_argument('--seconds', type=float, default=10)
    parser.add_argument('--workers', type=int, choices=range(1, 5), default=1)
    parser.add_argument('--extended-bounds', type=Path)
    parser.add_argument('--extension-audit', type=Path)
    parser.add_argument('--search-manifest', type=Path)
    parser.add_argument('--search-audit', type=Path)
    args = parser.parse_args()
    state = run(args.output, args.old_state, args.core_length, args.threshold,
                args.native_audit, args.jobs, args.seconds, args.workers,
                args.extended_bounds, args.extension_audit, args.search_manifest, args.search_audit)
    print(json.dumps({'status': 'complete_fixed_length' if state['bounds']['complete'] else 'partial',
                      **state['bounds']}))
