"""Resume bounded native global-search jobs without losing unexplored regions.

Each native completion replaces one pending prefix by its disjoint frontier.
An interrupted/failed job retains the original region. Every improving witness
is checked against the global coverage cache before it can prune any region.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import subprocess
import time

from global_deepcut_cache import CoverageCache, OUTPUT, ROOT, NATIVE, sha, read, save, validate_guess

SEARCH_NATIVE = ROOT / 'scripts/global_deepcut_search.exe'
CONTROLLER_VERSION = 'global-bound-controller-v1'


def utc():
    return datetime.now(timezone.utc).isoformat()


def decode_hex(value):
    if not isinstance(value, str):
        raise ValueError('Hex field must be a string')
    text = bytes.fromhex(value).decode('utf-8')
    if text.encode().hex() != value:
        raise ValueError('Noncanonical UTF-8 hex field')
    return text


def prefix_free(frontier, cap=8):
    prefixes = []
    for row in frontier:
        prefix = decode_hex(row['prefix_hex'])
        if len(prefix) > cap or type(row['upper_bound']) is not int or row['upper_bound'] < 0:
            raise ValueError('Invalid pending prefix or bound')
        prefixes.append(prefix)
    prefixes.sort()
    if any(b.startswith(a) for a, b in zip(prefixes, prefixes[1:])):
        raise ValueError('Pending regions overlap or are duplicated')


def weighted_score(prompt_ids, weights):
    if prompt_ids != sorted(set(prompt_ids)) or any(not 0 <= q < len(weights) for q in prompt_ids):
        raise ValueError('Invalid prompt IDs')
    return sum(weights[q] for q in prompt_ids)


def eligible(raw, profile):
    cache_profile = 'compact' if profile == 'compact' else 'ideal_normalization'
    try:
        core, budget = validate_guess(raw, cache_profile)
    except (TypeError, ValueError):
        return False
    if len(core) > 8 or (len(core) == 8 and core.endswith('s')):
        return False
    if raw.lower() != raw or any(c.isspace() for c in core):
        return False
    if profile == 'padding' and budget != 2:
        return False
    return True


@contextmanager
def exclusive_lock(path):
    """OS-owned lock releases on process exit; no stale PID takeover needed."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    handle = path.open('a+b')
    try:
        if handle.tell() == 0:
            handle.write(b'0')
            handle.flush()
        handle.seek(0)
        if os.name == 'nt':
            import msvcrt
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            yield
        finally:
            handle.seek(0)
            if os.name == 'nt':
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
    finally:
        handle.close()


def execute_native(command, stdout_path, stderr_path, wall_timeout):
    """Capture native evidence verbatim. A timeout cannot consume a region."""
    started = time.perf_counter()
    timed_out = False
    with Path(stdout_path).open('wb') as out, Path(stderr_path).open('wb') as err:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        try:
            returncode = process.wait(timeout=wall_timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            process.kill()
            returncode = process.wait(timeout=10)
        except BaseException:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=10)
            raise
    events, partial_line = [], False
    lines = Path(stdout_path).read_bytes().splitlines(keepends=True)
    for position, payload in enumerate(lines):
        try:
            event = json.loads(payload)
        except (UnicodeDecodeError, json.JSONDecodeError):
            if (timed_out or returncode != 0) and position == len(lines) - 1:
                partial_line = True
                break
            raise
        if not isinstance(event, dict):
            raise ValueError('Native JSONL event is not an object')
        events.append(event)
    return {'returncode': returncode, 'timed_out': timed_out, 'events': events,
        'partial_final_line_ignored': partial_line, 'seconds': time.perf_counter() - started}


def verify_incumbent(event, cache, weights, profile, parent_prefix, core_length=None):
    raw, core = decode_hex(event['raw_hex']), decode_hex(event['core_hex'])
    if not core.startswith(parent_prefix) or not eligible(raw, profile):
        raise ValueError('Native witness is outside its declared prefix/profile')
    if core_length is not None and len(core) != core_length:
        raise ValueError('Native witness has the wrong fixed core length')
    cache_profile = 'compact' if profile == 'compact' else 'ideal_normalization'
    scored = cache.score(raw, cache_profile)
    score = weighted_score(scored['prompt_ids'], weights)
    mask_scope = event.get('mask_scope', 'all_prompts')
    if mask_scope not in ('all_prompts', 'positive_weight_prompts'):
        raise ValueError('Unknown native incumbent mask scope')
    expected_ids = (scored['prompt_ids'] if mask_scope == 'all_prompts' else
                    [q for q in scored['prompt_ids'] if weights[q] > 0])
    if (scored['core'] != core or scored['typed_length'] != event['typed_length']
            or scored['budget'] != event['budget'] or expected_ids != event['prompt_ids']
            or len(expected_ids) != event['coverage_count'] or score != event['score']):
        raise ValueError('Native witness disagrees with the independently called global scorer/cache')
    return {'raw': raw, 'cache_profile': cache_profile, 'core': core,
        'budget': scored['budget'], 'coverage_count': scored['coverage_count'],
        'prompt_ids': scored['prompt_ids'], 'score': score,
        'verification': 'CoverageCache.score under the same immutable source/index/model; weighted score independently summed from prompt IDs.'}


def choose_cached_incumbent(cache, weights, profile):
    best = None
    for row in cache.db.execute('SELECT raw,profile,mask,coverage_count FROM queries ORDER BY raw,profile'):
        if profile == 'compact' and row['profile'] != 'compact':
            continue
        if not eligible(row['raw'], profile):
            continue
        mask = int.from_bytes(row['mask'], 'little')
        qids = [q for q in range(len(weights)) if mask & (1 << q)]
        if mask >> len(weights) or len(qids) != row['coverage_count']:
            raise ValueError('Malformed cached incumbent mask')
        score = weighted_score(qids, weights)
        key = (-score, -len(qids), len(row['raw']), row['raw'], row['profile'])
        if best is None or key < best[0]:
            best = key, row['raw']
    raw = best[1] if best else ('s' if profile == 'compact' else 'the    s')
    cache_profile = 'compact' if profile == 'compact' else 'ideal_normalization'
    scored = cache.score(raw, cache_profile)
    return {'raw': raw, 'cache_profile': cache_profile, 'core': scored['core'],
        'budget': scored['budget'], 'coverage_count': scored['coverage_count'],
        'prompt_ids': scored['prompt_ids'], 'score': weighted_score(scored['prompt_ids'], weights),
        'verification': 'Best eligible cached witness, checked by CoverageCache.score; weighted score independently summed from prompt IDs.'}


def validate_native_result(events, parent, initial_score, final_score, profile, prompt_count, alphabet=None, core_length=None):
    """Validate checkpoint consistency; search completeness rests on pinned engine."""
    ready = [e for e in events if e.get('event') == 'ready']
    results = [e for e in events if e.get('event') == 'result']
    if len(ready) != 1 or len(results) != 1 or events[0] is not ready[0] or events[-1] is not results[0]:
        raise ValueError('Native run lacks exactly one initial ready and final result')
    r, result = ready[0], results[0]
    scope = r.get('mask_scope', 'all_prompts')
    if scope not in ('all_prompts', 'positive_weight_prompts'):
        raise ValueError('Unknown native readiness mask scope')
    if any(e.get('mask_scope', 'all_prompts') != scope for e in events if e.get('event') == 'incumbent'):
        raise ValueError('Native incumbent mask scope changed within a job')
    if (r['profile'] != profile or result['profile'] != profile or r['prompt_count'] != prompt_count
            or r['max_raw_length'] != 8 or r['initial_incumbent'] != initial_score
            or r['prefix_hex'] != parent['prefix_hex'] or result['prefix_hex'] != parent['prefix_hex']
            or r.get('core_length') != core_length or result.get('core_length') != core_length):
        raise ValueError('Native ready/result identity disagrees with job')
    declared = decode_hex(r['alphabet_hex'])
    if len(declared) != r['alphabet_size'] or list(declared) != sorted(set(declared)):
        raise ValueError('Invalid native alphabet')
    if alphabet is not None and declared != alphabet:
        raise ValueError('Native alphabet changed within immutable search')
    if result['incumbent_score'] != final_score:
        raise ValueError('Result threshold does not equal verified native incumbent')
    frontier = result['frontier']
    prefix_free(frontier, 8 if core_length is None else core_length)
    parent_text = decode_hex(parent['prefix_hex'])
    for child in frontier:
        child_text = decode_hex(child['prefix_hex'])
        if not child_text.startswith(parent_text) or len(child_text) <= len(parent_text):
            raise ValueError('Returned frontier is not a strict descendant')
        if any(c not in declared for c in child_text):
            raise ValueError('Frontier contains a character outside the native alphabet')
        if child['upper_bound'] > parent['upper_bound']:
            raise ValueError('Child bound exceeds the conservative inherited parent bound')
    if type(result['complete']) is not bool or result['complete'] != (not frontier):
        raise ValueError('Native completion flag and frontier disagree')
    expected_upper = max([final_score] + [r['upper_bound'] for r in frontier])
    if result['certified_upper_bound'] != expected_upper:
        raise ValueError('Native upper bound is inconsistent with its frontier')
    return frontier, declared


def replace_region(frontier, parent, children, score):
    """Pure atomic transition: consume one parent, retain every unpruned child."""
    if frontier.count(parent) != 1:
        raise ValueError('Processed parent is absent or duplicated')
    combined = [r for r in frontier if r != parent] + children
    prefix_free(combined)
    pruned = [r for r in combined if r['upper_bound'] <= score]
    remaining = [r for r in combined if r['upper_bound'] > score]
    remaining.sort(key=lambda r: (-r['upper_bound'], len(decode_hex(r['prefix_hex'])), r['prefix_hex']))
    return remaining, pruned


def update_bounds(state):
    prefix_free(state['frontier'])
    state['certified_global_upper_bound'] = max([state['incumbent']['score']] +
                                               [r['upper_bound'] for r in state['frontier']])
    state['status'] = 'complete' if not state['frontier'] else 'in_progress'
    state['search_region_complete'] = not state['frontier']
    state['global_optimum_certified_for_declared_profile'] = (
        not state['frontier'] and state['identity'].get('core_length') is None)
    state['updated_utc'] = utc()


def frontier_digest(frontier):
    return hashlib.sha256(json.dumps(frontier, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def safe_output_path(output, relative):
    resolved = (Path(output) / relative).resolve()
    if not resolved.is_relative_to(Path(output).resolve()):
        raise ValueError('Receipt path escapes the search output directory')
    return resolved


def replay_receipts(state, output, cache, weights, current_witness=None):
    """Reconstruct the frontier from root and hashed native logs, never state alone.

    Older receipts record only the initial numeric threshold. A currently
    verified eligible witness at least that strong safely justifies every
    historical pruning threshold; it need not belong to the fixed-length shard.
    """
    output = Path(output).resolve()
    identity = state['identity']
    profile, core_length = identity['profile'], identity.get('core_length')
    current_witness = current_witness or choose_cached_incumbent(cache, weights, profile)
    saved = state['incumbent']
    if not eligible(saved['raw'], profile):
        raise ValueError('Saved incumbent is outside the declared profile')
    expected_profile = 'compact' if profile == 'compact' else 'ideal_normalization'
    if saved['cache_profile'] != expected_profile:
        raise ValueError('Saved incumbent cache profile disagrees with search profile')
    scored = cache.score(saved['raw'], saved['cache_profile'])
    if scored['prompt_ids'] != saved['prompt_ids'] or weighted_score(scored['prompt_ids'], weights) != saved['score']:
        raise ValueError('Saved incumbent is not backed by current cached coverage')
    available_score = max(saved['score'], current_witness['score'])
    frontier = [{'prefix_hex': '', 'upper_bound': sum(weights)}]
    seen_receipts, seen_attempts = set(), set()
    completed_jobs, native_logs, witnesses_checked = 0, 0, 0
    alphabet = None
    for reference in state['processed_receipts']:
        relative = reference['path']
        if relative in seen_receipts:
            raise ValueError('Duplicate processed receipt')
        seen_receipts.add(relative)
        path = safe_output_path(output, relative)
        if sha(path) != reference['sha256']:
            raise ValueError('Processed receipt bytes changed')
        receipt = read(path)
        if receipt.get('event') == 'verified_cache_incumbent_prune':
            witness = receipt['incumbent']
            if not eligible(witness['raw'], profile):
                raise ValueError('Prune receipt witness is outside the profile')
            check = cache.score(witness['raw'], witness['cache_profile'])
            if check['prompt_ids'] != witness['prompt_ids'] or weighted_score(check['prompt_ids'], weights) != witness['score']:
                raise ValueError('Cache-prune receipt lacks a feasible witness')
            witnesses_checked += 1
            regions = receipt['regions']
            if not regions or len({r['prefix_hex'] for r in regions}) != len(regions):
                raise ValueError('Invalid cache-prune region list')
            for region in regions:
                if frontier.count(region) != 1 or region['upper_bound'] > witness['score']:
                    raise ValueError('Cache-prune receipt removes an unjustified region')
            frontier = [r for r in frontier if r not in regions]
            continue
        attempt = receipt['attempt']
        if type(attempt) is not int or attempt < 1 or attempt in seen_attempts:
            raise ValueError('Invalid or duplicate native attempt number')
        seen_attempts.add(attempt)
        if frontier.count(receipt['parent']) != 1:
            raise ValueError('Native receipt consumes a region not currently pending')
        initial = receipt['initial_incumbent_score']
        if type(initial) is not int or initial < 0 or initial > available_score:
            raise ValueError('Historical native threshold lacks a verified feasible witness')
        if 'initial_incumbent_witness' in receipt:
            initial_witness = receipt['initial_incumbent_witness']
            if not eligible(initial_witness['raw'], profile):
                raise ValueError('Initial witness is outside the declared profile')
            initial_check = cache.score(initial_witness['raw'], initial_witness['cache_profile'])
            if (initial_check['prompt_ids'] != initial_witness['prompt_ids']
                    or weighted_score(initial_check['prompt_ids'], weights) != initial
                    or initial_witness['score'] != initial):
                raise ValueError('Explicit initial witness does not attain its threshold')
            witnesses_checked += 1
        command = receipt['command']
        if not command or len(command) % 2 != 1 or sha(Path(command[0])) != identity['engine_sha256']:
            raise ValueError('Recorded native command does not identify the pinned engine')
        args = dict(zip(command[1::2], command[2::2]))
        expected_names = {'--targets', '--memberships', '--prefix-hex', '--incumbent',
            '--time-limit', '--max-raw-length', '--profile', '--weights'}
        if core_length is not None:
            expected_names.add('--core-length')
        if len(args) != (len(command) - 1) // 2 or set(args) != expected_names:
            raise ValueError('Native command arguments are duplicated or unexpected')
        if (Path(args['--targets']).resolve() != (cache.index / 'targets.bin').resolve()
                or Path(args['--memberships']).resolve() != (cache.index / 'memberships.bin').resolve()
                or Path(args['--weights']).resolve() != (output / 'weights.txt').resolve()
                or args['--prefix-hex'] != receipt['parent']['prefix_hex']
                or int(args['--incumbent']) != initial or args['--profile'] != profile
                or int(args['--max-raw-length']) != 8
                or (core_length is not None and int(args['--core-length']) != core_length)
                or not math.isfinite(float(args['--time-limit'])) or float(args['--time-limit']) <= 0):
            raise ValueError('Native command differs from the pinned search inputs or region')
        # Existing first-run receipts infer log names; newer receipts also
        # store these names explicitly. Both routes bind the actual bytes.
        inferred_base = str(path.relative_to(output)).removesuffix('.receipt.json')
        stdout = safe_output_path(output, receipt.get('stdout', inferred_base + '.jsonl'))
        stderr = safe_output_path(output, receipt.get('stderr', inferred_base + '.stderr.txt'))
        if sha(stdout) != receipt['stdout_sha256'] or sha(stderr) != receipt['stderr_sha256']:
            raise ValueError('Native stdout/stderr evidence bytes changed')
        native_logs += 1
        payloads = stdout.read_bytes().splitlines(keepends=True)
        events = []
        for position, payload in enumerate(payloads):
            try:
                events.append(json.loads(payload))
            except (UnicodeDecodeError, json.JSONDecodeError):
                if (not receipt['region_replaced'] and receipt.get('partial_final_line_ignored')
                        and position == len(payloads) - 1):
                    break
                raise
        native_score, verified = initial, []
        for event in events:
            if event.get('event') == 'incumbent':
                witness = verify_incumbent(event, cache, weights, profile,
                    decode_hex(receipt['parent']['prefix_hex']), core_length)
                if witness['score'] <= native_score:
                    raise ValueError('Logged native incumbents do not strictly improve')
                native_score = witness['score']
                verified.append(witness)
                witnesses_checked += 1
        if verified != receipt['verified_incumbents']:
            raise ValueError('Verified incumbent receipt disagrees with native stdout')
        if receipt['region_replaced']:
            if receipt['returncode'] != 0 or receipt['timed_out']:
                raise ValueError('A failed native job consumed a pending region')
            children, alphabet = validate_native_result(events, receipt['parent'], initial,
                native_score, profile, len(weights), alphabet, core_length)
            if receipt['returned_frontier'] != children or receipt['native_result'] != events[-1]:
                raise ValueError('Native checkpoint receipt differs from its captured result')
            frontier, pruned = replace_region(frontier, receipt['parent'], children, native_score)
            if pruned != receipt['verified_bound_prunes']:
                raise ValueError('Receipt pruning differs from reconstructed transition')
            completed_jobs += 1
        else:
            # Logged feasible improvements never consume the interrupted root.
            if receipt['returncode'] == 0 and not receipt['timed_out']:
                raise ValueError('Successful receipt unexpectedly marked uncommitted')
    prefix_free(frontier)
    if frontier != state['frontier']:
        raise ValueError('Saved frontier differs from a complete root-to-receipts replay')
    if completed_jobs != state['jobs_completed']:
        raise ValueError('Saved completed-job count differs from replay')
    if state['alphabet'] != alphabet:
        raise ValueError('Saved alphabet differs from native receipts')
    expected_upper = max([saved['score']] + [r['upper_bound'] for r in frontier])
    if state['certified_global_upper_bound'] != expected_upper:
        raise ValueError('Saved upper bound differs from replayed frontier and witness')
    if (state['status'] == 'complete') != (not frontier):
        raise ValueError('Saved completion status differs from replayed frontier')
    return {'status': 'passed', 'validated_utc': utc(), 'controller_sha256': sha(Path(__file__)),
        'processed_receipts_checked': len(seen_receipts), 'native_logs_checked': native_logs,
        'incumbent_witnesses_checked': witnesses_checked + 1,
        'frontier_sha256': frontier_digest(frontier),
        'scope': 'Reconstructed initial root through every ordered receipt; checked receipt/log hashes, feasible thresholds, incumbent events, prefix checkpoints, all removals and saved terminal state.'}


def aggregate_lengths(states, receipts_verified=False):
    """Combine all nine fixed-length bounds without claiming a shard optimum."""
    if len(states) != 9 or {s['identity'].get('core_length') for s in states} != set(range(9)):
        raise ValueError('A whole-profile bound requires exactly all core lengths0..8')
    identity = {k: v for k, v in states[0]['identity'].items() if k != 'core_length'}
    for state in states:
        if {k: v for k, v in state['identity'].items() if k != 'core_length'} != identity:
            raise ValueError('Length partitions have incompatible source/model/engine/weights identities')
        expected = max([state['incumbent']['score']] + [r['upper_bound'] for r in state['frontier']])
        if state['certified_global_upper_bound'] != expected:
            raise ValueError('Length partition bound is inconsistent')
    best = max((s['incumbent'] for s in states), key=lambda r: r['score'])
    upper = max(s['certified_global_upper_bound'] for s in states)
    assert upper >= best['score']
    return {'identity_without_length': identity, 'incumbent': best,
        'certified_global_upper_bound': upper,
        'bounds_equal': upper == best['score'],
        'receipts_verified': receipts_verified,
        'global_optimum_certified_for_declared_profile': receipts_verified and upper == best['score'],
        'partitions': [{'core_length': s['identity']['core_length'],
            'upper_bound': s['certified_global_upper_bound'],
            'pending_regions': len(s['frontier'])} for s in sorted(states, key=lambda s: s['identity']['core_length'])],
        'scope': 'All nine normalized-core lengths covered. Individual partition incumbents may come from other lengths; the combined feasible witness and global upper bound establish the coverage optimum only when equal.'}


def aggregate_outputs(outputs, index=OUTPUT / 'index', cache_path=OUTPUT / 'coverage-cache.sqlite',
                      native=SEARCH_NATIVE, scorer=NATIVE):
    """Final aggregation entry point: replay all nine outputs before combining."""
    cache = CoverageCache(index=index, cache=cache_path, native=scorer)
    try:
        metadata = cache.metadata
        if sha(Path(metadata['source_path'])) != metadata['source_sha256']:
            raise ValueError('Official source changed')
        cache_identity = {r['key']: json.loads(r['value']) for r in cache.db.execute('SELECT * FROM metadata')}
        states, validations = [], []
        for directory in outputs:
            directory = Path(directory).resolve()
            state = read(directory / 'state.json')
            identity = state['identity']
            if (identity['controller_version'] != CONTROLLER_VERSION
                    or identity['source_sha256'] != metadata['source_sha256']
                    or identity['index_identity'] != metadata['index_identity']
                    or identity['index_files'] != metadata['files']
                    or identity['engine_sha256'] != sha(native)
                    or identity['scorer_sha256'] != sha(scorer)
                    or identity['cache_identity'] != cache_identity
                    or identity['model_version'] != metadata['model_version']
                    or identity['rules'] != metadata['rules']
                    or identity['prompt_count'] != cache.prompt_count
                    or identity['max_raw_length'] != 8):
                raise ValueError('Partition identity differs from current verified inputs')
            weight_bytes = (directory / 'weights.txt').read_bytes()
            if hashlib.sha256(weight_bytes).hexdigest() != identity['weights_sha256']:
                raise ValueError('Partition weight bytes changed')
            weights = [int(v) for v in weight_bytes.split()]
            if (len(weights) != cache.prompt_count or any(not 0 <= w < 2**64 for w in weights)
                    or sum(weights) != identity['weight_total'] or sum(weights) >= 2**64):
                raise ValueError('Invalid partition weights')
            validation = replay_receipts(state, directory, cache, weights)
            validations.append({'output': str(directory), 'state_sha256': sha(directory / 'state.json'), **validation})
            states.append(state)
        result = aggregate_lengths(states, receipts_verified=True)
        result['replay_validations'] = validations
        result['validated_utc'] = utc()
        return result
    finally:
        cache.close()


def run(output, jobs=1, seconds_per_job=30, profile='compact', weights_path=None,
        index=OUTPUT / 'index', cache_path=OUTPUT / 'coverage-cache.sqlite', native=SEARCH_NATIVE,
        scorer=NATIVE, timeout_grace=30, core_length=None):
    if jobs < 0 or not math.isfinite(seconds_per_job) or seconds_per_job <= 0:
        raise ValueError('jobs must be nonnegative and seconds-per-job must be finite and positive')
    if profile not in ('compact', 'padding') or timeout_grace <= 0:
        raise ValueError('Invalid profile or timeout grace')
    if core_length is not None and (type(core_length) is not int or not 0 <= core_length <= 8):
        raise ValueError('Fixed core length must be0..8')
    output, index, cache_path, native = map(lambda p: Path(p).resolve(), (output, index, cache_path, native))
    output.mkdir(parents=True, exist_ok=True)
    (output / 'jobs').mkdir(exist_ok=True)
    with exclusive_lock(output / 'controller.lock'), exclusive_lock(cache_path.with_suffix('.search-controller.lock')):
        cache = CoverageCache(index=index, cache=cache_path, native=scorer)
        try:
            count = cache.prompt_count
            weights = [1] * count if weights_path is None else [int(v) for v in Path(weights_path).read_text().split()]
            if len(weights) != count or any(not 0 <= w < 2**64 for w in weights) or sum(weights) >= 2**64:
                raise ValueError('Weights must be one nonnegative u64 per prompt, with a u64 total')
            weight_bytes = ''.join(f'{w}\n' for w in weights).encode('ascii')
            metadata = cache.metadata
            source_path = Path(metadata['source_path'])
            if sha(source_path) != metadata['source_sha256']:
                raise ValueError('Official source bytes changed from immutable index')
            cache_identity = {r['key']: json.loads(r['value']) for r in cache.db.execute('SELECT * FROM metadata')}
            identity = {'controller_version': CONTROLLER_VERSION, 'source_sha256': metadata['source_sha256'],
                'index_identity': metadata['index_identity'], 'index_files': metadata['files'],
                'engine_sha256': sha(native), 'scorer_sha256': sha(scorer),
                'model_version': metadata['model_version'], 'rules': metadata['rules'],
                'cache_identity': cache_identity, 'prompt_count': count, 'profile': profile,
                'max_raw_length': 8, 'core_length': core_length,
                'weights_sha256': hashlib.sha256(weight_bytes).hexdigest(),
                'weight_total': sum(weights), 'weighted': weights_path is not None,
                'universe': 'All compact lowercase cores up to8 over the pinned engine alphabet, with highest eligible raw-length allowance.' if profile == 'compact' else
                    'Lowercase normalized cores up to8 with an eight-character lowercase/padding preimage and budget2; arbitrary Unicode case-expansion preimages are outside this profile.'}
            state_path = output / 'state.json'
            state = read(state_path) if state_path.exists() else None
            if state is not None and state['identity'] != identity:
                raise ValueError('Search identity changed; use a new output directory, never reuse this frontier.')
            if state is not None:
                for item in state['processed_receipts']:
                    if sha(output / item['path']) != item['sha256']:
                        raise ValueError('A processed-job receipt changed')
                if (output / 'weights.txt').read_bytes() != weight_bytes:
                    raise ValueError('Stored weights changed')
                witness = cache.score(state['incumbent']['raw'], state['incumbent']['cache_profile'])
                if (witness['prompt_ids'] != state['incumbent']['prompt_ids'] or
                        weighted_score(witness['prompt_ids'], weights) != state['incumbent']['score']):
                    raise ValueError('Saved incumbent does not agree with the cache')
            incumbent = choose_cached_incumbent(cache, weights, profile)
            replay = replay_receipts(state, output, cache, weights, incumbent) if state is not None else None
            if state is None:
                (output / 'weights.txt').write_bytes(weight_bytes)
                state = {'created_utc': utc(), 'identity': identity, 'incumbent': incumbent,
                    'frontier': [{'prefix_hex': '', 'upper_bound': sum(weights)}],
                    'processed_receipts': [], 'attempts_started': 0, 'jobs_completed': 0,
                    'alphabet': None, 'active_attempt': None,
                    'scope': 'Complete only when no pending region remains. A fixed-length result bounds only that length; all lengths0..8 are required for a whole-profile certificate. Incumbent witnesses can come from other lengths. No live-game or sequence certificate is implied.'}
            elif incumbent['score'] > state['incumbent']['score']:
                state['incumbent'] = incumbent
            state.setdefault('invocations', []).append({'started_utc': utc(),
                'controller_sha256': sha(Path(__file__)), 'prior_receipts_replayed': replay})
            startup_pruned = [r for r in state['frontier'] if r['upper_bound'] <= state['incumbent']['score']]
            if startup_pruned:
                prune_path = output / 'jobs' / f"cache-prune-{state['attempts_started']:06d}-{len(state['processed_receipts']):06d}.json"
                save(prune_path, {'event': 'verified_cache_incumbent_prune', 'incumbent': state['incumbent'], 'regions': startup_pruned})
                state['processed_receipts'].append({'path': str(prune_path.relative_to(output)), 'sha256': sha(prune_path)})
                state['frontier'] = [r for r in state['frontier'] if r not in startup_pruned]
            # A previously interrupted attempt never consumed its parent. Its
            # log remains evidence, but is deliberately not auto-committed.
            state['active_attempt'] = None
            update_bounds(state)
            save(state_path, state)
            for _ in range(jobs):
                if not state['frontier']:
                    break
                if sha(native) != identity['engine_sha256']:
                    raise ValueError('Native search binary changed during the run')
                parent = state['frontier'][0]
                initial = state['incumbent']['score']
                initial_witness = state['incumbent']
                state['attempts_started'] += 1
                attempt = state['attempts_started']
                base = output / 'jobs' / f'attempt-{attempt:06d}'
                stdout_path, stderr_path = base.with_suffix('.jsonl'), base.with_suffix('.stderr.txt')
                state['active_attempt'] = {'attempt': attempt, 'parent': parent,
                    'initial_incumbent_score': initial, 'started_utc': utc(),
                    'stdout': str(stdout_path.relative_to(output))}
                save(state_path, state)
                command = [str(native), '--targets', str(index / 'targets.bin'),
                    '--memberships', str(index / 'memberships.bin'), '--prefix-hex', parent['prefix_hex'],
                    '--incumbent', str(initial), '--time-limit', str(seconds_per_job),
                    '--max-raw-length', '8', '--profile', profile, '--weights', str(output / 'weights.txt')]
                if core_length is not None:
                    command.extend(['--core-length', str(core_length)])
                execution = execute_native(command, stdout_path, stderr_path, seconds_per_job + timeout_grace)
                native_score, verified = initial, []
                for event in execution['events']:
                    if event.get('event') == 'incumbent':
                        witness = verify_incumbent(event, cache, weights, profile, decode_hex(parent['prefix_hex']), core_length)
                        if witness['score'] <= native_score:
                            raise ValueError('Native incumbent scores did not strictly improve')
                        native_score = witness['score']
                        verified.append(witness)
                        state['incumbent'] = witness
                success = execution['returncode'] == 0 and not execution['timed_out']
                receipt = {'attempt': attempt, 'parent': parent, 'command': command,
                    'initial_incumbent_score': initial, 'initial_incumbent_witness': initial_witness,
                    'verified_incumbents': verified,
                    'returncode': execution['returncode'], 'timed_out': execution['timed_out'],
                    'elapsed_seconds': execution['seconds'], 'stdout_sha256': sha(stdout_path),
                    'stderr_sha256': sha(stderr_path),
                    'stdout': str(stdout_path.relative_to(output)), 'stderr': str(stderr_path.relative_to(output)),
                    'region_replaced': success,
                    'partial_final_line_ignored': execution['partial_final_line_ignored']}
                if success:
                    children, alphabet = validate_native_result(execution['events'], parent, initial,
                        native_score, profile, count, state['alphabet'], core_length)
                    state['alphabet'] = alphabet
                    frontier, pruned = replace_region(state['frontier'], parent, children, state['incumbent']['score'])
                    receipt.update({'returned_frontier': children, 'verified_bound_prunes': pruned,
                                    'native_result': execution['events'][-1]})
                    state['frontier'] = frontier
                    state['jobs_completed'] += 1
                else:
                    receipt['failure_policy'] = 'Original parent remains pending; a later attempt can safely redo it. Only independently checked feasible incumbents are retained.'
                receipt_path = base.with_suffix('.receipt.json')
                save(receipt_path, receipt)
                state['processed_receipts'].append({'path': str(receipt_path.relative_to(output)), 'sha256': sha(receipt_path)})
                state['active_attempt'] = None
                update_bounds(state)
                save(state_path, state)
                print(json.dumps({'attempt': attempt, 'success': success, 'profile': profile,
                    'incumbent_raw': state['incumbent']['raw'], 'incumbent_score': state['incumbent']['score'],
                    'global_upper_bound': state['certified_global_upper_bound'],
                    'pending_regions': len(state['frontier']), 'status': state['status']}), flush=True)
                if not success:
                    break
            return state
        finally:
            cache.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--jobs', type=int, default=1)
    parser.add_argument('--seconds-per-job', type=float, default=30)
    parser.add_argument('--profile', choices=['compact', 'padding'], default='compact')
    parser.add_argument('--weights', type=Path)
    parser.add_argument('--native', type=Path, default=SEARCH_NATIVE)
    parser.add_argument('--index', type=Path, default=OUTPUT / 'index')
    parser.add_argument('--cache', type=Path, default=OUTPUT / 'coverage-cache.sqlite')
    parser.add_argument('--scorer', type=Path, default=NATIVE)
    parser.add_argument('--timeout-grace', type=float, default=30)
    parser.add_argument('--core-length', type=int, choices=range(9))
    args = parser.parse_args()
    run(args.output, args.jobs, args.seconds_per_job, args.profile, args.weights,
        args.index, args.cache, args.native, args.scorer, args.timeout_grace, args.core_length)


if __name__ == '__main__':
    main()
