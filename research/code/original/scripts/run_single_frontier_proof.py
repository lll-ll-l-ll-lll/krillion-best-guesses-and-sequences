"""Advance an audited exception frontier in shared-prefix batches.

Every atomic native parent transition keeps its original region, replaces it
with all surviving children, or closes it after reporting its full-length
exceptions. This continues a frozen, independently audited proof checkpoint.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import shutil

from global_deepcut_cache import CoverageCache, ROOT, read, save, sha, utc
from run_global_bound_search import (decode_hex, exclusive_lock, execute_native,
    frontier_digest, prefix_free, safe_output_path)
from run_single_threshold_search import bounds, require, verify_exception

NATIVE = ROOT / 'scripts/single_frontier_expander.exe'
LOADED_SHA = sha(Path(__file__))


def copy_bound(source, destination, expected=None):
    source, destination = Path(source), Path(destination)
    digest = sha(source)
    require(expected is None or digest == expected, 'Input does not match its audit')
    if destination.exists():
        require(sha(destination) == digest, 'Immutable copied evidence changed')
    else:
        shutil.copyfile(source, destination)
    return digest


def prepare(output, source_audit_path, native_audit_path, refinement_audit_path, cache):
    audit = read(source_audit_path)
    require(audit['status'] == 'passed', 'Source checkpoint audit did not pass')
    source = Path(audit['snapshot_path'])
    require(sha(source) == audit['state_sha256'], 'Audited source snapshot changed')
    original = read(source)
    identity = original['identity']
    require(identity['threshold'] == 79 and identity['ignored_prompts'] == 75
            and identity['core_length'] in (7, 8), 'Unexpected source proof domain')
    for key in ('source_sha256', 'index_identity', 'model_version', 'rules'):
        require(identity[key] == cache.metadata[key], 'Source proof differs from current ' + key)
    require(identity['index_file_hashes'] == {k: v['sha256'] for k, v in cache.metadata['files'].items()},
            'Source index bytes differ')
    require(sha(cache.native) == identity['scorer_sha256'], 'Full-mask scorer changed')
    require(sha(Path(cache.metadata['source_path'])) == identity['source_sha256'], 'Source bytes changed')
    for name, digest in identity['index_file_hashes'].items():
        require(sha(cache.index / name) == digest, 'Index payload changed')
    directory = Path(audit['state_directory'])
    native_audit = read(native_audit_path)
    require(native_audit['status'] == 'passed' and native_audit['native_sha256'] == sha(NATIVE),
            'Expander lacks a matching independent audit')
    bindings = {
        'source_audit_sha256': copy_bound(source_audit_path, output / 'source-audit.json'),
        'source_state_sha256': copy_bound(source, output / 'source-state.json', audit['state_sha256']),
        'native_audit_sha256': copy_bound(native_audit_path, output / 'native-audit.json'),
        'native_sha256': sha(NATIVE),
        'weights_sha256': copy_bound(directory / 'bounds/weights.txt', output / 'weights.txt', identity['weights_sha256']),
        'character_bounds_sha256': copy_bound(directory / 'bounds/effective.tsv', output / 'bounds.tsv', identity['extension']['table_sha256']),
        'extension_manifest_sha256': copy_bound(directory / 'bounds/extension-manifest.json', output / 'extension-manifest.json', identity['extension']['manifest_sha256']),
        'extension_audit_sha256': copy_bound(directory / 'bounds/extension-audit.json', output / 'extension-audit.json', identity['extension']['audit_sha256']),
    }
    extension, extension_audit = read(output / 'extension-manifest.json'), read(output / 'extension-audit.json')
    require(extension_audit['status'] == 'passed'
            and extension_audit['manifest_sha256'] == bindings['extension_manifest_sha256'],
            'Alphabet bounds lack their audit')
    row = next(r for r in extension['main_tables'] if r['core_length'] == identity['core_length'])
    bindings['full_alphabet_hex'] = row['full_alphabet_hex']
    weights = [int(v) for v in (output / 'weights.txt').read_text().split()]
    require(len(weights) == cache.prompt_count and all(w in (0, 1) for w in weights)
            and weights.count(0) == 75, 'Wrong residual weights')
    frontier = [dict(r) for r in original['frontier']]
    if refinement_audit_path is not None:
        r_audit = read(refinement_audit_path)
        require(r_audit['status'] == 'passed' and r_audit['core_length'] == identity['core_length']
                and r_audit['fixed_threshold'] == identity['threshold'], 'Refinement audit scope differs')
        refined = Path(r_audit['directory'])
        meta = read(refined / 'metadata.json')
        require(sha(refined / 'metadata.json') == r_audit['metadata_sha256'], 'Refinement metadata changed')
        for key in ('source_sha256', 'index_identity', 'index_file_hashes', 'model_version',
                    'rules', 'weights_sha256', 'threshold', 'core_length', 'max_raw_length', 'profile'):
            require(meta['identity'][key] == identity[key], 'Refinement uses another ' + key)
        bindings['refinement_audit_sha256'] = copy_bound(refinement_audit_path, output / 'refinement-audit.json')
        bindings['refinement_metadata_sha256'] = copy_bound(refined / 'metadata.json', output / 'refinement-metadata.json', r_audit['metadata_sha256'])
        bindings['refinement_log_sha256'] = copy_bound(refined / 'native.jsonl', output / 'refinement.jsonl', r_audit['native_output_sha256'])
        rows = [json.loads(line) for line in (output / 'refinement.jsonl').read_text().splitlines()][1:-1]
        by_prefix = {decode_hex(r['prefix_hex']): r['upper'] for r in rows}
        require(len(by_prefix) == len(rows), 'Duplicate refinement region')
        for region in frontier:
            prefix = decode_hex(region['prefix_hex'])
            ancestor_bounds = [by_prefix[prefix[:n]] for n in range(len(prefix) + 1) if prefix[:n] in by_prefix]
            region['upper_bound'] = min([region['upper_bound']] + ancestor_bounds)
        frontier = [r for r in frontier if r['upper_bound'] > identity['threshold']]
    frontier.sort(key=lambda r: (-r['upper_bound'], len(decode_hex(r['prefix_hex'])), r['prefix_hex']))
    prefix_free(frontier, identity['core_length'])
    initial = {'identity': identity, 'bindings': bindings, 'baseline': original['baseline'],
               'exceptions': original['exceptions'], 'frontier': frontier}
    initial['bounds'] = bounds(initial)
    return initial, weights


def validate(events, frontier, state, weights, cache, frontier_hash):
    identity, binding = state['identity'], state['bindings']
    require(len(events) >= 2 and events[0].get('event') == 'ready'
            and events[-1].get('event') == 'result', 'Missing native pass evidence')
    ready, result = events[0], events[-1]
    require(ready['engine_version'] == result['engine_version'] == 'single-frontier-expander-v1',
            'Wrong expander version')
    for e in (ready, result):
        require(e['core_length'] == identity['core_length'] and e['fixed_threshold'] == identity['threshold'],
                'Native pass scope changed')
    require(ready['full_global_alphabet'] is True and ready['alphabet_hex'] == binding['full_alphabet_hex'],
            'Full relevant alphabet changed')
    require(ready['profile'] == 'compact' and ready['local_absent_equivalence_skipping'] is False,
            'Native exception universe changed')
    alphabet = decode_hex(ready['alphabet_hex'])
    require(ready['alphabet_size'] == len(alphabet) and list(alphabet) == sorted(set(alphabet)),
            'Invalid native alphabet')
    require(ready['frontier_sha256'] == frontier_hash
            and ready['character_bounds_sha256'] == binding['character_bounds_sha256']
            and ready['weights_sha256'] == binding['weights_sha256'], 'Native pass used different inputs')
    length = identity['core_length']
    expected = sum(n for l, n in cache.metadata['length_histogram'].items() if abs(int(l) - length) <= 2)
    require(ready['source_target_count'] == cache.metadata['target_count']
            and ready['length_eligible_target_count'] == expected
            and ready['prompt_count'] == cache.prompt_count and ready['max_raw_length'] == 8,
            'Native target domain differs')
    parents = events[1:-1]
    require(len(parents) == len(frontier) == ready['input_regions'] == result['input_regions'],
            'Pass did not account for every input parent')
    seen, pending, found, processed = set(), [], [], 0
    for event in parents:
        require(event['event'] == 'parent', 'Unexpected native transition')
        number = event['parent_id']
        require(type(number) is int and 0 <= number < len(frontier) and number not in seen,
                'Duplicated or invalid parent')
        seen.add(number)
        parent = frontier[number]
        require(event['prefix_hex'] == parent['prefix_hex']
                and event['inherited_upper'] == parent['upper_bound'], 'Parent identity changed')
        require(type(event['processed']) is bool, 'Invalid parent completion flag')
        require(type(event['parent_upper']) is int and 0 <= event['parent_upper'] <= parent['upper_bound'],
                'Invalid refined parent bound')
        if not event['processed']:
            require(not event['children'] and not event['exceptions'], 'Retained parent has partial replacement')
            require(event['parent_upper'] == parent['upper_bound'], 'Retained parent bound changed')
            pending.append(parent)
            continue
        processed += 1
        text = decode_hex(parent['prefix_hex'])
        for child in event['children']:
            c = decode_hex(child['prefix_hex'])
            require(c.startswith(text) and len(c) == len(text) + 1 and len(c) < length
                    and c[-1] in alphabet, 'Child is not an eligible immediate descendant')
            require(not (length == 8 and len(c) == 8 and c.endswith('s')), 'Ineligible terminal s')
            require(type(child['upper_bound']) is int
                    and identity['threshold'] < child['upper_bound'] <= event['parent_upper'],
                    'Invalid child upper bound')
            pending.append(child)
        for exception in event['exceptions']:
            require(len(text) >= length - 1, 'Exception skipped more than one frontier level')
            require(exception['score'] <= event['parent_upper'], 'Exception exceeds refined bound')
            found.append(verify_exception(exception, parent, identity, weights, cache))
    prefix_free(pending, length)
    require(len({e['raw'] for e in found}) == len(found), 'Duplicate leaf exception')
    require(result['processed_parents'] == processed and result['retained_parents'] == len(frontier) - processed
            and result['output_regions'] == len(pending) and result['exception_count'] == len(found),
            'Native pass counters differ')
    require(result['all_parents_processed'] == (processed == len(frontier))
            and result['output_frontier_empty'] == (not pending), 'Native completion flags differ')
    pending.sort(key=lambda r: (-r['upper_bound'], len(decode_hex(r['prefix_hex'])), r['prefix_hex']))
    return pending, found


def replay(state, initial, output, cache, weights):
    require(state['identity'] == initial['identity'] and state['bindings'] == initial['bindings'],
            'Immutable proof premises changed')
    frontier, exceptions = initial['frontier'], dict(initial['exceptions'])
    seen = set()
    for ref in state['receipts']:
        require(ref['path'] not in seen, 'Pass receipt repeated')
        seen.add(ref['path'])
        path = safe_output_path(output, ref['path'])
        require(sha(path) == ref['sha256'], 'Pass receipt changed')
        r = read(path)
        require(r['before_frontier_sha256'] == frontier_digest(frontier), 'Pass predecessor changed')
        selected_count = r.get('selected_count', len(frontier))
        require(type(selected_count) is int and 0 < selected_count <= len(frontier),
                'Invalid selected-parent count')
        selected = frontier[:selected_count]
        folder = path.parent
        require(sha(folder / 'frontier.tsv') == r['frontier_file_sha256']
                and sha(folder / 'native.jsonl') == r['stdout_sha256']
                and sha(folder / 'stderr.txt') == r['stderr_sha256'], 'Pass input/log bytes changed')
        expected_text = ''.join(f"{p['prefix_hex']}\t{p['upper_bound']}\n" for p in selected)
        require((folder / 'frontier.tsv').read_bytes() == expected_text.encode('ascii'), 'Pass frontier differs')
        require(r['command'] == command_for(output, folder, cache, state, r['seconds_limit']),
                'Pass command differs from pinned inputs')
        require(r['native_sha256'] == state['bindings']['native_sha256'], 'Pass engine changed')
        found = []
        if r['returncode'] == 0 and not r['timed_out']:
            events = [json.loads(line) for line in (folder / 'native.jsonl').read_text().splitlines()]
            expanded, found = validate(events, selected, state, weights, cache, r['frontier_file_sha256'])
            frontier = merge_selected(frontier, selected_count, expanded)
        require(found == r['exceptions'], 'Saved exception verification differs')
        for e in found:
            require(e['raw'] not in exceptions or exceptions[e['raw']] == e, 'Exception evidence changed')
            exceptions[e['raw']] = e
        require(r['after_frontier_sha256'] == frontier_digest(frontier), 'Pass result changed')
    require(frontier == state['frontier'] and exceptions == state['exceptions'], 'State does not replay')
    require(state['bounds'] == bounds(state), 'Final bound does not follow from the evidence')


def command_for(output, folder, cache, state, seconds):
    require(0 < seconds <= 60, 'Invalid pass time limit')
    return [str(NATIVE), '--targets', str(cache.index / 'targets.bin'),
            '--memberships', str(cache.index / 'memberships.bin'),
            '--weights', str(output / 'weights.txt'), '--character-bounds', str(output / 'bounds.tsv'),
            '--frontier', str(folder / 'frontier.tsv'), '--core-length', str(state['identity']['core_length']),
            '--threshold', str(state['identity']['threshold']), '--time-limit', str(seconds)]


def merge_selected(frontier, selected_count, expanded):
    """Replace only the selected leading parents; preserve every other region."""
    require(type(selected_count) is int and 0 < selected_count <= len(frontier),
            'Invalid selected-parent count')
    pending = list(frontier[selected_count:]) + expanded
    prefix_free(pending)
    pending.sort(key=lambda r: (-r['upper_bound'], len(decode_hex(r['prefix_hex'])), r['prefix_hex']))
    return pending


def run(output, source_audit, native_audit, refinement_audit=None, passes=1, seconds=30,
        max_parents=256):
    output = Path(output).resolve()
    require(passes >= 0 and 0 < seconds <= 60 and type(max_parents) is int and max_parents > 0,
            'Invalid pass controls')
    output.mkdir(parents=True, exist_ok=True)
    (output / 'controllers').mkdir(exist_ok=True)
    copy_bound(Path(__file__), output / 'controllers' / (LOADED_SHA + '.py'), LOADED_SHA)
    with exclusive_lock(output / 'controller.lock'):
        cache = CoverageCache(cache=output / 'exceptions.sqlite')
        try:
            initial, weights = prepare(output, source_audit, native_audit, refinement_audit, cache)
            path = output / 'state.json'
            if path.exists():
                state = read(path)
                replay(state, initial, output, cache, weights)
            else:
                state = {**initial, 'created_utc': utc(), 'receipts': []}
                save(path, state)
            for _ in range(passes):
                if not state['frontier']:
                    break
                folder = output / 'passes' / f"{len(state['receipts']):04d}"
                retry = 0
                while folder.exists():
                    retry += 1
                    folder = output / 'passes' / f"{len(state['receipts']):04d}-retry{retry}"
                folder.mkdir(parents=True)
                selected_count = min(max_parents, len(state['frontier']))
                selected = state['frontier'][:selected_count]
                content = ''.join(f"{r['prefix_hex']}\t{r['upper_bound']}\n" for r in selected)
                (folder / 'frontier.tsv').write_bytes(content.encode('ascii'))
                command = command_for(output, folder, cache, state, seconds)
                save(folder / 'attempt.json', {'command': command, 'started_utc': utc(),
                    'controller_sha256': LOADED_SHA, 'before_frontier_sha256': frontier_digest(state['frontier'])})
                execution = execute_native(command, folder / 'native.jsonl', folder / 'stderr.txt', seconds + 30)
                pending, found = state['frontier'], []
                if execution['returncode'] == 0 and not execution['timed_out']:
                    expanded, found = validate(execution['events'], selected, state, weights, cache,
                                               sha(folder / 'frontier.tsv'))
                    pending = merge_selected(state['frontier'], selected_count, expanded)
                exceptions = dict(state['exceptions'])
                for e in found:
                    require(e['raw'] not in exceptions or exceptions[e['raw']] == e, 'Exception changed')
                    exceptions[e['raw']] = e
                receipt = {'command': command, 'seconds_limit': seconds, 'selected_count': selected_count,
                    'native_sha256': state['bindings']['native_sha256'], 'controller_sha256': LOADED_SHA,
                    'before_frontier_sha256': frontier_digest(state['frontier']),
                    'after_frontier_sha256': frontier_digest(pending),
                    'frontier_file_sha256': sha(folder / 'frontier.tsv'),
                    'stdout_sha256': sha(folder / 'native.jsonl'), 'stderr_sha256': sha(folder / 'stderr.txt'),
                    'returncode': execution['returncode'], 'timed_out': execution['timed_out'],
                    'elapsed_seconds': execution['seconds'], 'exceptions': found, 'created_utc': utc()}
                receipt_path = folder / 'receipt.json'
                save(receipt_path, receipt)
                state = {**state, 'frontier': pending, 'exceptions': exceptions,
                         'updated_utc': utc(), 'receipts': state['receipts'] +
                         [{'path': str(receipt_path.relative_to(output)), 'sha256': sha(receipt_path)}]}
                state['bounds'] = bounds(state)
                save(path, state)
                print(json.dumps({'pass': len(state['receipts']), **state['bounds']}), flush=True)
                if execution['returncode'] != 0 or execution['timed_out']:
                    break
            replay(state, initial, output, cache, weights)
            return state
        finally:
            cache.close()


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--source-audit', type=Path, required=True)
    p.add_argument('--native-audit', type=Path, required=True)
    p.add_argument('--refinement-audit', type=Path)
    p.add_argument('--passes', type=int, default=1)
    p.add_argument('--seconds', type=float, default=30)
    p.add_argument('--max-parents', type=int, default=256,
                   help='Expand only this many highest-bound parents per pass; all others stay pending.')
    a = p.parse_args()
    result = run(a.output, a.source_audit, a.native_audit, a.refinement_audit,
                 a.passes, a.seconds, a.max_parents)
    print(json.dumps(result['bounds']))
