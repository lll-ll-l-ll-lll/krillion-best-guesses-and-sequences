"""Independent production proof replay for atomic shared-prefix expansion."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import struct
import time
from rapidfuzz.distance import DamerauLevenshtein
from audit_single_threshold_state import ROOT, INDEX, read, sha, decode, check_frontier, frontier_sha, norm


def audit(folder):
    started = time.perf_counter()
    state_bytes = (folder / 'state.json').read_bytes()
    state = json.loads(state_bytes)
    ident, binding = state['identity'], state['bindings']
    length, cutoff, ignored = ident['core_length'], ident['threshold'], ident['ignored_prompts']
    assert length in (7, 8) and cutoff == 79 and ignored == 75
    names = {'source-audit.json': 'source_audit_sha256', 'source-state.json': 'source_state_sha256',
             'native-audit.json': 'native_audit_sha256', 'weights.txt': 'weights_sha256',
             'bounds.tsv': 'character_bounds_sha256', 'extension-manifest.json': 'extension_manifest_sha256',
             'extension-audit.json': 'extension_audit_sha256'}
    for filename, field in names.items():
        assert sha(folder / filename) == binding[field]
    source, premise = read(folder / 'source-state.json'), read(folder / 'source-audit.json')
    assert premise['status'] == 'passed' and premise['state_sha256'] == binding['source_state_sha256']
    assert sha(premise['snapshot_path']) == premise['state_sha256']
    assert ident == source['identity'] and state['baseline'] == source['baseline']
    assert ident['profile'] == 'compact' and ident['max_raw_length'] == 8
    native = ROOT / 'scripts/single_frontier_expander.exe'
    native_audit = read(folder / 'native-audit.json')
    assert native_audit['status'] == 'passed'
    assert sha(native) == native_audit['native_sha256'] == binding['native_sha256']
    metadata = read(INDEX / 'metadata.json')
    for key in ('source_sha256', 'index_identity', 'model_version', 'rules'):
        assert ident[key] == metadata[key]
    assert sha(metadata['source_path']) == ident['source_sha256']
    for name, digest in ident['index_file_hashes'].items():
        assert sha(INDEX / name) == digest == metadata['files'][name]['sha256']
    assert sha(ROOT / 'scripts/global_deepcut_scorer.exe') == ident['scorer_sha256']
    extension, ext_audit = read(folder / 'extension-manifest.json'), read(folder / 'extension-audit.json')
    assert ext_audit['status'] == 'passed'
    assert ext_audit['manifest_sha256'] == binding['extension_manifest_sha256'] == ident['extension']['manifest_sha256']
    assert binding['extension_audit_sha256'] == ident['extension']['audit_sha256']
    assert binding['character_bounds_sha256'] == ident['extension']['table_sha256']
    row = next(r for r in extension['main_tables'] if r['core_length'] == length)
    assert row['sha256'] == binding['character_bounds_sha256']
    assert row['full_alphabet_hex'] == binding['full_alphabet_hex']
    alphabet = decode(binding['full_alphabet_hex'])
    weights = [int(v) for v in (folder / 'weights.txt').read_text().split()]
    assert len(weights) == ident['prompt_count'] == metadata['prompt_count'] and set(weights) <= {0, 1}
    assert weights.count(0) == ignored and binding['weights_sha256'] == ident['weights_sha256']
    frontier = [dict(r) for r in source['frontier']]
    refinement_closed = 0
    if 'refinement_audit_sha256' in binding:
        for filename, field in (('refinement-audit.json', 'refinement_audit_sha256'),
                                ('refinement-metadata.json', 'refinement_metadata_sha256'),
                                ('refinement.jsonl', 'refinement_log_sha256')):
            assert sha(folder / filename) == binding[field]
        refinement, rmeta = read(folder / 'refinement-audit.json'), read(folder / 'refinement-metadata.json')
        assert refinement['status'] == 'passed'
        assert refinement['metadata_sha256'] == binding['refinement_metadata_sha256']
        assert refinement['native_output_sha256'] == binding['refinement_log_sha256']
        for key in ('source_sha256', 'index_identity', 'index_file_hashes', 'model_version', 'rules',
                    'weights_sha256', 'threshold', 'core_length', 'profile', 'max_raw_length'):
            assert rmeta['identity'][key] == ident[key]
        rows = [json.loads(l) for l in (folder / 'refinement.jsonl').read_text().splitlines()][1:-1]
        prefix_bounds = {decode(r['prefix_hex']): r['upper'] for r in rows}
        assert len(prefix_bounds) == len(rows)
        for region in frontier:
            prefix = decode(region['prefix_hex'])
            region['upper_bound'] = min([region['upper_bound']] +
                [prefix_bounds[prefix[:n]] for n in range(len(prefix) + 1) if prefix[:n] in prefix_bounds])
        refinement_closed = sum(r['upper_bound'] <= cutoff for r in frontier)
        frontier = [r for r in frontier if r['upper_bound'] > cutoff]
    frontier.sort(key=lambda r: (-r['upper_bound'], len(decode(r['prefix_hex'])), r['prefix_hex']))
    check_frontier(frontier, length)
    records, seen_paths = [], set()
    queries = set(state['exceptions']) | {state['baseline']['raw']}
    for reference in state['receipts']:
        path = (folder / reference['path']).resolve()
        assert path.is_relative_to(folder) and path not in seen_paths
        seen_paths.add(path)
        assert sha(path) == reference['sha256']
        receipt = read(path)
        controller_hash = receipt['controller_sha256']
        assert len(controller_hash) == 64 and set(controller_hash) <= set('0123456789abcdef')
        assert sha(folder / 'controllers' / (controller_hash + '.py')) == controller_hash
        for filename, key in (('frontier.tsv', 'frontier_file_sha256'), ('native.jsonl', 'stdout_sha256'), ('stderr.txt', 'stderr_sha256')):
            assert sha(path.parent / filename) == receipt[key]
        success = receipt['returncode'] == 0 and not receipt['timed_out']
        events = []
        if success:
            events = [json.loads(l) for l in (path.parent / 'native.jsonl').read_text().splitlines()]
            for p in events[1:-1]:
                queries.update(decode(e['raw_hex']) for e in p['exceptions'])
        records.append((path, receipt, events, success))
    query = {raw: (norm(raw), 0 if len(raw) <= 4 else 1 if len(raw) <= 7 else 2) for raw in queries}
    masks = {raw: set() for raw in query}
    with (INDEX / 'targets.bin').open('rb') as targets, (INDEX / 'memberships.bin').open('rb') as posts:
        assert targets.read(8) == b'KRDCI001' and posts.read(8) == b'KRDCP001'
        n = struct.unpack('<I', targets.read(4))[0]
        assert n == struct.unpack('<I', posts.read(4))[0] == metadata['target_count']
        assert struct.unpack('<I', posts.read(4))[0] == len(weights)
        for _ in range(n):
            target = targets.read(struct.unpack('<H', targets.read(2))[0]).decode()
            count = struct.unpack('<H', posts.read(2))[0]
            ids = struct.unpack('<' + 'H' * count, posts.read(2 * count))
            for raw, (core, radius) in query.items():
                if abs(len(core) - len(target)) <= radius and DamerauLevenshtein.distance(core, target, score_cutoff=radius) <= radius:
                    masks[raw].update(ids)
        assert not targets.read(1) and not posts.read(1)
    masks = {raw: sorted(ids) for raw, ids in masks.items()}
    baseline = state['baseline']
    assert baseline['prompt_ids'] == masks[baseline['raw']] and baseline['coverage_count'] == len(baseline['prompt_ids'])
    exceptions = dict(source['exceptions'])
    for raw, e in exceptions.items():
        assert e['prompt_ids'] == masks[raw] and e['coverage_count'] == len(masks[raw])
        assert e['residual_coverage'] == sum(weights[q] for q in masks[raw]) > cutoff
    successes = failed = transitions = retained = unselected_retained = 0
    for path, receipt, events, success in records:
        assert receipt['before_frontier_sha256'] == frontier_sha(frontier)
        assert receipt['native_sha256'] == binding['native_sha256']
        selected_count = receipt.get('selected_count', len(frontier))
        assert type(selected_count) is int and 0 < selected_count <= len(frontier)
        selected = frontier[:selected_count]
        expected_input = ''.join(r['prefix_hex'] + '\t' + str(r['upper_bound']) + '\n' for r in selected)
        assert (path.parent / 'frontier.tsv').read_bytes() == expected_input.encode('ascii')
        assert 0 < receipt['seconds_limit'] <= 60
        assert receipt['command'] == [str(native), '--targets', str(INDEX / 'targets.bin'),
            '--memberships', str(INDEX / 'memberships.bin'), '--weights', str(folder / 'weights.txt'),
            '--character-bounds', str(folder / 'bounds.tsv'), '--frontier', str(path.parent / 'frontier.tsv'),
            '--core-length', str(length), '--threshold', str(cutoff), '--time-limit', str(receipt['seconds_limit'])]
        found = []
        if success:
            successes += 1
            ready, parents, end = events[0], events[1:-1], events[-1]
            assert ready['event'] == 'ready' and end['event'] == 'result'
            for e in (ready, end):
                assert e['engine_version'] == 'single-frontier-expander-v1' and e['fixed_threshold'] == cutoff and e['core_length'] == length
            assert ready['full_global_alphabet'] is True and ready['local_absent_equivalence_skipping'] is False
            assert ready['alphabet_hex'] == binding['full_alphabet_hex'] and ready['alphabet_size'] == len(alphabet)
            assert ready['frontier_sha256'] == receipt['frontier_file_sha256']
            assert ready['character_bounds_sha256'] == binding['character_bounds_sha256'] and ready['weights_sha256'] == binding['weights_sha256']
            assert ready['source_target_count'] == metadata['target_count']
            assert ready['length_eligible_target_count'] == sum(v for k, v in metadata['length_histogram'].items() if abs(int(k) - length) <= 2)
            assert ready['prompt_count'] == len(weights) and ready['max_raw_length'] == 8 and ready['profile'] == 'compact'
            assert len(parents) == len(selected) == ready['input_regions'] == end['input_regions']
            assert sorted(p['parent_id'] for p in parents) == list(range(len(selected)))
            pending, processed = [], 0
            for p in parents:
                assert p['event'] == 'parent' and type(p['parent_id']) is int and type(p['processed']) is bool
                parent = selected[p['parent_id']]
                prefix = decode(parent['prefix_hex'])
                assert p['prefix_hex'] == parent['prefix_hex'] and p['inherited_upper'] == parent['upper_bound']
                assert type(p['parent_upper']) is int and 0 <= p['parent_upper'] <= parent['upper_bound']
                if not p['processed']:
                    assert p['parent_upper'] == parent['upper_bound'] and not p['children'] and not p['exceptions']
                    pending.append(parent)
                    retained += 1
                    continue
                processed += 1
                for child in p['children']:
                    cp = decode(child['prefix_hex'])
                    assert cp.startswith(prefix) and len(cp) == len(prefix) + 1 and len(cp) < length and set(cp) <= set(alphabet)
                    assert type(child['upper_bound']) is int and cutoff < child['upper_bound'] <= p['parent_upper']
                    pending.append(child)
                for e in p['exceptions']:
                    raw, core = decode(e['raw_hex']), decode(e['core_hex'])
                    assert len(prefix) >= length - 1 and len(core) == length and core.startswith(prefix)
                    assert raw == (core + 's' if length < 8 else core) and norm(raw) == core
                    ids = masks[raw]
                    positive = [q for q in ids if weights[q]]
                    score = sum(weights[q] for q in ids)
                    assert e['score'] == score and cutoff < score <= p['parent_upper']
                    assert e['prompt_ids'] == positive and e['coverage_count'] == len(positive)
                    assert e['typed_length'] == len(raw) and e['budget'] == 2
                    found.append({'raw': raw, 'core': core, 'residual_coverage': score, 'coverage_count': len(ids), 'prompt_ids': ids})
            assert len(set(e['raw'] for e in found)) == len(found)
            assert end['processed_parents'] == processed and end['retained_parents'] == len(selected) - processed
            assert end['output_regions'] == len(pending) and end['exception_count'] == len(found)
            assert end['all_parents_processed'] == (processed == len(selected)) and end['output_frontier_empty'] == (not pending)
            transitions += len(selected)
            unselected_retained += len(frontier) - selected_count
            frontier = frontier[selected_count:] + pending
            check_frontier(frontier, length)
            frontier.sort(key=lambda r: (-r['upper_bound'], len(decode(r['prefix_hex'])), r['prefix_hex']))
        else:
            failed += 1
        assert found == receipt['exceptions']
        for e in found:
            assert e['raw'] not in exceptions or exceptions[e['raw']] == e
            exceptions[e['raw']] = e
        assert receipt['after_frontier_sha256'] == frontier_sha(frontier)
    assert frontier == state['frontier'] and exceptions == state['exceptions']
    exception_max = max((r['coverage_count'] for r in exceptions.values()), default=0)
    bounds = {'best_verified_full_coverage': max(baseline['coverage_count'], exception_max),
        'certified_fixed_length_upper_bound': max(cutoff + ignored, exception_max, max((r['upper_bound'] + ignored for r in frontier), default=0)),
        'exception_count': len(exceptions), 'pending_regions': len(frontier), 'complete': not frontier}
    assert all(state['bounds'][key] == value for key, value in bounds.items())
    assert (folder / 'state.json').read_bytes() == state_bytes, 'State changed during audit'
    return {'status': 'passed', 'state_directory': str(folder), 'state_sha256': hashlib.sha256(state_bytes).hexdigest(),
        'source_state_sha256': binding['source_state_sha256'], 'core_length': length, 'fixed_threshold': cutoff,
        'native_sha256': binding['native_sha256'], 'independently_replayed_passes': len(records),
        'successful_passes': successes, 'failed_passes_retaining_whole_cover': failed,
        'parent_transitions_checked': transitions, 'unprocessed_parents_retained': retained,
        'unselected_parents_retained': unselected_retained,
        'regions_closed_by_audited_refinement': refinement_closed, 'independently_scored_inputs': len(query),
        'bounds': bounds, 'created_utc': datetime.now(timezone.utc).isoformat(), 'auditor_sha256': sha(__file__),
        'elapsed_seconds': time.perf_counter() - started,
        'scope': 'Source checkpoint and optional transferred refinement premise independently bound; native fixture identity pinned; '
                 'every parent transition independently replayed and failed passes retained; baseline and all exception masks '
                 'rescored through full original index with RapidFuzz unrestricted Damerau. Pending regions remain unproved.'}


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--directory', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    args = p.parse_args()
    result = audit(args.directory.resolve())
    snapshot = (args.directory / 'state.json').read_bytes()
    assert hashlib.sha256(snapshot).hexdigest() == result['state_sha256']
    snapshot_path = args.output.with_name(args.output.stem + '-state.json')
    snapshot_path.write_bytes(snapshot)
    result['snapshot_path'] = str(snapshot_path.resolve())
    args.output.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(result))
