"""Independent proof-log replay and full-bank score audit of threshold states.

No production controller, normalizer, index decoder or coverage cache is imported.
Run after the owning controller exits so the audited snapshot remains stable.
"""
import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import string
import struct
import time

from rapidfuzz.distance import DamerauLevenshtein

ROOT = Path(__file__).resolve().parents[1]
INDEX = ROOT / 'outputs/global-deepcut-max8/index'


def read(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def sha(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(4 * 1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def decode(value):
    result = bytes.fromhex(value).decode('utf-8')
    assert result.encode().hex() == value
    return result


def frontier_sha(rows):
    return hashlib.sha256(json.dumps(rows, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def check_frontier(rows, length):
    prefixes = []
    for row in rows:
        p = decode(row['prefix_hex'])
        assert len(p) <= length and type(row['upper_bound']) is int and row['upper_bound'] >= 0
        prefixes.append(p)
    ordered = sorted(prefixes)
    assert not any(b.startswith(a) for a, b in zip(ordered, ordered[1:]))


def norm(raw):
    assert isinstance(raw, str) and 1 <= len(raw) <= 8 and raw == raw.lower()
    assert not any(c.isspace() for c in raw)
    return raw[:-1] if raw.endswith('s') else raw


def independent_search_input(folder, ident, reference):
    """Bind an audited auxiliary index without importing registry/controller code."""
    key = reference['id']
    assert len(key) == 64 and set(key) <= set('0123456789abcdef')
    assert key == hashlib.sha256((reference['manifest_sha256'] + ':' + reference['audit_sha256']).encode()).hexdigest()
    directory = folder / 'search-inputs' / key
    assert sha(directory / 'manifest.json') == reference['manifest_sha256']
    assert sha(directory / 'audit.json') == reference['audit_sha256']
    manifest, receipt = read(directory / 'manifest.json'), read(directory / 'audit.json')
    assert receipt['status'] == 'passed' and receipt['manifest_sha256'] == reference['manifest_sha256']
    for field in ('source_sha256', 'index_identity', 'index_file_hashes', 'model_version',
                  'rules', 'weights_sha256', 'prompt_count', 'core_length'):
        assert manifest[field] == receipt[field] == ident[field]
    for field in ('every_positive_relevant_target_preserved', 'original_record_and_posting_bytes_preserved',
                  'full_relevant_alphabet_preserved', 'source_order_preserved'):
        assert receipt[field] is True
    for field in ('derived_target_count', 'positive_target_count', 'original_relevant_target_count',
                  'full_alphabet_hex', 'files'):
        assert manifest[field] == receipt[field]
    assert manifest['allowance'] == 2 and manifest['max_raw_length'] == 8 and manifest['profile'] == 'compact'
    assert set(manifest['files']) == {'targets.bin', 'memberships.bin', 'source-ids.u32'}
    for name, spec in manifest['files'].items():
        assert (directory / name).stat().st_size == spec['bytes'] and sha(directory / name) == spec['sha256']
    return directory, manifest


def audit(folder):
    started = time.perf_counter()
    state_bytes = (folder / 'state.json').read_bytes()
    state = json.loads(state_bytes)
    ident = state['identity']
    metadata = read(INDEX / 'metadata.json')
    length, cutoff = ident['core_length'], ident['threshold']
    assert length in (7, 8) and type(cutoff) is int and cutoff >= 0
    assert ident['profile'] == 'compact' and ident['max_raw_length'] == 8
    assert ident['controller_format'] == 'single-threshold-controller-v1'
    assert ident['engine_version'] == 'single-threshold-search-v1'
    for key in ('source_sha256', 'index_identity', 'model_version', 'rules'):
        assert ident[key] == metadata[key] == ident['bound_proof_identity'][key]
    assert sha(metadata['source_path']) == ident['source_sha256']
    for name, digest in ident['index_file_hashes'].items():
        assert sha(INDEX / name) == digest == metadata['files'][name]['sha256']
    assert ident['index_file_hashes'] == ident['bound_proof_identity']['index_file_hashes']
    native = ROOT / 'scripts/single_threshold_search.exe'
    assert sha(native) == ident['native_sha256']
    native_audit = read(folder / 'native-audit.json')
    assert sha(folder / 'native-audit.json') == ident['native_audit_sha256']
    assert native_audit['status'] == 'passed' and native_audit['native_sha256'] == ident['native_sha256']
    bundle = folder / 'bounds'
    for name, digest in ident['bounds_files'].items():
        assert sha(bundle / name) == digest
    base_manifest, base_audit = read(bundle / 'manifest.json'), read(bundle / 'input-audit.json')
    assert base_audit['status'] == 'passed'
    premise = base_audit['positional_inputs_audit']
    assert premise['manifest_sha256'] == ident['bounds_files']['manifest.json']
    for key in ('source_sha256', 'index_identity', 'weights_sha256'):
        assert premise[key] == base_manifest[key] == ident[key]
    base_row = next(r for r in premise['main_tables'] if r['core_length'] == length)
    assert base_row['sha256'] == ident['bounds_files']['bounds.tsv']
    weights = [int(w) for w in (bundle / 'weights.txt').read_text().split()]
    assert set(weights) <= {0, 1}
    assert len(weights) == ident['prompt_count'] == metadata['prompt_count']
    assert weights.count(0) == ident['ignored_prompts']
    assert sha(bundle / 'weights.txt') == ident['weights_sha256']
    assert ident['root_region'] == {'prefix_hex': '', 'upper_bound': sum(weights)}
    table_path, table_hash = bundle / 'bounds.tsv', ident['bounds_files']['bounds.tsv']
    expected_alphabet = None
    if 'extension' in ident:
        ext = ident['extension']
        assert sha(bundle / 'extension-manifest.json') == ext['manifest_sha256']
        assert sha(bundle / 'extension-audit.json') == ext['audit_sha256']
        extension, proof = read(bundle / 'extension-manifest.json'), read(bundle / 'extension-audit.json')
        assert proof['status'] == 'passed' and proof['manifest_sha256'] == ext['manifest_sha256']
        for key in ('source_sha256', 'index_identity', 'weights_sha256', 'index_file_hashes'):
            assert extension[key] == proof[key] == ident[key]
        row = next(r for r in extension['main_tables'] if r['core_length'] == length)
        audited_row = next(r for r in proof['tables'] if r['core_length'] == length)
        assert row['sha256'] == audited_row['table_sha256'] == ext['table_sha256']
        assert row['base_bounds_sha256'] == ident['bounds_files']['bounds.tsv']
        table_path, table_hash = bundle / 'effective.tsv', ext['table_sha256']
        assert sha(table_path) == table_hash
        expected_alphabet = decode(row['full_alphabet_hex'])
    raw_queries = {state['baseline']['raw']} | set(state['exceptions'])
    records, seen_receipts, auxiliary = [], set(), {}
    for reference in state['receipts']:
        path = (folder / reference['path']).resolve()
        assert path.is_relative_to(folder) and path not in seen_receipts
        seen_receipts.add(path)
        assert sha(path) == reference['sha256']
        receipt = read(path)
        assert receipt['native_sha256'] == ident['native_sha256']
        assert sha(path.parent / 'native.jsonl') == receipt['stdout_sha256']
        assert sha(path.parent / 'native.stderr.txt') == receipt['stderr_sha256']
        success = receipt['returncode'] == 0 and not receipt['timed_out']
        events = []
        lines = (path.parent / 'native.jsonl').read_bytes().splitlines()
        for i, line in enumerate(lines):
            try:
                event = json.loads(line)
            except (ValueError, UnicodeDecodeError):
                assert not success and i == len(lines) - 1
                continue
            assert event.get('event') != 'incumbent'
            if event.get('event') == 'exception':
                raw_queries.add(decode(event['raw_hex']))
            events.append(event)
        selected = receipt.get('search_input')
        if selected is not None:
            key = json.dumps(selected, sort_keys=True)
            if key not in auxiliary:
                auxiliary[key] = independent_search_input(folder, ident, selected)
        records.append((receipt, events, success, selected))
    query = {raw: (norm(raw), 0 if len(raw) <= 4 else 1 if len(raw) <= 7 else 2)
             for raw in raw_queries}
    full_masks = {raw: set() for raw in query}
    alphabet = set(string.ascii_lowercase)
    histogram = Counter()
    with (INDEX / 'targets.bin').open('rb') as targets, (INDEX / 'memberships.bin').open('rb') as posts:
        assert targets.read(8) == b'KRDCI001' and posts.read(8) == b'KRDCP001'
        n = struct.unpack('<I', targets.read(4))[0]
        assert n == struct.unpack('<I', posts.read(4))[0] == metadata['target_count']
        assert struct.unpack('<I', posts.read(4))[0] == len(weights)
        for _ in range(n):
            size = struct.unpack('<H', targets.read(2))[0]
            target = targets.read(size).decode()
            count = struct.unpack('<H', posts.read(2))[0]
            ids = struct.unpack('<' + 'H' * count, posts.read(2 * count))
            assert list(ids) == sorted(set(ids)) and all(q < len(weights) for q in ids)
            target_length = len(target)
            histogram[str(target_length)] += 1
            if abs(target_length - length) <= 2:
                alphabet.update(target)
            for raw, (core, radius) in query.items():
                if abs(target_length - len(core)) <= radius and DamerauLevenshtein.distance(core, target, score_cutoff=radius) <= radius:
                    full_masks[raw].update(ids)
        assert not targets.read(1) and not posts.read(1)
    alphabet = ''.join(sorted(alphabet))
    assert dict(histogram) == metadata['length_histogram']
    if expected_alphabet is not None:
        assert alphabet == expected_alphabet
    full_masks = {raw: sorted(ids) for raw, ids in full_masks.items()}
    baseline = state['baseline']
    assert baseline['prompt_ids'] == full_masks[baseline['raw']]
    assert baseline['coverage_count'] == len(baseline['prompt_ids'])
    frontier, exceptions = [ident['root_region']], {}
    failed, finished = 0, 0
    for receipt, events, success, selected in records:
        parent = receipt['parent']
        assert frontier.count(parent) == 1
        assert receipt['before_frontier_sha256'] == frontier_sha(frontier)
        command = receipt['command']
        assert len(command) % 2 == 1 and Path(command[0]).resolve() == native.resolve()
        opts = dict(zip(command[1::2], command[2::2]))
        assert len(opts) * 2 + 1 == len(command)
        search_directory, search_metadata = INDEX, None
        if selected is not None:
            search_directory, search_metadata = auxiliary[json.dumps(selected, sort_keys=True)]
            assert decode(search_metadata['full_alphabet_hex']) == alphabet
            assert search_metadata['original_relevant_target_count'] == sum(c for k, c in histogram.items() if abs(int(k) - length) <= 2)
        assert opts == {'--targets': str(search_directory / 'targets.bin'), '--memberships': str(search_directory / 'memberships.bin'),
                        '--weights': str(bundle / 'weights.txt'), '--character-bounds': str(table_path),
                        '--core-length': str(length), '--max-raw-length': '8', '--profile': 'compact',
                        '--prefix-hex': parent['prefix_hex'], '--threshold': str(cutoff),
                        '--time-limit': str(receipt['seconds_limit'])}
        assert 0 < receipt['seconds_limit'] <= 60
        found, seen = [], set()
        for event in events:
            if event.get('event') != 'exception':
                continue
            raw, core = decode(event['raw_hex']), decode(event['core_hex'])
            assert raw not in seen
            seen.add(raw)
            assert core == norm(raw) and len(core) == length and core.startswith(decode(parent['prefix_hex']))
            assert raw == (core + 's' if length < 8 else core)
            ids = full_masks[raw]
            positive = [q for q in ids if weights[q]]
            score = sum(weights[q] for q in ids)
            assert event['score'] == score and event['prompt_ids'] == positive
            assert event['coverage_count'] == len(positive)
            assert cutoff < score <= parent['upper_bound']
            assert event['typed_length'] == len(raw) and event['budget'] == query[raw][1]
            row = {'raw': raw, 'core': core, 'residual_coverage': score,
                   'coverage_count': len(ids), 'prompt_ids': ids}
            assert raw not in exceptions or exceptions[raw] == row
            exceptions[raw] = row
            found.append(row)
        assert found == receipt['exceptions']
        if success:
            assert events[0]['event'] == 'ready' and events[-1]['event'] == 'result'
            assert sum(e.get('event') == 'ready' for e in events) == 1
            assert sum(e.get('event') == 'result' for e in events) == 1
            ready, result = events[0], events[-1]
            for event in (ready, result):
                assert event['fixed_threshold'] == cutoff and event['engine_version'] == ident['engine_version']
                assert event['core_length'] == length and event['profile'] == 'compact'
                assert event['prefix_hex'] == parent['prefix_hex']
                assert event['character_bounds_sha256'] == table_hash
            assert ready['full_global_alphabet'] is True and decode(ready['alphabet_hex']) == alphabet
            assert ready['alphabet_size'] == len(alphabet) and ready['prompt_count'] == len(weights)
            assert ready['max_raw_length'] == 8
            if search_metadata is None:
                assert ready['source_target_count'] == metadata['target_count']
                assert ready['length_eligible_target_count'] == sum(c for k, c in histogram.items() if abs(int(k) - length) <= 2)
            else:
                assert ready['source_target_count'] == ready['length_eligible_target_count'] == search_metadata['derived_target_count']
                assert ready['relevant_target_count'] == search_metadata['positive_target_count']
            assert result['exception_count'] == len(found)
            maximum = max((r['residual_coverage'] for r in found), default=None)
            assert result['maximum_exception_score'] == maximum
            children = result['frontier']
            check_frontier(children, length)
            for child in children:
                cp, pp = decode(child['prefix_hex']), decode(parent['prefix_hex'])
                assert cp.startswith(pp) and len(cp) > len(pp) and set(cp) <= set(alphabet)
                assert cutoff < child['upper_bound'] <= sum(weights)
            assert type(result['complete']) is bool and result['complete'] == (not children)
            assert result['certified_upper_bound'] == max([cutoff, maximum or 0] + [r['upper_bound'] for r in children])
            frontier = [r for r in frontier if r != parent] + [
                {'prefix_hex': r['prefix_hex'], 'upper_bound': min(r['upper_bound'], parent['upper_bound'])}
                for r in children]
            check_frontier(frontier, length)
            frontier = [r for r in frontier if r['upper_bound'] > cutoff]
            frontier.sort(key=lambda r: (-r['upper_bound'], len(decode(r['prefix_hex'])), r['prefix_hex']))
            finished += 1
        else:
            failed += 1
        assert receipt['after_frontier_sha256'] == frontier_sha(frontier)
    assert frontier == state['frontier'] and exceptions == state['exceptions']
    exception_full_max = max((r['coverage_count'] for r in exceptions.values()), default=0)
    verified = max(baseline['coverage_count'], exception_full_max)
    closed_upper = cutoff + ident['ignored_prompts']
    pending_upper = max((r['upper_bound'] + ident['ignored_prompts'] for r in frontier), default=0)
    full_upper = max(closed_upper, exception_full_max, pending_upper)
    expected = {'best_verified_full_coverage': verified, 'certified_fixed_length_upper_bound': full_upper,
                'exception_count': len(exceptions), 'pending_regions': len(frontier), 'complete': not frontier}
    assert all(state['bounds'][k] == v for k, v in expected.items())
    assert (folder / 'state.json').read_bytes() == state_bytes, 'State changed during audit; rerun after its controller exits'
    return {'status': 'passed', 'state_directory': str(folder),
            'state_sha256': hashlib.sha256(state_bytes).hexdigest(), 'core_length': length,
            'source_sha256': ident['source_sha256'], 'index_identity': ident['index_identity'],
            'native_sha256': ident['native_sha256'], 'weights_sha256': ident['weights_sha256'],
            'native_audit_sha256': ident['native_audit_sha256'], 'extension': ident.get('extension'),
            'fixed_threshold': cutoff, 'independently_replayed_receipts': len(records),
            'auxiliary_search_inputs_verified': [json.loads(k) for k in sorted(auxiliary)],
            'successful_jobs': finished, 'failed_jobs_retaining_parent': failed,
            'independently_scored_raw_inputs': len(query), 'independent_scores': [
                {'raw': raw, 'coverage_count': len(full_masks[raw]),
                 'residual_coverage': sum(weights[q] for q in full_masks[raw])}
                for raw in sorted(query)], 'bounds': expected,
            'created_utc': datetime.now(timezone.utc).isoformat(), 'auditor_sha256': sha(__file__),
            'elapsed_seconds': time.perf_counter() - started,
            'scope': 'Independent source/index and proof-premise binding; every native log and parent/child '
                     'transition replayed from the root with immutable threshold; failed parents retained; '
                     'all baseline/exception masks independently rescored through the complete index with '
                     'RapidFuzz unrestricted Damerau. Pending regions explicitly remain unproved.'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state-directory', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = audit(args.state_directory.resolve())
    args.output.parent.mkdir(parents=True, exist_ok=True)
    snapshot = (args.state_directory / 'state.json').read_bytes()
    assert hashlib.sha256(snapshot).hexdigest() == result['state_sha256'], 'State changed before snapshot publication'
    snapshot_path = args.output.with_name(args.output.stem + '-state.json')
    snapshot_path.write_bytes(snapshot)
    result['snapshot_path'] = str(snapshot_path.resolve())
    args.output.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(result))
