"""Independent full-index census and premise audit of added symbol bounds."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import string
import struct
import time

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / 'outputs/global-search-max8'
INDEX = ROOT / 'outputs/global-deepcut-max8/index'


def read(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def table(path):
    values = {}
    for line in Path(path).read_text().splitlines():
        if not line or line.startswith('#'):
            continue
        p, cp, upper = map(int, line.split())
        assert (p, chr(cp)) not in values and upper >= 0
        values[p, chr(cp)] = upper
    return values


def audit(manifest_path):
    started = time.perf_counter()
    manifest, metadata = read(manifest_path), read(INDEX / 'metadata.json')
    assert manifest['source_sha256'] == metadata['source_sha256']
    assert manifest['index_identity'] == metadata['index_identity']
    for name, digest in manifest['index_file_hashes'].items():
        assert sha(INDEX / name) == digest == metadata['files'][name]['sha256']
    assert sha(manifest['weights_path']) == manifest['weights_sha256']
    weights = [int(v) for v in Path(manifest['weights_path']).read_text().split()]
    assert set(weights) <= {0, 1} and len(weights) == metadata['prompt_count']
    assert weights.count(0) == manifest['ignored_prompt_count']
    actual = {length: {'all': set(string.ascii_lowercase), 'positive': set(string.ascii_lowercase),
                       'all_targets': 0, 'positive_targets': 0} for length in (7, 8)}
    # Independently read every target/posting with stream decoding; do not call
    # the builder's census, decoder or table construction.
    with (INDEX / 'targets.bin').open('rb') as targets, (INDEX / 'memberships.bin').open('rb') as postings:
        assert targets.read(8) == b'KRDCI001' and postings.read(8) == b'KRDCP001'
        n = struct.unpack('<I', targets.read(4))[0]
        assert n == struct.unpack('<I', postings.read(4))[0] == metadata['target_count']
        assert struct.unpack('<I', postings.read(4))[0] == len(weights)
        for _ in range(n):
            size = struct.unpack('<H', targets.read(2))[0]
            word = targets.read(size).decode('utf-8')
            count = struct.unpack('<H', postings.read(2))[0]
            ids = struct.unpack('<' + 'H' * count, postings.read(2 * count))
            assert list(ids) == sorted(set(ids)) and all(i < len(weights) for i in ids)
            positive = bool(set(ids) - {i for i in ids if weights[i] == 0})
            for length, row in actual.items():
                if length - 2 <= len(word) <= length + 2:
                    row['all'].update(word)
                    row['all_targets'] += 1
                    if positive:
                        row['positive'].update(word)
                        row['positive_targets'] += 1
        assert not targets.read(1) and not postings.read(1)
    checked = []
    for row in manifest['main_tables']:
        length = row['core_length']
        census = actual[length]
        bundle = Path(row['base_bundle_path'])
        for name, key in [('manifest.json', 'base_manifest_sha256'),
                          ('bounds.tsv', 'base_bounds_sha256'),
                          ('input-audit.json', 'base_input_audit_sha256'),
                          ('native-audit.json', 'base_native_audit_sha256')]:
            assert sha(bundle / name) == row[key]
        base_manifest = read(bundle / 'manifest.json')
        base_audit = read(bundle / 'input-audit.json')
        assert base_audit['status'] == 'passed'
        proof = base_audit['positional_inputs_audit']
        assert proof['manifest_sha256'] == row['base_manifest_sha256']
        for key in ('source_sha256', 'index_identity', 'weights_sha256'):
            assert proof[key] == base_manifest[key] == manifest[key]
        proof_table = next(v for v in proof['main_tables'] if v['core_length'] == length)
        assert proof_table['sha256'] == row['base_bounds_sha256']
        helper_path = BASE / f'validation/one-sentinel-L{length}-decisions-audit.json'
        helper_audit = read(helper_path)
        assert helper_audit['status'] == 'passed'
        helper = helper_audit['one_sentinel_decisions_audit']
        assert sha(row['helper_receipt_path']) == row['helper_receipt_sha256'] == helper['decision_manifest_sha256']
        for key in ('source_sha256', 'index_identity', 'weights_sha256'):
            assert helper[key] == manifest[key]
        helper_values = [next(j['certified_upper_bound'] for j in helper['jobs']
                              if j['core_length'] == length and j['sentinel_position'] == p)
                         for p in range(length)]
        for reference in row['helper_upgrade_audits']:
            assert sha(reference['path']) == reference['sha256']
            upgrade = read(reference['path'])
            assert upgrade['status'] == 'passed'
            for result in upgrade['helper_tightening_audit']['results']:
                if result['core_length'] != length:
                    continue
                for key in ('source_sha256', 'index_identity', 'weights_sha256'):
                    assert result[key] == manifest[key]
                assert sha(result['receipt_path']) == result['receipt_sha256']
                p = result['sentinel_position']
                helper_values[p] = min(helper_values[p], result['certified_upper_bound'])
        assert helper_values == row['position_helper_upper_bounds']
        base = table(bundle / 'bounds.tsv')
        full = table(row['path'])
        assert sha(row['path']) == row['sha256']
        base_alphabet = {c for _, c in base}
        assert set(base) == {(p, c) for p in range(length) for c in base_alphabet}
        assert census['positive'] <= base_alphabet <= census['all']
        added = census['all'] - base_alphabet
        assert not added.intersection(census['positive'])
        assert full == {**base, **{(p, c): helper_values[p] for p in range(length) for c in added}}
        for key, value in [('full_alphabet_hex', census['all']),
                           ('positive_alphabet_hex', census['positive']),
                           ('base_alphabet_hex', base_alphabet), ('added_characters_hex', added)]:
            assert row[key] == ''.join(sorted(value)).encode().hex()
        assert row['full_relevant_target_count'] == census['all_targets']
        assert row['positive_relevant_target_count'] == census['positive_targets']
        assert row['relevant_target_lengths'] == [length - 2, length + 2]
        assert row['rows'] == len(full) and row['base_rows'] == len(base)
        assert row['added_symbol_count'] == len(added)
        assert all(v <= manifest['fixed_threshold'] for v in helper_values)
        checked.append({'core_length': length, 'rows_checked': len(full),
                        'added_symbols': len(added), 'full_alphabet_size': len(census['all']),
                        'positive_alphabet_size': len(census['positive']),
                        'full_relevant_targets': census['all_targets'],
                        'positive_relevant_targets': census['positive_targets'],
                        'position_helper_upper_bounds': helper_values,
                        'table_sha256': row['sha256'],
                        'base_input_audit_sha256': row['base_input_audit_sha256'],
                        'helper_audit_sha256': sha(helper_path)})
    return {'status': 'passed', 'manifest_path': str(manifest_path),
            'manifest_sha256': sha(manifest_path), 'source_sha256': manifest['source_sha256'],
            'index_identity': manifest['index_identity'], 'weights_sha256': manifest['weights_sha256'],
            'index_file_hashes': manifest['index_file_hashes'], 'tables': checked,
            'all_target_records_checked': metadata['target_count'],
            'created_utc': datetime.now(timezone.utc).isoformat(),
            'auditor_sha256': sha(__file__), 'elapsed_seconds': time.perf_counter() - started,
            'scope': 'Independent stream census of every indexed target and posting, full L±2 '
                     'alphabet absence checks including L+2, unchanged base rows, exact added rows, '
                     'and all prior independently audited sentinel-bound premises. For an added symbol '
                     'absent from positive targets, replacing one occurrence with the absent sentinel '
                     'preserves residual distances; map other outside symbols to a while holding the '
                     'sentinel position fixed to obtain a dominating eligible helper query. This bounds '
                     'all added-symbol branches without deleting them from the input universe.'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifest', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = audit(args.manifest.resolve())
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(result))
