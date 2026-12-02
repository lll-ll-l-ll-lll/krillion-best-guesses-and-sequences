"""Extend audited residual bounds to the full exception-search alphabet.

Existing tables were built for a positive-weight-only alphabet. Exception
enumeration preserves ignored-only characters too. A character absent from
every positive-weight target has zero incidence and is bounded directly by
the already audited fixed-position one-sentinel bound.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import string
import struct
import time

from run_character_bound_search import verify_bound_bundle

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / 'outputs/global-search-max8'
INDEX = ROOT / 'outputs/global-deepcut-max8/index'


def read(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def census(weights, metadata):
    a, b = (INDEX / 'targets.bin').read_bytes(), (INDEX / 'memberships.bin').read_bytes()
    assert hashlib.sha256(a).hexdigest() == metadata['files']['targets.bin']['sha256']
    assert hashlib.sha256(b).hexdigest() == metadata['files']['memberships.bin']['sha256']
    assert a[:8] == b'KRDCI001' and b[:8] == b'KRDCP001'
    n = struct.unpack_from('<I', a, 8)[0]
    assert n == struct.unpack_from('<I', b, 8)[0] == metadata['target_count']
    assert struct.unpack_from('<I', b, 12)[0] == len(weights)
    domains = {length: {'all': set(string.ascii_lowercase), 'positive': set(string.ascii_lowercase),
                        'all_target_count': 0, 'positive_target_count': 0}
               for length in (7, 8)}
    ap, bp = 12, 16
    for _ in range(n):
        size = struct.unpack_from('<H', a, ap)[0]
        ap += 2
        text = a[ap:ap + size].decode('utf-8')
        ap += size
        count = struct.unpack_from('<H', b, bp)[0]
        bp += 2
        positive = any(weights[struct.unpack_from('<H', b, bp + 2 * i)[0]] for i in range(count))
        bp += 2 * count
        target_length = len(text)
        if not 5 <= target_length <= 10:
            continue
        for length, domain in domains.items():
            if abs(length - target_length) <= 2:
                domain['all'].update(text)
                domain['all_target_count'] += 1
                if positive:
                    domain['positive'].update(text)
                    domain['positive_target_count'] += 1
    assert ap == len(a) and bp == len(b)
    return domains


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=BASE / 'single-threshold-bounds-001')
    args = parser.parse_args()
    out = args.output.resolve()
    if out.exists():
        raise FileExistsError('Choose a new output directory; bound extensions are immutable.')
    started = time.perf_counter()
    metadata = read(INDEX / 'metadata.json')
    weights_path = BASE / 'single-weight-design-002/weights.txt'
    weights = list(map(int, weights_path.read_text(encoding='ascii').split()))
    assert len(weights) == metadata['prompt_count'] and set(weights) <= {0, 1}
    domains = census(weights, metadata)
    out.mkdir(parents=True)
    tables = []
    for length, domain in domains.items():
        state_path = BASE / f'main-character-search-design002/L{length}-resume/state.json'
        state = read(state_path)
        bundle = state_path.parent / 'bounds' / state['active_bounds']['version']
        base = verify_bound_bundle(bundle, state['identity'])
        manifest = read(bundle / 'manifest.json')
        assert manifest['weights_sha256'] == sha(weights_path)
        assert manifest['source_sha256'] == metadata['source_sha256']
        assert manifest['index_identity'] == metadata['index_identity']
        main = next(row for row in manifest['main_tables'] if row['core_length'] == length)
        helpers = main['position_helper_upper_bounds']
        assert len(helpers) == length and all(isinstance(x, int) and 0 <= x <= 79 for x in helpers)
        base_alphabet = {char for _, char in base}
        assert domain['positive'] <= base_alphabet <= domain['all']
        assert set(base) == {(position, char) for position in range(length) for char in base_alphabet}
        added = domain['all'] - base_alphabet
        assert not added & domain['positive']
        effective = dict(base)
        for position in range(length):
            for char in added:
                effective[position, char] = helpers[position]
        table = out / f'effective-L{length}.tsv'
        table.write_text(''.join(f'{p}\t{ord(c)}\t{bound}\n'
                                 for (p, c), bound in sorted(effective.items())), encoding='ascii')
        tables.append({
            'core_length': length, 'path': str(table), 'sha256': sha(table),
            'base_bundle_path': str(bundle), 'base_bounds_path': str(bundle / 'bounds.tsv'),
            'base_bounds_sha256': sha(bundle / 'bounds.tsv'),
            'base_manifest_sha256': sha(bundle / 'manifest.json'),
            'base_input_audit_sha256': sha(bundle / 'input-audit.json'),
            'base_native_audit_sha256': sha(bundle / 'native-audit.json'),
            'position_helper_upper_bounds': helpers,
            'helper_receipt_path': main['helper_receipt_path'],
            'helper_receipt_sha256': main['helper_receipt_sha256'],
            'helper_upgrade_audits': manifest['helper_upgrade_audits'],
            'full_alphabet_hex': ''.join(sorted(domain['all'])).encode('utf-8').hex(),
            'positive_alphabet_hex': ''.join(sorted(domain['positive'])).encode('utf-8').hex(),
            'base_alphabet_hex': ''.join(sorted(base_alphabet)).encode('utf-8').hex(),
            'added_characters_hex': ''.join(sorted(added)).encode('utf-8').hex(),
            'full_alphabet_size': len(domain['all']), 'positive_alphabet_size': len(domain['positive']),
            'added_symbol_count': len(added), 'base_rows': len(base), 'rows': len(effective),
            'full_relevant_target_count': domain['all_target_count'],
            'positive_relevant_target_count': domain['positive_target_count'],
            'relevant_target_lengths': [length - 2, length + 2],
            'added_characters_absent_from_every_positive_weight_relevant_target': True,
            'base_rows_unchanged': True,
        })
    result = {
        'status': 'complete_threshold_alphabet_bound_extension',
        'created_utc': datetime.now(timezone.utc).isoformat(),
        'source_sha256': metadata['source_sha256'], 'index_identity': metadata['index_identity'],
        'index_file_hashes': {key: value['sha256'] for key, value in metadata['files'].items()},
        'weights_path': str(weights_path), 'weights_sha256': sha(weights_path),
        'prompt_count': len(weights), 'ignored_prompt_count': weights.count(0),
        'fixed_threshold': 79, 'main_tables': tables,
        'implementation_sha256': sha(Path(__file__)),
        'proof': 'For each added character c, the full relevant positive-weight bank contains no c. '
                 'Replacing one occurrence at p by the absent helper sentinel preserves all residual distances. '
                 'Other symbols outside the helper alphabet are dominated by mapping to a; hence the audited '
                 'fixed-position one-sentinel upper bound U1[p] applies, including queries with several added '
                 'characters. Compact preimage eligibility is preserved. All base rows remain unchanged.',
        'scope': 'Additional certified residual-score bounds only. Native exception-search completion remains separate.',
        'elapsed_seconds': time.perf_counter() - started,
    }
    (out / 'manifest.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({'status': result['status'], 'manifest_sha256': sha(out / 'manifest.json'),
                      'tables': [{key: row[key] for key in ('core_length', 'added_symbol_count', 'rows', 'sha256')}
                                 for row in tables], 'seconds': result['elapsed_seconds']}))


if __name__ == '__main__':
    main()
