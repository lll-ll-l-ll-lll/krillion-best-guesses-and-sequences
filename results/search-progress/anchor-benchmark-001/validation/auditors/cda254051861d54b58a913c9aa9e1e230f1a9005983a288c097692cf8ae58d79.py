"""Independent anchor-domain, exact-generation and sampled-score benchmark audit.

No production builder, generator, normalizer or coverage cache is imported.
This validates engineering benchmarks, not global optimality.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import itertools
import json
from pathlib import Path
import string
import struct
import subprocess
import tempfile
import time

from audit_single_threshold_search import distance

ROOT = Path(__file__).resolve().parents[1]
INDEX = ROOT / 'outputs/global-deepcut-max8/index'


def sha(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as f:
        for block in iter(lambda: f.read(4 * 1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def read(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def decode(value):
    text = bytes.fromhex(value).decode('utf-8')
    assert text.encode().hex() == value
    return text


def records(index, metadata):
    with (index / 'targets.bin').open('rb') as t, (index / 'memberships.bin').open('rb') as m:
        assert t.read(8) == b'KRDCI001' and m.read(8) == b'KRDCP001'
        count = struct.unpack('<I', t.read(4))[0]
        assert count == struct.unpack('<I', m.read(4))[0] == metadata['target_count']
        assert struct.unpack('<I', m.read(4))[0] == metadata['prompt_count']
        previous, memberships = None, 0
        for target_id in range(count):
            n = struct.unpack('<H', t.read(2))[0]
            text = t.read(n).decode('utf-8')
            p = struct.unpack('<H', m.read(2))[0]
            ids = struct.unpack('<' + 'H' * p, m.read(2 * p))
            assert ids and list(ids) == sorted(set(ids)) and ids[-1] < metadata['prompt_count']
            assert previous is None or previous < text
            previous = text
            memberships += p
            yield target_id, text, ids
        assert not t.read(1) and not m.read(1)
        assert memberships == metadata['target_prompt_memberships']


def audit_inputs(folder):
    started = time.perf_counter()
    top = read(folder / 'manifest.json')
    index = Path(top['original_index_path'])
    metadata = read(index / 'metadata.json')
    assert sha(index / 'metadata.json') == top['original_index_metadata_sha256']
    for key in ('source_sha256', 'index_identity', 'model_version', 'rules', 'prompt_count'):
        assert top[key] == metadata[key]
    assert metadata['prompt_count'] == 993 and sha(metadata['source_path']) == top['source_sha256']
    for name, spec in metadata['files'].items():
        assert sha(index / name) == spec['sha256'] == top['index_file_hashes'][name]
        assert (index / name).stat().st_size == spec['bytes']
    assert [q['qid'] for q in read(index / 'questions.json')] == list(range(993))
    baseline = top['baseline']
    assert baseline['raw'] == 'maras' and baseline['coverage'] == 154 and baseline['denominator'] == 993
    for key in ('receipt', 'independent_audit', 'audited_snapshot'):
        assert sha(baseline[key]['path']) == baseline[key]['sha256']
    proof, snapshot = read(baseline['independent_audit']['path']), read(baseline['audited_snapshot']['path'])
    assert proof['status'] == 'passed' and proof['state_sha256'] == baseline['audited_snapshot']['sha256']
    assert snapshot['baseline']['raw'] == 'maras' and snapshot['baseline']['coverage_count'] == 154
    assert len(snapshot['baseline']['prompt_ids']) == len(set(snapshot['baseline']['prompt_ids'])) == 154
    for key in ('source_sha256', 'index_identity', 'model_version', 'rules', 'index_file_hashes'):
        assert snapshot['identity'][key] == top[key]
    counts = {length: [0] * 993 for length in (7, 8)}
    alphabets = {length: set(string.ascii_lowercase) for length in (7, 8)}
    totals = {length: [0, 0] for length in (7, 8)}
    for _, text, ids in records(index, metadata):
        for length in (7, 8):
            if abs(len(text) - length) <= 2:
                assert text == text.lower() and not any(c.isspace() for c in text)
                alphabets[length].update(text)
                totals[length][0] += 1
                totals[length][1] += len(ids)
                for qid in ids:
                    counts[length][qid] += 1
    domains, selected, expected = {}, {}, {}
    for length in (7, 8):
        directory = folder / f'L{length}'
        manifest = read(directory / 'manifest.json')
        domains[length] = manifest
        for key in ('source_sha256', 'index_identity', 'index_file_hashes', 'model_version', 'rules', 'prompt_count', 'baseline'):
            assert manifest[key] == top[key]
        link = next(d for d in top['domains'] if d['core_length'] == length)['manifest']
        assert sha(directory / 'manifest.json') == link['sha256']
        assert Path(link['path']) == directory / 'manifest.json'
        for name, spec in manifest['files'].items():
            assert sha(directory / name) == spec['sha256'] and (directory / name).stat().st_size == spec['bytes']
        selection = read(directory / 'selected-prompts.json')
        ranking = sorted(range(993), key=lambda q: (counts[length][q], q))
        selected[length] = set(ranking[:839])
        assert selection['selection_order'] == ranking[:839]
        assert selection['selected_qids'] == sorted(selected[length])
        assert selection['omitted_qids'] == sorted(set(range(993)) - selected[length])
        assert selection['all_prompt_eligible_target_counts'] == counts[length]
        assert manifest['selected_bank_count'] == 839 and manifest['omitted_bank_count'] == 154
        assert manifest['core_length'] == length and manifest['profile'] == 'compact'
        assert manifest['distance_budget'] == 2 and manifest['max_raw_length'] == 8
        assert manifest['eligible_target_lengths'] == [length - 2, length + 2]
        assert manifest['global_eligible_target_count'] == totals[length][0]
        assert manifest['global_eligible_memberships'] == totals[length][1]
        alphabet = ''.join(sorted(alphabets[length]))
        assert decode(manifest['alphabet_hex']) == alphabet and manifest['alphabet_size'] == len(alphabet)
        assert manifest['alphabet_sha256'] == hashlib.sha256(alphabet.encode()).hexdigest()
        assert (directory / 'alphabet.txt').read_bytes() == ''.join(c + '\n' for c in alphabet).encode()
        rows = []
        for line in (directory / 'anchors.tsv').read_text(encoding='utf-8').splitlines():
            tid, text = line.split('\t')
            rows.append((int(tid), text))
        assert len(rows) == manifest['anchor_target_count']
        assert [t for t, _ in rows] == sorted(set(t for t, _ in rows))
        expected[length] = iter(rows)
    verified = {length: [0, 0] for length in (7, 8)}
    for tid, text, ids in records(index, metadata):
        for length in (7, 8):
            if abs(len(text) - length) <= 2 and selected[length].intersection(ids):
                assert next(expected[length]) == (tid, text)
                verified[length][0] += 1
                verified[length][1] += len(ids)
    for length, manifest in domains.items():
        assert next(expected[length], None) is None
        assert verified[length][0] == manifest['anchor_target_count']
        assert verified[length][1] == manifest['anchor_target_full_memberships']
        assert manifest['selected_bank_memberships'] == sum(counts[length][q] for q in selected[length])
    return {'status': 'passed', 'manifest_sha256': sha(folder / 'manifest.json'),
            'input_directory': str(folder), 'source_sha256': top['source_sha256'], 'index_identity': top['index_identity'],
            'original_records_scanned_twice': metadata['target_count'],
            'domains': [{'core_length': length, 'manifest_sha256': sha(folder / f'L{length}/manifest.json'),
                         'anchors': verified[length][0], 'alphabet_size': len(alphabets[length]),
                         'selected_banks': 839, 'omitted_banks': 154} for length in (7, 8)],
            'elapsed_seconds': time.perf_counter() - started,
            'scope': 'Independent original-index census checks every anchor inclusion/exclusion, full-before-selection alphabet, '
                     'bank counts, selection order and839+154 partition. Completeness is input-domain only; no candidate enumeration or new optimum claim.'}


def invoke_generator(native, folder, target, alphabet, length, **overrides):
    path = folder / 'alphabet.txt'
    path.write_bytes(''.join(c + '\n' for c in alphabet).encode())
    opts = {'seconds': 30, 'max-unique': 100000, 'max-paths': 20000000, 'sample-size': 100000, 'seed': 839154}
    opts.update(overrides)
    cmd = [str(native), '--target-hex', target.encode().hex(), '--alphabet', str(path), '--core-length', str(length)]
    for key, value in opts.items():
        cmd.extend(['--' + key, str(value)])
    process = subprocess.run(cmd, capture_output=True, text=True, check=True, timeout=45)
    return json.loads(process.stdout)


def audit_generator(native):
    started, cases = time.perf_counter(), []
    assert distance('aaaaaca', 'aaaaaabc') == 2
    fixtures = [(7, 'aaaaa', 'abs'), (7, 'aaaaaaa', 'abs'), (7, 'aaabbbsss', 'abs'),
                (7, 'aaaaaabc', 'abc'), (8, 'aaabbb', 'abs'), (8, 'aaabsbbs', 'abs'),
                (8, 'aaaaabbbbb', 'abs'), (7, 'aa猫s猫aa', 'as猫'), (8, 'aa猫s猫aaa', 'as猫')]
    with tempfile.TemporaryDirectory(prefix='anchor-independent-') as tmp:
        folder = Path(tmp)
        for length, target, alphabet in fixtures:
            universe = (''.join(p) for p in itertools.product(alphabet, repeat=length))
            expected = {core for core in universe if not (length == 8 and core.endswith('s')) and distance(core, target) <= 2}
            result = invoke_generator(native, folder, target, alphabet, length)
            assert result['complete'] is True
            actual = {decode(row['core_hex']) for row in result['samples']}
            assert len(actual) == len(result['samples']) == result['distinct_candidates']
            assert actual == expected, (target, length, expected - actual, actual - expected)
            for row in result['samples']:
                core, raw = decode(row['core_hex']), decode(row['raw_hex'])
                assert raw == (core + 's' if length == 7 else core)
                assert len(raw) == 8 and (raw[:-1] if raw.endswith('s') else raw) == core
            cases.append({'core_length': length, 'target_hex': target.encode().hex(),
                          'alphabet': alphabet, 'complete_candidates': len(expected)})
        for limits in ({'max-unique': 1}, {'max-paths': 1}, {'seconds': 1e-9}):
            result = invoke_generator(native, folder, 'aaaaaaa', 'abs', 7, **limits)
            assert result['complete'] is False
            for row in result['samples']:
                core = decode(row['core_hex'])
                assert len(core) == 7 and distance(core, 'aaaaaaa') <= 2
            cases.append({'fixture': 'bounded-stop-not-complete', 'limits': limits,
                          'distinct_candidates': result['distinct_candidates'], 'stop_reason': result['stop_reason']})
    return {'status': 'passed', 'native_sha256': sha(native), 'cases': cases,
            'oracle_sha256': sha(ROOT / 'scripts/audit_single_threshold_search.py'),
            'elapsed_seconds': time.perf_counter() - started,
            'scope': 'Exact full-set equality against independent unrestricted-Damerau matrix over tiny complete alphabets, '
                     'including mixed edits, Unicode codepoints, L±2 target extremes, terminal-s eligibility and bounded-stop incompleteness.'}


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--inputs', type=Path)
    p.add_argument('--native', type=Path)
    p.add_argument('--output', type=Path, required=True)
    args = p.parse_args()
    result = {'status': 'passed', 'created_utc': datetime.now(timezone.utc).isoformat(), 'auditor_sha256': sha(__file__)}
    assert args.inputs is not None or args.native is not None
    if args.inputs:
        result['inputs'] = audit_inputs(args.inputs.resolve())
    if args.native:
        result['generator'] = audit_generator(args.native.resolve())
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(result))
