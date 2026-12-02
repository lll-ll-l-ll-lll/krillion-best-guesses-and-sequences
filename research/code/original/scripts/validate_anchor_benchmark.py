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
from collections import defaultdict
from rapidfuzz import process
from rapidfuzz.distance import DamerauLevenshtein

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


def neighbors_in_lengths(word, alphabet, lengths):
    n = len(word)
    if n - 1 in lengths:
        for i in range(n):
            yield word[:i] + word[i + 1:]
    if n in lengths:
        for i, old in enumerate(word):
            for c in alphabet:
                if c != old:
                    yield word[:i] + c + word[i + 1:]
        for i in range(n - 1):
            if word[i] != word[i + 1]:
                yield word[:i] + word[i + 1] + word[i] + word[i + 2:]
    if n + 1 in lengths:
        for i in range(n + 1):
            for c in alphabet:
                yield word[:i] + c + word[i:]


def independent_ball(target, alphabet, length):
    result = {target} if len(target) == length else set()
    for first in neighbors_in_lengths(target, alphabet, {length - 1, length, length + 1}):
        if len(first) == length:
            result.add(first)
        result.update(neighbors_in_lengths(first, alphabet, {length}))
        assert len(result) <= 200000, 'Unexpected large complete benchmark ball'
    if length == 8:
        result = {w for w in result if not w.endswith('s')}
    return result


def priority(core, alphabet, seed):
    mask = (1 << 64) - 1
    def mix(value):
        value = (value + 0x9e3779b97f4a7c15) & mask
        value = ((value ^ (value >> 30)) * 0xbf58476d1ce4e5b9) & mask
        value = ((value ^ (value >> 27)) * 0x94d049bb133111eb) & mask
        return value ^ (value >> 31)
    mapping = {c: i for i, c in enumerate(alphabet)}
    packed = sum(mapping[c] << (16 * i) for i, c in enumerate(core))
    return mix((packed & mask) ^ mix(packed >> 64) ^ seed), packed


def audit_benchmark(folder):
    started = time.perf_counter()
    result, plan = read(folder / 'result.json'), read(folder / 'plan.json')
    assert result['format'] == 'anchor-benchmark-result-v1'
    assert sha(folder / 'plan.json') == result['plan']['sha256']
    assert sha(folder / 'scoring-inputs.json') == result['scoring_inputs']['sha256']
    assert result['new_global_upper_bound_produced'] is False and result['global_optimality_proven'] is False
    assert result['full_variant_archive_saved'] is False
    inputs = read(folder / 'validation/inputs-independent.json')['inputs']
    fixture = read(folder / 'validation/generator-independent.json')['generator']
    assert inputs['status'] == fixture['status'] == 'passed'
    assert sha(plan['inputs_manifest']['path']) == plan['inputs_manifest']['sha256'] == inputs['manifest_sha256']
    assert sha(plan['generator']['path']) == plan['generator']['sha256'] == fixture['native_sha256']
    assert sha(plan['scorer']['path']) == plan['scorer']['sha256']
    assert sha(plan['implementation']['path']) == plan['implementation']['sha256']
    index = Path(plan['index'])
    metadata = read(index / 'metadata.json')
    for field in ('source_sha256', 'index_identity', 'model_version', 'prompt_count'):
        assert result[field] == plan[field] == metadata[field]
    assert plan['rules'] == metadata['rules'] and plan['prompt_count'] == 993
    for name, spec in metadata['files'].items():
        assert sha(index / name) == spec['sha256']
    assert sha(metadata['source_path']) == metadata['source_sha256']
    assert sha(ROOT / 'outputs/global-deepcut-max8/coverage-cache.sqlite') == result['existing_cache_sha256_unchanged']
    cases = []
    for domain in plan['domains']:
        length = domain['core_length']
        manifest_path = Path(domain['manifest']['path'])
        assert sha(manifest_path) == domain['manifest']['sha256']
        manifest = read(manifest_path)
        assert manifest['alphabet_size'] == domain['alphabet_size']
        groups = defaultdict(list)
        for line in (manifest_path.parent / 'anchors.tsv').read_text(encoding='utf-8').splitlines():
            tid, word = line.split('\t')
            groups[len(word)].append((int(tid), word))
        for n in range(length - 2, length + 3):
            ranked = sorted(groups[n], key=lambda p: hashlib.sha256(
                f'{plan["selection_seed"]}:{length}:{p[0]}'.encode()).digest())
            stratum = next(s for s in plan['strata'] if s['core_length'] == length and s['target_length'] == n)
            assert stratum['population'] == len(ranked) and stratum['selected'] == min(2, len(ranked))
            for tid, target in ranked[:2]:
                cases.append((length, n, tid, target))
    assert [(c['core_length'], c['target_length'], c['target_id'], c['target']) for c in plan['cases']] == cases
    assert len(cases) == 20
    provenance, complete_cases, capped_cases, generation_seconds = defaultdict(list), [], [], 0.0
    for case, reference in zip(plan['cases'], result['generation']):
        assert reference['case_id'] == case['case_id']
        path = Path(reference['receipt']['path'])
        assert sha(path) == reference['receipt']['sha256']
        record = read(path)
        assert record['case'] == case and record['generator_sha256'] == plan['generator']['sha256']
        assert sha(case['alphabet']['path']) == case['alphabet']['sha256']
        alphabet = ''.join(Path(case['alphabet']['path']).read_text(encoding='utf-8').splitlines())
        assert alphabet == ''.join(sorted(set(alphabet)))
        native, limits = record['native'], plan['limits']
        assert native['engine_version'] == 'anchor-variant-benchmark-v1'
        assert decode(native['target_hex']) == case['target'] and native['target_length'] == case['target_length']
        assert native['core_length'] == case['core_length'] and native['raw_length'] == 8 and native['edit_budget'] == 2
        assert decode(native['alphabet_hex']) == alphabet and native['alphabet_size'] == len(alphabet)
        assert native['seed'] == case['sample_seed'] == plan['selection_seed'] + case['core_length'] * 10000000 + case['target_id']
        assert native['max_unique'] == limits['max_unique'] and native['max_paths'] == limits['max_paths']
        assert native['seconds_limit'] == limits['seconds'] and native['sample_size_limit'] == limits['sample_size']
        command = record['command']
        assert command == [plan['generator']['path'], '--target-hex', case['target'].encode().hex(),
            '--alphabet', case['alphabet']['path'], '--core-length', str(case['core_length']),
            '--seconds', str(limits['seconds']), '--max-unique', str(limits['max_unique']),
            '--max-paths', str(limits['max_paths']), '--sample-size', str(limits['sample_size']), '--seed', str(case['sample_seed'])]
        assert native['visited_edit_paths'] == sum(native['edit_paths_by_depth']) <= limits['max_paths']
        assert native['eligible_emissions'] == native['distinct_candidates'] + native['duplicate_emissions']
        assert native['distinct_candidates'] <= limits['max_unique']
        assert len(native['samples']) == min(native['distinct_candidates'], limits['sample_size'])
        assert native['complete'] == (native['stop_reason'] is None)
        if native['stop_reason'] == 'unique_limit':
            assert native['distinct_candidates'] == limits['max_unique']
        elif native['stop_reason'] == 'path_limit':
            assert native['visited_edit_paths'] == limits['max_paths']
        elif native['stop_reason'] == 'time_limit':
            assert native['generation_seconds'] >= limits['seconds']
        else:
            assert native['complete']
        sampled = []
        for row in native['samples']:
            core, raw = decode(row['core_hex']), decode(row['raw_hex'])
            assert len(core) == case['core_length'] and set(core) <= set(alphabet)
            assert raw == (core + 's' if len(core) == 7 else core)
            assert len(raw) == 8 and raw == raw.lower() and not any(c.isspace() for c in raw)
            assert (raw[:-1] if raw.endswith('s') else raw) == core
            assert distance(core, case['target']) <= 2
            key = priority(core, alphabet, case['sample_seed'])
            assert row['priority_hex'] == f'{key[0]:016x}'
            sampled.append((key, core))
            provenance[raw].append(case['case_id'])
        assert sampled == sorted(set(sampled))
        if native['complete']:
            entire = independent_ball(case['target'], alphabet, case['core_length'])
            assert len(entire) == native['distinct_candidates']
            expected_sample = sorted((priority(c, alphabet, case['sample_seed']), c) for c in entire)[:limits['sample_size']]
            assert sampled == expected_sample
            complete_cases.append({'case_id': case['case_id'], 'independently_regenerated_candidates': len(entire)})
        else:
            capped_cases.append(case['case_id'])
        generation_seconds += record['wall_seconds']
    assert abs(generation_seconds - result['generation_wall_seconds_sum']) < 1e-8
    expected_queries = [{'raw': raw, 'cases': ids} for raw, ids in sorted(provenance.items())]
    scoring_inputs = read(folder / 'scoring-inputs.json')
    assert scoring_inputs['selected_before_scoring'] is True and scoring_inputs['queries'] == expected_queries
    assert scoring_inputs['controls'] == ['maras', 'marianas']
    assert [{'raw': r['raw'], 'cases': r['cases']} for r in result['queries']] == expected_queries
    occurrences = sum(len(v) for v in provenance.values())
    assert result['sample_occurrences'] == occurrences
    assert result['distinct_sampled_inputs'] == len(provenance)
    assert result['sampled_cross_anchor_duplicate_occurrences'] == occurrences - len(provenance)
    rows = {r['raw']: r for r in result['queries']}
    for row in result['queries']:
        assert row['prompt_ids'] == sorted(set(row['prompt_ids'])) and all(0 <= q < 993 for q in row['prompt_ids'])
        assert len(row['prompt_ids']) == row['coverage_count'] and row['cache_hit'] is False
        assert row['profile'] == 'compact' and row['budget'] == 2 and row['typed_length'] == 8
    best = max(r['coverage_count'] for r in rows.values())
    assert result['best_scored_sample_coverage'] == best
    assert result['best_verified_single_including_baseline'] == max(154, best)
    assert result['best_scored_samples'] == [r['raw'] for r in result['queries'] if r['coverage_count'] == best][:20]
    # Sixty-four deterministic queries cover every benchmark case, supplemented
    # by every tied sampled winner and the two controls.
    key = lambda raw: hashlib.sha256(('anchor-audit:' + raw).encode()).digest()
    selected = {min((r for r, ids in provenance.items() if c['case_id'] in ids), key=key) for c in plan['cases']}
    for raw in sorted(rows, key=key):
        if len(selected) >= min(64, len(rows)):
            break
        selected.add(raw)
    base_selected_count = len(selected)
    selected.update(raw for raw, row in rows.items() if row['coverage_count'] == best)
    assert [c['raw'] for c in result['controls']] == ['maras', 'marianas']
    rows.update({r['raw']: r for r in result['controls']})
    selected.update(['maras', 'marianas'])
    buckets = defaultdict(list)
    for _, word, ids in records(index, metadata):
        if 3 <= len(word) <= 10:
            buckets[len(word)].append((word, ids))
    banks = {}
    verified = []
    rescore_started = time.perf_counter()
    for raw in sorted(selected):
        core = raw[:-1] if raw.endswith('s') else raw
        radius = 0 if len(raw) <= 4 else 1 if len(raw) <= 7 else 2
        bank_key = len(core), radius
        if bank_key not in banks:
            data = [r for n in range(len(core) - radius, len(core) + radius + 1) for r in buckets[n]]
            banks[bank_key] = ([w for w, _ in data], [ids for _, ids in data])
        words, postings = banks[bank_key]
        ids, targets = set(), 0
        for _, score, index_id in process.extract_iter(core, words, scorer=DamerauLevenshtein.distance, score_cutoff=radius):
            assert score <= radius
            ids.update(postings[index_id])
            targets += 1
        assert sorted(ids) == rows[raw]['prompt_ids'] and len(ids) == rows[raw]['coverage_count']
        assert targets == rows[raw]['matched_target_count']
        verified.append({'raw': raw, 'coverage_count': len(ids), 'matched_target_count': targets})
    assert rows['maras']['coverage_count'] == 154 and rows['marianas']['coverage_count'] == 149
    return {'status': 'passed', 'result_sha256': sha(folder / 'result.json'), 'plan_sha256': sha(folder / 'plan.json'),
            'input_audit_sha256': sha(folder / 'validation/inputs-independent.json'),
            'generator_audit_sha256': sha(folder / 'validation/generator-independent.json'),
            'source_sha256': metadata['source_sha256'], 'index_identity': metadata['index_identity'],
            'cases': len(cases), 'complete_balls_independently_regenerated': complete_cases,
            'capped_cases_not_claimed_complete': capped_cases,
            'all_sample_eligibility_occurrences_checked': occurrences,
            'all_sampled_score_records_bound': len(provenance), 'deterministic_base_rescore_count': base_selected_count,
            'independent_global_rescores': verified, 'full_rescore_seconds': time.perf_counter() - rescore_started,
            'best_sample_coverage': best, 'best_including_baseline': max(154, best),
            'elapsed_seconds': time.perf_counter() - started,
            'scope': 'Every input, selected case, generation receipt, sample eligibility, sample priority and scored-query binding '
                     'checked. Every completed individual ball independently regenerated and exact bottom-k sample checked. '
                     'Full masks independently rescored for64 deterministic queries spanning every case, every tied sampled '
                     'winner and controls. Other score records inherit the separately validated native scorer; capped '
                     'generation and unscored candidates remain unexhausted. No new global bound or optimality claim.'}


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--inputs', type=Path)
    p.add_argument('--native', type=Path)
    p.add_argument('--benchmark', type=Path)
    p.add_argument('--output', type=Path, required=True)
    args = p.parse_args()
    result = {'status': 'passed', 'created_utc': datetime.now(timezone.utc).isoformat(), 'auditor_sha256': sha(__file__)}
    assert args.inputs is not None or args.native is not None or args.benchmark is not None
    if args.inputs:
        result['inputs'] = audit_inputs(args.inputs.resolve())
    if args.native:
        result['generator'] = audit_generator(args.native.resolve())
    if args.benchmark:
        result['benchmark'] = audit_benchmark(args.benchmark.resolve())
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(result))
