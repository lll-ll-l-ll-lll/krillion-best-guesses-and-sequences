"""Whole-anchor-ball prompt upper bounds for the fixed20-anchor benchmark.

No variants or individual guesses are generated or scored. Every indexed target
of the appropriate length is retained, including answers containing x or z.
"""
import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import importlib
import json
from pathlib import Path
import struct
import sys
import time

import rapidfuzz
from rapidfuzz import process
from rapidfuzz.distance import DamerauLevenshtein

ROOT = Path(__file__).resolve().parents[1]


def sha(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as f:
        for chunk in iter(lambda: f.read(4 * 1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def read(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def binding(path):
    return {'path': str(Path(path).resolve()), 'sha256': sha(path)}


def compute(directory, output):
    started = time.perf_counter()
    directory, output = Path(directory).resolve(), Path(output).resolve()
    if output.exists():
        raise FileExistsError('Choose a fresh immutable triangle-bound receipt')
    plan_path = directory / 'plan.json'; plan = read(plan_path)
    old_plan_path = ROOT / 'outputs/global-search-max8/anchor-benchmark-001/plan.json'
    old_plan = read(old_plan_path)
    cases = plan['benchmark_cases']
    assert len(cases) == 20 and cases == old_plan['cases']
    assert plan['profile'] == 'compact_without_x_or_z'
    assert plan['baseline_coverage'] == 154 and plan['prompt_count'] == 993
    index = Path(plan['index']); metadata_path = index / 'metadata.json'; metadata = read(metadata_path)
    for key in ('source_sha256', 'index_identity', 'model_version', 'rules', 'prompt_count'):
        assert metadata[key] == plan[key]
    hashes = {name: sha(index / name) for name in metadata['files']}
    assert hashes == {name: row['sha256'] for name, row in metadata['files'].items()}
    assert sha(metadata['source_path']) == metadata['source_sha256']
    assert DamerauLevenshtein.distance('ca', 'abc') == 2  # unrestricted, not OSA
    assert DamerauLevenshtein.distance('abc', 'acb') == 1
    t = (index / 'targets.bin').read_bytes(); m = (index / 'memberships.bin').read_bytes()
    assert t[:8] == b'KRDCI001' and m[:8] == b'KRDCP001'
    n = struct.unpack_from('<I', t, 8)[0]
    assert struct.unpack_from('<II', m, 8) == (n, 993)
    assert n == metadata['target_count']
    buckets = {length: [] for length in range(5, 11)}
    anchor_ids = {c['target_id']: c['target'] for c in cases}
    seen_anchors = set(); tp, mp, postings, previous = 12, 16, 0, None
    for target_id in range(n):
        size = struct.unpack_from('<H', t, tp)[0]; tp += 2
        text = t[tp:tp + size].decode('utf-8'); tp += size
        assert tp <= len(t) and (previous is None or previous < text)
        previous = text
        size = struct.unpack_from('<H', m, mp)[0]; mp += 2
        ids = struct.unpack_from('<' + str(size) + 'H', m, mp); mp += size * 2
        assert ids and ids[-1] < 993 and all(a < b for a, b in zip(ids, ids[1:]))
        postings += size
        if target_id in anchor_ids:
            assert text == anchor_ids[target_id]
            seen_anchors.add(target_id)
        if len(text) in buckets:
            mask = sum(1 << qid for qid in ids)
            buckets[len(text)].append((target_id, text, mask))
    assert tp == len(t) and mp == len(m) and postings == metadata['target_prompt_memberships']
    assert seen_anchors == set(anchor_ids)
    del t, m
    load_seconds = time.perf_counter() - started
    rows = []
    for length in (7, 8):
        domain = [r for size in range(length - 2, length + 3) for r in buckets[size]]
        texts = [r[1] for r in domain]
        for case in (c for c in cases if c['core_length'] == length):
            began = time.perf_counter(); mask, found = 0, 0
            distances = Counter(); matches = hashlib.sha256()
            for _, distance, i in process.extract_iter(case['target'], texts,
                    scorer=DamerauLevenshtein.distance, score_cutoff=4):
                source_id, _, posts = domain[i]
                assert 0 <= distance <= 4
                found += 1; distances[distance] += 1; mask |= posts
                matches.update(struct.pack('<IB', source_id, distance))
            ids = [qid for qid in range(993) if (mask >> qid) & 1]
            row = {'case_id': case['case_id'], 'core_length': length, 'target_id': case['target_id'],
                'anchor_target': case['target'], 'anchor_target_length': len(case['target']),
                'global_targets_checked': len(domain), 'eligible_target_lengths': [length - 2, length + 2],
                'targets_within_distance4': found, 'target_distance_histogram': dict(sorted(distances.items())),
                'prompt_ids': ids, 'prompt_mask_hex': mask.to_bytes(125, 'little').hex(),
                'whole_anchor_ball_coverage_upper_bound': len(ids), 'closes_against_improvement_on154': len(ids) <= 154,
                'matched_target_id_distance_sha256': matches.hexdigest(),
                'matched_digest_order': 'Target-length ascending, then original source-ID ascending; each entry little-endian u32 target ID and u8 distance.',
                'distance_union_seconds': time.perf_counter() - began}
            rows.append(row)
            print(json.dumps({k: row[k] for k in ('case_id', 'whole_anchor_ball_coverage_upper_bound', 'closes_against_improvement_on154', 'distance_union_seconds')}), flush=True)
    implementation = importlib.import_module(DamerauLevenshtein.distance.__module__)
    result = {'format': 'anchor-triangle-bounds-v1', 'status': 'complete_bound_census_pending_independent_audit',
        'created_utc': datetime.now(timezone.utc).isoformat(), 'implementation': binding(__file__),
        'plan': binding(plan_path), 'original20_case_plan': binding(old_plan_path),
        'index_metadata': binding(metadata_path), 'index_file_hashes': hashes,
        **{key: metadata[key] for key in ('source_sha256', 'index_identity', 'model_version', 'rules', 'prompt_count')},
        'distance_implementation': {'package': 'rapidfuzz', 'version': rapidfuzz.__version__,
             'function': 'distance.DamerauLevenshtein.distance', 'module': DamerauLevenshtein.distance.__module__,
             'binary': binding(implementation.__file__), 'python_version': sys.version},
        'definition': 'For each anchor A and candidate core length L, union all993 prompt postings of every global normalized target B with length L-2 through L+2 and unrestricted Damerau distance(A,B)<=4. Targets containing x or z are retained.',
        'proof': 'Every candidate C in the radius2 anchor ball satisfies d(A,C)<=2. Any target B it matches satisfies d(C,B)<=2, hence d(A,B)<=4 by the metric triangle inequality. Its covered prompts are therefore a subset of the saved union.',
        'scope': 'A count<=154 closes this entire anchor ball against improving154. A larger count is only an upper bound, never a feasible guess score. Bounds are valid even without the x/z candidate restriction, and thus remain valid for that restricted subset. Only the same20 benchmark anchors were examined; no global bound improvement is claimed.',
        'all_answers_including_xz_retained': True, 'generated_variants': 0, 'scored_guesses': 0,
        'cache_files_modified': False, 'cases': rows, 'closed_anchor_count': sum(r['closes_against_improvement_on154'] for r in rows),
        'loading_and_identity_seconds': load_seconds, 'distance_union_seconds_sum': sum(r['distance_union_seconds'] for r in rows),
        'total_seconds': time.perf_counter() - started}
    output.write_text(json.dumps(result, ensure_ascii=True, indent=2) + '\n', encoding='utf-8')
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=Path, default=ROOT / 'outputs/global-search-max8/anchor-filtered-no-xz-001')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    result = compute(args.directory, args.output or args.directory / 'triangle-bounds.json')
    print(json.dumps({'closed_anchor_count': result['closed_anchor_count'], 'total_seconds': result['total_seconds']}))
