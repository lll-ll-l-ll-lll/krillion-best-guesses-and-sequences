"""Independent finite-universe coverage audit for atomic frontier expansion."""
import argparse
from datetime import datetime, timezone
import itertools
import json
from pathlib import Path
import string
import subprocess
import tempfile
import time

from audit_single_threshold_search import ROOT, digest, neighbors, oracle, write_input


def invoke(native, folder, length, regions, cutoff, seconds=30, table=''):
    frontier, bounds = folder / 'frontier.tsv', folder / 'bounds.tsv'
    frontier.write_text(''.join(p.encode().hex() + '\t' + str(n) + '\n' for p, n in regions), encoding='ascii')
    bounds.write_text(table, encoding='ascii')
    command = [str(native), '--targets', str(folder / 'targets.bin'), '--memberships', str(folder / 'memberships.bin'),
               '--weights', str(folder / 'weights.txt'), '--character-bounds', str(bounds), '--frontier', str(frontier),
               '--core-length', str(length), '--threshold', str(cutoff), '--time-limit', str(seconds)]
    result = subprocess.run(command, check=True, capture_output=True, text=True, timeout=40)
    events = [json.loads(line) for line in result.stdout.splitlines()]
    ready, parents, final = events[0], events[1:-1], events[-1]
    assert ready['event'] == 'ready' and final['event'] == 'result'
    assert ready['engine_version'] == final['engine_version'] == 'single-frontier-expander-v1'
    assert ready['fixed_threshold'] == final['fixed_threshold'] == cutoff
    assert ready['full_global_alphabet'] is True and ready['local_absent_equivalence_skipping'] is False
    assert ready['frontier_sha256'] == digest(frontier)
    assert ready['weights_sha256'] == digest(folder / 'weights.txt')
    assert ready['character_bounds_sha256'] == digest(bounds)
    assert len(parents) == len(regions) == ready['input_regions'] == final['input_regions']
    assert sorted(p['parent_id'] for p in parents) == list(range(len(regions)))
    assert final['processed_parents'] == sum(p['processed'] for p in parents)
    assert final['retained_parents'] == sum(not p['processed'] for p in parents)
    assert final['all_parents_processed'] == (final['retained_parents'] == 0)
    return ready, parents, final


def check(parents, final, regions, expected, cutoff, length):
    pending, found = [], {}
    for parent in parents:
        assert parent['event'] == 'parent'
        prefix, upper = regions[parent['parent_id']]
        assert bytes.fromhex(parent['prefix_hex']).decode() == prefix and parent['inherited_upper'] == upper
        assert 0 <= parent['parent_upper'] <= upper
        exact = max([0] + [r['score'] for q, r in expected.items() if q.startswith(prefix)])
        assert exact <= parent['parent_upper']
        if not parent['processed']:
            assert not parent['children'] and not parent['exceptions'] and parent['parent_upper'] == upper
            pending.append((prefix, upper))
            continue
        for child in parent['children']:
            p = bytes.fromhex(child['prefix_hex']).decode()
            assert p.startswith(prefix) and len(p) == len(prefix) + 1 and len(p) < length
            assert cutoff < child['upper_bound'] <= parent['parent_upper']
            exact = max([0] + [r['score'] for q, r in expected.items() if q.startswith(p)])
            assert exact <= child['upper_bound']
            pending.append((p, child['upper_bound']))
        for event in parent['exceptions']:
            core, raw = bytes.fromhex(event['core_hex']).decode(), bytes.fromhex(event['raw_hex']).decode()
            assert core.startswith(prefix) and len(core) == length and core not in found
            assert raw == (core + 's' if length < 8 else core)
            assert len(raw) <= 8 and (raw[:-1] if raw.endswith('s') else raw) == core
            assert event['typed_length'] == len(raw) and event['budget'] == (1 if length <= 6 else 2)
            assert event['score'] == expected[core]['score'] > cutoff
            assert event['prompt_ids'] == expected[core]['prompt_ids']
            assert event['coverage_count'] == len(event['prompt_ids'])
            found[core] = event['score']
    ordered = sorted(p for p, _ in pending)
    assert not any(b.startswith(a) for a, b in zip(ordered, ordered[1:]))
    assert final['output_regions'] == len(pending) and final['output_frontier_empty'] == (not pending)
    assert final['exception_count'] == len(found)
    for core, row in expected.items():
        if row['score'] > cutoff and any(core.startswith(p) for p, _ in regions):
            assert int(core in found) + sum(core.startswith(p) for p, _ in pending) == 1, core
    return pending, found


def audit(native):
    started, cases = time.perf_counter(), []
    with tempfile.TemporaryDirectory(prefix='frontier-expander-independent-') as tmp:
        folder = Path(tmp)
        weights = [1, 2, 0, 1, 0]
        fixtures = [
            (4, '', [('abca', [0, 4]), ('abcb', [1]), ('abжa', [2]), ('abc', [3])]),
            (7, 'zzzzc', [('zzzzabcx', [0]), ('zzzzcay', [1]), ('zzzzcaж', [2]), ('zzzzacbxy', [3])]),
            (8, 'aaaaaa', [('aaaaaabc', [0]), ('aaaaaaжc', [2]), ('aaaaaabcc', [1]), ('aaaaaabccc', [3])]),
        ]
        for length, base, targets in fixtures:
            alphabet = sorted(set(string.ascii_lowercase + ''.join(w for w, _ in targets)))
            if length == 4:
                candidates = {v for w, ids in targets if any(weights[q] for q in ids)
                              for v in neighbors(w, alphabet) if len(v) == length}
            else:
                candidates = {base + ''.join(t) for t in itertools.product(alphabet, repeat=length - len(base))}
            expected = oracle(candidates, targets, weights, length)
            write_input(folder, targets, weights)
            for cutoff in (0, 1, 3):
                pending, emitted, passes = [(base, sum(weights))], {}, 0
                while pending:
                    ready, parents, final = invoke(native, folder, length, pending, cutoff)
                    assert set(bytes.fromhex(ready['alphabet_hex']).decode()) == set(alphabet)
                    assert final['all_parents_processed']
                    pending, found = check(parents, final, pending, expected, cutoff, length)
                    assert not emitted.keys() & found.keys()
                    emitted.update(found)
                    passes += 1
                    assert passes <= length - len(base) + 1
                assert emitted == {q: r['score'] for q, r in expected.items() if r['score'] > cutoff}
                cases.append({'fixture': 'repeat-to-completion', 'length': length, 'cutoff': cutoff,
                              'passes': passes, 'exceptions': len(emitted), 'oracle_inputs': len(expected)})
            regions = [(q, sum(weights)) for q in sorted(expected)]
            _, parents, final = invoke(native, folder, length, regions, 1)
            pending, found = check(parents, final, regions, expected, 1, length)
            assert not pending and found == {q: r['score'] for q, r in expected.items() if r['score'] > 1}
            cases.append({'fixture': 'terminal-parents', 'length': length, 'regions': len(regions)})
            if length == 8:
                _, parents, final = invoke(native, folder, length, [(base + 'as', sum(weights))], 0)
                pending, found = check(parents, final, [(base + 'as', sum(weights))], expected, 0, length)
                assert not pending and not found
                cases.append({'fixture': 'invalid-final-s-terminal', 'length': length})
            for seconds in (1e-9, 0.00001):
                regions = [(base, sum(weights))]
                _, parents, final = invoke(native, folder, length, regions, 0, seconds)
                pending, found = check(parents, final, regions, expected, 0, length)
                if seconds == 1e-9:
                    assert pending == regions and not found
                cases.append({'fixture': 'timeout-cover-preserved', 'length': length,
                              'seconds': seconds, 'retained': final['retained_parents']})
    return {'status': 'passed', 'native_sha256': digest(native), 'auditor_sha256': digest(__file__),
            'oracle_module_sha256': digest(ROOT / 'scripts/audit_single_threshold_search.py'),
            'created_utc': datetime.now(timezone.utc).isoformat(), 'elapsed_seconds': time.perf_counter() - started,
            'cases': cases, 'scope': 'Independent unrestricted-Damerau matrix and radius-one edit generation / '
            'exhaustive radius-two suffix universe: every qualifying core remains exactly once in pending '
            'prefixes or emitted exceptions after every pass. Includes ignored-only Unicode, mixed edits, '
            'weighted masks, terminal parents, invalid final s, and atomic timeout retention.'}


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--native', type=Path, default=ROOT / 'scripts/single_frontier_expander.exe')
    p.add_argument('--output', type=Path, required=True)
    args = p.parse_args()
    result = audit(args.native.resolve())
    args.output.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(result))
