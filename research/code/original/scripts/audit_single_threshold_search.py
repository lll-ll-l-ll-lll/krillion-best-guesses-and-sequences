"""Independent finite-fixture audit for the fixed-threshold exception engine.

Uses edit-operation generation at radius one and exhaustive suffix products at
radius two. The oracle is an unsaturated unrestricted-Damerau matrix, with no
imports from the production search or scorer. Only audit receipts persist.
"""
from __future__ import annotations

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

ROOT = Path(__file__).resolve().parents[1]


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def distance(a, b):
    n, m = len(a), len(b)
    inf = n + m
    d = [[0] * (m + 2) for _ in range(n + 2)]
    d[0][0] = inf
    for i in range(n + 1):
        d[i + 1][0], d[i + 1][1] = inf, i
    for j in range(m + 1):
        d[0][j + 1], d[1][j + 1] = inf, j
    last = {}
    for i, ac in enumerate(a, 1):
        db = 0
        for j, bc in enumerate(b, 1):
            i1, j1 = last.get(bc, 0), db
            cost = int(ac != bc)
            if not cost:
                db = j
            d[i + 1][j + 1] = min(
                d[i][j] + cost, d[i + 1][j] + 1, d[i][j + 1] + 1,
                d[i1][j1] + i - i1 - 1 + 1 + j - j1 - 1)
        last[ac] = i
    return d[n + 1][m + 1]


def neighbors(word, alphabet):
    yield word
    for i in range(len(word)):
        yield word[:i] + word[i + 1:]
        for c in alphabet:
            yield word[:i] + c + word[i + 1:]
    for i in range(len(word) + 1):
        for c in alphabet:
            yield word[:i] + c + word[i:]
    for i in range(len(word) - 1):
        yield word[:i] + word[i + 1] + word[i] + word[i + 2:]


def write_input(folder, targets, weights):
    with (folder / 'targets.bin').open('wb') as handle:
        handle.write(b'KRDCI001' + struct.pack('<I', len(targets)))
        for word, _ in targets:
            raw = word.encode('utf-8')
            handle.write(struct.pack('<H', len(raw)) + raw)
    with (folder / 'memberships.bin').open('wb') as handle:
        handle.write(b'KRDCP001' + struct.pack('<II', len(targets), len(weights)))
        for _, ids in targets:
            handle.write(struct.pack('<H', len(ids)))
            for qid in ids:
                handle.write(struct.pack('<H', qid))
    (folder / 'weights.txt').write_text(''.join(f'{w}\n' for w in weights))


def oracle(candidates, targets, weights, length):
    k = 0 if length <= 3 else 1 if length <= 6 else 2
    result = {}
    for core in candidates:
        if len(core) != length or (length == 8 and core.endswith('s')):
            continue
        ids = set()
        for word, postings in targets:
            if distance(core, word) <= k:
                ids.update(postings)
        positive = sorted(q for q in ids if weights[q] > 0)
        result[core] = {'score': sum(weights[q] for q in ids),
                        'prompt_ids': positive, 'full_prompt_ids': sorted(ids)}
    return result


def invoke(native, folder, length, cutoff, prefix='', seconds=30, bounds=None):
    command = [str(native), '--targets', str(folder / 'targets.bin'),
               '--memberships', str(folder / 'memberships.bin'),
               '--weights', str(folder / 'weights.txt'), '--core-length', str(length),
               '--max-raw-length', '8', '--profile', 'compact',
               '--threshold', str(cutoff), '--prefix-hex', prefix.encode().hex(),
               '--time-limit', str(seconds)]
    if bounds:
        command += ['--character-bounds', str(bounds)]
    completed = subprocess.run(command, check=True, capture_output=True, text=True,
                               timeout=max(40, seconds + 10))
    events = [json.loads(line) for line in completed.stdout.splitlines()]
    assert events[0]['event'] == 'ready' and events[-1]['event'] == 'result'
    return events


def check_events(events, expected, cutoff, length, prefix, complete=True):
    first, last = events[0], events[-1]
    assert first['fixed_threshold'] == last['fixed_threshold'] == cutoff
    assert last['complete'] == complete
    emitted = {}
    for event in events:
        if event['event'] != 'exception':
            continue
        core = bytes.fromhex(event['core_hex']).decode()
        raw = bytes.fromhex(event['raw_hex']).decode()
        assert core not in emitted, 'Duplicate exception'
        assert core.startswith(prefix) and len(core) == length
        assert raw == (core + 's' if length < 8 else core)
        assert len(raw) <= 8 and raw.lower() == raw
        assert not any(c.isspace() for c in raw)
        assert (raw[:-1] if raw.endswith('s') else raw) == core
        assert event['score'] > cutoff
        want = expected[core]
        assert event['score'] == want['score']
        assert event['prompt_ids'] == want['prompt_ids']
        emitted[core] = event
    all_wanted = {core for core, row in expected.items()
                  if core.startswith(prefix) and row['score'] > cutoff}
    assert last['exception_count'] == len(emitted)
    if complete:
        assert set(emitted) == all_wanted, (all_wanted - set(emitted), set(emitted) - all_wanted)
        assert not last['frontier']
    else:
        frontier = [(bytes.fromhex(row['prefix_hex']).decode(), row['upper_bound'])
                    for row in last['frontier']]
        assert frontier
        for i, (p, bound) in enumerate(frontier):
            assert p.startswith(prefix) and bound > cutoff
            for j, (q, _) in enumerate(frontier):
                if i != j:
                    assert not p.startswith(q), 'Overlapping pending prefixes'
            assert max([0] + [v['score'] for c, v in expected.items() if c.startswith(p)]) <= bound
        for core in all_wanted:
            owners = int(core in emitted) + sum(core.startswith(p) for p, _ in frontier)
            assert owners == 1, (core, owners)
    return len(emitted)


def audit(native):
    started = time.perf_counter()
    rows = []
    assert distance('ca', 'abc') == 2
    assert distance('zzzzcax', 'zzzzabcx') == 2
    with tempfile.TemporaryDirectory(prefix='single-threshold-audit-') as temporary:
        folder = Path(temporary)
        # Unicode occurs only in ignored targets; residual ties must still emit
        # distinct spellings whose ignored/full coverage differs.
        weights = [0] * 70
        weights[0], weights[1], weights[65] = 1, 2, 1
        targets = [('abca', [0, 2]), ('abcb', [1]), ('abжa', [3]),
                   ('abc', [65]), ('abxya', [4]), ('abcs', [66])]
        alphabet = sorted(set(string.ascii_lowercase + ''.join(w for w, _ in targets)))
        candidates = {v for w, ids in targets if any(weights[i] for i in ids)
                      for v in neighbors(w, alphabet) if len(v) == 4}
        expected = oracle(candidates, targets, weights, 4)
        assert expected['abжa']['score'] > 0 and 3 in expected['abжa']['full_prompt_ids']
        write_input(folder, targets, weights)
        for cutoff in (0, 1, 2, 4):
            events = invoke(native, folder, 4, cutoff)
            count = check_events(events, expected, cutoff, 4, '')
            actual_alphabet = bytes.fromhex(events[0]['alphabet_hex']).decode()
            assert set(actual_alphabet) == set(alphabet)
            rows.append({'fixture': 'radius-one-full-alphabet', 'cutoff': cutoff,
                         'expected_candidates': len(expected), 'exceptions': count})
        # Bounds independently calculated over every possibly positive query.
        bounds = folder / 'bounds.tsv'
        bounds.write_text(''.join(
            f'{p}\t{ord(c)}\t{max([0] + [r["score"] for q, r in expected.items() if q[p] == c])}\n'
            for p in range(4) for c in alphabet))
        events = invoke(native, folder, 4, 1, bounds=bounds)
        count = check_events(events, expected, 1, 4, '')
        rows.append({'fixture': 'independent-position-bounds', 'exceptions': count})
        for length, prefix, targets in [
            (7, 'zzzzc', [('zzzzabcx', [0, 66]), ('zzzzcay', [1]),
                            ('zzzzcaж', [2]), ('zzzzacbxy', [65])]),
            (8, 'aaaaaa', [('aaaaaabc', [0, 66]), ('aaaaaaжc', [2]),
                              ('aaaaaabcc', [1]), ('aaaaaabccc', [65])]),
        ]:
            alphabet = sorted(set(string.ascii_lowercase + ''.join(w for w, _ in targets)))
            candidates = {prefix + ''.join(chars)
                          for chars in itertools.product(alphabet, repeat=length - len(prefix))}
            expected = oracle(candidates, targets, weights, length)
            write_input(folder, targets, weights)
            for cutoff in (0, 1, 2, 4):
                events = invoke(native, folder, length, cutoff, prefix)
                count = check_events(events, expected, cutoff, length, prefix)
                rows.append({'fixture': 'radius-two-prefix', 'core_length': length,
                             'prefix': prefix, 'cutoff': cutoff, 'exceptions': count})
            events = invoke(native, folder, length, 0, prefix, seconds=1e-9)
            count = check_events(events, expected, 0, length, prefix, complete=False)
            rows.append({'fixture': 'interrupted-frontier', 'core_length': length,
                         'exceptions': count, 'pending_regions': len(events[-1]['frontier'])})
        write_input(folder, [('abжa', [0])], [0])
        events = invoke(native, folder, 4, 0)
        check_events(events, {}, 0, 4, '')
        assert 'ж' in bytes.fromhex(events[0]['alphabet_hex']).decode()
        rows.append({'fixture': 'all-zero-weights-retain-alphabet', 'exceptions': 0})
    return {'status': 'passed', 'native_sha256': digest(native),
            'auditor_sha256': digest(__file__), 'created_utc': datetime.now(timezone.utc).isoformat(),
            'elapsed_seconds': time.perf_counter() - started, 'cases': rows,
            'scope': 'Independent complete exception sets for radius-one fixtures and exhaustive '
                     'radius-two prefix fixtures; includes ignored-only Unicode characters, '
                     'fixed threshold, mixed edits, unrestricted transposition, L+2 targets, '
                     'terminal s eligibility, high prompt IDs, safe position bounds, and interruption '
                     'frontier coverage. Not a whole-production-universe certificate.'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native', type=Path, default=ROOT / 'scripts/single_threshold_search.exe')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = audit(args.native.resolve())
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(result))
