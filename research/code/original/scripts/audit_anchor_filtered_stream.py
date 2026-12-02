"""Independent exact fixtures for final-no-XZ filtered cursor enumeration."""
import argparse
from datetime import datetime, timezone
import itertools
import json
from pathlib import Path
import subprocess
import tempfile
import time

from validate_anchor_benchmark import ROOT, sha, decode
from audit_single_threshold_search import distance


def invoke(native, folder, target, alphabet, length, table, cursor=0, paths=20000000,
           survivors=100000, seconds=30, count_only=False, expect_failure=False, end=None):
    (folder / 'alphabet.txt').write_bytes(''.join(c + '\n' for c in alphabet).encode())
    (folder / 'bounds.tsv').write_text(''.join(f'{p}\t{ord(c)}\t{n}\n' for (p, c), n in sorted(table.items())), encoding='ascii')
    cmd = [str(native), '--target-hex', target.encode().hex(), '--alphabet', str(folder / 'alphabet.txt'),
           '--character-bounds', str(folder / 'bounds.tsv'), '--core-length', str(length),
           '--cursor', str(cursor), '--max-paths', str(paths), '--max-survivors', str(survivors), '--seconds', str(seconds)]
    if count_only:
        cmd.append('--count-only')
    if end is not None:
        cmd.extend(['--end-cursor', str(end)])
    process = subprocess.run(cmd, text=True, capture_output=True, timeout=45)
    if expect_failure:
        assert process.returncode != 0
        return
    assert process.returncode == 0, process.stderr
    result = json.loads(process.stdout)
    assert result['engine_version'] == 'anchor-filtered-stream-v1'
    assert decode(result['target_hex']) == target and result['target_length'] == len(target)
    assert decode(result['alphabet_hex']) == alphabet and result['alphabet_size'] == len(alphabet)
    assert result['core_length'] == length and result['raw_length'] == 8 and result['edit_budget'] == 2
    assert result['fixed_residual_cutoff'] == 79 and result['excluded_final_characters'] == 'xz'
    assert result['start_cursor'] == cursor and result['next_cursor'] >= cursor
    assert result['end_cursor_limit'] == end
    assert result['new_paths'] == result['next_cursor'] - cursor == sum(result['new_paths_by_depth'])
    assert result['max_paths'] == paths and result['max_survivors'] == survivors
    assert result['new_paths'] <= paths and result['survivor_count'] <= survivors
    assert result['complete'] == (result['stop_reason'] is None)
    assert result['passed_filter_emissions'] == result['survivor_count'] + result['duplicate_survivor_emissions']
    assert result['final_length_emissions'] == sum(result[k] for k in
        ('canonical_rejected', 'xz_rejected', 'bound_rejected', 'passed_filter_emissions'))
    assert result['count_only'] == count_only
    if count_only:
        assert result['survivors'] == []
    else:
        assert len(result['survivors']) == result['survivor_count']
        seen, previous = set(), cursor - 1
        for row in result['survivors']:
            core, raw = decode(row['core_hex']), decode(row['raw_hex'])
            assert core not in seen and 'x' not in core and 'z' not in core
            seen.add(core)
            assert len(core) == length and raw == (core + 's' if length == 7 else core)
            assert len(raw) == 8 and (raw[:-1] if raw.endswith('s') else raw) == core
            assert distance(core, target) <= 2
            upper = min(table.get((p, c), float('inf')) for p, c in enumerate(core))
            assert upper > 79 and row['position_upper_bound'] == (None if upper == float('inf') else upper)
            assert previous < row['path_cursor'] < result['next_cursor']
            previous = row['path_cursor']
    return result


def expected(target, alphabet, length, table):
    allowed = ''.join(c for c in alphabet if c not in 'xz')
    return {core for letters in itertools.product(allowed, repeat=length)
            if (core := ''.join(letters)) and not (length == 8 and core.endswith('s'))
            and min(table.get((p, c), float('inf')) for p, c in enumerate(core)) > 79
            and distance(core, target) <= 2}


def audit(native):
    started, cases = time.perf_counter(), []
    fixtures = [(7, 'aaaaaxz', 'absxz'), (7, 'aaaaaaaxz', 'absxz'),
                (7, 'aaaaaaxzz', 'absxz'), (8, 'aaaaxz', 'absxz'),
                (8, 'aaaaaaaaxz', 'absxz'), (8, 'aaaaaaas', 'absxz'),
                (7, 'aaaaaabc', 'abcsxz'), (7, 'baaaxaa', 'absxz'),
                (7, 'aa猫x猫aa', 'asxz猫')]
    with tempfile.TemporaryDirectory(prefix='anchor-filtered-independent-') as tmp:
        folder = Path(tmp)
        for length, target, alphabet in fixtures:
            table = {(p, c): 100 for p in range(length) for c in alphabet}
            table[0, 'b'] = 79
            table[1, 'a'] = 80
            wanted = expected(target, alphabet, length, table)
            full = invoke(native, folder, target, alphabet, length, table)
            assert full['complete']
            assert {decode(r['core_hex']) for r in full['survivors']} == wanted
            cases.append({'fixture': 'complete-filtered-ball', 'length': length, 'target_hex': target.encode().hex(),
                          'expected_survivors': len(wanted), 'total_cursor_paths': full['next_cursor']})
        # Small output limits deliberately break in the middle of final-node
        # emission. Across all chunks there must be no omissions, even though
        # the same core can be emitted again by a later path/chunk.
        for length, target, alphabet, max_paths, max_survivors in (
            (7, 'aaabbbsss', 'absxz', 7, 100000),
            (7, 'aaabbbsss', 'absxz', 20000000, 1),
            (7, 'aaaaaabc', 'abcsxz', 71, 7),
            (8, 'aaaabbbsss', 'absxz', 11, 3),
        ):
            table = {(p, c): 100 for p in range(length) for c in alphabet}
            table[0, 'b'] = 79
            wanted = expected(target, alphabet, length, table)
            whole = invoke(native, folder, target, alphabet, length, table)
            cursor, union, chunks = 0, set(), 0
            while True:
                part = invoke(native, folder, target, alphabet, length, table,
                              cursor=cursor, paths=max_paths, survivors=max_survivors)
                assert part['next_cursor'] > cursor or part['complete']
                new_paths = part['next_cursor'] - cursor
                if new_paths:
                    replay = invoke(native, folder, target, alphabet, length, table,
                                    cursor=cursor, end=part['next_cursor'], survivors=100000)
                    assert replay['next_cursor'] == part['next_cursor']
                    assert replay['survivors'] == part['survivors']
                union.update(decode(r['core_hex']) for r in part['survivors'])
                cursor = part['next_cursor']
                chunks += 1
                assert chunks < 1000
                if part['complete']:
                    break
            assert union == wanted and cursor == whole['next_cursor']
            cases.append({'fixture': 'all-chunks-and-exact-interval-replay', 'length': length,
                          'target_hex': target.encode().hex(), 'chunks': chunks,
                          'max_paths': max_paths, 'max_survivors': max_survivors, 'unique_survivors': len(union)})
        # A timeout while replaying old nodes must not invent cursor progress.
        timed = invoke(native, folder, 'aaaaaaa', 'absxz', 7, {}, cursor=100, seconds=1e-9)
        assert timed['next_cursor'] == 100 and not timed['survivors'] and timed['stop_reason'] == 'time_limit'
        cases.append({'fixture': 'timeout-during-old-prefix-retains-cursor'})
        full = invoke(native, folder, 'aaaaaaaxz', 'absxz', 7, {})
        end = invoke(native, folder, 'aaaaaaaxz', 'absxz', 7, {}, cursor=full['next_cursor'])
        assert end['complete'] and end['new_paths'] == 0 and not end['survivors']
        invoke(native, folder, 'aaaaaaaxz', 'absxz', 7, {}, cursor=full['next_cursor'] + 1, expect_failure=True)
        counted = invoke(native, folder, 'aaaaaaaxz', 'absxz', 7, {}, count_only=True)
        assert counted['survivor_count'] == full['survivor_count'] and counted['next_cursor'] == full['next_cursor']
        cases.append({'fixture': 'terminal-cursor-overrun-and-count-only-separation'})
    return {'status': 'passed', 'native_sha256': sha(native), 'auditor_sha256': sha(__file__),
            'oracle_sha256': sha(ROOT / 'scripts/audit_single_threshold_search.py'),
            'created_utc': datetime.now(timezone.utc).isoformat(), 'elapsed_seconds': time.perf_counter() - started,
            'cases': cases,
            'scope': 'Independent full-Damerau exact filtered sets over small complete final alphabets; source/intermediate x/z retained, '
                     'final-only positional cutoff and terminal-s rules; complete chunk union and every nonempty chunk replayed by '
                     'exact cursor interval, including survivor stops, path stops, zero-progress timeout and invalid cursor rejection.'}


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--native', type=Path, default=ROOT / 'scripts/anchor_filtered_stream.exe')
    p.add_argument('--output', type=Path, required=True)
    args = p.parse_args()
    result = audit(args.native.resolve())
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(result))
