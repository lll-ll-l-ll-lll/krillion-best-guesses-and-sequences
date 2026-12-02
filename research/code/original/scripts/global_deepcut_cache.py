"""Immutable Deep-cut answer index and reusable, exact per-guess prompt cache.

No typo variants are enumerated. Global coverage means at least one modeled
Deep-cut match per prompt, not live-game success or within-prompt answer breadth.
"""
from __future__ import annotations

import argparse
from array import array
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import mmap
import queue
from pathlib import Path
import sqlite3
import struct
import subprocess
import threading
import time

from deepcut_no_substitution import normalize, typo_budget

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / 'outputs/global-deepcut-max8'
SOURCE = ROOT / '3/krillion-answers-main/data/krillion-answers.jsonl/krillion-answers.jsonl'
ARCHIVE = ROOT / 'outputs/deepcut-all-v2'
NATIVE = ROOT / 'scripts/global_deepcut_scorer.exe'
MODEL_VERSION = 'global-deepcut-full-damerau-max8-v1'
RULES = {
    'normalization': 'Apply once: strip outer whitespace, lowercase, remove leading whole-word the followed by whitespace, remove all whitespace, remove one final s.',
    'distance': 'Unrestricted Damerau-Levenshtein, unit insertion/deletion/substitution/adjacent transposition, including mixed edits.',
    'allowance': 'Raw Unicode codepoints: lengths1-4=>0,5-7=>1,8=>2.',
    'raw_length_limit': 8,
    'target_tier': 'deepcut',
    'source': 'official only',
    'coverage': 'Count a prompt once if any indexed Deep-cut target matches.',
    'compact': 'Raw input is lowercase and contains no whitespace.',
    'ideal_normalization': 'Allow case, The and whitespace; ignored characters count toward raw length. Padding behavior is conditional, not live verified.',
    'aliases': 'No inferred aliases.',
    'index_scope': 'All normalized Deep-cut targets, with no target-length truncation. This preserves Unicode lowercase expansions.'}


def utc():
    return datetime.now(timezone.utc).isoformat()


def read(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def save(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + '.tmp')
    temporary.write_text(json.dumps(value, ensure_ascii=True, indent=2) + '\n', encoding='utf-8')
    temporary.replace(path)


def sha(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as handle:
        for chunk in iter(lambda: handle.read(4 * 1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def bit_ids(mask):
    while mask:
        low = mask & -mask
        yield low.bit_length() - 1
        mask ^= low


def build_index(folder=OUTPUT / 'index'):
    started = time.perf_counter()
    folder = Path(folder)
    if (folder / 'metadata.json').exists():
        raise FileExistsError('Index is immutable; reuse it or choose a new --index path.')
    folder.mkdir(parents=True, exist_ok=True)
    questions = read(ARCHIVE / 'questions.json')
    assert [q['qid'] for q in questions] == list(range(len(questions)))
    assert len(questions) <= 65535
    by_key = {(q['mode'], str(q['game_id']), int(q['round'])): q for q in questions}
    assert len(by_key) == len(questions)
    targets = {}
    digest = hashlib.sha256()
    source_rows = 0
    deepcut_rows = 0
    per_question = Counter()
    for_line_started = time.perf_counter()
    with SOURCE.open('rb') as handle:
        for line in handle:
            digest.update(line)
            row = json.loads(line)
            source_rows += 1
            assert row['source'] == 'official', 'Non-official rows are forbidden.'
            if row['tier'] != 'deepcut':
                continue
            q = by_key[(row['mode'], str(row['game_id']), int(row['round']))]
            assert row['prompt'] == q['prompt']
            core = normalize(row['answer'])
            targets[core] = targets.get(core, 0) | (1 << q['qid'])
            per_question[q['qid']] += 1
            deepcut_rows += 1
    expected = read(ARCHIVE / 'preparation.json')
    assert digest.hexdigest() == expected['source_sha256']
    assert source_rows == expected['official_rows'] and deepcut_rows == expected['deepcut_rows']
    assert len(targets) == expected['unique_normalized_targets']
    assert all(per_question[q['qid']] == q['deepcut_count'] for q in questions)
    scan_seconds = time.perf_counter() - for_line_started
    sorted_targets = sorted(targets)
    postings_count = 0
    length_histogram = Counter()
    short_per_question = Counter()
    with (folder / 'targets.bin').open('wb') as strings, (folder / 'memberships.bin').open('wb') as members:
        strings.write(b'KRDCI001' + struct.pack('<I', len(targets)))
        members.write(b'KRDCP001' + struct.pack('<II', len(targets), len(questions)))
        for target in sorted_targets:
            encoded = target.encode('utf-8')
            assert len(encoded) <= 65535
            strings.write(struct.pack('<H', len(encoded)))
            strings.write(encoded)
            qids = list(bit_ids(targets[target]))
            members.write(struct.pack('<H', len(qids)))
            members.write(struct.pack('<' + 'H' * len(qids), *qids))
            postings_count += len(qids)
            length_histogram[len(target)] += 1
            if len(target) <= 10:
                short_per_question.update(qids)
    save(folder / 'questions.json', questions)
    files = {name: {'bytes': (folder / name).stat().st_size, 'sha256': sha(folder / name)}
             for name in ('targets.bin', 'memberships.bin', 'questions.json')}
    identity_payload = {'source_sha256': digest.hexdigest(), 'model_version': MODEL_VERSION,
                        'rules': RULES, 'files': files}
    identity = hashlib.sha256(json.dumps(identity_payload, sort_keys=True).encode()).hexdigest()
    metadata = {'status': 'complete', 'created_utc': utc(), 'source_path': str(SOURCE),
        'source_sha256': digest.hexdigest(), 'source_bytes': SOURCE.stat().st_size,
        'source_rows': source_rows, 'deepcut_rows': deepcut_rows,
        'target_count': len(targets), 'target_prompt_memberships': postings_count,
        'prompt_count': len(questions), 'zero_deepcut_prompts': sum(q['deepcut_count'] == 0 for q in questions),
        'target_id_assignment': 'Zero-based Python Unicode lexicographic order of unique normalized targets.',
        'length_histogram': dict(sorted(length_histogram.items())),
        'targets_le10': sum(n for length, n in length_histogram.items() if length <= 10),
        'per_prompt_targets_le10': [short_per_question[q['qid']] for q in questions],
        'index_identity': identity, 'model_version': MODEL_VERSION, 'rules': RULES,
        'files': files, 'file_bytes': sum(f['bytes'] for f in files.values()),
        'source_scan_seconds': scan_seconds, 'build_seconds': time.perf_counter() - started,
        'generated_variants': 0, 'target_lengths_filtered_out': 0,
        'evidence': 'Original answers, tiers and prompt fields remain in the hashed source archive; this index stores normalized targets and exact prompt membership only.'}
    save(folder / 'metadata.json', metadata)
    return metadata


class Memberships:
    def __init__(self, path, target_count, prompt_count):
        self.handle = Path(path).open('rb')
        self.data = mmap.mmap(self.handle.fileno(), 0, access=mmap.ACCESS_READ)
        assert self.data[:8] == b'KRDCP001'
        assert struct.unpack_from('<II', self.data, 8) == (target_count, prompt_count)
        self.offsets = array('Q')
        position = 16
        for _ in range(target_count):
            self.offsets.append(position)
            count = struct.unpack_from('<H', self.data, position)[0]
            position += 2 + count * 2
        assert position == len(self.data)

    def union(self, ids):
        mask = 0
        for target_id in ids:
            if not 0 <= target_id < len(self.offsets):
                raise ValueError('Native target ID outside index')
            position = self.offsets[target_id]
            count = struct.unpack_from('<H', self.data, position)[0]
            for (qid,) in struct.iter_unpack('<H', self.data[position + 2:position + 2 + count * 2]):
                mask |= 1 << qid
        return mask

    def close(self):
        self.data.close()
        self.handle.close()


def validate_guess(raw, profile):
    if not isinstance(raw, str) or not raw.strip() or not 1 <= len(raw) <= 8:
        raise ValueError('Guess must contain 1–8 Unicode characters and cannot be whitespace only.')
    if profile not in ('compact', 'ideal_normalization'):
        raise ValueError('Unknown profile')
    if profile == 'compact' and (raw.lower() != raw or any(c.isspace() for c in raw)):
        raise ValueError('Compact guesses must be lowercase without whitespace; use ideal_normalization for case/padding.')
    return normalize(raw), typo_budget(len(raw))


class CoverageCache:
    def __init__(self, index=OUTPUT / 'index', cache=OUTPUT / 'coverage-cache.sqlite', native=NATIVE,
                 response_timeout_seconds=60):
        if response_timeout_seconds <= 0:
            raise ValueError('Native response timeout must be positive')
        self.response_timeout_seconds = response_timeout_seconds
        self.responses = queue.Queue()
        self.reader = None
        self.failed = False
        self.index, self.cache, self.native = Path(index), Path(cache), Path(native)
        self.metadata = read(self.index / 'metadata.json')
        assert self.metadata['status'] == 'complete' and self.metadata['rules'] == RULES
        assert self.metadata['model_version'] == MODEL_VERSION
        for name, item in self.metadata['files'].items():
            assert sha(self.index / name) == item['sha256'], f'Index hash mismatch: {name}'
        self.prompt_count = self.metadata['prompt_count']
        self.mask_bytes = (self.prompt_count + 7) // 8
        self.cache.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.cache)
        self.db.row_factory = sqlite3.Row
        self.db.execute('PRAGMA journal_mode=DELETE')
        self.db.executescript('''
            CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS queries (
                raw TEXT NOT NULL, profile TEXT NOT NULL, core TEXT NOT NULL, budget INTEGER NOT NULL,
                mask BLOB NOT NULL, coverage_count INTEGER NOT NULL, matched_target_count INTEGER NOT NULL,
                compute_seconds REAL NOT NULL, native_seconds REAL NOT NULL, created_utc TEXT NOT NULL,
                PRIMARY KEY(raw, profile)
            ) WITHOUT ROWID;
            CREATE INDEX IF NOT EXISTS query_equivalence ON queries(core, budget);
        ''')
        identity = {'source_sha256': self.metadata['source_sha256'],
            'index_identity': self.metadata['index_identity'], 'model_version': MODEL_VERSION,
            'rules': RULES, 'engine_sha256': sha(self.native), 'prompt_count': self.prompt_count,
            'max_raw_length': 8}
        old = {r['key']: json.loads(r['value']) for r in self.db.execute('SELECT * FROM metadata')}
        if old and old != identity:
            self.db.close()
            raise ValueError('Cache identity differs from source, index, rules or native engine; use a new cache file.')
        if not old:
            self.db.executemany('INSERT INTO metadata VALUES (?,?)',
                                [(key, json.dumps(value, sort_keys=True)) for key, value in identity.items()])
            self.db.commit()
        self.process = None
        self.members = None
        self.ready = None
        self.query_id = 0
        self.startup_seconds = 0.0

    def start(self):
        if self.failed:
            raise RuntimeError('Native scorer failed; close and reopen the cache to retry')
        if self.process is not None:
            return
        started = time.perf_counter()
        self.members = Memberships(self.index / 'memberships.bin', self.metadata['target_count'], self.prompt_count)
        self.process = subprocess.Popen([str(self.native), '--targets', str(self.index / 'targets.bin')],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding='utf-8', bufsize=1)
        assert self.process.stdout
        def read_responses():
            try:
                for line in self.process.stdout:
                    self.responses.put(line)
            finally:
                self.responses.put(None)
        self.reader = threading.Thread(target=read_responses, daemon=True)
        self.reader.start()
        self.ready = self._read_response()
        if self.ready.get('ready') is not True:
            raise RuntimeError(f'Unexpected native startup: {self.ready}')
        assert self.ready['target_count'] == self.metadata['target_count']
        self.startup_seconds = time.perf_counter() - started

    def _read_response(self):
        try:
            line = self.responses.get(timeout=self.response_timeout_seconds)
            if line is None:
                raise RuntimeError('Native scorer closed its output before responding')
            return json.loads(line)
        except (queue.Empty, ValueError, RuntimeError) as error:
            self.failed = True
            if self.process is not None and self.process.poll() is None:
                self.process.kill()
                self.process.wait(timeout=10)
            if isinstance(error, queue.Empty):
                raise TimeoutError(f'Native scorer exceeded {self.response_timeout_seconds}s response limit') from error
            raise

    def score(self, raw, profile='compact'):
        started = time.perf_counter()
        core, budget = validate_guess(raw, profile)
        row = self.db.execute('SELECT * FROM queries WHERE raw=? AND profile=?', (raw, profile)).fetchone()
        cache_kind = 'exact' if row is not None else None
        if row is None:
            row = self.db.execute('SELECT * FROM queries WHERE core=? AND budget=? LIMIT 1', (core, budget)).fetchone()
            if row is not None:
                cache_kind = 'equivalent_core_and_budget'
        stats = None
        if row is not None:
            mask = bytes(row['mask'])
            coverage = row['coverage_count']
            target_count = row['matched_target_count']
            compute_seconds, native_seconds = row['compute_seconds'], row['native_seconds']
        else:
            self.start()
            assert self.process and self.process.stdin and self.process.stdout and self.members
            self.query_id += 1
            query_started = time.perf_counter()
            self.process.stdin.write(f'{self.query_id}\t{budget}\t{core.encode().hex()}\n')
            self.process.stdin.flush()
            response = self._read_response()
            if response.get('error'):
                raise RuntimeError(response['error'])
            assert str(response['query_id']) == str(self.query_id)
            target_ids = response['target_ids']
            assert len(target_ids) == len(set(target_ids))
            bits = self.members.union(target_ids)
            assert bits.bit_length() <= self.prompt_count
            mask = bits.to_bytes(self.mask_bytes, 'little')
            coverage, target_count = bits.bit_count(), len(target_ids)
            stats = response['stats']
            native_seconds = stats['elapsed_seconds']
            compute_seconds = time.perf_counter() - query_started
        assert len(mask) == self.mask_bytes
        assert int.from_bytes(mask, 'little').bit_count() == coverage
        if cache_kind != 'exact':
            self.db.execute('INSERT INTO queries VALUES (?,?,?,?,?,?,?,?,?,?)',
                (raw, profile, core, budget, mask, coverage, target_count, compute_seconds, native_seconds, utc()))
            self.db.commit()
        return {'raw': raw, 'profile': profile, 'core': core, 'typed_length': len(raw), 'budget': budget,
            'coverage_count': coverage, 'matched_target_count': target_count,
            'prompt_ids': list(bit_ids(int.from_bytes(mask, 'little'))),
            'cache_hit': cache_kind is not None, 'cache_kind': cache_kind,
            'elapsed_seconds': time.perf_counter() - started,
            'original_compute_seconds': compute_seconds, 'original_native_seconds': native_seconds,
            'native_stats': stats}

    def close(self):
        if self.process is not None:
            assert self.process.stdin
            try:
                self.process.stdin.close()
            except (BrokenPipeError, OSError):
                pass
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.terminate()
                self.process.wait(timeout=10)
            if self.process.stdout:
                if self.reader is not None:
                    self.reader.join(timeout=10)
                self.process.stdout.close()
        if self.members:
            self.members.close()
        self.db.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['build', 'score'])
    parser.add_argument('--index', type=Path, default=OUTPUT / 'index')
    parser.add_argument('--cache', type=Path, default=OUTPUT / 'coverage-cache.sqlite')
    parser.add_argument('--guess', action='append', default=[])
    parser.add_argument('--profile', choices=['compact', 'ideal_normalization'], default='compact')
    args = parser.parse_args()
    if args.action == 'build':
        result = build_index(args.index)
        print(json.dumps({key: result[key] for key in ('status','target_count','target_prompt_memberships','file_bytes','build_seconds')}))
    else:
        if not args.guess:
            parser.error('score requires at least one --guess')
        cache = CoverageCache(args.index, args.cache)
        try:
            for raw in args.guess:
                print(json.dumps(cache.score(raw, args.profile), ensure_ascii=True), flush=True)
        finally:
            cache.close()


if __name__ == '__main__':
    main()
