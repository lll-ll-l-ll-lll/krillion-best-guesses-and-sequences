"""Bounded exact-score memoization for streamed anchor-search survivors.

Only globally scored core/budget masks are retained. Eviction loses speed, not
search coverage. This cache never records a guess as processed for proof purposes.
The caller owns forbidden-letter policy and complete search checkpointing.
"""
from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
import shutil
import sqlite3
import struct
import time

from global_deepcut_cache import (CoverageCache, NATIVE, OUTPUT, bit_ids, read,
                                 save, sha, utc, validate_guess)

FORMAT = 'anchor-score-cache-v1'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def readonly(path, immutable=False):
    connection = sqlite3.connect(Path(path).resolve().as_uri() + '?mode=ro' + ('&immutable=1' if immutable else ''), uri=True)
    connection.row_factory = sqlite3.Row
    connection.execute('PRAGMA query_only=ON')
    return connection


def freeze_baseline(source, destination):
    """Copy an existing cache under a SQLite read lock and pin exact bytes."""
    source, destination = Path(source).resolve(), Path(destination).resolve()
    receipt_path = destination.with_suffix(destination.suffix + '.snapshot.json')
    temporary = destination.with_suffix(destination.suffix + '.tmp')
    require(source != destination, 'Baseline source and snapshot must differ')
    if destination.exists() or receipt_path.exists() or temporary.exists():
        raise FileExistsError('Choose a fresh immutable baseline snapshot path')
    destination.parent.mkdir(parents=True, exist_ok=True)
    connection = readonly(source)
    try:
        require(connection.execute('PRAGMA journal_mode').fetchone()[0].lower() == 'delete',
                'Freeze expects an existing DELETE-journal cache, not a live WAL database')
        connection.execute('BEGIN')
        rows = connection.execute('SELECT count(*) FROM queries').fetchone()[0]
        identity = {r['key']: json.loads(r['value']) for r in connection.execute('SELECT * FROM metadata')}
        before = sha(source)
        shutil.copyfile(source, temporary)
        require(sha(source) == before == sha(temporary), 'Baseline changed during locked snapshot')
        check = readonly(temporary)
        try:
            require(check.execute('PRAGMA quick_check').fetchone()[0] == 'ok', 'Baseline snapshot SQLite integrity failed')
        finally:
            check.close()
        temporary.replace(destination)
    finally:
        connection.rollback()
        connection.close()
        if temporary.exists():
            temporary.unlink()
    receipt = {'format': 'anchor-score-baseline-snapshot-v1', 'created_utc': utc(),
        'source_path': str(source), 'source_sha256': before, 'snapshot_path': str(destination),
        'snapshot_sha256': sha(destination), 'bytes': destination.stat().st_size,
        'query_rows': rows, 'identity': identity, 'implementation_sha256': sha(__file__)}
    save(receipt_path, receipt)
    return receipt


class DirectScorer:
    """Reuse the existing engine/oracle without its per-query SQLite retention."""
    def __init__(self, index, native, response_timeout_seconds):
        self.engine = CoverageCache(index=index, cache=Path(':memory:'), native=native,
                                    response_timeout_seconds=response_timeout_seconds)
        self.identity = {r['key']: json.loads(r['value']) for r in self.engine.db.execute('SELECT * FROM metadata')}
        self.prompt_count = self.engine.prompt_count
        self.metadata = self.engine.metadata

    def score(self, raw):
        started = time.perf_counter()
        core, budget = validate_guess(raw, 'compact')
        engine = self.engine
        engine.start()
        engine.query_id += 1
        begin = time.perf_counter()
        engine.process.stdin.write(f'{engine.query_id}\t{budget}\t{core.encode().hex()}\n')
        engine.process.stdin.flush()
        response = engine._read_response()
        if response.get('error'):
            raise RuntimeError(response['error'])
        require(str(response['query_id']) == str(engine.query_id), 'Native scorer query ID mismatch')
        ids = response['target_ids']
        require(len(ids) == len(set(ids)), 'Native scorer repeated a target ID')
        mask = engine.members.union(ids)
        require(mask.bit_length() <= self.prompt_count, 'Native score mask exceeds prompt domain')
        stats = response['stats']
        return {'raw': raw, 'profile': 'compact', 'core': core, 'budget': budget, 'typed_length': len(raw),
            'coverage_count': mask.bit_count(), 'matched_target_count': len(ids), 'prompt_ids': list(bit_ids(mask)),
            'original_compute_seconds': time.perf_counter() - begin, 'original_native_seconds': stats['elapsed_seconds'],
            'native_stats': stats, 'elapsed_seconds': time.perf_counter() - started}

    @property
    def startup_seconds(self):
        return self.engine.startup_seconds

    def close(self):
        self.engine.close()


def payload_checksum(core, budget, mask, matched, compute, native):
    text = core.encode()
    return hashlib.sha256(struct.pack('<II', len(text), budget) + text + mask +
                          struct.pack('<Qdd', matched, compute, native)).digest()


class AnchorScoreCache:
    """Single-owner cache with read-only baseline reuse and bounded LRU storage.

`max_cache_bytes` hard-caps the main SQLite file. DELETE-journal transactions
may temporarily require additional journal space, roughly up to one main-file
size; frozen baseline bytes and scorer RAM are separate. No WAL is enabled.
"""
    def __init__(self, index=OUTPUT / 'index', cache_path=None, *, baseline_snapshot=None,
                 baseline_sha256=None, max_cache_bytes=50 * 1024 * 1024, max_entries=None,
                 commit_every=256, native=NATIVE, response_timeout_seconds=60, scorer=None):
        require(cache_path is not None, 'A separate survivor cache path is required')
        require(type(max_cache_bytes) is int and max_cache_bytes >= 64 * 1024, 'Cache main-file budget must be at least64KiB')
        require(type(commit_every) is int and commit_every > 0, 'commit_every must be positive')
        require(max_entries is None or (type(max_entries) is int and max_entries > 0), 'max_entries must be positive')
        self.path = Path(cache_path).resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        require(self.path != (OUTPUT / 'coverage-cache.sqlite').resolve(), 'Do not mutate the original global cache')
        if baseline_snapshot is not None:
            require(self.path != Path(baseline_snapshot).resolve(), 'Survivor cache must differ from the frozen baseline')
        self.scorer = scorer or DirectScorer(index, native, response_timeout_seconds)
        self.identity = self.scorer.identity
        self.metadata = self.scorer.metadata
        self.prompt_count = self.scorer.prompt_count
        self.mask_bytes = (self.prompt_count + 7) // 8
        self.expected_metadata = {**self.identity, 'cache_format': FORMAT}
        self.max_cache_bytes = max_cache_bytes
        self.max_entries = max_entries if max_entries is not None else max(1, max_cache_bytes // 512 - 64)
        require(type(self.max_entries) is int and self.max_entries > 0, 'max_entries must be positive')
        self.commit_every = commit_every
        self.dirty = 0
        self.pending_evicted = 0
        self.closed = False
        self.baseline = None
        self.baseline_binding = None
        self.db = None
        self.counters = dict(requests=0, fresh_scores=0, survivor_hits=0, baseline_hits=0,
                             evicted_rows=0, commits=0, full_recoveries=0, uncached_results=0)
        try:
            if baseline_snapshot is not None:
                baseline_path = Path(baseline_snapshot).resolve()
                require(baseline_sha256 is not None and sha(baseline_path) == baseline_sha256,
                        'Frozen baseline hash missing or mismatched')
                self.baseline = readonly(baseline_path, immutable=True)
                old = {r['key']: json.loads(r['value']) for r in self.baseline.execute('SELECT * FROM metadata')}
                require(old == self.identity, 'Frozen baseline has a different source/index/model/scorer identity')
                self.baseline_binding = {'path': str(baseline_path), 'sha256': baseline_sha256,
                                         'bytes': baseline_path.stat().st_size}
            existed = self.path.exists()
            require(not existed or self.path.stat().st_size <= max_cache_bytes, 'Existing cache exceeds requested main-file budget')
            self.db = sqlite3.connect(self.path)
            self.db.row_factory = sqlite3.Row
            if existed:
                old = {r['key']: json.loads(r['value']) for r in self.db.execute('SELECT * FROM metadata')}
                require(old == self.expected_metadata, 'Survivor cache identity differs')
                require(self.db.execute('PRAGMA quick_check').fetchone()[0] == 'ok', 'Survivor cache SQLite integrity failed')
            self.db.execute('PRAGMA journal_mode=DELETE')
            self.db.execute('PRAGMA synchronous=FULL')
            self.db.execute('PRAGMA cache_size=-2048')
            page_size = self.db.execute('PRAGMA page_size').fetchone()[0]
            self.page_limit = max_cache_bytes // page_size
            actual = self.db.execute(f'PRAGMA max_page_count={self.page_limit}').fetchone()[0]
            require(actual == self.page_limit, 'Cannot enforce requested SQLite page limit')
            if not existed:
                self.db.executescript('''
                    CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                    CREATE TABLE scores (
                        core TEXT NOT NULL, budget INTEGER NOT NULL, mask BLOB NOT NULL,
                        matched_target_count INTEGER NOT NULL, compute_seconds REAL NOT NULL,
                        native_seconds REAL NOT NULL, access_tick INTEGER NOT NULL, checksum BLOB NOT NULL,
                        PRIMARY KEY(core,budget)
                    ) WITHOUT ROWID;
                    CREATE INDEX score_lru ON scores(access_tick);
                ''')
                self.db.executemany('INSERT INTO metadata VALUES (?,?)',
                    [(k, json.dumps(v, sort_keys=True)) for k, v in self.expected_metadata.items()])
                self.db.commit()
            self.tick = self.db.execute('SELECT coalesce(max(access_tick),0) FROM scores').fetchone()[0]
            self.rows = self.db.execute('SELECT count(*) FROM scores').fetchone()[0]
            if self.rows > self.max_entries:
                self._evict(self.rows - self.max_entries)
                self.commit()
        except Exception:
            if self.db is not None:
                self.db.close()
            if self.baseline is not None:
                self.baseline.close()
            self.scorer.close()
            raise

    @property
    def startup_seconds(self):
        return self.scorer.startup_seconds

    def _check_payload(self, core, budget, mask, matched, compute, native):
        require(len(mask) == self.mask_bytes and int.from_bytes(mask, 'little').bit_length() <= self.prompt_count,
                'Cached prompt mask has wrong size or out-of-domain bits')
        require(type(matched) is int and matched >= 0, 'Invalid matched target count')
        require(math.isfinite(compute) and compute >= 0 and math.isfinite(native) and native >= 0,
                'Invalid cached computation time')
        require(budget in (0, 1, 2) and isinstance(core, str), 'Invalid cache key')

    def _from_row(self, row, core, budget, baseline=False):
        require(row['core'] == core and row['budget'] == budget, 'Cached normalized key mismatch')
        mask = bytes(row['mask']); matched = row['matched_target_count']
        compute, native = row['compute_seconds'], row['native_seconds']
        self._check_payload(core, budget, mask, matched, compute, native)
        if baseline:
            require(validate_guess(row['raw'], row['profile']) == (core, budget), 'Frozen baseline raw/key mismatch')
            require(int.from_bytes(mask, 'little').bit_count() == row['coverage_count'], 'Frozen baseline mask/count mismatch')
        else:
            require(bytes(row['checksum']) == payload_checksum(core, budget, mask, matched, compute, native),
                    'Survivor cache row checksum mismatch')
        return mask, matched, compute, native

    def _evict(self, count):
        count = min(count, self.rows)
        self.db.execute('DELETE FROM scores WHERE (core,budget) IN (SELECT core,budget FROM scores ORDER BY access_tick,core,budget LIMIT ?)', (count,))
        self.rows -= count
        self.pending_evicted += count
        self.dirty += 1

    def _recover_full(self):
        self.db.rollback()
        self.dirty = 0
        self.pending_evicted = 0
        self.rows = self.db.execute('SELECT count(*) FROM scores').fetchone()[0]
        self.counters['full_recoveries'] += 1
        if self.rows:
            self._evict(max(1, self.rows // 8))
            self.commit()
            return True
        return False

    def _store(self, core, budget, payload):
        mask, matched, compute, native = payload
        while True:
            try:
                if self.rows >= self.max_entries:
                    self._evict(max(1, self.max_entries // 16))
                existed = self.db.execute('SELECT 1 FROM scores WHERE core=? AND budget=?', (core, budget)).fetchone() is not None
                self.db.execute('INSERT OR REPLACE INTO scores VALUES (?,?,?,?,?,?,?,?)',
                    (core, budget, mask, matched, compute, native, self.tick,
                     payload_checksum(core, budget, mask, matched, compute, native)))
                self.rows += not existed
                self.dirty += 1
                return
            except sqlite3.DatabaseError as error:
                if getattr(error, 'sqlite_errorcode', None) != sqlite3.SQLITE_FULL:
                    raise
                # SQLITE_FULL may roll back the entire memoization batch. The
                # caller's computed results remain valid; only cache reuse is lost.
                if not self._recover_full():
                    self.counters['uncached_results'] += 1
                    return

    def score(self, raw, profile='compact'):
        require(not self.closed, 'Cache is closed')
        require(profile == 'compact', 'Anchor survivor cache supports compact inputs only')
        started = time.perf_counter()
        core, budget = validate_guess(raw, profile)
        self.counters['requests'] += 1
        self.tick += 1
        row = self.db.execute('SELECT * FROM scores WHERE core=? AND budget=?', (core, budget)).fetchone()
        stats = None
        if row is not None:
            payload = self._from_row(row, core, budget)
            try:
                self.db.execute('UPDATE scores SET access_tick=? WHERE core=? AND budget=?', (self.tick, core, budget))
                self.dirty += 1
            except sqlite3.DatabaseError as error:
                if getattr(error, 'sqlite_errorcode', None) != sqlite3.SQLITE_FULL:
                    raise
                self._recover_full()
            self.counters['survivor_hits'] += 1
            kind = 'survivor_core_and_budget'
        else:
            baseline = None if self.baseline is None else self.baseline.execute(
                'SELECT * FROM queries WHERE core=? AND budget=? LIMIT 1', (core, budget)).fetchone()
            if baseline is not None:
                payload = self._from_row(baseline, core, budget, baseline=True)
                self.counters['baseline_hits'] += 1
                kind = 'frozen_baseline_core_and_budget'
            else:
                result = self.scorer.score(raw)
                require(result['raw'] == raw and result['profile'] == profile and result['core'] == core and
                        result['budget'] == budget and result['typed_length'] == len(raw), 'Fresh scorer query identity differs')
                ids = result['prompt_ids']
                require(ids == sorted(set(ids)) and all(type(i) is int and 0 <= i < self.prompt_count for i in ids),
                        'Fresh scorer returned invalid prompt IDs')
                require(result['coverage_count'] == len(ids), 'Fresh scorer coverage count differs')
                mask = sum(1 << i for i in ids).to_bytes(self.mask_bytes, 'little')
                payload = (mask, result['matched_target_count'], result['original_compute_seconds'], result['original_native_seconds'])
                self._check_payload(core, budget, *payload)
                stats = result.get('native_stats')
                self.counters['fresh_scores'] += 1
                kind = None
                self._store(core, budget, payload)
        if self.dirty >= self.commit_every:
            self.commit()
        mask, matched, compute, native = payload
        bits = int.from_bytes(mask, 'little')
        return {'raw': raw, 'profile': profile, 'core': core, 'typed_length': len(raw), 'budget': budget,
            'coverage_count': bits.bit_count(), 'matched_target_count': matched, 'prompt_ids': list(bit_ids(bits)),
            'cache_hit': kind is not None, 'cache_kind': kind,
            'elapsed_seconds': time.perf_counter() - started,
            'original_compute_seconds': compute, 'original_native_seconds': native, 'native_stats': stats}

    def score_many(self, raws):
        results = [self.score(raw) for raw in raws]
        self.commit()
        return results

    def commit(self):
        require(not self.closed, 'Cache is closed')
        if self.dirty:
            self.db.commit()
            self.counters['evicted_rows'] += self.pending_evicted
            self.pending_evicted = 0
            self.dirty = 0
            self.counters['commits'] += 1
        require(self.path.stat().st_size <= self.max_cache_bytes, 'SQLite main file exceeded hard budget')

    def stats(self):
        return {**self.counters, 'retained_rows': self.rows, 'maximum_entries': self.max_entries,
            'main_file_bytes': self.path.stat().st_size, 'main_file_budget_bytes': self.max_cache_bytes,
            'pending_mutations': self.dirty, 'pending_evictions': self.pending_evicted,
            'baseline': self.baseline_binding,
            'score_identity': self.identity, 'startup_seconds': self.startup_seconds,
            'storage_scope': 'Hard cap applies to survivor main SQLite file. DELETE rollback journal can temporarily add roughly another main-file size. Frozen baseline and scorer RAM are separate. Eviction never certifies a candidate processed.'}

    def close(self):
        if self.closed:
            return
        try:
            self.commit()
        finally:
            self.closed = True
            self.db.close()
            if self.baseline is not None:
                self.baseline.close()
            self.scorer.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
