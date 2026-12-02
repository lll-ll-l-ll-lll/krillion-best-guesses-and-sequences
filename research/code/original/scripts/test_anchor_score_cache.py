"""Meaningful identity, eviction, rollback-budget and memoization checks."""
import hashlib
import json
from pathlib import Path
import sqlite3
import struct
import tempfile
import unittest

from anchor_score_cache import AnchorScoreCache, freeze_baseline
from global_deepcut_cache import MODEL_VERSION, RULES, save, sha, validate_guess


class FakeScorer:
    def __init__(self):
        self.identity = {'source_sha256': 'a' * 64, 'index_identity': 'b' * 64,
                         'model_version': MODEL_VERSION, 'rules': RULES,
                         'engine_sha256': 'c' * 64, 'prompt_count': 993, 'max_raw_length': 8}
        self.prompt_count = 993
        self.metadata = {'prompt_count': 993}
        self.startup_seconds = 0
        self.calls = []
        self.closed = False

    def score(self, raw):
        core, budget = validate_guess(raw, 'compact')
        self.calls.append((core, budget))
        ids = sorted({budget, sum(map(ord, core)) % 990 + 3})
        return {'raw': raw, 'core': core, 'budget': budget, 'profile': 'compact', 'typed_length': len(raw),
                'coverage_count': len(ids), 'prompt_ids': ids, 'matched_target_count': len(ids),
                'original_compute_seconds': .01, 'original_native_seconds': .008, 'native_stats': None}

    def close(self):
        self.closed = True


def create_baseline(path, scorer, raw='abcdes'):
    result = scorer.score(raw)
    mask = sum(1 << q for q in result['prompt_ids']).to_bytes(125, 'little')
    db = sqlite3.connect(path)
    try:
        db.executescript('''
            CREATE TABLE metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL);
            CREATE TABLE queries(raw TEXT,profile TEXT,core TEXT,budget INTEGER,mask BLOB,
                coverage_count INTEGER,matched_target_count INTEGER,compute_seconds REAL,native_seconds REAL,created_utc TEXT);
            CREATE INDEX query_equivalence ON queries(core,budget);
        ''')
        db.executemany('INSERT INTO metadata VALUES (?,?)', [(k, json.dumps(v)) for k, v in scorer.identity.items()])
        db.execute('INSERT INTO queries VALUES (?,?,?,?,?,?,?,?,?,?)',
                   (raw, 'compact', result['core'], result['budget'], mask, result['coverage_count'],
                    result['matched_target_count'], .01, .008, 'fixture'))
        db.commit()
    finally:
        db.close()
    return result


class CacheTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='anchor-cache-test-')
        self.folder = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def open(self, name='scores.sqlite', **kwargs):
        scorer = kwargs.pop('scorer', FakeScorer())
        return AnchorScoreCache(cache_path=self.folder / name, scorer=scorer, **kwargs), scorer

    def test_core_budget_reuse_and_distinct_budgets(self):
        cache, scorer = self.open()
        with cache:
            first = cache.score('abcde')
            equivalent = cache.score('abcdes')
            zero = cache.score('abcd')
            one = cache.score('abcds')
            self.assertFalse(first['cache_hit'])
            self.assertTrue(equivalent['cache_hit'])
            self.assertEqual(first['prompt_ids'], equivalent['prompt_ids'])
            self.assertNotEqual(zero['prompt_ids'], one['prompt_ids'])
            self.assertEqual(len(scorer.calls), 3)
            self.assertEqual(cache.score('glass')['core'], 'glas')
            self.assertEqual(cache.score('glas')['core'], 'gla')

    def test_lru_eviction_rescores_without_omission(self):
        cache, scorer = self.open(max_entries=2)
        with cache:
            a = cache.score('aaaaa')
            cache.score('bbbbb')
            self.assertTrue(cache.score('aaaaa')['cache_hit'])
            cache.score('ccccc')
            self.assertTrue(cache.score('aaaaa')['cache_hit'])
            again = cache.score('bbbbb')
            self.assertFalse(again['cache_hit'])
            self.assertEqual(cache.score('aaaaa')['prompt_ids'], a['prompt_ids'])
            cache.commit()
            self.assertLessEqual(cache.stats()['retained_rows'], 2)
            self.assertGreaterEqual(cache.stats()['evicted_rows'], 2)
            self.assertEqual(len(scorer.calls), 4)

    def test_bulk_commit_and_reopen_without_fresh_scores(self):
        cache, _ = self.open(commit_every=256)
        values = cache.score_many(['aaaaa', 'bbbbb', 'ccccc'])
        self.assertEqual(cache.stats()['commits'], 1)
        cache.close()
        reopened, scorer = self.open()
        with reopened:
            results = reopened.score_many(['aaaaa', 'bbbbb', 'ccccc'])
            self.assertTrue(all(r['cache_hit'] for r in results))
            self.assertEqual([r['prompt_ids'] for r in results], [r['prompt_ids'] for r in values])
            self.assertEqual(scorer.calls, [])

    def test_frozen_baseline_readonly_equivalent_lookup(self):
        source = self.folder / 'source.sqlite'
        create_baseline(source, FakeScorer())
        original_sha = sha(source)
        snapshot = self.folder / 'frozen.sqlite'
        receipt = freeze_baseline(source, snapshot)
        cache, scorer = self.open(baseline_snapshot=snapshot, baseline_sha256=receipt['snapshot_sha256'])
        with cache:
            answer = cache.score('abcde')
            self.assertEqual(answer['cache_kind'], 'frozen_baseline_core_and_budget')
            self.assertEqual(scorer.calls, [])
            self.assertEqual(cache.stats()['retained_rows'], 0)
            with self.assertRaises(sqlite3.OperationalError):
                cache.baseline.execute('DELETE FROM queries')
        self.assertEqual(sha(source), original_sha)
        self.assertEqual(sha(snapshot), receipt['snapshot_sha256'])
        with self.assertRaises(FileExistsError):
            freeze_baseline(source, snapshot)

    def test_identity_mismatch_rejects_cache_and_baseline(self):
        cache, _ = self.open(); cache.close()
        with sqlite3.connect(self.folder / 'scores.sqlite') as db:
            db.execute("UPDATE metadata SET value='7' WHERE key='max_raw_length'")
        db.close()
        with self.assertRaisesRegex(ValueError, 'identity'):
            self.open()
        source = self.folder / 'baseline.sqlite'; scorer = FakeScorer()
        create_baseline(source, scorer)
        scorer.identity['index_identity'] = 'd' * 64
        with self.assertRaisesRegex(ValueError, 'identity'):
            self.open('fresh.sqlite', scorer=scorer, baseline_snapshot=source, baseline_sha256=sha(source))
        with self.assertRaisesRegex(ValueError, 'hash'):
            self.open('fresh2.sqlite', baseline_snapshot=source, baseline_sha256='0' * 64)

    def test_corrupted_row_rejected_even_if_bitcount_unchanged(self):
        cache, _ = self.open()
        cache.score_many(['abcde'])
        cache.db.execute('UPDATE scores SET mask=?', ((1 << 9 | 1 << 10).to_bytes(125, 'little'),))
        cache.db.commit()
        with self.assertRaisesRegex(ValueError, 'checksum'):
            cache.score('abcde')
        cache.close()

    def test_invalid_inputs_do_not_reach_scorer(self):
        cache, scorer = self.open()
        with cache:
            for raw in ('', 'ABC', 'a b', 'abcdefghi', 7):
                with self.subTest(raw=raw), self.assertRaises(ValueError):
                    cache.score(raw)
            with self.assertRaises(ValueError):
                cache.score('abc', 'ideal_normalization')
            self.assertEqual(scorer.calls, [])

    def test_small_disk_cap_recovers_sqlite_full(self):
        cache, scorer = self.open(max_cache_bytes=64 * 1024, max_entries=100000, commit_every=17)
        with cache:
            first = cache.score('a000000a')
            for i in range(1200):
                cache.score(f'b{i:06d}a')
            again = cache.score('a000000a')
            cache.commit()
            self.assertEqual(again['prompt_ids'], first['prompt_ids'])
            self.assertLessEqual(cache.stats()['main_file_bytes'], 64 * 1024)
            self.assertGreater(cache.stats()['full_recoveries'], 0)
            self.assertGreater(cache.stats()['evicted_rows'], 0)
            self.assertEqual(cache.db.execute('PRAGMA quick_check').fetchone()[0], 'ok')

    def test_actual_native_scorer_retains_no_internal_query_archive(self):
        index = self.folder / 'index'; index.mkdir()
        targets = {'abcde': [0, 992], 'abcdef': [10], 'glas': [5], 'jame': [7]}
        with (index / 'targets.bin').open('wb') as t, (index / 'memberships.bin').open('wb') as m:
            t.write(b'KRDCI001' + struct.pack('<I', len(targets)))
            m.write(b'KRDCP001' + struct.pack('<II', len(targets), 993))
            for core, qids in sorted(targets.items()):
                text = core.encode()
                t.write(struct.pack('<H', len(text)) + text)
                m.write(struct.pack('<H', len(qids)) + struct.pack('<' + str(len(qids)) + 'H', *qids))
        save(index / 'questions.json', [{'qid': i} for i in range(993)])
        files = {name: {'bytes': (index / name).stat().st_size, 'sha256': sha(index / name)}
                 for name in ('targets.bin', 'memberships.bin', 'questions.json')}
        identity = {'source_sha256': hashlib.sha256(b'tiny native cache fixture').hexdigest(),
                    'model_version': MODEL_VERSION, 'rules': RULES, 'files': files}
        save(index / 'metadata.json', {**identity, 'status': 'complete', 'target_count': len(targets),
            'prompt_count': 993, 'index_identity': hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()})
        with AnchorScoreCache(index=index, cache_path=self.folder / 'native.sqlite') as cache:
            expectations = [('abcde', [0, 10, 992]), ('abcdes', [0, 10, 992]), ('abcd', []),
                            ('abcds', [0, 992]), ('james', [7]), ('glass', [5]), ('abceds', [0, 992])]
            results = cache.score_many([raw for raw, _ in expectations])
            self.assertEqual([r['prompt_ids'] for r in results], [expected for _, expected in expectations])
            self.assertEqual(cache.stats()['fresh_scores'], 6)
            self.assertTrue(results[1]['cache_hit'])
            self.assertEqual(cache.scorer.engine.db.execute('SELECT count(*) FROM queries').fetchone()[0], 0)


if __name__ == '__main__':
    unittest.main()
