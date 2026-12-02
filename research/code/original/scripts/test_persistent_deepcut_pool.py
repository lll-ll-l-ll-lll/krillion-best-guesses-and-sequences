"""Tiny real-native checks for ordering, reuse, identity and failed-call cleanup."""
import hashlib
import json
import multiprocessing as mp
from pathlib import Path
import struct
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock

import persistent_deepcut_pool as pool_module
from persistent_deepcut_pool import PersistentDeepcutPool
from anchor_score_cache import DirectScorer
from global_deepcut_cache import MODEL_VERSION, NATIVE, RULES, save, sha


def tiny_index(folder):
    index = Path(folder) / 'index'
    index.mkdir()
    targets = {'abcde': [0, 6], 'abcdef': [1], 'glas': [2], 'jame': [3],
               'aaaaaabc': [4], 'éclair': [5]}
    with (index / 'targets.bin').open('wb') as t, (index / 'memberships.bin').open('wb') as m:
        t.write(b'KRDCI001' + struct.pack('<I', len(targets)))
        m.write(b'KRDCP001' + struct.pack('<II', len(targets), 7))
        for core, qids in sorted(targets.items()):
            text = core.encode()
            t.write(struct.pack('<H', len(text)) + text)
            m.write(struct.pack('<H', len(qids)) + struct.pack('<' + str(len(qids)) + 'H', *qids))
    save(index / 'questions.json', [{'qid': i} for i in range(7)])
    files = {name: {'bytes': (index / name).stat().st_size, 'sha256': sha(index / name)}
             for name in ('targets.bin', 'memberships.bin', 'questions.json')}
    identity = {'source_sha256': hashlib.sha256(b'persistent scorer tiny fixture').hexdigest(),
                'model_version': MODEL_VERSION, 'rules': RULES, 'files': files}
    save(index / 'metadata.json', {**identity, 'status': 'complete', 'target_count': len(targets),
        'prompt_count': 7, 'index_identity': hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()})
    return index


def hanging_score_worker(worker_id, connection, index, native, response_timeout, startup_timeout):
    """Actual native startup and ownership; simulate a Python worker stuck after task receipt."""
    original = DirectScorer.score
    def stuck(self, raw):
        time.sleep(30)
        return original(self, raw)
    DirectScorer.score = stuck
    pool_module._worker_main(worker_id, connection, index, native, response_timeout, startup_timeout)


def wrong_identity_worker(worker_id, connection, index, native, response_timeout, startup_timeout):
    """Actual native process with an altered metadata claim, never a false startup success."""
    original = DirectScorer.__init__
    def wrong(self, *args, **kwargs):
        original(self, *args, **kwargs)
        self.identity['source_sha256'] = '0' * 64
    DirectScorer.__init__ = wrong
    pool_module._worker_main(worker_id, connection, index, native, response_timeout, startup_timeout)


def unreported_native_worker(worker_id, connection, index, native, response_timeout, startup_timeout):
    """Die/stall in the gap before announcing the native child; job ownership still applies."""
    if connection.recv() != {'command': 'bootstrap'}:
        raise RuntimeError('missing bootstrap')
    process = subprocess.Popen([native, '--targets', str(Path(index) / 'targets.bin')],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    (Path(index) / 'unreported-native.pid').write_text(str(process.pid), encoding='ascii')
    time.sleep(30)


class PersistentPoolTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='deepcut-persistent-test-')
        self.index = tiny_index(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def pool(self, workers=1, **kwargs):
        return PersistentDeepcutPool(workers=workers, index=self.index, native=NATIVE, **kwargs)

    def assert_clean(self, pool):
        stats = pool.stats()
        self.assertTrue(stats['closed'])
        for record in stats['worker_stats']:
            self.assertTrue(record['cleanup']['python_exited'])
            self.assertTrue(record['cleanup']['native_exited'])
        self.assertTrue(all(not slot['process'].is_alive() for slot in pool._slots))

    def test_real_native_one_vs_three_order_duplicates_and_reuse(self):
        raws = ['abcde', 'abcdes', 'abcd', 'abcds', 'james', 'glass', 'abceds',
                'aaaaacas', 'éclairs', 'abcde', 'glasses', 'zzzzzzzz'] * 3
        direct = DirectScorer(self.index, NATIVE, 10)
        try:
            expected = [direct.score(raw) for raw in raws]
        finally:
            direct.close()
        self.assertEqual(expected[0]['prompt_ids'], [0, 1, 6])
        self.assertEqual(expected[2]['prompt_ids'], [])
        self.assertEqual(expected[7]['prompt_ids'], [4])  # unrestricted Damerau 2, OSA 3
        for workers in (1, 3):
            with self.subTest(workers=workers):
                pool = self.pool(workers, task_size=2)
                with pool:
                    first_pids = (pool.stats()['python_pids'], pool.stats()['native_pids'])
                    first = pool.score_many(raws[:18])
                    mid = pool.stats()
                    second = pool.score_many(raws[18:])
                    final = pool.stats()
                    self.assertEqual(first_pids, (final['python_pids'], final['native_pids']))
                    self.assertEqual(final['successful_call_count'], 2)
                    self.assertEqual(final['returned_query_count'], len(raws))
                    self.assertEqual(final['query_count'], len(raws))
                    self.assertEqual(final['task_count'], 18)
                    self.assertTrue(all(w['query_count'] > 0 for w in mid['worker_stats']))
                    for actual, want in zip(first + second, expected):
                        for field in ('raw', 'core', 'budget', 'prompt_ids', 'coverage_count',
                                      'matched_target_count', 'typed_length', 'profile'):
                            self.assertEqual(actual[field], want[field], field)
                        worker = final['worker_stats'][actual['worker_id']]
                        self.assertEqual(actual['python_pid'], worker['python_pid'])
                        self.assertEqual(actual['native_pid'], worker['native_pid'])
                self.assert_clean(pool)
                self.assertFalse(pool.stats()['broken'])

    def test_dead_worker_discards_call_and_cleans_other_native_children(self):
        pool = self.pool(3, task_size=1)
        pool.score_many(['abcde', 'james', 'glass'])
        successful_before = pool.stats()['returned_query_count']
        pool._slots[0]['process'].terminate()
        pool._slots[0]['process'].join(timeout=3)
        with self.assertRaises((RuntimeError, BrokenPipeError, OSError)):
            pool.score_many(['james'] * 30)
        self.assert_clean(pool)
        stats = pool.stats()
        self.assertTrue(stats['broken'])
        self.assertEqual(stats['failed_call_count'], 1)
        self.assertEqual(stats['returned_query_count'], successful_before)
        self.assertEqual(stats['last_call']['returned_query_count'], 0)
        with self.assertRaises(RuntimeError):
            pool.score_many(['james'])

    def test_inactivity_timeout_discards_call_and_kills_real_native_child(self):
        with mock.patch.object(pool_module, '_worker_main', hanging_score_worker):
            pool = self.pool(response_timeout_seconds=1)
        started = time.perf_counter()
        with self.assertRaisesRegex(TimeoutError, 'inactivity'):
            pool.score_many(['james'])
        self.assertLess(time.perf_counter() - started, 15)
        self.assert_clean(pool)
        self.assertEqual(pool.stats()['returned_query_count'], 0)
        self.assertEqual(pool.stats()['last_call']['status'], 'failed')

    def test_identity_mismatch_rejects_startup_and_cleans_workers(self):
        before = set(p.pid for p in mp.active_children())
        with mock.patch.object(pool_module, '_worker_main', wrong_identity_worker):
            with self.assertRaisesRegex(RuntimeError, 'identity mismatch'):
                self.pool(2)
        self.assertEqual(set(p.pid for p in mp.active_children()), before)

    def test_startup_timeout_kills_even_unreported_native_child(self):
        retained = []
        pid_file = self.index / 'unreported-native.pid'
        def observe():
            deadline = time.perf_counter() + 5
            while time.perf_counter() < deadline:
                try:
                    pid = int(pid_file.read_text(encoding='ascii'))
                    retained.append(pool_module._native_handle(pid))
                    return
                except (FileNotFoundError, ValueError):
                    time.sleep(.01)
        observer = threading.Thread(target=observe)
        observer.start()
        try:
            with mock.patch.object(pool_module, '_worker_main', unreported_native_worker):
                with self.assertRaisesRegex(TimeoutError, 'startup deadline'):
                    self.pool(startup_timeout_seconds=1)
            observer.join(timeout=6)
            self.assertEqual(len(retained), 1)
            self.assertEqual(pool_module._kernel().WaitForSingleObject(retained[0], 1000), 0)
        finally:
            observer.join(timeout=6)
            for handle in retained:
                pool_module._kernel().CloseHandle(handle)

    def test_memory_guard_and_invalid_inputs_do_not_dispatch(self):
        with mock.patch.object(pool_module, 'available_ram', return_value=1):
            with self.assertRaisesRegex(MemoryError, 'No workers were started'):
                self.pool(7)
        with self.pool() as pool:
            for values in (['james', 'ABC'], [''], ['abcdefghi'], [8]):
                with self.assertRaises(ValueError):
                    pool.score_many(values)
            self.assertEqual(pool.score_many([]), [])
            self.assertEqual(pool.stats()['query_count'], 0)
            self.assertEqual(pool.stats()['score_call_count'], 0)
            self.assertEqual(pool.score_many(['james'])[0]['prompt_ids'], [3])
        self.assert_clean(pool)

    def test_context_exception_cleanup_and_idempotent_close(self):
        pool = self.pool(2)
        with self.assertRaisesRegex(ValueError, 'controller failure'):
            with pool:
                pool.score_many(['james', 'glass'])
                raise ValueError('controller failure')
        self.assert_clean(pool)
        pool.close()
        self.assert_clean(pool)


if __name__ == '__main__':
    unittest.main(verbosity=2)
