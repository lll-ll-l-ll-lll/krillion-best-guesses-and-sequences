"""Persistent, bounded Windows process pool for the immutable Deep-cut scorer.

One Python and one Rust process per worker; no on-disk cache writes. A call
returns all ordered results or raises and closes the pool. Completed work from
a failed call is deliberately not exposed. The controller owns deduplication,
durable score writes and checkpoints. Call from a guarded __main__ on Windows.
"""
from __future__ import annotations

import copy
import ctypes
from ctypes import wintypes
import math
import multiprocessing as mp
from multiprocessing.connection import wait
import os
from pathlib import Path
import time
import traceback

from anchor_score_cache import DirectScorer
import global_deepcut_cache as cache_module
from global_deepcut_cache import MODEL_VERSION, NATIVE, OUTPUT, RULES, read, sha, validate_guess


POOL_VERSION = 'persistent-deepcut-pool-v1'


def _require(condition, message):
    if not condition:
        raise RuntimeError(message)


class _MemoryStatus(ctypes.Structure):
    _fields_ = [('length', wintypes.DWORD), ('load', wintypes.DWORD)] + [
        (name, ctypes.c_ulonglong) for name in ('total_phys', 'avail_phys', 'total_page',
        'avail_page', 'total_virtual', 'avail_virtual', 'avail_extended')]


def available_ram():
    value = _MemoryStatus()
    value.length = ctypes.sizeof(value)
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(value)):
        raise ctypes.WinError()
    return value.avail_phys


class _BasicLimits(ctypes.Structure):
    _fields_ = [('process_time', ctypes.c_longlong), ('job_time', ctypes.c_longlong),
                ('flags', wintypes.DWORD), ('min_working_set', ctypes.c_size_t),
                ('max_working_set', ctypes.c_size_t), ('active_process_limit', wintypes.DWORD),
                ('affinity', ctypes.c_size_t), ('priority', wintypes.DWORD),
                ('scheduling', wintypes.DWORD)]


class _IoCounters(ctypes.Structure):
    _fields_ = [(name, ctypes.c_ulonglong) for name in
                ('read_ops', 'write_ops', 'other_ops', 'read_bytes', 'write_bytes', 'other_bytes')]


class _ExtendedLimits(ctypes.Structure):
    _fields_ = [('basic', _BasicLimits), ('io', _IoCounters),
                ('process_memory', ctypes.c_size_t), ('job_memory', ctypes.c_size_t),
                ('peak_process_memory', ctypes.c_size_t), ('peak_job_memory', ctypes.c_size_t)]


def _kernel():
    k = ctypes.WinDLL('kernel32', use_last_error=True)
    signatures = {
        'OpenProcess': ([wintypes.DWORD, wintypes.BOOL, wintypes.DWORD], wintypes.HANDLE),
        'CloseHandle': ([wintypes.HANDLE], wintypes.BOOL),
        'CreateJobObjectW': ([ctypes.c_void_p, wintypes.LPCWSTR], wintypes.HANDLE),
        'SetInformationJobObject': ([wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD], wintypes.BOOL),
        'AssignProcessToJobObject': ([wintypes.HANDLE, wintypes.HANDLE], wintypes.BOOL),
        'TerminateJobObject': ([wintypes.HANDLE, wintypes.UINT], wintypes.BOOL),
        'TerminateProcess': ([wintypes.HANDLE, wintypes.UINT], wintypes.BOOL),
        'WaitForSingleObject': ([wintypes.HANDLE, wintypes.DWORD], wintypes.DWORD),
        'GetProcessTimes': ([wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4, wintypes.BOOL),
    }
    for name, (args, result) in signatures.items():
        getattr(k, name).argtypes, getattr(k, name).restype = args, result
    return k


def _owned_job(python_pid):
    """Attach before bootstrap; inherited membership covers even unreported Rust children."""
    k = _kernel()
    job = k.CreateJobObjectW(None, None)
    if not job:
        raise ctypes.WinError(ctypes.get_last_error())
    process = None
    try:
        limits = _ExtendedLimits()
        limits.basic.flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not k.SetInformationJobObject(job, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
            raise ctypes.WinError(ctypes.get_last_error())
        process = k.OpenProcess(0x0101, False, python_pid)  # SET_QUOTA | TERMINATE
        if not process or not k.AssignProcessToJobObject(job, process):
            raise ctypes.WinError(ctypes.get_last_error())
        return job
    except BaseException:
        k.CloseHandle(job)
        raise
    finally:
        if process:
            k.CloseHandle(process)


def _native_handle(pid):
    handle = _kernel().OpenProcess(0x101001, False, pid)  # SYNCHRONIZE | QUERY_LIMITED | TERMINATE
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    return handle


def _cpu_seconds(handle):
    values = [wintypes.FILETIME() for _ in range(4)]
    if not _kernel().GetProcessTimes(handle, *(ctypes.byref(v) for v in values)):
        raise ctypes.WinError(ctypes.get_last_error())
    return sum((v.dwHighDateTime << 32) + v.dwLowDateTime for v in values[2:]) / 10_000_000


def _worker_main(worker_id, connection, index, native, response_timeout, startup_timeout):
    scorer = None
    native_process = None
    original_popen = cache_module.subprocess.Popen
    common = {'worker_id': worker_id, 'python_pid': os.getpid()}

    def send(event, **fields):
        connection.send({'event': event, **common, **fields})

    def owned_popen(*args, **kwargs):
        nonlocal native_process
        native_process = original_popen(*args, **kwargs)
        send('native_started', native_pid=native_process.pid)
        if not connection.poll(startup_timeout):
            raise TimeoutError('Parent did not acknowledge native process ownership')
        _require(connection.recv() == {'command': 'native_owned'}, 'Invalid native ownership acknowledgment')
        return native_process

    try:
        # No native process is created before the parent installs its owned job.
        if not connection.poll(startup_timeout):
            raise TimeoutError('Parent did not bootstrap worker')
        _require(connection.recv() == {'command': 'bootstrap'}, 'Invalid worker bootstrap')
        started = time.perf_counter()
        scorer = DirectScorer(Path(index), Path(native), response_timeout)
        cache_module.subprocess.Popen = owned_popen
        try:
            scorer.engine.start()
        finally:
            cache_module.subprocess.Popen = original_popen
        common['native_pid'] = native_process.pid
        send('ready', identity=scorer.identity, native_ready=scorer.engine.ready,
             load_seconds=time.perf_counter() - started,
             native_startup_seconds=scorer.startup_seconds,
             private_metadata_only=True)
        while True:
            message = connection.recv()
            if message.get('command') == 'shutdown':
                break
            _require(message.get('command') == 'score', 'Unknown pool command')
            started = time.perf_counter()
            cpu_started = time.process_time()
            rows = []
            for ordinal, (input_index, raw) in enumerate(message['items'], 1):
                result = scorer.score(raw)
                rows.append({'input_index': input_index, 'result': {**result, **common}})
                send('progress', call_id=message['call_id'], task_id=message['task_id'],
                     completed=ordinal)
            # DirectScorer never inserts query rows into its private in-memory DB.
            _require(scorer.engine.db.execute('SELECT COUNT(*) FROM queries').fetchone()[0] == 0,
                     'Unexpected worker query archive')
            send('done', call_id=message['call_id'], task_id=message['task_id'], rows=rows,
                 wall_seconds=time.perf_counter() - started,
                 python_cpu_seconds=time.process_time() - cpu_started)
    except BaseException:
        try:
            send('error', traceback=traceback.format_exc())
        except (BrokenPipeError, EOFError, OSError):
            pass
    finally:
        cache_module.subprocess.Popen = original_popen
        try:
            if scorer is not None:
                scorer.close()
        finally:
            # start() may have failed before assigning its returned Popen object.
            if native_process is not None and native_process.poll() is None:
                native_process.kill()
                native_process.wait(timeout=10)
            connection.close()


class PersistentDeepcutPool:
    """Synchronous ordered calls; workers persist until close or any call failure.

    Public statistics count completed native queries (including discarded work
    if a call fails). ``returned_query_count`` counts only successful whole calls.
    Duplicate inputs are deliberately not memoized: the controller deduplicates.
    """

    def __init__(self, workers=7, index=OUTPUT / 'index', native=NATIVE,
                 response_timeout_seconds=60, task_size=32, startup_timeout_seconds=120):
        if os.name != 'nt':
            raise RuntimeError('This pool requires Windows owned-job cleanup')
        if type(workers) is not int or workers < 1:
            raise ValueError('workers must be a positive integer')
        if type(task_size) is not int or not 1 <= task_size <= 1024:
            raise ValueError('task_size must be an integer from 1 to 1024')
        for value in (response_timeout_seconds, startup_timeout_seconds):
            if not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
                raise ValueError('Timeouts must be positive finite numbers')
        self.workers, self.task_size = workers, task_size
        self.response_timeout_seconds = response_timeout_seconds
        self.startup_timeout_seconds = startup_timeout_seconds
        self.index, self.native = Path(index).resolve(), Path(native).resolve()
        self._slots = []
        self._closed = self._broken = self._active_call = False
        self._calls = self._successful_calls = self._failed_calls = self._returned_queries = 0
        self._scoring_seconds = self.startup_seconds = 0.0
        self._last_call = None
        self._created_at = time.perf_counter()
        self._available_ram = available_ram()
        self._required_ram = (1536 + 350 * workers) * 1024**2
        if self._available_ram < self._required_ram:
            raise MemoryError(f'{workers} workers require at least {self._required_ram:,} available bytes; '
                              f'only {self._available_ram:,} are available. No workers were started.')
        self.metadata = read(self.index / 'metadata.json')
        _require(self.metadata['status'] == 'complete' and self.metadata['rules'] == RULES
                 and self.metadata['model_version'] == MODEL_VERSION, 'Unsupported index identity')
        self.prompt_count = self.metadata['prompt_count']
        self.bindings = {'index_metadata': {'path': str(self.index / 'metadata.json'),
                                          'sha256': sha(self.index / 'metadata.json')},
                         'native': {'path': str(self.native), 'sha256': sha(self.native)},
                         'index_files': {}}
        for name, entry in self.metadata['files'].items():
            digest = sha(self.index / name)
            _require(digest == entry['sha256'], f'Index hash mismatch: {name}')
            self.bindings['index_files'][name] = {'path': str(self.index / name), 'sha256': digest}
        self.identity = {'source_sha256': self.metadata['source_sha256'],
                         'index_identity': self.metadata['index_identity'], 'model_version': MODEL_VERSION,
                         'rules': copy.deepcopy(RULES), 'engine_sha256': self.bindings['native']['sha256'],
                         'prompt_count': self.prompt_count, 'max_raw_length': 8}
        context = mp.get_context('spawn')
        try:
            for worker_id in range(workers):
                parent, child = context.Pipe(duplex=True)
                process = context.Process(target=_worker_main, name=f'deepcut-worker-{worker_id}',
                    args=(worker_id, child, str(self.index), str(self.native),
                          response_timeout_seconds, startup_timeout_seconds))
                slot = {'worker_id': worker_id, 'connection': parent, 'process': process,
                        'job': None, 'native_handle': None, 'busy': None,
                        'stats': {'worker_id': worker_id, 'python_pid': None, 'native_pid': None,
                                  'ready': None, 'query_count': 0, 'task_count': 0,
                                  'python_cpu_seconds': 0.0, 'task_wall_seconds': 0.0,
                                  'native_cpu_seconds': 0.0, 'native_startup_cpu_seconds': None,
                                  'native_scoring_cpu_seconds': 0.0, 'cleanup': None}}
                self._slots.append(slot)
                try:
                    process.start()
                finally:
                    child.close()
                slot['stats']['python_pid'] = process.pid
                slot['job'] = _owned_job(process.pid)
                parent.send({'command': 'bootstrap'})
            self._await_ready()
            self.startup_seconds = time.perf_counter() - self._created_at
        except BaseException:
            self._broken = True
            self.close()
            raise

    def _receive(self, timeout):
        handles = [slot['connection'] for slot in self._slots]
        handles += [slot['process'].sentinel for slot in self._slots]
        ready = wait(handles, timeout=max(0.0, timeout))
        for slot in self._slots:
            process = slot['process']
            if process.sentinel in ready or not process.is_alive():
                raise RuntimeError(f"Deep-cut worker {slot['worker_id']} exited unexpectedly ({process.exitcode})")
        for slot in self._slots:
            if slot['connection'] in ready:
                try:
                    message = slot['connection'].recv()
                except (EOFError, OSError) as error:
                    raise RuntimeError(f"Deep-cut worker {slot['worker_id']} closed its channel") from error
                _require(isinstance(message, dict), 'Invalid pool message')
                _require(message.get('worker_id') == slot['worker_id']
                         and message.get('python_pid') == slot['stats']['python_pid'],
                         'Worker identity changed')
                if message.get('event') == 'error':
                    raise RuntimeError(f"Deep-cut worker {slot['worker_id']} failed:\n{message.get('traceback')}")
                yield slot, message

    def _await_ready(self):
        deadline = self._created_at + self.startup_timeout_seconds
        while any(slot['stats']['ready'] is None for slot in self._slots):
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                raise TimeoutError('Persistent pool startup deadline exceeded')
            for slot, message in self._receive(min(0.25, remaining)):
                if message.get('event') == 'native_started':
                    _require(slot['native_handle'] is None and slot['stats']['ready'] is None,
                             'Duplicate native ownership message')
                    pid = message['native_pid']
                    _require(type(pid) is int and pid > 0, 'Invalid native PID')
                    slot['native_handle'] = _native_handle(pid)
                    slot['stats']['native_pid'] = pid
                    slot['connection'].send({'command': 'native_owned'})
                elif message.get('event') == 'ready':
                    _require(slot['native_handle'] is not None and slot['stats']['ready'] is None,
                             'Worker readiness arrived without native ownership')
                    _require(message['native_pid'] == slot['stats']['native_pid'], 'Native identity changed')
                    _require(message['identity'] == self.identity, 'Worker scorer identity mismatch')
                    _require(message['native_ready'].get('ready') is True
                             and message['native_ready']['target_count'] == self.metadata['target_count'],
                             'Worker native target count mismatch')
                    slot['stats']['ready'] = message
                    slot['stats']['native_startup_cpu_seconds'] = _cpu_seconds(slot['native_handle'])
                else:
                    raise RuntimeError('Unexpected worker startup event')

    def score_many(self, raws):
        if self._closed or self._broken:
            raise RuntimeError('Persistent pool is closed or failed; create a new pool')
        if self._active_call:
            raise RuntimeError('Concurrent score_many calls are not supported')
        raws = list(raws)
        expected = [validate_guess(raw, 'compact') for raw in raws]
        if not raws:
            return []
        self._active_call = True
        self._calls += 1
        call_id = self._calls
        started = time.perf_counter()
        before = {s['worker_id']: (s['stats']['query_count'], s['stats']['task_count']) for s in self._slots}
        results = [None] * len(raws)
        indexed_raws = list(enumerate(raws))
        tasks = [indexed_raws[i:i + self.task_size] for i in range(0, len(raws), self.task_size)]
        next_task = 0
        finished = 0
        status, error_text = 'failed', None

        def dispatch(slot):
            nonlocal next_task
            task_id = next_task
            items = tasks[task_id]
            slot['busy'] = {'task_id': task_id, 'items': items, 'completed': 0,
                            'last_activity': time.perf_counter()}
            slot['connection'].send({'command': 'score', 'call_id': call_id,
                                     'task_id': task_id, 'items': items})
            next_task += 1

        try:
            for slot in self._slots:
                if next_task < len(tasks):
                    dispatch(slot)
            while finished < len(tasks):
                for slot, message in self._receive(0.1):
                    busy = slot['busy']
                    _require(busy is not None and message.get('call_id') == call_id
                             and message.get('task_id') == busy['task_id'], 'Wrong task response')
                    _require(message.get('native_pid') == slot['stats']['native_pid'], 'Native PID changed')
                    busy['last_activity'] = time.perf_counter()
                    if message.get('event') == 'progress':
                        _require(message['completed'] == busy['completed'] + 1
                                 and message['completed'] <= len(busy['items']), 'Invalid query progress')
                        busy['completed'] += 1
                        slot['stats']['query_count'] += 1
                    elif message.get('event') == 'done':
                        _require(busy['completed'] == len(busy['items'])
                                 and len(message['rows']) == len(busy['items']), 'Incomplete task response')
                        for item, (input_index, raw) in zip(message['rows'], busy['items']):
                            result = item['result']
                            _require(item['input_index'] == input_index and results[input_index] is None,
                                     'Duplicate or reordered task result')
                            core, budget = expected[input_index]
                            _require(result.get('raw') == raw and result.get('core') == core
                                     and result.get('budget') == budget and result.get('profile') == 'compact'
                                     and result.get('typed_length') == len(raw), 'Scorer input/result mismatch')
                            ids = result['prompt_ids']
                            _require(isinstance(ids, list) and ids == sorted(set(ids))
                                     and all(type(q) is int and 0 <= q < self.prompt_count for q in ids)
                                     and result['coverage_count'] == len(ids), 'Invalid prompt mask response')
                            _require(all(result[key] == slot['stats'][key]
                                         for key in ('worker_id', 'python_pid', 'native_pid')), 'Result worker mismatch')
                            results[input_index] = result
                        slot['stats']['task_count'] += 1
                        slot['stats']['python_cpu_seconds'] += message['python_cpu_seconds']
                        slot['stats']['task_wall_seconds'] += message['wall_seconds']
                        slot['busy'] = None
                        finished += 1
                        if next_task < len(tasks):
                            dispatch(slot)
                    else:
                        raise RuntimeError('Unexpected scoring event')
                now = time.perf_counter()
                for slot in self._slots:
                    if slot['busy'] and now - slot['busy']['last_activity'] > self.response_timeout_seconds + 5:
                        raise TimeoutError(f"Worker {slot['worker_id']} exceeded query inactivity deadline")
            _require(all(result is not None for result in results), 'Missing ordered score results')
            _require(all(slot['process'].is_alive() for slot in self._slots), 'Worker exited before call completed')
            status = 'complete'
            self._successful_calls += 1
            self._returned_queries += len(results)
            return results
        except BaseException as error:
            error_text = f'{type(error).__name__}: {error}'
            self._failed_calls += 1
            self._broken = True
            self.close()
            raise
        finally:
            elapsed = time.perf_counter() - started
            self._scoring_seconds += elapsed
            self._last_call = {'call_id': call_id, 'status': status, 'input_count': len(raws),
                               'returned_query_count': len(raws) if status == 'complete' else 0,
                               'task_count': len(tasks), 'completed_task_count': finished,
                               'elapsed_seconds': elapsed, 'error': error_text,
                               'workers': [{'worker_id': s['worker_id'],
                                   'query_count': s['stats']['query_count'] - before[s['worker_id']][0],
                                   'task_count': s['stats']['task_count'] - before[s['worker_id']][1]}
                                   for s in self._slots]}
            self._active_call = False

    def stats(self):
        for slot in self._slots:
            if slot['native_handle']:
                slot['stats']['native_cpu_seconds'] = _cpu_seconds(slot['native_handle'])
                baseline = slot['stats'].get('native_startup_cpu_seconds')
                slot['stats']['native_scoring_cpu_seconds'] = (max(0.0,
                    slot['stats']['native_cpu_seconds'] - baseline) if baseline is not None else 0.0)
        return copy.deepcopy({'pool_version': POOL_VERSION, 'workers': self.workers,
            'task_size': self.task_size, 'worker_ids': list(range(self.workers)),
            'python_pids': [s['stats']['python_pid'] for s in self._slots],
            'native_pids': [s['stats']['native_pid'] for s in self._slots],
            'startup_seconds': self.startup_seconds, 'scoring_seconds': self._scoring_seconds,
            'lifetime_seconds': time.perf_counter() - self._created_at,
            'score_call_count': self._calls, 'successful_call_count': self._successful_calls,
            'failed_call_count': self._failed_calls, 'returned_query_count': self._returned_queries,
            'query_count': sum(s['stats']['query_count'] for s in self._slots),
            'task_count': sum(s['stats']['task_count'] for s in self._slots),
            'available_ram_bytes_before': self._available_ram,
            'required_available_ram_bytes': self._required_ram,
            'closed': self._closed, 'broken': self._broken, 'identity': self.identity,
            'bindings': self.bindings, 'worker_stats': [s['stats'] for s in self._slots],
            'last_call': self._last_call, 'cleanup_policy': 'owned Windows job per worker; retained native handles',
            'cpu_semantics': 'native_cpu_seconds includes startup; native_scoring_cpu_seconds subtracts readiness baseline; python_cpu_seconds covers completed tasks only',
            'query_count_semantics': 'completed native queries, including discarded failed-call work; no memoization'})

    def close(self):
        if self._closed:
            return
        self._closed = True
        k = _kernel()
        force = self._broken or self._active_call
        if not force:
            for slot in self._slots:
                try:
                    if slot['process'].pid is not None:
                        slot['connection'].send({'command': 'shutdown'})
                except (BrokenPipeError, EOFError, OSError):
                    pass
            deadline = time.perf_counter() + 5
            for slot in self._slots:
                if slot['process'].pid is not None:
                    slot['process'].join(timeout=max(0.0, deadline - time.perf_counter()))
        # Retained job handles identify precisely our process trees, never recycled PIDs.
        for slot in self._slots:
            process = slot['process']
            alive = process.pid is not None and process.is_alive()
            forced = force or alive
            if forced and slot['job']:
                k.TerminateJobObject(slot['job'], 1)
            if slot['job']:
                k.CloseHandle(slot['job'])
                slot['job'] = None
            if process.pid is not None:
                process.join(timeout=3)
                if process.is_alive():
                    process.terminate()
                    process.join(timeout=3)
            native_exited = None
            if slot['native_handle']:
                if k.WaitForSingleObject(slot['native_handle'], 3000) != 0:
                    k.TerminateProcess(slot['native_handle'], 1)
                    k.WaitForSingleObject(slot['native_handle'], 3000)
                native_exited = k.WaitForSingleObject(slot['native_handle'], 0) == 0
                slot['stats']['native_cpu_seconds'] = _cpu_seconds(slot['native_handle'])
                baseline = slot['stats'].get('native_startup_cpu_seconds')
                slot['stats']['native_scoring_cpu_seconds'] = (max(0.0,
                    slot['stats']['native_cpu_seconds'] - baseline) if baseline is not None else 0.0)
                k.CloseHandle(slot['native_handle'])
                slot['native_handle'] = None
            slot['stats']['cleanup'] = {'forced': forced, 'python_exited': not process.is_alive(),
                                        'python_exitcode': process.exitcode, 'native_exited': native_exited}
            slot['connection'].close()

    def __enter__(self):
        return self

    def __exit__(self, kind, value, tb):
        if kind is not None:
            self._broken = True
        self.close()

