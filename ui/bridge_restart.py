"""Fixed-purpose bridge restart. Import is inert; tests inject all process seams.

HTTP supplies no command, PID, path, force flag, or runtime root. Production roots
come only from this installed file. The UI stays unprivileged; an explicit runas
helper performs the narrowly scoped operation after ordinary Windows approval.
"""
from __future__ import annotations

import datetime
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import time

PROJECT_ROOT = Path(__file__).absolute().parents[1]
INTERPRETER = Path(sys.executable).resolve()
# Windows venv python.exe is a redirector, not the executing process image.
RUNTIME_INTERPRETER = Path(getattr(sys, '_base_executable', sys.executable)
    if sys.platform == 'win32' else sys.executable).resolve()


def strict_json(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('Duplicate JSON key')
            result[key] = value
        return result
    def invalid(value):
        raise ValueError('Nonfinite JSON number')
    return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)


def normalized(value):
    return os.path.normcase(str(Path(value).absolute())).replace('\\', '/').casefold()


class BridgeRestarter:
    """Run only in the approved helper; explicit dependency injection is test-only."""
    def __init__(self, *, project_root=PROJECT_ROOT, interpreter=INTERPRETER,
                 runtime_interpreter=None, processes=None, launch=None, wall_clock=time.time,
                 monotonic=time.monotonic, pause=time.sleep, timeout=20):
        self.project = Path(project_root).absolute()
        self.root = self.project / 'live'
        self.script = self.project / 'live_bridge.py'
        self.interpreter = Path(interpreter).absolute()
        self.runtime_interpreter = Path(runtime_interpreter if runtime_interpreter is not None else (
            RUNTIME_INTERPRETER if normalized(self.interpreter) == normalized(INTERPRETER)
            else self.interpreter)).absolute()
        self.processes = processes or self._processes
        self.launch = launch or self._launch
        self.wall_clock, self.monotonic, self.pause = wall_clock, monotonic, pause
        self.timeout = timeout

    def _launch(self, command, **options):
        import psutil
        child = subprocess.Popen(command, **options)
        return psutil.Process(child.pid)

    @staticmethod
    def _processes():
        import psutil
        return list(psutil.process_iter())

    def safe(self, path):
        path = Path(path).absolute()
        if not path.is_relative_to(self.project):
            raise ValueError('Restart path is outside the fixed project')
        for part in (path, *path.parents):
            if part.is_symlink() or part.is_junction():
                raise ValueError('Restart refuses links or junctions')
        return path

    def read(self, path):
        path = self.safe(path)
        with path.open('rb') as stream:
            raw = stream.read(262145)
        if len(raw) > 262144:
            raise ValueError('Restart status exceeds its size bound')
        value = strict_json(raw.decode('utf-8-sig'))
        if not isinstance(value, dict):
            raise ValueError('Restart status must be an object')
        return value

    def fresh(self, value):
        stamp = datetime.datetime.fromisoformat(value['updated_utc'].replace('Z', '+00:00')).timestamp()
        if not 0 <= self.wall_clock() - stamp <= 3:
            raise ValueError('Bridge/capture heartbeat is stale or future-dated')
        return stamp

    def capture(self):
        pointer = self.read(self.root / 'current.json')
        session = pointer.get('session_id')
        if not isinstance(session, str) or re.fullmatch(r'[A-Za-z0-9_-]{1,100}', session) is None:
            raise ValueError('Invalid current capture session')
        folder = self.root / 'sessions' / session
        for key, expected in (('capture_dir', folder), ('status_path', folder / 'status.json'), ('payload_path', folder / 'payloads.jsonl')):
            self.safe(expected)
            if normalized(pointer.get(key, '')) != normalized(expected):
                raise ValueError('Current capture paths do not match the fixed session')
        capture = self.read(folder / 'status.json')
        self.fresh(capture)
        if (capture.get('session_id') != session or capture.get('state') != 'capturing'
                or any(type(capture.get(key)) is not int or capture[key] <= 0 for key in ('pid', 'capture_pid'))
                or type(capture.get('process_create_time')) not in (int, float)
                or not math.isfinite(capture['process_create_time']) or capture['process_create_time'] <= 0):
            raise ValueError('Current capture identity is invalid')
        return capture

    def _same_command(self, command, candidate):
        return len(command) == len(candidate) and all(
            normalized(left) == normalized(right) if index == 0 or right in (str(self.script), str(self.root))
            else left == right for index, (left, right) in enumerate(zip(command, candidate)))

    def _process_identity(self, process, executable):
        command = process.cmdline()
        allowed = ([str(self.interpreter), str(self.script)],
                   [str(self.interpreter), str(self.script), '--live-root', str(self.root)],
                   [str(self.interpreter), '-u', str(self.script)],
                   [str(self.interpreter), '-E', '-s', str(self.script), '--live-root', str(self.root)])
        if (not process.is_running() or normalized(process.exe()) != normalized(executable)
                or not any(self._same_command(command, candidate) for candidate in allowed)):
            raise ValueError('Broker interpreter/command identity is not canonical')
        created = process.create_time()
        if type(process.pid) is not int or process.pid <= 0 or type(created) not in (int, float) or not math.isfinite(created) or created <= 0:
            raise ValueError('Broker PID/create-time identity is invalid')
        return process.pid, created

    def identity(self, process):
        """Broker status belongs to the runtime PID, never a venv redirector."""
        return self._process_identity(process, self.runtime_interpreter)

    def _canonical_process(self, process):
        """Resolve only a verified redirector's exact direct runtime child."""
        import psutil
        if normalized(process.exe()) == normalized(self.runtime_interpreter):
            self.identity(process)
            return process
        launcher_identity = self._process_identity(process, self.interpreter)
        command = process.cmdline()
        found = []
        try:
            for child in process.children(recursive=False):
                child_command = child.cmdline()
                if not any(normalized(arg) == normalized(self.script) for arg in child_command):
                    continue
                _, created = self.identity(child)
                if (child.ppid() != process.pid or created < launcher_identity[1]
                        or not self._same_command(child_command, command)):
                    raise ValueError('Broker runtime does not match its exact launcher identity')
                found.append(child)
            if self._process_identity(process, self.interpreter) != launcher_identity:
                raise ValueError('Broker launcher identity changed during runtime verification')
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess) as exc:
            raise ValueError('Broker launcher runtime could not be inspected; no restart performed') from exc
        if len(found) > 1:
            raise ValueError('Multiple canonical runtime children exist; no restart performed')
        return found[0] if found else None

    def candidates(self):
        import psutil
        found = {}
        try:
            published_pid = self.read(self.root / 'bridge-status.json').get('broker_pid')
        except FileNotFoundError:
            published_pid = None
        for process in self.processes():
            related = False
            try:
                if not process.is_running():
                    continue
                command = process.cmdline()
                related = any(normalized(arg) == normalized(self.script) for arg in command)
                if related:
                    actual = self._canonical_process(process)
                    if actual is None:
                        raise ValueError('Canonical launcher has no verified runtime child; no restart performed')
                    found[self.identity(actual)] = actual
                elif process.pid == published_pid:
                    raise ValueError('Published broker PID does not identify the canonical bridge; no restart performed')
            except (psutil.NoSuchProcess, psutil.ZombieProcess):
                if related:
                    raise ValueError('Canonical broker identity could not be inspected; no restart performed')
                continue
            except psutil.AccessDenied:
                if process.pid == published_pid:
                    raise ValueError('Published broker identity could not be inspected; no restart performed')
                if related:
                    raise ValueError('Canonical broker identity could not be inspected; no restart performed')
                continue  # Protected unrelated processes are never targeted.
        if len(found) > 1:
            raise ValueError('Multiple canonical brokers exist; no restart performed')
        return list(found.values())

    def verified_status(self, process, capture):
        pid, created = self.identity(process)
        status = self.read(self.root / 'bridge-status.json')
        stamp = self.fresh(status)
        if (status.get('broker_pid') != pid or type(status.get('broker_pid')) is not int or stamp < created
                or any(type(status.get(key)) is not type(capture[key]) or status[key] != capture[key]
                       for key in ('session_id', 'pid', 'capture_pid', 'process_create_time'))):
            raise ValueError('Bridge status does not match exact broker/capture identity')
        return status

    def stop(self, process, capture):
        import psutil
        import uuid
        status = self.verified_status(process, capture)
        if type(status.get('held_count')) is not int or status['held_count'] < 0 or not isinstance(status.get('pending'), list):
            raise ValueError('Invalid manual hold inventory; restart refused')
        if status['held_count'] or status['pending']:
            raise ValueError('Resolve the current manual hold before restarting the bridge; nothing was released')
        if status.get('mode') == 'armed' and status.get('autoedit_rule') is None:
            raise ValueError('Disarm manual holding before restart to prevent a new manual hold')
        if status.get('mode') not in ('observing', 'armed') or status.get('ready') is not True:
            raise ValueError('Existing broker is not accepting receipt-backed graceful stop; no forced detach is allowed')
        identity = self.identity(process)
        events = self.safe(self.root / 'bridge-events.jsonl')
        initial = events.stat()
        request = dict(id=uuid.uuid4().hex, session_id=capture['session_id'], op='stop')
        requested_at = self.wall_clock()
        requests = self.safe(self.root / 'bridge-requests.jsonl')
        # Exactly one append; no force flag, retransmit, packet release or replay.
        with requests.open('ab', buffering=0) as stream:
            stream.write((json.dumps(request, separators=(',', ':')) + '\n').encode('utf-8'))
            os.fsync(stream.fileno())
        deadline = self.monotonic() + self.timeout
        receipt = None
        while self.monotonic() < deadline:
            st = events.stat()
            if (st.st_dev, st.st_ino) != (initial.st_dev, initial.st_ino) or st.st_size < initial.st_size:
                raise ValueError('Stop event stream was replaced or truncated; no replacement launched')
            with events.open('rb') as stream:
                stream.seek(initial.st_size)
                tail = stream.read(1048577)
            if len(tail) > 1048576:
                raise ValueError('Stop receipt tail exceeded its bound; no replacement launched')
            for line in tail.split(b'\n')[:-1]:
                try:
                    event = strict_json(line.decode('utf-8'))
                    if (isinstance(event, dict) and event.get('type') == 'request-result'
                            and event.get('id') == request['id'] and event.get('op') == 'stop'
                            and event.get('session_id') == capture['session_id']):
                        stamp = datetime.datetime.fromisoformat(event['time_utc'].replace('Z', '+00:00')).timestamp()
                        if requested_at <= stamp <= self.wall_clock():
                            if event.get('ok') is not True:
                                raise RuntimeError('Graceful stop refused: ' + str(event.get('error', 'unknown reason')))
                            receipt = event
                except (ValueError, KeyError, TypeError, UnicodeError):
                    continue
            try:
                exited = not process.is_running()
                if not exited and self.identity(process) != identity:
                    raise ValueError('Old broker identity changed before exit; no replacement launched')
            except (psutil.NoSuchProcess, psutil.ZombieProcess):
                exited = True
            if receipt is not None and exited:
                return None
            self.pause(.1)
        return dict(state='pending', ready=False, stopRequestId=request['id'],
            reason='Graceful stop receipt and old broker exit are not both confirmed; no launch or retry performed')

    def restart(self):
        self.safe(self.script)
        self.safe(self.root)
        if not self.script.is_file() or not self.interpreter.is_file():
            raise ValueError('Canonical bridge/interpreter is unavailable')
        if self.safe(self.root / 'bridge-stop.flag').exists():
            raise ValueError('Existing bridge stop flag must be resolved explicitly; restart will not erase or bypass it')
        old = self.candidates()
        try:
            capture = self.capture()
        except (OSError, ValueError, KeyError, TypeError):
            if old:
                raise
            capture = None  # A new canonical broker may wait for gameplay.
        if old:
            result = self.stop(old[0], capture)
            if result is not None:
                return result
            if self.candidates():
                raise ValueError('A broker appeared after stop; no replacement launched')
            current = self.capture()
            if any(current[key] != capture[key] for key in ('session_id', 'pid', 'capture_pid', 'process_create_time')):
                raise ValueError('Capture identity changed after stop; no replacement launched')
        started = self.wall_clock()
        launched = self.launch([str(self.interpreter), '-E', '-s', str(self.script), '--live-root', str(self.root)],
            cwd=str(self.project), shell=False, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        launch_executable = (self.runtime_interpreter
            if normalized(launched.exe()) == normalized(self.runtime_interpreter) else self.interpreter)
        launch_identity = self._process_identity(launched, launch_executable)
        process = None
        identity = {}
        deadline = self.monotonic() + self.timeout
        while self.monotonic() < deadline:
            if process is None:
                if not launched.is_running():
                    return dict(state='failed', ready=False, error='Replacement launcher exited before runtime verification')
                if self._process_identity(launched, launch_executable) != launch_identity:
                    raise ValueError('Replacement launcher identity changed before runtime verification')
                process = self._canonical_process(launched)
                if process is None:
                    self.pause(.1)
                    continue
                pid, created = self.identity(process)
                identity = dict(brokerPid=pid, brokerCreateTime=created)
            if not process.is_running():
                return dict(state='failed', ready=False, error='Replacement broker exited before readiness')
            if self.identity(process) != (pid, created):
                raise ValueError('Replacement broker identity changed before readiness')
            try:
                current = self.capture()
                if capture is not None and any(current[key] != capture[key] for key in ('session_id', 'pid', 'capture_pid', 'process_create_time')):
                    raise ValueError('Capture changed while restarting; readiness not confirmed')
                status = self.verified_status(process, current)
                if (status.get('ready') is True and status.get('mode') == 'observing'
                        and self.fresh(status) >= started and self.identity(process) == (pid, created)):
                    return dict(state='ready', ready=True, brokerPid=pid, brokerCreateTime=created,
                        sessionId=current['session_id'], processCreateTime=current['process_create_time'])
            except (OSError, ValueError, KeyError, TypeError):
                pass
            self.pause(.1)
        return dict(state='pending', ready=False, **identity,
            reason='Launch dispatched, but fresh exact observing readiness was not confirmed; no automatic retry')


def is_admin():
    if sys.platform != 'win32':
        return hasattr(os, 'geteuid') and os.geteuid() == 0
    import ctypes
    return bool(ctypes.windll.shell32.IsUserAnAdmin())


def operation_token(value):
    if not isinstance(value, str) or re.fullmatch('[0-9a-f]{32}', value) is None:
        raise ValueError('Restart operation must be a generated lowercase UUID hex')
    return value


def launch_elevated(operation, *, invoke=None):
    operation_token(operation)
    # Only these installed paths and this generated identifier cross runas.
    helper = PROJECT_ROOT / 'ui' / 'bridge_restart.py'
    validator = BridgeRestarter()
    validator.safe(helper)
    if not helper.is_file() or not INTERPRETER.is_file():
        raise ValueError('Fixed restart helper/interpreter is unavailable')
    return (invoke or _shell_execute)(verb='runas', file=str(INTERPRETER),
        parameters=subprocess.list2cmdline(['-I', str(helper), '--elevated', operation]),
        directory=str(PROJECT_ROOT))


def _shell_execute(*, verb, file, parameters, directory):
    """Ordinary Windows UAC only. No denial fallback, shell, or process killing."""
    if sys.platform != 'win32':
        raise OSError('Bridge restart requires ordinary Windows UAC')
    import ctypes
    from ctypes import wintypes as w
    class ExecuteInfo(ctypes.Structure):
        _fields_ = [('cbSize', w.DWORD), ('fMask', w.ULONG), ('hwnd', w.HWND),
            ('lpVerb', w.LPCWSTR), ('lpFile', w.LPCWSTR), ('lpParameters', w.LPCWSTR),
            ('lpDirectory', w.LPCWSTR), ('nShow', ctypes.c_int), ('hInstApp', w.HINSTANCE),
            ('lpIDList', ctypes.c_void_p), ('lpClass', w.LPCWSTR), ('hkeyClass', w.HKEY),
            ('dwHotKey', w.DWORD), ('hIcon', w.HANDLE), ('hProcess', w.HANDLE)]
    shell = ctypes.WinDLL('shell32', use_last_error=True)
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    ole = ctypes.WinDLL('ole32', use_last_error=True)
    shell.ShellExecuteExW.argtypes = [ctypes.POINTER(ExecuteInfo)]
    shell.ShellExecuteExW.restype = w.BOOL
    kernel.WaitForSingleObject.argtypes = [w.HANDLE, w.DWORD]
    kernel.WaitForSingleObject.restype = w.DWORD
    kernel.CloseHandle.argtypes = [w.HANDLE]
    kernel.CloseHandle.restype = w.BOOL
    ole.CoInitializeEx.argtypes = [ctypes.c_void_p, w.DWORD]
    ole.CoInitializeEx.restype = ctypes.c_long
    initialized = ole.CoInitializeEx(None, 2) in (0, 1)
    info = ExecuteInfo()
    info.cbSize = ctypes.sizeof(info)
    info.fMask = 0x40 | 0x100  # NOCLOSEPROCESS | NOASYNC; never ASYNCOK.
    info.lpVerb, info.lpFile = verb, file
    info.lpParameters, info.lpDirectory = parameters, directory
    info.nShow = 1
    try:
        if not shell.ShellExecuteExW(ctypes.byref(info)):
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        if initialized:
            ole.CoUninitialize()
    if not info.hProcess:
        raise RuntimeError('Launch was dispatched without a waitable helper handle; outcome pending')
    class Handle:
        def wait(self, timeout):
            result = kernel.WaitForSingleObject(info.hProcess, int(timeout * 1000))
            if result == 0xffffffff:
                raise ctypes.WinError(ctypes.get_last_error())
            return result == 0
        def close(self):
            kernel.CloseHandle(info.hProcess)
    return Handle()


class BridgeRestartController:
    """Unprivileged HTTP coordinator. Its constructor performs no actions."""
    ACTIVE = frozenset(('awaiting-approval', 'launch-dispatched', 'pending'))
    # A pending helper that never returns must not block every future bridge
    # command forever. Expiry changes only status; it never launches a retry.
    STALE_SECONDS = 300.0

    def __init__(self, *, project_root=PROJECT_ROOT, interpreter=INTERPRETER,
                 launch=None, start_worker=None, unprivileged=None):
        import threading
        self.runner = BridgeRestarter(project_root=project_root, interpreter=interpreter)
        self.launch = launch or launch_elevated
        self.start_worker = start_worker or (lambda target: threading.Thread(
            target=target, name='packet-studio-bridge-restart', daemon=True).start())
        self.unprivileged = unprivileged or (lambda: not is_admin())
        self.lock = threading.RLock()
        self.result = dict(state='idle', ready=False, scope='bridge-only')

    def status(self):
        with self.lock:
            state = self.result.get('state')
            stamp = self.result.get('_updated_monotonic')
            if (state in self.ACTIVE and type(stamp) in (int, float)
                    and time.monotonic() - stamp > self.STALE_SECONDS):
                self.result = {**self.result, 'state': 'failed', 'ready': False,
                    'reason': 'Restart status expired without a confirmed outcome; a new request is allowed'}
            return {key: value for key, value in self.result.items() if not key.startswith('_')}

    def request(self):
        import uuid
        if not self.unprivileged():
            raise PermissionError('Bridge restart refuses an elevated UI backend')
        with self.lock:
            if self.result['state'] in self.ACTIVE:
                raise ValueError('Bridge restart already in progress; no duplicate launch or automatic retry')
            # Refuse fresh visible holds before UAC; helper rechecks exact identity.
            try:
                status = self.runner.read(self.runner.root / 'bridge-status.json')
            except FileNotFoundError:
                status = {}
            try:
                self.runner.fresh(status)
                current = True
            except (ValueError, KeyError, TypeError):
                current = False
            if current and (status.get('held_count') or status.get('pending')):
                raise ValueError('Resolve the current manual hold before restart; nothing was released')
            operation = uuid.uuid4().hex
            self.result = dict(operationId=operation, state='awaiting-approval', ready=False,
                               scope='bridge-only', _updated_monotonic=time.monotonic())
            acknowledgement = dict(self.result)
            self.start_worker(lambda: self._run(operation))
            return acknowledgement

    def _update(self, operation, **values):
        with self.lock:
            if self.result.get('operationId') == operation:
                self.result.update(values, _updated_monotonic=time.monotonic())

    def _verify_ready(self, receipt):
        capture = self.runner.capture()
        candidates = self.runner.candidates()
        if len(candidates) != 1:
            raise ValueError('Fresh exact replacement broker identity unavailable')
        process = candidates[0]
        pid, created = self.runner.identity(process)
        status = self.runner.verified_status(process, capture)
        if (type(receipt.get('brokerPid')) is not int or receipt['brokerPid'] != pid
                or type(receipt.get('brokerCreateTime')) not in (int, float) or receipt['brokerCreateTime'] != created
                or receipt.get('sessionId') != capture['session_id']
                or receipt.get('processCreateTime') != capture['process_create_time']
                or status.get('ready') is not True or status.get('mode') != 'observing'):
            raise ValueError('Replacement readiness receipt does not match fresh PID/session/create-time status')

    def _run(self, operation):
        handle = None
        started = time.time()
        try:
            handle = self.launch(operation)  # At most one ordinary UAC per request.
            self._update(operation, state='launch-dispatched', ready=False)
            if not handle.wait(50):
                self._update(operation, state='pending', ready=False,
                    reason='Approved helper has not finished; no automatic retry or forced termination')
                return
            receipt = self.runner.read(self.runner.root / ('bridge-restart-' + operation + '.json'))
            stamp = datetime.datetime.fromisoformat(receipt['updated_utc'].replace('Z', '+00:00')).timestamp()
            if (receipt.get('source') != 'packet-studio-fixed-bridge-restart' or receipt.get('operationId') != operation
                    or receipt.get('scope') != 'bridge-only' or not started <= stamp <= time.time()
                    or receipt.get('state') not in ('ready', 'pending', 'failed') or type(receipt.get('ready')) is not bool):
                raise ValueError('Invalid or stale exact restart operation receipt')
            if receipt['state'] == 'ready':
                if receipt['ready'] is not True:
                    raise ValueError('Ready state requires a literal true readiness receipt')
                self._verify_ready(receipt)
            elif receipt['ready'] is not False:
                raise ValueError('Dispatched/pending operation cannot claim readiness')
            allowed = ('state', 'ready', 'brokerPid', 'brokerCreateTime', 'sessionId', 'processCreateTime',
                'stopRequestId', 'reason', 'error')
            self._update(operation, **{key:receipt[key] for key in allowed if key in receipt})
        except OSError as exc:
            self._update(operation, state='denied' if getattr(exc, 'winerror', None) == 1223 else ('pending' if handle else 'failed'),
                ready=False, error=str(exc))
        except Exception as exc:
            self._update(operation, state='pending' if handle else 'failed', ready=False, error=str(exc),
                reason='Exact restart outcome not confirmed; no automatic retry')
        finally:
            if handle:
                handle.close()


def main(argv=None):
    """Fixed CLI: only an operation UUID, never a PID/path/command/runtime root."""
    import argparse
    import ctypes
    import hashlib
    from ctypes import wintypes as w
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--elevated', action='store_true', required=True)
    parser.add_argument('operation')
    args = parser.parse_args(argv)
    operation = operation_token(args.operation)
    if sys.platform != 'win32' or not is_admin():
        raise PermissionError('Fixed bridge restart helper requires ordinary explicit Windows UAC approval')
    runner = BridgeRestarter()
    receipt = runner.safe(runner.root / ('bridge-restart-' + operation + '.json'))
    if receipt.exists():
        raise ValueError('Restart operation was already used; no replay')
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.CreateMutexW.argtypes = [ctypes.c_void_p, w.BOOL, w.LPCWSTR]
    kernel.CreateMutexW.restype = w.HANDLE
    kernel.CloseHandle.argtypes = [w.HANDLE]
    kernel.CloseHandle.restype = w.BOOL
    name = 'Local\\PacketStudioBridgeRestart_' + hashlib.sha256(normalized(PROJECT_ROOT).encode()).hexdigest()[:24]
    ctypes.set_last_error(0)
    mutex = kernel.CreateMutexW(None, False, name)
    error = ctypes.get_last_error()
    if not mutex:
        raise ctypes.WinError(error)
    try:
        if error == 183:
            result = dict(state='failed', ready=False, error='Another fixed bridge restart helper is already running')
        else:
            try:
                result = runner.restart()
            except Exception as exc:
                result = dict(state='failed', ready=False, error=str(exc))
        result.update(source='packet-studio-fixed-bridge-restart', operationId=operation, scope='bridge-only',
            updated_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
        temporary = runner.safe(receipt.with_suffix('.tmp'))
        with temporary.open('x', encoding='utf-8') as stream:
            json.dump(result, stream, allow_nan=False)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, receipt)
        # Verify our exact operation write before claiming even helper completion.
        if runner.read(receipt) != result:
            raise ValueError('Restart receipt readback failed')
        return 0 if result.get('ready') is True else 1
    finally:
        kernel.CloseHandle(mutex)


if __name__ == '__main__':
    raise SystemExit(main())
