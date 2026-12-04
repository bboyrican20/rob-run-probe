"""Process-scoped live WinDivert observation. No WinDivertSend API."""
import argparse
import ctypes
from ctypes import wintypes as w
import datetime
import hashlib
import json
import os
from pathlib import Path
import sys
import threading
import time
import uuid
import psutil
from transaction_probe import base, extract_udp_payload, pcap_header, pcap_record

ROOT = Path(__file__).resolve().parent


def _load_expected_exe() -> Path:
    cfg = ROOT / 'config.json'
    try:
        return Path(json.loads(cfg.read_text(encoding='utf-8')).get('game_exe', ''))
    except Exception:
        return Path('C:/Program Files (x86)/Steam/steamapps/common/Rob Run/ROB RUN.exe')


EXPECTED_EXE = _load_expected_exe()

def build_filter(ports):
    ports = list(ports)
    if not ports or any(type(port) is not int or not 1 <= port <= 65535 for port in ports):
        raise ValueError('A nonempty list of integer UDP ports in 1..65535 is required')
    ports = sorted(set(ports))
    outbound = ' or '.join(f'udp.SrcPort == {port}' for port in ports)
    inbound = ' or '.join(f'udp.DstPort == {port}' for port in ports)
    return f'udp and ((outbound and ({outbound})) or (inbound and ({inbound})))'


def atomic_json(path, value):
    path = Path(path)
    tmp = path.with_name(path.name + f'.{os.getpid()}.tmp')
    tmp.write_text(json.dumps(value, indent=2), encoding='utf-8')
    deadline = time.monotonic() + 1.0
    while True:
        try:
            os.replace(tmp, path)
            return
        except PermissionError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.01)


def udp_endpoints(process):
    return [('UDP', c.laddr.ip, c.laddr.port,
             c.raddr.ip if c.raddr else '', c.raddr.port if c.raddr else 0)
            for c in process.net_connections(kind='udp') if c.laddr]


def run_session(process, live_root):
    identity = process.create_time()
    if process.name().casefold() != 'rob run.exe' or Path(process.exe()).resolve() != EXPECTED_EXE.resolve():
        raise RuntimeError('Target is not the exact authorized game executable')
    endpoints = udp_endpoints(process)
    session_id = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ-') + uuid.uuid4().hex[:10]
    folder = live_root / 'sessions' / session_id
    folder.mkdir(parents=True, exist_ok=False)
    payload_path = folder / 'payloads.jsonl'
    payload_path.touch(exist_ok=False)
    status_path = folder / 'status.json'
    start = time.monotonic()
    lock = threading.RLock()
    stop = threading.Event()
    rebind = threading.Event()
    context = {'handle': None, 'ports': set()}
    state = {'state':'starting','session_id':session_id,'started_utc':base.utc_now(),
             'updated_utc':base.utc_now(),'pid':process.pid,'process_create_time':identity,
             'exe':process.exe(),'capture_pid':os.getpid(),'out_packets':0,'in_packets':0,
             'mode':'LIVE OBSERVE: SNIFF|RECV_ONLY|NO_INSTALL; no send API',
             'scope_note':'Kernel filter uses sampled game UDP ports; current socket ownership checked before local payload storage.',
             'attribution_note':'UDP endpoint ownership sampled every 0.25 seconds; brief socket transitions can be missed.',
             'filter':None,'endpoints':endpoints,'elapsed_seconds':0}
    atomic_json(status_path, state)
    atomic_json(live_root / 'current.json', {'session_id':session_id,'capture_dir':folder.as_posix(),
                'status_path':status_path.as_posix(),'payload_path':payload_path.as_posix()})
    dll = None

    def record_transient(stage, exc):
        state['transient_error_count'] = state.get('transient_error_count', 0) + 1
        state['last_transient_error'] = {'stage': stage, 'message': str(exc),
            'errno': getattr(exc, 'errno', None), 'winerror': getattr(exc, 'winerror', None),
            'filename': str(getattr(exc, 'filename', '') or ''), 'time_utc': base.utc_now()}
        if state['transient_error_count'] == 1:
            print('Collector transient error; retrying without changing traffic:', stage, str(exc), flush=True)

    def save_locked():
        state['updated_utc'] = base.utc_now()
        state['elapsed_seconds'] = round(time.monotonic() - start, 3)
        state.pop('status_publish_error', None)
        try:
            atomic_json(status_path, state)
            return True
        except PermissionError as exc:
            # Windows readers/scanners can temporarily deny atomic replacement.
            # A status-publication failure must not permanently kill capture.
            record_transient('status_publish', exc)
            state['status_publish_error'] = str(exc)
            return False

    def shutdown_locked():
        if context['handle'] is not None:
            dll.WinDivertShutdown(context['handle'], 1)

    def watcher():
        try:
            while not stop.wait(0.25):
                if (live_root / 'stop.flag').exists() or (folder / 'stop.flag').exists():
                    with lock:
                        state['stop_reason'] = 'requested'
                    break
                stage = 'target_identity'
                try:
                    current = psutil.Process(process.pid)
                    if current.create_time() != identity:
                        with lock:
                            state['stop_reason'] = 'target_identity_changed'
                        break
                    stage = 'socket_snapshot'
                    current_endpoints = udp_endpoints(current)
                except (PermissionError, psutil.AccessDenied) as exc:
                    # Unknown ownership must pause attribution, not keep old
                    # socket ownership or permanently terminate the service.
                    with lock:
                        record_transient(stage, exc)
                        endpoints.clear()
                        state['endpoints'] = []
                        state['metadata_error'] = str(exc)
                        state['state'] = 'waiting_metadata'
                        rebind.set()
                        shutdown_locked()
                        save_locked()
                    continue
                with lock:
                    state.pop('metadata_error', None)
                    endpoints[:] = current_endpoints
                    state['endpoints'] = list(current_endpoints)
                    ports = {e[2] for e in current_endpoints}
                    if ports != context['ports'] and context['handle'] is not None:
                        rebind.set()
                        shutdown_locked()
                    save_locked()
        except psutil.NoSuchProcess:
            with lock:
                state['stop_reason'] = 'target_exited'
        except Exception as exc:
            with lock:
                state['watcher_error'] = repr(exc)
        finally:
            stop.set()
            with lock:
                shutdown_locked()

    monitor = None
    try:
        if not ctypes.windll.shell32.IsUserAnAdmin():
            raise PermissionError('Ordinary administrator approval is required for WinDivert')
        dll = base.load_driver()
        state['runtime_dll_sha256'] = base.DLL_SHA256
        monitor = threading.Thread(target=watcher, name='game-socket-watch', daemon=True)
        monitor.start()
        buf = ctypes.create_string_buffer(65575)
        address = base.Address()
        received = w.UINT()
        packet_id = 0
        with payload_path.open('a', encoding='utf-8', buffering=1) as log, (folder/'traffic.pcap').open('wb') as pcap:
            pcap.write(pcap_header())
            pcap.flush()
            while not stop.is_set():
                with lock:
                    ports = {e[2] for e in endpoints}
                    if not ports:
                        state['state'] = 'waiting_metadata' if state.get('metadata_error') else 'waiting_udp'
                        save_locked()
                    else:
                        filt = build_filter(ports)
                        handle = dll.WinDivertOpen(filt.encode('ascii'), 0, 1000, base.PASSIVE_FLAGS)
                        if handle == ctypes.c_void_p(-1).value:
                            raise ctypes.WinError(ctypes.get_last_error())
                        context.update(handle=handle, ports=set(ports))
                        rebind.clear()
                        state.update(state='capturing', filter=filt)
                        save_locked()
                if not ports:
                    stop.wait(0.25)
                    continue
                print('LIVE OBSERVE READY', session_id, 'PID', process.pid, flush=True)
                try:
                    while not stop.is_set() and not rebind.is_set():
                        if not dll.WinDivertRecv(handle, buf, len(buf), ctypes.byref(received), ctypes.byref(address)):
                            if stop.is_set() or rebind.is_set():
                                break
                            raise ctypes.WinError(ctypes.get_last_error())
                        raw = buf.raw[:received.value]
                        meta = base.decode_packet(dll, raw)
                        if not meta or meta['proto'] != 'UDP':
                            continue
                        outbound = bool((address.bits >> 17) & 1)
                        with lock:
                            if not base.matches_endpoint(meta, outbound, endpoints):
                                continue
                        payload = extract_udp_payload(dll, raw)
                        if payload is None:
                            continue
                        stamp = time.time()
                        packet_id += 1
                        meta.update(id=packet_id,session_id=session_id,pid=process.pid,process_create_time=identity,
                                    direction='out' if outbound else 'in',
                                    time_utc=datetime.datetime.fromtimestamp(stamp,datetime.timezone.utc).isoformat(),
                                    elapsed_seconds=round(time.monotonic()-start,6),
                                    payload_hex=payload.hex(),payload_sha256=hashlib.sha256(payload).hexdigest(),
                                    amount_candidates=[],kernel_timestamp=address.timestamp)
                        log.write(json.dumps(meta,separators=(',',':'))+'\n')
                        pcap.write(pcap_record(raw,stamp))
                        pcap.flush()
                        with lock:
                            state['out_packets' if outbound else 'in_packets'] += 1
                finally:
                    with lock:
                        context['handle'] = None
                        dll.WinDivertShutdown(handle,1)
                        dll.WinDivertClose(handle)
    except KeyboardInterrupt:
        with lock:
            state['stop_reason'] = 'console_interrupt'
    except Exception as exc:
        with lock:
            state['capture_error'] = repr(exc)
        raise
    finally:
        stop.set()
        if monitor:
            monitor.join(timeout=3)
        with lock:
            state['state'] = 'failed' if ('capture_error' in state or 'watcher_error' in state) else 'stopped'
            state['ended_utc'] = base.utc_now()
            save_locked()
    return state


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--live-root',type=Path,default=ROOT/'live')
    parser.add_argument('--pid',type=int)
    parser.add_argument('--once',action='store_true',help='Do not follow a subsequent game process')
    args = parser.parse_args()
    live_root = args.live_root.resolve()
    live_root.mkdir(parents=True,exist_ok=True)
    if (live_root/'stop.flag').exists():
        raise RuntimeError('Explicit stop.flag is present; remove it only for an authorized restart')
    if not ctypes.windll.shell32.IsUserAnAdmin():
        raise PermissionError('Launch through ordinary user-approved Windows UAC')
    kernel = ctypes.WinDLL('kernel32',use_last_error=True)
    kernel.CreateMutexW.argtypes = [ctypes.c_void_p,w.BOOL,w.LPCWSTR]
    kernel.CreateMutexW.restype = w.HANDLE
    kernel.CloseHandle.argtypes = [w.HANDLE]
    kernel.CloseHandle.restype = w.BOOL
    mutex = kernel.CreateMutexW(None,False,'Local\\ROB_Packet_Studio_Live_Capture')
    if not mutex:
        raise ctypes.WinError(ctypes.get_last_error())
    if ctypes.get_last_error() == 183:
        kernel.CloseHandle(mutex)
        raise RuntimeError('A live Packet Studio collector already exists')
    try:
        with (live_root/'collector.log').open('a',encoding='utf-8',buffering=1) as log:
            old_stdout,old_stderr = sys.stdout,sys.stderr
            sys.stdout=sys.stderr=log
            try:
                first = True
                while not (live_root/'stop.flag').exists():
                    matches = []
                    if first and args.pid:
                        matches = [psutil.Process(args.pid)]
                    else:
                        for proc in psutil.process_iter(['name','exe']):
                            if (proc.info['name'] or '').casefold() == 'rob run.exe' and proc.info['exe'] and Path(proc.info['exe']).resolve() == EXPECTED_EXE.resolve():
                                matches.append(proc)
                    if len(matches) > 1:
                        raise RuntimeError('Multiple exact target processes; refusing ambiguous capture')
                    if not matches:
                        time.sleep(0.5)
                        continue
                    first = False
                    result = run_session(matches[0],live_root)
                    if result['state'] == 'failed':
                        return 1
                    if args.once or result.get('stop_reason') not in ('target_exited','target_identity_changed'):
                        break
            except Exception:
                import traceback
                traceback.print_exc()
                return 1
            finally:
                sys.stdout,sys.stderr=old_stdout,old_stderr
    finally:
        kernel.CloseHandle(mutex)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

