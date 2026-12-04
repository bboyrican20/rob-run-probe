"""Passive WinDivert metadata capture. Never reinjects or stores payloads."""
import argparse
import collections
import ctypes
from ctypes import wintypes as w
import datetime
import hashlib
import json
import os
import pathlib
import socket
import struct
import threading
import time

import psutil

PASSIVE_FLAGS = 0x0001 | 0x0004 | 0x0010  # SNIFF, RECV_ONLY, NO_INSTALL
# DLL and SYS live alongside this file in the driver\ folder.
DLL_PATH = pathlib.Path(__file__).resolve().parent / 'WinDivert.dll'
DLL_SHA256 = 'c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2'


class Address(ctypes.Structure):
    _fields_ = [('timestamp', ctypes.c_int64), ('bits', ctypes.c_uint32),
                ('reserved', ctypes.c_uint32), ('data', ctypes.c_ubyte * 64)]


def load_driver():
    if hashlib.sha256(DLL_PATH.read_bytes()).hexdigest() != DLL_SHA256:
        raise RuntimeError('WinDivert DLL no longer matches the verified official file')
    dll = ctypes.WinDLL(str(DLL_PATH), use_last_error=True)
    dll.WinDivertOpen.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int16, ctypes.c_uint64]
    dll.WinDivertOpen.restype = w.HANDLE
    dll.WinDivertRecv.argtypes = [w.HANDLE, ctypes.c_void_p, w.UINT,
                                 ctypes.POINTER(w.UINT), ctypes.POINTER(Address)]
    dll.WinDivertRecv.restype = w.BOOL
    dll.WinDivertShutdown.argtypes = [w.HANDLE, ctypes.c_int]
    dll.WinDivertShutdown.restype = w.BOOL
    dll.WinDivertClose.argtypes = [w.HANDLE]
    dll.WinDivertClose.restype = w.BOOL
    pp = ctypes.POINTER(ctypes.c_void_p)
    dll.WinDivertHelperParsePacket.argtypes = [ctypes.c_void_p, w.UINT, pp, pp,
        ctypes.POINTER(ctypes.c_uint8), pp, pp, pp, pp, pp,
        ctypes.POINTER(w.UINT), pp, ctypes.POINTER(w.UINT)]
    dll.WinDivertHelperParsePacket.restype = w.BOOL
    return dll


def decode_packet(dll, raw):
    buf = ctypes.create_string_buffer(raw)
    ip, ip6, tcp, udp = (ctypes.c_void_p() for _ in range(4))
    payload = w.UINT()
    ok = dll.WinDivertHelperParsePacket(buf, len(raw), ctypes.byref(ip),
        ctypes.byref(ip6), None, None, None, ctypes.byref(tcp), ctypes.byref(udp),
        None, ctypes.byref(payload), None, None)
    if not ok or not (tcp.value or udp.value):
        return None
    if ip.value:
        header = ctypes.string_at(ip.value, 20)
        src = socket.inet_ntop(socket.AF_INET, header[12:16])
        dst = socket.inet_ntop(socket.AF_INET, header[16:20])
        version = 4
    elif ip6.value:
        header = ctypes.string_at(ip6.value, 40)
        src = socket.inet_ntop(socket.AF_INET6, header[8:24])
        dst = socket.inet_ntop(socket.AF_INET6, header[24:40])
        version = 6
    else:
        return None
    transport = ctypes.string_at(tcp.value or udp.value, 20 if tcp.value else 8)
    sport, dport = struct.unpack('!HH', transport[:4])
    return {'ip_version': version, 'proto': 'TCP' if tcp.value else 'UDP',
            'src': src, 'sport': sport, 'dst': dst, 'dport': dport,
            'ip_bytes': len(raw), 'payload_bytes': payload.value,
            'tcp_flags': transport[13] if tcp.value else None}


def matches_endpoint(meta, outbound, endpoints):
    local_ip, local_port = (meta['src'], meta['sport']) if outbound else (meta['dst'], meta['dport'])
    remote_ip, remote_port = (meta['dst'], meta['dport']) if outbound else (meta['src'], meta['sport'])
    for proto, ip, port, peer, peerport in endpoints:
        if proto != meta['proto'] or port != local_port:
            continue
        if ip not in ('0.0.0.0', '::', local_ip):
            continue
        if proto == 'TCP' and peer and (peer != remote_ip or peerport != remote_port):
            continue
        return True
    return False


def endpoints_for(pid):
    result = []
    for c in psutil.Process(pid).net_connections(kind='inet'):
        if not c.laddr:
            continue
        result.append(('TCP' if c.type == socket.SOCK_STREAM else 'UDP',
                       c.laddr.ip, c.laddr.port,
                       c.raddr.ip if c.raddr else '', c.raddr.port if c.raddr else 0))
    return result


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def save_status(folder, state):
    temp = folder / 'status.tmp'
    temp.write_text(json.dumps(state, indent=2), encoding='utf-8')
    os.replace(temp, folder / 'status.json')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--pid', required=True, type=int)
    ap.add_argument('--seconds', type=int, default=300)
    ap.add_argument('--output', type=pathlib.Path, required=True)
    args = ap.parse_args()
    folder = args.output
    folder.mkdir(parents=True, exist_ok=False)
    if not ctypes.windll.shell32.IsUserAnAdmin():
        save_status(folder, {'state': 'failed', 'error': 'Administrator approval required'})
        return 1
    process = psutil.Process(args.pid)
    identity = process.create_time()
    if process.name().lower() != 'rob run.exe':
        raise RuntimeError('PID does not identify ROB RUN.exe')
    dll = load_driver()
    handle = dll.WinDivertOpen(b'tcp or udp', 0, 1000, PASSIVE_FLAGS)
    if handle == ctypes.c_void_p(-1).value:
        save_status(folder, {'state': 'failed', 'error': str(ctypes.WinError(ctypes.get_last_error()))})
        return 1
    start = time.monotonic()
    lock = threading.RLock()
    stop = threading.Event()
    endpoints = endpoints_for(args.pid)
    count = collections.Counter()
    state = {'state': 'capturing', 'started_utc': utc_now(), 'pid': args.pid,
             'exe': process.exe(), 'capture_process_pid': os.getpid(),
             'mode': 'SNIFF + RECV_ONLY + NO_INSTALL; no send/injection API used',
             'privacy': 'Only target socket metadata is saved; no packet payloads are saved',
             'scope_note': 'Kernel sniff filter is TCP/UDP; unrelated packets are discarded in memory',
             'attribution_note': 'Socket ownership sampled every 0.25s; very short new sockets can be missed',
             'probe_seen': False, 'probe_echo_ok': False, 'endpoints': endpoints,
             'elapsed_seconds': 0, 'counts': {}}
    probe_ports = set()
    save_status(folder, state)
    print('PASSIVE CAPTURE ACTIVE for ROB RUN.exe PID', args.pid, flush=True)
    print('The existing proxy remains unchanged. No packet payloads are saved.', flush=True)
    print('Output:', folder, flush=True)
    print('The capture stops automatically or when stop.flag is created.', flush=True)

    def watcher():
        previous = None
        try:
            while not stop.wait(0.25):
                if (folder / 'stop.flag').exists() or time.monotonic() - start >= args.seconds:
                    break
                current_process = psutil.Process(args.pid)
                if current_process.create_time() != identity:
                    raise RuntimeError('Target process identity changed')
                current = endpoints_for(args.pid)
                with lock:
                    endpoints[:] = current
                    state['elapsed_seconds'] = round(time.monotonic() - start, 3)
                    state['endpoints'] = current
                    state['counts'] = dict(count)
                    state['updated_utc'] = utc_now()
                    save_status(folder, state)
                canonical = sorted(current)
                if canonical != previous:
                    with (folder / 'socket-snapshots.jsonl').open('a', encoding='utf-8') as f:
                        f.write(json.dumps({'time_utc': utc_now(), 'endpoints': current}) + '\n')
                    previous = canonical
        except Exception as exc:
            with lock:
                state['watcher_error'] = repr(exc)
        finally:
            stop.set()
            dll.WinDivertShutdown(handle, 1)

    def probe():
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
                sender.bind(('127.0.0.1', 0))
                receiver.bind(('127.0.0.1', 0))
                receiver.settimeout(3)
                with lock:
                    probe_ports.update([sender.getsockname()[1], receiver.getsockname()[1]])
                time.sleep(0.3)
                data = b'HERMES_PASSIVE_CAPTURE_CONTROL'
                sender.sendto(data, receiver.getsockname())
                response, _ = receiver.recvfrom(1024)
                with lock:
                    state['probe_echo_ok'] = response == data
        except Exception as exc:
            with lock:
                state['probe_error'] = repr(exc)

    monitor = threading.Thread(target=watcher, daemon=True)
    monitor.start()
    threading.Thread(target=probe, daemon=True).start()
    buf = ctypes.create_string_buffer(65575)
    addr = Address()
    n = w.UINT()
    try:
        with (folder / 'packets.jsonl').open('w', encoding='utf-8', buffering=1) as f:
            while not stop.is_set():
                if not dll.WinDivertRecv(handle, buf, len(buf), ctypes.byref(n), ctypes.byref(addr)):
                    if stop.is_set():
                        break
                    raise ctypes.WinError(ctypes.get_last_error())
                meta = decode_packet(dll, buf.raw[:n.value])
                if meta is None:
                    continue
                outbound = bool((addr.bits >> 17) & 1)
                loopback = bool((addr.bits >> 18) & 1)
                with lock:
                    if meta['proto'] == 'UDP' and meta['src'] == '127.0.0.1' and meta['sport'] in probe_ports and meta['dport'] in probe_ports:
                        state['probe_seen'] = True
                        continue
                    is_target = matches_endpoint(meta, outbound, endpoints)
                    if loopback and not is_target:
                        is_target = matches_endpoint(meta, not outbound, endpoints)
                    if not is_target:
                        continue
                    meta.update(time_utc=utc_now(), elapsed_seconds=round(time.monotonic() - start, 6),
                                direction='out' if outbound else 'in', loopback=loopback,
                                pid=args.pid, kernel_timestamp=addr.timestamp)
                    key = meta['proto'] + '_' + meta['direction']
                    count[key + '_packets'] += 1
                    count[key + '_payload_bytes'] += meta['payload_bytes']
                    f.write(json.dumps(meta, separators=(',', ':')) + '\n')
    except KeyboardInterrupt:
        pass
    except Exception as exc:
        with lock:
            state['capture_error'] = repr(exc)
        raise
    finally:
        stop.set()
        dll.WinDivertShutdown(handle, 1)
        monitor.join(timeout=3)
        dll.WinDivertClose(handle)
        with lock:
            state.update(state='failed' if 'capture_error' in state or 'watcher_error' in state else 'completed',
                         ended_utc=utc_now(), elapsed_seconds=round(time.monotonic() - start, 3), counts=dict(count))
            save_status(folder, state)
        print('Capture finished:', json.dumps(state['counts']), flush=True)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
