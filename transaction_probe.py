"""Bounded, passive raw capture of one existing ROB RUN UDP peer.
No packet sending/replay is implemented here. Files stay on this machine.
"""
import argparse
import ctypes
from ctypes import wintypes as w
import datetime
import hashlib
import importlib.util
import ipaddress
import json
import os
import pathlib
import struct
import threading
import time

import psutil

BASE_PATH = pathlib.Path(__file__).resolve().parent / 'driver' / 'passive_game_capture.py'
_spec = importlib.util.spec_from_file_location('verified_passive_capture', BASE_PATH)
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)


def extract_udp_payload(dll, raw):
    buf = ctypes.create_string_buffer(raw)
    udp = ctypes.c_void_p()
    data = ctypes.c_void_p()
    size = w.UINT()
    ok = dll.WinDivertHelperParsePacket(buf, len(raw), None, None, None, None,
        None, None, ctypes.byref(udp), ctypes.byref(data), ctypes.byref(size), None, None)
    if not ok or not udp.value:
        return None
    return ctypes.string_at(data.value, size.value) if size.value else b''


def amount_candidates(payload, amount):
    formats = [('u16le', '<H'), ('u16be', '>H'), ('u32le', '<I'), ('u32be', '>I'),
               ('u64le', '<Q'), ('u64be', '>Q'), ('f32le', '<f'), ('f32be', '>f'),
               ('f64le', '<d'), ('f64be', '>d')]
    patterns = [('ascii', str(amount).encode('ascii'))]
    for name, fmt in formats:
        try:
            patterns.append((name, struct.pack(fmt, amount)))
        except (struct.error, OverflowError):
            pass
    out = []
    for encoding, pattern in patterns:
        offset = 0
        while True:
            index = payload.find(pattern, offset)
            if index < 0:
                break
            out.append({'encoding': encoding, 'offset': index, 'length': len(pattern)})
            offset = index + 1
    return out


def pcap_header():
    return struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65575, 101)


def pcap_record(raw, timestamp):
    sec = int(timestamp)
    usec = int(round((timestamp - sec) * 1000000))
    if usec >= 1000000:
        sec += 1
        usec -= 1000000
    return struct.pack('<IIII', sec, usec, len(raw), len(raw)) + raw


def build_filter(local_port, remote_ip, remote_port):
    ip = ipaddress.IPv4Address(remote_ip)
    if type(local_port) is not int or type(remote_port) is not int or not (1 <= local_port <= 65535 and 1 <= remote_port <= 65535):
        raise ValueError('UDP ports must be integers in 1..65535')
    return (f'udp and ((outbound and ip.DstAddr == {ip} and udp.DstPort == {remote_port} '
            f'and udp.SrcPort == {local_port}) or (inbound and ip.SrcAddr == {ip} '
            f'and udp.SrcPort == {remote_port} and udp.DstPort == {local_port}))')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--pid', type=int, required=True)
    ap.add_argument('--local-port', type=int, required=True)
    ap.add_argument('--remote-ip', required=True)
    ap.add_argument('--remote-port', type=int, required=True)
    ap.add_argument('--amount', type=int, default=24500)
    ap.add_argument('--seconds', type=int, default=300)
    ap.add_argument('--output', type=pathlib.Path, required=True)
    args = ap.parse_args()
    folder = args.output
    folder.mkdir(parents=True, exist_ok=False)
    process = psutil.Process(args.pid)
    identity = process.create_time()
    if process.name().lower() != 'rob run.exe':
        raise RuntimeError('Target PID is not ROB RUN.exe')
    ports = {c.laddr.port for c in process.net_connections(kind='udp') if c.laddr}
    if args.local_port not in ports:
        raise RuntimeError('Selected UDP port is not owned by the target process')
    if not ctypes.windll.shell32.IsUserAnAdmin():
        raise RuntimeError('Administrator approval is required for passive WinDivert capture')
    filt = build_filter(args.local_port, args.remote_ip, args.remote_port)
    dll = base.load_driver()
    handle = dll.WinDivertOpen(filt.encode('ascii'), 0, 1000, base.PASSIVE_FLAGS)
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    start = time.monotonic()
    stop = threading.Event()
    lock = threading.RLock()
    state = {'state': 'capturing', 'started_utc': base.utc_now(), 'pid': args.pid,
             'process_create_time': identity, 'exe': process.exe(), 'capture_pid': os.getpid(),
             'filter': filt, 'amount_to_find': args.amount,
             'mode': 'PASSIVE RAW CAPTURE; SNIFF|RECV_ONLY|NO_INSTALL; no send API',
             'privacy': 'Raw network payloads are stored locally in this capture folder only',
             'out_packets': 0, 'in_packets': 0, 'amount_candidate_packets': 0,
             'elapsed_seconds': 0, 'hotkeys': {}, 'markers': []}
    hotkey_tid = [None]

    def save():
        base.save_status(folder, state)

    def mark(label):
        with lock:
            entry = {'label': label, 'time_utc': base.utc_now(),
                     'elapsed_seconds': round(time.monotonic() - start, 6)}
            state['markers'].append(entry)
            with (folder / 'markers.jsonl').open('a', encoding='utf-8') as f:
                f.write(json.dumps(entry) + '\n')
            save()
        print('MARK:', label, entry['time_utc'], flush=True)

    def hotkeys():
        user32 = ctypes.WinDLL('user32', use_last_error=True)
        user32.RegisterHotKey.argtypes = [w.HWND, ctypes.c_int, w.UINT, w.UINT]
        user32.RegisterHotKey.restype = w.BOOL
        user32.UnregisterHotKey.argtypes = [w.HWND, ctypes.c_int]
        user32.GetMessageW.argtypes = [ctypes.POINTER(w.MSG), w.HWND, w.UINT, w.UINT]
        user32.GetMessageW.restype = w.BOOL
        hotkey_tid[0] = ctypes.windll.kernel32.GetCurrentThreadId()
        definitions = {1: (0x77, 'deposit'), 2: (0x78, 'withdraw'), 3: (0x79, 'stop')}
        registered = []
        try:
            for ident, (key, label) in definitions.items():
                ok = bool(user32.RegisterHotKey(None, ident, 0x4003, key))
                with lock:
                    state['hotkeys'][label] = ok
                    save()
                if ok:
                    registered.append(ident)
            msg = w.MSG()
            while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                if msg.message == 0x0312 and msg.wParam in definitions:
                    label = definitions[msg.wParam][1]
                    mark(label)
                    if label == 'stop':
                        stop.set()
                        dll.WinDivertShutdown(handle, 1)
                        break
        finally:
            for ident in registered:
                user32.UnregisterHotKey(None, ident)

    def watcher():
        try:
            while not stop.wait(0.25):
                if (folder / 'stop.flag').exists() or time.monotonic() - start >= args.seconds:
                    break
                current = psutil.Process(args.pid)
                if current.create_time() != identity:
                    raise RuntimeError('Target identity changed')
                for label in ('deposit', 'withdraw'):
                    source = folder / ('mark-' + label + '.flag')
                    if source.exists():
                        source.unlink()
                        mark(label)
                with lock:
                    state['elapsed_seconds'] = round(time.monotonic() - start, 3)
                    state['updated_utc'] = base.utc_now()
                    save()
        except Exception as exc:
            with lock:
                state['watcher_error'] = repr(exc)
        finally:
            stop.set()
            dll.WinDivertShutdown(handle, 1)

    with lock:
        save()
    print('PASSIVE RAW CAPTURE READY. Target PID:', args.pid, flush=True)
    print('CTRL+ALT+F8: mark DEPOSIT, CTRL+ALT+F9: mark WITHDRAW, CTRL+ALT+F10: STOP.', flush=True)
    print('Mark immediately BEFORE each action in the game. No packets are altered or replayed.', flush=True)
    print('Local evidence folder:', folder, flush=True)
    monitor = threading.Thread(target=watcher, daemon=True)
    monitor.start()
    hk = threading.Thread(target=hotkeys, daemon=True)
    hk.start()
    buf = ctypes.create_string_buffer(65575)
    addr = base.Address()
    size = w.UINT()
    try:
        with (folder / 'traffic.pcap').open('wb') as pcap, (folder / 'payloads.jsonl').open('w', encoding='utf-8', buffering=1) as log:
            pcap.write(pcap_header())
            pcap.flush()
            sequence = 0
            while not stop.is_set():
                if not dll.WinDivertRecv(handle, buf, len(buf), ctypes.byref(size), ctypes.byref(addr)):
                    if stop.is_set():
                        break
                    raise ctypes.WinError(ctypes.get_last_error())
                raw = buf.raw[:size.value]
                meta = base.decode_packet(dll, raw)
                payload = extract_udp_payload(dll, raw)
                if meta is None or payload is None:
                    continue
                sequence += 1
                stamp = time.time()
                outbound = bool((addr.bits >> 17) & 1)
                hits = amount_candidates(payload, args.amount)
                meta.update(id=sequence, direction='out' if outbound else 'in',
                            time_utc=datetime.datetime.fromtimestamp(stamp, datetime.timezone.utc).isoformat(),
                            elapsed_seconds=round(time.monotonic() - start, 6),
                            payload_hex=payload.hex(), payload_sha256=hashlib.sha256(payload).hexdigest(),
                            amount_candidates=hits, kernel_timestamp=addr.timestamp)
                pcap.write(pcap_record(raw, stamp))
                pcap.flush()
                log.write(json.dumps(meta, separators=(',', ':')) + '\n')
                with lock:
                    state['out_packets' if outbound else 'in_packets'] += 1
                    if hits:
                        state['amount_candidate_packets'] += 1
    except KeyboardInterrupt:
        mark('console_interrupt')
    except Exception as exc:
        with lock:
            state['capture_error'] = repr(exc)
        raise
    finally:
        stop.set()
        dll.WinDivertShutdown(handle, 1)
        monitor.join(timeout=3)
        if hotkey_tid[0]:
            ctypes.windll.user32.PostThreadMessageW(hotkey_tid[0], 0x12, 0, 0)
        hk.join(timeout=2)
        dll.WinDivertClose(handle)
        with lock:
            state.update(state='failed' if 'capture_error' in state or 'watcher_error' in state else 'completed',
                         ended_utc=base.utc_now(), elapsed_seconds=round(time.monotonic() - start, 3))
            save()
        print('RAW CAPTURE FINISHED. No packets were sent or replayed.', flush=True)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
