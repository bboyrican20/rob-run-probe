"""One approved, unchanged UDP replay pair. Dry-run unless --send is explicit.
Preserves ENet sequence numbers/checksum/application bytes. No retries or new sequence forgery.
"""
import argparse
import ctypes
from ctypes import wintypes as w
import hashlib
import importlib.util
import json
import pathlib
import struct
import threading
import time

import psutil

ROOT = pathlib.Path(__file__).resolve().parent

def _module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

capture = _module('transaction_capture', ROOT / 'transaction_probe.py')
base = capture.base
enet = _module('enet_reader', ROOT / 'enet_reader.py')
APPROVED_IDS = (3319, 3632)
APPROVED_LABELS = ('laundering_put', 'laundering_take_dirty')
APPROVED_HASHES = ('09e246c04bca12a31baff77cb69c9c375f11ce9c084038ddbc70f918b301b97a',
                   '2c2114ec5debd333349f47a3f970289f26eb27ef17f9a0b5a6f983a519b14e5a')
SEND_FLAGS = 0x0008 | 0x0010  # SEND_ONLY | NO_INSTALL


def parse_pcap(data):
    if len(data) < 24:
        raise ValueError('Truncated PCAP header')
    magic, major, minor, zone, accuracy, snap, link = struct.unpack_from('<IHHIIII', data)
    if (magic, major, minor, link) != (0xa1b2c3d4, 2, 4, 101) or snap > 65575:
        raise ValueError('Unsupported PCAP format; expected untruncated LINKTYPE_RAW')
    offset = 24
    frames = []
    while offset < len(data):
        if len(data) - offset < 16:
            raise ValueError('Truncated PCAP record header')
        seconds, microseconds, size, original = struct.unpack_from('<IIII', data, offset)
        offset += 16
        if size != original or size > snap or offset + size > len(data):
            raise ValueError('Truncated/invalid PCAP frame')
        frames.append(data[offset:offset + size])
        offset += size
    return frames


def load_pair(folder):
    rows = [json.loads(x) for x in (folder / 'payloads.jsonl').read_text().splitlines()]
    frames = parse_pcap((folder / 'traffic.pcap').read_bytes())
    if len(frames) != len(rows):
        raise ValueError('PCAP and JSON records do not agree')
    dll = base.load_driver()
    result = []
    for ident, label, expected_hash in zip(APPROVED_IDS, APPROVED_LABELS, APPROVED_HASHES):
        row = next(r for r in rows if r['id'] == ident)
        raw = frames[ident - 1]
        payload = capture.extract_udp_payload(dll, raw)
        digest = hashlib.sha256(payload).hexdigest()
        if digest != expected_hash or row['payload_sha256'] != expected_hash:
            raise ValueError('Approved capture payload changed')
        meta = base.decode_packet(dll, raw)
        if row['direction'] != 'out' or meta['proto'] != 'UDP' or (meta['src'], meta['sport'], meta['dst'], meta['dport']) != ('192.168.1.37', 63382, '45.82.160.135', 36704):
            raise ValueError('Packet is outside the exact approved UDP flow')
        parsed = enet.parse_enet(payload)
        if len(parsed['commands']) != 1:
            raise ValueError('Batched messages are not eligible for this replay')
        command = parsed['commands'][0]
        if command['name'] != 'SEND_RELIABLE' or not command['application'] or command['application']['label'] != label:
            raise ValueError('Packet does not match the approved action')
        result.append({'id': ident, 'label': label, 'raw': raw, 'meta': meta,
                       'payload_sha256': digest, 'peer_id': parsed['peer_id'],
                       'session_id': parsed['session_id'], 'sequence': command['reliable_sequence'],
                       'captured_second': row['elapsed_seconds']})
    return result


def configure_send_api(dll):
    dll.WinDivertHelperCalcChecksums.argtypes = [ctypes.c_void_p, w.UINT, ctypes.POINTER(base.Address), ctypes.c_uint64]
    dll.WinDivertHelperCalcChecksums.restype = w.BOOL
    dll.WinDivertSend.argtypes = [w.HANDLE, ctypes.c_void_p, w.UINT, ctypes.POINTER(w.UINT), ctypes.POINTER(base.Address)]
    dll.WinDivertSend.restype = w.BOOL


def prepare_outbound(dll, raw):
    packet = ctypes.create_string_buffer(raw)
    address = base.Address()
    address.bits = 1 << 17  # Outbound; network layer and packet event are zero.
    before = capture.extract_udp_payload(dll, raw)
    if not dll.WinDivertHelperCalcChecksums(packet, len(raw), ctypes.byref(address), 0):
        raise RuntimeError('Could not calculate IP/UDP checksums')
    prepared = packet.raw[:len(raw)]
    if capture.extract_udp_payload(dll, prepared) != before:
        raise RuntimeError('Preparing network checksums changed UDP/application data')
    return prepared, address


def parse_args(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('capture', type=pathlib.Path)
    ap.add_argument('--send', action='store_true')
    return ap.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    pair = load_pair(args.capture)
    plan = [{k: v for k, v in p.items() if k not in ('raw', 'meta')} for p in pair]
    if not args.send:
        print(json.dumps({'mode': 'DRY RUN; zero packets sent', 'pair': plan,
                          'warning': 'Old ENet reliable sequences are preserved; duplicates may be ignored.'}, indent=2))
        return 0
    if not ctypes.windll.shell32.IsUserAnAdmin():
        raise RuntimeError('Explicit administrator approval required')
    source_state = json.loads((args.capture / 'status.json').read_text())
    process = psutil.Process(source_state['pid'])
    if process.name().lower() != 'rob run.exe' or process.create_time() != source_state['process_create_time']:
        raise RuntimeError('Target process identity no longer matches capture')
    if 63382 not in {c.laddr.port for c in process.net_connections(kind='udp') if c.laddr}:
        raise RuntimeError('Target no longer owns the original UDP socket')
    lock_file = args.capture / 'one-pair-replay-attempted.lock'
    # Reserve before any network effect. Never silently retry this pair after an interruption.
    with lock_file.open('x', encoding='utf-8') as f:
        f.write(json.dumps({'reserved_utc': base.utc_now(), 'pair': plan,
                            'consent': 'User selected Ready for one unchanged pair, with $24500 cash and empty laundering balance.'}, indent=2))
    output = args.capture / 'one-pair-replay-result.json'
    state = {'state': 'preflight', 'started_utc': base.utc_now(), 'pair': plan,
             'attempted_sends': [], 'wire_observations': [], 'server_acknowledgements': [],
             'game_effect': 'Not yet confirmed by the user', 'unchanged_enet_payload': True}
    guard = threading.RLock()
    stop = threading.Event()
    ready = threading.Event()
    dll = base.load_driver()
    configure_send_api(dll)
    sniff = send = None
    observer = None
    start = time.monotonic()
    expected = {p['payload_sha256']: p for p in pair}

    def save():
        temp = output.with_suffix('.tmp')
        temp.write_text(json.dumps(state, indent=2), encoding='utf-8')
        temp.replace(output)

    def observe():
        buf = ctypes.create_string_buffer(65575)
        addr = base.Address()
        length = w.UINT()
        try:
            while not stop.is_set():
                if not dll.WinDivertRecv(sniff, buf, len(buf), ctypes.byref(length), ctypes.byref(addr)):
                    if stop.is_set():
                        break
                    raise ctypes.WinError(ctypes.get_last_error())
                raw = buf.raw[:length.value]
                payload = capture.extract_udp_payload(dll, raw)
                parsed = enet.parse_enet(payload)
                outgoing = bool((addr.bits >> 17) & 1)
                now = time.monotonic()
                with guard:
                    if outgoing:
                        state['live_outgoing_peer'] = [parsed['peer_id'], parsed['session_id']]
                        ready.set()
                        digest = hashlib.sha256(payload).hexdigest()
                        if digest in expected:
                            state['wire_observations'].append({'packet_id': expected[digest]['id'],
                                'label': expected[digest]['label'], 'time_utc': base.utc_now(),
                                'elapsed_seconds': round(now - start, 6), 'payload_sha256': digest})
                    else:
                        for command in parsed['commands']:
                            if command['name'] == 'ACKNOWLEDGE' and command['acknowledged_sequence'] in (606, 607):
                                state['server_acknowledgements'].append({'sequence': command['acknowledged_sequence'],
                                    'time_utc': base.utc_now(), 'elapsed_seconds': round(now - start, 6)})
                    save()
        except Exception as exc:
            with guard:
                state['observer_error'] = repr(exc)
                save()
            ready.set()

    try:
        filt = capture.build_filter(63382, '45.82.160.135', 36704)
        sniff = dll.WinDivertOpen(filt.encode(), 0, 1000, base.PASSIVE_FLAGS)
        if sniff == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        observer = threading.Thread(target=observe, daemon=True)
        observer.start()
        if not ready.wait(5):
            raise RuntimeError('No live outgoing game traffic; aborting without sending')
        with guard:
            if 'observer_error' in state:
                raise RuntimeError(state['observer_error'])
            if state.get('live_outgoing_peer') != [pair[0]['peer_id'], pair[0]['session_id']]:
                raise RuntimeError('Current ENet peer/session differs from captured pair')
        send = dll.WinDivertOpen(b'false', 0, 1100, SEND_FLAGS)
        if send == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        delay = pair[1]['captured_second'] - pair[0]['captured_second']
        if not 1 <= delay <= 15:
            raise RuntimeError('Captured pair timing is outside the approved bounded test')
        print('ONE UNCHANGED REPLAY PAIR. No new ENet sequences or application fields.', flush=True)
        for index, packet in enumerate(pair):
            if index:
                time.sleep(delay)
            current = psutil.Process(source_state['pid'])
            if current.create_time() != source_state['process_create_time']:
                raise RuntimeError('Game process changed during replay; no further sends')
            with guard:
                if 'observer_error' in state or state.get('live_outgoing_peer') != [packet['peer_id'], packet['session_id']]:
                    raise RuntimeError('Live observer/session no longer matches; no further sends')
                entry = {'packet_id': packet['id'], 'label': packet['label'],
                         'phase': 'attempting', 'time_utc': base.utc_now(),
                         'sequence_preserved': packet['sequence'], 'payload_sha256': packet['payload_sha256']}
                state['attempted_sends'].append(entry)
                state['state'] = 'sending'
                save()
            raw, address = prepare_outbound(dll, packet['raw'])
            buf = ctypes.create_string_buffer(raw)
            sent = w.UINT()
            ok = bool(dll.WinDivertSend(send, buf, len(raw), ctypes.byref(sent), ctypes.byref(address)))
            error = ctypes.get_last_error() if not ok else None
            with guard:
                entry.update(phase='driver_accepted' if ok and sent.value == len(raw) else 'failed_or_uncertain',
                             driver_success=ok, driver_bytes=sent.value, expected_ip_bytes=len(raw), winerror=error)
                save()
            if not ok or sent.value != len(raw):
                raise RuntimeError('Driver send failed or was partial; never retry automatically')
            print(packet['label'], 'driver accepted', sent.value, 'IP bytes; sequence unchanged.', flush=True)
        time.sleep(3)
        with guard:
            state['state'] = 'completed'
            save()
    except Exception as exc:
        with guard:
            state['state'] = 'failed_or_uncertain'
            state['error'] = repr(exc)
            save()
        print('Replay stopped:', repr(exc), flush=True)
        return 1
    finally:
        stop.set()
        if sniff and sniff != ctypes.c_void_p(-1).value:
            dll.WinDivertShutdown(sniff, 1)
        if observer:
            observer.join(timeout=3)
        for handle in (send, sniff):
            if handle and handle != ctypes.c_void_p(-1).value:
                dll.WinDivertClose(handle)
        with guard:
            state['ended_utc'] = base.utc_now()
            state['elapsed_seconds'] = round(time.monotonic() - start, 6)
            save()
        print('Result:', output, flush=True)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
