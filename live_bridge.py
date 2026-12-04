"""Session-scoped genuine ENet request hold/edit/release broker.

Importing this module performs no driver loading, networking or packet sends.
"""
from __future__ import annotations
from pathlib import Path as _Path
_LIVE_DIR = _Path(__file__).resolve().parent / "live"


import copy
from collections import OrderedDict
import ctypes
from ctypes import wintypes as w
import datetime
import ipaddress
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import sys
import threading
import time
import uuid

from enet_checksum import recover_connect_id, repair_datagram, verify_datagram
from enet_reader import parse_enet
from message_wire import read_type_name
from rpc_envelope import decode_application, decode_request, replace_request_payload
from udp_packet_io import internet_checksum, parse_ipv4_udp, replace_udp_payload
from autoedit_policy import validate_autoedit_rule
from typed_values import values_match
import catalog_bridge
try:
    import live_state
except ModuleNotFoundError as exc:
    if exc.name != 'live_state':raise
    live_state = None
try:
    import experimental_wire as typed_wire
except ModuleNotFoundError as exc:
    if exc.name != 'experimental_wire':raise
    typed_wire = None

COMMANDS = frozenset(('laundering_put', 'laundering_take_dirty'))


def _body(data, command):
    start = command['offset'] + command['header_bytes']
    return data[start:start + command['data_length']]


def _parts(data, parsed):
    return [data[c['offset']:c['offset'] + c['header_bytes'] + c['data_length']]
            for c in parsed['commands']]


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def strict_json(data):
    def unique(pairs):
        out = {}
        for key, value in pairs:
            if key in out:
                raise ValueError('Duplicate JSON key')
            out[key] = value
        return out
    def invalid(value):
        raise ValueError('Nonfinite JSON number')
    return json.loads(data, object_pairs_hook=unique, parse_constant=invalid)


class FileIPC:
    """Append-only, bounded local IPC. No listening socket or web server."""
    def __init__(self, root, *, secure):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.secure = secure
        self.paths = {name: self.root/('bridge-' + name + ext)
                      for name, ext in (('requests', '.jsonl'), ('events', '.jsonl'), ('status', '.json'))}
        self.lock = threading.RLock()
        for path in self.paths.values():
            if path.is_symlink() or path.is_junction():
                raise ValueError('IPC paths must not be links or junctions')
            path.touch(exist_ok=True)
            secure(path)
        st = self.paths['requests'].stat()
        self.offset = st.st_size
        self.file_identity = (st.st_dev, st.st_ino)
        self.buffer = b''
        self.event_id = 0

    def poll(self):
        path = self.paths['requests']
        st = path.stat()
        if (st.st_dev, st.st_ino) != self.file_identity or st.st_size < self.offset:
            raise ValueError('Request stream truncated or replaced; refusing replay')
        with path.open('rb') as stream:
            stream.seek(self.offset)
            chunk = stream.read(262144)
        self.offset += len(chunk)
        self.buffer += chunk
        lines = self.buffer.split(b'\n')
        self.buffer = lines.pop()
        if len(self.buffer) > 16384 or any(len(line) > 16384 for line in lines):
            raise ValueError('IPC request exceeds 16 KiB bound')
        out = []
        for line in lines:
            if line.strip():
                try:
                    value = strict_json(line.decode('utf-8'))
                    if not isinstance(value, dict):
                        raise ValueError('Request must be an object')
                    out.append(value)
                except (ValueError, UnicodeError) as exc:
                    self.event({'type': 'request-result', 'id': None, 'op': None, 'ok': False,
                                'error': 'Invalid JSON request: ' + str(exc)})
        return out

    def event(self, value):
        with self.lock:
            self.event_id += 1
            value = {**value, 'event_id': self.event_id, 'time_utc': utc_now()}
            with self.paths['events'].open('a', encoding='utf-8', buffering=1) as stream:
                stream.write(json.dumps(value, separators=(',', ':'), allow_nan=False) + '\n')

    def status(self, value):
        with self.lock:
            path = self.paths['status']
            temp = path.with_name(path.name + '.' + uuid.uuid4().hex + '.tmp')
            try:
                temp.touch(exist_ok=False)
                self.secure(temp)
                temp.write_text(json.dumps({**value, 'updated_utc': utc_now()}, indent=2, allow_nan=False), encoding='utf-8')
                deadline = time.monotonic() + 1.0
                while True:
                    try:
                        os.replace(temp, path)
                        break
                    except PermissionError:
                        if time.monotonic() >= deadline:
                            raise
                        time.sleep(0.01)
            finally:
                if temp.exists():
                    temp.unlink()


ROOT = Path(__file__).resolve().parent


def _load_expected_exe() -> str:
    cfg = ROOT / 'config.json'
    try:
        import json as _j
        v = _j.loads(cfg.read_text(encoding='utf-8')).get('game_exe', '')
        if v:
            return v
    except Exception:
        pass
    return 'C:/Program Files (x86)/Steam/steamapps/common/Rob Run/ROB RUN.exe'


EXPECTED_EXE = _load_expected_exe()


def _normalized_path(value):
    return str(value).replace('\\', '/').casefold()


def _read_json(path):
    # Windows may briefly deny reads while the collector atomically replaces
    # status.json. Retry that sharing/access race, never substitute stale data
    # or relax identity/heartbeat validation. Budget stays below the RPC timer.
    deadline = time.monotonic() + 0.5
    while True:
        try:
            if path.stat().st_size > 65536:
                raise ValueError('Session metadata exceeds bound')
            text = path.read_text(encoding='utf-8-sig')
            break
        except PermissionError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.01)
    return strict_json(text)


def read_session(root, *, now=None):
    root = Path(root).resolve()
    pointer = _read_json(root/'current.json')
    session = pointer.get('session_id')
    if not isinstance(session, str) or re.fullmatch(r'[A-Za-z0-9_-]{1,100}', session) is None:
        raise ValueError('Invalid capture session id')
    folder = root/'sessions'/session
    expected = {'capture_dir': folder, 'payload_path': folder/'payloads.jsonl', 'status_path': folder/'status.json'}
    for key, path in expected.items():
        if path.is_symlink() or path.is_junction() or Path(pointer[key]).resolve() != path.resolve():
            raise ValueError('Capture path escapes the current session')
    if folder.resolve() != root/'sessions'/session or (root/'sessions').is_symlink() or (root/'sessions').is_junction():
        raise ValueError('Capture session must not traverse links')
    state = _read_json(expected['status_path'])
    if state.get('session_id') != session or state.get('state') != 'capturing':
        raise ValueError('Current capture session is not actively capturing')
    age = (time.time() if now is None else now) - datetime.datetime.fromisoformat(state['updated_utc']).timestamp()
    if not 0 <= age <= 3.0:
        raise ValueError('Capture heartbeat stale or future-dated')
    if (type(state.get('pid')) is not int or state['pid'] <= 0
            or type(state.get('capture_pid')) is not int or state['capture_pid'] <= 0
            or type(state.get('process_create_time')) not in (int, float)
            or not 0 < state['process_create_time'] < float('inf')
            or _normalized_path(state.get('exe')) != _normalized_path(EXPECTED_EXE)):
        raise ValueError('Capture target identity does not match the authorized executable')
    return {**state, 'payload_path': expected['payload_path'], 'capture_dir': folder}


def learn_models(rows, identity, endpoints, *, now=None, max_age=10.0):
    """Derive keys only from fresh passive rows bound to this process/session.

    Require at least two distinct complete samples from each direction; recovery
    validates every selected sample and rejects ambiguous/no-common models.
    """
    now = time.time() if now is None else now
    groups = {}
    for row in rows:
        try:
            if (row.get('session_id') != identity['session_id'] or row.get('pid') != identity['pid']
                    or row.get('process_create_time') != identity['process_create_time']
                    or row.get('proto') != 'UDP' or row.get('ip_version') != 4
                    or row.get('direction') not in ('out', 'in')):
                continue
            stamp = datetime.datetime.fromisoformat(row['time_utc']).timestamp()
            if not 0 <= now - stamp <= max_age:
                continue
            src, dst = str(ipaddress.IPv4Address(row['src'])), str(ipaddress.IPv4Address(row['dst']))
            sp, dp = row['sport'], row['dport']
            if any(type(p) is not int or not 1 <= p <= 65535 for p in (sp, dp)):
                continue
            inbound = row['direction'] == 'in'
            flow = (dst, dp, src, sp) if inbound else (src, sp, dst, dp)
            if not any(e[0] == 'UDP' and e[2] == flow[1] and e[1] in ('0.0.0.0', flow[0])
                       and (not e[3] or (e[3], e[4]) == flow[2:]) for e in endpoints):
                continue
            data = bytes.fromhex(row['payload_hex'])
            parsed = parse_enet(data)
            peer = int.from_bytes(data[:2], 'big') & 0x3fff
            if parsed['peer_id'] == 0x0fff or any(c['command_id'] in (2, 3, 4) for c in parsed['commands']):
                continue
            group = groups.setdefault(flow, {'out': {}, 'in': {}})
            # Bound work even for a hostile spool. Latest 128 unique frames per direction.
            group[row['direction']][data] = peer
            if len(group[row['direction']]) > 128:
                group[row['direction']].pop(next(iter(group[row['direction']])))
        except (ValueError, KeyError, TypeError, OverflowError):
            continue
    models = {}
    for flow, directions in groups.items():
        if any(len(directions[d]) < 2 or len(set(directions[d].values())) != 1 for d in ('out', 'in')):
            continue
        samples = list(directions['out']) + list(directions['in'])
        try:
            recovered = recover_connect_id(samples)
        except ValueError:
            continue
        models[flow] = {**recovered, 'out_peer': next(iter(directions['out'].values())),
                        'in_peer': next(iter(directions['in'].values()))}
    return models


def select_gameplay_models(rows, identity, models, *, now=None):
    """Return every verified current flow once one gameplay/catalog message exists.

    The game uses more than one UDP tuple. Selecting only the tuple that carried
    the first qualifying message silently leaves the request-carrying tuple
    outside the WinDivert filter. Readiness is therefore evidence-gated, then
    the whole current verified model set is returned (up to build_filter's
    bound) so later requests on the other game flows are actually visible.
    """
    now = time.time() if now is None else now
    labels = {'battle_input', 'ack_update', 'laundering_put', 'laundering_take_dirty', 'laundering_take'}
    editable = catalog_bridge.editable_command_names()
    for row in rows:
        try:
            if (row.get('session_id') != identity['session_id'] or row.get('pid') != identity['pid']
                    or row.get('process_create_time') != identity['process_create_time']
                    or row.get('proto') != 'UDP' or row.get('ip_version') != 4
                    or row.get('direction') != 'out'):
                continue
            age = now - datetime.datetime.fromisoformat(row['time_utc']).timestamp()
            if not 0 <= age <= 120.0:
                continue
            flow = (row['src'], row['sport'], row['dst'], row['dport'])
            model = models.get(flow)
            if model is None:
                continue
            data = bytes.fromhex(row['payload_hex'])
            if (int.from_bytes(data[:2], 'big') & 0x3fff) != model['out_peer']:
                continue
            if not verify_datagram(data, bytes.fromhex(model['connect_id_hex']), model['checksum_byte_order']):
                continue
            parsed = parse_enet(data)
            matched = False
            for command in parsed['commands']:
                # Any outbound reliable application command proves the game is
                # live on this tuple and can supply an injection template. The
                # old gate demanded a "gameplay" label and only looked 3 s back,
                # so an idle-but-connected client (in the lobby, moving items)
                # never qualified and the broker sat in waiting_gameplay forever.
                if command.get('command_id') == 6 and command.get('channel') == 0:
                    matched = True
                    break
                label = (command.get('application') or {}).get('label')
                if label in labels or label in editable:
                    matched = True
                    break
                if command.get('command_id') != 6:
                    continue
                try:
                    name = read_type_name(_body(data, command))
                except (TypeError, ValueError):
                    name = None
                if name in editable:
                    matched = True
                    break
            if matched:
                return dict(models)
        except (ValueError, KeyError, TypeError, OverflowError):
            continue
    # No labelled gameplay row in the window. That does not mean the game is not
    # running: a client sitting in the lobby still emits anti-cheat and other
    # reliable commands, and any one of those is enough to build an injection
    # template. Bind every verified model instead of parking in waiting_gameplay
    # forever. The inject guard still refuses until a template actually exists,
    # so this cannot fire blind.
    return dict(models) if models else {}


def validate_target(identity, models, *, process=None, connections=None):
    """Read-only process/socket attestation; no PID-only packet filter is claimed."""
    import psutil
    import socket
    process = psutil.Process(identity['pid']) if process is None else process
    if (process.pid != identity['pid'] or process.create_time() != identity['process_create_time']
            or _normalized_path(process.exe()) != _normalized_path(EXPECTED_EXE)
            or _normalized_path(identity['exe']) != _normalized_path(EXPECTED_EXE)):
        raise ValueError('Target PID/create-time/executable identity changed')
    endpoints = [('UDP', c.laddr.ip, c.laddr.port, c.raddr.ip if c.raddr else '', c.raddr.port if c.raddr else 0)
                 for c in process.net_connections(kind='udp') if c.laddr and c.family == socket.AF_INET]
    connections = psutil.net_connections(kind='udp') if connections is None else connections
    for local, port, remote, rport in models:
        if not any(e[1] in ('0.0.0.0', local) and e[2] == port
                   and (not e[3] or (e[3], e[4]) == (remote, rport)) for e in endpoints):
            raise ValueError('Target no longer owns selected UDP tuple')
        for conn in connections:
            if (conn.laddr and conn.family == socket.AF_INET and conn.laddr.port == port
                    and conn.laddr.ip in ('0.0.0.0', local) and conn.pid != identity['pid']):
                raise ValueError('UDP ownership is ambiguous/shared with another process')
    return endpoints


def build_filter(flows):
    if not flows or len(flows) > 8:
        raise ValueError('One through eight verified IPv4 UDP tuples are required')
    clauses = []
    for local, port, remote, rport in sorted(flows):
        local = str(ipaddress.IPv4Address(local))
        remote = str(ipaddress.IPv4Address(remote))
        if any(type(v) is not int or not 1 <= v <= 65535 for v in (port, rport)):
            raise ValueError('Tuple ports must be exact integers in 1..65535')
        clauses.append(f'((outbound and ip.SrcAddr == {local} and udp.SrcPort == {port} '
                       f'and ip.DstAddr == {remote} and udp.DstPort == {rport}) or '
                       f'(inbound and ip.DstAddr == {local} and udp.DstPort == {port} '
                       f'and ip.SrcAddr == {remote} and udp.SrcPort == {rport}))')
    return 'ip and udp and (' + ' or '.join(clauses) + ')'


class NativeTransport:
    """Actual C API transport; construction/import alone never opens a handle."""
    def __init__(self, dll, base, models):
        self.dll, self.base = dll, base
        self.filter = build_filter(models)
        self.handle = None
        self.shutdown = False
        dll.WinDivertSend.argtypes = [w.HANDLE, ctypes.c_void_p, w.UINT, ctypes.POINTER(w.UINT), ctypes.POINTER(base.Address)]
        dll.WinDivertSend.restype = w.BOOL

    def open(self):
        if self.handle is not None:
            raise RuntimeError('Transport already open')
        handle = self.dll.WinDivertOpen(self.filter.encode('ascii'), 0, 500, 0x10)
        if handle in (None, 0, ctypes.c_void_p(-1).value):
            raise ctypes.WinError(ctypes.get_last_error())
        self.handle = handle

    def receive(self):
        buffer = ctypes.create_string_buffer(65575)
        address = self.base.Address()
        size = w.UINT()
        if not self.dll.WinDivertRecv(self.handle, buffer, len(buffer), ctypes.byref(size), ctypes.byref(address)):
            error = ctypes.get_last_error()
            if self.shutdown and error in (232, 995, 6):
                return None
            raise ctypes.WinError(error)
        if not 0 < size.value <= len(buffer):
            raise ValueError('Driver returned an invalid packet length')
        return buffer.raw[:size.value], bytes(address)

    def prepare(self, raw, address):
        from udp_packet_io import recalculate_checksums
        native = self.base.Address.from_buffer_copy(address)
        return recalculate_checksums(self.dll, raw, native)

    def send(self, raw, address):
        if self.handle is None:
            raise RuntimeError('Transport not open')
        native = self.base.Address.from_buffer_copy(address)
        try:
            view = parse_ipv4_udp(raw)
            ihl = view['ip_header_bytes']
            pseudo = raw[12:20] + bytes([0, 17]) + view['udp_bytes'].to_bytes(2, 'big')
            if internet_checksum(raw[:ihl]) == 0:
                native.bits |= 1 << 21
            if raw[ihl+6:ihl+8] != bytes(2) and internet_checksum(pseudo + raw[ihl:]) == 0:
                native.bits |= 1 << 23
        except ValueError:
            pass  # Unsupported packets pass through with their original metadata.
        buffer = ctypes.create_string_buffer(raw)
        size = w.UINT()
        if not self.dll.WinDivertSend(self.handle, buffer, len(raw), ctypes.byref(size), ctypes.byref(native)):
            raise ctypes.WinError(ctypes.get_last_error())
        if size.value != len(raw):
            raise RuntimeError('Native send returned a partial byte count')
        return size.value

    def shutdown_recv(self):
        if self.handle is not None and not self.shutdown:
            self.shutdown = True  # Publish intent before Recv can wake on NO_DATA.
            if not self.dll.WinDivertShutdown(self.handle, 1):
                self.shutdown = False
                raise ctypes.WinError(ctypes.get_last_error())

    def close(self):
        if self.handle is not None:
            if not self.dll.WinDivertClose(self.handle):
                raise ctypes.WinError(ctypes.get_last_error())
            self.handle = None


class SendUncertain(RuntimeError):
    """The native API may have accepted bytes; retry is not authorized."""


class LiveBridge:
    """Transport-independent packet state machine; runtime owns the driver."""
    def __init__(self, session_id, sender, models, *, prepare, emit=None, clock=time.monotonic, manual_hold=False):
        self.session_id = session_id
        self.sender = sender
        self.models = models
        self.prepare = prepare
        self.emit = emit or (lambda event: None)
        self.clock = clock
        if type(manual_hold) is not bool:
            raise ValueError('manual_hold must be a boolean')
        self.manual_hold = manual_hold
        self.lock = threading.RLock()
        self.mode = 'observing'
        self.failed = False
        self.holds = {}
        self.cache_limit = 256
        self.armed_commands = set()
        self.autoedit_rule = None
        self.catalog_rules = {}
        self.catalog_codec = None
        self.catalog_revision = 0
        self.hold_seconds = 3.0
        self.slots = {}
        self.forwarded_requests = OrderedDict()
        self.requests = {}
        self.codec = None
        self.stop_requested = False
        self.stop_deadline = None
        self.reason = 'Observing; arm explicitly to hold one genuine request'
        self.guard = lambda: None
        # -- origination (injection) state -------------------------------------
        # templates[flow] = (raw, address, header, last_client_sequence)
        self.templates = {}
        self.capture_counters = {}
        self.capture_sequences = {}
        # Templates must survive a respawn. Without this the broker can only inject
        # after the client happens to emit a reliable frame (up to 60 s), and never
        # at all while the client is idle - which is the "No outbound reliable
        # command observed on any flow yet" refusal that stalled dozens of attempts.
        self._load_templates()
        self._seed_counters_from_capture()
        # inject_offset[flow] = how many synthetic reliable slots were inserted.
        # Every later outbound reliable command is shifted by this amount and
        # every inbound ACK is shifted back, which is what keeps one injection
        # from colliding with the client's own next sequence.
        self.inject_offset = {}
        self.shift_counts = {}
        self.injected_count = 0
        # -- live state mirror --------------------------------------------------
        # The single anchoring point: connection counters, open-container mode and
        # the provenance-tagged inventory ledger. Fed by observed client traffic,
        # our own acked injections/edits, and operator anchors (the user can see
        # the inventory in game; the wire state stream is session-keyed). Helpers
        # read it from bridge-status.json instead of re-deriving port/sequence/
        # counter per attempt.
        self.state = live_state.LiveState(emit=self._event) if live_state is not None else None
        self._load_state()

    def _state_call(self, method, *args, **kwargs):
        """State tracking must never break forwarding; journal and continue."""
        if self.state is None:
            return None
        try:
            return getattr(self.state, method)(*args, **kwargs)
        except Exception as exc:
            try:
                self._event('state-error', method=method,
                            error=f'{type(exc).__name__}: {exc}')
            except Exception:
                pass
            return None

    def _decode(self, body):
        if self.codec is None:
            return None
        try:
            value = self.codec.decode_command(body)
            return value if isinstance(value, dict) else None
        except (ValueError, TypeError, KeyError, OverflowError):
            return None

    def _send(self, raw, address, *, effect=False):
        if effect:
            self.guard()
        try:
            sent = self.sender(raw, address)
            if type(sent) is not int or sent != len(raw):
                raise RuntimeError('Native send failed, was partial, or returned no exact byte count')
        except Exception as exc:
            self.mode = 'failed'
            self.failed = True
            self.armed_commands.clear()
            self.autoedit_rule = None
            self.catalog_rules.clear()
            self.reason = 'Send uncertain; no automatic retry: ' + str(exc)
            self.stop_requested = True
            deadline = self.clock() + 10.0
            self.stop_deadline = deadline if self.stop_deadline is None else min(self.stop_deadline, deadline)
            try:
                self._event('send-uncertain', error=self.reason)
            except Exception as journal_error:
                self.reason += '; event journal unavailable: ' + str(journal_error)
            raise SendUncertain(self.reason) from exc

    def _event(self, kind, **data):
        self.emit({'type': kind, 'session_id': self.session_id, **data})

    def _frame(self, raw, address, header, parts, model):
        self.guard()
        data = repair_datagram(header + b''.join(parts), bytes.fromhex(model['connect_id_hex']), model['checksum_byte_order'])
        if not verify_datagram(data, bytes.fromhex(model['connect_id_hex']), model['checksum_byte_order']):
            raise ValueError('Repaired ENet checksum failed validation')
        result = self.prepare(replace_udp_payload(raw, data), copy.deepcopy(address))
        view = parse_ipv4_udp(result)
        ihl = view['ip_header_bytes']
        pseudo = result[12:20] + bytes([0, 17]) + view['udp_bytes'].to_bytes(2, 'big')
        if (view['payload'] != data or internet_checksum(result[:ihl]) != 0
                or result[ihl+6:ihl+8] == bytes(2) or internet_checksum(pseudo + result[ihl:]) != 0):
            raise ValueError('Prepared IPv4/UDP checksum or payload failed independent verification')
        return result

    def _lookup(self, view):
        key = (view['src'], view['sport'], view['dst'], view['dport'])
        if key in self.models:
            return key, self.models[key], False
        reverse = (view['dst'], view['dport'], view['src'], view['sport'])
        if reverse in self.models:
            return reverse, self.models[reverse], True
        return None, None, False

    def _request_keys(self, flow, payload, parsed):
        return {index: (self.session_id, flow, command['channel'], command['reliable_sequence'],
                        hashlib.sha256(_body(payload, command)).digest())
                for index, command in enumerate(parsed['commands'])
                if command['command_id'] == 6 and command['channel'] == 0
                and len(_body(payload, command)) >= 5 and _body(payload, command)[0] == 1}

    def _remember_forwarded(self, keys):
        for key in keys:
            self.forwarded_requests[key] = None
            self.forwarded_requests.move_to_end(key)
        while len(self.forwarded_requests) > 4096:
            self.forwarded_requests.popitem(last=False)

    def seed_forwarded(self, rows, identity):
        """Do not re-hold requests already visible before the active handle."""
        for row in rows:
            try:
                if (row.get('session_id') != self.session_id or row.get('pid') != identity['pid']
                        or row.get('process_create_time') != identity['process_create_time']
                        or row.get('direction') != 'out' or row.get('proto') != 'UDP'):
                    continue
                flow = (row['src'], row['sport'], row['dst'], row['dport'])
                if flow not in self.models:
                    continue
                data = bytes.fromhex(row['payload_hex'])
                parsed = parse_enet(data)
                self._remember_forwarded(self._request_keys(flow, data, parsed).values())
            except (ValueError, KeyError, TypeError):
                continue

    def process(self, raw, address):
        with self.lock:
            try:
                view = parse_ipv4_udp(raw)
                flow, model, inbound = self._lookup(view)
                payload = view['payload']
                parsed = parse_enet(payload)
                valid = model and verify_datagram(payload, bytes.fromhex(model['connect_id_hex']), model['checksum_byte_order'])
                peer = int.from_bytes(payload[:2], 'big') & 0x3fff
                valid = valid and peer == model['in_peer' if inbound else 'out_peer']
                mutable_flags = {1: 1, 5: 0x85, 6: 0x86, 7: 7, 9: 0x49, 10: 0x8a, 11: 0x8b}
                valid = valid and all(mutable_flags.get(c['command_id']) == payload[c['offset']] for c in parsed['commands'])
            except ValueError:
                valid = False
            if not valid:
                self._send(raw, address)
                return
            if not inbound:
                last_sequence = 0
                observed_counter = 0
                for cmd in parsed['commands']:
                    if cmd['command_id'] == 6 and cmd['channel'] == 0:
                        last_sequence = cmd['reliable_sequence']
                        # The application counter lives in the command body, not at
                        # the frame level: bytes 1..5 of the application payload.
                        start = cmd['offset'] + cmd['header_bytes']
                        chunk = payload[start:start + cmd['data_length']]
                        if len(chunk) >= 5 and chunk[0] == 1:
                            observed_counter = int.from_bytes(chunk[1:5], 'little')
                if last_sequence:
                    # Keep the MAXIMUM observed, not merely the latest frame's. Frames
                    # can be observed out of order, and a template whose baseline lags
                    # the client's real sequence produces an injection the server
                    # treats as old and discards.
                    previous = self.templates.get(flow)
                    app_counter = observed_counter
                    if previous is not None:
                        if previous[3] > last_sequence:
                            last_sequence = previous[3]
                        if len(previous) > 4 and previous[4] > app_counter:
                            app_counter = previous[4]
                    self.templates[flow] = (bytes(raw), copy.deepcopy(address),
                                            payload[:parsed['header_bytes']], last_sequence,
                                            app_counter)
                    self._persist_templates()
                shift = self.inject_offset.get(flow, 0)
                if shift:
                    try:
                        raw, payload, parsed = self._shift_outbound(raw, address, model, payload, parsed, shift)
                    except ValueError as exc:
                        self.failed = True
                        self.mode = 'failed'
                        self.reason = 'Injection offset shift failed; session may desynchronise: ' + str(exc)
                        self._event('shift-failed', error=self.reason, disconnect_risk=True)
                        self._send(raw, address)
                        return
                # Feed the live state mirror AFTER any shift, so pending commands
                # are keyed by the application counter the server will ack.
                for cmd in parsed['commands']:
                    if cmd['command_id'] != 6 or cmd['channel'] != 0:
                        continue
                    chunk = _body(payload, cmd)
                    if len(chunk) < 5 or chunk[0] != 1:
                        continue
                    try:
                        name = read_type_name(chunk)
                    except (TypeError, ValueError):
                        name = None
                    self._state_call(
                        'observe_outbound', flow, cmd['reliable_sequence'],
                        int.from_bytes(chunk[1:5], 'little'), name,
                        self._decode(chunk) if name == 'inventory_move' else None,
                        'client',
                        entity=live_state.entity_from_body(chunk) if live_state is not None else None)
            if inbound:
                inbound_shift = self.inject_offset.get(flow, 0)
                if inbound_shift:
                    try:
                        raw = self._deshift_inbound_acks(raw, address, model, payload, parsed, inbound_shift)
                        self.shift_counts['in'] = self.shift_counts.get('in', 0) + 1
                    except ValueError as exc:
                        self._event('shift-failed', direction='in', error=str(exc), disconnect_risk=True)
                self._send(raw, address)
                for cmd in parsed['commands']:
                    if cmd['command_id'] == 6 and cmd['channel'] == 0:
                        try:
                            rpc = decode_application(_body(payload, cmd), direction='in', channel=0, command_id=6)
                        except ValueError:
                            rpc = None
                        if rpc and rpc.kind in ('server_ack', 'server_fail'):
                            # Acceptance readout for the state mirror: the reply id
                            # equals the application counter, so every acked pending
                            # move is applied to the ledger here, in real time.
                            if self._state_call('observe_ack', rpc.request_id,
                                                rpc.kind == 'server_ack') is not None:
                                self._persist_state()
                            matches = [h for h in self.holds.values() if h['flow'] == flow
                                       and h['application_request_id'] == rpc.request_id]
                            if len(matches) == 1 and matches[0]['rpc_status'] == 'pending':
                                matched = matches[0]
                                matched['rpc_status'] = 'ack' if rpc.kind == 'server_ack' else 'fail'
                                if matched['state'] == 'held':
                                    matched['state'] = 'abandoned'
                                    self.failed = True
                                    self.mode = 'failed'
                                    self.armed_commands.clear()
                                    self.reason = 'Exact RPC response arrived while held: request already escaped/completed; late release refused'
                                    self.stop_requested = True
                                    self.stop_deadline = self.clock()
                                self._event('rpc-' + matched['rpc_status'], token=matched['token'],
                                            application_request_id=rpc.request_id, application_success=None,
                                            note='Exact application response correlation, not visible gameplay proof')
                    token = self.slots.get((flow, 0, cmd.get('acknowledged_sequence')))
                    item = self.holds.get(token)
                    if (item and item['state'] in ('released', 'uncertain') and cmd['command_id'] == 1
                            and payload[cmd['offset']] == 1
                            and cmd['reliable_sequence'] == cmd['acknowledged_sequence']
                            and cmd['acknowledged_sent_time'] in item['sent_times']):
                        item['state'] = 'acknowledged'
                        self._event('ack', token=token, transport_only=True)
                return
            parts = _parts(payload, parsed)
            header = payload[:parsed['header_bytes']]
            suppressed = set()
            request_keys = self._request_keys(flow, payload, parsed)
            rewritten = []
            seen_identity = set()
            for index, cmd in enumerate(parsed['commands']):
                slot = (flow, cmd['channel'], cmd['reliable_sequence'])
                token = self.slots.get(slot)
                item = self.holds.get(token)
                if (item and cmd['command_id'] == 6 and item['state'] in ('held', 'released', 'uncertain')
                        and _body(payload, cmd).hex() != item['body_hex']):
                    self.failed = True
                    self.mode = 'failed'
                    self.armed_commands.clear()
                    self.reason = 'Ambiguous request identity in a live reliable slot; edit abandoned, original frame passed unchanged'
                    item['state'] = 'abandoned'
                    self._send(raw, address)
                    self._event('request-conflict', token=token, error=self.reason, disconnect_risk=True)
                    return
                if item and _body(payload, cmd).hex() == item['body_hex']:
                    seen_identity.add(index)
                    if item['state'] in ('held', 'uncertain', 'expired') or item.get('suppress_until_detach') or (self.failed and item['edited']):
                        suppressed.add(index)
                    elif item['state'] == 'released':
                        body = bytes.fromhex(item['released_body_hex'])
                        parts[index] = struct.pack('!BBHH', 0x86, item['channel'], item['sequence'], len(body)) + body
                        rewritten.append(token)
            eligible = []
            for index, cmd in enumerate(parsed['commands']):
                body = _body(payload, cmd)
                label = (cmd.get('application') or {}).get('label')
                if (index not in seen_identity and request_keys.get(index) not in self.forwarded_requests
                        and cmd['command_id'] == 6 and cmd['channel'] == 0
                        and payload[cmd['offset']] == 0x86 and parsed['has_sent_time']
                        and label in self.armed_commands and len(body) >= 13 and body[0] == 1):
                    eligible.append((index, cmd, body, label))
            if self.catalog_rules:
                catalog_eligible = []
                for index, cmd in enumerate(parsed['commands']):
                    body = _body(payload, cmd)
                    if (index in seen_identity or request_keys.get(index) in self.forwarded_requests
                            or cmd['command_id'] != 6 or cmd['channel'] != 0
                            or payload[cmd['offset']] != 0x86 or not parsed['has_sent_time']
                            or len(body) < 14 or body[0] != 1):
                        continue
                    try:
                        name = read_type_name(body)
                    except (TypeError, ValueError):
                        name = None
                    if name in self.catalog_rules:
                        catalog_eligible.append((index, cmd, body, name))
                if catalog_eligible:
                    self._catalog_forward(raw, address, flow, model, payload, parsed,
                                          catalog_eligible, request_keys, parts, suppressed, rewritten)
                    return
                if suppressed or rewritten:
                    self._forward_cached(raw, address, header, parts, model, parsed,
                                         request_keys, suppressed, rewritten)
                    return
                # Commands without a saved rule pass through unchanged.
                self._send(raw, address)
                self._remember_forwarded(request_keys.values())
                return
            if eligible and self.autoedit_rule is not None:
                self._auto_forward(raw, address, flow, model, payload, parsed, eligible,
                                   request_keys, parts, suppressed, rewritten)
                return
            if suppressed or rewritten:
                self._forward_cached(raw, address, header, parts, model, parsed,
                                     request_keys, suppressed, rewritten)
                return
            if not self.armed_commands:
                self._send(raw, address)
                self._remember_forwarded(request_keys.values())
                return
            if len(eligible) != 1:
                self._send(raw, address)
                self._remember_forwarded(request_keys.values())
                return
            index, cmd, body, label = eligible[0]
            parts = _parts(payload, parsed)
            header = payload[:parsed['header_bytes']]
            held_raw = self._frame(raw, address, header, [parts[index]], model)
            token = uuid.uuid4().hex
            staged = {'token': token, 'session_id': self.session_id, 'command': label, 'body_hex': body.hex(),
                'original_payload_sha256': hashlib.sha256(payload).hexdigest(),
                'payload_hex': payload.hex(), 'sequence': cmd['reliable_sequence'],
                'app_counter': int.from_bytes(body[1:5], 'little'), 'channel': 0,
                'application_request_id': decode_request(body).request_id, 'rpc_status': 'pending',
                'raw': held_raw, 'address': copy.deepcopy(address), 'flow': flow,
                'deadline': self.clock() + self.hold_seconds, 'held_at': self.clock(), 'state': 'held',
                'decoded': self._decode(body), 'sent_times': set(), 'edited': False}
            rest = [part for i, part in enumerate(parts) if i != index]
            if rest:
                self._send(self._frame(raw, address, header, rest, model), address, effect=True)
                self._remember_forwarded(key for i, key in request_keys.items() if i != index)
            self.holds[token] = staged
            self.slots[(flow, cmd['channel'], cmd['reliable_sequence'])] = token
            self.armed_commands.clear()
            self.mode = 'observing'
            self._event('held', **self._public(staged))

    def _forward_cached(self, raw, address, header, parts, model, parsed, request_keys, suppressed, rewritten):
        rest = [part for index, part in enumerate(parts) if index not in suppressed]
        if not rest:
            return
        staged_retries = {token: copy.deepcopy(self.holds[token]) for token in rewritten}
        for item in staged_retries.values():
            item['sent_times'].add(parsed['sent_time'])
        prepared = self._frame(raw, address, header, rest, model)
        try:
            self._send(prepared, address, effect=True)
        except SendUncertain:
            for item in staged_retries.values():
                item['state'] = 'uncertain'
            self.holds.update(staged_retries)
            raise
        self.holds.update(staged_retries)
        self._remember_forwarded(key for index, key in request_keys.items() if index not in suppressed)

    def _auto_forward(self, raw, address, flow, model, payload, parsed, eligible,
                      request_keys, parts, suppressed, rewritten):
        """Admit all fresh matches together; cached retries retain their edits."""
        started = time.perf_counter()
        rule = copy.deepcopy(self.autoedit_rule)
        field_types = rule.get('field_types') or {}
        experimental = type(rule['edits'].get('amount')) is int and rule['edits']['amount'] < 0
        rows = []
        candidate_parts = list(parts)
        try:
            slot_identities = {}
            for key in request_keys.values():
                if slot_identities.setdefault(key[:-1], key[-1]) != key[-1]:
                    raise ValueError('Ambiguous request identity in a batched reliable slot')
            unique = {}
            duplicate_indexes = {}
            for entry in eligible:
                key = request_keys[entry[0]]
                unique.setdefault(key, entry)
                duplicate_indexes.setdefault(key, []).append(entry[0])
            # A one-shot rule consumes the first new logical request, not a retry.
            selected = list(unique.values())
            if not rule['continuous']:
                selected = selected[:1]
            for index, cmd, body, label in selected:
                before = self._decode(body)
                if before is None or before.get('command') != rule['command']:
                    raise ValueError('Arriving command does not match the parsed rule schema')
                if field_types:
                    if typed_wire is None:raise ValueError('Automatic type override codec is unavailable')
                    replacement = typed_wire.encode_typed_command(body,rule['edits'],field_types)
                    after = typed_wire.decode_typed_command(replacement,field_types)
                else:
                    encoder = getattr(self.codec,'encode_experimental_command' if experimental else 'encode_command',None)
                    decoder = getattr(self.codec,'decode_experimental_command' if experimental else 'decode_command',None)
                    if not callable(encoder) or not callable(decoder):
                        raise ValueError('Requested encoding mode is unavailable; restart the updated bridge')
                    replacement = encoder(body, rule['edits'])
                    after = decoder(replacement)
                native_after = self._decode(replacement)
                name_bytes = before['command'].encode('utf-8')
                if (not isinstance(replacement, bytes) or len(replacement) < 13 + len(name_bytes)
                        or replacement[:5] != body[:5]
                        or int.from_bytes(replacement[5:13],'little') & 0x1ff != len(name_bytes)
                        or replacement[13:13+len(name_bytes)] != body[13:13+len(name_bytes)]
                        or replace_request_payload(body, replacement[5:]) != replacement or after is None
                        or after.get('command') != before['command']):
                    raise ValueError('Encoder changed immutable request identity or envelope')
                for name, expected in rule['edits'].items():
                    field = after.get('arguments', {}).get(name)
                    actual = field.get('value') if isinstance(field, dict) else field
                    if not values_match(actual,expected):
                        raise ValueError('Auto-edit did not roundtrip parsed field: ' + name)
                rows.append((index, cmd, body, replacement, before, after, native_after))
            for index, cmd, body, replacement, before, after, native_after in rows:
                for target in duplicate_indexes[request_keys[index]]:
                    candidate_parts[target] = struct.pack('!BBHH', 0x86, cmd['channel'], cmd['reliable_sequence'], len(replacement)) + replacement
            payload_bytes = parsed['header_bytes'] + sum(len(part) for i, part in enumerate(candidate_parts) if i not in suppressed)
            if payload_bytes > 65535 - parse_ipv4_udp(raw)['ip_header_bytes'] - 8:
                raise ValueError('Auto-edit batch exceeds IPv4/UDP payload bound')
            for token, old in list(self.holds.items()):
                if len(self.holds) + len(rows) <= self.cache_limit:
                    break
                if old['state'] == 'acknowledged':
                    self.holds.pop(token)
                    slot = (old['flow'], old['channel'], old['sequence'])
                    if self.slots.get(slot) == token:
                        self.slots.pop(slot)
            if len(self.holds) + len(rows) > self.cache_limit:
                raise ValueError('Retransmission cache full; auto-edit disabled')
        except (ValueError, TypeError, KeyError, OverflowError) as exc:
            self.autoedit_rule = None
            self.armed_commands.clear()
            self.mode = 'observing'
            self.reason = 'Auto-edit disabled; original passed unchanged: ' + str(exc)
            if suppressed or rewritten:
                self._forward_cached(raw, address, payload[:parsed['header_bytes']], parts, model,
                                     parsed, request_keys, suppressed, rewritten)
            else:
                self._send(raw, address)
                self._remember_forwarded(request_keys.values())
            self._event('auto-edit-rejected', command=rule['command'], rule_id=rule['rule_id'],
                        error=str(exc), original_passed=True)
            return
        rest = [part for i, part in enumerate(candidate_parts) if i not in suppressed]
        prepared = self._frame(raw, address, payload[:parsed['header_bytes']], rest, model)
        staged_retries = {token: copy.deepcopy(self.holds[token]) for token in rewritten}
        for item in staged_retries.values():
            item['sent_times'].add(parsed['sent_time'])
        staged = {}
        for index, cmd, body, replacement, before, after, native_after in rows:
            token = uuid.uuid4().hex
            staged[token] = {'token': token, 'session_id': self.session_id, 'command': rule['command'],
                'body_hex': body.hex(), 'payload_hex': payload.hex(),
                'original_payload_sha256': hashlib.sha256(payload).hexdigest(),
                'sequence': cmd['reliable_sequence'], 'app_counter': int.from_bytes(body[1:5], 'little'),
                'channel': cmd['channel'], 'application_request_id': decode_request(body).request_id,
                'rpc_status': 'pending', 'raw': prepared, 'address': copy.deepcopy(address), 'flow': flow,
                'deadline': self.clock() + self.hold_seconds, 'held_at': self.clock(), 'state': 'held',
                'decoded': before, 'sent_times': {parsed['sent_time']}, 'edited': replacement != body,
                'released_body_hex': replacement.hex(), 'release_edits': copy.deepcopy(rule['edits']),
                'operation_mode': 'autoedit', 'rule_id': rule['rule_id']}
            self.slots[(flow, cmd['channel'], cmd['reliable_sequence'])] = token
        self.holds.update(staged)
        for item in staged.values():
            self._event('auto-edit-intent', token=item['token'], command=rule['command'], rule_id=rule['rule_id'],
                        original_body_sha256=hashlib.sha256(bytes.fromhex(item['body_hex'])).hexdigest(),
                        edited_body_sha256=hashlib.sha256(bytes.fromhex(item['released_body_hex'])).hexdigest())
        try:
            self._send(prepared, address, effect=True)
        except SendUncertain:
            for item in (*staged.values(), *staged_retries.values()):
                item['state'] = 'uncertain'
            self.holds.update(staged_retries)
            for token in staged:
                self._event('auto-edit-uncertain', token=token, command=rule['command'],
                            rule_id=rule['rule_id'], send_confirmed=False, delivery_uncertain=True)
            raise
        for item in staged.values():
            item['state'] = 'released'
        self.holds.update(staged_retries)
        self._remember_forwarded(key for i, key in request_keys.items() if i not in suppressed)
        if not rule['continuous']:
            self.autoedit_rule = None
            self.armed_commands.clear()
            self.mode = 'observing'
        edited_payload = parse_ipv4_udp(prepared)['payload']
        for token, row in zip(staged, rows):
            index, cmd, body, replacement, before, after, native_after = row
            self._event('auto-edit-forwarded', token=token, command=rule['command'], rule_id=rule['rule_id'],
                        continuous=rule['continuous'], original_body_hex=body.hex(), edited_body_hex=replacement.hex(),
                        original_payload_hex=payload.hex(), edited_payload_hex=edited_payload.hex(),
                        original_decoded=before, edited_decoded=after, native_decoded=native_after,
                        encoding_mode='experimental-typed' if field_types else 'experimental-signed32' if experimental else 'native',
                        field_types=copy.deepcopy(field_types), edited=staged[token]['edited'],
                        latency_ms=(time.perf_counter()-started)*1000, send_confirmed=True,
                        application_execution_verified=False)
        # The ledger must apply the EDITED arguments; the application counter is
        # preserved by the edit, so the server's ack still matches the pending entry.
        for index, cmd, body, replacement, before, after, native_after in rows:
            self._state_call('update_pending', int.from_bytes(replacement[1:5], 'little'),
                             after, 'edited')
        self._persist_state()

    def _catalog_forward(self, raw, address, flow, model, payload, parsed, eligible,
                         request_keys, parts, suppressed, rewritten):
        """Edit every matching catalog command in one arrival, then admit once."""
        started = time.perf_counter()
        rules = copy.deepcopy(self.catalog_rules)
        rows = []
        candidate_parts = list(parts)
        try:
            slot_identities = {}
            for key in request_keys.values():
                if slot_identities.setdefault(key[:-1], key[-1]) != key[-1]:
                    raise ValueError('Ambiguous request identity in a batched reliable slot')
            unique = {}
            duplicate_indexes = {}
            for entry in eligible:
                key = request_keys[entry[0]]
                unique.setdefault(key, entry)
                duplicate_indexes.setdefault(key, []).append(entry[0])
            if self.catalog_codec is None:
                raise ValueError('Catalog edit codec unavailable; restart the updated bridge')
            for index, cmd, body, name in unique.values():
                rule = rules.get(name)
                if rule is None:
                    continue
                replacement, before, after = catalog_bridge.encode_rule(body, rule)
                if before.get('command') != name or after.get('command') != name:
                    raise ValueError('Catalog command identity changed for ' + name)
                for field, expected in rule['edits'].items():
                    argument = (after.get('arguments') or {}).get(field)
                    actual = argument.get('value') if isinstance(argument, dict) else None
                    if not values_match(actual, expected):
                        raise ValueError('Catalog edit did not roundtrip field: ' + field)
                rows.append((index, cmd, body, replacement, before, after, rule))
            if not rows:
                raise ValueError('No eligible saved catalog rule matched this arrival')
            for index, cmd, body, replacement, before, after, rule in rows:
                for target in duplicate_indexes[request_keys[index]]:
                    candidate_parts[target] = struct.pack(
                        '!BBHH', 0x86, cmd['channel'], cmd['reliable_sequence'], len(replacement)) + replacement
            payload_bytes = parsed['header_bytes'] + sum(
                len(part) for i, part in enumerate(candidate_parts) if i not in suppressed)
            if payload_bytes > 65535 - parse_ipv4_udp(raw)['ip_header_bytes'] - 8:
                raise ValueError('Catalog edit batch exceeds IPv4/UDP payload bound')
            for token, old in list(self.holds.items()):
                if len(self.holds) + len(rows) <= self.cache_limit:
                    break
                if old['state'] == 'acknowledged':
                    self.holds.pop(token)
                    slot = (old['flow'], old['channel'], old['sequence'])
                    if self.slots.get(slot) == token:
                        self.slots.pop(slot)
            if len(self.holds) + len(rows) > self.cache_limit:
                raise ValueError('Retransmission cache full; catalog edit disabled')
        except (catalog_bridge.CatalogEditError, ValueError, TypeError, KeyError, OverflowError) as exc:
            self.catalog_rules.clear()
            self.autoedit_rule = None
            self.armed_commands.clear()
            self.mode = 'observing'
            self.reason = 'Catalog edit disabled; original passed unchanged: ' + str(exc)
            if suppressed or rewritten:
                self._forward_cached(raw, address, payload[:parsed['header_bytes']], parts, model,
                                     parsed, request_keys, suppressed, rewritten)
            else:
                self._send(raw, address)
                self._remember_forwarded(request_keys.values())
            self._event('catalog-edit-rejected', error=str(exc), original_passed=True)
            return
        rest = [part for i, part in enumerate(candidate_parts) if i not in suppressed]
        prepared = self._frame(raw, address, payload[:parsed['header_bytes']], rest, model)
        staged_retries = {token: copy.deepcopy(self.holds[token]) for token in rewritten}
        for item in staged_retries.values():
            item['sent_times'].add(parsed['sent_time'])
        staged = {}
        for index, cmd, body, replacement, before, after, rule in rows:
            token = uuid.uuid4().hex
            try:
                request_id = decode_request(body).request_id
            except (ValueError, TypeError):
                request_id = None
            staged[token] = {'token': token, 'session_id': self.session_id, 'command': rule['command'],
                'body_hex': body.hex(), 'payload_hex': payload.hex(),
                'original_payload_sha256': hashlib.sha256(payload).hexdigest(),
                'sequence': cmd['reliable_sequence'], 'app_counter': int.from_bytes(body[1:5], 'little'),
                'channel': cmd['channel'], 'application_request_id': request_id,
                'rpc_status': 'pending', 'raw': prepared, 'address': copy.deepcopy(address), 'flow': flow,
                'deadline': self.clock() + self.hold_seconds, 'held_at': self.clock(), 'state': 'held',
                'decoded': before, 'sent_times': {parsed['sent_time']}, 'edited': replacement != body,
                'released_body_hex': replacement.hex(), 'release_edits': copy.deepcopy(rule['edits']),
                'operation_mode': 'catalog', 'rule_id': self.catalog_revision}
            self.slots[(flow, cmd['channel'], cmd['reliable_sequence'])] = token
        self.holds.update(staged)
        for item in staged.values():
            self._event('catalog-edit-intent', token=item['token'], command=item['command'],
                        rule_id=self.catalog_revision,
                        original_body_sha256=hashlib.sha256(bytes.fromhex(item['body_hex'])).hexdigest(),
                        edited_body_sha256=hashlib.sha256(bytes.fromhex(item['released_body_hex'])).hexdigest())
        try:
            self._send(prepared, address, effect=True)
        except SendUncertain:
            for item in (*staged.values(), *staged_retries.values()):
                item['state'] = 'uncertain'
            self.holds.update(staged_retries)
            for token in staged:
                self._event('catalog-edit-uncertain', token=token, command=staged[token]['command'],
                            rule_id=self.catalog_revision, send_confirmed=False, delivery_uncertain=True)
            raise
        for item in staged.values():
            item['state'] = 'released'
        self.holds.update(staged_retries)
        self._remember_forwarded(key for i, key in request_keys.items() if i not in suppressed)
        edited_payload = parse_ipv4_udp(prepared)['payload']
        for token, row in zip(staged, rows):
            index, cmd, body, replacement, before, after, rule = row
            self._event('catalog-edit-forwarded', token=token, command=rule['command'],
                        rule_id=self.catalog_revision, original_body_hex=body.hex(),
                        edited_body_hex=replacement.hex(), original_payload_hex=payload.hex(),
                        edited_payload_hex=edited_payload.hex(), original_decoded=before,
                        edited_decoded=after, edited=staged[token]['edited'], send_confirmed=True,
                        latency_ms=(time.perf_counter()-started)*1000,
                        application_execution_verified=False)

    def _public(self, item):
        return {**{key: copy.deepcopy(value) for key, value in item.items()
                if key not in ('raw', 'address', 'flow', 'deadline', 'sent_times', 'held_at')},
                'hold_policy': 'manual' if self.manual_hold else 'bounded',
                'held_for_seconds': max(0.0, self.clock() - item.get('held_at', item['deadline'] - self.hold_seconds)),
                'deadline_warning': self.manual_hold and self.clock() >= item['deadline'],
                'expires_in_seconds': None if self.manual_hold else max(0.0, item['deadline'] - self.clock()),
                'application_deadline': 'Unknown; the client timeout continues while held'}

    def _expire(self, item):
        item['state'] = 'expired'
        self.failed = True
        self.mode = 'failed'
        self.armed_commands.clear()
        self.catalog_rules.clear()
        self.reason = 'Broker hold deadline expired; actual client pending deadline unknown. Request NOT sent; detach/client-retry/disconnect risk'
        self.stop_requested = True
        self.stop_deadline = self.clock()
        self._event('hold-timeout', token=item['token'], action='not sent; pending validity unknown', disconnect_risk=True)

    def _release(self, token, edits, *, acknowledge_deadline_risk=False):
        if type(acknowledge_deadline_risk) is not bool:
            raise ValueError('acknowledge_deadline_risk must be a boolean')
        if set(edits) - {'amount', 'slot', 'entity_id', 'entityId'} or any(type(v) is not int for v in edits.values()):
            raise ValueError('Only allowlisted integer arguments may be edited')
        item = self.holds[token]
        if item['session_id'] != self.session_id:
            raise ValueError('Source command session is no longer current')
        if item['state'] == 'held' and self.clock() >= item['deadline']:
            if self.manual_hold:
                if not acknowledge_deadline_risk:
                    raise ValueError('Still held, nothing sent. The game client deadline is unknown and not paused; explicitly acknowledge the late-delivery risk before submission.')
            else:
                self._expire(item)
                raise ValueError(self.reason)
        if item['state'] == 'uncertain':
            raise ValueError('Delivery uncertain; this token must not be retried')
        if item['state'] != 'held':
            if item.get('release_edits') != edits:
                raise ValueError('Token already released with different edits')
            return
        staged = copy.deepcopy(item)
        body = bytes.fromhex(item['body_hex'])
        replacement = body
        if edits:
            if self._decode(body) is None:
                raise ValueError('Proven semantic codec unavailable for this command')
            replacement = self.codec.encode_command(body, edits)
            if (not isinstance(replacement, bytes) or len(replacement) != len(body)
                    or replacement[:6] != body[:6] or replacement[13:] != body[13:]
                    or replace_request_payload(body, replacement[5:]) != replacement
                    or self._decode(replacement) is None):
                raise ValueError('Codec changed immutable request identity or envelope')
            decoded_after = self._decode(replacement)
            for name, expected in edits.items():
                field = decoded_after.get('arguments', {}).get(name)
                actual = field.get('value') if isinstance(field, dict) else field
                if type(actual) is not int or actual != expected:
                    raise ValueError('Semantic encoder did not roundtrip the exact requested integer argument: ' + name)
        payload = parse_ipv4_udp(item['raw'])['payload']
        parsed = parse_enet(payload)
        command = struct.pack('!BBHH', 0x86, item['channel'], item['sequence'], len(replacement)) + replacement
        staged['raw'] = self._frame(item['raw'], item['address'], payload[:parsed['header_bytes']], [command], self.models[item['flow']])
        staged['release_edits'] = copy.deepcopy(edits)
        staged['released_body_hex'] = replacement.hex()
        staged['edited'] = replacement != body
        staged['state'] = 'released'
        staged['sent_times'].add(parsed['sent_time'])
        try:
            self._send(staged['raw'], staged['address'], effect=True)
        except SendUncertain:
            staged['state'] = 'uncertain'
            self.holds[token] = staged
            raise
        self.holds[token] = staged
        if edits:
            # A released edit keeps the original application counter; point the
            # pending ledger entry at the edited arguments before the ack arrives.
            self._state_call('update_pending', item['app_counter'],
                             self._decode(replacement), 'edited')
            self._persist_state()
        self._event('released', token=token, edited=staged['edited'], checksum_valid=True,
                    resulting_body_hex=replacement.hex(), resulting_body_sha256=hashlib.sha256(replacement).hexdigest(),
                    decoded=self._decode(replacement), application_execution_verified=False)

    def _seed_templates_from_capture(self, max_bytes=8_000_000):
        """Establish a baseline from already-recorded frames.

        Waiting for a live frame means the broker starts with `last_sequence = 0` on a
        fresh port, and every injection then reuses the same low sequence - a duplicate
        the server discards. Reading the tail of the capture gives the real maximum
        immediately.
        """
        try:
            cur = json.loads((_LIVE_DIR / 'current.json').read_text(encoding='utf-8'))
            path = Path(str(cur['payload_path']).replace('/', '\\'))
            size = path.stat().st_size
            with path.open('rb') as fh:
                fh.seek(max(0, size - max_bytes))
                raw_bytes = fh.read()
        except (OSError, ValueError, KeyError):
            return 0
        best = {}
        for line in raw_bytes.decode('utf-8', 'replace').splitlines():
            try:
                rec = json.loads(line)
            except Exception:
                continue
            if rec.get('direction') != 'out':
                continue
            blob = rec.get('payload_hex')
            if not blob:
                continue
            try:
                data = bytes.fromhex(blob)
                parsed = parse_enet(data, checksum_bytes=4)
            except Exception:
                continue
            for cmd in parsed['commands']:
                if cmd['command_id'] != 6 or cmd['channel'] != 0:
                    continue
                flow = (rec.get('src'), rec.get('sport'), rec.get('dst'), rec.get('dport'))
                if flow not in self.models:
                    break
                seq = cmd['reliable_sequence']
                if seq > best.get(flow, -1):
                    best[flow] = seq
                break
        seeded = 0
        for flow, seq in best.items():
            if flow in self.templates and self.templates[flow][3] >= seq:
                continue
            address = self.models[flow].get('address') if isinstance(self.models[flow], dict) else None
            if address is None:
                continue
            self.templates[flow] = (b'', tuple(address), b'', seq)
            seeded += 1
        if seeded:
            self._event('templates-seeded', count=seeded,
                        sequences={str(k): v for k, v in best.items()})
        return seeded

    def _refresh_baseline(self, flow, max_bytes=2_500_000):
        """Re-read the newest sequence and app counter for THIS flow from the capture.

        Seeding at startup goes stale within seconds: the client reconnects on new
        ports and its application counter advances on every message. Injecting with a
        baseline even a few messages behind means the server sees an old id and drops
        the command without a reply.
        """
        try:
            cur = json.loads((_LIVE_DIR / 'current.json').read_text(encoding='utf-8'))
            path = Path(str(cur['payload_path']).replace('/', '\\'))
            size = path.stat().st_size
            with path.open('rb') as fh:
                fh.seek(max(0, size - max_bytes))
                blob = fh.read()
        except (OSError, ValueError, KeyError):
            return
        best_seq = self.capture_sequences.get(flow, -1)
        best_counter = self.capture_counters.get(flow, -1)
        for line in blob.decode('utf-8', 'replace').splitlines():
            try:
                rec = json.loads(line)
            except Exception:
                continue
            if rec.get('direction') != 'out':
                continue
            candidate = (rec.get('src'), rec.get('sport'), rec.get('dst'), rec.get('dport'))
            if candidate != flow:
                continue
            blob_hex = rec.get('payload_hex')
            if not blob_hex:
                continue
            try:
                data = bytes.fromhex(blob_hex)
                parsed = parse_enet(data, checksum_bytes=4)
            except Exception:
                continue
            for cmd in parsed['commands']:
                if cmd['command_id'] != 6 or cmd['channel'] != 0:
                    continue
                if cmd['reliable_sequence'] > best_seq:
                    best_seq = cmd['reliable_sequence']
                start = cmd['offset'] + cmd['header_bytes']
                chunk = data[start:start + cmd['data_length']]
                if len(chunk) >= 5 and chunk[0] == 1:
                    value = int.from_bytes(chunk[1:5], 'little')
                    if value > best_counter:
                        best_counter = value
                break
        if best_seq >= 0:
            self.capture_sequences[flow] = best_seq
        if best_counter >= 0:
            self.capture_counters[flow] = best_counter

    def _seed_counters_from_capture(self, max_bytes=6_000_000):
        """Learn the application counter from already-recorded frames.

        The counter is a long-lived per-connection id (captured client moves show
        seq 11 with counter 590). If the client is idle when the broker starts there
        is no live frame to learn it from, and falling back to wire-1 puts an id far
        below the server's expectation, so the command is discarded silently.
        """
        try:
            cur = json.loads((_LIVE_DIR / 'current.json').read_text(encoding='utf-8'))
            path = Path(str(cur['payload_path']).replace('/', '\\'))
            size = path.stat().st_size
            with path.open('rb') as fh:
                fh.seek(max(0, size - max_bytes))
                blob = fh.read()
        except (OSError, ValueError, KeyError):
            return 0
        best = {}
        best_seq = {}
        for line in blob.decode('utf-8', 'replace').splitlines():
            try:
                rec = json.loads(line)
            except Exception:
                continue
            if rec.get('direction') != 'out':
                continue
            blob_hex = rec.get('payload_hex')
            if not blob_hex:
                continue
            try:
                data = bytes.fromhex(blob_hex)
                parsed = parse_enet(data, checksum_bytes=4)
            except Exception:
                continue
            for cmd in parsed['commands']:
                if cmd['command_id'] != 6 or cmd['channel'] != 0:
                    continue
                start = cmd['offset'] + cmd['header_bytes']
                chunk = data[start:start + cmd['data_length']]
                flow = (rec.get('src'), rec.get('sport'), rec.get('dst'), rec.get('dport'))
                if cmd['reliable_sequence'] > best_seq.get(flow, -1):
                    best_seq[flow] = cmd['reliable_sequence']
                if len(chunk) >= 5 and chunk[0] == 1:
                    value = int.from_bytes(chunk[1:5], 'little')
                    if value > best.get(flow, -1):
                        best[flow] = value
                break
        self.capture_counters = best
        self.capture_sequences = best_seq
        if best or best_seq:
            self._event('counters-seeded', counters={str(k): v for k, v in best.items()},
                        sequences={str(k): v for k, v in best_seq.items()})
        return len(best)

    def _persist_state(self):
        """Write the state mirror to disk so a respawn keeps its anchors/ledger."""
        if self.state is None:
            return
        try:
            path = _LIVE_DIR / 'state-cache.json'
            tmp = path.with_suffix('.tmp')
            tmp.write_text(json.dumps(self.state.to_json()), encoding='utf-8')
            os.replace(tmp, path)
        except Exception as exc:
            try:
                self._event('state-persist-failed', error=f'{type(exc).__name__}: {exc}')
            except Exception:
                pass

    def _load_state(self):
        """Restore anchors and the ledger across a broker respawn."""
        if self.state is None:
            return
        try:
            path = _LIVE_DIR / 'state-cache.json'
            if not path.exists():
                return
            data = json.loads(path.read_text(encoding='utf-8'))
            self.state = live_state.LiveState.from_json(data, emit=self._event)
            self._event('state-restored', anchors=len(self.state.anchors),
                        slots=len(self.state.inventory))
        except Exception as exc:
            try:
                self._event('state-restore-failed', error=f'{type(exc).__name__}: {exc}')
            except Exception:
                pass

    def _persist_templates(self):
        """Write the frame envelopes to disk so a respawn can inject immediately."""
        try:
            rows = []
            for flow, entry in self.templates.items():
                raw, address, header, last_sequence = entry[:4]
                app_counter = entry[4] if len(entry) > 4 else 0
                rows.append({'flow': list(flow), 'raw': bytes(raw).hex(),
                             'address': list(address), 'header': bytes(header).hex(),
                             'last_sequence': last_sequence,
                             'app_counter': app_counter,
                             # The offset MUST persist with the template. Without it a
                             # respawn recomputes wire = last+1 from the same stale
                             # baseline and every retry reuses a sequence the server has
                             # already consumed, so each injection is discarded as a
                             # duplicate and nothing visibly happens.
                             'offset': self.inject_offset.get(flow, 0)})
            path = _LIVE_DIR / 'template-cache.json'
            tmp = path.with_suffix('.tmp')
            tmp.write_text(json.dumps(rows), encoding='utf-8')
            os.replace(tmp, path)
            self._event('templates-persisted', count=len(rows), path=str(path))
            # Piggyback: the ledger/mode change far less often than frames arrive,
            # and this is already the per-frame persistence point.
            self._persist_state()
        except Exception as exc:
            try:
                self._event('templates-persist-failed',
                            error=f'{type(exc).__name__}: {exc}', live_dir=str(_LIVE_DIR))
            except Exception:
                pass

    def _load_templates(self):
        """Restore cached envelopes for flows the current models still contain."""
        try:
            path = _LIVE_DIR / 'template-cache.json'
            if not path.exists():
                return
            restored = 0
            for row in json.loads(path.read_text(encoding='utf-8')):
                flow = tuple(row['flow'])
                if flow not in self.models:
                    continue
                self.templates[flow] = (bytes.fromhex(row['raw']), tuple(row['address']),
                                        bytes.fromhex(row['header']), row['last_sequence'],
                                        int(row.get('app_counter') or 0))
                if row.get('offset'):
                    self.inject_offset[flow] = int(row['offset'])
                restored += 1
            if restored:
                self._event('templates-restored', count=restored)
        except Exception:
            pass

    def _deshift_inbound_acks(self, raw, address, model, payload, parsed, shift):
        """Subtract `shift` from every acknowledged reliable sequence.

        The outbound path adds the injection offset so the client's frames still
        look sequential to the server. Without this counterpart the server acks the
        SHIFTED number, the client never sees an ack for the sequence it actually
        sent, and it retransmits until the connection dies -- the 30 s ping and
        1-5% loss measured on 2026-11-13.

        ENet ACK layout: 01 ff <ackSeq:2 big-endian> <receivedSeq:2> ...
        """
        header = payload[:parsed['header_bytes']]
        parts = []
        touched = 0
        for cmd in parsed['commands']:
            offset = cmd['offset']
            end = offset + cmd['header_bytes'] + cmd['data_length']
            original = payload[offset:end]
            if cmd['command_id'] == 1 and cmd['channel'] == 255 and cmd['header_bytes'] >= 6:
                block = bytearray(original)
                # bytes 4-5 are the ENet ACK body acknowledged_sequence; that is
                # what the client's ENet stack compares against its sent reliable
                # sequence to confirm delivery. bytes 2-3 are the ACK command's
                # own header reliable_sequence — mirrored from the body in this
                # ENet variant, so both must be deshifted or the client's loop
                # never receives a matching ack and retransmits indefinitely.
                acked = int.from_bytes(block[4:6], 'big')
                shifted = ((acked - shift) & 0xFFFF).to_bytes(2, 'big')
                block[2:4] = shifted
                block[4:6] = shifted
                original = bytes(block)
                touched += 1
            parts.append(original)
        if not touched:
            return raw
        data = repair_datagram(header + b''.join(parts), bytes.fromhex(model['connect_id_hex']),
                               model['checksum_byte_order'])
        if not verify_datagram(data, bytes.fromhex(model['connect_id_hex']), model['checksum_byte_order']):
            raise ValueError('de-shifted ack failed checksum verification')
        rebuilt = self.prepare(replace_udp_payload(raw, data), copy.deepcopy(address))
        if parse_ipv4_udp(rebuilt)['payload'] != data:
            raise ValueError('de-shifted ack did not round-trip through the IPv4/UDP builder')
        return rebuilt

    def _shift_outbound(self, raw, address, model, payload, parsed, shift):
        """Add `shift` to every reliable channel-0 sequence and app counter.

        Only used once an injection has consumed a slot. Everything else in the
        frame is preserved byte for byte, and the checksum is rebuilt.
        """
        header = payload[:parsed['header_bytes']]
        parts = []
        touched = 0
        for cmd in parsed['commands']:
            offset = cmd['offset']
            end = offset + cmd['header_bytes'] + cmd['data_length']
            original = payload[offset:end]
            if cmd['command_id'] == 6 and cmd['channel'] == 0 and cmd['header_bytes'] == 6:
                body = bytearray(payload[offset + 6:end])
                if len(body) >= 5 and body[0] == 1:
                    counter = int.from_bytes(body[1:5], 'little')
                    wire = (cmd['reliable_sequence'] + shift) & 0xFFFF
                    counter = (counter + shift) & 0xFFFFFFFF
                    body[1:5] = counter.to_bytes(4, 'little')
                    original = struct.pack('!BBHH', 0x86, 0, wire, len(body)) + bytes(body)
                    touched += 1
            parts.append(original)
        if not touched:
            return raw, payload, parsed
        data = repair_datagram(header + b''.join(parts), bytes.fromhex(model['connect_id_hex']),
                               model['checksum_byte_order'])
        if not verify_datagram(data, bytes.fromhex(model['connect_id_hex']), model['checksum_byte_order']):
            raise ValueError('shifted frame failed checksum verification')
        rebuilt = self.prepare(replace_udp_payload(raw, data), copy.deepcopy(address))
        view = parse_ipv4_udp(rebuilt)
        if view['payload'] != data:
            raise ValueError('shifted frame did not round-trip through the IPv4/UDP builder')
        return rebuilt, data, parse_enet(data)

    def _synthetic_raw(self, flow):
        """Minimal valid IPv4/UDP envelope for a flow (payload added later)."""
        import socket as _socket
        src, sport, dst, dport = flow
        ip = bytearray(20)
        ip[0] = 0x45
        ip[9] = 17
        struct.pack_into('!H', ip, 2, 28)
        ip[12:16] = _socket.inet_aton(str(src))
        ip[16:20] = _socket.inet_aton(str(dst))
        return bytes(ip) + struct.pack('!HHHH', int(sport), int(dport), 8, 0)

    def _synthetic_template(self, flow, model):
        """Build (raw, address, header, last_sequence, app_counter) without a capture."""
        try:
            self._refresh_baseline(flow)
            raw = self._synthetic_raw(flow)
            header = struct.pack('!HH', int(model['out_peer']) | 0x8000, 0) + b'\x00\x00\x00\x00'
            address = None
            try:
                address = self.transport_base.Address()
            except Exception:
                address = None
            seq = self.capture_sequences.get(flow, 0)
            counter = self.capture_counters.get(flow, 0)
            self._event('synthetic-template', flow=list(flow), sequence=seq, counter=counter)
            return (raw, address, header, seq, counter)
        except (KeyError, TypeError, ValueError, OSError):
            return None

    def _inject(self, flow, model, template, body):
        raw, address, header, last_sequence = template[:4]
        last_app_counter = template[4] if len(template) > 4 else 0
        if not last_sequence:
            # Sequence 0 is the initial template value and also a legal post-wrap
            # value. Refusing here is the safe side: injecting from a fabricated
            # baseline would desynchronise the client's reliable channel.
            raise ValueError('No outbound reliable command observed on that flow yet; '
                             'wait for genuine client traffic before injecting')
        shift = self.inject_offset.get(flow, 0)
        self._refresh_baseline(flow)
        # The capture is authoritative for the baseline: it holds the client's real
        # sequence even when the client is idle and the live template is stale.
        baseline = max(last_sequence, self.capture_sequences.get(flow, 0))
        wire = (baseline + 1 + shift) & 0xFFFF
        # The application counter is NOT wire-1. Captured client moves show
        # seq 11 with counter 590 and seq 12 with counter 591: it is a long-lived
        # counter that advances per message, independent of the ENet sequence. Using
        # wire-1 puts a far-too-low id in every injected command, which the server
        # discards without a reply.
        if last_app_counter:
            counter = (last_app_counter + 1) & 0xFFFFFFFF
        elif self.capture_counters.get(flow):
            counter = (self.capture_counters[flow] + 1) & 0xFFFFFFFF
        else:
            counter = (wire - 1) & 0xFFFF
        # Anchored gates: refuse verified-fact violations (slot range), warn on
        # hypotheses (mode) and stale anchors. Refusing here costs nothing; an
        # out-of-range slot silently burns the one-command-per-window budget.
        decoded = self._decode(body)
        warnings = []
        if live_state is not None and decoded is not None and self.state is not None:
            try:
                refusals, warnings = live_state.gate_move(decoded, self.state)
            except Exception as exc:
                refusals = []
                self._event('state-error', method='gate_move',
                            error=f'{type(exc).__name__}: {exc}')
            if refusals:
                raise ValueError('Anchored gate refused injection: ' + '; '.join(refusals))
        payload = body[:1] + counter.to_bytes(4, 'little') + body[5:]
        command = struct.pack('!BBHH', 0x86, 0, wire, len(payload)) + payload
        framed = self._frame(raw, address, header, [command], model)
        self._send(framed, address, effect=True)
        self.inject_offset[flow] = shift + 1
        # Our own injection advances the stream: record it, or the next attempt
        # recomputes the same counter/sequence from a baseline that never moved and
        # the server discards it as a duplicate (three identical counter=1477 sends
        # were observed before this).
        self.capture_counters[flow] = counter
        if wire > self.capture_sequences.get(flow, -1):
            self.capture_sequences[flow] = wire
        result = {'flow': list(flow), 'wire_sequence': wire, 'app_counter': counter,
                  'body_hex': payload.hex(),
                  'body_sha256': hashlib.sha256(payload).hexdigest(),
                  'length': len(payload), 'offset': shift + 1,
                  'state_warnings': warnings,
                  'application_execution_verified': False}
        self._state_call('observe_outbound', flow, wire, counter,
                         (decoded or {}).get('command'), decoded, 'injected',
                         entity=live_state.entity_from_body(payload)
                         if live_state is not None else None)
        self._persist_state()
        self._event('injected', **result)
        return result

    def request(self, request):
        with self.lock:
            rid = request.get('id') if isinstance(request, dict) else None
            op = request.get('op') if isinstance(request, dict) else None
            result = {'ok': False, 'op': op}
            digest = None
            try:
                if not isinstance(rid, str) or re.fullmatch(r'[0-9a-f]{32}', rid) is None:
                    raise ValueError('id must be a lowercase UUID hex string')
                if request.get('session_id') != self.session_id:
                    raise ValueError('Stale session')
                allowed = {'arm': {'commands', 'hold_seconds'}, 'autoedit': {'command', 'edits', 'continuous', 'field_types'},
                           'catalog_arm': {'rules'},
                           'inject': {'body_hex', 'flow'},
                           'anchor': {'slots', 'money', 'container', 'note', 'source'},
                           'restart': set(),
                           'release': {'token', 'edits', 'acknowledge_deadline_risk'},
                           'disarm': set(), 'stop': {'force'}}
                if op not in allowed or set(request) - ({'id', 'session_id', 'op'} | allowed[op]):
                    raise ValueError('Unsupported operation or request fields')
                digest = json.dumps(request, sort_keys=True, separators=(',', ':'), allow_nan=False)
                if rid in self.requests:
                    prior_digest, prior = self.requests[rid]
                    if digest != prior_digest:
                        raise ValueError('Request id reused with different content')
                    result = copy.deepcopy(prior)
                else:
                    if len(self.requests) >= 10000 and op not in ('stop', 'disarm'):
                        raise ValueError('Request ledger full; restart only after safe drain')
                    if self.failed and op not in ('stop', 'disarm', 'anchor'):
                        raise ValueError('Mutation blocked after uncertain send')
                    if self.stop_requested and op not in ('stop', 'disarm', 'anchor'):
                        raise ValueError('Broker is stopping or stopped')
                    if op == 'autoedit':
                        if any(h['state'] == 'held' for h in self.holds.values()):
                            raise ValueError('Resolve the current manual hold before enabling auto-edit')
                        if self.codec is None or not callable(getattr(self.codec, 'encode_command', None)):
                            raise ValueError('Parsed semantic encoder is unavailable')
                        options={'field_types':request['field_types']} if 'field_types' in request else {}
                        rule = validate_autoedit_rule(request.get('command'), request.get('edits'), request.get('continuous', True),**options)
                        if rule.get('field_types') and (typed_wire is None or any(value not in typed_wire.SUPPORTED_TYPES for value in rule['field_types'].values())):
                            raise ValueError('Requested automatically inferred wire type is unavailable')
                        self.autoedit_rule = {**rule, 'rule_id': rid}
                        self.catalog_rules.clear()
                        self.armed_commands = {rule['command']}
                        self.mode = 'armed'
                        self.reason = 'Auto-edit armed; matching genuine requests are forwarded immediately, without manual hold'
                    elif op == 'catalog_arm':
                        if any(h['state'] == 'held' for h in self.holds.values()):
                            raise ValueError('Resolve the current manual hold before arming catalog edits')
                        if self.catalog_codec is None or not callable(getattr(self.catalog_codec, 'encode_command', None)):
                            raise ValueError('Catalog edit codec is unavailable; restart the updated bridge')
                        rules = catalog_bridge.normalise_rules(request.get('rules'))
                        self.catalog_rules = {rule['command']: rule for rule in rules}
                        self.catalog_revision += 1
                        self.autoedit_rule = None
                        self.armed_commands = set(self.catalog_rules)
                        self.mode = 'armed'
                        self.reason = ('Catalog arm active for %d command%s; each matching genuine request is edited in place and forwarded immediately'
                                       % (len(rules), '' if len(rules) == 1 else 's'))
                    elif op == 'inject':
                        if self.failed or self.stop_requested:
                            raise ValueError('Injection blocked after an uncertain send or a stop request')
                        body = request.get('body_hex')
                        if (not isinstance(body, str) or len(body) % 2 or not 10 <= len(body) <= 131070):
                            raise ValueError('body_hex must be even-length hex encoding 5..65535 bytes')
                        try:
                            body = bytes.fromhex(body)
                        except ValueError:
                            raise ValueError('body_hex is not valid hex')
                        if body[0] != 1:
                            raise ValueError('body must start with the application wrapper byte 1')
                        flow = request.get('flow')
                        if flow is None:
                            if len(self.templates) != 1:
                                raise ValueError('flow is required when %d outbound templates are known' % len(self.templates))
                            flow = next(iter(self.templates))
                        elif isinstance(flow, list) and len(flow) == 4:
                            try:
                                flow = (str(flow[0]), int(flow[1]), str(flow[2]), int(flow[3]))
                            except (TypeError, ValueError):
                                raise ValueError('flow must be [src, sport, dst, dport]')
                        else:
                            raise ValueError('flow must be [src, sport, dst, dport]')
                        model = self.models.get(flow)
                        template = self.templates.get(flow)
                        if template is None:
                            # Templates are restored from disk at construction, so a
                            # long wait here is unnecessary -- and harmful: this runs
                            # inside the request handler under self.lock, so blocking
                            # for a minute stalled EVERY request (even disarm) while
                            # the client was idle. Keep it short; the caller retries.
                            deadline = time.time() + 3.0
                            while time.time() < deadline and not self.templates:
                                time.sleep(0.25)
                            template = self.templates.get(flow)
                        if template is None:
                            alternate = next(iter(self.templates), None)
                            if alternate is not None:
                                flow = alternate
                                template = self.templates[alternate]
                                model = self.models.get(flow)
                        if template is None and model is not None:
                            # Last resort: build the envelope from the model and the
                            # capture-derived baseline. This is what lets the broker
                            # inject after the client reconnects on a port it never
                            # observed - previously the only outcome was a restart loop.
                            template = self._synthetic_template(flow, model)
                        if template is None or model is None:
                            RESPAWN['requested'] = True
                            RESPAWN['reason'] = 'no-template-refresh'
                            self.stop_requested = True
                            raise ValueError('No outbound reliable command observed on '
                                             'any flow yet; requesting model refresh')
                        model = self.models.get(flow)
                        if model is None:
                            raise ValueError('Flow checksum model unavailable')
                        result = self._inject(flow, model, template, body)
                        self.mode = 'armed' if self.armed_commands else 'observing'
                        self.reason = 'Injected %d synthetic reliable command(s); offset %d' % (
                            self.injected_count + 1, result['offset'])
                    elif op == 'anchor':
                        # Authoritative ground truth from the operator's game UI.
                        # Local bookkeeping only - never touches the wire, hence
                        # exempt from the failed/stop guards above. The response
                        # carries divergences between ledger and observation,
                        # which is the pre/post check the wire cannot provide.
                        if self.state is None:
                            raise ValueError('Live state mirror unavailable; restart the updated bridge')
                        slots = request.get('slots')
                        if slots is not None:
                            if not isinstance(slots, dict) or not 1 <= len(slots) <= 64:
                                raise ValueError('slots must be a non-empty object of slot->count')
                            for key, value in slots.items():
                                if (not isinstance(key, str) or not key.isdigit()
                                        or type(value) is not int or not 0 <= value <= 2**31 - 1):
                                    raise ValueError('slots must map decimal slot strings to non-negative int counts')
                        money = request.get('money')
                        if money is not None and (type(money) is not int or not 0 <= money <= 2**31 - 1):
                            raise ValueError('money must be a non-negative integer')
                        container = request.get('container')
                        if container is not None and (type(container) is not int or not -1 <= container <= 0xffffe):
                            raise ValueError('container must be an entity id, or -1 for closed')
                        note = request.get('note')
                        if note is not None and (not isinstance(note, str) or len(note) > 200):
                            raise ValueError('note must be a string of at most 200 characters')
                        source = request.get('source', 'user-ui')
                        if not isinstance(source, str) or not 1 <= len(source) <= 40:
                            raise ValueError('source must be a short string')
                        record = self.state.anchor(slots=slots, money=money, container=container,
                                                   note=note, source=source)
                        self._persist_state()
                        result = {'ok': True, 'op': op, 'anchor': record}
                    elif op == 'restart':
                        if any(h['state'] == 'held' for h in self.holds.values()):
                            raise ValueError('Resolve the current manual hold before restarting')
                        RESPAWN['requested'] = True
                        self.stop_requested = True
                        self.mode = 'stopped'
                        self.reason = 'Self-restart requested; re-executing as an inherited-token child'
                    elif op == 'arm':
                        duration = request.get('hold_seconds', 3.0)
                        if type(duration) not in (int, float) or not 0.1 <= duration <= 5.0:
                            raise ValueError('hold_seconds must be finite within 0.1..5.0')
                        if any(h['state'] == 'held' for h in self.holds.values()):
                            raise ValueError('One pending hold already exists')
                        for token, old in list(self.holds.items()):
                            if len(self.holds) < self.cache_limit:
                                break
                            if old['state'] == 'acknowledged':
                                self.holds.pop(token)
                                slot = (old['flow'], old['channel'], old['sequence'])
                                if self.slots.get(slot) == token:
                                    self.slots.pop(slot)
                        if len(self.holds) >= self.cache_limit:
                            raise ValueError('Retransmission cache full; wait for genuine server ACKs before arming')
                        self.hold_seconds = float(duration)
                        commands = request.get('commands', sorted(COMMANDS))
                        if (not isinstance(commands, list) or not commands
                                or any(not isinstance(v, str) or v not in COMMANDS for v in commands)
                                or len(set(commands)) != len(commands)):
                            raise ValueError('commands must be a nonempty distinct laundering allowlist')
                        self.armed_commands = set(commands)
                        self.autoedit_rule = None
                        self.catalog_rules.clear()
                        self.mode = 'armed'
                    elif op == 'release':
                        if request.get('token') not in self.holds:
                            raise ValueError('Unknown pending token')
                        edits = request.get('edits', {})
                        if not isinstance(edits, dict):
                            raise ValueError('edits must be an object')
                        self._release(request['token'], edits, acknowledge_deadline_risk=request.get('acknowledge_deadline_risk', False))
                    elif op in ('disarm', 'stop'):
                        force = request.get('force', False)
                        if type(force) is not bool:
                            raise ValueError('force must be a boolean')
                        self.armed_commands.clear()
                        self.autoedit_rule = None
                        self.catalog_rules.clear()
                        self.mode = 'failed' if self.failed else 'observing'
                        for token, item in list(self.holds.items()):
                            if item['state'] == 'held':
                                if self.manual_hold and op == 'disarm':
                                    # Stop future matching, not the operator's
                                    # current pending edit. Only release submits.
                                    continue
                                if op == 'stop' and self.manual_hold:
                                    item['state'] = 'abandoned'
                                    item['suppress_until_detach'] = True
                                    self._event('hold-abandoned', token=token, original_sent=False,
                                                note='Stopping without late automatic delivery; detach does not cancel future client retries')
                                else:
                                    self._release(token, {})
                        if op == 'stop':
                            self.stop_requested = True
                            self.stop_deadline = self.clock() + (0 if force else 10.0)
                            self.tick()
                    result.update({'ok': True, 'op': op})
                    if len(self.requests) < 10000:
                        self.requests[rid] = (digest, copy.deepcopy(result))
            except (ValueError, TypeError, KeyError, OverflowError, SendUncertain) as exc:
                result['error'] = str(exc)
                if digest is not None and rid not in self.requests and len(self.requests) < 10000:
                    self.requests[rid] = (digest, copy.deepcopy(result))
            self._event('request-result', id=rid, **result)
            return result

    def tick(self):
        with self.lock:
            for token, item in list(self.holds.items()):
                if item['state'] == 'held' and self.clock() >= item['deadline']:
                    if self.manual_hold:
                        if not item.get('deadline_warning'):
                            item['deadline_warning'] = True
                            self._event('hold-warning', token=token, application_deadline_unknown=True,
                                        note='Still held for explicit submission; the game client timeout is not paused')
                    else:
                        self._expire(item)
            if self.stop_requested and self.mode != 'stopped':
                risk = any(h['state'] in ('uncertain', 'expired', 'abandoned') or (h['state'] == 'released' and h['edited'])
                           for h in self.holds.values())
                if not risk or self.clock() >= self.stop_deadline:
                    self.mode = 'stopped'
                    self.reason = 'Stopped after safe drain' if not risk else self.reason + '; Forced detach: delivery/content conflict or disconnect risk'
                else:
                    self.reason = 'Draining edited retransmissions for up to 10 seconds before detach'

    def status(self):
        with self.lock:
            pending = [self._public(h) for h in self.holds.values() if h['state'] == 'held']
            return {'session_id': self.session_id, 'mode': self.mode, 'reason': self.reason,
                'autoedit_supported': True, 'autoedit_rule': copy.deepcopy(self.autoedit_rule),
                'catalog_supported': self.catalog_codec is not None and callable(
                    getattr(self.catalog_codec, 'encode_command', None)), 'catalog_rule_count': len(self.catalog_rules),
                'catalog_revision': self.catalog_revision,
                'catalog_rules': catalog_bridge.rule_summary(self.catalog_rules.values()),
                'armed_commands': sorted(self.armed_commands),
                'experimental_signed_amount_supported': callable(getattr(self.codec,'encode_experimental_command',None)) and callable(getattr(self.codec,'decode_experimental_command',None)),
                'experimental_field_types_supported': typed_wire is not None,
                'experimental_field_types': sorted(typed_wire.SUPPORTED_TYPES) if typed_wire is not None else [],
                'hold_policy': 'manual' if self.manual_hold else 'bounded',
                'hold_warning_seconds': self.hold_seconds, 'client_deadline_known': False,
                'draining': self.stop_requested and self.mode != 'stopped',
                'transport_failed': self.failed,
                'held_count': len(pending), 'pending': pending,
                'canEdit': self.mode not in ('failed', 'stopped') and any(
                    h.get('decoded') and (h['decoded'].get('editable_fields') or any(
                        isinstance(field, dict) and field.get('editable') is True
                        for field in h['decoded'].get('arguments', {}).values())) for h in pending),
                'unacked_edited': sum(h['state'] == 'released' and h['edited'] for h in self.holds.values()),
                # Injection sequence bookkeeping. Without these an injection that
                # desynchronised the client looked identical to one that did nothing.
                'inject_offset': {str(k): v for k, v in self.inject_offset.items()},
                'shift_counts': dict(self.shift_counts),
                'templates': {str(k): v[3] for k, v in self.templates.items()},
                # The caller must target a flow that HAS an envelope, otherwise it
                # asks for a model refresh on every attempt. List the usable ones.
                'template_flows': [{'local_ip': f[0], 'local_port': f[1],
                                    'remote_ip': f[2], 'remote_port': f[3],
                                    'last_sequence': v[3]}
                                   for f, v in self.templates.items()],
                # The anchoring surface helpers read instead of re-deriving
                # port/sequence/counter/mode/inventory per attempt.
                'live_state': self._state_call('snapshot')}


def serve(bridge, transport, ipc, identity, *, guard):
    """Run actual driver receive + local control loop. No startup send exists.

    Dependency seams allow a pure queue transport in tests; production supplies
    NativeTransport and the freshly attested process/session guard.
    """
    done = threading.Event()
    monitor = None
    bridge.guard = guard
    counts = {'received': 0}
    last_status = {}

    def publish():
        nonlocal last_status
        with bridge.lock:
            state = bridge.status()
            active = transport.handle is not None and state['mode'] not in ('failed', 'stopped')
            last_status = {**identity, **state, 'broker_pid': os.getpid(),
                'ready': active, 'checksum_valid': bool(bridge.models),
                'canForward': active and not state['draining'],
                'canEdit': active and state['canEdit'], 'filter': transport.filter,
                'flows': [{'local_ip': f[0], 'local_port': f[1], 'remote_ip': f[2], 'remote_port': f[3],
                           'validated_count': m.get('validated_count')} for f, m in bridge.models.items()],
                'counts': dict(counts), 'state': 'draining' if state['draining'] else state['mode']}
        try:
            ipc.status(last_status)
            return True
        except PermissionError as exc:
            # A transient Windows status-file sharing/access failure is not a
            # transport failure. Keep the receive/control loop alive and retry
            # publication on the next tick; stale UI readiness still expires.
            counts['status_publish_errors'] = counts.get('status_publish_errors', 0) + 1
            if counts['status_publish_errors'] == 1:
                bridge._event('status-publication-delayed', error=str(exc), retrying=True)
            return False

    def internal_stop(force=False):
        return bridge.request({'id': uuid.uuid4().hex, 'session_id': bridge.session_id,
                               'op': 'stop', 'force': force})

    def control():
        checked = 0.0
        try:
            while not done.wait(0.05):
                if time.monotonic() - checked >= 0.25:
                    guard()
                    checked = time.monotonic()
                for request in ipc.poll():
                    if done.is_set():
                        return
                    bridge.request(request)
                bridge.tick()
                publish()
                if bridge.mode == 'stopped':
                    transport.shutdown_recv()
                    return
        except Exception as exc:
            with bridge.lock:
                bridge.mode = 'failed'
                bridge.armed_commands.clear()
                bridge.reason = 'Control/scope failure; detached without retry: ' + str(exc)
                for item in bridge.holds.values():
                    if item['state'] == 'held':
                        item['state'] = 'abandoned'
                        item['suppress_until_detach'] = True
                try:
                    bridge._event('runtime-error', error=bridge.reason, disconnect_risk=True)
                    publish()
                finally:
                    transport.shutdown_recv()
            # A moved UDP tuple is the normal end of a battle, not a fatal error.
            # Re-exec rather than stay dead: the child inherits this token, so it
            # is still elevated, and it re-runs target discovery from scratch.
            if 'no longer owns selected UDP tuple' in str(exc):
                RESPAWN['requested'] = True
                RESPAWN['reason'] = 'scope-moved'

    try:
        guard()
        transport.open()
        guard()  # The process/session must still match after handle creation.
        publish()
        monitor = threading.Thread(target=control, name='live-bridge-local-control', daemon=True)
        monitor.start()
        while True:
            try:
                received = transport.receive()
                if received is None:
                    break
                raw, address = received
                counts['received'] += 1
                with bridge.lock:
                    # Already queued expired/uncertain requests must remain
                    # suppressed even while draining the receive handle.
                    bridge.process(raw, address)
            except KeyboardInterrupt:
                internal_stop(force=bridge.stop_requested)
            except SendUncertain:
                # Keep control/ACK pass-through alive; never retry this packet.
                internal_stop()
        if bridge.mode != 'stopped' and bridge.mode != 'failed':
            bridge.mode = 'failed'
            bridge.reason = 'Receive ended before a safe stop; disconnect risk'
    except Exception as exc:
        bridge.mode = 'failed'
        bridge.reason = 'Runtime failure: ' + str(exc)
        try:
            bridge._event('runtime-error', error=bridge.reason, disconnect_risk=True)
        except OSError:
            pass
    finally:
        done.set()
        if transport.handle is not None:
            try:
                transport.shutdown_recv()
            except OSError:
                pass
        if monitor:
            monitor.join(timeout=5)
        with bridge.lock:
            try:
                transport.close()
            finally:
                publish()
    return last_status


def recent_rows(path, *, max_bytes=524288):
    """Read only the bounded tail of the current collector spool, never old files."""
    rows = []
    with Path(path).open('rb') as stream:
        stream.seek(0, 2)
        size = stream.tell()
        start = max(0, size - max_bytes)
        stream.seek(start)
        if start:
            stream.readline()
        data = stream.read(max_bytes)
    for line in data.split(b'\n')[:-1]:
        if len(line) > 262144:
            continue
        try:
            row = strict_json(line.decode('utf-8'))
            if isinstance(row, dict):
                rows.append(row)
        except (ValueError, UnicodeError):
            continue
    return rows


def inspect_session(root):
    import psutil
    state = read_session(root)
    capture = psutil.Process(state['capture_pid'])
    if (not capture.is_running() or capture.pid == state['pid']
            or not any(_normalized_path(Path(arg).resolve()) == _normalized_path(ROOT/'live_capture.py')
                       for arg in capture.cmdline() if str(arg).casefold().endswith('live_capture.py'))):
        raise ValueError('Capture PID no longer identifies the authorized live collector')
    endpoints = validate_target(state, {})
    rows = recent_rows(state['payload_path'])
    models = learn_models(rows, state, endpoints)
    if not models:
        raise ValueError('No fresh, bidirectional, unambiguous ENet checksum model is ready')
    if len(models) > 8:
        raise ValueError('More than eight verified UDP tuples; refusing broad diversion')
    validate_target(state, models)
    return state, models


def wait_for_gameplay(root, ipc, *, pause=time.sleep):
    """Wait without opening a driver until a verified gameplay tuple exists."""
    import psutil
    root = Path(root)
    while not (root/'bridge-stop.flag').exists():
        public = {'session_id': None}
        observed = 0
        try:
            identity, all_models = inspect_session(root)
            public = {key: identity[key] for key in ('session_id', 'pid', 'process_create_time', 'exe', 'capture_pid')}
            models = select_gameplay_models(recent_rows(identity['payload_path']), identity, all_models)
            if models:
                return identity, models
            observed = len(all_models)
            reason = 'Waiting for a fresh gameplay/catalog application message; verified ENet connections currently carry only control traffic.'
        except (ValueError, OSError, psutil.Error) as exc:
            reason = 'Waiting for a current verified gameplay capture: ' + str(exc)
        ipc.status({**public, 'broker_pid': os.getpid(), 'mode': 'observing', 'state': 'waiting_gameplay',
                    'ready': False, 'canForward': False, 'canEdit': False, 'checksum_valid': False,
                    'held_count': 0, 'pending': [], 'observed_enet_flow_count': observed, 'reason': reason})
        pause(0.5)
    ipc.status({'session_id': None, 'broker_pid': os.getpid(), 'mode': 'stopped', 'state': 'stopped',
                'ready': False, 'canForward': False, 'canEdit': False, 'checksum_valid': False,
                'held_count': 0, 'pending': [], 'reason': 'Stopped before opening a driver handle'})
    return None


def make_guard(root, identity, models):
    def guard():
        current = read_session(root)
        fields = ('session_id', 'pid', 'process_create_time', 'exe', 'capture_pid')
        if any(current[k] != identity[k] for k in fields):
            raise ValueError('Source command session/process is no longer exact current')
        validate_target(current, models)
        # The higher-priority passive spool sees originals, including genuine
        # client retransmissions. A rekey/reconnect is not silently reused.
        for row in recent_rows(current['payload_path'])[-128:]:
            try:
                if (row.get('session_id') != identity['session_id'] or row.get('pid') != identity['pid']
                        or row.get('process_create_time') != identity['process_create_time']
                        or row.get('proto') != 'UDP' or row.get('direction') not in ('out', 'in')):
                    continue
                stamp = datetime.datetime.fromisoformat(row['time_utc']).timestamp()
                if not 0 <= time.time() - stamp <= 3.0:
                    continue
                inbound = row['direction'] == 'in'
                flow = (row['dst'], row['dport'], row['src'], row['sport']) if inbound else (row['src'], row['sport'], row['dst'], row['dport'])
                model = models.get(flow)
                if model is None:
                    continue
                data = bytes.fromhex(row['payload_hex'])
                parsed = parse_enet(data)
            except (ValueError, KeyError, TypeError):
                continue  # Unsupported opaque frames are never mutation evidence.
            if (int.from_bytes(data[:2], 'big') & 0x3fff) != model['in_peer' if inbound else 'out_peer']:
                raise ValueError('ENet peer/session changed on an attested tuple; restart broker discovery')
            if not verify_datagram(data, bytes.fromhex(model['connect_id_hex']), model['checksum_byte_order']):
                raise ValueError('Current passive frame invalidates the pinned checksum model; mutation blocked')
        return True
    return guard


def harden_ipc_root(root):
    """Set AND read back a private DACL before writing privileged IPC payloads.

    Only startup invokes PowerShell; status temporary files inherit this private
    directory. Existing bridge files receive the same explicit private DACL.
    """
    import subprocess
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    if root.is_symlink() or root.is_junction():
        raise ValueError('Live root must not be a link or junction')
    literal = str(root).replace("'", "''")
    script = r"""
$ErrorActionPreference='Stop'
$root='__ROOT__'
$user=[System.Security.Principal.WindowsIdentity]::GetCurrent().User
$sids=@($user.Value,'S-1-5-18','S-1-5-32-544') | Select-Object -Unique
$targets=@($root)
foreach($name in @('bridge-requests.jsonl','bridge-events.jsonl','bridge-status.json')) {
  $p=Join-Path $root $name
  if(Test-Path -LiteralPath $p) {
    if((Get-Item -LiteralPath $p).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'IPC reparse point refused' }
    $targets += $p
  }
}
foreach($p in $targets) {
  $dir=(Get-Item -LiteralPath $p).PSIsContainer
  if($dir) { $acl=New-Object System.Security.AccessControl.DirectorySecurity }
  else { $acl=New-Object System.Security.AccessControl.FileSecurity }
  $acl.SetOwner($user)
  $acl.SetAccessRuleProtection($true,$false)
  foreach($sid in $sids) {
    $who=New-Object System.Security.Principal.SecurityIdentifier($sid)
    if($dir) {
      $rule=New-Object System.Security.AccessControl.FileSystemAccessRule($who,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
    } else {
      $rule=New-Object System.Security.AccessControl.FileSystemAccessRule($who,'FullControl','Allow')
    }
    $acl.AddAccessRule($rule)
  }
  Set-Acl -LiteralPath $p -AclObject $acl
  $read=Get-Acl -LiteralPath $p
  if(-not $read.AreAccessRulesProtected) { throw 'Private DACL readback is not protected' }
  $seen=@()
  foreach($ace in $read.Access) {
    $sid=$ace.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
    if(($sids -notcontains $sid) -or ($ace.AccessControlType -ne 'Allow') -or
       (($ace.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::FullControl) -ne [System.Security.AccessControl.FileSystemRights]::FullControl)) {
      throw 'Unexpected ACL entry in readback'
    }
    $seen += $sid
  }
  if(($seen | Select-Object -Unique).Count -ne $sids.Count) { throw 'Private DACL grant missing after readback' }
}
'PRIVATE_DACL_VERIFIED'
""".replace('__ROOT__', literal)
    powershell = Path(os.environ.get('SystemRoot', 'C:/Windows'))/'System32/WindowsPowerShell/v1.0/powershell.exe'
    result = subprocess.run([str(powershell), '-NoProfile', '-NonInteractive', '-Command', script],
                            capture_output=True, text=True, timeout=30)
    if result.returncode != 0 or 'PRIVATE_DACL_VERIFIED' not in result.stdout:
        raise RuntimeError('Cannot secure/read back private IPC ACL: ' + result.stderr.strip())


RESPAWN = {'requested': False}


def _respawn_self():
    """Re-exec this broker as a detached child.

    The child inherits this process's token, so it is already elevated: no UAC,
    no scheduled task, no helper. This is the whole self-restart mechanism.
    """
    import subprocess
    here = os.path.dirname(os.path.abspath(__file__))
    # Loop guard: a persistently failing session must not spawn forever.
    guard_path = os.path.join(here, 'live', 'respawn-count.json')
    now = time.time()
    try:
        with open(guard_path, encoding='utf-8') as fh:
            log = json.load(fh)
    except Exception:
        log = []
    log = [t for t in log if now - t < 3600.0]
    if len(log) >= 60:
        return
    log.append(now)
    try:
        os.makedirs(os.path.dirname(guard_path), exist_ok=True)
        with open(guard_path, 'w', encoding='utf-8') as fh:
            json.dump(log, fh)
    except Exception:
        pass
    time.sleep(2.0)
    creation = 0x00000008 | 0x00000200  # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
    argv = [sys.executable] + list(sys.argv)
    # The elevated launcher's working directory is not the project root, which is
    # why every earlier respawn died silently before writing status. Anchor it.
    # stderr goes to a file: DEVNULL hid three consecutive child failures.
    err_path = os.path.join(here, 'live', 'respawn.err.log')
    try:
        err = open(err_path, 'a', encoding='utf-8', errors='replace')
    except OSError:
        err = subprocess.DEVNULL
    try:
        subprocess.Popen(argv, cwd=here, creationflags=creation, close_fds=True,
                         stdin=subprocess.DEVNULL, stdout=err, stderr=err)
    finally:
        if err is not subprocess.DEVNULL:
            err.close()


def main(argv=None):
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--live-root', type=Path, default=ROOT/'live')
    parser.add_argument('--check', action='store_true', help='Read-only current process/spool/model preflight; never opens the driver or writes IPC')
    args = parser.parse_args(argv)
    root = args.live_root.resolve()
    if args.check:
        identity, models = inspect_session(root)
        result = {'session_id': identity['session_id'], 'pid': identity['pid'],
                  'process_create_time': identity['process_create_time'], 'exe': identity['exe'],
                  'capture_pid': identity['capture_pid'], 'checksum_valid': True,
                  'driver_opened': False, 'ready': False, 'canForward': False,
                  'flows': [{'local_ip':f[0], 'local_port':f[1], 'remote_ip':f[2], 'remote_port':f[3],
                             'validated_count':m['validated_count'], 'scheme':m['scheme']} for f,m in models.items()]}
        print(json.dumps(result, indent=2))
        return 0
    if root != (ROOT/'live').resolve():
        raise ValueError('Privileged runtime only accepts the project live root')
    if not ctypes.windll.shell32.IsUserAnAdmin():
        raise PermissionError('Run from an already elevated terminal with ordinary user approval; no auto-UAC is implemented')
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.CreateMutexW.argtypes = [ctypes.c_void_p, w.BOOL, w.LPCWSTR]
    kernel.CreateMutexW.restype = w.HANDLE
    kernel.CloseHandle.argtypes = [w.HANDLE]
    kernel.CloseHandle.restype = w.BOOL
    ctypes.set_last_error(0)
    mutex = kernel.CreateMutexW(None, False, 'Local\\ROB_Genuine_Live_Hold_Broker')
    error = ctypes.get_last_error()
    if not mutex:
        raise ctypes.WinError(error)
    if error == 183:
        kernel.CloseHandle(mutex)
        raise RuntimeError('A live hold broker already exists; existing broker left untouched')
    ipc = None
    session = None
    try:
        harden_ipc_root(root)
        # Missing files/atomic temp files inherit the verified private directory.
        ipc = FileIPC(root, secure=lambda path: None)
        ipc.status({'session_id':None,'mode':'observing','ready':False,'canForward':False,'canEdit':False,
                    'checksum_valid':False,'held_count':0,'pending':[],'reason':'Validating fresh current capture/process'})
        selected = wait_for_gameplay(root, ipc)
        if selected is None:
            return 0
        identity, models = selected
        # Anything appended while readiness was false is not a current command.
        # The UI cannot enqueue then; discard partial/manual pre-ready input too.
        ipc.offset = ipc.paths['requests'].stat().st_size
        ipc.buffer = b''
        session = identity['session_id']
        guard = make_guard(root, identity, models)
        guard()
        from transaction_probe import base
        dll = base.load_driver()  # Pins official runtime DLL, NO_INSTALL below.
        transport = NativeTransport(dll, base, models)
        bridge = LiveBridge(session, transport.send, models, prepare=transport.prepare, emit=ipc.event, manual_hold=True)
        bridge.seed_forwarded(recent_rows(identity['payload_path']), identity)
        try:
            import semantic_codec
        except ModuleNotFoundError as exc:
            if exc.name != 'semantic_codec':
                raise
        else:
            if callable(getattr(semantic_codec, 'decode_command', None)) and callable(getattr(semantic_codec, 'encode_command', None)):
                bridge.codec = semantic_codec
        try:
            import catalog_runtime
        except ModuleNotFoundError as exc:
            if exc.name != 'catalog_runtime':
                raise
        else:
            if callable(getattr(catalog_runtime, 'decode_command', None)) and callable(getattr(catalog_runtime, 'encode_command', None)):
                bridge.catalog_codec = catalog_runtime
        public_identity = {key:identity[key] for key in ('session_id','pid','process_create_time','exe','capture_pid')}
        state = serve(bridge, transport, ipc, public_identity, guard=guard)
        return 0 if state['mode'] == 'stopped' and not state['transport_failed'] else 1
    except Exception as exc:
        if ipc is not None:
            ipc.status({'session_id':session,'mode':'failed','ready':False,'canForward':False,'canEdit':False,
                        'checksum_valid':False,'held_count':0,'pending':[],'reason':str(exc),'broker_pid':os.getpid()})
        # Any scope loss is the normal end of a battle, not a fatal error. Re-exec
        # from here so the response is uniform no matter which loop noticed first.
        if 'no longer owns selected UDP tuple' in str(exc) or 'heartbeat' in str(exc):
            RESPAWN['requested'] = True
            RESPAWN['reason'] = 'scope-moved'
        raise
    finally:
        kernel.CloseHandle(mutex)
        if RESPAWN['requested']:
            # Mutex released first, so the child can acquire it.
            try:
                _respawn_self()
            except Exception:
                # main() swallows this and the broker simply dies. Write the
                # traceback where it can be read, or the next four rounds are
                # spent guessing at a silent failure.
                import traceback
                try:
                    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                           'live', 'respawn.err.log'), 'a',
                              encoding='utf-8') as fh:
                        fh.write('--- respawn failed ---\n')
                        fh.write(traceback.format_exc())
                except Exception:
                    pass


if __name__ == '__main__':
    raise SystemExit(main())
