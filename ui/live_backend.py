"""Unprivileged Packet Studio live-spool reader. No driver or packet-send imports.

The privileged parent publishes live/current.json and newline-delimited payloads.
This process only reads those files and serves a bounded loopback-only viewer.
"""
import argparse
import collections
import copy
import datetime
import hashlib
import importlib.util
import json
import pathlib
import sys
import threading

UI_ROOT = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = UI_ROOT.parent
if str(UI_ROOT) not in sys.path:
    sys.path.insert(0, str(UI_ROOT))
import preview_server as preview

utc_now = preview.utc_now
FORWARD_REASON = 'No validated privileged forwarding bridge is connected. Capture is observe-only; edits are local drafts.'


class SessionChangedError(ValueError):
    pass


def load_module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


class LivePacketStore:
    def __init__(self, pointer, max_packets=5000, codec_path=None):
        if type(max_packets) is not int or not 1 <= max_packets <= 50000:
            raise ValueError('Live buffer must hold 1–50000 packets')
        self.pointer = pathlib.Path(pointer).resolve()
        self.max_packets = max_packets
        self.codec_path = pathlib.Path(codec_path or PROJECT_ROOT / 'catalog_runtime.py')
        self.reader = load_module(PROJECT_ROOT / 'enet_reader.py', 'packet_studio_live_enet')
        self.lock = threading.RLock()
        self.session_id = None
        self.folder = None
        self.payload_path = None
        self.status_path = None
        self.status = {}
        self.error = None
        self._rows = collections.OrderedDict()
        self._offset = 0
        self.total_seen = 0
        self.last_id = 0
        self.invalid_rows = 0
        self.parse_failures = 0
        self._codec_stamp = None
        self._codec = None
        self.codec_error = 'Semantic codec not available.'

    def _summary(self, row):
        ident = row['id']
        if type(ident) is not int or ident <= self.last_id:
            raise ValueError('Packet IDs must increase within a capture')
        raw = bytes.fromhex(row['payload_hex'])
        if len(raw) != row['payload_bytes'] or row['direction'] not in ('in', 'out'):
            raise ValueError('Invalid payload length or direction')
        try:
            parsed = self.reader.parse_enet(raw)
            parse_error = None
        except ValueError as exc:
            parsed, parse_error = None, str(exc)
        labels, commands = [], []
        for command in (parsed or {}).get('commands', []):
            commands.append({'name': command['name'], 'channel': command['channel'],
                             'reliableSequence': command['reliable_sequence'], 'dataBytes': command['data_length']})
            app = command.get('application') or {}
            labels.extend([app['label']] if app.get('label') else [])
            labels.extend(text for text in app.get('readable_strings', []) if text in preview.KNOWN_LABELS)
        labels = sorted(set(labels), key=lambda text: (not text.startswith('laundering_'), text))
        summary = {'id': ident, 'captureSessionId': self.session_id, 'payloadSha256': hashlib.sha256(raw).hexdigest(), 'timeUtc': row['time_utc'],
                   'elapsed': row['elapsed_seconds'], 'direction': row['direction'],
                   'source': preview.address(row['src'], row['sport']),
                   'destination': preview.address(row['dst'], row['dport']), 'bytes': len(raw),
                   'labels': labels, 'label': labels[0] if labels else ' / '.join(dict.fromkeys(c['name'] for c in commands)) or 'Unparsed UDP',
                   'commands': commands, 'appCounterCandidate': None, 'checksumStatus': 'unverified',
                   'peerId': parsed['peer_id'] if parsed else None, 'sessionId': parsed['session_id'] if parsed else None,
                   'parseError': parse_error}
        return summary, {**summary, 'payloadHex': raw.hex(), 'parsed': parsed,
            'annotations': {'amount': None, 'amountNote': 'No independently verified amount is available.',
                            'checksumNote': 'Captured bytes only; no checksum repair or forwarding bridge is connected.'}}

    def refresh(self):
        with self.lock:
            try:
                pointer = json.loads(self.pointer.read_text(encoding='utf-8-sig'))
                session_id = pointer['session_id']
                if not isinstance(session_id, str) or not session_id:
                    raise ValueError('Invalid live capture session ID')
                payload = pathlib.Path(pointer['payload_path']).resolve()
                status = pathlib.Path(pointer['status_path']).resolve()
                folder = pathlib.Path(pointer['capture_dir']).resolve()
                if session_id != self.session_id or payload != self.payload_path:
                    self.session_id, self.folder = session_id, folder
                    self.payload_path, self.status_path = payload, status
                    self.status = {}
                    self._rows.clear()
                    self._offset = self.total_seen = self.last_id = self.invalid_rows = self.parse_failures = 0
                self.status = json.loads(status.read_text(encoding='utf-8-sig'))
                self.error = None
                if not payload.exists():
                    return
                with payload.open('rb') as stream:
                    stream.seek(self._offset)
                    while True:
                        line = stream.readline()
                        if not line.endswith(b'\n'):
                            break
                        self._offset = stream.tell()
                        if not line.strip():
                            continue
                        try:
                            summary, detail = self._summary(json.loads(line))
                        except (ValueError, KeyError, TypeError) as exc:
                            self.invalid_rows += 1
                            self.error = f'Capture row rejected: {exc}'
                            continue
                        self.last_id = summary['id']
                        self.total_seen += 1
                        self.parse_failures += int(bool(summary['parseError']))
                        self._rows[self.last_id] = (summary, detail)
                        if len(self._rows) > self.max_packets:
                            self._rows.popitem(last=False)
            except (OSError, ValueError, KeyError, TypeError) as exc:
                self.error = f'Live capture unavailable: {exc}'

    def _capture_error(self):
        reasons = []
        transient = self.status.get('last_transient_error')
        for key in ('watcher_error', 'capture_error', 'metadata_error', 'status_publish_error'):
            if not self.status.get(key):
                continue
            # Historical recovery diagnostics are context only for a matching
            # error that is still current; never promote them to a new failure.
            detail = (transient if key in ('metadata_error', 'status_publish_error')
                      and isinstance(transient, dict) and transient.get('message') == self.status[key] else {})
            context = ', '.join(f'{field}={value}' for field in ('stage', 'filename')
                                if (value := self.status.get(f'{key}_{field}')
                                    or self.status.get(f'error_{field}') or self.status.get(field) or detail.get(field)))
            reasons.append(f'{key}: {self.status[key]}' + (f' ({context})' if context else ''))
        return '; '.join(reasons) or None

    def _connection(self):
        state = self.status.get('state', 'waiting')
        if state in ('failed', 'stopped'):
            return False, state
        try:
            stamp = datetime.datetime.fromisoformat(self.status.get('updated_utc', '').replace('Z', '+00:00'))
            age = (datetime.datetime.now(datetime.timezone.utc) - stamp).total_seconds()
            fresh = -2 <= age <= 3
        except (ValueError, TypeError):
            fresh = False
        identity = (type(self.status.get('pid')) is int and self.status['pid'] > 0
                    and type(self.status.get('capture_pid')) is int and self.status['capture_pid'] > 0
                    and type(self.status.get('process_create_time')) in (int, float) and self.status['process_create_time'] > 0
                    and isinstance(self.status.get('exe'), str) and bool(self.status['exe'])
                    and self.status.get('session_id') == self.session_id)
        connected = not self.error and fresh and identity and state in ('running', 'observing', 'capturing', 'live')
        return connected, (state if identity else 'identity-unverified') if fresh else ('stale' if self.session_id else 'waiting')

    def session_payload(self):
        self.refresh()
        with self.lock:
            connected, state = self._connection()
            packets = [copy.deepcopy(pair[0]) for pair in self._rows.values()]
            counts = collections.Counter(label for packet in packets for label in packet['labels'])
            return {'mode': 'live', 'liveConnected': connected, 'captureState': state,
                'captureStatus': copy.deepcopy(self.status),
                'error': '; '.join(filter(None, (self._capture_error(), self.error))) or None,
                'canForward': False, 'forwardReason': FORWARD_REASON, 'totalSeen': self.total_seen,
                'bufferLimit': self.max_packets, 'invalidRows': self.invalid_rows,
                'cursor': {'session': self.session_id, 'after': self.last_id},
                'session': {'id': self.session_id, 'title': 'ROB · live capture', 'source': 'Current WinDivert capture (observe-only)',
                            'capturePath': str(self.folder) if self.folder else None, 'packetCount': len(packets),
                            'startUtc': self.status.get('started_utc'), 'endUtc': None,
                            'durationSeconds': packets[-1]['elapsed'] if packets else 0, 'parseFailures': self.parse_failures,
                            'remote': None},
                'packets': packets, 'messages': [{'name': name, 'count': total} for name, total in sorted(counts.items())]}

    def events_since(self, session_id, after):
        with self.lock:
            self.refresh()
            oldest = next(iter(self._rows), self.last_id + 1)
            if session_id != self.session_id or after > self.last_id or after < oldest - 1:
                snapshot = self.session_payload()
                return [{'event': 'reset', 'id': self.event_id(snapshot['cursor']['after']), 'data': snapshot}]
            return [{'event': 'packet', 'id': self.event_id(ident), 'data': copy.deepcopy(pair[0])}
                    for ident, pair in self._rows.items() if ident > after]

    def event_id(self, ident):
        from urllib.parse import quote
        return quote(self.session_id or '', safe='') + '/' + str(ident)

    def semantic_codec(self):
        try:
            stat = self.codec_path.stat()
            stamp = (stat.st_mtime_ns, stat.st_size)
        except OSError:
            self._codec = None
            self.codec_error = 'Semantic codec not available.'
            return None
        if stamp != self._codec_stamp:
            self._codec_stamp = stamp
            try:
                if str(PROJECT_ROOT) not in sys.path:
                    sys.path.insert(0, str(PROJECT_ROOT))
                # Compile source directly: same-second edits must not reuse pyc.
                namespace = {'__name__': 'packet_studio_semantic_codec', '__file__': str(self.codec_path)}
                import types
                module = types.ModuleType(namespace['__name__'])
                module.__dict__.update(namespace)
                sys.modules[module.__name__] = module
                exec(compile(self.codec_path.read_bytes(), str(self.codec_path), 'exec'), module.__dict__)
                if not callable(getattr(module, 'decode_command', None)):
                    raise ValueError('semantic_codec has no decode_command')
                self._codec, self.codec_error = module, None
            except Exception as exc:
                self._codec = None
                self.codec_error = f'{type(exc).__name__}: {exc}'
        return self._codec

    def decode_body(self, body, label=None, index=0):
        codec = self.semantic_codec()
        fallback = {'commandIndex': index, 'command': label, 'arguments': [], 'complete': False,
                    'amount': {'value': None, 'source': None, 'reason': 'No proven amount field.'}, 'evidence': []}
        if codec is None:
            return {**fallback, 'state': 'unavailable' if self._codec_stamp is None else 'error', 'reason': self.codec_error}
        try:
            decoded = codec.decode_command(body)
            if decoded is None:
                return {**fallback, 'state': 'unsupported', 'reason': 'Application semantics unsupported by the current codec.'}
            if not isinstance(decoded, dict):
                raise ValueError('Semantic decoder returned an invalid result')
            return {**fallback, **decoded, 'commandIndex': index, 'state': 'decoded',
                    'reason': decoded.get('reason') or ('Proven schema' if decoded.get('complete') else 'Partial schema; unresolved fields remain unknown.')}
        except Exception as exc:
            return {**fallback, 'state': 'error', 'reason': f'{type(exc).__name__}: {exc}'}

    def packet(self, ident, session_id=None):
        with self.lock:
            self.refresh()
            if session_id is not None and session_id != self.session_id:
                raise SessionChangedError('Capture session changed; request a new snapshot')
            return self.annotate_packet(self._rows[ident][1])

    def annotate_packet(self, original):
        with self.lock:
            detail = copy.deepcopy(original)
            detail['semanticCommands'] = [self.decode_body(bytes.fromhex(command['application']['data_hex']),
                command['application'].get('label'), index) for index, command in enumerate((detail['parsed'] or {}).get('commands', [])) if command.get('application')]
            proven = [s.get('amount', {}).get('value') for s in detail['semanticCommands'] if s.get('amount', {}).get('value') is not None]
            if len(proven) == 1:
                detail['annotations']['amount'] = proven[0]
            return detail


class BridgeIPC:
    ALLOWED_COMMANDS = ('laundering_put', 'laundering_take_dirty')

    def __init__(self, folder, store):
        self.folder = pathlib.Path(folder).resolve()
        self.store = store
        self.lock = threading.RLock()
        self._event_offset = 0
        self._receipts = collections.deque(maxlen=100)
        self._events = collections.deque(maxlen=100)
        self._queued_tokens = {}
        self._session = None
        self.autoedit_policy_path = PROJECT_ROOT / 'autoedit_policy.py'
        self._autoedit_stamp = None
        self._autoedit_module = None
        self._autoedit_error = None
        self.catalog_bridge_path = PROJECT_ROOT / 'catalog_bridge.py'
        self._catalog_stamp = None
        self._catalog_module = None
        self._catalog_error = None

    def autoedit_policy(self):
        """Use the parent's pure policy, including before Native is ready."""
        try:
            path = pathlib.Path(self.autoedit_policy_path)
            stat = path.stat()
            stamp = (str(path.resolve()), stat.st_mtime_ns, stat.st_size)
            if stamp != self._autoedit_stamp:
                module = load_module(path, 'packet_studio_autoedit_policy')
                if not isinstance(module.AUTOEDIT_SCHEMA, dict) or not callable(module.validate_autoedit_rule):
                    raise ValueError('Shared autoedit policy contract unavailable')
                self._autoedit_module, self._autoedit_stamp = module, stamp
            self._autoedit_error = None
            return self._autoedit_module
        except (OSError, ValueError, TypeError, AttributeError, SyntaxError, ImportError) as exc:
            self._autoedit_module = self._autoedit_stamp = None
            self._autoedit_error = f'Shared autoedit policy unavailable: {exc}'
            return None

    def catalog_bridge(self):
        """Load the shared catalog rule validator; never import transport code."""
        try:
            path = pathlib.Path(self.catalog_bridge_path)
            stat = path.stat()
            stamp = (str(path.resolve()), stat.st_mtime_ns, stat.st_size)
            if stamp != self._catalog_stamp:
                module = load_module(path, 'packet_studio_catalog_bridge')
                if not callable(getattr(module, 'normalise_rules', None)):
                    raise ValueError('Shared catalog bridge contract unavailable')
                self._catalog_module, self._catalog_stamp = module, stamp
            self._catalog_error = None
            return self._catalog_module
        except (OSError, ValueError, TypeError, AttributeError, SyntaxError, ImportError) as exc:
            self._catalog_module = self._catalog_stamp = None
            self._catalog_error = f'Shared catalog bridge unavailable: {exc}'
            return None

    def _read_events(self):
        path = self.folder / 'bridge-events.jsonl'
        try:
            if path.stat().st_size < self._event_offset:
                self._event_offset = 0
            with path.open('rb') as stream:
                stream.seek(self._event_offset)
                while True:
                    line = stream.readline()
                    if not line.endswith(b'\n'):
                        break
                    self._event_offset = stream.tell()
                    try:
                        event = json.loads(line)
                    except ValueError:
                        continue
                    self._events.append(event)
                    if event.get('type') == 'request-result':
                        self._receipts.append(event)
                        if event.get('op') == 'release' and event.get('ok') is False:
                            for token, request_id in list(self._queued_tokens.items()):
                                if event.get('id') == request_id:
                                    del self._queued_tokens[token]
        except OSError:
            pass

    def status(self):
        with self.lock:
            self.store.refresh()
            self._read_events()
            empty = {'session_id': self.store.session_id, 'mode': 'unavailable', 'ready': False,
                     'canForward': False, 'canEdit': False, 'reason': 'Privileged bridge unavailable; parent has not published a ready status.',
                     'held_count': 0, 'pending': [], 'allowedCommands': list(self.ALLOWED_COMMANDS)}
            try:
                data = json.loads((self.folder / 'bridge-status.json').read_text(encoding='utf-8-sig'))
                if not isinstance(data, dict) or not isinstance(data.get('pending', []), list):
                    raise ValueError('Invalid bridge status')
                result = {**empty, **data, 'allowedCommands': list(self.ALLOWED_COMMANDS)}
                if data.get('session_id') != self.store.session_id or not self.store.session_id:
                    result.update(ready=False, canForward=False, canEdit=False, pending=[], reason='Bridge/capture session mismatch. Wait for the current bridge session.')
                elif data.get('mode') not in ('observing', 'armed') or data.get('ready') is not True:
                    result.update(ready=False, canForward=False, canEdit=False)
                else:
                    # Capability bits must be literal booleans, never truthy text.
                    result['canForward'] = data.get('canForward') is True
                    result['canEdit'] = data.get('canEdit') is True
                    stamp = data.get('updated_utc') or data.get('updatedUtc')
                    if stamp:
                        age = (datetime.datetime.now(datetime.timezone.utc) - datetime.datetime.fromisoformat(stamp.replace('Z', '+00:00'))).total_seconds()
                    else:
                        age = datetime.datetime.now(datetime.timezone.utc).timestamp() - (self.folder / 'bridge-status.json').stat().st_mtime
                    if not -2 <= age <= 3:
                        result.update(ready=False, canForward=False, canEdit=False, reason='Bridge heartbeat is stale; commands blocked.')
                if result['session_id'] != self._session:
                    self._queued_tokens.clear()
                    self._session = result['session_id']
            except (OSError, ValueError, TypeError) as exc:
                result = {**empty, 'reason': f'Privileged bridge unavailable: {exc}'}
                # Launcher metadata explains an absent publisher; it is never a
                # driver status and cannot grant readiness/capabilities or mask
                # an existing broker status, malformed file or access failure.
                if isinstance(exc, FileNotFoundError):
                    try:
                        launch = json.loads((self.folder / 'bridge-launch-state.json').read_text(encoding='utf-8-sig'))
                        if (isinstance(launch, dict) and launch.get('source') == 'assistant-launch-control'
                                and launch.get('state') == 'approval_expired' and launch.get('command_executed') is False):
                            result['launchState'] = 'approval_expired'
                            result['reason'] = 'Privileged bridge has not started: the Hermes launch approval expired before execution. A new user-confirmed launch is required.'
                    except (OSError, ValueError, TypeError):
                        pass
            codec = self.store.semantic_codec()
            result['canEdit'] = result['canEdit'] is True and codec is not None and callable(getattr(codec, 'encode_command', None))
            if not result['canEdit']:
                result['editReason'] = self.store.codec_error or 'Bridge has no proven semantic edit capability.'
            policy = self.autoedit_policy()
            result['autoeditSchema'] = copy.deepcopy(policy.AUTOEDIT_SCHEMA) if policy else {}
            result['autoeditExamples'] = copy.deepcopy(getattr(policy, 'AUTOEDIT_EXAMPLES', {})) if policy else {}
            result['canAutoEdit'] = (result['ready'] is True and result['canForward'] is True
                and codec is not None and callable(getattr(codec, 'encode_command', None))
                and result.get('autoedit_supported') is True and policy is not None)
            result['autoeditReason'] = ('' if result['canAutoEdit'] else self._autoedit_error
                or (result.get('reason') if result['ready'] is not True or result['canForward'] is not True else None)
                or self.store.codec_error or 'Native autoedit capability/semantic encoder unavailable.')
            catalog = self.catalog_bridge()
            result['catalogSupported'] = result.get('catalog_supported') is True
            if type(result.get('catalog_rule_count')) is not int:
                result['catalog_rule_count'] = 0
            if not isinstance(result.get('catalog_rules'), list):
                result['catalog_rules'] = []
            result['canCatalogArm'] = (result['ready'] is True and result['canForward'] is True
                and result['catalogSupported'] is True and catalog is not None)
            result['catalogReason'] = ('' if result['canCatalogArm'] else self._catalog_error
                or (result.get('reason') if result['ready'] is not True or result['canForward'] is not True else None)
                or ('Restart the updated privileged bridge to enable catalog-wide arm.'
                    if not result['catalogSupported'] else None)
                or 'Catalog edit validator unavailable.')
            for held in result['pending']:
                body_hex = held.get('body_hex') or held.get('original_body_hex')
                if isinstance(body_hex, str):
                    try:
                        held['decoded'] = self.store.decode_body(bytes.fromhex(body_hex), held.get('command'))
                    except ValueError:
                        held['decoded'] = None
            result['receipts'] = list(self._receipts)
            result['semanticCodecRevision'] = ':'.join(map(str, self.store._codec_stamp)) if self.store._codec_stamp else 'unavailable'
            result['semanticCodecError'] = self.store.codec_error
            result['events'] = list(self._events)
            result['queuedTokens'] = list(self._queued_tokens)
            return result

    def autoedit_preview(self, command):
        """Local codec proof only. No held token, network send, or IPC write."""
        with self.lock:
            if not isinstance(command, dict) or not {'command','edits'} <= set(command) or set(command)-{'command','edits','field_types'}:
                raise ValueError('Preview accepts only command, edits and automatically inferred field types')
            policy = self.autoedit_policy()
            if policy is None:
                raise ValueError(self._autoedit_error)
            name, edits = command['command'], command['edits']
            if not isinstance(name, str) or name not in policy.AUTOEDIT_SCHEMA or not isinstance(edits, dict):
                raise ValueError('No verified editable schema for the selected command')
            field_types={}
            if edits:
                options={'field_types':command['field_types']} if 'field_types' in command else {}
                validated=policy.validate_autoedit_rule(name, edits, True,**options)
                edits=validated['edits'];field_types=validated.get('field_types') or {}
            self.store.refresh()
            body_hex = source = None
            # Prefer a real outgoing body from this capture, never a matching
            # command-name history template or a client-supplied byte string.
            with self.store.lock:
                for _, detail in reversed(self.store._rows.values()):
                    if detail.get('direction') != 'out':
                        continue
                    for transport in (detail.get('parsed') or {}).get('commands', []):
                        candidate = (transport.get('application') or {}).get('data_hex')
                        if candidate and self.store.decode_body(bytes.fromhex(candidate)).get('command') == name:
                            body_hex = candidate
                            source = dict(mode='current-observed', session_id=self.store.session_id,
                                capture=str(self.store.folder), id=detail['id'])
                            break
                    if body_hex:
                        break
            if body_hex is None:
                sample = getattr(policy, 'AUTOEDIT_EXAMPLES', {}).get(name) or {}
                body_hex, source = sample.get('body_hex'), copy.deepcopy(sample.get('source'))
                if not isinstance(source, dict) or source.get('mode') != 'recorded-example':
                    raise ValueError('No labelled parser example or observed body is available')
            if not isinstance(body_hex, str):
                raise ValueError('No parsed body available for configuration preview')
            original = bytes.fromhex(body_hex)
            before = self.store.decode_body(original, name)
            codec = self.store.semantic_codec()
            if before.get('state') != 'decoded' or before.get('command') != name or not callable(getattr(codec, 'encode_command', None)):
                raise ValueError('Proven codec/encoder unavailable for configuration preview')
            experimental = type(edits.get('amount')) is int and edits['amount'] < 0
            native_edits = {key:value for key,value in edits.items() if key not in field_types and not (experimental and key=='amount')}
            if native_edits:
                self.validate_edits(dict(command=name, body_hex=body_hex), native_edits)
            if field_types:
                typed_codec=load_module(PROJECT_ROOT/'experimental_wire.py','packet_studio_experimental_preview')
                edited=typed_codec.encode_typed_command(original,edits,field_types)
                after=typed_codec.decode_typed_command(edited,field_types)
            else:
                encoder = getattr(codec,'encode_experimental_command' if experimental else 'encode_command',None)
                decoder = getattr(codec,'decode_experimental_command' if experimental else 'decode_command',None)
                if not callable(encoder) or not callable(decoder):
                    raise ValueError('Requested experimental codec is unavailable')
                edited = encoder(original, edits)
                after = decoder(edited) if experimental else self.store.decode_body(edited,name)
            native_after = self.store.decode_body(edited, name)
            return dict(mode='configuration-example-preview', command=name, edits=edits, source=source,
                original_body_hex=original.hex(), edited_body_hex=edited.hex(),
                original_decoded=before, edited_decoded=after, native_decoded=native_after,
                encoding_mode='experimental-typed' if field_types else 'experimental-signed32' if experimental else 'native',
                field_types=field_types, send_confirmed=False,
                application_execution_verified=False,
                reason='Local codec preview, not a held request or send template. Native decodes and edits each actual arrival.')

    def submit(self, command):
        import uuid
        with self.lock:
            status = self.status()
            if not status['ready']:
                raise ValueError(status['reason'] or 'Privileged bridge is not ready.')
            if not isinstance(command, dict) or command.get('op') not in ('arm', 'autoedit', 'catalog_arm', 'disarm', 'release', 'stop'):
                raise ValueError('Unsupported bridge operation')
            op = command['op']
            allowed_keys = ({'op', 'command', 'edits', 'continuous', 'field_types'} if op == 'autoedit' else
                {'op', 'rules'} if op == 'catalog_arm' else
                {'op', 'commands'} if op == 'arm' else {'op', 'token', 'edits', 'acknowledge_deadline_risk'} if op == 'release' else {'op'})
            if set(command) - allowed_keys:
                raise ValueError('Arbitrary payloads and extra bridge fields are forbidden')
            request = {'id': uuid.uuid4().hex, 'session_id': self.store.session_id, 'op': op}
            if op == 'autoedit':
                if status['canAutoEdit'] is not True:
                    raise ValueError(status.get('autoeditReason') or 'Native autoedit is not ready')
                policy = self.autoedit_policy()
                if policy is None:
                    raise ValueError(self._autoedit_error)
                options={}
                if 'field_types' in command:
                    if status.get('experimental_field_types_supported') is not True:
                        raise ValueError('Restart the updated bridge before applying automatic experimental field types')
                    options['field_types']=command['field_types']
                request.update(policy.validate_autoedit_rule(command.get('command'), command.get('edits'), command.get('continuous', True),**options))
            elif op == 'catalog_arm':
                if status.get('canCatalogArm') is not True:
                    raise ValueError(status.get('catalogReason') or 'Catalog-wide live arm is not ready')
                module = self.catalog_bridge()
                if module is None:
                    raise ValueError(self._catalog_error or 'Catalog edit validator unavailable')
                request['rules'] = module.normalise_rules(command.get('rules'))
            elif op == 'arm':
                commands = command.get('commands')
                if not isinstance(commands, list) or not commands or len(set(commands)) != len(commands) or any(name not in self.ALLOWED_COMMANDS for name in commands):
                    raise ValueError('Choose only allowlisted command names')
                request['commands'] = commands
            elif op == 'release':
                token = command.get('token')
                held = next((item for item in status['pending'] if item.get('token') == token), None)
                if not status['canForward'] or not isinstance(token, str) or not held:
                    raise ValueError(status.get('reason') or 'Only a current genuinely held token can be forwarded')
                if token in self._queued_tokens:
                    raise ValueError('A release is already queued for this held token; wait for a receipt')
                acknowledge = command.get('acknowledge_deadline_risk', False)
                if type(acknowledge) is not bool:
                    raise ValueError('acknowledge_deadline_risk must be a strict boolean')
                if held.get('deadline_warning') is True and not acknowledge:
                    raise ValueError('Held request deadline risk requires explicit acknowledgement')
                edits = command.get('edits', {})
                if not isinstance(edits, dict):
                    raise ValueError('Typed edits must be a field/integer object')
                if edits:
                    if not status['canEdit']:
                        raise ValueError('Bridge editing is unavailable; proven semantic schema required')
                    self.validate_edits(held, edits)
                request.update(token=token, edits=edits, acknowledge_deadline_risk=acknowledge)
            # Append only the canonical IPC envelope; never bytes or destinations.
            path = self.folder / 'bridge-requests.jsonl'
            record = json.dumps(request, ensure_ascii=False, separators=(',', ':'), allow_nan=False).encode('utf-8')
            # Match FileIPC.poll's 16 KiB record bound, excluding the LF only.
            # HTTP body size omits the UUID/session envelope and is not enough.
            if len(record) > 16384:
                raise ValueError('Canonical IPC request exceeds 16 KiB bound')
            encoded = record + b'\n'
            with path.open('ab') as stream:
                stream.write(encoded)
                stream.flush()
            # Read back the exact append before reporting it queued, not executed.
            with path.open('rb') as stream:
                stream.seek(-len(encoded), 2)
                if stream.read() != encoded:
                    raise OSError('Bridge request append could not be verified')
            if op == 'release':
                self._queued_tokens[request['token']] = request['id']
            return {'id': request['id'], 'op': op, 'state': 'queued', 'confirmed': False,
                    'reason': ('Rule queued only; a matching request-result confirms arming, not forwarding. '
                               'An auto-edit-forwarded event reports Native send admission, not application execution.' if op == 'autoedit' else
                               'Saved catalog rules queued only; a matching request-result and active-rule readback confirm arming. '
                               'A catalog-edit-forwarded event reports Native send admission, not application execution.' if op == 'catalog_arm' else
                               'Request appended to privileged bridge IPC. Execution requires a matching request-result receipt.')}

    def validate_edits(self, held, edits):
        body_hex = held.get('body_hex') or held.get('original_body_hex')
        if not isinstance(body_hex, str):
            raise ValueError('Held body unavailable; no proven editable schema can be validated')
        try:
            body = bytes.fromhex(body_hex)
        except ValueError as exc:
            raise ValueError('Invalid held body schema') from exc
        semantic = self.store.decode_body(body, held.get('command'))
        codec = self.store.semantic_codec()
        if semantic.get('state') != 'decoded' or codec is None or not callable(getattr(codec, 'encode_command', None)):
            raise ValueError('Proven editable semantic codec/encoder unavailable')
        if semantic.get('command') != held.get('command'):
            raise ValueError('Held command and proven schema disagree')
        arguments = semantic.get('arguments', [])
        if isinstance(arguments, dict):
            arguments = [dict(value, name=name) if isinstance(value, dict) else {'name': name, 'value': value} for name, value in arguments.items()]
        by_name = {argument.get('name'): argument for argument in arguments if isinstance(argument, dict)}
        ranges = {'int8': (-128, 127), 'uint8': (0, 255), 'int16': (-32768, 32767),
                  'uint16': (0, 65535), 'int32': (-2147483648, 2147483647), 'uint32': (0, 4294967295),
                  'int64': (-(2 ** 53 - 1), 2 ** 53 - 1), 'uint64': (0, 2 ** 53 - 1)}
        for name, value in edits.items():
            argument = by_name.get(name)
            field_proof = bool(argument and argument.get('editable') is True
                and type(argument.get('bit_offset')) is int and type(argument.get('bit_width')) is int
                and argument['bit_width'] > 0 and type(argument.get('minimum')) is int and type(argument.get('maximum')) is int)
            if not argument or argument.get('value') is None or argument.get('editable') is False or not (semantic.get('complete') is True or argument.get('proven') is True or field_proof):
                raise ValueError(f'Field {name!r} has no proven editable schema')
            bounds = ranges.get(str(argument.get('type', '')).removeprefix('System.').lower())
            if bounds is None or type(value) is not int:
                raise ValueError(f'Field {name!r} requires a proven integer type')
            bounds = (max(bounds[0], argument['minimum']) if type(argument.get('minimum')) is int else bounds[0],
                      min(bounds[1], argument['maximum']) if type(argument.get('maximum')) is int else bounds[1])
            if not bounds[0] <= value <= bounds[1]:
                raise ValueError(f'Field {name!r} is outside the proven integer range')
        try:
            replacement = codec.encode_command(body, edits)
            if not isinstance(replacement, bytes) or len(replacement) != len(body) or replacement[:6] != body[:6] or replacement[13:] != body[13:]:
                raise ValueError('Encoder changed immutable command identity/envelope')
            roundtrip = self.store.decode_body(replacement, held.get('command'))
            args = roundtrip.get('arguments', [])
            if isinstance(args, dict):
                values = {name: value.get('value') if isinstance(value, dict) else value for name, value in args.items()}
            else:
                values = {arg.get('name'): arg.get('value') for arg in args if isinstance(arg, dict)}
            if roundtrip.get('state') != 'decoded' or roundtrip.get('command') != semantic.get('command') or any(type(values.get(name)) is not int or values[name] != value for name, value in edits.items()):
                raise ValueError('Edited field values did not roundtrip through the semantic codec')
        except Exception as exc:
            raise ValueError(f'Semantic edit validation failed: {exc}') from exc


class LiveHandler(preview.PreviewHandler):
    server_version = 'PacketStudioLive/1'
    # No idle keepalive sockets to retain an exclusive Windows port at restart.
    # SSE explicitly streams until stopping; ordinary responses close normally.
    protocol_version = 'HTTP/1.0'

    def _error(self, status, message):
        self._reply(status, preview.PacketStore._encode({'error': message, 'mode': 'live'}))

    def _bridge_status(self):
        controller = getattr(self.server, 'bridge_restart', None)
        return {**self.server.bridge.status(), 'csrfToken': self.server.csrf_token,
                'bridgeRestart': controller.status() if controller else {'state':'unavailable', 'ready':False}}

    def do_GET(self):
        import re
        import urllib.parse
        if not self._origin_allowed():
            return
        parsed_url = urllib.parse.urlsplit(self.path)
        path = urllib.parse.unquote(parsed_url.path)
        query = urllib.parse.parse_qs(parsed_url.query, keep_blank_values=True)
        encode = preview.PacketStore._encode
        try:
            if path == '/api/health':
                snapshot = self.server.packet_store.session_payload()
                bridge = self.server.bridge.status()
                return self._reply(200, encode({'appId': preview.APP_ID, 'mode': 'live', 'instanceId': getattr(self.server, 'instance_id', None),
                    'liveConnected': snapshot['liveConnected'], 'captureState': snapshot['captureState'], 'error': snapshot['error'],
                    'canForward': bridge['canForward'], 'canEdit': bridge['canEdit'], 'forwardReason': bridge['reason'],
                    'features': {'liveCapture': True, 'forward': bridge['canForward'], 'checksum': False, 'sequence': False, 'preview': True}}))
            if path == '/api/session':
                data = self.server.packet_store.session_payload()
                bridge = self.server.bridge.status()
                data.update(canForward=bridge['canForward'], canEdit=bridge['canEdit'], forwardReason=bridge['reason'])
                return self._reply(200, encode(data))
            if path == '/api/bridge/status':
                return self._reply(200, encode(self._bridge_status()))
            if path == '/api/events':
                return self._stream_events(query)
            if path == '/api/history' or path.startswith('/api/history/packet/'):
                with self.server.history_lock:
                    if self.server.history is None:
                        self.server.history = preview.PacketStore(self.server.history_folder)
                    history = self.server.history
                if path == '/api/history':
                    return self._reply(200, history.session_bytes)
                token = path[len('/api/history/packet/'):]
                if not re.fullmatch('[1-9][0-9]*', token):
                    return self._error(404, 'Unknown historical packet')
                return self._reply(200, encode(self.server.packet_store.annotate_packet(history.packet(int(token)))))
            match = re.fullmatch(r'/api/packets?/([1-9][0-9]*)', path)
            if match:
                self.server.packet_store.refresh()
                session = query.get('session', [None])[0]
                if session is not None and session != self.server.packet_store.session_id:
                    return self._error(409, 'Capture session changed; reload the current snapshot.')
                return self._reply(200, encode(self.server.packet_store.packet(int(match[1]), session_id=session)))
            return super().do_GET()
        except SessionChangedError as exc:
            return self._error(409, str(exc))
        except KeyError:
            return self._error(404, 'Packet is unavailable or has left the live ring.')
        except (OSError, ValueError, TypeError) as exc:
            return self._error(400, str(exc))

    def _stream_events(self, query):
        import urllib.parse
        store = self.server.packet_store
        try:
            last = self.headers.get('Last-Event-ID')
            if last:
                session, token = last.rsplit('/', 1)
                session = urllib.parse.unquote(session)
            else:
                session = query.get('session', [None])[0] or None
                token = query.get('after', ['0'])[0]
            if not str(token).isdigit() or len(str(token)) > 18:
                raise ValueError('Invalid event cursor')
            after = int(token)
        except (ValueError, TypeError):
            return self._error(400, 'Invalid event cursor')
        if not self.server.sse_slots.acquire(blocking=False):
            return self._error(503, 'Too many open live streams')
        try:
            self.send_response(200)
            self.send_header('Content-Type', 'text/event-stream; charset=utf-8')
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Cross-Origin-Resource-Policy', 'same-origin')
            self.send_header('Connection', 'close')
            self.end_headers()
            self.close_connection = True
            if self.command == 'HEAD':
                return
            self.connection.settimeout(5)
            self.wfile.write(b'retry: 1000\n\n')
            self.wfile.flush()
            ticks = 0
            while not self.server.stopping.is_set():
                for event in store.events_since(session, after):
                    self.wfile.write(('id: ' + event['id'] + '\nevent: ' + event['event'] + '\ndata: ').encode()
                        + preview.PacketStore._encode(event['data']) + b'\n\n')
                    if event['event'] == 'reset':
                        cursor = event['data']['cursor']
                        session, after = cursor['session'], cursor['after']
                    else:
                        session, after = event['data']['captureSessionId'], event['data']['id']
                if ticks % 4 == 0:
                    snapshot = store.session_payload()
                    status = {key: value for key, value in snapshot.items() if key not in ('packets', 'messages')}
                    self.wfile.write(b'event: status\ndata: ' + preview.PacketStore._encode(status) + b'\n\n')
                    self.wfile.write(b'event: bridge\ndata: ' + preview.PacketStore._encode(self._bridge_status()) + b'\n\n')
                if ticks % 20 == 0:
                    self.wfile.write(b': heartbeat\n\n')
                self.wfile.flush()
                ticks += 1
                self.server.stopping.wait(.25)
        except (OSError, ConnectionError):
            pass
        finally:
            self.server.sse_slots.release()

    def _bridge_restart_active(self):
        controller = getattr(self.server, 'bridge_restart', None)
        return bool(controller and controller.status().get('state') in ('awaiting-approval', 'launch-dispatched', 'pending'))

    def do_POST(self):
        import secrets
        import urllib.parse
        if not self._origin_allowed():
            return
        path = urllib.parse.urlsplit(self.path).path
        if self.path == '/api/restart':
            return self._restart_ui()
        if self.path == '/api/bridge/restart':
            return self._restart_bridge()
        if path not in ('/api/bridge/command', '/api/bridge/autoedit/preview'):
            return self._error(405, 'No arbitrary packet send, replay or raw editing endpoint exists.')
        if not secrets.compare_digest(self.headers.get('X-Packet-Studio-CSRF', '').encode('utf-8'), self.server.csrf_token.encode('ascii')):
            return self._error(403, 'Missing or invalid Packet Studio runtime CSRF token')
        if path == '/api/bridge/command' and self._bridge_restart_active():
            return self._error(409, 'Bridge restart is in progress; other bridge mutations are blocked')
        if self.headers.get_content_type() != 'application/json' or self.headers.get('Transfer-Encoding'):
            return self._error(400, 'Bridge commands require a bounded JSON body')
        try:
            length = int(self.headers.get('Content-Length', '0'))
            if not 1 <= length <= 16384:
                raise ValueError('Bridge request body must be 1–16384 bytes')
            self.connection.settimeout(5)
            command = json.loads(self.rfile.read(length))
            if path == '/api/bridge/autoedit/preview':
                return self._reply(200, preview.PacketStore._encode(self.server.bridge.autoedit_preview(command)))
            result = self.server.bridge.submit(command)
            return self._reply(202, preview.PacketStore._encode(result))
        except (ValueError, TypeError, KeyError) as exc:
            return self._error(409, str(exc))
        except OSError as exc:
            return self._error(503, f'Bridge IPC unavailable: {exc}')

    def _restart_ui(self):
        # A fixed UI-only operation: no bridge IPC and no client launch options.
        import secrets
        host = f'127.0.0.1:{self.server.server_address[1]}'
        if (self.client_address[0] != '127.0.0.1'
                or self.headers.get_all('Host') != [host]
                or self.headers.get_all('Origin') != ['http://' + host]
                or self.headers.get_all('X-Packet-Studio-CSRF') != [self.server.csrf_token]):
            return self._error(403, 'Restart requires exact loopback Host/Origin and runtime CSRF token')
        if not secrets.compare_digest(self.headers['X-Packet-Studio-CSRF'], self.server.csrf_token):
            return self._error(403, 'Invalid runtime CSRF token')
        if (self.headers.get_content_type() != 'application/json'
                or self.headers.get('Transfer-Encoding')
                or len(self.headers.get_all('Content-Length', [])) != 1):
            return self._error(400, 'Restart requires a bounded JSON object')
        try:
            length = int(self.headers['Content-Length'])
            if not 2 <= length <= 128:
                raise ValueError('Restart body must be 2–128 bytes')
            self.connection.settimeout(5)
            if json.loads(self.rfile.read(length)) != {}:
                raise ValueError('Restart accepts only an empty object; arguments are forbidden')
        except (ValueError, TypeError, OSError) as exc:
            return self._error(400, str(exc))
        if not callable(self.server.restart_callback):
            return self._error(503, 'UI restart is not configured for this server')
        with self.server.restart_lock:
            if self.server.restart_pending or self._bridge_restart_active():
                return self._error(409, 'UI or bridge restart already in progress')
            self.server.restart_pending = True
        try:
            self._reply(202, preview.PacketStore._encode(dict(state='restarting', scope='ui-only',
                instanceId=self.server.instance_id, nativeBridgeUntouched=True, captureUntouched=True)))
            self.wfile.flush()
        except OSError:
            with self.server.restart_lock:
                self.server.restart_pending = False
            return
        # Non-daemon coordinator survives the main serve_forever loop exiting.
        threading.Thread(target=self.server.restart_callback, name='packet-studio-ui-restart', daemon=False).start()

    def _restart_bridge(self):
        # Same exact authority boundary as UI restart; HTTP never supplies args.
        import secrets
        host = f'127.0.0.1:{self.server.server_address[1]}'
        if (self.client_address[0] != '127.0.0.1'
                or self.headers.get_all('Host') != [host]
                or self.headers.get_all('Origin') != ['http://' + host]
                or self.headers.get_all('X-Packet-Studio-CSRF') != [self.server.csrf_token]):
            return self._error(403, 'Restart requires exact loopback Host/Origin and runtime CSRF token')
        if not secrets.compare_digest(self.headers['X-Packet-Studio-CSRF'], self.server.csrf_token):
            return self._error(403, 'Invalid runtime CSRF token')
        if (self.headers.get_all('Content-Type') != ['application/json']
                or self.headers.get('Transfer-Encoding')
                or len(self.headers.get_all('Content-Length', [])) != 1):
            return self._error(400, 'Restart requires a bounded JSON object')
        try:
            length = int(self.headers['Content-Length'])
            if not 2 <= length <= 128:
                raise ValueError('Restart body must be 2–128 bytes')
            self.connection.settimeout(5)
            raw = self.rfile.read(length)
            if len(raw) != length or json.loads(raw) != {}:
                raise ValueError('Restart accepts only an empty object; arguments are forbidden')
        except (ValueError, TypeError, OSError) as exc:
            return self._error(400, str(exc))
        if not restart_is_unprivileged():
            return self._error(403, 'Bridge restart refuses an elevated UI backend')
        controller = getattr(self.server, 'bridge_restart', None)
        if controller is None:
            return self._error(503, 'Fixed bridge restart is not configured for this server')
        try:
            with self.server.restart_lock:
                if self.server.restart_pending:
                    return self._error(409, 'UI restart already in progress')
                result = controller.request()
            return self._reply(202, preview.PacketStore._encode(result))
        except (ValueError, PermissionError) as exc:
            return self._error(409, str(exc))
        except OSError as exc:
            return self._error(503, f'Bridge restart unavailable: {exc}')

    def _deny_mutation(self):
        if self._origin_allowed():
            self._error(405, 'Only nonce-protected POST /api/bridge/command accepts allowlisted held-request operations.')

    do_PUT = _deny_mutation
    do_PATCH = _deny_mutation
    do_DELETE = _deny_mutation


class LiveHTTPServer(preview.http.server.ThreadingHTTPServer):
    daemon_threads = True

    def server_bind(self):
        # Windows SO_REUSEADDR can allow two listeners on the same endpoint.
        import socket
        if sys.platform == 'win32':
            self.allow_reuse_address = False
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        return super().server_bind()

    def shutdown(self):
        self.stopping.set()
        return super().shutdown()

    def server_close(self):
        super().server_close()
        if hasattr(self, 'closed'):
            self.closed.set()


def make_server(store, web_root, port=9845, bridge_dir=None, history_folder=None, *, restart_callback=None, bridge_restart=None):
    import secrets
    if type(port) is not int or not 0 <= port <= 65535:
        raise ValueError('Invalid loopback port')
    server = LiveHTTPServer(('127.0.0.1', port), LiveHandler)
    server.packet_store = store
    server.web_root = pathlib.Path(web_root).resolve()
    server.bridge = BridgeIPC(bridge_dir or store.pointer.parent, store)
    server.csrf_token = secrets.token_urlsafe(32)
    server.instance_id = secrets.token_urlsafe(24)
    server.restart_callback = restart_callback
    server.bridge_restart = bridge_restart
    server.restart_lock = threading.Lock()
    server.restart_pending = False
    server.closed = threading.Event()
    server.sse_slots = threading.BoundedSemaphore(16)
    server.stopping = threading.Event()
    server.history = None
    server.history_lock = threading.Lock()
    server.history_folder = pathlib.Path(history_folder or preview.DEFAULT_CAPTURE)
    return server


def restart_is_unprivileged():
    import os
    if sys.platform == 'win32':
        import ctypes
        return not ctypes.windll.shell32.IsUserAnAdmin()
    return not hasattr(os, 'geteuid') or os.geteuid() != 0


def wait_ui_port_released(host, port):
    import socket
    import time
    deadline = time.monotonic() + 15
    while True:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                if sys.platform == 'win32':
                    probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                else:
                    probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                probe.bind((host, port))
            return
        except OSError:
            if time.monotonic() >= deadline:
                raise TimeoutError('UI port was not released; no replacement was launched')
            time.sleep(.1)


def restart_ui_backend(server, *, launch=None, wait_port=None):
    """Gracefully replace only this UI; all launch values are server-owned.

    The coordinator runs in a non-daemon thread after the HTTP ack is flushed.
    Tests inject launch/wait seams and never restart any real process.
    """
    import subprocess
    if not restart_is_unprivileged():
        raise PermissionError('UI restart refuses an elevated backend; no process was changed')
    command = [str(pathlib.Path(sys.executable).resolve()), str(UI_ROOT / 'live_backend.py'),
        '--pointer', str(server.packet_store.pointer.resolve()),
        '--bridge-dir', str(server.bridge.folder.resolve()),
        '--history', str(server.history_folder.resolve()),
        '--buffer', str(server.packet_store.max_packets), '--port', str(server.server_address[1])]
    server.shutdown()
    if not server.closed.wait(15):
        raise TimeoutError('Old UI listener did not close; no replacement was launched')
    (wait_port or wait_ui_port_released)('127.0.0.1', server.server_address[1])
    # No Chrome launch, shell, elevation, driver or bridge process operation.
    with (UI_ROOT / 'restart.log').open('a', encoding='utf-8') as log:
        return (launch or subprocess.Popen)(command, cwd=str(UI_ROOT), shell=False,
            stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))


def configure_bridge_restart(server):
    """Install the inert fixed coordinator only for the canonical live spool."""
    from bridge_restart import BridgeRestartController
    live = PROJECT_ROOT / 'live'
    server.bridge_restart = None
    if (restart_is_unprivileged() and server.packet_store.pointer == live / 'current.json'
            and server.bridge.folder == live):
        server.bridge_restart = BridgeRestartController()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--pointer', type=pathlib.Path, default=PROJECT_ROOT / 'live' / 'current.json')
    ap.add_argument('--bridge-dir', type=pathlib.Path)
    ap.add_argument('--history', type=pathlib.Path, default=preview.DEFAULT_CAPTURE)
    ap.add_argument('--buffer', type=int, default=5000)
    ap.add_argument('--port', type=int, default=9845)
    ap.add_argument('--open-app', action='store_true')
    args = ap.parse_args()
    store = LivePacketStore(args.pointer, max_packets=args.buffer)
    server = make_server(store, UI_ROOT / 'web', args.port, args.bridge_dir, args.history)
    configure_bridge_restart(server)
    if restart_is_unprivileged():
        server.restart_callback = lambda: restart_ui_backend(server)
    url = f'http://127.0.0.1:{server.server_address[1]}/'
    print('Packet Studio live spool viewer: ' + url, flush=True)
    print('No elevation, driver, capture process or game is launched by this server.', flush=True)
    if args.open_app:
        preview.open_chromium(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.stopping.set()
        server.server_close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
