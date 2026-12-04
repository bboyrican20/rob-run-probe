"""Packet Studio: unprivileged, loopback-only DESIGN PREVIEW server.
Reads a saved capture. There is no live capture, packet send, interception,
sequence-upkeep, checksum-signing, or game-transaction HTTP endpoint.
"""
import argparse
import collections
import datetime
import http.server
import importlib.util
import json
import mimetypes
import os
import pathlib
import re
import subprocess
import sys
import urllib.parse
import urllib.request

UI_ROOT = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = UI_ROOT.parent
APP_ID = 'rob-packet-studio'
DEFAULT_CAPTURE = PROJECT_ROOT / 'capture-20261111-110915'
FEATURES = {'liveCapture': False, 'forward': False, 'checksum': False,
            'sequence': False, 'preview': True}
KNOWN_LABELS = {'laundering_put', 'laundering_take_dirty', 'laundering_take',
                'battle_input', 'ack_update', 'anti_cheat_client_to_server',
                'anti_cheat_server_to_client'}

_typed_spec = importlib.util.spec_from_file_location('packet_studio_typed_values', PROJECT_ROOT / 'typed_values.py')
_typed_values = importlib.util.module_from_spec(_typed_spec)
_typed_spec.loader.exec_module(_typed_values)


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def address(ip, port):
    return f'[{ip}]:{port}' if ':' in ip else f'{ip}:{port}'


class PacketStore:
    def __init__(self, folder):
        self.folder = pathlib.Path(folder).resolve()
        spec = importlib.util.spec_from_file_location('packet_studio_readonly_enet', PROJECT_ROOT / 'enet_reader.py')
        reader = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(reader)
        rows = [json.loads(line) for line in (self.folder / 'payloads.jsonl').read_text(encoding='utf-8').splitlines() if line.strip()]
        state_file = self.folder / 'status.json'
        state = json.loads(state_file.read_text(encoding='utf-8')) if state_file.exists() else {}
        self._details = {}
        packets = []
        counts = collections.Counter()
        endpoints = collections.Counter()
        parse_failures = 0
        for row in rows:
            ident = row['id']
            if type(ident) is not int or ident < 1 or ident in self._details:
                raise ValueError('Saved capture has duplicate or invalid packet IDs')
            raw_payload = bytes.fromhex(row['payload_hex'])
            if len(raw_payload) != row['payload_bytes']:
                raise ValueError(f'Packet {ident} has inconsistent payload length')
            labels = []
            app_counter = None
            commands = []
            parse_error = None
            try:
                parsed = reader.parse_enet(raw_payload)
            except ValueError as exc:
                parsed = None
                parse_error = str(exc)
                parse_failures += 1
            if parsed:
                for command in parsed['commands']:
                    commands.append({'name': command['name'], 'channel': command['channel'],
                                     'reliableSequence': command['reliable_sequence'],
                                     'dataBytes': command['data_length']})
                    app = command.get('application')
                    if not app:
                        continue
                    label = app.get('label')
                    if label and label not in labels:
                        labels.append(label)
                    for text in app.get('readable_strings', []):
                        if text in KNOWN_LABELS and text not in labels:
                            labels.append(text)
                    data = bytes.fromhex(app['data_hex'])
                    if app_counter is None and command['name'] == 'SEND_RELIABLE' and command['channel'] == 0 and len(data) >= 5 and data[0] == 1:
                        candidate = int.from_bytes(data[1:5], 'little')
                        if ((candidate + 1) & 65535) == command['reliable_sequence']:
                            app_counter = candidate
            # Prefer the useful transaction label for a batch, while retaining every label.
            labels.sort(key=lambda name: (not name.startswith('laundering_'), name))
            label = labels[0] if labels else ' / '.join(dict.fromkeys(c['name'] for c in commands)) or 'Unparsed UDP'
            direction = row['direction']
            if direction not in ('in', 'out'):
                raise ValueError('Unsupported saved direction')
            remote = address(row['dst'], row['dport']) if direction == 'out' else address(row['src'], row['sport'])
            endpoints[remote] += 1
            summary = {'id': ident, 'timeUtc': row['time_utc'], 'elapsed': row['elapsed_seconds'],
                       'direction': direction, 'source': address(row['src'], row['sport']),
                       'destination': address(row['dst'], row['dport']), 'bytes': len(raw_payload),
                       'labels': labels, 'label': label, 'commands': commands,
                       'appCounterCandidate': app_counter, 'checksumStatus': 'unverified',
                       'peerId': parsed['peer_id'] if parsed else None,
                       'sessionId': parsed['session_id'] if parsed else None,
                       'parseError': parse_error}
            packets.append(summary)
            counts.update(labels)
            self._details[ident] = {**summary, 'payloadHex': raw_payload.hex(), 'parsed': parsed,
                'annotations': {'amount': None,
                    'amountNote': 'No independently verified amount field is mapped. Deposit selection/slot and transaction effects are not decoded by this preview.',
                    'appCounterConfidence': 'Observed relationship, not a complete application schema',
                    'checksumNote': 'The checksum bytes are displayed only. Live checksum and sequence workers are not wired into this preview.'}}
        expected = state.get('out_packets', 0) + state.get('in_packets', 0)
        if expected and expected != len(packets):
            raise ValueError('Capture status and actual packet count disagree')
        duration = float(state.get('elapsed_seconds', max((p['elapsed'] for p in packets), default=0)))
        session = {'id': self.folder.name, 'title': 'ROB RUN', 'packetCount': len(packets),
                   'startUtc': state.get('started_utc', packets[0]['timeUtc'] if packets else None),
                   'endUtc': state.get('ended_utc', packets[-1]['timeUtc'] if packets else None),
                   'durationSeconds': duration, 'remote': endpoints.most_common(1)[0][0] if endpoints else None,
                   'source': 'Saved local capture', 'capturePath': str(self.folder),
                   'flowCount': len(endpoints), 'parseFailures': parse_failures}
        self._session = {'mode': 'design-preview', 'liveConnected': False, 'session': session,
                         'packets': packets, 'messages': [{'name': k, 'count': v} for k, v in sorted(counts.items())]}
        self.session_bytes = self._encode(self._session)

    @staticmethod
    def _encode(value):
        return json.dumps(_typed_values.public_json_value(value), ensure_ascii=False, separators=(',', ':'), allow_nan=False).encode('utf-8')

    def session_payload(self):
        return self._session

    def packet(self, ident):
        return self._details[ident]


class PreviewHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    server_version = 'PacketStudioPreview/1'

    def log_message(self, fmt, *args):
        if self.command not in ('GET', 'HEAD') or getattr(self, '_response_code', 200) >= 400:
            print('Packet Studio HTTP:', fmt % args, flush=True)

    def _reply(self, status, data, content_type='application/json; charset=utf-8'):
        self._response_code = status
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Cross-Origin-Resource-Policy', 'same-origin')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
        if self.command not in ('GET', 'HEAD'):
            self.send_header('Connection', 'close')
            self.close_connection = True
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(data)

    def _error(self, status, message):
        self._reply(status, PacketStore._encode({'error': message, 'mode': 'design-preview'}))

    def _origin_allowed(self):
        port = self.server.server_address[1]
        hosts = {f'127.0.0.1:{port}', f'localhost:{port}'}
        if self.headers.get('Host') not in hosts:
            self._error(403, 'This preview is restricted to its loopback host.')
            return False
        origin = self.headers.get('Origin')
        if origin and origin not in {f'http://{host}' for host in hosts}:
            self._error(403, 'Cross-origin requests are not allowed.')
            return False
        return True

    def do_GET(self):
        if not self._origin_allowed():
            return
        try:
            path = urllib.parse.unquote(urllib.parse.urlsplit(self.path).path)
            if '\x00' in path:
                return self._error(400, 'Invalid path.')
            if path == '/api/health':
                return self._reply(200, PacketStore._encode({'appId': APP_ID, 'mode': 'design-preview',
                    'liveConnected': False, 'features': dict(FEATURES)}))
            if path == '/api/session':
                return self._reply(200, self.server.packet_store.session_bytes)
            if path.startswith('/api/packet/'):
                token = path[len('/api/packet/'):]
                if not re.fullmatch(r'[1-9][0-9]*', token):
                    return self._error(404, 'Unknown packet.')
                try:
                    detail = self.server.packet_store.packet(int(token))
                except KeyError:
                    return self._error(404, 'Unknown packet.')
                return self._reply(200, PacketStore._encode(detail))
            if path.startswith('/api/'):
                return self._error(404, 'No such preview endpoint.')
            relative = 'index.html' if path in ('', '/') else path.lstrip('/')
            candidate = (self.server.web_root / relative).resolve()
            if not candidate.is_relative_to(self.server.web_root):
                return self._error(403, 'Static files are restricted to the app directory.')
            if not candidate.is_file() or candidate.suffix.lower() not in {'.html', '.js', '.mjs', '.css', '.svg', '.png', '.ico', '.json'}:
                return self._error(404, 'App resource not found.')
            mime = {'.mjs': 'text/javascript', '.js': 'text/javascript', '.css': 'text/css',
                    '.html': 'text/html'}.get(candidate.suffix.lower()) or mimetypes.guess_type(str(candidate))[0] or 'application/octet-stream'
            return self._reply(200, candidate.read_bytes(), mime + ('; charset=utf-8' if mime.startswith('text/') else ''))
        except (ValueError, OSError):
            return self._error(400, 'Invalid app resource request.')

    def do_HEAD(self):
        self.do_GET()

    def _deny_mutation(self):
        if self._origin_allowed():
            self._error(405, 'Design preview only. Live capture, forwarding, signing and sequence mutation are not wired.')

    do_POST = _deny_mutation
    do_PUT = _deny_mutation
    do_PATCH = _deny_mutation
    do_DELETE = _deny_mutation

    def do_OPTIONS(self):
        self._error(405, 'Cross-origin/live API access is not enabled.')


def make_server(store, web_root, port):
    if type(port) is not int or not 0 <= port <= 65535:
        raise ValueError('Invalid loopback preview port')
    server = http.server.ThreadingHTTPServer(('127.0.0.1', port), PreviewHandler)
    server.daemon_threads = True
    server.packet_store = store
    server.web_root = pathlib.Path(web_root).resolve()
    return server


def open_chromium(url):
    choices = [pathlib.Path('C:/Program Files/Google/Chrome/Application/chrome.exe'),
               pathlib.Path('C:/Program Files (x86)/Google/Chrome/Application/chrome.exe'),
               pathlib.Path('C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe')]
    executable = next((p for p in choices if p.is_file()), None)
    if executable is None:
        raise RuntimeError('No installed Chromium browser found; open the local URL manually.')
    profile = UI_ROOT / 'chromium-profile'
    profile.mkdir(exist_ok=True)
    return subprocess.Popen([str(executable), '--app=' + url, '--user-data-dir=' + str(profile),
        '--window-size=1600,1000', '--no-first-run', '--no-default-browser-check'],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).pid


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--capture', type=pathlib.Path, default=DEFAULT_CAPTURE)
    ap.add_argument('--port', type=int, default=9845)
    ap.add_argument('--open-app', action='store_true')
    args = ap.parse_args()
    url = f'http://127.0.0.1:{args.port}/'
    store = PacketStore(args.capture)
    try:
        server = make_server(store, UI_ROOT / 'web', args.port)
    except OSError:
        with urllib.request.urlopen(url + 'api/health', timeout=2) as response:
            existing = json.load(response)
        if existing.get('appId') != APP_ID or existing.get('mode') != 'design-preview':
            raise RuntimeError('Selected port belongs to another application; refusing to replace it.')
        if args.open_app:
            open_chromium(url)
        print('Packet Studio preview is already running:', url, flush=True)
        return 0
    runtime = {'appId': APP_ID, 'mode': 'design-preview', 'liveConnected': False,
               'pid': os.getpid(), 'url': url, 'port': server.server_address[1],
               'startedUtc': utc_now(), 'capture': str(args.capture.resolve()),
               'features': dict(FEATURES)}
    (UI_ROOT / 'preview-runtime.json').write_text(json.dumps(runtime, indent=2), encoding='utf-8')
    print('Packet Studio ready: ' + url, flush=True)
    print('DESIGN PREVIEW ONLY. No live game traffic is captured or sent.', flush=True)
    if args.open_app:
        runtime['browserLauncherPid'] = open_chromium(url)
        (UI_ROOT / 'preview-runtime.json').write_text(json.dumps(runtime, indent=2), encoding='utf-8')
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
