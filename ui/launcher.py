"""Quiet Windows launcher for Packet Studio's unprivileged live-spool viewer."""
import ctypes
import importlib.util
import json
import pathlib
import subprocess
import sys
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent
URL = 'http://127.0.0.1:9845/'
_spec = importlib.util.spec_from_file_location('packet_studio_preview_server', ROOT / 'preview_server.py')
preview = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(preview)


def running_preview():
    try:
        with urllib.request.urlopen(URL + 'api/health', timeout=1.5) as response:
            data = json.load(response)
    except urllib.error.HTTPError as exc:
        exc.close()
        raise RuntimeError('Port 9845 belongs to another HTTP application; nothing was replaced.') from exc
    except (urllib.error.URLError, TimeoutError, OSError):
        return None
    if data.get('appId') != 'rob-packet-studio':
        raise RuntimeError('Port 9845 belongs to another application; nothing was replaced.')
    if data.get('mode') != 'live':
        raise RuntimeError('Port 9845 still serves recorded preview. Ask the parent to restart ui/live_backend.py; no process was replaced.')
    return data


def launch():
    health = running_preview()
    if health is not None:
        pid = preview.open_chromium(URL)
        return {'mode': 'live', 'liveConnected': health.get('liveConnected') is True, 'serverReused': True,
                'browserLauncherPid': pid, 'url': URL, 'state': 'launch_dispatched'}
    python = pathlib.Path(sys.executable).with_name('python.exe')
    if not python.is_file():
        python = pathlib.Path(sys.executable)
    with (ROOT / 'preview.log').open('a', encoding='utf-8') as log:
        process = subprocess.Popen([str(python), str(ROOT / 'live_backend.py'), '--port', '9845', '--open-app'],
            cwd=str(ROOT), stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
            shell=False, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    return {'mode': 'live', 'liveConnected': False, 'serverReused': False,
            'serverLauncherPid': process.pid, 'url': URL, 'state': 'launch_dispatched'}


def main():
    try:
        result = launch()
        (ROOT / 'last-launch.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
        return 0
    except Exception as exc:
        with (ROOT / 'launcher-error.log').open('a', encoding='utf-8') as f:
            f.write(repr(exc) + '\n')
        ctypes.windll.user32.MessageBoxW(None, str(exc), 'Packet Studio preview', 0x10)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
