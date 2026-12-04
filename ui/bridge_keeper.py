"""Resident keeper: keeps the capture bridge running without further UAC.

The bridge re-execs itself when the client's UDP tuple moves, but it also dies
outright on scope failures and then nothing restarts it. Every recovery has meant a
fresh elevation prompt, which is why the tooling has been ad-hoc scripts repeated per
death instead of one durable kit.

This keeper is started once, elevated. It watches the published bridge status and,
whenever the broker is not ready or its PID is gone, invokes the fixed restart helper
as a child process. Because the keeper is already elevated, the child inherits the
token and **no UAC prompt appears**.

It never touches the broker's sockets or packets: it only decides *when* to ask the
existing, hardened helper to restart. All the helper's identity checks still apply.

    python -I ui/bridge_keeper.py                 # run resident
    python -I ui/bridge_keeper.py --once          # single reconciliation pass

Stop with: create live/keeper-stop.flag
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import subprocess
import sys
import time
import uuid
from pathlib import Path

PROJECT = Path(__file__).absolute().parents[1]
ROOT = PROJECT / 'live'
STATUS = ROOT / 'bridge-status.json'
LOG = ROOT / 'keeper.log'
STOP = ROOT / 'keeper-stop.flag'
HELPER = PROJECT / 'ui' / 'bridge_restart.py'
INTERPRETER = Path(sys.executable).resolve()
_helper_seen_at = None


def log(message: str) -> None:
    stamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
    try:
        with LOG.open('a', encoding='utf-8') as stream:
            stream.write(f'{stamp} {message}\n')
    except OSError:
        pass
    print(message, flush=True)


def read_status() -> dict:
    try:
        with STATUS.open('rb') as stream:
            raw = stream.read(262145)
        if len(raw) > 262144:
            return {}
        return json.loads(raw.decode('utf-8-sig'))
    except (OSError, ValueError):
        return {}


def pid_alive(pid) -> bool:
    if not isinstance(pid, int) or pid <= 0:
        return False
    try:
        import psutil
        return psutil.pid_exists(pid)
    except Exception:
        return False


def healthy(status: dict) -> bool:
    """Ready *and* the published broker PID actually exists."""
    if status.get('ready') is not True:
        return False
    if status.get('mode') not in ('observing', 'armed'):
        return False
    return pid_alive(status.get('broker_pid'))


def helper_running() -> bool:
    try:
        import psutil
    except Exception:
        return False
    for process in psutil.process_iter(['pid', 'cmdline']):
        try:
            args = process.info.get('cmdline') or []
        except Exception:
            continue
        if any('bridge_restart.py' in str(arg) for arg in args):
            return True
    return False


def latest_client_flow() -> int | None:
    """Source port of the newest outbound reliable frame in the live capture.

    The client reconnects on a new port frequently; the broker selects its models
    once at startup, so after a port change it stays bound to a dead tuple and every
    injection is built from a stale template (wrong sequence -> gap -> silently
    dropped). This lets the keeper notice and force a re-selection.
    """
    try:
        import json as _json
        cur = _json.loads((ROOT / 'current.json').read_text(encoding='utf-8'))
        path = Path(str(cur['payload_path']).replace('/', '\\'))
        size = path.stat().st_size
        with path.open('rb') as fh:
            fh.seek(max(0, size - 2_000_000))
            raw = fh.read().decode('utf-8', 'replace')
    except (OSError, ValueError):
        return None
    sys.path.insert(0, str(PROJECT))
    try:
        from enet_reader import parse_enet
    except Exception:
        return None
    port = None
    for line in raw.splitlines():
        try:
            rec = _json.loads(line)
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
            if cmd['command_id'] == 6 and cmd['channel'] == 0:
                port = rec.get('sport')
                break
    return port


def reconcile() -> str:
    global _helper_seen_at
    status = read_status()
    if healthy(status):
        bound = {f.get('local_port') for f in status.get('flows') or []}
        live_port = latest_client_flow()
        if live_port and live_port not in bound:
            log(f'client moved to port {live_port}; bound flows {sorted(bound)} '
                f'- restarting to re-select')
            _helper_seen_at = None
        else:
            _helper_seen_at = None
            return 'healthy'
    if helper_running():
        # A helper that never exits must not block recovery forever: the broker is
        # already dead, so waiting cannot make things worse. Give it a grace period,
        # then dispatch anyway.
        now = time.time()
        if _helper_seen_at is None:
            _helper_seen_at = now
            return 'helper-running'
        if now - _helper_seen_at < 90.0:
            return 'helper-running'
        log(f'helper has been "running" for {now - _helper_seen_at:.0f}s with the broker '
            f'dead; dispatching a restart anyway')
    _helper_seen_at = None
    operation = uuid.uuid4().hex
    log(f'broker {status.get("state")!r} pid={status.get("broker_pid")} -> restart {operation[:8]}')
    # The helper used to run with stdout/stderr = DEVNULL, so its receipt only
    # ever said "Replacement broker exited before readiness" and the actual
    # startup traceback was invisible (the _LIVE_DIR quote bug cost several
    # rounds that way). Capture the helper's own output per operation and put
    # the tail in the keeper log when the restart does not produce a ready broker.
    helper_log = ROOT / f'helper-{operation[:8]}.log'
    out_stream = None
    try:
        out_stream = helper_log.open('w', encoding='utf-8', errors='replace')
        stdout_target, stderr_target = out_stream, subprocess.STDOUT
    except OSError:
        stdout_target, stderr_target = subprocess.DEVNULL, subprocess.DEVNULL
    try:
        child = subprocess.Popen(
            [str(INTERPRETER), '-I', str(HELPER), '--elevated', operation],
            cwd=str(PROJECT), shell=False,
            stdin=subprocess.DEVNULL, stdout=stdout_target, stderr=stderr_target,
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    except OSError as exc:
        if out_stream is not None:
            out_stream.close()
        log(f'restart dispatch failed: {exc}')
        return 'dispatch-failed'
    try:
        child.wait(timeout=90)
    except subprocess.TimeoutExpired:
        log('helper did not finish in 90s; leaving it to complete')
        return 'helper-slow'
    finally:
        if out_stream is not None and child.poll() is not None:
            out_stream.close()
    receipt = read_status()
    log(f'helper exit={child.returncode} broker ready={receipt.get("ready")} pid={receipt.get("broker_pid")}')
    if child.returncode != 0 or receipt.get('ready') is not True:
        try:
            tail_text = helper_log.read_text(encoding='utf-8', errors='replace').strip()
        except OSError:
            tail_text = ''
        if tail_text:
            log('helper output tail: ' + tail_text.replace('\n', ' | ')[-1500:])
    return 'restarted'


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('--once', action='store_true')
    parser.add_argument('--interval', type=float, default=3.0)
    args = parser.parse_args()

    try:
        import ctypes
        elevated = bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        elevated = False
    log(f'keeper start pid={os.getpid()} elevated={elevated} interval={args.interval}')

    while True:
        if STOP.exists():
            log('stop flag present; keeper exiting')
            return 0
        try:
            outcome = reconcile()
            if outcome != 'healthy':
                log(f'state={outcome}')
        except Exception as exc:                     # never die on one bad pass
            log(f'reconcile error: {type(exc).__name__}: {exc}')
        if args.once:
            return 0
        time.sleep(args.interval)


if __name__ == '__main__':
    raise SystemExit(main())
