# Rob Run Probe — Setup

## Requirements

| Requirement | Version | Notes |
|---|---|---|
| Windows | 10 or 11 (64-bit) | WinDivert requires x64 |
| Python | 3.10+ | Must be on PATH |
| Administrator rights | — | Required for packet interception |

---

## Quick start

1. **Clone the repository.**
   ```
   git clone https://github.com/<your-org>/rob-transaction-probe.git
   cd rob-transaction-probe
   ```

2. **Run `setup-windivert.bat` as administrator.**
   Double-click it; Windows will ask for elevation automatically.
   The script will:
   - Download WinDivert 2.2.2 from the official GitHub release
   - Verify its SHA-256
   - Place `WinDivert.dll` and `WinDivert64.sys` in `driver\`
   - Install `psutil` via pip
   - Ask once for the path to `ROB RUN.exe` and write `config.json`

3. **Start the tool** (also needs administrator rights):
   ```
   python live_bridge.py
   ```
   Or launch `ui\bridge_keeper.py` for the resident keeper that auto-restarts the broker.

---

## Directory layout after setup

```
rob-transaction-probe\
  config.json                 ← game exe path (created by setup)
  setup-windivert.bat
  live_bridge.py
  live_capture.py
  transaction_probe.py
  driver\
    WinDivert.dll             ← placed by setup
    WinDivert64.sys           ← placed by setup
    passive_game_capture.py   ← bundled
  live\                       ← created at runtime
  ui\
    bridge_keeper.py
    bridge_restart.py
    ...
```

---

## config.json

Created by `setup-windivert.bat`.  Edit it at any time:

```json
{
  "game_exe": "C:\\Program Files (x86)\\Steam\\steamapps\\common\\Rob Run\\ROB RUN.exe"
}
```

The path is the full path to `ROB RUN.exe` on your machine.
Use double backslashes, or forward slashes — both work.

---

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `RuntimeError: WinDivert DLL no longer matches` | Wrong DLL version or corrupted file | Delete `driver\WinDivert.dll` and re-run setup |
| `PermissionError: Administrator approval required` | Not running as admin | Right-click → Run as administrator |
| `RuntimeError: Target is not the exact authorized game executable` | `config.json` has wrong path | Edit `config.json` with the correct path to `ROB RUN.exe` |
| `ModuleNotFoundError: psutil` | pip install was skipped | Run: `python -m pip install psutil` |
| Packet dropping / ACK loop | Stale inject state | Restart the broker; `bridge_keeper.py` does this automatically |

---

## Antivirus warning

WinDivert is a packet interception driver.  Some AV products flag it.
The DLL is verified against the official SHA-256 from the basil00/WinDivert GitHub release.
Add the `driver\` folder to your AV exclusion list if needed.
