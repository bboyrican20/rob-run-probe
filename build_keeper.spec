# -*- mode: python ; coding: utf-8 -*-

block_cipher = None

# Entry point: ui/bridge_keeper.py (resident keeper that auto-restarts the broker)
a = Analysis(
    ['ui/bridge_keeper.py'],
    pathex=[],
    binaries=[
        ('driver/WinDivert.dll', 'driver'),
        ('driver/WinDivert64.sys', 'driver'),
    ],
    datas=[
        ('config.json', '.'),
    ],
    hiddenimports=[
        'psutil',
        'bridge_restart',
        'catalog_view_data',
        'live_backend',
        'launcher',
        'preview_server',
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name='rob-run-probe-keeper',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=None,
    version_file=None,
)