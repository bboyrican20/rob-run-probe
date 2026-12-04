# -*- mode: python ; coding: utf-8 -*-

block_cipher = None

# Main entry point: live_bridge.py
a = Analysis(
    ['live_bridge.py'],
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
        'enet_checksum',
        'enet_reader',
        'message_wire',
        'rpc_envelope',
        'udp_packet_io',
        'autoedit_policy',
        'typed_values',
        'catalog_bridge',
        'live_state',
        'experimental_wire',
        'semantic_codec',
        'catalog_runtime',
        'transaction_probe',
        'passive_game_capture',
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
    name='rob-run-probe',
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