# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_submodules

hiddenimports = ['tkinter', 'packaging', 'packaging.version', 'packaging.specifiers', 'packaging.requirements', 'patcher.gui.app', 'patcher.core.engine', 'patcher.core.config', 'patcher.core.network', 'patcher.core.guard', 'patcher.core.diagnostics', 'patcher.core.uninstall', 'patcher.core.cleanup', 'patcher.utils.binary']
hiddenimports += collect_submodules('patcher')
hiddenimports += collect_submodules('packaging')


a = Analysis(
    ['main.py'],
    pathex=[],
    binaries=[],
    datas=[('icon.ico', '.')],
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='DePatch_Windows_x64',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    version='version.txt',
    uac_admin=True,
    icon=['icon.ico'],
)
