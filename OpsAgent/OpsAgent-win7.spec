# -*- mode: python ; coding: utf-8 -*-
# OpsAgent Win7 专用打包配置（Python 3.8.10，PyInstaller 5.13.2）
#
# 与 OpsAgent.spec（Win8+/Win10/11，Python 3.13）的差异：
# - 不打 webview/pythonnet/clr_loader：Win7 上没有 WebView2，pywebview 无用武之地，
#   桌面窗口由 webengine 探测后改用 Chrome/Edge --app 独立窗口（import webview
#   失败会自动走该路径，运行时无感知）；
# - excludes 明确排除 pywebview 相关包，避免误收集导致体积膨胀。
from PyInstaller.utils.hooks import collect_all

hidden = ['ingest', 'stackwalk', 'kdump', 'pdbx', 'kb', 'skills', 'qrcode', 'winquiet', 'opslog',
          'webengine', 'qrcode.image.svg']
datas = []
binaries = []
for _pkg in ('qrcode',):
    try:
        _d, _b, _h = collect_all(_pkg)
        datas += _d
        binaries += _b
        hidden += list(_h)
    except Exception:
        pass

a = Analysis(
    ['server.py'],
    pathex=[],
    binaries=binaries,
    datas=datas,
    hiddenimports=hidden,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=['webview', 'pythonnet', 'clr_loader', 'clr', 'tkinter',
              'unittest', 'pydoc_data'],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='OpsAgent-win7',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
