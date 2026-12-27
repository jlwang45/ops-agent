# -*- mode: python ; coding: utf-8 -*-

from PyInstaller.utils.hooks import collect_all

# ingest/stackwalk/kdump/pdbx/kb 里有函数内延迟 import（如 kdump 才用的 pdbx），
# 显式声明一次，避免打包后运行到才报 ModuleNotFoundError；
# skills 是运维技能库加载器（skills/ 目录本身随 exe 同目录分发，不打进 exe）；
# qrcode 用于手机扫码上传的二维码生成（缺失时服务端降级为纯链接，不致命）；
# webview/pythonnet/clr_loader 是桌面窗口（pywebview + WebView2）的运行时，
# 其依赖（Python.Runtime.dll、clr_loader 的运行时配置 json）必须整体收集
# winquiet 提供子进程静默执行（CREATE_NO_WINDOW），否则窗口版会弹 PowerShell 黑窗
hidden = ['ingest', 'stackwalk', 'kdump', 'pdbx', 'kb', 'skills', 'qrcode', 'winquiet', 'opslog',
          'webengine', 'qrcode.image.svg', 'webview', 'pythonnet', 'clr_loader']
datas = []
binaries = []
for _pkg in ('webview', 'pythonnet', 'clr_loader'):
    _d, _b, _h = collect_all(_pkg)
    datas += _d
    binaries += _b
    hidden += list(_h)

a = Analysis(
    ['server.py'],
    pathex=[],
    binaries=binaries,
    datas=datas,
    hiddenimports=hidden,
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
    name='OpsAgent',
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
