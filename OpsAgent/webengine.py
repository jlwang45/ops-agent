# -*- coding: utf-8 -*-
"""渲染引擎探测与选择。

背景（v2.13）：
pywebview 在缺少 WebView2 Runtime 的机器上会静默回退到 MSHTML（IE11 内核）。
而本项目的界面用了 CSS 变量、箭头函数、async/await、fetch，IE 内核下会表现为
「窗口能开、排版崩、按钮全部无响应」——用户看到的就是白屏/残缺且无法交互。

因此启动前必须显式探测，绝不依赖 pywebview 的自动降级：
    有 WebView2          -> pywebview(gui="edgechromium")
    无 WebView2 但有 Chromium 系浏览器 -> --app 独立窗口
    两者皆无             -> 明确提示（不再打开 IE 让用户看崩溃界面）
"""
import os
import subprocess

try:
    import winreg
except ImportError:                                   # pragma: no cover（非 Windows）
    winreg = None

# WebView2 Runtime 的固定产品 GUID（EdgeUpdate 客户端键）
WEBVIEW2_GUID = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"


def _reg_value(root, subkey, name):
    if winreg is None:
        return ""
    try:
        with winreg.OpenKey(root, subkey) as k:
            v, _ = winreg.QueryValueEx(k, name)
            return str(v or "")
    except OSError:
        return ""


def webview2_version():
    """返回 WebView2 Runtime 版本号；未安装返回空串。
    先查注册表（机器级/用户级、32/64 位视图都覆盖），再查安装目录兜底。"""
    if winreg is not None:
        subs = (r"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\\",
                r"SOFTWARE\Microsoft\EdgeUpdate\Clients\\",
                r"Software\Microsoft\EdgeUpdate\Clients\\")
        for root in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
            for sub in subs:
                v = _reg_value(root, sub + WEBVIEW2_GUID, "pv")
                if v:
                    return v
    for tmpl in (r"%ProgramFiles(x86)%\Microsoft\EdgeWebView\Application",
                 r"%ProgramFiles%\Microsoft\EdgeWebView\Application"):
        d = os.path.expandvars(tmpl)
        try:
            vers = [x for x in os.listdir(d) if x[:1].isdigit()]
        except OSError:
            continue
        if vers:
            return sorted(vers)[-1]
    return ""


def chromium_browsers():
    """返回 [(exe 路径, 名称)]，按优先级：Chrome > Edge > 国产 Chromium。
    只返回真实存在的可执行文件。"""
    cands = [
        (r"%ProgramFiles%\Google\Chrome\Application\chrome.exe", "Chrome"),
        (r"%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe", "Chrome"),
        (r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe", "Chrome"),
        (r"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe", "Edge"),
        (r"%ProgramFiles%\Microsoft\Edge\Application\msedge.exe", "Edge"),
        (r"%LOCALAPPDATA%\Microsoft\Edge\Application\msedge.exe", "Edge"),
        (r"%ProgramFiles(x86)%\360Chrome\Chrome\Application\360chrome.exe", "360极速"),
        (r"%ProgramFiles%\360Chrome\Chrome\Application\360chrome.exe", "360极速"),
        (r"%ProgramFiles(x86)%\Tencent\QQBrowser\QQBrowser.exe", "QQ浏览器"),
        (r"%ProgramFiles%\Tencent\QQBrowser\QQBrowser.exe", "QQ浏览器"),
    ]
    out, seen = [], set()
    for tmpl, name in cands:
        p = os.path.expandvars(tmpl)
        if os.path.isfile(p):
            k = p.lower()
            if k not in seen:
                seen.add(k)
                out.append((p, name))
    return out


def profile_dir():
    """独立浏览器配置目录。
    必须与用户日常浏览器的 profile 分开：Chrome/Edge 已在运行时，不带
    --user-data-dir 的 --app 会被并入已有窗口（表现为「点了没反应」或多出一个标签页）。"""
    base = os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"),
                        "OpsAgent", "browser-profile")
    try:
        os.makedirs(base, exist_ok=True)
    except OSError:
        pass
    return base


def open_app_window(exe, url, extra_wait=3.0):
    """用 Chromium 的 --app 模式开独立窗口，返回 Popen。

    extra_wait: 用于判断进程是否"立即退出"（Chromium 有时把窗口交给同 profile 的
    既有进程后父进程退出）。调用方据此决定是等窗口关闭还是继续常驻服务。
    """
    args = [exe, "--app=" + url,
            "--user-data-dir=" + profile_dir(),
            "--no-first-run", "--no-default-browser-check",
            "--disable-features=Translate,MediaRouter",
            "--window-size=1320,900"]
    # GUI 程序必须保留可见窗口：不加 CREATE_NO_WINDOW / SW_HIDE
    return subprocess.Popen(args)   # noqa: gui


def check():
    """环境摘要，供启动日志与 --engine-check 使用。"""
    v = webview2_version()
    browsers = chromium_browsers()
    return {
        "webview2": v,
        "webview2_ok": bool(v),
        "browsers": [(n, p) for p, n in browsers],
        "browser_names": [n for _, n in browsers],
        "recommend": ("webview2" if v else
                      ("chromium-app" if browsers else "none")),
    }


if __name__ == "__main__":                            # 手工诊断
    import json
    print(json.dumps(check(), ensure_ascii=False, indent=2))
