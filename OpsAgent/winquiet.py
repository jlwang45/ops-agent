"""Windows 子进程静默执行：让控制台子进程不弹出窗口。

背景（v2.11）
------------
OpsAgent 打包成桌面窗口版（PyInstaller console=False）后，自身**没有控制台**。
此时用 subprocess 拉起 powershell.exe 这类控制台程序，Windows 会为子进程新建
一个控制台并显示出来——用户会看到 PowerShell 窗口反复弹出：一次分析里 AI 可能要
跑十几条只读命令，DiagKit 体检更是常驻 50 秒的窗口。

解决
----
所有控制台子进程一律带 CREATE_NO_WINDOW。该标志下创建的控制台**没有窗口对象**，
因此不会显示；子进程内部再调用原生命令（netsh / gpresult / w32tm / wevtutil / reg）
时，这些孙进程会**继承这个无窗口控制台**，不会产生第二层弹窗。

实测（本机 Win11，无控制台父进程，powershell 内跑 ping/ipconfig）：
- 裸启动：新增 4 个可见窗口
- CREATE_NO_WINDOW：0 个，且耗时无差异（2.2~2.5s）

注意：CREATE_NO_WINDOW 对 GUI 程序（如 Edge）无效也无害，所以本模块**不设置**
STARTF_USESHOWWINDOW/SW_HIDE——那会连 GUI 窗口一起隐藏（浏览器兜底窗口就开不出来了）。
"""
import os
import subprocess

CREATE_NO_WINDOW = 0x08000000


def quiet_kwargs():
    """让子进程完全静默的 Popen/run 附加参数；非 Windows 返回空 dict。"""
    if os.name != "nt":
        return {}
    return {"creationflags": CREATE_NO_WINDOW}


def run_quiet(cmd, timeout=120, **kwargs):
    """静默执行命令并捕获输出（不弹任何窗口），返回 CompletedProcess。"""
    kw = quiet_kwargs()
    kw.update(kwargs)
    kw.setdefault("capture_output", True)
    return subprocess.run(cmd, timeout=timeout, **kw)


def popen_quiet(cmd, **kwargs):
    """静默启动命令，返回 Popen。"""
    kw = quiet_kwargs()
    kw.update(kwargs)
    return subprocess.Popen(cmd, **kw)
