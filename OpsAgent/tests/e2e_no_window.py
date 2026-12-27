# -*- coding: utf-8 -*-
"""端到端：验证 OpsAgent 执行命令期间不弹控制台窗口。

做法：启动指定 exe（--web 模式，进程本身仍是无控制台的 GUI 子系统程序，与双击运行一致），
同时用 pythonw 跑弹窗探针，然后通过 /api/exec 触发若干"含原生命令"的只读命令
（ipconfig / systeminfo / reg query —— 这些会再拉起孙进程，是最容易闪窗的场景），
最后统计探针记录到的控制台类窗口数量。

用法：
    python tests/e2e_no_window.py <exe路径> <端口> <标签>
"""
import json
import os
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PYW = os.environ.get("OPSAGENT_PYW") or \
    r"C:\Users\jlwang45\.workbuddy\binaries\python\versions\3.13.12\pythonw.exe"

CMDS = [
    "ipconfig /all",
    "systeminfo",
    "netstat -ano",
]


def http(path, body=None, timeout=180, port=8881):
    url = "http://127.0.0.1:%d%s" % (port, path)
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data,
                                 headers={"Content-Type": "application/json"},
                                 method="POST" if data is not None else "GET")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def wait_ready(port, tries=30):
    for _ in range(tries):
        try:
            http("/api/config", port=port, timeout=5)
            return True
        except Exception:
            time.sleep(1)
    return False


def main():
    exe = sys.argv[1]
    port = int(sys.argv[2])
    label = sys.argv[3] if len(sys.argv) > 3 else os.path.basename(exe)
    extra = set(a for a in sys.argv[4:] if not a.startswith("-"))
    obs_out = os.path.join(HERE, "_winlog_%s.jsonl" % label)
    if os.path.isfile(obs_out):
        os.remove(obs_out)

    env = dict(os.environ)
    proc = subprocess.Popen([exe, "--web", str(port)], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not wait_ready(port):
            print("[%s] 服务未就绪" % label)
            return 2
        obs = subprocess.Popen([PYW, os.path.join(HERE, "_win_observer.py"), obs_out, "300"])
        time.sleep(1.5)                       # 让探针先建立基线
        for c in CMDS:
            try:
                r = http("/api/exec", {"command": c}, timeout=180, port=port)
                print("[%s] exec %-16s -> %d 字节输出" %
                      (label, c.split()[0], len(r.get("stdout") or "")))
            except Exception as e:
                print("[%s] exec %-16s -> 失败 %s" % (label, c.split()[0], e))
        if "collect" in extra:
            try:
                r = http("/api/collect", {"deep": False}, timeout=600, port=port)
                print("[%s] collect(体检) -> %s" % (label, "ok" if r.get("ok") else r))
            except Exception as e:
                print("[%s] collect -> 失败 %s" % (label, e))
        if "probes" in extra:
            t = subprocess.Popen([PYW, os.path.join(HERE, "_trigger_probe.py")])
            t.wait(timeout=300)
            print("[%s] probes(点采) -> 已结束" % label)
        time.sleep(2)
        obs.terminate()
        obs.wait(timeout=20)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=20)
        except Exception:
            proc.kill()

    recs = []
    if os.path.isfile(obs_out):
        for ln in open(obs_out, encoding="utf-8"):
            ln = ln.strip()
            if ln:
                recs.append(json.loads(ln))
    cons = [r for r in recs if r.get("console")]
    print("[%s] 探针记录新增可见窗口 %d 个，其中控制台类 %d 个" % (label, len(recs), len(cons)))
    for r in cons[:8]:
        print("    %.2fs  %s | %s | %s" % (r["t"], r["exe"], r["cls"], r["title"]))
    print("[%s] 结论: %s" % (label, "仍会弹窗 ✗" if cons else "无弹窗 ✓"))
    return 1 if cons else 0


if __name__ == "__main__":
    sys.exit(main())
