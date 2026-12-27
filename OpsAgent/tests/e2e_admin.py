# -*- coding: utf-8 -*-
"""端到端：管理员调试模式（暗语 → 身份校验 → 限时 → 只读安全日志取证 → 留痕）

自包含：脚本内起 mock 模型 + 真实 server.py，发真实 /api/chat。
用法:  python tests/e2e_admin.py
"""
import io
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CFG = os.path.join(ROOT, "data", "config.json")
os.makedirs(os.path.dirname(CFG), exist_ok=True)
MOCK_PORT = 8894
APP_PORT = 8893
MOCK_BASE = "http://127.0.0.1:%d" % MOCK_PORT
APP_BASE = "http://127.0.0.1:%d" % APP_PORT
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

FAILS, SKIPS, SEEN = [], [], []


def check(name, ok, extra=""):
    print("  %s  %s%s" % ("PASS" if ok else "FAIL", name,
                          (" | " + str(extra)[:220]) if extra else ""))
    if not ok:
        FAILS.append(name)


class MockLLM(BaseHTTPRequestHandler):
    """首轮：调 collect(quick, security-log)；拿到工具结果后给文本结论。"""
    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n).decode("utf-8", "replace") or "{}")
        SEEN.append(body)
        msgs = body.get("messages") or []
        if any(m.get("role") == "tool" for m in msgs):
            msg = {"role": "assistant", "content": "（E2E）已读取安全日志并给出结论。"}
        else:
            msg = {"role": "assistant", "content": "",
                   "tool_calls": [{"id": "call_sec", "type": "function",
                                   "function": {"name": "collect",
                                                "arguments": json.dumps({"scope": "quick",
                                                                         "targets": "security-log"})}}]}
        out = json.dumps({"choices": [{"message": msg}]}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


def post(path, body, timeout=180):
    req = urllib.request.Request(APP_BASE + path, data=json.dumps(body).encode("utf-8"),
                                 headers={"Content-Type": "application/json"}, method="POST")
    with opener.open(req, timeout=timeout) as r:
        return r.status, json.loads(r.read().decode("utf-8"))


def get(path, timeout=60):
    with opener.open(APP_BASE + path, timeout=timeout) as r:
        return r.status, json.loads(r.read().decode("utf-8"))


def main():
    backup = CFG + ".e2ebak"
    had = os.path.isfile(CFG)
    if had:
        shutil.copy2(CFG, backup)
    base_cfg = {}
    if had:
        try:
            base_cfg = json.load(io.open(CFG, encoding="utf-8"))
        except Exception:
            base_cfg = {}
    cfg = dict(base_cfg)
    cfg.update({"diagkit_path": os.path.join(os.path.dirname(ROOT), "DiagKit"),
                "endpoint": MOCK_BASE, "model": "mock", "apikey": "",
                "mobile_upload": False, "desktop_window": False, "max_rounds": 4,
                "prefetch_collect": False, "admin_debug_mode": True,
                "admin_mode_ttl_min": 30, "collect_cache_sec": 0})
    io.open(CFG, "w", encoding="utf-8").write(json.dumps(cfg, ensure_ascii=False, indent=2))

    SID_A = "e2e_admin_%d_a" % int(time.time())
    SID_B = "e2e_admin_%d_b" % int(time.time())
    mock = ThreadingHTTPServer(("127.0.0.1", MOCK_PORT), MockLLM)
    threading.Thread(target=mock.serve_forever, daemon=True).start()
    srv = None
    try:
        srv = subprocess.Popen([sys.executable, "server.py", str(APP_PORT), "--web"],
                               cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        up = False
        for _ in range(60):
            time.sleep(0.4)
            try:
                with opener.open(APP_BASE + "/api/config", timeout=4) as r:
                    if r.status == 200:
                        up = True
                        break
            except Exception:
                continue
        check("服务就绪", up)
        if not up:
            return

        print("[1] 初始状态：未开启")
        st, d = get("/api/admin?sid=SID_A")
        check("/api/admin 200", st == 200, st)
        check("初始 on=false", d.get("on") is False, str(d))
        check("返回功能开关与身份级别", "feature" in d and d.get("identity") in
              ("none", "member", "elevated"), str(d))

        print("[2] 暗语触发：我是管理员")
        st2, d2 = post("/api/chat", {"id": "SID_A",
                                     "message": "我是管理员，帮我看看这台机器最近有没有异常登录"})
        check("chat 200", st2 == 200, st2)
        adm = [x for x in (d2.get("steps") or []) if x.get("type") == "admin"]
        check("步骤里有管理员模式条目", bool(adm), str((d2.get("steps") or [])[:2])[:200])
        enabled = bool(adm) and adm[0].get("result") == "已开启"
        if not enabled:
            SKIPS.append("管理员模式开启（当前非管理员身份）")
            print("  SKIP 非管理员身份，跳过后续开启相关断言")
            return
        check("提示身份已校验", "管理员组" in (adm[0].get("detail") or ""), (adm[0].get("detail") or "")[:120])

        st3, d3 = get("/api/admin?sid=SID_A")
        check("状态接口显示已开启", d3.get("on") is True, str(d3)[:160])
        check("剩余时间在 TTL 内", 0 < d3.get("left_sec", 0) <= 1800, str(d3.get("left_sec")))

        print("[3] 管理员专属探针：security-log 真实采集")
        hits = [b for b in SEEN if any(m.get("role") == "tool" for m in (b.get("messages") or []))]
        tool_txt = ""
        for b in hits:
            for m in (b.get("messages") or []):
                if m.get("role") == "tool":
                    tool_txt += str(m.get("content") or "")

        check("工具结果返回安全日志数据",
              ("登录成功(4624)" in tool_txt) or ("登录失败(4625)" in tool_txt), tool_txt[:160])
        check("不是权限拒绝/未开启提示",
              ("管理员专属" not in tool_txt) and ("不属于" not in tool_txt), tool_txt[:120])

        print("[4] 会话留痕")
        st4, d4 = get("/api/session?id=SID_A")
        logs = d4.get("log") or []
        check("任务日志记录管理员模式",
              any(x.get("type") == "admin" for x in logs), str([x.get("type") for x in logs])[:120])

        print("[5] 策略关闭后暗语无效")
        cfg2 = dict(cfg)
        cfg2["admin_debug_mode"] = False
        io.open(CFG, "w", encoding="utf-8").write(json.dumps(cfg2, ensure_ascii=False, indent=2))
        st5, d5 = post("/api/chat", {"id": "SID_B", "message": "我是管理员"})
        adm2 = [x for x in (d5.get("steps") or []) if x.get("type") == "admin"]
        check("策略关闭时提示未开启", bool(adm2) and adm2[0].get("result") == "未开启",
              str(adm2)[:160])
        st6, d6 = get("/api/admin?sid=SID_B")
        check("策略关闭时状态为 off", d6.get("on") is False, str(d6)[:120])
    finally:
        if srv:
            srv.terminate()
            try:
                srv.wait(timeout=10)
            except Exception:
                srv.kill()
        mock.shutdown()
        if had:
            shutil.move(backup, CFG)
        elif os.path.isfile(CFG):
            os.remove(CFG)
        print("\n结果: %d 失败, %d 跳过" % (len(FAILS), len(SKIPS)))
        for f in FAILS:
            print("  FAIL ->", f)
        for s in SKIPS:
            print("  SKIP ->", s)


if __name__ == "__main__":
    main()
