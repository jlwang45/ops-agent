# -*- coding: utf-8 -*-
"""端到端：写操作"权限不足 → 自动 UAC 提权重试"链路。

自包含：脚本内起 mock 模型端点（首轮回 run_write_command 工具调用），再起真实
server.py（用 OPSADMIN_FORCE_NOT_ADMIN=1 模拟非管理员运行，即使宿主本身是管理员），
发真实 /api/chat + /api/confirm。

场景 A：elevate_write=false  → 权限不足时**不**提权，原样把拒绝输出回传给模型。
场景 B：elevate_write=true   → 权限不足时自动弹真实 UAC 提权重试（**需要人工在
        UAC 弹窗上点「是」**；点「否」则验证 cancelled 分支，两者均算链路通过，
        但断言不同）。

用法:  python tests/e2e_elev.py
"""
import io
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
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

MOCK_PORT = 8899
APP_PORT = 8896
MOCK_BASE = "http://127.0.0.1:%d" % MOCK_PORT
APP_BASE = "http://127.0.0.1:%d" % APP_PORT
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

FAILS = []
SEEN = []          # mock 收到的请求体
# 模拟命令：输出自身带「拒绝访问」特征（命中 _ADMIN_DENIED_PAT），命令本身无害。
# 场景 B 的提权链路是真实的：真弹 UAC、真提权执行这条无害命令。
WRITE_CMD = "Write-Output '模拟权限拒绝：发生系统错误 5。拒绝访问。'"


def check(name, ok, extra=""):
    print("  %s  %s%s" % ("PASS" if ok else "FAIL", name,
                          (" | " + str(extra)[:200]) if extra else ""))
    if not ok:
        FAILS.append(name)


class MockLLM(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n).decode("utf-8", "replace") or "{}")
        SEEN.append(body)
        msgs = body.get("messages") or []
        has_tool_result = any(m.get("role") == "tool" for m in msgs)
        if has_tool_result:
            msg = {"role": "assistant",
                   "content": "（E2E 回复）写操作执行完毕，基于返回输出继续分析。"}
        else:
            msg = {"role": "assistant", "content": "",
                   "tool_calls": [{"id": "call_w1", "type": "function",
                                   "function": {"name": "run_write_command",
                                                "arguments": json.dumps({
                                                    "command": WRITE_CMD,
                                                    "purpose": "E2E 验证：net session 是需要管理员权限的命令，非管理员执行会被拒绝"})}}]}
        out = json.dumps({"choices": [{"message": msg}]}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


def post(path, body, timeout=420):
    req = urllib.request.Request(APP_BASE + path, data=json.dumps(body).encode("utf-8"),
                                 headers={"Content-Type": "application/json"}, method="POST")
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode("utf-8"))


def last_round_text():
    """取 mock 最近一轮收到的全部消息拼接文本。
    注意：写操作的执行输出以 user 角色（「【系统】用户已「批准」…执行输出」）回灌，
    不是 tool 角色。"""
    for body in reversed(SEEN):
        parts = []
        for m in (body.get("messages") or []):
            c = m.get("content") or ""
            if isinstance(c, str):
                parts.append(c)
        txt = "\n".join(parts)
        if "用户已「批准」" in txt or "【已提交用户确认】" in txt:
            return txt
    return ""


def run_scenario(cfg_base, elevate, tag):
    """跑一轮：chat → confirm(批准)。返回 (tool回灌文本, chat响应, confirm响应)"""
    SEEN.clear()
    cfg = dict(cfg_base)
    cfg["elevate_write"] = elevate
    with io.open(CFG, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    sid = "e2e_elev_" + tag
    st, d = post("/api/chat", {"id": sid, "message": "帮我停掉会话（E2E 提权场景 %s）" % tag})
    check("[%s] chat 200" % tag, st == 200, st)
    conf = d.get("confirm") or {}
    check("[%s] chat 响应携带待确认动作" % tag, bool(conf.get("id")), str(conf)[:120])
    if not conf.get("id"):
        return "", d, None
    st2, d2 = post("/api/confirm", {"id": sid, "action_id": conf["id"], "approve": True})
    check("[%s] confirm 200" % tag, st2 == 200, st2)
    return last_round_text(), d, d2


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
    base_cfg.update({"endpoint": MOCK_BASE, "model": "mock-model", "apikey": "",
                     "mobile_upload": False, "desktop_window": False, "max_rounds": 4})

    mock = ThreadingHTTPServer(("127.0.0.1", MOCK_PORT), MockLLM)
    threading.Thread(target=mock.serve_forever, daemon=True).start()
    srv = None
    try:
        env = dict(os.environ)
        env["OPSADMIN_FORCE_NOT_ADMIN"] = "1"     # 模拟非管理员运行
        srv = subprocess.Popen([sys.executable, "server.py", str(APP_PORT), "--web"],
                               cwd=ROOT, env=env,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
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
        check("服务已就绪", up)
        if up:
            st, d = get_cfg()
            check("模拟非管理员生效（is_admin=false 下发）", d.get("is_admin") is False,
                  str(d.get("is_admin")))

            print("[A] elevate_write=false：权限不足不提权，拒绝输出原样回传")
            tool_a, _, _ = run_scenario(base_cfg, elevate=False, tag="A")
            check("[A] 拒绝输出已回传模型（含 拒绝访问/错误 5）",
                  ("拒绝访问" in tool_a) or ("错误 5" in tool_a) or ("denied" in tool_a.lower()),
                  tool_a[:160])
            check("[A] 未触发提权说明", "提权重试" not in tool_a)

            print("[B] elevate_write=true：权限不足自动 UAC 提权重试")
            print("    >>> 屏幕将弹出 UAC 提权窗口（powershell 由 OpsAgent 拉起）：")
            print("    >>> 点「是」= 验证提权成功路径；点「否」= 验证取消路径（均有效）")
            tool_b, _, _ = run_scenario(base_cfg, elevate=True, tag="B")
            if "提权重试输出" in tool_b:
                check("[B] 提权重试已执行并回传输出", "net" in tool_b or "退出码" in tool_b,
                      tool_b[:160])
            elif "提权重试未成功" in tool_b:
                check("[B] UAC 被取消 → cancelled 分支生效并给出人工建议",
                      ("管理员" in tool_b) and ("未获提权授权" in tool_b), tool_b[:160])
            else:
                check("[B] 未触发提权（异常）", False, tool_b[:200])
    finally:
        if srv:
            srv.terminate()
            try:
                srv.wait(timeout=10)
            except Exception:
                srv.kill()
        mock.shutdown()
        if had:
            shutil.copy2(backup, CFG)
            os.remove(backup)
        for sid in ("e2e_elev_A", "e2e_elev_B"):
            p = os.path.join(ROOT, "sessions", sid + ".json")
            try:
                if os.path.isfile(p):
                    os.remove(p)
            except Exception:
                pass
    print("")
    print("结果: %d 失败" % len(FAILS))
    for f in FAILS:
        print("  FAIL -> " + f)
    sys.exit(1 if FAILS else 0)


def get_cfg(timeout=30):
    with opener.open(APP_BASE + "/api/config", timeout=timeout) as r:
        return r.status, json.loads(r.read().decode("utf-8"))


if __name__ == "__main__":
    main()
