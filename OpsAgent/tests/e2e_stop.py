# -*- coding: utf-8 -*-
"""e2e 任务打断（v2.15）：mock 模型（持续返回工具调用）+ 真实 server.py。

验证点：
1. 任务执行中 GET /api/stop → agent 循环在工具边界停下，回复含「已停止」；
2. 已完成的工具步骤保留并入库；
3. 停止后再发新消息不受残留事件影响（STOP_EVENT 已被消费/清位）；
4. 无任务时 /api/stop 置位无害（下一任务正常跑完）。
"""
import io
import json
import os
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
APP_PORT = 8898
MOCK_BASE = "http://127.0.0.1:%d" % MOCK_PORT
APP_BASE = "http://127.0.0.1:%d" % APP_PORT
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

FAILS = []
CALLS = [0]


def check(name, ok, extra=""):
    print("  %s  %s%s" % ("PASS" if ok else "FAIL", name,
                          (" | " + str(extra)[:200]) if extra else ""))
    if not ok:
        FAILS.append(name)


class MockLLM(BaseHTTPRequestHandler):
    """每轮都返回一个 kb_search 工具调用（模拟长任务），响应间隔 0.3s。"""
    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        CALLS[0] += 1
        time.sleep(0.3)
        body = {"choices": [{"message": {
            "role": "assistant", "content": "",
            "tool_calls": [{"id": "call_%d" % CALLS[0], "type": "function",
                            "function": {"name": "kb_search",
                                         "arguments": json.dumps({"query": "停止测试 %d" % CALLS[0]},
                                                                 ensure_ascii=False)}}]}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5}}
        data = json.dumps(body).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def post(path, obj, timeout=60):
    req = urllib.request.Request(APP_BASE + path, method="POST",
                                 data=json.dumps(obj).encode("utf-8"))
    req.add_header("Content-Type", "application/json")
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode("utf-8", "replace"))


def get(path):
    try:
        with opener.open(APP_BASE + path, timeout=6) as r:
            return r.status, json.loads(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode("utf-8", "replace"))


def main():
    old_cfg = io.open(CFG, encoding="utf-8").read() if os.path.exists(CFG) else None
    test_cfg = {}
    if old_cfg:
        try:
            test_cfg = json.loads(old_cfg)
        except Exception:
            test_cfg = {}
    test_cfg.update({"endpoint": MOCK_BASE, "model": "mock-model", "apikey": "",
                     "mobile_upload": False, "desktop_window": False,
                     "max_rounds": 20, "enable_skills": False})
    with io.open(CFG, "w", encoding="utf-8") as f:
        json.dump(test_cfg, f, ensure_ascii=False, indent=2)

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
        check("服务已就绪", up)
        if not up:
            return

        print("[1] 无任务时按停止 → 置位无害")
        st, d = get("/api/stop")
        check("/api/stop 返回 ok", st == 200 and d.get("ok") is True, st)

        print("[2] 任务执行中打断")
        res = {}

        def run_chat():
            try:
                res["r"] = post("/api/chat", {"id": "e2e_stop1", "message": "一直查下去别停"})
            except Exception as e:
                res["err"] = str(e)

        t = threading.Thread(target=run_chat)
        t.start()
        time.sleep(1.5)          # 让任务先跑几个工具轮
        st, d = get("/api/stop")
        check("执行中 /api/stop 200", st == 200, st)
        t.join(timeout=30)
        check("chat 请求已返回", "r" in res, res.get("err"))
        if "r" in res:
            code, d2 = res["r"]
            check("打断后 chat 200 且正常收尾", code == 200, code)
            check("回复为停止提示", "已按你的要求停止" in (d2.get("reply") or ""),
                  (d2.get("reply") or "")[:80])
            tool_steps = [s for s in (d2.get("steps") or []) if s.get("type") == "tool"]
            check("已完成的工具步骤保留（>0 个）", len(tool_steps) > 0, len(tool_steps))
            sid = d2.get("id")

        print("[3] 停止后新任务不受残留事件影响")
        code3, d3 = post("/api/chat", {"id": sid or "e2e_stop1", "message": "再查一次"},
                         timeout=90)
        check("新任务 200", code3 == 200, code3)
        check("新任务未被误停（跑满轮数/正常回复）",
              "已停止" not in (d3.get("reply") or ""), (d3.get("reply") or "")[:80])
        tool3 = [s for s in (d3.get("steps") or []) if s.get("type") == "tool"]
        check("新任务工具步骤正常", len(tool3) > 0, len(tool3))
    finally:
        if srv:
            try:
                srv.kill()
            except Exception:
                pass
        if old_cfg is not None:
            with io.open(CFG, "w", encoding="utf-8") as f:
                f.write(old_cfg)
        else:
            try:
                os.remove(CFG)
            except OSError:
                pass

    print()
    if FAILS:
        print("结果: %d 失败 -> %s" % (len(FAILS), "; ".join(FAILS)))
        sys.exit(1)
    print("结果: 全部通过")


if __name__ == "__main__":
    main()
