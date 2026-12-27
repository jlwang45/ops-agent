# -*- coding: utf-8 -*-
"""e2e 流式输出（v2.14）：mock 模型（SSE 流式）+ 真实 server.py 全链路。

验证点：
1. /api/chat stream:true 返回 SSE，事件序列 tool_round/step/delta/done 完整；
2. tool_calls 增量分片被正确拼接（arguments 分两段传输）；
3. done 事件携带 reply/confirm/steps/id，会话已入库（追问同一 sid 能接上）；
4. 不带 stream 的旧请求仍走同步 JSON（兼容回归）。
自包含：脚本内起 mock 模型端点，测试完恢复原 config。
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

MOCK_PORT = 8895
APP_PORT = 8893
MOCK_BASE = "http://127.0.0.1:%d" % MOCK_PORT
APP_BASE = "http://127.0.0.1:%d" % APP_PORT
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

FAILS = []
SEEN = []


def check(name, ok, extra=""):
    print("  %s  %s%s" % ("PASS" if ok else "FAIL", name,
                          (" | " + str(extra)[:200]) if extra else ""))
    if not ok:
        FAILS.append(name)


def sse_resp(handler, chunks):
    handler.send_response(200)
    handler.send_header("Content-Type", "text/event-stream; charset=utf-8")
    handler.send_header("Connection", "close")
    handler.end_headers()
    for c in chunks:
        handler.wfile.write(("data: " + json.dumps(c, ensure_ascii=False) + "\n\n")
                            .encode("utf-8"))
        handler.wfile.flush()
        time.sleep(0.05)
    handler.wfile.write(b"data: [DONE]\n\n")
    handler.wfile.flush()


class MockLLM(BaseHTTPRequestHandler):
    """第一轮回流式 tool_calls（arguments 分片），第二轮回流式文本 + usage。"""
    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n).decode("utf-8", "replace") or "{}")
        SEEN.append(body)
        msgs = body.get("messages") or []
        has_tool_result = any(m.get("role") == "tool" for m in msgs)
        if not has_tool_result:
            msg = {"role": "assistant", "content": "",
                   "tool_calls": [{"id": "call_9", "type": "function",
                                   "function": {"name": "kb_search", "arguments": "{\"query\":\"0x3B\"}"}}]}
        else:
            msg = {"role": "assistant",
                   "content": "流式回答：kb_search 工具链路已打通。"}
        if body.get("stream"):
            # 流式：tool_calls 的 arguments 故意分 2 片，验证拼接
            if not has_tool_result:
                chunks = [
                    {"choices": [{"delta": {"role": "assistant", "tool_calls": [
                        {"index": 0, "id": "call_9", "type": "function",
                         "function": {"name": "kb_search", "arguments": ""}}]}}]},
                    {"choices": [{"delta": {"tool_calls": [
                        {"index": 0, "function": {"arguments": "{\"quer"}}]}}]},
                    {"choices": [{"delta": {"tool_calls": [
                        {"index": 0, "function": {"arguments": "y\":\"0x3B\"}"}}]}}]},
                    {"choices": [{"delta": {}, "finish_reason": "tool_calls"}]},
                ]
            else:
                chunks = [
                    {"choices": [{"delta": {"role": "assistant", "content": "流式"}}]},
                    {"choices": [{"delta": {"content": "回答："}}]},
                    {"choices": [{"delta": {"content": "kb_search 工具链路已打通。"}}]},
                    {"choices": [{"delta": {}, "finish_reason": "stop"}]},
                    {"choices": [], "usage": {"prompt_tokens": 1234, "completion_tokens": 56}},
                ]
            sse_resp(self, chunks)
        else:
            # 同步：普通 JSON（回归不带 stream 的旧调用方）
            out = json.dumps({"choices": [{"message": msg}],
                              "usage": {"prompt_tokens": 100, "completion_tokens": 10}}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)


def post_stream(path, body, timeout=120):
    """发请求并按行收 SSE 事件，返回 (status, [event...])"""
    req = urllib.request.Request(APP_BASE + path, data=json.dumps(body).encode("utf-8"),
                                 headers={"Content-Type": "application/json"}, method="POST")
    events = []
    with opener.open(req, timeout=timeout) as r:
        status = r.status
        ctype = r.headers.get("Content-Type") or ""
        while True:
            raw = r.readline()
            if not raw:
                break
            line = raw.decode("utf-8", "replace").strip()
            if line.startswith("data:"):
                data = line[5:].strip()
                if data == "[DONE]":
                    break
                try:
                    events.append(json.loads(data))
                except Exception:
                    pass
    return status, ctype, events


def post(path, body, timeout=120):
    req = urllib.request.Request(APP_BASE + path, data=json.dumps(body).encode("utf-8"),
                                 headers={"Content-Type": "application/json"}, method="POST")
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode("utf-8"))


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
    test_cfg = dict(base_cfg)
    test_cfg.update({"endpoint": MOCK_BASE, "model": "mock-model", "apikey": "",
                     "mobile_upload": False, "desktop_window": False,
                     "max_rounds": 4, "enable_skills": False})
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

        print("[1] 流式 /api/chat（stream:true）")
        st, ctype, evs = post_stream("/api/chat",
                                     {"id": "e2e_stream1", "message": "查一下 0x3B，然后给我结论",
                                      "stream": True})
        types = [e.get("type") for e in evs]
        check("返回 SSE（Content-Type）", st == 200 and "text/event-stream" in ctype, ctype)
        check("事件序列含 step（工具步骤即时下发）", "step" in types, str(types))
        check("事件序列含 delta（回答增量）", "delta" in types)
        check("事件序列含 tool_round（工具轮清预览）", "tool_round" in types)
        check("事件序列含 done", "done" in types)
        deltas = "".join(e.get("text") or "" for e in evs if e.get("type") == "delta")
        check("增量拼接还原完整回答", deltas == "流式回答：kb_search 工具链路已打通。", repr(deltas))
        done = next((e for e in evs if e.get("type") == "done"), {})
        check("done.reply 与增量一致", (done.get("reply") or "").startswith("流式回答"),
              (done.get("reply") or "")[:60])
        check("done 携带任务 id", bool(done.get("id")), done.get("id"))
        check("done.steps 非空", bool(done.get("steps")))
        step_names = [s.get("name") for e in evs if e.get("type") == "step"
                      for s in [e.get("step") or {}]]
        check("工具步骤为 kb_search", "kb_search" in step_names, str(step_names))
        tool_steps = [e.get("step") for e in evs if e.get("type") == "step"
                      and (e.get("step") or {}).get("name") == "kb_search"]
        check("分片 arguments 被正确拼接执行",
              bool(tool_steps) and (tool_steps[0].get("args") or {}).get("query") == "0x3B",
              str(tool_steps[:1]))
        usage_steps = [e.get("step") for e in evs if e.get("type") == "step"
                       and (e.get("step") or {}).get("type") == "usage"]
        check("用量步骤存在且取自流式 usage",
              bool(usage_steps) and usage_steps[0].get("prompt_tokens") == 1234,
              str(usage_steps))
        check("mock 收到 stream:true 请求",
              bool(SEEN) and SEEN[0].get("stream") is True)
        sid = done.get("id")

        print("[2] 会话已入库：同一 sid 追问走通")
        st2, d2 = post("/api/chat", {"id": sid or "e2e_stream1", "message": "继续"})
        check("追问 200", st2 == 200, st2)
        check("追问回复正常（会话历史完整）", "流式回答" in (d2.get("reply") or ""),
              (d2.get("reply") or "")[:60])

        print("[3] 不带 stream 的旧请求仍走同步 JSON")
        st3, d3 = post("/api/chat", {"id": "e2e_stream2", "message": "普通同步请求"})
        check("同步路径 200 且结构完整",
              st3 == 200 and "steps" in d3 and "reply" in d3, st3)
        check("同步请求未带 stream 字段给模型（mock 直收）",
              bool(SEEN) and SEEN[-1].get("stream") is not True)

        print("[4] error 事件：模型接口不可用时优雅降级")
        test_cfg2 = dict(test_cfg)
        test_cfg2["endpoint"] = "http://127.0.0.1:1"   # 必然连不上
        test_cfg2["net_precheck"] = False              # v2.21 预检会直接 503；本项要测 SSE 内 error 事件
        with io.open(CFG, "w", encoding="utf-8") as f:
            json.dump(test_cfg2, f, ensure_ascii=False, indent=2)
        st4, ctype4, evs4 = post_stream("/api/chat",
                                        {"id": "e2e_stream3", "message": "会失败吗", "stream": True})
        errs = [e for e in evs4 if e.get("type") == "error"]
        check("错误以 error 事件下发（SSE 已开则不再用 HTTP 状态码）",
              st4 == 200 and bool(errs), str([e.get("error", "")[:60] for e in errs]))
        with io.open(CFG, "w", encoding="utf-8") as f:
            json.dump(test_cfg, f, ensure_ascii=False, indent=2)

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
        else:
            if os.path.isfile(CFG):
                os.remove(CFG)

    print("")
    print("结果: %d 失败" % len(FAILS))
    for f in FAILS:
        print("  FAIL -> " + f)
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
