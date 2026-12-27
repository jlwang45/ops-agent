# -*- coding: utf-8 -*-
"""交付形态冒烟：直接跑 OpsAgent-USB\\OpsAgent.exe（打包版），验证
  ① 打包后仍能从 exe 同目录加载外部 skills\\ 目录
  ② 技能自动激活与注入在打包环境下正常工作
  ③ 新界面（index.html）已随部署更新

自包含：脚本内起 mock 模型端点；临时替换 USB 上的 config.json 并在结束时还原。
用法:  python tests/smoke_usb_exe.py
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
PROJ = os.path.dirname(ROOT)
USB = os.path.join(PROJ, "OpsAgent-USB")
EXE = os.path.join(USB, "OpsAgent.exe")
CFG = os.path.join(USB, "data", "config.json")
os.makedirs(os.path.dirname(CFG), exist_ok=True)
MOCK_PORT = 8894
APP_PORT = 8893
APP_BASE = "http://127.0.0.1:%d" % APP_PORT
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
SEEN = []
FAILS = []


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
        if any(m.get("role") == "tool" for m in (body.get("messages") or [])):
            msg = {"role": "assistant", "content": "（EXE 冒烟回复）已按技能规程执行。"}
        else:
            msg = {"role": "assistant", "content": "",
                   "tool_calls": [{"id": "c1", "type": "function",
                                   "function": {"name": "load_skill",
                                                "arguments": "{\"id\":\"bsod\"}"}}]}
        out = json.dumps({"choices": [{"message": msg}]}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


def post(path, body, timeout=180):
    req = urllib.request.Request(APP_BASE + path, data=json.dumps(body).encode("utf-8"),
                                 headers={"Content-Type": "application/json"}, method="POST")
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode("utf-8"))


def main():
    if not os.path.isfile(EXE):
        print("找不到 %s" % EXE)
        sys.exit(1)
    backup = CFG + ".smokebak"
    shutil.copy2(CFG, backup)
    base = json.load(io.open(CFG, encoding="utf-8"))
    test = dict(base)
    test.update({"endpoint": "http://127.0.0.1:%d" % MOCK_PORT, "model": "mock",
                 "apikey": "", "mobile_upload": False, "desktop_window": False,
                 "max_rounds": 4, "enable_skills": True, "skills_auto": True,
                 "skills_index": True})
    with io.open(CFG, "w", encoding="utf-8") as f:
        json.dump(test, f, ensure_ascii=False, indent=2)

    mock = ThreadingHTTPServer(("127.0.0.1", MOCK_PORT), MockLLM)
    threading.Thread(target=mock.serve_forever, daemon=True).start()
    proc = None
    try:
        proc = subprocess.Popen([EXE, str(APP_PORT), "--web"], cwd=USB,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        up = False
        for _ in range(70):
            time.sleep(0.4)
            try:
                with opener.open(APP_BASE + "/api/config", timeout=4) as r:
                    if r.status == 200:
                        up = True
                        break
            except Exception:
                continue
        check("打包版 exe 启动并响应", up)

        print("[1] 界面")
        with opener.open(APP_BASE + "/", timeout=10) as r:
            html = r.read().decode("utf-8", "replace")
        check("index.html 可访问", r.status == 200 and "OpsAgent" in html)
        check("界面已含技能条样式（部署同步）", "addSkillChip" in html and ".skill" in html)

        print("[2] 技能库从 exe 同目录加载")
        with opener.open(APP_BASE + "/api/skills", timeout=20) as r:
            d = json.loads(r.read().decode("utf-8"))
        n = len(d.get("skills") or [])
        check("打包版技能数达标(>=14)", n >= 14, "实际 %d" % n)
        ids = sorted(s["id"] for s in (d.get("skills") or []))
        check("技能 id 齐全", "bsod" in ids and "managed-env" in ids
              and "software-ban" in ids and "service-tune" in ids, str(ids))

        print("[3] 对话链路：自动激活 + load_skill 工具")
        st, dd = post("/api/chat", {"id": "smoke_usb1",
                                    "message": "这台电脑蓝屏了，停止码 0x0000003B"})
        check("chat 200", st == 200, st)
        steps = dd.get("steps") or []
        sk = [s for s in steps if s.get("type") == "skill"]
        check("打包版仍能自动激活技能", bool(sk) and sk[0].get("id") == "bsod", str(sk[:1])[:180])
        tools_called = [s.get("name") for s in steps if s.get("type") == "tool"]
        check("load_skill 工具在打包版可用", "load_skill" in tools_called, str(tools_called))
        detailed = [s for s in steps if s.get("name") == "load_skill"]
        check("load_skill 返回了规程正文",
              bool(detailed) and "已加载技能规程" in (detailed[0].get("result") or ""),
              str(detailed[:1])[:160])
        check("回复来自第二轮", "EXE 冒烟回复" in (dd.get("reply") or ""),
              (dd.get("reply") or "")[:80])

        print("[4] 注入内容落到了真实请求里")
        sysc = ""
        if SEEN:
            for m in (SEEN[0].get("messages") or []):
                if m.get("role") == "system":
                    sysc = m.get("content") or ""
                    break
        check("系统提示含技能规程正文", "第 1 步：先给崩溃事件计数去重" in sysc, len(sysc))
        check("系统提示含技能索引", "运维技能库" in sysc)
    finally:
        if proc:
            proc.terminate()
            try:
                proc.wait(timeout=12)
            except Exception:
                proc.kill()
        mock.shutdown()
        shutil.copy2(backup, CFG)
        os.remove(backup)
        for f in ("sessions/smoke_usb1.json",):
            p = os.path.join(USB, f)
            if os.path.isfile(p):
                try:
                    os.remove(p)
                except Exception:
                    pass
    print()
    print("结果: %d 失败" % len(FAILS))
    for f in FAILS:
        print("  FAIL -> " + f)
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
