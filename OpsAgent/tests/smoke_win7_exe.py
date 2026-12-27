# -*- coding: utf-8 -*-
"""Win7 版 exe（Python 3.8 打包）交付形态冒烟。

在临时目录组装交付形态（exe + index.html + legacy.html + skills + knowledge），
起 mock 模型，--web 模式验证：
  ① 服务启动 / 技能库加载
  ② UA 分流：IE UA 拿到 legacy.html，现代 UA 拿到 index.html
  ③ 对话链路（技能自动激活）
用法:  python tests/smoke_win7_exe.py
"""
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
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
EXE = os.path.join(ROOT, "dist-win7", "OpsAgent-win7.exe")
MOCK_PORT = 8895
APP_PORT = 8896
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
            msg = {"role": "assistant", "content": "（Win7 冒烟回复）已按技能规程执行。"}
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


def fetch_ua(path, ua):
    r = urllib.request.Request(APP_BASE + path, headers={"User-Agent": ua})
    with opener.open(r, timeout=10) as resp:
        return resp.read().decode("utf-8", "replace")


def main():
    if not os.path.isfile(EXE):
        print("找不到 %s" % EXE)
        sys.exit(1)
    tmp = tempfile.mkdtemp(prefix="oa_win7_smoke_")
    mock = None
    proc = None
    try:
        # 组装交付形态
        shutil.copy2(EXE, os.path.join(tmp, "OpsAgent.exe"))
        for f in ("index.html", "legacy.html"):
            shutil.copy2(os.path.join(ROOT, f), os.path.join(tmp, f))
        shutil.copytree(os.path.join(ROOT, "skills"), os.path.join(tmp, "skills"))
        shutil.copytree(os.path.join(ROOT, "knowledge"), os.path.join(tmp, "knowledge"))
        cfg = {"endpoint": "http://127.0.0.1:%d" % MOCK_PORT, "model": "mock",
               "apikey": "", "mobile_upload": False, "desktop_window": False,
               "max_rounds": 4, "enable_skills": True, "skills_auto": True,
               "skills_index": True, "elevate_write": True}
        os.makedirs(os.path.join(tmp, "data"), exist_ok=True)
        with io.open(os.path.join(tmp, "data", "config.json"), "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)

        mock = ThreadingHTTPServer(("127.0.0.1", MOCK_PORT), MockLLM)
        threading.Thread(target=mock.serve_forever, daemon=True).start()
        proc = subprocess.Popen([os.path.join(tmp, "OpsAgent.exe"), str(APP_PORT), "--web"],
                                cwd=tmp, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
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
        check("Win7 版 exe 启动并响应", up)

        print("[1] UA 分流")
        legacy = fetch_ua("/", "Mozilla/5.0 (Windows NT 6.1; Trident/7.0; rv:11.0) like Gecko")
        check("IE11 UA 拿到兼容页", "兼容模式" in legacy, len(legacy))
        modern = fetch_ua("/", "Mozilla/5.0 (Windows NT 6.1) Chrome/109.0.0.0 Safari/537.36")
        check("Chrome UA 拿到现代页", "兼容模式" not in modern and "OpsAgent" in modern)
        direct = fetch_ua("/legacy.html", "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0")
        check("legacy.html 直达可用", "兼容模式" in direct)

        print("[2] 技能库")
        with opener.open(APP_BASE + "/api/skills", timeout=20) as r:
            d = json.loads(r.read().decode("utf-8"))
        n = len(d.get("skills") or [])
        check("技能库从同目录加载", n >= 14, "实际 %d" % n)

        print("[3] 对话链路")
        st, dd = post("/api/chat", {"id": "smoke_win7",
                                    "message": "这台电脑蓝屏了，停止码 0x0000003B"})
        check("chat 200", st == 200, "%s %s" % (st, str(dd)[:160]))
        steps = dd.get("steps") or []
        sk = [s for s in steps if s.get("type") == "skill"]
        check("技能自动激活", bool(sk) and sk[0].get("id") == "bsod", str(sk[:1])[:150])
        check("回复来自第二轮", "Win7 冒烟回复" in (dd.get("reply") or ""),
              (dd.get("reply") or "")[:80])

        print("[4] 引擎探测（webengine 随包）")
        st, cf = post("/api/config", {})
        # config 是 POST 保存语义，这里只确认接口存在
        check("api/config 可访问", st in (200, 400), st)

    finally:
        if proc:
            proc.terminate()
            try:
                proc.wait(timeout=12)
            except Exception:
                proc.kill()
        if mock:
            mock.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)
    print()
    print("结果: %d 失败" % len(FAILS))
    for f in FAILS:
        print("  FAIL -> " + f)
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
