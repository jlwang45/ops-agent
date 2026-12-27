# -*- coding: utf-8 -*-
"""端到端：运维技能是否真的在本轮对话中被自动激活并注入系统提示。

自包含：脚本内起一个 mock 模型端点（记录收到的 messages），再起真实 server.py，
然后发真实 /api/chat 请求。不依赖外部模型，因此可重复、零成本。

用法:  python tests/e2e_skills.py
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
APP_PORT = 8897
MOCK_BASE = "http://127.0.0.1:%d" % MOCK_PORT
APP_BASE = "http://127.0.0.1:%d" % APP_PORT
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

FAILS = []
SEEN = []          # mock 收到的所有请求体


def check(name, ok, extra=""):
    print("  %s  %s%s" % ("PASS" if ok else "FAIL", name,
                          (" | " + str(extra)[:200]) if extra else ""))
    if not ok:
        FAILS.append(name)


class MockLLM(BaseHTTPRequestHandler):
    """第一轮回 tool_calls(list_skills)，第二轮回普通文本。"""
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
                   "content": "（E2E 回复）已按技能规程执行：先取证，再对照判据下结论。"}
        else:
            msg = {"role": "assistant", "content": "",
                   "tool_calls": [{"id": "call_1", "type": "function",
                                   "function": {"name": "list_skills", "arguments": "{}"}}]}
        out = json.dumps({"choices": [{"message": msg}]}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


def post(path, body, timeout=120):
    req = urllib.request.Request(APP_BASE + path, data=json.dumps(body).encode("utf-8"),
                                 headers={"Content-Type": "application/json"}, method="POST")
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode("utf-8"))


def get(path, timeout=60):
    with opener.open(APP_BASE + path, timeout=timeout) as r:
        return r.status, json.loads(r.read().decode("utf-8"))


def main():
    # ---- 备份并写入测试用 config（endpoint 指向 mock）----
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
                     "max_rounds": 4, "enable_skills": True, "skills_auto": True,
                     "skills_index": True, "skills_max_inject": 2})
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

        print("[1] GET /api/skills 技能库清单")
        st, d = get("/api/skills")
        skills = d.get("skills") or []
        check("接口 200 且返回技能清单", st == 200 and len(skills) >= 12, "共 %d 个" % len(skills))
        check("技能元信息含触发词与类别",
              all(s.get("triggers") and s.get("category") for s in skills))
        check("stats 统计正确", (d.get("stats") or {}).get("技能总数") == len(skills),
              str(d.get("stats")))

        print("[2] POST /api/chat：蓝屏问题应自动激活蓝屏技能")
        st2, d2 = post("/api/chat", {"id": "e2e_skills1",
                                     "message": "我这台电脑今天蓝屏了，停止码 0x0000003B，帮我看看"})
        check("chat 200", st2 == 200, st2)
        steps = d2.get("steps") or []
        skill_steps = [s for s in steps if s.get("type") == "skill"]
        check("响应 steps 携带技能激活条目", bool(skill_steps), str(skill_steps)[:200])
        check("激活的是蓝屏技能",
              bool(skill_steps) and skill_steps[0].get("id") == "bsod",
              str(skill_steps[:1])[:200])
        check("激活条目含匹配理由", bool(skill_steps) and bool(skill_steps[0].get("why")))
        tool_names = [s.get("name") for s in steps if s.get("type") == "tool"]
        check("模型调用的 list_skills 走通（工具结果已回灌）", "list_skills" in tool_names,
              str(tool_names))
        check("回复来自第二轮（链路完整）", "E2E 回复" in (d2.get("reply") or ""),
              (d2.get("reply") or "")[:80])

        print("[3] 校验模型真正收到的系统提示内容")
        check("mock 收到 2 轮请求（含工具回灌）", len(SEEN) >= 2, len(SEEN))
        sys_content = ""
        if SEEN:
            for m in (SEEN[0].get("messages") or []):
                if m.get("role") == "system":
                    sys_content = m.get("content") or ""
                    break
        check("系统提示含技能库索引", "运维技能库" in sys_content, len(sys_content))
        check("系统提示含自动激活标题", "已自动激活的运维技能" in sys_content)
        check("系统提示含蓝屏技能规程正文",
              ("蓝屏与意外重启诊断" in sys_content) and ("第 1 步：先给崩溃事件计数去重" in sys_content))
        check("注入未挤爆上下文（< 40k 字符）", len(sys_content) < 40000, len(sys_content))
        check("工具清单已随请求发出", bool(SEEN[0].get("tools")))
        tnames = [t["function"]["name"] for t in (SEEN[0].get("tools") or [])]
        check("tools 含 list_skills/load_skill/skill_save",
              all(x in tnames for x in ("list_skills", "load_skill", "skill_save")))

        print("[4] 换一个完全不同的故障 → 应激活另一技能（匹配非硬编码）")
        st4, d4 = post("/api/chat", {"id": "e2e_skills2",
                                     "message": "打印机一直打不出来，队列里堵住了"})
        sk4 = [s for s in (d4.get("steps") or []) if s.get("type") == "skill"]
        check("激活外设技能", bool(sk4) and sk4[0].get("id") == "device-peripheral",
              str(sk4[:1])[:200])

        print("[5] 闲聊不应注入任何技能")
        st5, d5 = post("/api/chat", {"id": "e2e_skills3", "message": "你好"})
        sk5 = [s for s in (d5.get("steps") or []) if s.get("type") == "skill"]
        check("闲聊无技能激活", not sk5, str(sk5)[:160])

        print("[6] 关掉开关后不再注入（配置生效）")
        cfg2 = dict(test_cfg)
        cfg2["enable_skills"] = False
        with io.open(CFG, "w", encoding="utf-8") as f:
            json.dump(cfg2, f, ensure_ascii=False, indent=2)
        before = len(SEEN)
        post("/api/chat", {"id": "e2e_skills4", "message": "电脑蓝屏了 0x3B"})
        sys_off = ""
        if len(SEEN) > before:
            for m in (SEEN[before].get("messages") or []):
                if m.get("role") == "system":
                    sys_off = m.get("content") or ""
                    break
        # 注意：SYSTEM_PROMPT 本身会解释技能机制（含"蓝屏与意外重启诊断"作为示例），
        # 因此判定"未注入"必须用只可能出现在生成内容里的特征串。
        check("enable_skills=false 后系统提示无技能规程",
              ("⚡ 已自动激活的运维技能（本机技能库按当前问题匹配）" not in sys_off)
              and ("第 1 步：先给崩溃事件计数去重" not in sys_off)
              and ("运维技能库（可直接 load_skill" not in sys_off),
              "系统提示长度 %d（应≈SYSTEM_PROMPT 本身）" % len(sys_off))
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
        # 清理本次产生的会话
        for sid in ("e2e_skills1", "e2e_skills2", "e2e_skills3", "e2e_skills4"):
            for p in (os.path.join(ROOT, "sessions", sid + ".json"),
                      os.path.join(ROOT, "sessions", "uploads")):
                try:
                    if os.path.isfile(p):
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
