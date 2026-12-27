# -*- coding: utf-8 -*-
"""端到端（真实模型）：同一问题的 A/B 对照，验证技能注入是否真的改变了回答。

  A 组：enable_skills=True  —— 技能规程已注入
  B 组：enable_skills=False —— 对照组，无技能

断言：A 组应出现技能规程中的特征做法（如"去重""符号化调用栈""时间对齐"），
且命中数不少于 B 组。用法:  python tests/e2e_real_skill.py
"""
import io
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CFG = os.path.join(ROOT, "data", "config.json")
os.makedirs(os.path.dirname(CFG), exist_ok=True)
APP_PORT = 8898
APP_BASE = "http://127.0.0.1:%d" % APP_PORT
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

FAILS = []


def check(name, ok, extra=""):
    print("  %s  %s%s" % ("PASS" if ok else "FAIL", name,
                          (" | " + str(extra)[:200]) if extra else ""))
    if not ok:
        FAILS.append(name)


QUESTION = ("有个员工的机器报蓝屏，停止码是 0x0000003B，我手上有这台机器的 MEMORY.DMP 和 "
            "System.evtx 两个文件。请只说明你的排查计划和分析思路，**不要调用任何工具、"
            "不要执行采集、不要读取文件**，直接用文字回答。")


def post(path, body, timeout=300):
    req = urllib.request.Request(APP_BASE + path, data=json.dumps(body).encode("utf-8"),
                                 headers={"Content-Type": "application/json"}, method="POST")
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode("utf-8"))


# 技能规程中的特征做法（普通回答不常同时出现）
STRONG = ["去重", "符号化调用栈", "精确展开", "栈扫描", "变更对齐", "时间对齐",
          "过滤驱动", "BugcheckCode"]
WEAK = ["事件 41", "事件41", "1001", "6008", "Kernel-Power", "WHEA", "小转储", "停止码"]


def hits(text):
    s = [w for w in STRONG if w in text]
    k = [w for w in WEAK if w in text]
    return s, k


def run_group(enable):
    cfg = json.load(io.open(CFG, encoding="utf-8"))
    cfg.update({"enable_skills": enable, "skills_auto": enable, "skills_index": enable,
                "mobile_upload": False, "desktop_window": False, "max_rounds": 4})
    with io.open(CFG, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    srv = subprocess.Popen([sys.executable, "server.py", str(APP_PORT), "--web"],
                           cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        for _ in range(60):
            time.sleep(0.4)
            try:
                with opener.open(APP_BASE + "/api/config", timeout=4) as r:
                    if r.status == 200:
                        break
            except Exception:
                continue
        sid = "e2e_real_skills_%s" % ("on" if enable else "off")
        st, d = post("/api/chat", {"id": sid, "message": QUESTION})
        steps = d.get("steps") or []
        sk = [s for s in steps if s.get("type") == "skill"]
        return st, (d.get("reply") or ""), sk
    finally:
        srv.terminate()
        try:
            srv.wait(timeout=10)
        except Exception:
            srv.kill()


def main():
    backup = CFG + ".e2ebak"
    shutil.copy2(CFG, backup)
    try:
        print("[A] enable_skills=True（技能已注入）")
        st_a, reply_a, sk_a = run_group(True)
        check("A 组请求成功", st_a == 200, st_a)
        check("A 组响应携带技能激活条目", bool(sk_a), str(sk_a)[:160])
        s_a, w_a = hits(reply_a)
        print("    强特征命中 %d：%s" % (len(s_a), "、".join(s_a) or "-"))
        print("    弱特征命中 %d：%s" % (len(w_a), "、".join(w_a) or "-"))

        print("[B] enable_skills=False（对照组，无技能）")
        st_b, reply_b, sk_b = run_group(False)
        check("B 组请求成功", st_b == 200, st_b)
        check("B 组无技能激活条目", not sk_b, str(sk_b)[:160])
        s_b, w_b = hits(reply_b)
        print("    强特征命中 %d：%s" % (len(s_b), "、".join(s_b) or "-"))
        print("    弱特征命中 %d：%s" % (len(w_b), "、".join(w_b) or "-"))

        check("A 组体现技能规程特征（≥3 强特征）", len(s_a) >= 3, "、".join(s_a))
        check("A 组优于或等于对照组", len(s_a) > len(s_b) or len(s_a) + len(w_a) >= len(s_b) + len(w_b),
              "A=%d/%d B=%d/%d" % (len(s_a), len(w_a), len(s_b), len(w_b)))
        print("\n---- A 组回复（技能注入）----")
        print(reply_a[:1400])
        print("\n---- B 组回复（对照）----")
        print(reply_b[:900])
    finally:
        shutil.copy2(backup, CFG)
        os.remove(backup)
        for sid in ("e2e_real_skills_on", "e2e_real_skills_off"):
            p = os.path.join(ROOT, "sessions", sid + ".json")
            try:
                if os.path.isfile(p):
                    os.remove(p)
            except Exception:
                pass
    print("\n结果: %d 失败" % len(FAILS))
    for f in FAILS:
        print("  FAIL -> " + f)
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
