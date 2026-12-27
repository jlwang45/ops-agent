# -*- coding: utf-8 -*-
"""e2e 检测报告查看（v2.15）：真实 server.py + 临时 DiagKit Reports 目录。

验证点：
1. /api/reports 列出 html/json/md/csv 报告，按时间倒序，过滤掉 README/杂散 md；
2. /api/report-file 按 mime 返回内容（html→text/html）；
3. 路径穿越/非法扩展名/不存在文件被正确拒绝；
4. 空目录返回空列表而非报错。
自包含：临时目录造报告，测试完恢复原 config。
"""
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CFG = os.path.join(ROOT, "data", "config.json")
os.makedirs(os.path.dirname(CFG), exist_ok=True)

APP_PORT = 8897
APP_BASE = "http://127.0.0.1:%d" % APP_PORT
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

FAILS = []


def check(name, ok, extra=""):
    print("  %s  %s%s" % ("PASS" if ok else "FAIL", name,
                          (" | " + str(extra)[:200]) if extra else ""))
    if not ok:
        FAILS.append(name)


def get(path):
    try:
        with opener.open(APP_BASE + path, timeout=6) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def main():
    old_cfg = io.open(CFG, encoding="utf-8").read() if os.path.exists(CFG) else None
    tmp = tempfile.mkdtemp(prefix="opsagent_e2e_rep_")
    rep = os.path.join(tmp, "Reports")
    os.makedirs(rep)
    # resolve_diagkit 要求目录下有 DiagKit.ps1 才认账
    with io.open(os.path.join(tmp, "DiagKit.ps1"), "w", encoding="utf-8") as f:
        f.write("# fake sentinel\n")
    files = {
        "HOST-A_20260918_190244.html": "<html><body><h1>检测报告A</h1></body></html>",
        "HOST-A_20260918_190244.json": '{"host": "HOST-A", "ok": true}',
        "AI-BRIEF_HOST-A_20260918_190244.md": "# AI 简报\n关键事实……",
        "AI-ANSWER_20260919_090000.md": "# AI 结论\n建议……",
        "PROBE_HOST-A_20260919_100000.json": '{"probe": "defender"}',
        "fleet-summary.csv": "host,score\nHOST-A,88\n",
        "README.md": "不是报告的说明文档",
        "random-notes.md": "杂散笔记",
        "evil.exe": "MZ fake",
    }
    mtimes = [1900000000, 1900000100, 1900000200, 1900000300,
              1900000400, 1900000500, 1900000600, 1900000700, 1900000800]
    for (name, content), mt in zip(files.items(), mtimes):
        p = os.path.join(rep, name)
        with io.open(p, "w", encoding="utf-8") as f:
            f.write(content)
        os.utime(p, (mt, mt))

    test_cfg = {}
    if old_cfg:
        try:
            test_cfg = json.loads(old_cfg)
        except Exception:
            test_cfg = {}
    test_cfg.update({"diagkit_path": tmp, "mobile_upload": False,
                     "desktop_window": False, "enable_skills": False})
    with io.open(CFG, "w", encoding="utf-8") as f:
        json.dump(test_cfg, f, ensure_ascii=False, indent=2)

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

        print("[1] /api/reports 列表")
        st, hd, body = get("/api/reports")
        d = json.loads(body.decode("utf-8", "replace"))
        names = [x["filename"] for x in d.get("reports") or []]
        check("返回 200 且含目录路径", st == 200 and d.get("dir") == rep, st)
        for need in ("HOST-A_20260918_190244.html", "HOST-A_20260918_190244.json",
                     "AI-BRIEF_HOST-A_20260918_190244.md", "AI-ANSWER_20260919_090000.md",
                     "PROBE_HOST-A_20260919_100000.json", "fleet-summary.csv"):
            check("包含 " + need, need in names)
        check("过滤 README.md / 杂散 md / exe",
              "README.md" not in names and "random-notes.md" not in names and "evil.exe" not in names,
              str(names))
        kinds = {x["filename"]: x["kind"] for x in d["reports"]}
        check("类型标注正确",
              kinds.get("HOST-A_20260918_190244.html") == "检测报告" and
              kinds.get("AI-BRIEF_HOST-A_20260918_190244.md") == "AI 简报" and
              kinds.get("fleet-summary.csv") == "横向汇总",
              str(kinds))
        mt = [x["mtime"] for x in d["reports"]]
        check("按时间倒序", mt == sorted(mt, reverse=True), str(mt[:4]))

        print("[2] /api/report-file 内容读取")
        st, hd, body = get("/api/report-file?name=HOST-A_20260918_190244.html")
        check("html 报告 200 且 mime 为 text/html",
              st == 200 and "text/html" in hd.get("Content-Type", ""), hd.get("Content-Type"))
        check("html 内容完整", b"\xe6\xa3\x80\xe6\xb5\x8b\xe6\x8a\xa5\xe5\x91\x8aA" in body, body[:80])
        st, hd, body = get("/api/report-file?name=AI-BRIEF_HOST-A_20260918_190244.md")
        check("md 报告 200 且为 text/plain",
              st == 200 and "text/plain" in hd.get("Content-Type", ""), hd.get("Content-Type"))

        print("[3] 安全与边界")
        st, _, body = get("/api/report-file?name=" +
                          urllib.parse.quote("..%5C..%5Cserver.py"))
        check("路径穿越被拒绝", st in (400, 404), st)
        st, _, _ = get("/api/report-file?name=evil.exe")
        check("非法扩展名拒绝", st == 400, st)
        st, _, _ = get("/api/report-file?name=NOT_EXIST_9x.html")
        check("不存在文件 404", st == 404, st)

        print("[4] 空目录")
        empty = tempfile.mkdtemp(prefix="opsagent_e2e_empty_")
        os.makedirs(os.path.join(empty, "Reports"))
        with io.open(os.path.join(empty, "DiagKit.ps1"), "w", encoding="utf-8") as f:
            f.write("# fake sentinel\n")
        st, _, body = get("/api/reports")
        with io.open(CFG, "w", encoding="utf-8") as f:
            json.dump(dict(test_cfg, diagkit_path=empty), f, ensure_ascii=False)
        st2, _, body = get("/api/reports")
        d2 = json.loads(body.decode("utf-8", "replace"))
        check("空目录返回 200 空列表", st2 == 200 and d2.get("reports") == [], st2)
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
        shutil.rmtree(tmp, ignore_errors=True)
        shutil.rmtree(empty, ignore_errors=True)

    print()
    if FAILS:
        print("结果: %d 失败 -> %s" % (len(FAILS), "; ".join(FAILS)))
        sys.exit(1)
    print("结果: 全部通过")


if __name__ == "__main__":
    main()
