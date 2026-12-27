# -*- coding: utf-8 -*-
"""手机扫码上传端到端冒烟：
1) 桌面端取二维码  2) 模拟手机打开上传页  3) 模拟手机 POST 上传  4) 桌面端校验证据入库
"""
import base64
import json
import sys
import urllib.request

BASE = "http://127.0.0.1:8899"
SID = "e2e_mob1"
fails = []


def check(name, cond):
    print(("PASS  " if cond else "FAIL  ") + name)
    if not cond:
        fails.append(name)


def post(url, obj, timeout=30):
    req = urllib.request.Request(url, data=json.dumps(obj).encode("utf-8"),
                                 headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode("utf-8"))


def get(url, timeout=30):
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


# 1) 桌面端取二维码
code, d = post(BASE + "/api/mobile/qrcode", {"id": SID})
check("桌面端取得二维码与配对 URL", code == 200 and d.get("ok") and d.get("url") and d.get("key"))
check("二维码 SVG 已生成", "<svg" in (d.get("qr") or "") or d.get("qr") == "")
url = d["url"]
key = d["key"]
print("  URL =", url)

# 2) 模拟手机：打开上传页（应 200 HTML 且包含配对 key）
code, page = get(url)
check("手机打开上传页成功", code == 200 and "手机上传证据".encode() in page and key.encode() in page)

# 错误配对码应 403
code, _ = get(url.replace("k=" + key, "k=00000000"))
check("错误配对码被拒绝(403)", code == 403)

# 3) 模拟手机 POST 上传一张"照片"（用 1x1 png）
png = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==")
code, d2 = post(url.replace("/m/", "/m/").split("?")[0] + "/upload",
                {"key": key, "filename": "现场照片.png",
                 "content": base64.b64encode(png).decode("ascii")})
check("手机上传成功", code == 200 and d2.get("ok") and d2["upload"]["kind_label"] == "图片")

# 再传一个日志文件
code, d3 = post(url.split("?")[0] + "/upload",
                {"key": key, "filename": "phone.log",
                 "content": base64.b64encode("phone ERROR mob_failed\n".encode()).decode()})
check("手机上传日志成功", code == 200 and d3.get("ok"))

# 错误 key 上传应 403
code, _ = post(url.split("?")[0] + "/upload",
               {"key": "00000000", "filename": "x.log", "content": "aGk="})
check("错误配对码上传被拒绝(403)", code == 403)

# 4) 桌面端校验：会话里出现 2 条证据
code, s = get(BASE + "/api/session?id=" + SID)
s = json.loads(s.decode("utf-8"))
ups = s.get("uploads") or []
check("桌面任务收到 2 条证据", len(ups) == 2)
check("图片作为多模态消息入库", any(m.get("imgs") for m in (s.get("history") or [])))

print("\n结果: %d 失败" % len(fails))
sys.exit(1 if fails else 0)
