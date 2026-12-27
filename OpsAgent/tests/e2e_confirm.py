# -*- coding: utf-8 -*-
"""端到端：写操作确认卡片必须随本轮 /api/chat 响应一起返回（无需用户先输入确认文字）。
用法：先起服务  python server.py --web 8886   再跑本脚本。
"""
import json
import os
import sys
import time
import urllib.request

BASE = "http://127.0.0.1:8886"
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # 绕开本机代理

FAILS = []

def check(name, ok, extra=""):
    print("  %s  %s%s" % ("PASS" if ok else "FAIL", name, (" | " + str(extra)[:160]) if extra else ""))
    if not ok:
        FAILS.append(name)

def post(path, body, timeout=400):
    req = urllib.request.Request(BASE + path, data=json.dumps(body).encode("utf-8"),
                                 headers={"Content-Type": "application/json"}, method="POST")
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode("utf-8"))

sid = "e2e_confirm1"
print("[1] 让模型提交一个写操作（本轮响应应自带 confirm 卡片）")
st, d = post("/api/chat", {"id": sid,
              "message": "请在 C:\\Windows\\Temp 下新建一个空文件夹 OpsAgentWriteTest，"
                         "这需要写操作，请按流程提交写操作申请。"})
print("    http:", st)
if st == 200:
    conf = d.get("confirm") or {}
    check("200 响应直接携带 confirm（卡片可立即弹出）", bool(conf.get("id")), conf.get("command", "")[:80])
    check("confirm 带 command 与 purpose", bool(conf.get("command")) and bool(conf.get("purpose")))
    check("回复文案指向下方卡片、不要求用户手打确认",
          "下方确认卡片" in (d.get("reply") or ""), (d.get("reply") or "")[:90])
    aid = conf.get("id")
else:
    check("首轮 chat 成功", False, d)
    aid = None

print("[2] 未决期间再发消息应被 409 挡住并回带 pending 卡片")
if aid:
    st2, d2 = post("/api/chat", {"id": sid, "message": "随便说点什么"})
    check("409 阻塞 + 回带 pending", st2 == 409 and (d2.get("pending") or {}).get("id") == aid, st2)

print("[3] 点「拒绝」→ 按预期收尾且不产生待确认残留")
if aid:
    st3, d3 = post("/api/confirm", {"id": sid, "action_id": aid, "approve": False})
    check("拒绝请求 200", st3 == 200, st3)
    check("拒绝后模型给出调整", bool((d3.get("reply") or "").strip()), (d3.get("reply") or "")[:80])

print("[4] 会话日志顺序：steps → 回复 → 确认卡片（卡片在最下方）")
path = os.path.join("sessions", sid + ".json")
if os.path.isfile(path):
    log = json.load(open(path, encoding="utf-8"))["log"]
    idx = [i for i, it in enumerate(log) if it.get("type") == "confirm"]
    msg_idx = [i for i, it in enumerate(log) if it.get("type") == "msg" and it.get("role") == "assistant"]
    ok = bool(idx) and bool(msg_idx) and idx[0] > msg_idx[0]
    check("confirm 日志在 assistant 消息之后", ok, "confirm@%s msg@%s" % (idx[:2], msg_idx[:2]))
else:
    check("会话文件存在", False, path)

print()
print("结果: %d 失败" % len(FAILS))
sys.exit(1 if FAILS else 0)
