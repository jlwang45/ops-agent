# -*- coding: utf-8 -*-
"""OpsAgent 运维技能库 —— 内置「运维大师」可执行诊断规程，按问题自动匹配调用。

与知识库(kb.py)的分工：
  kb.py / knowledge/  —— **事实型知识**（停止码释义、事件ID表、Playbook 长文）
                         模型主动 kb_search 检索，返回命中片段。
  skills.py / skills/ —— **可执行诊断规程**（触发条件 → 采集清单 → 判据规则
                         → 决策分支 → 输出模板）。会话开始时服务端按"用户问题 +
                         任务内已有证据类型"自动匹配，命中即整篇注入系统提示，
                         模型无需先想到去检索就已经拿到作业流程。

目录（BASE_DIR/skills，随 exe 同目录分发，用户可自行增删）：
  skills/*.md          内置技能（随包分发）
  skills/learned/*.md  自我学习沉淀的技能（skill_save 写入）

技能文件格式（UTF-8，frontmatter 为可选）：
  ---
  id: bsod
  name: 蓝屏与意外重启诊断
  category: 蓝屏
  priority: 95
  summary: 一句话说明解决什么问题
  triggers: 蓝屏,停止码,BSOD           # 强触发词，命中一个即激活
  keywords: 重启,驱动,转储,dmp          # 辅助词，累积加权
  signals: 0x[0-9a-f]{2,8},事件\\s*41   # 正则强信号（停止码/事件ID等）
  evidence: dmp,mdmp,evtx              # 任务里出现这些证据类型时加权
  ---
  ## 适用信号
  ## 执行流程
  ## 判据规则
  ## 输出模板
  ## 常见误判
"""
import io
import os
import re
import threading
import time

_SKILL_DIR = None
_CACHE = {"sig": None, "items": None}
_CACHE_LOCK = threading.Lock()
# v2.38：技能排序系数回调（由 server 注册 kb.outcome_boost；按历史好评/差评给技能加权）
_SCORE_ADJUST = None


def set_score_adjust(fn):
    global _SCORE_ADJUST
    _SCORE_ADJUST = fn

# 强烈建议：注入上限（个）。技能全文 3~7KB，注入过多会挤占证据上下文。
# v2.17 起默认 1：最小化原则——精确命中的那篇规程即够，其它技能用 load_skill 按需取。
DEFAULT_MAX_INJECT = 1
# 匹配阈值：低于此分不激活（避免单字误触发）
DEFAULT_THRESHOLD = 12.0

W_TRIGGER = 12.0     # 强触发词
W_SIGNAL = 12.0      # 正则强信号（停止码/事件ID/模块名）
W_EVIDENCE = 6.0     # 任务证据类型
W_KEYWORD = 4.0      # 辅助关键词


def init_skills(base_dir):
    """设置技能根目录并确保子目录存在。"""
    global _SKILL_DIR
    _SKILL_DIR = os.path.join(base_dir, "skills")
    for sub in ("", "learned"):
        try:
            os.makedirs(os.path.join(_SKILL_DIR, sub), exist_ok=True)
        except Exception:
            pass
    return _SKILL_DIR


def skills_dir():
    return _SKILL_DIR


# ---------------------------------------------------------------- 解析
def _parse_front(text):
    """拆 frontmatter 与正文；无 frontmatter 时 meta 为空。"""
    meta, body = {}, text
    m = re.match(r"^\ufeff?---\s*\r?\n(.*?)\r?\n---\s*\r?\n?", text, re.S)
    if m:
        for line in m.group(1).splitlines():
            line = line.strip()
            if not line or line.startswith("#") or ":" not in line:
                continue
            k, v = line.split(":", 1)
            meta[k.strip().lower()] = v.strip()
        body = text[m.end():]
    return meta, body.strip()


def _balanced(s):
    """判断括号是否配对（用于把正则里含 `{n,m}` 逗号的片段拼回去）。"""
    closer = {"[": "]", "(": ")", "{": "}"}
    stack = []
    for ch in s:
        if ch in closer:
            stack.append(closer[ch])
        elif ch in "]})":
            if not stack or stack.pop() != ch:
                return True          # 多余的右括号：不阻塞，视作已闭合
    return not stack


def _split_list(v):
    """按分隔符切分列表项。

    注意：signals 是正则，可能含 `{2,8}` 这类**量词内的逗号**——直接按逗号切会把
    正则切坏（曾导致 `0x[0-9a-fA-F]{6,8}` 变成两个无效片段）。这里把括号未闭合的
    片段与后续片段重新拼接，保证正则完整。
    """
    if not v:
        return []
    if isinstance(v, (list, tuple)):
        return [str(x).strip() for x in v if str(x).strip()]
    # 注意：分隔符不含 "|" —— signals 是正则，"|" 是「或」交替（如 勒索|ransom、
    # 开机.{0,4}(慢|久|卡)），切掉会拼成逗号连接的死正则（software-ban 技能上线时抓到）。
    raw = [x.strip() for x in re.split(r"[,，;；]+", str(v)) if x.strip()]
    out, buf = [], ""
    for seg in raw:
        buf = (buf + "," + seg) if buf else seg
        if _balanced(buf):
            out.append(buf)
            buf = ""
    if buf:
        out.append(buf)
    return out


def _first_line(body):
    for ln in body.splitlines():
        ln = ln.strip().lstrip("#").strip()
        if ln:
            return ln[:120]
    return ""


def _iter_files():
    """返回 [(路径, 是否内置)]。"""
    out = []
    if not _SKILL_DIR:
        return out
    for sub, builtin in (("", True), ("learned", False)):
        d = os.path.join(_SKILL_DIR, sub) if sub else _SKILL_DIR
        if not os.path.isdir(d):
            continue
        for fn in sorted(os.listdir(d)):
            if not fn.lower().endswith(".md"):
                continue
            p = os.path.join(d, fn)
            if os.path.isfile(p):
                out.append((p, builtin))
    return out


def _load_one(path, builtin):
    try:
        with io.open(path, "r", encoding="utf-8-sig", errors="replace") as f:
            raw = f.read(256 * 1024)
    except Exception:
        return None
    meta, body = _parse_front(raw)
    fn = os.path.basename(path)
    sid = (meta.get("id") or os.path.splitext(fn)[0]).strip()
    try:
        prio = float(meta.get("priority") or 60)
    except Exception:
        prio = 60.0
    return {
        "id": sid,
        "name": (meta.get("name") or _first_line(body) or sid).strip(),
        "category": (meta.get("category") or "通用").strip(),
        "summary": (meta.get("summary") or "").strip(),
        "priority": prio,
        "triggers": _split_list(meta.get("triggers")),
        "keywords": _split_list(meta.get("keywords")),
        "signals": _split_list(meta.get("signals")),
        "evidence": [e.lower() for e in _split_list(meta.get("evidence"))],
        "probes": _split_list(meta.get("probes")),
        "modules": _split_list(meta.get("modules")),
        "body": body,
        "file": fn,
        "path": path,
        "builtin": bool(builtin),
        "mtime": os.path.getmtime(path),
    }


def load_all(force=False):
    """加载全部技能（带 mtime 缓存；skill_save 后自动失效）。"""
    global _CACHE
    files = _iter_files()
    try:
        sig = tuple((p, os.path.getmtime(p), os.path.getsize(p)) for p, _b in files)
    except Exception:
        sig = tuple(p for p, _b in files)
    with _CACHE_LOCK:
        if (not force) and _CACHE["sig"] == sig and _CACHE["items"] is not None:
            return _CACHE["items"]
    items = []
    for p, builtin in files:
        it = _load_one(p, builtin)
        if it:
            items.append(it)
    items.sort(key=lambda x: (-x["priority"], x["name"]))
    with _CACHE_LOCK:
        _CACHE["sig"] = sig
        _CACHE["items"] = items
    return items


def invalidate():
    with _CACHE_LOCK:
        _CACHE["sig"] = None
        _CACHE["items"] = None


def get_skill(sid):
    """按 id（或名称/文件名）取技能。"""
    key = (sid or "").strip().lower()
    if not key:
        return None
    items = load_all()
    for it in items:
        if it["id"].lower() == key or it["file"].lower() == key:
            return it
    for it in items:
        if key in it["id"].lower() or key in it["name"].lower():
            return it
    return None


# ---------------------------------------------------------------- 匹配
def match(text, evidence_kinds=None, probes=None, limit=3,
          threshold=DEFAULT_THRESHOLD, include_weak=False):
    """按"用户问题文本 + 任务已有证据类型"给技能打分。

    返回 [(skill, score, [理由...])]，已按分数降序；低于 threshold 的不返回。
    include_weak=True 时同时返回接近阈值（threshold*0.6）的弱命中。
    """
    text = text or ""
    low = text.lower()
    ev = set((k or "").lower() for k in (evidence_kinds or []))
    pr = set((k or "").lower() for k in (probes or []))
    floor = threshold * 0.6 if include_weak else threshold
    hits = []
    for sk in load_all():
        score, why = 0.0, []
        for t in sk["triggers"]:
            if t and t.lower() in low:
                score += W_TRIGGER
                why.append("触发词「%s」" % t)
        for sig in sk["signals"]:
            try:
                m = re.search(sig, text, re.I)
            except re.error:
                m = None
            if m:
                score += W_SIGNAL
                why.append("信号「%s」" % m.group(0)[:24])
        for e in sk["evidence"]:
            if e in ev:
                score += W_EVIDENCE
                why.append("任务含 %s 证据" % e)
        kw_hits = [k for k in sk["keywords"] if k and k.lower() in low]
        if kw_hits:
            score += W_KEYWORD * min(len(kw_hits), 3)
            why.append("关键词「%s」" % "、".join(kw_hits[:3]))
        if pr:
            ph = [p for p in sk["probes"] if p.lower() in pr]
            if ph:
                score += W_KEYWORD
                why.append("采集面「%s」" % "、".join(ph[:3]))
        score += sk["priority"] / 100.0     # 优先级微调，不改变量级
        if _SCORE_ADJUST:                    # v2.38：历史反馈加权（好评提权/差评降权）
            try:
                score *= float(_SCORE_ADJUST("skill:" + sk["id"]) or 1.0)
            except Exception:
                pass
        if score >= floor and why:
            hits.append((sk, score, why))
    hits.sort(key=lambda x: -x[1])
    return hits[:max(1, limit)]


def build_index():
    """常驻技能索引（放系统提示里，让模型知道有什么技能可调）。"""
    items = load_all()
    if not items:
        return ""
    lines = ["## 运维技能库（可直接 load_skill 取完整规程；与问题匹配的技能已在下方自动展开）"]
    for sk in items:
        trig = "/".join(sk["triggers"][:5]) or "/".join(sk["keywords"][:5])
        lines.append("- %s（%s，id=%s）%s%s" % (
            sk["name"], sk["category"], sk["id"],
            ("：" + sk["summary"]) if sk["summary"] else "",
            (" ｜触发：" + trig) if trig else ""))
    return "\n".join(lines)


# 兜底：没匹配到技能但用户明显在描述故障时，引导模型自己去技能库挑规程，
# 避免"没有规程就凭印象答"（这是自动匹配机制最需要的安全网）。
_TROUBLE_WORDS = (
    "慢", "卡", "坏", "错", "失败", "不了", "异常", "报警", "报错", "蓝屏", "重启",
    "黑屏", "打不开", "死机", "崩溃", "闪退", "断网", "不上", "热", "烫", "噪音",
    "没反应", "不能", "问题", "故障", "不正常", "奇怪", "看下", "帮忙看", "排查",
    "不知道", "不认识", "是啥", "是什么", "一直在跑",
)

_FALLBACK_TEXT = """
# 运维技能库（本次未能自动匹配到对口技能规程）
当前问题没有匹配到内置技能。**先别急着凭印象回答**：
1. 用 `list_skills` 查看技能库全部技能（含类别与触发词），判断是否有对口的；
2. 若有，用 `load_skill(id)` 加载完整规程，按它的「执行流程 / 判据规则」排查并按其「输出模板」组织答复；
3. 若确实没有对口技能，再退回通用方法论（先取证 → 再对齐变更 → 后下结论），并在结论里写明你的判断依据与不确定项。
"""


def _looks_like_trouble(text):
    t = text or ""
    return any(w in t for w in _TROUBLE_WORDS)


# 注入块的标题行（测试用它判断"是否真的展开了规程"）
SKILL_HEAD = "# ⚡ 已自动激活的运维技能（本机技能库按当前问题匹配）"


def build_injection(text, evidence_kinds=None, probes=None, limit=DEFAULT_MAX_INJECT,
                    exclude_ids=None, threshold=DEFAULT_THRESHOLD):
    """自动匹配并构造注入文本。返回 (注入文本, 命中元信息列表)。

    exclude_ids：本会话已注入过的技能 id——命中的技能若全部在此集合内则不再注入
    （避免连续多轮同一问题重复整篇展开，v2.14 会话去重）。
    threshold：触发分数阈值（v2.26 起可由 cfg inject_threshold 调，越低越容易注入）。"""
    hits = match(text, evidence_kinds, probes, limit=limit, threshold=threshold)
    if exclude_ids:
        excluded = set(exclude_ids)
        hits = [h for h in hits if h[0].get("id") not in excluded]
    if not hits:
        # 兜底：任务带证据文件，或问题像故障描述 → 引导模型自己挑技能。
        # 注意：命中但全被去重排除时**不走兜底**（技能已在前文，重复引导没有意义）
        if not exclude_ids and (evidence_kinds or _looks_like_trouble(text)):
            return _FALLBACK_TEXT, []
        return "", []
    parts = ["", SKILL_HEAD,
             "以下是你的一线作业规程，**按流程执行**：先按要求取证，再对照判据规则下结论，"
             "最后按输出模板组织答复。规程不是结论——证据不足仍须先补采。"]
    metas = []
    for sk, score, why in hits:
        parts.append("")
        parts.append("═══ 【技能】%s ｜ %s ｜ 匹配度 %.0f（%s）═══"
                     % (sk["name"], sk["category"], score, "；".join(why[:3])))
        rec = [p for p in (sk.get("probes") or [])][:4]
        if rec:
            parts.append("▶ 最小点采指引：本技能相关探针 = %s"
                         "（按需点采 2~3 个，先证先采；禁止为覆盖面一次点一长串）"
                         % ", ".join(rec))
        mods = [m for m in (sk.get("modules") or [])][:3]
        if mods:
            parts.append("▶ 深度模块（探针不够时再采）：%s（collect(scope=\"deep\", targets=\"%s\")）"
                         % (", ".join(mods), ",".join(mods)))
        parts.append(sk["body"].strip())
        metas.append({"type": "skill", "id": sk["id"], "name": sk["name"],
                      "category": sk["category"], "score": round(score, 1),
                      "why": why[:4], "builtin": sk["builtin"]})
    parts.append("")
    parts.append("（如需其他技能规程，用 list_skills 查看全部、load_skill 取用。）")
    return "\n".join(parts), metas


# ---------------------------------------------------------------- 自我学习
_NAME_SAFE = re.compile(r"[^\w\u4e00-\u9fff\-]+")


def _safe_name(s, limit=40):
    s = _NAME_SAFE.sub("-", (s or "").strip()) or "skill"
    return s[:limit].strip("-")


def skill_save(args):
    """把已验证有效的诊断规程沉淀为技能（skills/learned/），返回 (路径, 回执)。"""
    if not _SKILL_DIR:
        return None, "技能库未初始化。"
    name = (args.get("name") or args.get("title") or "").strip()
    if not name:
        return None, "沉淀失败：必须提供 name（技能名称）。"
    sid = _safe_name(args.get("id") or name)
    body = (args.get("body") or args.get("content") or "").strip()
    if len(body) < 80:
        return None, ("沉淀失败：body 太短（至少 80 字符）。技能正文必须包含"
                      "「适用信号 / 执行流程 / 判据规则 / 输出模板」等可复用内容。")
    trig = _split_list(args.get("triggers"))
    if not trig:
        return None, "沉淀失败：必须提供 triggers（至少一个强触发词，如具体停止码/事件ID/软件名）。"
    kws = _split_list(args.get("keywords"))[:12]
    evs = _split_list(args.get("evidence"))[:8]
    try:
        prio = float(args.get("priority") or 55)
    except Exception:
        prio = 55.0
    fm = ["---",
          "id: " + sid,
          "name: " + name,
          "category: " + (args.get("category") or "经验沉淀").strip(),
          "priority: %g" % prio,
          "summary: " + (args.get("summary") or name).strip().replace("\n", " ")[:120],
          "triggers: " + ",".join(trig),
          "keywords: " + ",".join(kws),
          "signals: " + ",".join(_split_list(args.get("signals"))),
          "evidence: " + ",".join(evs),
          "modules: " + ",".join(_split_list(args.get("modules"))),
          "source: learned",
          "source_sid: " + (str(args.get("source_sid") or "").strip() or "-"),
          "saved_at: " + time.strftime("%Y-%m-%d %H:%M"),
          "---", ""]
    d = os.path.join(_SKILL_DIR, "learned")
    try:
        os.makedirs(d, exist_ok=True)
    except Exception:
        pass
    path = os.path.join(d, sid + ".md")
    n = 2
    while os.path.exists(path):
        path = os.path.join(d, "%s(%d).md" % (sid, n))
        n += 1
    try:
        with io.open(path, "w", encoding="utf-8") as f:
            f.write("\ufeff" + "\n".join(fm) + body + "\n")
    except Exception as e:
        return None, "沉淀失败（写入出错）：%s" % e
    invalidate()
    return path, ("已沉淀技能：[%s] %s（触发词：%s）\n"
                  "（后续同类问题会自动激活该技能；已写入 skills\\learned\\%s）"
                  % (sid, name, "、".join(trig[:5]), os.path.basename(path)))


def delete_skill(sid):
    """删除 learned 下的技能（内置技能不可删）。"""
    sk = get_skill(sid)
    if not sk:
        return False, "未找到技能：%s" % sid
    if sk["builtin"]:
        return False, "内置技能不可删除：%s" % sk["name"]
    try:
        os.remove(sk["path"])
    except Exception as e:
        return False, "删除失败：%s" % e
    invalidate()
    return True, "已删除技能：%s" % sk["name"]


def stats():
    items = load_all()
    builtin = sum(1 for i in items if i["builtin"])
    return {"技能总数": len(items), "内置技能": builtin, "学习技能": len(items) - builtin}


def export_meta():
    """给前端/API 用的技能清单（不含正文）。"""
    out = []
    for sk in load_all():
        out.append({"id": sk["id"], "name": sk["name"], "category": sk["category"],
                    "priority": sk["priority"], "summary": sk["summary"],
                    "triggers": sk["triggers"], "keywords": sk["keywords"],
                    "evidence": sk["evidence"], "probes": sk["probes"],
                    "modules": sk.get("modules") or [],
                    "builtin": sk["builtin"], "file": sk["file"],
                    "chars": len(sk["body"])})
    return out
