# -*- coding: utf-8 -*-
"""OpsAgent 本地知识库（纯文件、零依赖、离线可用）

目录结构（都在 BASE_DIR/knowledge 下，随包分发/随使用增长）：
  docs/    预置领域知识（markdown，打包时分发，运维手册级精编）
  cases/   沉淀的实战案例（处理过的问题由 AI 用 kb_save 写入，自我进化）

能力：
  kb_search(query)  关键词检索 docs+cases，返回带得分与摘录的条目
  kb_save(case)     沉淀一个案例（结构化 markdown，含关键词/类别/日期）
  kb_stats()        条目统计
  kb_topics()       知识清单（给 AI 一眼看到知识库覆盖面）

检索为轻量词频评分：ASCII 词 + 中文二元组，标题命中加权——够快（毫秒级）、
无需索引服务、文件数几百以内效果良好。
"""
import io
import os
import json
import re
import threading
import time

_KB_DIR = None
_STATS_LOCK = threading.RLock()


def init_kb(base_dir):
    """设置知识库根目录并确保子目录存在。"""
    global _KB_DIR
    _KB_DIR = os.path.join(base_dir, "knowledge")
    for sub in ("docs", "cases"):
        try:
            os.makedirs(os.path.join(_KB_DIR, sub), exist_ok=True)
        except Exception:
            pass
    return _KB_DIR


def kb_dir():
    return _KB_DIR


# ---------------------------------------------------------------- 分词
_CJK = re.compile(r"[\u4e00-\u9fff]+")


def tokenize(text):
    """ASCII 词（≥2 字符，小写）+ 中文连续段的二元组。"""
    toks = []
    for w in re.findall(r"[a-z0-9_.\-]{2,}", text.lower()):
        toks.append(w)
    for seg in _CJK.findall(text):
        if len(seg) == 1:
            toks.append(seg)
        else:
            for i in range(len(seg) - 1):
                toks.append(seg[i:i + 2])
    return toks


def _score_text(toks, title, content):
    """词频评分：低频词命中权重高，标题命中加权。"""
    low = content.lower()
    tlow = title.lower()
    score = 0.0
    for t in set(toks):
        c = low.count(t)
        if not c:
            continue
        w = min(c, 5)
        # 越长的 ASCII 词 / 中文二元组信息量越大
        weight = 2.0 if len(t) >= 4 else 1.0
        score += w * weight
        if t in tlow:
            score += 4.0
    return score


# ---------------------------------------------------------------- 条目枚举
def _list_items():
    """返回 [(类型, 标题, 路径, 内容)]；读取失败跳过。"""
    items = []
    if not _KB_DIR:
        return items
    for sub, kind in (("docs", "知识"), ("cases", "案例")):
        d = os.path.join(_KB_DIR, sub)
        if not os.path.isdir(d):
            continue
        for fn in sorted(os.listdir(d)):
            if not fn.lower().endswith((".md", ".txt")):
                continue
            p = os.path.join(d, fn)
            try:
                with io.open(p, "r", encoding="utf-8-sig", errors="replace") as f:
                    content = f.read(64 * 1024)
            except Exception:
                continue
            title = fn.rsplit(".", 1)[0]
            m = re.search(r"^#\s+(.+)$", content, re.M)
            if m:
                title = m.group(1).strip()[:60]
            items.append((kind, title, fn, content))
    return items


def _excerpt(content, toks, width=2400):
    """围绕最高命中密度处截取窗口。"""
    low = content.lower()
    best_pos, best_hits = 0, -1
    for t in toks:
        i = low.find(t)
        while i >= 0:
            hits = sum(1 for t2 in toks if t2 in low[max(0, i - 400):i + 400])
            if hits > best_hits:
                best_hits, best_pos = hits, i
            i = low.find(t, i + 1)
    start = max(0, best_pos - 200)
    seg = content[start:start + width]
    return ("…" if start > 0 else "") + seg + ("…" if start + width < len(content) else "")


def kb_search(query, topk=3, scope="auto", with_hits=False):
    """检索知识库。scope: auto=docs+cases / docs / cases。

    v2.38：命中条目按历史反馈加权（outcome_boost：好评提权、差评降权）。
    with_hits=True 时额外返回命中清单 [{key,kind,title,file,score}]，供调用方记召回账本。
    """
    if not _KB_DIR:
        return ("知识库未初始化。", []) if with_hits else "知识库未初始化。"
    q = (query or "").strip()
    if not q:
        return ("请给出检索词。", []) if with_hits else "请给出检索词。"
    toks = tokenize(q)
    if not toks:
        return ("检索词无法分词。", []) if with_hits else "检索词无法分词。"
    subs = {"auto": ("docs", "cases"), "docs": ("docs",), "cases": ("cases",)}.get(scope, ("docs", "cases"))
    scored = []
    for kind, title, fn, content in _list_items():
        sub = "docs" if kind == "知识" else "cases"
        if sub not in subs:
            continue
        base = _score_text(toks, title, content)
        if base < 4.0:
            continue
        kk = "doc" if kind == "知识" else "case"
        s = base * outcome_boost(item_key(kk, fn))
        scored.append((s, kind, title, fn, content, kk))
    if not scored:
        msg = ("知识库中没有命中「%s」的条目（检索范围：%s）。\n"
               "可尝试换个关键词（如停止码 0x3B、事件ID 41、'打印' 等），"
               "或直接基于证据分析。" % (q, scope))
        return (msg, []) if with_hits else msg
    scored.sort(key=lambda x: -x[0])
    top = scored[:max(1, topk)]
    out = ["【知识库检索：共 %d 条命中，返回前 %d 条】" % (len(scored), len(top))]
    hits = []
    for s, kind, title, fn, content, kk in top:
        out.append("")
        out.append("════ [%s] %s（%s，得分 %.0f）════" % (kind, title, fn, s))
        out.append(_excerpt(content, toks).strip())
        hits.append({"key": item_key(kk, fn), "kind": kk, "title": title, "file": fn,
                     "score": round(s, 1)})
    text = "\n".join(out)
    return (text, hits) if with_hits else text


# ---------------------------------------------------------------- 召回反馈回流（v2.38）
# 每次 kb_search 命中记入 knowledge/_stats.json；用户对会话点 👍/👎 时回流到该会话
# 召回的条目（以及激活过的技能），后续检索/技能匹配按历史效果乘系数：
#   boost = 1 + 0.2*good - 0.35*bad，钳制在 [0.25, 1.8]
_ITEM_EXTRA = {"doc": "知识", "case": "案例", "skill": "技能"}


def item_key(kind, name):
    """统一统计键：doc:<文件> / case:<文件> / skill:<技能id>。"""
    return "%s:%s" % (kind, name)


def _stats_path():
    return os.path.join(_KB_DIR, "_stats.json") if _KB_DIR else ""


def _load_stats():
    p = _stats_path()
    if p and os.path.isfile(p):
        try:
            with io.open(p, "r", encoding="utf-8") as f:
                d = json.load(f)
            if isinstance(d, dict) and isinstance(d.get("items"), dict):
                return d
        except Exception:
            pass
    return {"items": {}}


def _save_stats(d):
    p = _stats_path()
    if not p:
        return
    try:
        tmp = p + ".tmp"
        with io.open(tmp, "w", encoding="utf-8") as f:
            json.dump(d, f, ensure_ascii=False, indent=1)
        os.replace(tmp, p)
    except Exception:
        pass


def record_recalls(items, ts=None):
    """记录一次检索命中的条目（items: [{key,kind,title}]），供后续反馈回流打分。"""
    if not items or not _KB_DIR:
        return
    ts = ts or time.strftime("%Y-%m-%d %H:%M:%S")
    with _STATS_LOCK:
        d = _load_stats()
        its = d["items"]
        for it in items:
            k = (it or {}).get("key")
            if not k:
                continue
            e = its.setdefault(k, {"recalls": 0, "good": 0, "bad": 0})
            e["kind"] = it.get("kind") or e.get("kind") or "case"
            e["title"] = it.get("title") or e.get("title") or k
            e["recalls"] = int(e.get("recalls") or 0) + 1
            e["last_recall"] = ts
        _save_stats(d)


def apply_outcome(keys, rating, prev_rating="", titles=None):
    """把用户对会话的反馈（good/bad）回流到该会话召回的条目；改判时先撤销旧评价。"""
    if not _KB_DIR:
        return
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    with _STATS_LOCK:
        d = _load_stats()
        its = d["items"]
        for k in keys or []:
            if not k:
                continue
            e = its.setdefault(k, {"recalls": 0, "good": 0, "bad": 0})
            if prev_rating in ("good", "bad"):
                e[prev_rating] = max(0, int(e.get(prev_rating) or 0) - 1)
            if rating in ("good", "bad"):
                e[rating] = int(e.get(rating) or 0) + 1
                e["last_outcome"] = ts
            if titles and titles.get(k):
                e["title"] = titles[k]
        _save_stats(d)


def _boost_calc(good, bad):
    if not good and not bad:
        return 1.0
    return max(0.25, min(1.8, 1.0 + 0.2 * good - 0.35 * bad))


def outcome_boost(key):
    """条目在检索/技能匹配时的排序系数（1.0 = 无历史反馈）。"""
    if not key or not _KB_DIR:
        return 1.0
    with _STATS_LOCK:
        e = _load_stats()["items"].get(key)
    if not e:
        return 1.0
    return _boost_calc(int(e.get("good") or 0), int(e.get("bad") or 0))


def learning_summary():
    """自我进化度量：召回总量/好评率 + 各条目效果（诊断台展示）。"""
    with _STATS_LOCK:
        items = dict(_load_stats()["items"])
    rows = []
    for k, e in items.items():
        g, b = int(e.get("good") or 0), int(e.get("bad") or 0)
        kind = e.get("kind") or "case"
        rows.append({
            "key": k, "kind": kind, "kind_label": _ITEM_EXTRA.get(kind, "案例"),
            "title": e.get("title") or k,
            "recalls": int(e.get("recalls") or 0), "good": g, "bad": b,
            "rate": (round(g * 100.0 / (g + b), 1) if (g + b) else None),
            "boost": round(_boost_calc(g, b), 2),
            "last_recall": e.get("last_recall") or "",
        })
    rows.sort(key=lambda r: (-r["recalls"], -(r["good"] + r["bad"]), r["key"]))
    recalls = sum(r["recalls"] for r in rows)
    good = sum(r["good"] for r in rows)
    bad = sum(r["bad"] for r in rows)
    return {"召回次数": recalls, "好评": good, "差评": bad,
            "有效率": (round(good * 100.0 / (good + bad), 1) if (good + bad) else None),
            "条目": rows[:30], "条目总数": len(rows)}


def case_by_session(sid):
    """查该会话是否已沉淀过案例（避免重复沉淀）。返回 (文件名, 标题) 或 ("", "")。"""
    sid = (sid or "").strip()
    if not sid or not _KB_DIR:
        return "", ""
    d = os.path.join(_KB_DIR, "cases")
    try:
        for fn in sorted(os.listdir(d), reverse=True):
            if not fn.lower().endswith((".md", ".txt")):
                continue
            try:
                with io.open(os.path.join(d, fn), "r", encoding="utf-8-sig", errors="replace") as f:
                    txt = f.read(4096)
            except Exception:
                continue
            if ("会话: " + sid) in txt or ("会话：" + sid) in txt:
                m = re.search(r"^#\s+(.+)$", txt, re.M)
                return fn, (m.group(1).strip() if m else fn)
    except Exception:
        pass
    return "", ""


# ---------------------------------------------------------------- 案例沉淀
_SAFE = re.compile(r"[^\w\u4e00-\u9fff\-]+")


def _safe_name(s, limit=40):
    s = _SAFE.sub("-", (s or "").strip()) or "case"
    return s[:limit].strip("-")


def kb_save(args, session_id=""):
    """沉淀一个案例。args: title(必填), symptom, root_cause, actions, evidence,
    keywords(逗号分隔或列表), category。返回 (路径, 给 AI 的回执文本)。"""
    if not _KB_DIR:
        return None, "知识库未初始化。"
    title = (args.get("title") or "").strip()
    if not title:
        return None, "沉淀失败：必须提供 title（一句话概括本案）。"
    kws = args.get("keywords") or []
    if isinstance(kws, str):
        kws = [k for k in re.split(r"[,，;；\s]+", kws) if k]
    kws = list(dict.fromkeys(kws))[:12]
    ts = time.strftime("%Y%m%d-%H%M%S")
    name = "%s-%s.md" % (ts, _safe_name(title))
    path = os.path.join(_KB_DIR, "cases", name)
    if os.path.exists(path):                      # 同秒同名（极少见）→ 加序号
        n = 2
        while os.path.exists(path):
            path = os.path.join(_KB_DIR, "cases", "%s-%s(%d).md" % (ts, _safe_name(title), n))
            n += 1

    def sec(label, val):
        v = (val or "").strip()
        return "## %s\n%s\n" % (label, v) if v else ""

    body = ["# " + title, ""]
    meta = ["- 日期: " + time.strftime("%Y-%m-%d %H:%M")]
    if session_id:
        meta.append("- 会话: " + session_id)
    if args.get("category"):
        meta.append("- 类别: " + str(args["category"]).strip())
    if kws:
        meta.append("- 关键词: " + ", ".join(kws))
    body += meta + [""]
    body.append(sec("现象", args.get("symptom")))
    body.append(sec("根因", args.get("root_cause")))
    body.append(sec("处置", args.get("actions")))
    body.append(sec("关键证据", args.get("evidence")))
    body.append(sec("备注与预防", args.get("notes")))
    try:
        with io.open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(body))
    except Exception as e:
        return None, "沉淀失败（写入出错）：%s" % e
    return path, ("已沉淀案例：%s\n（后续遇到类似问题时 kb_search 会自动召回本案例）" %
                  os.path.basename(path))


def kb_stats():
    docs, cases = 0, 0
    for kind, _t, _f, _c in _list_items():
        if kind == "知识":
            docs += 1
        else:
            cases += 1
    return {"知识文档": docs, "沉淀案例": cases}


def kb_topics():
    """知识清单：标题 + 首个标题行，帮 AI 一眼看到覆盖面。"""
    out = []
    for kind, title, fn, _c in _list_items():
        out.append("- [%s] %s（%s）" % (kind, title, fn))
    return "\n".join(out) or "（知识库为空）"
