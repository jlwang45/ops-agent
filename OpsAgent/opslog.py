# -*- coding: utf-8 -*-
r"""OpsAgent 结构化运行日志（v2.33）

目标：定位"卡在哪"——每个请求一个 trace_id，各阶段（预采集/模型轮次/工具调用）
用 span 记起止与耗时，超阈值自动标 WARN；落 data\opsagent.log（JSONL，一行一事件）。

设计约束：
- 纯标准库、零依赖，Py3.8/Win7 链可用；写入失败绝不抛异常影响主流程。
- 线程安全（工具并行执行会多线程写日志）。
- 密钥类字段一律掩码，不写进日志；工具参数超长截断。
- 日志轮转：超过 max_bytes 自动转 .1/.2，避免 U 盘被日志撑满。
"""
import contextlib
import datetime
import json
import os
import threading
import time

_MAX_BYTES = 5 * 1024 * 1024     # 单文件 5MB
_KEEP = 2                        # 保留 .1 / .2
_LOCK = threading.Lock()
_SECRET_KEYS = ("apikey", "lan_token", "token", "password", "secret")
_WARN_MS = {"llm": 20000, "collect": 30000, "tool": 15000, "prefetch": 30000}


def _now():
    return datetime.datetime.now().isoformat(timespec="milliseconds")


def _mask(value):
    s = str(value or "")
    if not s:
        return ""
    return (s[:4] + "****" + s[-4:]) if len(s) > 8 else "****"


def _sanitize(obj, depth=0):
    """递归脱敏 + 截断，避免把密钥/长报告写进日志。"""
    if depth > 4:
        return "...(truncated)"
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if any(x in str(k).lower() for x in _SECRET_KEYS):
                out[k] = _mask(v)
            else:
                out[k] = _sanitize(v, depth + 1)
        return out
    if isinstance(obj, (list, tuple)):
        return [_sanitize(v, depth + 1) for v in obj[:30]]
    if isinstance(obj, str):
        return obj[:400]
    return obj


class Tracer:
    def __init__(self, base_dir, enabled=True):
        self.dir = os.path.join(base_dir, "data")
        self.path = os.path.join(self.dir, "opsagent.log")
        self.enabled = bool(enabled)

    def _write(self, rec):
        if not self.enabled:
            return
        try:
            os.makedirs(self.dir, exist_ok=True)
            with _LOCK:
                try:
                    if os.path.getsize(self.path) > _MAX_BYTES:
                        self._rotate()
                except OSError:
                    pass
                with open(self.path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        except Exception:
            pass    # 日志是旁路，任何失败都不影响主流程

    def _rotate(self):
        for i in range(_KEEP, 0, -1):
            src = self.path if i == 1 else self.path + "." + str(i - 1)
            dst = self.path + "." + str(i)
            if os.path.exists(src):
                try:
                    os.replace(src, dst)
                except OSError:
                    pass
        for i in range(_KEEP, 0, -1):
            p = self.path + "." + str(i)
            if os.path.exists(p) and i == _KEEP:
                try:
                    os.remove(p)
                except OSError:
                    pass

    def new_trace(self, kind, sid="", brief=""):
        tid = "tr" + format(int(time.time() * 1000), "x") + os.urandom(3).hex()
        self._write({"ts": _now(), "type": "trace_start", "trace": tid,
                     "kind": kind, "sid": sid, "brief": _sanitize(brief)})
        return tid

    def event(self, tid, name, **fields):
        self._write({"ts": _now(), "type": "event", "trace": tid,
                     "name": name, "fields": _sanitize(fields)})

    @contextlib.contextmanager
    def span(self, tid, name, **fields):
        """with tracer.span(tid, 'llm_round_1', model='x'): ... —— 自动记耗时与超阈值告警。"""
        t0 = time.perf_counter()
        err = None
        try:
            yield
        except Exception as e:
            err = str(e)[:300]
            raise
        finally:
            ms = int((time.perf_counter() - t0) * 1000)
            lvl = "info"
            for key, limit in _WARN_MS.items():
                if name.startswith(key) and ms >= limit:
                    lvl = "warn"
                    break
            rec = {"ts": _now(), "type": "span", "trace": tid, "name": name,
                   "ms": ms, "level": lvl, "fields": _sanitize(fields)}
            if err:
                rec["error"] = err
            self._write(rec)

    def finish(self, tid, **summary):
        self._write({"ts": _now(), "type": "trace_end", "trace": tid,
                     "summary": _sanitize(summary)})

    def read(self, limit=200, kind=None):
        """读最近 N 条日志（用于 /api/trace 诊断），失败返回空列表。"""
        out = []
        try:
            with _LOCK:
                with open(self.path, "r", encoding="utf-8") as f:
                    for line in f:
                        try:
                            rec = json.loads(line)
                        except Exception:
                            continue
                        if kind and rec.get("kind") != kind and rec.get("type") != kind:
                            continue
                        out.append(rec)
        except Exception:
            pass
        return out[-limit:]


def summarize(records, trace_id=None):
    """从日志算任务耗时（平均 / 最近一次）与卡点排行（供 /api/insights 用）。

    口径（v2.35）：
    - 任务耗时 = trace_end.summary.ms（一次请求从进入到给出回复的墙钟时间）。
      只统计正常结束并带 ms 的任务（含 ok=false 的失败收尾不算完成耗时）。
    - 卡点排行每个阶段同时给 平均每次(avg_ms) / 最近一次(last_ms) / 最慢(max_ms) / 累计(total_ms)。
    """
    if trace_id:
        records = [r for r in records if r.get("trace") == trace_id]
    def _ms_of(r):
        if r.get("type") == "span":
            return r.get("ms")
        if r.get("type") == "event" and str(r.get("name", "")).startswith("tool_"):
            return (r.get("fields") or {}).get("ms")
        return None

    def _level_of(r):
        return r.get("level") or (r.get("fields") or {}).get("level")

    # span 是 with 块计时；tool_* 事件由并行工具手动计时（ms 在 fields 里）——两者都算卡点
    spans = [(r, int(_ms_of(r) or 0)) for r in records if _ms_of(r) is not None]
    by_name = {}
    for r, ms in spans:
        # 按「阶段」聚合：模型每轮流式记作 llm_round_stream_N，这里归并成一个阶段，
        # 否则 10 个轮次各占一行，既看不出一共花在模型上多少时间，也无法与工具阶段对比。
        n = r.get("name", "?")
        if str(n).startswith("llm_round_stream_"):
            n = "llm_round_stream"
        slot = by_name.setdefault(n, {"name": n, "count": 0, "total_ms": 0,
                                      "max_ms": 0, "last_ms": 0, "last_ts": "",
                                      "avg_ms": 0, "warn": 0})
        slot["count"] += 1
        slot["total_ms"] += ms
        slot["max_ms"] = max(slot["max_ms"], ms)
        ts = str(r.get("ts") or "")
        if ts >= slot["last_ts"]:          # 同一阶段的最近一次（按日志时间）
            slot["last_ts"] = ts
            slot["last_ms"] = ms
        if _level_of(r) == "warn":
            slot["warn"] += 1
    ranking = []
    for slot in by_name.values():
        slot["avg_ms"] = int(round(slot["total_ms"] * 1.0 / slot["count"])) if slot["count"] else 0
        slot.pop("last_ts", None)
        ranking.append(slot)
    ranking.sort(key=lambda x: -x["total_ms"])

    # 任务级耗时：取每个已结束 trace 的 trace_end.summary.ms
    briefs = {r.get("trace"): (r.get("brief") or "") for r in records
              if r.get("type") == "trace_start"}
    ends = []
    for r in records:
        if r.get("type") != "trace_end":
            continue
        sm = r.get("summary")
        if not isinstance(sm, dict) or sm.get("ms") is None:
            continue
        try:
            ms = int(sm.get("ms") or 0)
        except Exception:
            continue
        ends.append((str(r.get("ts") or ""), ms, sm, r.get("trace") or ""))
    tasks = {"count": len(ends), "avg_ms": 0, "last_ms": 0, "last_ts": "",
             "last_trace": "", "last_brief": "", "last_ok": None}
    if ends:
        tasks["avg_ms"] = int(round(sum(x[1] for x in ends) * 1.0 / len(ends)))
        ends.sort(key=lambda x: x[0])
        ts, ms, sm, tid = ends[-1]
        tasks.update({"last_ms": ms, "last_ts": ts, "last_trace": tid,
                      "last_brief": briefs.get(tid) or sm.get("brief") or "",
                      "last_ok": sm.get("ok")})
    return {"spans": ranking, "total_ms": sum(ms for _, ms in spans),
            "tasks": tasks,
            "warn_count": sum(1 for r, _ in spans if _level_of(r) == "warn")}

# ---------------------------------------------------------------- 预计人工检测耗时（v2.39）
# 把一次任务实际用到的取证/检索/判断动作，折算成一名运维工程师手工完成同样检测
# 所需的时间（秒）。用于和 AI 实际耗时做效率对比。
# 口径（保守人工）：
#  - 只计人工操作与思考时间，不计机器执行/等待时间；
#  - 同一命令 / 同一文件 / 同一检索词 / 同一采集目标重复出现只计一次
#    （AI 绕路重复探测不会抬高人工基线）；
#  - 每项数值可在诊断台「效率对比」里查看，按现场实际情况可再调整。
MANUAL_RULES = [
    {"key": "base", "label": "理解问题并明确检测目标", "unit": "次", "sec": 30},
    {"key": "prefetch", "label": "人工预采集（打开事件查看器/系统工具）", "unit": "次", "sec": 45},
    {"key": "collect_quick", "label": "快速探针采集", "unit": "目标", "sec": 60},
    {"key": "collect_deep", "label": "深度探针采集", "unit": "目标", "sec": 90},
    {"key": "readonly_cmd", "label": "手工执行并核对只读命令", "unit": "条", "sec": 45},
    {"key": "read_local_file", "label": "打开并阅读本地文件（dump/日志/报告）", "unit": "个", "sec": 45},
    {"key": "read_upload", "label": "查看上传附件要点", "unit": "个", "sec": 20},
    {"key": "kb_search", "label": "翻查历史案例/知识库", "unit": "次", "sec": 60},
    {"key": "write_cmd", "label": "执行修复变更并验证", "unit": "次", "sec": 120},
    {"key": "kb_save", "label": "整理并沉淀案例/技能", "unit": "条", "sec": 180},
    {"key": "round", "label": "综合分析与判断", "unit": "轮", "sec": 20},
    {"key": "reply", "label": "撰写诊断结论/报告", "unit": "500字", "sec": 60},
]
_MANUAL_RATE = {x["key"]: x for x in MANUAL_RULES}


def manual_est(records, limit_rows=12):
    """按任务（trace）估算人工检测耗时，并与 AI 实际耗时对比（效率对比）。"""
    from collections import Counter, defaultdict

    starts, ends = {}, {}
    # 每种动作的「去重后」次数
    collects = defaultdict(set)      # tid -> {(scope, target)}
    cmds = defaultdict(set)          # tid -> {command}
    files = defaultdict(set)         # tid -> {path / filename}
    searches = defaultdict(set)      # tid -> {query}
    writes = Counter()               # tid -> 写操作次数（不去重：验证动作本身有价值）
    saves = Counter()                # tid -> 沉淀次数
    prefetch = Counter()             # tid -> 预采集次数
    round_spans = Counter()          # tid -> 模型轮次 span 数（summary 缺 rounds 时兜底）

    for r in records:
        t = r.get("type")
        tid = r.get("trace") or ""
        if not tid:
            continue
        if t == "trace_start":
            starts[tid] = r
        elif t == "span":
            nm = str(r.get("name") or "")
            if nm == "prefetch_collect":
                prefetch[tid] += 1
            elif nm.startswith("llm_round"):
                round_spans[tid] += 1
        elif t == "event":
            nm = str(r.get("name") or "")
            if not nm.startswith("tool_"):
                continue
            args = (r.get("fields") or {}).get("args") or {}
            if not isinstance(args, dict):
                args = {}
            if nm.startswith("tool_collect"):
                scope = str(args.get("scope") or "quick").strip().lower()
                tgts = [x.strip() for x in str(args.get("targets") or "").split(",") if x.strip()]
                if not tgts:
                    tgts = ["(default)"]
                for tg in tgts:
                    collects[tid].add((scope, tg))
            elif nm == "tool_run_readonly_command":
                cmds[tid].add(str(args.get("command") or "")[:300])
            elif nm == "tool_run_write_command":
                writes[tid] += 1
            elif nm == "tool_read_local_file":
                files[tid].add("f:" + str(args.get("path") or ""))
            elif nm == "tool_read_upload":
                files[tid].add("u:" + str(args.get("filename") or args.get("path") or ""))
            elif nm == "tool_kb_search":
                searches[tid].add(str(args.get("query") or ""))
            elif nm in ("tool_kb_save", "tool_skill_save"):
                saves[tid] += 1
        elif t == "trace_end":
            ends[tid] = r

    all_rows = []
    for tid, er in ends.items():
        sm = er.get("summary")
        if not isinstance(sm, dict) or sm.get("ms") is None:
            continue
        try:
            ai_ms = max(1, int(sm.get("ms") or 0))
        except Exception:
            continue
        counts = Counter()
        counts["base"] = 1
        counts["prefetch"] = prefetch.get(tid, 0)
        q = sum(1 for sc, _tg in collects.get(tid, set()) if sc != "deep")
        d = sum(1 for sc, _tg in collects.get(tid, set()) if sc == "deep")
        counts["collect_quick"] = q
        counts["collect_deep"] = d
        counts["readonly_cmd"] = len(cmds.get(tid, set()))
        counts["read_local_file"] = sum(1 for x in files.get(tid, set()) if x.startswith("f:"))
        counts["read_upload"] = sum(1 for x in files.get(tid, set()) if x.startswith("u:"))
        counts["kb_search"] = len(searches.get(tid, set()))
        counts["write_cmd"] = writes.get(tid, 0)
        counts["kb_save"] = saves.get(tid, 0)
        try:
            rounds = int(sm.get("rounds") or 0)
        except Exception:
            rounds = 0
        if rounds <= 0:
            rounds = round_spans.get(tid, 0)
        counts["round"] = rounds
        try:
            reply_len = int(sm.get("reply_len") or 0)
        except Exception:
            reply_len = 0
        counts["reply"] = (reply_len + 499) // 500 if reply_len > 0 else 0

        breakdown = []
        manual_sec = 0
        for rule in MANUAL_RULES:
            k = rule["key"]
            n = int(counts.get(k) or 0)
            if n <= 0:
                continue
            sub = n * rule["sec"]
            manual_sec += sub
            breakdown.append({"key": k, "label": rule["label"], "count": n,
                              "unit": rule["unit"], "sec": rule["sec"], "sub_ms": sub * 1000})
        manual_ms = manual_sec * 1000
        saved_ms = manual_ms - ai_ms
        ratio = round(manual_ms * 1.0 / ai_ms, 1)
        breakdown.sort(key=lambda x: -x["sub_ms"])
        st = starts.get(tid) or {}
        all_rows.append({
            "trace": tid,
            "ts": str(er.get("ts") or ""),
            "brief": str(st.get("brief") or sm.get("brief") or "")[:120],
            "ok": sm.get("ok"),
            "skills": sm.get("skills") or [],
            "ai_ms": ai_ms,
            "manual_ms": manual_ms,
            "saved_ms": saved_ms,
            "ratio": ratio,
            "top": breakdown[0]["label"] if breakdown else "",
            "breakdown": breakdown,
        })

    all_rows.sort(key=lambda x: x["ts"], reverse=True)
    total_manual = sum(r["manual_ms"] for r in all_rows)
    total_ai = sum(r["ai_ms"] for r in all_rows)
    total_saved = total_manual - total_ai
    n = len(all_rows)
    ratios = [r["ratio"] for r in all_rows if r["ratio"] > 0]
    return {
        "rules": MANUAL_RULES,
        "count": n,
        "total_manual_ms": total_manual,
        "total_ai_ms": total_ai,
        "total_saved_ms": total_saved,
        "avg_manual_ms": int(round(total_manual * 1.0 / n)) if n else 0,
        "avg_ai_ms": int(round(total_ai * 1.0 / n)) if n else 0,
        "overall_ratio": round(total_manual * 1.0 / total_ai, 1) if total_ai > 0 else 0.0,
        "avg_ratio": round(sum(ratios) / len(ratios), 1) if ratios else 0.0,
        "saved_pct": round(total_saved * 100.0 / total_manual, 1) if total_manual > 0 else 0.0,
        "rows": all_rows[:max(1, int(limit_rows or 12))],
        "rows_total": n,
        "note": "预计人工耗时 = 各项人工动作次数×单次耗时之和（保守口径：只计人工操作与思考，不计机器等待；"
                "同一命令/文件/检索词/采集目标只计一次）。仅作效率对比参考，可按现场实际调整 MANUAL_RULES 系数。",
    }
