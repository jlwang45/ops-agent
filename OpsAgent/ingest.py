# -*- coding: utf-8 -*-
"""OpsAgent 证据文件解析层（只读）

把员工/现场发来的各种"原始证据"转成 AI 可精读的规范化产物：
  · HTML 报告        -> 去掉标签的纯文本 + 表格/标题/内嵌 JSON 标记   (.norm.txt)
  · 崩溃转储 dmp     -> BugCheck/系统信息/模块清单/线程栈命中/句柄      (.norm.json)
  · 事件日志 evtx    -> 结构化事件列表（wevtutil 优先，失败则字符串抽取）.norm.json
  · 文本日志 log/txt -> 原样文本（编码自动识别）+ 问题行摘要            (.norm.txt)
  · zip 包           -> 逐个成员按上述规则解析后拼接
设计原则：原文永不改动；解析失败不抛异常，一律降级为字符串抽取 + 明确告知。
"""
import collections
import gzip
import html as _html
import io
import json
import os
import re
import struct
import subprocess
import zipfile

try:
    import winquiet               # 子进程静默执行（避免桌面窗口版弹出 PowerShell 黑窗）
    _wq = winquiet
except Exception:                  # pragma: no cover
    _wq = None

# ---------------------------------------------------------------- 类型探测
TEXT_EXTS = {".json", ".md", ".markdown", ".txt", ".log", ".csv", ".tsv", ".xml", ".html", ".htm",
             ".nfo", ".wer", ".ini", ".cfg", ".conf", ".yaml", ".yml", ".reg", ".ps1", ".bat",
             ".cmd", ".out", ".err", ".trace", ".stack", ".sum", ".text"}
DUMP_EXTS = {".dmp", ".mdmp", ".hdmp", ".dmp64"}
EVTX_EXTS = {".evtx", ".evt"}
BINARY_HINT_EXTS = DUMP_EXTS | EVTX_EXTS | {".etl", ".blg", ".cab", ".gz", ".zip", ".dll", ".exe", ".sys"}

MAX_PARSE_BYTES = 96 * 1024 * 1024      # 解析时最多读取的原始字节
STRINGS_SCAN_BYTES = 48 * 1024 * 1024   # 字符串抽取扫描上限


def sniff_kind(fname, raw):
    """返回格式代号：dump / mindump / evtx / etl / html / zip / json / csv / xml / nfo / md / log / binary"""
    ext = os.path.splitext(fname or "")[1].lower()
    head = raw[:8]
    if head[:4] == b"PAGE":
        return "dump"
    if head[:4] == b"MDMP":
        return "mindump"
    if head[:8] == b"ElfFile\x00":
        return "evtx"
    if raw[:2] == b"PK":
        return "zip"
    if raw[:2] == b"\x1f\x8b":
        return "gzip"
    if ext in DUMP_EXTS:
        return "dump"
    if ext in EVTX_EXTS:
        return "evtx"
    if ext in (".html", ".htm"):
        return "html"
    if ext in (".zip",):
        return "zip"
    if ext in (".json",):
        return "json"
    if ext in (".csv", ".tsv"):
        return "csv"
    if ext in (".xml",):
        return "xml"
    if ext in (".nfo",):
        return "nfo"
    if ext in (".md", ".markdown"):
        return "md"
    if ext == ".etl":
        return "etl"
    if ext == ".wer":
        return "wer"
    if ext in (".log", ".txt", ".out", ".err", ".trace", ".stack") or ext == "":
        return "log"
    if b"\x00" in raw[:8192]:
        return "binary"
    return "log"


def decode_text(raw):
    """按 BOM / UTF-8 / GBK 顺序试探解码（中文 Windows 导出的日志常是 GBK）"""
    if raw[:3] == b"\xef\xbb\xbf":
        return raw[3:].decode("utf-8", "replace"), "utf-8-bom"
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        try:
            return raw.decode("utf-16", "replace"), "utf-16"
        except Exception:
            pass
    for enc in ("utf-8", "gbk", "big5", "cp1252"):
        try:
            return raw.decode(enc), enc
        except Exception:
            continue
    return raw.decode("utf-8", "replace"), "utf-8-replace"


# ---------------------------------------------------------------- 字符串抽取
_RE_ASCII = re.compile(rb"[\x20-\x7e]{6,}")
_RE_WIDE = re.compile(r"(?:[\x20-\x7e\u4e00-\u9fff]\x00){4,}")


def extract_strings(raw, limit=80000):
    """抽取 ASCII 与 UTF-16LE 可打印串（去重、限长）。二进制证据的主要线索来源。"""
    out = []
    seen = set()
    data = raw[:STRINGS_SCAN_BYTES]
    for m in _RE_ASCII.finditer(data):
        s = m.group().decode("latin-1")
        if len(s) <= 400 and s not in seen:
            seen.add(s)
            out.append(s)
        if len(out) >= limit:
            break
    if len(out) < limit:
        try:
            t = data.decode("utf-16-le", "ignore")
        except Exception:
            t = ""
        for m in re.finditer(r"[\u0020-\u007e\u4e00-\u9fff]{5,400}", t):
            s = m.group()
            if s not in seen:
                seen.add(s)
                out.append(s)
            if len(out) >= limit:
                break
    return out


DRIVER_RE = re.compile(r"(?i)([a-z0-9_\-\.]{3,60}\.sys)\b")
DLL_RE = re.compile(r"(?i)([a-z0-9_\-\.]{3,60}\.(?:dll|exe|ocx))\b")
_PATHS_RE = re.compile(r"(?i)((?:[a-z]:|\\\\\?\\)\\[^\s\"'<>|]{6,160})")
_BADWORD_RE = re.compile(
    r"(?i)(bugcheck|fatal|exception|corrupt|violation|access denied|not found|timeout|"
    r"unexpected|critical|failed|dump|蓝屏|异常|失败|错误|损坏|拒绝访问|超时|未找到)")


def _line_meta(path):
    try:
        st = os.stat(path)
        return {"大小": st.st_size, "修改时间": _ts(st.st_mtime)}
    except Exception:
        return {}


def _ts(t):
    import time as _t
    return _t.strftime("%Y-%m-%d %H:%M:%S", _t.localtime(t))


def _string_hints(strings, cap=400):
    """从字符串池里挑出驱动名/路径/错误词，按出现次数排序"""
    drv, dll, paths, bad = collections.Counter(), collections.Counter(), collections.Counter(), []
    for s in strings:
        for m in DRIVER_RE.finditer(s):
            drv[m.group(1).lower()] += 1
        if not DRIVER_RE.search(s):
            for m in DLL_RE.finditer(s):
                dll[m.group(1).lower()] += 1
        if len(paths) < 800:
            for m in _PATHS_RE.finditer(s):
                paths[m.group(1)] += 1
        if len(bad) < 120 and _BADWORD_RE.search(s) and len(s) < 200:
            bad.append(s)
    top = lambda c, n: [{"名称": k, "出现次数": v} for k, v in c.most_common(n)]
    return {
        "驱动文件(.sys)": top(drv, cap),
        "模块文件(dll/exe)": top(dll, min(cap, 200)),
        "路径": [{"路径": k, "出现次数": v} for k, v in paths.most_common(80)],
        "可疑文本片段": bad[:60],
    }


# ---------------------------------------------------------------- 符号化调用栈
def symbolize_dump(path, base_dir, cfg=None):
    """对崩溃转储做符号化（离线、只读）。

    用户态小转储 → 带符号的调用栈（模块!函数+偏移）
    内核转储     → 用转储内 KDBG 的 KernBase 定位出错函数（nt!函数+偏移）
    失败一律降级成带「说明」的 dict，不抛异常、不打断解析。
    """
    cfg = cfg or {}
    if cfg.get("symbolize_dumps") is False:
        return {"说明": "配置里关闭了转储符号化（symbolize_dumps=false），只做结构解析。"}
    try:
        from stackwalk import analyze_dump_file
    except Exception as e:
        return {"说明": "符号化模块不可用（%s），只做结构解析。" % str(e)[:120]}
    try:
        return analyze_dump_file(path, cfg, base_dir) or {}
    except Exception as e:
        return {"说明": "符号化过程出错（%s），已降级为结构解析结果。" % str(e)[:160]}


def apply_symbols(info, sym):
    """把符号化结果合并进解析产物：前置关键结论 + 字段重排（符号化调用栈放第 2 位）。
    同步路径（ingest 内）与后台回写路径（finalize_symbols）共用，保证两种落盘结果一致。"""
    extra = sym_facts(sym)
    if extra:
        info["关键结论"] = "\n".join(extra) + "\n\n" + (info.get("关键结论") or "")
    info["符号化调用栈"] = sym
    ordered = {"关键结论": info.pop("关键结论", "")}
    ordered["符号化调用栈"] = info.pop("符号化调用栈")
    ordered.update(info)
    return ordered


def finalize_symbols(norm_json_path, dump_path, base_dir, cfg=None):
    """后台线程用：对已落盘的转储做符号化，并把结果原子回写进 norm.json。

    返回 (sym, meta摘要)；symbolize_dump 内部已降级兜底，正常不抛异常。
    """
    sym = symbolize_dump(dump_path, base_dir, cfg)
    try:
        with open(norm_json_path, "r", encoding="utf-8-sig") as f:
            info = json.load(f)
    except Exception:
        info = {}
    info = apply_symbols(info, sym)
    tmp = norm_json_path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(info, f, ensure_ascii=False, indent=1)
    os.replace(tmp, norm_json_path)
    return sym, _sym_summary(sym)


def sym_facts(sym, max_frames=14):
    """把符号化结果压成若干行，用于放进「关键结论」的最前面"""
    if not sym:
        return []
    bad = sym.get("说明") or sym.get("错误")
    if bad:
        return ["符号化调用栈: " + bad]
    out = []
    stack = sym.get("调用栈") or []
    if stack:
        out.append("【符号化调用栈】%s，精确展开 %s 帧，共 %d 帧："
                   % (sym.get("回溯方式", "?"), sym.get("精确展开帧数", 0), len(stack)))
        for f in stack[:max_frames]:
            out.append("   #%-2s %-18s %-46s [%s]" % (f.get("序号", ""), f.get("地址", ""),
                                                     f.get("符号", ""), f.get("帧来源", "")))
        if len(stack) > max_frames:
            out.append("   …（其余 %d 帧用 path=\"符号化调用栈.调用栈\" 读取）" % (len(stack) - max_frames))
    kres = sym.get("符号化结果") or []
    if kres:
        out.append("【内核地址符号化】")
        for d in kres:
            line = "   %-44s %s" % (d.get("来源", ""), d.get("符号", ""))
            if d.get("是否关键"):
                line += "   ★ 出错指令"
            out.append(line)
    kb = sym.get("内核基址") or {}
    if kb.get("锚点校验"):
        out.append("   内核基址校验：" + kb["锚点校验"])
    klist = sym.get("转储内记录的内核代码地址") or []
    if klist:
        out.append("   转储内记录的内核代码地址（按出现顺序，可看出出错路径）：")
        for d in klist[:18]:
            out.append("     %-22s %s" % (d.get("地址", ""), d.get("符号", "")))
    st = sym.get("符号状态") or {}
    if st.get("本机内核符号提示"):
        out.append("   符号说明：" + st["本机内核符号提示"])
    if sym.get("局限说明"):
        out.append("   局限：" + sym["局限说明"])
    if sym.get("符号提示"):
        out.append("   符号提示：" + "；".join(sym["符号提示"][:4]))
    return out


def _sym_summary(sym):
    """给 meta 用的精简符号化摘要（首屏预读可见）"""
    if not sym:
        return {}
    if sym.get("说明") or sym.get("错误"):
        return {"状态": sym.get("说明") or sym.get("错误")}
    stack = sym.get("调用栈") or []
    kres = sym.get("符号化结果") or []
    d = {"状态": "已完成"}
    if stack:
        d["回溯方式"] = sym.get("回溯方式")
        d["帧数"] = len(stack)
        d["顶层帧"] = [f.get("符号", "") for f in stack[:6]]
    if kres:
        d["关键地址"] = ["%s → %s" % (x.get("来源", ""), x.get("符号", ""))
                     for x in kres if x.get("是否关键")]
    if sym.get("符号状态", {}).get("未取得符号"):
        d["未取得符号的模块"] = [x.get("模块") for x in sym["符号状态"]["未取得符号"]][:10]
    return d


# ---------------------------------------------------------------- 崩溃转储 dmp
BUGCHECK_NAMES = {
    0x0000000A: "IRQL_NOT_LESS_OR_EQUAL（内核访问了非法的内存地址，常见于驱动越界/DMA 错误）",
    0x0000000D: "IRQL_NOT_GREATER_OR_EQUAL",
    0x00000018: "REFERENCE_BY_POINTER（对象引用计数错误）",
    0x00000019: "BAD_POOL_HEADER（内存池头部损坏，典型驱动越界写）",
    0x0000001A: "MEMORY_MANAGEMENT（内存管理错误，内存条故障或驱动破坏页表）",
    0x0000001E: "KMODE_EXCEPTION_NOT_HANDLED（内核未处理异常，驱动层头号嫌疑）",
    0x00000024: "NTFS_FILE_SYSTEM（NTFS 或磁盘/存储驱动问题，先查磁盘 SMART）",
    0x0000002E: "DATA_BUS_ERROR（内存或主板硬件故障）",
    0x00000033: "UNEXPECTED_INITIALIZATION_CALL",
    0x00000034: "CACHE_MANAGER（文件系统缓存管理，常见于杀软过滤驱动）",
    0x0000003B: "SYSTEM_SERVICE_EXCEPTION（系统服务异常，显卡驱动/杀软过滤驱动高发）",
    0x0000003D: "INTERRUPT_EXCEPTION_NOT_HANDLED",
    0x00000042: "POWER_FAILURE",
    0x00000044: "MULTIPLE_IRP_COMPLETE_REQUESTS（同一 IRP 被重复完成，驱动缺陷）",
    0x0000004E: "PFN_LIST_CORRUPT（页帧数据库损坏，多为内存条或驱动）",
    0x00000050: "PAGE_FAULT_IN_NONPAGED_AREA（访问了不存在的非分页内存，驱动/内存条）",
    0x00000051: "REGISTRY_ERROR（注册表读取失败，磁盘或文件系统）",
    0x0000005C: "HAL_INITIALIZATION_FAILED",
    0x0000006B: "PROCESS1_INITIALIZATION_FAILED",
    0x00000076: "PROCESS_HAS_LOCKED_PAGES（进程未释放锁定页，驱动缺陷）",
    0x00000077: "KERNEL_STACK_INPAGE_ERROR（内存/磁盘读取失败）",
    0x00000079: "MISMATCHED_HAL",
    0x0000007A: "KERNEL_DATA_INPAGE_ERROR（分页读取失败，查磁盘坏道与线缆）",
    0x0000007B: "INACCESSIBLE_BOOT_DEVICE（存储控制器/驱动变更导致）",
    0x0000007E: "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED（系统线程异常，驱动层）",
    0x0000007F: "UNEXPECTED_KERNEL_MODE_TRAP（常见双故障：硬件或散热）",
    0x00000080: "NMI_HARDWARE_FAILURE（硬件告警，查主板/内存/散热）",
    0x0000008E: "KERNEL_MODE_EXCEPTION_NOT_HANDLED（老系统驱动异常）",
    0x0000009C: "MACHINE_CHECK_EXCEPTION（CPU/主板硬件层不可纠正错误）",
    0x0000009F: "DRIVER_POWER_STATE_FAILURE（驱动未正确处理电源状态，睡眠唤醒相关）",
    0x000000A0: "INTERNAL_POWER_ERROR（电源策略内部错误，ACPI/固件相关）",
    0x000000A5: "ACPI_BIOS_ERROR（BIOS/ACPI 固件兼容性问题，优先更新 BIOS）",
    0x000000BE: "ATTEMPTED_WRITE_TO_READONLY_MEMORY（驱动试图写只读内存）",
    0x000000C1: "SPECIAL_POOL_DETECTED_MEMORY_CORRUPTION（内存条故障高发）",
    0x000000C2: "BAD_POOL_CALLER（驱动错误地使用内存池）",
    0x000000C4: "DRIVER_VERIFIER_DETECTED_VIOLATION（驱动验证器抓到违规，参数 1 = 违规类型）",
    0x000000C5: "DRIVER_CORRUPTED_EXPOOL（驱动越界写，常为杀软/网卡驱动）",
    0x000000C7: "TIMER_OR_DPC_INVALID",
    0x000000CE: "DRIVER_UNLOADED_WITHOUT_CANCELLING_PENDING_OPERATIONS",
    0x000000D1: "DRIVER_IRQL_NOT_LESS_OR_EQUAL（驱动在错误 IRQL 访问分页内存，网卡/存储/杀软高发）",
    0x000000D6: "DRIVER_PAGE_FAULT_IN_FREED_SPECIAL_POOL",
    0x000000DA: "SYSTEM_PTE_MISUSE",
    0x000000DE: "POOL_CORRUPTION_IN_FILE_AREA",
    0x000000EA: "THREAD_STUCK_IN_DEVICE_DRIVER（显卡驱动挂死，画面卡住）",
    0x000000ED: "UNMOUNTABLE_BOOT_VOLUME（磁盘/文件系统损坏）",
    0x000000EF: "CRITICAL_PROCESS_DIED（关键系统进程终止，常见于系统文件损坏/杀软误杀）",
    0x000000F4: "CRITICAL_OBJECT_TERMINATION（关键对象终止，磁盘数据损坏）",
    0x000000F7: "DRIVER_OVERRAN_STACK_BUFFER（驱动栈溢出，安全风险）",
    0x000000FC: "ATTEMPTED_EXECUTE_OF_NOEXECUTE_MEMORY（驱动漏洞利用或缺陷）",
    0x00000101: "CLOCK_WATCHDOG_TIMEOUT（某 CPU 核心无响应，多为超频/散热/固件）",
    0x00000109: "CRITICAL_STRUCTURE_CORRUPTION（内核关键结构被改，驱动或补丁冲突）",
    0x0000010E: "VIDEO_MEMORY_MANAGEMENT_INTERNAL（显卡驱动内存管理错误）",
    0x00000116: "VIDEO_TDR_FAILURE（显卡驱动超时未响应，TDR；驱动版本/散热/供电）",
    0x00000117: "VIDEO_TDR_TIMEOUT_DETECTED",
    0x00000119: "VIDEO_SCHEDULER_INTERNAL_ERROR（显卡驱动调度错误）",
    0x0000011A: "EM_INITIALIZATION_FAILURE",
    0x00000124: "WHEA_UNCORRECTABLE_ERROR（硬件级不可纠正错误：CPU/内存/主板/散热，软件手段无效）",
    0x0000012B: "FAULTY_HARDWARE_CORRUPTED_PAGE（内存条翻位，单比特错误）",
    0x0000012C: "EXFAT_FILE_SYSTEM",
    0x00000133: "DPC_WATCHDOG_VIOLATION（某个 DPC 超时，SSD 固件/存储驱动/杀软高发）",
    0x00000139: "KERNEL_SECURITY_CHECK_FAILURE（内核安全检查失败，驱动破坏内核结构）",
    0x0000013A: "KERNEL_MODE_HEAP_CORRUPTION（内核堆损坏，驱动越界写）",
    0x00000141: "VIDEO_ENGINE_TIMEOUT_DETECTED",
    0x00000144: "BUGCODE_NDIS_DRIVER（网卡驱动问题）",
    0x00000154: "UNEXPECTED_STORE_EXCEPTION（存储栈异常，SSD 固件/驱动）",
    0x000001A2: "WHEA_INTERNAL_ERROR",
    0x000001CA: "SYNTHETIC_WATCHDOG_TIMEOUT",
    0x00000BFE: "BC_BLUETOOTH_VERIFIER_FAULT",
    0x00000C000: "BC_BTHMINI_VERIFIER_FAULT",
}

_MACHINE = {0x014C: "x86 (i386)", 0x8664: "x64 (AMD64)", 0x01C0: "ARM", 0x01C4: "ARM (ARMv7)",
            0xAA64: "ARM64"}
_PRODUCT = {1: "工作站 (Workstation)", 2: "域控制器", 3: "服务器 (Server)"}
_ARCH = {0: "x86", 5: "ARM", 6: "IA64", 9: "AMD64", 12: "ARM64"}


def _u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def _u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def _u64(b, o):
    return struct.unpack_from("<Q", b, o)[0]


def _hex(v, width=None):
    return "0x" + format(v, "0%dX" % (width or (8 if v <= 0xFFFFFFFF else 16)))


def _bugcheck_info(code, params=None, bitness=64):
    name = BUGCHECK_NAMES.get(code, "")
    info = {"代码": _hex(code, 8), "名称": name.split("（")[0] if name else "未知 BugCheck 代码",
            "含义提示": name or "该代码未收录在本地字典中，需结合驱动版本与事件日志判断"}
    if params:
        w = 16 if bitness == 64 else 8
        info["参数"] = [_hex(p, w) for p in params]
        # 常见参数语义提示
        p1 = params[0]
        if code in (0x0000000A, 0x000000D1):
            info["参数解读"] = ("参数1=被访问的内存地址、参数2=IRQL、参数3=读(0)/写(1)、参数4=指令地址；"
                             "参数2 若非 0 且很小（<=2）说明是普通分页内存被错误访问；"
                             "高 IRQL(>=2) 下访问分页内存是驱动典型缺陷。")
        elif code in (0x0000003B, 0x0000007E, 0x0000008E):
            info["参数解读"] = "参数1=异常代码（0xC0000005 为访问冲突）、参数2=异常地址、参数3=触发异常的指令地址、参数4=0 表示读/1 表示写。"
        elif code in (0x00000050, 0x000000BE):
            info["参数解读"] = "参数1=引用/写入的地址、参数2=读(0)/写(1)、参数3=指令地址、参数4=保留。"
        elif code in (0x00000124, 0x0000009C, 0x00000080):
            info["参数解读"] = "WHEA/硬件类：请查报告中的 WHEA-Logger 事件与内存诊断结果；软件层通常无解。"
        elif code in (0x0000007A, 0x00000077, 0x000000F4):
            info["参数解读"] = "涉及分页文件读取失败：参数1=状态码(0xC000000E 等)、参数2=IO 状态、参数3/4=页文件地址偏移，先查磁盘 SMART 与线缆。"
        elif code == 0x00000133:
            info["参数解读"] = "参数1=0 表示单次 DPC 超时、参数2=超时时间、参数3/4=挂住的 DPC 与处理器信息。"
        elif code == 0x00000116:
            info["参数解读"] = "VIDEO_TDR：参数1/2 为驱动对象，参数3=驱动名相关，需更新/回退显卡驱动。"
    return info


def parse_kernel_dump(raw, fname):
    """解析内核转储（PAGEDUMP/PAGEDU64）。返回 dict 或 None。"""
    if raw[:4] != b"PAGE":
        return None
    valid = raw[4:8]
    bitness = 64 if valid == b"DU64" else 32
    out = None
    # 两种布局都试，用 CPU 数 / 机型 / BugCheck 合理性自校验
    layouts = [
        (64, dict(dirbase=0x10, modlist=0x20, prochead=0x28, machine=0x30, ncpu=0x34,
                  bc=0x38, p=[0x40, 0x48, 0x50, 0x58])),
        (32, dict(dirbase=0x10, modlist=0x18, prochead=0x1C, machine=0x20, ncpu=0x24,
                  bc=0x28, p=[0x2C, 0x30, 0x34, 0x38])),
    ]
    if bitness == 64:
        layouts = layouts[:1] + layouts[1:]
    for bits, off in layouts:
        try:
            machine = _u32(raw, off["machine"])
            ncpu = _u32(raw, off["ncpu"])
            bcode = _u32(raw, off["bc"])
        except Exception:
            continue
        if machine not in _MACHINE or not (1 <= ncpu <= 4096) or bcode == 0 or bcode > 0x600:
            continue
        params = [_u64(raw, o) if bits == 64 else _u32(raw, o) for o in off["p"]]
        blk = _u64(raw, off["dirbase"]) if bits == 64 else _u32(raw, off["dirbase"])
        modlist = _u64(raw, off["modlist"]) if bits == 64 else _u32(raw, off["modlist"])
        out = {
            "转储判别": "内核转储 (Kernel Dump)",
            "架构": _MACHINE.get(machine, str(machine)),
            "位宽": bits,
            "位数标识": valid.decode("latin-1", "replace"),
            "内核版本": "%d.%d" % (_u32(raw, 0x08), _u32(raw, 0x0C)),
            "处理器数": ncpu,
            "页表基址": _hex(blk, 16 if bits == 64 else 8),
            "已加载模块链(PsLoadedModuleList)": _hex(modlist, 16 if bits == 64 else 8),
            "BugCheck": _bugcheck_info(bcode, params, bits),
        }
        break
    if not out:
        out = {"转储判别": "内核转储 (Kernel Dump，头部结构未通过校验)"}
    return out


def parse_minidump(raw, fname):
    """解析用户态小型转储（MDMP）。返回 dict 或 None。"""
    if raw[:4] != b"MDMP":
        return None
    version, nstreams, dir_rva = _u32(raw, 4), _u32(raw, 8), _u32(raw, 12)
    out = {"转储判别": "用户态小型转储 (Minidump)",
           "格式版本": "%d.%d.%d.%d" % tuple(struct.unpack_from("<4B", raw, 4)),
           "流数量": nstreams}
    streams = {}
    for i in range(min(nstreams, 64)):
        o = dir_rva + i * 12
        if o + 12 > len(raw):
            break
        stype, dsize, srva = _u32(raw, o), _u32(raw, o + 4), _u32(raw, o + 8)
        streams.setdefault(stype, (dsize, srva))
    names = {3: "ThreadList", 4: "ModuleList", 5: "MemoryList", 6: "Exception", 7: "SystemInfo",
             9: "Memory64List", 11: "CommentA", 12: "CommentW", 13: "HandleData",
             15: "UnloadedModuleList", 16: "MiscInfo", 17: "MemoryInfoList", 22: "SystemMemoryInfo",
             24: "ProcessVmCounters", 0x47670001: "WER_ProcessInfo", 0x47670002: "WER_ModuleList",
             0x47670003: "WER_ThreadInfo"}
    out["包含数据流"] = sorted({names.get(k, "类型0x%X" % k) for k in streams})

    def md_string(rva):
        if not rva or rva + 4 > len(raw):
            return ""
        n = _u32(raw, rva)
        if n <= 0 or n > 4096:
            return ""
        try:
            return raw[rva + 4: rva + 4 + n].decode("utf-16-le", "replace").strip("\x00")
        except Exception:
            return ""

    # --- 系统信息 ---
    if 7 in streams:
        _, rva = streams[7]
        if rva + 56 <= len(raw):
            arch = _u16(raw, rva)
            out["系统信息"] = {
                "处理器架构": _ARCH.get(arch, "未知(%d)" % arch),
                "处理器数": raw[rva + 6],
                "产品类型": _PRODUCT.get(raw[rva + 7], str(raw[rva + 7])),
                "系统版本": "%d.%d Build %d" % (_u32(raw, rva + 8), _u32(raw, rva + 12), _u32(raw, rva + 16)),
                "PlatformId": _u32(raw, rva + 20),
                "ServicePack": md_string(_u32(raw, rva + 24)),
            }

    # --- 进程信息 / 崩溃时间 ---
    if 16 in streams:
        _, rva = streams[16]
        if rva + 24 <= len(raw):
            size = _u32(raw, rva)
            mi = {"进程ID": _u32(raw, rva + 8)}
            if size >= 20:
                import time as _t
                mi["进程启动时间"] = _t.strftime("%Y-%m-%d %H:%M:%S", _t.localtime(_u32(raw, rva + 12))) \
                    if _u32(raw, rva + 12) else ""
                mi["用户态CPU耗时(秒)"] = _u32(raw, rva + 16)
                mi["内核态CPU耗时(秒)"] = _u32(raw, rva + 20)
            out["进程信息"] = mi

    # --- 模块清单 ---
    modules = []
    if 4 in streams:
        _, rva = streams[4]
        if rva + 4 <= len(raw):
            n = _u32(raw, rva)
            for i in range(min(n, 400)):
                mo = rva + 4 + i * 108
                if mo + 108 > len(raw):
                    break
                base, size = _u64(raw, mo), _u32(raw, mo + 8)
                ts = _u32(raw, mo + 16)
                nm = md_string(_u32(raw, mo + 20))
                import time as _t
                modules.append({
                    "名称": os.path.basename(nm) or nm,
                    "路径": nm,
                    "基址": _hex(base, 16),
                    "大小": size,
                    "时间戳": _t.strftime("%Y-%m-%d %H:%M:%S", _t.gmtime(ts))
                               if 946684800 <= ts <= _t.time() + 86400 else "",
                })
    if modules:
        out["已加载模块数"] = len(modules)
        out["已加载模块"] = modules

    # --- 已卸载模块（常是"卸了才崩"的线索） ---
    if 15 in streams:
        _, rva = streams[15]
        if rva + 12 <= len(raw):
            n, hdr, esz = _u32(raw, rva), _u32(raw, rva + 4), _u32(raw, rva + 8)
            ul = []
            for i in range(min(n, 120)):
                mo = rva + hdr + i * (esz or 24)
                if mo + 24 > len(raw):
                    break
                ul.append({"名称": os.path.basename(md_string(_u32(raw, mo + 20))),
                           "基址": _hex(_u64(raw, mo), 16), "大小": _u32(raw, mo + 8)})
            if ul:
                out["已卸载模块"] = ul

    # --- 异常流 ---
    exc_addr = 0
    if 6 in streams:
        _, rva = streams[6]
        if rva + 160 <= len(raw):
            nparam = min(_u32(raw, rva + 32), 15)
            exc_addr = _u64(raw, rva + 24)
            code = _u32(raw, rva + 8)
            cname = {0xC0000005: "ACCESS_VIOLATION（访问冲突，读/写非法地址）",
                     0xC000001D: "ILLEGAL_INSTRUCTION",
                     0xC0000094: "INTEGER_DIVIDE_BY_ZERO",
                     0xC00000FD: "STACK_OVERFLOW（栈溢出，多为无限递归）",
                     0xC0000374: "HEAP_CORRUPTION（堆损坏，内存释放错误或越界写）",
                     0x80000003: "BREAKPOINT",
                     0xE0434352: "CLR_EXCEPTION（.NET 未处理异常）",
                     0xE06D7363: "CPP_EXCEPTION（C++ 异常未捕获）"}.get(code, "")
            out["异常信息"] = {
                "线程ID": _u32(raw, rva),
                "异常代码": _hex(code, 8) + ((" " + cname) if cname else ""),
                "异常地址": _hex(exc_addr, 16),
                "参数": [_hex(_u64(raw, rva + 40 + 8 * k), 16) for k in range(nparam)],
                "地址所属模块": "",
            }

    # --- 句柄/对象的名称（文件、注册表、事件等，挂起类问题常用） ---
    if 13 in streams:
        _, rva = streams[13]
        if rva + 8 <= len(raw):
            n = _u32(raw, rva)
            objs, types = [], collections.Counter()
            for i in range(min(n, 500)):
                ho = rva + 8 + i * 32
                if ho + 32 > len(raw):
                    break
                tn, on = md_string(_u32(raw, ho + 8)), md_string(_u32(raw, ho + 12))
                if tn:
                    types[tn] += 1
                if on and len(objs) < 200:
                    objs.append({"类型": tn, "对象": on})
            if objs:
                out["对象句柄样本"] = objs[:120]
                out["对象类型统计"] = [{"类型": k, "数量": v} for k, v in types.most_common(20)]

    # --- 异常线程栈 → 命中模块排行（启发式替代符号化调用栈） ---
    hit_info = None
    if modules and 3 in streams:
        _, rva = streams[3]
        if rva + 4 <= len(raw):
            n = _u32(raw, rva)
            cands = []
            for i in range(min(n, 300)):
                to = rva + 4 + i * 48
                if to + 48 > len(raw):
                    break
                cands.append((_u32(raw, to), _u64(raw, to + 16), _u32(raw, to + 24), _u32(raw, to + 28)))
            # 优先选栈内存区间覆盖异常地址的那个线程；否则取第一个栈有效的线程
            pick = None
            for tid, start, size, sr in cands:
                if size and sr and sr + min(size, 4096) <= len(raw) and exc_addr and start <= exc_addr < start + size:
                    pick = (tid, start, size, sr)
                    break
            if not pick:
                for c in cands:
                    if c[2] and c[3] and c[3] + min(c[2], 4096) <= len(raw):
                        pick = c
                        break
            if pick:
                tid, st_start, st_size, st_rva = pick
                blob = raw[st_rva: st_rva + min(st_size, 512 * 1024)]
                cnt = collections.Counter()
                for off in range(0, len(blob) - 8, 8):
                    v = struct.unpack_from("<Q", blob, off)[0]
                    if v < 0x10000:
                        continue
                    for m in modules:
                        if int(m["基址"], 16) <= v < int(m["基址"], 16) + (m["大小"] or 0):
                            cnt[m["名称"]] += 1
                            break
                out["栈采样线程ID"] = tid
                out["栈内存区间"] = "%s ~ %s" % (_hex(st_start, 16), _hex(st_start + st_size, 16))
                if cnt:
                    hit_info = [{"模块": k, "栈中出现次数": v} for k, v in cnt.most_common(25)]
                    out["异常线程栈命中模块(启发式)"] = hit_info
                    out["栈分析说明"] = ("由转储内的线程栈原始字节按 8 字节对齐取值、"
                                    "与模块基址区间比对统计得出，用于近似替代符号化调用栈；"
                                    "命中次数高的模块是首要嫌疑，但不是完整调用栈。")
    if "异常信息" in out:
        a = int(out["异常信息"]["异常地址"], 16)
        owner = ""
        for m in modules:
            if int(m["基址"], 16) <= a < int(m["基址"], 16) + (m["大小"] or 0):
                owner = m["名称"] + "  " + m["路径"]
                break
        out["异常信息"]["地址所属模块"] = owner or "不在任何已知模块区间内（可能已卸载或为 JIT 代码）"
    return out


def parse_dump(raw, fname):
    """内核转储 / 用户态小型转储统一入口"""
    info = parse_kernel_dump(raw, fname) or parse_minidump(raw, fname)
    if not info:
        info = {"转储判别": "无法识别的转储格式",
                "说明": "文件头既不是 PAGEDUMP/PAGEDU64（内核转储）也不是 MDMP（小型转储）。"
                        "可能是被压缩过、或只是内存转储的一部分。"}
    info["文件"] = {"文件名": fname, "大小(字节)": len(raw)}
    # 头 64 字节十六进制，便于人工核对
    info["文件头 64 字节"] = " ".join("%02X" % c for c in raw[:64])
    strings = extract_strings(raw)
    info["字符串线索"] = _string_hints(strings)
    info["解析说明"] = ("本解析直接读取转储文件头与内部结构，属于只读的离线分析。"
                    "本文件还带了「符号化调用栈」（见本 JSON 的 符号化调用栈 字段）："
                    "用户态小转储会给出 模块!函数+偏移 的调用栈；内核转储会用转储内 KDBG 的 "
                    "KernBase 把出错指令定位到 nt!函数+偏移。"
                    "结果的可靠程度请以「符号状态」「局限说明」为准；"
                    "第三方驱动的私有符号不在微软符号服务器上，只能给出 模块+偏移。"
                    "如需 WinDbg 的完整 !analyze -v，可把它当 .log 上传做交叉验证。")
    # 首屏关键结论（放在最前面，确保大文件的"摘要模式"一定覆盖到）
    facts = ["【%s】%s" % (info.get("转储判别", "?"), fname)]
    bc = info.get("BugCheck") or {}
    if bc.get("代码"):
        facts.append("BugCheck %s %s" % (bc["代码"], bc.get("名称", "")))
        if bc.get("参数"):
            facts.append("  参数: " + ", ".join(bc["参数"]))
        if bc.get("参数解读"):
            facts.append("  " + bc["参数解读"])
    ex = info.get("异常信息") or {}
    if ex:
        facts.append("异常: %s ｜ 异常地址 %s ｜ 所属模块: %s"
                     % (ex.get("异常代码", ""), ex.get("异常地址", ""), ex.get("地址所属模块", "")))
    if info.get("系统信息"):
        si = info["系统信息"]
        facts.append("系统: 架构 %s，%s 核，%s" % (si.get("处理器架构", ""), si.get("处理器数", ""),
                                            si.get("系统版本", "")))
    if info.get("已加载模块数"):
        facts.append("已加载模块 %d 个" % info["已加载模块数"])
    if info.get("已卸载模块"):
        facts.append("已卸载模块: " + ", ".join(m["名称"] for m in info["已卸载模块"][:8] if m.get("名称")))
    hits = info.get("异常线程栈命中模块(启发式)") or []
    if hits:
        facts.append("栈命中模块 TOP5: " + ", ".join("%s×%d" % (h["模块"], h["栈中出现次数"]) for h in hits[:5]))
    drv = (info.get("字符串线索") or {}).get("驱动文件(.sys)") or []
    if drv:
        facts.append("转储中出现的 .sys 驱动名 TOP12: " + ", ".join(d["名称"] for d in drv[:12]))
    ordered = {"关键结论": "\n".join(facts)}
    ordered.update(info)
    return ordered


# ---------------------------------------------------------------- 事件日志 evtx
_EVT_LABELS_EN = {"log name": "日志", "source": "来源", "date": "时间", "event id": "事件ID",
                  "task": "任务类别", "level": "级别", "opcode": "操作码", "keyword": "关键字",
                  "user": "用户", "user name": "用户名", "computer": "计算机", "description": "描述"}
_EVT_LABELS_CN = {"日志名称": "日志", "源": "来源", "日期": "时间", "事件 id": "事件ID",
                  "任务类别": "任务类别", "级别": "级别", "操作码": "操作码", "关键字": "关键字",
                  "用户": "用户", "计算机": "计算机", "描述": "描述"}


def _parse_wevtutil_text(text, cap=200):
    """把 wevtutil /f:text 的输出切成结构化事件列表"""
    blocks = re.split(r"\r?\n\s*Event\[\d+\]\s*:?\s*\r?\n", "\n" + text)
    events = []
    for b in blocks[1:]:
        if len(events) >= cap:
            break
        ev = {}
        cur = None
        buf = []
        for line in b.splitlines():
            m = re.match(r"^\s{0,8}([^\s:：][^:：]{0,20}?)\s*[:：]\s?(.*)$", line)
            if m:
                label = m.group(1).strip().lower()
                key = _EVT_LABELS_EN.get(label) or _EVT_LABELS_CN.get(label)
                if key:
                    if cur:
                        ev[cur] = "\n".join(buf).strip()
                    cur, buf = key, [m.group(2)]
                    continue
            if cur:
                buf.append(line.rstrip())
        if cur:
            ev[cur] = "\n".join(buf).strip()
        if ev:
            ev = {k: (v.replace("\x00", "").strip() if isinstance(v, str) else v) for k, v in ev.items()}
            if "描述" in ev:
                ev["描述"] = re.sub(r"\s*\n\s*", " ", ev["描述"])[:600]
            ev.pop("关键字", None)
            ev.pop("操作码", None)
            events.append(ev)
    return events


# 排障时最该先看的系统事件
KEY_EVENT_IDS = {
    "41": "Kernel-Power 意外断电/蓝屏重启（带 BugcheckCode=蓝屏，不带=真掉电）",
    "1001": "BugCheck 详情（蓝屏代码）",
    "6008": "非正常关机",
    "1074": "谁发起了关机/重启（进程与原因）",
    "109": "内核发起的关机（含原因码）",
    "42": "进入睡眠",
    "107": "从睡眠恢复",
    "506": "现代待机进入/退出",
    "7031": "服务意外终止（第1次）",
    "7034": "服务意外终止（多次）",
    "7000": "服务启动失败",
    "7009": "服务启动超时",
    "7023": "服务终止并报错",
    "7": "存储设备有坏块",
    "51": "磁盘分页操作错误",
    "129": "磁盘重置（Reset to device）",
    "153": "存储 IO 重试",
    "11": "磁盘控制器错误",
    "55": "NTFS 文件系统损坏",
    "98": "卷影复制问题",
    "219": "驱动加载失败",
    "20": "Windows Update 安装失败",
    "19": "Windows Update 安装成功",
    "10016": "DCOM 权限错误",
    "5719": "无法联系域控",
    "4098": "组策略脚本执行失败",
    "1000": "应用崩溃（Application）",
    "1002": "应用无响应（Application Hang）",
}


def parse_evtx(raw, fname, src_path=None):
    """优先用系统自带 wevtutil（只读查询）解析；不可用时降级为字符串抽取"""
    out = {"文件": {"文件名": fname, "大小(字节)": len(raw)}}
    text = ""
    err = ""
    if src_path and os.name == "nt":
        cmd = ("[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; "
               "wevtutil qe \"%s\" /lf:true /f:text /rd:true /c:300" % src_path.replace('"', ""))
        try:
            if _wq is not None:
                p = _wq.run_quiet(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass",
                                   "-Command", cmd], timeout=180)
            else:                      # 极端情况：winquiet 缺失，降级为普通执行
                p = subprocess.run(  # noqa: quiet
                    ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass",
                     "-Command", cmd], capture_output=True, timeout=180)
            raw_out = p.stdout
            for enc in ("utf-8", "gbk", "cp936", "utf-16"):
                try:
                    text = raw_out.decode(enc)
                    break
                except Exception:
                    continue
            if not text:
                text = raw_out.decode("utf-8", "replace")
            err = (p.stderr or b"").decode("utf-8", "replace")[:300]
        except Exception as e:
            err = str(e)
    if text.strip():
        events = _parse_wevtutil_text(text)
        if events:
            out["解析方式"] = "wevtutil 只读查询（原始事件日志解析）"
            out["事件数"] = len(events)
            out["事件列表"] = events
            lv = collections.Counter(e.get("级别", "") for e in events)
            out["级别统计"] = [{"级别": k or "未标注", "数量": v} for k, v in lv.most_common()]
            src = collections.Counter(e.get("来源", "") for e in events)
            out["来源 TOP20"] = [{"来源": k, "数量": v} for k, v in src.most_common(20)]
            ids = collections.Counter(e.get("事件ID", "") for e in events)
            out["事件ID TOP20"] = [{"事件ID": k, "数量": v} for k, v in ids.most_common(20)]
            hits = [{"事件ID": k, "含义": KEY_EVENT_IDS[k], "条数": ids[k]}
                    for k in ids if k in KEY_EVENT_IDS]
            out["重点关注事件ID命中"] = sorted(hits, key=lambda x: -x["条数"]) or \
                [{"说明": "本次取样的事件里没有命中常见的故障事件ID（41/1001/6008/7031/7/51/129 等）"}]
            out["分析提示"] = ("已按事件结构解析：用 path 读取明细，如 path=\"事件列表[0:20]\"；"
                           "先看「重点关注事件ID命中」，再按时间轴与故障发生时间对齐。")
            facts = ["【事件日志】%s，共解析 %d 条事件（最新在前）" % (fname, len(events))]
            facts.append("级别统计: " + ", ".join("%s=%d" % (x["级别"], x["数量"]) for x in out["级别统计"]))
            facts.append("事件ID TOP10: " + ", ".join("%s×%d" % (x["事件ID"], x["数量"]) for x in out["事件ID TOP20"][:10]))
            facts.append("来源 TOP8: " + ", ".join("%s×%d" % (x["来源"], x["数量"]) for x in out["来源 TOP20"][:8]))
            if hits:
                facts.append("⚠ 重点关注:")
                for h in hits[:10]:
                    facts.append("  事件ID %s ×%d —— %s" % (h["事件ID"], h["条数"], h["含义"]))
                samples = []
                for h in hits[:4]:
                    for e in events:
                        if e.get("事件ID") == h["事件ID"]:
                            samples.append("  [%s] ID%s %s: %s" % (e.get("时间", ""), h["事件ID"],
                                                                e.get("来源", ""), (e.get("描述", "") or "")[:160]))
                            break
                if samples:
                    facts.append("  重点事件样本（供时间轴对齐）:")
                    facts.extend(samples)
            ordered = {"关键结论": "\n".join(facts)}
            ordered.update(out)
            return ordered
    strings = extract_strings(raw)
    out["解析方式"] = "字符串抽取（wevtutil 不可用或查询失败）"
    if err:
        out["wevtutil 错误"] = err
    out["字符串线索"] = _string_hints(strings)
    out["事件线索片段"] = [s for s in strings if len(s) < 160][:200]
    out["分析提示"] = ("未能结构化解出事件，只能提供字符串线索。建议在员工机上导出文本格式："
                   "wevtutil qe System /f:text /rd:true /c:200 > system.txt，再把 txt 上传。")
    return out


# ---------------------------------------------------------------- HTML 报告
_RE_SCRIPT = re.compile(r"<script\b[^>]*>(.*?)</script>", re.I | re.S)
_RE_STYLE = re.compile(r"<style\b[^>]*>.*?</style>", re.I | re.S)
_RE_COMMENT = re.compile(r"<!--.*?-->", re.S)
_RE_TABLE = re.compile(r"<table\b.*?</table>", re.I | re.S)
_RE_TR = re.compile(r"<tr\b.*?</tr>", re.I | re.S)
_RE_TD = re.compile(r"<t[dh]\b[^>]*>(.*?)</t[dh]>", re.I | re.S)
_RE_TAG = re.compile(r"<[^>]+>")


def _clean_frag(s):
    s = _RE_TAG.sub("", s)
    s = _html.unescape(s)
    return re.sub(r"\s+", " ", s).strip()


def html_to_text(text, max_chars=3_000_000):
    """HTML 报告 -> 文本。保留标题层级、表格行列、内嵌 JSON，便于 AI 精读。"""
    embedded = []
    for i, m in enumerate(_RE_SCRIPT.finditer(text)):
        blob = (m.group(1) or "").strip()
        if len(blob) < 200:
            continue
        if blob[:1] in "[{" and blob.rstrip()[-1:] in "]}":
            try:
                json.loads(blob)
                embedded.append((i + 1, blob))
            except Exception:
                pass
    body = _RE_SCRIPT.sub("\n", text)
    body = _RE_STYLE.sub("\n", body)
    body = _RE_COMMENT.sub("\n", body)

    tables = []

    def _tbl(mm):
        tbl = mm.group(0)
        rows = []
        for tr in _RE_TR.findall(tbl):
            cells = [_clean_frag(c) for c in _RE_TD.findall(tr)]
            if any(cells):
                rows.append(cells)
        tables.append(rows)
        if not rows:
            return "\n"
        width = max(len(r) for r in rows)
        lines = ["[表格 #%d · %d 行 × %d 列]" % (len(tables), len(rows), width)]
        for r in rows:
            lines.append(" | ".join((r + [""] * (width - len(r)))[:12]))
        return "\n" + "\n".join(lines) + "\n"

    body = _RE_TABLE.sub(_tbl, body)
    body = re.sub(r"<h([1-6])\b[^>]*>(.*?)</h\1>",
                  lambda m: "\n%s %s\n" % ("#" * int(m.group(1)), _clean_frag(m.group(2))),
                  body, flags=re.I | re.S)
    body = re.sub(r"<li\b[^>]*>(.*?)</li>", lambda m: "\n- " + _clean_frag(m.group(1)), body, flags=re.I | re.S)
    body = re.sub(r"<(?:br|hr)\s*/?>", "\n", body, flags=re.I)
    body = re.sub(r"</(?:p|div|tr|section|article|h[1-6]|ul|ol|pre)\s*>", "\n", body, flags=re.I)
    body = re.sub(r"<t[dh]\b[^>]*>", " | ", body, flags=re.I)
    body = _RE_TAG.sub("", body)
    body = _html.unescape(body)
    body = re.sub(r"[ \t]+\n", "\n", body)
    body = re.sub(r"\n{3,}", "\n\n", body).strip()

    parts = []
    if embedded:
        heads = "\n".join("[内嵌 JSON 数据 #%d · %.1f KB]" % (i, len(b) / 1024.0) for i, b in embedded)
        parts.append("【本报告内嵌了 %d 段 JSON 原始数据（含结构化数值，优先分析）】\n%s" % (len(embedded), heads))
        for i, b in embedded:
            parts.append("[内嵌 JSON 数据 #%d 正文]\n%s" % (i, b[:400_000]))
    parts.append("【页面正文】\n" + body)
    out = "\n\n".join(parts)
    return out[:max_chars], {"表格数": len(tables), "标题数": len(re.findall(r"^#{1,6} ", out, re.M)),
                             "内嵌JSON段数": len(embedded)}


# ---------------------------------------------------------------- 文本类
_SIGNAL_RE = re.compile(
    r"(错误|失败|异常|警告|拒绝|超时|崩溃|蓝屏|未启用|未安装|已禁用|违规|缺失|风险|过高|不足|损坏|"
    r"\b(critical|error|errors|failed|failure|fail|warn|warning|denied|timeout|timed out|exception|"
    r"corrupt|corrupted|unable|panic|fatal|not found|access denied|unexpected shutdown)\b)", re.I)
_ZERO_BEFORE_RE = re.compile(r"(^|[\s:：|\t(（])(0|0\.0|无|否|none|no|ok|正常|成功)\s*(个|项|次|条|处)?\s*$", re.I)


def _level_counts(lines):
    """按单词边界统计级别关键词，避免 NonCritical / FailoverCluster 这类误命中"""
    pats = [("CRITICAL", r"\bcritical\b"), ("FATAL", r"\bfatal\b"), ("ERROR", r"\berror\b|\b错误\b"),
            ("WARN", r"\bwarn(ing)?\b|\b警告\b"), ("INFO", r"\binfo(rmation)?\b|\b信息\b"),
            ("DEBUG", r"\bdebug\b|\b调试\b")]
    cnt = collections.Counter()
    for ln in lines:
        for name, pat in pats:
            if re.search(pat, ln, re.I):
                cnt[name] += 1
                break
    return cnt


def text_digest(text, kind, max_signal=45, tail_lines=40, head_lines=30):
    """文本类证据摘要：规模 + 结构标记 + 问题行 + 首尾片段（跨全文扫描，不只读开头）"""
    lines = text.split("\n")
    total = len(text)
    out = ["总行数 %d ／ 总字符 %d" % (len(lines), total)]
    # 结构标记（HTML/Markdown 的标题、表格、内嵌数据）
    marks = [(i + 1, ln.strip()) for i, ln in enumerate(lines)
             if re.match(r"^(#{1,6} |\[表格 #|\[内嵌 JSON|\[WER )", ln.strip())]
    if marks:
        out.append("\n【结构标记（行号: 内容）· 共 %d 处】" % len(marks))
        for ln_no, m in marks[:120]:
            out.append("  L%-6d %s" % (ln_no, m[:160]))
        if len(marks) > 120:
            out.append("  …（结构标记过多，仅列前 120 处）")
    # 级别统计
    cnt = _level_counts(lines)
    if cnt:
        out.append("\n【级别关键词出现次数】" + "  ".join("%s=%d" % (k, v) for k, v in cnt.most_common()))
    # 问题行（跳过"0 个错误"这类正常行）
    sig = []
    for i, ln in enumerate(lines):
        s = ln.strip()
        if not s or len(s) > 400:
            continue
        m = _SIGNAL_RE.search(s)
        if not m:
            continue
        if _ZERO_BEFORE_RE.search(s[:m.start()]):
            continue
        sig.append((i + 1, s))
    if sig:
        out.append("\n【问题行命中 %d 处（跨全文分层抽样，非只取末尾）】" % len(sig))
        picked = _stratified(sig, max_signal)
        for ln_no, s in picked:
            out.append("  L%-6d %s" % (ln_no, s[:260]))
    else:
        out.append("\n【问题行】未命中明显的错误/失败关键字。")
    # 首尾片段
    if len(lines) > head_lines:
        out.append("\n【文件开头 %d 行】" % head_lines)
        out += ["  L%-6d %s" % (i + 1, lines[i][:240]) for i in range(min(head_lines, len(lines)))]
    out.append("\n【文件末尾 %d 行（崩溃/故障往往在最后）】" % tail_lines)
    start = max(0, len(lines) - tail_lines)
    out += ["  L%-6d %s" % (start + i + 1, lines[start + i][:240]) for i in range(len(lines) - start)]
    return "\n".join(out)


def _stratified(items, n):
    """分层抽样：命中很多时，头 20% + 均匀分布的中间 + 尾 30%，避免摘要被某一类重复行淹没"""
    if len(items) <= n:
        return items
    head_n = max(3, int(n * 0.2))
    tail_n = max(6, int(n * 0.3))
    mid_n = n - head_n - tail_n
    head = items[:head_n]
    tail = items[-tail_n:]
    mids = items[head_n:len(items) - tail_n]
    step = max(1, len(mids) // max(1, mid_n))
    mid = mids[::step][:mid_n]
    return head + mid + tail


# ---------------------------------------------------------------- WER 崩溃报告
def _filetime(v):
    try:
        n = int(str(v).strip())
    except Exception:
        return ""
    if n < 10 ** 15:
        return ""
    import time as _t
    return _t.strftime("%Y-%m-%d %H:%M:%S", _t.localtime(n / 10 ** 7 - 11644473600))


def wer_header(text):
    """把 Windows 错误报告(.wer) 的 Sig[n] 键值对抽成结构化摘要块，放在正文之前"""
    kv, sigs = {}, {}
    for line in text.splitlines():
        line = line.strip().lstrip("\ufeff")
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        k, v = k.strip(), v.strip()
        m = re.match(r"^Sig\[(\d+)\]\.(Name|Value)$", k)
        if m:
            sigs[(int(m.group(1)), m.group(2))] = v
        else:
            kv[k] = v
    pairs = []
    i = 0
    while (i, "Name") in sigs or (i, "Value") in sigs:
        nm, vl = sigs.get((i, "Name"), ""), sigs.get((i, "Value"), "")
        if nm or vl:
            pairs.append((nm, vl))
        i += 1
    if not pairs and not kv:
        return ""
    lines = ["[WER 崩溃报告 · 结构化摘要]"]
    if kv.get("EventType"):
        lines.append("  事件类型: %s" % kv["EventType"])
    app = kv.get("NsAppName") or kv.get("AppName") or kv.get("OriginalFilename") or ""
    ver = kv.get("AppPath") or ""
    if app:
        lines.append("  故障应用: %s%s" % (app, ("（%s）" % ver) if ver else ""))
    if kv.get("AppSessionGuid"):
        lines.append("  会话GUID: %s" % kv["AppSessionGuid"])
    t = _filetime(kv.get("EventTime", ""))
    if t:
        lines.append("  发生时间: %s" % t)
    if kv.get("ReportIdentifier"):
        lines.append("  报告ID: %s" % kv["ReportIdentifier"])
    if kv.get("P1") or kv.get("P2"):
        lines.append("  参数: " + "  ".join("%s=%s" % (k, kv[k]) for k in ("P1", "P2", "P3", "P4", "P5", "P6")
                                        if kv.get(k)))
    for nm, vl in pairs:
        if nm and vl:
            lines.append("  %s: %s" % (nm, vl))
    if kv.get("OsInfo[0].Value"):
        lines.append("  OS 信息: %s Build %s" % (kv.get("OsInfo[0].Value", ""), kv.get("OsInfo[1].Value", "")))
    lines.append("  ⚠ 上面是自动抽取的字段；下面正文含全部原始键值（含加载模块列表），必要时用 search 精读。")
    lines.append("[/WER 崩溃报告]")
    brief = ""
    for nm, vl in pairs:
        if "模块" in nm and ("名称" in nm or nm.endswith("模块名称")):
            brief = "故障模块 %s" % vl
            break
    return "\n".join(lines), brief


# ---------------------------------------------------------------- 统一入口
def ingest(path, fname, out_dir, saved, cfg=None):
    """解析一个已落盘的上传文件，写出规范化产物。

    cfg 可选：转储符号化相关配置（symbolize_dumps / symbol_cache_dir /
    symbol_servers / use_local_images / symbol_deadline_sec / symbol_max_modules）。

    返回 dict：kind / norm / norm_kind / brief / meta / note
    """
    with open(path, "rb") as f:
        raw = f.read(MAX_PARSE_BYTES)
    truncated = os.path.getsize(path) > MAX_PARSE_BYTES
    kind = sniff_kind(fname, raw)
    res = {"kind": kind, "kind_label": kind, "norm": "", "norm_kind": "text",
           "brief": "", "meta": {}}
    norm_name = saved + ".norm.json"
    text_name = saved + ".norm.txt"
    norm_json_path = os.path.join(out_dir, norm_name)
    norm_text_path = os.path.join(out_dir, text_name)

    def write_json(obj):
        with open(norm_json_path, "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False, indent=1)
        res.update({"norm": norm_name, "norm_kind": "json"})

    def write_text(txt):
        with open(norm_text_path, "w", encoding="utf-8") as f:
            f.write(txt)
        res.update({"norm": text_name, "norm_kind": "text"})

    if kind in ("dump", "mindump"):
        info = parse_dump(raw, fname)
        # ★ 符号化：用户态 → 带符号调用栈；内核 → 用 KDBG.KernBase 定位出错函数
        #   symbolize_async=true 时跳过（联网下载符号耗时 30~100s），由 server 起后台
        #   线程调 finalize_symbols 回写；AI 读取时若见「后台分析中」会自动等待。
        sym = None
        if cfg and cfg.get("symbolize_async") and cfg.get("symbolize_dumps", True):
            info["符号化调用栈"] = {
                "状态": "后台分析中",
                "说明": "符号化正在后台进行（需联网下载 PDB 符号，一般 1 分钟内完成），"
                        "完成后本文件自动更新；重新 read_upload 即可拿到带符号结果。",
            }
            res["sym_pending"] = True
        else:
            sym = symbolize_dump(path, out_dir, cfg)
        if sym:
            info = apply_symbols(info, sym)
        write_json(info)
        bc = info.get("BugCheck") or {}
        res["kind_label"] = info.get("转储判别", "崩溃转储")
        if bc.get("代码"):
            res["brief"] = ("崩溃转储 · %s｜BugCheck %s %s" %
                            (res["kind_label"], bc["代码"], bc.get("名称", "")))
        else:
            ex = info.get("异常信息") or {}
            res["brief"] = ("崩溃转储 · %s｜%s %s" %
                            (res["kind_label"], ex.get("异常代码", "无 BugCheck 信息"), ex.get("地址所属模块", "")))
        if res.get("sym_pending"):
            res["brief"] += "｜符号化后台进行中"
        elif sym and (sym.get("调用栈") or sym.get("符号化结果")):
            res["brief"] += "｜已符号化"
        elif sym and (sym.get("说明") or sym.get("错误")):
            res["brief"] += "｜符号化降级"
        res["meta"] = {k: info.get(k) for k in ("转储判别", "架构", "内核版本", "已加载模块数",
                                              "包含数据流", "异常信息", "系统信息", "进程信息") if info.get(k)}
        _ss = _sym_summary(sym)
        if _ss:
            res["meta"]["符号化调用栈"] = _ss
        elif res.get("sym_pending"):
            res["meta"]["符号化调用栈"] = {"状态": "后台分析中"}

    elif kind == "evtx":
        info = parse_evtx(raw, fname, path)
        write_json(info)
        res["kind_label"] = "事件日志 (evtx)"
        res["brief"] = "事件日志 · %s｜%s" % (info.get("解析方式", ""),
                                          ("解出 %d 条事件" % info.get("事件数", 0)) if info.get("事件数") is not None
                                          else "仅字符串线索")
        res["meta"] = {k: info.get(k) for k in ("事件数", "级别统计", "事件ID TOP20", "来源 TOP20") if info.get(k)}

    elif kind == "html":
        txt, meta = html_to_text(decode_text(raw)[0])
        write_text(txt)
        res["kind_label"] = "HTML 报告"
        res["brief"] = ("HTML 报告 · 提取正文 %d 字符／表格 %d 个／内嵌 JSON %d 段" %
                        (len(txt), meta.get("表格数", 0), meta.get("内嵌JSON段数", 0)))
        res["meta"] = meta

    elif kind == "zip":
        info = parse_zip(path, fname, cfg=cfg)
        write_json(info)
        res["kind_label"] = "压缩包 (zip)"
        res["brief"] = "压缩包 · 内含 %d 个文件，已解析 %d 个" % (info.get("包内文件数", 0), len(info.get("包内解析", [])))
        res["meta"] = {"包内文件": info.get("包内文件", [])[:40]}

    elif kind == "gzip":
        try:
            data = gzip.decompress(raw)
            txt, enc = decode_text(data)
            write_text(txt)
            res.update({"kind_label": "GZip 压缩文本", "brief": "GZip 解压后 %d 字符（编码 %s）" % (len(txt), enc)})
        except Exception as e:
            res["brief"] = "GZip 解压失败：%s" % e

    elif kind == "json":
        text, enc = decode_text(raw)
        try:
            json.loads(text)
            res.update({"kind_label": "JSON 报告", "brief": "JSON 报告 · %d 字符" % len(text)})
            # JSON 无需规范化，直接读原文
        except Exception as e:
            write_text(text)
            res.update({"kind_label": "JSON(格式不完整)", "norm_kind": "text",
                        "brief": "JSON 无法完整解析（%s），已按文本处理" % str(e)[:60]})
            res["meta"] = {"解析错误": str(e)[:200], "字符数": len(text)}

    elif kind == "wer":
        text, enc = decode_text(raw)
        head, brief_mod = wer_header(text)
        write_text((head + "\n\n" + text) if head else text)
        ev_type = ""
        for ln in (head or "").splitlines():
            if ln.strip().startswith("事件类型:"):
                ev_type = ln.split(":", 1)[1].strip()
                break
        res["kind_label"] = "WER 崩溃报告"
        res["brief"] = "WER 崩溃报告 · %s%s" % (ev_type or "?", ("｜" + brief_mod) if brief_mod else "")
        res["meta"] = {"编码": enc, "行数": text.count("\n") + 1, "故障模块": brief_mod}

    elif kind in ("csv", "xml", "nfo", "md", "log", "etl", "binary"):
        text, enc = decode_text(raw)
        write_text(text)
        labels = {"csv": "CSV/表格", "xml": "XML", "nfo": "系统信息(nfo)", "md": "Markdown 报告",
                  "log": "文本日志", "etl": "ETL 跟踪日志", "binary": "未知二进制"}
        res["kind_label"] = labels.get(kind, kind)
        res["brief"] = "%s · %d 字符（编码 %s，%d 行）" % (labels.get(kind, kind), len(text), enc, text.count("\n") + 1)
        res["meta"] = {"编码": enc, "行数": text.count("\n") + 1, "字符数": len(text)}
    else:
        text, enc = decode_text(raw)
        write_text(text)
        res["brief"] = "未知格式 · 按 %s 文本处理（%d 字符）" % (enc, len(text))

    if truncated:
        res["brief"] += "｜⚠ 文件超过解析上限，仅解析前 %d MB" % (MAX_PARSE_BYTES // 1024 // 1024)
    res["note"] = _kind_note(kind)
    return res


def _kind_note(kind):
    return {
        "dump": "转储文件：**先读 path=\"符号化调用栈\"**（里面有带符号的出错函数定位，"
                "内核转储会给出 参数→nt!函数+偏移 与出错路径），再看 path=\"BugCheck\" 看停止码与参数，"
                "以及 path=\"转储内记录的内核代码地址\"、path=\"已加载模块\"、"
                "path=\"过滤加密类第三方驱动\"、path=\"模块区间记录表\"。"
                "若读到「后台分析中」是符号化尚在后台进行，read_upload 会自动等待其完成后返回最终结果，稍候重读即可。",
        "mindump": "小程序转储：**先读 path=\"符号化调用栈\"**（用户态转储会给出 模块!函数+偏移 的完整栈，"
                "并能看到 帧来源=精确展开/栈扫描 的区别），再看 path=\"异常信息\"（异常代码 + 地址所属模块）、"
                "path=\"已加载模块\"、path=\"已卸载模块\"（崩溃元凶常在此）。"
                "若读到「后台分析中」是符号化尚在后台进行，稍候重读即可。",
        "evtx": "事件日志：用 path=\"事件列表[0:20]\" 读最近事件；按事件ID 41/1001/6008/7031/7034/7/51/129/153 定位。",
        "html": "HTML 报告：正文已抽成纯文本（含表格与内嵌 JSON）。用 search 定位关键字，用 offset 分段通读。",
        "zip": "压缩包：已逐个成员解析，用 path=\"包内解析\" 查看，或对单个成员再 read_upload。",
        "log": "文本日志：先看摘要（末尾的问题行最重要），再用 search 定位时间点/关键字。",
        "csv": "CSV 数据：用 search 定位列名或异常值，用 offset 分段读取。",
    }.get(kind, "")


def parse_zip(path, fname, max_files=12, per_file_chars=200_000, cfg=None):
    out = {"文件": {"文件名": fname, "大小(字节)": os.path.getsize(path)}}
    members, parsed = [], []
    try:
        with zipfile.ZipFile(path) as z:
            infos = [i for i in z.infolist() if not i.is_dir()]
            out["包内文件数"] = len(infos)
            members = [{"名称": i.filename, "大小": i.file_size} for i in infos[:80]]
            for i in infos[:max_files]:
                if i.file_size > 40 * 1024 * 1024:
                    parsed.append({"成员": i.filename, "说明": "过大未解析"})
                    continue
                data = z.read(i)
                ck = sniff_kind(i.filename, data)
                if ck in ("dump", "mindump"):
                    dinfo = parse_dump(data, i.filename)
                    tmpd = os.path.join(os.path.dirname(path), "_z_" + os.path.basename(i.filename))
                    try:
                        with open(tmpd, "wb") as f:
                            f.write(data)
                        sym = symbolize_dump(tmpd, os.path.dirname(path), cfg)
                    finally:
                        try:
                            os.remove(tmpd)
                        except Exception:
                            pass
                    if sym:
                        dinfo["符号化调用栈"] = sym
                    parsed.append({"成员": i.filename, "解析": dinfo})
                elif ck == "evtx":
                    tmp = os.path.join(os.path.dirname(path), "_z_" + os.path.basename(i.filename))
                    try:
                        with open(tmp, "wb") as f:
                            f.write(data)
                        parsed.append({"成员": i.filename, "解析": parse_evtx(data, i.filename, tmp)})
                    finally:
                        try:
                            os.remove(tmp)
                        except Exception:
                            pass
                elif ck == "html":
                    t, m = html_to_text(decode_text(data)[0])
                    parsed.append({"成员": i.filename, "类型": "HTML", "摘要": m,
                                   "正文": t[:per_file_chars]})
                else:
                    t, enc = decode_text(data)
                    parsed.append({"成员": i.filename, "编码": enc,
                                   "正文": t[:per_file_chars]})
    except Exception as e:
        out["错误"] = "压缩包解析失败：%s" % e
    out["包内文件"] = members
    out["包内解析"] = parsed
    return out
