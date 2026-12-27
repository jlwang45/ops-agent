# -*- coding: utf-8 -*-
"""内核转储（PAGEDUMP / PAGEDU64）分析 —— 离线、只读

能做的（都基于转储内部的真实结构，不做无根据的猜测）：
  · 头部：BugCheck 代码 + 4 个参数 + 参数语义、内核 Build、架构、CPU 数
  · **已加载模块清单**：从 triage 区里的「模块完整路径表」（`u32 长度 + UTF-16 路径`）
    抽取，得到权威的驱动/DLL 清单（含完整路径），并按来源分类：
        微软内置 / 驱动包(DriverStore) / 外挂安装(\\??\\C:\\... ) / 待确认
  · **内核基址**：从转储内的 KDBG（KDDEBUGGER_DATA64，OwnerTag='KDBG'）读 `KernBase`，
    这是权威值，不是猜的。有了它，转储里出现的内核代码地址就能符号化成
    `nt!函数+偏移`（用本机同名内核的符号；若两台机器 Build 不同会明确标注）
  · **模块区间记录表**：转储里还有一张 `{基址, 结束, 名称}` 记录表，同一个模块会
    出现多次（本样本 WSDScan.sys ×19、WSDPrint.sys ×19），作为「反复加载/卸载」
    的线索列出，同时说明它与完整模块清单不是一回事

做不到的（诚实说明）：
  · 小转储（C:\\Windows\\Minidump\\*.dmp，通常 256KB~几百 MB）**不保存完整的线程栈
    上下文与页表**，因此无法给出 WinDbg `!analyze -v` 那样的完整内核调用栈；
    本模块给出的是「转储里记录的内核代码地址清单」，按出现顺序，用于定位出错函数。
  · 符号来自**本机**同名内核。在故障机上直接分析时完全准确；分析他机转储时若
    Build 不同，函数名可能有一两个 build 的偏差，因此每条都同时给出 RVA 便于复核。
"""
import os
import re
import struct

# ---------------------------------------------------------------- 微软内置驱动
# 命中即认为是 Windows 自带组件（不在表里的会落到「待确认」，不会硬说是第三方）
_MS_INBOX = set("""
acpi acpials acpiex afd afunix agilevpn ahcache amdppm appid bam basicdisplay basicrender
battc beep bfs bindflt bootvid bowser cad cdd cdrom cea ci cimfs classpnp cldflt clfs clipsp
cmbatt cmimcext cng compositebus condrv csc dfsc disk drmk dump_dumpfve dump_dumpstorport
dump_stornvme dxgkrnl dxgmms1 dxgmms2 ehstorclass executioncontext fastfat fileinfo fltmgr
fs_rec fvevol fwpkclnt hal hdaudbus hdaudio hidclass hidi2c hidparse http hvservice i8042prt
intelpep iorate kbdclass kd kdnic ks ksecdd ksecpkg ksthunk lltdio mmcss monitor mouclass
mouhid mountmgr mpsdrv mrxsmb mrxsmb20 msfs msgpioclx mshidkmdf mshidumdf msisadrv mskssrv
mslldp msrpc msseccore mssmbios mtconfig mup ndis ndiscap ndistapi ndisuio ndisvirtualbus
ndiswan ndproxy ndu netadaptercx netbios netbt netio npfs npsvctrig nsiproxy ntfs ntosext
ntoskrnl null nvmedisk nwifi pacer partmgr pci pcw pdc peauth portcls pshed rasl2tp raspppoe
raspptp rassstp rdbss rdpbus rdyboost rfcomm rspndr serscan spaceport spbcx srv2 srvnet
stornvme storport storqosflt swenum symcryptk tbs tcpip tcpipreg tdi tdx tm ucx01000 uefi
uiomap umbus ucpd usbccgp usbd usbhub usbhub3 usbport usbvideo usbxhci vdrvroot vid virtbus
volmgr volmgrx volsnap volume vwifibus vwififlt vwifimp wcifs wdf01000 wdfilter wdfldr
wdiwifi werkernel wfplwfs win32k win32kbase win32kbase_rs win32kfull winaccel winhvr wmiacpi
wmilib wof wpprecorder wsdprint wsdscan wtd wudfrd afd netio npfs msfs tcpip afd
watchdog windowstrustedrt windowstrustedrtproxy crashdmp wanarp ipnat srv nsi kdcom
pciide msahci si3124 storufs uaspstor usbstor hidusb usbprint usbaudio usbccgp
clfs tm pshed mup cng wfp monitor dxgkrnl ks i8042prt vhdmp fileinfo wof ntosext
""".split())

# ---------------------------------------------------------------- BugCheck 参数语义
BUGCHECK_PARAM_ROLE = {
    0x0000000A: (3, "参数4 = 触发访问的指令地址（定位越界代码的关键）"),
    0x000000D1: (3, "参数4 = 触发访问的指令地址（定位越界代码的关键）"),
    0x00000050: (2, "参数3 = 触发访问的指令地址"),
    0x000000BE: (2, "参数3 = 触发写的指令地址"),
    0x0000003B: (1, "参数2 = 异常发生的指令地址（参数1=0xC0000005 表示访问冲突）"),
    0x0000007E: (1, "参数2 = 异常地址，参数3 = 异常记录地址"),
    0x0000001E: (1, "参数2 = 异常地址"),
    0x0000008E: (1, "参数2 = 异常地址"),
    0x00000133: (-1, "参数1=0 表示单次 DPC 超时，参数3/4 为挂住的 DPC 与处理器信息"),
    0x00000139: (2, "参数3 = 触发检查的地址"),
    0x0000013A: (2, "参数3 = 相关堆地址"),
    0x000000C5: (3, "参数4 = 指令地址"),
    0x000000C4: (3, "参数4 = 指令地址"),
    0x000000FC: (1, "参数2 = 尝试执行的地址"),
    0x0000007F: (1, "参数2 = 触发异常的类型（不是地址）"),
}

BUGCHECK_NAMES = {
    0x0000000A: "IRQL_NOT_LESS_OR_EQUAL", 0x00000018: "REFERENCE_BY_POINTER",
    0x00000019: "BAD_POOL_HEADER", 0x0000001A: "MEMORY_MANAGEMENT",
    0x0000001E: "KMODE_EXCEPTION_NOT_HANDLED", 0x00000024: "NTFS_FILE_SYSTEM",
    0x0000002E: "DATA_BUS_ERROR", 0x00000034: "CACHE_MANAGER",
    0x0000003B: "SYSTEM_SERVICE_EXCEPTION", 0x0000003D: "INTERRUPT_EXCEPTION_NOT_HANDLED",
    0x00000044: "MULTIPLE_IRP_COMPLETE_REQUESTS", 0x0000004E: "PFN_LIST_CORRUPT",
    0x00000050: "PAGE_FAULT_IN_NONPAGED_AREA", 0x00000051: "REGISTRY_ERROR",
    0x00000076: "PROCESS_HAS_LOCKED_PAGES", 0x00000077: "KERNEL_STACK_INPAGE_ERROR",
    0x0000007A: "KERNEL_DATA_INPAGE_ERROR", 0x0000007B: "INACCESSIBLE_BOOT_DEVICE",
    0x0000007E: "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED", 0x0000007F: "UNEXPECTED_KERNEL_MODE_TRAP",
    0x00000080: "NMI_HARDWARE_FAILURE", 0x0000008E: "KERNEL_MODE_EXCEPTION_NOT_HANDLED",
    0x0000009C: "MACHINE_CHECK_EXCEPTION", 0x0000009F: "DRIVER_POWER_STATE_FAILURE",
    0x000000A0: "INTERNAL_POWER_ERROR", 0x000000A5: "ACPI_BIOS_ERROR",
    0x000000BE: "ATTEMPTED_WRITE_TO_READONLY_MEMORY", 0x000000C1: "SPECIAL_POOL_DETECTED_MEMORY_CORRUPTION",
    0x000000C2: "BAD_POOL_CALLER", 0x000000C4: "DRIVER_VERIFIER_DETECTED_VIOLATION",
    0x000000C5: "DRIVER_CORRUPTED_EXPOOL", 0x000000CE: "DRIVER_UNLOADED_WITHOUT_CANCELLING_PENDING_OPERATIONS",
    0x000000D1: "DRIVER_IRQL_NOT_LESS_OR_EQUAL", 0x000000D6: "DRIVER_PAGE_FAULT_IN_FREED_SPECIAL_POOL",
    0x000000DA: "SYSTEM_PTE_MISUSE", 0x000000EA: "THREAD_STUCK_IN_DEVICE_DRIVER",
    0x000000ED: "UNMOUNTABLE_BOOT_VOLUME", 0x000000EF: "CRITICAL_PROCESS_DIED",
    0x000000F4: "CRITICAL_OBJECT_TERMINATION", 0x000000F7: "DRIVER_OVERRAN_STACK_BUFFER",
    0x000000FC: "ATTEMPTED_EXECUTE_OF_NOEXECUTE_MEMORY", 0x00000101: "CLOCK_WATCHDOG_TIMEOUT",
    0x00000109: "CRITICAL_STRUCTURE_CORRUPTION", 0x0000010E: "VIDEO_MEMORY_MANAGEMENT_INTERNAL",
    0x00000116: "VIDEO_TDR_FAILURE", 0x00000119: "VIDEO_SCHEDULER_INTERNAL_ERROR",
    0x00000124: "WHEA_UNCORRECTABLE_ERROR", 0x0000012B: "FAULTY_HARDWARE_CORRUPTED_PAGE",
    0x00000133: "DPC_WATCHDOG_VIOLATION", 0x00000139: "KERNEL_SECURITY_CHECK_FAILURE",
    0x0000013A: "KERNEL_MODE_HEAP_CORRUPTION", 0x00000154: "UNEXPECTED_STORE_EXCEPTION",
    0x000001CA: "SYNTHETIC_WATCHDOG_TIMEOUT", 0x00000144: "BUGCODE_NDIS_DRIVER",
}

# 过滤 / 加密 / 安全类驱动的名字特征 —— 蓝屏排查里的高优先级对象
_SEC_LIKE = re.compile(
    r"(?i)(crypt|encrypt|dlp|drm|filter|flt|guard|secur|antiv|\bav\b|safe|hsm|policy|"
    r"audit|monitor|tap|packet|unionfs|globmerger|merger|indirect|tfsd|tsd|ehdrv|eamonm|epfw)")

_MACHINE = {0x8664: "x64 (AMD64)", 0x014C: "x86 (i386)", 0xAA64: "ARM64", 0x01C4: "ARM"}
_SCAN_LIMIT = 24 * 1024 * 1024
_REC_STRIDE_NAME = 0x18          # (base,end,name) 记录里名字字段固定 0x18 字节


def _u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def _u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def _u64(b, o):
    return struct.unpack_from("<Q", b, o)[0]


def _hex(v, w=16):
    return "0x" + format(v, "0%dX" % w)


_KRANGE = (0xFFFF800000000000, 0xFFFFFFFFFFFF0000)


def _is_kaddr(v):
    return _KRANGE[0] <= v < _KRANGE[1]


def classify_module(name, path):
    """按来源给模块分类，返回 (分类, 说明)。不猜：证据不足的标「待确认」。"""
    low = (name or "").lower()
    stem = os.path.splitext(low)[0]
    p = path or ""
    if p.startswith("\\\\??\\") or p.startswith("\\??\\") or re.search(r"(?i)program files|programdata", p):
        return "外挂安装(第三方)", "路径在 Program Files / \\??\\ 下，属于外部安装的驱动或模块"
    if re.search(r"(?i)driverstore", p):
        if stem in _MS_INBOX:
            return "微软内置", "Windows 自带驱动包（DriverStore）"
        return "厂商驱动包(OEM)", "来自 INF 驱动仓库（DriverStore\\FileRepository），通常为 OEM/厂商驱动"
    if stem in _MS_INBOX:
        return "微软内置", "Windows 自带组件"
    if re.search(r"(?i)\\drivers\\wd\\", p):
        return "微软内置", "Windows Defender 目录（drivers\\wd）"
    if _SEC_LIKE.search(stem):
        return "待确认(疑似安全/过滤类)", "名字像过滤/加密/安全类驱动，且不在微软内置白名单内"
    return "待确认", "不在微软内置白名单内，需按厂商与版本人工确认"


class KernelDump(object):
    def __init__(self, head, path, fetcher, cache_dir, use_local):
        self.path = path
        self.fetcher = fetcher
        self.cache_dir = cache_dir
        self.use_local = use_local
        with open(path, "rb") as f:
            self.buf = f.read(_SCAN_LIMIT)
        self.filesize = os.path.getsize(path)
        self.header = self._header()
        self.kdbg = {}
        self.paths = []
        self.paths_off = 0
        self.records = []
        self._mods = []

    # -------------------------------------------------- 头部
    def _header(self):
        b = self.buf
        if b[:4] != b"PAGE":
            return {}
        build = _u32(b, 0x0C)
        bc = _u32(b, 0x38)
        params = [_u64(b, 0x40 + 8 * i) for i in range(4)]
        h = {
            "位数标识": b[4:8].decode("latin-1", "replace"),
            "转储格式版本": _u32(b, 0x08),
            "系统Build": build,
            "架构": _MACHINE.get(_u32(b, 0x30), str(_u32(b, 0x30))),
            "处理器数": _u32(b, 0x34),
            "页表基址": _hex(_u64(b, 0x10)),
            "已加载模块链(PsLoadedModuleList 快照指针)": _hex(_u64(b, 0x20)),
            "BugCheck代码": bc,
            "BugCheck名称": BUGCHECK_NAMES.get(bc, ""),
            "参数": params,
        }
        # triage 区的异常记录副本（0xF00）：ExceptionCode / ExceptionAddress
        try:
            ex_code = _u32(b, 0xF00)
            ex_flags = _u32(b, 0xF04)
            ex_addr = _u64(b, 0xF10)
            if ex_code and _is_kaddr(ex_addr):
                h["异常记录副本"] = {
                    "异常代码": _hex(ex_code, 8),
                    "异常地址": _hex(ex_addr),
                    "说明": ("这是蓝屏路径自己抛出的异常记录（0x80000003=BREAKPOINT 表示内核主动 "
                             "进入蓝屏），它的地址一般落在 nt!KeBugCheckEx 附近，可用来锚定内核基址"),
                    "标志": ex_flags,
                }
        except Exception:
            pass
        return h

    # -------------------------------------------------- KDBG（权威内核基址）
    def find_kdbg(self):
        """定位 KDDEBUGGER_DATA64：{LIST_ENTRY 16B}{OwnerTag 'KDBG'}{Size}，KernBase 在 +0x18"""
        b = self.buf
        i = b.find(b"KDBG")
        while i >= 0:
            if i + 8 <= len(b):
                size = _u32(b, i + 4)
                start = i - 0x10
                if 0x200 <= size <= 0x1000 and start >= 0:
                    kb = _u64(b, start + 0x18)
                    lml = _u64(b, start + 0x50)
                    if _is_kaddr(kb) and (kb & 0xFFF) == 0:
                        return {"记录偏移": start, "块大小": size, "KernBase": kb,
                                "PsLoadedModuleList": lml}
            i = b.find(b"KDBG", i + 1)
        return {}

    # -------------------------------------------------- 模块完整路径表
    def scan_module_paths(self, limit=4000):
        """triage 区里的「u32 长度 + UTF-16 路径」模块清单，是权威的已加载模块来源"""
        b = self.buf
        n = len(b)
        out = []
        seen = set()
        o = 0x800
        while o < n - 8 and len(out) < limit:
            ln = _u32(b, o)
            if ln < 10 or ln > 300 or b[o + 4] != 0x5C or b[o + 5] != 0:
                o += 4
                continue
            end = o + 4 + ln * 2
            if end > n:
                o += 4
                continue
            try:
                s = b[o + 4:end].decode("utf-16-le")
            except Exception:
                o += 4
                continue
            if "\x00" in s:
                o += 4
                continue
            low = s.lower()
            if not (low.endswith((".sys", ".dll", ".exe")) and
                    (low.startswith("\\systemroot\\") or low.startswith("\\??\\") or
                     low.startswith("\\device\\"))):
                o += 4
                continue
            nm = os.path.basename(s.replace("\\", "/"))
            key = nm.lower()
            if key in seen:
                o += 4
                continue
            seen.add(key)
            cat, why = classify_module(nm, s)
            out.append({"名称": nm, "路径": s, "分类": cat, "判定依据": why, "记录偏移": o})
            if len(out) == 1:
                self.paths_off = o
            o += 4
        return out

    # -------------------------------------------------- 模块区间记录表
    def scan_module_records(self):
        """`{u64 基址; u64 结束; u16 长度; u16 最大长度; u32 保留; u64 0; 名称}` 记录表。

        这张表**不是**完整的已加载模块清单（本样本里它就漏掉了 ntoskrnl），
        但同一个模块出现多次时（WSDScan.sys ×19）是很有价值的排查线索。
        """
        b = self.buf
        n = len(b)
        out = []
        o = 0x2000
        end = min(n - 0x40, _SCAN_LIMIT)
        while o < end:
            st = _u64(b, o)
            if not _is_kaddr(st) or (st & 0xFFF):
                o += 8
                continue
            en = _u64(b, o + 8)
            if en <= st or en > _KRANGE[1] or (en - st) > 0x8000000:
                o += 8
                continue
            ln, mx = _u16(b, o + 0x10), _u16(b, o + 0x12)
            if ln != mx or ln < 6 or ln > _REC_STRIDE_NAME or (ln & 1):
                o += 8
                continue
            raw = b[o + 0x20:o + 0x20 + ln]
            if len(raw) < ln:
                break
            try:
                nm = raw.decode("utf-16-le")
            except Exception:
                o += 8
                continue
            if not re.match(r"^[\w\.\-\$\(\)@#\+~]+$", nm) or \
                    not re.search(r"(?i)\.(sys|dll|exe|mui|nls)$", nm):
                o += 8
                continue
            out.append({"名称": os.path.basename(nm), "基址": st, "结束": en,
                        "大小": en - st, "记录偏移": o})
            o += 8
        # 同一个名字出现多次 → 单独聚合
        agg = {}
        for m in out:
            agg.setdefault(m["名称"].lower(), []).append(m)
        multi = []
        for k, v in agg.items():
            if len(v) > 1:
                multi.append({"名称": v[0]["名称"], "出现次数": len(v),
                              "基址样本": [_hex(x["基址"]) for x in v[:8]]})
        multi.sort(key=lambda x: -x["出现次数"])
        return out, multi

    # -------------------------------------------------- 本机同名内核（取符号锚点）
    def _local_kernel(self):
        """读本机 ntoskrnl.exe：SizeOfImage、CodeView(PDB/GUID/Age)、导出 RVA（锚点校验用）"""
        try:
            import stackwalk as _sw
        except Exception as e:
            return None, "符号模块不可用：%s" % e
        root = os.environ.get("SystemRoot") or r"C:\Windows"
        p = os.path.join(root, "System32", "ntoskrnl.exe")
        if not os.path.isfile(p):
            return None, "本机没有 %s，无法取内核符号" % p
        img = _sw.LocalImage(p)
        if not img.ok:
            return None, "本机 ntoskrnl.exe 解析失败"
        return img, ""

    @staticmethod
    def _export_rva(img, name):
        """在本机映像的导出表里查函数 RVA（用于校验内核基址推得对不对）"""
        b = img.data
        try:
            n_dd = _u32(b, img._opt + 108)
            if n_dd < 1:
                return 0
            dd = img._opt + 112
            exp_rva = _u32(b, dd)
            if not exp_rva:
                return 0
            o = img._rva_off(exp_rva)
            nnam = _u32(b, o + 24)
            afun = img._rva_off(_u32(b, o + 28))
            anam = img._rva_off(_u32(b, o + 32))
            aord = img._rva_off(_u32(b, o + 36))
            if not (afun and anam and aord):
                return 0
            for i in range(min(nnam, 20000)):
                no = img._rva_off(_u32(b, anam + i * 4))
                if no is None:
                    continue
                e = b.find(b"\x00", no)
                if b[no:e].decode("latin-1", "replace") == name:
                    return _u32(b, afun + _u16(b, aord + i * 2) * 4)
        except Exception:
            return 0
        return 0

    # -------------------------------------------------- 转储里的内核代码地址
    _DATA_SECS = {".rdata", ".data", ".pdata", ".rsrc", ".reloc", "pagedata", "initdata",
                  "almostro", "cacheali", "gfids", "cfg", "cfgdata", "protdata", "pad1",
                  "pad2", "pad3", "pad4", "poolmi", "rt", "fothk"}

    @classmethod
    def _is_code_rva(cls, img, rva):
        """判断 RVA 是否落在内核的代码段里（用本机同名内核的节表）"""
        for s in img.sections:
            if not (s["rva"] <= rva < s["rva"] + max(s["vsize"], s["raw_size"])):
                continue
            n = s["name"].strip().lower()
            if n in cls._DATA_SECS:
                return False
            return n == ".text" or n.startswith("page") or n in (
                "poolcode", "tracesup", "kvasco", "kvascode", "kscp", "miniex", "initkdbg", "init")
        return False

    def collect_kernel_addrs(self, kernbase, ksize, img=None, limit=400):
        """在 triage 结构区 [0x2000, KDBG/模块表之前) 里找落在内核映像区间内的**代码**地址。

        只保留代码段内的地址（即真正的返回地址/函数指针），过滤掉自旋锁、Lookaside
        列表这类数据符号，避免清单被噪音淹没。
        """
        b = self.buf
        stops = [x for x in ((self.kdbg or {}).get("记录偏移"), self.paths_off) if x]
        hi = min(stops) if stops else min(len(b), 0x20000)
        if hi <= 0x2000:
            hi = min(len(b), 0x20000)
        out, seen = [], set()
        for o in range(0x2000, hi - 8, 8):
            v = _u64(b, o)
            if not (kernbase <= v < kernbase + ksize) or v in seen:
                continue
            rva = v - kernbase
            if img is not None and not self._is_code_rva(img, rva):
                continue
            seen.add(v)
            out.append({"地址": v, "文件偏移": o, "RVA": rva})
            if len(out) >= limit:
                break
        return out

    # -------------------------------------------------- 主流程
    def analyze(self):
        h = self.header
        self.kdbg = self.find_kdbg()
        self.paths = self.scan_module_paths()
        self.records, self.multi = self.scan_module_records()

        bc = h.get("BugCheck代码", 0)
        params = h.get("参数", [])
        role_idx, role_txt = BUGCHECK_PARAM_ROLE.get(bc, (-1, ""))
        kernbase = (self.kdbg or {}).get("KernBase", 0)

        # ---------- 本机内核 + 基址校验 ----------
        img, ierr = (None, "")
        if self.use_local:
            img, ierr = self._local_kernel()
        kern_info = {}
        ksize = 0x2000000
        sym_pdb = None
        local_note = ""
        if img is not None:
            ksize = img.size_of_image or ksize
            anchor = self._export_rva(img, "KeBugCheckEx")
            ex_addr = 0
            ex = h.get("异常记录副本") or {}
            if ex.get("异常地址"):
                ex_addr = int(ex["异常地址"], 16)
            kern_info = {
                "本机内核路径": img.path,
                "本机内核 SizeOfImage": _hex(ksize, 8),
                "本机内核 PDB": img.pdb_name or "(未找到 CodeView)",
                "本机内核 Build": "由转储头部读取的系统 Build = %s" % h.get("系统Build", "?"),
            }
            if kernbase:
                kern_info["转储内 KernBase（KDBG 权威值）"] = _hex(kernbase)
                if anchor and ex_addr:
                    gap = ex_addr - kernbase
                    kern_info["锚点校验"] = (
                        "异常记录地址 - KernBase = %s，本机 nt!KeBugCheckEx = %s → %s"
                        % (_hex(gap, 8), _hex(anchor, 8),
                           "一致，本机符号与崩溃内核布局吻合" if gap == anchor else
                           "不一致（相差 %s），本机符号可能有偏差" % _hex(abs(gap - anchor), 8)))
                    if gap != anchor:
                        local_note = ("⚠ 本机内核与崩溃内核的 KeBugCheckEx 偏移不一致（差 %s），"
                                      "下面的函数名仅供参考，请以 RVA 为准。"
                                      % _hex(abs(gap - anchor), 8))
                # 取本机内核 PDB 做符号化
                if img.pdb_name:
                    p = self.fetcher.get(img.pdb_name, img.guid, img.age)
                    if p:
                        try:
                            import pdbx as _pdbmod
                            sym_pdb = _pdbmod.Pdb(p)
                        except Exception as e:
                            local_note = (local_note + " 本机内核符号解析失败：%s" % str(e)[:80]).strip()
                    else:
                        local_note = (local_note + " 未能取到本机内核符号（离线或符号服务器不可达），"
                                                  "只给出 nt+偏移。").strip()
        elif ierr:
            local_note = ierr

        # ---------- 符号化 ----------
        def symbolize(addr):
            r = {"地址": _hex(addr)}
            if kernbase and kernbase <= addr < kernbase + ksize:
                rva = addr - kernbase
                r["模块"] = "ntoskrnl.exe"
                r["模块偏移"] = "nt+0x%X" % rva
                if sym_pdb is not None:
                    s = sym_pdb.symbolize_rva(rva)
                    if s:
                        r["符号"] = "nt!%s+0x%X" % (s[0], s[1]) if s[1] else "nt!%s" % s[0]
                    else:
                        r["符号"] = "nt+0x%X（未命中公共符号）" % rva
                else:
                    r["符号"] = "nt+0x%X（未取得本机内核符号，仅给出 RVA）" % rva
                r["RVA"] = _hex(rva, 8)
                return r
            for m in self.records:
                if m["基址"] <= addr < m["结束"]:
                    r["模块"] = m["名称"]
                    r["模块偏移"] = "%s+0x%X" % (m["名称"], addr - m["基址"])
                    r["符号"] = "%s+0x%X（寄存器表记录的旧基址区间，仅为近似归属；该驱动无公开符号）" \
                        % (m["名称"], addr - m["基址"])
                    return r
            r["符号"] = "不属于已知内核模块区间（可能是已卸载驱动、池地址或栈地址）"
            return r

        sym_targets = []
        if ex_addr:
            pass
        for i, p in enumerate(params):
            if p and _is_kaddr(p):
                d = symbolize(p)
                d["来源"] = "BugCheck 参数%d" % (i + 1)
                d["是否关键"] = (i == role_idx)
                sym_targets.append(d)
        ex = h.get("异常记录副本") or {}
        if ex.get("异常地址"):
            a = int(ex["异常地址"], 16)
            d = symbolize(a)
            d["来源"] = "异常记录副本的地址（通常是 nt!KeBugCheckEx 一带）"
            d["是否关键"] = False
            sym_targets.append(d)

        # 转储内其它内核代码地址
        kern_addrs = []
        if kernbase:
            for it in self.collect_kernel_addrs(kernbase, ksize, img, 120):
                s = symbolize(it["地址"])
                s["文件偏移"] = _hex(it["文件偏移"], 8)
                kern_addrs.append(s)

        # ---------- 模块分类汇总 ----------
        def pick(cat):
            return [{"名称": m["名称"], "路径": m["路径"]} for m in self.paths if m["分类"] == cat]
        by_cat = {}
        for m in self.paths:
            by_cat.setdefault(m["分类"], []).append(m)
        ext = pick("外挂安装(第三方)")
        oem = pick("厂商驱动包(OEM)")
        unk = pick("待确认") + pick("待确认(疑似安全/过滤类)")
        ms = pick("微软内置")
        # 过滤/加密/安全类里最值得先看的（排除微软内置）
        hot = [m for m in self.paths
               if m["分类"] != "微软内置" and _SEC_LIKE.search(os.path.splitext(m["名称"])[0])]

        # ---------- 关键结论 ----------
        facts = []
        facts.append("【内核转储】%s ｜ 内核 Build %s，%s 核，%s"
                     % (os.path.basename(self.path), h.get("系统Build", "?"),
                        h.get("处理器数", "?"), h.get("架构", "?")))
        facts.append("BugCheck 0x%08X %s，参数: %s"
                     % (bc, h.get("BugCheck名称", ""), ", ".join(_hex(p) for p in params)))
        if role_txt:
            facts.append("  " + role_txt)
        for d in sym_targets:
            line = "  %s → %s" % (d["来源"], d.get("符号", d.get("模块偏移", "")))
            if d.get("是否关键"):
                line += "   ★ 出错指令"
            facts.append(line)
        if kern_info.get("锚点校验"):
            facts.append("  内核基址校验：" + kern_info["锚点校验"])
        facts.append("已加载模块 %d 个：微软内置 %d，驱动包(OEM) %d，外挂安装 %d，待确认 %d"
                     % (len(self.paths), len(ms), len(oem), len(ext), len(unk)))
        if ext:
            facts.append("第三方（外挂安装，通常最该先查）: " +
                         ", ".join("%s" % m["名称"] for m in ext[:14]))
        if oem:
            facts.append("OEM/厂商驱动包: " + ", ".join(m["名称"] for m in oem[:14]))
        if hot:
            facts.append("⚠ 过滤/加密/安全类第三方驱动（蓝屏高发，优先排查）: " +
                         ", ".join(m["名称"] for m in hot[:12]))
        if self.multi:
            facts.append("转储模块区间记录里重复出现的模块（疑似反复加载/卸载）: " +
                         ", ".join("%s×%d" % (m["名称"], m["出现次数"]) for m in self.multi[:8]))
        if local_note:
            facts.append("符号说明：" + local_note)

        return {
            "关键结论": "\n".join(facts),
            "转储类型": "内核转储 (PAGEDUMP/%s)" % h.get("位数标识", ""),
            "头部信息": {k: v for k, v in h.items() if k != "参数"},
            "BugCheck参数": [{"序号": i + 1, "值": _hex(p)} for i, p in enumerate(params)],
            "参数语义": role_txt or "该 BugCheck 代码的参数语义未收录，请结合驱动版本判断",
            "内核基址": kern_info,
            "符号化结果": sym_targets,
            "转储内记录的内核代码地址": kern_addrs[:60],
            "符号状态": {
                "本机内核符号": ("已装载" if sym_pdb is not None else "未装载"),
                "本机内核符号提示": local_note or "符号可用，函数名为本机同版本符号",
                "符号缓存目录": self.cache_dir,
                "下载明细": self.fetcher.log[:20],
                "缺失明细": self.fetcher.miss[:20],
            },
            "已加载模块数": len(self.paths),
            "已加载模块": [{"名称": m["名称"], "路径": m["路径"], "分类": m["分类"]} for m in self.paths],
            "第三方模块": ext,
            "厂商驱动包": oem,
            "待确认模块": unk,
            "过滤加密类第三方驱动": [{"名称": m["名称"], "路径": m["路径"]} for m in hot[:40]],
            "模块区间记录表": {
                "记录数": len(self.records),
                "说明": ("这是转储内部的模块区间记录（{基址, 结束, 名称}），**不是**完整已加载模块清单"
                         "（它不含 ntoskrnl 等核心模块）；同一模块出现多次通常意味着被反复加载/卸载，"
                         "只能作为线索，不能当结论。"),
                "重复出现的模块": self.multi[:30],
                "全部记录": [{"名称": m["名称"], "基址": _hex(m["基址"]), "结束": _hex(m["结束"])}
                           for m in self.records[:200]],
            },
            "局限说明": ("小转储不保存完整的线程栈上下文与页表，因此**无法给出 WinDbg `!analyze -v` 那样的"
                      "完整内核调用栈**。本报告给出的「符号化结果」与「转储内记录的内核代码地址」已经能"
                      "直接定位出错函数（★ 标记的那条就是出错指令）。"
                      "函数名来自**本机同名内核**的公共符号：在故障机上直接分析时完全准确；"
                      "分析他机转储时若 Build 不同，可能有一两个 build 的偏差，故每条都附了 RVA 便于复核。"
                      "第三方驱动的私有 PDB 不在微软符号服务器上，只能给出 模块+偏移。"),
        }
