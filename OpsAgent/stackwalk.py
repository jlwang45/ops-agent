# -*- coding: utf-8 -*-
"""崩溃转储调用栈还原（离线 / 只读）

把 dmp 还原成带符号的调用栈：`模块!函数+偏移`。

数据来源与做法：
  · 用户态小型转储（MDMP）：读模块表(含 CodeView 记录) / 线程上下文 / 栈内存区间
  · 内核转储（PAGEDU64）：解析 DUMP_HEADER64 + 页表，做虚拟地址翻译，取
    崩溃线程内核栈与已加载驱动列表（见 kdump.py）
  · 符号：按模块 CodeView 的 GUID+Age 从符号服务器取 PDB，用自研解析器离线符号化
  · 回溯：模块 PDB 含 .pdata 时用 x64 精确展开；否则退回「节表约束的栈扫描」，
    并在每帧标注来源（精确 / 扫描），不把推断当结论
"""
import collections
import os
import re
import struct
import threading
import time
import urllib.parse
import urllib.request

try:
    import pdbx as _pdbmod                           # 自研 PDB 解析器（不叫 pdb，避免撞标准库）
except Exception:                                   # pragma: no cover
    _pdbmod = None

# ---------------------------------------------------------------- 常量
SYM_SERVERS_DEFAULT = ["https://msdl.microsoft.com/download/symbols"]
PDB_MAX_BYTES = 96 * 1024 * 1024            # 单个 pdb 上限
SYM_TOTAL_BUDGET = 260 * 1024 * 1024        # 单次分析允许下载的总量
MAX_SYMBOL_MODULES = 16                     # 单次最多取多少个模块的符号
SYM_DEADLINE = 200                          # 取符号总时限（秒）

_STREAM_NAMES = {3: "ThreadList", 4: "ModuleList", 5: "MemoryList", 6: "Exception",
                 7: "SystemInfo", 9: "Memory64List", 11: "CommentA", 12: "CommentW",
                 13: "HandleData", 15: "UnloadedModuleList", 16: "MiscInfo",
                 17: "MemoryInfoList", 22: "SystemMemoryInfo", 24: "ProcessVmCounters",
                 0x47670001: "WER_ProcessInfo", 0x47670002: "WER_ModuleList"}

EXC_CODE_NAMES = {
    0xC0000005: "ACCESS_VIOLATION 访问冲突",
    0xC000001D: "ILLEGAL_INSTRUCTION 非法指令",
    0xC000008C: "ARRAY_BOUNDS_EXCEEDED 数组越界",
    0xC000008D: "FLOAT_DENORMAL_OPERAND",
    0xC000008E: "FLOAT_DIVIDE_BY_ZERO 浮点除零",
    0xC0000090: "FLOAT_INVALID_OPERATION",
    0xC0000094: "INTEGER_DIVIDE_BY_ZERO 整数除零",
    0xC0000095: "INTEGER_OVERFLOW 整数溢出",
    0xC0000096: "PRIVILEGED_INSTRUCTION 特权指令（用户态执行特权指令）",
    0xC00000FD: "STACK_OVERFLOW 栈溢出（多为无限递归）",
    0xC0000374: "HEAP_CORRUPTION 堆损坏（重复释放 / 越界写，头号内存问题）",
    0xC0000409: "STACK_BUFFER_OVERRUN / __fastfail（栈保护被触发或主动快速失败）",
    0xC000041D: "FATAL_USER_CALLBACK_EXCEPTION 回调中未处理异常",
    0xC0000602: "FAIL_FAST_EXCEPTION",
    0xC0000006: "IN_PAGE_ERROR 分页读取失败（磁盘/网络路径问题）",
    0x80000003: "BREAKPOINT 断点",
    0x80000004: "SINGLE_STEP",
    0xE0434352: "CLR_EXCEPTION .NET 未处理异常",
    0xE06D7363: "CPP_EXCEPTION C++ 异常未捕获",
}


def _u16(b, o):
    return struct.unpack_from("<H", b, o)[0]
def _u32(b, o):
    return struct.unpack_from("<I", b, o)[0]
def _u64(b, o):
    return struct.unpack_from("<Q", b, o)[0]
def _hex(v, w=16):
    return "0x" + format(v, "0%dX" % w)


# ---------------------------------------------------------------- 内存读取
class MemoryMap(object):
    """minidump 的内存区间表：虚拟地址 → 文件偏移"""

    def __init__(self):
        self.ranges = []          # [(start, size, file_off)] 按 start 排序

    def add(self, start, size, off):
        if size > 0:
            self.ranges.append((start, size, off))

    def finalize(self):
        self.ranges.sort()
        return self

    def find(self, addr):
        lo, hi = 0, len(self.ranges) - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            s, sz, off = self.ranges[mid]
            if addr < s:
                hi = mid - 1
            elif addr >= s + sz:
                lo = mid + 1
            else:
                return mid
        return -1

    def contains(self, addr):
        return self.find(addr) >= 0

    def read(self, raw, addr, size):
        """读取 [addr, addr+size)，必须落在同一区间内；读不到返回 None"""
        i = self.find(addr)
        if i < 0:
            return None
        s, sz, off = self.ranges[i]
        if addr + size > s + sz:
            return None
        o = off + (addr - s)
        if o + size > len(raw):
            return None
        return raw[o:o + size]

    def total(self):
        return sum(r[1] for r in self.ranges)


# ---------------------------------------------------------------- MDMP
class MiniDump(object):
    """用户态小型转储（也兼容内核 minidump 的结构）"""

    def __init__(self, raw):
        self.raw = raw
        self.streams = {}
        self.modules = []
        self.threads = []
        self.exception = None
        self.sysinfo = {}
        self.mem = MemoryMap()
        self._parse()

    def _parse(self):
        raw = self.raw
        nstreams, dir_rva = _u32(raw, 8), _u32(raw, 12)
        for i in range(min(nstreams, 256)):
            o = dir_rva + i * 12
            if o + 12 > len(raw):
                break
            self.streams.setdefault(_u32(raw, o), (_u32(raw, o + 4), _u32(raw, o + 8)))
        self._parse_sysinfo()
        self._parse_modules()
        self._parse_memory()
        self._parse_threads()
        self._parse_exception()

    def md_string(self, rva):
        raw = self.raw
        if not rva or rva + 4 > len(raw):
            return ""
        n = _u32(raw, rva)
        if n <= 0 or n > 8192 or rva + 4 + n > len(raw):
            return ""
        return raw[rva + 4:rva + 4 + n].decode("utf-16-le", "replace").rstrip("\x00")

    def _parse_sysinfo(self):
        if 7 not in self.streams:
            return
        _, rva = self.streams[7]
        if rva + 56 > len(self.raw):
            return
        self.sysinfo = {
            "架构码": _u16(self.raw, rva),
            "处理器数": self.raw[rva + 6],
            "系统版本": "%d.%d.%d" % (_u32(self.raw, rva + 8), _u32(self.raw, rva + 12),
                                     _u32(self.raw, rva + 16)),
        }

    def _parse_modules(self):
        if 4 not in self.streams:
            return
        _, rva = self.streams[4]
        if rva + 4 > len(self.raw):
            return
        n = _u32(self.raw, rva)
        for i in range(min(n, 1024)):
            mo = rva + 4 + i * 108
            if mo + 108 > len(self.raw):
                break
            base, size, ts = _u64(self.raw, mo), _u32(self.raw, mo + 8), _u32(self.raw, mo + 16)
            path = self.md_string(_u32(self.raw, mo + 20))
            m = {"base": base, "size": size, "path": path,
                 "name": os.path.basename(path.replace("\\", "/")) or path,
                 "timestamp": ts, "pdb": "", "guid": "", "age": 0}
            cvrva = _u32(self.raw, mo + 80)
            if cvrva and cvrva + 28 <= len(self.raw) and _u32(self.raw, cvrva) == 0x53445352:
                m["guid"] = "%08X%04X%04X%s" % (
                    _u32(self.raw, cvrva + 4), _u16(self.raw, cvrva + 8),
                    _u16(self.raw, cvrva + 10), self.raw[cvrva + 12:cvrva + 20].hex().upper())
                m["age"] = _u32(self.raw, cvrva + 20)
                tail = self.raw[cvrva + 24:cvrva + 24 + 320]
                m["pdb"] = tail.split(b"\x00", 1)[0].decode("latin-1", "replace")
            self.modules.append(m)
        self.modules.sort(key=lambda x: x["base"])

    def module_of(self, addr):
        lo, hi, best = 0, len(self.modules) - 1, None
        while lo <= hi:
            mid = (lo + hi) // 2
            m = self.modules[mid]
            if addr < m["base"]:
                hi = mid - 1
            elif addr >= m["base"] + max(m["size"], 0x1000):
                lo = mid + 1
            else:
                best = m
                break
        return best

    def _parse_memory(self):
        raw = self.raw
        if 9 in self.streams:
            _, rva = self.streams[9]
            if rva + 16 <= len(raw):
                cnt, base_rva = _u64(raw, rva), _u64(raw, rva + 8)
                off = base_rva
                for i in range(min(cnt, 200000)):
                    o = rva + 16 + i * 16
                    if o + 16 > len(raw):
                        break
                    st, sz = _u64(raw, o), _u64(raw, o + 8)
                    if sz > 0 and off + sz <= len(raw):
                        self.mem.add(st, sz, off)
                    off += sz
        if 5 in self.streams:
            _, rva = self.streams[5]
            if rva + 4 <= len(raw):
                n = _u32(raw, rva)
                for i in range(min(n, 100000)):
                    o = rva + 4 + i * 16
                    if o + 16 > len(raw):
                        break
                    st, sz, frva = _u64(raw, o), _u32(raw, o + 8), _u32(raw, o + 12)
                    if sz > 0 and frva + sz <= len(raw):
                        self.mem.add(st, sz, frva)
        self.mem.finalize()

    def _parse_threads(self):
        if 3 not in self.streams:
            return
        _, rva = self.streams[3]
        if rva + 4 > len(self.raw):
            return
        n = _u32(self.raw, rva)
        for i in range(min(n, 1024)):
            to = rva + 4 + i * 48
            if to + 48 > len(self.raw):
                break
            self.threads.append({
                "tid": _u32(self.raw, to),
                "teb": _u64(self.raw, to + 16),
                "stack_start": _u64(self.raw, to + 24),
                "stack_size": _u32(self.raw, to + 32),
                "stack_rva": _u32(self.raw, to + 36),
                "ctx_rva": _u32(self.raw, to + 44),
            })

    def _parse_exception(self):
        if 6 not in self.streams:
            return
        _, rva = self.streams[6]
        if rva + 168 > len(self.raw):
            return
        code = _u32(self.raw, rva + 8)
        nparam = min(_u32(self.raw, rva + 32), 15)
        self.exception = {
            "tid": _u32(self.raw, rva),
            "code": code,
            "flags": _u32(self.raw, rva + 12),
            "address": _u64(self.raw, rva + 24),
            "params": [_u64(self.raw, rva + 40 + 8 * k) for k in range(nparam)],
            # MINIDUMP_LOCATION_DESCRIPTOR: DataSize@160, Rva@164
            "ctx_rva": _u32(self.raw, rva + 164),
        }

    # ------------------------------------------------ 上下文
    def read_context(self, rva):
        """x64 CONTEXT：Rsp@0x98 Rbp@0xA0 Rip@0xF8"""
        raw = self.raw
        if not rva or rva + 0x100 > len(raw):
            return None
        return {"rip": _u64(raw, rva + 0xF8), "rsp": _u64(raw, rva + 0x98),
                "rbp": _u64(raw, rva + 0xA0), "rbx": _u64(raw, rva + 0x90),
                "r12": _u64(raw, rva + 0xD8), "r13": _u64(raw, rva + 0xE0),
                "r14": _u64(raw, rva + 0xE8), "r15": _u64(raw, rva + 0xF0),
                "rcx": _u64(raw, rva + 0x80), "rdx": _u64(raw, rva + 0x88)}

    def crash_thread(self):
        """返回 (thread_dict, context) —— 优先异常线程"""
        tid = (self.exception or {}).get("tid")
        ctx_rva = (self.exception or {}).get("ctx_rva")
        th = None
        if tid:
            for t in self.threads:
                if t["tid"] == tid:
                    th = t
                    break
        if th is None and self.threads:
            th = self.threads[0]
        ctx = self.read_context(ctx_rva or (th or {}).get("ctx_rva") or 0)
        if ctx is None and th:
            ctx = self.read_context(th.get("ctx_rva") or 0)
        return th, ctx


# ---------------------------------------------------------------- HTTPS 出站上下文
_SSL_CTX_CACHE = {}


def https_ssl_context(cfg=None):
    """返回 HTTPS 出站调用可用的 ssl.SSLContext（结果按 (skip, bundle) 缓存）。

    PE/WinRE 等精简系统证书库为空，默认校验必然失败（CERTIFICATE_VERIFY_FAILED）。
    策略（优先级从高到低）：
      1. cfg["tls_skip_verify"]=True → 跳过校验（现场应急，默认关闭）
      2. cfg["tls_ca_bundle"] 指向的 PEM 文件 → 用它
      3. 系统证书库非空 → 系统库（正常 Windows；兼容企业内网自签根）
      4. 随包分发的 certifi CA bundle（PE 兜底）
      5. 都没有 → 默认上下文（失败时调用方有明确提示）
    注意：两个配置键必须在 server.DEFAULT_CONFIG 注册，否则被静默忽略。"""
    cfg = cfg or {}
    skip = bool(cfg.get("tls_skip_verify"))
    bundle = (cfg.get("tls_ca_bundle") or "").strip()
    key = (skip, bundle)
    cached = _SSL_CTX_CACHE.get(key)
    if cached is not None:
        return cached
    import ssl
    if skip:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    elif bundle and os.path.isfile(bundle):
        ctx = ssl.create_default_context(cafile=bundle)
    else:
        ctx = ssl.create_default_context()
        try:
            n = len(ctx.get_ca_certs())
        except Exception:
            n = -1                                  # 平台不支持枚举：保持默认
        if n == 0:                                  # 系统证书库为空（PE/WinRE）
            try:
                import certifi
                ctx = ssl.create_default_context(cafile=certifi.where())
            except Exception:
                pass                                # 无 bundle 可用，保持默认
    _SSL_CTX_CACHE[key] = ctx
    return ctx


def tls_diagnostics(cfg=None):
    """现场排障：当前 HTTPS 出站实际用的是哪套证书（来源/数量/是否跳过校验）。"""
    cfg = cfg or {}
    ctx = https_ssl_context(cfg)
    try:
        n = len(ctx.get_ca_certs())
    except Exception:
        n = -1
    skip = bool(cfg.get("tls_skip_verify"))
    bundle = (cfg.get("tls_ca_bundle") or "").strip()
    if skip:
        src = "跳过校验(tls_skip_verify=true)"
    elif bundle and os.path.isfile(bundle):
        src = "指定文件 tls_ca_bundle"
    elif n > 0:
        src = "系统证书库"
    elif n == 0:
        src = "随包 certifi bundle（系统证书库为空的兜底；若下方证书数仍为 0 说明 bundle 不可用）"
    else:
        src = "默认（系统证书库）"
    return {"来源": src, "证书数": n, "校验": "跳过" if skip else "开启"}


def tls_probe_endpoint(url, timeout=10):
    """连接目标 HTTPS 站点，取回服务端出示证书的概要 + 双上下文校验结果。

    供现场一眼判断是谁在拦截 HTTPS：签发者若不是公共 CA（DigiCert/Microsoft 等），
    就是安全软件/上网代理的自签根；系统库与 certifi 双双通过则问题不在证书层。"""
    import ssl
    import socket
    import tempfile
    try:
        p = urllib.parse.urlparse(url if "//" in url else "https://" + url)
        host, port = p.hostname, p.port or 443
        if not host:
            return {"ok": False, "错误": "URL 无法解析出主机名"}
    except Exception as e:
        return {"ok": False, "错误": "URL 解析失败：%s" % str(e)[:120]}
    out = {"host": host, "port": port, "ok": False}
    try:
        raw_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        raw_ctx.check_hostname = False
        raw_ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as s:
            with raw_ctx.wrap_socket(s, server_hostname=host) as ss:
                der = ss.getpeercert(binary_form=True)
                out["tls_version"] = ss.version() or ""
    except Exception as e:
        out["错误"] = "连接失败：%s" % str(e)[:180]
        return out
    pem = ssl.DER_cert_to_PEM_cert(der)
    tf = None
    try:
        tf = tempfile.NamedTemporaryFile(suffix=".pem", delete=False)
        tf.write(pem.encode("ascii"))
        tf.close()
        d = ssl._ssl._test_decode_cert(tf.name)
        def _flat(dn):   # DN 是 ((('key','val'),), ...) 嵌套结构，先拍平
            out = []
            for rdn in (dn or []):
                for kv in rdn:
                    out.append(kv)
            return out
        out["签发者"] = " / ".join("%s=%s" % kv for kv in _flat(d.get("issuer"))
                                   if kv[0] in ("commonName", "organizationName"))
        out["主题"] = " / ".join("%s=%s" % kv for kv in _flat(d.get("subject"))
                                 if kv[0] == "commonName")
        out["有效期至"] = d.get("notAfter") or ""
    except Exception:
        out["签发者"] = "(解析失败)"
    finally:
        try:
            if tf:
                os.unlink(tf.name)
        except Exception:
            pass
    # 双上下文校验（不做 HTTP 请求，只做 TLS 握手验证）
    def _verify(ctx):
        try:
            with socket.create_connection((host, port), timeout=timeout) as s:
                with ctx.wrap_socket(s, server_hostname=host):
                    return "通过"
        except ssl.SSLCertVerificationError as e:
            return "失败：%s" % str(getattr(e, "verify_message", "") or e)[:150]
        except Exception as e:
            return "失败：%s" % str(e)[:150]
    out["系统证书库校验"] = _verify(ssl.create_default_context())
    try:
        import certifi
        out["certifi bundle 校验"] = _verify(ssl.create_default_context(cafile=certifi.where()))
    except Exception:
        out["certifi bundle 校验"] = "(certifi 不可用)"
    # 判断：签发者是否公共 CA
    _PUBLIC = ("DigiCert", "GlobalSign", "Microsoft", "Amazon", "Google Trust",
               "Sectigo", "GoDaddy", "Let's Encrypt", "Let's Encrypt", "ZeroSSL",
               "Entrust", "Buypass", "SSL.com", "GeoTrust", "Thawte", "RapidSSL",
               "SwissSign", "Izenpe", "TrustAsia", "GDCA", "CFCA", "WoTrus", "vTrus")
    icn = out.get("签发者") or ""
    if icn and icn != "(解析失败)" and not any(c.lower() in icn.lower() for c in _PUBLIC):
        out["判断"] = ("签发者不是公共 CA —— 基本可确定被安全软件/上网代理拦截或内网自签。"
                       "处置：找到该签发者（%s）对应的根证书，导出为 PEM 后在 data\\config.json 设 "
                       "tls_ca_bundle 指向它；可信内网应急可设 tls_skip_verify=true。" % icn)
    elif icn:
        out["判断"] = ("签发者是公共 CA。若校验仍失败：先核对系统时间，再检查系统根证书是否被精简/损坏"
                       "（certifi bundle 校验若为「通过」，直接设 tls_ca_bundle 指向随包 cacert.pem 即可绕开系统库问题）。")
    out["ok"] = True
    return out


# ---------------------------------------------------------------- 符号抓取
_SYM_LOCK = threading.Lock()


class SymbolFetcher(object):
    """按 GUID+Age 从符号服务器取 PDB，带本地缓存"""

    def __init__(self, cache_dir, servers=None, timeout=25, ssl_context=None):
        self.cache_dir = cache_dir
        self.servers = [s for s in (servers or SYM_SERVERS_DEFAULT) if s]
        self.timeout = timeout
        self.ssl_context = ssl_context
        self.downloaded = 0
        self.bytes_used = 0
        self.log = []
        self.miss = []
        self._lock = threading.Lock()

    def get(self, pdb_name, guid, age):
        if not pdb_name or not guid:
            return None
        key = os.path.basename(pdb_name.replace("\\", "/"))
        idx = "%s%X" % (guid, age)
        dst = os.path.join(self.cache_dir, key, idx, key)
        if os.path.isfile(dst) and os.path.getsize(dst) > 1024:
            with self._lock:
                self.log.append({"pdb": key, "状态": "本地缓存命中",
                                 "大小": os.path.getsize(dst)})
            return dst
        with self._lock:
            if self.bytes_used > SYM_TOTAL_BUDGET:
                self.miss.append({"pdb": key, "原因": "已达本次下载总量上限"})
                return None
        q = urllib.parse.quote(key)
        for srv in self.servers:
            url = "%s/%s/%s/%s" % (srv.rstrip("/"), q, idx, q)
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "OpsAgent/2.4"})
                with urllib.request.urlopen(req, timeout=self.timeout,
                                            context=self.ssl_context) as r:
                    clen = int(r.headers.get("Content-Length") or 0)
                    if clen and clen > PDB_MAX_BYTES:
                        with self._lock:
                            self.miss.append({"pdb": key,
                                              "原因": "符号文件过大(%d MB)" % (clen // 1048576)})
                        continue
                    data = r.read(PDB_MAX_BYTES + 1)
                if len(data) < 1024 or len(data) > PDB_MAX_BYTES:
                    with self._lock:
                        self.miss.append({"pdb": key, "原因": "返回内容异常或过大"})
                    continue
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                tmp = dst + ".part"
                with open(tmp, "wb") as f:
                    f.write(data)
                os.replace(tmp, dst)
                with self._lock:
                    self.downloaded += 1
                    self.bytes_used += len(data)
                    self.log.append({"pdb": key, "状态": "已下载", "大小": len(data)})
                return dst
            except Exception as e:
                with self._lock:
                    self.log.append({"pdb": key, "状态": "失败", "原因": str(e)[:120]})
                continue
        with self._lock:
            self.miss.append({"pdb": key,
                              "原因": "符号服务器未提供（多为第三方私有 PDB，需自备符号）"})
        return None


# ---------------------------------------------------------------- 本地镜像
_LOCAL_DIRS = [r"C:\Windows\System32", r"C:\Windows\SysWOW64",
               r"C:\Windows\WinSxS\amd64_microsoft-windows-servicingstack",
               r"C:\Windows"]


class LocalImage(object):
    """本机同名二进制：用于取 .pdata 做精确栈展开，并校验 CodeView 是否匹配"""

    def __init__(self, path):
        self.path = path
        self.ok = False
        try:
            with open(path, "rb") as f:
                self.data = f.read(64 * 1024 * 1024)
        except Exception:
            return
        if len(self.data) < 0x200 or self.data[:2] != b"MZ":
            return
        e_lfanew = _u32(self.data, 0x3C)
        if e_lfanew + 0x18 > len(self.data) or self.data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            return
        nsec = _u16(self.data, e_lfanew + 6)
        opt = e_lfanew + 24
        magic = _u16(self.data, opt)
        if magic != 0x20B:                     # PE32+ only
            return
        self._opt = opt
        self.image_base = _u64(self.data, opt + 24)
        self.size_of_image = _u32(self.data, opt + 56)
        self.pdb_name = ""
        n_dd = _u32(self.data, opt + 108)
        dd_off = opt + 112
        self.exception_dir = (0, 0)
        if n_dd >= 4:
            self.exception_dir = (_u32(self.data, dd_off + 3 * 8), _u32(self.data, dd_off + 3 * 8 + 4))
        debug_rva, debug_size = (0, 0)
        if n_dd >= 7:
            debug_rva = _u32(self.data, dd_off + 6 * 8)
            debug_size = _u32(self.data, dd_off + 6 * 8 + 4)
        secs = []
        so = opt + _u16(self.data, e_lfanew + 20)
        for i in range(nsec):
            o = so + i * 40
            if o + 40 > len(self.data):
                break
            secs.append({"name": self.data[o:o + 8].split(b"\x00", 1)[0].decode("latin-1", "replace"),
                         "vsize": _u32(self.data, o + 8), "rva": _u32(self.data, o + 12),
                         "raw_size": _u32(self.data, o + 16), "raw_ptr": _u32(self.data, o + 20)})
        self.sections = secs

        def rva_off(rva):
            for s in secs:
                if s["rva"] <= rva < s["rva"] + max(s["vsize"], s["raw_size"]):
                    return s["raw_ptr"] + (rva - s["rva"])
            return None

        self._rva_off = rva_off

        self.pdata = []
        if self.exception_dir[0]:
            o = rva_off(self.exception_dir[0])
            if o is not None:
                end = min(len(self.data), o + self.exception_dir[1])
                for k in range(o, end - 11, 12):
                    b, e, u = struct.unpack_from("<III", self.data, k)
                    if b and e > b and u:
                        self.pdata.append((b, e, u))
                self.pdata.sort()
        # CodeView
        self.guid = ""
        self.age = 0
        if debug_rva:
            o = rva_off(debug_rva)
            if o is not None:
                for k in range(o, min(len(self.data) - 27, o + max(debug_size, 28)), 28):
                    if _u32(self.data, k + 12) != 2:      # IMAGE_DEBUG_TYPE_CODEVIEW
                        continue
                    p = rva_off(_u32(self.data, k + 24))
                    if p is None or p + 24 > len(self.data):
                        continue
                    if self.data[p:p + 4] != b"RSDS":
                        continue
                    self.guid = "%08X%04X%04X%s" % (
                        _u32(self.data, p + 4), _u16(self.data, p + 8), _u16(self.data, p + 10),
                        self.data[p + 12:p + 20].hex().upper())
                    self.age = _u32(self.data, p + 20)
                    tail = self.data[p + 24:p + 24 + 300]
                    self.pdb_name = os.path.basename(
                        tail.split(b"\x00", 1)[0].decode("latin-1", "replace").replace("\\", "/"))
                    break
        self.ok = True


class LocalPdb(object):
    """把「本机镜像的 .pdata/.xdata」包装成和 Pdb 一样的 frame_size 接口。

    注意：x64 的 UNWIND_INFO 不一定在独立的 .xdata 节里（链接器常把它并进 .rdata），
    所以这里不假设节名，而是把 UNWIND_INFO 的 RVA 直接映射到文件偏移来读。
    """

    def __init__(self, img):
        self.img = img
        self.pdata = img.pdata
        self.data = img.data
        self._secs = img.sections

    def _rva_off(self, rva):
        for s in self._secs:
            if s["rva"] <= rva < s["rva"] + max(s["vsize"], s["raw_size"]):
                return s["raw_ptr"] + (rva - s["rva"])
        return None

    def has_pdata(self):
        return bool(self.pdata)

    def public_count(self):
        return 0

    def symbolize_rva(self, rva, max_disp=0x20000):
        return None

    def code_ranges(self):
        out = []
        for s in self._secs:
            end = s["rva"] + max(s["vsize"], s["raw_size"])
            if s["name"] in (".text", "PAGE", "RT", "fothk") or (end > s["rva"] and
                                                                s["raw_size"] == 0):
                out.append((s["rva"], end, s["name"]))
        return out

    def in_code(self, rva):
        for a, b, _n in self.code_ranges():
            if a <= rva < b:
                return True
        return False

    def find_function(self, rva):
        pd = self.pdata
        lo, hi = 0, len(pd) - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            b, e, u = pd[mid]
            if rva < b:
                hi = mid - 1
            elif rva >= e:
                lo = mid + 1
            else:
                return (b, e, u)
        return None

    def unwind_info(self, unwind_rva):
        o = self._rva_off(unwind_rva)
        if o is None:
            return None
        d = self.data
        if o + 4 > len(d):
            return None
        b0, prolog, ncodes, b3 = d[o], d[o + 1], d[o + 2], d[o + 3]
        flags = (b0 >> 3) & 0x1F
        if o + 4 + ncodes * 2 > len(d):
            return None
        codes = []
        for i in range(ncodes):
            co = o + 4 + i * 2
            op, sub = d[co + 1] & 0xF, (d[co + 1] >> 4) & 0xF
            codes.append({"offset": d[co], "op": op, "info": sub,
                          "slot": o + 4 + (i + 1) * 2})   # 绝对文件偏移
        chained = 0
        if flags & 0x4:
            end = o + 4 + ((ncodes + 1) // 2) * 2
            if end + 12 <= len(d):
                _cb, _ce, cu = struct.unpack_from("<III", d, end)
                chained = cu
        return {"version": b0 & 7, "flags": flags, "prolog": prolog, "codes": codes,
                "frame_reg": b3 & 0xF, "frame_off": (b3 >> 4) & 0xF, "chained": chained,
                "data": d, "base": 0}

    def frame_size(self, rva):
        rf = self.find_function(rva)
        if not rf:
            return None
        begin, _e, unwind_rva = rf
        rip_off = rva - begin
        total, trust = 0, True
        for _h in range(8):
            info = self.unwind_info(unwind_rva)
            if not info:
                return None
            data = info["data"]
            reached = rip_off >= info["prolog"]
            for c in info["codes"]:
                if not reached and c["offset"] > rip_off:
                    continue
                op, sub = c["op"], c["info"]
                if op == 0:
                    total += 8
                elif op == 1:
                    total += _u16(data, c["slot"]) * 8 if sub == 0 else _u32(data, c["slot"])
                elif op == 2:
                    total += (sub + 1) * 8
                elif op == 3:
                    trust = False
                elif op == 10:
                    total += 40 if sub == 0 else 48
            if info["flags"] & 0x4 and info["chained"]:
                unwind_rva = info["chained"]
                continue
            return (total, trust)
        return (total, False)


def find_local_image(module):
    """在本机找与转储模块同名且 CodeView 一致的二进制"""
    name = os.path.basename((module.get("path") or module.get("name") or "").replace("/", "\\"))
    if not name:
        return None
    for d in _LOCAL_DIRS:
        p = os.path.join(d, name)
        if not os.path.isfile(p):
            continue
        img = LocalImage(p)
        if not img.ok:
            continue
        if module.get("guid") and img.guid and img.guid != module["guid"]:
            continue
        return img
    return None


# ---------------------------------------------------------------- 栈回溯
class StackAnalyzer(object):
    """从 minidump 还原带符号调用栈。

    两阶段：
      A. 用模块基址区间做一次宽松扫描，摸清栈上涉及哪些模块
      B. 只对这些模块取符号（本机镜像优先，其次符号服务器），再做正式回溯：
         有 .pdata 的走 x64 精确展开，没有的退回节表约束的栈扫描
    """

    def __init__(self, dump, fetcher, use_local=True, deadline_sec=None, max_modules=None):
        self.dump = dump
        self.fetcher = fetcher
        self.use_local = use_local
        self.deadline_sec = deadline_sec or SYM_DEADLINE
        self.max_modules = max_modules or MAX_SYMBOL_MODULES
        self.mods = {}            # 模块名(小写) -> {"m":模块, "pdb":Pdb, "img":LocalPdb, "来源":str}
        self.notes = []

    # -------------------------------------------------- 读取
    def read_u64(self, addr):
        b = self.dump.mem.read(self.dump.raw, addr, 8)
        return struct.unpack("<Q", b)[0] if b else None

    def in_module(self, addr):
        return self.dump.module_of(addr)

    # -------------------------------------------------- 符号装载
    def load_symbols(self, module_names, local_only=False):
        """本机镜像优先（可给出 .pdata 做精确展开），PDB 从符号服务器并行拉取"""
        names = [n for n in module_names[:self.max_modules] if n.lower() not in self.mods]
        todo = []
        by_lower = {m["name"].lower(): m for m in self.dump.modules}
        for nm in names:
            mod = by_lower.get(nm.lower())
            if mod:
                todo.append(mod)

        picked = {}
        for mod in todo:
            ent = {"m": mod, "pdb": None, "img": None, "来源": []}
            if self.use_local:
                img = find_local_image(mod)
                if img:
                    ent["img"] = LocalPdb(img)
                    ent["来源"].append("本机同名二进制 .pdata（用于精确展开）")
            self.mods[mod["name"].lower()] = ent
            picked[mod["name"]] = ent

        if local_only:
            return
        deadline = time.time() + self.deadline_sec
        jobs = [m for m in todo if time.time() < deadline]

        def _fetch(mod):
            try:
                return mod, self.fetcher.get(mod.get("pdb"), mod.get("guid"), mod.get("age"))
            except Exception:
                return mod, None

        if jobs:
            try:
                from concurrent.futures import ThreadPoolExecutor
                with ThreadPoolExecutor(max_workers=6) as ex:
                    results = list(ex.map(_fetch, jobs))
            except Exception:
                results = [_fetch(m) for m in jobs]
            for mod, path in results:
                ent = picked.get(mod["name"])
                if not ent or not path or not _pdbmod:
                    continue
                try:
                    ent["pdb"] = _pdbmod.Pdb(path)
                    ent["来源"].append("符号服务器 PDB（%d 个公共符号）"
                                      % ent["pdb"].public_count())
                except Exception as e:
                    self.notes.append("%s 符号解析失败：%s" % (mod["name"], str(e)[:100]))

    def sym_list(self):
        return self.mods

    def expander(self, module_name):
        """返回能提供 frame_size 的对象（优先带 .pdata 的）"""
        e = self.mods.get((module_name or "").lower())
        if not e:
            return None
        if e.get("img") and e["img"].has_pdata():
            return e["img"]
        if e.get("pdb") and e["pdb"].has_pdata():
            return e["pdb"]
        return None

    def namer(self, module_name):
        e = self.mods.get((module_name or "").lower())
        return (e or {}).get("pdb")

    def code_checker(self, module_name):
        e = self.mods.get((module_name or "").lower())
        if not e:
            return None
        for k in ("pdb", "img"):
            o = e.get(k)
            if o and getattr(o, "code_ranges", None) and o.code_ranges():
                return o
        return None

    # -------------------------------------------------- 符号化
    def symbolize(self, addr):
        m = self.dump.module_of(addr)
        if not m:
            return {"地址": _hex(addr), "模块": "", "符号": "（不在任何已加载模块区间内）",
                    "rva": ""}
        rva = addr - m["base"]
        out = {"地址": _hex(addr), "模块": m["name"], "rva": _hex(rva) + "(%s)" % m["name"]}
        p = self.namer(m["name"])
        if p:
            r = p.symbolize_rva(rva)
            if r:
                out["符号"] = "%s!%s+0x%X" % (m["name"], r[0], r[1]) if r[1] else \
                    "%s!%s" % (m["name"], r[0])
                return out
        e = self.mods.get(m["name"].lower()) or {}
        if e.get("pdb"):
            out["符号"] = "%s+0x%X（该偏移未命中公共符号）" % (m["name"], rva)
        elif e.get("img"):
            out["符号"] = "%s+0x%X（本机镜像可展开但无符号名）" % (m["name"], rva)
        else:
            out["符号"] = "%s+0x%X（未取得该模块符号）" % (m["name"], rva)
        return out

    # -------------------------------------------------- 精确展开
    def precise_walk(self, rip, rsp, stack_start, stack_size):
        frames = []
        cur_rip, cur_rsp = rip, rsp
        hi = stack_start + stack_size if stack_start else 0
        for _i in range(64):
            m = self.dump.module_of(cur_rip)
            if not m:
                break
            ex = self.expander(m["name"])
            if not ex:
                break
            try:
                fs = ex.frame_size(cur_rip - m["base"])
            except Exception:
                break
            if not fs or fs[0] <= 0 or fs[0] > 0x40000:
                break
            if hi and cur_rsp + fs[0] + 8 > hi + 0x1000:
                break
            ret = self.read_u64(cur_rsp + fs[0])
            frames.append({"rip": cur_rip, "rsp": cur_rsp, "帧内偏移": cur_rip - m["base"]})
            if not ret or not self.dump.module_of(ret):
                break
            cur_rip, cur_rsp = ret, cur_rsp + fs[0] + 8
        return frames

    # -------------------------------------------------- 扫描
    def scan_candidates(self, rsp, stack_start, stack_size, limit=200):
        hi = stack_start + stack_size if stack_start else rsp + 0x100000
        end = min(hi, rsp + 0x40000)
        cands = []
        a = rsp
        while a + 8 <= end and len(cands) < limit:
            v = self.read_u64(a)
            if v:
                m = self.dump.module_of(v)
                if m and not (m["base"] <= a < m["base"] + m["size"]):
                    cands.append({"stack_addr": a, "value": v, "module": m["name"]})
            a += 8
        return cands

    # -------------------------------------------------- 主流程
    def run(self, max_frames=24):
        d = self.dump
        th, ctx = d.crash_thread()
        if not ctx:
            return {"错误": "转储里没有可用的线程上下文，无法还原调用栈",
                    "说明": "该转储可能只包含内存而不含线程快照。"}
        stack_start = (th or {}).get("stack_start") or 0
        stack_size = (th or {}).get("stack_size") or 0
        rip, rsp = ctx["rip"], ctx["rsp"]
        # 上下文里的 Rip 偶尔为空（部分 dump 类型不保存），退回异常记录里的地址
        if not rip or not d.module_of(rip):
            ea = (d.exception or {}).get("address") or 0
            if ea and d.module_of(ea):
                rip = ea
                self.notes.append("线程上下文里的 Rip 不可用，已改用异常记录中的异常地址作为第 0 帧")
        if not rsp:
            self.notes.append("线程上下文里没有 Rsp，无法做栈扫描，仅能给出异常地址")
            fr = []
            if rip:
                f0 = self.symbolize(rip)
                f0["序号"] = 0
                f0["帧来源"] = "异常记录地址（精确）"
                fr.append(f0)
            return {"调用栈": fr,
                    "回溯方式": "仅有异常地址（转储未保存线程栈指针）",
                    "精确展开帧数": 0,
                    "崩溃线程": {"线程ID": (th or {}).get("tid"), "Rip": _hex(rip),
                             "Rsp": _hex(0)},
                    "涉及模块": [d.module_of(rip)["name"]] if d.module_of(rip) else []}

        # A. 先摸清栈上涉及哪些模块
        cands = self.scan_candidates(rsp, stack_start, stack_size)
        counter = collections.Counter()
        if d.module_of(rip):
            counter[d.module_of(rip)["name"]] += 100
        for c in cands:
            counter[c["module"]] += 1
        mod_order = [n for n, _c in counter.most_common(MAX_SYMBOL_MODULES)]

        # B. 取符号
        self.load_symbols(mod_order)

        # C. 正式回溯：优先精确展开
        precise = self.precise_walk(rip, rsp, stack_start, stack_size)
        use_precise = len(precise) >= 3
        frames = []
        if use_precise:
            frames = [{"rip": f["rip"], "来源": "x64 精确展开"}
                      for f in precise]
        else:
            frames = [{"rip": rip, "来源": "异常上下文（精确：异常指令地址）"}]
            # 扫描：只看落在"代码段"里的候选，且同一地址只保留一次
            seen = {rip}
            for c in cands:
                m = d.module_of(c["value"])
                chk = self.code_checker(m["name"]) if m else None
                if chk is not None:
                    if not chk.in_code(c["value"] - m["base"]):
                        continue
                if c["value"] in seen:
                    continue
                seen.add(c["value"])
                frames.append({"rip": c["value"], "来源": "栈扫描（近似：由栈上的返回地址推断）"})
                if len(frames) >= max_frames:
                    break

        out_frames = []
        for i, f in enumerate(frames[:max_frames]):
            s = self.symbolize(f["rip"])
            s["序号"] = i
            s["帧来源"] = f["来源"]
            out_frames.append(s)

        used_precise = sum(1 for f in out_frames if "精确展开" in f["帧来源"])
        return {
            "调用栈": out_frames,
            "回溯方式": ("x64 精确展开（基于同名二进制的 .pdata unwind 表）"
                       if use_precise else
                       "栈扫描（转储与符号中都没有 .pdata，帧序为近似推断）"),
            "精确展开帧数": used_precise,
            "崩溃线程": {
                "线程ID": (th or {}).get("tid"),
                "Rip": _hex(rip), "Rsp": _hex(rsp), "Rbp": _hex(ctx.get("rbp", 0)),
                "栈区间": ("%s ~ %s" % (_hex(stack_start), _hex(stack_start + stack_size)))
                          if stack_start else "",
            },
            "涉及模块": mod_order,
        }


# ---------------------------------------------------------------- 对外入口
def default_cache_dir(base_dir):
    d = os.path.join(base_dir, "symbols")
    return d


def analyze_dump_file(path, cfg=None, base_dir=None):
    """解析一个转储文件并还原带符号调用栈。返回结构化 dict。"""
    cfg = cfg or {}
    with open(path, "rb") as f:
        head = f.read(16)
    cache_dir = cfg.get("symbol_cache_dir") or default_cache_dir(base_dir or os.path.dirname(path))
    servers = cfg.get("symbol_servers") or SYM_SERVERS_DEFAULT
    if isinstance(servers, str):
        servers = [s.strip() for s in servers.split(";") if s.strip()]
    fetcher = SymbolFetcher(cache_dir, servers, timeout=int(cfg.get("symbol_timeout_sec") or 25),
                            ssl_context=https_ssl_context(cfg))
    use_local = bool(cfg.get("use_local_images", True))

    if head[:4] == b"PAGE":
        try:
            from kdump import KernelDump
        except Exception as e:
            return {"错误": "内核转储分析模块不可用：%s" % e}
        kd = KernelDump(head, path, fetcher, cache_dir, use_local)
        return kd.analyze()

    raw = open(path, "rb").read()
    if raw[:4] != b"MDMP":
        return {"错误": "不是可识别的转储格式（既非 MDMP 也非 PAGEDUMP）"}
    d = MiniDump(raw)
    an = StackAnalyzer(d, fetcher, use_local,
                       deadline_sec=cfg.get("symbol_deadline_sec"),
                       max_modules=cfg.get("symbol_max_modules"))
    res = an.run()
    # 补充通用信息
    exc = d.exception or {}
    res["转储类型"] = "用户态小型转储 (MDMP)"
    res["模块数"] = len(d.modules)
    res["含内存区间"] = len(d.mem.ranges)
    res["线程数"] = len(d.threads)
    res["系统"] = d.sysinfo
    if exc:
        res["异常"] = {
            "异常代码": _hex(exc.get("code", 0), 8) +
                      ("  " + EXC_CODE_NAMES[exc["code"]] if exc.get("code") in EXC_CODE_NAMES else ""),
            "异常地址": _hex(exc.get("address", 0)),
            "参数": [_hex(p) for p in exc.get("params", [])],
        }
    # 符号状态
    loaded, missing = [], []
    for nm, e in an.mods.items():
        d_ = {"模块": e["m"]["name"], "来源": e["来源"] or ["（未取得符号）"]}
        if e.get("pdb"):
            d_["公共符号数"] = e["pdb"].public_count()
            d_["含展开表(.pdata)"] = e["pdb"].has_pdata()
        if e.get("img"):
            d_["本机镜像"] = e["img"].img.path
        (loaded if (e.get("pdb") or e.get("img")) else missing).append(d_)
    res["符号状态"] = {
        "已装载": loaded,
        "未取得符号": missing,
        "符号缓存目录": cache_dir,
        "本次下载": {"文件数": fetcher.downloaded, "字节": fetcher.bytes_used},
        "下载明细": fetcher.log[:40],
        "缺失明细": fetcher.miss[:40],
    }
    if an.notes:
        res["符号提示"] = an.notes
    return res

