# -*- coding: utf-8 -*-
"""OpsAgent 回归测试（无第三方依赖，托管 Python 直接运行）

用法:
    python tests/test_regression.py            # 全部
    python tests/test_regression.py whitelist  # 只跑白名单
    python tests/test_regression.py symbols    # 只跑符号化（样本缺失自动跳过）

覆盖:
1. 只读白名单 check_command_allowed：多词首命令、逐管道段校验、禁写重定向、禁方法调用
2. 转储符号化（异步路径）：ingest(sym_pending) → finalize_symbols 回写 → 关键断言
   （需要真实样本 dmp；找不到样本时 SKIPP，不算失败）
"""
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)                 # OpsAgent/
PROJ = os.path.dirname(ROOT)                 # 工作区根
sys.path.insert(0, ROOT)

import server                                # noqa: E402
import ingest as _ing                        # noqa: E402
import kb as _kb                             # noqa: E402

try:
    import webengine                          # noqa: E402
except Exception:
    webengine = None

FAILS = []
SKIPS = []


def check(name, cond, detail=""):
    if cond:
        print("  PASS  %s" % name)
    else:
        print("  FAIL  %s  %s" % (name, detail))
        FAILS.append(name + ("  " + detail if detail else ""))


# ---------------------------------------------------------------- 1) 白名单
def test_whitelist():
    print("[whitelist] check_command_allowed")
    allow = [
        "reg query HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion /v ProgramFilesDir",
        "netsh wlan show interfaces",
        "netsh advfirewall show allprofiles",
        "netsh winhttp show proxy",
        "pnputil /enum-drivers",
        "w32tm /query /status",
        "openfiles /query /fo table",
        "Get-Process | Select-Object -First 3",
        "Get-WinEvent -FilterHashtable @{LogName='System'; Id=41} -MaxEvents 5",
        "Get-Process | Where-Object { $_.Name -eq 'x' } | Select-Object -First 5",
        "Get-Service | Where-Object {$_.Status -eq 'Running'} | Measure-Object",
        "Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version",
        "ipconfig /all",
        "Get-Content C:\\Windows\\WindowsUpdate.log -Tail 50",
        "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'",
        "Get-Process | Sort-Object CPU -Descending | Select-Object -First 10",
        "wevtutil qe Application /c:5 /f:text /rd:true",
        "findstr /s /i \"hello|world\" C:\\logs\\*.log",
        "tasklist /svc",
        "Get-MpComputerStatus",
        "ping -n 2 192.168.1.1",
        "nslookup www.qq.com",
        "Get-Content C:\\x.log | findstr /i \"error\"",
        "Get-ChildItem C:\\inetpub\\logs | Sort-Object Length -Descending | Select-Object -First 5 Name, Length",
        "powercfg /list",
        "driverquery /v /fo csv",
        # 只读组合：逐段校验后放行是预期行为
        "Get-Variable x",            # 只读变量；赋值($x=)已被 FORBIDDEN_PATTERNS 禁止
        "Get-Date || Get-Location",  # 失败衔接，两段均只读
    ]
    deny = [
        "pnputil /enum-drivers /delete-driver oem5",
        "Get-ChildItem | ForEach-Object { [IO.File]::Delete($_.FullName) }",
        "Get-ChildItem C:\\ | % { $_.Delete() }",
        "Get-Process | % { $_.Kill() }",
        "Get-ChildItem | % { Remove-Item $_ }",
        "Get-Process; Stop-Process -Name notepad",
        "Get-Date & calc.exe",
        "powercfg /batteryreport /output C:\\x.html",
        "Get-Process | Where-Object { $_.Kill() }",
        ". { Remove-Item C:\\x }",
        "Remove-Item C:\\x",
        "Get-Content C:\\x | Set-Content C:\\y",
        "Get-Content C:\\x | Out-File C:\\y",
        "Get-Process -Name x | Stop-Process",
        "query user; net user admin Pass123 /add",
        "Get-ChildItem C:\\ > C:\\out.txt",
        "Get-ChildItem C:\\ >> C:\\out.txt",
        "Get-Process; reg add HKLM\\x /v y /d 1",
        "Invoke-Expression 'calc'",
        "Get-Content a.txt; Start-Process calc",
    ]
    for c in allow:
        ok, why = server.check_command_allowed(c)
        check("允许: " + c[:60], ok, "被拒: " + why)
    for c in deny:
        ok, why = server.check_command_allowed(c)
        check("拒绝: " + c[:60], not ok, "被放行!")


# ---------------------------------------------------------------- 2) 符号化
def _find_sample(patterns):
    for base in (ROOT, os.path.join(PROJ, "OpsAgent-USB")):
        up = os.path.join(base, "sessions", "uploads")
        if not os.path.isdir(up):
            continue
        for fn in sorted(os.listdir(up)):
            for pat in patterns:
                if pat in fn.lower():
                    return os.path.join(up, fn)
    return None


def test_symbols():
    print("[symbols] 异步符号化链路（真实样本）")
    kern = _find_sample(["091326-27828-01", "pagedump", "memory.dmp"])
    if not kern:
        SKIPS.append("symbols: 无内核转储样本，跳过")
        print("  SKIP  找不到内核转储样本（sessions/uploads/*.dmp）")
        return

    cfg = dict(server.load_config())
    cfg["symbol_cache_dir"] = server.resolve_symbol_cache(cfg)
    cfg["symbolize_async"] = True

    tmpd = tempfile.mkdtemp(prefix="opsagent_reg_")
    try:
        saved = "regtest__sample.dmp"
        dst = os.path.join(tmpd, saved)
        shutil.copyfile(kern, dst)

        # 2a) 异步 ingest：秒回 + 占位
        t0 = time.time()
        ing = _ing.ingest(dst, "sample.dmp", tmpd, saved, cfg)
        dt = time.time() - t0
        check("异步 ingest 秒回 (<5s)", dt < 5, "耗时 %.1fs" % dt)
        check("sym_pending 标记", bool(ing.get("sym_pending")))
        norm_path = os.path.join(tmpd, saved + ".norm.json")
        with io.open(norm_path, "r", encoding="utf-8-sig") as f:
            info = json.load(f)
        check("占位字段「后台分析中」",
              (info.get("符号化调用栈") or {}).get("状态") == "后台分析中")
        check("brief 标注后台进行中", "符号化后台进行中" in ing.get("brief", ""))

        # 2b) finalize_symbols：回写 + 内容断言
        sym, summary = _ing.finalize_symbols(norm_path, dst, tmpd, cfg)
        with io.open(norm_path, "r", encoding="utf-8-sig") as f:
            info = json.load(f)
        keys = list(info.keys())
        check("回写后 关键结论 排第 1", keys and keys[0] == "关键结论", str(keys[:4]))
        check("回写后 符号化调用栈 排第 2", len(keys) > 1 and keys[1] == "符号化调用栈", str(keys[:4]))
        check("占位已被替换为最终结果",
              (info.get("符号化调用栈") or {}).get("状态") != "后台分析中")
        kres = (info.get("符号化调用栈") or {}).get("符号化结果") or []
        check("内核出错函数符号化 (ExAllocateHeapPool)",
              any("ExAllocateHeapPool" in (d.get("符号") or "") for d in kres),
              "符号化结果 %d 条" % len(kres))
        anchor = ((info.get("符号化调用栈") or {}).get("内核基址") or {}).get("锚点校验", "")
        check("KernBase 锚点校验存在且一致", "一致" in anchor, anchor[:60])
        check("关键结论已前置符号化行", "【内核地址符号化】" in (info.get("关键结论") or ""))
        check("meta 摘要含关键地址", "ExAllocateHeapPool" in json.dumps(summary, ensure_ascii=False))

        # 2c) sym_facts / _sym_summary 降级路径
        deg = {"说明": "配置里关闭了转储符号化"}
        check("sym_facts 降级提示", _ing.sym_facts(deg) == ["符号化调用栈: 配置里关闭了转储符号化"])
        check("_sym_summary 降级", _ing._sym_summary(deg).get("状态") == "配置里关闭了转储符号化")
        check("sym_facts 空值", _ing.sym_facts(None) == [])
    finally:
        shutil.rmtree(tmpd, ignore_errors=True)


def test_ingest_text_regression():
    print("[ingest] 非转储文件不受异步开关影响")
    tmpd = tempfile.mkdtemp(prefix="opsagent_reg_txt_")
    try:
        saved = "regtest__plain.log"
        p = os.path.join(tmpd, saved)
        with io.open(p, "w", encoding="utf-8") as f:
            f.write("2026-09-21 10:00:01 ERROR service foo failed rc=1\n" * 100)
        cfg = dict(server.load_config())
        cfg["symbolize_async"] = True
        ing = _ing.ingest(p, "plain.log", tmpd, saved, cfg)
        check("普通日志仍解析为文本", ing.get("norm_kind") == "text" and not ing.get("sym_pending"))
    finally:
        shutil.rmtree(tmpd, ignore_errors=True)


# ---------------------------------------------------------------- 3) 知识库
def test_kb():
    print("[kb] 知识库引擎（检索 / 沉淀 / 召回）")
    if _kb is None:
        SKIPS.append("kb: 模块不可用")
        return
    # 正式知识目录（随包分发的 docs 必须可检索）
    _kb.init_kb(ROOT)
    st = _kb.kb_stats()
    check("预置知识文档已就位 (>=8)", st.get("知识文档", 0) >= 8, str(st))

    r = _kb.kb_search("0x3B SYSTEM_SERVICE_EXCEPTION")
    check("停止码检索命中停止码速查", "蓝屏停止码" in r)
    r = _kb.kb_search("事件 41 Kernel-Power 掉电")
    check("事件ID检索命中事件速查", "事件 ID" in r)
    r = _kb.kb_search("ESET DLP 管控")
    check("管控环境可检索", "企业管控" in r)
    r = _kb.kb_search("完全不存在的词组xyzzy")
    check("无命中时给出引导", "没有命中" in r)

    # 沉淀→召回（临时目录，不污染正式案例库）
    import shutil as _sh
    import tempfile as _tf
    tmp = _tf.mkdtemp(prefix="kbreg_")
    try:
        _kb.init_kb(tmp)
        p, msg = _kb.kb_save({
            "title": "回归测试案例——USB 掉线",
            "symptom": "移动盘时断时连", "root_cause": "USB 选择性暂停",
            "actions": "改电源计划（人工）", "keywords": "usb, 掉线, 选择性暂停",
            "category": "外设"})
        check("kb_save 返回路径", bool(p) and os.path.isfile(p), msg)
        check("kb_save 无 title 被拒", _kb.kb_save({})[0] is None)
        r = _kb.kb_search("usb 掉线 选择性暂停", scope="cases")
        check("沉淀案例可召回", "回归测试案例" in r)
        r2 = _kb.kb_search("usb 掉线", scope="docs")
        check("scope=docs 不召回案例", "回归测试案例" not in r2)
    finally:
        _sh.rmtree(tmp, ignore_errors=True)
        _kb.init_kb(ROOT)


# ---------------------------------------------------------------- main
# ---------------------------------------------------------------- 5) 图片多模态 + 写操作确认
def test_vision_and_write_confirm():
    print("[vision+confirm] _to_api_messages / tool_request_write")
    import base64
    # 多模态转换：造一张 1x1 png
    png = base64.b64decode(
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==")
    server.ensure_session_dirs()
    saved = "regtest__img.png"
    with open(os.path.join(server.UPLOADS_DIR, saved), "wb") as f:
        f.write(png)
    try:
        hist = [{"role": "user", "content": "看图", "imgs": [saved]},
                {"role": "assistant", "content": "ok"}]
        mm = server._to_api_messages(hist, vision_ok=True)
        c0 = mm[0]["content"]
        check("vision: 多模态 content 数组",
              isinstance(c0, list) and c0[0]["type"] == "text"
              and c0[1]["type"] == "image_url"
              and c0[1]["image_url"]["url"].startswith("data:image/png;base64,"))
        mm2 = server._to_api_messages(hist, vision_ok=False)
        check("vision: 降级为纯文本", isinstance(mm2[0]["content"], str))
        mm3 = server._to_api_messages([{"role": "user", "content": "x", "imgs": ["不存在.png"]}])
        check("vision: 图片缺失不崩溃", isinstance(mm3[0]["content"], str))
    finally:
        try:
            os.remove(os.path.join(server.UPLOADS_DIR, saved))
        except OSError:
            pass

    cfg = dict(server.load_config())
    r, a = server.tool_request_write(
        {"command": "Remove-Item $env:TEMP\\regtest_tmp.log -Force",
         "purpose": "回归测试"}, cfg, "regtest")
    check("confirm: 正常登记待确认",
          isinstance(a, list) and bool(a) and a[0]["command"].startswith("Remove-Item"))
    if a:
        _act = server.register_pending_steps(a, "regtest", cfg)
        server.PENDING_ACTIONS.pop(_act["id"], None)

    r, a = server.tool_request_write({"command": "format D: /q", "purpose": "x"}, cfg, "regtest")
    check("confirm: 高危命令硬拒绝", a is None and "高危" in r)

    cfg2 = dict(cfg)
    cfg2["allow_write_with_confirm"] = False
    r, a = server.tool_request_write({"command": "echo x", "purpose": "x"}, cfg2, "regtest")
    check("confirm: 开关关闭一律拒绝", a is None and "已关闭" in r)


# ---------------------------------------------------------------- 6) 本机文件直读
def test_read_local():
    print("[read_local] tool_read_local 挂载 / 续读 / 目录 / 容错")
    import tempfile as _tf
    import shutil as _sh
    cfg = dict(server.load_config())
    sid = "regtest_local"
    uploads = []
    budget = {"used": 0, "cap": 200000}
    tmpdir = _tf.mkdtemp(prefix="opsagent_reglocal_")
    try:
        # 目录列表
        sub = os.path.join(tmpdir, "子目录")
        os.makedirs(sub, exist_ok=True)
        log_path = os.path.join(tmpdir, "app.log")
        with open(log_path, "w", encoding="utf-8") as f:
            f.write("2026-09-21 10:00:01 INFO start\n" * 5 + "2026-09-21 10:00:05 ERROR disk failure\n")
        r = server.tool_read_local({"path": tmpdir}, cfg, sid, uploads, budget)
        check("local: 目录列出内容", "【目录列表】" in r and "app.log" in r and "子目录" in r)

        # 挂载文本文件（路径带正斜杠 + 引号，测路径规整）
        r = server.tool_read_local({"path": '"%s"' % log_path.replace("\\", "/")},
                                   cfg, sid, uploads, budget)
        check("local: 挂载成功并返回内容",
              "【已挂载本机文件】" in r and "ERROR disk failure" in r)
        check("local: uploads 增加一条 local_path 证据",
              len(uploads) == 1 and uploads[0].get("local_path", "").lower() == log_path.lower())

        # 挂载后用 read_upload 续读
        r2 = server.tool_read_upload({"filename": "app.log", "search": "ERROR"},
                                     cfg, uploads, budget)
        check("local: read_upload 可续读挂载件", "ERROR disk failure" in r2)

        # 重复挂载 → 续读不重复
        r3 = server.tool_read_local({"path": log_path}, cfg, sid, uploads, budget)
        check("local: 重复挂载直接续读", "已挂载" in r3 and len(uploads) == 1)

        # _load_evidence 走 local_path 原位读取（norm 丢失时的回落路径）
        entry = {"filename": "raw.log", "saved": sid + "__raw.log", "size": 10,
                 "local_path": log_path, "norm": "", "norm_kind": "text"}
        body, isj, src = server._load_evidence(entry)
        check("local: _load_evidence 读原位文件", body is not None and "disk failure" in body)

        # 不存在的路径
        r4 = server.tool_read_local({"path": tmpdir + r"\\不存在.dmp"}, cfg, sid, uploads, budget)
        check("local: 不存在路径报错", "文件不存在" in r4)

        # 只给文件名 → 匹配到已挂载证据并续读
        r5 = server.tool_read_local({"path": "app.log"}, cfg, sid, uploads, budget)
        check("local: 只给文件名匹配已挂载证据", "匹配到当前任务里的证据" in r5
              and "ERROR disk failure" in r5 and len(uploads) == 1)
    finally:
        for fn in os.listdir(server.UPLOADS_DIR):
            if fn.startswith(sid + "__"):
                try:
                    os.remove(os.path.join(server.UPLOADS_DIR, fn))
                except OSError:
                    pass
        _sh.rmtree(tmpdir, ignore_errors=True)
        sp = server._session_path(sid)
        if sp and os.path.isfile(sp):
            os.remove(sp)


# ---------------------------------------------------------------- 7) 手机扫码上传
def test_mobile_upload():
    print("[mobile] 配对码 / 路由校验 / do_upload 复用")
    cfg = dict(server.load_config())
    sid = "regtest_mobile"
    key, exp = server.mobile_pair_key(sid)
    check("mobile: 配对码生成（30min 有效）", bool(key) and exp > time.time())
    check("mobile: 配对码校验通过", server.mobile_check(sid, key))
    check("mobile: 错误配对码拒绝", not server.mobile_check(sid, "00000000"))
    check("mobile: 未配对任务拒绝", not server.mobile_check("regtest_none", key))

    # 不起 socket，直接构造实例测路由解析
    inst = object.__new__(server.MobileHandler)
    inst.path = "/m/%s?k=%s" % (sid, key)
    check("mobile: GET 上传页路由", inst._route() == (sid, "page", key))
    inst.path = "/m/%s/upload" % sid
    check("mobile: POST 上传接口路由", inst._route() == (sid, "upload", ""))
    inst.path = "/api/chat"
    check("mobile: 非 /m/ 路径不解析", inst._route() is None)
    inst.path = "/m/bad sid!?k=%s" % key
    check("mobile: 非法 sid 拒绝", inst._route() is None)

    # do_upload（与桌面 /api/upload 共用）：传一个小日志
    entry, note = server.do_upload(sid, "m_upload.log", "mobile test ERROR disk full\n".encode("utf-8"))
    check("mobile: do_upload 落库并解析", entry["kind_label"] == "文本日志" and "已上传证据文件" in note)
    s = server.load_session(sid)
    check("mobile: 会话持久化证据条目", any(u["saved"] == entry["saved"] for u in s["uploads"]))
    r3 = server.tool_read_upload({"filename": "m_upload.log", "search": "ERROR"},
                                 cfg, s["uploads"], {"used": 0, "cap": 100000})
    check("mobile: 传完即可 read_upload 续读", "disk full" in r3)

    # 二维码 SVG（qrcode 库可用时）
    svg = server._qr_svg("http://192.168.1.5:8766/m/x?k=1")
    check("mobile: 二维码可生成或可降级", svg == "" or "<svg" in svg or svg.startswith("<?xml"))

    for fn in os.listdir(server.UPLOADS_DIR):
        if fn.startswith(sid + "__"):
            try:
                os.remove(os.path.join(server.UPLOADS_DIR, fn))
            except OSError:
                pass
    sp = server._session_path(sid)
    if sp and os.path.isfile(sp):
        os.remove(sp)


def test_no_console_window():
    """子进程静默：桌面窗口版 exe 不得让 PowerShell 等控制台子进程弹出窗口。

    两个层次：
    1) winquiet 行为：Windows 上必须带 CREATE_NO_WINDOW，且**不设** startupinfo
       （设了 STARTF_USESHOWWINDOW/SW_HIDE 会连 GUI 兜底窗口一起隐藏）
    2) 源码守门：server/ingest/kb/stackwalk/kdump 里不允许出现裸 subprocess.run/Popen，
       必须走 _quiet_run / winquiet（GUI 浏览器兜底行用 noqa: gui 显式豁免）
    """
    import re as _re
    print("\n[no-console-window] 子进程静默")
    try:
        import winquiet as _wq
    except Exception as e:
        check("winquiet 可导入", False, str(e))
        return
    check("winquiet 可导入", True)
    kw = _wq.quiet_kwargs()
    if os.name == "nt":
        check("带 CREATE_NO_WINDOW", kw.get("creationflags") == 0x08000000, repr(kw))
        check("不设 startupinfo（避免隐藏 GUI 窗口）", "startupinfo" not in kw, repr(kw))

    mods = ["server.py", "ingest.py", "kb.py", "stackwalk.py", "kdump.py", "pdbx.py"]
    bad = []
    for fn in mods:
        p = os.path.join(ROOT, fn)
        if not os.path.isfile(p):
            continue
        with open(p, encoding="utf-8", errors="replace") as f:
            for i, ln in enumerate(f, 1):
                s = ln.strip()
                if s.startswith("#") or "noqa: gui" in ln or "noqa: quiet" in ln:
                    continue
                if _re.search(r"subprocess\.(run|Popen|call|check_output)\(", ln):
                    bad.append("%s:%d" % (fn, i))
    check("无裸子进程调用（一律走静默封装）", not bad, ", ".join(bad))

    # 真实执行一条只读命令：功能不能因静默参数而回归
    out, err = server.run_powershell("Write-Output 'quiet-ok'", timeout=60)
    check("run_powershell 仍能正常取回输出", "quiet-ok" in out, (out + err)[:200])


def test_skills():
    print("[skills] 运维技能库（自动匹配 + 注入 + 自我学习）")
    import re as _re
    import skills as _sk

    _sk.init_skills(ROOT)
    items = _sk.load_all()
    check("内置技能数量 >= 12", len(items) >= 12, "实际 %d" % len(items))
    check("每个技能都有正文与非空 triggers",
          all(it["body"] and it["triggers"] for it in items),
          ", ".join(it["id"] for it in items if not (it["body"] and it["triggers"])))
    ids = set(it["id"] for it in items)
    for need in ("bsod", "hang-slow", "network", "security", "managed-env", "update-patch"):
        check("包含技能 %s" % need, need in ids)

    # signals 是正则；`{6,8}` 里的逗号曾被 _split_list 切坏 —— 这条守门
    bad_re = []
    for it in items:
        for sig in it["signals"]:
            try:
                _re.compile(sig)
            except Exception:
                bad_re.append(it["id"] + ":" + sig)
    check("所有 signals 正则可编译（逗号量词未被切分）", not bad_re, ", ".join(bad_re)[:240])
    check("_split_list 保留含逗号量词的正则",
          _sk._split_list("0x[0-9a-f]{6,8},事件\\s*41") == ["0x[0-9a-f]{6,8}", "事件\\s*41"],
          str(_sk._split_list("0x[0-9a-f]{6,8},事件\\s*41")))
    # `|` 是正则交替，不是列表分隔符（software-ban 技能上线时抓到被切坏）
    check("_split_list 不切分正则交替符 |",
          _sk._split_list("勒索|ransom,开机.{0,4}(慢|久|卡)") == ["勒索|ransom", "开机.{0,4}(慢|久|卡)"],
          str(_sk._split_list("勒索|ransom,开机.{0,4}(慢|久|卡)")))
    _bs = _sk.get_skill("bsod")
    check("bsod 能匹配 8 位停止码",
          any(_re.search(s, "0x0000003B") for s in _bs["signals"]), str(_bs["signals"]))

    cases = [
        ("电脑今天蓝屏了，停止码 0x3B", [], "bsod"),
        ("这台机器老是自己重启，有 MEMORY.DMP", ["dmp"], "bsod"),
        ("电脑很卡，打开文件特别慢", [], "hang-slow"),
        ("这台电脑太慢了，点什么都不动", [], "hang-slow"),
        ("Excel 一打开就闪退，报已停止工作", [], "app-crash"),
        ("上不了网，网页打不开", [], "network"),
        ("能上微信但打不开百度", [], "network"),
        ("笔记本合盖之后再打开就黑屏，睡不醒", [], "sleep-wake"),
        ("开机太慢了，要等五分钟才进桌面", [], "boot-slow"),
        ("C 盘满了，只剩 2G", [], "disk-storage"),
        ("硬盘嗡嗡响，是不是要坏了", [], "disk-storage"),
        ("Windows 更新失败 0x80070070", [], "update-patch"),
        ("怀疑中毒了，杀软一直报警", [], "security"),
        ("风扇一直狂转，机器很烫", [], "hardware-health"),
        ("打印机打不出来，队列里卡住了", [], "device-peripheral"),
        ("装不上软件，被公司策略拦截了", [], "managed-env"),
        ("帮我按禁用清单查一下这台电脑装了什么违规软件", [], "software-ban"),
        ("公司禁止的软件有人装了吗", [], "software-ban"),
        ("PyCharm 可以安装吗", [], "software-ban"),
        ("有没有装公司不让装的软件", [], "software-ban"),
        ("帮我禁用一些用不到的系统服务", [], "service-tune"),
        ("后台服务太多想精简一下省内存", [], "service-tune"),
        ("Xbox 服务能关吗", [], "service-tune"),
        ("SysMain 可以禁用吗", [], "service-tune"),
        ("关掉没用的服务", [], "service-tune"),
    ]
    miss = []
    for text, ev, want in cases:
        hits = _sk.match(text, ev, limit=3)
        top = hits[0][0]["id"] if hits else None
        if top != want:
            miss.append("%s -> %s(期望 %s)" % (text[:18], top, want))
    check("口语化问题自动匹配全部命中（%d 条）" % len(cases), not miss, "; ".join(miss)[:300])

    neg = []
    for text in ("你好", "帮我写一首诗", "谢谢，先这样"):
        if _sk.match(text, [], limit=3):
            neg.append(text)
            continue
        if _sk.build_injection(text, [], limit=2)[0]:
            neg.append(text + "(注入)")
    check("闲聊不激活任何技能、不注入内容", not neg, ", ".join(neg))

    fb, fb_meta = _sk.build_injection("有个进程一直在跑，不知道是啥", [], limit=2)
    check("无技能命中但像故障描述时给出选技能引导",
          ("list_skills" in fb) and not fb_meta)
    fb2, _ = _sk.build_injection("帮我看看", ["evtx"], limit=2)
    check("任务带证据文件时也给出引导", "list_skills" in fb2)

    # 注入系统提示（不联网，直接调注入函数）
    _cfg = {"skills_auto": True, "skills_index": True, "skills_max_inject": 2}
    prompt, metas, new_ids = server._inject_skills(server.SYSTEM_PROMPT, _cfg,
                                          [{"role": "user", "content": "电脑蓝屏了 0x3B"}], [])
    check("系统提示注入技能规程",
          "已自动激活的运维技能" in prompt and bool(metas) and metas[0]["id"] == "bsod",
          str(metas)[:160])
    check("注入不破坏原系统提示", prompt.startswith(server.SYSTEM_PROMPT[:80]))
    check("有命中时不再重复注入技能索引（v2.14）",
          prompt.count(_sk.SKILL_HEAD) == 1 and
          "（技能：蓝屏与意外重启诊断" not in prompt)
    p_off, m_off, _ = server._inject_skills(server.SYSTEM_PROMPT, {"enable_skills": False},
                                         [{"role": "user", "content": "蓝屏"}], [])
    check("enable_skills=false 时完全不注入", p_off == server.SYSTEM_PROMPT and not m_off)
    p_noauto, _, _ = server._inject_skills(server.SYSTEM_PROMPT,
                                        {"skills_auto": False, "skills_index": True},
                                        [{"role": "user", "content": "蓝屏"}], [])
    check("skills_auto=false 时只留索引不带规程",
          (_sk.SKILL_HEAD not in p_noauto) and ("运维技能库" in p_noauto))

    # 会话去重（v2.14）：已注入过的技能不再整篇重发
    p_rep, m_rep, n_rep = server._inject_skills(server.SYSTEM_PROMPT, _cfg,
                                                [{"role": "user", "content": "又蓝屏了"}],
                                                [], injected={"bsod"})
    check("会话去重：已注入技能不再整篇展开",
          (not n_rep) and _sk.SKILL_HEAD not in p_rep, str(m_rep)[:120])

    # 最小调用（v2.17）：默认只注入 1 篇 + 注入文本带「最小点采指引」
    check("DEFAULT_MAX_INJECT 默认为 1", _sk.DEFAULT_MAX_INJECT == 1)
    check("DEFAULT_CONFIG skills_max_inject 为 1",
          int(server.DEFAULT_CONFIG.get("skills_max_inject") or 0) == 1)
    cfg1 = {"skills_auto": True, "skills_index": False, "skills_max_inject": 1}
    p1, m1, _ = server._inject_skills(server.SYSTEM_PROMPT, cfg1,
                                      [{"role": "user", "content": "电脑很卡，打开文件特别慢"}], [])
    check("最小化：单问题默认只注入 1 篇技能",
          len(m1) == 1 and m1 and m1[0]["id"] == "hang-slow", str(m1)[:120])
    check("注入规程带最小点采指引与推荐探针",
          "最小点采指引" in p1 and "installed-apps" in p1,
          p1[p1.find("最小点采指引"):][:120] if "最小点采指引" in p1 else "")
    inj2, _m2 = _sk.build_injection("C 盘满了想清理，顺便看看大文件", [], limit=4)
    check("命中技能透出对应推荐探针", "disk-cleanup" in inj2, inj2[:150])

    # collect_probe 单次硬上限（v2.17）：>6 个自动截断（桩掉 _quiet_run，不真跑探针）
    import types as _types
    _fake_p = _types.SimpleNamespace(
        stdout="===PROBE_JSON_BEGIN===\n{\"ok\":true}\n===PROBE_JSON_END===\n".encode("utf-8"),
        stderr=b"")
    _orig_qr = server._quiet_run
    server._quiet_run = lambda cli, t: _fake_p
    try:
        out8 = server.tool_collect_probe(
            {"probes": "updates,defender,gpu,battery,time-sync,usb,printers,shares"}, {})
        out3 = server.tool_collect_probe({"probes": "updates,defender,gpu"}, {})
    finally:
        server._quiet_run = _orig_qr
    check("collect_probe 单次 >6 个自动截断",
          ("已截断" in out8) and ("printers" in out8.split("未跑：")[-1][:60]),
          out8[:200])
    check("collect_probe ≤6 个不截断", "已截断" not in out3, out3[:120])

    # 提示词分层（v2.14）：纯问答轮不带证据章节；带转储证据才注入转储读法
    p_chat = server.build_system_prompt(_cfg, [{"role": "user", "content": "你好"}], [])
    check("纯问答轮不含证据章节", ("崩溃转储读法" not in p_chat) and ("事件日志读法" not in p_chat))
    p_dump = server.build_system_prompt(_cfg, [{"role": "user", "content": "分析 C:\\Windows\\MEMORY.DMP"}], [])
    check("提到 dmp 即注入转储读法", "崩溃转储读法" in p_dump and "符号化调用栈" in p_dump)
    p_evtx = server.build_system_prompt(_cfg, [{"role": "user", "content": "看下 System.evtx"}], [])
    check("提到 evtx 即注入事件读法", "事件日志读法" in p_evtx and "Kernel-Power" in p_evtx)
    check("转储章节不进纯问答轮", "崩溃转储读法" not in p_evtx)
    p_multi = server.build_system_prompt(_cfg, [], [{"filename": "a.json"}, {"filename": "b.json"}])
    check("≥2 份证据注入多机对比章节", "多文件 / 多机任务" in p_multi)

    # 工具按任务裁剪（v2.14）：远程上传任务隐藏本机采集类工具
    all_names = {t["function"]["name"] for t in server.TOOLS_SPEC}
    remote_spec = server.build_tools_spec([{"filename": "report.json"}])
    remote_names = {t["function"]["name"] for t in remote_spec}
    check("远程任务隐藏本机采集工具",
          not ({"collect_diagnostics", "collect_probe", "read_local_file"} & remote_names),
          str(sorted(all_names - remote_names)))
    check("远程任务保留读写与知识工具",
          {"read_upload", "run_write_command", "kb_search", "run_readonly_command"} <= remote_names)
    check("本机/空任务工具全量", server.build_tools_spec([]) is server.TOOLS_SPEC and
          {t["function"]["name"] for t in server.build_tools_spec(
              [{"filename": "a.dmp", "local_path": "C:\\x\\a.dmp"}])} == all_names)

    names = [t["function"]["name"] for t in server.TOOLS_SPEC]
    for n in ("list_skills", "load_skill", "skill_save"):
        check("工具已注册 %s" % n, n in names)

    # 自我学习：写入 learned → 可加载 → 可自动匹配 → 可删除
    tmp = tempfile.mkdtemp(prefix="opsskills")
    try:
        _sk.init_skills(tmp)
        _sk.invalidate()
        p, msg = _sk.skill_save({"id": "t-print-hang", "name": "打印假死处置",
                                 "triggers": "打印假死,zzyprint",
                                 "body": "## 适用信号\n" + "先看队列。" * 30})
        check("skill_save 落盘", bool(p) and os.path.isfile(p or ""), msg)
        got = _sk.get_skill("t-print-hang")
        check("学习技能可加载且标记为非内置", bool(got) and got["builtin"] is False)
        h2 = _sk.match("打印机打印假死，zzyprint 报错", [], limit=3)
        check("学习到的技能可被自动匹配",
              bool(h2) and h2[0][0]["id"] == "t-print-hang", str(h2)[:160])
        ok_del, dmsg = _sk.delete_skill("t-print-hang")
        check("学习技能可删除", ok_del, dmsg)
        ok_b, bmsg = _sk.delete_skill("bsod")
        check("内置技能不可删除", (not ok_b), bmsg)
        bad_p, bad_msg = _sk.skill_save({"id": "x", "name": "x", "triggers": "x", "body": "太短"})
        check("skill_save 拒绝过短正文", bad_p is None and "太短" in bad_msg, bad_msg)
    finally:
        _sk.init_skills(ROOT)
        _sk.invalidate()
        shutil.rmtree(tmp, ignore_errors=True)


def test_elevation():
    """写操作权限不足自动提权重试（v2.12.1）"""
    check("IS_ADMIN 为布尔", isinstance(server.IS_ADMIN, bool), str(server.IS_ADMIN))
    # 权限拒绝特征识别：中英文、各形态
    for txt, want in [
        ("Stop-Service : 由于以下错误而停止服务失败: 拒绝访问。 (异常来自 HRESULT:0x80070005)", True),
        ("sc config spooler start= disabled\r\nAccess is denied.", True),
        ("Set-Service : ...requires elevation...", True),
        ("以管理员身份运行", True),
        ("已完成 Set-Service spooler", False),
        ("", False),
    ]:
        check("权限拒绝识别: %r" % txt[:28], server._denied_by_permission(txt) == want)
    # 提权脚本机制实测（不经 UAC，直接以当前权限跑同样的脚本管道）：
    # 验证 脚本落盘/输出重定向/哨兵退出码 三件套
    import tempfile as _tf
    tmpd = _tf.mkdtemp(prefix="t_elev_")
    try:
        sp, op, dp = server._elev_prepare_script(
            "Write-Output 'elev-mech-ok'; Write-Error 'e-err-line'", tmpd)
        check("提权脚本已落盘", os.path.isfile(sp))
        cli = ("cmd.exe /c chcp 65001>nul & powershell.exe -NoProfile "
               "-ExecutionPolicy Bypass -File \"%s\" > \"%s\" 2>&1" % (sp, op))
        subprocess.run(cli, capture_output=True, timeout=90)
        check("哨兵文件已生成", os.path.isfile(dp))
        out = ""
        if os.path.isfile(op):
            with open(op, "rb") as f:
                out = f.read().decode("utf-8-sig", errors="replace")
        check("stdout 捕获正常", "elev-mech-ok" in out, out[:120])
        check("stderr 一并重定向捕获", "e-err-line" in out)
        code = ""
        with open(dp, "r", encoding="utf-8-sig", errors="replace") as f:
            code = f.read().strip()
        check("退出码哨兵有值", code != "", repr(code))
    finally:
        shutil.rmtree(tmpd, ignore_errors=True)
    # /api/config 必须下发 is_admin（前端确认卡片据此提示 UAC 行为）——源码守门
    with open(os.path.join(ROOT, "server.py"), encoding="utf-8", errors="replace") as f:
        src = f.read()
    check("/api/config 下发 is_admin 字段",
          'masked["is_admin"] = IS_ADMIN' in src)
    # load_config 只覆盖 DEFAULT_CONFIG 已注册的键：新配置开关必须注册，否则文件值被静默忽略
    # （e2e_elev 场景 A 曾因此抓到 elevate_write=false 不生效的真 bug）
    check("elevate_write 已注册进 DEFAULT_CONFIG",
          "elevate_write" in server.DEFAULT_CONFIG,
          "DEFAULT_CONFIG 键: %s" % ", ".join(sorted(server.DEFAULT_CONFIG.keys())[:40]))


def test_timeouts():
    """超时配置化（v2.14）：四个新键注册 + 调用点接线 + 设置面板布尔持久化修复"""
    print("== 超时配置化（v2.14） ==")
    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for k in ("llm_timeout_sec", "sym_wait_sec", "write_elevate_timeout",
              "pending_action_ttl_min"):
        check("DEFAULT_CONFIG 注册 %s" % k, k in server.DEFAULT_CONFIG,
              "默认值 %r" % server.DEFAULT_CONFIG.get(k))
    with open(os.path.join(ROOT, "server.py"), encoding="utf-8", errors="replace") as f:
        src = f.read()
    check("chat_completions 读 llm_timeout_sec", 'cfg.get("llm_timeout_sec")' in src)
    check("符号化等待读 sym_wait_sec", '"sym_wait_sec"' in src)
    check("写确认 TTL 读 pending_action_ttl_min", '"pending_action_ttl_min"' in src)
    check("提权重试读 write_elevate_timeout", '"write_elevate_timeout"' in src)
    # v2.27 起 POST /api/config 改为按 CONFIG_FIELDS 字段表统一校验（布尔/数值键全走 coerce）
    check("POST /api/config 按字段表校验布尔与数值键",
          "fields = config_field_map()" in src and "coerce_config_value(f, raw)" in src)
    check("超时键在字段表中且带范围",
          all(k in server.config_field_map() and server.config_field_map()[k]["kind"] == "int"
              for k in ("llm_timeout_sec", "sym_wait_sec", "write_elevate_timeout",
                        "pending_action_ttl_min")))


def test_compat():
    """老系统兼容（v2.13）：渲染内核探测 + IE 自动切兼容页"""
    print("== 老系统兼容（内核探测/兼容页） ==")
    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(ROOT, "server.py"), encoding="utf-8", errors="replace") as f:
        src = f.read()

    # 1) webengine 探测可用且结果合理
    if webengine is None:
        check("webengine 模块可加载", False, "webengine 导入失败")
        return
    info = webengine.check()
    check("webengine.check 返回结构完整",
          all(k in info for k in ("webview2", "webview2_ok", "browsers", "recommend")),
          "recommend=%s webview2=%s 浏览器=%s" % (info.get("recommend"),
                                                  info.get("webview2"), info.get("browser_names")))

    # 2) WebView2 探测：本机有则必须探到（键名/目录兜底双通道）
    wv2 = webengine.webview2_version()
    has_dir = any(os.path.isdir(os.path.expandvars(p)) for p in (
        r"%ProgramFiles(x86)%\Microsoft\EdgeWebView\Application",
        r"%ProgramFiles%\Microsoft\EdgeWebView\Application"))
    if has_dir:
        check("WebView2 目录存在时必须探测到版本", bool(wv2), wv2 or "(空)")

    # 3) Chromium 浏览器探测结构
    for name, path in info["browsers"]:
        check("探测到的浏览器存在: %s" % name, os.path.isfile(path), path)

    # 4) UA 分流：IE/Trident → legacy；Chrome/Edge(Chromium) → index
    class _H(server.Handler):
        def __init__(self, ua):
            self.path = "/"
            self.headers = {"User-Agent": ua}
            self._page = None
        def do_GET_inner(self):
            pass
    def route(ua):
        low = ua.lower()
        return ("msie " in low) or ("trident/" in low) or ("edge/" in low and "chrome" not in low)
    check("IE11 UA 分流到兼容页", route(
        "Mozilla/5.0 (Windows NT 6.1; Trident/7.0; rv:11.0) like Gecko") is True)
    check("旧 EdgeHTML UA 分流到兼容页", route(
        "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Edge/18.19041") is True)
    check("Chrome(含 Win7) UA 走现代页", route(
        "Mozilla/5.0 (Windows NT 6.1) Chrome/109.0.0.0 Safari/537.36") is False)
    check("Edge Chromium UA 走现代页", route(
        "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0 Edg/120.0") is False)
    # server.py 源码守门：分流逻辑存在且含 legacy
    check("do_GET 已实现 UA 分流", "legacy.html" in src and "trident/" in src)

    # 5) legacy.html 必须存在且为 ES5（禁用新特性）
    lp = os.path.join(ROOT, "legacy.html")
    check("legacy.html 存在", os.path.isfile(lp))
    if os.path.isfile(lp):
        with open(lp, encoding="utf-8", errors="replace") as f:
            lh = f.read()
        js = re.search(r"<script>(.*)</script>", lh, re.S)
        check("legacy.html 含脚本", js is not None)
        if js:
            code = js.group(1)
            # 去掉块注释与行注释后再检查（约束说明写在注释里不算违规）
            code_nc = re.sub(r"/\*.*?\*/", "", code, flags=re.S)
            code_nc = re.sub(r"//[^\n]*", "", code_nc)
            bad = []
            if "=>" in code_nc: bad.append("箭头函数")
            if re.search(r"\bconst\b", code_nc): bad.append("const")
            if re.search(r"\blet\s+[A-Za-z_$]", code_nc): bad.append("let")
            if "`" in code_nc: bad.append("模板字符串")
            if re.search(r"\basync\b|\bawait\b", code_nc): bad.append("async/await")
            if "fetch(" in code_nc: bad.append("fetch")
            if re.search(r"\bPromise\b", code_nc): bad.append("Promise")
            if "Array.from" in code_nc: bad.append("Array.from")
            if re.search(r"\.includes\(", code_nc): bad.append("includes")
            check("legacy.html 为纯 ES5（无现代 JS 语法）", not bad,
                  ("发现: " + ",".join(bad)) if bad else "OK")
            css = re.search(r"<style>(.*?)</style>", lh, re.S)
            c = css.group(1) if css else ""
            check("legacy.html 无 CSS 变量/flex/grid",
                  not re.search(r"var\(--|display\s*:\s*flex|\bgrid\b", c))
            # DOM id 引用完整性
            ids = set(re.findall(r'id="([A-Za-z0-9_-]+)"', lh))
            refs = set(re.findall(r"\$\('([A-Za-z0-9_-]+)'\)", code))
            check("legacy.html DOM id 引用完整", not (refs - ids),
                  ("缺失: " + ",".join(sorted(refs - ids))) if (refs - ids) else "OK")

    # 6) 启动链守门：不允许 webbrowser.open 兜底（会落到 IE）
    check("main 不再用 webbrowser.open 兜底到 IE", "webbrowser.open" not in src)
    check("pywebview 显式指定 edgechromium（禁止回退 mshtml）",
          'gui="edgechromium"' in src)


def test_diagmod():
    """体检模块点采（v2.18）：DiagKit -Sections 模块化 + collect_modules 工具"""
    print("== 体检模块点采（DiagKit -Sections / collect_modules） ==")
    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    dk = os.path.join(os.path.dirname(ROOT), "DiagKit", "DiagKit.ps1")
    if not os.path.isfile(dk):
        check("DiagKit.ps1 存在", False, dk)
        return
    with open(dk, encoding="utf-8-sig", errors="replace") as f:
        dsrc = f.read()

    # 1) -Sections 参数与模块守卫齐全
    check("DiagKit 有 -Sections 参数", "[string] $Sections" in dsrc, "")
    check("DiagKit 有 Test-Mod 守卫函数", "function Test-Mod" in dsrc, "")
    for mid in ("overview", "memory", "cpu", "procs", "disk", "services", "startup",
                "security", "events", "network", "power", "thermal", "bsod",
                "sleepwake", "devices"):
        check("区块守卫: %s" % mid, ("if (Test-Mod '%s') {" % mid) in dsrc, "")
    check("依赖补齐: sleepwake/devices 带 bsod",
          "ContainsKey('sleepwake') -or $ModRun.ContainsKey('devices')" in dsrc, "")
    check("模块模式仅出 JSON 后 return",
          "模块点采完成" in dsrc and "\n    return" in dsrc, "")
    check("模块模式跳过瓶颈判定", "if (-not $ModRun) {" in dsrc, "")
    check("全量模式不受影响（守卫函数对 null 放行）",
          "($null -eq $ModRun) -or $ModRun.ContainsKey($k)" in dsrc, "")

    # 2) server 侧 collect_modules 注册齐全
    with open(os.path.join(ROOT, "server.py"), encoding="utf-8", errors="replace") as f:
        ssrc = f.read()
    check("server 有 tool_collect_modules", "def tool_collect_modules" in ssrc, "")
    check("TOOLS_SPEC 只有统一入口 collect", '"name": "collect"' in ssrc
          and '"name": "collect_modules"' not in ssrc.split("TOOLS_SPEC = [")[1].split("def build_tools_spec")[0], "")
    check("dispatch 兼容旧采集工具名", 'elif fn in ("collect_diagnostics", "collect_probe", "collect_modules")' in ssrc, "")
    check("远程任务隐藏 collect_modules",
          '"collect_modules"' in ssrc.split("_REMOTE_HIDE = ")[1].split("}")[0], "")
    seg = ssrc[ssrc.find("DIAG_MODULES"):ssrc.find("DIAG_DATA_KEY")]
    ids = set(re.findall(r'\("([a-z]+)",\s', seg))
    check("DIAG_MODULES 14 个模块", len(ids) == 14 and "overview" not in ids,
          "%d 个: %s" % (len(ids), sorted(ids)))

    # 3) 功能测试（powershell 不可用时跳过，如精简沙箱）
    ps = shutil.which("powershell.exe") or shutil.which("powershell")
    if not ps:
        SKIPS.append("diagmod 功能测试（环境无 powershell.exe）")
        return
    sys.path.insert(0, ROOT)
    try:
        import importlib
        srv = importlib.import_module("server")
        r = srv.tool_collect_modules({"modules": "memory"}, {})
        body = r[r.find("{"):]
        j = json.loads(body[:body.rfind("}") + 1])
        check("collect_modules 实跑返回 memory 数据",
              "Memory" in (j.get("Data") or {}) and j["Data"]["Memory"].get("TotalMB", 0) > 0,
              r[:120])
        check("collect_modules 自动带 overview",
              "Overview" in (j.get("Data") or {}) and "overview" in (j.get("Modules") or []),
              str(j.get("Modules")))
        r2 = srv.tool_collect_modules({"modules": "no-such-mod"}, {})
        check("未知模块给出可用清单", "未知模块" in r2 and "可用模块" in r2, r2[:80])
    except Exception as e:
        check("collect_modules 功能测试", False, repr(e)[:150])


def test_agentloop():
    """v2.19：确定性路由 / 证据账本 / 采集缓存 / 统一采集入口"""
    print("== agent 路由与账本（v2.19） ==")
    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(ROOT, "server.py"), encoding="utf-8", errors="replace") as f:
        src = f.read()

    # 1) 工具面收敛
    names = re.findall(r'"name": "(\w+)"', src[src.find("TOOLS_SPEC = ["):src.find("def build_tools_spec")])
    check("工具面 11 个", len(names) == 11, str(names))
    check("采集只剩一个入口", names.count("collect") == 1
          and not ({"collect_probe", "collect_modules", "collect_diagnostics"} & set(names)), str(names))

    # 2) 确定性路由
    p = server.plan_for([{"role": "user", "content": "电脑特别卡，打开什么都转圈，风扇一直响"}])
    check("卡顿路由命中 hang-slow", bool(p) and p.get("skill") == "hang-slow", str(p))
    check("路由带探针与深度模块建议", bool(p) and p.get("probes") and p.get("modules"), str(p)[:160])
    p_none = server.plan_for([{"role": "user", "content": "你好，介绍一下你自己"}])
    check("闲聊不触发采集计划", p_none is None, str(p_none))
    pp = server.plan_prompt(p)
    check("计划提示含 collect 调用", 'collect(scope="quick"' in pp and 'collect(scope="deep"' in pp, pp[:120])

    # 3) 证据账本
    sess = {"ledger": {}}
    server._ledger_collect(sess, "quick", ["defender", "disk-health"])
    server._ledger_read(sess, r"C:\x\report.json")
    lp = server.ledger_prompt(sess, p)
    check("账本记录已采", "已采集" in lp and "defender" in lp, lp[:150])
    check("账本记录已读", "已读取" in lp and "report.json" in lp, lp[:150])
    check("账本给出缺口", "缺口" in lp, lp[:150])
    check("空账本不注入", server.ledger_prompt({}) == "", "")

    # 4) 采集缓存（v2.36 目标级：合集与单目标互通）
    server._COLLECT_CACHE.clear()
    server._cache_put("sid-t", "quick", ["a", "b"], "RESULT")
    hit, ago = server._cache_get("sid-t", "quick", ["a", "b"], 600)
    sub, _ = server._cache_get("sid-t", "quick", ["a"], 600)
    miss, _ = server._cache_get("sid-t", "quick", ["a", "c"], 600)
    check("同参缓存命中", hit and "RESULT" in hit, str(hit))
    check("已采合集的单目标也能命中", sub and "RESULT" in sub, str(sub))
    check("缺一目标不复用整批", miss is None, str(miss))
    server._COLLECT_CACHE.clear()

    # 5) 配置与预采集开关注册
    check("prefetch_collect 已注册", '"prefetch_collect": True' in src, "")
    check("collect_cache_sec 已注册", '"collect_cache_sec": 600' in src, "")
    check("预采集可用环境变量禁用", "OPSAGENT_NO_PREFETCH" in src, "")


def test_adminmode():
    """v2.20：管理员调试模式（暗语触发 + Windows 身份校验 + 限时 + 留痕）"""
    print("== 管理员调试模式（v2.20） ==")
    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(ROOT, "server.py"), encoding="utf-8", errors="replace") as f:
        src = f.read()

    # 1) 配置键注册（漏注册会被 load_config 静默忽略）
    check("admin_debug_mode 已注册", '"admin_debug_mode": True' in src, "")
    check("admin_passphrase 已注册", '"admin_passphrase": "我是管理员"' in src, "")
    check("admin_mode_ttl_min 已注册", '"admin_mode_ttl_min": 30' in src, "")
    check("会话骨架含 admin_mode 键", '"admin_mode": {}' in src, "")

    # 2) 暗语匹配（宽松空白、可改名、不误伤）
    check("暗语命中（原样）", server._admin_phrase_hit("我是管理员", {}), "")
    check("暗语命中（含空格/标点）", server._admin_phrase_hit("你好，我是 管理员，帮我查蓝屏", {}), "")
    check("暗语不误伤", not server._admin_phrase_hit("管理员说这个机器要重装", {}), "")
    check("暗语可在配置中改名",
          server._admin_phrase_hit("调试口令ABC", {"admin_passphrase": "调试口令ABC"}), "")

    # 3) 身份校验是门禁（不是暗语本身）
    ok_id, level, _reason = server._admin_identity()
    check("identity 返回三元组", isinstance(ok_id, bool) and level in ("none", "member", "elevated"), level)

    # 4) 策略关闭时拒绝
    sess = {"log": [], "history": []}
    msg_off, ok_off = server.enable_admin_mode(sess, "s1", {"admin_debug_mode": False}, "我是管理员")
    check("策略关闭时拒绝开启", (not ok_off) and "已被策略关闭" in msg_off, msg_off[:80])
    check("拒绝也留审计", bool(sess["log"]) and sess["log"][-1].get("type") == "admin", str(sess["log"])[-120:])

    # 5) 非管理员组一律拒绝（模拟）
    _orig_group = server._in_admin_group
    try:
        server._in_admin_group = lambda: False
        sess2 = {"log": []}
        msg_ng, ok_ng = server.enable_admin_mode(sess2, "s2", {}, "我是管理员")
        check("非管理员组被拒", (not ok_ng) and "不属于本机管理员组" in msg_ng, msg_ng[:90])
        check("被拒时不写 admin_mode", not (sess2.get("admin_mode") or {}).get("on"), "")
    finally:
        server._in_admin_group = _orig_group

    # 6) 通过时：限时、可查状态、提示词带约束
    sess3 = {"log": []}
    msg_ok, ok_ok = server.enable_admin_mode(sess3, "s3", {"admin_mode_ttl_min": 30}, "我是管理员")
    if ok_ok:
        st = server.admin_mode_status(sess3)
        check("开启后状态为 on", bool(st.get("on")), str(st)[:120])
        check("有效期约 30 分钟", 1700 <= st.get("left_sec", 0) <= 1810, str(st.get("left_sec")))
        ap = server.admin_prompt(sess3)
        check("提示词声明管理员模式授权处置管控软件", ("企业安全管控软件" in ap) and ("确认卡片" in ap) and ("ecoqos" in ap), ap[:160])
        check("提示词声明写操作仍需确认", "run_write_command" in ap and "确认" in ap, "")
        check("开启有审计记录", any(x.get("ok") for x in sess3["log"]), "")
        # 过期自动失效
        sess3["admin_mode"]["until"] = time.time() - 1
        st_exp = server.admin_mode_status(sess3)
        check("过期自动失效", (not st_exp.get("on")) and st_exp.get("expired"), str(st_exp))
        check("失效后提示词为空", server.admin_prompt(sess3) == "", "")
    else:
        SKIPS.append("管理员模式开启路径（当前非管理员身份）")

    check("未开启时提示词为空", server.admin_prompt({}) == "" and server.admin_prompt(None) == "", "")

    # 7) 探针门禁：security-log 只在管理员模式下可采
    check("security-log 已注册到 PROBE_NAMES", "security-log" in server.PROBE_NAMES, str(len(server.PROBE_NAMES)))
    check("ADMIN_ONLY_PROBES 含 security-log", "security-log" in server.ADMIN_ONLY_PROBES, "")
    blocked = server.tool_collect_probe({"probes": "security-log"}, {},
                                        session={"ledger": {}}, sid="t-adm-off")
    check("未开模式时被拒并说明原因",
          "管理员专属" in blocked and "未采集" in blocked, blocked[:120])

    # 8) 不可越过写操作与管控红线（静态守门）
    def _fn_body(name):
        i = src.find("def " + name)
        if i < 0:
            return ""
        j = src.find("\ndef ", i + 5)
        return src[i:j if j > 0 else i + 4000]
    check("管理员模式不参与命令白名单",
          "admin_mode" not in _fn_body("check_command_allowed")
          and "admin_mode" not in _fn_body("tool_run_command"), "")
    check("高危硬拦截管理员模式也不放行（format 仍拒）",
          bool(server._write_step_checks("format C:", sec_ok=True)) and "_HARD_DENY_REG_SW" in src, "")
    core = src[src.find("PROMPT_CORE = "):src.find("SYSTEM_PROMPT = PROMPT_CORE")]
    check("提示词声明管理员模式授权处置管控软件（默认仍只报 IT）",
          ("授权处置企业管控软件" in core) and ("未开启管理员调试模式时" in core), "")

    # 9) 接口与界面
    check("有 /api/admin 状态接口", '"/api/admin"' in src, "")
    with open(os.path.join(ROOT, "index.html"), encoding="utf-8", errors="replace") as f:
        html = f.read()
    check("界面有管理员调试标识", "adminBadge" in html and "refreshAdminBadge" in html, "")
    check("标识不显示暗语", "我是管理员" not in html, "")


def test_fieldmode():
    """v2.21：现场模式（环境自检 / 网络预检快速失败 / 一键工单导出）"""
    print("== 现场模式（v2.21） ==")
    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(ROOT, "server.py"), encoding="utf-8", errors="replace") as f:
        src = f.read()
    with open(os.path.join(ROOT, "index.html"), encoding="utf-8", errors="replace") as f:
        ui = f.read()

    # 1) 配置键注册（不注册 = config.json 的值被静默忽略，老坑）
    seg = src[src.find("DEFAULT_CONFIG = {"):src.find("READ_CHUNK_DEFAULT")]
    for k in ("net_precheck", "net_probe_timeout_sec", "net_cache_sec", "workorder_export"):
        check("%s 已注册" % k, ('"%s"' % k) in seg, "")

    # 2) 路由与降级路径
    check("/api/health 自检接口", '"/api/health"' in src and "def env_health" in src, "")
    check("/api/workorder 工单接口", '"/api/workorder"' in src and "def write_workorder" in src, "")
    check("对话前网络预检", "probe_model_net(cfg)" in src and '"offline": True' in src, "")
    check("离线提示给出后续动作", "现场体检" in src and "生成工单" in src, "")

    # 3) 网络探测行为
    ok, detail = server.probe_model_net({"endpoint": "https://10.255.255.1",
                                         "net_probe_timeout_sec": 2, "net_cache_sec": 0})
    check("不可达端点探测返回 False", ok is False and "不可达" in detail, detail)
    ok2, _d2 = server.probe_model_net({"endpoint": ""})
    check("未配置 endpoint 返回 False", ok2 is False, _d2)
    hint = server.llm_offline_hint({"endpoint": "https://10.255.255.1",
                                    "net_probe_timeout_sec": 2, "net_cache_sec": 0})
    check("离线提示包含原因与出路", "常见原因" in hint and "现场体检" in hint, hint[:80])
    server._NET_STATE.update({"ts": 0.0, "ok": None, "detail": "", "key": ""})

    # 4) Markdown → HTML（工单排版核心）
    html = server.md_to_html("## 结论\n\n**关键点** `code`\n\n"
                             "| a | b |\n|---|---|\n| 1 | 2 |\n\n- 甲\n- 乙\n")
    for probe in ("<h2>结论</h2>", "<strong>关键点</strong>", "<code>code</code>",
                  "<table>", "<li>甲</li>"):
        check("md_to_html 生成 " + probe, probe in html, html[:100])
    check("md_to_html 转义 HTML", "<script>" not in server.md_to_html("<script>x</script>"), "")

    # 5) 工单落盘（写进临时 DiagKit，不污染真实 Reports）
    tmp = tempfile.mkdtemp(prefix="oa_wo_")
    os.makedirs(os.path.join(tmp, "DiagKit", "Reports"), exist_ok=True)
    cfg = {"diagkit_path": os.path.join(tmp, "DiagKit")}
    r = server.write_workorder(cfg, "", "## 结论\n测试", "回归测试")
    p = r.get("path", "")
    check("工单已落盘", os.path.isfile(p) and p.endswith("_诊断工单.html"), p)
    body = open(p, encoding="utf-8").read()
    check("工单含主机名与标题", bool(r.get("host")) and "回归测试" in body
          and "故障诊断工单" in body, "")
    check("工单附同机采集产物清单", "同机采集产物" in body, "")
    try:
        server.write_workorder(cfg, "", "", "")
        check("空结论给出明确指引", False, "未抛错")
    except RuntimeError as e:
        check("空结论给出明确指引", "诊断结论" in str(e), str(e)[:80])
    shutil.rmtree(tmp, ignore_errors=True)

    # 6) 前端要素
    check("界面有现场状态条", "envState" in ui and "refreshHealth" in ui, "")
    check("界面有生成工单入口", "exportWorkorder" in ui and "/api/workorder" in ui, "")
    check("体检按钮已更名现场体检", "现场体检" in ui, "")


def test_writebatch():
    """v2.23：批量写操作（steps 一次提交 / 合并一张卡片 / 勾选跳过 / 遇错即停）"""
    print("[writebatch] 批量写操作")
    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(ROOT, "server.py"), encoding="utf-8", errors="replace") as f:
        src = f.read()
    with open(os.path.join(ROOT, "index.html"), encoding="utf-8", errors="replace") as f:
        ui = f.read()
    with open(os.path.join(ROOT, "legacy.html"), encoding="utf-8", errors="replace") as f:
        leg = f.read()

    # 1) 服务端结构
    check("steps 数组支持", '"steps"' in src and "raw_steps" in src, "")
    check("上限常量 MAX_WRITE_STEPS", "MAX_WRITE_STEPS" in src, "")
    check("合并登记 register_pending_steps", "def register_pending_steps(" in src, "")
    check("批量执行 execute_write_steps", "def execute_write_steps(" in src, "")
    check("confirm 接口支持 skip", 'body.get("skip")' in src, "")
    check("旧单条格式兼容", 'act.get("command", "")' in src, "")
    check("遇错即停提示", "后续步骤未执行" in src, "")
    check("工具 spec 鼓励批量", "合并为一张确认卡片" in src, "")
    check("提示词要求多步一次提交", "steps 参数里一次列出全部步骤" in src, "")

    # 2) 前端
    check("主界面勾选框渲染", 'input[type=checkbox]' in ui and 'data-i' in ui, "")
    check("主界面 skip 上传", "skip: skip || []" in ui, "")
    check("主界面旧格式兼容", "a.command ? [{command:a.command" in ui, "")
    check("legacy 多步渲染", "wsteps" in leg and "按顺序自动执行" in leg, "")

    # 3) 动态行为
    cfg = {"allow_write_with_confirm": True, "pending_action_ttl_min": 1}
    txt, steps = server.tool_request_write(
        {"steps": [{"command": "Write-Output a", "purpose": "p"},
                   {"command": "Write-Output b", "purpose": "q"}]}, cfg, "wb_t")
    check("steps 批量解析", isinstance(steps, list) and len(steps) == 2, txt[:80])
    txt, steps = server.tool_request_write(
        {"steps": [{"command": "Write-Output a", "purpose": "p"},
                   {"command": "diskpart", "purpose": "危险"}]}, cfg, "wb_t")
    check("批内硬拒绝整批拒绝", steps is None and "硬拦截" in txt, txt[:80])
    txt, steps = server.tool_request_write(
        {"steps": [{"command": "Write-Output %d" % i, "purpose": ""} for i in range(9)]},
        cfg, "wb_t")
    check("超上限拒绝", steps is None and "最多提交" in txt, txt[:80])
    txt, steps = server.tool_request_write({"command": "", "purpose": ""}, cfg, "wb_t")
    check("空提交拒绝", steps is None, txt[:60])

    act = server.register_pending_steps(
        [{"command": "Write-Output ok", "purpose": ""}], "wb_t", cfg)
    try:
        check("登记进 PENDING_ACTIONS",
              server.PENDING_ACTIONS.get(act["id"], {}).get("sid") == "wb_t", "")
    finally:
        server.PENDING_ACTIONS.pop(act["id"], None)

    steps3 = [{"command": "Write-Output 第一步", "purpose": ""},
              {"command": "Get-ChildItem C:\\__definitely_not_exist_xyz__", "purpose": ""},
              {"command": "Write-Output 第三步", "purpose": ""}]
    head, stats = server.execute_write_steps(steps3, {0}, cfg)
    check("跳过+遇错即停", stats == ["skipped", "done", "aborted"], str(stats))
    check("汇总含跳过与中断说明", "勾选了跳过" in head and "后续步骤未执行" in head, head[:120])
    head2, stats2 = server.execute_write_steps(
        [{"command": "Write-Output alpha", "purpose": ""},
         {"command": "Write-Output beta", "purpose": ""}], set(), cfg)
    check("全批执行成功", stats2 == ["done", "done"] and "alpha" in head2 and "beta" in head2,
          str(stats2))


def test_pemode():
    """v2.24：PE/WinRE 崩溃机场景（DiagKit-PE 离线采集 + 无头模式 + 局域网口令）

    重点断言"默认关闭"：不传 --headless 走原路径；lan_access 默认 false；
    口令门禁未启用时 /api/* 不校验——保证对正常系统环境零影响。
    """
    print("[pemode] PE/WinRE 场景与默认隔离")
    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(ROOT, "server.py"), encoding="utf-8", errors="replace") as f:
        src = f.read()
    pe_path = os.path.join(os.path.dirname(ROOT), "DiagKit", "DiagKit-PE.ps1")
    with open(pe_path, encoding="utf-8-sig", errors="replace") as f:
        pe = f.read()

    # ---- 1) DiagKit-PE.ps1：独立文件 + 离线形态 ----
    check("DiagKit-PE.ps1 存在", os.path.isfile(pe_path), "")
    check("原 DiagKit.ps1 未被 PE 改造波及",
          "DiagKit-PE" not in open(os.path.join(os.path.dirname(ROOT), "DiagKit", "DiagKit.ps1"),
                                   encoding="utf-8", errors="replace").read(), "")
    for banned in ("Get-CimInstance", "Get-WinEvent", "Get-WmiObject"):
        check("PE 脚本不依赖在线 API %s" % banned, banned not in pe, "")
    for need in ("RegLoadKey", "RegUnLoadKey", "AdjustTokenPrivileges", "pe-system",
                 "pe-services", "pe-startup", "pe-packages", "pe-setupapi", "pe-eventfiles",
                 "pe-dumps", "pe-component", "pe-boot", "pe-disk", "pe-cbs",
                 "DISM", "bcdedit", "pending.xml", "setupapi.dev.log"):
        check("PE 脚本含 %s" % need, need in pe, "")
    check("PE 脚本支持 -List / -WinDir / -Sections",
          all(p in pe for p in ("[switch] $List", "[string] $WinDir", "[string] $Sections")), "")

    # ---- 2) 无头模式：默认路径逐位不变 ----
    check("--headless 启动参数", '"--headless" in raw' in src, "")
    check("默认绑定仍为 127.0.0.1（v2.31 起为 bind, lan_info 联合赋值）",
          re.search(r'bind, lan_info = "127\.0\.0\.1", None', src) is not None and
          'ThreadingHTTPServer((bind, port), Handler)' in src, "")
    seg = src[src.find("DEFAULT_CONFIG = {"):src.find("READ_CHUNK_DEFAULT")]
    check("lan_access 已注册且默认 false",
          '"lan_access": False' in seg, "")
    check("lan_token 已注册", '"lan_token"' in seg, "")
    check("LAN_AUTH 默认关闭", 'LAN_AUTH = {"enabled": False' in src, "")

    # ---- 3) 门禁行为（动态）----
    check("门禁未启用直接放行",
          server._lan_gate_check(type("H", (), {"path": "/api/chat", "client_address": ("10.1.1.1", 5),
                                                "headers": {}, "_send": lambda self, *a, **k: None})()) is True, "")
    check("口令生成器 8 位且无易混淆字符",
          re.fullmatch(r"[23456789abcdefghjkmnpqrstuvwxyz]{8}", server._lan_token_new()) is not None, "")
    # 启用门禁后：非环回来源无 token 应拒绝（401），环回来源放行
    sent = {}
    def fake_send(self, code, body, ctype=None):
        sent["code"] = code
    fake = type("H", (), {"path": "/api/chat", "client_address": ("10.1.1.1", 5),
                          "headers": {"Cookie": ""}, "_send": fake_send})()
    server.LAN_AUTH.update(enabled=True, token="testtok1", fails=0, lock_until=0.0)
    ok = server._lan_gate_check(fake)
    check("门禁启用后无 token 拒绝(401)", ok is False and sent.get("code") == 401, "")
    fake2 = type("H", (), {"path": "/api/chat", "client_address": ("10.1.1.1", 5),
                           "headers": {"Cookie": "opstoken=testtok1"}, "_send": fake_send})()
    check("正确 Cookie 放行", server._lan_gate_check(fake2) is True, "")
    fake3 = type("H", (), {"path": "/api/chat", "client_address": ("127.0.0.1", 5),
                           "headers": {}, "_send": fake_send})()
    check("环回来源恒放行", server._lan_gate_check(fake3) is True, "")
    fake4 = type("H", (), {"path": "/auth", "client_address": ("10.1.1.1", 5),
                           "headers": {}, "_send": fake_send})()
    check("/auth 路由放行（凭口令换 Cookie）", server._lan_gate_check(fake4) is True, "")
    # 锁定：错 5 次 → lock_until 置位，正确 token 也 429
    server.LAN_AUTH.update(enabled=True, token="testtok1", fails=4, lock_until=0.0)
    for i in range(5):
        f2 = type("H", (), {"path": "/api/chat", "client_address": ("10.2.2.2", 5),
                            "headers": {}, "_send": fake_send})()
        server._lan_gate_check(f2)
    check("错误 5 次触发锁定", server.LAN_AUTH["lock_until"] > time.time(), "")
    sent.clear()
    f3 = type("H", (), {"path": "/api/chat", "client_address": ("10.2.2.2", 5),
                        "headers": {"Cookie": "opstoken=testtok1"}, "_send": fake_send})()
    ok = server._lan_gate_check(f3)
    check("锁定期内正确 token 也拒绝(429)", ok is False and sent.get("code") == 429, "")
    server.LAN_AUTH.update(enabled=False, token="", fails=0, lock_until=0.0)

    # ---- 4) /auth 换 Cookie 与 health 标注（静态）----
    check("/auth 换 Cookie 路由", '"opstoken=%s; HttpOnly' in src, "")
    check("/auth 锁定期内 429", 'LAN_AUTH.get("lock_until", 0)' in src, "")
    check("env_health 标注 lan_auth", '"lan_auth"' in src, "")
    check("token.txt 落盘逻辑", '"token.txt"' in src, "")


def test_tls():
    """[tls] HTTPS 出站证书上下文（v2.25：PE/WinRE 缺根证书场景）"""
    import ssl as _ssl
    import urllib.error as _uerr
    import stackwalk as _sw
    print("[tls] HTTPS 出站上下文与证书错误提示")
    # 1) 默认上下文开启校验（正常 Windows 行为不变）
    ctx = _sw.https_ssl_context({})
    check("默认上下文开启校验", ctx.verify_mode == _ssl.CERT_REQUIRED,
          "verify_mode=%r" % ctx.verify_mode)
    # 2) tls_skip_verify=True → 跳过校验
    ctx2 = _sw.https_ssl_context({"tls_skip_verify": True})
    check("tls_skip_verify 跳过校验",
          ctx2.verify_mode == _ssl.CERT_NONE and ctx2.check_hostname is False, "")
    # 3) 同参数缓存同对象
    check("上下文按参数缓存", _sw.https_ssl_context({"tls_skip_verify": True}) is ctx2, "")
    # 4) 配置键注册 DEFAULT_CONFIG（铁律：未注册会被 load_config 静默忽略）
    for k in ("tls_ca_bundle", "tls_skip_verify"):
        check("DEFAULT_CONFIG 注册 %s" % k, k in server.DEFAULT_CONFIG,
              "默认值 %r" % server.DEFAULT_CONFIG.get(k))
    # 5) 证书校验失败 → 明确处置提示；其他错误不误报
    fake = _uerr.URLError(_ssl.SSLCertVerificationError(
        "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: "
        "unable to get local issuer certificate (_ssl.c:1032)"))
    hint = server._ssl_verify_hint(fake)
    check("证书错误识别并给处置提示",
          bool(hint) and "系统时间" in hint and "tls_skip_verify" in hint, "")
    check("提示附原始原因（可区分时间/拦截/缺根证书）",
          bool(hint) and "原因：" in hint and "证书链" in hint and "缺根证书" in hint, "")
    # 时间不准类错误 → 明确指向系统时间并带本机当前时间
    fake2 = _uerr.URLError(_ssl.SSLCertVerificationError(
        "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: "
        "certificate has expired (_ssl.c:1032)"))
    hint2 = server._ssl_verify_hint(fake2)
    check("过期类错误指向系统时间并报本机时间",
          bool(hint2) and "时间不准" in hint2 and "本机当前时间" in hint2, "")
    check("非证书错误不误报", server._ssl_verify_hint(RuntimeError("连接超时")) is None, "")
    # tls_diagnostics：现场可查当前用的是哪套证书
    d = _sw.tls_diagnostics({})
    check("tls_diagnostics 返回来源与证书数",
          "来源" in d and "证书数" in d and d["证书数"] != 0, "来源=%r 证书数=%r" % (d.get("来源"), d.get("证书数")))
    # tls_probe_endpoint：连目标站点看证书签发者（v2.29b 拦截方定位）
    pr = _sw.tls_probe_endpoint("https://www.baidu.com")
    check("tls_probe_endpoint 返回签发者",
          pr.get("ok") and pr.get("签发者") and pr.get("有效期至"), "%r" % pr.get("签发者"))
    check("tls_probe_endpoint 双上下文校验",
          "系统证书库校验" in pr and "certifi bundle 校验" in pr, "")
    check("tls_probe_endpoint 给判断", bool(pr.get("判断")), str(pr.get("判断"))[:60])
    pr2 = _sw.tls_probe_endpoint("not a host at all")
    check("坏 URL 不抛错返回错误键", pr2.get("ok") is False and "错误" in pr2, "")
    with open(os.path.join(ROOT, "server.py"), encoding="utf-8", errors="replace") as f:
        _src_srv = f.read()
    check("错误话术引导 /api/tls-check", "/api/tls-check" in _src_srv, "")
    check("tls_probe_endpoint 已接线到接口", "_sw.tls_probe_endpoint" in _src_srv, "")
    # 6) 模型调用与符号下载都接上 context（静态断言）
    with open(os.path.join(ROOT, "server.py"), encoding="utf-8", errors="replace") as f:
        src = f.read()
    check("两处模型调用均传 ssl context",
          src.count("context=_llm_ssl_context(cfg)") >= 2, "")
    check("env_health 带 tls 字段", '"tls": tls' in src, "")
    with open(os.path.join(ROOT, "stackwalk.py"), encoding="utf-8", errors="replace") as f:
        src2 = f.read()
    check("符号下载传 context", "context=self.ssl_context" in src2, "")
    check("转储分析构造 fetcher 时注入上下文", "https_ssl_context(cfg)" in src2, "")


def test_relax():
    """[relax] v2.26 可调放宽：只读白名单扩展 / 上限配置化 / 高危写降级（默认全部保守）"""
    print("[relax] v2.26 可调放宽（默认保守）")
    # 1) 新配置键注册 DEFAULT_CONFIG（铁律）
    for k in ("whitelist_extras", "hard_deny_as_confirm", "collect_probe_max",
              "collect_modules_max", "cmd_max_chars", "inject_threshold"):
        check("DEFAULT_CONFIG 注册 %s" % k, k in server.DEFAULT_CONFIG,
              "默认值 %r" % server.DEFAULT_CONFIG.get(k))
    # 2) 默认模式（extras=False）：这些一律拒
    #    （v2.36 起 vssadmin list / wevtutil el / fsutil dirty query 等常见只读写法已默认放行，
    #      vssadmin 的写子命令仍拒）
    for c in ("dism /online /cleanup-image /checkhealth", "sfc /verifyonly",
              "bcdedit /enum", "vssadmin delete shadows /all /quiet", "curl -s http://127.0.0.1",
              "$p = Get-Process; $p"):
        ok, why = server.check_command_allowed(c)
        check("默认拒: %s" % c[:38], ok is False, why)
    # 3) extras=True：只读子命令/语法放行
    for c in ("dism /online /cleanup-image /checkhealth", "dism /online /get-features",
              "sfc /verifyonly", "bcdedit /enum", "bcdedit",
              "vssadmin list shadows", "curl -s http://127.0.0.1",
              "quser", "fsutil dirty query c:", "net use",
              "net statistics server", "slmgr /dlv", "pnputil /enum-devices",
              "wevtutil el", "$procs = Get-Process; $procs"):
        ok, why = server.check_command_allowed(c, extras=True)
        check("extras 放行: %s" % c[:38], ok is True, why)
    # 4) extras=True：写子命令与危险语法仍拒
    for c in ("dism /online /enable-feature /featurename:x",
              "dism /online /cleanup-image /restorehealth",
              "sfc /scannow", "bcdedit /set testsigning on",
              "bcdedit /deletevalue nointegritychecks",
              "net use x: \\\\srv\\share", "taskkill /im notepad.exe",
              "Get-ChildItem | % { [IO.File]::Delete($_) }",
              "$x = format-volume -driveletter c",      # 赋值 RHS 绕过必须被拦
              "$a = $b = dism /online /enable-feature /all"):
        ok, why = server.check_command_allowed(c, extras=True)
        check("extras 仍拒: %s" % c[:38], ok is False, why)
    # 5) cmd_max_chars 可调
    ok, _ = server.check_command_allowed("Get-Process", max_chars=10)
    check("cmd_max_chars 生效", ok is False, "")
    # 6) 高危写降级：默认拒；relax=True 放过硬拦截
    r = server._write_step_checks("format C:")
    check("高危写默认硬拦截", bool(r) and "高危硬拦截" in r, "")
    check("relax=True 降级为可确认", server._write_step_checks("format C:", relax=True) is None, "")
    check("relax 不放松长度限制", server._write_step_checks("x" * 4001, relax=True) is not None, "")
    # 7) _hard_deny_relax：需配置开关 + 管理员调试模式同时满足
    check("开关关 → 不降级", server._hard_deny_relax({"hard_deny_as_confirm": True}, None) is False, "")
    sess = {"admin_mode": {"on": True, "until": time.time() + 600}}
    check("开关开+管理员模式 → 降级",
          server._hard_deny_relax({"hard_deny_as_confirm": True}, sess) is True, "")
    check("管理员模式过期 → 不降级",
          server._hard_deny_relax({"hard_deny_as_confirm": True},
                                  {"admin_mode": {"on": True, "until": time.time() - 10}}) is False, "")
    # 9) confirm_remember：同会话同类写操作免重复确认
    check("DEFAULT_CONFIG 注册 confirm_remember",
          "confirm_remember" in server.DEFAULT_CONFIG,
          "默认值 %r" % server.DEFAULT_CONFIG.get("confirm_remember"))
    check("_write_type 多词原生命令取前两词",
          server._write_type("reg add HKLM\\X /v a /d 1") == "reg add"
          and server._write_type("sc config wuauserv start= disabled") == "sc config", "")
    check("_write_type 其余取首词",
          server._write_type("Stop-Service wuauserv") == "stop-service", "")
    steps = [{"command": "sc config wuauserv start= disabled"},
             {"command": "sc stop wuauserv"}]
    sess0 = {"write_auto_types": []}
    check("未批准过 → 不自动执行", server._write_auto_ok(sess0, steps, {"confirm_remember": True}) is False, "")
    server.remember_write_types(sess0, steps)
    check("批准后记住类型", set(sess0["write_auto_types"]) == {"sc config", "sc stop"},
          repr(sess0.get("write_auto_types")))
    sess1 = dict(sess0)
    check("同类 → 自动执行", server._write_auto_ok(sess1, steps, {"confirm_remember": True}) is True, "")
    check("开关关 → 不自动执行", server._write_auto_ok(sess1, steps, {"confirm_remember": False}) is False, "")
    check("新类型 → 仍要确认",
          server._write_auto_ok(sess1, [{"command": "reg add HKLM\\X /v a /d 1"}],
                                {"confirm_remember": True}) is False, "")
    sess2 = dict(sess0)
    server.remember_write_types(sess2, [{"command": "format C:", "purpose": "x"}])
    check("高危类型永不记忆", server._write_auto_ok(sess2, [{"command": "format C:"}],
                                                   {"confirm_remember": True}) is False, "")
    check("高危步骤混入 → 整批不自动",
          server._write_auto_ok(sess1, steps + [{"command": "format C:"}],
                                {"confirm_remember": True}) is False, "")
    sess3 = {"write_auto_types": []}
    server.remember_write_types(sess3, steps, skip={1})
    check("跳过的步骤不记忆", "sc stop" not in set(sess3.get("write_auto_types") or []), "")
    with open(os.path.join(ROOT, "server.py"), encoding="utf-8", errors="replace") as f:
        src = f.read()
    check("自动执行路径接线（静态）", "【自动执行】" in src and "_write_auto_ok" in src, "")
    for frag in ('cfg.get("collect_probe_max")', 'cfg.get("collect_modules_max")',
                 'cfg.get("inject_threshold")', 'session=s)',
                 "whitelist_extras", "ALLOWED_EXTRAS_PREFIX"):
        check("server.py 含 %s" % frag, frag in src, "")


def test_configui():
    """设置面板：字段表必须覆盖 DEFAULT_CONFIG 全部键，且类型/范围/掩码正确。"""
    print("[configui] 设置面板覆盖全部配置项")
    fields = server.CONFIG_FIELDS
    keys = [f["key"] for f in fields]
    dup = sorted(set(k for k in keys if keys.count(k) > 1))
    check("字段 key 无重复", not dup, repr(dup))

    missing = sorted(k for k in server.DEFAULT_CONFIG if k not in set(keys))
    check("DEFAULT_CONFIG 全部键都已登记到设置面板", not missing, "未登记=%r" % missing)
    extra = sorted(k for k in keys if k not in server.DEFAULT_CONFIG)
    check("字段表无失效键（都还在 DEFAULT_CONFIG 里）", not extra, "多余=%r" % extra)

    gids = set(g for g, _ in server.CONFIG_GROUPS)
    badg = sorted(f["key"] for f in fields if f["group"] not in gids)
    check("字段分组均在 CONFIG_GROUPS 中定义", not badg, "越界=%r" % badg)
    emptyg = [g for g, _ in server.CONFIG_GROUPS if not [f for f in fields if f["group"] == g]]
    check("没有空分组", not emptyg, repr(emptyg))

    kinds = set(f["kind"] for f in fields)
    check("字段类型均在支持范围",
          kinds <= set(["text", "password", "int", "bool", "list", "path"]), "类型=%r" % kinds)
    badint = sorted(f["key"] for f in fields
                    if f["kind"] == "int" and (f.get("min") is None or f.get("max") is None))
    check("int 字段都有上下限", not badint, repr(badint))
    nolabel = sorted(f["key"] for f in fields if not str(f.get("label") or "").strip())
    check("字段都有中文标签", not nolabel, repr(nolabel))

    typerr = []
    for f in fields:
        v = server.DEFAULT_CONFIG[f["key"]]
        k = f["kind"]
        if k == "bool" and not isinstance(v, bool):
            typerr.append((f["key"], "bool", type(v).__name__))
        elif k == "int" and not isinstance(v, int):
            typerr.append((f["key"], "int", type(v).__name__))
        elif k == "list" and not isinstance(v, list):
            typerr.append((f["key"], "list", type(v).__name__))
        elif k in ("text", "password", "path") and not isinstance(v, str):
            typerr.append((f["key"], k, type(v).__name__))
    check("字段类型与默认值类型一致", not typerr, repr(typerr))

    # ---- 取值转换与钳制 ----
    fm = server.config_field_map()
    check("int 超上限被钳制", server.coerce_config_value(fm["max_rounds"], 9999) == fm["max_rounds"]["max"], "")
    check("int 低于下限被钳制", server.coerce_config_value(fm["max_rounds"], 0) == fm["max_rounds"]["min"], "")
    check("int 接受数字字符串", server.coerce_config_value(fm["max_rounds"], "20") == 20, "")
    try:
        server.coerce_config_value(fm["max_rounds"], "abc")
        check("int 非法值抛错", False, "未抛异常")
    except ValueError:
        check("int 非法值抛错", True, "")
    check("bool 字符串解析", server.coerce_config_value(fm["tls_skip_verify"], "true") is True and
          server.coerce_config_value(fm["tls_skip_verify"], "off") is False, "")
    check("list 按行解析并去空",
          server.coerce_config_value(fm["symbol_servers"], "https://a\nhttps://b\n\n") == ["https://a", "https://b"], "")
    check("list 兼容逗号", server.coerce_config_value(fm["symbol_servers"], "a,b") == ["a", "b"], "")
    check("list 接受数组", server.coerce_config_value(fm["symbol_servers"], ["a", " b "]) == ["a", "b"], "")
    check("text 去首尾空格", server.coerce_config_value(fm["model"], "  gpt-4o  ") == "gpt-4o", "")
    check("密钥掩码不泄露",
          server.mask_secret("sk-abcdefgh12345678") == "sk-a****5678" and
          server.mask_secret("short") == "****" and server.mask_secret("") == "", "")

    # ---- 静态接线 ----
    src = _read_src("server.py")
    check("GET /api/config 返回字段表", '["schema"] = config_schema_payload()' in src, "")
    check("POST /api/config 按字段表校验", "fields = config_field_map()" in src, "")
    check("密钥类只回掩码", 'masked["apikey"] = mask_secret' in src and
          'masked["lan_token"] = mask_secret' in src, "")
    html = _read_src(os.path.join("index.html"))
    check("前端按 schema 动态渲染", "renderConfig" in html and "cfgBody" in html, "")
    check("前端不再硬编码旧设置输入框",
          "cfgEndpoint" not in html and "cfgKey" not in html, "")
    check("前端有配置搜索与重新载入", 'id="cfgSearch"' in html and "btnReload" in html, "")


def _read_src(name):
    with open(os.path.join(ROOT, name), encoding="utf-8", errors="replace") as f:
        return f.read()


def test_progress():
    """v2.28 分析等待体验：工具开始执行即推 tool_start，前端有实时活动条。"""
    print("[progress] 分析过程实时反馈")
    src = _read_src("server.py")
    check("工具分发前发 tool_start", '"type": "tool_start", "name": fn,' in src, "")
    check("首轮预采集先报开始再报完成",
          src.count('"type": "tool_start"') >= 2 and "自动预采集完成（服务端）" in src, "")
    check("tool_start 有中文简述生成器", "def _tool_start_brief(" in src, "")
    b = server._tool_start_brief("collect", {"scope": "quick", "targets": "cpu,disk"})
    check("采集简述含目标", "数据采集" in b and "cpu,disk" in b, repr(b))
    b2 = server._tool_start_brief("run_readonly_command", {"command": "Get-Process | Sort CPU -desc | Select -First 10 " * 3})
    check("命令简述截断到 60 字符内", b2.startswith("执行只读命令：") and len(b2) < 80, repr(b2))
    check("写操作简述标注待确认", "待确认" in server._tool_start_brief("run_write_command", {}), "")
    check("未知工具不抛错", "调用" in server._tool_start_brief("mystery_tool", None), "")
    html = _read_src(os.path.join("index.html"))
    check("前端有活动指示条元素", 'id="actbar"' in html and 'id="actText"' in html, "")
    check("前端处理 tool_start 与计时",
          "tool_start" in html and "actShow" in html and "actStop" in html, "")
    check("tool_round 更新轮次", "actRound++" in html, "")
    check("同步分支也收尾指示条", "actStop();" in html, "")
    check("体检按钮标注耗时预期", "约 1 分钟" in html, "")


def test_speed():
    """v2.29 诊断提速：批量采集提示词 + 同轮工具并行 + 旧轮结果压缩 + 收敛提示。"""
    print("[speed] 诊断提速（降轮次/并行/压缩）")
    src = _read_src("server.py")
    # 1) 提示词效率改版
    for frag in ("效率铁律", "一次点齐", "禁止挤牙膏式采集", "2 轮工具调用内出结论",
                 "只有出现明确新疑点才补采下一轮"):
        check("PROMPT_CORE 含「%s」" % frag, frag in src, "")
    check("旧『一次 2~3 个目标』已移除", "一次 2~3 个目标，证据指向新疑点再补采下一轮" not in src, "")
    # 2) 同轮工具并行
    check("同轮工具并行执行（ThreadPoolExecutor）",
          "concurrent.futures.ThreadPoolExecutor(max_workers=4)" in src, "")
    check("并行兜底不 500", "工具并行执行异常" in src, "")
    check("emit 加锁（并行写 socket 防交错）", "_emit_lock" in src, "")
    check("ledger 写入加锁", src.count("with _LEDGER_LOCK:") >= 2, "")
    # 3) 旧轮工具结果压缩
    check("压缩助手存在", "def _squash_tool_content(" in src, "")
    nt, did = server._squash_tool_content("x" * 10000, 4000)
    check("超长结果被压缩", did and len(nt) < 4600 and "已压缩" in nt, len(nt))
    nt2, did2 = server._squash_tool_content("短结果", 4000)
    check("短结果原样保留", (not did2) and nt2 == "短结果", "")
    nt3, did3 = server._squash_tool_content("x" * 10000, 0)
    check("keep=0 不压缩", (not did3), "")
    check("循环内接线（tool_idx_rounds/_squashed）",
          "tool_idx_rounds" in src and "_squashed" in src and "tool_result_keep_chars" in src, "")
    check("压缩只作用于旧轮次（保留最近一轮全文）",
          "tool_idx_rounds[:-1]" in src, "")
    # 4) 收敛提示
    check("第 3 轮起注入收敛提示",
          "【收敛提示】" in src and "round_no >= 3" in src, "")
    check("轮次计数初始化", "round_no = 0" in src, "")
    # 5) 配置键登记（configui 守门会查 CONFIG_FIELDS，这里查 DEFAULT_CONFIG）
    check("DEFAULT_CONFIG 注册 tool_result_keep_chars",
          '"tool_result_keep_chars": 4000' in src, "")


def test_patch():
    """[patch] v2.30 补丁/驱动安装：wusa/pnputil/dism add-package 专属门槛（allow_patch_driver+管理员调试模式+确认卡片）"""
    print("[patch] v2.30 补丁/驱动安装门禁")
    # 1) 配置键注册（铁律：DEFAULT_CONFIG + CONFIG_FIELDS）
    check("DEFAULT_CONFIG 注册 allow_patch_driver", "allow_patch_driver" in server.DEFAULT_CONFIG,
          "默认值 %r" % server.DEFAULT_CONFIG.get("allow_patch_driver"))
    flds = [f.get("key") for f in getattr(server, "CONFIG_FIELDS", [])]
    check("CONFIG_FIELDS 登记 allow_patch_driver", "allow_patch_driver" in flds)

    # 2) 命中判定
    hits = [
        'wusa "C:\\p\\KB5034441.msu" /quiet /norestart',
        "pnputil /add-driver C:\\drv\\x.inf /install",
        "pnputil /delete-driver oem12.inf",
        "dism /online /add-package /packagepath:C:\\p\\x.cab",
        "Add-WindowsPackage -Online -PackagePath C:\\p\\x.cab",
    ]
    for c in hits:
        check("补丁/驱动命中: %s" % c[:44], server._patch_write_hit(c) is True)
    misses = ["pnputil /enum-drivers", "pnputil /get-drivers", "wmic cpu get name",
              "reg add HKLM\\SOFTWARE\\Test /v a /t REG_SZ /d 1 /f"]
    for c in misses:
        check("不命中: %s" % c[:44], server._patch_write_hit(c) is False)

    # 3) 门槛行为：管理员调试模式未开 → 拒；开了 → 放行；relax 覆盖一切
    wusa_cmd = 'wusa "C:\\p\\KB5034441.msu" /quiet /norestart'
    w1 = server._write_step_checks(wusa_cmd, relax=False, patch_ok=False)
    check("未开管理员调试模式 → 拒绝", w1 is not None and "管理员调试模式" in w1, str(w1))
    w2 = server._write_step_checks(wusa_cmd, relax=False, patch_ok=True)
    check("管理员调试模式开启 → 放行", w2 is None, str(w2))
    w3 = server._write_step_checks(wusa_cmd, relax=True)
    check("relax（hard_deny 降级）→ 放行", w3 is None, str(w3))

    # 4) 高危硬拦截不受影响
    w4 = server._write_step_checks("format D:", relax=False, patch_ok=True)
    check("format 仍硬拦截", w4 is not None and "硬拦截" in str(w4), str(w4))

    # 5) confirm_remember 类型分组：wusa 入多词表
    check("_write_type(wusa ...) == 'wusa /quiet'",
          server._write_type("wusa /quiet x.msu") == "wusa /quiet")
    check("_write_type(pnputil /add-driver ...) == 'pnputil /add-driver'",
          server._write_type("pnputil /add-driver x.inf /install") == "pnputil /add-driver")

    # 6) _patch_install_ok：配置关闭时管理员模式开了也不行
    sess_on = {"admin_mode": {"on": True, "until": time.time() + 600}}
    check("配置开+管理员模式开 → True",
          server._patch_install_ok(dict(server.DEFAULT_CONFIG, allow_patch_driver=True), sess_on) is True)
    check("配置关 → False（管理员模式开了也不行）",
          server._patch_install_ok(dict(server.DEFAULT_CONFIG, allow_patch_driver=False), sess_on) is False)
    check("配置开+普通会话 → False",
          server._patch_install_ok(dict(server.DEFAULT_CONFIG), {"admin_mode": {"on": False}}) is False)

    # 7) 工具描述与技能文件同步更新
    desc = ""
    for t in server.TOOLS_SPEC:
        if t.get("function", {}).get("name") == "run_write_command":
            desc = t["function"].get("description", "")
    check("run_write_command 描述含 wusa", "wusa" in desc)
    check("run_write_command 描述含 pnputil", "pnputil" in desc)
    try:
        sk = open(os.path.join(ROOT, "skills", "update-patch.md"), encoding="utf-8-sig").read()
        check("update-patch 技能含安装执行节", ("wusa" in sk and "pnputil /add-driver" in sk
                                        and "安装执行" in sk))
        check("update-patch 技能 triggers 含打补丁/装驱动", ("打补丁" in sk and "装驱动" in sk))
    except Exception as e:
        check("update-patch 技能可读", False, str(e))


def test_lanweb():
    """[lanweb] v2.31 局域网访问：所有启动模式生效，门禁逻辑（口令 Cookie/锁定/本机放行）单测"""
    print("[lanweb] v2.31 局域网开放（所有模式）")
    # 1) 配置文案同步（label 不再限定"无头模式"）
    flds = {f.get("key"): f for f in getattr(server, "CONFIG_FIELDS", [])}
    f = flds.get("lan_access") or {}
    check("CONFIG_FIELDS lan_access 标签已更新", "所有模式" in (f.get("label") or ""),
          str(f.get("label")))
    check("CONFIG_FIELDS lan_access 帮助含任意浏览器", "浏览器" in (f.get("help") or ""))
    check("DEFAULT_CONFIG 仍注册 lan_access/lan_token",
          "lan_access" in server.DEFAULT_CONFIG and "lan_token" in server.DEFAULT_CONFIG)

    # 2) 口令生成：8 位、无易混淆字符
    tok = server._lan_token_new()
    check("口令长度 8", len(tok) == 8, tok)
    check("口令字符集安全", all(c in "23456789abcdefghjkmnpqrstuvwxyz" for c in tok), tok)

    # 3) _lan_enable：返回 0.0.0.0 + 完整地址，LAN_AUTH 置位，token.txt 落盘
    saved_token_file = os.path.join(server.BASE_DIR, "token.txt")
    try:
        saved_tk = open(saved_token_file, encoding="utf-8").read() if os.path.isfile(saved_token_file) else None
    except Exception:
        saved_tk = None
    try:
        server.LAN_AUTH.update({"enabled": False, "token": "", "fails": 0, "lock_until": 0.0, "url": ""})
        bind, info = server._lan_enable({"lan_token": "testtok99"}, 8765)
        check("bind = 0.0.0.0", bind == "0.0.0.0")
        check("返回完整地址含口令", "testtok99" in info.get("url", "") and "/auth?t=" in info.get("url", ""),
              info.get("url", ""))
        check("LAN_AUTH.enabled 置位", server.LAN_AUTH.get("enabled") is True)
        check("LAN_AUTH.url 已缓存", server.LAN_AUTH.get("url") == info.get("url"))
        check("token.txt 已写出", os.path.isfile(saved_token_file) and
              "testtok99" in open(saved_token_file, encoding="utf-8").read())
    finally:
        server.LAN_AUTH.update({"enabled": False, "token": "", "fails": 0, "lock_until": 0.0, "url": ""})
        try:
            if saved_tk is not None:
                open(saved_token_file, "w", encoding="utf-8").write(saved_tk)
            elif os.path.isfile(saved_token_file):
                os.remove(saved_token_file)
        except Exception:
            pass

    # 4) 门禁单测：伪造请求对象逐场景验证
    class _FakeReq(object):
        def __init__(self, ip, path="/", cookie="", token_hdr=""):
            self.client_address = (ip, 0)
            self.path = path
            self.headers = {"Cookie": cookie, "X-Auth-Token": token_hdr}
            self.sent = None
        def _send(self, code, body, ctype=None):
            self.sent = (code, body)

    server.LAN_AUTH.update({"enabled": False, "token": "abc123xy", "fails": 0, "lock_until": 0.0})
    check("门禁未启用 → 恒放行", server._lan_gate_check(_FakeReq("192.168.1.50")) is True)

    server.LAN_AUTH["enabled"] = True
    check("本机 127.0.0.1 → 恒放行",
          server._lan_gate_check(_FakeReq("127.0.0.1")) is True)
    check("本机 ::1 → 恒放行", server._lan_gate_check(_FakeReq("::1")) is True)
    check("/auth 路径放行（换票端点）",
          server._lan_gate_check(_FakeReq("192.168.1.50", path="/auth?t=abc123xy")) is True)

    r1 = _FakeReq("192.168.1.50")
    ok1 = server._lan_gate_check(r1)
    check("远端无凭据 → 401", ok1 is False and r1.sent and r1.sent[0] == 401, str(r1.sent))

    r2 = _FakeReq("192.168.1.50", cookie="opstoken=abc123xy")
    check("远端正确 Cookie → 放行", server._lan_gate_check(r2) is True)
    r3 = _FakeReq("192.168.1.50", token_hdr="abc123xy")
    check("远端正确 X-Auth-Token → 放行", server._lan_gate_check(r3) is True)
    r4 = _FakeReq("192.168.1.50", cookie="opstoken=wrongtok")
    ok4 = server._lan_gate_check(r4)
    check("远端错误口令 → 401", ok4 is False and r4.sent[0] == 401)

    # 错 5 次 → 锁 60 秒 → 429
    server.LAN_AUTH["fails"] = 4
    r5 = _FakeReq("192.168.1.50")
    server._lan_gate_check(r5)
    check("第 5 次错误触发锁定", server.LAN_AUTH.get("lock_until", 0) > time.time())
    r6 = _FakeReq("192.168.1.50", cookie="opstoken=abc123xy")
    ok6 = server._lan_gate_check(r6)
    check("锁定期间正确口令也 → 429", ok6 is False and r6.sent and r6.sent[0] == 429, str(r6.sent))

    server.LAN_AUTH.update({"enabled": False, "token": "", "fails": 0, "lock_until": 0.0, "url": ""})


def test_collector():
    """[collector] v2.32 远程采集包：win/linux 打包、回传配置烘焙、端点在位"""
    print("[collector] v2.32 远程采集包")
    # 0) 端点存在性
    check("do_GET 含 /api/collector", "/api/collector" in
          open(os.path.join(ROOT, "server.py"), encoding="utf-8-sig").read())
    src = open(os.path.join(ROOT, "server.py"), encoding="utf-8-sig").read()
    check("do_POST 含 /api/upload-raw", "/api/upload-raw" in src)
    check("upload-raw 走统一门禁（do_POST 开头已 gate）",
          src.find("def do_POST") != -1 and "_lan_gate_check" in src)

    # 1) Windows 包
    server.LAN_AUTH["token"] = "unittest01"
    try:
        zbytes, sid = server.build_collector_zip("win", "", "http://10.3.1.6:8765",
                                                 dict(server.DEFAULT_CONFIG))
        check("win 包生成非空", isinstance(zbytes, bytes) and len(zbytes) > 10000, str(len(zbytes)))
        check("sid 为空时自动新建", bool(sid) and re.match(r"^[a-zA-Z0-9_\-]{4,40}$", sid), sid)
        import io as _io
        import zipfile as _zf
        zf = _zf.ZipFile(_io.BytesIO(zbytes))
        names = zf.namelist()
        for need in ("DiagKit.ps1", "Probes.ps1", "collect-upload.ps1",
                     "collect-and-send.cmd", "README.txt"):
            check("win 包含 %s" % need, need in names, str(names))
        ps1 = zf.read("collect-upload.ps1").decode("utf-8-sig")
        check("ps1 烘焙服务地址", "http://10.3.1.6:8765" in ps1)
        check("ps1 烘焙任务 sid", sid in ps1)
        check("ps1 烘焙回传口令", "unittest01" in ps1)
        check("ps1 走 /api/upload-raw", "/api/upload-raw" in ps1)
        check("ps1 带 UTF-8 BOM（PS5.1 兼容）",
              zf.read("collect-upload.ps1")[:3] == b"\xef\xbb\xbf")
        cmd = zf.read("collect-and-send.cmd").decode("gbk")
        check("cmd 纯 ASCII（GBK 控制台安全）", cmd.isascii())
        zf.close()

        # 2) Linux 包
        z2, sid2 = server.build_collector_zip("linux", "task__123", "http://10.3.1.6:8765",
                                              dict(server.DEFAULT_CONFIG))
        zf2 = _zf.ZipFile(_io.BytesIO(z2))
        names2 = zf2.namelist()
        for need in ("collect-linux.sh", "collect-and-send.sh", "README.txt"):
            check("linux 包含 %s" % need, need in names2, str(names2))
        run = zf2.read("collect-and-send.sh").decode("utf-8")
        check("linux 回传含 curl + 口令", "curl" in run and "unittest01" in run)
        check("linux 绑定指定 sid", "task__123" in run or "task__123" in
              zf2.read("README.txt").decode("utf-8"))
        check("linux 采集脚本含 systemd/日志/磁盘项",
              all(k in zf2.read("collect-linux.sh").decode("utf-8")
                  for k in ("systemctl", "journalctl", "df -hP", "free -m")))
        zf2.close()

        # 3) 非法 sid 清洗
        z3, sid3 = server.build_collector_zip("linux", "../../evil!!", "http://x",
                                              dict(server.DEFAULT_CONFIG))
        check("非法 sid 被清洗", re.match(r"^[a-zA-Z0-9_\-]*$", sid3) and sid3 == "evil",
              sid3)
    finally:
        server.LAN_AUTH["token"] = ""

    # 4) 文件名清洗（回传通道防穿越）
    check("sanitize_filename 防目录穿越",
          server.sanitize_filename("..\\..\\x.json") == "x.json",
          server.sanitize_filename("..\\..\\x.json"))
    check("sanitize_filename 兜底名", server.sanitize_filename("") == "report.json")


def test_configpath():
    """v2.31：配置收敛到 data\\config.json，根目录不再暴露；老路径保留兜底读取"""
    print("== 配置路径收敛（v2.31） ==")
    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(ROOT, "server.py"), encoding="utf-8", errors="replace") as f:
        src = f.read()
    check("CONFIG_DIR 指向 data", 'CONFIG_DIR = os.path.join(BASE_DIR, "data")' in src, "")
    check("CONFIG_PATH 在 data 下", 'CONFIG_PATH = os.path.join(CONFIG_DIR, "config.json")' in src, "")
    check("保留老路径兜底", "LEGACY_CONFIG_PATH" in src and "_migrate_legacy_config" in src, "")
    check("save_config 自动建目录", "os.makedirs(CONFIG_DIR, exist_ok=True)" in src, "")
    import server as _s
    check("运行期配置落在 data 目录", os.path.dirname(_s.CONFIG_PATH) == os.path.join(_s.BASE_DIR, "data"), _s.CONFIG_PATH)
    check("load_config 迁移后可用", isinstance(_s.load_config(), dict), "")


def test_secretcrypto():
    """v2.32：apikey/lan_token 加密落盘（enc:v1:...），读取解密、保存加密、掩码回显不变。"""
    print("== 密钥加密落盘（v2.32） ==")
    import base64
    import server as _s
    check("加解密函数就位", hasattr(_s, "encrypt_secret") and hasattr(_s, "decrypt_secret"), "")
    e = _s.encrypt_secret("sk-test-1234567890")
    check("落盘形态 enc:v1: 前缀", e.startswith("enc:v1:"), e[:14])
    check("密文不含明文", "sk-test" not in e, "")
    check("往返解密一致", _s.decrypt_secret(e) == "sk-test-1234567890", "")
    check("明文串原样透传", _s.decrypt_secret("plain-key") == "plain-key", "")
    check("防篡改→解密为空", _s.decrypt_secret(e[:-6] + "Zzzzzz" if not e.endswith("Zzzzzz") else e[:-6] + "Aaaaaa") == "", "")
    check("enc:串不二次加密", _s.encrypt_secret(e) == e, "")
    # load/save 闭环（临时目录，不动真实配置）
    orig_cp, orig_dir = _s.CONFIG_PATH, _s.CONFIG_DIR
    tdir = os.path.join(os.environ.get("TEMP", "."), "opsagent_reg_enc")
    os.makedirs(tdir, exist_ok=True)
    _s.CONFIG_DIR = tdir
    _s.CONFIG_PATH = os.path.join(tdir, "config.json")
    try:
        _s.save_config({"apikey": "sk-live-9999", "lan_token": "tok12345"})
        disk = json.load(open(_s.CONFIG_PATH, encoding="utf-8"))
        check("save 后盘上为加密串", disk["apikey"].startswith("enc:v1:") and disk["lan_token"].startswith("enc:v1:"), "")
        back = _s.load_config()
        check("load 后内存为明文", back["apikey"] == "sk-live-9999" and back["lan_token"] == "tok12345", "")
        check("掩码基于明文", _s.mask_secret(back["apikey"]) == "sk-l****9999", _s.mask_secret(back["apikey"]))
    finally:
        _s.CONFIG_PATH, _s.CONFIG_DIR = orig_cp, orig_dir
        try:
            os.remove(os.path.join(tdir, "config.json"))
        except Exception:
            pass
    with open(os.path.join(ROOT, "server.py"), encoding="utf-8", errors="replace") as f:
        src = f.read()
    check("POST 拒收 enc: 回传（防二次加密）", 's.startswith("enc:")' in src, "")

def test_observability():
    """v2.33：结构化运行日志（卡点定位）+ 自我优化质量信号与沉淀候选。"""
    print("== 可观测性与自我优化（v2.33） ==")
    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(ROOT, "server.py"), encoding="utf-8", errors="replace") as f:
        src = f.read()
    check("opslog 模块存在", os.path.isfile(os.path.join(ROOT, "opslog.py")), "")
    check("run_agent_loop 接受 tid", "def run_agent_loop(cfg, history, uploads=None, sid=None, session=None, emit=None, tid=None)" in src, "")
    check("请求入口建 trace", 'new_trace("chat_stream"' in src and 'new_trace("chat"' in src, "")
    check("工具调用埋点", 'tool_%s" % fn' in src, "")
    check("/api/trace 接口", '"/api/trace"' in src, "")
    check("/api/insights 接口", '"/api/insights"' in src, "")
    check("/api/feedback 接口", '"/api/feedback"' in src, "")
    check("会话骨架含 feedback 键", '"feedback": ""' in src, "")
    import opslog as T
    import tempfile
    d = tempfile.mkdtemp()
    tr = T.Tracer(d)
    tid = tr.new_trace("chat", "s1", "测试")
    with tr.span(tid, "llm_round_1", model="m"):
        pass
    tr.event(tid, "tool_collect", ms=100, args={"scope": "quick"}, level="info")
    tr.finish(tid, ok=True, ms=150, skills=["bsod"], rounds=1)
    recs = tr.read(limit=100)
    check("JSONL 落盘可读", len(recs) >= 4, str(len(recs)))
    sm = T.summarize(recs)
    check("卡点排行含模型与工具", any(x["name"].startswith("llm_round") for x in sm["spans"])
          and any(x["name"] == "tool_collect" for x in sm["spans"]), str([x["name"] for x in sm["spans"]]))
    # v2.35：任务级耗时（平均/最近一次）+ 阶段级 avg_ms/last_ms
    tk = sm.get("tasks") or {}
    check("任务耗时聚合含平均与最近一次", tk.get("count") == 1 and tk.get("avg_ms") == 150
          and tk.get("last_ms") == 150, str(tk))
    tc = [x for x in sm["spans"] if x["name"] == "tool_collect"][0]
    check("阶段排行含平均每次与最近一次", tc.get("avg_ms") == 100 and tc.get("last_ms") == 100,
          str({k: tc.get(k) for k in ("avg_ms", "last_ms", "total_ms")}))
    with open(os.path.join(ROOT, "diag.html"), encoding="utf-8", errors="replace") as f:
        dh = f.read()
    check("诊断台展示任务平均/最近一次与阶段平均/最近一次", "最近一次耗时" in dh and "平均每次" in dh
          and "last_ms" in dh and "avg_ms" in dh, "")
    check("密钥脱敏不进日志", "sk-secret" not in json.dumps(tr.read(limit=100)), "")
    import server as _s
    ins = _s.build_insights()
    check("insights 返回度量与候选", "metrics" in ins and "candidates" in ins and "bottlenecks" in ins, "")
    check("insights 只读声明", "不自动写入知识库" in ins.get("note", ""), "")


def test_symwait():
    """v2.34：后台符号化完成后要立刻唤醒读取——不能在持有 SESSION_LOCK 的会话同步之后才 set。
    复现：chat 请求全程持有 SESSION_LOCK 时，read_upload 等后台符号化结果不应被拖到超时。"""
    print("== 后台符号化不阻塞读取（v2.34） ==")
    tmp = tempfile.mkdtemp()
    saved = "t_symwait__x.dmp"
    norm_path = os.path.join(tmp, saved + ".norm.json")
    with open(norm_path, "w", encoding="utf-8") as f:
        json.dump({"关键结论": "解析中", "符号化调用栈": {"状态": "后台分析中"}}, f, ensure_ascii=False)

    class _DummyIngest(object):
        @staticmethod
        def finalize_symbols(np_, src, base, cfg):
            time.sleep(0.25)          # 模拟符号化耗时（远小于 45s 等待上限）
            with open(np_, "w", encoding="utf-8") as f:
                json.dump({"关键结论": "最终结论", "符号化调用栈": {"状态": "已完成"}}, f, ensure_ascii=False)
            return {"状态": "已完成"}, {"状态": "已完成"}

    old_ingest, old_up = server._ingest, server.UPLOADS_DIR
    server._ingest = _DummyIngest
    server.UPLOADS_DIR = tmp
    server.SESSION_LOCK.acquire()          # 模拟 /api/chat 正在跑，整轮都持锁
    try:
        server._start_sym_worker(saved, {}, dump_path=os.path.join(tmp, saved))
        t0 = time.time()
        content, _isj, _src = server._load_evidence(
            {"norm": saved + ".norm.json", "saved": saved, "norm_kind": "json"})
        dt = time.time() - t0
        check("会话锁被占用时读取仍即时返回", dt < 5, "%.2fs" % dt)
        check("读到的是符号化后的最终结果", "已完成" in (content or ""), (content or "")[:60])
        check("worker 已先 set 事件再做会话同步", "ev.set()" in _read_src("server.py").split("同步会话里的 meta")[0][-900:], "")
    finally:
        server.SESSION_LOCK.release()
        server._ingest, server.UPLOADS_DIR = old_ingest, old_up
        shutil.rmtree(tmp, ignore_errors=True)


def test_v236():
    """v2.36：目标级采集缓存（合集↔单目标互通）+ 只读白名单补充 + 重型递归扫描防护。"""
    print("== 目标级缓存 / 白名单补充 / 递归扫描防护（v2.36） ==")
    import subprocess as _sp
    tmp = tempfile.mkdtemp()
    try:
        for fn in ("Probes.ps1", "DiagKit.ps1"):
            with open(os.path.join(tmp, fn), "w", encoding="utf-8") as f:
                f.write("# stub\n")
        rep = os.path.join(tmp, "Reports")
        os.makedirs(rep)
        old_resolve, old_quiet = server.resolve_diagkit, server._quiet_run
        old_out = server.PROBE_OUTPUT_DIR
        old_admin = server.IS_ADMIN
        calls = []
        state = {"n": 0}

        def fake_quiet(cli, timeout):
            cmd = cli[-1]
            calls.append(cmd)
            if "Probes.ps1" in cmd:
                mm = re.search(r"-Probes\s+(\S+)", cmd)
                probes = mm.group(1).split(",") if mm else []
                obj = {"Tool": "DiagKit", "Version": "x", "CollectTime": "now", "Host": "T",
                       "IsAdmin": False, "Requested": probes, "ElapsedSec": 1.0,
                       "Data": {p: {"probe": p, "值": 1} for p in probes}, "Errors": []}
                out = ("===PROBE_JSON_BEGIN===\n" + json.dumps(obj, ensure_ascii=False)
                       + "\n===PROBE_JSON_END===\n")
                return _sp.CompletedProcess(cli, 0, out.encode("utf-8"), b"")
            mm = re.search(r"-Sections\s+'([^']*)'", cmd)
            secs = mm.group(1).split(",") if mm else []
            state["n"] += 1
            data = {}
            for s in secs:
                data[server.DIAG_DATA_KEY.get(s, s)] = {"sec": s}
            with open(os.path.join(rep, "R%02d.json" % state["n"]), "w", encoding="utf-8") as f:
                json.dump({"Modules": secs, "ElapsedSec": 2.0, "IsAdmin": False, "Data": data}, f)
            return _sp.CompletedProcess(cli, 0, b"", b"")

        server.resolve_diagkit = lambda cfg: tmp
        server._quiet_run = fake_quiet
        server.PROBE_OUTPUT_DIR = os.path.join(tmp, "probes")
        server.IS_ADMIN = False
        server._COLLECT_CACHE.clear()
        cfg = {"collect_cache_sec": 600, "collect_probe_max": 6, "collect_modules_max": 6,
               "probe_timeout": 30}
        try:
            # ---- 探针：目标级复用 ----
            t1 = server.tool_collect_probe({"probes": "disk-cleanup,large-files"}, cfg,
                                           session={}, sid="s-v236")
            check("合集采集调用一次、含两个目标",
                  len(calls) == 1 and "disk-cleanup,large-files" in calls[0], calls[-1][-90:])
            check("合集结果含两个目标数据", '"disk-cleanup"' in t1 and '"large-files"' in t1, t1[:120])
            t2 = server.tool_collect_probe({"probes": "large-files"}, cfg, session={}, sid="s-v236")
            check("单点已采目标不重复执行脚本", len(calls) == 1, str(len(calls)))
            check("单点命中缓存并只返回该目标",
                  "缓存复用" in t2 and '"large-files"' in t2 and '"disk-cleanup"' not in t2, t2[:160])
            t3 = server.tool_collect_probe({"probes": "large-files,disk-health"}, cfg,
                                           session={}, sid="s-v236")
            probe_args = calls[-1].split("-Probes")[1].split("-OutFile")[0].strip() if len(calls) > 1 else ""
            check("部分命中只补采缺失目标",
                  len(calls) == 2 and probe_args == "disk-health", repr(probe_args))
            check("合并结果同时含缓存与补采数据",
                  '"disk-health"' in t3 and '"large-files"' in t3 and "缓存复用" in t3, t3[:160])
            server.tool_collect_probe({"probes": "large-files"}, cfg, session={}, sid="s-v236",
                                      force=True)
            check("force=true 忽略缓存重采",
                  len(calls) == 3 and "-Probes large-files" in calls[-1], calls[-1][-80:])

            # ---- 模块：目标级复用 ----
            m1 = server.tool_collect_modules({"modules": "memory"}, cfg, session={}, sid="s-v236")
            check("模块首次采集带 overview", "-Sections 'overview,memory'" in calls[-1], calls[-1][-90:])
            check("模块结果含 Memory/Overview", '"Memory"' in m1 and '"Overview"' in m1, m1[:160])
            n_before = len(calls)
            m2 = server.tool_collect_modules({"modules": "memory,disk"}, cfg, session={}, sid="s-v236")
            check("模块部分命中只补采 disk",
                  len(calls) == n_before + 1 and "-Sections 'disk'" in calls[-1], calls[-1][-90:])
            check("模块合并结果含三项",
                  '"Memory"' in m2 and '"Overview"' in m2 and '"Disk"' in m2 and "缓存复用" in m2,
                  m2[:200])
            m3 = server.tool_collect_modules({"modules": "memory"}, cfg, session={}, sid="s-v236")
            check("模块单点已采直接命中", len(calls) == n_before + 1 and "缓存复用" in m3, m3[:120])
        finally:
            server.resolve_diagkit, server._quiet_run = old_resolve, old_quiet
            server.PROBE_OUTPUT_DIR = old_out
            server.IS_ADMIN = old_admin
            server._COLLECT_CACHE.clear()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # ---- 白名单补充：vssadmin list 等常见只读写法默认放行 ----
    for c in ("vssadmin list shadowstorage", "vssadmin list shadows", "vssadmin list writers",
              "fsutil volume diskfree C:", "wevtutil el",
              "Get-Volume | Where-Object {$_.DriveLetter} | Select-Object DriveLetter,"
              "@{n='SizeGB';e={[math]::Round($_.Size/1GB,1)}}",
              "Get-ChildItem 'C:\\Users\\x\\Downloads' -File | Select-Object "
              "@{n='D';e={$_.LastWriteTime.ToString('yyyy-MM-dd')}},Name"):
        ok, why = server.check_command_allowed(c)
        check("白名单放行: " + c[:48], ok, why)
    for c in ("vssadmin delete shadows /all /quiet",
              "vssadmin resize shadowstorage /for=C: /on=D: /maxsize=10GB",
              "vssadmin revert shadowstorage", "vssadmin create shadow /for=C:",
              "[math]::Round([IO.File]::ReadAllText('C:\\x'))", "Get-Process | % { $_.Kill() }",
              "Get-Process | Where-Object { $_.Delete() }"):
        ok, why = server.check_command_allowed(c)
        check("白名单拒绝: " + c[:48], not ok, "被放行")
    ok, why = server.check_command_allowed("vssadmin delete shadows /all", extras=True)
    check("extras 模式也拒绝 vssadmin 写子命令", not ok, "被放行")

    # ---- 重型递归扫描防护 ----
    B = chr(92)
    blocked = [
        "Get-ChildItem C:" + B + " -Directory -Force | Select-Object Name,@{n='GB';e={[int]((Get-ChildItem $_.FullName -Recurse -File -Force).Sum/1GB)}}",
        "Get-ChildItem 'C:" + B + "Users' -Recurse -File -Force",
        "Get-ChildItem C:" + B + "Windows -Recurse -Directory",
        "Get-ChildItem -Path C:" + B + " -Recurse -Directory",
        "Get-ChildItem C:" + B + "Program Files -Recurse -File",
        "Get-ChildItem C:" + B + "Users -Recurse -Depth 3 -File",
    ]
    for c in blocked:
        hit, why = server.check_heavy_scan(c)
        check("拦截重型递归: " + c[:52], hit, why)
    allowed = [
        "Get-ChildItem C:" + B + "Users" + B + "jlwang45" + B + "AppData" + B + "Local" + B + "Temp -Recurse -File | Sort-Object Length | Select-Object -First 10",
        "Get-ChildItem C:" + B + "Windows" + B + "Logs -Recurse -Filter *.evtx",
        "Get-ChildItem C:" + B + " -Directory -Force | Select-Object Name",
        "Get-ChildItem C:" + B + " -Directory -Recurse -Depth 2",
        "Get-ChildItem C:" + B + "Users" + B + "jlwang45" + B + ".workbuddy -Recurse -File | Sort-Object Length -Descending | Select-Object -First 12",
    ]
    for c in allowed:
        hit, why = server.check_heavy_scan(c)
        check("放行定向/浅层枚举: " + c[:52], not hit, why)
    src = _read_src("server.py")
    check("只读命令执行前调用重型扫描防护", "heavy, why = check_heavy_scan(cmd)" in src, "")
    check("系统提示含禁止盘根递归引导", "禁止对盘根" in src, "")
    with open(os.path.join(ROOT, "skills", "disk-clean.md"), encoding="utf-8", errors="replace") as f:
        sk = f.read()
    check("磁盘技能提示禁止盘根递归", "取证红线（速度）" in sk and "-Recurse" in sk, "")


def test_secsw():
    """[secsw] v2.37：管理员调试模式下授权处置企业安全管控软件（仍经确认卡片）"""
    print("== 企业管控软件处置授权（v2.37） ==")
    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(ROOT, "server.py"), encoding="utf-8", errors="replace") as f:
        src = f.read()
    check("allow_sec_sw_admin 已注册默认 True",
          server.DEFAULT_CONFIG.get("allow_sec_sw_admin") is True, str(server.DEFAULT_CONFIG.get("allow_sec_sw_admin")))
    check("设置面板登记 allow_sec_sw_admin",
          "allow_sec_sw_admin" in [f.get("key") for f in server.CONFIG_FIELDS], "")

    # 1) 目标识别
    for c in ("Stop-Service ekrn -Force", "sc config ekrnEpfw start= disabled",
              "reg delete HKLM\\SOFTWARE\\ESET /f", "msiexec /x {GUID} /qn # ESET",
              "Remove-Item 'C:////Program Files\\ESET' -Recurse", "Stop-Service cgesvc",
              "taskkill /f /im ekrn.exe"):
        check("识别管控软件: %s" % c[:28], server._sec_sw_target(c), c)
    for c in ("Stop-Service wuauserv", "Remove-Item C:////Temp////old.log",
              "reg add HKLM\\SOFTWARE\\VendorX /v a /d 1",
              "Set-Service -Name Spooler -StartupType Disabled"):
        check("不误判: %s" % c[:28], not server._sec_sw_target(c), c)

    # 2) 门禁：未开管理员模式 → 拒绝；开启 → 放行；其余高危仍拒
    r = server._write_step_checks("Stop-Service ekrn -Force")
    check("未开管理员模式拒绝处置管控软件", bool(r) and "管理员调试模式" in r, str(r))
    check("未开管理员模式也不放行其注册表删除",
          "管理员调试模式" in str(server._write_step_checks("reg delete HKEY_LOCAL_MACHINE\\SOFTWARE\\ESET /f")), "")
    check("开启后放行 Stop-Service",
          server._write_step_checks("Stop-Service ekrn -Force", sec_ok=True) is None, "")
    check("开启后放行卸载",
          server._write_step_checks('msiexec /x "{GUID}" /qn # ESET', sec_ok=True) is None, "")
    check("开启后放行 HKLM\\SOFTWARE 注册表删除",
          server._write_step_checks("reg delete HKEY_LOCAL_MACHINE\\SOFTWARE\\ESET /f", sec_ok=True) is None, "")
    check("非管控目标的 HKLM\\SOFTWARE 删除仍硬拒",
          bool(server._write_step_checks("reg delete HKEY_LOCAL_MACHINE\\SOFTWARE\\VendorX /f", sec_ok=True)), "")
    check("开启后仍硬拒 format", bool(server._write_step_checks("format C:", sec_ok=True)), "")
    check("开启后仍硬拒 diskpart", bool(server._write_step_checks("diskpart /s x.txt", sec_ok=True)), "")
    check("普通软件写操作不受影响",
          server._write_step_checks("Stop-Service wuauserv") is None
          and server._write_step_checks("Remove-Item C:////Temp////old.log") is None, "")
    check("非管控目标的 HKLM\\SOFTWARE 删除未开启时仍硬拒",
          "高危硬拦截" in str(server._write_step_checks("reg delete HKEY_LOCAL_MACHINE\\SOFTWARE\\VendorX /f")), "")

    # 2b) confirm_remember 也不自动执行管控软件写操作
    cr = {"confirm_remember": True}
    sess_cr = {"admin_mode": {"on": True, "until": time.time() + 600}, "write_auto_types": ["stop-service"]}
    check("confirm_remember 不自动执行管控软件处置",
          server._write_auto_ok(sess_cr, [{"command": "Stop-Service ekrn -Force"}], cr) is False, "")
    check("confirm_remember 对普通服务仍生效",
          server._write_auto_ok(sess_cr, [{"command": "Stop-Service wuauserv"}], cr) is True, "")

    # 3) _sec_sw_admin_ok：开关 + 管理员模式双条件
    on_sess = {"admin_mode": {"on": True, "until": time.time() + 600}}
    off_sess = {"admin_mode": {"on": False}}
    check("默认配置 + 管理员模式 → True",
          server._sec_sw_admin_ok(dict(server.DEFAULT_CONFIG), on_sess) is True)
    check("普通会话 → False",
          server._sec_sw_admin_ok(dict(server.DEFAULT_CONFIG), off_sess) is False)
    check("策略关闭 → False（管理员模式开了也不行）",
          server._sec_sw_admin_ok(dict(server.DEFAULT_CONFIG, allow_sec_sw_admin=False), on_sess) is False)
    check("过期管理员模式 → False",
          server._sec_sw_admin_ok(dict(server.DEFAULT_CONFIG),
                                  {"admin_mode": {"on": True, "until": time.time() - 5}}) is False)

    # 4) 提示词：两态分别说明
    ap_on = server.admin_prompt(on_sess, dict(server.DEFAULT_CONFIG))
    ap_off = server.admin_prompt(on_sess, dict(server.DEFAULT_CONFIG, allow_sec_sw_admin=False))
    check("管理员提示词说明已授权并给 ecoqos 路径",
          ("企业安全管控软件" in ap_on) and ("确认卡片" in ap_on) and ("ecoqos.ps1" in ap_on), ap_on[:160])
    check("策略关闭时提示词不再授权", ("已授权处置" not in ap_off) and ("allow_sec_sw_admin" in ap_off), ap_off[:160])

    # 5) ecoqos 脚本存在且调用 SetProcessInformation
    ep = os.path.join(ROOT, "tools", "ecoqos.ps1")
    check("tools/ecoqos.ps1 存在", os.path.isfile(ep), ep)
    if os.path.isfile(ep):
        sk = open(ep, encoding="utf-8", errors="replace").read()
        check("ecoqos 使用 SetProcessInformation", "SetProcessInformation" in sk and "0x0200" in sk, "")
        check("ecoqos 支持 -Name/-Id/-On/-Off/-List",
              all(t in sk for t in ("$Name", "$Id", "$On", "$Off", "$List")), "")

    # 6) 技能/知识同步：不再写死"任何模式都不碰"
    try:
        me = open(os.path.join(ROOT, "skills", "managed-env.md"), encoding="utf-8-sig").read()
        check("managed-env 技能改为分模式表述", ("管理员调试模式" in me) and ("永远不包含" not in me), "")
    except Exception as e:
        check("managed-env 可读", False, str(e))

    # 7) 工具描述同步
    desc = ""
    for t in server.TOOLS_SPEC:
        if t.get("function", {}).get("name") == "run_write_command":
            desc = t["function"].get("description", "")
    check("run_write_command 描述说明管控软件授权",
          ("企业安全管控软件" in desc) and ("管理员调试模式" in desc), desc[:120])



def test_evolve():
    """[evolve] v2.38：自我进化闭环（一键沉淀/升格技能、召回反馈回流、教训注入）。"""
    print("== 自我进化闭环（v2.38） ==")
    import shutil as _sh
    import tempfile as _tf
    tmp = _tf.mkdtemp(prefix="evolve_")
    old_kb_dir = _kb._KB_DIR
    old_les = server.LESSONS_PATH
    old_sess = server.SESSIONS_DIR
    old_up = server.UPLOADS_DIR
    try:
        _kb.init_kb(tmp)
        server._skills.init_skills(tmp)
        server.LESSONS_PATH = os.path.join(tmp, "lessons.json")
        server.SESSIONS_DIR = os.path.join(tmp, "sessions")
        server.UPLOADS_DIR = os.path.join(tmp, "sessions", "uploads")
        os.makedirs(server.SESSIONS_DIR, exist_ok=True)

        sid = "tevolve238"
        reply = ("1) 总体判断：这是 0x3B 蓝屏，与 ESET 驱动兼容性相关，紧迫度高。\n"
                 "2) 问题清单：驱动 eamonm.sys 版本过旧，建议 IT 报备升级。\n"
                 "3) 关键证据摘录：BugCheck 0x3B，参数 0xC0000005；模块 eamonm.sys。\n"
                 "4) 下一步：升级 ESET 至新版并复测，观察 24 小时是否复发。") * 2
        s0 = server.load_session(sid)
        s0["title"] = "测试会话 0x3B 蓝屏 回归"
        s0["history"] = [{"role": "user", "content": "电脑蓝屏 0x3B 蓝屏 回归 测试"},
                         {"role": "assistant", "content": reply}]
        s0["log"] = [{"type": "steps", "items": [
            {"name": "collect_probe", "args": {"targets": "bsod"}},
            {"name": "collect_modules", "args": {"targets": "bsod"}}]}]
        server.save_session(s0)

        # ---- 技能匹配加权钩子已注册 ----
        check("技能匹配反馈加权钩子已注册", callable(getattr(server._skills, "_SCORE_ADJUST", None)))

        # ---- 案例召回记账 + 反馈提权/降权 ----
        cp, _m = _kb.kb_save({"title": "回归案例 0x3B 蓝屏 eamonm.sys 兼容",
                              "symptom": "蓝屏 0x3B 回归测试",
                              "root_cause": "ESET 驱动兼容性", "keywords": "0x3B,eamonm.sys,蓝屏"})
        check("案例可沉淀", bool(cp) and os.path.isfile(cp))
        _t, hits = _kb.kb_search("0x3B 蓝屏 eamonm.sys", scope="cases", with_hits=True)
        check("检索返回命中清单（含统计键）",
              bool(hits) and hits[0]["key"].startswith("case:") and hits[0]["kind"] == "case", str(hits[:1]))
        key0 = hits[0]["key"]
        _kb.record_recalls([{"key": h["key"], "kind": h["kind"], "title": h["title"]} for h in hits])
        ls = _kb.learning_summary()
        check("召回被记账", ls["召回次数"] >= 1 and ls["条目"][0]["recalls"] >= 1, str(ls.get("召回次数")))
        check("无反馈时排序系数=1.0", _kb.outcome_boost(key0) == 1.0, str(_kb.outcome_boost(key0)))
        _kb.apply_outcome([key0], "good")
        check("好评提权 ×1.2", abs(_kb.outcome_boost(key0) - 1.2) < 1e-6, str(_kb.outcome_boost(key0)))
        _kb.apply_outcome([key0], "bad", prev_rating="good")
        check("改判差评先撤销好评再降权 ×0.65",
              abs(_kb.outcome_boost(key0) - 0.65) < 1e-6, str(_kb.outcome_boost(key0)))
        e = [r for r in _kb.learning_summary()["条目"] if r["key"] == key0][0]
        check("改判后好评归零、差评=1", e["good"] == 0 and e["bad"] == 1, str(e))
        check("有效率按好评/(好评+差评) 计算", _kb.learning_summary()["有效率"] == 0.0,
              str(_kb.learning_summary().get("有效率")))
        _kb.apply_outcome([key0], "good", prev_rating="bad")
        check("再改判好评：差评撤销、好评恢复", _kb.outcome_boost(key0) == 1.2, str(_kb.outcome_boost(key0)))

        # ---- 技能匹配同样吃反馈加权 ----
        sp, sm = server._skills.skill_save({
            "id": "evolve-test-238", "name": "回归技能 238", "triggers": "独特触发词二三八",
            "keywords": "独特触发词二三八", "category": "经验", "priority": 40,
            "body": "## 适用信号\n独特触发词二三八\n## 执行流程\n1. 先取证再结论，采集 bsod 与事件日志。\n"
                    "## 判据规则\n看到 0x3B 且模块 eamonm.sys 判为驱动兼容性问题。\n"
                    "## 输出模板\n① 判断 ② 清单 ③ 证据 ④ 下一步"})
        check("技能可沉淀到 learned", bool(sp) and os.path.isfile(sp) and "learned" in sp, sm)
        m1 = server._skills.match("独特触发词二三八")
        check("新技能可被匹配", bool(m1) and m1[0][0]["id"] == "evolve-test-238", str(m1[:1])[:120])
        server._skills.set_score_adjust(_kb.outcome_boost)
        _kb.apply_outcome(["skill:evolve-test-238"], "bad")
        _kb.apply_outcome(["skill:evolve-test-238"], "bad")
        _kb.apply_outcome(["skill:evolve-test-238"], "bad")
        m2 = server._skills.match("独特触发词二三八")
        check("差评多的技能降权（分数降低或掉出阈值）",
              (not m2) or (m1 and m2[0][1] < m1[0][1]), "%s -> %s" % (m1[:1] and m1[0][1], m2[:1] and m2[0][1]))

        # ---- 会话评估 → 一键沉淀案例（防重复） ----
        info = server._score_session(server.load_session(sid))
        check("高质量会话达标候选", info["cand_ok"] and info["score"] >= 70, str(info["score"]))
        cand = server._candidate_from(info)
        dr = cand.get("skill_draft") or {}
        check("候选含技能草稿（名称/触发词/正文≥80字）",
              bool(dr.get("name")) and bool(dr.get("triggers")) and len(dr.get("body") or "") >= 80,
              str(dr)[:120])
        check("未沉淀时 saved 为空", cand.get("saved") == "", str(cand.get("saved")))
        r1 = server.evolve_save_case(sid)
        check("一键沉淀案例成功", r1.get("ok") and r1.get("file"), str(r1))
        check("案例文件记录了会话 id（可查重）", _kb.case_by_session(sid)[0] != "")
        r2 = server.evolve_save_case(sid)
        check("重复一键沉淀被拦下（已沉淀）", r2.get("ok") and r2.get("already"), str(r2))
        check("低分会话不达沉淀门槛", not server.evolve_save_case("tnosuch")[0] if False else
              server.evolve_save_case("tnosuch").get("ok") is False)
        ins = server.build_insights()
        cc = [x for x in ins.get("candidates", []) if x.get("sid") == sid]
        check("诊断台候选标记已沉淀", bool(cc) and bool(cc[0].get("saved")), str(cc[:1])[:160])
        check("insights 含 learning.kb 与 lessons",
              isinstance(ins.get("learning"), dict) and "kb" in ins["learning"] and "lessons" in ins["learning"])

        # ---- 一键升格技能 ----
        r3 = server.evolve_save_skill(sid, dr)
        check("一键升格为技能成功", r3.get("ok") and r3.get("file"), str(r3))
        sk = server._skills.get_skill("evolve-test-238") or server._skills.load_all()[-1]
        check("升格后的技能可加载且带来源会话",
              any(not x["builtin"] for x in server._skills.load_all()))
        learned_files = os.listdir(os.path.join(tmp, "skills", "learned"))
        src_ok = False
        for fn in learned_files:
            with io.open(os.path.join(tmp, "skills", "learned", fn), encoding="utf-8-sig") as f:
                if ("source_sid: " + sid) in f.read(2048):
                    src_ok = True
        check("技能 frontmatter 记录 source_sid", src_ok, str(learned_files))
        r4 = server.evolve_save_skill(sid, {"name": "x", "triggers": "", "body": "太短"})
        check("升格校验：缺触发词/正文过短被拒", r4.get("ok") is False, str(r4))

        # ---- 教训沉淀 → 注入系统提示 → 删除 ----
        check("无教训时系统提示不追加教训段", "## 历史教训" not in server.build_system_prompt({}, [], []))
        l1 = server.add_lesson("不要建议卸载企业管控软件，先核对版本并给 IT 报备话术",
                               sid=sid, title="测试会话 0x3B", rating="bad")
        check("差评原因可沉淀为教训", bool(l1) and l1.get("id"), str(l1))
        check("重复教训去重", server.add_lesson("不要建议卸载企业管控软件，先核对版本并给 IT 报备话术") is None)
        check("过短文本不成教训", server.add_lesson("嗯") is None)
        lp = server.lessons_prompt()
        check("教训提示含避免标签与内容", "历史教训" in lp and "【避免】" in lp and "不要建议卸载" in lp, lp[:120])
        sp_all = server.build_system_prompt({}, [], [])
        check("教训自动注入系统提示", "不要建议卸载" in sp_all and "## 历史教训" in sp_all,
              "不要建议卸载" in sp_all)
        l2 = server.add_lesson("先跑现场采集再下结论确实有效", sid=sid, title="t", rating="good")
        check("好评说明沉淀为有效经验", "【有效】" in server.lessons_prompt() and bool(l2))
        d = server.delete_lesson(l1["id"])
        check("教训可删除", d.get("ok") and l1["id"] not in [x.get("id") for x in server.load_lessons()], str(d))
        check("删除不存在的教训返回错误", server.delete_lesson("lnope").get("ok") is False)

        # ---- 会话召回账本 → 反馈回流的键 ----
        s1 = server.load_session(sid)
        s1["kb_recalls"] = [{"ts": "t", "query": "0x3B", "items": [
            {"key": key0, "kind": "case", "title": "回归案例"}]}]
        _learned_id = os.path.splitext(learned_files[0])[0]
        s1["skills_injected"] = [_learned_id]
        keys, titles = server._session_learning_keys(s1)
        check("反馈回流键含召回的案例与激活技能",
              key0 in keys and ("skill:" + _learned_id) in keys, str(keys))
        check("反馈回流带标题（技能名可解析）", bool(titles.get("skill:" + _learned_id)), str(titles))
    finally:
        _kb.init_kb(old_kb_dir or ROOT)
        server._skills.init_skills(ROOT)
        server.LESSONS_PATH = old_les
        server.SESSIONS_DIR = old_sess
        server.UPLOADS_DIR = old_up
        _sh.rmtree(tmp, ignore_errors=True)


def test_manual():
    """[manual] v2.39：预计人工检测耗时（效率对比）与诊断台展示。"""
    print("== 预计人工检测耗时 · 效率对比（v2.39） ==")
    import tempfile as _tf
    import opslog as T
    tmp = _tf.mkdtemp(prefix="manual_")
    tr = T.Tracer(tmp)
    # 任务 A：多动作 + 重复命令/检索应去重；写操作不去重
    ta = tr.new_trace("chat_stream", "s1", "蓝屏排查效率对比")
    with tr.span(ta, "prefetch_collect", probes="recent-crashes"):
        pass
    with tr.span(ta, "llm_round_stream_1", model="m"):
        pass
    tr.event(ta, "tool_collect", ms=100, args={"scope": "quick", "targets": "a,b"}, level="info")
    tr.event(ta, "tool_collect", ms=100, args={"scope": "deep", "targets": "c"}, level="info")
    tr.event(ta, "tool_run_readonly_command", ms=10, args={"command": "Get-Date"}, level="info")
    tr.event(ta, "tool_run_readonly_command", ms=10, args={"command": "Get-Date"}, level="info")
    tr.event(ta, "tool_read_local_file", ms=10, args={"path": "C:////x.dmp"}, level="info")
    tr.event(ta, "tool_read_upload", ms=10, args={"filename": "a.log"}, level="info")
    tr.event(ta, "tool_kb_search", ms=10, args={"query": "0x3B"}, level="info")
    tr.event(ta, "tool_kb_search", ms=10, args={"query": "0x3B"}, level="info")
    tr.event(ta, "tool_run_write_command", ms=10, args={"command": "x"}, level="info")
    tr.event(ta, "tool_run_write_command", ms=10, args={"command": "x"}, level="info")
    tr.event(ta, "tool_kb_save", ms=10, args={"title": "t"}, level="info")
    tr.finish(ta, ok=True, ms=60000, skills=["bsod"], rounds=5, reply_len=1200)
    # 任务 B：无动作，只有基础理解 + 分析轮次
    tb = tr.new_trace("chat", "s2", "简单问答")
    with tr.span(tb, "llm_round_stream_1", model="m"):
        pass
    tr.finish(tb, ok=True, ms=30000, skills=[], rounds=2, reply_len=0)
    # 任务 C：失败收尾无 ms，不参与统计
    tc = tr.new_trace("chat", "s3", "中断任务")
    tr.finish(tc, ok=False, ms=None, skills=[], rounds=0, reply_len=0)

    recs = tr.read(limit=1000)
    m = T.manual_est(recs)
    check("参与统计的任务数（无 ms 不计）", m["count"] == 2, str(m["count"]))
    check("返回估算规则表（12 项）", len(m["rules"]) == 12 and m["rules"][0]["key"] == "base", str(len(m["rules"])))
    rows = {r["trace"]: r for r in m["rows"]}
    ra = rows[ta]
    # 期望: base30+prefetch45+quick2*60+deep90+readonly45(去重)+file45+upload20+search60(去重)+write2*120+kb_save180+round5*20+reply3*60
    exp_a = 30 + 45 + 120 + 90 + 45 + 45 + 20 + 60 + 240 + 180 + 100 + 180
    check("任务 A 人工估算=动作次数×系数（含去重/写操作不去重）",
          ra["manual_ms"] == exp_a * 1000, "%s vs %s" % (ra["manual_ms"], exp_a * 1000))
    bc = {b["key"]: b for b in ra["breakdown"]}
    check("重复只读命令去重计 1 条", bc["readonly_cmd"]["count"] == 1, str(bc.get("readonly_cmd")))
    check("重复检索去重计 1 次", bc["kb_search"]["count"] == 1, str(bc.get("kb_search")))
    check("写操作不去重计 2 次", bc["write_cmd"]["count"] == 2, str(bc.get("write_cmd")))
    check("快采按目标数计 2 个", bc["collect_quick"]["count"] == 2 and bc["collect_quick"]["unit"] == "目标", str(bc.get("collect_quick")))
    check("报告按 500 字折算（1200 字→3 段）", bc["reply"]["count"] == 3 and bc["reply"]["unit"] == "500字", str(bc.get("reply")))
    check("分项按小计降序", all(ra["breakdown"][i]["sub_ms"] >= ra["breakdown"][i + 1]["sub_ms"]
                                 for i in range(len(ra["breakdown"]) - 1)))
    check("任务 A 节省与倍数", ra["saved_ms"] == exp_a * 1000 - 60000
          and abs(ra["ratio"] - round(exp_a * 1000.0 / 60000, 1)) < 1e-6, "%s / %s" % (ra["saved_ms"], ra["ratio"]))
    check("主要人工耗时项非空", bool(ra["top"]), str(ra["top"]))
    rb = rows[tb]
    check("无动作任务只计基础理解+分析轮次", rb["manual_ms"] == (30 + 2 * 20) * 1000, str(rb["manual_ms"]))
    check("回复为空不计撰写时间", "reply" not in {b["key"] for b in rb["breakdown"]}, str(rb["breakdown"]))
    check("汇总：累计人工/实际/节省", m["total_manual_ms"] == (exp_a + 70) * 1000 and m["total_ai_ms"] == 90000
          and m["total_saved_ms"] == (exp_a + 70) * 1000 - 90000,
          "%s %s" % (m["total_manual_ms"], m["total_ai_ms"]))
    check("汇总：整体效率倍数=人工合计÷AI合计",
          abs(m["overall_ratio"] - round((exp_a + 70) * 1000.0 / 90000, 1)) < 1e-6, str(m["overall_ratio"]))
    check("汇总：平均每任务耗时", m["avg_manual_ms"] == int(round((exp_a + 70) * 1000 / 2.0))
          and m["avg_ai_ms"] == 45000, "%s %s" % (m["avg_manual_ms"], m["avg_ai_ms"]))
    check("rows 按时间倒序且条数限制生效", m["rows"][0]["ts"] >= m["rows"][-1]["ts"]
          and len(T.manual_est(recs, limit_rows=1)["rows"]) == 1)

    # 接入 /api/insights
    import server as _s
    ins = _s.build_insights()
    check("insights 返回 manual 块", isinstance(ins.get("manual"), dict) and "rows" in ins["manual"]
          and "rules" in ins["manual"], str(list((ins.get("manual") or {}).keys())))
    mt = ins.get("metrics") or {}
    check("metrics 含人工均耗/效率倍数/累计节省",
          all(k in mt for k in ("manual_avg_ms", "efficiency_ratio", "saved_total_ms")), str(sorted(mt.keys())))
    if ins["manual"].get("count"):
        check("metrics 与 manual 汇总一致",
              mt["efficiency_ratio"] == ins["manual"]["overall_ratio"]
              and mt["saved_total_ms"] == ins["manual"]["total_saved_ms"],
              "%s / %s" % (mt.get("efficiency_ratio"), ins["manual"].get("overall_ratio")))
    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(ROOT, "diag.html"), encoding="utf-8", errors="replace") as f:
        dh = f.read()
    check("诊断台含效率对比卡片与版本标识（v2.39+）",
          "效率对比 · 预计人工检测耗时" in dh and "预计人工均耗" in dh
          and any(("v2.%d" % v) in dh for v in range(39, 47)), "")
    check("诊断台支持展开明细与系数口径", "toggleM" in dh and "估算口径与单次耗时系数" in dh
          and "manual_ms" in dh and "breakdown" in dh, "")
    with open(os.path.join(ROOT, "README.md"), encoding="utf-8", errors="replace") as f:
        rd = f.read()
    check("README 记录 v2.39 效率对比", "v2.39" in rd and "预计人工" in rd, "")


def test_waiting():
    """[waiting] v2.40：等待体验升级——进度元数据/中间进展/缓存标注/提示词与前端进度面板。"""
    print("== 等待体验升级 · 进度可见（v2.40） ==")
    import server as _s
    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(ROOT, "server.py"), encoding="utf-8", errors="replace") as f:
        src = f.read()

    # ---- 后端：进度元数据 ----
    m = _s._tool_progress_meta("collect", {"scope": "quick", "targets": "a,b"})
    check("快采预计耗时=3s+1.5s×目标", m["eta_ms"] == 6000 and m["kind"] == "collect", str(m))
    check("快采 why 说明只读且带目标数", "只读" in m["why"] and "2 项" in m["why"], m["why"])
    m = _s._tool_progress_meta("collect", {"scope": "deep", "targets": "a,b,c"})
    check("深采预计耗时=5s+3s×目标", m["eta_ms"] == 14000, str(m))
    check("全面体检预计 45 秒", _s._tool_progress_meta("collect", {"scope": "full"})["eta_ms"] == 45000)
    check("旧名 collect_diagnostics 也按全面体检", _s._tool_progress_meta("collect_diagnostics", {})["eta_ms"] == 45000)
    m = _s._tool_progress_meta("run_readonly_command", {"command": "Get-Date"})
    check("只读命令元数据", m["kind"] == "cmd" and m["eta_ms"] == 4000 and m["why"], str(m))
    check("只读命令简述不再重复拼接命令", m["brief"] == "执行只读命令：Get-Date", m["brief"])
    long_cmd = "Get-Process | Sort-Object CPU -Descending | Select-Object -First 10 " * 3
    lb = _s._tool_progress_meta("run_readonly_command", {"command": long_cmd})["brief"]
    check("超长命令简述带省略号", lb.endswith("…") and len(lb) < len(long_cmd), lb[-20:])
    check("读文件/读附件按 read 类", _s._tool_progress_meta("read_upload", {"filename": "a.log"})["kind"] == "read")
    check("知识检索按 kb 类", _s._tool_progress_meta("kb_search", {"query": "0x3B"})["kind"] == "kb")
    check("写操作按 write 类", _s._tool_progress_meta("run_write_command", {})["kind"] == "write")
    m = _s._tool_progress_meta("mystery_tool", {})
    check("未知工具回退 generic 且 why 非空", m["kind"] == "generic" and m["eta_ms"] == 6000 and m["why"], str(m))

    # ---- 后端：事件协议源码 ----
    check("tool_start 带 tcid/eta/why/kind",
          '"tcid": tc.get("id") or ""' in src and '"eta_ms": _pm["eta_ms"]' in src
          and '"kind": _pm["kind"]' in src, "")
    check("预采集 tool_start 也带预计耗时与类型",
          '"eta_ms": 8000, "kind": "collect"' in src and '"tcid": "prefetch"' in src, "")
    check("step 事件带 tcid 供目标级打勾", '"step": steps[-1],\n                          "tcid": tc.get("id") or ""' in src
          or '"step": steps[-1],' in src and '"tcid": tc.get("id") or ""' in src, "")
    check("每轮取证完成下发 progress 事件", '"type": "progress", "round": round_no' in src
          and "轮取证完成" in src, "")
    check("采集缓存命中在 step 标签显式标注", "缓存复用（0 秒）：%s" in src
          and "部分缓存复用" in src, "")
    check("采集结果文案注明本次 0 秒", "缓存复用（本次 0 秒）：" in src, "")
    check("提示词：结论先行最高优先级", "结论先行（最高优先级）" in _s.PROMPT_CORE
          and "第一段就是「总体判断」" in _s.PROMPT_CORE, "")
    check("提示词：等待透明（缓存复用显式说明）", "等待透明（协作要求）" in _s.PROMPT_CORE
          and "缓存复用（本次 0 秒）" in _s.PROMPT_CORE, "")
    check("提示词：超时保底先给阶段性结论", "超时/失败保底" in _s.PROMPT_CORE
          and "阶段性结论" in _s.PROMPT_CORE, "")

    # ---- 前端：进度面板 ----
    with open(os.path.join(ROOT, "index.html"), encoding="utf-8", errors="replace") as f:
        html = f.read()
    for ele in ("actList", "actStopBtn", "actEta", "actFill", "actHint", "actProg"):
        check("进度面板元素 #" + ele, ('id="%s"' % ele) in html)
    check("保留旧活动条元素（回归兼容）", 'id="actbar"' in html and 'id="actText"' in html)
    check("心跳文案表与每 4 秒轮换", "const ACT_HINTS" in html and "Date.now() - actHintAt >= 4000" in html
          and "'collect:'" not in html and "collect: [" in html, "")
    check("目标级任务开始/完成函数", "function actTaskStart(ev)" in html and "function actTaskDone(ev)" in html
          and "actRenderTasks()" in html, "")
    check("前端处理 progress 事件", "ev.type === 'progress'" in html and "actShow(ev.text" in html, "")
    check("tool_start 传给面板预计耗时与原因", "actTaskStart(ev);" in html and "eta_ms: ev.eta_ms" in html
          and "why: ev.why" in html, "")
    check("step 到达打勾并切换到模型分析态", "actTaskDone(ev);" in html and "模型正在综合分析…" in html, "")
    check("预计剩余与超时转不确定动画", "预计约 " in html and "剩余约 " in html
          and "已超过预计" in html and "bar.classList.add('over')" in html, "")
    check("面板可直接点停止（已采证据保留提示）", "_actStopBtn.onclick" in html and "stopTask();" in html
          and "已采集的证据会保留" in html, "")
    check("为什么等待的说明前缀", "为什么等：" in html, "")
    check("保留旧函数 actShow/actStop", "function actShow(text, meta)" in html and "function actStop()" in html, "")


def test_disk_smart():
    """[disksmart] v2.41：NVMe SMART/Health 日志直读——探针与深采补齐真实磨损/通电/写入/介质错误。"""
    print("== 磁盘健康数据补全 · NVMe SMART 直读（v2.41） ==")
    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    BASE = os.path.dirname(ROOT)
    DK = os.path.join(BASE, "DiagKit")
    if not os.path.isdir(DK):
        DK = os.path.join(ROOT, "DiagKit")
    with open(os.path.join(DK, "Probes.ps1"), encoding="utf-8-sig", errors="replace") as f:
        pb = f.read()
    check("探针内嵌 NVMe 健康日志直读实现",
          "DiagKit.NvmeSmart" in pb and "Get-NvmeSmartHealth" in pb
          and "0x2D1400" in pb and "StorageAdapterProtocolSpecificProperty" in pb, "")
    check("探针取真实字段：寿命/备用块/通电/介质错误/写入量",
          all(k in pb for k in ("PercentageUsed", "AvailableSpare", "PowerOnHours", "MediaErrors", "WrittenTB", "UnsafeShutdowns")), "")
    check("disk-health 输出磨损=已用寿命%、来源标注 NVMe 直读、含临界告警与写入TB",
          "$row['磨损'] = $h.PercentageUsed" in pb and "NVMe 健康日志直读" in pb
          and "临界告警" in pb and "数据写入TB" in pb and "介质错误" in pb, "")
    check("读不到时退回 Get-StorageReliabilityCounter 且提示 Wear 可能不准",
          "Get-StorageReliabilityCounter" in pb and "磨损可能不准" in pb, "")
    check("临界告警位解析 0 = 无", "ConvertTo-CritWarnText" in pb and "'无'" in pb, "")

    with open(os.path.join(DK, "DiagKit.ps1"), encoding="utf-8-sig", errors="replace") as f:
        dk = f.read()
    check("深采 disk 模块新增 NvmeSmart 与 Reliability",
          "$diskD.NvmeSmart = @()" in dk and "$diskD.Reliability = @()" in dk and "Get-NvmeSmartHealth" in dk
          and "DataWrittenTB" in dk, "")
    check("深采保留 ATA 失败预测字段并注明 NVMe 无条目属正常",
          "MSStorageDriver_FailurePredictStatus" in dk and "不代表缺数据" in dk, "")
    check("深采控制台输出 NVMe 健康摘要行", "NVMe健康 : " in dk and "磨损 ' + $n.PercentageUsed" in dk, "")

    import skills as _sk
    _sk.init_skills(ROOT)
    for q in ("帮我看看磁盘健康，SSD 正常吗", "硬盘健康怎么样，通电时间多少", "查一下 SSD 寿命和磨损"):
        hits = _sk.match(q, [], limit=2)
        check("技能匹配命中 disk-storage：%s" % q, bool(hits) and hits[0][0]["id"] == "disk-storage",
              str([(h[0]["id"], round(h[1], 1)) for h in hits]))
    sk = _sk.get_skill("disk-storage") or {}
    body = sk.get("body") or ""
    check("磁盘技能计划只采相关探针（disk-health,disk-cleanup）",
          list(sk.get("probes") or []) == ["disk-health", "disk-cleanup"], str(sk.get("probes")))
    check("规程写明 NVMe 数据来源优先级与字段",
          "NvmeSmart" in body and "PercentageUsed" in body and "Reliability" in body
          and "临界告警" in body and "异常断电" in body, "")
    check("规程纠正两条误判：Smart 为空≠无数据、Wear=0 不可当寿命依据",
          "为空 ≠ 没有 SMART 数据" in body and "Wear" in body and "恒为" in body, "")

    with open(os.path.join(ROOT, "README.md"), encoding="utf-8", errors="replace") as f:
        rd = f.read()
    check("README 记录 v2.41 NVMe SMART 直读", "v2.41" in rd and "NVMe SMART/Health" in rd
          and "PercentageUsed" in rd, "")
    with open(os.path.join(ROOT, "diag.html"), encoding="utf-8", errors="replace") as f:
        dh = f.read()
    check("诊断台版本标识 v2.41+", any(("OpsAgent v2.%d" % v) in dh for v in range(41, 47)), "")




def test_battery():
    """[battery] v2.42：电池健康探针补全（powercfg 电池报告兜底）+ 技能触发词 + 采集异常防护。"""
    print("== 电池健康补全与采集异常防护（v2.42） ==")
    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    DK = os.path.join(os.path.dirname(ROOT), "DiagKit")
    if not os.path.isdir(DK):
        DK = os.path.join(ROOT, "DiagKit")
    with open(os.path.join(DK, "Probes.ps1"), encoding="utf-8-sig", errors="replace") as f:
        pb = f.read()
    check("电池探针含 powercfg 电池报告 XML 兜底",
          "Get-BatteryReportData" in pb and "powercfg /batteryreport /xml" in pb
          and "DesignCapacity" in pb and "FullChargeCapacity" in pb and "CycleCount" in pb, "")
    check("电池探针输出健康度/损耗/循环次数/数据来源/电池信息",
          all(k in pb for k in ("健康度", "损耗", "循环次数", "数据来源", "电池信息", "供电状态")), "")
    check("电池探针区分「没有电池」与「查询失败」",
          "查询 Win32_Battery 失败" in pb and "不等于没有电池" in pb and "系统未识别到电池" in pb, "")
    check("电池探针仅在 root\\wmi 缺项时才调用电池报告",
          "if ($design -le 0 -or $full -le 0 -or $cycles -lt 0)" in pb
          and "Get-BatteryReportData" in pb, "")
    check("电量/供电状态带中文文案且容忍空值",
          "已接通电源" in pb and "未知" in pb, "")

    with open(os.path.join(DK, "DiagKit.ps1"), encoding="utf-8-sig", errors="replace") as f:
        dk = f.read()
    check("深采 thermal 电池容量同样走电池报告兜底",
          dk.count("function Get-BatteryReportData") == 1 and "$rep = Get-BatteryReportData" in dk
          and "DesignMWh" in dk and "WearPct" in dk, "")

    with open(os.path.join(ROOT, "server.py"), encoding="utf-8", errors="replace") as f:
        sv = f.read()
    check("run_powershell 空输出自动重试一次",
          "def run_powershell" in sv and "for _attempt in (0, 1):" in sv
          and "_quiet_run(cli, timeout)" in sv, "")
    check("只读命令无输出时给出可辨识说明，不误导为「设备不存在」",
          "命令已执行完成但没有任何输出" in sv and "无输出属正常" in sv
          and "不能" in sv and "直接断言设备不存在" in sv, "")
    check("模块采集只认本次新产出的 JSON（旧报告不再冒充本次结果）",
          "before_json" in sv and "未产出新结果" in sv and "MissingModules" in sv
          and "没有产出新的采集结果" in sv and "以下模块本次未产出数据" in sv, "")
    check("模块未产出时证据账本只记实际产出",
          "_ledger_collect(session, \"deep\", produced)" in sv, "")
    check("探针点采空输出也重试一次，失败文案注明已重试",
          "not os.path.isfile(out_file)" in sv and "已重试 1 次" in sv, "")

    import skills as _sk
    _sk.init_skills(ROOT)
    hh = _sk.get_skill("hardware-health") or {}
    trig = hh.get("triggers") or []
    check("hardware-health 触发词含电池类词条",
          all(t in trig for t in ("电池", "检测电池", "电池健康度", "电池损耗")), str(trig[:12]))
    for q in ("检测电池", "电池健康怎么样", "看看电池损耗", "电池健康度", "帮我查一下电池"):
        hits = _sk.match(q, [], limit=2)
        check("技能匹配命中 hardware-health：%s" % q,
              bool(hits) and hits[0][0]["id"] == "hardware-health",
              str([(h[0]["id"], round(h[1], 1)) for h in hits]))
    body = hh.get("body") or ""
    check("规程含健康度/循环判据与「采集失败≠没有电池」提醒",
          "健康度" in body and "循环" in body and "≠ 没有电池" in body and "数据来源" in body, "")

    # 实机：点采 battery（有电池应出健康度/循环；无电池或读不到时也必须给出明确原因）
    import importlib
    srv = importlib.import_module("server")
    cfg = dict(srv.load_config())
    cfg["diagkit_path"] = DK
    r = srv.tool_collect_probe({"probes": "battery"}, cfg, session={}, sid="t-batt242", force=True)
    j = None
    try:
        j = json.loads(r[r.find("{"): r.rfind("}") + 1])
    except Exception:
        pass
    batt = ((j or {}).get("Data") or {}).get("battery") or {}
    check("实机点采 battery 返回结构化数据", bool(batt) and isinstance(batt, dict), r[:200])
    st = batt.get("电池状态") or {}
    cap = batt.get("容量与寿命") or {}
    check("实机电池输出含 电池状态（型号/电量/供电状态）或明确查询状态",
          (bool(st.get("型号")) and bool(st.get("供电状态"))) or bool(batt.get("查询状态")),
          str(list(batt.keys())))
    check("实机电池给出健康度/损耗/循环次数，或明确说明取不到的原因",
          ("健康度" in cap and "循环次数" in cap) or ("说明" in cap) or ("查询状态" in batt),
          str(cap)[:200])

    with open(os.path.join(ROOT, "README.md"), encoding="utf-8", errors="replace") as f:
        rd = f.read()
    check("README 记录 v2.42 电池健康补全", "v2.42" in rd and "batteryreport" in rd
          and "健康度" in rd, "")
    with open(os.path.join(ROOT, "diag.html"), encoding="utf-8", errors="replace") as f:
        dh = f.read()
    check("诊断台版本标识 v2.42+", any(("OpsAgent v2.%d" % v) in dh for v in range(42, 47)), "")


def test_diag_layout():
    """[layout] v2.45：诊断台改为顶部标签页切换（每板块一页）+ 累积列表分页。"""
    print("== 诊断台标签页切换与分页（v2.45） ==")
    import re as _re
    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(ROOT, "diag.html"), encoding="utf-8", errors="replace") as f:
        dh = f.read()
    hs = [h for h in _re.findall(r"<h2>([^<]+)</h2>", dh) if "请通过" not in h]
    check("五个板块标题齐全",
          hs == ["运行概览 · 效率对比 · 卡点排行", "自我进化 · 沉淀候选",
                 "自我进化 · 学习效果（召回与反馈回流）", "最近请求日志", "版本迭代说明"], str(hs))
    tabs = _re.findall(r'data-tab="([a-z]+)"', dh)
    check("顶部 5 个切换按钮（overview/cands/learning/logs/changelog）",
          tabs == ["overview", "cands", "learning", "logs", "changelog"], str(tabs))
    check("导航容器与按钮激活态样式", 'id="tabs"' in dh and ".tab.active{" in dh and ".page.active{" in dh, "")
    for name in ("overview", "cands", "learning", "logs", "changelog"):
        i_p = dh.index('id="page-%s"' % name)
        nxt = dh.find('<section class="page', i_p)
        seg = dh[i_p: nxt if nxt != -1 else len(dh)]
        cid = {"overview": ('id="kpis"', 'id="manual"', 'id="bn"'),
               "cands": ('id="cands"',), "learning": ('id="learning"',),
               "logs": ('id="logs"', 'id="logpath"'), "changelog": ('id="changelog"',)}[name]
        allc = ('id="kpis"', 'id="manual"', 'id="bn"', 'id="cands"', 'id="learning"', 'id="logs"', 'id="changelog"')
        others = [x for x in allc if x not in cid and x in seg]
        check("page-%s 仅含本板块容器" % name, all(x in seg for x in cid) and not others, str(others))
    check("总览页仍保留三个子节（h3×3 且 3 个 .sect）",
          all(x in dh for x in ("<h3>运行概览</h3>", "<h3>效率对比 · 预计人工检测耗时</h3>", "<h3>卡点排行</h3>"))
          and dh.count('class="sect') == 3, str(dh.count('class="sect')))
    check("切换脚本：showTab/tabFromHash/hashchange 支持 #hash 直达",
          "function showTab(" in dh and "function tabFromHash(" in dh
          and "hashchange" in dh and "showTab(tabFromHash(),true)" in dh, "")
    check("通用分页函数与每页条数配置",
          "function paging(" in dh and "function pagerHTML(" in dh and "function goPage(" in dh
          and "PAGE_SIZE={cands:10, logs:20, changelog:10, kb:10, lessons:10, manual:10}" in dh, "")
    for key in ("cands", "logs", "changelog", "kb", "lessons", "manual"):
        check("列表分页接入：%s" % key, "pagerHTML('%s'" % key in dh, "")
    check("请求日志拉取上限提升到 1000 条且分页展示",
          "LOG_LIMIT=1000" in dh and "'/api/trace?limit='+LOG_LIMIT" in dh, "")
    check("页码越界自动钳制 + 自动刷新在输入时不冲掉编辑",
          "if(cur>pages) cur=pages;" in dh and "INPUT|TEXTAREA|SELECT" in dh, "")
    check("页签数量角标（cands/learning/logs/changelog）",
          all(('id="cnt-%s"' % k) in dh for k in ("cands", "learning", "logs", "changelog")), "")
    check("诊断台版本标识 v2.46", "OpsAgent v2.46" in dh, "")
    with open(os.path.join(ROOT, "README.md"), encoding="utf-8", errors="replace") as f:
        rd = f.read()
    check("README 记录 v2.45 标签页与分页", "v2.45" in rd and "标签页" in rd and "分页" in rd, "")


def test_changelog():
    """[changelog] v2.44：诊断台「版本迭代说明」板块——从 README 更新日志解析版本条目并展示。"""
    print("== 诊断台「版本迭代说明」板块（v2.44） ==")
    import re as _re
    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    cl = server._load_changelog()
    check("README 更新日志解析出 ≥10 个版本条目", isinstance(cl, list) and len(cl) >= 10, str(len(cl)))
    check("每条含 ver/title/items 且 ver 形如 vX.Y",
          all(c.get("ver") and c.get("title") and isinstance(c.get("items"), list)
              and _re.match(r"^v\d+(\.\d+)+$", c["ver"]) for c in cl), "")
    vers = [tuple(int(x) for x in c["ver"].lstrip("v").split(".")) for c in cl]
    check("按版本号正序（最早在前、最新在后）", vers == sorted(vers), str([c["ver"] for c in cl[:3]]))
    check("版本史从初始框架 v1.0 开始（首条 v1.0，标题含「初始框架」）",
          cl[0]["ver"] == "v1.0" and "初始框架" in cl[0]["title"] and len(cl[0]["items"]) >= 1,
          cl[0]["ver"] + " " + cl[0]["title"])
    check("版本总数 ≥44 且每个版本都有要点", len(cl) >= 44 and all(len(c["items"]) >= 1 for c in cl), str(len(cl)))
    check("最新版为 v2.45 且标题含「标签页」「分页」",
          cl[-1]["ver"] == "v2.45" and "标签页" in cl[-1]["title"] and "分页" in cl[-1]["title"] and len(cl[-1]["items"]) >= 2,
          cl[-1]["ver"] + " " + cl[-1]["title"])
    byver = {c["ver"]: c for c in cl}
    check("v2.6 / v2.7 无留存记录不编造（版本列表跳过）", "v2.6" not in byver and "v2.7" not in byver, "")
    for v, kw in (("v2.1", "多任务会话"), ("v2.5", "知识库"), ("v2.12", "运维技能库"), ("v2.13", "老系统兼容"),
                  ("v2.20", "管理员调试"), ("v2.25", "证书校验"), ("v2.33", "自我优化"),
                  ("v2.44", "版本迭代说明"), ("v2.43", "诊断台页面布局调整"), ("v2.42", "电池健康补全"), ("v2.41", "NVMe"),
                  ("v2.40", "等待体验"), ("v2.39", "效率对比"), ("v2.38", "自我进化闭环")):
        check("含 %s 条目（%s）且带要点" % (v, kw),
              v in byver and kw in byver[v]["title"] and len(byver[v]["items"]) >= 1,
              (byver.get(v) or {}).get("title", "缺失"))
    check("_load_changelog 超限时保留最新 N 条（正序）",
          [x["ver"] for x in server._load_changelog(3)] == ["v2.43", "v2.44", "v2.45"],
          str([x["ver"] for x in server._load_changelog(3)]))
    check("要点已去 markdown 标记（无 ** 或反引号残留）",
          all("**" not in x and "`" not in x for c in cl for x in c["items"]), "")
    mx = max((len(x) for c in cl for x in c["items"]), default=0)
    check("要点单条不超过 262 字（超长自动截断）", mx <= 262, str(mx))
    demo = server._parse_changelog("- **v9.9 演示标题**（补充说明）：同行说明\n  - **子要点一**：第一行\n    续行补充\n  - 子要点二\n")
    check("解析边界：括号补充并入标题 / 同行说明作首要点 / 子项与续行合并 / 共 3 条",
          len(demo) == 1 and demo[0]["title"] == "演示标题 （补充说明）"
          and len(demo[0]["items"]) == 3 and demo[0]["items"][0].startswith("同行说明")
          and demo[0]["items"][1].startswith("子要点一") and "续行补充" in demo[0]["items"][1]
          and demo[0]["items"][2] == "子要点二", str(demo))
    ins = server.build_insights()
    check("build_insights 返回 changelog 且与解析结果一致", ins.get("changelog") == cl, "")
    with open(os.path.join(ROOT, "diag.html"), encoding="utf-8", errors="replace") as f:
        dh = f.read()
    check("诊断台含「版本迭代说明」独立卡片与容器",
          "<h2>版本迭代说明</h2>" in dh and 'id="changelog"' in dh and ".clist{" in dh, "")
    check("前端读取 insights.changelog、最新版（末页末条）默认展开、显示要点数",
          "ins.changelog" in dh and "p.cur===p.pages&&i===p.end-p.off-1?' open':''" in dh and "条要点" in dh, "")
    check("版本说明正序展示：默认停在最新一页 + 最早/最新快捷跳转",
          "cur=(key==='changelog')?pages:1" in dh and 'class="chnav"' in dh
          and "« 最早版本" in dh and "最新版本 »" in dh and "按时间正序" in dh, "")
    check("空/异常容错：无条目返回 []，解析不抛异常",
          server._parse_changelog("") == [] and server._parse_changelog(None) == []
          and isinstance(server._load_changelog(), list), "")
    with open(os.path.join(ROOT, "README.md"), encoding="utf-8", errors="replace") as f:
        rd = f.read()
    check("README 记录 v2.44 版本迭代说明板块",
          "v2.44" in rd and "_load_changelog" in rd and "版本迭代说明" in rd, "")
    check("README 记录 v2.45 正序版本史（从 v1.0 起，v2.46 介绍已移除）",
          "v2.45" in rd and "v1.0 初始框架" in rd and "按时间正序" in rd and "v2.46" not in rd, "")


def main():
    what = [a for a in sys.argv[1:] if not a.startswith("-")] or \
           ["whitelist", "symbols", "ingest", "kb", "vision", "local", "mobile", "quiet", "skills", "elevation", "timeouts", "compat"]
    if "whitelist" in what:
        test_whitelist()
    if "symbols" in what:
        test_symbols()
    if "ingest" in what:
        test_ingest_text_regression()
    if "kb" in what:
        test_kb()
    if "vision" in what:
        test_vision_and_write_confirm()
    if "local" in what:
        test_read_local()
    if "mobile" in what:
        test_mobile_upload()
    if "quiet" in what:
        test_no_console_window()
    if "skills" in what:
        test_skills()
    if "elevation" in what or not [a for a in sys.argv[1:] if not a.startswith("-")]:
        test_elevation()
    if "timeouts" in what or not [a for a in sys.argv[1:] if not a.startswith("-")]:
        test_timeouts()
    if "compat" in what or not [a for a in sys.argv[1:] if not a.startswith("-")]:
        test_compat()
    if "diagmod" in what or not [a for a in sys.argv[1:] if not a.startswith("-")]:
        test_diagmod()
    if "adminmode" in what or not [a for a in sys.argv[1:] if not a.startswith("-")]:
        test_adminmode()
    if "agentloop" in what or not [a for a in sys.argv[1:] if not a.startswith("-")]:
        test_agentloop()
    if "fieldmode" in what or not [a for a in sys.argv[1:] if not a.startswith("-")]:
        test_fieldmode()
    if "writebatch" in what or not [a for a in sys.argv[1:] if not a.startswith("-")]:
        test_writebatch()
    if "relax" in what or not [a for a in sys.argv[1:] if not a.startswith("-")]:
        test_relax()
    if "tls" in what or not [a for a in sys.argv[1:] if not a.startswith("-")]:
        test_tls()
    if "pemode" in what or not [a for a in sys.argv[1:] if not a.startswith("-")]:
        test_pemode()
    if "configui" in what or not [a for a in sys.argv[1:] if not a.startswith("-")]:
        test_configui()
    if "progress" in what or not [a for a in sys.argv[1:] if not a.startswith("-")]:
        test_progress()
    if "speed" in what or not [a for a in sys.argv[1:] if not a.startswith("-")]:
        test_speed()
    if "patch" in what or not [a for a in sys.argv[1:] if not a.startswith("-")]:
        test_patch()
    if "lanweb" in what or not [a for a in sys.argv[1:] if not a.startswith("-")]:
        test_lanweb()
    if "collector" in what or not [a for a in sys.argv[1:] if not a.startswith("-")]:
        test_collector()
    if "configpath" in what or not [a for a in sys.argv[1:] if not a.startswith("-")]:
        test_configpath()
    if "secretcrypto" in what or not [a for a in sys.argv[1:] if not a.startswith("-")]:
        test_secretcrypto()
    if "observability" in what or not [a for a in sys.argv[1:] if not a.startswith("-")]:
        test_observability()
    if "symwait" in what or not [a for a in sys.argv[1:] if not a.startswith("-")]:
        test_symwait()
    if "v236" in what or not [a for a in sys.argv[1:] if not a.startswith("-")]:
        test_v236()
    if "secsw" in what or not [a for a in sys.argv[1:] if not a.startswith("-")]:
        test_secsw()
    if "evolve" in what or not [a for a in sys.argv[1:] if not a.startswith("-")]:
        test_evolve()
    if "manual" in what or not [a for a in sys.argv[1:] if not a.startswith("-")]:
        test_manual()
    if "waiting" in what or not [a for a in sys.argv[1:] if not a.startswith("-")]:
        test_waiting()
    if "disksmart" in what or not [a for a in sys.argv[1:] if not a.startswith("-")]:
        test_disk_smart()
    if "battery" in what or not [a for a in sys.argv[1:] if not a.startswith("-")]:
        test_battery()
    if "layout" in what or not [a for a in sys.argv[1:] if not a.startswith("-")]:
        test_diag_layout()
    if "changelog" in what or not [a for a in sys.argv[1:] if not a.startswith("-")]:
        test_changelog()
    print("")
    if SKIPS:
        for s in SKIPS:
            print("SKIP: " + s)
    print("结果: %d 失败, %d 跳过" % (len(FAILS), len(SKIPS)))
    for f in FAILS:
        print("  FAIL -> " + f)
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
