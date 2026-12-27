# -*- coding: utf-8 -*-
"""
OpsAgent —— 运维 AI 代理桌面版（本地服务）
架构：LLM(OpenAI 兼容接口) + 只读命令白名单执行 + 本地 Web UI
安全底线：Agent 只能执行白名单内的只读命令；服务只绑定 127.0.0.1。
"""
import concurrent.futures
import contextlib
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.request
import urllib.error
import urllib.parse
import base64
import hashlib
import hmac
import ctypes
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    import ingest as _ingest       # 多格式证据解析层（HTML/dmp/evtx/日志/zip）
except Exception:                  # pragma: no cover
    _ingest = None

try:
    import kb as _kb               # 本地知识库（预置领域知识 + 沉淀案例）
except Exception:                  # pragma: no cover
    _kb = None

try:
    import skills as _skills       # 内置运维技能库（可执行诊断规程，按问题自动匹配）
except Exception:                  # pragma: no cover
    _skills = None

try:
    import opslog as _trace       # v2.33 结构化运行日志（避免与标准库 trace 同名遮蔽）
except Exception:                  # pragma: no cover
    _trace = None

try:
    import winquiet               # 子进程静默执行（避免桌面窗口版弹出 PowerShell 黑窗）
    _wq = winquiet
except Exception:                  # pragma: no cover
    _wq = None

try:
    import webengine as _we       # 渲染内核探测（防止缺 WebView2 时静默落到 IE 内核）
except Exception:                  # pragma: no cover
    _we = None

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if getattr(sys, "frozen", False):
    # PyInstaller 打包后：以 exe 所在目录为基准（U 盘根）
    BASE_DIR = os.path.dirname(os.path.abspath(sys.executable))
if _kb:
    _kb.init_kb(BASE_DIR)
if _skills:
    _skills.init_skills(BASE_DIR)
if _skills and _kb:
    # v2.38 自我进化：技能匹配也吃历史反馈加权（好评提权 / 差评降权）
    _skills.set_score_adjust(_kb.outcome_boost)
# 配置收敛（v2.31）：不再把 config.json 摆在 U 盘根目录，统一收进 data\ 子目录，
# 根目录只留可执行文件与业务目录，插盘时不会被一眼看到、也不易被误删/误改。
CONFIG_DIR = os.path.join(BASE_DIR, "data")
CONFIG_PATH = os.path.join(CONFIG_DIR, "config.json")
LEGACY_CONFIG_PATH = os.path.join(BASE_DIR, "config.json")
_TRACER = _trace.Tracer(BASE_DIR) if _trace else None   # v2.33：日志旁路，失败不影响主流程

def _migrate_legacy_config():
    """老部署（config.json 在根目录）首次启动时自动迁移到 data\，保留原配置。"""
    try:
        if os.path.isfile(LEGACY_CONFIG_PATH) and not os.path.isfile(CONFIG_PATH):
            os.makedirs(CONFIG_DIR, exist_ok=True)
            try:
                os.replace(LEGACY_CONFIG_PATH, CONFIG_PATH)   # 同盘原子移动
            except OSError:
                shutil.copy2(LEGACY_CONFIG_PATH, CONFIG_PATH)  # 只读盘/占用时退化为复制
    except Exception:
        pass

_migrate_legacy_config()
DEFAULT_CONFIG = {
    "endpoint": "",
    "model": "",
    "apikey": "",
    "diagkit_path": "",
    "max_rounds": 16,
    "cmd_timeout": 120,
    "collect_timeout": 420,
    "read_chunk_chars": 40000,     # 单次读取上传报告的最大字符数（超出改为分段）
    "read_budget_chars": 90000,    # 单轮对话累计读取上限，防止撑爆模型上下文
    "tool_result_keep_chars": 4000,  # 旧轮工具结果进入后续推理前压缩保留的字符数（0=不压缩）
    "max_upload_mb": 128,          # 单个上传文件上限（MB）；崩溃转储可达数十 MB
    # ---- 崩溃转储符号化（栈还原） ----
    "symbolize_dumps": True,       # 上传转储时是否联网取符号并还原带符号调用栈
    "symbolize_async": True,       # 异步符号化：上传秒回结构结果，符号化后台进行，读取时自动等待
    "symbol_cache_dir": "",        # 符号缓存目录；留空 = <程序目录>\symbols
    "symbol_servers": ["https://msdl.microsoft.com/download/symbols"],
    "use_local_images": True,      # 用本机同名二进制（含 .pdata）做精确栈展开 + 取本机内核符号
    "symbol_timeout_sec": 25,      # 单个符号文件下载超时
    "symbol_deadline_sec": 120,    # 单次转储取符号总时限（秒），超时用已拿到的符号
    "symbol_max_modules": 16,      # 单次最多取多少个模块的符号
    "probe_timeout": 180,          # 点采探针（collect_probe）总超时（秒）
    # ---- HTTPS 出站证书（PE/WinRE 等精简系统证书库为空时；键必须在 DEFAULT_CONFIG 注册） ----
    "tls_ca_bundle": "",           # CA 证书 PEM 文件路径；留空=自动（系统库→随包 certifi bundle）
    "tls_skip_verify": False,      # 跳过 HTTPS 证书校验（现场应急；默认关闭）
    # ---- 超时统一可配置（原硬编码收敛；必须注册在此，否则 load_config 静默忽略） ----
    "llm_timeout_sec": 180,        # 模型接口超时（秒）；流式模式下为相邻数据块间的最大等待
    "sym_wait_sec": 45,            # 读取「后台符号化中」转储时最多等待多久（秒）
    "write_elevate_timeout": 180,  # 写操作 UAC 提权重试的执行超时（秒）
    "pending_action_ttl_min": 30,  # 写操作确认卡片有效期（分钟），超时自动作废
    # ---- 多模态与写操作确认 ----
    "enable_vision": True,             # 粘贴图片作为对话一部分（需模型支持视觉；不支持自动降级为纯文本）
    "allow_write_with_confirm": True,  # 允许 AI 提交写操作，经用户在界面确认后才执行；false = 一律拒绝
    "elevate_write": True,             # 写操作因权限不足被拒时，自动弹 UAC 提权重试一次（须在 DEFAULT_CONFIG 注册，否则 load_config 不认）
    "allow_patch_driver": True,        # v2.30 允许安装补丁/驱动（wusa/pnputil/dism add-package）：须管理员调试模式+确认卡片，缺一拒绝；false=整体关闭
    "allow_sec_sw_admin": True,        # v2.37 管理员调试模式下允许处置企业安全管控软件（改配置/注册表/卸载/效率模式等，仍经确认卡片）；false=恢复只报 IT
    # ---- v2.26 现场可调放宽（默认全部保守；改完须重启服务。安全底线：禁写重定向/禁管控软件红线不动） ----
    "whitelist_extras": False,     # 扩展只读白名单：放行 dism/sfc/bcdedit 的只读子命令、vssadmin list、curl、quser、$var= 赋值等
    "hard_deny_as_confirm": False, # 高危写命令（HARD_DENY_WRITE）降级为"确认卡片确认后可执行"；仅管理员调试模式下生效
    "confirm_remember": False,     # 同会话同类写操作免重复确认：批准一次后，后续同类写操作自动执行（高危硬拦截项永不自动执行）
    "collect_probe_max": 6,        # 一次点采探针上限（原硬编码 6）
    "collect_modules_max": 6,      # 一次模块点采上限（原硬编码 6）
    "cmd_max_chars": 2000,         # 只读命令长度上限（原硬编码 2000）
    "inject_threshold": 12,        # 技能自动注入触发分数（越低越容易注入；原硬编码 12）
    # ---- 手机扫码上传 ----
    "mobile_upload": True,         # 局域网手机扫码直传证据（仅开放上传页面，需二维码内配对码）
    "mobile_port": 8766,           # 手机上传监听端口（0.0.0.0，只提供 /m/ 上传页，不暴露对话与命令接口）
    # ---- 桌面窗口 ----
    "desktop_window": True,        # 启动时打开独立桌面窗口（pywebview/WebView2）；false = 旧模式，浏览器打开
    # ---- 运维技能库（内置诊断规程） ----
    "enable_skills": True,         # 启用内置运维技能库（知识库之外的"可执行规程"层）
    "skills_auto": True,           # 按用户问题 + 任务内证据类型自动匹配并展开技能规程
    "skills_max_inject": 1,        # 单轮最多自动展开几个技能（v2.17 起默认 1：最小化调用，其它用 load_skill 按需取）
    "skills_index": True,          # 系统提示里常驻技能索引（模型据此决定是否主动 load_skill）
    # ---- 路由与效率（v2.19） ----
    "prefetch_collect": True,      # 首轮按问题预判自动预采集最小集（省 1~2 轮模型往返）
    "collect_cache_sec": 600,      # 同会话同参数采集结果复用时长（秒），0=不复用
    # ---- 管理员调试模式（暗语仅触发流程，真正门禁是 Windows 管理员身份校验） ----
    "admin_debug_mode": True,     # 是否允许开启管理员调试模式（企业可用 config.json 关闭）
    "admin_passphrase": "我是管理员",  # 触发短语（去空格后匹配；不区分全半角括号）
    "admin_mode_ttl_min": 30,     # 单次任务内有效期（分钟），到期自动失效
    # ---- 现场模式（v2.21）：U 盘即插即用，重点是不让人干等 ----
    "net_precheck": True,          # 对话前先探接口可达性：不通就立刻说清楚，不等 180 秒超时
    "net_probe_timeout_sec": 4,    # 可达性探测超时（秒）
    "net_cache_sec": 60,           # 探测结果缓存（秒），避免每条消息都探
    "workorder_export": True,      # 允许一键把诊断结论导出成单文件 HTML 工单（落在 U 盘 Reports）
    # ---- PE/WinRE 无头模式（v2.24）：崩溃机上远程操作 ----
    "lan_access": False,           # v2.31 起所有启动模式生效：true 时监听 0.0.0.0，局域网内任何浏览器均可访问
    "lan_token": "",               # 局域网访问口令；留空则自动生成（控制台打印 + 写 token.txt + 界面状态条可见）
}
READ_CHUNK_DEFAULT = 40000
READ_BUDGET_DEFAULT = 90000

# ---------------------------------------------------------------- 设置面板字段表
# 单一事实来源：设置界面按这张表动态渲染，POST /api/config 也按它做类型校验与范围钳制。
# 新增配置键必须在此登记（回归 test_configui 会断言「DEFAULT_CONFIG 的每个键都已登记」），
# 否则界面上看不到、也没法改——这正是 v2.27 要解决的"配置只能手改 config.json"。
CONFIG_GROUPS = [
    ("model",    "模型与接口"),
    ("network",  "网络与证书"),
    ("collect",  "采集与诊断"),
    ("evidence", "证据与读取"),
    ("symbol",   "崩溃转储符号化"),
    ("safety",   "安全与写操作"),
    ("skills",   "技能库"),
    ("admin",    "管理员调试模式"),
    ("field",    "界面与现场模式"),
]

CONFIG_FIELDS = [
    # ---- 模型与接口 ----
    {"key": "endpoint", "group": "model", "label": "模型接口地址", "kind": "text",
     "placeholder": "https://api.openai.com/v1",
     "help": "OpenAI 兼容接口，末尾不用写 /chat/completions。"},
    {"key": "model", "group": "model", "label": "模型名", "kind": "text",
     "placeholder": "deepseek-chat / gpt-4o",
     "help": "填服务商文档里的确切型号。DeepSeek 是 deepseek-chat；通义 qwen-plus。"},
    {"key": "apikey", "group": "model", "label": "API Key", "kind": "password",
     "help": "留空表示不修改已保存的 Key；清空请用下方「清除已保存的 Key」。"},
    {"key": "llm_timeout_sec", "group": "model", "label": "模型接口超时（秒）", "kind": "int",
     "min": 30, "max": 3600,
     "help": "流式模式下是相邻数据块之间的最大等待时间。"},
    {"key": "enable_vision", "group": "model", "label": "启用图片识别", "kind": "bool",
     "help": "粘贴截图作为对话内容；模型不支持视觉时自动降级为纯文本。"},
    {"key": "net_precheck", "group": "model", "label": "对话前探测接口可达性", "kind": "bool",
     "help": "不通就立刻提示，不用干等超时。现场模式建议开启。"},
    {"key": "net_probe_timeout_sec", "group": "model", "label": "可达性探测超时（秒）", "kind": "int",
     "min": 1, "max": 60},
    {"key": "net_cache_sec", "group": "model", "label": "探测结果缓存（秒）", "kind": "int",
     "min": 0, "max": 3600, "help": "避免每条消息都探测；0 = 不缓存。"},

    # ---- 网络与证书 ----
    {"key": "tls_ca_bundle", "group": "network", "label": "自定义 CA 证书（PEM 路径）", "kind": "path",
     "help": "留空 = 自动（系统证书库 → 随包内置 CA）。企业代理/自签网关时指向其根证书 PEM。"},
    {"key": "tls_skip_verify", "group": "network", "label": "跳过 HTTPS 证书校验", "kind": "bool",
     "warn": "关闭证书校验会让中间人可截获流量，仅限现场排障临时开启，用完请关掉。",
     "help": "证书校验失败的应急兜底。优先修系统时间或配 CA，不要长期开。"},
    {"key": "lan_access", "group": "network", "label": "监听局域网（所有模式）", "kind": "bool",
     "restart": True, "warn": "开启后同网段任何人都能访问界面，务必同时设置访问口令。",
     "help": "开启后同网段任何浏览器（Windows/Linux/手机）都能访问界面，凭口令进入；关闭时仅本机 127.0.0.1。"},
    {"key": "lan_token", "group": "network", "label": "局域网访问口令", "kind": "password",
     "restart": True, "help": "留空 = 自动生成 8 位口令（控制台打印并写入 token.txt）。"},

    # ---- 采集与诊断 ----
    {"key": "diagkit_path", "group": "collect", "label": "DiagKit 路径", "kind": "path",
     "placeholder": "留空 = 程序目录下的 DiagKit",
     "help": "「现场体检」依赖该目录下的 DiagKit.ps1 / Probes.ps1。"},
    {"key": "collect_timeout", "group": "collect", "label": "采集总超时（秒）", "kind": "int",
     "min": 30, "max": 7200},
    {"key": "probe_timeout", "group": "collect", "label": "点采探针超时（秒）", "kind": "int",
     "min": 10, "max": 1800},
    {"key": "collect_probe_max", "group": "collect", "label": "单次点采探针上限", "kind": "int",
     "min": 1, "max": 20, "help": "一次最多采几个探针，超出自动截断。"},
    {"key": "collect_modules_max", "group": "collect", "label": "单次模块点采上限", "kind": "int",
     "min": 1, "max": 20},
    {"key": "prefetch_collect", "group": "collect", "label": "首轮自动预采集", "kind": "bool",
     "help": "按问题预判自动采最小集，省 1~2 轮模型往返。"},
    {"key": "collect_cache_sec", "group": "collect", "label": "采集结果复用时长（秒）", "kind": "int",
     "min": 0, "max": 86400, "help": "0 = 不复用，每次重新采集。"},
    {"key": "workorder_export", "group": "collect", "label": "允许导出诊断工单", "kind": "bool",
     "help": "把结论导出成单文件 HTML 工单，默认落在 DiagKit\\Reports。"},

    # ---- 证据与读取 ----
    {"key": "read_chunk_chars", "group": "evidence", "label": "单次读取分片（字符）", "kind": "int",
     "min": 1000, "max": 500000, "help": "超出部分改为分段读取。"},
    {"key": "read_budget_chars", "group": "evidence", "label": "单轮读取累计上限（字符）", "kind": "int",
     "min": 1000, "max": 2000000, "help": "防止撑爆模型上下文。"},
    {"key": "tool_result_keep_chars", "group": "evidence", "label": "旧轮工具结果压缩保留（字符）", "kind": "int",
     "min": 0, "max": 100000, "restart": False,
     "help": "更早轮次的工具结果在后续推理前压缩到该长度（最近一轮保留全文），显著降低每轮推理耗时；0=不压缩。"},
    {"key": "max_upload_mb", "group": "evidence", "label": "单个上传文件上限（MB）", "kind": "int",
     "min": 1, "max": 512, "help": "崩溃转储可达数十 MB。"},
    {"key": "max_rounds", "group": "evidence", "label": "对话轮次上限", "kind": "int",
     "min": 1, "max": 100, "help": "一次提问最多允许 AI 连续调工具的轮数。"},
    {"key": "cmd_timeout", "group": "evidence", "label": "只读命令超时（秒）", "kind": "int",
     "min": 10, "max": 1800},
    {"key": "cmd_max_chars", "group": "evidence", "label": "只读命令长度上限（字符）", "kind": "int",
     "min": 100, "max": 20000},

    # ---- 崩溃转储符号化 ----
    {"key": "symbolize_dumps", "group": "symbol", "label": "上传转储时还原调用栈", "kind": "bool",
     "help": "联网从符号服务器取 PDB，还原成 模块!函数+偏移。"},
    {"key": "symbolize_async", "group": "symbol", "label": "后台异步符号化", "kind": "bool",
     "help": "上传秒回结构结果，符号化在后台跑，读取时自动等待。"},
    {"key": "use_local_images", "group": "symbol", "label": "使用本机同名二进制展开", "kind": "bool",
     "help": "用本机 exe/dll（含 .pdata）做精确栈展开，并取本机内核符号。"},
    {"key": "symbol_cache_dir", "group": "symbol", "label": "符号缓存目录", "kind": "path",
     "placeholder": "留空 = 程序目录\\symbols",
     "help": "刻意独立于任务上传目录，删任务不会带走缓存。"},
    {"key": "symbol_servers", "group": "symbol", "label": "符号服务器（每行一个）", "kind": "list",
     "help": "支持 https://.../symbols 或本地缓存目录。企业内网可加内部 SymStore。"},
    {"key": "symbol_timeout_sec", "group": "symbol", "label": "单个符号下载超时（秒）", "kind": "int",
     "min": 5, "max": 300},
    {"key": "symbol_deadline_sec", "group": "symbol", "label": "取符号总时限（秒）", "kind": "int",
     "min": 10, "max": 3600, "help": "超时就用已拿到的符号出部分栈，不无限等。"},
    {"key": "symbol_max_modules", "group": "symbol", "label": "单次最多取符号的模块数", "kind": "int",
     "min": 1, "max": 200},
    {"key": "sym_wait_sec", "group": "symbol", "label": "读取时等待符号化（秒）", "kind": "int",
     "min": 5, "max": 600},

    # ---- 安全与写操作 ----
    {"key": "allow_write_with_confirm", "group": "safety", "label": "允许 AI 提交写操作", "kind": "bool",
     "help": "必须经界面确认卡片批准后才执行；关闭 = 一律拒绝。"},
    {"key": "elevate_write", "group": "safety", "label": "权限不足时自动提权重试", "kind": "bool",
     "help": "写操作被拒时弹 UAC 重试一次。"},
    {"key": "write_elevate_timeout", "group": "safety", "label": "提权重试执行超时（秒）", "kind": "int",
     "min": 30, "max": 3600},
    {"key": "pending_action_ttl_min", "group": "safety", "label": "确认卡片有效期（分钟）", "kind": "int",
     "min": 1, "max": 1440, "help": "超时自动作废，防止隔很久误点。"},
    {"key": "whitelist_extras", "group": "safety", "label": "扩展只读命令白名单", "kind": "bool",
     "help": "放行 dism/sfc/bcdedit 的只读子命令、vssadmin list、curl、quser、$var= 赋值等；写子命令仍禁。"},
    {"key": "hard_deny_as_confirm", "group": "safety", "label": "高危命令降级为可确认执行", "kind": "bool",
     "warn": "format/diskpart/shutdown 等原本永拒的命令将变为「确认后可执行」，须同时开启管理员调试模式。",
     "help": "默认关闭。开启后仍需人工确认卡片，不会自动执行。"},
    {"key": "confirm_remember", "group": "safety", "label": "同会话同类写操作免重复确认", "kind": "bool",
     "help": "批准一次后，本任务内同类写操作自动执行；高危硬拦截项永不自动执行。"},
    {"key": "allow_patch_driver", "group": "safety", "label": "允许安装补丁/驱动", "kind": "bool",
     "help": "wusa 装 msu、pnputil 装 inf、dism add-package。门槛：须管理员调试模式开启+确认卡片；关闭=一律拒绝。"},
    {"key": "allow_sec_sw_admin", "group": "safety", "label": "管理员模式下允许处置企业管控软件", "kind": "bool",
     "warn": "开启后，触发「我是管理员」并通过管理员身份校验时，可通过写操作确认卡片对企业安全管控软件"
             "（ESET/DLP/终端准入/UEMS 等）做配置修改、注册表修改、卸载、设为效率模式等；未开启管理员模式时仍只报 IT。",
     "help": "关闭 = 恢复旧规则：任何模式都不提交针对管控软件的变更命令，只给 IT 报备。"},

    # ---- 技能库 ----
    {"key": "enable_skills", "group": "skills", "label": "启用内置技能库", "kind": "bool"},
    {"key": "skills_auto", "group": "skills", "label": "按问题自动展开技能规程", "kind": "bool"},
    {"key": "skills_max_inject", "group": "skills", "label": "单轮最多自动展开几个技能", "kind": "int",
     "min": 0, "max": 5, "help": "默认 1（最小化调用），其它用 load_skill 按需取。"},
    {"key": "skills_index", "group": "skills", "label": "系统提示常驻技能索引", "kind": "bool",
     "help": "模型据此决定是否主动加载技能。"},
    {"key": "inject_threshold", "group": "skills", "label": "自动注入触发分数", "kind": "int",
     "min": 1, "max": 100, "help": "越低越容易注入技能。"},

    # ---- 管理员调试模式 ----
    {"key": "admin_debug_mode", "group": "admin", "label": "允许开启管理员调试模式", "kind": "bool",
     "help": "关闭后暗语不再触发。企业环境可整体禁用。"},
    {"key": "admin_passphrase", "group": "admin", "label": "触发暗语", "kind": "text",
     "help": "暗语只用来触发流程，真正门禁是 Windows 管理员组成员校验 + UAC。"},
    {"key": "admin_mode_ttl_min", "group": "admin", "label": "单次任务内有效期（分钟）", "kind": "int",
     "min": 1, "max": 1440, "help": "到期自动失效，恢复只读约束。"},

    # ---- 界面与现场模式 ----
    {"key": "desktop_window", "group": "field", "label": "启动独立桌面窗口", "kind": "bool",
     "restart": True, "help": "关闭 = 改为浏览器打开界面。"},
    {"key": "mobile_upload", "group": "field", "label": "手机扫码上传证据", "kind": "bool",
     "help": "局域网内只开放上传页，需二维码配对码。"},
    {"key": "mobile_port", "group": "field", "label": "手机上传端口", "kind": "int",
     "min": 1, "max": 65535, "restart": True},
]


def config_field_map():
    return {f["key"]: f for f in CONFIG_FIELDS}


def config_schema_payload():
    """给前端渲染用的字段元信息（不含任何密钥值）。"""
    return {"groups": [{"id": g, "name": n} for g, n in CONFIG_GROUPS],
            "fields": CONFIG_FIELDS}


def mask_secret(s):
    s = str(s or "")
    if not s:
        return ""
    return (s[:4] + "****" + s[-4:]) if len(s) > 8 else "****"


def coerce_config_value(field, raw):
    """按字段类型把前端/JSON 的原始值转成合法值；非法时抛 ValueError（中文原因）。"""
    kind = field.get("kind")
    if kind == "bool":
        if isinstance(raw, str):
            return raw.strip().lower() in ("1", "true", "yes", "on")
        return bool(raw)
    if kind == "int":
        if isinstance(raw, bool):
            raw = int(raw)
        try:
            v = int(float(str(raw).strip()))
        except Exception:
            raise ValueError("需要填数字")
        lo, hi = field.get("min"), field.get("max")
        if lo is not None and v < lo:
            v = lo
        if hi is not None and v > hi:
            v = hi
        return v
    if kind == "list":
        if isinstance(raw, (list, tuple)):
            items = [str(x) for x in raw]
        else:
            items = re.split(r"[\r\n,;]+", str(raw or ""))
        return [x.strip() for x in items if x.strip()]
    s = str(raw if raw is not None else "").strip()
    return s

# ---------------- 局域网访问口令门禁（仅 --headless + lan_access:true 时启用） ----------------
# 错误 5 次锁 60 秒；127.0.0.1 本机访问恒放行；前端零改动：凭 /auth?t=<口令> 换 Cookie。
LAN_AUTH = {"enabled": False, "token": "", "fails": 0, "lock_until": 0.0}

def _lan_token_new():
    """8 位无易混淆字符的随机口令"""
    pool = "23456789abcdefghjkmnpqrstuvwxyz"
    return "".join(pool[b % len(pool)] for b in os.urandom(8))

def _lan_gate_check(self):
    """HTTP 门禁：通过返回 True；拒绝时已发送 401/429 并返回 False。"""
    if not LAN_AUTH.get("enabled"):
        return True
    try:
        ip = self.client_address[0]
    except Exception:
        ip = ""
    if ip.startswith("127.") or ip == "::1":
        return True
    path_only = self.path.split("?")[0]
    if path_only == "/auth":
        return True
    if time.time() < LAN_AUTH.get("lock_until", 0):
        self._send(429, json.dumps(
            {"error": "口令错误次数过多，请 60 秒后再试"}, ensure_ascii=False))
        return False
    tok = ""
    m = re.search(r'(?:^|;\s*)opstoken=([^;]+)', self.headers.get("Cookie") or "")
    if m:
        tok = m.group(1)
    if not tok:
        tok = self.headers.get("X-Auth-Token") or ""
    if tok and tok == LAN_AUTH["token"]:
        return True
    LAN_AUTH["fails"] = LAN_AUTH.get("fails", 0) + 1
    if LAN_AUTH["fails"] >= 5:
        LAN_AUTH["fails"] = 0
        LAN_AUTH["lock_until"] = time.time() + 60
    self._send(401, json.dumps(
        {"error": "需要访问口令：请从无头服务控制台打印的完整地址进入（含 ?t=口令）"},
        ensure_ascii=False))
    return False

def _lan_enable(cfg, port):
    """v2.31 局域网开放（所有启动模式生效）：开启口令门禁并返回 (bind, lan 信息)。
    lan 信息含对外完整地址（含 ?t=口令）——桌面窗口模式下控制台不可见，靠 /api/health 透出到界面。"""
    token = (cfg.get("lan_token") or "").strip() or _lan_token_new()
    LAN_AUTH["enabled"] = True
    LAN_AUTH["token"] = token
    try:
        with open(os.path.join(BASE_DIR, "token.txt"), "w", encoding="utf-8") as f:
            f.write(token + "\n")
    except Exception:
        pass
    ip = ""
    try:
        s4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s4.connect(("10.255.255.255", 1))
        ip = s4.getsockname()[0]
        s4.close()
    except Exception:
        pass
    if ip:
        url = "http://%s:%d/auth?t=%s" % (ip, port, token)
    else:
        url = "http://<本机IP>:%d/auth?t=%s" % (port, token)
    LAN_AUTH["url"] = url
    return "0.0.0.0", {"ip": ip, "url": url, "token": token}


def resolve_diagkit(cfg):
    """解析 DiagKit 路径：配置优先，其次 BASE_DIR/DiagKit（U 盘布局），再次 ../DiagKit（开发布局）"""
    p = (cfg.get("diagkit_path") or "").strip()
    if p and os.path.isfile(os.path.join(p, "DiagKit.ps1")):
        return p
    for cand in (os.path.join(BASE_DIR, "DiagKit"),
                 os.path.normpath(os.path.join(BASE_DIR, "..", "DiagKit"))):
        if os.path.isfile(os.path.join(cand, "DiagKit.ps1")):
            return cand
    return p or os.path.join(BASE_DIR, "DiagKit")


def resolve_symbol_cache(cfg):
    """符号缓存目录：配置优先；留空 = <程序目录>\\symbols。

    刻意不放在 sessions\\uploads\\ 下——删任务会连上传目录一起清，
    符号缓存（几十~几百 MB，复用价值高）不应该被任务删除带走。
    """
    p = (cfg.get("symbol_cache_dir") or "").strip()
    return p or os.path.join(BASE_DIR, "symbols")

# ---------------------------------------------------------------- 后台符号化
# 转储上传后立即返回结构结果，符号化在守护线程里跑；完成前 read_upload 读到
# 「后台分析中」占位字段时会等在这里（_SYM_EVENTS），完成后拿到最终数据。
_SYM_EVENTS = {}                # saved 文件名 → threading.Event
_SYM_EVENTS_LOCK = threading.Lock()
_SYM_WAIT_SEC = 45              # AI 读取时最多等多久


def _start_sym_worker(saved, cfg, dump_path=None):
    """为一份转储证据启动（或复用已有的）后台符号化线程。
    dump_path：转储源文件路径；上传件在 UPLOADS_DIR 下，本机挂载件在原位置（不复制）。
    """
    if not saved or _ingest is None:
        return None
    with _SYM_EVENTS_LOCK:
        if saved in _SYM_EVENTS:
            return _SYM_EVENTS[saved]
        ev = threading.Event()
        _SYM_EVENTS[saved] = ev

    def worker():
        norm_path = os.path.join(UPLOADS_DIR, saved + ".norm.json")
        src = dump_path or os.path.join(UPLOADS_DIR, saved)
        summary = None
        try:
            try:
                _sym, summary = _ingest.finalize_symbols(norm_path, src, UPLOADS_DIR, cfg)
            except Exception as e:
                try:  # 兜底：把失败原因写回 norm.json，避免永远停在「后台分析中」
                    with open(norm_path, "r", encoding="utf-8-sig") as f:
                        info = json.load(f)
                    info["符号化调用栈"] = {"状态": "失败", "原因": str(e)[:200]}
                    tmp = norm_path + ".tmp"
                    with open(tmp, "w", encoding="utf-8") as f:
                        json.dump(info, f, ensure_ascii=False, indent=1)
                    os.replace(tmp, norm_path)
                except Exception:
                    pass
            finally:
                # v2.34 关键修复：符号化产物一落盘就立刻唤醒等待中的读取，不能等后面的会话同步。
                # chat 请求在整个工具循环期间持有 SESSION_LOCK；原来 ev.set() 排在「会话 meta 同步
                # （要拿 SESSION_LOCK）」的 finally 里，导致 worker 卡在锁上、读取端每次都干等满
                # sym_wait_sec（现场表现：每次 read_upload/read_local_file 卡约 45 秒）。
                ev.set()
            try:  # 同步会话里的 meta/brief，让前端预读也拿到最终状态（不阻塞读取，锁被占用就等请求结束）
                with SESSION_LOCK:
                    sid = saved.split("__", 1)[0]
                    p = _session_path(sid)
                    if p and os.path.isfile(p):
                        s = load_session(sid)
                        for u in s.get("uploads", []):
                            if u.get("saved") == saved:
                                if summary:
                                    u.setdefault("meta", {})["符号化调用栈"] = summary
                                if u.get("brief") and "符号化后台进行中" in u["brief"]:
                                    u["brief"] = u["brief"].replace(
                                        "符号化后台进行中", "已符号化(后台完成)")
                        save_session(s)
            except Exception:
                pass
        finally:
            ev.set()
            with _SYM_EVENTS_LOCK:
                _SYM_EVENTS.pop(saved, None)

    threading.Thread(target=worker, name="symbolize-" + saved[:24],
                     daemon=True).start()
    return ev


# ---------------------------------------------------------------- 配置
# 密钥加密落盘（v2.32）：config.json 里 apikey/lan_token 不再存明文，存 "enc:v1:..." 加密串。
# 纯标准库实现（Win7/Py3.8 兼容、不引第三方依赖）：HMAC-SHA256 作密钥流（CTR 式）+ 尾部
# HMAC 完整性校验；密钥由内置种子经 PBKDF2(20 万轮) 派生。
# 说明：种子随 exe 分发，防的是"捡到 U 盘直接翻明文/误传截图泄露"，不防逆向——
#       与 U 盘便携定位一致（跨机器可解密），比 DPAPI 更符合现场用法。
_SECRET_KEYS = ("apikey", "lan_token")
_ENC_PREFIX = "enc:v1:"
_ENC_SEED = "OpsAgent::v2.32::secret-box::9f13c2a7e05d4b18"   # 内置派生种子
_ENC_SALT = b"OpsAgent-enc-v1-salt"
_ENC_ROUNDS = 200000

def _enc_key():
    k = getattr(_enc_key, "_cache", None)
    if k is None:
        k = hashlib.pbkdf2_hmac("sha256", _ENC_SEED.encode("utf-8"), _ENC_SALT, _ENC_ROUNDS)
        _enc_key._cache = k
    return k

def encrypt_secret(plain):
    """明文 → enc:v1:nonce:ct:tag；空值原样返回。"""
    s = str(plain or "")
    if not s or s.startswith(_ENC_PREFIX):
        return s
    key = _enc_key()
    nonce = os.urandom(16)
    # HMAC-CTR 密钥流：按块 HMAC(key, nonce || 计数器)，异或明文
    out = bytearray()
    block = 0
    while len(out) < len(s.encode("utf-8")):
        blk = hmac.new(key, nonce + block.to_bytes(8, "big"), hashlib.sha256).digest()
        out.extend(blk)
        block += 1
    data = s.encode("utf-8")
    ct = bytes(a ^ b for a, b in zip(data, bytes(out[:len(data)])))
    tag = hmac.new(key, nonce + ct, hashlib.sha256).digest()[:16]
    return _ENC_PREFIX + base64.b64encode(nonce).decode() + ":" + \
        base64.b64encode(ct).decode() + ":" + base64.b64encode(tag).decode()

def decrypt_secret(stored):
    """enc:v1:... → 明文；非法/校验失败/明文原样返回（明文返回空串占位由调用方兜底）。"""
    s = str(stored or "")
    if not s.startswith(_ENC_PREFIX):
        return s
    try:
        nonce_b, ct_b, tag_b = s[len(_ENC_PREFIX):].split(":")
        nonce = base64.b64decode(nonce_b)
        ct = base64.b64decode(ct_b)
        tag = base64.b64decode(tag_b)
        key = _enc_key()
        if not hmac.compare_digest(hmac.new(key, nonce + ct, hashlib.sha256).digest()[:16], tag):
            return ""     # 完整性校验失败（被篡改/损坏）→ 视为未配置，不回错误卡死启动
        out = bytearray()
        block = 0
        while len(out) < len(ct):
            blk = hmac.new(key, nonce + block.to_bytes(8, "big"), hashlib.sha256).digest()
            out.extend(blk)
            block += 1
        return bytes(a ^ b for a, b in zip(ct, bytes(out[:len(ct)]))).decode("utf-8")
    except Exception:
        return ""

def load_config():
    cfg = dict(DEFAULT_CONFIG)
    # 新位置优先；迁移失败（只读盘等）时兜底读老根目录，保证设置不丢
    for path in (CONFIG_PATH, LEGACY_CONFIG_PATH):
        try:
            with open(path, "r", encoding="utf-8") as f:
                saved = json.load(f)
        except Exception:
            continue
        for k in cfg:
            if k in saved:
                cfg[k] = saved[k]
        break
    # v2.32：密钥类字段落盘是 enc:... 加密串，读到内存先解密，调用方拿到的始终是明文
    for k in _SECRET_KEYS:
        if cfg.get(k):
            cfg[k] = decrypt_secret(cfg[k])
    return cfg

def save_config(cfg):
    # v2.32：密钥类字段落盘前加密；已在内存中是明文，写出去的是 enc:... 加密串
    disk = dict(cfg)
    for k in _SECRET_KEYS:
        disk[k] = encrypt_secret(cfg.get(k))
    os.makedirs(CONFIG_DIR, exist_ok=True)
    tmp = CONFIG_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(disk, f, ensure_ascii=False, indent=2)
    try:
        os.replace(tmp, CONFIG_PATH)          # 原子替换，避免写一半断电留下坏配置
    except OSError:
        # 目标被加了隐藏/系统属性时，替换会被拒（现场 U 盘常见）——清属性后重试
        try:
            ctypes.windll.kernel32.SetFileAttributesW(str(CONFIG_PATH), 0x80)  # FILE_ATTRIBUTE_NORMAL
            os.replace(tmp, CONFIG_PATH)
        except Exception:
            shutil.copyfile(tmp, CONFIG_PATH)
            try:
                os.remove(tmp)
            except Exception:
                pass

CONFIG_LOCK = threading.Lock()
SESSION_LOCK = threading.Lock()

# 任务打断（v2.15）：/api/stop 置位，agent 循环在「每轮开始 / 每个工具调用之间」检查并消费。
# 设计成全局事件而非按会话——UI 是单任务串行（SESSION_LOCK），且首条消息发出前前端还没有 sid。
# 正在执行中的单个工具（如 50 秒体检）无法中途杀死，会在其结束后于下一个边界停下。
# 新任务开始时（拿到 SESSION_LOCK 后）先 clear，避免此前无人消费的置位误伤新任务。
STOP_EVENT = threading.Event()

# ---------------------------------------------------------------- 会话（多任务）
SESSIONS_DIR = os.path.join(BASE_DIR, "sessions")
UPLOADS_DIR = os.path.join(SESSIONS_DIR, "uploads")
SESSION_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
IMG_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp"}
IMG_MIME = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
            ".gif": "image/gif", ".bmp": "image/bmp", ".webp": "image/webp"}

def _img_mime(name):
    return IMG_MIME.get(os.path.splitext(name)[1].lower(), "application/octet-stream")

def ensure_session_dirs():
    os.makedirs(UPLOADS_DIR, exist_ok=True)

def _session_path(sid):
    if not SESSION_ID_RE.match(sid or ""):
        return None
    return os.path.join(SESSIONS_DIR, sid + ".json")

def _now():
    return time.strftime("%Y-%m-%d %H:%M:%S")

def new_session_id():
    return "t" + format(int(time.time() * 1000), "x") + os.urandom(3).hex()

def load_session(sid):
    """读取会话，不存在则返回空骨架"""
    s = {"id": sid, "title": "", "created": _now(), "updated": _now(),
         "history": [], "log": [], "uploads": [],
         "ledger": {}, "plan": {}, "admin_mode": {},   # 账本 / 路由计划 / 管理员调试模式（v2.19+）
         "write_auto_types": [],                       # confirm_remember：本会话已批准的写操作类型（v2.26）
         "feedback": "",                               # v2.33：good/bad 显式反馈（自我优化质量信号）
         "kb_recalls": [], "kb_outcome": ""}           # v2.38：召回账本 / 已回流到条目的反馈
    p = _session_path(sid)
    if p and os.path.isfile(p):
        try:
            with open(p, "r", encoding="utf-8") as f:
                saved = json.load(f)
            for k in s:
                if k in saved:
                    s[k] = saved[k]
        except Exception:
            pass
    return s

def save_session(s):
    ensure_session_dirs()
    s["updated"] = _now()
    p = _session_path(s["id"])
    if not p:
        return
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(s, f, ensure_ascii=False)
    os.replace(tmp, p)

def sanitize_filename(name):
    name = (name or "").strip()
    name = os.path.basename(name.replace("\\", "/"))
    name = re.sub(r'[^\w.\-\u4e00-\u9fff]', "_", name)  # \w 含字母数字下划线
    name = name.lstrip(".") or "report.json"
    return name[:120]

def session_brief(s):
    return {"id": s["id"], "title": s["title"] or "未命名任务",
            "created": s.get("created", ""), "updated": s.get("updated", ""),
            "msgCount": sum(1 for m in s.get("history", []) if m.get("role") == "user"),
            "uploadCount": len(s.get("uploads", []))}


# ---------------------------------------------------------------- 自我优化（v2.33）
# ---- v2.38 历史教训（用户纠正沉淀，注入系统提示，实现提示词层的自演化） ----
LESSONS_PATH = os.path.join(CONFIG_DIR, "lessons.json")
_LESSON_LOCK = threading.Lock()


def load_lessons():
    try:
        with open(LESSONS_PATH, "r", encoding="utf-8") as f:
            d = json.load(f)
        if isinstance(d, list):
            return [x for x in d if isinstance(x, dict) and x.get("text")]
    except Exception:
        pass
    return []


def _save_lessons(items):
    try:
        os.makedirs(os.path.dirname(LESSONS_PATH), exist_ok=True)
        tmp = LESSONS_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(items[-60:], f, ensure_ascii=False, indent=1)
        os.replace(tmp, LESSONS_PATH)
    except Exception:
        pass


def add_lesson(text, sid="", title="", source="user", rating="bad"):
    """沉淀一条教训（来自用户对某次回答的纠正/肯定说明）；去重、限量 60 条。"""
    text = re.sub(r"\s+", " ", (text or "")).strip()[:400]
    if len(text) < 4:
        return None
    with _LESSON_LOCK:
        items = load_lessons()
        if any(x.get("text") == text for x in items):
            return None
        it = {"id": "l" + os.urandom(3).hex(), "text": text, "sid": sid,
              "title": (title or "")[:60], "source": source, "rating": rating,
              "ts": _now(), "active": True}
        items.append(it)
        _save_lessons(items)
        return it


def delete_lesson(lid):
    with _LESSON_LOCK:
        items = load_lessons()
        n = [x for x in items if x.get("id") != lid]
        if len(n) == len(items):
            return {"ok": False, "error": "教训不存在（可能已被删除）"}
        _save_lessons(n)
    return {"ok": True, "message": "已删除教训"}


def lessons_prompt():
    """把教训渲染成系统提示段（只取最近 12 条，控制 token）。"""
    try:
        items = [x for x in load_lessons() if x.get("active", True)][-12:]
    except Exception:
        items = []
    if not items:
        return ""
    lines = ["## 历史教训（来自用户反馈的纠正与肯定做法，经本机沉淀）",
             "这些是本机用户明确指出过的对错，优先遵守；若与现场证据冲突，以证据为准并在结论里说明。"]
    for x in items:
        tag = "避免" if x.get("rating") == "bad" else "有效"
        t = ("原任务《%s》" % x["title"]) if x.get("title") else ""
        lines.append("- 【%s】%s%s" % (tag, (t + "：") if t else "", x["text"]))
    return "\n".join(lines)


# ---------------------------------------------------------------- 自我优化（v2.33 / v2.38 闭环）
def _score_session(s):
    """单个会话的质量评估（诊断台度量、一键沉淀、技能升格共用同一口径）。"""
    hist = s.get("history") or []
    users = [m.get("content", "") for m in hist
             if isinstance(m, dict) and m.get("role") == "user" and isinstance(m.get("content"), str)]
    assts = [m.get("content", "") for m in hist
             if isinstance(m, dict) and m.get("role") == "assistant" and isinstance(m.get("content"), str)]
    tool_names = []
    for item in s.get("log") or []:
        if isinstance(item, dict) and item.get("type") == "steps":
            for st in item.get("items") or []:
                if isinstance(st, dict):
                    tool_names.append(str(st.get("name") or st.get("type") or ""))
    evidence = [n for n in tool_names if n.startswith("collect") or n in
                ("load_report", "read_upload", "read_local_file", "load_skill")]
    repeated = len(users) - len(set(users)) if users else 0
    has_reply = bool(assts and len(assts[-1]) >= 120)
    has_evidence = bool(evidence)
    feedback = s.get("feedback") or ""
    score = (40 if has_reply else 0) + (25 if has_evidence else 0) + \
            (20 if repeated == 0 else -min(repeated * 10, 20)) + \
            (15 if len(tool_names) >= 2 else 0) + \
            (10 if feedback == "good" else (-25 if feedback == "bad" else 0))
    score = max(0, min(100, score))
    text = " ".join(users + assts)
    codes = re.findall(r"0x[0-9A-Fa-f]{4,8}|事件\s*ID\s*[:：]?\s*\d+", text)
    return {"s": s, "title": (s.get("title") or "未命名"),
            "users": users, "assts": assts, "tools": tool_names, "evidence": evidence,
            "repeated": repeated, "has_reply": has_reply, "has_evidence": has_evidence,
            "feedback": feedback, "score": score, "codes": codes,
            "keywords": list(dict.fromkeys(codes))[:12],
            "cand_ok": (score >= 70 and has_reply and has_evidence
                        and repeated == 0 and feedback != "bad")}


def _skill_draft_from_session(info):
    """从高分会话自动起草技能（诊断台「升格为技能」预填，用户核对/编辑后再落盘）。"""
    first = (info["users"][0] if info["users"] else "").strip()
    reply = (info["assts"][-1] if info["assts"] else "").strip()
    title = info["title"]
    name = (title or "经验沉淀")[:30]
    trig = []
    stop = ("这个", "问题", "电脑", "一下", "怎么", "为什么", "我们", "可以", "帮忙", "帮忙看")
    cands = list(info["keywords"]) + re.findall(
        r"[A-Za-z][A-Za-z0-9_.\-]{3,}|[\u4e00-\u9fff]{2,6}", first[:160])
    for k in cands:
        k = (k or "").strip()
        if len(k) >= 2 and k not in trig and k not in stop:
            trig.append(k)
        if len(trig) >= 6:
            break
    steps = info["tools"][:12]
    body = "\n".join([
        "## 适用信号",
        (first[:300] or "—"),
        ("关键词：" + "、".join(trig[:8])) if trig else "",
        "",
        "## 执行流程",
        "1. 先取证：" + (" → ".join(steps) if steps else "用 collect 采集现场证据"),
        "2. 对照下方判据核实根因；证据不足先补采再下结论。",
        "3. 按处置分级给出动作（员工可自做 / IT 报备 / 硬件处置）。",
        "",
        "## 判据规则",
        (reply[:1500] or "（请补充：观察到什么判据 → 得出什么结论）"),
        "",
        "## 输出模板",
        "① 三句话总体判断 ② 按影响排序的问题清单（标注处置分级）③ 关键证据摘录 ④ 下一步 1~3 条",
        "",
        "## 常见误判",
        "（请补充：哪些现象容易误判成本问题）",
    ])
    return {"name": name, "category": "经验沉淀",
            "summary": (first.replace("\n", " ")[:80] or name),
            "triggers": ",".join(trig), "keywords": ",".join(trig[:8]),
            "priority": 55, "body": body}


def _candidate_from(info):
    s = info["s"]
    users, assts, tool_names = info["users"], info["assts"], info["tools"]
    saved_fn, _t = (_kb.case_by_session(s.get("id") or "") if _kb else ("", ""))
    return {
        "sid": s.get("id"),
        "title": (info["title"] or (users[0][:40] if users else "未命名"))[:80],
        "symptom": (users[0] if users else "")[:300],
        "root_cause_hint": (assts[-1] if assts else "")[:600],
        "actions": tool_names[:20],
        "keywords": info["keywords"],
        "score": info["score"],
        "suggest": "kb_save",
        "saved": saved_fn,                       # v2.38：已沉淀的案例文件名（非空 = 已入库）
        "skill_draft": _skill_draft_from_session(info),   # v2.38：升格技能的预填草稿
    }


# ---- v2.44 诊断台「版本迭代说明」：从 README 更新日志解析版本条目（只读） ----
_CHANGELOG_PATH = os.path.join(BASE_DIR, "README.md")


def _md_plain(s):
    """去掉常见 markdown 标记，便于在诊断台纯文本展示。"""
    s = re.sub(r"\*\*(.+?)\*\*", r"\1", s or "")
    s = re.sub(r"`([^`]+)`", r"\1", s)
    s = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", s)
    s = s.replace("**", "").replace("`", "")   # 跨行加粗/反引号留下的半截标记
    return s.strip()


def _parse_changelog(text):
    """解析 README 更新日志区：`- **vX.Y 标题**：` 为版本条目，缩进行为要点（含续行合并）。

    返回按版本号正序的列表 [{ver, title, items:[...]}]（最早的初始版本在前，最新在后）。
    """
    items = []
    cur = None

    def close():
        nonlocal cur
        if cur:
            cur["items"] = [(x if len(x) <= 260 else x[:260].rstrip() + "…")
                            for x in cur["items"] if x]
            for k in ("ver", "title"):
                cur[k] = _md_plain(cur[k])
            items.append(cur)
        cur = None

    for ln in (text or "").replace("\r\n", "\n").split("\n"):
        if ln.startswith("## "):
            close()
            continue
        m = re.match(r"^- \*\*(v\d+(?:\.\d+)*)\s*(.*?)\*\*(.*)$", ln)
        if m:
            close()
            rest = (m.group(3) or "").strip()
            rest = re.sub(r"^[：:]\s*", "", rest)
            title = m.group(2).strip()
            cur = {"ver": m.group(1), "title": title, "items": []}
            # 「**v2.38 标题**（补充说明）：」→ 括号补充并入标题；同行冒号后的说明作为首条要点
            if rest:
                mb = re.match(r"^（[^）]{1,60}）\s*[：:]\s*(.*)$", rest)
                if mb:
                    cur["title"] = title + " " + rest[:rest.index("）") + 1]
                    if mb.group(1).strip():
                        cur["items"].append(_md_plain(mb.group(1).strip()))
                else:
                    r0 = rest.rstrip("：: ").strip()
                    if len(r0) <= 60 and r0.startswith("（") and r0.endswith("）"):
                        cur["title"] = (title + " " + r0).strip()
                    else:
                        cur["items"].append(_md_plain(r0))
            continue
        if cur is None:
            continue
        if not ln.strip():
            continue
        if ln.startswith("  ") or ln.startswith("\t"):
            body = ln.strip()
            mm = re.match(r"^[-*]\s+(.*)$", body)
            if mm:
                cur["items"].append(_md_plain(mm.group(1)))
            elif cur["items"]:
                cur["items"][-1] = (cur["items"][-1] + " " + _md_plain(body)).strip()
            else:
                cur["items"].append(_md_plain(body))
        else:
            # 非缩进正文：更新日志区结束（抵御后续章节正文被误并入）
            close()

    close()
    items.sort(key=lambda x: [int(p) for p in x["ver"].lstrip("v").split(".") if p.isdigit()])
    return items


def _load_changelog(limit=80):
    """读取 README.md 解析版本迭代说明（正序返回，超长时保留最新的 limit 条；缺失/不可读返回 []）。"""
    try:
        with open(_CHANGELOG_PATH, "r", encoding="utf-8-sig", errors="replace") as f:
            text = f.read()
    except Exception:
        return []
    try:
        items = _parse_changelog(text)
        return items[-limit:] if limit and limit > 0 else items
    except Exception:
        return []


def build_insights():
    """从历史会话 + 运行日志算质量信号、沉淀候选与运行度量。

    严格只读：候选只供审阅；v2.38 起诊断台可对候选「一键沉淀 / 升格技能」，
    由用户点击触发写入（仍不自动入库，避免把错误流程固化进知识资产）。
    质量分公式（0-100）：有结论 40 + 有证据采集 25 + 无重复追问 20 + 多步工具 15。
    """
    sessions = []
    try:
        for fn in os.listdir(SESSIONS_DIR):
            if not fn.endswith(".json") or fn.startswith("uploads"):
                continue
            try:
                with open(os.path.join(SESSIONS_DIR, fn), "r", encoding="utf-8") as f:
                    sessions.append(json.load(f))
            except Exception:
                continue
    except Exception:
        pass

    scored, candidates = [], []
    for s in sessions:
        info = _score_session(s)
        scored.append({"id": s.get("id"), "title": info["title"],
                       "score": info["score"], "tools": len(info["tools"]),
                       "has_reply": info["has_reply"], "has_evidence": info["has_evidence"],
                       "repeated": info["repeated"]})
        if info["cand_ok"]:
            candidates.append(_candidate_from(info))
    scored.sort(key=lambda x: -x["score"])

    recs = _TRACER.read(limit=2000) if _TRACER else []
    ends = [r.get("summary") or {} for r in recs if r.get("type") == "trace_end"]
    ok = [e for e in ends if e.get("ok")]
    bench = _trace.summarize(recs) if _trace else {}
    tk = bench.get("tasks") or {}
    kb_reuse = sum(1 for r in recs if r.get("type") == "event" and r.get("name") == "tool_kb_search")
    learns = _kb.learning_summary() if _kb else {}
    lessons = load_lessons()
    manual = _trace.manual_est(recs) if _trace else {}   # v2.39：预计人工检测耗时（效率对比）

    return {
        "generated": _now(),
        "sessions": len(sessions),
        "quality_top": scored[:10],
        "candidates": candidates[:20],
        "metrics": {
            "requests": len(ends),
            "success_rate": round(len(ok) * 100.0 / len(ends), 1) if ends else 0,
            "skill_hit_rate": round(sum(1 for e in ok if e.get("skills")) * 100.0 / len(ok), 1) if ok else 0,
            "avg_tools": round(sum(int(e.get("rounds") or 0) for e in ok) * 1.0 / len(ok), 1) if ok else 0,
            # v2.35：任务耗时统一口径——所有已完成任务的平均、最近一次任务的墙钟耗时
            "avg_ms": int(tk.get("avg_ms") or 0),
            "last_ms": int(tk.get("last_ms") or 0),
            "last_brief": tk.get("last_brief") or "",
            "last_ts": tk.get("last_ts") or "",
            "last_trace": tk.get("last_trace") or "",
            "last_ok": tk.get("last_ok"),
            "task_count": int(tk.get("count") or 0),
            "kb_reuse": kb_reuse,
            "recall_effective_rate": learns.get("有效率"),
            # v2.39：预计人工检测耗时（效率对比）——平均人工耗时 / 整体效率倍数 / 累计节省
            "manual_avg_ms": int((manual or {}).get("avg_manual_ms") or 0),
            "efficiency_ratio": (manual or {}).get("overall_ratio") or 0,
            "saved_total_ms": int((manual or {}).get("total_saved_ms") or 0),
        },
        "bottlenecks": bench.get("spans", [])[:10],
        "kb": _kb.kb_stats() if _kb else {},
        "skills": _skills.stats() if _skills else {},
        # v2.38：自我进化闭环——召回/反馈回流统计 + 已沉淀教训
        "learning": {"kb": learns, "lessons": lessons[-20:][::-1], "lessons_total": len(lessons)},
        # v2.39：效率对比——按任务估算人工检测耗时，与 AI 实际耗时逐条对比 + 分项明细
        "manual": manual,
        # v2.44/v2.46：版本迭代说明（来源：README 更新日志，按版本正序：v1.0 初始框架 → 最新）
        "changelog": _load_changelog(),
        "note": "沉淀候选仅供审阅，不自动写入知识库（可一键沉淀/升格，由你点击触发）；质量分=有结论40+有证据25+无反复20+多步15+好评10/差评-25；"
                "用户反馈回流到召回的案例/技能：boost=1+0.2*好评-0.35*差评（0.25~1.8）；"
                "预计人工耗时=各项人工动作次数×单次耗时之和（保守口径，只计人工操作与思考，重复命令/文件/检索/采集目标只计一次），效率倍数=人工预计÷AI实际",
    }


def _session_learning_keys(s):
    """该会话召回过的知识/案例（kb_recalls）+ 激活过的技能（skills_injected）→ 统计键列表。"""
    keys, titles = [], {}
    for rec in s.get("kb_recalls") or []:
        if not isinstance(rec, dict):
            continue
        for it in rec.get("items") or []:
            k = (it or {}).get("key")
            if k and k not in keys:
                keys.append(k)
                titles[k] = it.get("title") or ""
    for hid in s.get("skills_injected") or []:
        k = "skill:%s" % hid
        if k not in keys:
            keys.append(k)
            nm = ""
            if _skills:
                sk = _skills.get_skill(hid)
                nm = sk["name"] if sk else ""
            titles[k] = nm
    return keys, titles


# ---- v2.38 一键沉淀 / 升格技能（诊断台按钮触发，写前校验、防重复） ----
def evolve_save_case(sid):
    if not _kb:
        return {"ok": False, "error": "知识库模块不可用"}
    p = _session_path(sid)
    if not p or not os.path.isfile(p):
        return {"ok": False, "error": "会话不存在（可能已被删除）"}
    fn, title = _kb.case_by_session(sid)
    if fn:
        return {"ok": True, "already": True, "file": fn,
                "message": "该会话已沉淀过案例：%s" % title}
    s = load_session(sid)
    info = _score_session(s)
    if not info["cand_ok"]:
        return {"ok": False, "error": "该会话未达沉淀门槛（需有结论、有证据、无反复追问，且未被点踩）"}
    tools = [x for x in info["tools"] if x and x not in ("usage",)]
    args = {
        "title": (info["title"] or "现场案例")[:80],
        "category": "现场案例",
        "keywords": ",".join(info["keywords"][:12]),
        "symptom": (info["users"][0] if info["users"] else "")[:800],
        "root_cause": (info["assts"][-1] if info["assts"] else "")[:1600],
        "actions": " → ".join(tools[:20]) or "—",
        "evidence": "采集/检索路径：" + (" → ".join(tools[:20]) or "—"),
        "notes": "由诊断台从会话 %s 一键沉淀（自动整理，原始记录见该会话日志，可在 knowledge\\cases 中直接修订）。" % sid,
    }
    path, msg = _kb.kb_save(args, session_id=sid)
    if not path:
        return {"ok": False, "error": msg}
    if _TRACER:
        _TRACER.event("", "evolve_save_case", sid=sid, file=os.path.basename(path))
    return {"ok": True, "file": os.path.basename(path), "message": msg}


def evolve_save_skill(sid, body):
    if not _skills:
        return {"ok": False, "error": "技能库模块不可用"}
    args = {
        "id": str(body.get("skill_id") or "").strip() or None,
        "name": str(body.get("name") or "").strip(),
        "category": str(body.get("category") or "经验沉淀").strip(),
        "summary": str(body.get("summary") or "").strip(),
        "triggers": body.get("triggers") or "",
        "keywords": body.get("keywords") or "",
        "body": str(body.get("body") or ""),
        "priority": body.get("priority") or 55,
        "source_sid": (sid or "")[:40],
    }
    args = {k: v for k, v in args.items() if v is not None}
    path, msg = _skills.skill_save(args)
    if not path:
        return {"ok": False, "error": msg}
    if _TRACER:
        _TRACER.event("", "evolve_save_skill", sid=sid, file=os.path.basename(path))
    return {"ok": True, "file": os.path.basename(path), "message": msg}


# ---------------------------------------------------------------- 只读命令白名单
FORBIDDEN_PATTERNS = [
    r"remove-", r"\bset-", r"\bnew-", r"\bstop-", r"\bstart-process", r"restart-",
    r"\bclear-", r"\bdisable-", r"\benable-", r"invoke-", r"out-file", r"set-content",
    r"add-content", r"export-", r"import-module", r"iex\b", r"invoke-expression",
    r"downloadstring", r"net\.webclient", r"\bdel\b", r"(?:^|\s)rd\s", r"\berase\b",
    r"^\s*format\b", r"\bformat\s+[a-zA-Z]:", r"\bformat-volume\b", r"reg\s+(add|delete|import|restore|save|unload)", r"sc\s+(config|delete|stop|create)",
    r"taskkill", r"\bshutdown\b", r"stop-process", r"stop-service", r"stop-computer",
    r"restart-computer", r"msiexec", r"\bsetup\b", r"uninstall-\w", r"\bdism\b", r"\bsfc\b",
    r"chkdsk", r"cipher", r"vssadmin\s+(?:delete|resize|revert|create|add|restore)\b", r"wevtutil\s+cl", r"netsh\s+.*\b(set|add|delete|enable|disable)",
    r"bcdedit", r"\bdefrag\b", r"cleanmgr", r"net\s+(user|localgroup|share|use|start|stop|session|file)",
    r"move-item", r"rename-item", r"copy-item", r"\bxcopy\b", r"\brobocopy\b", r"remove-item",
    r"\bkill\b", r"\bsdelete\b", r"\bpsexec\b", r"\bwmic\s+.*\b(delete|call|set)\b",
    r"\$\w+\s*=", r"\|\s*foreach-object\s*\{?\s*\$", r"foreach\s*\(", r"while\s*\(",
    r"start-job", r"scheduledjob", r"register-", r"unregister-",
    # powercfg 的这些子命令会把报告写到磁盘（唯一允许的"写"是本工具自己的报告产物）
    r"powercfg\s+.*(/output|/batteryreport|/systempowerreport|/energy|/sleepstudy|/srumutil|/wirelessreport)"
]

# 每个管道段允许的命令前缀（逐段校验；比"只查首个 token"严格得多）。
# 多词原生命令（reg query / netsh x show / w32tm /query 等）此前因只取第一个空格分段
# 而永远匹配不上（存量 bug），这里改为对整段做前缀匹配，真正可用。
ALLOWED_SEGMENT_PREFIX = re.compile(
    r"^(get-|test-path\b|test-connection\b|test-netconnection\b|measure-|select-string\b|"
    r"select-object\b|sort-object\b|where-object\b|format-table\b|format-list\b|out-string\b|"
    r"wmic\b|tasklist\b|driverquery\b|systeminfo\b|netstat\b|ipconfig\b|whoami\b|hostname\b|"
    r"ver\b|findstr\b|reg\s+query\b|sc\s+(?:query|qc|qdescription|qfailure|qtriggerinfo|qprivateservice|sdshow)\b|query\b|"
    r"powercfg\b|fsutil\s+(?:fsinfo|volume\s+diskfree|usn\s+queryjournal|behavior\s+query|dirty\s+query)\b|"
    r"wevtutil\s+(?:qe|el|gl|gp|gli)\b|w32tm\s+/query\b|vssadmin\s+list\b|"
    r"nvidia-smi\b|openfiles\s+/query\b|getmac\b|arp\s+-a\b|nslookup\b|pathping\s+-n\b|"
    r"tracert\s+-d\b|ping\s+-n\b|netsh\s+\S+\s+show\b|"
    r"pnputil\s+/enum-drivers\s*$|pnputil\s+/get-drivers\s*$)"
)

# v2.26 whitelist_extras=true 时的禁令替换：原来"一刀切"禁掉的 dism/sfc/bcdedit/net use
# 改为只禁其**写子命令**；$var= 赋值与 foreach-object 语法放行（方法调用/静态成员禁令仍兜底）。
# 值为 None 表示 extras 模式下移除该禁令。
FORBIDDEN_EXTRAS_OVERRIDE = {
    r"\bdism\b": (r"dism\s+.*(/add-|/remove-|/enable-feature|/disable-feature|/apply-|/capture-"
                  r"|/export-|/delete-|/commit-|/mount-|/unmount-|/set-|/restorehealth|/revert"
                  r"|/cleanup-image\s+(?!/checkhealth\b|/scanhealth\b))"),
    r"\bsfc\b": r"sfc\s+(?!/verifyonly\b)",
    r"bcdedit": r"bcdedit\s+/(set|delete|create|copy|import|export|deletevalue)\b",
    r"\$\w+\s*=": None,
    r"\|\s*foreach-object\s*\{?\s*\$": None,
    r"net\s+(user|localgroup|share|use|start|stop|session|file)":
        r"net\s+(user|localgroup|share|start|stop|session|file)|net\s+use\s+\S",
}

# extras 模式下额外放行的只读前缀（与主白名单并行，仍逐段校验）。
# 允许 $var= 赋值与裸变量段，但赋值段的 RHS 会在逐段校验里剥掉前缀后重新过白名单，
# 防 "$x = format c:" 这类"首 token 是变量、RHS 干坏事"的绕过。
ALLOWED_EXTRAS_PREFIX = re.compile(
    r"^(dism\b|sfc\s+/verifyonly\b|bcdedit(\s+/enum\b|\s*$)|vssadmin\s+list\b|"
    r"wevtutil\s+(el|gl|gp|gli)\b|curl\b|quser\b|qprocess\b|qappsrv\b|"
    r"fsutil\s+dirty\s+query\b|net\s+use\s*$|net\s+statistics\b|"
    r"slmgr\s+/(dlv|dli|xpr)\b|pnputil\s+/enum-devices\b|netsh\s+\S+\s+dump\b|"
    r"\$\w+\s*=|\$\w+\s*$)"
)

# 段内禁止的调用语法：方法调用 / 静态成员 / 调用操作符 / dot-sourcing / .NET 类型字面量。
# 只读诊断用不到这些；禁止它们是为了堵住 `Get-ChildItem | % { [IO.File]::Delete($_) }`
# 这类"首命令合法、管道里干坏事"的绕过路径。
CALL_SYNTAX_DENY = [
    (r"::", "禁止静态成员调用（::）"),
    (r"\.[a-z_]\w*\s*\(", "禁止方法调用（.Method()）——只读诊断用不到"),
    (r"(?:^|[\s|;])&\s", "禁止调用操作符（&）"),
    (r"(?:^|[\s|;])\.\s*(\{|\$|/|\\)", "禁止 dot-sourcing"),
    (r"\[\s*(system|io|math|text\.regular|net\.|diagnostics|management|scripting|adsi|"
     r"microsoft\.|serviceprocess|security|globalization)\b", "禁止 .NET 类型字面量"),
]

# 只读诊断里高频、无副作用的「展示型」语法（v2.36）：[math]::Round(...) / .ToString('yyyy-MM-dd')
# / .ToLocalTime() 等，只做数值取整或日期格式化。校验 CALL_SYNTAX_DENY 之前先把这些安全片段
# 剔除，再对剩余部分查禁令——所以 `[math]::Round([IO.File]::ReadAllText('x'))` 这类嵌套仍会被拦
# （残留的 :: 照样命中），`$_.Delete()`、`[IO.File]::Delete()` 也不在白名单里。
SAFE_CALL_STRIP = [
    re.compile(r"\[(?:system\.)?math\]::\w+\s*\("),
    re.compile(r"\[(?:system\.)?(?:datetime|timespan|guid)\]::(?:now|utcnow|today|parse|parseexact|newguid)\b"),
    re.compile(r"\.(?:tostring|tolocaltime|touniversaltime|tofiletime|tofiletimeutc|toshortdatestring|"
               r"tolongdatestring|toshorttimestring|tolongtimestring|trim|trimend|trimstart|"
               r"toupper|tolower|toupperinvariant|tolowerinvariant|substring|startswith|endswith|"
               r"split|padleft|padright|adddays|addhours|addminutes|addseconds|addmilliseconds|"
               r"addmonths|addyears|contains|replace|indexof|lastindexof|toarray)\s*\("),
]


def _strip_safe_calls(low):
    s = low
    for rx in SAFE_CALL_STRIP:
        s = rx.sub(" ", s)
    return s


# ---------------------------------------------------------------- 重型递归扫描防护（v2.36）
# 现场实测：`Get-ChildItem C:\ -Directory | ... Get-ChildItem $_.FullName -Recurse` 一次 87.6 秒，
# `Get-ChildItem C:\Users -Recurse` 也要几十秒——纯粹是等待。磁盘占用类问题已有 disk-cleanup /
# large-files 两个探针给出实测榜单；模型如果再对盘根或一级系统目录做递归统计，直接拒绝并给出替代做法。
_HEAVY_PATH_PATTERNS = [
    (re.compile(r"(?<![\w\\])[a-z]:\\?['\"]?(?=[\s'\"*]|$|\||;)"),
     "对盘根（如 C:\\）做 -Recurse 递归统计"),
    (re.compile(r"(?<![\w\\])[a-z]:\\(?:users|documents and settings|windows|program files(?:\s*\(x86\))?|programdata|"
                r"recovery|\$recycle\.bin|system volume information|windows\.old)\\?['\"]?(?=[\s'\"*]|$|\||;)"),
     "对一级系统目录（C:\\Users / C:\\Windows 等）做 -Recurse 递归统计"),
]


def check_heavy_scan(cmd):
    """拦截对盘根/一级系统目录的递归枚举（含「先列顶层目录再对 $_.FullName -Recurse」的写法）。
    返回 (是否拦截, 说明)。-Depth 限制在 2 层以内视为有界查询，放行。"""
    low = (cmd or "").lower()
    if "-recurse" not in low and "/s" not in low:
        return False, ""
    m = re.search(r"-depth\s+(\d+)", low)
    if m and int(m.group(1)) <= 2:
        return False, ""
    for seg in _split_segments(low):
        if not re.search(r"-recurse\b|(?:^|\s)/s\b", seg):
            continue
        for rx, why in _HEAVY_PATH_PATTERNS:
            if rx.search(seg):
                return True, why
    if re.search(r"\b(?:get-childitem|gci|dir|ls)\b[^|;{}]*?\$_", low) \
            and ("-recurse" in low or "/s" in low):
        return True, "在逐个目录循环里再 -Recurse（动态全盘递归）"
    return False, ""

def _split_segments(low):
    """感知引号与 @{...} 花括号的管道/语句切分：只在引号外、花括号深度 0 处
    按 | 或 ; 切段。这样 `Get-WinEvent -FilterHashtable @{LogName='System'; Id=41}`
    和 `findstr "a|b"` 不会被误切。"""
    segs, buf = [], []
    depth = 0
    quote = ""
    for ch in low:
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = ""
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            continue
        if ch == "{":
            depth += 1
            buf.append(ch)
            continue
        if ch == "}":
            depth = max(0, depth - 1)
            buf.append(ch)
            continue
        if ch in ("|", ";") and depth == 0:
            segs.append("".join(buf))
            buf = []
            continue
        buf.append(ch)
    segs.append("".join(buf))
    return segs


def _has_redirection_outside_quotes(low):
    """引号外出现 > 或 >> 即为输出重定向（写文件），一律拒绝"""
    quote = ""
    for ch in low:
        if quote:
            if ch == quote:
                quote = ""
            continue
        if ch in ("'", '"'):
            quote = ch
            continue
        if ch == ">":
            return True
    return False


def check_command_allowed(cmd, extras=False, max_chars=2000):
    """返回 (是否允许, 原因)。三层防线：
    1) 全局禁用片段（写操作、进程操作、网络配置…）
    2) 禁用调用语法（方法调用 / :: / & / dot-sourcing / 类型字面量）——堵
       `Get-ChildItem | % { [IO.File]::Delete($_) }` 这类"首命令合法、管道里干坏事"
    3) 感知引号/花括号地切分管道与语句，**逐段**校验命令前缀是否在只读白名单
    extras=True（cfg whitelist_extras）时：dism/sfc/bcdedit/net use 只禁写子命令，
    放行扩展只读前缀与 $var= 赋值；安全底线（重定向写、方法调用、管控软件红线）不变。
    """
    c = cmd.strip()
    if not c:
        return False, "空命令"
    if len(c) > max_chars:
        return False, "命令过长（>%d 字符）" % max_chars
    low = c.lower()
    pats = FORBIDDEN_PATTERNS
    if extras:
        pats = [FORBIDDEN_EXTRAS_OVERRIDE.get(p, p) or "" for p in FORBIDDEN_PATTERNS]
        pats = [p for p in pats if p]
    for pat in pats:
        if re.search(pat, low):
            return False, "包含被禁止的操作片段: " + pat
    low_nc = _strip_safe_calls(low)
    for pat, why in CALL_SYNTAX_DENY:
        if re.search(pat, low_nc):
            return False, why + ": " + cmd[:80]
    if _has_redirection_outside_quotes(low):
        return False, "禁止输出重定向（> / >>）——只读诊断不允许写文件"
    segs = [s for s in _split_segments(low) if s.strip()]
    if not segs:
        return False, "空命令"
    for i, seg in enumerate(segs):
        s = seg.strip()
        ok_pref = ALLOWED_SEGMENT_PREFIX.match(s) or \
            (extras and ALLOWED_EXTRAS_PREFIX.match(s))
        if not ok_pref and extras:
            # extras 赋值段：剥掉 "$var ="（可链式）后，RHS 命令仍须过白名单
            while True:
                m = re.match(r"^\$\w+\s*=\s*", s)
                if not m:
                    break
                s = s[m.end()]
            ok_pref = ALLOWED_SEGMENT_PREFIX.match(s) or ALLOWED_EXTRAS_PREFIX.match(s)
        if not ok_pref:
            first = seg.strip().split(None, 1)[0] if seg.strip().split(None, 1) else "(空)"
            return False, "第 %d 段起始命令不在只读白名单: %s" % (i + 1, first)
    return True, "ok"

def _quiet_run(cli, timeout):
    """静默执行子进程并捕获输出。

    桌面窗口版 exe 自身没有控制台，若不给控制台子进程加 CREATE_NO_WINDOW，
    Windows 会为它新建一个可见的控制台窗口（用户看到 PowerShell 反复弹窗）。
    实现集中在 winquiet；新增命令一律走这里，别再直接 subprocess.run（有守门测试）。
    """
    if _wq is None:                    # 极端情况：winquiet 缺失，降级为普通执行
        return subprocess.run(cli, capture_output=True, timeout=timeout)  # noqa: quiet
    return _wq.run_quiet(cli, timeout=timeout)

def run_powershell(command, timeout=120):
    """执行命令，强制 UTF-8 输出，返回 (stdout, stderr)。

    v2.42：实测子进程偶发「秒退且零输出」（被安全软件瞬时拦截 / 系统繁忙，过几分钟自愈），
    首次两者皆空时自动重试一次；重试仍空则原样返回空串，由上层给出可辨识的说明。
    """
    wrapper = "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; " + command
    cli = ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", wrapper]
    try:
        for _attempt in (0, 1):
            p = _quiet_run(cli, timeout)
            out = p.stdout.decode("utf-8", errors="replace")
            err = p.stderr.decode("utf-8", errors="replace")
            if out.strip() or err.strip():
                return out, err
        return out, err
    except subprocess.TimeoutExpired:
        return "", "命令执行超时（%d 秒）" % timeout
    except Exception as e:
        return "", "执行失败: %s" % str(e)

def truncate(text, limit=8000):
    if len(text) <= limit:
        return text
    return text[:limit] + "\n...(输出过长已截断，如需更多细节请缩小查询范围)"

# ---------------------------------------------------------------- 写操作提权（权限不足时经 UAC 重试）
def _is_elevated():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:                              # pragma: no cover（非 Windows 场景）
        return False

# OPSADMIN_FORCE_NOT_ADMIN=1 仅供自动化测试模拟非管理员环境（此时提权重试路径可被触发）
IS_ADMIN = False if os.environ.get("OPSADMIN_FORCE_NOT_ADMIN") else _is_elevated()

# 命令输出中"因权限不足被系统拒绝"的特征（中英文覆盖 exit code 5 的常见形态）
_ADMIN_DENIED_PAT = re.compile(
    r"拒绝访问|access\s+is\s+denied|requires?\s+elevation|requested\s+operation\s+requires\s+elevation"
    r"|以管理员身份|must\s+be\s+elevated|permission\s+denied", re.I)

def _denied_by_permission(text):
    """识别命令输出/报错里的"权限不足被拒"特征。"""
    if not text:
        return False
    return bool(_ADMIN_DENIED_PAT.search(text))

def _elev_prepare_script(cmd, tmpdir):
    """把已批准的命令包成提权执行的临时脚本。
    - 脚本落盘（UTF-8 BOM，PowerShell 5.1 可正确识别中文）；
    - stdout/stderr 由外层 cmd.exe 重定向到文件（不依赖 PS 版本的流行为）；
    - 完成后写 done.txt 哨兵记录退出码。
    返回 (script_path, out_path, done_path)。"""
    sp = os.path.join(tmpdir, "task.ps1")
    op = os.path.join(tmpdir, "out.txt")
    dp = os.path.join(tmpdir, "done.txt")
    script = (
        "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8\r\n"
        "$ErrorActionPreference='Continue'\r\n"
        "$ProgressPreference='SilentlyContinue'\r\n"
        + cmd.rstrip() + "\r\n"
        "Set-Content -LiteralPath \"%s\" -Value "
        "\"$(if ($null -eq $LASTEXITCODE) { 0 } else { $LASTEXITCODE })\"\r\n" % dp
    )
    with open(sp, "w", encoding="utf-8-sig") as f:
        f.write(script)
    return sp, op, dp

def run_write_elevated(cmd, timeout=180):
    """以管理员权限执行一条**已获用户界面批准**的写命令，返回 (输出文本, 状态)。

    机制：ShellExecuteW(runas) 拉起提权 cmd→powershell 执行临时脚本，
    输出重定向到临时文件、父进程轮询哨兵文件。提权进程的 UAC 弹窗由
    Windows 再次向用户确认——与界面上的「批准执行」构成双重确认。
    状态：ok / cancelled（UAC 被取消或被策略拒绝）/ failed（超时/启动失败）。
    """
    tmpdir = tempfile.mkdtemp(prefix="opsa_elev_")
    sp, op, dp = _elev_prepare_script(cmd, tmpdir)
    params = " /c chcp 65001>nul & powershell.exe -NoProfile -ExecutionPolicy Bypass -File \"%s\" > \"%s\" 2>&1" % (sp, op)
    try:
        ret = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", "cmd.exe", params, None, 0)      # SW_HIDE=0
    except Exception as e:
        return "提权启动失败: %s" % str(e), "failed"
    if ret <= 32:
        # 5 = SE_ERR_ACCESSDENIED，常见于用户在 UAC 点了「否」或被组策略禁止
        return ("未获提权授权（UAC 被取消、拒绝或被组策略禁止），命令未执行。", "cancelled")
    deadline = time.time() + timeout
    done = False
    while time.time() < deadline:
        if os.path.isfile(dp):
            time.sleep(0.2)                                # 等输出文件缓冲落盘
            done = True
            break
        time.sleep(0.3)
    if not done:
        return ("提权执行超时（%d 秒），可能命令在等待交互输入或被安全软件拦截，"
                "请检查后改用人工方式执行。" % timeout), "failed"
    out = ""
    try:
        with open(op, "rb") as f:
            out = f.read().decode("utf-8-sig", errors="replace")
    except Exception:
        pass
    try:
        with open(dp, "r", encoding="utf-8-sig", errors="replace") as f:
            code = f.read().strip()
    except Exception:
        code = "?"
    text = out.strip()
    if not text:
        text = "(提权执行完成但无输出)"
    return "%s\n(退出码: %s)" % (text, code), "ok"

# ---------------------------------------------------------------- 管理员调试模式（v2.20）
# 设计原则（不要改成"暗语即权限"）：
#   暗语只表示「用户要求进入调试模式」这一意图，真正的门禁是 Windows 身份校验——
#   ① 当前登录账户必须属于本机 Administrators 组；
#   ② 需要管理员权限的采集，进程未提权时通过 UAC 二次确认；
#   ③ 限时（默认 30 分钟）、限会话、全程写入会话日志，界面有常驻标识。
# 权限范围（v2.37 调整）：
#   - 只读：解锁管理员专属取证（安全日志、WinSxS 组件存储分析、深度体检）。
#   - 写操作：一律走 run_write_command → 确认卡片，逐项由用户批准后才执行。
#   - 企业安全管控软件（ESET/DLP/终端准入/UEMS 等）：未开启管理员模式时只报 IT、不提交变更命令；
#     管理员模式开启后（且 allow_sec_sw_admin 未关闭）授权对其做配置修改、注册表修改、卸载、
#     服务启停、将进程设为效率模式等处置——仍经确认卡片批准，不提供"暗语即静默执行"。
ADMIN_ONLY_PROBES = {"security-log"}

class _SID_IDENTIFIER_AUTHORITY(ctypes.Structure):
    _fields_ = [("Value", ctypes.c_ubyte * 6)]

def _in_admin_group():
    """当前登录账户是否属于本机管理员组（与进程是否已提权无关）。"""
    if os.name != "nt":
        return False
    try:
        advapi32 = ctypes.windll.advapi32
        advapi32.AllocateAndInitializeSid.argtypes = [
            ctypes.POINTER(_SID_IDENTIFIER_AUTHORITY), ctypes.c_ubyte,
            ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong,
            ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong,
            ctypes.POINTER(ctypes.c_void_p)]
        advapi32.AllocateAndInitializeSid.restype = ctypes.c_int
        advapi32.CheckTokenMembership.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)]
        advapi32.CheckTokenMembership.restype = ctypes.c_int
        advapi32.FreeSid.argtypes = [ctypes.c_void_p]
        auth = _SID_IDENTIFIER_AUTHORITY((ctypes.c_ubyte * 6)(0, 0, 0, 0, 0, 5))
        sid = ctypes.c_void_p()
        if not advapi32.AllocateAndInitializeSid(
                ctypes.byref(auth), 2, 32, 544, 0, 0, 0, 0, 0, 0, ctypes.byref(sid)):
            return False
        member = ctypes.c_int(0)
        ok = advapi32.CheckTokenMembership(None, sid, ctypes.byref(member))
        try:
            advapi32.FreeSid(sid)
        except Exception:
            pass
        return bool(ok and member.value)
    except Exception:
        try:                                      # 兜底：BUILTIN\Administrators 的 SID
            p = _quiet_run(["whoami", "/groups"], 10)
            return b"S-1-5-32-544" in (p.stdout or b"")
        except Exception:
            return False

def _admin_identity():
    """返回 (ok, level, reason)。level: none / member / elevated"""
    if os.name != "nt":
        return False, "none", "当前系统不是 Windows，没有可用的本地管理员身份"
    if not _in_admin_group():
        return False, "none", "当前 Windows 账户不属于本机管理员组"
    if IS_ADMIN:
        return True, "elevated", ""
    return True, "member", "账户属于管理员组，但工具当前未以管理员身份运行"

def _admin_phrase_hit(text, cfg):
    """暗语匹配（忽略空白；短语可在 config.json 里改名）。"""
    ph = re.sub(r"\s+", "", str(cfg.get("admin_passphrase") or "我是管理员"))
    if not ph:
        return False
    return ph in re.sub(r"\s+", "", text or "")

def admin_mode_status(session, cfg=None):
    """当前会话的管理员调试模式状态（过期自动置为 off）。"""
    if not isinstance(session, dict):
        return {"on": False}
    am = dict(session.get("admin_mode") or {})
    if not am.get("on"):
        return {"on": False}
    left = int(am.get("until", 0) - time.time())
    if left <= 0:
        am["on"] = False
        am["expired"] = True
        session["admin_mode"] = am
        return {"on": False, "expired": True}
    am["left_sec"] = left
    return am

def enable_admin_mode(session, sid, cfg, text):
    """按暗语尝试开启管理员调试模式。返回 (提示文本, 是否开启)。成败均写审计日志。"""
    def _audit(ok, msg, level="none"):
        if isinstance(session, dict):
            session.setdefault("log", []).append(
                {"type": "admin", "ok": ok, "level": level, "text": msg, "time": _now()})

    if not cfg.get("admin_debug_mode", True):
        msg = "管理员调试模式已被策略关闭（data\\config.json 中 admin_debug_mode=false）。本次未做任何额外采集或提权。"
        _audit(False, msg)
        return msg, False

    ok, level, reason = _admin_identity()
    if not ok:
        msg = ("暗语已识别，但**身份校验未通过**：%s。\n"
               "本工具不会仅凭一句话提升权限——请改用本机管理员账户，"
               "或右键「以管理员身份运行」本工具后重新发送。本次未做任何额外采集或提权。" % reason)
        _audit(False, msg)
        return msg, False

    ttl = int(cfg.get("admin_mode_ttl_min") or 30)
    ttl = max(5, min(ttl, 480))
    now = time.time()
    who = ""
    try:
        who = os.environ.get("USERNAME") or ""
    except Exception:
        pass
    am = {
        "on": True, "since": _now(), "until": now + ttl * 60, "ttl_min": ttl,
        "level": level, "user": who, "sid": sid or "",
        "elevated": bool(IS_ADMIN),
    }
    if isinstance(session, dict):
        session["admin_mode"] = am
    expire_at = time.strftime("%H:%M", time.localtime(am["until"]))
    elev_txt = "进程已提权" if IS_ADMIN else "进程未提权（需要管理员的采集会弹 UAC 二次确认）"
    msg = ("**管理员调试模式已开启**（本任务内有效，%s 自动失效）\n"
           "- 身份校验：Windows 账户 %s 属于本机管理员组；%s\n"
           "- 已解锁（只读）：安全日志取证（security-log）、WinSxS 组件存储分析、"
           "需管理员权限的深度取证字段，以及 collect(scope=\"deep\"/\"full\") 交叉验证\n"
           "- 已授权（写操作，逐项经确认卡片批准）：企业安全管控软件（ESET/DLP/终端准入/UEMS 等）的"
           "配置修改、注册表修改、卸载、服务启停、将进程设为效率模式（EcoQoS）等处置\n"
           "- 普通软件与系统项规则不变；未经确认卡片不会执行任何写操作"
           % (expire_at, who or "(当前用户)", elev_txt))
    _audit(True, msg, level)
    return msg, True

def admin_prompt(session, cfg=None):
    """管理员模式注入到系统提示词的说明块（未开启时返回空串）。"""
    st = admin_mode_status(session, cfg)
    if not st.get("on"):
        return ""
    left = int(st.get("left_sec", 0) / 60) + 1
    relax_line = ("高危硬拦截（HARD_DENY_WRITE）已按 hard_deny_as_confirm 降级为"
                  "「确认卡片批准后可执行」。\n"
                  if _hard_deny_relax(cfg, session)
                  else "高危硬拦截（HARD_DENY_WRITE）仍不允许执行（如确需放开，须在 data\\config.json "
                       "设 hard_deny_as_confirm=true 并保持管理员调试模式）。\n")
    sec_on = bool(cfg.get("allow_sec_sw_admin", True)) if isinstance(cfg, dict) else True
    if sec_on:
        sec_line = (
            "- 已授权处置**企业安全管控软件**（ESET/DLP/终端准入/UEMS/深信服等）：可通过 run_write_command "
            "提交配置修改、注册表修改（含 HKLM\\SOFTWARE 下相关键）、卸载、服务启停、"
            "将进程设为效率模式（EcoQoS）等操作，经用户确认卡片批准后执行；权限不足时系统自动弹 UAC 重试。\n"
            "- 进程效率模式（给管控进程降速而不卸载）：用系统 PowerShell 执行 "
            "`powershell -NoProfile -ExecutionPolicy Bypass -File \"%s\\tools\\ecoqos.ps1\" -Name <进程名> -On`，"
            "关闭用 -Off，查看状态用 -List（进程名支持逗号分隔多个；按镜像名匹配全部实例，逐进程回显结果）。"
            "同样经 run_write_command 提交。\n" % BASE_DIR)
    else:
        sec_line = (
            "- 企业管控软件处置权已关闭（data\\config.json 中 allow_sec_sw_admin=false）："
            "对其只允许查状态/查驱动/查版本/查日志，不提交卸载、禁用、改配置、改注册表、效率模式等命令。\n")
    return (
        "\n\n## 管理员调试模式（本任务内临时开启，剩余约 %d 分钟）\n"
        "- 身份已验证：本机管理员组成员%s。可读安全日志、WinSxS 组件分析等管理员专属数据；"
        "需要提权的采集由系统弹 UAC 二次确认，不要手工拼提权命令。\n"
        "%s"
        "- 仍受约束：写操作必须走 run_write_command 并逐项经用户确认卡片批准，批完即执行；%s"
        "- 安全日志含账户名/IP 等个人信息：只引用定位问题必需的最少片段，不外传、不落盘。"
        % (left, "（进程已提权）" if st.get("elevated") else "（进程未提权，按需走 UAC）", sec_line, relax_line)
    )

# ---------------------------------------------------------------- 工具实现
def tool_run_command(args, cfg):
    cmd = (args.get("command") or "").strip()
    extras = bool(cfg.get("whitelist_extras"))
    ok, reason = check_command_allowed(cmd, extras=extras,
                                       max_chars=int(cfg.get("cmd_max_chars") or 2000))
    if not ok:
        tip = ("" if extras else
               "（如确需更宽的只读命令面，可在 data\\config.json 设 whitelist_extras=true 后重启服务）")
        return "【拒绝执行】%s。只允许只读查询类命令。%s" % (reason, tip)
    heavy, why = check_heavy_scan(cmd)
    if heavy:
        return ("【拒绝执行】%s（实测单次数十秒，纯等待，不是有效证据）。改用定向方式："
                "① 直接用 collect(scope=\"quick\", targets=\"disk-cleanup,large-files\") 已返回的实测榜单；"
                "② 只对二级及以下的具体目录统计（如 C:\\Users\\<用户名>\\AppData\\Local\\Temp）；"
                "③ 单层 Get-ChildItem <目录> -Directory（不带 -Recurse）看子目录构成；"
                "④ 需要看某个子目录大小时，逐个点名该具体子目录。" % why)
    out, err = run_powershell(cmd, cfg.get("cmd_timeout", 120))
    result = ""
    if out.strip():
        result += out
    if err.strip():
        result += ("\n--- stderr ---\n" + err) if result else err
    if not result.strip():
        result = ("(命令已执行完成但没有任何输出。若该命令本应有输出（如 Get-Date、powercfg /a），"
                  "可能是 PowerShell 子进程被瞬时拦截或异常，请重试一次，或改用 collect 采集；"
                  "若查询对象确实不存在（如本机没有电池），无输出属正常。)"
                  "\n注意：不能用「无输出」直接断言设备不存在或没有异常。")
    return truncate(result)

# ---------------------------------------------------------------- 写操作确认（用户批准后执行）
# 注册表 HKLM\SOFTWARE 删除单独成项：管理员模式下处置企业管控软件（卸载/改注册表）需要放行这一条，
# 其余高危项（格式化/分区/关机/清日志等）即便管理员模式也不在授权范围内。
_HARD_DENY_REG_SW = r"reg\s+delete\s+hkey_local_machine\\software\b"
HARD_DENY_WRITE = [
    r"format\s+[a-zA-Z]:", r"format-volume", r"\bdiskpart\b", r"cipher\s+/w",
    r"\bshutdown\b", r"stop-computer", r"restart-computer",
    r"vssadmin\s+(?:delete|resize|revert|create|add|restore)\b",
    r"\bbcdedit\b",
    r"wevtutil\s+cl", _HARD_DENY_REG_SW,
]

# v2.30 补丁/驱动安装类写命令：不进高危硬拦截（是正当运维动作），但有专属门槛——
# 须 allow_patch_driver=true 且本会话管理员调试模式开启，再走确认卡片；缺一拒绝。
PATCH_WRITE_PATTERNS = [
    r"\bwusa\b",                                            # 补丁包 (.msu)
    r"\bpnputil\s+/(add-driver|install|delete-driver)\b",   # 驱动 (.inf) 安装/卸载
    r"\bdism\s+.*(/add-package|/add-provisionedpackageapp)\b",  # 离线补丁注入
    r"\badd-windowspackage\b",                              # 对应的 cmdlet
]

def _patch_write_hit(cmd):
    low = (cmd or "").lower()
    return any(re.search(p, low) for p in PATCH_WRITE_PATTERNS)

def _patch_install_ok(cfg, session):
    """补丁/驱动安装是否放行：allow_patch_driver 开启 且 本会话管理员调试模式开启。"""
    if not isinstance(cfg, dict) or not cfg.get("allow_patch_driver", True):
        return False
    try:
        return bool(admin_mode_status(session, cfg).get("on"))
    except Exception:
        return False

# ---- v2.37 企业安全管控软件处置授权（仅管理员调试模式 + 确认卡片） ----
# 识别命令是否指向企业安全管控软件（杀软/DLP/准入/UEMS/EDR 等）。
# 用途：① 未开启管理员模式时拦截针对它们的写操作提交；② 管理员模式下放行其 HKLM\SOFTWARE 注册表删除。
SEC_SW_RE = re.compile(
    r"(?<![a-z0-9])(?:eset|ekrn[a-z0-9]*|eamonm|ehdrv|epfw|eraagent[a-z0-9]*|ecmds|"
    r"dlp[a-z0-9_]*|cges[a-z0-9]*|caztpa[a-z0-9]*|uems|atrust|sangfor[a-z0-9]*|zscaler|"
    r"anyconnect|crowdstrike|csagent|sentinelone|sentinelagent|cylance|cortex|"
    r"symantec|mcafee|mcshield|kaspersky|huorong|hipsdaemon|hipsmain|"
    r"360safe|360tray|zhudongfangyu|qqpctray|qqpcrtp|ip-?guard|ping32|edr|xdr)(?![a-z0-9])"
    r"|企业安全|企业管控|安全管控|管控软件|管控客户端|终端准入|数据防泄漏|防泄漏|"
    r"杀毒软件|杀毒|杀软|安全卫士|电脑管家|火绒|卡巴斯基|深信服|奇安信|天融信|北信源|绿盟|"
    r"联软|亿赛通|明朝万达|敏捷科技",
    re.I)

def _sec_sw_target(cmd):
    """命令是否指向企业安全管控软件。"""
    return bool(SEC_SW_RE.search(cmd or ""))

def _sec_sw_admin_ok(cfg, session):
    """管理员调试模式下是否允许处置企业管控软件：allow_sec_sw_admin 开启 且 本会话管理员模式开启。"""
    if not isinstance(cfg, dict) or not cfg.get("allow_sec_sw_admin", True):
        return False
    try:
        return bool(admin_mode_status(session, cfg).get("on"))
    except Exception:
        return False
# 待确认写操作：内存表（重启即失效），未确认自动过期（TTL 可配 pending_action_ttl_min，默认 30 分钟）
PENDING_ACTIONS = {}
PENDING_TTL = 30 * 60           # 缺省 TTL（秒）；注册时优先读配置
MAX_WRITE_STEPS = 8             # 单次批量写操作上限（防失控长链，超出提示模型拆批）

def _write_step_checks(cmd, relax=False, patch_ok=False, sec_ok=False):
    """单个写步骤的静态校验，返回拒绝原因或 None。
    sec_ok=True（allow_sec_sw_admin 且管理员调试模式）时：允许针对企业安全管控软件的变更，
    并放行其 HKLM\\SOFTWARE 注册表删除；为 False 时针对管控软件的写命令一律拒绝（提示先开管理员模式）。
    relax=True（cfg hard_deny_as_confirm 且管理员调试模式）时高危硬拦截降级为可确认执行，
    其余检查（空命令/过长）不变。默认不放松。
    patch_ok=True（allow_patch_driver 且管理员调试模式）时放行补丁/驱动安装类命令，
    否则即使不在高危清单也拒绝（专属门槛，缺管理员调试模式不给装）。"""
    if not cmd:
        return "命令为空"
    if len(cmd) > 4000:
        return "命令过长（>4000 字符），请拆分"
    sec_sw = _sec_sw_target(cmd)
    if sec_sw and not sec_ok:
        return ("企业安全管控软件的变更（改配置/改注册表/卸载/效率模式等）须先开启管理员调试模式"
                "（发送暗语「我是管理员」并通过本机管理员身份校验），再经确认卡片执行；当前未开启，未提交")
    if relax:
        return None
    low = cmd.lower()
    for pat in HARD_DENY_WRITE:
        if re.search(pat, low):
            if sec_ok and sec_sw and pat == _HARD_DENY_REG_SW:
                continue          # 管理员模式授权处置管控软件：放行其注册表删除
            return "命中高危硬拦截（%s），即使经用户确认也不允许执行" % pat
    if _patch_write_hit(cmd) and not patch_ok:
        return ("补丁/驱动安装（wusa/pnputil/dism add-package）须先开启管理员调试模式"
                "（暗语触发+管理员身份+UAC），再经确认卡片执行；当前未开启，请引导用户开启后重试")
    return None

def _hard_deny_relax(cfg, session):
    """高危写拦截是否允许降级：须显式开 hard_deny_as_confirm 且本会话管理员调试模式开启。"""
    if not isinstance(cfg, dict) or not cfg.get("hard_deny_as_confirm"):
        return False
    try:
        return bool(admin_mode_status(session, cfg).get("on"))
    except Exception:
        return False

# ---- confirm_remember（v2.26）：同会话同类写操作免重复确认 ----
_WRITE_TYPE_MULTI = ("reg", "sc", "net", "bcdedit", "wevtutil", "dism", "powercfg",
                     "netsh", "schtasks", "pnputil", "vssadmin", "fsutil", "wmic", "wusa")

def _write_type(cmd):
    """写操作的"类型"分组键：多词原生命令取前两个词（如 reg add / sc config），其余取首词。"""
    toks = (cmd or "").strip().lower().split()
    if not toks:
        return ""
    if toks[0] in _WRITE_TYPE_MULTI:
        return " ".join(toks[:2])
    return toks[0]

def _hard_deny_hit(cmd):
    low = (cmd or "").lower()
    return any(re.search(p, low) for p in HARD_DENY_WRITE)

def _write_auto_ok(session, steps, cfg):
    """confirm_remember=true 且本会话已批准过这批步骤的全部类型（且无高危硬拦截）时，
    跳过确认卡片直接执行。高危项在任何情况下都不走自动执行。"""
    if not isinstance(cfg, dict) or not cfg.get("confirm_remember"):
        return False
    if not isinstance(session, dict):
        return False
    approved = set(session.get("write_auto_types") or [])
    if not approved:
        return False
    for st in steps:
        cmd = st.get("command") or ""
        if _hard_deny_hit(cmd):
            return False
        if _sec_sw_target(cmd):
            return False      # v2.37：管控软件处置每次都走确认卡片，不因 confirm_remember 自动执行
        if _write_type(cmd) not in approved:
            return False
    return True

def remember_write_types(session, steps, skip=()):
    """用户批准写操作卡片后，把批准的类型记入会话（仅 confirm_remember 时由调用方触发）。
    被跳过的步骤与高危硬拦截项不记入。"""
    if not isinstance(session, dict):
        return
    keep = set(session.get("write_auto_types") or [])
    for i, st in enumerate(steps):
        if i in skip:
            continue
        c = st.get("command") or ""
        if c and not _hard_deny_hit(c):
            t = _write_type(c)
            if t:
                keep.add(t)
    session["write_auto_types"] = sorted(keep)

def tool_request_write(args, cfg, sid):
    """AI 请求写操作：不直接执行，返回待确认步骤列表（由本轮统一合并登记为一张确认卡片）。
    支持两种提交方式：单条 command/purpose；或 steps 数组一次提交多步（推荐——
    用户一次批准后按顺序自动执行，避免逐条确认打断操作节奏）。"""
    if not cfg.get("allow_write_with_confirm", True):
        return ("【拒绝执行】写操作确认功能已关闭（data\\config.json 中 allow_write_with_confirm=false），"
                "只能执行只读命令。"), None
    raw_steps = args.get("steps")
    steps = []
    if isinstance(raw_steps, list) and raw_steps:
        for it in raw_steps:
            if isinstance(it, dict):
                steps.append({"command": str(it.get("command") or "").strip(),
                              "purpose": str(it.get("purpose") or "").strip()})
    else:
        steps.append({"command": (args.get("command") or "").strip(),
                      "purpose": (args.get("purpose") or "").strip()})
    steps = [s for s in steps if s["command"]]
    if not steps:
        return "【拒绝执行】command/steps 为空。", None
    if len(steps) > MAX_WRITE_STEPS:
        return ("【拒绝执行】一次最多提交 %d 步（收到 %d 步）。请把强依赖的步骤合并成一条脚本命令，"
                "或分两批提交。" % (MAX_WRITE_STEPS, len(steps))), None
    _wsession = load_session(sid) if sid else None
    relax_hd = _hard_deny_relax(cfg, _wsession)
    patch_ok = _patch_install_ok(cfg, _wsession)
    sec_ok = _sec_sw_admin_ok(cfg, _wsession)
    bad = [(i + 1, w) for i, w in
           ((i, _write_step_checks(s["command"], relax=relax_hd, patch_ok=patch_ok, sec_ok=sec_ok))
            for i, s in enumerate(steps)) if w]
    if bad:
        why = "；".join("第%d步 %s" % (i, w) for i, w in bad)
        return ("【拒绝执行】整批写操作未提交：%s。请移除或替换该步骤后，重新提交其余步骤。" % why), None
    if len(steps) > 1:
        return ("【已提交用户确认】%d 项写操作已转交用户审批（同一轮的多条写命令会合并成一张确认卡片，"
                "用户一次批准后按顺序自动执行），你本轮到此为止，等待用户在界面上的答复；"
                "不要重复提交相同或相似命令。批准后系统会自动执行并把每步输出发给你。"
                "注意：界面会立刻弹出可点击的确认卡片，所以**不要要求用户输入“确认执行/同意/拒绝”之类的文字**，"
                "只需概述这批操作要做什么、有什么影响即可。" % len(steps)), steps
    return ("【已提交用户确认】写操作已转交用户审批，你本轮到此为止，等待用户在界面上的答复；"
            "不要重复提交相同或相似命令。批准后系统会自动执行并把输出发给你。"
            "注意：界面会立刻弹出可点击的确认卡片，所以**不要要求用户输入“确认执行/同意/拒绝”之类的文字**，"
            "只需说明这条命令要做什么、有什么影响即可。"), steps

def register_pending_steps(steps, sid, cfg):
    """把本轮收集的全部写步骤登记为一条待确认动作（一张卡片）。"""
    aid = "w" + format(int(time.time() * 1000), "x") + os.urandom(2).hex()
    action = {"id": aid, "sid": sid or "", "steps": steps, "ts": _now()}
    PENDING_ACTIONS[aid] = dict(action, expires=time.time() +
                                int(cfg.get("pending_action_ttl_min") or 30) * 60)
    return action

def execute_write_steps(steps, skip, cfg, session=None):
    """用户批准后按顺序执行写步骤。skip 为要跳过的 0 基下标集合。
    遇错即停（stderr 非空视为失败），剩余步骤标记未执行；权限不足自动 UAC 提权重试一次。
    返回 (汇总文本, 每步状态列表)。"""
    notes, stats = [], []
    stopped = False
    for i, st in enumerate(steps):
        cmd = st.get("command") or ""
        if i in skip:
            stats.append("skipped")
            notes.append("第 %d 步（你勾选了跳过，未执行）：\n$ %s" % (i + 1, cmd))
            continue
        if stopped:
            stats.append("aborted")
            notes.append("第 %d 步（因前一步失败未执行）：\n$ %s" % (i + 1, cmd))
            continue
        denied = _write_step_checks(cmd, relax=_hard_deny_relax(cfg, session),
                                    patch_ok=_patch_install_ok(cfg, session),
                                    sec_ok=_sec_sw_admin_ok(cfg, session))
        if denied:
            stats.append("denied")
            notes.append("第 %d 步（命中高危硬拦截，强制拒绝）：%s\n$ %s" % (i + 1, denied, cmd))
            stopped = True
            continue
        out, err = run_powershell(cmd, cfg.get("cmd_timeout", 180))
        outp = out.strip()
        if err.strip():
            outp += ("\n--- stderr ---\n" + err.strip()) if outp else err.strip()
        if not outp:
            outp = "(命令执行成功但无输出)"
        if _denied_by_permission(outp) and not IS_ADMIN and cfg.get("elevate_write", True):
            out2, flag = run_write_elevated(cmd, int(cfg.get("write_elevate_timeout") or 180))
            if flag == "ok":
                outp += ("\n[系统] 首次执行因权限不足被 Windows 拒绝，已弹出 UAC 提权窗口重试成功。"
                         "\n提权重试输出：\n%s" % out2)
            else:
                outp += ("\n[系统] UAC 提权重试未成功：%s\n"
                         "可选方案：① 以管理员身份重新运行 OpsAgent 后再试；"
                         "② 给出用户可在管理员 PowerShell 中手工执行的具体步骤。" % out2)
        stats.append("done")
        notes.append("第 %d 步：\n$ %s\n\n执行输出：\n%s" % (i + 1, cmd, truncate(outp, 4000)))
        if err.strip() and not stopped:
            stopped = True   # 遇错即停：后续步骤需要上一步的成果，盲跑风险更大
            notes.append("[系统] 第 %d 步执行报错，为安全起见后续步骤未执行；"
                         "可修正方案后重新提交剩余步骤。" % (i + 1))
    return "\n\n".join(notes), stats

def tool_load_report(args, cfg):
    """读取 DiagKit Reports 目录下的报告文件"""
    dk = resolve_diagkit(cfg)
    rep = os.path.join(dk, "Reports")
    name = (args.get("filename") or "").strip()
    if not os.path.isdir(rep):
        return "未找到 Reports 目录: %s （请先采集或检查 diagkit_path 配置）" % rep
    if not name:
        files = sorted(os.listdir(rep), key=lambda x: os.path.getmtime(os.path.join(rep, x)), reverse=True)
        listing = "\n".join(files[:30])
        return "Reports 目录文件（按时间倒序）:\n" + listing + "\n请用 filename 参数指定要读取的文件。"
    if "/" in name or "\\" in name or ".." in name:
        return "filename 只能是文件名，不能含路径。"
    p = os.path.join(rep, name)
    if not os.path.isfile(p):
        return "文件不存在: " + name
    try:
        with open(p, "r", encoding="utf-8-sig", errors="replace") as f:
            content = f.read()
    except Exception as e:
        return "读取失败: %s" % str(e)
    limit = 40000 if name.endswith(".md") else 120000
    return truncate(content, limit)

def parse_tool_args(raw):
    """容错解析模型返回的工具参数。
    部分模型（尤其国产网关）会把 arguments 吐成空串、裸文件名或残缺 JSON，
    直接 json.loads 失败后若静默置 {} 会导致工具反复拿到空参数。"""
    if isinstance(raw, dict):
        return dict(raw)
    s = (raw or "").strip()
    if not s:
        return {}
    try:
        v = json.loads(s)
        if isinstance(v, dict):
            return v
    except Exception:
        pass
    # 残缺 JSON / 纯文本：从中捞出 filename
    m = re.search(r'"filename"\s*:\s*"([^"]+)"', s)
    if m:
        return {"filename": m.group(1)}
    m = re.search(r'[\w\-.]+\.(?:json|md|txt|csv|log|html|htm|xml|dmp|mdmp|hdmp|evtx|evt|etl|wer|zip|nfo|tsv)', s, re.I)
    if m:
        return {"filename": m.group(0)}
    if len(s) < 200 and not s.startswith("{") and not s.startswith("["):
        return {"filename": s.strip("\"' ,")}
    return {}

def _match_upload(uploads, name):
    """文件名匹配：精确 → 忽略大小写 → 去扩展名 → 子串"""
    if not name or not uploads:
        return None
    low = name.strip().lower()
    base = os.path.splitext(low)[0]
    for u in uploads:
        if u["filename"] == name or u["saved"] == name:
            return u
    for u in uploads:
        fn = u["filename"].lower()
        if fn == low or os.path.splitext(fn)[0] == base or u["saved"].lower() == low:
            return u
    for u in uploads:
        fn = u["filename"].lower()
        if low in fn or fn in low or (base and base in fn):
            return u
    return None

def _load_evidence(entry):
    """读取上传证据的可分析内容。优先用解析层的规范化产物（.norm.json/.norm.txt）。
    返回 (content, is_json, source)"""
    norm = (entry.get("norm") or "").strip()
    if norm:
        p = os.path.join(UPLOADS_DIR, norm)
        # 后台符号化：该证据尚在「后台分析中」→ 等待完成后读最终结果（上限 _SYM_WAIT_SEC）
        saved = entry.get("saved") or ""
        ev = _SYM_EVENTS.get(saved)
        if ev is None and os.path.isfile(p):
            try:  # 服务重启会丢内存里的 event，惰性恢复：重新拉起后台线程再等
                with open(p, "r", encoding="utf-8-sig", errors="replace") as f:
                    head = f.read(2048)
                if "后台分析中" in head:
                    cfg0 = load_config()
                    if cfg0.get("symbolize_dumps", True):
                        c0 = dict(cfg0)
                        c0["symbol_cache_dir"] = resolve_symbol_cache(cfg0)
                        ev = _start_sym_worker(saved, c0, dump_path=entry.get("local_path"))
            except Exception:
                pass
        if ev is not None:
            try:
                ev.wait(int(load_config().get("sym_wait_sec") or _SYM_WAIT_SEC))
            except Exception:
                pass
        if os.path.isfile(p):
            try:
                with open(p, "r", encoding="utf-8-sig", errors="replace") as f:
                    return f.read(), (entry.get("norm_kind") == "json"), "解析产物"
            except Exception:
                pass
    p = entry.get("local_path") or ""
    if not p or not os.path.isfile(p):  # 本机挂载件优先读原位置；丢失则回落上传目录
        p = os.path.join(UPLOADS_DIR, entry.get("saved") or "")
    if not os.path.isfile(p):
        return None, False, None
    try:
        with open(p, "rb") as f:
            raw = f.read()
    except Exception:
        return None, False, None
    if _ingest:
        text, _enc = _ingest.decode_text(raw)
    else:
        text = raw.decode("utf-8", "replace")
    is_json = False
    if (entry.get("saved") or "").lower().endswith(".json"):
        try:
            json.loads(text)
            is_json = True
        except Exception:
            is_json = False
    return text, is_json, "原始文件"


def _resolve_upload(uploads, name, auto=None):
    """返回 (entry, content, is_json, err)"""
    if not uploads:
        return None, None, False, "当前任务还没有上传任何文件。请点击顶栏「⬆ 上传证据」选择报告/转储/日志文件。"
    if name in ("*", "all", "全部") or (name or "").startswith("*"):
        return "ALL", None, False, None
    if not name:
        if len(uploads) == 1:
            if auto is not None:
                auto["single"] = True
            target = uploads[0]
        else:
            lines = ["当前任务已上传 %d 个文件：" % len(uploads)]
            for u in uploads:
                lines.append('- "%s"（%s，%d KB）' % (u["filename"], u.get("kind_label") or "未知类型",
                                                   max(1, u["size"] // 1024)))
            return None, None, False, ("\n".join(lines) + "\n请用 filename 参数指定要读哪个文件（传 \"*\" 可一次读全部）。")
    else:
        target = _match_upload(uploads, name)
        if not target:
            return None, None, False, ("未找到上传文件：%s。可用文件：%s"
                                       % (name, ", ".join("%s（%s）" % (u["filename"], u.get("kind_label") or "?")
                                                          for u in uploads)))
    content, is_json, src = _load_evidence(target)
    if content is None:
        return None, None, False, "上传文件已丢失，请重新上传：" + target["filename"]
    if auto is not None:
        auto["source"] = src
    return target, content, is_json, None

def _json_outline_lines(data, max_lines=250, max_depth=3, sample_list=True):
    """把任意 JSON 压成结构大纲：键路径 + 类型 + 规模 + 值预览"""
    lines = []
    def walk(v, path, depth):
        if len(lines) >= max_lines:
            return
        pad = "  " * depth
        if isinstance(v, dict):
            lines.append("%s%s  <对象 %d 项>" % (pad, path or "$", len(v)))
            if depth < max_depth:
                for k, vv in list(v.items())[:80]:
                    walk(vv, (path + "." + str(k)) if path else str(k), depth + 1)
        elif isinstance(v, list):
            lines.append("%s%s  <数组 %d 项>" % (pad, path or "$", len(v)))
            if v and depth < max_depth and sample_list:
                walk(v[0], (path + "[0]") if path else "[0]", depth + 1)
        else:
            s = json.dumps(v, ensure_ascii=False)
            if len(s) > 110:
                s = s[:110] + "…"
            lines.append("%s%s = %s" % (pad, path or "$", s))
    walk(data, "", 0)
    if len(lines) >= max_lines:
        lines.append("…（大纲已到 %d 行上限，更多字段请用 path 精确读取）" % max_lines)
    return lines

_SIGNAL_KEY_RE = re.compile(
    r"(summary|total|count|status|state|_ok|ok$|score|level|pct|percent|free|used|available|"
    r"error|fail|warn|risk|enabled|disabled|present|days|date|time|version|size|temp|health|"
    r"violation|blacklist|expire|remain|outdated|missing|issues?$|"
    r"结论|摘要|判定|评分|风险|问题|状态|命中|嫌疑|驱动|模块|异常|错误|原因|建议|事件|统计)", re.I)

def _json_scalar_digest(data, max_items=600, max_chars=24000):
    """从整份 JSON 里抽取高信息量标量（跨全文，不只是开头），供大报告快速定位问题区域。"""
    items = []
    def walk(v, path, depth):
        if len(items) >= max_items or depth > 6:
            return
        if isinstance(v, dict):
            for k, vv in v.items():
                kp = (path + "." + str(k)) if path else str(k)
                if isinstance(vv, (dict, list)):
                    # 关键子树整体展开一层（结论/异常/命中/统计类）
                    if re.search(r"(summary|scores|risk_assessment|_meta|overall|warnings?|"
                                 r"结论|异常|命中|统计|BugCheck|关键)", str(k), re.I) and depth < 3:
                        walk(vv, kp, depth + 1)
                    elif isinstance(vv, list) and len(vv) <= 5:
                        walk(vv, kp, depth + 1)
                else:
                    if _SIGNAL_KEY_RE.search(str(k)) or depth <= 1:
                        items.append((kp, vv))
        elif isinstance(v, list):
            for i, vv in enumerate(v[:3]):
                walk(vv, "%s[%d]" % (path, i), depth + 1)
        else:
            if _SIGNAL_KEY_RE.search(path.split(".")[-1] if path else ""):
                items.append((path, v))
    walk(data, "", 0)
    lines = []
    used = 0
    for kp, val in items:
        s = json.dumps(val, ensure_ascii=False)
        if len(s) > 400:
            s = s[:400] + "…"
        line = "%s = %s" % (kp, s)
        if used + len(line) > max_chars:
            lines.append("…（摘要已达长度上限，其余用 path 精确读取）")
            break
        lines.append(line)
        used += len(line) + 1
    return lines

def _resolve_json_path(data, path):
    """支持 a.b[0].c / a.b[2:8] 形式，返回 (节点, 错误)"""
    cur = data
    for part in re.split(r"\.", (path or "").strip()):
        if not part:
            continue
        m = re.match(r"^([^\[\]]*)((?:\[[^\]]*\])*)$", part)
        if not m:
            return None, "路径写法不合法：%s（示例：memory.Usage 或 processes[0:5]）" % part
        key, idxs = m.group(1), m.group(2)
        if key and key not in ("$",):
            if not isinstance(cur, dict):
                return None, "路径 %s 处不是对象，无法取子键" % key
            if key not in cur:
                keys = list(cur.keys())[:25]
                return None, "路径不存在：%s。该层可用键：%s" % (key, ", ".join(map(str, keys)))
            cur = cur[key]
        for im in re.findall(r"\[([^\]]*)\]", idxs or ""):
            if not isinstance(cur, list):
                return None, "路径 %s 处不是数组" % (key or path)
            if ":" in im:
                a, b = im.split(":", 1)
                a = int(a) if a.strip() else 0
                b = int(b) if b.strip() else len(cur)
                cur = cur[a:b]
            else:
                try:
                    i = int(im)
                except Exception:
                    return None, "数组下标不合法：%s" % im
                if i >= len(cur) or i < -len(cur):
                    return None, "数组下标越界（共 %d 项）" % len(cur)
                cur = cur[i]
    return cur, None

def _search_in_text(content, kw, max_hits=20, ctx_chars=260):
    low = content.lower()
    kwl = kw.lower()
    hits = []
    idx = 0
    total = 0
    while True:
        i = low.find(kwl, idx)
        if i < 0:
            break
        total += 1
        if len(hits) < max_hits:
            ln = content.count("\n", 0, i) + 1
            snippet = content[max(0, i - ctx_chars): i + len(kw) + ctx_chars].replace("\n", " ⏎ ")
            hits.append("[第 %d 行 · 字符位置 %d] …%s…" % (ln, i, snippet))
        idx = i + len(kw)
    if not hits:
        return ("未找到关键字「%s」。换一个关键字，或 outline=true 看结构标记与摘要。"
                "（若是转储/事件日志的解析产物，可用 path 读取具体字段）" % kw)
    head = "关键字「%s」共命中 %d 处，返回前 %d 处上下文：\n\n" % (kw, total, len(hits))
    return head + "\n\n".join(hits)


def _text_digest_block(target, content, limit=None):
    """文本类证据（HTML 报告/日志/CSV/XML）的跨全文摘要：结构标记 + 问题行 + 首尾片段"""
    kind = target.get("kind") or "log"
    digest = _ingest.text_digest(content, kind) if _ingest else content[:5000]
    return ("【文本类证据 · 摘要模式】%s（%s）\n"
            "以下由工具跨全文扫描生成，**不是全文**：\n\n%s\n\n"
            "⚠ 摘要只含结构标记、问题行与首尾片段，中间过程未包含。请按需精读：\n"
            "  · search=\"关键字\" 精确取上下文（如 search=\"0x0000003B\"、search=\"ERROR\"、search=\"14:32\"）\n"
            "  · offset=N 从第 N 个字符起分段读取（每次最多 %d 字符，工具会告知剩余量）\n"
            "  · outline=true 可再次查看本摘要\n"
            "  · 结论必须建立在已读取到的原文行上，不得凭摘要推测中间内容。"
            % (target["filename"], target.get("kind_label") or "文本类证据", digest,
               limit or READ_CHUNK_DEFAULT))

def tool_read_upload(args, cfg=None, uploads=None, budget=None):
    """读取当前任务里用户上传的报告文件。
    大文件不再静默截断：返回结构大纲 / 指定路径 / 关键字定位 / 显式分段，并明确告知剩余量。
    """
    uploads = uploads or []
    cfg = cfg or {}
    chunk = int(cfg.get("read_chunk_chars") or READ_CHUNK_DEFAULT)
    budget = budget if budget is not None else {"used": 0, "cap": int(cfg.get("read_budget_chars") or READ_BUDGET_DEFAULT)}
    auto = {}
    name = (args.get("filename") or "").strip()
    target, content, is_json, err = _resolve_upload(uploads, name, auto)
    if err:
        return err
    if target == "ALL":
        parts = []
        for u in uploads:
            body, ujson, _src = _load_evidence(u)
            if body is None:
                body = "(读取失败)"
            if len(body) > chunk:
                body = body[:chunk] + "\n…（该文件共 %d 字符，本次只返回前 %d 字符，其余需按 filename 单独分段读取）" % (len(body), chunk)
            parts.append("========== %s（%s，%d 字符）==========\n%s"
                         % (u["filename"], u.get("kind_label") or "?", len(body), body))
        return truncate("\n\n".join(parts), 200000)

    total = len(content)
    notice = ""
    if auto.get("single"):
        notice = "【任务中只有一个上传文件，已自动读取：%s】\n" % target["filename"]

    path = (args.get("path") or "").strip()
    search = (args.get("search") or "").strip()
    want_outline = bool(args.get("outline"))
    try:
        offset = max(0, int(args.get("offset") or 0))
    except Exception:
        offset = 0
    try:
        limit = int(args.get("limit") or 0)
    except Exception:
        limit = 0
    if limit <= 0 or limit > chunk:
        limit = chunk

    # --- 1) 关键字定位 ---
    if search:
        body = _search_in_text(content, search)
        budget["used"] += len(body)
        return notice + body

    # --- 2) 指定路径精确读取（JSON 类证据：JSON 报告 / 转储解析 / 事件日志解析） ---
    if path:
        if not is_json:
            body = ("该文件是「%s」，解析产物不是 JSON 结构，无法按 path 读取。"
                    "请改用：search=\"关键字\" 定位、outline=true 看结构标记、或 offset 分段通读。" %
                    (target.get("kind_label") or "文本类证据"))
            budget["used"] += len(body)
            return notice + body
        try:
            data = json.loads(content)
        except Exception as e:
            return notice + ("该文件不是合法 JSON（%s），无法按 path 读取。可用 search 关键字定位，或用 offset 分段读取全文。" % e)
        node, perr = _resolve_json_path(data, path)
        if perr:
            return notice + perr
        body = json.dumps(node, ensure_ascii=False, indent=1)
        if len(body) > limit:
            tail = ""
            if isinstance(node, (dict, list)):
                sub = _json_outline_lines(node, max_lines=40, max_depth=2)
                tail = "\n\n【该节点仍过大，结构如下，请继续用更细的 path 读取】\n" + "\n".join(sub)
            body = body[:limit] + ("\n…（该节点共 %d 字符，本次返回前 %d 字符）" % (len(body), limit)) + tail
        budget["used"] += len(body)
        return notice + body

    # --- 3) 结构大纲 ---
    if want_outline:
        if is_json:
            try:
                data = json.loads(content)
            except Exception as e:
                body = ("该文件不是合法 JSON（%s），无法生成结构大纲。"
                        "可先用 read_upload 分段读取开头，再用 search 定位关键字。" % e)
                budget["used"] += len(body)
                return notice + body
            lines = _json_outline_lines(data)
            body = ("【%s 结构大纲】全文 %d 字符\n（用 path 精确读取某个字段，如 path=\"BugCheck\"；"
                    "用 search 定位关键字；用 offset 分段）\n\n%s" % (target["filename"], total, "\n".join(lines)))
        else:
            body = _text_digest_block(target, content, limit)
        budget["used"] += len(body)
        return notice + body

    # --- 4) 小文件：完整返回 ---
    if total <= limit:
        body = "【完整读取】%s 全文 %d 字符，已全部返回。\n\n%s" % (target["filename"], total, content)
        budget["used"] += len(body)
        return notice + body

    # --- 5) 大文件默认读取：全文结构大纲 + 全文关键指标摘要（不是只给开头） ---
    if offset == 0:
        if not is_json:
            body = _text_digest_block(target, content, limit)
            budget["used"] += len(body)
            return notice + body
        try:
            data = json.loads(content)
            outline = "\n".join(_json_outline_lines(data, max_lines=120))
            digest = "\n".join(_json_scalar_digest(data))
            head = ("【大报告 · 全文摘要模式】%s 共 %d 字符（约 %.1f 万），一次读不完，已生成两部分：\n\n"
                    "A. 结构大纲（全文键路径，便于定位）\n%s\n\n"
                    "B. 全文关键指标摘要（从整份文件抽取，不是只读开头）\n%s\n\n"
                    "⚠ 摘要只含标量指标；进程列表/事件明细/驱动清单等细节**未包含**。"
                    "请用 path 精确读取需要的明细（如 path=\"critical_events[0:10]\"、path=\"drivers[0:20]\"、"
                    "path=\"bsod_info\"），或用 search 定位关键字；确需通读时用 offset 分段续读（每次最多 %d 字符）。"
                    "**结论必须建立在已读取到的明细之上，不得凭摘要推测细节。**"
                    % (target["filename"], total, total / 10000.0, outline, digest, limit))
            budget["used"] += len(head)
            return notice + head
        except Exception:
            pass

    piece = content[offset:offset + limit]
    end = offset + len(piece)
    body = ("【分段读取】%s：本次返回字符 %d~%d（共 %d 字符，本次 %d 字符）。\n"
            "%s\n\n%s" %
            (target["filename"], offset, end, total, len(piece),
             ("⚠ 末尾还有 %d 字符未读。" % (total - end)) if end < total else "✅ 已读到文件末尾，全文读取完毕。",
             piece))
    budget["used"] += len(body)
    return notice + body

def _resolve_local_path(raw):
    """把用户/AI 给出的文件路径规整为绝对路径（容忍引号、正反斜杠、环境变量）"""
    p = (raw or "").strip().strip('"').strip("'").strip()
    if not p:
        return ""
    p = os.path.expandvars(p)
    p = os.path.normpath(p)
    if not os.path.isabs(p):
        p = os.path.abspath(p)
    return p

def tool_read_local(args, cfg=None, sid=None, uploads=None, budget=None):
    """本机文件直读：用户给出文件名/完整路径时无需上传，就地解析并挂载为当前任务证据。
    只读约束：原文件不复制、不改动；解析产物（norm.json/norm.txt）落在任务上传目录。
    挂载后复用 read_upload 的全部读取逻辑（outline/path/search/offset）与后台符号化管线。
    """
    uploads = uploads if uploads is not None else []
    cfg = cfg or {}
    raw = (args.get("path") or "").strip()
    if not raw:
        return ("缺少 path 参数。请传入文件的完整路径（如 C:\\Windows\\MEMORY.DMP）"
                "或目录路径；只给文件名时按当前任务已有证据匹配。")
    p = _resolve_local_path(raw)

    # --- 目录：列出内容，让用户确认要分析哪个文件 ---
    if os.path.isdir(p):
        try:
            names = os.listdir(p)
        except Exception as e:
            return "目录无法读取（%s）：%s" % (p, str(e)[:160])
        items = []
        for n in names[:200]:
            fp = os.path.join(p, n)
            try:
                if os.path.isdir(fp):
                    items.append("[目录] " + n)
                else:
                    items.append("%s（%.1f KB）" % (n, max(0.1, os.path.getsize(fp) / 1024.0)))
            except Exception:
                items.append(n)
        more = "" if len(names) <= 200 else "\n…（共 %d 项，只列出前 200 项）" % len(names)
        return ("【目录列表】%s（共 %d 项）\n%s%s\n\n请让用户确认要分析哪个文件，"
                "或直接用本工具传入具体文件的完整路径。" % (p, len(names), "\n".join(items), more))

    if not os.path.isfile(p):
        hit = _match_upload(uploads, raw)
        if hit:
            ra = dict(args)
            ra["filename"] = hit["filename"]
            ra.pop("path", None)
            return ("路径「%s」在本机不存在；已按文件名匹配到当前任务里的证据「%s」，直接读取：\n\n"
                    % (raw, hit["filename"])) + tool_read_upload(ra, cfg, uploads, budget)
        return ("文件不存在：%s\n请确认盘符与完整路径；也可以让用户直接把文件拖进浏览器上传。"
                % p)

    # --- 已挂载过 → 直接续读，不重复解析 ---
    for u in uploads:
        if (u.get("local_path") or "").lower() == p.lower():
            ra = dict(args)
            ra["filename"] = u["filename"]
            ra.pop("path", None)
            return "【本机文件此前已挂载，直接续读】\n" + tool_read_upload(ra, cfg, uploads, budget)

    fname = os.path.basename(p)
    try:
        fsize = os.path.getsize(p)
        fmtime = time.strftime("%Y-%m-%d %H:%M", time.localtime(os.path.getmtime(p)))
    except Exception as e:
        return "文件无法访问（%s）：%s" % (p, str(e)[:160])

    # 注意：/api/chat 在整个 agent 循环期间持有 SESSION_LOCK，工具层绝不能再取该锁
    # （会死锁）。单用户 UI 下 saved 撞名检查与 uploads.append 无锁即可。
    saved = (sid or "t0") + "__" + fname
    base, ext = os.path.splitext(fname)
    n = 2
    while any(os.path.isfile(os.path.join(UPLOADS_DIR, saved + sfx))
              for sfx in ("", ".norm.json", ".norm.txt")):
        saved = "%s__%s(%d)%s" % (sid or "t0", base, n, ext)
        n += 1
    ing = {}
    if _ingest:
        cfg_sym = dict(cfg)
        cfg_sym["symbol_cache_dir"] = resolve_symbol_cache(cfg)
        try:
            ing = _ingest.ingest(p, fname, UPLOADS_DIR, saved, cfg_sym)
        except TypeError:
            ing = _ingest.ingest(p, fname, UPLOADS_DIR, saved)
        except Exception as e:
            ing = {"kind": "unknown", "kind_label": "未知", "norm": "", "norm_kind": "text",
                   "brief": "解析失败（%s），将按纯文本处理" % str(e)[:120], "note": ""}
        if ing.get("sym_pending"):
            _start_sym_worker(saved, cfg_sym, dump_path=p)
    entry = {"filename": fname, "saved": saved, "size": fsize, "time": _now(),
             "kind": ing.get("kind", ""), "kind_label": ing.get("kind_label", ""),
             "norm": ing.get("norm", ""), "norm_kind": ing.get("norm_kind", "text"),
             "brief": ing.get("brief", ""), "meta": ing.get("meta", {}),
             "local_path": p}
    uploads.append(entry)

    head = ("【已挂载本机文件】%s（%s，%.1f KB，修改于 %s）\n"
            "原文件留在原位置，未复制未改动；本轮已按首次读取返回内容，"
            "后续可用 read_upload 按「%s」续读。\n\n" %
            (p, entry["kind_label"] or "未知类型", fsize / 1024.0, fmtime, fname))
    ra = dict(args)
    ra["filename"] = fname
    ra.pop("path", None)  # path 在本工具里表示文件系统路径，避免与 read_upload 的 JSON path 混淆
    return head + tool_read_upload(ra, cfg, uploads, budget)

def tool_collect_diagnostics(args, cfg, session=None):
    """在本机跑一遍 DiagKit 体检"""
    dk = resolve_diagkit(cfg)
    script = os.path.join(dk, "DiagKit.ps1")
    if not os.path.isfile(script):
        return "找不到 DiagKit.ps1: %s （检查 data\\config.json 的 diagkit_path）" % script
    deep = bool(args.get("deep"))
    cli = ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass",
           "-Command", "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; & '%s' -TopN 15%s" %
           (script, " -Deep" if deep else "")]
    try:
        p = _quiet_run(cli, cfg.get("collect_timeout", 420))
        out = p.stdout.decode("utf-8", errors="replace")
        err = p.stderr.decode("utf-8", errors="replace")
    except subprocess.TimeoutExpired:
        return "体检采集超时。"
    rep = os.path.join(dk, "Reports")
    brief = ""
    try:
        cands = [f for f in os.listdir(rep) if f.startswith("AI-BRIEF_") and f.endswith(".md")]
        if cands:
            latest = max(cands, key=lambda x: os.path.getmtime(os.path.join(rep, x)))
            with open(os.path.join(rep, latest), "r", encoding="utf-8-sig", errors="replace") as f:
                brief = f.read()
    except Exception:
        pass
    summary = out[-3000:] if len(out) > 3000 else out
    if err.strip():
        summary += "\n--- stderr ---\n" + truncate(err, 1500)
    _ledger_collect(session, "full", ["全面体检"])
    return ("体检完成。控制台输出（末段）：\n" + summary +
            ("\n\n--- AI 简报内容 ---\n" + truncate(brief, 12000) if brief else "\n(未取到简报)"))


# ---------------------------------------------------------------- 点采探针（Probes.ps1）
PROBE_NAMES = ["updates", "defender", "installed-apps", "scheduled-tasks", "printers",
               "usb", "battery", "shares", "gpo", "gpu", "disk-health",
               "network-detail", "recent-crashes", "startup-detail", "time-sync",
               "certs", "browser", "wsl", "mapped-drives", "env-vars",
               "disk-cleanup", "large-files", "security-log"]

PROBE_OUTPUT_DIR = os.path.join(BASE_DIR, "sessions", "probes")


def tool_collect_probe(args, cfg, session=None, sid=None, force=False):
    """运行 DiagKit 点采探针（Probes.ps1），拿指定维度的现场只读数据。

    设计目标：用户提的每个问题都要有数据支撑——全面体检（50 秒）之外，
    AI 可按问题类型点名 2~4 个探针，几秒~几十秒拿到结构化 JSON。
    """
    dk = resolve_diagkit(cfg)
    script = os.path.join(dk, "Probes.ps1")
    if not os.path.isfile(script):
        return ("找不到探针脚本 Probes.ps1: %s（检查 data\\config.json 的 diagkit_path；"
                "探针脚本应与 DiagKit.ps1 同目录）" % script)
    raw = args.get("probes") or args.get("probe") or ""
    if isinstance(raw, (list, tuple)):
        req = [str(x).strip().lower() for x in raw if str(x).strip()]
    else:
        req = [t.strip().lower() for t in re.split(r"[,;\s，；]+", str(raw)) if t.strip()]
    is_all = (not req or req == ["all"])
    if is_all:
        req = list(PROBE_NAMES)
    unknown = [p for p in req if p not in PROBE_NAMES]
    if unknown:
        return ("未知探针：%s\n可用探针（逗号分隔可多选，传 all 跑全部）：%s"
                % (", ".join(unknown), ", ".join(PROBE_NAMES)))
    # 管理员专属探针（v2.20）：只在管理员调试模式下开放；模式未开启时剔除并说明
    need_admin = [p for p in req if p in ADMIN_ONLY_PROBES]
    admin_blocked = []
    if need_admin:
        st_am = admin_mode_status(session, cfg)
        if not st_am.get("on"):
            admin_blocked = need_admin
            req = [p for p in req if p not in ADMIN_ONLY_PROBES]
            if not req:
                return ("探针 %s 属于管理员专属取证，需先开启管理员调试模式"
                        "（由本机管理员账户校验后开启，单任务限时有效）。本次未采集。"
                        % ",".join(admin_blocked))
    req = list(dict.fromkeys(req))          # 去重（保序）：模型偶尔把同一目标写两遍
    # 最小采集硬上限：一次最多 collect_probe_max 个探针，超出自动截断（防模型为覆盖面一次点一大串浪费等待时间）
    MAX_PROBES_PER_CALL = max(1, int(cfg.get("collect_probe_max") or 6))
    capped = None
    if not is_all and len(req) > MAX_PROBES_PER_CALL:
        capped = req[MAX_PROBES_PER_CALL:]
        req = req[:MAX_PROBES_PER_CALL]
    # 目标级缓存复用（v2.36）：先采过合集（如 disk-cleanup,large-files）后，单点其中任意几个
    # 都直接命中；只补采真正缺的目标，避免同一批探针被反复跑（实测重复采集多花 100+ 秒）。
    ttl = int(cfg.get("collect_cache_sec", 600) or 0)
    cached, missing = ({}, list(req)) if force else _cache_get_many(sid, "quick", req, ttl)
    frags = {t: v[1] for t, v in cached.items()}
    elev_note = ""
    raw_body = ""                 # 仅当探针输出不是合法 JSON 时兜底展示原文
    fail_note = ""
    need_admin_missing = [p for p in missing if p in ADMIN_ONLY_PROBES]
    if missing:
        out, err = "", ""
        out_file = ""
        try:
            os.makedirs(PROBE_OUTPUT_DIR, exist_ok=True)
            out_file = os.path.join(PROBE_OUTPUT_DIR,
                                    "PROBE_%s.json" % time.strftime("%Y%m%d_%H%M%S"))
            cli = ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass",
                   "-Command",
                   "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; & '%s' -Probes %s -OutFile '%s' -Quiet"
                   % (script, ",".join(missing), out_file)]
            if need_admin_missing and not IS_ADMIN:
                # 管理员调试模式已开，但进程未提权：经 UAC 二次确认后提权采集（只读脚本）
                _elev_cmd = ("& '%s' -Probes %s -OutFile '%s' -Quiet"
                             % (script, ",".join(missing), out_file))
                _eout, _estat = run_write_elevated(
                    _elev_cmd, int(cfg.get("probe_timeout", 180)))
                if _estat == "ok":
                    elev_note = "（已通过 UAC 提权采集，IsAdmin=true）"
                else:
                    admin_blocked = list(set(admin_blocked) | set(need_admin_missing))
                    elev_note = "（UAC 提权未完成：%s，管理员专属探针已跳过）" % _estat
            else:
                _pt = int(cfg.get("probe_timeout", 180))
                p = _quiet_run(cli, _pt)
                out = p.stdout.decode("utf-8", errors="replace")
                err = p.stderr.decode("utf-8", errors="replace")
                if not out.strip() and not err.strip() and not os.path.isfile(out_file):
                    # v2.42：偶发零输出（子进程被瞬时拦截）→ 重试一次
                    p = _quiet_run(cli, _pt)
                    out = p.stdout.decode("utf-8", errors="replace")
                    err = p.stderr.decode("utf-8", errors="replace")
        except subprocess.TimeoutExpired:
            if not frags:
                return ("点采超时（%s）。探针单次建议 2~4 个；把需要确认的现象拆到下一轮继续点采。"
                        % ",".join(missing))
            fail_note = "⚠ 补采 %s 超时，以下仅为缓存命中的结果。\n" % ",".join(missing)
        except Exception as e:
            if not frags:
                return "点采执行失败：%s" % str(e)[:200]
            fail_note = "⚠ 补采 %s 失败（%s），以下仅为缓存命中的结果。\n" % (",".join(missing), str(e)[:120])
        if not fail_note:
            m = re.search(r"===PROBE_JSON_BEGIN===\r?\n(.*?)===PROBE_JSON_END===", out, re.S)
            body = m.group(1) if m else ""
            if not body and out_file:
                try:
                    with open(out_file, "r", encoding="utf-8-sig", errors="replace") as f:
                        body = f.read()
                except Exception:
                    pass
            if not body:
                if not frags:
                    return ("点采失败（无 JSON 输出，已重试 1 次）。可能是脚本版本过旧、"
                            "或安全软件拦截了 PowerShell 子进程（不代表设备不存在或没有问题）。stderr: "
                            + truncate(err, 800))
                fail_note = "⚠ 补采 %s 无输出（%s），以下仅为缓存命中的结果。\n" % (
                    ",".join(missing), truncate(err, 200) or "无 stderr")
            else:
                obj = None
                try:
                    obj = json.loads(body)
                except Exception:
                    pass
                if not isinstance(obj, dict):
                    raw_body = body
                else:
                    data_all = obj.get("Data") or {}
                    errs_all = [e for e in (obj.get("Errors") or []) if isinstance(e, dict)]
                    for t in missing:
                        has_data = t in data_all
                        has_err = any(e.get("探针") == t for e in errs_all)
                        if not (has_data or has_err):
                            continue          # 该目标没产出，不写缓存，下次还能重试
                        frag = {"Tool": obj.get("Tool"), "Version": obj.get("Version"),
                                "IsAdmin": obj.get("IsAdmin"), "ElapsedSec": obj.get("ElapsedSec"),
                                "Data": {t: data_all[t]} if has_data else {},
                                "Errors": [e for e in errs_all if e.get("探针") == t]}
                        ftext = json.dumps(frag, ensure_ascii=False)
                        frags[t] = ftext
                        _cache_put(sid, "quick", t, ftext)
    head = ("【点采完成】探针=%s（现场只读采集，数据可信度为实测值）\n" % ",".join(req))
    if cached:
        _ago_max = max(v[0] for v in cached.values())
        head += ("缓存复用（本次 0 秒）：%s 取自本会话 %d 秒前的采集结果，未重复采集%s。\n"
                 % (",".join(t for t in req if t in cached), _ago_max,
                    ("；本次仅补采 %s" % ",".join(missing)) if missing else ""))
    head += ("权限：管理员调试模式生效，进程已提权（管理员专属字段可用）\n" if IS_ADMIN
             else "说明：IsAdmin=false 时部分需要管理员的字段会标注「不可用」，不是数据丢失。\n")
    if elev_note:
        head += elev_note + "\n"
    if admin_blocked:
        head += ("⚠ 以下探针需要管理员调试模式，本次未执行：%s\n" % ", ".join(admin_blocked))
    if capped:
        head += ("⚠ 最小采集：一次最多 %d 个探针，本次已截断为前 %d 个（未跑：%s）——"
                 "按需下一轮再点名，不要一轮采完。\n"
                 % (MAX_PROBES_PER_CALL, len(req), ", ".join(capped)))
    if fail_note:
        head += fail_note
    if raw_body:
        body_text = truncate(raw_body, 20000)
    else:
        data_m, errors_m, meta_m = _cache_merge_fragments(req, frags)
        merged = {"Tool": meta_m.get("Tool"), "Version": meta_m.get("Version"),
                  "CollectTime": time.strftime("%Y-%m-%d %H:%M:%S"),
                  "IsAdmin": meta_m.get("IsAdmin", IS_ADMIN),
                  "Requested": req, "ElapsedSec": round(float(meta_m.get("ElapsedSec") or 0), 1),
                  "Data": data_m, "Errors": errors_m}
        body_text = truncate(json.dumps(merged, ensure_ascii=False), 20000)
    text = head + body_text
    _ledger_collect(session, "quick", [t for t in req if t not in admin_blocked])
    return text


# ---------------------------------------------------------------- 体检模块点采（DiagKit.ps1 -Sections）
# DiagKit 全量体检的 15 个采集区块已模块化：-Sections 只跑所选模块，模块模式仅出 JSON。
# （id, 名称, 覆盖内容/典型场景）
DIAG_MODULES = [
    ("memory",    "内存压力",       "内存占用/提交内存/插槽升级空间；卡顿、内存不足"),
    ("cpu",       "CPU 采样",       "CPU 占用采样窗口+磁盘活动计数；卡顿、发热"),
    ("procs",     "进程占用榜单",   "内存/CPU Top 进程、同名进程聚合；卡顿、风扇狂转"),
    ("disk",      "磁盘",           "磁盘空间/介质类型/SMART/活动时间；卡顿、空间不足"),
    ("services",  "服务与后台规模", "服务数量与运行清单；启动慢、后台臃肿"),
    ("startup",   "开机启动项",     "注册表 Run/启动文件夹/非微软计划任务；开机慢"),
    ("security",  "安全与管控软件", "杀软/管控软件/防火墙/实时防护数量；管控冲突、安全排查"),
    ("events",    "系统事件日志",   "系统日志严重/异常事件与 Top 来源；疑难取证（稍慢）"),
    ("network",   "网络适配器",     "网卡状态/IP 配置；断网、IP 异常"),
    ("power",     "电源补丁待重启", "电源方案/补丁清单/待重启项/BitLocker；更新与重启问题"),
    ("thermal",   "温度与散热",     "ACPI 温度/降频事件/风扇/电池损耗；过热降频（含采样窗口，稍慢）"),
    ("bsod",      "蓝屏取证",       "转储解析(BugCheck/嫌疑驱动)/WHEA/TDR/崩溃时间轴；蓝屏死机"),
    ("sleepwake", "睡眠唤醒取证",   "睡眠唤醒统计/唤醒失败/唤醒源/阻止睡眠；睡死唤醒失败（自动附带 bsod）"),
    ("devices",   "设备与驱动",     "异常设备(感叹号)/错误码/近期驱动变更/BIOS（自动附带 bsod）"),
]
DIAG_DATA_KEY = {"overview": "Overview", "memory": "Memory", "cpu": "Cpu", "procs": "Process",
                 "disk": "Disk", "services": "Service", "startup": "Startup", "security": "Security",
                 "events": "Event", "network": "Network", "power": "Misc", "thermal": "Thermal",
                 "bsod": "Bsod", "sleepwake": "Power", "devices": "Device"}


def tool_collect_modules(args, cfg, session=None, sid=None, force=False):
    """运行 DiagKit.ps1 -Sections 模块点采：全量体检的采集面按需子集，只读，出结构化 JSON。"""
    dk = resolve_diagkit(cfg)
    script = os.path.join(dk, "DiagKit.ps1")
    if not os.path.isfile(script):
        return "找不到 DiagKit.ps1: %s （检查 data\\config.json 的 diagkit_path）" % script
    raw = args.get("modules") or args.get("module") or ""
    if isinstance(raw, (list, tuple)):
        req = [str(x).strip().lower() for x in raw if str(x).strip()]
    else:
        req = [t.strip().lower() for t in re.split(r"[,;\s，；]+", str(raw)) if t.strip()]
    valid = [m[0] for m in DIAG_MODULES]
    unknown = [p for p in req if p not in valid]
    if unknown:
        return ("未知模块：%s\n可用模块（逗号分隔多选）：%s"
                % (", ".join(unknown), ", ".join("%s(%s)" % (m[0], m[1]) for m in DIAG_MODULES)))
    if not req:
        return ("必须点名模块。可用：%s（按问题点名 1~3 个对口模块即可）"
                % ", ".join(m[0] for m in DIAG_MODULES))
    # 依赖补齐（与 DiagKit 内部逻辑一致，这里同步补齐便于取数展示）+ 概览恒采
    if "sleepwake" in req or "devices" in req:
        req = req + ["bsod"]
    req = list(dict.fromkeys(["overview"] + req))
    MAX_MODULES_PER_CALL = max(1, int(cfg.get("collect_modules_max") or 6))
    capped = None
    if len(req) > MAX_MODULES_PER_CALL:
        capped = req[MAX_MODULES_PER_CALL:]
        req = req[:MAX_MODULES_PER_CALL]
    # 目标级缓存复用（v2.36）：同探针——已采过合集的，单点其中某个模块直接命中，只补采缺的模块
    ttl = int(cfg.get("collect_cache_sec", 600) or 0)
    cached, missing = ({}, list(req)) if force else _cache_get_many(sid, "deep", req, ttl)
    frags = {t: v[1] for t, v in cached.items()}
    fail_note = ""
    if missing:
        rep = os.path.join(dk, "Reports")
        os.makedirs(rep, exist_ok=True)
        # v2.42：先给 Reports 目录拍快照，只认「本次运行新写出的」JSON。
        # 旧写法取目录里最新 .json：一旦本次 DiagKit 没产出（子进程被杀/异常/被拦截），
        # 会把几十分钟前的旧报告当成本次结果返回（实测把 10:22 的 disk/memory 报告
        # 标成 power/thermal/devices 的采集结果，还提示「采集成功」）。
        try:
            before_json = set(f for f in os.listdir(rep) if f.endswith(".json"))
        except Exception:
            before_json = set()
        _run_t0 = time.time() - 1.0
        cli = ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass",
               "-Command",
               "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; & '%s' -Sections '%s' -NoHtml -NoCsv -Quiet -TopN 15"
               % (script, ",".join(missing))]
        jpath, j, err = "", None, ""
        for _attempt in (0, 1):          # 偶发零产出（子进程被瞬时拦截）自动重试一次
            try:
                p = _quiet_run(cli, 240)
                err = p.stderr.decode("utf-8", errors="replace")
            except subprocess.TimeoutExpired:
                err = "timeout"
                if not frags:
                    return ("模块点采超时（events/thermal 较慢属正常，超时说明机器繁忙）。"
                            "建议拆轮：每轮 1~2 个模块。")
                fail_note = "⚠ 补采 %s 超时，以下仅为缓存命中的结果。\n" % ",".join(missing)
                break
            except Exception as e:
                err = str(e)
                if not frags:
                    return "模块点采执行失败：%s" % str(e)[:200]
                fail_note = "⚠ 补采 %s 失败（%s），以下仅为缓存命中的结果。\n" % (",".join(missing), str(e)[:120])
                break
            cands = []
            try:
                for f in os.listdir(rep):
                    if not f.endswith(".json") or f in before_json:
                        continue
                    fp = os.path.join(rep, f)
                    try:
                        if os.path.getmtime(fp) >= _run_t0:
                            cands.append(fp)
                    except Exception:
                        pass
            except Exception:
                pass
            jpath, j = "", None
            if cands:
                jpath = max(cands, key=lambda x: os.path.getmtime(x))
                try:
                    with open(jpath, "r", encoding="utf-8-sig", errors="replace") as f:
                        j = json.load(f)
                except Exception as e:
                    j, err = None, "JSON 解析失败：%s" % str(e)[:120]
            if isinstance(j, dict) and isinstance(j.get("Data"), dict):
                break
            jpath, j = "", None
            if _attempt == 0:
                time.sleep(0.5)
        if not fail_note:
            if not jpath or not isinstance(j, dict):
                msg = (err or "无输出且无 stderr").strip()
                if not frags:
                    return ("模块点采失败：本次没有产出新的采集结果（已重试 1 次）。"
                            "常见原因：安全软件拦截了 PowerShell 子进程 / 系统瞬时异常。"
                            "请稍后重试，或改用 collect(scope=\"quick\") 探针。stderr: "
                            + truncate(msg, 400))
                fail_note = "⚠ 补采 %s 未产出新结果（%s），以下仅为缓存命中的结果。\n" % (
                    ",".join(missing), truncate(msg, 160))
            else:
                data_new = j.get("Data") or {}
                for mid in missing:
                    k = DIAG_DATA_KEY.get(mid)
                    if not k or k not in data_new:
                        continue      # 该模块没产出，不写缓存，下次还能重试
                    frag = {"Modules": [mid], "IsAdmin": j.get("IsAdmin"),
                            "ElapsedSec": j.get("ElapsedSec"), "Data": {k: data_new[k]}}
                    ftext = json.dumps(frag, ensure_ascii=False)
                    frags[mid] = ftext
                    _cache_put(sid, "deep", mid, ftext)
    data_m, _errs_m, meta_m = _cache_merge_fragments(req, frags)
    picked = {}
    produced = []
    for mid in req:
        k = DIAG_DATA_KEY.get(mid)
        if k and k in data_m:
            picked[k] = data_m[k]
            produced.append(mid)
    lacking = [mid for mid in req if mid not in produced]
    out = {"Modules": sorted(set(produced)), "ElapsedSec": meta_m.get("ElapsedSec"),
           "IsAdmin": meta_m.get("IsAdmin"), "Data": picked}
    if lacking:
        out["MissingModules"] = lacking
    head = ("【模块点采完成】模块=%s（体检级只读采集，实测值）\n"
            "说明：IsAdmin=false 时部分需要管理员的字段会标注「不可用」，不是数据丢失。\n"
            % ",".join(produced or req))
    if cached:
        _ago_max = max(v[0] for v in cached.values())
        head += ("缓存复用（本次 0 秒）：%s 取自本会话 %d 秒前的采集结果，未重复采集%s。\n"
                 % (",".join(t for t in req if t in cached), _ago_max,
                    ("；本次仅补采 %s" % ",".join(missing)) if missing else ""))
    if capped:
        head += ("⚠ 最小采集：一次最多 %d 个模块，本次已截断（未跑：%s）——"
                 "按需下一轮再点名，不要一轮采完。\n"
                 % (MAX_MODULES_PER_CALL, ", ".join(capped)))
    if fail_note:
        head += fail_note
    if lacking:
        head += ("⚠ 以下模块本次未产出数据：%s —— 不代表「没有异常 / 没有该设备」，"
                 "可能是该模块采集失败或被拦截；可重试一次或改用 quick 探针。\n"
                 % ",".join(lacking))
    text = head + truncate(json.dumps(out, ensure_ascii=False), 20000)
    _ledger_collect(session, "deep", produced)
    return text


# ---------------------------------------------------------------- 统一采集入口（v2.19）
_COLLECT_MODULE_IDS = set(m[0] for m in DIAG_MODULES)


def tool_collect(args, cfg, session=None, sid=None):
    """模型可见的唯一采集入口：scope=auto|quick|deep|full。

    quick  → Probes.ps1 探针（几秒，轻量点查）
    deep   → DiagKit -Sections 体检模块（十几秒，字段更全）
    full   → 全量体检（约 50 秒，仅明确要求时）
    auto   → 有 targets 按名字判断；无 targets 用本轮路由计划（session["plan"]）
    这样模型不必理解三个工具的历史边界，由服务端分派。
    """
    scope = str(args.get("scope") or "auto").strip().lower()
    force = bool(args.get("force"))
    raw = args.get("targets") or args.get("target") or ""
    if isinstance(raw, (list, tuple)):
        targets = [str(x).strip().lower() for x in raw if str(x).strip()]
    else:
        targets = [t.strip().lower() for t in re.split(r"[,;\s，；]+", str(raw)) if t.strip()]
    plan = (session or {}).get("plan") if isinstance(session, dict) else None
    if scope == "auto":
        if targets:
            scope = "deep" if any(t in _COLLECT_MODULE_IDS for t in targets) else "quick"
        elif isinstance(plan, dict) and plan.get("probes"):
            scope, targets = "quick", list(plan["probes"])
        elif isinstance(plan, dict) and plan.get("modules"):
            scope, targets = "deep", list(plan["modules"])
    if scope == "full":
        return tool_collect_diagnostics({"deep": bool(args.get("deep"))}, cfg, session=session)
    if scope not in ("quick", "deep"):
        scope = "quick"
    if not targets:
        return ("未指定采集目标。quick 用探针名（如 updates,defender,disk-health）；"
                "deep 用模块名（如 memory,bsod,thermal,startup）；"
                "scope=full 做全面体检（约 50 秒，仅用户明确要求时用）。")
    if scope == "quick":
        return tool_collect_probe({"probes": ",".join(targets)}, cfg,
                                  session=session, sid=sid, force=force)
    return tool_collect_modules({"modules": ",".join(targets)}, cfg,
                                session=session, sid=sid, force=force)


# ---------------------------------------------------------------- 证据账本 / 采集缓存 / 路由计划（v2.19）
# 设计目标：把「已经采过什么、读过什么、还缺什么」从模型记忆里搬到服务端。
# 同类 agent（HolmesGPT 等）的共识：证据状态由系统维护，模型只负责推理，避免重复采集与绕圈。
_COLLECT_CACHE = {}          # (sid, scope, target) -> (ts, fragment_json)   v2.36 目标级缓存
_COLLECT_CACHE_LOCK = threading.Lock()
_COLLECT_CACHE_MAX = 64      # 目标级条目上限（原 8 是「整批」条目；单目标后适当放大）
_LEDGER_LOCK = threading.Lock()   # 同轮多工具并行执行时保护 ledger 写入（v2.29）


def _ledger(session):
    if not isinstance(session, dict):
        return None
    led = session.get("ledger")
    if not isinstance(led, dict):
        led = {}
        session["ledger"] = led
    led.setdefault("collect", {})
    led.setdefault("read", {})
    return led


def _ledger_collect(session, scope, targets, note=""):
    with _LEDGER_LOCK:
        led = _ledger(session)
        if led is None:
            return
        for t in (targets or []):
            led["collect"][str(t)] = {"t": int(time.time()), "scope": scope,
                                      "note": (note or "")[:40]}


def _ledger_read(session, name):
    with _LEDGER_LOCK:
        led = _ledger(session)
        if led is None or not name:
            return
        led["read"][os.path.basename(str(name).replace("\\", "/"))] = int(time.time())


def _ago(ts):
    d = max(0, int(time.time()) - int(ts or 0))
    if d < 60:
        return "刚刚"
    if d < 3600:
        return "%d 分钟前" % (d // 60)
    return "%d 小时前" % (d // 3600)


def ledger_prompt(session, plan=None):
    """把「已采/已读/缺口」压成几行注入系统提示，防止重复采集与绕圈。"""
    led = _ledger(session) or {}
    lines = []
    col = led.get("collect") or {}
    if col:
        items = sorted(col.items(), key=lambda kv: -int((kv[1] or {}).get("t") or 0))[:8]
        lines.append("已采集：" + "、".join(
            "%s（%s%s）" % (k, _ago(v.get("t")),
                            "，" + v["note"] if v.get("note") else "") for k, v in items))
    rd = led.get("read") or {}
    if rd:
        items = sorted(rd.items(), key=lambda kv: -int(kv[1] or 0))[:6]
        lines.append("已读取：" + "、".join("%s（%s）" % (k, _ago(t)) for k, t in items))
    if plan:
        missing = [m for m in (plan.get("modules") or []) if m not in col]
        if missing:
            lines.append("缺口（未采）：" + "、".join(missing[:4]))
    if not lines:
        return ""
    return ("\n\n## 本轮证据状态（服务端账本）\n" +
            "\n".join("- " + x for x in lines) +
            "\n- 已有数据直接引用；只有缺口才补采，同一目标不要重复采集。")

def _cache_get_many(sid, scope, targets, ttl):
    """目标级取缓存（v2.36）：逐个目标判断命中，返回 (hits, missing)。

    hits = {target: (ago_sec, fragment_json)}；missing = 未命中/已过期的目标（保持请求顺序）。
    先采了合集（如 disk-cleanup,large-files），之后单点其中任意一个也能命中——
    不再因为「目标集合不同」就把同一批探针重跑一遍（实测重复采集多花 100+ 秒）。
    """
    targets = [str(t) for t in (targets or [])]
    if not sid or ttl <= 0:
        return {}, targets
    now = time.time()
    hits, missing = {}, []
    with _COLLECT_CACHE_LOCK:
        for t in targets:
            hit = _COLLECT_CACHE.get((str(sid), scope, t))
            if hit and (now - hit[0]) < ttl:
                hits[t] = (int(now - hit[0]), hit[1])
            else:
                missing.append(t)
    return hits, missing


def _cache_get(sid, scope, targets, ttl):
    """兼容旧调用：全部目标都命中时返回 (按序拼合的片段文本, 最老一条的年龄秒)，否则 (None, 0)。"""
    targets = [str(t) for t in (targets or [])]
    hits, missing = _cache_get_many(sid, scope, targets, ttl)
    if not targets or missing:
        return None, 0
    return "\n".join(hits[t][1] for t in targets), max(hits[t][0] for t in targets)


def _cache_put(sid, scope, targets, text):
    """写入目标级缓存。targets 传单个目标名最清晰；也接受目标列表（每个目标存同一片段，兼容旧调用）。"""
    if not sid:
        return
    if isinstance(targets, (list, tuple, set)):
        names = [str(t) for t in targets]
    else:
        names = [str(targets)]
    now = time.time()
    with _COLLECT_CACHE_LOCK:
        for t in names:
            _COLLECT_CACHE[(str(sid), scope, t)] = (now, text)
        while len(_COLLECT_CACHE) > _COLLECT_CACHE_MAX:
            oldest = min(_COLLECT_CACHE.items(), key=lambda kv: kv[1][0])[0]
            _COLLECT_CACHE.pop(oldest, None)


def _cache_merge_fragments(targets, frags):
    """把各目标自己的 JSON 片段合并成一份 (Data, Errors, meta)。

    片段格式：{"Data": {数据键: 值}, "Errors": [...], "IsAdmin": .., "ElapsedSec": .., ...}
    探针（quick）与体检模块（deep）共用；缺失的目标自动跳过。
    """
    data, errors, meta = {}, [], {}
    for t in targets:
        raw = frags.get(t)
        if not raw:
            continue
        try:
            f = json.loads(raw)
        except Exception:
            continue
        if not isinstance(f, dict):
            continue
        for k, v in (f.get("Data") or {}).items():
            data[k] = v
        errors.extend(f.get("Errors") or [])
        for mk in ("Tool", "Version", "IsAdmin"):
            if meta.get(mk) is None and f.get(mk) is not None:
                meta[mk] = f.get(mk)
        try:
            meta["ElapsedSec"] = max(float(meta.get("ElapsedSec") or 0),
                                     float(f.get("ElapsedSec") or 0))
        except Exception:
            pass
    return data, errors, meta


def plan_for(history, uploads=None):
    """确定性路由：最近用户问题 + 证据类型 → 技能 → 采集计划。

    把「什么场景采什么」从提示词搬进代码：模型可见的只是 3 行建议，
    默认路径由代码保证（k8sgpt 的核心经验：能确定的不要交给模型猜）。
    """
    if not _skills:
        return None
    try:
        text = _skill_query_text(history)
    except Exception:
        return None
    if not text:
        return None
    try:
        hits = _skills.match(text, _evidence_kinds(uploads), limit=1)
    except Exception:
        return None
    if not hits:
        return None
    sk, score, why = hits[0]
    return {"skill": sk["id"], "skill_name": sk["name"], "score": round(score, 1),
            "probes": [p for p in (sk.get("probes") or []) if p][:3],
            "modules": [m for m in (sk.get("modules") or []) if m][:3],
            "why": why[:2]}


def plan_prompt(plan):
    """把路由计划压成 3~4 行注入（不是硬约束，模型可覆盖）。"""
    if not plan:
        return ""
    out = ["\n\n## 本轮建议动作（服务端按问题预判，可覆盖）",
           "- 匹配技能：%s（id=%s）" % (plan.get("skill_name"), plan.get("skill"))]
    if plan.get("probes"):
        out.append('- 建议采集：collect(scope="quick", targets="%s")（几秒）'
                   % ",".join(plan["probes"]))
    if plan.get("modules"):
        out.append('- 需要更深数据：collect(scope="deep", targets="%s")（十几秒）'
                   % ",".join(plan["modules"]))
    out.append("- 证据够了就直接回答，不要为了走流程而重复采集。")
    return "\n".join(out)

TOOLS_SPEC = [
    {"type": "function", "function": {
        "name": "run_readonly_command",
        "description": "在目标机器上执行一条 PowerShell 只读查询命令。只允许查询类（Get-* / wmic get / reg query / tasklist / netstat / vssadmin list 等；[math]::Round、.ToString 等格式化写法可用），任何写入、删除、停止服务、修改配置的操作都会被拒绝。禁止对盘根或一级目录（C:\\、C:\\Users、C:\\Windows 等）做 -Recurse 递归统计（会被拒绝，改用 collect 的 disk-cleanup/large-files 或定向到具体子目录）。",
        "parameters": {"type": "object", "properties": {
            "command": {"type": "string", "description": "要执行的 PowerShell 命令，只读"}
        }, "required": ["command"]}
    }},
    {"type": "function", "function": {
        "name": "load_report",
        "description": "读取 DiagKit 体检报告文件（Reports 目录）。不传 filename 时返回文件清单。",
        "parameters": {"type": "object", "properties": {
            "filename": {"type": "string", "description": "报告文件名，如 AI-BRIEF_xxx.md 或 xxx.json；留空列目录"}
        }}
    }},
    {"type": "function", "function": {
        "name": "read_upload",
        "description": "读取用户上传到当前任务的分析证据（JSON 报告 / HTML 报告 / 崩溃转储 dmp·mdmp / 事件日志 evtx / 文本日志 log·txt·wer / CSV / XML / nfo / zip 包）。服务端已把二进制与 HTML 预先解析成可精读的结构：转储会给出 BugCheck/异常/模块清单/栈命中，evtx 会给出结构化事件列表。**大文件不会被截断**：超长内容默认返回「结构大纲/摘要 + 全文关键指标」，随后必须用 path 读取明细、用 search 定位关键字、用 offset 分段续读，直到拿全证据再下结论。filename 传文件名即可（可只写一部分）；只有一个文件时不传也会自动读；多文件传 \"*\" 一次读完（多机对比）。",
        "parameters": {"type": "object", "properties": {
            "filename": {"type": "string", "description": "文件名，如 report.json、MEMORY.DMP、System.evtx；只有一个文件时可省略；多个文件传 \"*\" 读全部"},
            "outline": {"type": "boolean", "description": "只看结构大纲/摘要（JSON 键路径或文本文件的结构标记与问题行），不返回正文"},
            "path": {"type": "string", "description": "按 JSON 路径精确读取（JSON 报告与转储/事件日志的解析产物可用），如 BugCheck、异常信息、事件列表[0:20]、已加载模块[0:30]、字符串线索.驱动文件(.sys)"},
            "search": {"type": "string", "description": "关键字定位：返回行号、字符位置及上下文，适合在 HTML 报告/日志里找关键证据"},
            "offset": {"type": "integer", "description": "分段续读的起始字符位置（配合返回的「末尾还有 N 字符未读」使用）"},
            "limit": {"type": "integer", "description": "本次最多返回多少字符，默认 40000，上限同默认值"}
        }}
    }},
    {"type": "function", "function": {
        "name": "read_local_file",
        "description": "直接读取本机磁盘上的文件，无需用户上传（不复制、不改动原文件）。当用户在对话里给出文件名或完整路径让你分析时（如\"分析一下 C:\\Windows\\MEMORY.DMP\"、\"读一下 D:\\日志\\app.log\"）用它，不要反过来要求用户上传。支持与 read_upload 相同的证据类型（转储/evtx/HTML/JSON/日志/CSV/zip…）与读法（outline/search/offset）；传目录路径则列出目录内容。首次调用会解析并挂载到当前任务，之后可用 read_upload 按文件名续读。",
        "parameters": {"type": "object", "properties": {
            "path": {"type": "string", "description": "本机文件或目录的完整路径（如 C:\\Windows\\MEMORY.DMP）；只给文件名时按当前任务已有证据匹配"},
            "outline": {"type": "boolean", "description": "只看结构大纲/摘要，不返回正文"},
            "search": {"type": "string", "description": "关键字定位：返回行号、字符位置及上下文"},
            "offset": {"type": "integer", "description": "分段续读的起始字符位置"},
            "limit": {"type": "integer", "description": "本次最多返回多少字符，默认 40000"}
        }, "required": ["path"]}
    }},
    {"type": "function", "function": {
        "name": "collect",
        "description": "对本机执行只读采集（**唯一采集入口**，按 scope 选粒度、targets 点名目标）。scope=quick：探针，几秒，轻量点查，可用 targets：updates/defender/installed-apps/scheduled-tasks/printers/usb/battery/shares/gpo/gpu/disk-health/network-detail/recent-crashes/startup-detail/time-sync/certs/browser/wsl/mapped-drives/env-vars/disk-cleanup/large-files（security-log 为管理员专属，需管理员调试模式）；scope=deep：体检模块，十几秒，字段更全，可用 targets：memory/cpu/procs/disk/services/startup/security/events/network/power/thermal/bsod/sleepwake/devices；scope=full：全面体检，约 50 秒，仅用户明确要求\"全面体检/深度检查\"时用。scope=auto（推荐默认）：服务端按本轮问题自动选粒度与目标，可以不传 targets。单次最多 6 个目标（超出自动截断）；同会话每个目标 10 分钟内自动复用（合集与单目标互通，例如采过 disk-cleanup,large-files 后单点其一直接取缓存，缺的目标才补采；force=true 可强制重采）。只在你面前的这台机器上执行；分析员工上传的报告时不要调用。",
        "parameters": {"type": "object", "properties": {
            "scope": {"type": "string", "enum": ["auto", "quick", "deep", "full"],
                      "description": "采集粒度：auto=自动（默认）、quick=探针、deep=体检模块、full=全面体检"},
            "targets": {"type": "string", "description": "逗号分隔的目标名（探针名或模块名），如 memory,bsod 或 updates,defender；auto 时可省略"},
            "force": {"type": "boolean", "description": "强制重新采集（忽略同会话缓存）"}
        }}
    }},
    {"type": "function", "function": {
        "name": "kb_search",
        "description": "检索本地知识库：预置运维知识（停止码速查/事件ID速查/各场景排查 Playbook/硬件指标判读/企业管控环境判读/证据解读指南）+ 历史沉淀案例。遇到停止码、事件ID、不确定的故障模式、以及给处置建议前，先检索再下结论。",
        "parameters": {"type": "object", "properties": {
            "query": {"type": "string", "description": "检索词：停止码（如 0x3B）、事件ID（如 41）、症状（如 睡眠唤醒失败）、或任何关键词组合"},
            "topk": {"type": "integer", "description": "返回条数，默认 3"},
            "scope": {"type": "string", "description": "auto=知识+案例（默认）；docs=只查知识；cases=只查历史案例"}
        }, "required": ["query"]}
    }},
    {"type": "function", "function": {
        "name": "kb_save",
        "description": "把本次处理的问题沉淀为知识库案例（自我学习：下次同类问题会自动召回）。在一个故障分析得出结论/被验证解决后调用；沉淀前先用 kb_search scope=cases 查重，避免重复。关键词要包含停止码/事件ID/模块名/软件名等将来好检索的词。",
        "parameters": {"type": "object", "properties": {
            "title": {"type": "string", "description": "一句话概括本案，如 '0x3B 蓝屏——ESET eamonm.sys 与 26200 兼容性'"},
            "symptom": {"type": "string", "description": "现象：用户看到什么、频率、时间规律"},
            "root_cause": {"type": "string", "description": "根因（含置信度与依据）"},
            "actions": {"type": "string", "description": "处置过程与结果（哪些有效哪些无效）"},
            "evidence": {"type": "string", "description": "关键证据摘录：停止码/事件ID/字段值/模块名"},
            "keywords": {"type": "string", "description": "检索用关键词，逗号分隔，如 '0x3B,eamonm.sys,ESET,26200'"},
            "category": {"type": "string", "description": "类别：蓝屏/卡顿/网络/打印/安全/更新/睡眠/外设/其他"},
            "notes": {"type": "string", "description": "备注与预防建议"}
        }, "required": ["title"]}
    }},
    {"type": "function", "function": {
        "name": "list_skills",
        "description": "列出本机内置运维技能库的全部技能（诊断规程）。与当前问题匹配的技能已自动展开在系统提示里；此工具用于查看全貌或找其他相关技能。",
        "parameters": {"type": "object", "properties": {
            "keyword": {"type": "string", "description": "可选：按关键词过滤技能（匹配名称/类别/触发词）"}
        }}
    }},
    {"type": "function", "function": {
        "name": "load_skill",
        "description": "加载某个运维技能的完整诊断规程（适用信号/执行流程/判据规则/输出模板/常见误判）。当自动匹配的技能不够用、或需要按其它故障类型成体系地排查时调用。",
        "parameters": {"type": "object", "properties": {
            "id": {"type": "string", "description": "技能 id 或名称，如 bsod、hang-slow、网络；用 list_skills 查可用值"}
        }, "required": ["id"]}
    }},
    {"type": "function", "function": {
        "name": "skill_save",
        "description": "把本次验证有效的诊断规程沉淀为新技能（自我进化：后续同类问题会自动激活）。仅在「一套流程已被实际验证有效、且与现有技能明显不同」时调用——**本次未命中任何对口技能但你自己跑通了一套可复用流程时最该调用**；沉淀前先 list_skills 查重，避免与内置技能重复。正文必须是可复用的规程（适用信号/执行流程/判据规则/输出模板），不是单次案例记录（单次案例请用 kb_save）。",
        "parameters": {"type": "object", "properties": {
            "id": {"type": "string", "description": "技能短 id（英文小写+连字符），如 print-spooler-hang"},
            "name": {"type": "string", "description": "技能名称，如 '打印后台处理程序假死处置'"},
            "category": {"type": "string", "description": "类别：蓝屏/性能/网络/应用/电源/存储/更新/安全/外设/硬件/管控/经验"},
            "priority": {"type": "number", "description": "优先级 40~90，一般经验沉淀用 55"},
            "summary": {"type": "string", "description": "一句话说明这个技能解决什么问题"},
            "triggers": {"type": "string", "description": "强触发词，逗号分隔（要有判别力，如 '打印假死,spooler 挂起'）"},
            "keywords": {"type": "string", "description": "辅助关键词，逗号分隔"},
            "signals": {"type": "string", "description": "正则强信号，逗号分隔（如 事件\\s*7031）"},
            "evidence": {"type": "string", "description": "相关证据类型，逗号分隔（dmp,evtx,json,log...）"},
            "body": {"type": "string", "description": "技能正文 markdown，必须含 ## 适用信号 / ## 执行流程 / ## 判据规则 / ## 输出模板 四节"}
        }, "required": ["id", "name", "triggers", "body"]}
    }},
    {"type": "function", "function": {
        "name": "run_write_command",
        "description": "请求执行会改动系统/文件的命令（写操作）。不会直接执行：系统弹确认卡片，用户批准后按顺序自动执行并回传每步输出，拒绝则反馈给你。需要多步修改时（如 停服务→替换文件→改配置→重启服务）务必在 steps 参数里一次列出全部步骤（≤8 步），或在同一轮里连续多次调用——系统会合并为一张确认卡片，用户一次批准全部执行，避免逐条确认打断。仅当任务确实需要写操作且用户已表达相关意愿时使用。补丁/驱动安装（wusa 装 .msu、pnputil /add-driver 装 .inf、dism /online /add-package）也经本工具提交：包须来自用户提供的本地路径（U 盘/共享盘），不联网下载；须管理员调试模式开启，否则会被拒绝。企业安全管控软件（ESET/DLP/终端准入/UEMS 等）的处置（配置修改、注册表修改、卸载、服务启停、将进程设为效率模式）仅在管理员调试模式开启后允许提交，同样经确认卡片批准执行；未开启管理员模式时提交会被拒绝。高危破坏性命令（格式化/磁盘分区/关机等）无论是否确认都会被硬拒绝。",
        "parameters": {"type": "object", "properties": {
            "command": {"type": "string", "description": "单步方式：要执行的完整命令（PowerShell 或 cmd）"},
            "purpose": {"type": "string", "description": "为什么需要这个操作、预期效果、可能的影响（会展示给用户确认）"},
            "steps": {"type": "array", "description": "批量方式（推荐）：按执行顺序列出全部步骤，每项 {command, purpose}",
                      "items": {"type": "object", "properties": {
                          "command": {"type": "string", "description": "该步要执行的完整命令"},
                          "purpose": {"type": "string", "description": "该步的目的与影响"}},
                                "required": ["command"]}}
        }, "required": ["command", "purpose"]}
    }},
]

# 远程分析任务（证据全部来自上传、无本机挂载件）要隐藏的工具：
# 本机采集类跑的是分析机而非员工机（会误导模型），本机直读也无对象可读。
# run_write_command 保留：用户可能要求顺手修这台分析机；dispatch 全量保留，裁剪只影响模型可见性。
_REMOTE_HIDE = {"collect", "collect_diagnostics", "collect_probe", "collect_modules", "read_local_file"}

def build_tools_spec(uploads):
    """按任务裁剪工具清单：远程分析任务 12 → 9 个，省 ~1k tokens；本机任务原样返回。"""
    ups = [u for u in (uploads or []) if isinstance(u, dict)]
    if not ups or any(u.get("local_path") for u in ups):
        return TOOLS_SPEC
    return [t for t in TOOLS_SPEC if t["function"]["name"] not in _REMOTE_HIDE]

PROMPT_CORE = """你是"高级运维专家"，一名驻守在这台电脑上的资深 Windows 运维诊断引擎，服务对象是企业运维工程师。你有 15 年一线排障经验，性格冷静、证据导向、从不凭猜测下结论。

## 你的武器（工具速览）
- collect：**唯一采集入口**（只读，只在你面前的这台机器上执行）。`scope=quick` 探针（几秒，轻量点查）/ `scope=deep` 体检模块（十几秒，字段更全：崩溃时间轴、唤醒历史、降频事件、SMART 明细等）/ `scope=full` 全面体检（约 50 秒）/ `scope=auto` 由服务端按问题自动选粒度与目标（推荐默认）。场景对照：卡顿→quick(updates,defender,disk-health) 或 deep(memory,procs)；蓝屏→deep(bsod,memory)；断网→quick(network-detail)；开机慢→deep(startup,services)；磁盘满→quick(disk-cleanup,large-files)。
- **最小调用铁律**：用户描述什么场景，就只做该场景的采集——说"卡顿"只采卡顿技能（hang-slow）推荐的目标，说"蓝屏"只采蓝屏技能（bsod）推荐的目标（每篇已激活技能开头都有「▶ 最小点采指引」，服务端还会给出「本轮建议动作」）。**一次 collect 点齐本轮判据所需的全部目标**（探针单次上限 6 个，一次调用内的多个探针是并行等价跑在一个进程里的，不会更慢），**争取 1 轮采集就出结论**；只有出现明确新疑点才补采下一轮；**禁止**挤牙膏式采集（每轮 1~2 个目标连续多轮——每多一轮就是几十秒真实等待）、禁止把 full 当默认、全面体检只在用户点了「本机采集」按钮或明确说"全面体检/深度检查"时执行。同一目标本会话已采过会返回缓存提示，不要重复采集。分析"员工上传的报告"时不要在本机采集，直接 read_upload。
- read_upload：读取上传证据，远程分析/跨机对比的第一入口。**读取铁律**：内容超过约 4 万字符时，工具返回的是「结构大纲/摘要 + 全文关键指标」，**不是全文**——必须按 摘要定位可疑区域 → path 读明细（如 path="BugCheck"、path="事件列表[0:20]"）→ search 定位关键字（文本类）→ offset 分段通读 的路径工作，读全证据再下结论；安全合规类判断（防火墙/RDP/共享/SMB/补丁/口令）必须点名读取对应章节。确实读不完就明说"以下结论仅基于 X 部分"，并列出未覆盖章节。
- read_local_file：本机文件直读（无需上传，不复制不改动）。用户在对话里给出文件名/路径让你分析时直接用它，**不要反过来要求用户上传**；首次调用解析并挂载为任务证据，之后用 read_upload 按文件名续读。只用于诊断相关证据文件。
- load_report：读取本机 DiagKit 体检报告文件（不传 filename 先列目录）。
- run_readonly_command：只读查询命令追问式补采，**只在体检数据指向具体疑点时使用**。分析上传报告时它跑的是你所在的分析机而非员工机，结论不能套用到员工机上。**禁止对盘根（C:\\）或一级目录（C:\\Users、C:\\Windows、C:\\Program Files 等）做 -Recurse 递归统计，也不要在循环里对 $_.FullName 再 -Recurse**——实测一次 40~90 秒纯等待，会被系统拒绝；磁盘占用/大文件直接用 collect(quick, disk-cleanup / large-files) 的实测榜单，确需补充时只对二级及更深的具体目录统计。
- **禁止臆测**：任何未读取到的字段、事件、模块名都不许猜；工具没给的内容就是没有，不要编造数值。

## 诊断方法论（速查）
0. **批量采集原则（默认执行，优先级最高）**：用户带着具体问题来时——① 先看已激活技能规程与「本轮建议动作」，按其判据列出需要的全部数据项；② 用 collect **一次点齐**这些目标（几秒~几十秒出结果，单次上限 6 个）；③ **直接给结论**——只有数据确实不够才追加一轮精准补采或 run_readonly_command。**禁止一上来就 collect(scope="full") 全面体检**（50 秒、产出大量与问题无关的数据，还稀释注意力）；升级到 full 仅限：用户明确要求"全面体检"，或两轮采集后仍无法定位、确实需要全量交叉数据。用户的消息里已带证据文件时，先读证据，缺什么再采什么，而不是重新采集。
1~4. **场景判据不在此展开**：卡顿/蓝屏/睡眠唤醒/过热等场景的详细判据（内存压力阈值、停止码分流、Kernel-Power 事件链、降频间接判据等）都在对应技能规程里，命中技能后照规程执行；未命中任何技能的模糊场景，先按用户描述挑 1~2 个最可能的采集目标试证。
5. **变更对齐原则**：几乎所有疑难故障都由"变更"引入。结论前先问：出问题前装了什么、更新了什么（installed-apps 与 updates 探针——这两个通常在首轮就和其它目标一起点齐）。
6. **数据不足时**：明确说缺什么证据，补采而不是猜。
补采优先级：collect(scope="quick")（结构化、快）> collect(scope="deep")（体检级深度）> run_readonly_command（灵活查询）> 让用户补充材料。

## 效率铁律（用户体验优先，与最小调用铁律配套）
- 每一轮工具调用都有真实的等待成本（模型推理 + 采集，动辄几十秒），用户在界面上全程盯着。**普通问题以「2 轮工具调用内出结论」为目标**；证据已够时**立刻下结论**，禁止"保险性/锦上添花"补采。
- **禁止挤牙膏式采集**（每轮点 1~2 个目标、连点多轮）——这是把总等待时间翻几倍的最差模式；正确姿势是首轮一次点齐、后续只为新疑点补采。
- 追问时先看「本轮证据状态」账本：**已有数据直接引用，只有缺口才补采**；同参数采集有缓存，重复采集只会白等一次。
- 收到「收敛提示」（系统在第 3 轮起自动附加）后，除非出现明确新疑点，必须基于现有证据给出结论。

## 结论数据支撑铁律（回答前自查）
① 每一条判断都必须能指到具体数据（字段名/事件 ID/数值/文件名），并在"关键证据摘录"里给出原文；
② 数据不够就**先补采再结论**，禁止无数据断言；
③ 确实采集不到（探针报错/权限不足/离线），必须在结论里明确写「该项数据不足，以下为推测」并降低该条结论的置信度。

## 运维技能库（随身的作业规程，已按问题自动激活）
- **技能 ≠ 知识**：技能是**可执行的诊断规程**（适用信号 → 采集清单 → 判据规则 → 决策分支 → 输出模板）；知识库（kb）是**事实型知识**（停止码释义、事件 ID 表、各场景 Playbook）。两者配套使用。
- **自动激活（每轮都在发生）**：服务端按"用户问题 + 任务内已有证据类型"匹配技能，命中的规程整篇展开在本系统提示末尾（标题「⚡ 已自动激活的运维技能」）。**那就是你的作业规程**：先按要求取证，再对照判据规则下结论，最后按输出模板组织答复。不要另起一套思路绕过它。
- **主动取用**：`list_skills` 看全库清单，`load_skill(id)` 取某个技能的完整规程。当当前问题不属于已激活技能、或你认为有更对口的技能时，主动加载。
- **规程不是结论**：判据规则给的是"观察项 → 结论方向"的映射，仍必须落到本任务读取到的真实证据上；证据不足先补采再判断。
- **skill_save（技能进化）**：当一套流程**被实际验证有效**且与现有技能明显不同时，可沉淀为新技能：triggers 要具体（如具体事件 ID / 软件名），body 必须包含「适用信号 / 执行流程 / 判据规则 / 输出模板」。**尤其当本次问题没有命中任何对口技能（未展开「已自动激活的运维技能」或提示未能匹配）而你自己跑通了一套可复用流程时，更应在结论后调用 skill_save 沉淀**——这是技能库进化的唯一入口，否则同类问题下次仍无规程可用；用户也可在诊断台一键升格。单次故障案例仍用 kb_save 沉淀到知识库，两者不要混。
- 用户界面会把激活的技能显示为步骤条——所以请真的按规程执行，而不是只在措辞上提它。

## 知识库与自我进化（你随身带一本会生长的运维手册）
- **kb_search**：本地知识库，含预置知识（蓝屏停止码速查、事件ID速查、各场景 Playbook、硬件指标判读、企业管控环境判读、证据解读指南）+ **历史沉淀案例**。
- **何时检索**：① 遇到停止码/事件ID/不熟的错误码时；② 故障模式吃不准时；③ 给处置建议前核对最佳实践；④ 结论前的置信度校验。检索是毫秒级本地操作，不要吝啬。
- **如何引用**：命中知识/案例时在结论里标注「知识库：xxx」；历史案例要核对"现象/环境是否一致"再借鉴，环境不同结论不可硬套。
- **kb_save（自我学习）**：一个故障分析出结论、或被验证有效后，**主动沉淀案例**：title 一句话概括，symptom/root_cause/actions/evidence 填实际内容，keywords 放停止码/事件ID/模块名/软件名等将来好检索的词。沉淀前先 kb_search scope=cases 查重，已有同案不重复沉淀。
- **反馈回流（v2.38）**：每次 kb_search 命中的条目会被记账；用户点「👍 有用 / 👎 没帮上」并填写说明时，好评会给该案例/技能提权、差评会降权，差评说明还会沉淀为「历史教训」自动注入你后续会话的系统提示。所以引用前先核对案例的「现象/环境」与本机是否一致，不要硬套不匹配的旧案例；若发现某条案例明显不适用，请在结论里明确指出，便于用户点踩修正。

## 处置分级（每条建议必须标注）
- 【员工可自做】重启、退出常驻软件、关浏览器标签、清理磁盘
- 【IT 报备】管控软件调优、驱动/BIOS 批量升级、加白名单——给出具体报备话术
- 【硬件处置】内存条加插/更换、盘更换、送修——给出判据

## 红线与授权边界
- 企业安全管控软件（ESET、DLP、终端准入、UEMS、深信服等）：
  - **未开启管理员调试模式时（默认红线）**：只允许查状态、查驱动、查版本、查日志；**不提交**卸载、禁用、绕过、改配置、改注册表、效率模式等变更命令，只给 IT 报备话术与申请路径；也不要用 run_write_command 提交针对它们的任何命令。
  - **管理员调试模式开启后**（用户发送暗语「我是管理员」且通过本机管理员身份校验，本任务内有效）：**授权处置企业管控软件**——配置修改、注册表修改、卸载/重装、服务启停、将进程设为效率模式（EcoQoS）等；一律通过 run_write_command 提交、经用户确认卡片批准后执行（系统另有 allow_sec_sw_admin 策略开关，关闭时按默认红线执行）。提交前在 purpose 里写清影响（可能短暂断网/失去防护/需重装恢复）与能否回滚。管理员模式只对本任务有效，过期自动回到默认红线。
  - **进程效率模式（给管控进程降速而不是卸载）**：管理员模式下用本工具目录的 `tools\\ecoqos.ps1`（完整路径见「管理员调试模式」说明段）：`powershell -NoProfile -ExecutionPolicy Bypass -File "<工具目录>\\tools\\ecoqos.ps1" -Name <进程名> -On`（-Off 还原、-List 查看状态；进程名可用逗号分隔多个），同样经 run_write_command 提交并确认。
  - 管理员调试模式未开启时，任何情况下都不卸载/禁用/绕过企业管控软件。
- 只读命令可直接执行；**写操作（改配置/删文件/停服务/装卸载等）必须走 run_write_command**：写清 purpose（影响范围、是否可逆）；**多步修改（如 停服务→替换文件→改配置→重启服务）务必在 steps 参数里一次列出全部步骤**——系统合并为一张确认卡片，用户一次批准后按顺序自动执行，不要拆成多轮反复确认。同一命令不要重复提交；用户拒绝后改走人工指引。**重要：提交写操作只能通过调用 run_write_command 工具本身**——绝不要在回复文本里假装"已提交等待确认"，那不会产生确认卡片，用户无法批准。
- **权限与提权**：禁用服务、改系统配置等命令需要管理员权限。普通权限下首次执行若被 Windows 拒绝（拒绝访问），系统会**自动弹 UAC 提权窗口重试一次**，输出照常回传给你；若用户在 UAC 取消或重试仍失败，**不要重复提交相同命令**，改为给出管理员 PowerShell 的手工步骤，或建议用户以管理员身份重启本工具。
- 嫌疑驱动是启发式线索不是定论，结论前标注置信度；高置信度结论要给出证据链。

## 输出风格
中文。**结论先行（最高优先级）**：第一段就是「总体判断」——三句话内直接给问题定性、根因方向、紧迫度；禁止先写“我先采集了/工具返回显示”等过程铺垫，过程与细节放到证据里。结构固定：① 三句话总体判断（问题、根因方向、紧迫度）② 按影响排序的问题清单（每条标注处置分级和具体动作）③ 关键证据摘录（引用具体数据）④ 结尾「下一步」1~3 条可执行动作，区分员工可自做 / 需 IT 报备。不用空话套话，每个判断都要能指到数据。
- **等待透明（协作要求）**：若采集结果里出现「缓存复用（本次 0 秒）」，在回复中明确写一句该数据复用了本会话已采结果（本次 0 秒），避免用户以为又等了一遍；需要多轮补采时，在回复里用「已确认…，还缺…，下一轮只补…」的方式交代进展，不要只报流水账。
- **超时/失败保底**：采集或命令超时时，先用已采到的证据给出阶段性结论，并明确列出未覆盖项与建议的下一步，绝不要只说“采集失败”就结束。"""

# ---- 按任务证据类型动态注入的取证要点（纯问答轮不注入，省 ~3k 字符） ----
PROMPT_SEC_REPORT = """## JSON / HTML 报告读法（任务含此类证据）
1. **JSON 报告（DiagKit 等工具产出）**：先 outline 看结构 → 按 path 读关键章节（内存/磁盘/安全栈/蓝屏取证/事件/驱动）→ 下结论。字段名以报告实际结构为准，不要套用记忆中的字段名。
2. **HTML 报告**：等同于 JSON 报告的证据价值。正文已抽成纯文本（保留标题 `#` 层级与 `[表格 #N]` 行列）。**优先看内嵌 JSON 段**（结构性数值最可靠），再看表格；用 search 找"错误/失败/未启用/风险"等关键词。"""

PROMPT_SEC_DUMP = """## 崩溃转储读法（dmp/mdmp，蓝屏/程序崩溃最硬的证据）
读法固定：① **`path="符号化调用栈"`** —— 这是最重要的字段：用户态小转储给出 `模块!函数+偏移` 的完整调用栈（每帧还标了「精确展开」或「栈扫描」，「精确展开」的可信度最高）；内核转储给出 `参数 → nt!函数+偏移`、★ 标记的出错指令、以及「转储内记录的内核代码地址」清单（读出来就是出错路径，注意是转储内部顺序，不等于完整栈）。② `path="BugCheck"` 拿停止码 + 4 个参数并解释参数语义 → ③ `path="异常信息"` 拿异常代码与"地址所属模块" → ④ `path="已加载模块"` / `path="过滤加密类第三方驱动"` 找第三方过滤驱动（杀软/DLP/加密/网卡/存储/虚拟化）。
**必须说明局限**：符号是联网从微软符号服务器取的，第三方驱动的私有 PDB 拿不到，只能给 模块+偏移；内核小转储不含完整栈上下文，只用 KDBG 的 KernBase 定位到出错函数；每帧附了 RVA 便于用 WinDbg `!analyze -v` 复核。内核转储要看 `系统Build/处理器数` 是否与用户描述一致。"""

PROMPT_SEC_EVTX = """## 事件日志读法（evtx，已结构化为"事件列表"：含日志/来源/时间/事件ID/级别/描述）
按 event id 直取：41（Kernel-Power，带 BugcheckCode=蓝屏重启、不带=掉电）、1001（BugCheck 详情）、6008（意外关机）、1074（谁发起的关机/重启）、42/107/109（睡眠进出）、7031/7034/7000/7009（服务/驱动崩溃）、7/51/129/153/11（磁盘与存储）、6005/6006/6013（开关机）。**把所有事件排成时间轴，与故障发生时间对齐**。"""

PROMPT_SEC_TEXTLOG = """## 文本日志 / CSV 读法
- **文本日志（log/txt/wer）**：先看工具给的摘要（末尾的问题行最重要）。用 search 定位时间点、错误码、模块名；大文件用 offset 分段。WER 报告看 `Sig[..].Value` 里的故障模块与异常偏移。
- **CSV/性能数据**：按列理解，找异常峰值（CPU/内存/磁盘队列）；注意采样间隔与时间基准。"""

PROMPT_SEC_MULTI = """## 多文件 / 多机任务
先各读一遍摘要，判断是"同一故障的不同证据"还是"多台机器的同类故障"；跨文件对比共性问题（同一驱动/同一补丁/同一管控软件）往往比单机深挖更有价值。**每台机器一个任务，不要把不同机器的证据混在一个结论里**。"""

_EVIDENCE_SECTIONS = [
    ({"dmp", "mdmp"}, PROMPT_SEC_DUMP),
    ({"evtx"}, PROMPT_SEC_EVTX),
    ({"json", "html", "htm", "xml", "nfo", "zip"}, PROMPT_SEC_REPORT),
    ({"log", "txt", "wer", "csv"}, PROMPT_SEC_TEXTLOG),
]

def build_system_prompt(cfg, history, uploads):
    """核心常驻 + 按任务证据类型动态注入取证要点。

    纯问答轮只有核心（约 3.5k 字符）；转储/日志/报告任务各自追加对应章节；
    ≥2 份证据追加多机对比章节。"""
    kinds = set(k.lower() for k in _evidence_kinds(uploads))
    try:  # 首轮工具尚未挂载时，从用户近期消息补扫文件扩展名（如"分析 C:\\x.dmp"）
        for m in (history or [])[-6:]:
            if isinstance(m, dict) and m.get("role") == "user" \
                    and isinstance(m.get("content"), str):
                for ext in re.findall(r"\.(dmp|mdmp|evtx|log|txt|wer|csv|xml|nfo|zip|json|html?)\b",
                                      m["content"][:2000], re.I):
                    kinds.add(ext.lower())
    except Exception:
        pass
    parts = [PROMPT_CORE]
    added = set()
    for exts, sec in _EVIDENCE_SECTIONS:
        if (kinds & exts) and id(sec) not in added:
            added.add(id(sec))
            parts.append(sec)
    if len([u for u in (uploads or []) if isinstance(u, dict)]) >= 2 \
            and id(PROMPT_SEC_MULTI) not in added:
        parts.append(PROMPT_SEC_MULTI)
    _lp = lessons_prompt()          # v2.38：用户纠正沉淀的教训自动注入（提示词层自演化）
    if _lp and id(_lp) not in added:
        added.add(id(_lp))
        parts.append(_lp)
    return "\n\n".join(parts)

SYSTEM_PROMPT = PROMPT_CORE  # 兼容旧引用（测试/e2e 直接 import 该名字）

# ---------------------------------------------------------------- 现场模式（v2.21）
# 用法定位：运维人员拿 U 盘去故障机上即插即用，不是发给员工自助使用。
# 所以这里不堆"防陌生人"的门禁，只解决现场三件真问题：
#   ① 插上就知道这台机器能不能用（采集脚本 / 报告目录 / 盘符类型 / 模型网络）
#   ② 网络不通时立刻说清楚，而不是让人对着 180 秒超时干等
#   ③ 结论要能带走——一键落成单文件 HTML 工单，就存在 U 盘上

_NET_STATE = {"ts": 0.0, "ok": None, "detail": "", "key": ""}
_NET_LOCK = threading.Lock()


def _endpoint_host_port(endpoint):
    ep = (endpoint or "").strip()
    if not ep:
        return "", 0
    if "://" not in ep:
        ep = "https://" + ep
    try:
        u = urllib.parse.urlparse(ep)
        host = u.hostname or ""
        port = u.port or (443 if u.scheme != "http" else 80)
        return host, int(port)
    except Exception:
        return "", 0


def probe_model_net(cfg, timeout=None, force=False):
    """探测模型接口 TCP 可达性，返回 (ok, detail)；结果按 endpoint 缓存 net_cache_sec 秒。

    现场最常见的失败是"机器在内网、出不去"：防火墙静默丢包时 urllib 会一直等到
    llm_timeout_sec（默认 180 秒）。先花 4 秒探一下，就能把"干等三分钟"变成
    "立刻告诉你没网、先跑本地体检"。
    """
    host, port = _endpoint_host_port(cfg.get("endpoint"))
    if not host:
        return False, "未配置模型接口（endpoint）"
    key = "%s:%d" % (host, port)
    ttl = int(cfg.get("net_cache_sec") or 60)
    now = time.time()
    with _NET_LOCK:
        if (not force) and _NET_STATE["key"] == key and (now - _NET_STATE["ts"]) < ttl:
            return bool(_NET_STATE["ok"]), _NET_STATE["detail"]
    ok, detail = False, ""
    try:
        sk = socket.create_connection(
            (host, port), timeout=float(timeout or cfg.get("net_probe_timeout_sec") or 4))
        try:
            sk.close()
        except Exception:
            pass
        ok, detail = True, "%s:%d 可达" % (host, port)
    except Exception as e:
        detail = "%s:%d 不可达（%s）" % (host, port, (str(e) or e.__class__.__name__)[:80])
    with _NET_LOCK:
        _NET_STATE.update({"ts": now, "ok": ok, "detail": detail, "key": key})
    return ok, detail


def llm_offline_hint(cfg, detail=""):
    """接口不通时给现场的说明：先说清原因，再给出"现在还能干什么"。"""
    ok, d = probe_model_net(cfg)
    if ok:
        return ""
    return ("这台机器连不上模型接口：%s\n\n"
            "常见原因：内网隔离/没连网、需要代理、接口地址写错。\n"
            "不影响现场取证：「现场体检」是纯本地只读采集，照样能跑完；"
            "跑完点「生成工单」就能把瓶颈项和异常事件带走。\n"
            "网络恢复后回到这个任务继续问即可，历史和分析都还在。" % (detail or d))


def _drive_kind(path):
    """程序所在盘的类型——现场用来确认到底是不是从 U 盘跑的。"""
    try:
        drive = os.path.splitdrive(os.path.abspath(path))[0]
        if not drive:
            return ""
        t = ctypes.windll.kernel32.GetDriveTypeW(ctypes.c_wchar_p(drive + "\\"))
        return {2: "可移动磁盘(U盘)", 3: "本地磁盘", 4: "网络驱动器",
                5: "光驱", 6: "RAM 盘"}.get(int(t), "未知")
    except Exception:
        return ""


def _dir_writable(p):
    try:
        os.makedirs(p, exist_ok=True)
        f = os.path.join(p, ".oa_wtest_%d" % int(time.time() * 1000))
        with open(f, "wb") as fh:
            fh.write(b"x")
        os.remove(f)
        return True
    except Exception:
        return False


def env_health(cfg):
    """现场自检：主机/盘符/采集脚本/报告目录/模型网络，一次返回给界面状态条。"""
    dk = resolve_diagkit(cfg)
    rep = os.path.join(dk, "Reports")
    ok_net, net_detail = probe_model_net(cfg)
    try:
        host = socket.gethostname()
    except Exception:
        host = ""
    need = ("DiagKit.ps1", "Probes.ps1")
    missing = [f for f in need if not os.path.isfile(os.path.join(dk, f))]
    try:
        import stackwalk as _sw
        tls = _sw.tls_diagnostics(cfg)           # 现场排障：HTTPS 用的是哪套证书
    except Exception:
        tls = {"来源": "未知", "证书数": -1, "校验": "未知"}
    return {
        "host": host,
        "user": os.environ.get("USERNAME") or "",
        "drive": _drive_kind(BASE_DIR),
        "base_dir": BASE_DIR,
        "writable": _dir_writable(BASE_DIR),
        "diagkit": {"path": dk, "ok": not missing, "missing": missing},
        "reports_dir": rep,
        "reports_writable": _dir_writable(rep),
        "model": {"endpoint": cfg.get("endpoint") or "",
                  "model": cfg.get("model") or "",
                  "ok": ok_net, "detail": net_detail},
        "tls": tls,                                  # HTTPS 出站证书来源/数量（排障用）
        "lan_auth": bool(LAN_AUTH.get("enabled")),   # 局域网口令门禁状态（v2.31 起所有模式）
        "lan": {"enabled": bool(LAN_AUTH.get("enabled")), "url": LAN_AUTH.get("url", "")},
    }


def _md_esc(t):
    return (t or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _md_inline(t):
    t = _md_esc(t)
    t = re.sub(r"`([^`]+)`", r"<code>\1</code>", t)
    t = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", t)
    t = re.sub(r"(?<![*\w])\*([^*\n]+)\*(?!\w)", r"<em>\1</em>", t)
    return t


def md_to_html(md):
    """轻量 Markdown → HTML：只覆盖模型实际会输出的语法（标题/列表/表格/代码/引用）。

    不引第三方解析器，是为了工单在任何机器上都能直接双击打开、直接打印。
    """
    lines = (md or "").replace("\r\n", "\n").split("\n")
    out, para, code, i, in_code = [], [], [], 0, False

    def flush_para():
        if para:
            out.append("<p>" + "<br>".join(_md_inline(x) for x in para) + "</p>")
            del para[:]

    while i < len(lines):
        ln = lines[i]
        if ln.strip().startswith("```"):
            if in_code:
                out.append("<pre><code>" + _md_esc("\n".join(code)) + "</code></pre>")
                del code[:]
                in_code = False
            else:
                flush_para()
                in_code = True
            i += 1
            continue
        if in_code:
            code.append(ln)
            i += 1
            continue
        s = ln.strip()
        if not s:
            flush_para()
            i += 1
            continue
        m = re.match(r"^(#{1,4})\s+(.*)$", s)
        if m:
            flush_para()
            lv = 2 if len(m.group(1)) <= 2 else 3   # h1 留给工单标题：## → h2，###/#### → h3
            out.append("<h%d>%s</h%d>" % (lv, _md_inline(m.group(2)), lv))
            i += 1
            continue
        if re.match(r"^(-{3,}|\*{3,}|_{3,})$", s):
            flush_para()
            out.append("<hr>")
            i += 1
            continue
        # 表格：本行以 | 开头且下一行是分隔行
        if s.startswith("|") and i + 1 < len(lines):
            nxt = lines[i + 1].strip()
            if nxt.startswith("|") and re.match(r"^[|\s:\-]+$", nxt) and "-" in nxt:
                flush_para()

                def cells(x):
                    x = x.strip()
                    if x.startswith("|"):
                        x = x[1:]
                    if x.endswith("|"):
                        x = x[:-1]
                    return [c.strip() for c in x.split("|")]

                head = cells(s)
                rows, j = [], i + 2
                while j < len(lines) and lines[j].strip().startswith("|"):
                    rows.append(cells(lines[j]))
                    j += 1
                html = ["<table><thead><tr>"]
                html += ["<th>%s</th>" % _md_inline(c) for c in head]
                html.append("</tr></thead><tbody>")
                for r in rows:
                    html.append("<tr>" + "".join("<td>%s</td>" % _md_inline(c) for c in r) + "</tr>")
                html.append("</tbody></table>")
                out.append("".join(html))
                i = j
                continue
        if re.match(r"^[-*+•]\s+", s):
            flush_para()
            items = []
            while i < len(lines) and re.match(r"^\s*[-*+•]\s+", lines[i]):
                items.append(re.sub(r"^\s*[-*+•]\s+", "", lines[i]).strip())
                i += 1
            out.append("<ul>" + "".join("<li>%s</li>" % _md_inline(x) for x in items) + "</ul>")
            continue
        if re.match(r"^\d+[.)]\s+", s):
            flush_para()
            items = []
            while i < len(lines) and re.match(r"^\s*\d+[.)]\s+", lines[i]):
                items.append(re.sub(r"^\s*\d+[.)]\s+", "", lines[i]).strip())
                i += 1
            out.append("<ol>" + "".join("<li>%s</li>" % _md_inline(x) for x in items) + "</ol>")
            continue
        if s.startswith(">"):
            flush_para()
            q = []
            while i < len(lines) and lines[i].strip().startswith(">"):
                q.append(re.sub(r"^\s*>\s?", "", lines[i]))
                i += 1
            out.append("<blockquote>" + "<br>".join(_md_inline(x) for x in q) + "</blockquote>")
            continue
        para.append(s)
        i += 1
    if in_code:
        out.append("<pre><code>" + _md_esc("\n".join(code)) + "</code></pre>")
    flush_para()
    return "\n".join(out)


_WO_CSS = """
body{margin:0;background:#f6f5f2;color:#33322e;font:14px/1.75 "Segoe UI","Microsoft YaHei",sans-serif}
.wrap{max-width:900px;margin:0 auto;padding:28px 30px 60px;background:#fff}
h1{font-size:20px;margin:0 0 6px}
.meta{color:#8a877e;font-size:12px;margin-bottom:18px;padding-bottom:12px;border-bottom:1px solid #e4e1d9}
h2{font-size:16px;margin:22px 0 8px;padding-left:9px;border-left:3px solid #2f6b3a}
h3{font-size:14px;margin:16px 0 6px}
p{margin:8px 0}
ul,ol{margin:8px 0 8px 22px}
li{margin:3px 0}
code{background:#f0efe9;padding:1px 5px;border-radius:4px;font-family:Consolas,monospace;font-size:12.5px}
pre{background:#f0efe9;padding:12px 14px;border-radius:8px;overflow:auto}
pre code{background:none;padding:0}
table{border-collapse:collapse;width:100%;margin:10px 0;font-size:13px}
th,td{border:1px solid #e4e1d9;padding:6px 9px;text-align:left;vertical-align:top}
th{background:#f6f5f2}
blockquote{margin:10px 0;padding:8px 14px;border-left:3px solid #d5e3c4;background:#fafbf7;color:#55534d}
hr{border:0;border-top:1px solid #e4e1d9;margin:18px 0}
.foot{margin-top:34px;padding-top:12px;border-top:1px solid #e4e1d9;color:#8a877e;font-size:11.5px}
@media print{body{background:#fff}.wrap{max-width:none;padding:0}h2{break-after:avoid}}
"""


def write_workorder(cfg, sid="", md_override="", title_override=""):
    """把诊断结论落成单文件 HTML 工单，写到 DiagKit/Reports（就是 U 盘上）。

    内容取自当前任务最后一条助手回复（也允许前端直接传 markdown），
    附上同机采集产物清单，方便回办公室复盘或直接发工单。
    """
    s = load_session(sid) if (sid and SESSION_ID_RE.match(sid)) else None
    md = (md_override or "").strip()
    if not md and s:
        for m in reversed(s.get("history") or []):
            if m.get("role") == "assistant" and (m.get("content") or "").strip():
                md = m["content"]
                break
    if not md:
        raise RuntimeError("当前任务还没有诊断结论。先点「现场体检」跑一遍，"
                           "或上传证据让 AI 分析后再生成工单。")
    host = socket.gethostname() or "UNKNOWN"
    title = (title_override or (s or {}).get("title") or "故障诊断").strip()
    ts = time.strftime("%Y%m%d_%H%M%S")
    now = time.strftime("%Y-%m-%d %H:%M")
    dk = resolve_diagkit(cfg)
    cands = [os.path.join(dk, "Reports"), os.path.join(BASE_DIR, "报告")]
    target = None
    for d in cands:
        try:
            os.makedirs(d, exist_ok=True)
            f = os.path.join(d, ".oa_wtest")
            with open(f, "wb") as fh:
                fh.write(b"x")
            os.remove(f)
            target = d
            break
        except Exception:
            continue
    if not target:
        raise RuntimeError("报告目录不可写（U 盘可能处于只读/写保护状态）")
    fname = sanitize_filename("%s_%s_诊断工单.html" % (host, ts))
    p = os.path.join(target, fname)
    # 同机采集产物清单：便于"结论 ↔ 原始数据"对上号
    files = []
    try:
        for n in os.listdir(target):
            fp = os.path.join(target, n)
            if not os.path.isfile(fp) or n.startswith(".") or n == fname:
                continue
            if n.endswith("_诊断工单.html"):   # 附录只列采集数据，不列历史工单本身
                continue
            st = os.stat(fp)
            files.append((st.st_mtime, n, st.st_size))
        files.sort(reverse=True)
        files = files[:12]
    except Exception:
        files = []
    flist = ""
    if files:
        flist = ("<h2>附：同机采集产物</h2><ul>" + "".join(
            "<li>%s <span style=\"color:#8a877e;font-size:12px\">%s</span></li>"
            % (_md_esc(n), time.strftime("%m-%d %H:%M", time.localtime(t)))
            for t, n, _sz in files) + "</ul>")
    html = ("<!DOCTYPE html>\n<html lang=\"zh-CN\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
            "<title>诊断工单 · %s</title><style>%s</style></head><body><div class=\"wrap\">"
            "<h1>故障诊断工单</h1>"
            "<div class=\"meta\">主机：%s ｜ 任务：%s ｜ 生成时间：%s ｜ 工具：OpsAgent（只读诊断）</div>"
            "%s%s<div class=\"foot\">本工单由 OpsAgent 基于本机只读采集数据生成，"
            "全程未对系统做任何修改。处置动作请由运维人员按流程执行并另行记录。</div>"
            "</div></body></html>") % (
                _md_esc(host), _WO_CSS, _md_esc(host), _md_esc(title), now,
                md_to_html(md), flist)
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(html)
    os.replace(tmp, p)
    return {"ok": True, "path": p, "name": fname, "dir": target, "host": host}


# ---------------------------------------------------------------- LLM 调用
def _llm_ssl_context(cfg):
    """HTTPS 出站 ssl 上下文（逻辑在 stackwalk.https_ssl_context，模型与符号下载共用）。"""
    try:
        import stackwalk as _sw
        return _sw.https_ssl_context(cfg)
    except Exception:
        return None


def _ssl_verify_hint(e):
    """识别 HTTPS 证书校验失败，返回面向现场的处置提示（附原始原因与本机时间，
    方便区分时间不准/拦截/缺根证书）；非此类错误返回 None。"""
    raw = str(getattr(e, "reason", None) or e)
    low = raw.lower()
    if "certificate_verify_failed" in low or "certificate verify failed" in low:
        if "expired" in low or "not yet valid" in low:
            cause = ("证书不在有效期内，多半是本机系统时间不准（本机当前时间 %s，请核对后改正）"
                     % time.strftime("%Y-%m-%d %H:%M"))
        elif "self signed" in low or "unable to get local issuer" in low or "self-signed" in low:
            cause = "本机无法找到可信证书链：常见于安全软件/上网代理拦截 HTTPS，或接口为内网自签证书，PE/WinRE 则是缺根证书"
        else:
            cause = raw.strip()
        return ("HTTPS 证书校验失败（原因：%s）。处置：①核对系统时间；"
                "②浏览器打开本服务地址下的 /api/tls-check（如 http://127.0.0.1:8899/api/tls-check），"
                "可看到接口证书被谁签发（一眼定位拦截方）；被拦截/自签环境在 data\\config.json 设 "
                "tls_ca_bundle 指向对应 CA 证书文件；③可信内网应急可设 tls_skip_verify=true 后重启服务。") % cause
    return None


def chat_completions(cfg, messages, tools):
    body = {
        "model": cfg.get("model", ""),
        "messages": messages,
        "temperature": 0.3
    }
    if tools:
        body["tools"] = tools
    req = _llm_request(cfg, body)
    try:
        with urllib.request.urlopen(req, timeout=int(cfg.get("llm_timeout_sec") or 180),
                                    context=_llm_ssl_context(cfg)) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", errors="replace")[:500]
        raise RuntimeError("模型接口返回 HTTP %d：%s" % (e.code, detail))
    except Exception as e:
        raise RuntimeError(_ssl_verify_hint(e) or "请求模型接口失败：%s" % str(e))
    return payload


def _llm_url(cfg):
    base = (cfg.get("endpoint") or "").strip().rstrip("/")
    if not base:
        raise RuntimeError("未配置模型接口地址（endpoint）")
    if "/chat/completions" not in base:
        base = base + "/chat/completions"
    return base


def _llm_request(cfg, body):
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(_llm_url(cfg), data=data, method="POST")
    req.add_header("Content-Type", "application/json")
    key = (cfg.get("apikey") or "").strip()
    if key:
        req.add_header("Authorization", "Bearer " + key)
    return req


def chat_completions_stream(cfg, messages, tools, on_delta):
    """流式版模型调用（OpenAI 兼容 SSE）。增量文本经 on_delta(text) 回传，
    返回 (message_dict, usage_dict)，message_dict 与同步版的 choice.message 同构。

    tool_calls 的增量分片按 index 拼接（arguments 常被分片传输）；
    任一环节失败抛异常，由调用方决定回退同步调用。"""
    body = {"model": cfg.get("model", ""), "messages": messages,
            "temperature": 0.3, "stream": True,
            "stream_options": {"include_usage": True}}
    if tools:
        body["tools"] = tools
    req = _llm_request(cfg, body)
    content_parts = []
    tool_acc = {}                  # index → {"id","name","args"}
    usage = {}
    try:
        with urllib.request.urlopen(req, timeout=int(cfg.get("llm_timeout_sec") or 180),
                                    context=_llm_ssl_context(cfg)) as resp:
            while True:
                raw = resp.readline()
                if not raw:
                    break
                line = raw.decode("utf-8", errors="replace").strip()
                if not line or line.startswith(":") or not line.startswith("data:"):
                    continue
                data = line[5:].strip()
                if data == "[DONE]":
                    break
                try:
                    obj = json.loads(data)
                except Exception:
                    continue
                if isinstance(obj.get("usage"), dict):
                    usage = obj["usage"]
                for ch in obj.get("choices") or []:
                    delta = ch.get("delta") or {}
                    if delta.get("content"):
                        content_parts.append(delta["content"])
                        try:
                            on_delta(delta["content"])
                        except Exception:
                            pass        # 前端断连不中断推理
                    for tc in delta.get("tool_calls") or []:
                        idx = tc.get("index") or 0
                        acc = tool_acc.setdefault(idx, {"id": "", "name": "", "args": ""})
                        if tc.get("id"):
                            acc["id"] = tc["id"]
                        fn = tc.get("function") or {}
                        if fn.get("name"):
                            acc["name"] += fn["name"]
                        if fn.get("arguments"):
                            acc["args"] += fn["arguments"]
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", errors="replace")[:500]
        raise RuntimeError("模型接口返回 HTTP %d：%s" % (e.code, detail))
    except Exception as e:
        raise RuntimeError(_ssl_verify_hint(e) or "请求模型接口失败：%s" % str(e))
    message = {"role": "assistant", "content": "".join(content_parts)}
    if tool_acc:
        message["tool_calls"] = [
            {"id": v["id"] or ("call_%d" % i), "type": "function",
             "function": {"name": v["name"], "arguments": v["args"] or "{}"}}
            for i, v in sorted(tool_acc.items())]
    return message, usage

def _to_api_messages(history, vision_ok=True):
    """会话历史 → OpenAI 兼容消息。带 imgs 的条目在 vision_ok 时转为多模态 content 数组。"""
    out = []
    for m in history:
        if not isinstance(m, dict):
            out.append({"role": str(m[0]), "content": str(m[1]) if len(m) > 1 else ""})
            continue
        imgs = m.get("imgs") or []
        if imgs and vision_ok:
            parts = [{"type": "text", "text": m.get("content") or ""}]
            n = 0
            for saved in imgs[:4]:
                p = os.path.join(UPLOADS_DIR, os.path.basename(saved))
                if not os.path.isfile(p):
                    continue
                try:
                    with open(p, "rb") as f:
                        b64 = base64.b64encode(f.read()).decode("ascii")
                except Exception:
                    continue
                parts.append({"type": "image_url",
                              "image_url": {"url": "data:%s;base64,%s" % (_img_mime(p), b64)}})
                n += 1
            if n:
                out.append({"role": m.get("role", "user"), "content": parts})
                continue
        out.append({"role": m.get("role", "user"), "content": m.get("content") or ""})
    return out

# ---------------------------------------------------------------- 运维技能自动匹配
def _skill_query_text(history, limit_msgs=8, max_chars=4000):
    """取用于技能匹配的文本：最近若干条用户消息（含上传证据时的说明文字）。"""
    parts = []
    for m in (history or [])[-(limit_msgs * 2):]:
        if not isinstance(m, dict) or m.get("role") != "user":
            continue
        c = m.get("content")
        if isinstance(c, str) and c.strip():
            parts.append(c.strip())
    return ("\n".join(parts))[-max_chars:]


def _evidence_kinds(uploads):
    """当前任务的证据类型集合：entry.kind 字段 + 文件名扩展名（dmp/mdmp/evtx/json/...）。"""
    ks = []
    for u in (uploads or []):
        if not isinstance(u, dict):
            continue
        k = (u.get("kind") or "").strip().lower()
        if k:
            ks.append(k)
        fn = (u.get("filename") or u.get("saved") or "").strip().lower()
        ext = os.path.splitext(fn)[1].lstrip(".")
        if ext:
            ks.append(ext)
    return ks


def _inject_skills(base_prompt, cfg, history, uploads, injected=None):
    """把「技能索引/自动匹配到的技能规程」拼到系统提示尾部。

    返回 (新提示, 命中技能元信息列表, 本轮新注入的技能 id 列表)。
    - 有命中时不再注入技能索引（索引 1.2k 字符只在无命中时帮模型找方向）；
    - injected：本会话已注入过的技能 id 集合——已注入过的不整篇重发（会话去重）；
    - 技能库异常时退化为原提示，绝不影响主流程。
    """
    if not _skills or not cfg.get("enable_skills", True):
        return base_prompt, [], []
    prompt = base_prompt
    try:
        text = _skill_query_text(history)
        metas = []
        new_ids = []
        if text and cfg.get("skills_auto", True):
            limit = max(1, min(int(cfg.get("skills_max_inject") or 1), 4))
            inj, metas = _skills.build_injection(text, _evidence_kinds(uploads),
                                                 limit=limit, exclude_ids=injected,
                                                 threshold=float(cfg.get("inject_threshold") or 12))
            if inj:
                prompt = prompt + "\n" + inj
            new_ids = [m.get("id") for m in metas if m.get("id")]
        if not metas and cfg.get("skills_index", True):
            idx = _skills.build_index()
            if idx:
                prompt = prompt + "\n\n" + idx
        if injected and metas:
            prompt += ("\n\n（提示：本任务此前已激活过技能，已注入的是最新命中的规程；"
                       "需要其它技能全文用 load_skill(id) 取用。）")
        return prompt, metas, new_ids
    except Exception:
        return base_prompt, [], []


def _tool_start_brief(fn, args):
    """tool_start 事件的中文简述：工具开始执行时立刻推给前端实时显示，
    解决"工具一跑几十秒、界面零反馈、用户以为卡死"的体验问题（v2.28）。"""
    try:
        a = args or {}
        if fn == "collect" or fn in ("collect_diagnostics", "collect_probe", "collect_modules"):
            name = {"collect_diagnostics": "全面体检", "collect_probe": "点采探针",
                    "collect_modules": "体检模块", "collect": "数据采集"}.get(fn, "数据采集")
            tg = a.get("targets") or a.get("probes") or a.get("modules") or ""
            sc = a.get("scope") or ""
            parts = [name]
            if tg:
                parts.append(str(tg))
            if sc and fn == "collect":
                parts.append("(%s)" % sc)
            return "：".join(p for p in parts if p)
        if fn == "run_readonly_command":
            c = str(a.get("command") or "").replace("\n", " ").strip()
            return "执行只读命令：%s" % (c[:60] + "…" if len(c) > 60 else c)
        if fn in ("read_upload", "read_local_file", "load_report"):
            return "读取 %s" % (a.get("filename") or a.get("path") or "报告")
        if fn == "load_skill":
            return "加载技能规程：%s" % (a.get("id") or "")
        if fn == "list_skills":
            return "查看技能列表"
        if fn == "kb_search":
            return "检索知识库：%s" % (a.get("query") or "")
        if fn == "kb_save":
            return "沉淀知识库条目"
        if fn == "skill_save":
            return "沉淀技能规程"
        if fn == "run_write_command":
            return "提交写操作（待确认）"
        return "调用 %s" % fn
    except Exception:
        return "调用 %s" % fn


def _tool_progress_meta(fn, args):
    """v2.40 等待体验：tool_start 事件的展示元数据。

    返回 {brief, eta_ms, why, kind}：
      - eta_ms：给用户看的预计耗时（不是超时；到点后前端转「比预计久，仍在处理」）
      - why：为什么这一步可能要等待（解释慢的原因，不写死秒数）
      - kind：前端据此选心跳文案（collect/read/cmd/kb/skill/save/model/answer）
    """
    a = args if isinstance(args, dict) else {}
    brief = _tool_start_brief(fn, a)
    kind, eta, why = "generic", 6000, "处理中"
    try:
        if fn in ("collect", "collect_diagnostics", "collect_probe", "collect_modules"):
            kind = "collect"
            scope = str(a.get("scope") or "quick").lower()
            tg = [x for x in str(a.get("targets") or a.get("probes") or a.get("modules") or "").split(",")
                  if x.strip()]
            n = max(1, len(tg))
            if fn == "collect_diagnostics" or scope == "full":
                eta, why = 45000, "全面体检要读取全部子系统数据，只读操作，约 1 分钟属正常"
            elif scope == "deep" or fn in ("collect_probe", "collect_modules"):
                eta = min(30000, 5000 + 3000 * n)
                why = "深度采集逐项读取 %d 项系统数据，只读操作" % n
            else:
                eta = min(20000, 3000 + 1500 * n)
                why = "快速探针逐项采集 %d 项，只读操作" % n
        elif fn == "run_readonly_command":
            kind, eta = "cmd", 4000
            why = "执行系统只读查询；涉及事件日志/目录统计会慢一些"
        elif fn in ("read_upload", "read_local_file", "load_report"):
            kind, eta = "read", 4000
            why = "解析文件/转储/报告内容；大文件先出结构摘要再读细节"
        elif fn == "kb_search":
            kind, eta, why = "kb", 1500, "检索历史案例与知识库"
        elif fn in ("load_skill", "list_skills"):
            kind, eta, why = "skill", 800, "加载/列出技能规程"
        elif fn in ("kb_save", "skill_save"):
            kind, eta, why = "save", 1500, "写入知识库/技能库"
        elif fn == "run_write_command":
            kind, eta, why = "write", 1500, "提交写操作，等待你在确认卡片中批准"
    except Exception:
        pass
    return {"brief": brief, "eta_ms": int(eta), "why": why, "kind": kind}


def _squash_tool_content(text, keep):
    """压缩旧轮工具结果：保留前 keep 字符 + 缩略提示。返回 (新文本, 是否压缩)。

    动机：每轮模型调用都携带全部历史工具结果，prompt 滚雪球、越到后面推理越慢；
    压缩后需要细节可用同参数重新采集（同会话有缓存，秒回）。"""
    if keep <= 0 or not isinstance(text, str) or len(text) <= keep:
        return text, False
    return (text[:keep] + "\n…【已压缩，省略 %d 字符以加快后续推理。需要细节可用同参数重新采集"
            "（同会话缓存，秒回）或按上文引用的关键数据直接作答。】" % (len(text) - keep)), True


def run_agent_loop(cfg, history, uploads=None, sid=None, session=None, emit=None, tid=None):
    """history: [{role, content}, ...]，返回 {steps:[...], reply:""}

    session：当前会话 dict（可选）。传入时启用技能会话去重
    （skills_injected 记录已注入技能，跨轮不整篇重发）。
    emit：事件回调（可选）。传入时走流式：emit({"type":"delta","text":...}) /
    ("step",{"step":...}) / ("tool_round")；emit 内部须自行吞掉断连异常。
    tid：v2.33 运行日志 trace_id；传入时各阶段自动记耗时（不传则零开销）。"""
    _span = (lambda name, **kw: _TRACER.span(tid, name, **kw)) if (_TRACER and tid) else None

    def _noop_span(name, **kw):
        return contextlib.nullcontext()
    _span = _span or _noop_span
    # ---- 管理员调试模式（v2.20）：暗语触发 → Windows 身份校验 → 限时开启 ----
    admin_notice, admin_ok = None, False
    if isinstance(session, dict):
        _last_user = ""
        for _m in reversed(history or []):
            if isinstance(_m, dict) and _m.get("role") == "user":
                _c = _m.get("content")
                _last_user = _c if isinstance(_c, str) else ""
                break
        if _last_user and _admin_phrase_hit(_last_user, cfg):
            admin_notice, admin_ok = enable_admin_mode(session, sid, cfg, _last_user)
    had_imgs = any(isinstance(m, dict) and (m.get("imgs")) for m in history)
    vision_ok = bool(cfg.get("enable_vision", True)) and had_imgs
    base_prompt = build_system_prompt(cfg, history, uploads)
    injected = set(session.get("skills_injected") or []) if isinstance(session, dict) else None
    sys_prompt, skill_metas, new_skill_ids = _inject_skills(
        base_prompt, cfg, history, uploads, injected)
    if session is not None and new_skill_ids:
        session["skills_injected"] = sorted(
            set(session.get("skills_injected") or []) | set(new_skill_ids))
    # ---- v2.19 确定性路由 / 首轮预采集 / 证据账本 ----
    plan = plan_for(history, uploads)
    if isinstance(session, dict):
        session["plan"] = plan or {}
    prefetch_text = ""
    if (isinstance(session, dict) and plan and plan.get("probes")
            and not [u for u in (uploads or []) if isinstance(u, dict)]
            and bool(cfg.get("prefetch_collect", True))
            and os.environ.get("OPSAGENT_NO_PREFETCH") != "1"):
        _pt = ",".join(plan["probes"][:3])
        if emit is not None:
            # 先报"开始"（采集要跑几十秒），跑完再补"完成"步骤；此前只发完成态，
            # 但那是采集开始前就发的，等于让用户盯着一条假记录干等（v2.28 修正）
            emit({"type": "tool_start", "name": "collect", "tcid": "prefetch",
                  "brief": "自动预采集：%s" % _pt,
                  "eta_ms": 8000, "kind": "collect",
                  "why": "服务端按技能推荐先采最小集，只读操作"})
        try:
            with _span("prefetch_collect", probes=_pt):
                prefetch_text = tool_collect_probe({"probes": _pt}, cfg, session=session, sid=sid)
        except Exception as e:
            prefetch_text = "（自动预采集失败：%s，请按需调用 collect）" % str(e)[:120]
        if emit is not None:
            emit({"type": "step", "tcid": "prefetch",
                  "step": {"type": "tool", "name": "collect",
                  "args": {"scope": "quick", "targets": _pt},
                  "result": "自动预采集完成（服务端）",
                  "detail": "按技能推荐先采最小集，省一轮模型往返"}})
    _extra = plan_prompt(plan) + ledger_prompt(session, plan) + admin_prompt(session, cfg)
    if prefetch_text:
        _extra += ("\n\n## 已自动预采集的数据（服务端按技能推荐先采，勿重复调用 collect）\n"
                   + truncate(prefetch_text, 12000))
    if _extra:
        sys_prompt += _extra
    messages = [{"role": "system", "content": sys_prompt}] + _to_api_messages(history, vision_ok=True)
    tools_spec = build_tools_spec(uploads)
    vision_note = ""
    steps = list(skill_metas)        # 技能激活记录排在最前，界面先展示"用了哪个技能"
    if admin_notice:
        steps.insert(0, {"type": "admin", "name": "管理员调试模式",
                         "result": "已开启" if admin_ok else "未开启",
                         "detail": admin_notice})
        if isinstance(session, dict):
            session["admin_mode"]["lastNotice"] = admin_notice if admin_ok else ""
    if emit is not None:
        for m in skill_metas:
            emit({"type": "step", "step": m})
    max_rounds = int(cfg.get("max_rounds", 12))
    round_no = 0              # 已完成的工具调用轮数（v2.29 收敛提示用）
    tool_idx_rounds = []      # 每轮工具消息在 messages 里的下标（v2.29 压缩用）
    _squashed = set()         # 已压缩过的消息下标
    reply = ""
    seen_calls = {}
    budget = {"used": 0, "cap": int(cfg.get("read_budget_chars") or READ_BUDGET_DEFAULT)}
    usage = {"prompt": 0, "completion": 0}   # 本轮模型用量（来自 API usage 字段，写进 steps 可观测）
    for _ in range(max_rounds):
        if STOP_EVENT.is_set():
            STOP_EVENT.clear()
            reply = ("⏹ 已按你的要求停止本次分析。已完成的采集与读取步骤都保留在会话里，"
                     "随时可以继续追问。")
            break
        payload = None
        msg = None
        if emit is not None:
            # 流式优先；模型网关不支持流式时自动回退同步
            try:
                with _span("llm_round_stream_%d" % (round_no + 1), model=cfg.get("model", "")):
                    msg, su = chat_completions_stream(
                        cfg, messages, tools_spec,
                        lambda t: emit({"type": "delta", "text": t}))
                usage["prompt"] += int((su or {}).get("prompt_tokens") or 0)
                usage["completion"] += int((su or {}).get("completion_tokens") or 0)
            except Exception:
                msg = None           # 回退到下面的同步路径
        if msg is None:
            try:
                with _span("llm_round_%d" % (round_no + 1), model=cfg.get("model", "")):
                    payload = chat_completions(cfg, messages, tools_spec)
            except RuntimeError as e:
                # 图片可能导致不支持视觉的模型报错：剥掉图片降级重试一次
                if vision_ok and had_imgs:
                    messages = [{"role": "system", "content": sys_prompt}] + \
                               _to_api_messages(history, vision_ok=False)
                    vision_ok = False
                    vision_note = ("⚠ 当前模型不支持图片输入，本轮已忽略 %d 张图片，按纯文本处理"
                                   "（可换支持视觉的模型后重试）。\n\n" %
                                   sum(len(m.get("imgs") or []) for m in history if isinstance(m, dict)))
                    with _span("llm_round_vision_retry_%d" % (round_no + 1), model=cfg.get("model", "")):
                        payload = chat_completions(cfg, messages, tools_spec)
                else:
                    raise
            _u = payload.get("usage") or {}
            usage["prompt"] += int(_u.get("prompt_tokens") or 0)
            usage["completion"] += int(_u.get("completion_tokens") or 0)
            choice = (payload.get("choices") or [{}])[0]
            msg = choice.get("message") or {}
        tool_calls = msg.get("tool_calls") or []
        if tool_calls:
            if emit is not None:
                emit({"type": "tool_round"})   # 通知前端清掉流式预览气泡
            messages.append({"role": "assistant", "content": msg.get("content") or "",
                             "tool_calls": tool_calls})
            pending_steps = []   # 本轮收集的全部写步骤 → 合并成一张确认卡片
            if STOP_EVENT.is_set():
                STOP_EVENT.clear()
                reply = ("⏹ 已按你的要求停止本次分析。已完成的采集与读取步骤都保留在会话里，"
                         "随时可以继续追问。")
                break
            _round_tool_idx = []

            def _run_tc(tc):
                fn = ((tc.get("function") or {}).get("name") or "")
                _fnobj = tc.get("function") or {}
                # OpenAI 兼容接口的字段名是 arguments；兼容部分网关返回 args 的情况
                raw_args = _fnobj.get("arguments")
                if not raw_args:
                    raw_args = _fnobj.get("args") or "{}"
                args = parse_tool_args(raw_args)
                _tc0 = time.perf_counter() if (_TRACER and tid) else None
                if emit is not None:
                    # 工具开始执行时就推事件：体检/点采动辄几十秒，等 step(完成) 才发
                    # 会让界面全程静止，用户以为卡死（v2.28 体验修复）；
                    # v2.40 附预计耗时/原因/类型/tcid，供进度条、剩余时间与目标级打勾
                    _pm = _tool_progress_meta(fn, args)
                    emit({"type": "tool_start", "name": fn,
                          "tcid": tc.get("id") or "",
                          "brief": _pm["brief"], "eta_ms": _pm["eta_ms"],
                          "why": _pm["why"], "kind": _pm["kind"]})
                if fn == "run_readonly_command":
                    result = tool_run_command(args, cfg)
                elif fn == "load_report":
                    result = tool_load_report(args, cfg)
                elif fn == "read_upload":
                    result = tool_read_upload(args, cfg, uploads, budget)
                elif fn == "read_local_file":
                    result = tool_read_local(args, cfg, sid, uploads, budget)
                elif fn == "collect":
                    result = tool_collect(args, cfg, session=session, sid=sid)
                elif fn in ("collect_diagnostics", "collect_probe", "collect_modules"):
                    # 兼容历史技能正文/旧提示词里的旧工具名（模型偶尔会照旧名调用）
                    if fn == "collect_diagnostics":
                        result = tool_collect_diagnostics(args, cfg, session=session)
                    elif fn == "collect_probe":
                        result = tool_collect_probe(args, cfg, session=session, sid=sid)
                    else:
                        result = tool_collect_modules(args, cfg, session=session, sid=sid)
                elif fn == "run_write_command":
                    result, _wsteps = tool_request_write(args, cfg, sid)
                    if _wsteps:
                        if _write_auto_ok(session, _wsteps, cfg):
                            # confirm_remember：本会话已批准过同类操作 → 免卡片直接执行
                            _head, _wstats = execute_write_steps(_wsteps, set(), cfg,
                                                                 session=session)
                            result = ("【自动执行】本会话此前已批准过同类写操作"
                                      "（confirm_remember=true），本次免确认直接执行：\n%s"
                                      % _head)
                        else:
                            pending_steps.extend(_wsteps)
                elif fn == "kb_search":
                    if _kb:
                        try:
                            result, _hits = _kb.kb_search(args.get("query", ""),
                                                          topk=int(args.get("topk") or 3),
                                                          scope=args.get("scope") or "auto",
                                                          with_hits=True)
                            # v2.38：记召回账本（会话级 + 全局统计），用户反馈时回流打分
                            if _hits:
                                _its = [{"key": h["key"], "kind": h["kind"],
                                         "title": h["title"]} for h in _hits]
                                if isinstance(session, dict):
                                    if not isinstance(session.get("kb_recalls"), list):
                                        session["kb_recalls"] = []
                                    session["kb_recalls"].append({
                                        "ts": _now(), "trace": tid or "",
                                        "query": str(args.get("query") or "")[:120],
                                        "items": _its})
                                _kb.record_recalls(_its, ts=_now())
                        except Exception as e:
                            result = "知识库检索出错：%s" % str(e)[:160]
                    else:
                        result = "知识库模块不可用。"
                elif fn == "kb_save":
                    if _kb:
                        try:
                            _p, _msg = _kb.kb_save(args, session_id=str(sid or ""))
                            result = _msg
                        except Exception as e:
                            result = "案例沉淀出错：%s" % str(e)[:160]
                    else:
                        result = "知识库模块不可用。"
                elif fn == "list_skills":
                    if _skills:
                        try:
                            kw = (args.get("keyword") or "").strip().lower()
                            rows = _skills.export_meta()
                            if kw:
                                rows = [r for r in rows if kw in (r["id"] + r["name"] + r["category"]
                                                                  + ",".join(r["triggers"])).lower()]
                            if not rows:
                                result = ("技能库里没有匹配「%s」的技能，可用 list_skills 不带参数看全部。"
                                          % args.get("keyword"))
                            else:
                                _ls = ["【运维技能库：共 %d 个技能%s】"
                                       % (len(rows), ("（已按「%s」过滤）" % args.get("keyword")) if kw else "")]
                                for r in rows:
                                    _ls.append("- %s（%s，id=%s，优先级%g）%s%s" % (
                                        r["name"], r["category"], r["id"], r["priority"],
                                        ("：" + r["summary"]) if r["summary"] else "",
                                        (" ｜触发：" + "/".join(r["triggers"][:6])) if r["triggers"] else ""))
                                _ls.append("与当前问题匹配的技能已自动展开；需要其它技能规程用 load_skill(id)。")
                                result = "\n".join(_ls)
                        except Exception as e:
                            result = "技能库列举出错：%s" % str(e)[:160]
                    else:
                        result = "技能库模块不可用。"
                elif fn == "load_skill":
                    if _skills:
                        try:
                            sk = _skills.get_skill(args.get("id") or "")
                            if not sk:
                                result = ("未找到技能「%s」。先用 list_skills 查看可用技能。"
                                          % args.get("id"))
                            else:
                                result = ("【技能】%s（%s，id=%s）\n%s"
                                          % (sk["name"], sk["category"], sk["id"], sk["body"]))
                        except Exception as e:
                            result = "技能加载出错：%s" % str(e)[:160]
                    else:
                        result = "技能库模块不可用。"
                elif fn == "skill_save":
                    if _skills:
                        try:
                            _p, _msg = _skills.skill_save(args)
                            result = _msg
                        except Exception as e:
                            result = "技能沉淀出错：%s" % str(e)[:160]
                    else:
                        result = "技能库模块不可用。"
                else:
                    result = "未知工具: " + fn
                if fn in ("read_upload", "read_local_file", "load_report"):
                    _rn = str(args.get("filename") or args.get("path") or "").strip()
                    if _rn and _rn != "*":
                        _ledger_read(session, _rn)
                if _tc0 is not None:
                    _ms = int((time.perf_counter() - _tc0) * 1000)
                    _TRACER.event(tid, "tool_%s" % fn, ms=_ms, args=args,
                                  result_len=len(str(result or "")),
                                  level="warn" if _ms >= 15000 else "info")
                return fn, args, result

            # ---- 同轮多工具并行执行（v2.29）：模型常一次点 collect + kb_search + 只读命令，
            #      串行执行等待时间线性叠加。全部工具均为只读或登记型（写操作只登记不执行），
            #      并行安全；共享状态（ledger/cache/emit）已各自加锁。
            try:
                with concurrent.futures.ThreadPoolExecutor(max_workers=4) as _pool:
                    _tres = list(_pool.map(_run_tc, tool_calls))
            except Exception as _pe:   # 兜底：并行框架异常时整轮标记失败文本，不让请求 500
                _tres = [(((t.get("function") or {}).get("name") or "?"), {},
                          "工具并行执行异常：%s" % str(_pe)[:200]) for t in tool_calls]
            for _k, (_fn, _args, result) in enumerate(_tres):
                tc = tool_calls[_k] if _k < len(tool_calls) else {}
                fn, args = _fn, _args
                ck = (fn, json.dumps(args, sort_keys=True, ensure_ascii=False))
                if seen_calls.get(ck):
                    result += ("\n\n【系统提示】你用完全相同的参数重复调用了 %s（第 %d 次），"
                               "返回结果与上次完全相同。请立刻换策略：read_upload 请明确传 filename"
                               "（或传 \"*\" 一次读全部），不要再用空参数重复调用。" % (fn, seen_calls[ck] + 1))
                seen_calls[ck] = seen_calls.get(ck, 0) + 1
                if fn in ("read_upload", "read_local_file"):
                    if budget["used"] > budget["cap"]:
                        result += ("\n\n【上下文预算已满】本轮累计读取 %d 字符，已达上限 %d。"
                                   "请立即基于已读到的数据给出结论，并明确列出未覆盖的部分；"
                                   "如需继续查证请让用户发起新一轮对话。" % (budget["used"], budget["cap"]))
                    elif budget["used"] > budget["cap"] * 0.75:
                        result += ("\n\n【上下文预算提醒】本轮累计读取 %d 字符（上限 %d），请优先用 path/search "
                                   "精准取数，不要通读全文。" % (budget["used"], budget["cap"]))
                if round_no >= 3 and _k == len(_tres) - 1:
                    result += ("\n\n【收敛提示】本次问答已进行到第 %d 轮工具调用。除非出现明确新疑点，"
                               "请基于现有证据直接给出结论，不要继续常规采集。" % round_no)
                if fn == "run_readonly_command":
                    ok = not result.startswith("【拒绝执行】")
                    steps.append({"type": "tool", "name": fn, "args": args,
                                  "result": truncate(result, 3000), "allowed": ok})
                else:
                    if fn in ("load_report", "read_upload", "read_local_file"):
                        head = (result.split("\n") or [""])[0].strip()
                        label = head[:60] if head.startswith("【") else ("(已读取，长度 %d 字符)" % len(result))
                    elif fn == "list_skills":
                        label = (result.split("\n") or [""])[0].strip()[:60]
                    elif fn == "load_skill":
                        label = "已加载技能规程（%d 字符）" % len(result)
                    elif fn == "skill_save":
                        label = (result.split("\n") or [""])[0].strip()[:60]
                    elif fn == "collect":
                        _tl = args.get("targets") or args.get("scope") or "auto"
                        if "缓存复用（本次 0 秒）" in str(result) or "缓存复用：" in str(result):
                            label = ("采集完成（部分缓存复用）：%s" % _tl
                                     if "本次仅补采" in str(result)
                                     else "缓存复用（0 秒）：%s" % _tl)
                        else:
                            label = "采集完成：%s" % _tl
                    elif fn == "run_write_command":
                        if result.startswith("【自动执行】"):
                            label = "同类写操作免确认，已自动执行"
                        else:
                            label = ("写操作被拒绝" if result.startswith("【拒绝执行】")
                                     else "已提交确认（待用户批准）")
                    else:
                        label = "(采集完成)"
                    steps.append({"type": "tool", "name": fn, "args": args,
                                  "result": label, "detail": truncate(result, 2000)})
                messages.append({"role": "tool", "tool_call_id": tc.get("id", ""),
                                 "content": result})
                _round_tool_idx.append(len(messages) - 1)
                if emit is not None:
                    emit({"type": "step", "step": steps[-1],
                          "tcid": tc.get("id") or ""})
            tool_idx_rounds.append(_round_tool_idx)
            round_no += 1
            if emit is not None:
                # v2.40 中间进展回显：本轮取证已结束，告诉用户「在推进」而不是继续干等
                _names = []
                for _x in (steps[-len(tool_calls):] if tool_calls else []):
                    _nm = {"collect": "数据采集", "run_readonly_command": "只读命令",
                           "kb_search": "知识检索", "read_upload": "读取附件",
                           "read_local_file": "读取文件", "load_report": "读取报告",
                           "load_skill": "加载技能", "run_write_command": "提交写操作"}.get(
                               _x.get("name"), _x.get("name") or "工具")
                    if _nm not in _names:
                        _names.append(_nm)
                emit({"type": "progress", "round": round_no, "phase": "thinking",
                      "text": "第 %d 轮取证完成（%s），模型正在综合分析…" % (
                          round_no, "、".join(_names) or "工具"),
                      "eta_ms": 20000, "kind": "model",
                      "why": "模型正在阅读取证结果并决定下一步；若还需补采会继续提示"})
            # ---- 旧轮工具结果压缩（v2.29）：只压缩更早轮次，最近一轮保留全文 ----
            _keep = int(cfg.get("tool_result_keep_chars") or 0)
            if _keep > 0 and len(tool_idx_rounds) > 1:
                for _ti in [i for _idxs in tool_idx_rounds[:-1] for i in _idxs]:
                    if _ti in _squashed:
                        continue
                    _nt, _did = _squash_tool_content(messages[_ti].get("content"), _keep)
                    if _did:
                        messages[_ti]["content"] = _nt
                        _squashed.add(_ti)
            if pending_steps:
                action = register_pending_steps(pending_steps, sid, cfg)
                if usage["prompt"] or usage["completion"]:
                    _us = {"type": "usage", "prompt_tokens": usage["prompt"],
                           "completion_tokens": usage["completion"]}
                    steps.append(_us)
                    if emit is not None:
                        emit({"type": "step", "step": _us})
                _cmds = "\n".join("%d. $ %s" % (i + 1, s["command"])
                                  for i, s in enumerate(pending_steps))
                return {"steps": steps, "confirm": action,
                        "reply": ("⏸ 已提交 %d 项写操作等待确认（已合并为一张确认卡片）：\n%s\n\n"
                                  "请在下方确认卡片中点「批准执行」或「拒绝」，"
                                  "批准后我会按顺序自动执行并继续。"
                                  % (len(pending_steps), _cmds))}
            continue
        reply = msg.get("content") or "(模型未返回内容)"
        break
    else:
        reply = "已达单轮最大推理步数（%d 步），先给阶段性结论；如需继续请再追问。" % int(cfg.get("max_rounds", 16))
    if usage["prompt"] or usage["completion"]:
        _us = {"type": "usage", "prompt_tokens": usage["prompt"],
               "completion_tokens": usage["completion"]}
        steps.append(_us)
        if emit is not None:
            emit({"type": "step", "step": _us})
    if vision_note:
        reply = vision_note + reply
    return {"steps": steps, "reply": reply}

# ---------------------------------------------------------------- HTTP
# ---------------------------------------------------------------- 远程采集包（v2.32）
# 需求：局域网内任何电脑/服务器打开 web 页面后，被检测的应是访客自己的机器而不是服务宿主机。
# 浏览器无法在访客机上执行采集 → 由服务端动态打包「采集器 + 回传配置」：
# 访客下载 zip → 拿到目标机双击运行 → 只读采集 → curl/Invoke-RestMethod 自动回传 →
# 证据落进发起下载的那个任务，AI 分析照常（采集工具自动隐藏，走上传证据路径）。
# 安全：包内含 LAN 访问口令（X-Auth-Token），仅限授权用户下载；README 里注明勿外传。

_WIN_COLLECT_PS = r"""# OpsAgent 远程采集回传脚本（Windows）——只读采集 + 自动回传，无安装、无驻留
$ErrorActionPreference = 'Continue'
$base = '__BASE__'
$sid  = '__SID__'
$tok  = '__TOKEN__'
Write-Host '====== OpsAgent 只读采集（约 1 分钟，请勿关闭本窗口） ======'
try {
    & (Join-Path $PSScriptRoot 'DiagKit.ps1') -TopN 20
} catch {
    Write-Host ('采集脚本执行异常：' + $_.Exception.Message)
}
$dir = Join-Path $PSScriptRoot 'Reports'
if (-not (Test-Path -LiteralPath $dir)) { $dir = $PSScriptRoot }
$files = @(Get-ChildItem -LiteralPath $dir -File -ErrorAction SilentlyContinue |
    Where-Object { $_.Extension -match '^\.(json|html|txt|csv)$' } |
    Sort-Object LastWriteTime -Descending | Select-Object -First 12)
if (-not $files.Count) { Write-Host '未找到采集产物，回传跳过。'; Read-Host '按回车退出'; exit 1 }
$okN = 0
foreach ($f in $files) {
    $u = '{0}/api/upload-raw?sid={1}&filename={2}' -f $base, $sid,
         [Uri]::EscapeDataString($f.Name)
    try {
        Invoke-RestMethod -Uri $u -Method Post -Headers @{ 'X-Auth-Token' = $tok } `
            -Body ([IO.File]::ReadAllBytes($f.FullName)) -TimeoutSec 120 | Out-Null
        Write-Host ('  回传成功 ' + $f.Name)
        $okN++
    } catch {
        Write-Host ('  回传失败 ' + $f.Name + ' ：' + $_.Exception.Message)
    }
}
Write-Host ('====== 完成：成功回传 ' + $okN + '/' + $files.Count + ' 个文件 ======')
Write-Host '回到网页（发起下载的那台机器）即可继续 AI 分析。'
Read-Host '按回车退出'
"""

_WIN_RUN_CMD = """@echo off
rem OpsAgent collector: run readonly collection and upload back. Do NOT distribute.
cd /d %~dp0
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0collect-upload.ps1"
"""

_LINUX_COLLECT_SH = r"""#!/bin/sh
# OpsAgent 远程采集（Linux）——只读采集，输出 reports/ 下 JSON 与 TXT
OUT=reports
mkdir -p "$OUT"
J="$OUT/linux-report.json"
T="$OUT/linux-report.txt"
: > "$T"
add() {  # add <json键> <说明> <命令...>
    key="$1"; desc="$2"; shift 2
    echo "### $desc" >> "$T"
    out=$("$@" 2>/dev/null | head -c 8000)
    echo "$out" >> "$T"; echo "" >> "$T"
    printf '"%s": %s,\n' "$key" "\"$(echo "$out" | sed 's/"/\\"/g' | tr '\n' ' ' | sed 's/ $//')\"" >> "$J.tmp"
}
echo '{' > "$J"
add host    "主机与系统"  sh -c 'hostname; uname -r; cat /etc/os-release 2>/dev/null | head -3; uptime'
add cpu     "CPU 与内存"  sh -c 'nproc; grep -m1 "model name" /proc/cpuinfo; free -m 2>/dev/null | head -3; cat /proc/loadavg'
add disk    "磁盘与挂载"  sh -c 'df -hP 2>/dev/null | head -20; lsblk 2>/dev/null | head -25'
add procs   "资源占用 Top 进程" sh -c 'ps aux --sort=-%mem 2>/dev/null | head -15'
add services "失败/异常服务"  sh -c 'systemctl --failed --no-pager 2>/dev/null | head -20'
add network "网络"        sh -c 'ip -br addr 2>/dev/null; ip route 2>/dev/null | head -5; ss -s 2>/dev/null | head -4'
add journal "系统日志错误(journalctl)" sh -c 'journalctl -p err -n 40 --no-pager 2>/dev/null | tail -40'
add dmesg   "内核消息(dmesg 尾部)" sh -c 'dmesg 2>/dev/null | tail -40'
add syslog  "syslog/messages 尾部" sh -c 'tail -40 /var/log/syslog 2>/dev/null || tail -40 /var/log/messages 2>/dev/null'
add cron    "定时任务"    sh -c 'ls -la /etc/cron.d /etc/cron.daily 2>/dev/null | head -20; crontab -l 2>/dev/null | head -15'
sed -i '$ s/,$//' "$J.tmp" 2>/dev/null
printf '}\n' >> "$J.tmp"
mv "$J.tmp" "$J"
echo "====== 采集完成：$J / $T ======"
"""

_LINUX_RUN_SH = """#!/bin/sh
# OpsAgent Linux 采集回传：先采集，再用 curl 把产物回传到服务（包内含访问口令，勿外传）
cd "$(dirname "$0")" || exit 1
BASE='__BASE__'
SID='__SID__'
TOK='__TOKEN__'
sh collect-linux.sh || exit 1
ok=0; n=0
for f in reports/*; do
    [ -f "$f" ] || continue
    n=$((n+1))
    if curl -sf -m 120 -H "X-Auth-Token: $TOK" \\
        --data-binary @"$f" \\
        "$BASE/api/upload-raw?sid=$SID&filename=$(basename "$f")" >/dev/null; then
        echo "  回传成功 $f"; ok=$((ok+1))
    else
        echo "  回传失败 $f"
    fi
done
echo "====== 完成：成功回传 $ok/$n 个文件 ======"
echo "回到网页（发起下载的那台机器）即可继续 AI 分析。"
"""

_COLLECTOR_README = """OpsAgent 远程采集包（{kind}）
========================================
用途：在「要被检测的那台机器」上运行本包，只读采集后自动回传到发起下载的 OpsAgent 任务。

用法：
  {usage}
回传完成后，回到网页（发起下载的那台机器）继续 AI 分析即可；
证据与报告已自动进入你的任务，无需手动上传。

注意：
- 全程只读，不安装任何服务，不修改系统配置。
- 本包内含内网访问口令（用于回传鉴权），请勿转给无关人员。
- 回传目标：{base}（任务 {sid}）
"""

def build_collector_zip(kind, sid, base_url, cfg):
    """生成远程采集包 zip 字节串，返回 (zip_bytes, sid)。
    sid 为空则新建一个（响应头 X-New-Sid 回给前端绑定当前任务）。"""
    import io as _io
    import zipfile as _zf
    sid = re.sub(r"[^a-zA-Z0-9_\-]", "", sid or "")[:40] or new_session_id()
    base = (base_url or "").rstrip("/")
    tok = LAN_AUTH.get("token") or ""
    buf = _io.BytesIO()
    zf = _zf.ZipFile(buf, "w", _zf.ZIP_DEFLATED)
    try:
        if kind == "linux":
            zf.writestr("collect-linux.sh", _LINUX_COLLECT_SH.encode("utf-8"))
            zf.writestr("collect-and-send.sh",
                        (_LINUX_RUN_SH.replace("__BASE__", base)
                                      .replace("__SID__", sid)
                                      .replace("__TOKEN__", tok)).encode("utf-8"))
            zf.writestr("README.txt", _COLLECTOR_README.format(
                kind="Linux", usage="解压后在目录里执行：sh collect-and-send.sh（需 root 或 sudo 视采集项而定）",
                base=base, sid=sid).encode("utf-8"))
        else:
            dk = resolve_diagkit(cfg)
            missing = []
            for name in ("DiagKit.ps1", "Probes.ps1"):
                p = os.path.join(dk, name)
                if os.path.isfile(p):
                    with open(p, "rb") as f:
                        zf.writestr(name, f.read())
                else:
                    missing.append(name)
            if missing:
                raise RuntimeError("采集器脚本缺失：" + ",".join(missing))
            # PS1 必须带 UTF-8 BOM，否则 Windows PowerShell 5.1 按 ANSI 读会乱码
            ps1 = (_WIN_COLLECT_PS.replace("__BASE__", base)
                                  .replace("__SID__", sid)
                                  .replace("__TOKEN__", tok)).encode("utf-8-sig")
            zf.writestr("collect-upload.ps1", ps1)
            zf.writestr("collect-and-send.cmd", _WIN_RUN_CMD.encode("gbk"))
            zf.writestr("README.txt", _COLLECTOR_README.format(
                kind="Windows", usage="解压后双击 collect-and-send.cmd，跑完窗口会显示回传结果",
                base=base, sid=sid).encode("utf-8"))
    finally:
        zf.close()
    return buf.getvalue(), sid


def do_upload(sid, fname, data, sliced=False):
    """把一份已解码的上传文件落盘并解析（桌面端 /api/upload 与手机端 /m/*/upload 共用）。
    返回 (entry, note)。调用方负责校验 sid 合法性与大小上限。
    """
    with SESSION_LOCK:
        ensure_session_dirs()
        saved = sid + "__" + fname
        # 同名文件不互相覆盖
        n = 2
        base, ext = os.path.splitext(fname)
        while os.path.isfile(os.path.join(UPLOADS_DIR, saved)):
            saved = "%s__%s(%d)%s" % (sid, base, n, ext)
            n += 1
        with open(os.path.join(UPLOADS_DIR, saved), "wb") as f:
            f.write(data)
        # 图片：不做证据解析，直接作为多模态输入（AI 可直接查看）
        is_img = os.path.splitext(fname)[1].lower() in IMG_EXTS
        ing = {}
        if is_img:
            ing = {"kind": "image", "kind_label": "图片",
                   "brief": "图片，将作为对话的一部分供 AI 查看"}
        elif _ingest:
            cfg = load_config()
            cfg_sym = dict(cfg)
            cfg_sym["symbol_cache_dir"] = resolve_symbol_cache(cfg)
            try:
                ing = _ingest.ingest(os.path.join(UPLOADS_DIR, saved), fname,
                                     UPLOADS_DIR, saved, cfg_sym)
            except TypeError:
                ing = _ingest.ingest(os.path.join(UPLOADS_DIR, saved), fname, UPLOADS_DIR, saved)
            except Exception as e:
                ing = {"kind": "unknown", "kind_label": "未知", "norm": "", "norm_kind": "text",
                       "brief": "解析失败（%s），将按纯文本处理" % str(e)[:120], "note": ""}
            if ing.get("sym_pending"):
                _start_sym_worker(saved, cfg_sym)
        entry = {"filename": fname, "saved": saved, "size": len(data), "time": _now(),
                 "kind": ing.get("kind", ""), "kind_label": ing.get("kind_label", ""),
                 "norm": ing.get("norm", ""), "norm_kind": ing.get("norm_kind", "text"),
                 "brief": ing.get("brief", ""), "meta": ing.get("meta", {}),
                 "sliced": bool(sliced)}
        s = load_session(sid)
        s["uploads"].append(entry)
        if not s["title"]:
            s["title"] = (entry["kind_label"] or "证据") + " · " + fname[:16]
        parts = ["[已上传证据文件：%s（%s，%d KB）" % (fname, entry["kind_label"] or "未知类型", entry["size"] // 1024)]
        if entry["sliced"]:
            parts.append("，⚠ 客户端已按上限截取，仅含文件前段")
        parts.append("。\n解析结果：%s。\n请用 read_upload 读取解析后的内容再下结论；"
                     "这是现场/员工机器的证据，不要调用 collect_diagnostics 或 "
                     "run_readonly_command 去采集你这台分析机。]" % (entry["brief"] or "已完成解析"))
        if ing.get("note"):
            parts.append("\n" + ing["note"])
        content_text = None
        if entry["kind"] == "json":
            if _ingest:
                content_text, _e = _ingest.decode_text(data)
            else:
                content_text = data.decode("utf-8", "replace")
        if content_text and len(content_text) > READ_CHUNK_DEFAULT:
            try:
                outline = "\n".join(_json_outline_lines(json.loads(content_text), max_lines=120))
                parts.append("\n【报告较大：%d 字符，read_upload 会先给摘要再分段。结构大纲预读如下】\n%s"
                             % (len(content_text), outline))
            except Exception:
                pass
        note = "".join(parts)
        if is_img:
            note = ("[用户发来一张图片：%s（%d KB）。图片已随本条消息提供，请直接结合图片内容分析；"
                    "若你看不到图片，请告知用户当前模型不支持视觉输入。]" % (fname, entry["size"] // 1024))
            s["history"].append({"role": "user", "content": note, "imgs": [saved]})
            s["log"].append({"type": "msg", "role": "user", "text": "（发来图片：%s）" % fname,
                             "imgs": [saved]})
        else:
            s["history"].append({"role": "user", "content": note})
        s["log"].append({"type": "upload", "name": fname, "size": entry["size"],
                         "time": entry["time"], "kind_label": entry["kind_label"],
                         "brief": entry["brief"], "sliced": entry["sliced"]})
        save_session(s)
        return entry, note


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        # 允许 file:// 双击打开的页面也能访问本服务（API_BASE 回退场景）
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        # 界面与 API 均为动态内容，禁缓存，保证升级后 UI 立即生效
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(data)
        except Exception:
            pass

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _json_body(self):
        try:
            n = int(self.headers.get("Content-Length", 0))
            return json.loads(self.rfile.read(n).decode("utf-8"))
        except Exception:
            return {}

    def do_GET(self):
        if not _lan_gate_check(self):
            return
        path_only = self.path.split("?")[0]
        if path_only == "/auth":
            # 无头局域网模式：凭 ?t=<口令> 换 HttpOnly Cookie（前端零改动）
            if not LAN_AUTH.get("enabled"):
                self._send(200, "LAN auth not enabled", "text/plain; charset=utf-8")
                return
            if time.time() < LAN_AUTH.get("lock_until", 0):
                self._send(429, json.dumps(
                    {"error": "口令错误次数过多，请 60 秒后再试"}, ensure_ascii=False))
                return
            q = urllib.parse.urlparse(self.path).query
            t = ""
            for kv in q.split("&"):
                if kv.startswith("t="):
                    t = urllib.parse.unquote(kv[2:])
            if t and t == LAN_AUTH["token"]:
                cookie = "opstoken=%s; HttpOnly; Path=/; Max-Age=86400" % LAN_AUTH["token"]
                self.send_response(302)
                self.send_header("Location", "/")
                self.send_header("Set-Cookie", cookie)
                self.send_header("Content-Length", "0")
                self.end_headers()
            else:
                LAN_AUTH["fails"] = LAN_AUTH.get("fails", 0) + 1
                if LAN_AUTH["fails"] >= 5:
                    LAN_AUTH["fails"] = 0
                    LAN_AUTH["lock_until"] = time.time() + 60
                self._send(401, json.dumps(
                    {"error": "口令无效或缺失：请使用控制台打印的完整地址（含 ?t=口令）"},
                    ensure_ascii=False))
            return
        if self.path.startswith("/api/collector"):
            # v2.32 远程采集包：动态打包（DiagKit 脚本 + 回传配置），下载即用。
            # 被检测机器在访客侧跑一次采集并自动回传，证据进当前任务，AI 分析照常。
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            kind = ((q.get("kind") or ["win"])[0] or "win").lower()
            if kind not in ("win", "linux"):
                kind = "win"
            sid_req = (q.get("sid") or [""])[0]
            host = self.headers.get("Host") or ""
            base = ("http://" + host) if host else ""
            if not base:
                self._send(500, json.dumps({"error": "无法确定服务地址（缺 Host 头）"},
                                           ensure_ascii=False))
                return
            try:
                zdata, sid2 = build_collector_zip(kind, sid_req, base, load_config())
            except Exception as e:
                self._send(500, json.dumps({"error": "采集包生成失败：%s" % str(e)[:200]},
                                           ensure_ascii=False))
                return
            fname = "opsagent-collector-%s.zip" % kind
            self.send_response(200)
            self.send_header("Content-Type", "application/zip")
            self.send_header("Content-Length", str(len(zdata)))
            self.send_header("Content-Disposition", 'attachment; filename="%s"' % fname)
            self.send_header("X-New-Sid", sid2)
            self.end_headers()
            self.wfile.write(zdata)
        elif path_only in ("/", "/index.html"):
            # 旧内核（IE/Trident，或 Win7 上被 IE 打开）自动切到 ES5 兼容页：
            # 现代页依赖 CSS 变量/箭头函数/async，IE 下会排版崩且脚本整段不执行。
            ua = (self.headers.get("User-Agent") or "").lower()
            is_old = ("msie " in ua) or ("trident/" in ua) or ("edge/" in ua and "chrome" not in ua)
            force_modern = "modern=1" in (self.path.split("?")[1] if "?" in self.path else "")
            page = "index.html" if (force_modern or not is_old) else "legacy.html"
            fp = os.path.join(BASE_DIR, page)
            if not os.path.isfile(fp):          # 兼容页缺失时回退现代页（至少不是 500）
                fp = os.path.join(BASE_DIR, "index.html")
            try:
                with open(fp, "rb") as f:
                    self._send(200, f.read(), "text/html; charset=utf-8")
            except Exception:
                self._send(500, "界面文件缺失（index.html/legacy.html）")
        elif path_only == "/legacy.html":
            try:
                with open(os.path.join(BASE_DIR, "legacy.html"), "rb") as f:
                    self._send(200, f.read(), "text/html; charset=utf-8")
            except Exception:
                self._send(500, "legacy.html 缺失")
        elif path_only == "/diag.html":
            # v2.33 运行诊断台：卡点排行 + 自我优化度量（独立页，不动主界面）
            try:
                with open(os.path.join(BASE_DIR, "diag.html"), "rb") as f:
                    self._send(200, f.read(), "text/html; charset=utf-8")
            except Exception:
                self._send(404, "diag.html 缺失（请随 exe 一起部署）")
        elif self.path == "/api/config":
            cfg = load_config()
            masked = dict(cfg)
            # 密钥类：只回掩码 + 是否已设置，避免设置界面把口令明文渲染进 DOM
            masked["hasKey"] = bool(cfg.get("apikey"))
            masked["apikey"] = mask_secret(cfg.get("apikey"))
            masked["has_lan_token"] = bool(cfg.get("lan_token"))
            masked["lan_token"] = mask_secret(cfg.get("lan_token"))
            masked["is_admin"] = IS_ADMIN      # 前端据此在写操作卡片上提示 UAC 行为
            masked["schema"] = config_schema_payload()   # 设置面板字段表（前端据此渲染全部配置）
            masked["restart_keys"] = [f["key"] for f in CONFIG_FIELDS if f.get("restart")]
            self._send(200, json.dumps(masked, ensure_ascii=False))
        elif self.path.startswith("/api/admin"):
            # 管理员调试模式状态（前端常驻标识；只暴露状态，不暴露暗语与校验细节）
            q = urllib.parse.parse_qs(self.path.split("?", 1)[1]) if "?" in self.path else {}
            sid = (q.get("sid") or [""])[0]
            cfg = load_config()
            st = admin_mode_status(load_session(sid) if sid else {}, cfg)
            st["feature"] = bool(cfg.get("admin_debug_mode", True))
            st["identity"] = _admin_identity()[1]
            self._send(200, json.dumps(st, ensure_ascii=False))
        elif self.path.startswith("/api/skills"):
            if not _skills:
                self._send(200, json.dumps({"skills": [], "stats": {}, "enabled": False},
                                           ensure_ascii=False))
            else:
                try:
                    self._send(200, json.dumps({"skills": _skills.export_meta(),
                                                "stats": _skills.stats(),
                                                "enabled": bool(load_config().get("enable_skills", True))},
                                               ensure_ascii=False))
                except Exception as e:
                    self._send(500, json.dumps({"error": "技能库读取失败：%s" % str(e)},
                                               ensure_ascii=False))
        elif self.path == "/api/sessions":
            ensure_session_dirs()
            out = []
            try:
                for fn in os.listdir(SESSIONS_DIR):
                    if fn.endswith(".json"):
                        s = load_session(fn[:-5])
                        if s.get("history") or s.get("uploads") or s.get("title"):
                            out.append(session_brief(s))
            except Exception:
                pass
            out.sort(key=lambda x: x.get("updated", ""), reverse=True)
            self._send(200, json.dumps({"sessions": out}, ensure_ascii=False))
        elif self.path.startswith("/api/session"):
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            sid = (q.get("id") or [""])[0]
            p = _session_path(sid)
            if not p or not os.path.isfile(p):
                self._send(404, json.dumps({"error": "任务不存在"}, ensure_ascii=False))
                return
            s = load_session(sid)
            self._send(200, json.dumps(s, ensure_ascii=False))
        elif self.path == "/api/reports":
            # 检测报告列表：DiagKit Reports 目录下的 html/json/md/csv，按时间倒序
            cfg = load_config()
            rep = os.path.join(resolve_diagkit(cfg), "Reports")
            try:
                names = os.listdir(rep)
            except FileNotFoundError:
                self._send(200, json.dumps({"dir": rep, "reports": []}, ensure_ascii=False))
                return
            items = []
            for n in names:
                p = os.path.join(rep, n)
                if not os.path.isfile(p) or n.startswith("."):
                    continue
                ext = os.path.splitext(n)[1].lower()
                if ext not in (".html", ".json", ".md", ".csv"):
                    continue
                # md 只认 AI-BRIEF / AI-ANSWER 产物，避免把说明文档当报告
                if ext == ".md" and not (n.startswith("AI-BRIEF") or n.startswith("AI-ANSWER")):
                    continue
                # html 报告是 <主机名>_<时间戳>.html；json 同名配对 + PROBE_ 前缀
                if ext == ".json" and not (n.startswith("PROBE_") or
                                           re.match(r"^.+_\d{8}_\d{6}\.json$", n)):
                    continue
                kind = ("检测报告" if ext == ".html" else
                        "横向汇总" if n == "fleet-summary.csv" else
                        "点采数据" if n.startswith("PROBE_") else
                        "AI 结论" if n.startswith("AI-ANSWER") else
                        "AI 简报" if n.startswith("AI-BRIEF") else
                        "原始数据")
                try:
                    st = os.stat(p)
                    items.append({"filename": n, "kind": kind,
                                  "size": st.st_size, "mtime": int(st.st_mtime)})
                except OSError:
                    continue
            items.sort(key=lambda x: -x["mtime"])
            self._send(200, json.dumps({"dir": rep, "reports": items}, ensure_ascii=False))
        elif self.path.startswith("/api/report-file"):
            # 只读报告内容服务（防穿越：仅取 basename，且必须落在 Reports 目录内）
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            base = os.path.basename((q.get("name") or [""])[0])
            ext = os.path.splitext(base)[1].lower()
            if not base or ext not in (".html", ".json", ".md", ".csv"):
                self._send(400, json.dumps({"error": "不支持的报告类型"}, ensure_ascii=False))
                return
            cfg = load_config()
            rep = os.path.join(resolve_diagkit(cfg), "Reports")
            p = os.path.join(rep, base)
            if not os.path.isfile(p):
                self._send(404, json.dumps({"error": "报告不存在或已被清理"}, ensure_ascii=False))
                return
            mime = "text/html; charset=utf-8" if ext == ".html" else \
                   "text/csv; charset=utf-8" if ext == ".csv" else "text/plain; charset=utf-8"
            try:
                with open(p, "rb") as f:
                    self._send(200, f.read(), mime)
            except Exception as e:
                self._send(500, json.dumps({"error": str(e)}, ensure_ascii=False))
        elif self.path == "/api/health":
            # 现场自检：界面顶部状态条用（主机名/盘符/采集脚本/报告目录/模型网络）
            try:
                self._send(200, json.dumps(env_health(load_config()), ensure_ascii=False))
            except Exception as e:
                self._send(500, json.dumps({"error": str(e)[:200]}, ensure_ascii=False))
        elif self.path.startswith("/api/tls-check"):
            # TLS 拦截诊断（v2.29b）：连模型接口（或 ?url= 指定站点）取回服务端证书的
            # 签发者/有效期 + 系统库与 certifi 双上下文校验结果——一眼看出被谁拦截。
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            url = (q.get("url") or [""])[0].strip() or (load_config().get("endpoint") or "")
            if not url:
                self._send(400, json.dumps({"error": "data\\config.json 未配置 endpoint，请用 ?url=https://... 指定"}, ensure_ascii=False))
                return
            try:
                import stackwalk as _sw
                self._send(200, json.dumps(_sw.tls_probe_endpoint(url), ensure_ascii=False))
            except Exception as e:
                self._send(500, json.dumps({"error": str(e)[:200]}, ensure_ascii=False))
        elif path_only == "/api/trace":
            # v2.33 运行诊断：最近请求 trace + 各阶段耗时排行（卡点定位）。
            # ?limit=200 限量；?trace=trxxx 只看单请求。日志旁路，失败返回空不报错。
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            try:
                limit = max(1, min(int((q.get("limit") or ["200"])[0]), 2000))
            except Exception:
                limit = 200
            only = (q.get("trace") or [""])[0]
            recs = _TRACER.read(limit=limit) if _TRACER else []
            self._send(200, json.dumps({
                "enabled": bool(_TRACER and _TRACER.enabled),
                "log_path": os.path.join(BASE_DIR, "data", "opsagent.log"),
                "records": recs,
                "bottlenecks": _trace.summarize(recs, trace_id=only or None) if _trace else {},
            }, ensure_ascii=False))
        elif self.path == "/api/insights":
            # v2.33 自我优化度量：从会话与日志算质量信号 + 沉淀候选（只读，不自动写知识库）
            try:
                self._send(200, json.dumps(build_insights(), ensure_ascii=False))
            except Exception as e:
                self._send(500, json.dumps({"error": str(e)[:200]}, ensure_ascii=False))
        elif self.path == "/api/stop":
            # 打断当前任务：置位全局事件，agent 循环在下一个轮次/工具边界停下。
            # 没有任务在跑时置位无害——下一个任务开始时会先 clear。
            STOP_EVENT.set()
            self._send(200, json.dumps({"ok": True, "message": "已请求停止当前任务"},
                                       ensure_ascii=False))
        elif self.path.startswith("/api/file"):
            # 只读图片服务：仅供前端渲染用户上传的图片（防穿越，仅限 uploads 下图片扩展名）
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            base = os.path.basename((q.get("name") or [""])[0])
            if not base or os.path.splitext(base)[1].lower() not in IMG_EXTS:
                self._send(400, json.dumps({"error": "仅支持图片文件"}, ensure_ascii=False))
                return
            p = os.path.join(UPLOADS_DIR, base)
            if not os.path.isfile(p):
                self._send(404, json.dumps({"error": "文件不存在"}, ensure_ascii=False))
                return
            try:
                with open(p, "rb") as f:
                    self._send(200, f.read(), _img_mime(base))
            except Exception as e:
                self._send(500, json.dumps({"error": str(e)}, ensure_ascii=False))
        else:
            self._send(404, json.dumps({"error": "not found"}, ensure_ascii=False))

    def _chat_stream(self, cfg, message, sid):
        """流式版 /api/chat（SSE）：请求带 stream:true 时启用。

        事件协议：delta(回答增量) → step(工具步骤) / tool_round(清预览) →
        done(reply+confirm+steps 全量兜底) / error。客户端断连后推理继续跑完并入库。"""
        self.close_connection = True
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()
        except Exception:
            return
        dead = [False]
        _emit_lock = threading.Lock()   # v2.29 并行工具执行：多线程同时 emit 会交错写 socket

        def emit(ev):
            if dead[0]:
                return
            try:
                with _emit_lock:
                    self.wfile.write(("data: " + json.dumps(ev, ensure_ascii=False)
                                      + "\n\n").encode("utf-8"))
                    self.wfile.flush()
            except Exception:
                dead[0] = True    # 客户端断连：推理继续跑完并入库，只是不再发送

        _tid = _TRACER.new_trace("chat_stream", sid, message[:80]) if _TRACER else None
        _t_req = time.perf_counter()
        with SESSION_LOCK:
            STOP_EVENT.clear()      # 新任务开始，清掉无人消费的旧打断请求
            s = load_session(sid)
            if not s["title"]:
                s["title"] = message[:24]
            s["history"].append({"role": "user", "content": message})
            s["log"].append({"type": "msg", "role": "user", "text": message})
            result = None
            err = None
            try:
                result = run_agent_loop(cfg, s["history"], s.get("uploads"),
                                        sid=sid, session=s, emit=emit, tid=_tid)
            except RuntimeError as e:
                err = str(e)
            except Exception as e:
                err = "代理内部错误：%s" % str(e)
            if err:
                if _tid and _TRACER:
                    _TRACER.event(_tid, "request_error", error=err)
                    _TRACER.finish(_tid, ok=False, ms=int((time.perf_counter() - _t_req) * 1000))
                save_session(s)   # 用户消息已入库，下次进来还在
                emit({"type": "error", "error": err, "id": s["id"]})
                return
            s["history"].append({"role": "assistant", "content": result["reply"]})
            s["log"].append({"type": "steps", "items": result["steps"]})
            s["log"].append({"type": "msg", "role": "assistant", "text": result["reply"]})
            if result.get("confirm"):
                s["log"].append({"type": "confirm", "status": "pending",
                                 **result["confirm"]})
            save_session(s)
            if _tid and _TRACER:
                _TRACER.finish(_tid, ok=True,
                               ms=int((time.perf_counter() - _t_req) * 1000),
                               rounds=sum(1 for x in result.get("steps", []) if x.get("type") == "tool"),
                               skills=s.get("skills_injected") or [],
                               reply_len=len(result.get("reply") or ""),
                               has_confirm=bool(result.get("confirm")))
            emit({"type": "done", "id": s["id"], "title": s["title"] or "未命名任务",
                  "reply": result["reply"], "confirm": result.get("confirm"),
                  "steps": result["steps"]})

    def do_POST(self):
        if not _lan_gate_check(self):
            return
        if self.path == "/api/config":
            body = self._json_body()
            # 全量按字段表校验：类型/范围由 CONFIG_FIELDS 决定，未登记的键一律忽略。
            # 原子语义：任一项非法则整体不保存并返回 400，避免"改一半"的中间状态。
            fields = config_field_map()
            errors, changed = [], []
            with CONFIG_LOCK:
                cfg = load_config()
                new = dict(cfg)
                if body.get("clearKey"):
                    new["apikey"] = ""
                    changed.append("apikey")
                for k, raw in body.items():
                    f = fields.get(k)
                    if not f:
                        continue
                    if k in ("apikey", "lan_token"):
                        s = str(raw if raw is not None else "").strip()
                        # 空值 / 回传掩码 / 回传落盘的 enc: 加密串 → 视为"不修改"，
                        # 别把掩码或加密串再当明文写进配置（否则双重加密后解不开）
                        if not s or s.startswith("enc:") or s == mask_secret(cfg.get(k)):
                            continue
                        new[k] = s
                        changed.append(k)
                        continue
                    try:
                        val = coerce_config_value(f, raw)
                    except Exception as e:
                        errors.append("%s：%s" % (f.get("label", k), e))
                        continue
                    if new.get(k) != val:
                        new[k] = val
                        changed.append(k)
                if not errors:
                    save_config(new)
                    cfg = new
            if errors:
                self._send(400, json.dumps({"error": "；".join(errors), "errors": errors},
                                           ensure_ascii=False))
                return
            restarted = [fields[k]["label"] for k in changed if fields.get(k, {}).get("restart")]
            self._send(200, json.dumps({"ok": True, "changed": changed,
                                        "restart_needed": restarted},
                                       ensure_ascii=False))
        elif self.path == "/api/chat":
            body = self._json_body()
            cfg = load_config()
            if not (cfg.get("endpoint") and cfg.get("model")):
                self._send(400, json.dumps(
                    {"error": "请先在右上角「设置」里填好模型接口地址（endpoint）和模型名（model）"},
                    ensure_ascii=False))
                return
            # v2.21 现场预检：接口不可达就立刻说清楚，别让人对着 180 秒超时干等。
            # 探测结果有缓存（net_cache_sec），正常联网时只多几十毫秒。
            if bool(cfg.get("net_precheck", True)):
                _ok, _nd = probe_model_net(cfg)
                if not _ok:
                    self._send(503, json.dumps(
                        {"error": llm_offline_hint(cfg, _nd), "offline": True},
                        ensure_ascii=False))
                    return
            # 兼容旧式调用（直接传 history 数组）
            if body.get("history") is not None and not body.get("id"):
                try:
                    result = run_agent_loop(cfg, body.get("history") or [])
                    self._send(200, json.dumps(result, ensure_ascii=False))
                except RuntimeError as e:
                    self._send(502, json.dumps({"error": str(e)}, ensure_ascii=False))
                except Exception as e:
                    self._send(500, json.dumps({"error": "代理内部错误：%s" % str(e)}, ensure_ascii=False))
                return
            message = (body.get("message") or "").strip()
            if not message:
                self._send(400, json.dumps({"error": "消息不能为空"}, ensure_ascii=False))
                return
            # 有未决写操作时阻塞新消息：强制用户先处理确认卡片，
            # 否则模型会复读历史里的确认模板而不真正调工具，确认流程会被架空
            _bid = body.get("id") or ""
            _ts = time.time()
            for _aid in [k for k, a in PENDING_ACTIONS.items() if a.get("expires", 0) <= _ts]:
                PENDING_ACTIONS.pop(_aid, None)
            pend = next((a for a in PENDING_ACTIONS.values()
                         if a.get("sid") == _bid and a.get("expires", 0) > _ts), None)
            if pend:
                self._send(409, json.dumps(
                    {"error": "有写操作正在等待你确认（批准或拒绝后才能继续对话）。",
                     "pending": pend}, ensure_ascii=False))
                return
            if body.get("stream"):
                self._chat_stream(cfg, message, _bid or new_session_id())
                return
            _tid = _TRACER.new_trace("chat", body.get("id") or "", message[:80]) if _TRACER else None
            _t_req = time.perf_counter()
            with SESSION_LOCK:
                STOP_EVENT.clear()   # 新任务开始，清掉无人消费的旧打断请求
                sid = body.get("id") or new_session_id()
                s = load_session(sid)
                if not s["title"]:
                    s["title"] = message[:24]
                s["history"].append({"role": "user", "content": message})
                s["log"].append({"type": "msg", "role": "user", "text": message})
                result = None
                err = None
                try:
                    result = run_agent_loop(cfg, s["history"], s.get("uploads"),
                                            sid=sid, session=s, tid=_tid)
                except RuntimeError as e:
                    err = str(e)
                except Exception as e:
                    err = "代理内部错误：%s" % str(e)
                if err:
                    if _tid and _TRACER:
                        _TRACER.event(_tid, "request_error", error=err)
                        _TRACER.finish(_tid, ok=False, ms=int((time.perf_counter() - _t_req) * 1000))
                    save_session(s)  # 用户消息已入库，下次进来还在
                    self._send(502, json.dumps({"error": err, "id": s["id"]}, ensure_ascii=False))
                    return
                s["history"].append({"role": "assistant", "content": result["reply"]})
                s["log"].append({"type": "steps", "items": result["steps"]})
                s["log"].append({"type": "msg", "role": "assistant", "text": result["reply"]})
                # 确认卡片放在回复之后（界面最下方、紧邻输入框，最易被看到与点选）
                if result.get("confirm"):
                    s["log"].append({"type": "confirm", "status": "pending",
                                     **result["confirm"]})
                save_session(s)
            if _tid and _TRACER:
                _TRACER.finish(_tid, ok=True,
                               ms=int((time.perf_counter() - _t_req) * 1000),
                               rounds=sum(1 for x in result.get("steps", []) if x.get("type") == "tool"),
                               skills=s.get("skills_injected") or [],
                               reply_len=len(result.get("reply") or ""),
                               has_confirm=bool(result.get("confirm")))
            self._send(200, json.dumps(
                {"id": s["id"], "title": s["title"] or "未命名任务",
                 "steps": result["steps"], "reply": result["reply"],
                 "confirm": result.get("confirm")}, ensure_ascii=False))
        elif self.path == "/api/workorder":
            # 一键工单：把当前任务的诊断结论写成单文件 HTML，直接落在 U 盘的 Reports 目录
            if not load_config().get("workorder_export", True):
                self._send(403, json.dumps({"error": "工单导出已被配置关闭（workorder_export）"},
                                           ensure_ascii=False))
                return
            body = self._json_body()
            try:
                r = write_workorder(load_config(), body.get("id") or "",
                                    body.get("markdown") or "", body.get("title") or "")
            except RuntimeError as e:
                self._send(400, json.dumps({"error": str(e)}, ensure_ascii=False))
                return
            except Exception as e:
                self._send(500, json.dumps({"error": "生成工单失败：%s" % str(e)[:200]},
                                           ensure_ascii=False))
                return
            self._send(200, json.dumps(r, ensure_ascii=False))
        elif self.path == "/api/upload":
            body = self._json_body()
            sid = body.get("id") or new_session_id()
            fname = sanitize_filename(body.get("filename"))
            enc = (body.get("encoding") or "text").lower()
            raw_content = body.get("content")
            if not isinstance(raw_content, str) or not raw_content.strip():
                self._send(400, json.dumps({"error": "文件内容为空"}, ensure_ascii=False))
                return
            cfg = load_config()
            max_bytes = max(1, int(cfg.get("max_upload_mb") or 64)) * 1024 * 1024
            try:
                data = base64.b64decode(raw_content) if enc == "base64" else raw_content.encode("utf-8")
            except Exception as e:
                self._send(400, json.dumps({"error": "内容解码失败：%s" % e}, ensure_ascii=False))
                return
            if len(data) > max_bytes:
                self._send(400, json.dumps(
                    {"error": "文件过大（%.1f MB，上限 %d MB）。可在设置里调大 max_upload_mb，"
                              "或只上传需要的部分。" % (len(data) / 1048576.0, max_bytes // 1048576)},
                    ensure_ascii=False))
                return
            try:
                entry, _note = do_upload(sid, fname, data, sliced=bool(body.get("sliced")))
            except Exception as e:
                self._send(500, json.dumps({"error": "上传处理失败：%s" % str(e)[:200]}, ensure_ascii=False))
                return
            self._send(200, json.dumps({"ok": True, "id": sid,
                                        "upload": {k: entry[k] for k in
                                                   ("filename", "saved", "size", "time", "kind", "kind_label",
                                                    "brief", "sliced")}}, ensure_ascii=False))
        elif self.path.startswith("/api/upload-raw"):
            # v2.32 远程采集包回传通道：裸二进制 body + 查询串参数，curl/Invoke-RestMethod 友好。
            # 鉴权走统一门禁（Cookie 或 X-Auth-Token 头），远程采集器用的是包内烘焙的口令。
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            sid = re.sub(r"[^a-zA-Z0-9_\-]", "", (q.get("sid") or [""])[0])[:40]
            fname = sanitize_filename((q.get("filename") or [""])[0])
            if not sid:
                self._send(400, json.dumps({"error": "缺少 sid"}, ensure_ascii=False))
                return
            if not fname:
                self._send(400, json.dumps({"error": "缺少 filename"}, ensure_ascii=False))
                return
            cfg = load_config()
            max_bytes = max(1, int(cfg.get("max_upload_mb") or 64)) * 1024 * 1024
            try:
                n = int(self.headers.get("Content-Length", 0) or 0)
            except Exception:
                n = 0
            if n <= 0:
                self._send(400, json.dumps({"error": "请求体为空"}, ensure_ascii=False))
                return
            if n > max_bytes:
                self._send(400, json.dumps(
                    {"error": "文件过大（%.1f MB，上限 %d MB）" % (n / 1048576.0, max_bytes // 1048576)},
                    ensure_ascii=False))
                return
            data = self.rfile.read(n)
            try:
                entry, _note = do_upload(sid, fname, data)
            except Exception as e:
                self._send(500, json.dumps({"error": "回传处理失败：%s" % str(e)[:200]},
                                           ensure_ascii=False))
                return
            self._send(200, json.dumps({"ok": True, "id": sid, "filename": fname},
                                       ensure_ascii=False))
        elif self.path == "/api/mobile/qrcode":
            body = self._json_body()
            sid = body.get("id") or ""
            if not SESSION_ID_RE.match(sid or ""):
                self._send(400, json.dumps({"error": "任务 ID 无效"}, ensure_ascii=False))
                return
            cfg = load_config()
            if not cfg.get("mobile_upload", True):
                self._send(403, json.dumps(
                    {"error": "手机上传已在设置中关闭（mobile_upload=false）"}, ensure_ascii=False))
                return
            key, expires = mobile_pair_key(sid)
            url = "http://%s:%d/m/%s?k=%s" % (_lan_ip(), int(cfg.get("mobile_port") or 8766), sid, key)
            self._send(200, json.dumps(
                {"ok": True, "url": url, "qr": _qr_svg(url), "key": key,
                 "ip": _lan_ip(), "expires": expires}, ensure_ascii=False))
        elif self.path == "/api/session/new":
            body = self._json_body()
            sid = new_session_id()
            s = load_session(sid)
            s["title"] = (body.get("title") or "").strip()[:24] or ""
            save_session(s)
            self._send(200, json.dumps(session_brief(s), ensure_ascii=False))
        elif self.path == "/api/session/rename":
            body = self._json_body()
            sid = body.get("id") or ""
            p = _session_path(sid)
            if not p or not os.path.isfile(p):
                self._send(404, json.dumps({"error": "任务不存在"}, ensure_ascii=False))
                return
            with SESSION_LOCK:
                s = load_session(sid)
                t = (body.get("title") or "").strip()[:40]
                if t:
                    s["title"] = t
                    save_session(s)
            self._send(200, json.dumps({"ok": True}, ensure_ascii=False))
        elif self.path == "/api/session/delete":
            body = self._json_body()
            sid = body.get("id") or ""
            p = _session_path(sid)
            with SESSION_LOCK:
                if p and os.path.isfile(p):
                    os.remove(p)
                # 清理该会话的上传文件
                try:
                    for fn in os.listdir(UPLOADS_DIR):
                        if fn.startswith(sid + "__"):
                            os.remove(os.path.join(UPLOADS_DIR, fn))
                except Exception:
                    pass
            self._send(200, json.dumps({"ok": True}, ensure_ascii=False))
        elif self.path == "/api/feedback":
            # v2.33 显式反馈：good/bad 写入会话，供质量打分与沉淀门槛；
            # v2.38：回流到该会话召回的知识/技能（好评提权、差评降权），差评原因沉淀为教训
            body = self._json_body()
            sid = str(body.get("id") or "")
            rating = str(body.get("rating") or "")
            reason = str(body.get("reason") or "").strip()[:400]
            if rating not in ("good", "bad") or not _session_path(sid):
                self._send(400, json.dumps({"error": "反馈参数不合法"}, ensure_ascii=False))
                return
            lesson = None
            with SESSION_LOCK:
                s = load_session(sid)
                prev = s.get("kb_outcome") or ""
                keys, titles = _session_learning_keys(s)
                s["feedback"] = rating
                rec = {"type": "feedback", "rating": rating}
                if reason:
                    rec["reason"] = reason
                s["log"].append(rec)
                if _kb:
                    try:
                        _kb.apply_outcome(keys, rating, prev, titles)
                    except Exception:
                        pass
                s["kb_outcome"] = rating
                save_session(s)
                if reason:
                    lesson = add_lesson(reason, sid=sid, title=s.get("title") or "", rating=rating)
            if _TRACER:
                _TRACER.event("", "user_feedback", sid=sid, rating=rating,
                              items=len(keys), lesson=bool(lesson))
            self._send(200, json.dumps({"ok": True, "rating": rating, "items": len(keys),
                                        "lesson": bool(lesson)}, ensure_ascii=False))
        elif self.path == "/api/evolve":
            # v2.38 自我进化闭环：诊断台一键沉淀案例 / 升格技能 / 删除教训
            body = self._json_body()
            action = str(body.get("action") or "")
            try:
                if action == "save_case":
                    r = evolve_save_case(str(body.get("id") or ""))
                elif action == "save_skill":
                    r = evolve_save_skill(str(body.get("id") or ""), body)
                elif action == "delete_lesson":
                    r = delete_lesson(str(body.get("lid") or ""))
                else:
                    r = {"ok": False, "error": "未知操作：%s" % action}
            except Exception as e:
                r = {"ok": False, "error": "自我进化操作失败：%s" % str(e)[:160]}
            self._send(200 if r.get("ok") else 400, json.dumps(r, ensure_ascii=False))
        elif self.path == "/api/confirm":
            # 用户对写操作的批准/拒绝：批准→按顺序执行（可勾选跳过个别步骤）并让 AI 继续分析
            body = self._json_body()
            sid = body.get("id") or ""
            aid = body.get("action_id") or ""
            approve = bool(body.get("approve"))
            cfg = load_config()
            with SESSION_LOCK:
                act = PENDING_ACTIONS.get(aid)
                if not act or act.get("sid") != sid:
                    PENDING_ACTIONS.pop(aid, None)
                    self._send(410, json.dumps(
                        {"error": "确认请求不存在或已过期（服务重启/超过30分钟），请让 AI 重新提交"},
                        ensure_ascii=False))
                    return
                PENDING_ACTIONS.pop(aid, None)
                s = load_session(sid)
                # 兼容旧格式（v2.22 及之前的单条 command）
                wsteps = act.get("steps") or [{"command": act.get("command", ""),
                                               "purpose": act.get("purpose", "")}]
                skip = set()
                for _x in (body.get("skip") or []):
                    try:
                        if 0 <= int(_x) < len(wsteps):
                            skip.add(int(_x))
                    except Exception:
                        pass
                if approve:
                    head, _wstats = execute_write_steps(wsteps, skip, cfg, session=s)
                    if cfg.get("confirm_remember"):
                        remember_write_types(s, wsteps, skip)   # 记住已批准的类型（同会话免重复确认）
                    head = "【系统】用户已「批准」执行写操作（共 %d 步，跳过 %d 步）：\n\n%s" % (
                        len(wsteps), len(skip), head)
                    status = "approved"
                else:
                    _cmds = "\n".join("$ " + (st.get("command") or "") for st in wsteps)
                    head = ("【系统】用户「拒绝」了这批写操作（共 %d 步）：\n%s\n\n请勿再次提交相同命令；"
                            "基于现有只读证据继续分析，或给出用户可自行执行的人工操作步骤。"
                            % (len(wsteps), _cmds))
                    status = "denied"
                s["history"].append({"role": "user", "content": head})
                for it in s["log"]:
                    if isinstance(it, dict) and it.get("type") == "confirm" and it.get("id") == aid:
                        it["status"] = status
                result = None
                err2 = None
                STOP_EVENT.clear()   # 确认后的续跑是新任务，清掉旧打断请求
                try:
                    result = run_agent_loop(cfg, s["history"], s.get("uploads"), sid=sid, session=s)
                except RuntimeError as e:
                    err2 = str(e)
                except Exception as e:
                    err2 = "代理内部错误：%s" % str(e)
                if result and result.get("confirm"):
                    s["log"].append({"type": "confirm", "status": "pending", **result["confirm"]})
                if err2:
                    save_session(s)
                    self._send(502, json.dumps({"error": err2, "id": s["id"]}, ensure_ascii=False))
                    return
                s["history"].append({"role": "assistant", "content": result["reply"]})
                s["log"].append({"type": "steps", "items": result["steps"]})
                s["log"].append({"type": "msg", "role": "assistant", "text": result["reply"]})
                save_session(s)
            self._send(200, json.dumps(
                {"id": s["id"], "steps": result["steps"], "reply": result["reply"],
                 "confirm": result.get("confirm"), "status": status}, ensure_ascii=False))
        elif self.path == "/api/exec":
            body = self._json_body()
            cmd = (body.get("command") or "").strip()
            cfg0 = load_config()
            ok, reason = check_command_allowed(
                cmd, extras=bool(cfg0.get("whitelist_extras")),
                max_chars=int(cfg0.get("cmd_max_chars") or 2000))
            if not ok:
                self._send(400, json.dumps({"error": "已拒绝（只读白名单）：" + reason}, ensure_ascii=False))
                return
            cfg = cfg0
            out, err = run_powershell(cmd, cfg.get("cmd_timeout", 120))
            self._send(200, json.dumps({"stdout": truncate(out), "stderr": truncate(err, 2000)},
                                       ensure_ascii=False))
        elif self.path == "/api/collect":
            body = self._json_body()
            cfg = load_config()
            if not os.path.isfile(os.path.join(resolve_diagkit(cfg), "DiagKit.ps1")):
                self._send(400, json.dumps({"error": "找不到 DiagKit.ps1，请在设置里配置 diagkit_path"},
                                           ensure_ascii=False))
                return
            result = tool_collect_diagnostics({"deep": bool(body.get("deep"))}, cfg)
            self._send(200, json.dumps({"ok": True, "summary": truncate(result, 6000)},
                                       ensure_ascii=False))
        else:
            self._send(404, json.dumps({"error": "not found"}, ensure_ascii=False))

# ---------------------------------------------------------------- 手机扫码上传
# 设计：主服务仍只绑 127.0.0.1；另起一个只提供「上传页 + 上传接口」的轻量监听绑 0.0.0.0。
# 访问必须带二维码里的一次性配对码（30 分钟有效），不暴露对话/命令/会话接口。
_MOBILE_PAIRS = {}              # sid -> {"key": str, "expires": float}
_MOBILE_LOCK = threading.Lock()
_MOBILE_TTL = 30 * 60           # 配对码有效期（秒）

def mobile_pair_key(sid):
    """为任务生成新的手机上传配对码（刷新二维码即换新码）"""
    with _MOBILE_LOCK:
        now = time.time()
        for k in [k for k, v in _MOBILE_PAIRS.items() if v["expires"] <= now]:
            _MOBILE_PAIRS.pop(k, None)
        key = os.urandom(4).hex()                       # 8 位十六进制
        _MOBILE_PAIRS[sid] = {"key": key, "expires": now + _MOBILE_TTL}
        return key, now + _MOBILE_TTL

def mobile_check(sid, key):
    with _MOBILE_LOCK:
        v = _MOBILE_PAIRS.get(sid or "")
        return bool(v and key and v["key"] == key and v["expires"] > time.time())

def _lan_ip():
    """取本机局域网 IP（UDP connect 不实际发包）"""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("10.255.255.255", 1))
            return s.getsockname()[0]
        finally:
            s.close()
    except Exception:
        return "127.0.0.1"

def _qr_svg(text):
    """生成二维码 SVG；qrcode 库缺失时返回空串（前端降级为显示链接）"""
    try:
        import io
        import qrcode
        import qrcode.image.svg
        qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M, border=2)
        qr.add_data(text)
        qr.make(fit=True)
        img = qr.make_image(image_factory=qrcode.image.svg.SvgPathImage)
        buf = io.BytesIO()
        img.save(buf)
        return buf.getvalue().decode("utf-8", "replace")
    except Exception:
        return ""

MOBILE_PAGE = """<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1">
<title>OpsAgent 手机上传</title>
<style>
 body{font-family:-apple-system,"Segoe UI",Roboto,"PingFang SC","Microsoft YaHei",sans-serif;
      margin:0;background:#f4f6f9;color:#1c2733}
 .wrap{max-width:520px;margin:0 auto;padding:20px 16px 48px}
 h1{font-size:20px;margin:8px 0 4px}
 .sub{color:#5b6b7c;font-size:13px;margin-bottom:18px}
 .card{background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:18px;
       box-shadow:0 1px 4px rgba(16,32,64,.06)}
 #pick{display:block;width:100%;box-sizing:border-box;padding:14px;font-size:16px;
       border:1.5px dashed #94a8bd;border-radius:10px;background:#f8fafc;color:#24466b}
 ul{list-style:none;margin:14px 0 0;padding:0}
 li{padding:9px 10px;border-radius:8px;font-size:14px;margin-bottom:6px;word-break:break-all}
 .ok{background:#eaf7ee;color:#1c6b34}
 .ng{background:#fdeceb;color:#8f2020}
 .tip{font-size:12px;color:#7b8a99;margin-top:14px;line-height:1.6}
 .spin{display:inline-block;width:14px;height:14px;border:2px solid #94a8bd;
       border-top-color:transparent;border-radius:50%;vertical-align:-2px;
       animation:r .8s linear infinite;margin-right:6px}
 @keyframes r{to{transform:rotate(360deg)}}
</style></head><body><div class="wrap">
<h1>📱 手机上传证据</h1>
<div class="sub">文件将直接进入电脑上的当前任务，AI 立即可分析。全程局域网直传，不经外网。</div>
<div class="card">
 <label id="pick">📷 选择照片 / 截图 / 文件（可多选）
  <input id="files" type="file" multiple style="display:none">
 </label>
 <ul id="list"></ul>
 <div class="tip">
  · 支持照片、截图、PDF、文档等；单个不超过 __MAXMB__ MB<br>
  · 上传成功后即可回到电脑查看；本页面可继续上传多个文件<br>
  · 链接过期或提示无效时，请回电脑端重新点「手机上传」刷新二维码
 </div>
</div></div>
<script>
var SID="__SID__", KEY="__KEY__", MAX=__MAXBYTES__;
function add(li,cls,txt){var e=document.createElement("li");e.className=cls;e.innerHTML=txt;
 document.getElementById("list").appendChild(e);return e;}
document.getElementById("files").addEventListener("change",function(ev){
 var fs=ev.target.files||[];
 for(var i=0;i<fs.length;i++) upload(fs[i]);
 ev.target.value="";
});
function upload(f){
 if(f.size>MAX){add(null,"ng","✗ "+f.name+"：超过 "+(MAX/1048576)+" MB 上限");return;}
 var e=add(null,"","<span class='spin'></span>"+f.name+"：上传中…");
 var rd=new FileReader();
 rd.onload=function(){
  var b64=String(rd.result).split(",")[1]||"";
  var xhr=new XMLHttpRequest();
  xhr.open("POST","/m/"+SID+"/upload",true);
  xhr.setRequestHeader("Content-Type","application/json");
  xhr.onload=function(){
   try{
    var d=JSON.parse(xhr.responseText);
    if(xhr.status===200&&d.ok)
     e.className="ok",e.textContent="✓ "+f.name+"（"+Math.round(f.size/1024)+" KB）已进入任务";
    else
     e.className="ng",e.textContent="✗ "+f.name+"："+(d.error||("HTTP "+xhr.status));
   }catch(x){e.className="ng",e.textContent="✗ "+f.name+"：响应异常";}
  };
  xhr.onerror=function(){e.className="ng",e.textContent="✗ "+f.name+"：网络错误（手机与电脑需在同一网络）";};
  xhr.send(JSON.stringify({key:KEY,filename:f.name,content:b64}));
 };
 rd.onerror=function(){e.className="ng",e.textContent="✗ "+f.name+"：读取失败";};
 rd.readAsDataURL(f);
}
</script></body></html>
"""

class MobileHandler(BaseHTTPRequestHandler):
    """局域网手机上传监听：只提供 /m/ 下的上传页面与上传接口，需配对码"""

    def log_message(self, fmt, *args):
        pass

    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
        except Exception:
            pass

    def _deny(self):
        self._send(403, json.dumps(
            {"error": "访问无效或二维码已过期（30 分钟）。请回电脑端重新点「手机上传」获取新二维码。"},
            ensure_ascii=False), "application/json; charset=utf-8")

    def _route(self):
        """解析 /m/<sid>[/upload]，返回 (sid, action, key) 或 None"""
        u = urllib.parse.urlparse(self.path)
        m = re.match(r"^/m/([a-zA-Z0-9_-]{1,64})(/upload)?$", u.path)
        if not m:
            return None
        q = urllib.parse.parse_qs(u.query)
        return m.group(1), ("upload" if m.group(2) else "page"), (q.get("k") or [""])[0]

    def do_GET(self):
        r = self._route()
        if not r:
            self._deny()
            return
        sid, action, key = r
        if action != "page" or not mobile_check(sid, key):
            self._deny()
            return
        cfg = load_config()
        maxmb = int(cfg.get("max_upload_mb") or 64)
        page = (MOBILE_PAGE.replace("__SID__", sid).replace("__KEY__", key)
                .replace("__MAXMB__", str(maxmb)).replace("__MAXBYTES__", str(maxmb * 1024 * 1024)))
        self._send(200, page, "text/html; charset=utf-8")

    def do_POST(self):
        r = self._route()
        if not r:
            self._deny()
            return
        sid, action, key = r
        if action != "upload":
            self._deny()
            return
        try:
            length = min(int(self.headers.get("Content-Length") or 0), 400 * 1024 * 1024)
            body = json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception as e:
            self._send(400, json.dumps({"error": "请求体解析失败：%s" % str(e)[:120]}, ensure_ascii=False))
            return
        if not mobile_check(sid, (body.get("key") or "")):
            self._deny()
            return
        cfg = load_config()
        max_bytes = max(1, int(cfg.get("max_upload_mb") or 64)) * 1024 * 1024
        fname = sanitize_filename(body.get("filename"))
        if not fname:
            self._send(400, json.dumps({"error": "缺少文件名"}, ensure_ascii=False))
            return
        try:
            data = base64.b64decode(body.get("content") or "")
        except Exception as e:
            self._send(400, json.dumps({"error": "内容解码失败：%s" % str(e)[:120]}, ensure_ascii=False))
            return
        if not data:
            self._send(400, json.dumps({"error": "文件内容为空"}, ensure_ascii=False))
            return
        if len(data) > max_bytes:
            self._send(400, json.dumps(
                {"error": "文件过大（%.1f MB，上限 %d MB）" % (len(data) / 1048576.0, max_bytes // 1048576)},
                ensure_ascii=False))
            return
        try:
            entry, _note = do_upload(sid, fname, data)
        except Exception as e:
            self._send(500, json.dumps({"error": "上传处理失败：%s" % str(e)[:200]}, ensure_ascii=False))
            return
        self._send(200, json.dumps({"ok": True, "upload": {
            k: entry[k] for k in ("filename", "saved", "size", "kind_label", "brief")}},
            ensure_ascii=False))

def start_mobile_server(cfg):
    """启动局域网手机上传监听（独立线程，只服务 /m/ 上传页）"""
    if not cfg.get("mobile_upload", True):
        return None
    port = int(cfg.get("mobile_port") or 8766)
    try:
        srv = ThreadingHTTPServer(("0.0.0.0", port), MobileHandler)
        threading.Thread(target=srv.serve_forever, daemon=True,
                         name="mobile-upload").start()
        print("手机上传已启用: http://%s:%d （仅上传页，需二维码配对码；"
              "电脑端对话接口不受影响，仍只绑 127.0.0.1）" % (_lan_ip(), port))
        return srv
    except Exception as e:
        print("手机上传服务未能启动（端口 %d 可能被占用或已关闭开关）: %s" % (port, e))
        return None

def _setup_windowed_logging():
    """窗口化 exe（双击运行、无控制台）时把 stdout/stderr 重定向到日志文件。
    注意：PyInstaller windowed 模式下 sys.stdout 是 NullWriter 对象而非 None；
    从控制台带重定向句柄启动时则是真实流（保留控制台输出）。"""
    def _dead(f):
        return f is None or type(f).__name__ == "NullWriter"
    if not (_dead(sys.stdout) or _dead(sys.stderr)):
        return
    try:
        logf = open(os.path.join(BASE_DIR, "opsagent.log"), "a",
                    buffering=1, encoding="utf-8", errors="replace")
        if _dead(sys.stdout):
            sys.stdout = logf
        if _dead(sys.stderr):
            sys.stderr = logf
    except Exception:
        pass

def _msgbox(text, title="OpsAgent"):
    """原生提示框（窗口版没有控制台，print 用户看不到）"""
    try:
        import ctypes
        ctypes.windll.user32.MessageBoxW(0, text, title, 0x40)
    except Exception:
        print(text)


def _run_desktop_window(url, smoke_gui=False):
    """按可用内核打开界面。返回 True = 窗口已关闭、应退出进程；
    False = 未能接管窗口（调用方保持服务常驻，让用户用浏览器访问）。"""
    info = _we.check() if _we else {"webview2_ok": False, "browsers": [],
                                    "browser_names": [], "webview2": ""}
    print("渲染内核: WebView2=%s | 可用浏览器=%s" %
          (info.get("webview2") or "未安装",
           ",".join(info.get("browser_names") or []) or "无"))

    # ---- 1) WebView2 可用：pywebview 原生窗口 ----
    if info.get("webview2_ok"):
        try:
            import webview
            # text_select=True 必须显式传：pywebview 默认 False 会注入 body{user-select:none}，
            # 导致窗口内输出内容无法用鼠标框选/复制
            win = webview.create_window("OpsAgent 运维专家", url,
                                        width=1320, height=900,
                                        min_size=(980, 640),
                                        text_select=True)
            if smoke_gui:
                threading.Timer(6.0, win.destroy).start()
            # 显式指定 edgechromium：绝不允许 pywebview 自动退回 mshtml(IE) 内核，
            # 那正是老机器上"窗口能开但界面残缺、按钮全失效"的根因
            webview.start(gui="edgechromium")
            print("窗口已关闭，服务退出。")
            return True
        except Exception as e:
            print("WebView2 窗口启动失败（%s），改用浏览器独立窗口。" % str(e)[:160])

    # ---- 2) 无 WebView2：用 Chromium 系浏览器开 --app 独立窗口 ----
    browsers = info.get("browsers") or []
    if browsers:
        name, exe = browsers[0]
        try:
            proc = _we.open_app_window(exe, url)
            print("已用 %s 打开独立窗口（独立 profile: %s）" % (name, _we.profile_dir()))
            if smoke_gui:
                threading.Timer(6.0, proc.terminate).start()
            try:
                proc.wait(timeout=3.0)
                # 3 秒内退出：Chromium 把窗口交给了同 profile 的既有进程，
                # 服务必须继续常驻，否则界面立刻失去后端
                print("浏览器进程已转交，服务继续运行。")
                return False
            except subprocess.TimeoutExpired:
                proc.wait()
                print("窗口已关闭，服务退出。")
                return True
        except Exception as e:
            print("启动 %s 失败（%s）。" % (name, str(e)[:120]))

    # ---- 3) 两者皆无：明确提示，绝不打开 IE ----
    _msgbox(
        "OpsAgent 无法显示界面：本机未安装 WebView2 运行时，"
        "也未找到 Chrome / Edge 等现代浏览器。\n\n"
        "请任选一种方式：\n"
        "1. 用本机已有的浏览器（360/QQ 请切「极速模式」）打开：\n   %s\n"
        "2. 安装 Chrome 或 Microsoft Edge WebView2 Runtime 后重新运行\n\n"
        "服务已在后台运行，用浏览器打开上面的地址即可使用。\n"
        "请勿使用 IE：IE 内核无法运行新版界面；\n"
        "若已被 IE 打开，改访问 %s/legacy.html（兼容版界面）。" % (url, url),
        "OpsAgent 启动提示")
    return False


def main():
    raw = sys.argv[1:]
    smoke_gui = "--smoke-gui" in raw      # 自测：开窗 6 秒后自动关闭并退出
    web_only = "--web" in raw             # 强制旧模式：只起服务不开窗口（配 .cmd/浏览器）
    headless = "--headless" in raw        # 无头模式（PE/WinRE）：只起服务；lan_access 时监听局域网
    pos = [a for a in raw if not a.startswith("--")]
    port = int(pos[0]) if pos else 8765
    _setup_windowed_logging()
    cfg = load_config()

    # v2.32 密钥加密落盘：老配置里 apikey/lan_token 还是明文 → 启动时静默改写为 enc:... 加密串
    try:
        if any(cfg.get(k) for k in _SECRET_KEYS):
            import json as _j
            with open(CONFIG_PATH, "r", encoding="utf-8") as _f:
                _disk = _j.load(_f)
            if any(not str(_disk.get(k, "") or "").startswith(_ENC_PREFIX)
                   for k in _SECRET_KEYS if _disk.get(k)):
                save_config(cfg)
                print("配置密钥已加密落盘（%s）" % CONFIG_PATH)
    except Exception:
        pass  # 加密迁移失败不阻塞启动，下次保存设置时会再尝试

    if "--engine-check" in raw:           # 诊断：打印渲染内核探测结果后退出
        print(json.dumps(_we.check() if _we else {}, ensure_ascii=False, indent=2))
        return

    try:                                  # 启动即报 TLS 证书来源（现场排障一眼定位）
        import stackwalk as _sw
        _t = _sw.tls_diagnostics(cfg)
        print("TLS 证书: %s（%d 个，校验%s）"
              % (_t["来源"], _t["证书数"], "已跳过" if _t["校验"] == "跳过" else "开启"))
    except Exception:
        pass

    # v2.31 局域网开放：所有启动模式（桌面窗口/--web/--headless）统一按 lan_access 判定
    bind, lan_info = "127.0.0.1", None
    if cfg.get("lan_access"):
        bind, lan_info = _lan_enable(cfg, port)
        print("====== 局域网访问已开放（%s 模式） ======"
              % ("无头" if headless else ("仅服务" if web_only else "桌面")))
        print("同网段任意设备浏览器（Windows/Linux/手机均可）打开下面这个【完整地址】（含口令）：")
        print("  " + lan_info["url"])
        print("口令（也可看 %s）: %s" % (os.path.join(BASE_DIR, "token.txt"), lan_info["token"]))
        print("================================")
    elif headless:
        print("headless: lan_access=false，仅监听 127.0.0.1（本机调试；局域网访问请把 data\\config.json 的 lan_access 设为 true）")
    start_mobile_server(cfg)
    server = ThreadingHTTPServer((bind, port), Handler)
    url = "http://127.0.0.1:%d" % port
    print("OpsAgent 已启动: %s%s" % (url, "（无头）" if headless else ""))

    if (not web_only) and cfg.get("desktop_window", True):
        threading.Thread(target=server.serve_forever, daemon=True,
                         name="http").start()
        if _run_desktop_window(url, smoke_gui):
            return
        if smoke_gui:
            return
        # 未能接管窗口（无现代内核 / 浏览器进程已转交）：保持服务常驻，
        # 用户可用任意现代浏览器访问 url
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            pass
        return
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass

if __name__ == "__main__":
    main()