# AGENTS.md — OpsAgent 二次开发守则

> 本文件约束对 OpsAgent 仓库的所有修改。任何人在改动代码、配置、技能、文档或页面前先读本文件。
> 目标：保持这是一套**只读取证、写操作确认、全程静默、可回归验证**的本地桌面运维工具。破坏这些底线，工具就失去了在员工机器上安全使用的前提。

---

## 0. 项目是什么

Windows 桌面运维 AI 助手（U 盘便携版）。`OpsAgent/server.py` 是本地服务（默认 `127.0.0.1:8765`）+ 对话界面 + 模型工具调用循环；`DiagKit/` 是独立的只读体检采集脚本（PowerShell）。AI 只做针对性分析与追问式补采，取证由 DiagKit 完成。两者分工见 `OpsAgent/README.md`「与 DiagKit 的分工」。

技术栈：Python 3.8+ 标准库为主（无第三方硬依赖），前端原生 HTML/JS，PowerShell 采集脚本，PyInstaller 打包 exe（主版 + Win7 兼容版）。

---

## 1. 首要原则：安全底线不可破

这些是红线，任何"更方便"的改动都不能越过：

1. **写操作唯一入口**：`run_write_command` 是唯一的写入口，必须经界面确认卡片；其余工具全部只读。禁止新增绕过确认的写能力，禁止在只读工具里夹带写操作。
2. **只读白名单**：`check_command_allowed` 逐管道段校验，维护全局禁用片段（破坏性命令、方法调用、输出重定向、dot-sourcing 等）。新增只读命令支持时必须同时收紧白名单，不得放宽禁用规则。
3. **高危硬拦截**：`HARD_DENY_WRITE`（格式化、磁盘分区、cipher /w、关机、bcdedit 等）即使批准也拒绝；降级为确认卡片仅在管理员调试模式 + `hard_deny_as_confirm=true` 下成立。禁止扩大可降级范围。
4. **企业管控软件**：任何模式下都不得卸载/禁用/绕过公司安全管控软件。管理员调试模式只放宽到"经确认的配置修改/卸载"，且可被 `allow_sec_sw_admin=false` 整体关闭。
5. **服务只绑 127.0.0.1**：默认不监听外网。`lan_access` 是显式开关，走口令 + HttpOnly Cookie + 错 5 次锁 60 秒，本机恒放行。禁止改成默认全网卡监听。
6. **密钥不落明文、不入库**：Key 与局域网口令在 `data/config.json` 里存 `enc:v1` 加密串；Key 回传浏览器只显示掩码。**禁止把 `data/`、`config.json`、`*.log`、探针/会话产物提交到 git**（见 `.gitignore`）。
7. **离线解析上传文件**：转储/日志只做离线结构解析，不执行、不加载；外发只有 PDB 名/GUID 与内核版本号，上传内容本身不外发。禁止新增把上传文件内容外发的行为。

---

## 2. 子进程必须静默（源码守门）

桌面窗口版 exe 没有控制台，控制台子进程弹黑窗是严重体验事故。铁律：

- 所有子进程一律走 `winquiet.run_quiet()` / `_quiet_run()`，**禁止在 `server.py`/`ingest.py`/`kb.py`/`stackwalk.py`/`kdump.py`/`pdbx.py` 里直接 `subprocess.run` / `Popen`**。GUI 浏览器兜底行可用 `# noqa: gui` 显式豁免。
- Windows 上必须带 `CREATE_NO_WINDOW`（`0x08000000`），且**不设 `startupinfo`**（设了会连 GUI 兜底窗口一起隐藏）。
- 回归测试 `test_no_window` 会做源码扫描守门，新增裸调用直接失败。

---

## 3. 新增配置项的铁律

`load_config()` 只覆盖 `DEFAULT_CONFIG` 中已注册的键。**未注册的新键会被静默忽略**——这是最常见的坑。

- 新增任何配置开关，必须同时在 `server.py` 的 `DEFAULT_CONFIG` 和 `CONFIG_SCHEMA`（设置面板字段表）登记。
- 给默认值、类型/范围、说明、是否需重启标记；密钥类字段 `kind: password`。
- `test_configui` 会断言每个键都已注册并登记。新增键后跑 `python tests/test_regression.py configui`。

---

## 4. 测试：先跑再交

- **全量回归**：`python tests/test_regression.py`（无第三方依赖，托管 Python 直接跑）。必须 **0 FAIL** 才算完成。
- **分节跑**：`python tests/test_regression.py <分节名>`，如 `whitelist`、`symbols`、`configui`、`no_window`、`disksmart`、`battery`、`layout`、`changelog`。分节名见 `main()`。
- **交付形态冒烟**：改了打包/exe 相关代码后，跑 `tests/smoke_usb_exe.py` 与 `tests/smoke_win7_exe.py`。冒烟会向 `OpsAgent-USB/` 写日志和探针产物，测试后按时间窗清理 `data/opsagent.log` 与 `sessions/probes/PROBE_*.json` 再打包。
- 新增功能必须配套新增回归断言；修复 bug 必须补一条能复现该 bug 的断言，防止回归。
- 端口残留导致 0 失败假象或测试卡死时，先杀残留进程（`taskkill //PID //T //F` / `Stop-Process`）再跑。

---

## 5. Windows 特有的生态纪律

- **CRLF / BOM**：仓库里多为 Windows 环境编辑的 CRLF 文件，部分带 BOM（如 `test_regression.py`）。用脚本改文件时：读取时 normalize（`\r\n`→`\n`）、必要时 `utf-8-sig`，写回时还原，避免整文件换行符翻转导致大面积 diff。
- **PowerShell 探针**：`DiagKit/Probes.ps1` 只读；新增探针走 `collect_probe`，产物只写 `sessions/probes/`。点采拿不到数据时诚实返回"数据不足"，不得用旧报告或缓存冒充本次结果。
- **采集口径**：`MSStorageDriver_FailurePredictStatus` 只认 ATA，NVMe SMART 为空≠无数据；`Get-StorageReliabilityCounter` 对 NVMe 的 Wear/PowerOnHours 不可信。判据见 `skills/disk-storage.md`、`skills/hardware-health.md`。
- **路径**：代码里配置路径为 `data\config.json`（老路径启动自动迁移）；文档描述用 Windows 风格路径，但仓库本身跨平台可 clone。

---

## 6. 前端 / 诊断台

- `index.html` 是对话界面，`diag.html` 是独立诊断台，`legacy.html` 供 IE11 降级。
- 诊断台顶部标签页（overview/cands/learning/logs/changelog）每页一个 `<section class="page" id="page-*">`；`#hash` 直达。卡片/容器 id（`kpis`/`manual`/`bn`/`cands`/`learning`/`logs`/`changelog`）是 JS 契约，**改名必须同步改 JS 与 `test_diag_layout`**。
- 累积列表统一走 `paging()/pagerHTML()/goPage()`，每页条数在 `PAGE_SIZE`。数据变少时页码自动钳制。
- 自动刷新在输入框/文本域聚焦时暂停，避免冲掉用户正在编辑的"升格为技能"内容。

---

## 7. 技能与知识库（自我进化）

- `skills/*.md` 是内置诊断规程，**不可删除、不可覆盖**；`skill_save` 只写入 `skills/learned/`，正文 <80 字符或触发词为空直接拒绝。
- `knowledge/docs/` 预置运维手册，`knowledge/cases/` 沉淀案例；`kb_save` 只新增文件不覆盖，沉淀前先查重。
- 新增/修改技能或知识文档时，保持"触发词 / 适用信号 / 执行流程 / 判据规则 / 输出模板 / 常见误判"结构，并把"数据不足，仅推测"作为硬约束写进判据。

---

## 8. 版本迭代与发版流程

版本号是诊断台「版本迭代说明」的数据源，改版本必须按顺序做全套，否则页面与代码不一致：

1. `OpsAgent/README.md` 更新日志按**正序**（最早 v1.0 → 最新）追加条目，格式 `- **vX.Y 标题**：` + 缩进要点（`- ` 子项）。`server.py` 的 `_parse_changelog` 解析此格式。
2. `OpsAgent/diag.html` 顶部版本标识同步（`OpsAgent vX.Y`）。
3. `tests/test_regression.py` 中旧版本断言的区间上限 +1；`test_changelog` 的最新版断言、总数断言同步更新。
4. 若改动了 `server.py`（含 `_parse_changelog`），需重打包主版与 Win7 exe，并同步 `dist/`、`dist-win7/`、两份 `OpsAgent-USB/`、两个 `OpsAgent-USB.7z`（重建后 `7z t` 校验）。只改 HTML/README 无需重打 exe。
5. 全量回归 + 两冒烟 0 失败后，才算发版完成。

打包命令：
```
# 主版
pyinstaller --clean -y OpsAgent.spec
# Win7（Python 3.8.10 + PyInstaller 5.13.2）
PYTHONPATH=<py38>/Lib/site-packages <py38>/python.exe -m PyInstaller OpsAgent-win7.spec --noconfirm
```

---

## 9. 提交与协作

- 提交信息用英文祈使句，说明"改了什么 + 为什么"，关联的问题/版本写进正文。
- `main` 是默认分支；不要提交构建产物、密钥、日志、截图、临时文件（`.gitignore` 已覆盖，新增产物类型时同步补充）。
- 涉及安全边界（白名单、写操作、密钥、网络监听、符号外发）的改动，提交前必须跑全量回归，并在 PR 描述里逐条说明影响面与验证方式。
- 诚实声明能力边界：近似帧序、私有 PDB、内核转储、离线降级等已知限制见 README「已知边界」，不要在文档或报告里把推测写成事实。

---

## 10. 一句话判断标准

任何改动问自己三个问题：**会不会弹黑窗？会不会绕过确认或放宽白名单？会不会让回归测试失败？** 三个都是否，才值得提交。
