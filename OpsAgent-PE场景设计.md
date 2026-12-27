# OpsAgent PE/WinRE 崩溃机场景技术设计

版本：v0.1（设计评审稿） ｜ 日期：2026-11-06 ｜ 前提：现场 PE 已可联网

---

## 1. 目标与非目标

### 目标
用户电脑系统崩溃、无法正常进入 Windows 时，用 U 盘在 PE/WinRE 环境下：
1. **离线采集**崩溃系统的证据（服务、驱动、启动项、事件日志、转储、组件存储、引导配置），落 U 盘；
2. **AI 直接参与**：PE 上以无界面方式运行 OpsAgent 服务，运维用自己笔记本的浏览器远程操作完整流程（采集→归因→处置→工单），模型调用由 PE 侧发出；
3. **离线修复**：在确认卡片管控下，对崩溃系统执行软件层修复（禁用问题驱动/服务、卸载最近补丁、回滚驱动、重建引导等）。

### 非目标
- 不覆盖物理硬件故障（硬盘磁头/内存条/电源等）——判得出，修不了，人工处理；
- 不做 PE 镜像定制工具链（ADK 打包由运维按验收清单准备，或直接用每台机器自带的 WinRE）；
- 不覆盖非 Windows、加密盘（BitLocker 未解锁）、RAID/存储控制器缺驱动的场景。

---

## 2. 总体架构（两条链路）

```
链路 A（保底，不依赖 PE 联网）：
  崩溃机 PE/WinRE 命令行
    └─ DiagKit-PE.ps1 离线采集 ──→ U 盘 \DiagKit\Reports\PE_<主机>_<时间>\
                                        │ 拔盘
  运维笔记本 OpsAgent（现有完整链路）←──┘ 导入证据 → AI 归因 → 工单

链路 B（PE 可联网时的完整体验）：
  崩溃机 PE：OpsAgent.exe --headless 8899（无 GUI，监听 0.0.0.0 + 访问口令）
    └─ 本机 DiagKit-PE 采集 / 离线修复命令
  运维笔记本浏览器 ── http://<PE_IP>:8899 ──→ 采集、AI 归因、确认卡片、工单全流程
```

链路 A 是链路 B 的子集：B 失败（exe 不兼容 PE、组件缺失、网络中断）时 A 始终可用。

---

## 3. DiagKit-PE 离线采集脚本设计（M1）

**运行形态**：单个 `DiagKit-PE.ps1`，放 U 盘根目录，PE/WinRE 命令行执行：
`powershell -NoProfile -ExecutionPolicy Bypass -File X:\DiagKit-PE.ps1 -WinDir E:\Windows`
（`-WinDir` 指崩溃系统的 Windows 目录，PE 下系统盘通常不是 C:，脚本提供 `-List` 参数先枚举可用盘并自动识别含 `\Windows\System32\config` 的盘。）

**关键差异：全部离线形态，不依赖在线 API**

| 采集项 | 在线形态（现有） | 离线形态（本设计） |
|---|---|---|
| 服务/驱动清单 | Get-CimInstance Win32_Service | `reg load` 挂载 SYSTEM hive → 读 `ControlSet001\Services`（含 Start/Type/ImagePath，标记 Start=0,1 自动启动项） |
| 启动项 | 注册表 Run 键在线读 | 挂载 SOFTWARE hive → `...\CurrentVersion\Run` + 全部 RunOnce |
| 已装补丁/最近更新 | CIM QuickFixEngineering | SOFTWARE hive `...\Component Based Servicing\Packages` 枚举 + `pending.xml` 存在性检测（卡更新死循环的关键判据） |
| 最近驱动安装 | —（在线无） | `INF\setupapi.dev.log` 尾部解析（最近 3 天的驱动安装/替换记录） |
| 事件日志 | Get-WinEvent 在线查询 | 直接拷贝 `winevt\Logs\{System,Application,Sysmon...}.evtx` 到 U 盘（PE 的 EventLog 服务不运行，解析放在分析机，ingest 已支持 evtx） |
| 崩溃转储 | read_local_file | 拷贝 `Minidump\*.dmp` + `MEMORY.DMP`（转储符号化在分析机联网做） |
| 组件存储健康 | — | `DISM /Image:<win> /Cleanup-Image /CheckHealth`（+可选 /ScanHealth） |
| 引导配置 | — | `bcdedit /store <win>\..\Boot\BCD /enum all`（识别默认项、超时、安全模式残留） |
| 磁盘健康 | smart 探针 | `chkdsk <盘>: `（只读模式）输出尾部；SMART 依赖盘自带工具，列为可选 |
| 主机名 | $env:COMPUTERNAME | 挂载 SYSTEM hive → `Select\ComputerName`（PE 下 $env 不可用） |
| 双 ControlSet 对比 | — | `Select` 值 + ControlSet001/002 存在性（LastKnownGood 判断依据） |
| SFC/CBS 日志 | — | `Logs\CBS\CBS.log` 尾部截取 |

**输出**：沿用现有 DiagKit JSON 结构（模块化输出，模块名前缀 `pe-`），落到
`<U盘>\DiagKit\Reports\PE_<主机名>_<时间>\pe-system.json` 等，ingest/OpsAgent 零改动可解析。
ASCII/GBK 双兼容：PE 控制台输出禁 emoji（沿用打包铁律①）。

**环境要求（最小集）**：reg.exe、DISM、bcdedit、chkdsk——Win10/11 基础 PE 与 WinRE 均内置；
PowerShell 用 WinPE-PowerShell 组件（WinRE 自带）。**不需要** WMI/NetFx/脚本容器组件。

---

## 4. OpsAgent 无头模式设计（M2）

**启动**：`OpsAgent.exe 8899 --headless`（或 `--headless --token`）。
- 跳过 webengine/pywebview 导入与桌面窗口（现有 import 改为 headless 分支惰性加载）；
- 监听地址：新增配置键 `lan_access`（默认 false）。headless 下强制警告并要求二选一：
  `lan_access: true` 绑 0.0.0.0；仍为 false 则绑 127.0.0.1（仅 PE 本机 curl/调试用）。
- **访问口令**（新增配置键 `lan_token`）：headless 首次启动生成 8 位随机口令，打印到 PE 控制台
  并写入 U 盘 `token.txt`；Web 端首次访问要求输入口令（存 localStorage）。所有 /api/* 校验
  X-Auth-Token 头。局域网裸奔不可接受，此项不做开关降级。

**功能不变项**：SSE 流式、确认卡片、工单导出、技能注入均复用，前端零改动（浏览器在运维笔记本上，
比 PE 上的 IE/WebView 反而体验更好）。需复核两点：
- `probe_model_net`：PE 出网常走代理/特殊 DNS，超时键沿用现有配置；
- 盘符识别：`盘符类型（是否 U 盘）` 在 PE 下 Win32 判定不可靠，降级为"无法判定"展示，不阻塞。

**兼容性风险（M2 最大的未知数）**：PyInstaller exe 在 PE 的可运行性必须实机验证。
预案：若主 exe（Py3.10）不行，退 Win7 exe（Py3.8，无 WebView2 依赖链更短）；
再不行，链路 A 兜底（采集脚本 + 回分析机分析），M2 只是体验增强，不阻塞交付。

---

## 5. 离线修复命令集设计（M4，逐项独立交付）

前提：目标盘已识别，离线 hive 已挂载（挂载/卸载由服务封装，命令不裸写 reg load）。

| 修复项 | 命令形态 | 风险等级 | 备注 |
|---|---|---|---|
| 禁用问题驱动/服务 | 离线改 `Services\<名>` 的 Start=4 | 中 | 蓝屏死循环头号解法；自动备份原值到 JSON，可回滚 |
| 卸载最近补丁 | `DISM /Image:<win> /Remove-Package /PackageName:<名>` | 高 | 默认列出 3 天内补丁供选择，不自动执行 |
| 回滚/删除问题驱动 | `DISM /Image:<win> /Remove-Driver /Driver:oemXX.inf` | 高 | setupapi.dev.log 提供嫌疑清单 |
| 组件存储修复 | `DISM /Image:<win> /Cleanup-Image /RestoreHealth /Source:<U盘WIM>` | 中 | 需提供源（U 盘带 install.wim 或指定网络源） |
| 重建引导 | `bcdboot <win>\Windows /s <系统盘> /f ALL` | 高 | 现有 HARD_DENY 的 bcdedit 不解禁，bcdboot 单独白名单评估 |
| 磁盘修复 | `chkdsk <盘>: /f` | 高 | 只在 WinRE 推荐（PE 下对运行盘危险），强制确认卡片二次文案 |

管控原则：
- 全部走现有确认卡片（勾选/拒绝/遇错即停/留痕），AI 只提方案；
- HARD_DENY_WRITE 扩充离线危险形态：`/Remove-Package` 全量、`format`、`clean`、
  对非目标盘的任何写命令；
- **每次修复前自动落一份回滚信息**（原 hive 值/包名/驱动 inf），写入 U 盘报告目录；
- 修复后自动复采同模块 JSON（如 Services），前后对比进工单附录。

---

## 6. 对正常系统环境的隔离保障（评审确认项）

PE 场景功能与正常模式共用同一套代码，隔离原则：**全部增量添加，正常模式默认路径逐位不变**。

| 改动项 | 对正常模式的影响 | 隔离手段 |
|---|---|---|
| --headless 启动参数 | 零影响，不传参数走原路径 | 复用 v2.13 已有并验证过的 --web 分支（只起服务不开窗口），不新造轮子 |
| 监听地址可配 | 默认值仍为 127.0.0.1，行为不变 | 仅 headless + lan_access:true 才绑 0.0.0.0 |
| 访问口令校验 | 正常模式不激活，不会误锁本机使用 | 校验只在 headless+lan 分支内生效 |
| lan_access / lan_token 配置键 | config.json 不写也照常（DEFAULT_CONFIG 注册默认 false） | 默认关闭 |
| DiagKit-PE.ps1 | 独立新文件，DiagKit.ps1 / Probes.ps1 一行不改 | 零接触 |
| pe-* 模块 JSON | 与正常体检产物互不混淆（PE_* 独立目录 + 模块名前缀），ingest 通用解析 | 命名隔离 |
| 离线修复命令 | 走同一套确认卡片/三道闸/留痕；HARD_DENY 扩充只新增拒绝，不放宽现有白名单 | 单向收紧 |

**回归硬性要求**：M2 落地后，回归新增 `pemode` 分节，专门断言"默认关闭"——
lan_access 默认 false；口令未激活时 /api/* 不校验；不传 --headless 时启动路径与 v2.23 一致；
DiagKit-PE.ps1 存在且 DiagKit.ps1 未被修改。交付前同一 U 盘先跑 PE 验收、再插正常机器
跑双 exe 冒烟，两模式全绿才算完成。

**已知残余风险**：server.py 为两模式共用文件，改绑定时理论上存在碰坏正常模式的可能，
以上回归清单即为针对性防线。

## 7. 风险与未决问题

1. **exe 在 PE 的兼容性**：唯一无法在开发环境验证的点，安排在 M3 首项实测；预案见 §4。
2. **PE 版本碎片**：运维自备 PE 各不相同（10/11、有无 PS 组件）。脚本对缺组件做检测并
   明确报缺哪一项，不做静默降级。
3. **局域网暴露面**：token + 绑定开关缓解；另加"口令错误 5 次锁 60 秒"。
4. **U 盘只读回退**：沿用现有逻辑（报告落程序目录），PE 下 U 盘多为可写，不额外处理。
5. **BitLocker**：检测到 `fveapi`/加密卷时提示先解锁（`manage-bde -unlock` 列入白名单只读用法），
   不自动解锁。
6. **性能**：崩溃机 RAM 有限，OpsAgent 进程约 60~80MB，DISM ScanHealth 可能跑数分钟——
   采集脚本默认用 /CheckHealth（秒级），ScanHealth 作为可选参数。

---

## 8. 里程碑与工作量

| 里程碑 | 内容 | 工作量 | 验证方式 |
|---|---|---|---|
| M1 | DiagKit-PE.ps1 + JSON 输出对齐 | 1.5~2 天 | 本机模拟离线 hive（拷贝本机 config hive + reg load）+ evtx/dmp 真实文件回归 |
| M2 | --headless + lan_access/lan_token + 5 次锁定 | 1 天 | 开发环境无 GUI 起服务、远程浏览器全流程、口令校验 |
| M3 | PE/WinRE 实机验收 | 0.5 天（需实机） | 验收清单：exe 启动、联网、脚本采集、远程操作、修复演练 |
| M4 | 离线修复命令集 | 每项 0.5~1 天，按需 | 每项带回滚测试；先做"禁用驱动"（价值最高） |

**M3 验收清单（给你）**：① PE 版本与已装组件截图；② `OpsAgent.exe 8899 --headless` 能否起服务；
③ 笔记本浏览器能否打开界面与口令登录；④ `DiagKit-PE.ps1 -List` 能否识别崩溃系统盘；
⑤ 五项采集 JSON 是否落 U 盘且分析机可导入；⑥ 模型接口从 PE 是否可达（含代理情形）。

---

## 9. 文档联动

本方案落地 M1+M3 后，工具介绍文档"能力边界"中
"开不了机、进不了系统的机器……本工具不覆盖"改写为：
"开不了机的机器支持 WinRE/PE 离线采集与远程 AI 归因（软件层可修复，硬件层仍判得准、修不了）"。
