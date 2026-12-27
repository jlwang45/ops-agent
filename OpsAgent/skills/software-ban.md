---
id: software-ban
name: 企业软件禁用清单核查
category: 合规
priority: 92
summary: 对照企业《软件禁用清单》核查本机/报告中的已装软件，命中项按报备/卸载合规路径处置
triggers: 禁用清单,软件禁用,违规安装,违禁软件,禁装软件,装了禁用软件,违规软件,清单核查,软件合规
keywords: 禁用,违禁,违规,清单,卸载,报备,合规,不允许,不能装,装机限制,查软件,装了什么
signals: 禁用.{0,8}(软件|清单|名单),违规.{0,8}(安装|软件|装了),(公司|企业|IT).{0,6}禁止,(能|可以|允许|让).{0,4}安装.{0,8}(吗|么|嘛),(禁止|不许|不让|不得)安装,不(让|许|得)装.{0,6}软件,(装了|安装了)禁用
evidence: json,html,csv,txt,log
probes: installed-apps
modules: startup,security
---

## 适用信号
- 用户要求"按禁用清单核对装了什么 / 有没有装违规软件 / 某软件能不能装"。
- 上传的体检报告任务中需要做软件合规核查（installed-apps 数据）。
- 发现来源不明或与岗位不符的软件（如设计岗之外的 CAD/EDA），主动比对。

## 执行流程

### 第 1 步：取得已安装软件清单（按场景三选一）
- **本机核查**：`collect(scope="quick")` 传 `installed-apps`（含软件名、版本、安装日期）。
- **上传报告**：用 `read_upload` 读报告的"已安装软件"章节（先看结构大纲定位）。
- **补采**：`run_readonly_command` 查注册表卸载键
  `reg query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall /s /v DisplayName`
  （32/64 位与 HKCU 各查一次，避免漏报）。

### 第 2 步：与清单匹配（判据见下节）
逐项比对，命中项记录：软件名、版本、安装日期、安装路径。清单没有但疑似同族（如某软件的国内换壳版、绿版、便携版）也要单独列出标注"疑似"。

### 第 3 步：合规处置（红线）
- **不要擅自卸载**。员工日常软件的卸载属写操作：走 `run_write_command` 写清 command 与 purpose，等用户确认；**不确定岗位是否特许时只报备不动手**。
- 卸载/禁用企业管控类软件（杀软、DLP、准入）：默认只走 **IT 报备**，不提交命令；仅当管理员调试模式已开启（用户发送暗语「我是管理员」且管理员身份校验通过）时，可按用户要求通过 run_write_command 提交卸载/改配置/改注册表/设为效率模式等操作，逐项经确认卡片批准。
- **绝不建议**绕过管控、改名躲检测、用便携版替代等规避手段（管理员模式下也优先正规卸载/配置调整）。

## 判据规则（企业《软件禁用清单》，除特别注明外均为"全员禁用"）

### 设计 / 工程类
Altium Designer、CATIA、Cadence、HyperLynx、Matlab、PADS、ProEngineer、Keyshot、Cinema 4D、Mathematica、Multisim、QXDM、QPST、Qualcomm_WriteBarcode、keil、Quartus、Rhinoceros、VCS、Abaqus、altair、eplan electric p8、CST、3DEXPERIENCE（Dassault Systemes）、MarvelousDesigner、Gurobi、MiniTab、ArcGIS、Sketchup、123D Design、understand、MFG-tools、SolidWorks

### CAD / Autodesk 类
Autodesk 3ds Max、Autodesk AutoCAD、Autodesk Navisworks Manage、Autodesk A360 Collaboration for Revit、Apower CAD Viewer、CAD迷你看图、浩辰CAD看图王

### Adobe 全家桶
Flash Professional、After Effects、Premiere、Dreamweaver、Fireworks、XD、Anchor、Captivate、Acrobat、Acrobat DC、InDesign、Photoshop、Illustrator、Audition、Media Encoder

### 图形 / 录屏 / 看图
CorelDRAW、V-ray、ZBrush、red giant、red shift、izotope、VEGAS Pro、Figma、Axure RP、MockingBot、Xmind、Mindmanager、ACDSee、ABC看图、FastStone Capture、Apower GIF、ApowerREC、EV录屏

### 远程控制 / 虚拟化
TeamViewer、RealVNC Viewer、VMware Player、VMware Workstation、Parallels Desktop、Docker Desktop

### 压缩
360压缩、WinRAR、WinZip

### PDF 类
PDF-XChange、PDF24 Creator、SumatraPDF、嗨格式PDF转换器、极光PDF阅读器、极速PDF阅读器、福昕PDF编辑器、福昕阅读器、福昕云文档、"PDF编辑器"（泛称，需人工确认具体产品）

### 办公 / 效率
Microsoft Office（含 Word/Excel/PowerPoint 等 Office 组件）、Microsoft Visio、Microsoft Project、印象笔记、小黑记事本、1Password

### 开发 / 终端 / 数据库
Microsoft Visual Studio、Visual Studio Community、Microsoft Visual FoxPro（**仅教育部门豁免，其余禁用**）、PyCharm、IDEA、GoLand、WebStorm、DataGrip、Cursor、Windsurf、Trae（国际版）、QT（指 Qt 开发框架，勿与系统同名文件混淆）、Enterprise Architect、InstallShield、Visual Build、Zend Studio、UltraEdit、UEStudio、UltraCompare、Beyond Compare、EmEditor、Jprofiler、Navicat/Navicat lite、SQLyog、kafka tool（Offset Explorer）、Fiddler、apipost、apifox、postman、Appscan、Acunetix AWVS、Sybase PowerDesigner、ActivePerl、Anaconda/Miniconda、MobaXterm、SecureCRT、Termius

### 安全 / 管控类
火绒、金山 kislive、Symantec DLP

### 其他
2345（含其全家桶软件）、everything、Omnipeek

### 匹配规则
1. **模糊匹配**：忽略大小写、版本号与年份后缀（Photoshop 2024 = Photoshop）。
2. **前缀/家族匹配**：`2345` 覆盖 2345 看图王/浏览器/压缩等全家桶；`Microsoft Office` 覆盖 Word/Excel/PowerPoint/OneNote 等组件；Adobe 系列按组件名独立命中。
3. **置信度标注**：组件级命中（如 Office 套件里只装了 Access）和泛称命中（"PDF编辑器"）必须标注"需人工确认"，不要直接下违规结论。
4. **管控软件冲突提示**：清单中 Symantec DLP、火绒、金山 kislive 属安全管控类软件——默认走 IT 报备、不提交卸载命令；管理员调试模式开启后可按用户要求提交卸载（经确认卡片）；在结论中明确提示"该软件同时是管控软件，处置需走报备或管理员模式确认流程"。

## 输出模板
```
【软件禁用清单核查结果】
- 核对范围：xx（installed-apps 探针 / 上传报告 / 注册表，共 N 条记录，采集时间 xx）
- 命中禁用清单（M 项）：
  1. 软件名 | 版本 | 安装日期 | 处置分级【IT 报备/员工可自卸（经确认）】
- 疑似同族/待确认（K 项）：…（标注"需人工确认"）
- 未发现禁用软件（或：未能覆盖的部分与原因）
- 处置建议：报备话术 / 卸载命令（仅走 run_write_command 并确认）
```
