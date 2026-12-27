#Requires -Version 5.1
<#
.SYNOPSIS
    DiagKit 点采探针库（便携只读版）

.DESCRIPTION
    与 DiagKit.ps1（全面体检）互补的"定向点采"工具：AI 或运维人员点名要某个维度的数据，
    只跑对应探针，几秒~几十秒返回一份小 JSON。每个探针只读，不修改目标机任何设置。

    探针清单（-List 可查看）：
      updates          系统更新：已装补丁 / 待重启标记 / 更新失败事件 / 更新服务状态
      defender         安全防护：Defender 状态与病毒库 / 威胁历史 / 排除项 / 其他 AV 注册
      installed-apps   已安装软件清单（含版本与安装日期）
      scheduled-tasks  非微软计划任务：状态 / 上次运行 / 结果码
      printers         打印机：列表 / 默认 / 脱机 / 打印任务 / Spooler 状态
      usb              USB：历史插过的存储设备 / 当前 USB 设备
      battery          电池：电量/供电状态 / 设计容量 / 满充容量 / 健康度(损耗) / 循环次数
      shares           文件共享：SMB 共享 / 会话 / 打开的文件
      gpo              组策略：计算机 / 用户策略应用摘要
      gpu              显卡与显示：型号 / 驱动版本与日期 / 分辨率 / 状态
      disk-health      硬盘深度健康：磨损 / 通电时间 / 温度 / SMART 细项
      network-detail   网络细节：代理 / DNS / hosts / 防火墙 / WLAN 信号 / 网关
      recent-crashes   14 天内应用程序崩溃 / 挂起清单（含故障模块）
      startup-detail   自启动细节：Run 键命令行 / 启动文件夹 / 自启服务
      time-sync        时间同步：w32tm 状态 / 时区 / 上次同步
      disk-cleanup     系统盘冗余数据：可清理项容量测量 / Windows.old / 组件存储分析
      large-files      大文件排查：各固定磁盘 >=100MB 大文件 Top25（数据盘全扫）

    用法：
      powershell -ExecutionPolicy Bypass -File .\Probes.ps1 -Probes updates,defender
      powershell -ExecutionPolicy Bypass -File .\Probes.ps1 -Probes all
      powershell -ExecutionPolicy Bypass -File .\Probes.ps1 -List

    输出：JSON 同时写到文件并打印到 stdout（===PROBE_JSON_BEGIN=== ... ===PROBE_JSON_END===
    标记之间），调用方解析标记之间即可。未命中 / 权限不足的条目会带「错误/降级」说明，
    不会静默缺失。

.NOTES
    安全声明：全程只读，唯一写入的是输出目录下的 JSON 报告文件。
#>

[CmdletBinding()]
param(
    [string[]] $Probes,
    [string] $OutputDir,
    [string] $OutFile,
    [switch] $List,
    [switch] $Quiet
)

$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }

$Script:ToolName    = 'DiagKit 点采探针'
$Script:ToolVersion = '1.0'
$Script:StartTime   = Get-Date
$ProbeErrors        = @()
$Script:IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# ---------------------------------------------------------------- 探针清单
$PROBE_DEFS = [ordered]@{
    'updates'         = '系统更新：已装补丁、待重启标记、更新失败事件、更新服务状态'
    'defender'        = '安全防护：Defender 状态/病毒库日期/威胁历史/排除项、其他杀软注册状态'
    'installed-apps'  = '已安装软件清单（含版本与安装日期）'
    'scheduled-tasks' = '非微软计划任务：状态、上次运行时间与结果码'
    'printers'        = '打印机：列表、默认、脱机、打印任务、Spooler 状态'
    'usb'             = 'USB：历史插过的存储设备、当前 USB 设备'
    'battery'         = '电池：型号/电量/供电状态、设计容量、满充容量、健康度/损耗、循环次数（WMI + powercfg 电池报告兜底）'
    'shares'          = '文件共享：SMB 共享、会话、打开的文件'
    'gpo'             = '组策略：计算机/用户策略应用摘要（gpresult /r）'
    'gpu'             = '显卡与显示：型号、驱动版本与日期、分辨率、状态'
    'disk-health'     = '硬盘深度健康：磨损、通电时间、温度、SMART 细项'
    'network-detail'  = '网络细节：代理、DNS、hosts、防火墙、WLAN 信号、网关'
    'recent-crashes'  = '14 天内应用程序崩溃/挂起清单（含故障模块与异常代码）'
    'startup-detail'  = '自启动细节：Run 键命令行、启动文件夹、自启服务与延迟标记'
    'time-sync'       = '时间同步：w32tm 状态、时区、上次同步'
    'certs'           = '证书体检：本机证书存储中已过期/90 天内到期证书（个人/根/中间 CA）'
    'browser'         = '浏览器：默认浏览器、已装浏览器清单、Edge 启动加速/预启动策略'
    'wsl'             = 'WSL：功能状态、发行版清单与运行状态'
    'mapped-drives'   = '网络映射驱动器：盘符、远程路径、可用空间、net use 状态'
    'env-vars'        = '环境变量：PATH 长度/重复项/失效目录、代理与 JAVA_HOME 等关键变量'
    'security-log'    = '[管理员] 安全日志取证：登录失败/成功、账户锁定、审计日志被清、特权登录（近 7 天）'
    'disk-cleanup'    = '系统盘冗余数据：可清理项容量测量（临时目录/更新缓存/回收站/休眠文件/崩溃转储）、Windows.old 检测、组件存储分析（管理员，约 40 秒）'
    'large-files'     = '大文件排查：各固定磁盘 >=100MB 大文件 Top25（系统盘跳过 Windows/Program Files/ProgramData），单盘扫描上限 90 秒'
}

if ($List) {
    Write-Output ('共 {0} 个探针：' -f $PROBE_DEFS.Count)
    foreach ($k in $PROBE_DEFS.Keys) { Write-Output ('  {0,-16} {1}' -f $k, $PROBE_DEFS[$k]) }
    return
}

function Write-Step($t) { if (-not $Quiet) { Write-Host ('   · ' + $t) -ForegroundColor DarkGray } }

# 取前 N 行字符串（截长），避免报告被个别字段撑爆
function Clip([string]$s, [int]$n = 400) {
    if ([string]::IsNullOrEmpty($s)) { return '' }
    $s = ($s -replace "`r", '')
    if ($s.Length -gt $n) { return $s.Substring(0, $n) + '…' }
    return $s
}

function FmtDate($d) { if ($d) { try { return ([datetime]$d).ToString('yyyy-MM-dd HH:mm') } catch { return ('' + $d) } } return '' }

# 运行原生控制台命令并按其真实输出编码解码成文本。
# 实测（中文 Windows）：w32tm / gpresult 跟随控制台输出代码页（OEM/GBK）；
# netsh 重定向时固定输出 UTF-8。因此 netsh 用 -Pass 保持 UTF-8，其余按 OEM 解码。
function Invoke-Native([scriptblock]$sb, [switch]$Pass) {
    $prev = [Console]::OutputEncoding
    try {
        if (-not $Pass) {
            $oemcp = 936
            try { $oemcp = [int](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Nls\CodePage' -ErrorAction Stop).OEMCP } catch { }
            [Console]::OutputEncoding = [System.Text.Encoding]::GetEncoding($oemcp)
        }
        return ((& $sb) | Out-String)
    } catch { return '' }
    finally { try { [Console]::OutputEncoding = $prev } catch { } }
}

# ================================================================ 探针实现
function Probe-updates {
    $o = [ordered]@{}
    $hf = @()
    try { $hf = @(Get-HotFix -ErrorAction Stop) } catch { $o['补丁清单错误'] = $_.Exception.Message }
    $o['已装补丁数'] = $hf.Count
    $o['最近补丁'] = @($hf | Sort-Object { if ($_.InstalledOn) { $_.InstalledOn } else { [datetime]::MinValue } } -Descending |
        Select-Object -First 12 | ForEach-Object {
            [pscustomobject]@{ ID = $_.HotFixID; 类型 = $_.Description; 安装于 = (FmtDate $_.InstalledOn) }
        })
    $rb = @()
    foreach ($kv in @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')) {
        if (Test-Path $kv) { $rb += (Split-Path $kv -Leaf) }
    }
    $o['待重启标记'] = @($rb)
    $o['待重启说明'] = $(if ($rb.Count -gt 0) { '存在待重启的更新/组件，重启后可能解决某些"装了补丁还出问题"的现象' } else { '无待重启标记' })
    $fails = @()
    try {
        $fails = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WindowsUpdateClient' } -MaxEvents 20 -ErrorAction Stop |
            Where-Object { $_.Level -le 3 } | Select-Object -First 8 | ForEach-Object {
                [pscustomobject]@{ 时间 = (FmtDate $_.TimeCreated); 级别 = $_.LevelDisplayName; 事件ID = $_.Id; 摘要 = (Clip ($_.Message -replace "`r`n", ' ') 120) }
            })
    } catch {
        # “无匹配事件”是正常情况，不算错误
        if ($_.Exception.Message -notmatch 'No events|没有事件|找不到|与指定的选择条件|no events were found') {
            $o['更新失败事件错误'] = $_.Exception.Message
        }
    }
    $o['更新失败事件'] = $fails
    $o['更新服务'] = @(Get-Service wuauserv, UsoSvc, BITS -ErrorAction SilentlyContinue |
        Select-Object Name, DisplayName, Status, StartType)
    return $o
}

function Probe-defender {
    $o = [ordered]@{}
    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        $o['Defender'] = [pscustomobject]@{
            服务启用     = $mp.AMServiceEnabled
            实时防护     = $mp.RealTimeProtectionEnabled
            行为监控     = $mp.BehaviorMonitorEnabled
            防病毒启用   = $mp.AntivirusEnabled
            病毒库版本   = $mp.AntivirusSignatureVersion
            病毒库更新   = (FmtDate $mp.AntivirusSignatureLastUpdated)
            最近快速扫描 = (FmtDate $mp.QuickScanEndTime)
            最近完整扫描 = (FmtDate $mp.FullScanEndTime)
        }
        if ($mp.AntivirusSignatureLastUpdated -and ((Get-Date) - $mp.AntivirusSignatureLastUpdated).TotalDays -gt 14) {
            $o['提示'] = '病毒库超过 14 天未更新'
        }
    } catch { $o['Defender'] = '不可用（' + (Clip $_.Exception.Message 80) + '）——可能被第三方杀软接管或服务被关' }
    $th = @()
    try {
        $th = @(Get-MpThreatDetection -ErrorAction Stop | Sort-Object { $_.InitialDetectionTime } -Descending |
            Select-Object -First 10 | ForEach-Object {
                [pscustomobject]@{ 检出时间 = (FmtDate $_.InitialDetectionTime); 威胁ID = ($_.ThreatID); 资源 = (Clip ($_.'Resources' -join '; ') 160); 已处置 = ($_.ThreatStatusID) }
            })
    } catch { }
    $o['Defender威胁历史'] = $th
    try {
        $pref = Get-MpPreference -ErrorAction Stop
        $o['Defender排除项'] = [pscustomobject]@{
            路径 = @($pref.ExclusionPath); 扩展名 = @($pref.ExclusionExtension); 进程 = @($pref.ExclusionProcess)
        }
    } catch { }
    $avs = @()
    try {
        $avs = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop |
            Select-Object displayName, productState, pathToSignedProductExe)
    } catch { $o['SecurityCenter2错误'] = $_.Exception.Message }
    $o['注册的杀毒产品'] = $avs
    $o['productState解码说明'] = 'productState 十六进制第 2 位为 1x/11 表示实时防护开启；0x00000010/0x00101000 类值需逐台比对，仅作线索'
    return $o
}

function Probe-installed-apps {
    $o = [ordered]@{}
    $keys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*')
    $apps = @(Get-ItemProperty $keys -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } |
        ForEach-Object {
            $id = ''
            if ($_.InstallDate -match '^\d{8}$') { $id = ($_.InstallDate.Substring(0,4) + '-' + $_.InstallDate.Substring(4,2) + '-' + $_.InstallDate.Substring(6,2)) }
            [pscustomobject]@{ 名称 = $_.DisplayName; 版本 = $_.DisplayVersion; 发布者 = (Clip $_.Publisher 40); 安装于 = $id }
        })
    $o['已安装程序数'] = $apps.Count
    $o['清单（按安装日期新→旧，最多 40）'] = @($apps | Where-Object { $_.安装于 } | Sort-Object 安装于 -Descending | Select-Object -First 40)
    $o['说明'] = '未带安装日期的条目未列出；完整清单可查询注册表 Uninstall 键（只读命令 Get-ItemProperty）'
    return $o
}

function Probe-scheduled-tasks {
    $o = [ordered]@{}
    $tasks = @()
    try {
        $tasks = @(Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } |
            ForEach-Object {
                $i = $null
                try { $i = $_ | Get-ScheduledTaskInfo -ErrorAction Stop } catch { }
                [pscustomobject]@{
                    任务     = ($_.TaskPath + $_.TaskName)
                    状态     = ('' + $_.State)
                    上次运行 = $(if ($i) { FmtDate $i.LastRunTime } else { '' })
                    上次结果 = $(if ($i) { $i.LastTaskResult } else { '' })
                    下次运行 = $(if ($i) { FmtDate $i.NextRunTime } else { '' })
                }
            })
    } catch { $o['错误'] = $_.Exception.Message }
    $o['非微软计划任务数'] = $tasks.Count
    $o['清单（最多 40）'] = @($tasks | Select-Object -First 40)
    $o['异常结果码提示'] = 'LastTaskResult 非 0 的任务值得追问：267009=任务尚未运行，0xC0000134/0x8007xxx=依赖缺失或权限问题'
    return $o
}

function Probe-printers {
    $o = [ordered]@{}
    $ps = @()
    try { $ps = @(Get-CimInstance Win32_Printer -ErrorAction Stop) } catch { $o['错误'] = $_.Exception.Message }
    $o['打印机列表'] = @($ps | ForEach-Object {
        [pscustomobject]@{
            名称   = $_.Name
            默认   = $_.Default
            脱机   = $_.WorkOffline
            共享   = $_.Shared
            端口   = $_.PortName
        } })
    $jobs = @()
    try {
        $jobs = @(Get-Printer -ErrorAction SilentlyContinue | ForEach-Object { Get-PrintJob -PrinterName $_.Name -ErrorAction SilentlyContinue } |
            Select-Object -First 15 | ForEach-Object {
                [pscustomobject]@{ 打印机 = $_.PrinterName; 文档 = (Clip $_.DocumentName 60); 状态 = $_.JobStatus; 大小 = $_.Size; 提交者 = $_.UserName }
            })
    } catch { }
    $o['队列中的打印任务'] = $jobs
    $o['Spooler服务'] = @(Get-Service Spooler -ErrorAction SilentlyContinue | Select-Object Name, Status, StartType)
    return $o
}

function Probe-usb {
    $o = [ordered]@{}
    $stor = @()
    try {
        $stor = @(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR\*\*' -ErrorAction Stop |
            ForEach-Object { [pscustomobject]@{ 设备 = $_.FriendlyName; 服务 = $_.Service } })
    } catch { $o['USBSTOR错误'] = $_.Exception.Message }
    $o['历史 USB 存储设备数'] = $stor.Count
    $o['历史 USB 存储设备'] = @($stor | Select-Object -First 20)
    $cur = @()
    try {
        $cur = @(Get-PnpDevice -PresentOnly -Class USB -ErrorAction Stop | Select-Object -First 25 |
            ForEach-Object { [pscustomobject]@{ 设备 = $_.FriendlyName; 状态 = $_.Status; 实例ID = (Clip $_.InstanceId 70) } })
    } catch { $o['当前USB错误'] = $_.Exception.Message }
    $o['当前 USB 设备'] = $cur
    return $o
}

# 系统电池报告（powercfg /batteryreport /xml）：汇总驱动/ACPI 上报的设计容量、满充容量、
# 循环次数。root\wmi 的 BatteryStaticData 在部分机型（实测华为 HNL-WXX9）报「常规故障」，
# 此时靠它兜底；普通用户即可执行，临时 XML 读完即删。
function Get-BatteryReportData {
    $r = @{ ok = $false; Design = 0; Full = 0; Cycles = -1; Id = ''; Maker = ''; Chem = ''; Err = '' }
    $tmp = Join-Path $env:TEMP ('opsa_bat_' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.xml')
    try {
        Invoke-Native { powercfg /batteryreport /xml /output $tmp } | Out-Null
        if (Test-Path -LiteralPath $tmp) {
            $raw = [string](Get-Content -LiteralPath $tmp -Raw -Encoding UTF8 -ErrorAction Stop)
            $m = [regex]::Match($raw, '(?s)<Battery>(.*?)</Battery>')
            if ($m.Success) {
                $x = $m.Groups[1].Value
                $pick = {
                    param($tag)
                    $mm = [regex]::Match($x, '<' + $tag + '>([^<]*)</' + $tag + '>')
                    if ($mm.Success) { $mm.Groups[1].Value.Trim() } else { '' }
                }
                $r.Id = & $pick 'Id'
                $r.Maker = & $pick 'Manufacturer'
                $r.Chem = & $pick 'Chemistry'
                $d = & $pick 'DesignCapacity'
                $f = & $pick 'FullChargeCapacity'
                $c = & $pick 'CycleCount'
                if ($d -match '^\d+$' -and [int]$d -gt 0) { $r.Design = [int]$d }
                if ($f -match '^\d+$' -and [int]$f -gt 0) { $r.Full = [int]$f }
                if ($c -match '^\d+$') { $r.Cycles = [int]$c }
                $r.ok = (($r.Design -gt 0) -or ($r.Full -gt 0))
            }
        }
    } catch { $r.Err = (Clip $_.Exception.Message 80) }
    finally {
        try { if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue } } catch { }
    }
    return $r
}

function Probe-battery {
    $o = [ordered]@{}
    $bat = @()
    $qerr = ''
    try { $bat = @(Get-CimInstance Win32_Battery -ErrorAction Stop) } catch { $qerr = (Clip $_.Exception.Message 100) }
    if ($qerr) {
        # 查询本身失败 ≠ 没有电池：明确区分，避免把采集故障误读成"机器无电池"
        $o['查询状态'] = '查询 Win32_Battery 失败（是采集失败，不等于没有电池）：' + $qerr
        return $o
    }
    if ($bat.Count -eq 0) {
        $o['查询状态'] = 'Win32_Battery 返回 0 条：系统未识别到电池（台式机，或电池/驱动未被系统识别）'
        return $o
    }
    $b = $bat[0]
    $stNames = @{ 1 = '放电中'; 2 = '已接通电源'; 3 = '已充满'; 4 = '低电量'; 5 = '严重低电量'; 6 = '充电中'; 7 = '充电中(高)'; 8 = '充电中(低)'; 9 = '充电中(严重低)'; 10 = '未定义'; 11 = '部分充电' }
    $stCode = -1
    try { $stCode = [int]$b.BatteryStatus } catch { }
    $stName = if ($stNames.ContainsKey($stCode)) { $stNames[$stCode] } else { '未知' }
    $pct = if ($null -ne $b.EstimatedChargeRemaining) { ('{0}%' -f $b.EstimatedChargeRemaining) } else { '未知' }
    $o['电池状态'] = [pscustomobject]@{
        型号     = ('' + $b.Name).Trim()
        电量     = $pct
        供电状态 = ('{0}（{1}）' -f $stCode, $stName)
        电压mV   = $b.DesignVoltage
        电池数   = $bat.Count
    }

    # 容量与寿命：先 root\wmi 计数器（快），缺项再用 powercfg 电池报告 XML 补（兼容性好）
    $design = 0; $full = 0; $cycles = -1; $src = ''; $wmiErr = ''
    try {
        $sd = @(Get-CimInstance -Namespace root/wmi -ClassName BatteryStaticData -ErrorAction Stop)
        if ($sd.Count -gt 0 -and $sd[0].DesignedCapacity) { $design = [int]$sd[0].DesignedCapacity; $src = 'root\wmi' }
    } catch { $wmiErr = (Clip $_.Exception.Message 50) }
    try {
        $fc = @(Get-CimInstance -Namespace root/wmi -ClassName BatteryFullChargedCapacity -ErrorAction Stop)
        if ($fc.Count -gt 0 -and $fc[0].FullChargedCapacity) { $full = [int]$fc[0].FullChargedCapacity }
    } catch { }
    try {
        $cc = @(Get-CimInstance -Namespace root/wmi -ClassName BatteryCycleCount -ErrorAction Stop)
        if ($cc.Count -gt 0 -and $null -ne $cc[0].CycleCount) { $cycles = [int]$cc[0].CycleCount }
    } catch { }
    $repSrc = ''
    if ($design -le 0 -or $full -le 0 -or $cycles -lt 0) {
        $rep = Get-BatteryReportData
        if ($rep.ok -or $rep.Cycles -ge 0) {
            if ($design -le 0 -and $rep.Design -gt 0) { $design = $rep.Design; $repSrc = 'powercfg 电池报告(XML)' }
            if ($full -le 0 -and $rep.Full -gt 0) { $full = $rep.Full; if (-not $repSrc) { $repSrc = 'powercfg 电池报告(XML)' } }
            if ($cycles -lt 0 -and $rep.Cycles -ge 0) { $cycles = $rep.Cycles }
            if ($rep.Id -or $rep.Maker -or $rep.Chem) {
                $o['电池信息'] = [pscustomobject]@{ ID = $rep.Id; 厂商 = $rep.Maker; 化学 = $rep.Chem }
            }
        }
    }
    $cap = [ordered]@{}
    if ($design -gt 0) { $cap['设计容量'] = ('{0} mWh' -f $design) }
    if ($full -gt 0) { $cap['满充容量'] = ('{0} mWh' -f $full) }
    if ($design -gt 0 -and $full -gt 0) {
        $health = [math]::Round(100.0 * $full / $design, 1)
        if ($health -gt 100) { $health = 100 }
        $cap['健康度'] = ('{0}%' -f $health)
        $cap['损耗'] = ('{0}%' -f ([math]::Round(100.0 - $health, 1)))
    }
    if ($cycles -ge 0) { $cap['循环次数'] = $cycles }
    $srcs = @()
    if ($src) { $srcs += $src }
    if ($repSrc) { $srcs += $repSrc }
    if ($srcs.Count -gt 0) { $cap['数据来源'] = ($srcs -join ' + ') }
    if ($design -le 0 -and $full -le 0) {
        $cap['说明'] = '容量数据读取失败（不等于电池坏）：root\wmi 错误=' + $(if ($wmiErr) { $wmiErr } else { '无' }) + '；powercfg 电池报告也未取到。可管理员身份重跑，或查看 设置→系统→电源和电池'
    } elseif ($design -le 0 -and $full -gt 0) {
        $cap['说明'] = '仅取到满充容量、缺设计容量，无法算健康度（root\wmi 错误=' + $(if ($wmiErr) { $wmiErr } else { '无' }) + '）'
    }
    $o['容量与寿命'] = [pscustomobject]$cap
    return $o
}

function Probe-shares {
    $o = [ordered]@{}
    try {
        $o['SMB共享'] = @(Get-SmbShare -ErrorAction Stop | ForEach-Object {
            [pscustomobject]@{ 名称 = $_.Name; 路径 = $_.Path; 描述 = (Clip $_.Description 60) } })
    } catch { $o['SMB共享错误'] = $_.Exception.Message }
    try { $o['会话'] = @(Get-SmbSession -ErrorAction Stop | Select-Object ClientComputerName, ClientUserName, NumOpens) } catch { $o['会话错误'] = $_.Exception.Message }
    try { $o['打开的文件'] = @(Get-SmbOpenFile -ErrorAction Stop | Select-Object -First 15 ClientComputerName, Path, NumLocks) } catch { }
    $o['说明'] = '会话/打开文件通常需要管理员权限；共享清单是判断"这台机器是否在对外提供文件"的直接证据'
    return $o
}

function Probe-gpo {
    $o = [ordered]@{}
    try {
        $r = Invoke-Native { gpresult /r 2>$null }
        $o['gpresult原始输出（截断）'] = (Clip $r 3500)
        $o['要点'] = '看「计算机设置」与「用户设置」里应用了哪些 GPO，判断卡顿/管控/策略限制是否来自域策略'
    } catch { $o['错误'] = $_.Exception.Message }
    return $o
}

function Probe-gpu {
    $o = [ordered]@{}
    try {
        $o['显卡'] = @(Get-CimInstance Win32_VideoController -ErrorAction Stop | ForEach-Object {
            [pscustomobject]@{
                型号       = $_.Name
                驱动版本   = $_.DriverVersion
                驱动日期   = $(if ($_.DriverDate) { ([datetime]$_.DriverDate).ToString('yyyy-MM-dd') } else { '' })
                当前分辨率 = ('{0} x {1} @ {2}Hz' -f $_.CurrentHorizontalResolution, $_.CurrentVerticalResolution, $_.CurrentRefreshRate)
                状态       = $_.Status
                显存MB     = [math]::Round($_.AdapterRAM / 1MB)
            } })
    } catch { $o['错误'] = $_.Exception.Message }
    $o['提示'] = '驱动日期超过 3 年 + 蓝屏/花屏/渲染异常时，显卡驱动是首要嫌疑；双卡（核显+独显）注意驱动混装'
    return $o
}

$Script:NvmeSmartCs = @'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace DiagKit {
    public sealed class NvmeHealth {
        public int CriticalWarning;
        public double TemperatureC;
        public int AvailableSpare;
        public int AvailableSpareThreshold;
        public int PercentageUsed;
        public ulong DataUnitsRead;
        public ulong DataUnitsWritten;
        public double ReadTB;
        public double WrittenTB;
        public ulong PowerCycles;
        public ulong PowerOnHours;
        public ulong UnsafeShutdowns;
        public ulong MediaErrors;
        public ulong ErrorLogEntries;
        public int WarningTempMinutes;
        public int CriticalTempMinutes;
    }

    public static class NvmeSmart {
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr tmpl);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool DeviceIoControl(SafeFileHandle h, uint code, byte[] inBuf, int inSize, byte[] outBuf, int outSize, out int ret, IntPtr ov);

        // NVMe SMART/Health Log Page(0x02) 直读：Windows 对 NVMe 不透传 ATA SMART
        // （MSStorageDriver_FailurePredictStatus 无条目、可靠性计数器的 Wear 可能恒为 0 且通电小时为空）。
        public static NvmeHealth ReadHealth(int driveNo) {
            string path = @"\\.\PhysicalDrive" + driveNo;
            SafeFileHandle h = CreateFileW(path, 0, 7, IntPtr.Zero, 3, 0, IntPtr.Zero);
            if (h.IsInvalid) throw new Exception("open failed, win32=" + Marshal.GetLastWin32Error());
            try {
                byte[] inBuf = new byte[48];
                BitConverter.GetBytes(49).CopyTo(inBuf, 0);   // StorageAdapterProtocolSpecificProperty
                // STORAGE_PROTOCOL_SPECIFIC_DATA 从 AdditionalParameters(偏移 8) 开始
                BitConverter.GetBytes(3).CopyTo(inBuf, 8);    // ProtocolTypeNvme
                BitConverter.GetBytes(2).CopyTo(inBuf, 12);   // NVMeDataTypeLogPage
                BitConverter.GetBytes(2).CopyTo(inBuf, 16);   // SMART/Health Information 日志页
                BitConverter.GetBytes(unchecked((int)0xFFFFFFFF)).CopyTo(inBuf, 20); // NSID=全部
                BitConverter.GetBytes(40).CopyTo(inBuf, 24);  // ProtocolDataOffset（相对 PSD 起点）
                BitConverter.GetBytes(512).CopyTo(inBuf, 28); // ProtocolDataLength

                byte[] outBuf = new byte[48 + 512 + 16];
                int ret;
                bool ok = DeviceIoControl(h, 0x2D1400, inBuf, inBuf.Length, outBuf, outBuf.Length, out ret, IntPtr.Zero);
                if (!ok) throw new Exception("ioctl failed, win32=" + Marshal.GetLastWin32Error());
                if (ret < 48 + 512) throw new Exception("short reply=" + ret);

                int d = 48;   // STORAGE_PROTOCOL_DATA_DESCRIPTOR(48 字节) 之后是 512 字节健康日志
                NvmeHealth r = new NvmeHealth();
                r.CriticalWarning = (int)outBuf[d];
                r.TemperatureC = Math.Round(BitConverter.ToUInt16(outBuf, d + 1) - 273.15, 1);
                r.AvailableSpare = (int)outBuf[d + 3];
                r.AvailableSpareThreshold = (int)outBuf[d + 4];
                r.PercentageUsed = (int)outBuf[d + 5];
                r.DataUnitsRead = BitConverter.ToUInt64(outBuf, d + 32);
                r.DataUnitsWritten = BitConverter.ToUInt64(outBuf, d + 48);
                r.ReadTB = Math.Round(r.DataUnitsRead * 512000.0 / 1e12, 1);
                r.WrittenTB = Math.Round(r.DataUnitsWritten * 512000.0 / 1e12, 1);
                r.PowerCycles = BitConverter.ToUInt64(outBuf, d + 112);
                r.PowerOnHours = BitConverter.ToUInt64(outBuf, d + 128);
                r.UnsafeShutdowns = BitConverter.ToUInt64(outBuf, d + 144);
                r.MediaErrors = BitConverter.ToUInt64(outBuf, d + 160);
                r.ErrorLogEntries = BitConverter.ToUInt64(outBuf, d + 176);
                r.WarningTempMinutes = (int)BitConverter.ToUInt32(outBuf, d + 192);
                r.CriticalTempMinutes = (int)BitConverter.ToUInt32(outBuf, d + 196);
                return r;
            } finally { h.Dispose(); }
        }
    }
}
'@

function Get-NvmeSmartHealth {
    param([int]$DriveNo = 0)
    try {
        if (-not ('DiagKit.NvmeSmart' -as [type])) {
            Add-Type -TypeDefinition $Script:NvmeSmartCs -Language CSharp -ErrorAction Stop
        }
        return [DiagKit.NvmeSmart]::ReadHealth($DriveNo)
    } catch { return $null }
}

function ConvertTo-CritWarnText([int]$bits) {
    if ($bits -eq 0) { return '无' }
    $names = @('可用备用块低于阈值', '温度超阈值', '可靠性降级', '只读模式', '易失性备份失败', '持久性存储只读/降级')
    $out = @()
    for ($i = 0; $i -lt $names.Count; $i++) { if ($bits -band (1 -shl $i)) { $out += $names[$i] } }
    if ($out.Count -eq 0) { return ('0x{0:X2}' -f $bits) }
    return ($out -join '、')
}

function Probe-disk-health {
    # v2.41：NVMe 盘改为直读 SMART/Health 日志（0x02），拿到真实磨损百分比/通电小时/写入量/介质错误；
    # 只有读不到时才退回 Get-StorageReliabilityCounter（该接口对部分 NVMe 的 Wear 恒为 0、通电小时为空）。
    $o = [ordered]@{}
    $pds = @()
    try { $pds = @(Get-PhysicalDisk -ErrorAction Stop) } catch { $o['错误'] = $_.Exception.Message }
    $rows = @()
    foreach ($p in $pds) {
        $row = [ordered]@{ 型号 = $p.FriendlyName; 介质 = $p.MediaType; 总线 = $p.BusType; 健康状态 = $p.HealthStatus }
        $isNvme = ('' + $p.BusType) -eq 'NVMe'
        $devNo = -1
        try { $devNo = [int]$p.DeviceId } catch { }
        $h = $null
        if ($isNvme -and $devNo -ge 0) { $h = Get-NvmeSmartHealth -DriveNo $devNo }
        if ($h) {
            $row['温度'] = $h.TemperatureC
            $row['磨损'] = $h.PercentageUsed
            $row['通电小时'] = $h.PowerOnHours
            $row['通电次数'] = $h.PowerCycles
            $row['异常断电次数'] = $h.UnsafeShutdowns
            $row['可用备用块%'] = $h.AvailableSpare
            $row['备用块阈值%'] = $h.AvailableSpareThreshold
            $row['介质错误'] = $h.MediaErrors
            $row['错误日志条数'] = $h.ErrorLogEntries
            $row['数据读取TB'] = $h.ReadTB
            $row['数据写入TB'] = $h.WrittenTB
            $row['临界告警'] = (ConvertTo-CritWarnText $h.CriticalWarning)
            $row['高温时长'] = ('警告 ' + $h.WarningTempMinutes + ' 分钟 / 临界 ' + $h.CriticalTempMinutes + ' 分钟')
            $row['SMART来源'] = 'NVMe 健康日志直读(Log 0x02)'
        } else {
            if ($isNvme) { $row['NVMe直读'] = '不可用（需管理员权限或驱动不透传），已退回系统可靠性计数器（磨损可能不准）' }
            try {
                $rc = $p | Get-StorageReliabilityCounter -ErrorAction Stop
                if ($rc) {
                    $row['温度'] = $rc.Temperature
                    if ($rc.TemperatureMax) { $row['温度上限'] = $rc.TemperatureMax }
                    $row['磨损'] = $rc.Wear
                    $row['通电小时'] = $rc.PowerOnHours
                    $row['读错误总数'] = $rc.ReadErrorsTotal
                    $row['写错误总数'] = $rc.WriteErrorsTotal
                }
            } catch { $row['可靠性计数器'] = '不可用（通常需要管理员权限）' }
        }
        $rows += [pscustomobject]$row
    }
    $o['物理盘可靠性'] = $rows
    $o['提示'] = '磨损(已用寿命%)≥80% 规划更换、≥90% 立即换；临界告警非零 / 介质错误>0 / 可用备用块低于阈值 = 换盘信号；温度持续 >60°C 需查散热。NVMe 盘以健康日志直读为准，系统计数器的 Wear 恒为 0 时不可当作“无磨损”'
    return $o
}

function Probe-network-detail {
    $o = [ordered]@{}
    try {
        $ie = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction Stop
        $o['用户级代理(WinINET)'] = [pscustomobject]@{
            代理开关   = $ie.ProxyEnable
            代理服务器 = $ie.ProxyServer
            自动配置   = $ie.AutoConfigURL
        }
    } catch { }
    try { $o['系统级代理(WinHTTP)'] = (Clip ((Invoke-Native { netsh winhttp show proxy } -Pass) -replace "`r`n", ' | ').Trim() 200) } catch { }
    try {
        $o['DNS服务器'] = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction Stop | Where-Object { $_.ServerAddresses } |
            Select-Object InterfaceAlias, ServerAddresses)
    } catch { }
    $hostsLines = @()
    try {
        $hp = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
        if (Test-Path $hp) {
            $hostsLines = @(Get-Content $hp -ErrorAction Stop | Where-Object { $_ -and ($_ -notmatch '^\s*#') } | Select-Object -First 20)
        }
    } catch { }
    $o['hosts有效条目'] = $hostsLines
    try {
        $o['网卡(已连接)'] = @(Get-NetAdapter -ErrorAction Stop | Where-Object { $_.Status -eq 'Up' } |
            Select-Object Name, InterfaceDescription, LinkSpeed, MacAddress)
    } catch { }
    try {
        $o['网关'] = @(Get-NetIPConfiguration -ErrorAction Stop | Where-Object { $_.IPv4DefaultGateway } |
            ForEach-Object { [pscustomobject]@{ 网卡 = $_.InterfaceAlias; 网关 = $_.IPv4DefaultGateway.NextHop; IP = ($_.IPv4Address.IPAddress) } })
    } catch { }
    try { $o['WLAN状态'] = (Clip ((Invoke-Native { netsh wlan show interfaces } -Pass) -replace "`r`n", ' | ') 500) } catch { $o['WLAN状态'] = '无 WLAN 或查询失败' }
    try {
        $o['防火墙配置档'] = @(Get-NetFirewallProfile -ErrorAction Stop | Select-Object Name, Enabled)
    } catch { }
    return $o
}

function Probe-recent-crashes {
    $o = [ordered]@{}
    $start = (Get-Date).AddDays(-14)
    $crashes = @()
    try {
        $crashes = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 1000, 1002; StartTime = $start } -MaxEvents 40 -ErrorAction Stop |
            Select-Object -First 15 | ForEach-Object {
                $p = $_.Properties
                if ($_.Id -eq 1000) {
                    [pscustomobject]@{ 类型 = '程序崩溃'; 时间 = (FmtDate $_.TimeCreated); 程序 = $p[0].Value; 模块 = $p[3].Value; 异常代码 = $p[6].Value }
                } else {
                    [pscustomobject]@{ 类型 = '程序挂起'; 时间 = (FmtDate $_.TimeCreated); 程序 = $p[0].Value; 模块 = ''; 异常代码 = '' }
                }
            })
    } catch {
        if ($_.Exception.Message -notmatch 'No events|没有事件|找不到|与指定的选择条件|no events were found') {
            $o['错误'] = $_.Exception.Message
        }
    }
    $o['14天应用崩溃数'] = $crashes.Count
    $o['清单'] = $crashes
    $o['提示'] = '同一程序+同一模块反复出现=稳定性问题实锤；把模块名与蓝屏取证里的嫌疑驱动对齐看'
    return $o
}

function Probe-startup-detail {
    $o = [ordered]@{}
    $runItems = @()
    foreach ($k in @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce')) {
        try {
            $item = Get-Item $k -ErrorAction Stop
            foreach ($n in $item.GetValueNames()) {
                $runItems += [pscustomobject]@{ 位置 = (Split-Path $k -Leaf); 名称 = $n; 命令 = (Clip $item.GetValue($n) 160) }
            }
        } catch { }
    }
    $o['Run键自启项'] = $runItems
    $sf = @()
    try {
        foreach ($d in @([Environment]::GetFolderPath('CommonStartup'), [Environment]::GetFolderPath('Startup'))) {
            if ($d -and (Test-Path $d)) {
                $sf += @(Get-ChildItem $d -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ 位置 = '启动文件夹'; 名称 = $_.Name; 命令 = $_.FullName } })
            }
        }
    } catch { }
    $o['启动文件夹'] = $sf
    $svcs = @()
    try {
        $svcs = @(Get-CimInstance Win32_Service -Filter "StartMode='Auto'" -ErrorAction Stop | ForEach-Object {
            $delayed = ''
            try {
                $rk = Get-ItemProperty ('HKLM:\SYSTEM\CurrentControlSet\Services\' + $_.Name) -ErrorAction Stop
                if ($rk.PSObject.Properties.Name -contains 'DelayedAutostart') { $delayed = ('延迟=' + $rk.DelayedAutostart) }
            } catch { }
            [pscustomobject]@{ 服务 = $_.Name; 显示名 = (Clip $_.DisplayName 40); 状态 = $_.State; 延迟启动 = $delayed; 路径 = (Clip $_.PathName 140) }
        })
    } catch { $o['服务错误'] = $_.Exception.Message }
    $o['自启服务数'] = $svcs.Count
    $o['自启服务清单（最多 45）'] = @($svcs | Select-Object -First 45)
    return $o
}

function Probe-time-sync {
    $o = [ordered]@{}
    try {
        $tz = Get-TimeZone -ErrorAction Stop
        $o['时区'] = $tz.Id
    } catch { }
    try { $o['W32Time服务'] = (Get-Service W32Time -ErrorAction Stop | Select-Object Status, StartType) } catch { }
    try {
        $st = (Invoke-Native { w32tm /query /status 2>&1 })
        $o['同步状态'] = (Clip $st 600)
    } catch { $o['同步状态'] = 'w32tm 查询失败：' + $_.Exception.Message }
    $o['提示'] = '时钟偏差大 → Kerberos 认证失败/日志时间轴错乱，先查时间同步'
    return $o
}

function Probe-certs {
    $o = [ordered]@{}
    $now = Get-Date
    $soon = $now.AddDays(90)
    foreach ($store in @('My', 'Root', 'CA')) {
        $expired = @(); $expiring = @(); $total = 0
        try {
            $certs = @(Get-ChildItem ('Cert:\LocalMachine\' + $store) -ErrorAction Stop)
            $total = $certs.Count
            foreach ($c in $certs) {
                if ($c.NotAfter -lt $now) { $expired += $c }
                elseif ($c.NotAfter -lt $soon) { $expiring += $c }
            }
            $o[($store + '存储证书总数')] = $total
            $o[($store + '已过期证书')] = @($expired | Select-Object -First 8 |
                ForEach-Object { [pscustomobject]@{ 主题 = (Clip $_.Subject 70); 过期日 = $_.NotAfter.ToString('yyyy-MM-dd'); 指纹 = $_.Thumbprint } })
            $o[($store + '90天内到期')] = @($expiring | Select-Object -First 8 |
                ForEach-Object { [pscustomobject]@{ 主题 = (Clip $_.Subject 70); 到期日 = $_.NotAfter.ToString('yyyy-MM-dd'); 指纹 = $_.Thumbprint } })
        } catch { $o[($store + '存储')] = '读取失败：' + $_.Exception.Message }
    }
    $o['提示'] = '过期证书多=补丁/代理/VPN 认证故障高发原因；Root 存储出现陌生企业名根证书需安全复核'
    return $o
}

function Probe-browser {
    $o = [ordered]@{}
    try {
        $assoc = (Get-ItemProperty 'HKCU:\SOFTWARE\Microsoft\Windows\Shell\Associations\UrlAssociations\http\UserChoice' -ErrorAction Stop).ProgId
        $o['默认浏览器'] = $assoc
    } catch { }
    $browsers = @()
    try {
        $browsers = @(Get-ItemProperty 'HKLM:\SOFTWARE\Clients\StartMenuInternet\*\shell\open\command' -ErrorAction SilentlyContinue |
            ForEach-Object {
                $name = ($_.PSChildName -replace '^' + [regex]::Escape((Split-Path $_.PSPath -Parent).Split('\')[-1]) , '')
                [pscustomobject]@{ 浏览器 = ($_.PSParentPath -replace '.*StartMenuInternet\\', '' -split '\\')[0]; 命令 = (Clip $_.'(default)' 120) }
            })
    } catch { }
    if (-not $browsers.Count) {
        try {
            $browsers = @(Get-ChildItem 'HKLM:\SOFTWARE\Clients\StartMenuInternet' -ErrorAction Stop | ForEach-Object {
                $cmd = (Get-ItemProperty ($_.PSPath + '\shell\open\command') -ErrorAction SilentlyContinue).'(default)'
                [pscustomobject]@{ 浏览器 = $_.PSChildName; 命令 = (Clip $cmd 120) }
            })
        } catch { }
    }
    $o['已装浏览器'] = $browsers
    foreach ($edge in @('HKLM:\SOFTWARE\Policies\Microsoft\Edge', 'HKCU:\SOFTWARE\Policies\Microsoft\Edge')) {
        try {
            $pol = Get-ItemProperty $edge -ErrorAction Stop
            $o['Edge策略(启动加速/预启动)'] = [pscustomobject]@{
                StartupBoostEnabled = $pol.StartupBoostEnabled; AllowPrelaunch = $pol.AllowPrelaunch }
            break
        } catch { }
    }
    $o['提示'] = '浏览器"关了还在后台跑"多半是启动加速/预启动；默认浏览器被劫持看 UserChoice 是否异常'
    return $o
}

function Probe-wsl {
    $o = [ordered]@{}
    $feat = $null
    try {
        $feat = Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Windows-Subsystem-Linux -ErrorAction Stop
        $o['WSL功能状态'] = $feat.State
    } catch { $o['WSL功能状态'] = '查询失败（可能非管理员或系统不支持）：' + $_.Exception.Message }
    try {
        $out = (Invoke-Native { wsl --list --verbose 2>&1 })
        $txt = ($out | Out-String)
        if ($txt -match '没有已安装|no installed|not recognized|无法将') {
            $o['发行版'] = '无'
        } else {
            $o['发行版'] = (Clip $txt 500)
        }
    } catch { $o['发行版'] = 'wsl 命令不可用（未安装属正常）' }
    $o['提示'] = 'WSL 异常（vmmem 内存暴涨/启动失败）多为虚拟机平台被安全软件或更新破坏'
    return $o
}

function Probe-mapped-drives {
    $o = [ordered]@{}
    try {
        $drives = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=4' -ErrorAction Stop |
            ForEach-Object { [pscustomobject]@{ 盘符 = $_.DeviceID; 远程路径 = $_.ProviderName; 卷标 = $_.VolumeName; 可用GB = [math]::Round($_.FreeSpace/1GB, 1) } })
        $o['网络映射驱动器'] = $drives
    } catch { $o['网络映射驱动器'] = '查询失败：' + $_.Exception.Message }
    try {
        $sess = @(Invoke-Native { net use 2>&1 })
        $o['net use 状态'] = (Clip ($sess | Out-String) 600)
    } catch { }
    $o['提示'] = '断连的映射盘（可用GB 为空/状态错误）常导致"打开资源管理器卡几秒"；开机弹窗找不到盘符=登录脚本或 GPO 映射失效'
    return $o
}

function Probe-env-vars {
    $o = [ordered]@{}
    try {
        $pathUser = [Environment]::GetEnvironmentVariable('Path', 'User')
        $pathMachine = [Environment]::GetEnvironmentVariable('Path', 'Machine')
        $o['PATH(机器)长度'] = if ($pathMachine) { $pathMachine.Length } else { 0 }
        $o['PATH(用户)长度'] = if ($pathUser) { $pathUser.Length } else { 0 }
        $all = @(($pathMachine -split ';') + ($pathUser -split ';') | Where-Object { $_ })
        $dup = @($all | Group-Object { $_.Trim().ToLower() } | Where-Object { $_.Count -gt 1 } | Select-Object -First 6 | ForEach-Object { $_.Name })
        $o['PATH重复项(前6)'] = $dup
        $missing = @()
        foreach ($d in @($all | Select-Object -First 40)) {
            if ($d -and -not (Test-Path $d)) { $missing += $d }
        }
        $o['PATH中不存在的目录(前40检查)'] = @($missing | Select-Object -First 8)
        $o['PATH超长风险'] = (($all -join ';').Length -gt 2048)
    } catch { $o['PATH'] = '读取失败：' + $_.Exception.Message }
    foreach ($k in @('TEMP', 'TMP', 'JAVA_HOME', 'PYTHONPATH', 'HTTP_PROXY', 'HTTPS_PROXY')) {
        $v = [Environment]::GetEnvironmentVariable($k, 'Machine')
        if (-not $v) { $v = [Environment]::GetEnvironmentVariable($k, 'User') }
        if ($v) { $o[('环境变量' + $k)] = (Clip $v 120) }
    }
    $o['提示'] = 'PATH 里失效目录/重复项拖慢命令解析；残留的 HTTP_PROXY 代理变量是"网页打不开但 QQ 能上"的经典原因'
    return $o
}

# ---- 防御性路径拼接（环境变量缺失时返回空串，避免 Join-Path 抛错炸掉整个探针）
function JPath([string]$base, [string]$tail) {
    if ([string]::IsNullOrEmpty($base)) { return '' }
    try { return (Join-Path $base $tail) } catch { return '' }
}

# ---- 目录体积求和（只读测量，不删除；容错跳过无权限项）
function Measure-DirBytes([string]$p) {
    if ([string]::IsNullOrEmpty($p) -or -not (Test-Path -LiteralPath $p)) { return -1 }
    $sum = [long]0
    try {
        foreach ($f in (Get-ChildItem -LiteralPath $p -Recurse -Force -File -ErrorAction SilentlyContinue)) { $sum += $f.Length }
    } catch { }
    return $sum
}
function FmtMB([long]$b) {
    if ($b -lt 0) { return '（不存在）' }
    if ($b -ge 1GB) { return ('{0:N1} GB' -f ($b / 1GB)) }
    return ('{0:N0} MB' -f ($b / 1MB))
}

function Probe-disk-cleanup {
    $o = [ordered]@{}
    $sysRoot = $env:SystemRoot
    $sysDrive = if ($env:SystemDrive) { $env:SystemDrive } else { 'C:' }
    # 固定磁盘容量总览
    try {
        $o['固定磁盘容量'] = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction Stop |
            ForEach-Object {
                [pscustomobject]@{
                    盘符   = $_.DeviceID
                    卷标   = $_.VolumeName
                    总容量 = if ($_.Size) { ('{0:N1} GB' -f ($_.Size / 1GB)) } else { '' }
                    剩余   = if ($_.Size) { ('{0:N1} GB（{1:N0}%）' -f ($_.FreeSpace / 1GB), (100 * $_.FreeSpace / $_.Size)) } else { '' }
                }
            })
    } catch { $o['磁盘容量错误'] = $_.Exception.Message }
    # 可清理项容量测量（只测量，不删除）
    $items = [ordered]@{}
    $items['用户临时目录(%TEMP%)'] = $env:TEMP
    $items['系统临时目录'] = (JPath $sysRoot 'Temp')
    $items['Windows 更新缓存'] = (JPath $sysRoot 'SoftwareDistribution\Download')
    $items['传递优化缓存'] = (JPath $sysRoot 'ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache')
    $items['用户崩溃转储(CrashDumps)'] = (JPath $env:LOCALAPPDATA 'CrashDumps')
    $items['内核小型转储(Minidump)'] = (JPath $sysRoot 'Minidump')
    $items['缩略图缓存'] = (JPath $env:LOCALAPPDATA 'Microsoft\Windows\Explorer')
    $items['Windows Installer 补丁缓存(勿手动删)'] = (JPath $sysRoot 'Installer')
    $rows = @()
    foreach ($k in $items.Keys) {
        $rows += [pscustomobject]@{ 项目 = $k; 位置 = $items[$k]; 占用 = (FmtMB (Measure-DirBytes $items[$k])) }
    }
    # 回收站（各固定盘）
    $rbTotal = [long]0
    try {
        foreach ($d in @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction SilentlyContinue)) {
            $rb = ($d.DeviceID + '\$Recycle.Bin')
            $sz = Measure-DirBytes $rb
            if ($sz -gt 0) { $rbTotal += $sz }
        }
    } catch { }
    $rows += [pscustomobject]@{ 项目 = '回收站（全部固定盘）'; 位置 = '<盘>:\$Recycle.Bin'; 占用 = (FmtMB $rbTotal) }
    $o['可清理项测量'] = $rows
    # 页面文件 / 休眠文件（根目录隐藏系统文件）
    $sysFiles = @()
    foreach ($n in @('hiberfil.sys', 'pagefile.sys', 'swapfile.sys')) {
        try {
            $fi = Get-Item -LiteralPath ($sysDrive + '\' + $n) -Force -ErrorAction Stop
            $sysFiles += [pscustomobject]@{ 文件 = ('{0}\{1}' -f $sysDrive, $n); 占用 = (FmtMB $fi.Length) }
        } catch { }
    }
    $o['系统级文件'] = $sysFiles
    $o['休眠文件说明'] = 'hiberfil.sys 大小约为内存的 40-75%；不用休眠/快速启动时可经 powercfg /h off 关闭（写操作，需确认与管理员）'
    # Windows.old 检测（升级残留，通常 10-30GB）
    $old = @()
    foreach ($n in @('Windows.old', 'Windows10Upgrade', 'ESD')) {
        $p = ($sysDrive + '\' + $n)
        if (Test-Path -LiteralPath $p) { $old += [pscustomobject]@{ 位置 = $p; 占用 = (FmtMB (Measure-DirBytes $p)) } }
    }
    $o['升级残留(Windows.old等)'] = if ($old.Count) { $old } else { '无' }
    # WinSxS 组件存储分析（DISM 只读分析，需管理员，约 40 秒）
    if ($Script:IsAdmin) {
        try {
            $dism = (Invoke-Native { DISM.exe /Online /Cleanup-Image /AnalyzeComponentStore /English 2>&1 })
            $txt = ($dism | Out-String)
            $key = ''
            foreach ($ln in ($txt -split "`n")) {
                if ($ln -match 'Component Store Size|Actual Size|Reclaimable|recommended|cleanup') { $key += $ln.Trim() + ' | ' }
            }
            $o['组件存储(WinSxS)分析'] = if ($key) { (Clip $key 500) }
                elseif (($txt -replace '\s', '').Length -gt 0) { (Clip ($txt -replace '\s+', ' ') 500) }
                else { 'DISM 分析无输出（可能被安全策略拦截）；清理判据：WinSxS 实际大小>10GB 时用 DISM /StartComponentCleanup' }
        } catch { $o['组件存储(WinSxS)分析'] = 'DISM 分析失败：' + (Clip $_.Exception.Message 120) }
    } else {
        $o['组件存储(WinSxS)分析'] = '跳过（需管理员权限；清理判据：实际大小>10GB 且建议清理时，用 DISM /StartComponentCleanup）'
    }
    $o['提示'] = '以上全部为只读测量；实际清理属写操作，必须经用户确认并由管理员执行。Windows\Installer 与 WinSxS 禁止手动删除文件。'
    return $o
}

function Probe-large-files {
    $o = [ordered]@{}
    $sysDrive = if ($env:SystemDrive) { $env:SystemDrive } else { 'C:' }
    $disks = @()
    try { $disks = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction Stop) }
    catch { $o['错误'] = $_.Exception.Message; return $o }
    $skipTop = @('Windows', 'Program Files', 'Program Files (x86)', 'ProgramData')
    $capSec = 90          # 单盘扫描上限（秒），超时则输出已找到部分
    $minBytes = 100MB
    foreach ($d in $disks) {
        $root = ($d.DeviceID + '\')
        $isSys = ($d.DeviceID -eq $sysDrive)
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $stack = New-Object System.Collections.Generic.Stack[string]
        $stack.Push($root)
        $found = New-Object System.Collections.Generic.List[object]
        $truncated = $false
        while ($stack.Count -gt 0) {
            if ($sw.Elapsed.TotalSeconds -gt $capSec) { $truncated = $true; break }
            $dir = $stack.Pop()
            try {
                foreach ($f in [System.IO.Directory]::EnumerateFiles($dir)) {
                    try {
                        $fi = New-Object System.IO.FileInfo($f)
                        if ($fi.Length -ge $minBytes) {
                            $found.Add([pscustomobject]@{
                                路径     = $f
                                大小MB   = [math]::Round($fi.Length / 1MB, 0)
                                修改日期 = $fi.LastWriteTime.ToString('yyyy-MM-dd')
                            })
                        }
                    } catch { }
                }
                foreach ($sub in [System.IO.Directory]::EnumerateDirectories($dir)) {
                    try {
                        if ($isSys -and ($dir -eq $root) -and ($skipTop -contains [System.IO.Path]::GetFileName($sub))) { continue }
                        if ([System.IO.File]::GetAttributes($sub) -band [System.IO.FileAttributes]::ReparsePoint) { continue }
                        $stack.Push($sub)
                    } catch { }
                }
            } catch { }
        }
        $top = @($found | Sort-Object 大小MB -Descending | Select-Object -First 25)
        $entry = [ordered]@{}
        $entry['容量总览'] = ('总 {0:N1} GB，剩余 {1:N1} GB' -f ($d.Size / 1GB), ($d.FreeSpace / 1GB))
        $entry['符合条件文件数(>=100MB)'] = $found.Count
        $entry['扫描是否完整'] = if ($truncated) { ('不完整（单盘扫描达 {0} 秒上限，结果为已扫描部分）' -f $capSec) } else { '完整' }
        $entry['大文件Top25'] = $top
        $o[($d.DeviceID + ' 大文件')] = $entry
    }
    $o['说明'] = '系统盘自动跳过 Windows/Program Files/ProgramData 目录（那些由 disk-cleanup 探针负责）；数据盘全盘扫描。'
    $o['提示'] = '大文件只做定位与判断建议；删除是写操作，必须先向用户确认（尤其位于业务/共享目录时），并核对该文件是否被服务或计划任务引用。'
    return $o
}

function Probe-security-log {
    $o = [ordered]@{}
    if (-not $Script:IsAdmin) {
        $o['说明'] = 'Security 日志只允许管理员/SYSTEM 读取；请以管理员身份运行本工具后重试（普通权限下采集不到，不是数据丢失）。'
        return $o
    }
    $since = (Get-Date).AddDays(-7)
    $ids = 4624, 4625, 4634, 4647, 4672, 4740, 4720, 4726, 4719, 1102, 4771, 4776
    $evts = @()
    try {
        $evts = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = $ids; StartTime = $since } -ErrorAction Stop -MaxEvents 4000)
    } catch {
        $o['读取状态'] = '读取失败：' + (Clip $_.Exception.Message 200)
        $o['提示'] = '若提示"没有读取权限"请以管理员运行；若提示"日志已禁用"需先开启审核策略。'
        return $o
    }
    $o['时间范围'] = ('近 7 天，事件数 ' + $evts.Count + '（上限 4000，超出只取最新部分）')
    function _Cnt($id) { return @($evts | Where-Object { $_.Id -eq $id }).Count }
    $o['登录成功(4624)'] = _Cnt 4624
    $o['登录失败(4625)'] = _Cnt 4625
    $o['显式凭据登录(4648 未采集)'] = '如需请单独查'
    $o['账户锁定(4740)'] = _Cnt 4740
    $c4720 = _Cnt 4720
    $c4726 = _Cnt 4726
    $o['账户创建/删除(4720/4726)'] = ('' + $c4720 + ' / ' + $c4726)
    $o['审核策略变更(4719)'] = _Cnt 4719
    $o['安全日志被清(1102)'] = _Cnt 1102
    $o['Kerberos 预认证失败(4771)'] = _Cnt 4771
    $o['NTLM 认证失败(4776)'] = _Cnt 4776

    $bad = @($evts | Where-Object { $_.Id -eq 4625 } | Sort-Object TimeCreated -Descending | Select-Object -First 15)
    $o['最近登录失败'] = @($bad | ForEach-Object {
            $x = $_.Properties
            [pscustomobject]@{
                时间     = $_.TimeCreated.ToString('MM-dd HH:mm')
                账户     = if ($x.Count -ge 6) { [string]$x[5].Value } else { '' }
                来源     = if ($x.Count -ge 20) { [string]$x[19].Value } else { '' }
                失败原因 = if ($x.Count -ge 9) { [string]$x[8].Value } else { '' }
                登录类型 = if ($x.Count -ge 11) { [string]$x[10].Value } else { '' }
            }
        })
    $o['最近锁定账户'] = @($evts | Where-Object { $_.Id -eq 4740 } | Select-Object -First 8 |
        ForEach-Object { [pscustomobject]@{ 时间 = $_.TimeCreated.ToString('MM-dd HH:mm'); 账户 = (Clip ([string]$_.Properties[0].Value) 40) } })
    $o['日志被清事件(1102)'] = @($evts | Where-Object { $_.Id -eq 1102 } | Select-Object -First 5 |
        ForEach-Object { [pscustomobject]@{ 时间 = $_.TimeCreated.ToString('yyyy-MM-dd HH:mm'); 操作者 = (Clip ([string]$_.Properties[0].Value) 60) } })
    $o['特权登录(4672) Top账户'] = @($evts | Where-Object { $_.Id -eq 4672 } | Group-Object {
            if ($_.Properties.Count -ge 2 -and [string]$_.Properties[1].Value) { [string]$_.Properties[1].Value }
            else { [string]$_.Properties[0].Value } } |
        Sort-Object Count -Descending | Select-Object -First 8 | ForEach-Object { [pscustomobject]@{ 账户 = $_.Name; 次数 = $_.Count } })
    $o['登录类型分布'] = @($evts | Where-Object { $_.Id -eq 4624 } | ForEach-Object {
            if ($_.Properties.Count -ge 9) { [string]$_.Properties[8].Value } else { '未知' } } |
        Group-Object | Sort-Object Count -Descending | ForEach-Object { [pscustomobject]@{ 类型 = $_.Name; 次数 = $_.Count } })
    $o['说明'] = '登录类型：2=本地交互 3=网络(共享/打印) 10=远程桌面 5=服务 7=解锁 11=缓存凭据。'
    $o['提示'] = '1102 日志被清/4719 审核策略被改 = 高度可疑，优先核查操作者；短时间大量 4625 + 4740 = 密码喷洒或旧密码残留（常见于改密后未更新的服务/计划任务）。'
    return $o
}

# ================================================================ 运行
$runList = @()
# 兼容三种传法：-Probes all / -Probes updates,defender（数组）/ -Probes "updates,defender"（字符串）
$toks = @()
if ($Probes) {
    foreach ($p in @($Probes)) { $toks += ($p -split '[,;，；\s]+' | Where-Object { $_ }) }
}
if (-not $toks -or (($toks.Count -eq 1) -and ($toks[0].Trim().ToLower() -eq 'all'))) {
    $runList = @($PROBE_DEFS.Keys)
} else {
    foreach ($tok in $toks) {
        $t = $tok.Trim().ToLower()
        if ($PROBE_DEFS.Contains($t)) { if ($runList -notcontains $t) { $runList += $t } }
        else { $ProbeErrors += @{ 探针 = $tok; 错误 = '未知探针名，用 -List 查看可用清单' } }
    }
}

$Results = [ordered]@{}
foreach ($name in $runList) {
    Write-Step ('运行探针 ' + $name)
    try {
        $data = & ('Probe-' + $name)
        if ($null -ne $data) { $Results[$name] = $data } else { $Results[$name] = @{ 说明 = '探针无返回' } }
    } catch {
        $Results[$name] = @{ 错误 = (Clip $_.Exception.Message 200) }
        $ProbeErrors += @{ 探针 = $name; 错误 = (Clip $_.Exception.Message 200) }
    }
}

# ================================================================ 导出
$stamp   = Get-Date -Format 'yyyyMMdd_HHmmss'
$hostTag = if ($env:COMPUTERNAME) { $env:COMPUTERNAME } else { 'UNKNOWN' }
if (-not $OutFile) {
    if (-not $OutputDir) {
        $scriptDir = $PSScriptRoot
        if (-not $scriptDir) { $scriptDir = (Get-Location).Path }
        $OutputDir = Join-Path $scriptDir 'Reports'
    }
    if (-not (Test-Path -LiteralPath $OutputDir)) { New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null }
    $OutFile = Join-Path $OutputDir ('PROBE_' + $hostTag + '_' + $stamp + '.json')
}

$obj = [pscustomobject]@{
    Tool        = $Script:ToolName
    Version     = $Script:ToolVersion
    CollectTime = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    Host        = $hostTag
    IsAdmin     = $Script:IsAdmin
    Requested   = $runList
    ElapsedSec  = [math]::Round(((Get-Date) - $Script:StartTime).TotalSeconds, 1)
    Data        = $Results
    Errors      = $ProbeErrors
}
$json = $obj | ConvertTo-Json -Depth 6
try { $json | Out-File -LiteralPath $OutFile -Encoding utf8 } catch { }

Write-Output '===PROBE_JSON_BEGIN==='
Write-Output $json
Write-Output '===PROBE_JSON_END==='
Write-Output ('PROBE_FILE=' + $OutFile)
