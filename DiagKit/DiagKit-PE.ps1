#Requires -Version 5.1
<#
.SYNOPSIS
    崩溃系统离线采集器（PE / WinRE 专用，只读）

.DESCRIPTION
    目标系统无法正常启动时，在 PE / WinRE 命令行运行本脚本，
    对"离线的 Windows 目录"做只读取证，全部离线形态：
    不依赖 WMI / EventLog 服务 / 在线 CIM API。

    采集内容（模块名前缀 pe-，JSON 结构与 DiagKit.ps1 信封一致，
    OpsAgent 分析机导入零改动）：
      pe-system        主机名 / Windows 目录 / ControlSet 与 LastKnownGood 线索
      pe-services      离线 Services 枚举（Start/Type/ImagePath，标出自动启动项）
      pe-startup       离线 Run / RunOnce 启动项
      pe-packages      已装补丁枚举 + pending.xml 检测（卡更新死循环关键判据）
      pe-setupapi      setupapi.dev.log 最近驱动安装/替换（蓝屏嫌疑清单）
      pe-eventfiles    离线 evtx 事件日志文件拷贝（解析在分析机）
      pe-dumps         Minidump / MEMORY.DMP 拷贝（符号化在分析机）
      pe-component     DISM /Image 组件存储健康检查
      pe-boot          bcdedit /store 引导配置分析
      pe-disk          chkdsk 只读结果尾部
      pe-cbs           CBS.log 尾部截取

    安全声明：全程只读。唯一写入是 reg 临时挂载（用后即卸）与本输出目录。

.PARAMETER WinDir
    崩溃系统的 Windows 目录，如 E:\Windows。PE 下系统盘通常不是 C:。

.PARAMETER List
    只枚举本地盘并识别疑似 Windows 目录后退出，不做采集。

.PARAMETER OutputDir
    报告输出目录。默认：脚本同级 Reports\PE_<主机>_<时间>。

.PARAMETER Sections
    逗号分隔的模块名（不带 pe- 前缀），如 -Sections services,boot。默认全部。

.PARAMETER ScanHealth
    组件存储用 /ScanHealth（可能数分钟）。默认 /CheckHealth（秒级）。

.PARAMETER Quiet
    静默模式。

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File X:\DiagKit-PE.ps1 -List

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File X:\DiagKit-PE.ps1 -WinDir E:\Windows

.NOTES
    环境要求（最小集）：reg.exe / DISM / bcdedit / chkdsk + PowerShell（WinRE 自带）。
    不需要 WMI / NetFx / 脚本容器组件。PE 控制台输出不含 emoji 与特殊符号。
#>

[CmdletBinding()]
param(
    [string] $WinDir,
    [switch] $List,
    [string] $OutputDir,
    [string] $Sections,
    [switch] $ScanHealth,
    [switch] $Quiet
)

$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }

$Script:ToolName    = '崩溃系统离线采集器'
$Script:ToolVersion = '1.0'
$Script:StartTime   = Get-Date

function Write-Head($t) { if (-not $Quiet) { Write-Host ''; Write-Host ('== ' + $t) -ForegroundColor Cyan } }
function Write-Item($t) { if (-not $Quiet) { Write-Host ('   ' + $t) } }
function Write-Ok  ($t) { if (-not $Quiet) { Write-Host ('   [OK] ' + $t) -ForegroundColor Green } }
function Write-Note($t) { if (-not $Quiet) { Write-Host ('   [!] ' + $t) -ForegroundColor Yellow } }
function Write-Err ($t) { if (-not $Quiet) { Write-Host ('   [X] ' + $t) -ForegroundColor Red } }
function Write-Info($t) { if (-not $Quiet) { Write-Host ('   ' + $t) -ForegroundColor DarkGray } }
function R1($n) { try { return [math]::Round([double]$n, 1) } catch { return 0 } }

# 安全读注册表值（挂载 hive 上任何缺键缺值都不抛错）
function HiveVal($key, $name) {
    try {
        $v = Get-ItemProperty -LiteralPath $key -Name $name -ErrorAction Stop
        return $v.$name
    } catch { return $null }
}

# -------------------------------------------------------------- 环境自检
$missing = @()
foreach ($tool in 'dism.exe', 'chkdsk.exe') {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) { $missing += $tool }
}
$hasBcdEdit = $null -ne (Get-Command bcdedit.exe -ErrorAction SilentlyContinue)
if ($missing.Count -gt 0) {
    Write-Err ('PE 缺少必要组件: ' + ($missing -join ', ') + ' —— 请换用内置这些工具的 PE/WinRE')
    exit 2
}
if (-not $hasBcdEdit) { Write-Note('bcdedit 不可用，pe-boot 模块将跳过') }

# -------------------------------------------------------------- hive 挂载（advapi32 P/Invoke，不依赖 reg.exe）
if (-not ('OpsPe.Hive' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace OpsPe {
    public static class Hive {
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern int RegLoadKey(uint hKey, string lpSubKey, string lpFile);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern int RegUnLoadKey(uint hKey, string lpSubKey);
        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool AdjustTokenPrivileges(IntPtr tok, bool dis, ref TOKPRIVILEGE p, int len, IntPtr p1, IntPtr p2);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool LookupPrivilegeValue(string sys, string name, out long luid);
        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool OpenProcessToken(IntPtr h, uint access, out IntPtr tok);
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr GetCurrentProcess();
        [StructLayout(LayoutKind.Sequential)]
        public struct TOKPRIVILEGE { public int Count; public long Luid; public int Attr; }
        const uint TOKEN_ADJUST_PRIVILEGES = 0x20;
        const uint TOKEN_QUERY = 0x8;
        const uint SE_PRIVILEGE_ENABLED = 0x2;
        public static int EnablePrivilege(string name) {
            IntPtr tok;
            if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out tok)) return -1;
            long luid;
            if (!LookupPrivilegeValue(null, name, out luid)) return -2;
            TOKPRIVILEGE tp; tp.Count = 1; tp.Luid = luid; tp.Attr = (int)SE_PRIVILEGE_ENABLED;
            if (!AdjustTokenPrivileges(tok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero)) return -3;
            return 0;
        }
        public static int Load(string subKey, string file) {
            EnablePrivilege("SeBackupPrivilege"); EnablePrivilege("SeRestorePrivilege");
            return RegLoadKey(0x80000002u, subKey, file);   // HKLM
        }
        public static int Unload(string subKey) {
            EnablePrivilege("SeBackupPrivilege"); EnablePrivilege("SeRestorePrivilege");
            return RegUnLoadKey(0x80000002u, subKey);
        }
    }
}
'@
}


# -------------------------------------------------------------- 盘符枚举与 Windows 识别
function Get-CandidateWinDirs {
    $result = @()
    foreach ($d in [System.IO.DriveInfo]::GetDrives()) {
        if (-not $d.IsReady) { continue }
        $dt = $d.DriveType
        if ($dt -eq 'CDRom' -or $dt -eq 'NoRootDirectory') { continue }
        $root = $d.RootDirectory.FullName
        # 排除 PE 自己的启动盘（X: 常见）
        if ($root -ieq $env:SystemDrive) { continue }
        $win = Join-Path $root 'Windows'
        $cfg = Join-Path $win 'System32\config\SYSTEM'
        $isWin = Test-Path -LiteralPath $cfg
        $result += [pscustomobject]@{
            Drive      = $root
            Label      = $d.VolumeLabel
            Type       = [string]$dt
            TotalGB    = R1($d.TotalSize / 1GB)
            FreeGB     = R1($d.AvailableFreeSpace / 1GB)
            WindowsDir = $win
            LooksWindows = $isWin
        }
    }
    return $result
}

if ($List) {
    Write-Head('本地磁盘枚举（识别疑似 Windows 系统盘）')
    $cands = Get-CandidateWinDirs
    foreach ($c in $cands) {
        $tag = if ($c.LooksWindows) { ' <== Windows 系统盘候选' } else { '' }
        Write-Item ('{0}  [{1}] {2}  总 {3} GB / 剩 {4} GB{5}' -f $c.Drive, $c.Type, $c.Label, $c.TotalGB, $c.FreeGB, $tag)
    }
    $winCands = @($cands | Where-Object { $_.LooksWindows })
    if ($winCands.Count -eq 0) {
        Write-Note('未找到含 \Windows\System32\config 的盘 —— 可能原因：BitLocker/加密卷未解锁、磁盘控制器缺驱动、或系统盘损坏')
        Write-Info('加密盘可先尝试: manage-bde -status <盘>: 与 manage-bde -unlock <盘>: -RecoveryPassword <恢复密钥>')
    } else {
        Write-Host ''
        Write-Host ('采集命令示例: powershell -NoProfile -ExecutionPolicy Bypass -File ' + $MyInvocation.MyCommand.Path + ' -WinDir ' + $winCands[0].WindowsDir) -ForegroundColor Green
    }
    return
}

# -------------------------------------------------------------- 确定 WinDir
if (-not $WinDir) {
    Write-Note('未指定 -WinDir，自动识别候选盘 ...')
    $auto = @(Get-CandidateWinDirs | Where-Object { $_.LooksWindows })
    if ($auto.Count -eq 1) { $WinDir = $auto[0].WindowsDir; Write-Ok('自动选定: ' + $WinDir) }
    elseif ($auto.Count -eq 0) {
        Write-Err('未识别到 Windows 系统盘。请先运行 -List 查看盘符，或检查 BitLocker/磁盘驱动。')
        exit 3
    } else {
        Write-Err('发现多个候选系统盘，请用 -WinDir 显式指定其一：')
        foreach ($a in $auto) { Write-Info($a.WindowsDir) }
        exit 3
    }
}
$WinDir = $WinDir.TrimEnd('\')
$cfgDir = Join-Path $WinDir 'System32\config'
if (-not (Test-Path -LiteralPath (Join-Path $cfgDir 'SYSTEM'))) {
    Write-Err('指定目录下未找到 System32\config\SYSTEM —— 请确认是崩溃系统的 Windows 目录（加密盘请先 manage-bde -unlock）')
    exit 3
}
Write-Head('目标系统: ' + $WinDir)

# -------------------------------------------------------------- 输出目录
if (-not $OutputDir) {
    $scriptDir = $PSScriptRoot
    if (-not $scriptDir) { $scriptDir = (Get-Location).Path }
    $OutputDir = Join-Path $scriptDir ('Reports\PE_' + (Get-Date -Format 'yyyyMMdd_HHmmss'))
}
if (-not (Test-Path -LiteralPath $OutputDir)) {
    New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
}
try { $OutputDir = (Resolve-Path -LiteralPath $OutputDir).Path } catch { }

$evtxDir  = Join-Path $OutputDir 'evtx'
$dumpsDir = Join-Path $OutputDir 'dumps'
foreach ($d in $evtxDir, $dumpsDir) {
    if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
}

# -------------------------------------------------------------- 模块选择
$AllModules = @('system','services','startup','packages','setupapi','eventfiles','dumps','component','boot','disk','cbs')
$ModRun = $null
if ($Sections) {
    $want = @($Sections.Split(',') | ForEach-Object { $_.Trim().ToLower() } | Where-Object { $_ })
    $bad  = @($want | Where-Object { $_ -notin $AllModules })
    if ($bad.Count -gt 0) { Write-Note('未知模块已忽略: ' + ($bad -join ',')) }
    $ModRun = @{}
    foreach ($m in ($want | Where-Object { $_ -in $AllModules })) { $ModRun[$m] = $true }
    if ($ModRun.Count -eq 0) { Write-Err('-Sections 未匹配任何有效模块'); exit 3 }
}
function Test-Mod($id) {
    if ($null -eq $ModRun) { return $true }   # 全量模式恒采
    return $ModRun.ContainsKey($id)
}

$Data     = [ordered]@{}
$Findings = New-Object System.Collections.Generic.List[object]
function Add-Finding($area, $level, $msg, $advice) {
    $Findings.Add([pscustomobject]@{ Area = $area; Level = $level; Issue = $msg; Advice = $advice })
}

# -------------------------------------------------------------- 离线 hive 挂载（用后即卸）
$mounted   = @()
function Mount-Hive($file, $subKey) {
    $full = Join-Path $cfgDir $file
    if (-not (Test-Path -LiteralPath $full)) { Write-Note('hive 不存在，跳过: ' + $file); return $false }
    $null = [OpsPe.Hive]::Unload($subKey)   # 清理残留
    $rc = [OpsPe.Hive]::Load($subKey, $full)
    if ($rc -ne 0) { Write-Note('hive 挂载失败 (' + $file + ')，RegLoadKey 返回 ' + $rc); return $false }
    $Script:mounted += $subKey
    return $true
}
function Unmount-All {
    foreach ($k in $Script:mounted) { $null = [OpsPe.Hive]::Unload($k) }
    $Script:mounted = @()
}

# ================================================================ pe-system
if (Test-Mod 'system') {
    Write-Head('pe-system 主机与 ControlSet 线索')
    $d = [ordered]@{}
    if (Mount-Hive 'SYSTEM' 'OffSys_SYS') {
        try {
            $selKey = 'HKLM:\OffSys_SYS\Select'
            $d.Current      = HiveVal $selKey 'Current'
            $d.Default      = HiveVal $selKey 'Default'
            $d.LastKnownGood= HiveVal $selKey 'LastKnownGood'
            $csCur = 'HKLM:\OffSys_SYS\ControlSet001'
            $d.ControlSet001_Exists = Test-Path $csCur
            $d.ControlSet002_Exists = Test-Path 'HKLM:\OffSys_SYS\ControlSet002'
            $d.ComputerName = HiveVal ($csCur + '\Control\ComputerName\ComputerName') 'ComputerName'
            $d.ProductName  = HiveVal ('HKLM:\OffSys_SYS\ControlSet001\Control') 'ProductName'   # 兜底
            if (-not $d.ProductName) { $d.ProductName = HiveVal 'HKLM:\OffSys_SYS\ControlSet001\Control\Windows' 'ProductName' }
            $d.CSDVersion   = HiveVal 'HKLM:\OffSys_SYS\ControlSet001\Control\Windows' 'CSDVersion'
            # 当前 ControlSet 与 LKG 是否一致（崩溃后常用 LKG 启动线索）
            if ($d.LastKnownGood -and $d.Current -and ($d.LastKnownGood -ne $d.Current)) {
                Add-Finding 'system' 'note' ('LastKnownGood=' + $d.LastKnownGood + ' 与 Current=' + $d.Current + ' 不一致，近期有"最后一次正确配置"回退空间')
            }
        } finally { Unmount-All }
    }
    $d.WindowsDir  = $WinDir
    $d.CollectMode = 'PE/WinRE offline'
    $Data['pe-system'] = $d
    Write-Item('主机名: ' + $(if ($d.ComputerName) { $d.ComputerName } else { '(未取得)' }))
}

# ================================================================ pe-services
if (Test-Mod 'services') {
    Write-Head('pe-services 离线服务/驱动清单')
    $svcs = New-Object System.Collections.Generic.List[object]
    if (Mount-Hive 'SYSTEM' 'OffSys_SYS') {
        try {
            $svcsKey = 'HKLM:\OffSys_SYS\ControlSet001\Services'
            if (Test-Path $svcsKey) {
                foreach ($k in (Get-ChildItem -LiteralPath $svcsKey -ErrorAction SilentlyContinue)) {
                    $p = $k.PSPath
                    $start = HiveVal $p 'Start'
                    $type  = HiveVal $p 'Type'
                    $svcs.Add([pscustomobject]@{
                        Name      = $k.PSChildName
                        Start     = $start          # 0=boot 1=system 2=auto 3=manual 4=disabled
                        Type      = $type           # 1=内核驱动 2=服务 3/8/...
                        ImagePath = (HiveVal $p 'ImagePath')
                        Group     = (HiveVal $p 'Group')
                    })
                }
            }
        } finally { Unmount-All }
    }
    $autoSvcs = @($svcs | Where-Object { $_.Start -in 0,1,2 })
    $Data['pe-services'] = [ordered]@{
        Total       = $svcs.Count
        AutoStart   = $autoSvcs.Count
        KernelDrv   = @($svcs | Where-Object { $_.Type -eq 1 }).Count
        Disabled    = @($svcs | Where-Object { $_.Start -eq 4 }).Count
        Items       = $autoSvcs   # 只导出自动启动项，控制 JSON 体积；全量按需在分析机扩
    }
    Write-Item('服务/驱动键总数 ' + $svcs.Count + '，自动启动 ' + $autoSvcs.Count)
}

# ================================================================ pe-startup
if (Test-Mod 'startup') {
    Write-Head('pe-startup 离线启动项')
    $d = [ordered]@{ Run = @(); RunOnce = @() }
    if (Mount-Hive 'SOFTWARE' 'OffSys_SOFT') {
        try {
            foreach ($hive in 'HKLM:\OffSys_SOFT\Microsoft\Windows\CurrentVersion\Run',
                              'HKLM:\OffSys_SOFT\Microsoft\Windows\CurrentVersion\RunOnce') {
                if (-not (Test-Path $hive)) { continue }
                $key = Get-Item -LiteralPath $hive -ErrorAction SilentlyContinue
                if ($key) {
                    foreach ($n in $key.GetValueNames()) {
                        $entry = [ordered]@{ Name = $n; Command = [string]$key.GetValue($n) }
                        if ($hive -like '*RunOnce') { $d.RunOnce += [pscustomobject]$entry } else { $d.Run += [pscustomobject]$entry }
                    }
                }
            }
        } finally { Unmount-All }
    }
    $Data['pe-startup'] = $d
    Write-Item('Run ' + @($d.Run).Count + ' 项 / RunOnce ' + @($d.RunOnce).Count + ' 项')
}

# ================================================================ pe-packages
if (Test-Mod 'packages') {
    Write-Head('pe-packages 补丁与 pending.xml 检测')
    $d = [ordered]@{ PendingXml_Exists = $false; Packages = @() }
    # pending.xml：卡更新死循环关键判据
    $pendPaths = @(
        (Join-Path $WinDir 'WinSxS\pending.xml'),
        (Join-Path $WinDir 'WinSxS\pending.xml.amd64'),
        (Join-Path $WinDir 'WinSxS\pending.xml.x86')
    )
    foreach ($pp in $pendPaths) {
        if (Test-Path -LiteralPath $pp) { $d.PendingXml_Exists = $true; $d.PendingXml_Path = $pp; break }
    }
    if ($d.PendingXml_Exists) {
        Add-Finding 'packages' 'critical' '存在 pending.xml —— 组件存储有未完成事务，很可能是卡更新/重启循环的直接原因'
        '建议：进 WinRE 后走"卸载最近的更新"（自动修复入口），或分析机上 DISM /Image ... /Cleanup-Image /RevertPendingActions 评估'
    }
    if (Mount-Hive 'SOFTWARE' 'OffSys_SOFT') {
        try {
            $pkgKey = 'HKLM:\OffSys_SOFT\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages'
            if (Test-Path $pkgKey) {
                $pkgs = @()
                foreach ($k in (Get-ChildItem -LiteralPath $pkgKey -ErrorAction SilentlyContinue)) {
                    $p = $k.PSPath
                    $ci = HiveVal $p 'CurrentState'   # 112=installed 等状态值
                    $pkgs += [pscustomobject]@{
                        Name         = $k.PSChildName
                        CurrentState = $ci
                        InstallClient= (HiveVal $p 'InstallClient')
                        InstallTimeHigh = (HiveVal $p 'InstallTimeHigh')
                        InstallTimeLow  = (HiveVal $p 'InstallTimeLow')
                    }
                }
                # 只导出近期 KB 补丁（Package_for_KB 前缀），控制体积
                $d.Packages = @($pkgs | Where-Object { $_.Name -like 'Package_for_KB*' })
                $d.PackagesTotalKeys = $pkgs.Count
            }
        } finally { Unmount-All }
    }
    $Data['pe-packages'] = $d
    Write-Item('pending.xml: ' + $(if ($d.PendingXml_Exists) { '存在（重点关注）' } else { '无' }) + '；KB 包 ' + @($d.Packages).Count)
}

# ================================================================ pe-setupapi
if (Test-Mod 'setupapi') {
    Write-Head('pe-setupapi 最近驱动安装记录')
    $logPath = Join-Path $WinDir 'INF\setupapi.dev.log'
    $d = [ordered]@{ LogPath = $logPath; Exists = (Test-Path -LiteralPath $logPath); Recent = @() }
    if ($d.Exists) {
        try {
            # 取尾部 800 行足够覆盖最近数次安装会话
            $lines = Get-Content -LiteralPath $logPath -Tail 800 -ErrorAction Stop
            $sessions = @()
            $cur = $null
            foreach ($ln in $lines) {
                if ($ln -match '^>>>\s+\[(\d{4}/\d{2}/\d{2}.*?)\]') {
                    if ($cur) { $sessions += $cur }
                    $cur = [ordered]@{ Time = $Matches[1]; Section = ''; Lines = 1 }
                } elseif ($cur) { $cur.Lines++ }
                if ($ln -match '^>>>\s+Section start (\d{4}/\d{2}/\d{2}.*?)$' -and $cur -and -not $cur.Section) { }
            }
            if ($cur) { $sessions += $cur }
            # 抓安装/替换关键行
            $hits = @($lines | Where-Object { $_ -match 'Install (succeeded|failed)|Driver Package.*installed|Updating driver|DVI:.*Install' } | Select-Object -Last 40)
            $d.Recent = $hits
            $d.SessionCount = $sessions.Count
        } catch { Write-Note('setupapi.dev.log 读取失败: ' + $_.Exception.Message) }
    }
    $Data['pe-setupapi'] = $d
    Write-Item('存在: ' + $d.Exists + '，关键行 ' + @($d.Recent).Count)
}

# ================================================================ pe-eventfiles
if (Test-Mod 'eventfiles') {
    Write-Head('pe-eventfiles 离线事件日志拷贝')
    $srcDir = Join-Path $WinDir 'System32\winevt\Logs'
    $d = [ordered]@{ SourceDir = $srcDir; Exists = (Test-Path -LiteralPath $srcDir); Copied = @() }
    if ($d.Exists) {
        $wanted = 'System.evtx','Application.evtx','Security.evtx','System-Sysmon.evtx','Microsoft-Windows-Kernel-Power%4*.evtx','Microsoft-Windows-WHEA-Logger%4*.evtx','Microsoft-Windows-WindowsUpdateClient%4*.evtx'
        $copied = 0; $bytes = 0
        foreach ($pat in $wanted) {
            $files = @(Get-ChildItem -LiteralPath $srcDir -Filter $pat -File -ErrorAction SilentlyContinue)
            foreach ($f in $files) {
                try {
                    Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $evtxDir $f.Name) -Force -ErrorAction Stop
                    $d.Copied += [pscustomobject]@{ Name = $f.Name; SizeKB = R1($f.Length / 1KB) }
                    $copied++; $bytes += $f.Length
                } catch { Write-Note('拷贝失败: ' + $f.Name + ' —— ' + $_.Exception.Message) }
            }
        }
        $d.CopiedCount = $copied
        $d.TotalMB = R1($bytes / 1MB)
    }
    $Data['pe-eventfiles'] = $d
    Write-Item('已拷贝 ' + $(if ($d.CopiedCount) { $d.CopiedCount } else { 0 }) + ' 个 evtx 文件')
}

# ================================================================ pe-dumps
if (Test-Mod 'dumps') {
    Write-Head('pe-dumps 崩溃转储拷贝')
    $copied = @(); $bytes = 0
    $minidir = Join-Path $WinDir 'Minidump'
    foreach ($src in @((Join-Path $WinDir 'MEMORY.DMP'), $minidir)) {
        if ($src -eq $minidir) {
            if (Test-Path -LiteralPath $minidir) {
                foreach ($f in (Get-ChildItem -LiteralPath $minidir -Filter '*.dmp' -File -ErrorAction SilentlyContinue)) {
                    try {
                        Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $dumpsDir $f.Name) -Force -ErrorAction Stop
                        $copied += [pscustomobject]@{ Name = $f.Name; SizeMB = R1($f.Length / 1MB); Time = $f.LastWriteTime.ToString('yyyy-MM-dd HH:mm') }
                        $bytes += $f.Length
                    } catch { Write-Note('拷贝失败: ' + $f.Name) }
                }
            }
        } elseif (Test-Path -LiteralPath $src) {
            $f = Get-Item -LiteralPath $src
            try {
                Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $dumpsDir $f.Name) -Force -ErrorAction Stop
                $copied += [pscustomobject]@{ Name = $f.Name; SizeMB = R1($f.Length / 1MB); Time = $f.LastWriteTime.ToString('yyyy-MM-dd HH:mm') }
                $bytes += $f.Length
            } catch { Write-Note('MEMORY.DMP 拷贝失败（可能过大或占用）') }
        }
    }
    $Data['pe-dumps'] = [ordered]@{ Copied = $copied; TotalMB = R1($bytes / 1MB) }
    Write-Item('转储 ' + $copied.Count + ' 个 / ' + (R1($bytes / 1MB)) + ' MB')
}

# ================================================================ pe-component
if (Test-Mod 'component') {
    Write-Head('pe-component 组件存储健康（DISM /Image 离线）')
    $mode = if ($ScanHealth) { '/ScanHealth' } else { '/CheckHealth' }
    Write-Info('DISM /Image:' + $WinDir + ' /Cleanup-Image ' + $mode + $(if ($ScanHealth) { '（可能数分钟）' } else { '' }))
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $out = & dism.exe /Image:$WinDir /Cleanup-Image $mode 2>&1
    $sw.Stop()
    $exit = $LASTEXITCODE
    $outText = ($out | ForEach-Object { [string]$_ }) -join "`n"
    $healthy = ($exit -eq 0) -and ($outText -notmatch '0x[0-9a-fA-F]+')
    $d = [ordered]@{
        Mode = $mode.TrimStart('/')
        ExitCode = $exit
        ElapsedSec = R1($sw.Elapsed.TotalSeconds)
        Output = $outText
        Verdict = $(if ($exit -eq 0) { 'OK' } else { 'FAULT(' + ('0x{0:X}' -f $exit) + ')' })
    }
    if ($exit -ne 0) {
        Add-Finding 'component' 'warn' ('组件存储健康检查异常（DISM 退出码 0x{0:X}）' -f $exit)
        '建议：分析机上对采回的 CBS.log 归因；修复需提供源（/RestoreHealth /Source:wim）'
    }
    $Data['pe-component'] = $d
    Write-Item('结论: ' + $d.Verdict + '（' + $d.ElapsedSec + 's）')
}

# ================================================================ pe-boot
if ((Test-Mod 'boot') -and $hasBcdEdit) {
    Write-Head('pe-boot 引导配置（bcdedit /store 离线）')
    $bcdCandidates = @(
        (Join-Path ($WinDir.Substring(0,1) + ':\Boot') 'BCD'),   # 活动分区约定位置
        'C:\Boot\BCD'
    )
    $bcd = $null
    foreach ($b in $bcdCandidates) { if (Test-Path -LiteralPath $b) { $bcd = $b; break } }
    if (-not $bcd) {
        # 常见：系统保留分区未挂盘符，退化为仅记录未找到
        $Data['pe-boot'] = [ordered]@{ BcdPath = $null; Note = '未在已知位置找到 BCD（系统保留分区可能未分配盘符），可联网后用 bcdedit /store 显式指定' }
        Write-Note('BCD 未找到，模块降级为提示')
    } else {
        $out = & bcdedit.exe /store $bcd /enum all 2>&1
        $outText = ($out | ForEach-Object { [string]$_ }) -join "`n"
        $safemodeResidue = $outText -match 'safeboot'
        $d = [ordered]@{
            BcdPath = $bcd
            SafebootResidue = [bool]$safemodeResidue
            Output = $outText
        }
        if ($safemodeResidue) {
            Add-Finding 'boot' 'warn' '引导配置存在 safeboot 残留 —— 下次启动仍会进安全模式'
            '修复：bcdedit /store <BCD> /deletevalue {default} safeboot（需批准执行）'
        }
        $Data['pe-boot'] = $d
        Write-Item('BCD: ' + $bcd + '，safeboot 残留: ' + $d.SafebootResidue)
    }
} elseif (Test-Mod 'boot') {
    $Data['pe-boot'] = [ordered]@{ Note = 'PE 中无 bcdedit，模块跳过' }
}

# ================================================================ pe-disk
if (Test-Mod 'disk') {
    Write-Head('pe-disk 磁盘只读检查（chkdsk 无参数=只读模式）')
    $driveLetter = $WinDir.Substring(0, 2)   # 如 'E:'
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $out = & chkdsk.exe $driveLetter 2>&1
    $sw.Stop()
    $outText = ($out | ForEach-Object { [string]$_ }) -join "`n"
    $tail = $outText
    if ($outText.Length -gt 4000) { $tail = $outText.Substring($outText.Length - 4000) }
    $dirty = $outText -match '脏位|dirty bit|有问题|found errors'
    $d = [ordered]@{ Target = $driveLetter; ElapsedSec = R1($sw.Elapsed.TotalSeconds); Output = $tail }
    if ($dirty) {
        Add-Finding 'disk' 'warn' ('chkdsk 只读检查报告 ' + $driveLetter + ' 文件系统存在问题')
        '建议：确认后在 WinRE 执行 chkdsk ' + $driveLetter + ' /f（走确认卡片，高风险）'
    }
    $Data['pe-disk'] = $d
    Write-Item($driveLetter + ' 只读检查完成（' + $d.ElapsedSec + 's）')
}

# ================================================================ pe-cbs
if (Test-Mod 'cbs') {
    Write-Head('pe-cbs CBS.log 尾部')
    $logPath = Join-Path $WinDir 'Logs\CBS\CBS.log'
    $d = [ordered]@{ LogPath = $logPath; Exists = (Test-Path -LiteralPath $logPath); Tail = '' }
    if ($d.Exists) {
        try {
            $lines = Get-Content -LiteralPath $logPath -Tail 300 -ErrorAction Stop
            $d.Tail = ($lines -join "`n")
            $d.ErrorLines = @($lines | Where-Object { $_ -match '\[SR\]|\[CSI\].*Error|Failed' } | Select-Object -Last 30)
        } catch { Write-Note('CBS.log 读取失败: ' + $_.Exception.Message) }
    }
    $Data['pe-cbs'] = $d
    Write-Item('存在: ' + $d.Exists)
}

# ================================================================ 汇总导出
$elapsed = R1(((Get-Date) - $Script:StartTime).TotalSeconds)
$hostTag = 'PE'
# 主机名尝试从已挂取的 pe-system 取（PE 下 $env:COMPUTERNAME 是 PE 自己的）
try {
    $cn = $Data['pe-system']['ComputerName']
    if ($cn) { $hostTag = [string]$cn }
} catch { }

$overall = [ordered]@{
    Level = 'info'
    Summary = ('离线采集完成: ' + $WinDir)
}
if ($Findings.Count -gt 0) {
    $worst = 'note'
    foreach ($f in $Findings) { if ($f.Level -eq 'critical') { $worst = 'critical'; break } elseif ($f.Level -eq 'warn') { $worst = 'warn' } }
    $overall.Level = $worst
    $overall.Summary = ('发现 ' + $Findings.Count + ' 项待关注问题')
}

$exportObj = [pscustomobject]@{
    Tool        = $Script:ToolName
    Version     = $Script:ToolVersion
    CollectTime = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    ElapsedSec  = $elapsed
    IsAdmin     = $true     # PE 下默认 SYSTEM/管理员
    Modules     = $(if ($ModRun) { @($ModRun.Keys | Sort-Object) } else { $AllModules })
    Overall     = $overall
    Findings    = $Findings
    Data        = $Data
}
$jsonPath = Join-Path $OutputDir ('PE_' + $hostTag + '_' + (Get-Date -Format 'yyyyMMdd_HHmmss') + '.json')
try {
    $exportObj | ConvertTo-Json -Depth 8 | Out-File -LiteralPath $jsonPath -Encoding utf8
    Write-Host ''
    Write-Host ('JSON 报告已生成 : ' + $jsonPath) -ForegroundColor Green
} catch { Write-Err('JSON 导出失败: ' + $_.Exception.Message) }

if ($ModRun) {
    Write-Host ('模块点采完成: ' + (($ModRun.Keys | Sort-Object) -join ','))
    return
}

# 控制台简报（ASCII，无 emoji）
Write-Host ''
Write-Host ('==== ' + $Script:ToolName + ' 简报 ====')
Write-Host ('目标系统 : ' + $WinDir)
Write-Host ('输出目录 : ' + $OutputDir)
Write-Host ('总耗时   : ' + $elapsed + ' s')
if ($Findings.Count -gt 0) {
    foreach ($f in $Findings) {
        $lv = if ($f.Level -eq 'critical') { '[严重]' } elseif ($f.Level -eq 'warn') { '[警告]' } else { '[关注]' }
        Write-Host ('  ' + $lv + ' ' + $f.Area + ' —— ' + $f.Issue) -ForegroundColor Yellow
    }
} else {
    Write-Host '  未发现明显异常（软件层）' -ForegroundColor Green
}
Write-Host ''
Write-Host '下一步：拔下 U 盘，在分析机上用 OpsAgent 导入该 JSON / evtx / dmp 做 AI 归因。'
