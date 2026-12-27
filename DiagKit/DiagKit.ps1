#Requires -Version 5.1
<#
.SYNOPSIS
    系统检测采集器（便携只读版）

.DESCRIPTION
    面向运维 / IT 支持人员的 Windows 终端性能体检工具。
    放在 U 盘里插到目标机器即可运行，无需安装任何软件，不修改目标机任何设置。

    检测维度（常规）：
      1.  系统与硬件概览（含内存插槽 / 升级空间）
      2.  内存压力
      3.  CPU 采样 + 进程级增量占用
      4.  磁盘空间 / 介质类型 / 活动时间
      5.  进程占用 Top（内存榜 + CPU 榜 + 同名进程聚合）
      6.  服务与后台规模
      7.  开机启动项（注册表 Run + 启动文件夹 + 非微软计划任务）
      8.  安全软件 / 公司管控软件识别
      9.  系统事件日志异常
      10. 网络适配器
      11. 电源方案 / 补丁 / 待重启

    疑难专项取证（运维三大疑难问题）：
      12. 温度与散热 —— ACPI 温度采样、固件降频事件、散热策略、风扇、电池损耗
      13. 蓝屏取证   —— 转储文件解析（BugCheck 代码 / 参数 / 嫌疑驱动）、
                        WHEA 硬件错误、显卡 TDR、崩溃时间轴
      14. 睡眠与唤醒 —— 睡眠/唤醒/唤醒失败次数、固件恢复失败事件、
                        快速启动状态、唤醒源与唤醒设备、阻止睡眠的电源请求
      15. 设备与驱动 —— 异常设备（黄色感叹号）与错误码、近期驱动变更

      16. 自动瓶颈判定与处置建议

.PARAMETER OutputDir
    报告输出目录。默认为脚本同级的 Reports 目录（放 U 盘上即为 U 盘目录）。

.PARAMETER CpuSampleSeconds
    CPU 采样窗口秒数，默认 6。

.PARAMETER TopN
    各榜单显示条数，默认 20。

.PARAMETER Deep
    深度模式：事件日志扩展到 7 天并包含应用程序日志。

.PARAMETER SkipEvents
    跳过事件日志扫描，在日志量很大的机器上可明显提速。

.PARAMETER NoHtml
    不生成 HTML 报告，仅输出 JSON。

.PARAMETER NoCsv
    不追加写入 fleet-summary.csv。

.PARAMETER Quiet
    静默模式，不打印控制台进度。

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\DiagKit.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\DiagKit.ps1 -Deep -OutputDir D:\Reports

.NOTES
    安全声明：本工具全程只读。
    不写注册表、不装软件、不停服务、不改电源方案、不清理文件。
    唯一写入的是输出目录下的报告文件。
#>

[CmdletBinding()]
param(
    [string] $OutputDir,
    [int]    $CpuSampleSeconds = 6,
    [int]    $TopN = 20,
    [switch] $Deep,
    [switch] $SkipEvents,
    [switch] $NoHtml,
    [switch] $NoCsv,
    [switch] $Quiet,
    [string] $Sections
)

$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }

$Script:ToolName    = '系统检测采集器'
$Script:ToolVersion = '2.5'
$Script:StartTime   = Get-Date

# ---------------------------------------------------------------- 输出目录
if (-not $OutputDir) {
    $scriptDir = $PSScriptRoot
    if (-not $scriptDir) { $scriptDir = (Get-Location).Path }
    $OutputDir = Join-Path $scriptDir 'Reports'
}
if (-not (Test-Path -LiteralPath $OutputDir)) {
    New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
}
try { $OutputDir = (Resolve-Path -LiteralPath $OutputDir).Path } catch { }

# ---------------------------------------------------------------- 控制台辅助
function Write-Head($t) { if (-not $Quiet) { Write-Host ''; Write-Host ('== ' + $t) -ForegroundColor Cyan } }
function Write-Item($t) { if (-not $Quiet) { Write-Host ('   ' + $t) } }
function Write-Ok  ($t) { if (-not $Quiet) { Write-Host ('   [正常] ' + $t) -ForegroundColor Green } }
function Write-Note($t) { if (-not $Quiet) { Write-Host ('   [注意] ' + $t) -ForegroundColor Yellow } }
function Write-Crit($t) { if (-not $Quiet) { Write-Host ('   [严重] ' + $t) -ForegroundColor Red } }
function Write-Info($t) { if (-not $Quiet) { Write-Host ('   ' + $t) -ForegroundColor DarkGray } }

function HtmlEnc($s) {
    if ($null -eq $s) { return '' }
    $x = [string]$s
    $x = $x.Replace('&', '&amp;').Replace('<', '&lt;').Replace('>', '&gt;').Replace('"', '&quot;')
    return $x
}

function R1($n) { try { return [math]::Round([double]$n, 1) } catch { return 0 } }
function R0($n) { try { return [math]::Round([double]$n, 0) } catch { return 0 } }

# 安全取值：受保护进程的 Company / Description / Path 等属性会抛异常
function TryVal {
    param($Obj, [string]$Prop, $Default = '')
    if ($null -eq $Obj) { return $Default }
    try {
        $v = $Obj.$Prop
        if ($null -eq $v) { return $Default }
        if ($v -is [string]) { return $v.Trim() }
        return $v
    } catch { return $Default }
}

function New-Finding {
    param([string]$Area, [string]$Level, [string]$Detail, [string]$Advice)
    return [pscustomobject]@{ Area = $Area; Level = $Level; Detail = $Detail; Advice = $Advice }
}

function LevelRank($lv) {
    switch ($lv) { '危险' { return 3 } '注意' { return 2 } default { return 1 } }
}

$Script:LevelColor = @{ '危险' = '#A32D2D'; '注意' = '#854F0B'; '正常' = '#3B6D11' }
$Script:LevelBg    = @{ '危险' = '#FCEBEB'; '注意' = '#FAEEDA'; '正常' = '#EAF3DE' }

# ================================================================ 疑难取证辅助

# 按条件安全取事件：无结果时不抛错，ProviderName 过滤失败时自动降级重试
function Get-EvtSafe {
    param(
        [string]   $LogName,
        [string[]] $ProviderName,
        [int[]]    $Ids,
        [datetime] $Since,
        [int]      $Max = 50
    )
    $ht = @{ LogName = $LogName; StartTime = $Since }
    if ($Ids -and @($Ids).Count -gt 0)      { $ht.Id = @($Ids) }
    if ($ProviderName -and @($ProviderName).Count -gt 0) { $ht.ProviderName = @($ProviderName) }
    try {
        return @(Get-WinEvent -FilterHashtable $ht -MaxEvents $Max -ErrorAction Stop)
    } catch {
        $msg = '' + $_.Exception.Message
        if ($msg -match 'No events were found|未找到|没有事件') { return @() }
        # 降级：去掉 ProviderName（个别提供者名不接受过滤），本地再筛
        $res = @()
        try {
            $ht2 = @{ LogName = $LogName; StartTime = $Since }
            if ($Ids -and @($Ids).Count -gt 0) { $ht2.Id = @($Ids) }
            $r2 = @(Get-WinEvent -FilterHashtable $ht2 -MaxEvents ($Max * 6) -ErrorAction SilentlyContinue)
            if ($ProviderName -and @($ProviderName).Count -gt 0) {
                $r2 = @($r2 | Where-Object { @($ProviderName) -contains ('' + $_.ProviderName) })
            }
            $res = @($r2 | Select-Object -First $Max)
        } catch { }
        return $res
    }
}

# 事件事件数据字段拼接（Kernel-Power 41 的 BugcheckCode 等藏在 Properties 里）
function Get-EvtProps {
    param($Evt, [int] $MaxLen = 220)
    $s = ''
    try {
        $parts = @()
        foreach ($p in $Evt.Properties) {
            $v = ''
            try { $v = '' + $p.Value } catch { }
            if ($v -ne '' -and $v.Length -lt 200) { $parts += $v }
        }
        $s = ($parts -join ' | ')
    } catch { }
    if ($s.Length -gt $MaxLen) { $s = $s.Substring(0, $MaxLen) }
    return $s
}

function Get-EvtFirstLine {
    param($Evt)
    $m = ''
    try { $m = (('' + $Evt.Message) -split "`r?`n")[0].Trim() } catch { }
    return $m
}

# --- BugCheck 代码 -> 常见成因（仅列运维最常遇到的）
$Script:BugCheckNames = @{
    0x0000000A = 'IRQL_NOT_LESS_OR_EQUAL — 驱动访问非法内存地址，多为第三方驱动'
    0x0000001A = 'MEMORY_MANAGEMENT — 内存管理异常，常与内存条或驱动越界写有关'
    0x0000001E = 'KMODE_EXCEPTION_NOT_HANDLED — 内核异常未处理，指向具体驱动'
    0x0000003B = 'SYSTEM_SERVICE_EXCEPTION — 系统服务异常，显卡/杀软驱动常见'
    0x00000050 = 'PAGE_FAULT_IN_NONPAGED_AREA — 无效内存引用，内存条或驱动'
    0x0000007B = 'INACCESSIBLE_BOOT_DEVICE — 启动设备不可访问，多为存储驱动或 BIOS 模式变更'
    0x0000007E = 'SYSTEM_THREAD_EXCEPTION_NOT_HANDLED — 系统线程异常，指向具体驱动'
    0x0000007F = 'UNEXPECTED_KERNEL_MODE_TRAP — 意外内核陷阱，常见于超频/内存/供电'
    0x0000009F = 'DRIVER_POWER_STATE_FAILURE — 驱动电源状态失败，睡眠/休眠问题的高发代码'
    0x000000A0 = 'INTERNAL_POWER_ERROR — 电源策略内部错误'
    0x000000BE = 'ATTEMPTED_WRITE_TO_READONLY_MEMORY — 驱动尝试写只读内存'
    0x000000C2 = 'BAD_POOL_CALLER — 内存池使用错误，驱动缺陷'
    0x000000C4 = 'DRIVER_VERIFIER_DETECTED_VIOLATION — 驱动校验器发现问题驱动'
    0x000000C5 = 'DRIVER_CORRUPTED_EXPOOL — 驱动破坏了系统内存池'
    0x000000C7 = 'TIMER_OR_DPC_INVALID — 定时器/DPC 无效'
    0x000000D1 = 'DRIVER_IRQL_NOT_LESS_OR_EQUAL — 驱动在过高 IRQL 访问分页内存'
    0x000000D5 = 'DRIVER_PAGE_FAULT_IN_FREED_SPECIAL_POOL — 驱动访问已释放内存'
    0x000000DA = 'SYSTEM_PTE_MISUSE — 页表项被误用'
    0x000000EA = 'THREAD_STUCK_IN_DEVICE_DRIVER — 显卡驱动卡死（TDR 失败后的蓝屏）'
    0x000000ED = 'UNMOUNTABLE_BOOT_VOLUME — 启动卷无法挂载，磁盘/文件系统损坏'
    0x000000EF = 'CRITICAL_PROCESS_DIED — 关键系统进程终止'
    0x000000F4 = 'CRITICAL_OBJECT_TERMINATION — 关键对象终止，多为存储子系统'
    0x000000FC = 'ATTEMPTED_EXECUTE_OF_NOEXECUTE_MEMORY — 执行不可执行内存，驱动缺陷'
    0x00000101 = 'CLOCK_WATCHDOG_TIMEOUT — 处理器时钟看门狗超时，常见于超频/供电/虚拟化'
    0x00000109 = 'CRITICAL_STRUCTURE_CORRUPTION — 内核关键结构被破坏，常与杀软/安全驱动冲突'
    0x0000010E = 'VIDEO_MEMORY_MANAGEMENT_INTERNAL — 显存管理内部错误，显卡驱动'
    0x00000116 = 'VIDEO_TDR_FAILURE — 显卡驱动超时恢复失败（最典型的显卡蓝屏）'
    0x00000117 = 'VIDEO_TDR_TIMEOUT_DETECTED — 显卡驱动超时'
    0x00000124 = 'WHEA_UNCORRECTABLE_ERROR — 硬件不可纠正错误，CPU/内存/主板/供电'
    0x00000133 = 'DPC_WATCHDOG_VIOLATION — DPC 看门狗超时，SSD 固件/存储驱动高发'
    0x00000139 = 'KERNEL_SECURITY_CHECK_FAILURE — 内核安全检查失败，驱动越界写'
    0x0000013A = 'KERNEL_MODE_HEAP_CORRUPTION — 内核堆损坏，驱动内存越界'
    0x00000154 = 'UNEXPECTED_STORE_EXCEPTION — 存储堆栈异常，SSD 固件/存储驱动'
    0x00000162 = 'KERNEL_AUTO_BOOST_LOCK_ACQUISITION_WITH_RAISED_IRQL — 内核锁使用错误'
    0x000001C8 = 'ASSERTION_FAILED（内部）'
    0x00000080 = 'NMI_HARDWARE_FAILURE — NMI 硬件故障，主板/内存/CPU'
    0x0000009C = 'MACHINE_CHECK_EXCEPTION — 机器检查异常，CPU 硬件层报错'
    0x000000B8 = 'ATTEMPTED_SWITCH_FROM_DPC'
    0xC0000218 = 'STATUS_CANNOT_LOAD_REGISTRY_FILE — 无法加载注册表文件'
    0xDEADDEAD = '手动触发的强制崩溃（开发/调试用）'
}

function Get-BugCheckText {
    param([uint32]$Code)
    $hex = '0x' + $Code.ToString('X8')
    if ($Script:BugCheckNames.ContainsKey($hex)) { return $Script:BugCheckNames[$hex] }
    $short = '0x' + $Code.ToString('X')
    if ($Script:BugCheckNames.ContainsKey($short)) { return $Script:BugCheckNames[$short] }
    return ''
}

# --- 转储文件解析：读取 BugCheck 代码 / 参数 / 嫌疑驱动
#     说明：不依赖调试器。BugCheck 代码位于 MINIDUMP 头固定偏移
#     （x64 dump 偏移 0x38，x86 dump 偏移 0x30），先按签名选偏移，再校验取值合理性。
#     嫌疑驱动采用「模块名字符串出现频次」启发式排序 —— 崩溃栈中反复出现的驱动
#     最可疑。此项为线索，不等于定论。
function Read-DumpFile {
    param([string]$Path, [int]$MaxBytes = 4MB)
    $o = [ordered]@{
        File = ''; SizeMB = 0; Time = ''; Kind = ''; BugCheckCode = 0
        BugCheckHex = ''; BugCheckText = ''; Params = @(); Suspects = @(); Error = ''
    }
    try {
        $fi = Get-Item -LiteralPath $Path -ErrorAction Stop
        $o.File    = $fi.Name
        $o.SizeMB  = R1($fi.Length / 1MB)
        $o.Time    = $fi.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss')
        $o.Kind    = $fi.DirectoryName
        if ($fi.Length -lt 256) { $o.Error = '文件过小，疑似损坏'; return [pscustomobject]$o }

        $maxB = [int]$MaxBytes
        if ($maxB -le 0) { $maxB = 4194304 }
        if ($maxB -gt [int64]$fi.Length) { $maxB = [int][int64]$fi.Length }
        $len = $maxB
        $buf = New-Object byte[] $len
        $n = 0
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        try {
            $n = $fs.Read($buf, 0, $len)
            if ($n -lt $len -and $n -gt 0) {
                $tmp = New-Object byte[] $n
                [System.Array]::Copy($buf, $tmp, $n)
                $buf = $tmp
            }
        } finally { $fs.Close() }
        $o.WantBytes = $len
        $o.BytesRead = $n
        if ($n -le 0) { $o.Error = '读取到 0 字节（文件被占用或权限不足）'; return [pscustomobject]$o }

        $sig = ''
        try { $sig = [System.Text.Encoding]::ASCII.GetString($buf, 0, 8) } catch { }

        $codeOff  = 0x30
        $paramOff = 0x38
        $ptrSize  = 4
        if ($sig -match 'PAGEDU64') { $codeOff = 0x38; $paramOff = 0x40; $ptrSize = 8 }

        $code = 0
        try { $code = [System.BitConverter]::ToUInt32($buf, $codeOff) } catch { }
        if ($code -eq 0 -or $code -gt 0x00000FFF) {
            $alt = 0x38; $altP = 0x40; $altS = 8
            if ($codeOff -eq 0x38) { $alt = 0x30; $altP = 0x38; $altS = 4 }
            try {
                $c2 = [System.BitConverter]::ToUInt32($buf, $alt)
                if ($c2 -gt 0 -and $c2 -le 0x00000FFF) { $code = $c2; $paramOff = $altP; $ptrSize = $altS }
            } catch { }
        }
        $o.BugCheckCode = $code
        if ($code -gt 0) {
            $o.BugCheckHex  = '0x' + $code.ToString('X8')
            $o.BugCheckText = Get-BugCheckText -Code $code
        }

        $ps = @()
        for ($i = 0; $i -lt 4; $i++) {
            $off = $paramOff + ($i * $ptrSize)
            $v = 0
            try {
                if ($ptrSize -eq 8) { $v = [System.BitConverter]::ToUInt64($buf, $off) }
                else { $v = [System.BitConverter]::ToUInt32($buf, $off) }
            } catch { $v = 0 }
            $ps += ('0x' + ([uint64]$v).ToString('X16'))
        }
        $o.Params = $ps

        # 嫌疑驱动（频次启发式）
        try {
            $txt = [System.Text.Encoding]::ASCII.GetString($buf)
            $rx = [regex]'[A-Za-z0-9_\-\.]{4,40}\.sys'
            $map = @{}
            foreach ($m in $rx.Matches($txt)) {
                $n = $m.Value.ToLower()
                if ($map.ContainsKey($n)) { $map[$n] = $map[$n] + 1 } else { $map[$n] = 1 }
            }
            # 排除内核自带驱动与非驱动文件（pagefile/swapfile 这类只是路径字符串，不是驱动）
            $common = @('ntfs.sys', 'fltmgr.sys', 'ndis.sys', 'tcpip.sys', 'pci.sys', 'acpi.sys',
                        'volmgr.sys', 'volsnap.sys', 'storport.sys', 'disk.sys', 'partmgr.sys',
                        'wdf01000.sys', 'clfs.sys', 'fwpkclnt.sys', 'netio.sys', 'ci.dll',
                        'pagefile.sys', 'swapfile.sys', 'hiberfil.sys', 'dump.sys', 'ntoskrnl.sys',
                        'win32k.sys', 'win32kbase.sys', 'win32kfull.sys', 'ndiswan.sys', 'ks.sys',
                        'storport.sys', 'usbport.sys', 'usbhub.sys', 'usbxhci.sys', 'hidclass.sys',
                        'fastfat.sys', 'exfat.sys', 'ntfs3.sys', 'refs.sys', 'mup.sys', 'npfs.sys',
                        'msfs.sys', 'beep.sys', 'null.sys', 'spaceport.sys', 'vdrvroot.sys',
                        'monitor.sys', 'cdrom.sys', 'fs_rec.sys', 'iorate.sys', 'fileinfo.sys')
            $sus = @()
            foreach ($e in ($map.GetEnumerator() | Sort-Object Value -Descending)) {
                if ($common -contains $e.Key) { continue }
                if ($e.Key -match 'pagefile|swapfile|hiberfil') { continue }
                if ($e.Value -lt 2) { continue }
                $sus += [pscustomobject]@{ Name = $e.Key; Hits = $e.Value }
                if ($sus.Count -ge 6) { break }
            }
            $o.Suspects = $sus
        } catch { }
    } catch { $o.Error = $_.Exception.Message }
    return [pscustomobject]$o
}

# --- 设备管理器错误码
$Script:CmErrText = @{
    1  = '设备未正确配置（需要安装驱动）'
    3  = '驱动已损坏或系统内存不足'
    10 = '设备无法启动'
    12 = '资源不足，无法分配可用资源（IRQ/内存冲突）'
    14 = '设备需要重启计算机才能正常工作'
    16 = '设备资源未被完全识别'
    18 = '需要重新安装驱动程序'
    19 = '注册表损坏，需重装驱动'
    21 = '系统正在移除该设备'
    22 = '设备已被禁用'
    24 = '设备不存在、未正常工作或未安装全部驱动'
    28 = '驱动程序未安装'
    29 = '固件未为该设备提供所需资源'
    31 = '无法加载该设备所需的驱动程序'
    32 = '驱动程序启动类型被禁用'
    37 = '驱动程序初始化失败'
    39 = '驱动程序已损坏或丢失'
    43 = '驱动程序已报告设备失败，设备已被停止（唤醒后设备失效的高发原因）'
    45 = '设备当前未连接'
    52 = '无法验证驱动程序的数字签名'
}
function Get-CmErrText { param([int]$Code) if ($Script:CmErrText.ContainsKey($Code)) { return $Script:CmErrText[$Code] } return '' }

# ---------------------------------------------------------------- 内联 SVG 条形图（离线可用，不依赖 CDN）
function New-BarChart {
    param(
        $Items,
        [int] $LabelW = 200,
        [int] $BarH   = 20,
        [int] $Gap    = 10,
        [int] $ChartW = 380,
        [int] $ValueW = 90
    )
    if (-not $Items -or $Items.Count -eq 0) { return '<p class="muted">无数据</p>' }
    $max = 1
    foreach ($it in $Items) { if ($it.Value -gt $max) { $max = $it.Value } }
    $w = $LabelW + $ChartW + $ValueW
    $h = $Items.Count * ($BarH + $Gap) + 10
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('<svg viewBox="0 0 ' + $w + ' ' + $h + '" preserveAspectRatio="xMinYMin meet" role="img" style="width:100%;max-width:' + $w + 'px;height:auto">')
    $i = 0
    foreach ($it in $Items) {
        $y  = $i * ($BarH + $Gap) + 5
        $bw = [int]($it.Value / $max * $ChartW)
        if ($bw -lt 3) { $bw = 3 }
        $col = $it.Color
        if (-not $col) { $col = '#378ADD' }
        [void]$sb.Append('<text x="' + ($LabelW - 8) + '" y="' + ($y + 15) + '" text-anchor="end" font-size="12" fill="#2C2C2A" font-family="system-ui,-apple-system,Segoe UI,sans-serif">' + (HtmlEnc $it.Label) + '</text>')
        [void]$sb.Append('<rect x="' + $LabelW + '" y="' + $y + '" width="' + $bw + '" height="' + $BarH + '" rx="3" fill="' + $col + '"/>')
        [void]$sb.Append('<text x="' + ($LabelW + $bw + 6) + '" y="' + ($y + 15) + '" font-size="12" fill="#5F5E5A" font-family="system-ui,-apple-system,Segoe UI,sans-serif">' + (HtmlEnc $it.Text) + '</text>')
        $i++
    }
    [void]$sb.Append('</svg>')
    return $sb.ToString()
}

# ---------------------------------------------------------------- 管理员检测
$Script:IsAdmin = $false
try {
    $wi = [Security.Principal.WindowsIdentity]::GetCurrent()
    $wp = New-Object Security.Principal.WindowsPrincipal($wi)
    $Script:IsAdmin = $wp.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} catch { }

# ---------------------------------------------------------------- 欢迎横幅
if (-not $Quiet) {
    Write-Host ''
    Write-Host '============================================================' -ForegroundColor Cyan
    Write-Host ('  ' + $Script:ToolName + '  v' + $Script:ToolVersion) -ForegroundColor Cyan
    Write-Host '  全程只读检测，不会修改本机任何设置、不安装或卸载任何软件' -ForegroundColor Gray
    Write-Host ('  报告输出目录：' + $OutputDir) -ForegroundColor Gray
    Write-Host '============================================================' -ForegroundColor Cyan
}

# ================================================================ NVMe SMART 直读（v2.41）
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

# ================================================================ 各区块默认值
# 先给全部字段兜底，这样任一区块采集失败也不会影响后续引用
$ov = [ordered]@{
    ComputerName = $env:COMPUTERNAME; UserName = $env:USERNAME; Domain = $env:USERDOMAIN
    IsAdmin = $Script:IsAdmin; OS = ''; OSVersion = ''; OSArch = ''; InstallDate = $null
    Manufacturer = ''; Model = ''; Serial = ''; CpuName = ''; Cores = 0; PhysCores = 0
    MaxClockMHz = 0; BootTime = $null; UptimeDays = 0; UptimeText = ''
}
$mem = [ordered]@{
    TotalMB = 0; UsedMB = 0; FreeMB = 0; UsedPct = 0
    CommitTotalMB = 0; CommitUsedMB = 0; CommitPct = 0
    SlotTotal = 0; SlotUsed = 0; MaxCapacityGB = 0; Sticks = @()
}
$cpuD = [ordered]@{
    Cores = 0; WindowSec = 0; LoadSamples = @(); LoadAvg = 0; LoadMax = 0
    PerfProcTime = -1; DiskTimePct = -1; DiskQueue = -1
}
$procD  = [ordered]@{ Total = 0; TopMem = @(); TopCpu = @(); TopCpuGroup = @(); TopGroup = @() }
$diskD  = [ordered]@{ Logical = @(); Physical = @(); Smart = @() }
$svcD   = [ordered]@{ Total = 0; Running = 0; Auto = 0; TopService = @() }
$startD = [ordered]@{ RunKeys = @(); Folders = @(); Tasks = @() }
$secD   = [ordered]@{ Detected = @(); AntiVirus = @(); Defender = $null; Firewall = @(); RealTimeCount = 0 }
$evtD   = [ordered]@{ Days = 0; Logs = @(); Total = @{}; TopProvider = @(); Critical = @(); Abnormal = @() }
$netD   = [ordered]@{ Adapters = @(); IpConfig = @() }
$miscD  = [ordered]@{ PowerPlan = ''; Battery = @(); PendingReboot = @(); Hotfix = @(); BitLocker = @() }
$thermD = [ordered]@{
    SensorAvailable = $false; SensorSource = ''; Zones = @(); MaxTempC = 0; ZoneCount = 0; SampleSec = 0
    LoadAvg = 0; LoadMax = 0; CurClockMHz = 0; MaxClockMHz = 0; ClockPct = 0
    CoolingPolicy = ''; CoolingAC = -1; CoolingDC = -1; CoolingPassive = $false
    ThrottleEvents = @(); ThrottleCount = 0; Fans = @(); Battery = @()
}
$bsodD  = [ordered]@{
    Days = 0; Dumps = @(); DumpCount = 0; MinidumpCount = 0; KernelReportCount = 0
    LastBugCheck = ''; LastBugCheckText = ''; LastCrashTime = ''; CrashIncidents = 0
    BugCheckEvents = @(); Whea = @(); Tdr = @(); Timeline = @()
    RecentDrivers = @(); DriverDays = 14; LiveKernelReports = 0; LiveKernelFiles = @()
    KernelPower41 = @(); WheaDumpDir = ''
}
$pwrD   = [ordered]@{
    Days = 0; SleepCount = 0; WakeCount = 0; WakeFailCount = 0; UnplannedShutdown = 0; CrashReboot = 0
    FirmwareResumeFail = @(); WakeFailEvents = @(); LastWake = ''; WakeArmed = ''; Requests = ''
    WakeArmedCount = 0; RequestBlockers = 0; BlockerList = @(); WakeHistory = @()
    FastStartup = $null; FastStartupOk = $false; HiberFileGB = 0
    S3Supported = $false; ModernStandby = $false; HibernateSupported = $false
    SleepEvents = @(); ShutdownEvents = @(); PowerCfgA = ''
}
$devD   = [ordered]@{
    Problem = @(); ProblemCount = 0; RecentDrivers = @(); DriverDays = 14
    BiosVendor = ''; BiosVersion = ''; BiosDate = ''; BiosAgeDays = -1; Display = @()
}

$Data = [ordered]@{}
$deltas   = @()
$procsAll = @()

# ================================================================ 模块点采（-Sections）
# -Sections 指定时只跑所选模块（逗号分隔 id），跳过瓶颈判定/简报/HTML/CSV，仅出 JSON。
# 模块 id：overview memory cpu procs disk services startup security events network power thermal bsod sleepwake devices
$ModRun = $null
$overall = '正常'
if ($Sections) {
    $ModRun = @{}
    foreach ($m in ($Sections -split '[,，;；\s]+')) {
        if ($m) { $ModRun[$m.Trim().ToLower()] = $true }
    }
    # 依赖补齐：睡眠唤醒/设备驱动的 KernelPower41 与近期驱动数据来自蓝屏取证区块
    if ($ModRun.ContainsKey('sleepwake') -or $ModRun.ContainsKey('devices')) { $ModRun['bsod'] = $true }
    $ModRun['overview'] = $true   # 概览恒采（约 1 秒，提供机器上下文）
    $Findings = @()
}
function Get-BatteryReportData {
    # 系统电池报告（powercfg /batteryreport /xml）：root\wmi 的 BatteryStaticData 在部分机型
    # （实测华为 HNL-WXX9）报「常规故障」，此时用它取设计容量 / 满充容量 / 循环次数（v2.42）
    $r = @{ ok = $false; Design = 0; Full = 0; Cycles = -1; Chem = '' }
    $tmp = Join-Path $env:TEMP ('opsa_bat_' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.xml')
    try {
        & powercfg /batteryreport /xml /output $tmp 2>$null | Out-Null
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
                $d = & $pick 'DesignCapacity'
                $f = & $pick 'FullChargeCapacity'
                $c = & $pick 'CycleCount'
                if ($d -match '^\d+$' -and [int]$d -gt 0) { $r.Design = [int]$d }
                if ($f -match '^\d+$' -and [int]$f -gt 0) { $r.Full = [int]$f }
                if ($c -match '^\d+$') { $r.Cycles = [int]$c }
                $r.Chem = & $pick 'Chemistry'
                $r.ok = (($r.Design -gt 0) -or ($r.Full -gt 0))
            }
        }
    } catch { }
    finally {
        try { if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue } } catch { }
    }
    return $r
}

function Test-Mod([string] $k) { return ($null -eq $ModRun) -or $ModRun.ContainsKey($k) }

# ---------------------------------------------------------------- 1. 概览
if (Test-Mod 'overview') {
Write-Head '系统与硬件概览'
$ov = [ordered]@{}
try {
    $os   = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    $cs   = Get-CimInstance Win32_ComputerSystem  -ErrorAction Stop
    $cpu  = Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue | Select-Object -First 1
    $bios = Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue
    $up   = (Get-Date) - $os.LastBootUpTime

    $ov.ComputerName = $env:COMPUTERNAME
    $ov.UserName     = $env:USERNAME
    $ov.Domain       = $env:USERDOMAIN
    $ov.IsAdmin      = $Script:IsAdmin
    $ov.OS           = ('' + $os.Caption).Trim()
    $ov.OSVersion    = 'Build ' + $os.BuildNumber + ' / ' + $os.Version
    $ov.OSArch       = $os.OSArchitecture
    $ov.InstallDate  = $os.InstallDate
    $ov.Manufacturer = $cs.Manufacturer
    $ov.Model        = $cs.Model
    $ov.Serial       = if ($bios) { $bios.SerialNumber } else { '' }
    $ov.CpuName      = if ($cpu) { ('' + $cpu.Name).Trim() } else { '未知' }
    $ov.Cores        = $cs.NumberOfLogicalProcessors
    $ov.PhysCores    = $cpu.NumberOfCores
    $ov.MaxClockMHz  = if ($cpu) { $cpu.MaxClockSpeed } else { 0 }
    $ov.BootTime     = $os.LastBootUpTime
    $ov.UptimeDays   = R1($up.TotalDays)
    $ov.UptimeText   = '' + $up.Days + ' 天 ' + $up.Hours + ' 小时 ' + $up.Minutes + ' 分'

    Write-Item ('主机 : ' + $ov.ComputerName + '   用户 : ' + $ov.UserName + '   域 : ' + $ov.Domain)
    Write-Item ('机型 : ' + $ov.Manufacturer + ' ' + $ov.Model)
    Write-Item ('系统 : ' + $ov.OS + '  ' + $ov.OSVersion + '  ' + $ov.OSArch)
    Write-Item ('CPU  : ' + $ov.CpuName + '  (' + $ov.PhysCores + ' 核 / ' + $ov.Cores + ' 线程)')
    Write-Item ('运行 : ' + $ov.UptimeText)
    Write-Info ('权限 : ' + $(if ($Script:IsAdmin) { '管理员（数据完整）' } else { '普通用户（部分数据受限，建议以管理员身份重跑）' }))
} catch { $ov.Error = $_.Exception.Message; Write-Crit ('概览采集失败: ' + $_.Exception.Message) }
$Data.Overview = [pscustomobject]$ov
} # /module overview

# ---------------------------------------------------------------- 2. 内存
if (Test-Mod 'memory') {
Write-Head '内存压力'
$mem = [ordered]@{}
try {
    $os      = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    $totalMB = R0($os.TotalVisibleMemorySize / 1024)
    $freeMB  = R0($os.FreePhysicalMemory / 1024)
    $usedMB  = $totalMB - $freeMB
    $cmTotal = R0($os.TotalVirtualMemorySize / 1024)
    $cmFree  = R0($os.FreeVirtualMemory / 1024)

    $mem.TotalMB      = $totalMB
    $mem.UsedMB       = $usedMB
    $mem.FreeMB       = $freeMB
    $mem.UsedPct      = R1($usedMB / $totalMB * 100)
    $mem.CommitTotalMB = $cmTotal
    $mem.CommitUsedMB  = $cmTotal - $cmFree
    $mem.CommitPct     = R1(($cmTotal - $cmFree) / $cmTotal * 100)

    $arr    = Get-CimInstance Win32_PhysicalMemoryArray -ErrorAction SilentlyContinue | Select-Object -First 1
    $sticks = @(Get-CimInstance Win32_PhysicalMemory -ErrorAction SilentlyContinue)
    $mem.SlotTotal = if ($arr) { $arr.MemoryDevices } else { 0 }
    $mem.SlotUsed  = $sticks.Count
    $mem.MaxCapacityGB = if ($arr) { R0($arr.MaxCapacityEx / 1MB) } else { 0 }
    $mem.Sticks = @()
    foreach ($s in $sticks) {
        $mem.Sticks += [pscustomobject]@{
            Slot     = ('' + $s.DeviceLocator).Trim()
            SizeGB   = R0($s.Capacity / 1GB)
            SpeedMHz = $s.Speed
            Vendor   = ('' + $s.Manufacturer).Trim()
            Part     = ('' + $s.PartNumber).Trim()
        }
    }

    Write-Item ('物理内存 : ' + $mem.TotalMB + ' MB   已用 ' + $mem.UsedMB + ' MB (' + $mem.UsedPct + '%)   可用 ' + $mem.FreeMB + ' MB')
    Write-Item ('提交内存 : ' + $mem.CommitUsedMB + ' MB / ' + $mem.CommitTotalMB + ' MB (' + $mem.CommitPct + '%)  —— 含页面文件')
    Write-Item ('插槽     : 已用 ' + $mem.SlotUsed + ' / 共 ' + $mem.SlotTotal + '   上限 ' + $mem.MaxCapacityGB + ' GB')
    foreach ($s in $mem.Sticks) { Write-Info ('  ' + $s.Slot + '  ' + $s.SizeGB + ' GB  ' + $s.SpeedMHz + ' MHz  ' + $s.Vendor + ' ' + $s.Part) }
} catch { $mem.Error = $_.Exception.Message; Write-Crit ('内存采集失败: ' + $_.Exception.Message) }
$Data.Memory = [pscustomobject]$mem
} # /module memory

# ---------------------------------------------------------------- 3. CPU + 进程
if (Test-Mod 'cpu') {
Write-Head ('CPU 采样（' + $CpuSampleSeconds + ' 秒窗口）')
$cpuD = [ordered]@{}
$procsAll = @()
try {
    $cores = (Get-CimInstance Win32_ComputerSystem).NumberOfLogicalProcessors
    if (-not $cores -or $cores -lt 1) { $cores = 1 }

    $loadSamples = @()
    $snap1 = @{}
    foreach ($p in (Get-Process -ErrorAction SilentlyContinue)) {
        $cpuVal = $null
        try { if ($p.CPU -ne $null) { $cpuVal = [double]$p.CPU } } catch { }
        $snap1[$p.Id] = $cpuVal
    }
    $clock = [System.Diagnostics.Stopwatch]::StartNew()

    $tick = [math]::Max(1, [int]($CpuSampleSeconds / 3))
    for ($i = 1; $i -le 3; $i++) {
        try {
            $l = (Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue | Measure-Object -Property LoadPercentage -Average).Average
            if ($l -ne $null) { $loadSamples += [double]$l }
        } catch { }
        if ($i -lt 3) { Start-Sleep -Seconds $tick }
    }

    $snap2raw = @(Get-Process -ErrorAction SilentlyContinue)
    $clock.Stop()
    $window = $clock.Elapsed.TotalSeconds
    if ($window -lt 1) { $window = 1 }

    # CPU 增量
    $deltas = @()
    foreach ($p in $snap2raw) {
        $now = $null
        try { if ($p.CPU -ne $null) { $now = [double]$p.CPU } } catch { }
        if ($now -eq $null) { continue }
        $old = $snap1[$p.Id]
        if ($old -eq $null) { continue }
        $d = $now - $old
        if ($d -le 0) { continue }
        $deltas += [pscustomobject]@{
            Pid     = $p.Id
            Name    = $p.ProcessName
            DeltaSec = $d
            PctSystem = R1($d / $window / $cores * 100)
            PctOneCore = R1($d / $window * 100)
            MemMB   = R0($p.WorkingSet64 / 1MB)
        }
    }

    $cpuD.Cores        = $cores
    $cpuD.WindowSec    = R1($window)
    $cpuD.LoadSamples  = $loadSamples
    $cpuD.LoadAvg      = if ($loadSamples.Count -gt 0) { R1(($loadSamples | Measure-Object -Average).Average) } else { 0 }
    $cpuD.LoadMax      = if ($loadSamples.Count -gt 0) { R1(($loadSamples | Measure-Object -Maximum).Maximum) } else { 0 }

    # 系统计数器（磁盘 / 处理器）
    try {
        $c1 = Get-Counter '\Processor(_Total)\% Processor Time' -ErrorAction Stop
        $cpuD.PerfProcTime = R1($c1.CounterSamples[0].CookedValue)
    } catch { $cpuD.PerfProcTime = -1 }
    try {
        $c2 = Get-Counter '\PhysicalDisk(_Total)\% Disk Time' -ErrorAction Stop
        $cpuD.DiskTimePct = R1($c2.CounterSamples[0].CookedValue)
    } catch { $cpuD.DiskTimePct = -1 }
    try {
        $c3 = Get-Counter '\PhysicalDisk(_Total)\Avg. Disk Queue Length' -ErrorAction Stop
        $cpuD.DiskQueue = R1($c3.CounterSamples[0].CookedValue)
    } catch { $cpuD.DiskQueue = -1 }

    # 进程全量（用于内存榜与聚合）
    $procsAll = @(Get-Process -ErrorAction SilentlyContinue)

    Write-Item ('逻辑核数 : ' + $cores + '   采样窗口 : ' + $cpuD.WindowSec + ' 秒')
    Write-Item ('整机 CPU : 采样 ' + ($loadSamples -join '% / ') + '%   均值 ' + $cpuD.LoadAvg + '%   峰值 ' + $cpuD.LoadMax + '%')
    if ($cpuD.PerfProcTime -ge 0) { Write-Item ('计数器   : Processor(_Total) ' + $cpuD.PerfProcTime + '%') }
    if ($cpuD.DiskTimePct -ge 0) { Write-Item ('磁盘活动 : ' + $cpuD.DiskTimePct + '%   队列长度 ' + $cpuD.DiskQueue) }
} catch { $cpuD.Error = $_.Exception.Message; Write-Crit ('CPU 采集失败: ' + $_.Exception.Message) }
$Data.Cpu = [pscustomobject]$cpuD
} # /module cpu

# ---------------------------------------------------------------- 4. 进程榜单
if (Test-Mod 'procs') {
Write-Head '进程占用榜单'
$procD = [ordered]@{}
try {
    $list = @()
    foreach ($p in $procsAll) {
        $cpuSec = $null
        try { if ($p.CPU -ne $null) { $cpuSec = [double]$p.CPU } } catch { }
        $list += [pscustomobject]@{
            Name     = $p.ProcessName
            Pid      = $p.Id
            MemMB    = R0($p.WorkingSet64 / 1MB)
            PrivMB   = R0($p.PrivateMemorySize64 / 1MB)
            CpuSec   = if ($cpuSec -eq $null) { 0 } else { R0($cpuSec) }
            Threads  = $p.Threads.Count
            Handles  = $p.HandleCount
            Company = (TryVal $p 'Company' '')
            Desc    = (TryVal $p 'Description' '')
            Path    = (TryVal $p 'Path' '')
        }
    }
    $procD.Total = $list.Count

    # 内存榜
    $procD.TopMem = @($list | Sort-Object MemMB -Descending | Select-Object -First $TopN)

    # CPU 榜（增量窗口）
    $tmp = @()
    foreach ($d in $deltas) {
        $tmp += [pscustomobject]@{
            Name       = $d.Name
            Pid        = $d.Pid
            PctSystem  = $d.PctSystem
            PctOneCore = $d.PctOneCore
            DeltaSec   = R1($d.DeltaSec)
            MemMB      = $d.MemMB
        }
    }
    $procD.TopCpu = @($tmp | Sort-Object PctSystem -Descending | Select-Object -First $TopN)

    # CPU 榜（按程序聚合，避免同名多进程刷屏）
    $tmpcg = @()
    foreach ($g in ($tmp | Group-Object Name)) {
        $sumCpu = ($g.Group | Measure-Object PctSystem -Sum).Sum
        $sumMem = ($g.Group | Measure-Object MemMB -Sum).Sum
        $tmpcg += [pscustomobject]@{
            Name      = $g.Name
            Count     = $g.Count
            PctSystem = R1($sumCpu)
            MemMB     = R0($sumMem)
        }
    }
    $procD.TopCpuGroup = @($tmpcg | Sort-Object PctSystem -Descending | Select-Object -First $TopN)

    # 同名进程聚合
    $groups = @()
    $byName = $list | Group-Object Name
    foreach ($g in $byName) {
        $sumMem = ($g.Group | Measure-Object MemMB -Sum).Sum
        $sumCpu = ($g.Group | Measure-Object CpuSec -Sum).Sum
        $groups += [pscustomobject]@{
            Name    = $g.Name
            Count   = $g.Count
            MemMB   = R0($sumMem)
            CpuSec  = R0($sumCpu)
            Company = ($g.Group | Select-Object -First 1).Company
        }
    }
    $procD.TopGroup = @($groups | Sort-Object MemMB -Descending | Select-Object -First $TopN)

    Write-Item ('进程总数 : ' + $procD.Total)
    Write-Item '内存 Top 8 ——'
    foreach ($x in ($procD.TopGroup | Select-Object -First 8)) {
        Write-Info ('  ' + $x.Name.PadRight(24) + ' x' + $x.Count + '   ' + $x.MemMB + ' MB')
    }
    if ($procD.TopCpuGroup.Count -gt 0) {
        Write-Item 'CPU 占用 Top 8（采样窗口内，按程序聚合）——'
        foreach ($x in ($procD.TopCpuGroup | Select-Object -First 8)) {
            Write-Info ('  ' + $x.Name.PadRight(24) + ' x' + $x.Count + '   ' + $x.PctSystem + '% 整机')
        }
    }
} catch { $procD.Error = $_.Exception.Message; Write-Crit ('进程采集失败: ' + $_.Exception.Message) }
$Data.Process = [pscustomobject]$procD
} # /module procs

# ---------------------------------------------------------------- 5. 磁盘
if (Test-Mod 'disk') {
Write-Head '磁盘'
$diskD = [ordered]@{}
try {
    $diskD.Logical = @()
    foreach ($ld in (Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction SilentlyContinue)) {
        $sz = [double]$ld.Size; $fr = [double]$ld.FreeSpace
        $diskD.Logical += [pscustomobject]@{
            Drive    = $ld.DeviceID
            Label    = ('' + $ld.VolumeName).Trim()
            SizeGB   = R1($sz / 1GB)
            FreeGB   = R1($fr / 1GB)
            FreePct  = if ($sz -gt 0) { R1($fr / $sz * 100) } else { 0 }
            FileSystem = $ld.FileSystem
        }
    }

    $diskD.Physical = @()
    $phys = @()
    try { $phys = @(Get-PhysicalDisk -ErrorAction Stop) } catch {
        try { $phys = @(Get-CimInstance -Namespace 'root\microsoft\windows\storage' -ClassName MSFT_PhysicalDisk -ErrorAction Stop) } catch { }
    }
    foreach ($pd in $phys) {
            $media = ''
            try { $media = '' + $pd.MediaType } catch { }
            if (-not $media -or $media -eq '0') { $media = '未标明' }
            $bus = ''
            try { $bus = '' + $pd.BusType } catch { }
            if ($bus -eq '0') { $bus = '未标明' }
            $rpm = 0
            try { if ($null -ne $pd.SpindleSpeed) { $rpm = $pd.SpindleSpeed } } catch { }
            $diskD.Physical += [pscustomobject]@{
                Model  = ('' + $pd.FriendlyName).Trim()
                Media  = $media
                Bus    = $bus
                SizeGB = R1([double]$pd.Size / 1GB)
                Health = '' + $pd.HealthStatus
                Rpm    = $rpm
            }
    }

    # SMART / 可靠性（失败预测）：ATA 盘经此接口可拿到 PredictFailure；NVMe 盘通常无条目（正常，不代表缺数据）
    $diskD.Smart = @()
    try {
        foreach ($d in (Get-CimInstance -Namespace 'root\wmi' -ClassName MSStorageDriver_FailurePredictStatus -ErrorAction Stop)) {
            $diskD.Smart += [pscustomobject]@{ Instance = $d.InstanceName; PredictFailure = $d.PredictFailure; Reason = $d.Reason }
        }
    } catch { }

    # 可靠性计数器（Win8+ 通用；需管理员。对 NVMe 部分字段可能为空，Wear 可能恒为 0，不可当寿命依据）
    $diskD.Reliability = @()
    foreach ($pd in $phys) {
        $r = [ordered]@{ Model = ('' + $pd.FriendlyName).Trim() }
        try {
            $rc = $pd | Get-StorageReliabilityCounter -ErrorAction Stop
            if ($rc) {
                $r['Temperature'] = $rc.Temperature
                $r['TemperatureMax'] = $rc.TemperatureMax
                $r['Wear'] = $rc.Wear
                $r['PowerOnHours'] = $rc.PowerOnHours
                $r['ReadErrorsTotal'] = $rc.ReadErrorsTotal
                $r['WriteErrorsTotal'] = $rc.WriteErrorsTotal
                $r['ReadErrorsUncorrected'] = $rc.ReadErrorsUncorrected
                $r['WriteErrorsUncorrected'] = $rc.WriteErrorsUncorrected
            }
        } catch { $r['Note'] = '不可用（需管理员权限或驱动不支持）' }
        $diskD.Reliability += [pscustomobject]$r
    }

    # NVMe SMART/Health 日志直读（v2.41）：真实寿命消耗(PercentageUsed)/通电小时/写入量/介质错误/临界告警
    $diskD.NvmeSmart = @()
    foreach ($pd in $phys) {
        $bus = ''
        try { $bus = '' + $pd.BusType } catch { }
        if ($bus -ne 'NVMe') { continue }
        $devNo = -1
        try { $devNo = [int]$pd.DeviceId } catch { }
        $h = $null
        if ($devNo -ge 0) { $h = Get-NvmeSmartHealth -DriveNo $devNo }
        $n = [ordered]@{ Model = ('' + $pd.FriendlyName).Trim() }
        if ($h) {
            $n['PercentageUsed'] = $h.PercentageUsed
            $n['AvailableSpare'] = $h.AvailableSpare
            $n['AvailableSpareThreshold'] = $h.AvailableSpareThreshold
            $n['TemperatureC'] = $h.TemperatureC
            $n['PowerOnHours'] = $h.PowerOnHours
            $n['PowerCycles'] = $h.PowerCycles
            $n['UnsafeShutdowns'] = $h.UnsafeShutdowns
            $n['MediaErrors'] = $h.MediaErrors
            $n['ErrorLogEntries'] = $h.ErrorLogEntries
            $n['DataReadTB'] = $h.ReadTB
            $n['DataWrittenTB'] = $h.WrittenTB
            $n['CriticalWarning'] = $h.CriticalWarning
            $n['WarningTempMinutes'] = $h.WarningTempMinutes
            $n['CriticalTempMinutes'] = $h.CriticalTempMinutes
            $n['Source'] = 'NVMe SMART/Health Log (0x02)'
        } else {
            $n['Note'] = 'NVMe 健康日志直读失败（需管理员权限或驱动不透传），参考 Reliability 字段'
        }
        $diskD.NvmeSmart += [pscustomobject]$n
    }

    foreach ($l in $diskD.Logical) {
        Write-Item ($l.Drive + ' ' + $l.Label + '  ' + $l.SizeGB + ' GB 总 / ' + $l.FreeGB + ' GB 可用 (' + $l.FreePct + '%)  ' + $l.FileSystem)
    }
    foreach ($p in $diskD.Physical) {
        Write-Item ('物理盘 : ' + $p.Model + '  ' + $p.Media + '/' + $p.Bus + '  ' + $p.SizeGB + ' GB  健康 ' + $p.Health)
    }
    foreach ($n in $diskD.NvmeSmart) {
        if ($null -ne $n.PercentageUsed) {
            Write-Item ('NVMe健康 : ' + $n.Model + '  磨损 ' + $n.PercentageUsed + '%  温度 ' + $n.TemperatureC + ' C  通电 ' + $n.PowerOnHours + ' 小时  ' + $n.PowerCycles + ' 次通电  写入 ' + $n.DataWrittenTB + ' TB  介质错误 ' + $n.MediaErrors)
        }
    }
} catch { $diskD.Error = $_.Exception.Message; Write-Crit ('磁盘采集失败: ' + $_.Exception.Message) }
$Data.Disk = [pscustomobject]$diskD
} # /module disk

# ---------------------------------------------------------------- 6. 服务
if (Test-Mod 'services') {
Write-Head '服务与后台规模'
$svcD = [ordered]@{}
try {
    $allSvc = @(Get-Service -ErrorAction SilentlyContinue)
    $svcD.Total      = $allSvc.Count
    $svcD.Running    = @($allSvc | Where-Object { $_.Status -eq 'Running' }).Count
    $svcD.Auto       = @($allSvc | Where-Object { $_.StartType -eq 'Automatic' }).Count
    $svcD.AutoDelayed = @($allSvc | Where-Object { $_.StartType -eq 'Automatic' -and $_.Status -eq 'Running' }).Count

    # 按宿主进程内存排序的第三方服务
    $svcMem = @()
    try {
        foreach ($s in (Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.State -eq 'Running' -and $_.ProcessId -gt 0 })) {
            $pr = $null
            try { $pr = Get-Process -Id $s.ProcessId -ErrorAction SilentlyContinue } catch { }
            if ($pr) {
                $svcMem += [pscustomobject]@{
                    Service  = $s.Name
                    Display  = $s.DisplayName
                    Pid      = $s.ProcessId
                    Proc     = $pr.ProcessName
                    MemMB    = R0($pr.WorkingSet64 / 1MB)
                    PathName = ('' + $s.PathName).Trim()
                }
            }
        }
    } catch { }
    # 同名宿主进程会重复计数，按 Pid 去重
    $svcD.TopService = @($svcMem | Sort-Object MemMB -Descending |
                         Group-Object Pid | ForEach-Object { $_.Group | Select-Object -First 1 } |
                         Sort-Object MemMB -Descending | Select-Object -First $TopN)

    Write-Item ('服务总数 : ' + $svcD.Total + '   运行中 : ' + $svcD.Running + '   自动启动 : ' + $svcD.Auto)
    if ($svcD.Auto -gt 120) { Write-Note ('自动启动服务偏多（' + $svcD.Auto + ' 个），开机与常驻开销较大') }
} catch { $svcD.Error = $_.Exception.Message; Write-Crit ('服务采集失败: ' + $_.Exception.Message) }
$Data.Service = [pscustomobject]$svcD
} # /module services

# ---------------------------------------------------------------- 7. 启动项
if (Test-Mod 'startup') {
Write-Head '开机启动项'
$startD = [ordered]@{}
try {
    $startD.RunKeys = @()
    $runPaths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
    )
    foreach ($rp in $runPaths) {
        if (-not (Test-Path $rp)) { continue }
        try {
            $item = Get-ItemProperty -Path $rp -ErrorAction Stop
            foreach ($prop in ($item.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' })) {
                $startD.RunKeys += [pscustomobject]@{
                    Hive    = $rp
                    Name    = $prop.Name
                    Command = '' + $prop.Value
                }
            }
        } catch { }
    }

    $startD.Folders = @()
    foreach ($fp in @("$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup",
                      "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup")) {
        if (Test-Path -LiteralPath $fp) {
            foreach ($f in (Get-ChildItem -LiteralPath $fp -Force -ErrorAction SilentlyContinue)) {
                $startD.Folders += [pscustomobject]@{ Scope = $fp; Name = $f.Name }
            }
        }
    }

    $startD.Tasks = @()
    try {
        foreach ($t in (Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.State -ne 'Disabled' -and $_.TaskPath -notlike '\Microsoft\*' })) {
            $startD.Tasks += [pscustomobject]@{ Path = $t.TaskPath; Name = $t.TaskName; State = '' + $t.State }
        }
    } catch { }

    Write-Item ('注册表 Run 项 : ' + $startD.RunKeys.Count + '   启动文件夹 : ' + $startD.Folders.Count + '   第三方计划任务 : ' + $startD.Tasks.Count)
    foreach ($k in $startD.RunKeys) { Write-Info ('  [' + $k.Name + '] ' + $k.Command) }
} catch { $startD.Error = $_.Exception.Message; Write-Crit ('启动项采集失败: ' + $_.Exception.Message) }
$Data.Startup = [pscustomobject]$startD
} # /module startup

# ---------------------------------------------------------------- 8. 安全 / 管控软件识别
if (Test-Mod 'security') {
Write-Head '安全与管控软件识别'
$secD = [ordered]@{}
$KnownSoftware = @(
    [pscustomobject]@{ Match = '^ekrn|^ekrnEpfw|^EraAgentSvc|^EIConnectorSvc|^ecmds|ESET';        Name = 'ESET 安全套件';              Cat = '企业安全'; Impact = '高'; Advice = '实时防护挂钩文件与网络 I/O。属 IT 统一部署，不建议自行禁用；如需调优走 IT 报备。' }
    [pscustomobject]@{ Match = 'CGEData|CGEScMo|^DLPRUN|^caztpasvc';                             Name = 'DLP 数据防泄漏 / 终端准入';  Cat = '企业管控'; Impact = '高'; Advice = '文件外发管控与准入认证组件，对每次文件读写都有拦截开销。严禁自行移除，联系 IT。' }
    [pscustomobject]@{ Match = 'ToDesk';                                                          Name = 'ToDesk 远程控制';            Cat = '第三方常驻'; Impact = '高'; Advice = '常驻服务持续占 CPU 与内存。若非 IT 远程支持所需可退出，动之前先确认。' }
    [pscustomobject]@{ Match = 'SunloginClient|SunloginService';                                  Name = '向日葵远程控制';              Cat = '第三方常驻'; Impact = '中'; Advice = '同 ToDesk，不用时退出。' }
    [pscustomobject]@{ Match = 'TeamViewer';                                                      Name = 'TeamViewer';                 Cat = '第三方常驻'; Impact = '中'; Advice = '不用时退出并关闭其服务自启。' }
    [pscustomobject]@{ Match = 'AnyDesk';                                                         Name = 'AnyDesk';                    Cat = '第三方常驻'; Impact = '中'; Advice = '不用时退出。' }
    [pscustomobject]@{ Match = 'aTrust|Sangfor|SangforUD';                                        Name = '深信服 aTrust / VPN';        Cat = '企业管控'; Impact = '中'; Advice = '企业 VPN 客户端，属 IT 部署。' }
    [pscustomobject]@{ Match = 'Zscaler|zscaler';                                                 Name = 'Zscaler';                    Cat = '企业管控'; Impact = '中'; Advice = '云安全代理，属 IT 部署。' }
    [pscustomobject]@{ Match = 'CiscoAMP|CiscoSecure|AnyConnect';                                 Name = 'Cisco 安全 / AnyConnect';    Cat = '企业管控'; Impact = '中'; Advice = '属 IT 部署。' }
    [pscustomobject]@{ Match = 'HipsTray|HipsDaemon|HipsMain';                                    Name = '火绒安全';                    Cat = '第三方安全'; Impact = '中'; Advice = '与 ESET 等共存会造成双重实时扫描，明显拖慢 I/O。' }
    [pscustomobject]@{ Match = '360Safe|360Tray|ZhuDongFangYu|360sd';                             Name = '360 安全卫士';                Cat = '第三方安全'; Impact = '高'; Advice = '资源占用高且弹窗多。与企业 EDR 共存时冲突概率高。' }
    [pscustomobject]@{ Match = 'QQPCTray|QQPCRTP';                                                Name = '腾讯电脑管家';                Cat = '第三方安全'; Impact = '高'; Advice = '与 ESET 共存会造成多重扫描。' }
    [pscustomobject]@{ Match = 'kxetray|kavfs|avp';                                               Name = '卡巴斯基';                    Cat = '第三方安全'; Impact = '高'; Advice = '与 ESET 共存属严重冲突，须二选一（走 IT）。' }
    [pscustomobject]@{ Match = 'MsMpEng|SecurityHealthSystray|WinDefend';                         Name = 'Windows Defender';            Cat = '系统安全';   Impact = '中'; Advice = '若已被第三方杀软接管会处于被动模式；若仍在实时防护则形成双重扫描。' }
    [pscustomobject]@{ Match = 'OneDrive';                                                        Name = 'OneDrive 同步';               Cat = '第三方常驻'; Impact = '中'; Advice = '持续同步会占 CPU 与磁盘。按需暂停同步或精简同步范围。' }
    [pscustomobject]@{ Match = 'BaiduNetdisk|YunGuanJia|Nutstore|Dropbox|GoogleDrive';            Name = '网盘同步客户端';              Cat = '第三方常驻'; Impact = '中'; Advice = '后台持续扫描与上传，建议关闭自启或按需启动。' }
    [pscustomobject]@{ Match = 'WXWork|DingTalk|Feishu|Lark|iflychat|WeChat|^WeChatAppEx';        Name = '即时通讯 / 协同客户端';        Cat = '第三方常驻'; Impact = '中'; Advice = '常驻内存可观且会累积缓存，用完及时退出。' }
    [pscustomobject]@{ Match = 'wpscloudsvr|^wps|^ksomisc|^wrdlv4|WpsUpdateTask';                  Name = 'WPS Office 组件';             Cat = '第三方常驻'; Impact = '中'; Advice = '含云同步与更新常驻进程，可关闭更新自启。' }
    [pscustomobject]@{ Match = 'Docker|com\.docker|vpnkit';                                       Name = 'Docker Desktop';              Cat = '开发工具';   Impact = '高'; Advice = 'WSL2 后端极吃内存，不用时务必退出。' }
    [pscustomobject]@{ Match = 'vmware|VirtualBox|VBoxSVC';                                       Name = '虚拟机软件';                  Cat = '开发工具';   Impact = '高'; Advice = '虚拟机运行时会长期占用大量内存与 CPU。' }
    [pscustomobject]@{ Match = 'idea64|pycharm|webstorm|Code|devenv|studio64';                    Name = 'IDE / 编辑器';                Cat = '开发工具';   Impact = '中'; Advice = '多开 IDE 是内存大户，关闭闲置项目窗口。' }
    [pscustomobject]@{ Match = 'EADesktop|Origin|steam|Battle\.net';                              Name = '游戏平台客户端';              Cat = '第三方常驻'; Impact = '中'; Advice = '常驻后台占内存，办公机建议关闭自启。' }
    [pscustomobject]@{ Match = 'SogouInput|QQPinyin|iflytek|^cint';                               Name = '第三方输入法';                Cat = '第三方常驻'; Impact = '低'; Advice = '一般影响有限，若异常占内存可更替。' }
    [pscustomobject]@{ Match = 'Everything|Listary|utools|Snipaste';                              Name = '效率工具';                    Cat = '第三方常驻'; Impact = '低'; Advice = '按需保留。' }
)

try {
    # 汇总所有可匹配的名称来源
    $names = New-Object System.Collections.Generic.List[string]
    foreach ($p in $procsAll) { $names.Add($p.ProcessName) }
    foreach ($s in (Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)) { $names.Add('' + $s.Name); $names.Add('' + $s.DisplayName) }
    foreach ($k in $startD.RunKeys) { $names.Add('' + $k.Name); $names.Add('' + $k.Command) }
    foreach ($t in $startD.Tasks)   { $names.Add('' + $t.Name) }
    $blob = ($names -join ' ')

    $secD.Detected = @()
    foreach ($k in $KnownSoftware) {
        try {
            if ($blob -match $k.Match) {
                $secD.Detected += [pscustomobject]@{ Name = $k.Name; Category = $k.Cat; Impact = $k.Impact; Advice = $k.Advice }
            }
        } catch { }
    }

    # 已注册杀软
    $secD.AntiVirus = @()
    try {
        foreach ($av in (Get-CimInstance -Namespace 'root\SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop)) {
            $stateHex = ''
            try { $stateHex = ('0x{0:X}' -f [int]$av.productState) } catch { }
            $enabled = '未知'
            try {
                $ps = [int]$av.productState
                if (($ps -band 0x1000) -ne 0) { $enabled = '开启' } else { $enabled = '关闭' }
            } catch { }
            $secD.AntiVirus += [pscustomobject]@{ Name = $av.displayName; RealTime = $enabled; Raw = $stateHex }
        }
    } catch { }

    # Defender 状态
    $secD.Defender = $null
    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        $secD.Defender = [pscustomobject]@{
            RealTimeEnabled = $mp.RealTimeProtectionEnabled
            AntivirusEnabled = $mp.AntivirusEnabled
            RunningMode = '' + $mp.AMRunningMode
            TamperProtection = '' + $mp.IsTamperProtected
        }
    } catch { }

    # 防火墙
    $secD.Firewall = @()
    try {
        foreach ($fw in (Get-NetFirewallProfile -ErrorAction Stop)) {
            $secD.Firewall += [pscustomobject]@{ Profile = '' + $fw.Name; Enabled = $fw.Enabled }
        }
    } catch { }

    Write-Item ('识别到 ' + $secD.Detected.Count + ' 类相关软件：')
    foreach ($d in $secD.Detected) { Write-Info ('  [' + $d.Category + '] ' + $d.Name + '  —— 影响程度 ' + $d.Impact) }
    foreach ($av in $secD.AntiVirus) { Write-Item ('已注册杀软 : ' + $av.Name + '  实时防护 ' + $av.RealTime) }
    if ($secD.Defender) { Write-Item ('Defender  : 实时防护 ' + $secD.Defender.RealTimeEnabled + '   运行模式 ' + $secD.Defender.RunningMode) }

    $rtCount = 0
    foreach ($av in $secD.AntiVirus) { if ($av.RealTime -eq '开启') { $rtCount++ } }
    if ($secD.Defender -and $secD.Defender.RealTimeEnabled -eq $true) { $rtCount++ }
    $secD.RealTimeCount = $rtCount
    if ($rtCount -ge 2) { Write-Crit ('检测到 ' + $rtCount + ' 个实时防护同时开启 —— 这是典型的性能杀手') }
} catch { $secD.Error = $_.Exception.Message; Write-Crit ('安全软件识别失败: ' + $_.Exception.Message) }
$Data.Security = [pscustomobject]$secD
} # /module security

# ---------------------------------------------------------------- 9. 事件日志
$evtD = [ordered]@{}
if (-not $SkipEvents) {
    if (Test-Mod 'events') {
Write-Head '系统事件日志'
    try {
        $days = 3
        if ($Deep) { $days = 7 }
        $logs = @('System')
        if ($Deep) { $logs += 'Application' }
        $since = (Get-Date).AddDays(-$days)

        $evtD.Days  = $days
        $evtD.Logs  = $logs
        $evtD.Total = [ordered]@{}
        $evtD.TopProvider = @()
        $evtD.Critical = @()

        $allEvt = @()
        foreach ($lg in $logs) {
            $c = 0
            try {
                $ev = @(Get-WinEvent -FilterHashtable @{ LogName = $lg; Level = 1, 2; StartTime = $since } -MaxEvents 500 -ErrorAction SilentlyContinue)
                $c = $ev.Count
                $allEvt += $ev
            } catch { }
            $evtD.Total[$lg] = $c
            Write-Item ($lg + ' 日志近 ' + $days + ' 天 错误+严重 共 ' + $c + ' 条')
        }

        if ($allEvt.Count -gt 0) {
            $evtD.TopProvider = @($allEvt | Group-Object ProviderName | Sort-Object Count -Descending |
                Select-Object -First 12 | ForEach-Object { [pscustomobject]@{ Provider = $_.Name; Count = $_.Count } })
            $evtD.Critical = @($allEvt | Where-Object { $_.Level -eq 1 } | Sort-Object TimeCreated -Descending |
                Select-Object -First 15 | ForEach-Object {
                    [pscustomobject]@{
                        Time = $_.TimeCreated; Provider = $_.ProviderName; Id = $_.Id
                        Message = (('' + $_.Message) -split "`n")[0]
                    }
                })
            Write-Info '错误来源 Top 5 ——'
            foreach ($tp in ($evtD.TopProvider | Select-Object -First 5)) { Write-Info ('  ' + $tp.Provider.PadRight(34) + ' ' + $tp.Count + ' 条') }
        }

        # 异常关机 / 蓝屏
        $evtD.Abnormal = @()
        try {
            $kp = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-Power'; Id = 41; StartTime = $since } -MaxEvents 20 -ErrorAction SilentlyContinue)
            foreach ($e in $kp) { $evtD.Abnormal += [pscustomobject]@{ Time = $e.TimeCreated; Type = '异常断电 / 非正常关机 (Kernel-Power 41)'; Id = $e.Id } }
        } catch { }
        try {
            $bc = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WER-SystemErrorReporting'; Id = 1001; StartTime = $since } -MaxEvents 20 -ErrorAction SilentlyContinue)
            foreach ($e in $bc) { $evtD.Abnormal += [pscustomobject]@{ Time = $e.TimeCreated; Type = '蓝屏 (BugCheck 1001)'; Id = $e.Id } }
        } catch { }
        try {
            $un = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'EventLog'; Id = 6008; StartTime = $since } -MaxEvents 20 -ErrorAction SilentlyContinue)
            foreach ($e in $un) { $evtD.Abnormal += [pscustomobject]@{ Time = $e.TimeCreated; Type = '上次关机异常 (EventLog 6008)'; Id = $e.Id } }
        } catch { }

        if ($evtD.Abnormal.Count -gt 0) {
            Write-Note ('近 ' + $days + ' 天检测到 ' + $evtD.Abnormal.Count + ' 次异常关机 / 蓝屏记录')
            foreach ($a in ($evtD.Abnormal | Select-Object -First 5)) { Write-Info ('  ' + $a.Time + '  ' + $a.Type) }
        }
    } catch { $evtD.Error = $_.Exception.Message; Write-Crit ('事件日志读取失败: ' + $_.Exception.Message) }
} else {
    Write-Head '系统事件日志（已跳过）'
}
$Data.Event = [pscustomobject]$evtD
} # /module events

# ---------------------------------------------------------------- 10. 网络
if (Test-Mod 'network') {
Write-Head '网络适配器'
$netD = [ordered]@{}
try {
    $netD.Adapters = @()
    try {
        foreach ($a in (Get-NetAdapter -ErrorAction Stop | Sort-Object Status, Name)) {
            $link = ''
            try { $link = '' + $a.LinkSpeed } catch { }
            $netD.Adapters += [pscustomobject]@{
                Name     = '' + $a.Name
                Desc     = '' + $a.InterfaceDescription
                Status   = '' + $a.Status
                LinkMbps = $link
                Mac      = '' + $a.MacAddress
                Type     = '' + $a.MediaType
            }
        }
    } catch {
        foreach ($a in (Get-CimInstance Win32_NetworkAdapter -Filter 'PhysicalAdapter=1' -ErrorAction SilentlyContinue)) {
            $netD.Adapters += [pscustomobject]@{
                Name = $a.Name; Desc = $a.Description
                Status = if ($a.NetConnectionStatus -eq 2) { 'Up' } else { 'Down' }
                LinkMbps = ''; Mac = $a.MACAddress; Type = ''
            }
        }
    }

    $netD.IpConfig = @()
    foreach ($ip in (Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=1' -ErrorAction SilentlyContinue)) {
        $netD.IpConfig += [pscustomobject]@{
            Desc = $ip.Description
            Ip   = ($ip.IPAddress -join ', ')
            Mask = ($ip.IPSubnet -join ', ')
            Gw   = ($ip.DefaultIPGateway -join ', ')
            Dns  = ($ip.DNSServerSearchOrder -join ', ')
            Dhcp = $ip.DHCPEnabled
        }
    }

    $upN = @($netD.Adapters | Where-Object { $_.Status -eq 'Up' }).Count
    Write-Item ('适配器 : ' + $netD.Adapters.Count + ' 个，已连接 ' + $upN + ' 个')
    foreach ($c in $netD.IpConfig) { Write-Info ('  ' + $c.Desc + '  IP ' + $c.Ip + '  网关 ' + $c.Gw) }
} catch { $netD.Error = $_.Exception.Message; Write-Crit ('网络采集失败: ' + $_.Exception.Message) }
$Data.Network = [pscustomobject]$netD
} # /module network

# ---------------------------------------------------------------- 11. 电源 / 补丁 / 待重启
if (Test-Mod 'power') {
Write-Head '电源 / 补丁 / 待重启'
$miscD = [ordered]@{}
try {
    $miscD.PowerPlan = ''
    try {
        $ppText = (powercfg /getactivescheme) -join ''
        if ($ppText -match '\((.+?)\)') { $miscD.PowerPlan = $Matches[1] }
        $miscD.PowerPlanRaw = $ppText.Trim()
    } catch { }

    $miscD.Battery = @()
    try {
        foreach ($b in (Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue)) {
            $miscD.Battery += [pscustomobject]@{ Name = $b.Name; Status = $b.BatteryStatus; ChargePct = $b.EstimatedChargeRemaining }
        }
    } catch { }

    $miscD.PendingReboot = @()
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $miscD.PendingReboot += 'CBS 组件安装待重启' }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $miscD.PendingReboot += 'Windows Update 待重启' }
    try {
        $pfr = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue
        if ($pfr) { $miscD.PendingReboot += '存在待重命名文件操作' }
    } catch { }

    $miscD.Hotfix = @()
    try {
        $miscD.Hotfix = @(Get-HotFix -ErrorAction SilentlyContinue | Sort-Object InstalledOn -Descending | Select-Object -First 8 |
            ForEach-Object { [pscustomobject]@{ Id = $_.HotFixID; Desc = $_.Description; Installed = $_.InstalledOn } })
    } catch { }

    $miscD.BitLocker = @()
    try {
        foreach ($v in (Get-BitLockerVolume -ErrorAction Stop)) {
            $miscD.BitLocker += [pscustomobject]@{ Mount = $v.MountPoint; Protection = '' + $v.ProtectionStatus; Status = '' + $v.VolumeStatus; Pct = $v.EncryptionPercentage }
        }
    } catch { }

    Write-Item ('电源方案 : ' + $miscD.PowerPlan)
    Write-Item ('待重启   : ' + $(if ($miscD.PendingReboot.Count -gt 0) { ($miscD.PendingReboot -join '；') } else { '无' }))
    if ($miscD.Hotfix.Count -gt 0) { Write-Item ('最近补丁 : ' + $miscD.Hotfix[0].Id + '  (' + $miscD.Hotfix[0].Installed + ')') }
    foreach ($b in $miscD.Battery) { Write-Item ('电池     : ' + $b.ChargePct + '%  状态码 ' + $b.Status) }
    foreach ($v in $miscD.BitLocker) { Write-Item ('BitLocker: ' + $v.Mount + ' ' + $v.Protection + ' / ' + $v.Status) }
} catch { $miscD.Error = $_.Exception.Message }
$Data.Misc = [pscustomobject]$miscD
} # /module power

# 疑难取证的统一回溯窗口
# 蓝屏与睡眠故障发生频率低，3 天窗口极容易漏掉，故默认回溯 30 天（深度模式 60 天）
$fgDays = 30
if ($Deep) { $fgDays = 60 }
$fgSince = (Get-Date).AddDays(-$fgDays)

# ---------------------------------------------------------------- 12. 温度与散热
if (Test-Mod 'thermal') {
Write-Head '温度与散热（过热问题取证）'
$thermD = [ordered]@{}
try {
    $thermD.SampleSec = $ThermalSeconds
    $thermD.Zones = @()
    $thermD.ThrottleEvents = @()
    $thermD.Fans = @()
    $thermD.Battery = @()
    $zonePeak = @{}
    $loads = @()
    $sensorSrc = ''

    if ($ThermalSeconds -gt 0) {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $deadline = $ThermalSeconds
        while ($sw.Elapsed.TotalSeconds -lt $deadline) {
            $l = -1
            try {
                $l = (Get-CimInstance Win32_Processor -ErrorAction Stop | Measure-Object -Property LoadPercentage -Average).Average
            } catch { }
            if ($null -ne $l -and $l -ge 0) { $loads += [double]$l }

            # 优先 ACPI 热区（root\WMI），单位 0.1 开尔文
            try {
                foreach ($t in @(Get-CimInstance -Namespace 'root\WMI' -ClassName 'MSAcpi_ThermalZoneTemperature' -ErrorAction Stop)) {
                    $c = [math]::Round(([double]$t.CurrentTemperature / 10.0) - 273.15, 1)
                    if ($c -gt -40 -and $c -lt 150) {
                        $k = '' + $t.InstanceName
                        if ($k -eq '') { $k = 'ACPI 热区' }
                        if (-not $zonePeak.ContainsKey($k) -or $c -gt $zonePeak[$k]) { $zonePeak[$k] = $c }
                        $sensorSrc = 'ACPI 热区 (MSAcpi_ThermalZoneTemperature)'
                    }
                }
            } catch { }

            # 回退：性能计数器热区（部分机型只在这里暴露）
            if ($zonePeak.Count -eq 0) {
                try {
                    foreach ($t in @(Get-CimInstance -ClassName 'Win32_PerfFormattedData_Counters_ThermalZoneInformation' -ErrorAction Stop)) {
                        $c = [math]::Round(([double]$t.HighPrecisionTemperature / 10.0) - 273.15, 1)
                        if ($c -gt -40 -and $c -lt 150) {
                            $k = '' + $t.Name
                            if ($k -eq '') { $k = '热区' }
                            if (-not $zonePeak.ContainsKey($k) -or $c -gt $zonePeak[$k]) { $zonePeak[$k] = $c }
                            $sensorSrc = '性能计数器热区 (ThermalZoneInformation)'
                        }
                    }
                } catch { }
            }
            Start-Sleep -Milliseconds 1000
        }
    }

    $zones = @()
    $maxT = -999
    foreach ($k in ($zonePeak.Keys | Sort-Object)) {
        $v = $zonePeak[$k]
        $zones += [pscustomobject]@{ Zone = $k; PeakC = $v }
        if ($v -gt $maxT) { $maxT = $v }
    }
    $thermD.Zones = $zones
    $thermD.ZoneCount = $zones.Count
    $thermD.SensorAvailable = ($zones.Count -gt 0)
    $thermD.SensorSource = $sensorSrc
    if ($maxT -gt -100) { $thermD.MaxTempC = $maxT }
    if ($loads.Count -gt 0) {
        $thermD.LoadAvg = R0(($loads | Measure-Object -Average).Average)
        $thermD.LoadMax = R0(($loads | Measure-Object -Maximum).Maximum)
    }

    # 频率
    try {
        $pr = Get-CimInstance Win32_Processor -ErrorAction Stop | Select-Object -First 1
        $thermD.CurClockMHz = [int]$pr.CurrentClockSpeed
        $thermD.MaxClockMHz = [int]$pr.MaxClockSpeed
        if ($thermD.MaxClockMHz -gt 0) {
            $thermD.ClockPct = R0($thermD.CurClockMHz / $thermD.MaxClockMHz * 100)
        }
    } catch { }

    # 散热策略：0=被动(优先降频) 1=主动(优先风扇)
    # 走注册表读取，避免依赖 powercfg 的本地化输出
    try {
        $schemeTxt = ((powercfg /getactivescheme) -join '')
        $schemeGuid = ''
        $mg = [regex]::Match($schemeTxt, '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}')
        if ($mg.Success) { $schemeGuid = $mg.Value.ToLower() }
        if ($schemeGuid) {
            $cpPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes\' + $schemeGuid + '\54533251-82be-4824-96c1-47b60b740d00\94d3a615-a899-4ac5-ae2b-e4d8f634367f'
            $cp = Get-ItemProperty -Path $cpPath -ErrorAction Stop
            $acv = -1
            try { $acv = [int]$cp.ACSettingIndex } catch { }
            $dcv = -1
            try { $dcv = [int]$cp.DCSettingIndex } catch { }
            $thermD.CoolingAC = $acv
            $thermD.CoolingDC = $dcv
            $map = @{ 0 = '被动（优先降频，风扇后启动）'; 1 = '主动（优先提高风扇转速）' }
            $acTxt = if ($map.ContainsKey($acv)) { $map[$acv] } else { '未知' }
            $dcTxt = if ($map.ContainsKey($dcv)) { $map[$dcv] } else { '未知' }
            $thermD.CoolingPolicy = ('交流 ' + $acTxt + ' / 电池 ' + $dcTxt)
            if ($acv -eq 0) { $thermD.CoolingPassive = $true } else { $thermD.CoolingPassive = $false }
        }
    } catch { }

    # 固件降频事件（Kernel-Processor-Power 37/38/39：处理器速度受固件限制）
    try {
        $th = Get-EvtSafe -LogName 'System' -ProviderName @('Microsoft-Windows-Kernel-Processor-Power') -Ids @(37, 38, 39) -Since $fgSince -Max 60
        $lst = @()
        foreach ($e in $th) {
            $lst += [pscustomobject]@{
                Time    = $e.TimeCreated.ToString('MM-dd HH:mm')
                Id      = $e.Id
                Message = Get-EvtFirstLine $e
            }
        }
        $thermD.ThrottleEvents = $lst
        $thermD.ThrottleCount = $lst.Count
    } catch { }

    # 风扇
    try {
        foreach ($f in @(Get-CimInstance Win32_Fan -ErrorAction SilentlyContinue)) {
            $thermD.Fans += [pscustomobject]@{
                Name = ('' + $f.Name); Status = ('' + $f.Status)
                ActiveCooling = ('' + $f.ActiveCooling); DesiredSpeed = ('' + $f.DesiredSpeed)
            }
        }
    } catch { }

    # 电池健康（设计容量 vs 满充容量；root\wmi 缺失时用 powercfg 电池报告兜底，v2.42）
    try {
        $design = 0; $full = 0; $cycles = -1; $chem = ''
        try {
            foreach ($b in @(Get-CimInstance -Namespace 'root\WMI' -ClassName 'BatteryStaticData' -ErrorAction Stop)) {
                if ($b.DesignedCapacity) { $design = [int]$b.DesignedCapacity }
                $chem = '' + $b.Chemistry
            }
        } catch { }
        try {
            foreach ($b in @(Get-CimInstance -Namespace 'root\WMI' -ClassName 'BatteryFullChargedCapacity' -ErrorAction Stop)) {
                if ($b.FullChargedCapacity) { $full = [int]$b.FullChargedCapacity }
            }
        } catch { }
        try {
            $bc = @(Get-CimInstance -Namespace 'root\WMI' -ClassName 'BatteryCycleCount' -ErrorAction Stop)
            if ($bc.Count -gt 0 -and $null -ne $bc[0].CycleCount) { $cycles = [int]$bc[0].CycleCount }
        } catch { }
        if ($design -le 0 -or $full -le 0 -or $cycles -lt 0) {
            $rep = Get-BatteryReportData
            if ($rep.ok) {
                if ($design -le 0 -and $rep.Design -gt 0) { $design = $rep.Design }
                if ($full -le 0 -and $rep.Full -gt 0) { $full = $rep.Full }
                if ($cycles -lt 0 -and $rep.Cycles -ge 0) { $cycles = $rep.Cycles }
                if (-not $chem -and $rep.Chem) { $chem = $rep.Chem }
            }
        }
        if ($design -gt 0 -and $full -gt 0) {
            $wear = R1((1 - ($full / $design)) * 100)
            if ($wear -lt 0) { $wear = 0 }
            $thermD.Battery += [pscustomobject]@{
                DesignMWh = $design; FullMWh = $full; WearPct = $wear; Cycles = $cycles
                Chemistry = $chem
            }
        }
    } catch { }

    # 控制台输出
    if ($thermD.SensorAvailable) {
        Write-Item ('温度源   : ' + $thermD.SensorSource + '，共 ' + $thermD.ZoneCount + ' 个热区，采样 ' + $ThermalSeconds + ' 秒')
        foreach ($z in $zones) { Write-Info ('  ' + $z.Zone + '  峰值 ' + $z.PeakC + ' °C') }
        Write-Item ('温度峰值 : ' + $thermD.MaxTempC + ' °C')
    } else {
        Write-Note '未取到 ACPI 温度（该机型未向系统暴露温度传感器，属正常现象）'
    }
    if ($thermD.MaxClockMHz -gt 0) { Write-Item ('主频     : ' + $thermD.CurClockMHz + ' / ' + $thermD.MaxClockMHz + ' MHz（' + $thermD.ClockPct + '%）') }
    if ($thermD.CoolingPolicy) { Write-Item ('散热策略 : ' + $thermD.CoolingPolicy) }
    if ($thermD.ThrottleCount -gt 0) { Write-Note ('固件限制处理器性能事件 ' + $thermD.ThrottleCount + ' 次（近 ' + $fgDays + ' 天）') } else { Write-Info '无固件降频事件' }
    foreach ($b in $thermD.Battery) { Write-Item ('电池     : 设计 ' + $b.DesignMWh + ' mWh / 满充 ' + $b.FullMWh + ' mWh，损耗 ' + $b.WearPct + '%' + $(if ($b.Cycles -ge 0) { '，循环 ' + $b.Cycles + ' 次' } else { '' })) }
} catch { $thermD.Error = $_.Exception.Message; Write-Crit ('温度与散热采集失败: ' + $_.Exception.Message) }
$Data.Thermal = [pscustomobject]$thermD
} # /module thermal

# ---------------------------------------------------------------- 13. 蓝屏与内核崩溃取证
if (Test-Mod 'bsod') {
Write-Head '蓝屏与内核崩溃取证'
$bsodD = [ordered]@{}
try {
    $bsodD.Days = $fgDays
    $bsodD.Dumps = @()
    $bsodD.BugCheckEvents = @()
    $bsodD.Whea = @()
    $bsodD.Tdr = @()
    $bsodD.Timeline = @()

    # --- 转储文件
    $dumpPaths = @()
    try {
        $md = Join-Path $env:SystemRoot 'Minidump'
        if (Test-Path -LiteralPath $md) {
            $dumpPaths += @(Get-ChildItem -LiteralPath $md -Filter '*.dmp' -ErrorAction SilentlyContinue |
                Sort-Object LastWriteTime -Descending | Select-Object -First 12 | ForEach-Object { $_.FullName })
        }
    } catch { }
    try {
        $kernelDump = Join-Path $env:SystemRoot 'MEMORY.DMP'
        if (Test-Path -LiteralPath $kernelDump) { $dumpPaths += $kernelDump }
    } catch { }

    if (-not $NoDump) {
        $maxB = $DumpMaxMB * 1MB
        foreach ($dp in $dumpPaths) {
            $di = Read-DumpFile -Path $dp -MaxBytes $maxB
            $bsodD.Dumps += $di
        }
    }
    $bsodD.DumpCount = @($bsodD.Dumps).Count
    $bsodD.MinidumpCount = @($bsodD.Dumps | Where-Object { $_.File -match '\.dmp$' -and ('' + $_.Kind) -match 'Minidump' }).Count

    # --- 小型转储内核报告（LiveKernelReports：未导致蓝屏的内核异常，如显卡 TDR 失败）
    try {
        $lkr = Join-Path $env:SystemRoot 'LiveKernelReports'
        if (Test-Path -LiteralPath $lkr) {
            $lf = @(Get-ChildItem -LiteralPath $lkr -Recurse -Filter '*.dmp' -ErrorAction SilentlyContinue |
                Sort-Object LastWriteTime -Descending | Select-Object -First 10)
            $bsodD.LiveKernelReports = $lf.Count
            $bsodD.LiveKernelFiles = @($lf | ForEach-Object { [pscustomobject]@{ File = $_.Name; Time = $_.LastWriteTime.ToString('yyyy-MM-dd HH:mm'); SizeMB = R1($_.Length / 1MB) } })
        }
    } catch { }
    try {
        $wheaDir = Join-Path $env:SystemRoot 'LiveKernelReports\WHEA'
        if (Test-Path -LiteralPath $wheaDir) { $bsodD.WheaDumpDir = $wheaDir }
    } catch { }

    # --- BugCheck 事件（1001 携带蓝屏代码与参数）
    try {
        $bc = Get-EvtSafe -LogName 'System' -ProviderName @('Microsoft-Windows-WER-SystemErrorReporting') -Ids @(1001) -Since $fgSince -Max 30
        foreach ($e in $bc) {
            $msg = ''
            try { $msg = (('' + $e.Message) -replace "`r?`n", ' ').Trim() } catch { }
            $codeTxt = ''
            $mc = [regex]::Match($msg, '0x[0-9a-fA-F]{8}')
            if ($mc.Success) { $codeTxt = $mc.Value.ToLower() }
            $bsodD.BugCheckEvents += [pscustomobject]@{
                Time = $e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
                Code = $codeTxt
                Text = $(if ($codeTxt) { Get-BugCheckText -Code ([Convert]::ToUInt32($codeTxt, 16)) } else { '' })
                Message = $(if ($msg.Length -gt 420) { $msg.Substring(0, 420) } else { $msg })
            }
        }
    } catch { }

    # --- WHEA 硬件错误
    try {
        $wh = Get-EvtSafe -LogName 'System' -ProviderName @('Microsoft-Windows-WHEA-Logger') -Since $fgSince -Max 40
        foreach ($e in $wh) {
            $bsodD.Whea += [pscustomobject]@{
                Time = $e.TimeCreated.ToString('MM-dd HH:mm'); Id = $e.Id
                Level = ('' + $e.LevelDisplayName); Message = Get-EvtFirstLine $e
            }
        }
    } catch { }

    # --- 显卡驱动超时（TDR）
    try {
        $td = Get-EvtSafe -LogName 'System' -ProviderName @('Display') -Ids @(4101, 4103) -Since $fgSince -Max 30
        if (@($td).Count -eq 0) {
            $td = Get-EvtSafe -LogName 'System' -ProviderName @('Microsoft-Windows-DxgKrnl') -Ids @(1, 2) -Since $fgSince -Max 20
        }
        foreach ($e in $td) {
            $bsodD.Tdr += [pscustomobject]@{
                Time = $e.TimeCreated.ToString('MM-dd HH:mm'); Id = $e.Id; Message = Get-EvtFirstLine $e
            }
        }
    } catch { }

    # --- 内核电源 41（未正常关机）并从事件 XML 提取 BugcheckCode
    $kpList = @()
    try {
        $kp = Get-EvtSafe -LogName 'System' -ProviderName @('Microsoft-Windows-Kernel-Power') -Ids @(41) -Since $fgSince -Max 30
        foreach ($e in $kp) {
            $bcVal = 0
            try {
                $xml = [xml]$e.ToXml()
                $node = $xml.Event.EventData.Data | Where-Object { $_.Name -eq 'BugcheckCode' }
                if ($node) {
                    $raw = '' + $node.'#text'
                    if ($raw -match '^\d+$') { $bcVal = [int]$raw }
                }
            } catch { }
            $codeTxt = ''
            if ($bcVal -gt 0) { $codeTxt = '0x' + $bcVal.ToString('X8') }
            $kpList += [pscustomobject]@{
                Time  = $e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
                Code  = $codeTxt
                Props = Get-EvtProps $e
            }
        }
    } catch { }
    $bsodD.KernelPower41 = $kpList

    # --- 崩溃时间轴（转储 + BugCheck 事件 + 41 事件合并排序）
    $tl = @()
    foreach ($d in $bsodD.Dumps) {
        $tl += [pscustomobject]@{
            Time = $d.Time; Type = '转储文件'; Code = $d.BugCheckHex
            Detail = ($d.File + '  ' + $d.SizeMB + ' MB' + $(if ($d.BugCheckText) { '  ' + $d.BugCheckText } else { '' }))
            Suspect = (($d.Suspects | Select-Object -First 2 | ForEach-Object { $_.Name }) -join ', ')
        }
    }
    foreach ($b in $bsodD.BugCheckEvents) {
        $tl += [pscustomobject]@{
            Time = $b.Time; Type = '蓝屏事件'; Code = $b.Code
            Detail = $(if ($b.Text) { $b.Text } else { 'BugCheck 1001' }); Suspect = ''
        }
    }
    foreach ($k in $kpList) {
        $kText = ''
        if ($k.Code) {
            try { $kText = Get-BugCheckText -Code ([Convert]::ToUInt32($k.Code.Replace('0x', ''), 16)) } catch { }
        }
        $tl += [pscustomobject]@{
            Time = $k.Time; Type = '未正常关机'; Code = $k.Code
            Detail = ('Kernel-Power 41' + $(if ($kText) { '  ' + $kText } else { '（非蓝屏，多为直接掉电或硬复位）' })); Suspect = ''
        }
    }
    $bsodD.Timeline = @($tl | Sort-Object Time -Descending | Select-Object -First 25)
    if ($bsodD.Timeline.Count -gt 0) {
        $bsodD.LastCrashTime = $bsodD.Timeline[0].Time
        if ($bsodD.Timeline[0].Code) {
            $bsodD.LastBugCheck = $bsodD.Timeline[0].Code
            try {
                $num = [Convert]::ToUInt32(('' + $bsodD.Timeline[0].Code).Replace('0x', ''), 16)
                $bsodD.LastBugCheckText = Get-BugCheckText -Code $num
            } catch { }
        }
    }

    # --- 崩溃次数去重
    #     同一次蓝屏会同时留下「转储文件 + 1001 事件 + 41 事件」，直接相加会重复计数。
    #     按「小时」归一，得到真实的崩溃次数。
    $crashKeys = @{}
    foreach ($x in $bsodD.Dumps) {
        if ($x.Time) {
            $tk = '' + $x.Time
            if ($tk.Length -gt 13) { $tk = $tk.Substring(0, 13) }
            $crashKeys[$tk] = $true
        }
    }
    foreach ($x in $bsodD.BugCheckEvents) {
        if ($x.Time) {
            $tk = '' + $x.Time
            if ($tk.Length -gt 13) { $tk = $tk.Substring(0, 13) }
            $crashKeys[$tk] = $true
        }
    }
    foreach ($x in $kpList) {
        if ($x.Code) {
            $tk = '' + $x.Time
            if ($tk.Length -gt 13) { $tk = $tk.Substring(0, 13) }
            $crashKeys[$tk] = $true
        }
    }
    $bsodD.CrashIncidents = $crashKeys.Count

    # --- 近期驱动变更（蓝屏/唤醒问题的「最近变更」线索）
    $drvDays = 14
    if ($Deep) { $drvDays = 60 }
    $drvCut = (Get-Date).AddDays(-$drvDays)
    $bsodD.DriverDays = $drvDays
    $rd = @()
    try {
        $cutWql = $drvCut.ToString('yyyyMMddHHmmss') + '.000000+480'
        $q = $null
        try {
            $q = Get-CimInstance Win32_PnPSignedDriver -Filter ("DriverDate > '" + $cutWql + "'") -ErrorAction Stop
        } catch {
            $q = $null
        }
        if (-not $q) {
            $q = @(Get-CimInstance Win32_PnPSignedDriver -ErrorAction SilentlyContinue |
                Where-Object { $null -ne $_.DriverDate -and [datetime]($_.DriverDate) -gt $drvCut })
        }
        $rd = @($q | Where-Object { $null -ne $_ -and $_.DriverDate } | Sort-Object DriverDate -Descending |
            Select-Object -First 20 | ForEach-Object {
                [pscustomobject]@{
                    Name    = ('' + $_.DeviceName)
                    Version = ('' + $_.DriverVersion)
                    Date    = ('' + ([datetime]$_.DriverDate).ToString('yyyy-MM-dd'))
                    Vendor  = ('' + $_.DriverProviderName)
                }
            })
    } catch { }
    $bsodD.RecentDrivers = $rd

    # 控制台
    Write-Item ('转储文件 : ' + $bsodD.DumpCount + ' 个' + $(if ($bsodD.LiveKernelReports -gt 0) { '，另有内核报告 ' + $bsodD.LiveKernelReports + ' 个' } else { '' }))
    foreach ($d in $bsodD.Dumps) {
        $line = '  ' + $d.Time + '  ' + $d.File + '  ' + $d.SizeMB + ' MB'
        if ($d.BugCheckHex) { $line += '  代码 ' + $d.BugCheckHex }
        Write-Info $line
        if ($d.BugCheckText) { Write-Info ('       ' + $d.BugCheckText) }
        if ($d.Suspects.Count -gt 0) { Write-Info ('       嫌疑驱动: ' + (($d.Suspects | ForEach-Object { $_.Name + '(' + $_.Hits + ')' }) -join ', ')) }
        if ($d.Error) { Write-Info ('       解析提示: ' + $d.Error) }
    }
    if ($bsodD.BugCheckEvents.Count -gt 0) { Write-Note ('蓝屏事件 ' + $bsodD.BugCheckEvents.Count + ' 次，最近一次 ' + $bsodD.BugCheckEvents[0].Time + ' ' + $bsodD.BugCheckEvents[0].Code) }
    if ($bsodD.CrashIncidents -gt 0) { Write-Item ('崩溃次数 : ' + $bsodD.CrashIncidents + ' 次（去重后，近 ' + $fgDays + ' 天）') }
    if ($bsodD.Whea.Count -gt 0) { Write-Note ('WHEA 硬件错误事件 ' + $bsodD.Whea.Count + ' 条 —— 指向硬件层（内存/CPU/主板/PCIe）') }
    if ($bsodD.Tdr.Count -gt 0) { Write-Note ('显卡驱动超时(TDR) ' + $bsodD.Tdr.Count + ' 次') }
    if ($rd.Count -gt 0) { Write-Item ('近 ' + $drvDays + ' 天驱动变更 ' + $rd.Count + ' 项（最新：' + $rd[0].Name + ' ' + $rd[0].Date + '）') }
    if ($bsodD.DumpCount -eq 0 -and $bsodD.BugCheckEvents.Count -eq 0) { Write-Ok '未发现崩溃转储或蓝屏记录' }
} catch { $bsodD.Error = $_.Exception.Message; Write-Crit ('蓝屏取证失败: ' + $_.Exception.Message) }
$Data.Bsod = [pscustomobject]$bsodD
} # /module bsod

# ---------------------------------------------------------------- 14. 睡眠 / 休眠 / 唤醒取证
if (Test-Mod 'sleepwake') {
Write-Head '睡眠与唤醒取证'
$pwrD = [ordered]@{}
try {
    $pwrD.Days = $fgDays

    #     关键：输出里「可用」和「不可用」两段都要看。不可用段里同样会出现 (S0)/(S3) 字样，
    #     若不分段就会被误判成「支持」。这里先按分节标记切开，只在「可用」段里判定能力。
    $paTxt = ''
    try { $paTxt = ((powercfg /a) -join "`n") } catch { }
    $availTxt   = $paTxt
    $unavailTxt = ''
    $mk = $paTxt.IndexOf('此系统上没有以下睡眠状态')
    if ($mk -lt 0) { $mk = $paTxt.IndexOf('The following sleep states are not available') }
    if ($mk -ge 0) {
        $availTxt   = $paTxt.Substring(0, $mk)
        $unavailTxt = $paTxt.Substring($mk)
    }
    $pwrD.PowerCfgA   = $(if ($paTxt.Length -gt 900) { $paTxt.Substring(0, 900) } else { $paTxt })
    $pwrD.UnavailText = $(if ($unavailTxt.Length -gt 700) { $unavailTxt.Substring(0, 700) } else { $unavailTxt })
    $pwrD.S3Supported        = ($availTxt -match '\(S3')
    $pwrD.ModernStandby      = ($availTxt -match '\(S0')
    $pwrD.S1S2               = ($availTxt -match '\(S1|\(S2')
    $pwrD.HybridSleep        = ($availTxt -match '混合睡眠|Hybrid')
    $pwrD.HibernateSupported = ($availTxt -match '休眠|Hibernate')
    $pwrD.FastStartupSupport = ($availTxt -match '快速启动|Fast Startup')
    $pwrD.S3Blocked          = ($unavailTxt -match '\(S3')
    $pwrD.S0Blocked          = ($unavailTxt -match '\(S0')
    $pwrD.S1S2Blocked        = ($unavailTxt -match '\(S1|\(S2')
    $pwrD.HybridBlocked      = ($unavailTxt -match '混合睡眠|Hybrid')
    $pwrD.FastStartupBlocked = ($unavailTxt -match '快速启动|Fast Startup')
    $pwrD.HibernateBlocked   = ($unavailTxt -match '休眠|Hibernate')

    # --- 快速启动状态（注册表，经典问题源）
    $hb = $null
    try {
        $hb = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' -Name HiberbootEnabled -ErrorAction Stop).HiberbootEnabled
    } catch { }
    if ($null -ne $hb) {
        $pwrD.FastStartup = [int]$hb
        $pwrD.FastStartupOk = $true
    }

    # --- 休眠文件
    try {
        $hf = Join-Path $env:SystemRoot 'hiberfil.sys'
        if (Test-Path -LiteralPath $hf) {
            $fi = Get-Item -LiteralPath $hf -Force -ErrorAction Stop
            $pwrD.HiberFileGB = R1($fi.Length / 1GB)
        }
    } catch { }

    # --- 上次唤醒来源
    try { $pwrD.LastWake = (((powercfg /lastwake) -join ' ').Trim()) } catch { }
    try {
        $wa = ((powercfg /devicequery wake_armed) -join ' ')
        $pwrD.WakeArmed = $wa.Trim()
        $wm = [regex]::Matches($wa, '(?:PCI|USB|ACPI|HID|ROOT|SWD)\\[^\s]+')
        $pwrD.WakeArmedCount = $wm.Count
    } catch { }

    # --- 阻止睡眠的电源请求（排查「明明设了睡眠却睡不下去」）
    try {
        $rq = ((powercfg /requests) -join "`n")
        $pwrD.Requests = $(if ($rq.Length -gt 900) { $rq.Substring(0, 900) } else { $rq })
        $rp = [regex]::Matches($rq, '\[(?:PROCESS|DRIVER|SERVICE)\]')
        $pwrD.RequestBlockers = $rp.Count
        $bl = @()
        foreach ($m in [regex]::Matches($rq, '\[(?:PROCESS|DRIVER|SERVICE)\]\\?[^\r\n]*')) {
            $t = ('' + $m.Value).Trim()
            if ($t.Length -gt 6 -and $bl -notcontains $t) { $bl += $t }
            if ($bl.Count -ge 8) { break }
        }
        $pwrD.BlockerList = $bl
    } catch { }

    # --- 事件：睡眠 / 唤醒 / 恢复失败 / 异常掉电
    $evSleep = @()
    foreach ($e in (Get-EvtSafe -LogName 'System' -ProviderName @('Microsoft-Windows-Kernel-Power') -Ids @(42) -Since $fgSince -Max 60)) {
        $evSleep += [pscustomobject]@{ Time = $e.TimeCreated; Kind = 'sleep'; Id = $e.Id; Code = ''; Text = '进入睡眠 (Kernel-Power 42)' }
    }
    foreach ($e in (Get-EvtSafe -LogName 'System' -ProviderName @('Microsoft-Windows-Kernel-Power') -Ids @(107) -Since $fgSince -Max 60)) {
        $evSleep += [pscustomobject]@{ Time = $e.TimeCreated; Kind = 'wake'; Id = $e.Id; Code = ''; Text = '从睡眠恢复 (Kernel-Power 107)' }
    }
    # 41 事件复用蓝屏模块已解析的结果，能拿到 BugcheckCode，
    # 从而区分「直接掉电」与「蓝屏后自动重启」——这两者排查方向完全不同。
    $kp41 = @($bsodD.KernelPower41)
    if ($kp41.Count -eq 0) {
        foreach ($e in (Get-EvtSafe -LogName 'System' -ProviderName @('Microsoft-Windows-Kernel-Power') -Ids @(41) -Since $fgSince -Max 30)) {
            $kp41 += [pscustomobject]@{ Time = $e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'); Id = 41; Code = ''; Props = '' }
        }
    }
    foreach ($k in $kp41) {
        $evSleep += [pscustomobject]@{ Time = [datetime]$k.Time; Kind = 'powerloss'; Id = 41; Code = ('' + $k.Code); Text = '未正常关机 / 睡眠中断电 (Kernel-Power 41)' }
    }
    $ffEvents = @()
    foreach ($e in (Get-EvtSafe -LogName 'System' -ProviderName @('Microsoft-Windows-Kernel-Power') -Ids @(130, 131, 132, 133, 134, 135) -Since $fgSince -Max 30)) {
        $t = Get-EvtFirstLine $e
        $ffEvents += [pscustomobject]@{ Time = $e.TimeCreated; Id = $e.Id; Text = $t }
        $evSleep += [pscustomobject]@{ Time = $e.TimeCreated; Kind = 'firmwarefail'; Id = $e.Id; Code = ''; Text = ('固件恢复失败 (' + $e.Id + ') ' + $t) }
    }
    $pwrD.FirmwareResumeFail = @($ffEvents | ForEach-Object { [pscustomobject]@{ Time = $_.Time.ToString('MM-dd HH:mm'); Id = $_.Id; Message = $_.Text } })

    # --- 唤醒源明细（Power-Troubleshooter 1）
    $ptList = @()
    try {
        $pt = Get-EvtSafe -LogName 'System' -ProviderName @('Microsoft-Windows-Power-Troubleshooter') -Ids @(1) -Since $fgSince -Max 30
        foreach ($e in $pt) {
            $msg = ''
            try { $msg = (('' + $e.Message) -replace "`r?`n", ' ').Trim() } catch { }
            $src = ''
            try {
                foreach ($p in $e.Properties) {
                    $v = '' + $p.Value
                    if ($v -match '\\|PCI|USB|ACPI|HID|SWD|设备|Device') { $src = $v; break }
                }
            } catch { }
            if ($msg.Length -gt 200) { $msg = $msg.Substring(0, 200) }
            $ptList += [pscustomobject]@{ Time = $e.TimeCreated.ToString('MM-dd HH:mm'); WakeSource = $src; Message = $msg }
        }
    } catch { }
    $pwrD.WakeHistory = $ptList

    # --- 睡眠/唤醒序列分析：找出「睡了没醒」
    $seq = @($evSleep | Sort-Object Time)
    $pending = $false
    $failList = @()
    $sleepN = 0; $wakeN = 0; $lossN = 0; $fwN = 0; $crashRebootN = 0
    foreach ($ev in $seq) {
        switch ($ev.Kind) {
            'sleep' { $sleepN++; $pending = $true }
            'wake'  { $wakeN++; $pending = $false }
            'powerloss' {
                $hasCode = (('' + $ev.Code) -ne '')
                if ($hasCode) { $crashRebootN++ }
                if ($pending) {
                    if ($hasCode) {
                        $failList += [pscustomobject]@{ Time = $ev.Time.ToString('yyyy-MM-dd HH:mm'); Type = '睡眠/休眠中蓝屏，已自动重启'; Evidence = ('Kernel-Power 41 携带蓝屏代码 ' + $ev.Code + '（睡眠 42 之后无恢复 107）') }
                    } else {
                        $failList += [pscustomobject]@{ Time = $ev.Time.ToString('yyyy-MM-dd HH:mm'); Type = '睡眠后未唤醒，机器掉电重启'; Evidence = 'Kernel-Power 41，无蓝屏代码（睡眠 42 之后无恢复 107）' }
                    }
                } elseif (-not $hasCode) {
                    $lossN++
                }
                $pending = $false
            }
            'firmwarefail' {
                $fwN++
                $failList += [pscustomobject]@{ Time = $ev.Time.ToString('yyyy-MM-dd HH:mm'); Type = '固件恢复失败'; Evidence = $ev.Text }
                $pending = $false
            }
        }
    }
    $pwrD.SleepCount = $sleepN
    $pwrD.WakeCount = $wakeN
    $pwrD.UnplannedShutdown = $lossN
    $pwrD.CrashReboot = $crashRebootN
    $pwrD.WakeFailCount = $failList.Count
    $pwrD.WakeFailEvents = $failList

    # --- 关机类型事件（正常关机 vs 未记录）
    $pwrD.ShutdownEvents = @(Get-EvtSafe -LogName 'System' -ProviderName @('EventLog') -Ids @(6005, 6006, 6008) -Since $fgSince -Max 30 | ForEach-Object {
        [pscustomobject]@{ Time = $_.TimeCreated.ToString('MM-dd HH:mm'); Id = $_.Id; Text = Get-EvtFirstLine $_ }
    })

    Write-Item ('睡眠次数 : ' + $sleepN + '，正常唤醒 ' + $wakeN + '，唤醒失败 ' + $failList.Count + '（近 ' + $fgDays + ' 天）')
    if ($fwN -gt 0) { Write-Crit ('固件恢复失败事件 ' + $fwN + ' 次 —— 睡眠/休眠恢复中断的直接证据') }
    foreach ($f in ($failList | Select-Object -First 6)) { Write-Info ('  ' + $f.Time + '  ' + $f.Type + '  ' + $f.Evidence) }
    if ($crashRebootN -gt 0) { Write-Note ('蓝屏后自动重启 ' + $crashRebootN + ' 次（非掉电，按蓝屏流程排查）') }
    if ($lossN -gt 0) { Write-Note ('无蓝屏代码的非正常关机/掉电 ' + $lossN + ' 次（优先查供电与电源键）') }
    Write-Item ('快速启动 : ' + $(if ($pwrD.FastStartupOk) { $(if ($pwrD.FastStartup -eq 1) { '已启用（常见唤醒问题源）' } else { '已关闭' }) } else { '未取到（需管理员）' }))
    Write-Item ('睡眠能力 : ' + $(if ($pwrD.ModernStandby) { 'S0 新式待机' } elseif ($pwrD.S3Supported) { 'S3' } else { '未识别' }) + $(if ($pwrD.HibernateSupported) { ' / 支持休眠' } else { ' / 不支持休眠' }))
    if ($pwrD.RequestBlockers -gt 0) { Write-Note ('有 ' + $pwrD.RequestBlockers + ' 个程序正在阻止系统睡眠') }
    if ($pwrD.LastWake) { Write-Info ('上次唤醒 : ' + $pwrD.LastWake) }
} catch { $pwrD.Error = $_.Exception.Message; Write-Crit ('睡眠唤醒取证失败: ' + $_.Exception.Message) }
$Data.Power = [pscustomobject]$pwrD
} # /module sleepwake

# ---------------------------------------------------------------- 15. 异常设备与驱动
if (Test-Mod 'devices') {
Write-Head '异常设备与驱动'
$devD = [ordered]@{}
try {
    $devD.Problem = @()
    try {
        $pe = @(Get-CimInstance Win32_PnPEntity -Filter 'ConfigManagerErrorCode <> 0' -ErrorAction Stop)
        foreach ($p in $pe) {
            $code = 0
            try { $code = [int]$p.ConfigManagerErrorCode } catch { }
            # 部分异常设备的 Name 为空，逐级回退，避免报告里出现无名设备
            $nm = '' + $p.Name
            if (-not $nm) { $nm = '' + $p.Caption }
            if (-not $nm) { $nm = '' + $p.Description }
            if (-not $nm) { $nm = '' + $p.DeviceID }
            $cls = '' + $p.PNPClass
            if (-not $cls) { $cls = '' + $p.Service }
            $devD.Problem += [pscustomobject]@{
                Name = $nm
                Class = $cls
                Code = $code
                Meaning = Get-CmErrText $code
                Status = ('' + $p.Status)
                DeviceId = ('' + $p.DeviceID)
            }
        }
    } catch { }
    $devD.ProblemCount = $devD.Problem.Count

    # 复用蓝屏模块里的驱动变更结果（避免重复查询）
    $devD.RecentDrivers = $bsodD.RecentDrivers
    $devD.DriverDays = $bsodD.DriverDays

    # BIOS 信息（过热与唤醒问题的关键变量）
    try {
        $bios = Get-CimInstance Win32_BIOS -ErrorAction Stop
        $devD.BiosVendor = ('' + $bios.Manufacturer)
        $devD.BiosVersion = ('' + $bios.SMBIOSBIOSVersion)
        $devD.BiosDate = ('' + $bios.ReleaseDate)
        $devD.BiosAgeDays = -1
        try {
            if ($bios.ReleaseDate) { $devD.BiosAgeDays = [int]((Get-Date) - [datetime]$bios.ReleaseDate).TotalDays }
        } catch { }
    } catch { }

    # 显卡/网卡等关键设备驱动版本
    try {
        $devD.Display = @()
        foreach ($v in @(Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue)) {
            $devD.Display += [pscustomobject]@{
                Name = ('' + $v.Name); Driver = ('' + $v.DriverVersion)
                Date = ('' + $v.DriverDate); Status = ('' + $v.Status)
            }
        }
    } catch { }

    if ($devD.ProblemCount -gt 0) {
        Write-Note ('异常设备 ' + $devD.ProblemCount + ' 个（含黄色感叹号）')
        foreach ($p in ($devD.Problem | Select-Object -First 8)) {
            Write-Info ('  ' + $p.Name + '  错误码 ' + $p.Code + ' ' + $p.Meaning)
        }
    } else {
        Write-Ok '无异常设备'
    }
    if ($devD.BiosVersion) {
        $btxt = 'BIOS     : ' + $devD.BiosVendor + ' ' + $devD.BiosVersion
        if ($devD.BiosAgeDays -ge 0) { $btxt += '（发布 ' + $devD.BiosDate.Substring(0, [math]::Min(10, $devD.BiosDate.Length)) + '，约 ' + [math]::Round($devD.BiosAgeDays / 365, 1) + ' 年）' }
        Write-Item $btxt
    }
} catch { $devD.Error = $_.Exception.Message; Write-Crit ('异常设备采集失败: ' + $_.Exception.Message) }
$Data.Device = [pscustomobject]$devD
} # /module devices

# ================================================================ 瓶颈判定
if (-not $ModRun) {
Write-Head '瓶颈判定'
$Findings = @()

# 内存
$memLv = '正常'; $memDetail = ''; $memAdvice = ''
if ($mem.TotalMB -gt 0) {
    if ($mem.UsedPct -ge 88 -or $mem.FreeMB -lt 1200) {
        $memLv = '危险'
        $memDetail = ('已用 ' + $mem.UsedPct + '%，可用仅 ' + $mem.FreeMB + ' MB，系统正在频繁换页')
        $memAdvice = '这是卡顿的首要原因。先关闭非必要常驻程序并重启；若长期不足，考虑加装内存条'
    } elseif ($mem.UsedPct -ge 75 -or $mem.FreeMB -lt 3000) {
        $memLv = '注意'
        $memDetail = ('已用 ' + $mem.UsedPct + '%，可用 ' + $mem.FreeMB + ' MB，余量偏紧')
        $memAdvice = '同时打开的应用程序偏多，建议精简常驻程序'
    } else {
        $memDetail = ('已用 ' + $mem.UsedPct + '%，可用 ' + $mem.FreeMB + ' MB')
        $memAdvice = '内存充足'
    }
    # 升级建议
    if ($mem.SlotUsed -gt 0 -and $mem.SlotTotal -gt $mem.SlotUsed -and $memLv -ne '正常') {
        $memAdvice += ('；该机还有 ' + ($mem.SlotTotal - $mem.SlotUsed) + ' 个空闲内存插槽，支持加装（上限 ' + $mem.MaxCapacityGB + ' GB）')
    }
}
$Findings += New-Finding '内存' $memLv $memDetail $memAdvice

# CPU
$cpuLv = '正常'; $cpuDetail = ''; $cpuAdvice = ''
$maxProcCpu = 0; $maxProcName = ''
if ($procD.TopCpu -and $procD.TopCpu.Count -gt 0) { $maxProcCpu = $procD.TopCpu[0].PctSystem; $maxProcName = $procD.TopCpu[0].Name }
if ($cpuD.LoadAvg -ge 70) {
    $cpuLv = '危险'; $cpuDetail = ('整机 CPU 平均 ' + $cpuD.LoadAvg + '%，持续高位')
    $cpuAdvice = '定位占用最高的进程并处理：' + $maxProcName + ' (' + $maxProcCpu + '% 整机)'
} elseif ($cpuD.LoadAvg -ge 40) {
    $cpuLv = '注意'; $cpuDetail = ('整机 CPU 平均 ' + $cpuD.LoadAvg + '%，偏高')
    $cpuAdvice = '主要占用进程：' + $maxProcName + ' (' + $maxProcCpu + '% 整机)'
} else {
    $cpuDetail = ('整机 CPU 平均 ' + $cpuD.LoadAvg + '%（采样峰值 ' + $cpuD.LoadMax + '%）')
    $cpuAdvice = 'CPU 不是瓶颈'
}
if ($maxProcCpu -ge 25 -and $maxProcName) {
    $cpuDetail += ('；单进程 ' + $maxProcName + ' 独占 ' + $maxProcCpu + '% 整机 CPU')
    if ($cpuLv -eq '正常') { $cpuLv = '注意' }
}
$Findings += New-Finding 'CPU' $cpuLv $cpuDetail $cpuAdvice

# 系统盘空间
$sysDisk = $null
foreach ($l in $diskD.Logical) { if ($l.Drive -eq ($env:SystemDrive + '')) { $sysDisk = $l } }
if (-not $sysDisk -and $diskD.Logical.Count -gt 0) { $sysDisk = $diskD.Logical[0] }
$dskLv = '正常'; $dskDetail = ''; $dskAdvice = ''
if ($sysDisk) {
    if ($sysDisk.FreePct -lt 10) {
        $dskLv = '危险'; $dskDetail = ('系统盘 ' + $sysDisk.Drive + ' 仅剩 ' + $sysDisk.FreeGB + ' GB (' + $sysDisk.FreePct + '%)')
        $dskAdvice = '空间不足会显著拖慢系统。清理临时文件、回收站与旧更新缓存，或迁移大文件'
    } elseif ($sysDisk.FreePct -lt 20) {
        $dskLv = '注意'; $dskDetail = ('系统盘 ' + $sysDisk.Drive + ' 剩余 ' + $sysDisk.FreeGB + ' GB (' + $sysDisk.FreePct + '%)')
        $dskAdvice = '建议保持 20% 以上空闲'
    } else {
        $dskDetail = ('系统盘 ' + $sysDisk.Drive + ' 剩余 ' + $sysDisk.FreeGB + ' GB (' + $sysDisk.FreePct + '%)')
        $dskAdvice = '空间充足'
    }
} else {
    $dskDetail = '未取得系统盘信息'
    $dskAdvice = ''
}
$Findings += New-Finding '磁盘空间' $dskLv $dskDetail $dskAdvice

# 磁盘 I/O
$ioLv = '正常'; $ioDetail = ''; $ioAdvice = ''
if ($cpuD.DiskTimePct -ge 0) {
    $isHdd = $false
    foreach ($p in $diskD.Physical) { if (('' + $p.Media) -match 'HDD') { $isHdd = $true } }
    if ($cpuD.DiskTimePct -ge 80) {
        $ioLv = '危险'; $ioDetail = ('磁盘活动时间 ' + $cpuD.DiskTimePct + '%，接近满载')
        $ioAdvice = '定位大量读写的进程；' + $(if ($isHdd) { '该机为机械盘，换成固态盘收益最大' } else { '检查是否有杀软全盘扫描或同步软件在跑' })
    } elseif ($cpuD.DiskTimePct -ge 40) {
        $ioLv = '注意'; $ioDetail = ('磁盘活动时间 ' + $cpuD.DiskTimePct + '%')
        $ioAdvice = '存在持续磁盘负载，留意同步与扫描类软件'
    } else {
        $ioDetail = ('磁盘活动时间仅 ' + $cpuD.DiskTimePct + '%，队列 ' + $cpuD.DiskQueue)
        $ioAdvice = '磁盘不是瓶颈'
    }
    if ($isHdd -and $ioLv -eq '正常') { $ioAdvice = '磁盘当前不忙，但该机使用机械盘，日常手感会偏慢，建议换固态' }
    if ($isHdd) { $ioDetail += '；介质为机械硬盘(HDD)' }
} else {
    $ioDetail = '磁盘计数器不可用'
}
$Findings += New-Finding '磁盘 I/O' $ioLv $ioDetail $ioAdvice

# 后台规模
$bgLv = '正常'; $bgDetail = ''; $bgAdvice = ''
$pc = $procD.Total
if ($pc -ge 320 -or $svcD.Running -ge 160) {
    $bgLv = '危险'; $bgDetail = ('进程 ' + $pc + ' 个，运行中服务 ' + $svcD.Running + ' 个，自动启动服务 ' + $svcD.Auto + ' 个')
    $bgAdvice = '后台规模过大。梳理启动项与常驻程序，关掉用不到的自启'
} elseif ($pc -ge 220 -or $svcD.Running -ge 120) {
    $bgLv = '注意'; $bgDetail = ('进程 ' + $pc + ' 个，运行中服务 ' + $svcD.Running + ' 个，自动启动服务 ' + $svcD.Auto + ' 个')
    $bgAdvice = '后台偏重。减少自启程序可明显改善开机与常驻开销'
} else {
    $bgDetail = ('进程 ' + $pc + ' 个，运行中服务 ' + $svcD.Running + ' 个')
    $bgAdvice = '后台规模正常'
}
$Findings += New-Finding '后台规模' $bgLv $bgDetail $bgAdvice

# 安全 / 管控栈
$secLv = '正常'; $secDetail = ''; $secAdvice = ''
$heavySec = @($secD.Detected | Where-Object { $_.Impact -eq '高' })
$secDetail = ('识别到 ' + $secD.Detected.Count + ' 类相关软件')
if ($heavySec.Count -gt 0) {
    $secDetail += ('；其中高影响 ' + $heavySec.Count + ' 项：' + (($heavySec | ForEach-Object { $_.Name }) -join '、'))
}
if ($secD.RealTimeCount -ge 2) {
    $secLv = '危险'
    $secDetail += ('；' + $secD.RealTimeCount + ' 个实时防护同时开启')
    $secAdvice = '多重实时扫描会显著拖慢所有文件与网络操作，务必由 IT 收敛为单一防护'
} elseif ($heavySec.Count -ge 2) {
    $secLv = '注意'
    $secAdvice = '多个安全/管控组件叠加会挂钩每一次文件读写。属 IT 统一部署的严禁自行移除，请走 IT 报备调优'
} elseif ($heavySec.Count -eq 1) {
    $secLv = '注意'
    $secAdvice = '该组件对性能有一定影响，属 IT 部署或按需使用，不要自行移除'
} else {
    $secAdvice = '未发现明显的安全软件性能叠加'
}
$Findings += New-Finding '安全与管控栈' $secLv $secDetail $secAdvice

# 开机时长
$upLv = '正常'; $upDetail = ''; $upAdvice = ''
if ($ov.UptimeDays -ge 14) {
    $upLv = '注意'; $upDetail = ('已连续运行 ' + $ov.UptimeText); $upAdvice = '长时间不重启会累积内存碎片与句柄泄漏，建议尽快重启'
} elseif ($ov.UptimeDays -ge 7) {
    $upLv = '注意'; $upDetail = ('已连续运行 ' + $ov.UptimeText); $upAdvice = '建议重启一次释放资源'
} else {
    $upDetail = ('已连续运行 ' + $ov.UptimeText); $upAdvice = '正常'
}
$Findings += New-Finding '开机时长' $upLv $upDetail $upAdvice

# 待重启
if ($miscD.PendingReboot.Count -gt 0) {
    $Findings += New-Finding '补丁待重启' '注意' (($miscD.PendingReboot) -join '；') '存在待生效的更新，重启后系统会更稳定'
}

# 异常关机
if ($evtD.Abnormal.Count -gt 0) {
    $Findings += New-Finding '异常关机/蓝屏' '注意' ('近期 ' + $evtD.Abnormal.Count + ' 次记录') '频繁蓝屏或断电会损伤文件系统，检查电源与硬件'
}

# ================================================================ 疑难专项判定

# --- 过热与散热
$tempLv = '正常'; $tempDetail = ''; $tempAdvice = ''
$tempBits = @()
if ($thermD.SensorAvailable) {
    $tempBits += ('峰值 ' + $thermD.MaxTempC + ' °C / ' + $thermD.ZoneCount + ' 个热区')
} else {
    $tempBits += 'ACPI 未暴露温度'
}
if ($thermD.MaxClockMHz -gt 0) { $tempBits += ('当前主频 ' + $thermD.ClockPct + '%') }
if ($thermD.ThrottleCount -gt 0) { $tempBits += ('固件限速 ' + $thermD.ThrottleCount + ' 次') }
if ($thermD.CoolingPassive) { $tempBits += '散热策略为被动' }
$tempDetail = ($tempBits -join '；')

$tempAdvice = '散热状态正常'
$hot = ($thermD.SensorAvailable -and $thermD.MaxTempC -ge 85)
$veryHot = ($thermD.SensorAvailable -and $thermD.MaxTempC -ge 95)
$throttleHeavy = ($thermD.ThrottleCount -ge 3)
if ($veryHot -or ($throttleHeavy -and $thermD.SensorAvailable -and $thermD.MaxTempC -ge 85)) {
    $tempLv = '危险'
    $tempAdvice = '温度已达危险区并触发固件降频。先清灰/更换散热硅脂、确认风扇正常转，再核对 BIOS 中的风扇与功耗策略；持续如此需送修散热模组'
} elseif ($hot -or $throttleHeavy -or $thermD.CoolingPassive) {
    $tempLv = '注意'
    if ($throttleHeavy -and -not $hot) {
        $tempAdvice = '固件多次限制处理器性能，常见于供电不足、BIOS 功耗墙设置过低或适配器功率不匹配。核对电源适配器规格并检查 BIOS 功耗策略'
    } elseif ($thermD.CoolingPassive) {
        $tempAdvice = '散热策略为「被动」，系统会优先降频而不是加速风扇，高负载时体感明显变慢。可在电源选项中将散热策略改为「主动」（属系统设置，非公司管控项）'
    } else {
        $tempAdvice = '温度偏高，建议清灰并检查出风口是否被遮挡、风扇是否积尘'
    }
} elseif ($thermD.SensorAvailable -and $thermD.MaxTempC -ge 75) {
    $tempAdvice = '温度略高但在正常范围，保持通风即可'
}
$Findings += New-Finding '过热与散热' $tempLv $tempDetail $tempAdvice

# 电池损耗（仅笔记本）
foreach ($b in $thermD.Battery) {
    $blv = '正常'
    if ($b.WearPct -ge 60) { $blv = '危险' } elseif ($b.WearPct -ge 40) { $blv = '注意' }
    if ($blv -ne '正常') {
        $Findings += New-Finding '电池健康' $blv ('设计容量 ' + $b.DesignMWh + ' mWh，当前满充仅 ' + $b.FullMWh + ' mWh，损耗 ' + $b.WearPct + '%' + $(if ($b.Cycles -ge 0) { '，循环 ' + $b.Cycles + ' 次' } else { '' })) '电池老化会导致续航骤降、插拔电源时掉电重启，建议更换电池'
    }
}

# --- 蓝屏与内核崩溃
$bsodLv = '正常'; $bsodDetail = ''; $bsodAdvice = ''
$bsodBits = @()
if ($bsodD.CrashIncidents -gt 0) { $bsodBits += ('' + $bsodD.CrashIncidents + ' 次崩溃') }
if ($bsodD.DumpCount -gt 0) { $bsodBits += ('崩溃转储 ' + $bsodD.DumpCount + ' 个') }
if ($bsodD.BugCheckEvents.Count -gt 0) { $bsodBits += ('蓝屏事件 ' + $bsodD.BugCheckEvents.Count + ' 条') }
if ($bsodD.LiveKernelReports -gt 0) { $bsodBits += ('内核报告 ' + $bsodD.LiveKernelReports + ' 个') }
if ($bsodD.Whea.Count -gt 0) { $bsodBits += ('WHEA 硬件错误 ' + $bsodD.Whea.Count + ' 条') }
if ($bsodD.Tdr.Count -gt 0) { $bsodBits += ('显卡 TDR ' + $bsodD.Tdr.Count + ' 次') }
if ($bsodBits.Count -eq 0) { $bsodBits += '近 ' + $bsodD.Days + ' 天无崩溃记录' }
if ($bsodD.LastBugCheck) { $bsodBits += ('最近代码 ' + $bsodD.LastBugCheck) }
$bsodDetail = ($bsodBits -join '；')

$bsodAdvice = '未发现崩溃迹象'
$suspectNames = @()
foreach ($d in $bsodD.Dumps) { foreach ($s in $d.Suspects) { if ($suspectNames -notcontains $s.Name) { $suspectNames += $s.Name } } }
$crashTotal = [int]$bsodD.CrashIncidents
if ($bsodD.Whea.Count -ge 1) {
    $bsodLv = '危险'
    $bsodAdvice = 'WHEA 事件属于硬件层报错（内存/CPU/主板/PCIe），不是软件问题。先跑内存诊断（mdsched.exe）与厂商硬件自检，检查内存条是否插紧，必要时逐条替换排查'
} elseif ($crashTotal -ge 2) {
    $bsodLv = '危险'
    $bsodAdvice = '反复蓝屏说明存在稳定复现的缺陷。按时间轴比对：若集中在某次驱动/补丁更新之后，回滚该驱动或补丁；有嫌疑驱动时优先更新或回滚它们'
} elseif ($crashTotal -ge 1 -or $bsodD.Tdr.Count -ge 1) {
    $bsodLv = '注意'
    $bsodAdvice = '出现过崩溃，先看下列崩溃时间轴定位共同点（同一驱动、同一操作、同一时段）。显卡 TDR 频繁则优先更换显卡驱动版本'
} else {
    $bsodAdvice = '无崩溃记录'
}
if ($suspectNames.Count -gt 0) { $bsodDetail += '；嫌疑驱动 ' + (($suspectNames | Select-Object -First 3) -join ', ') }
$Findings += New-Finding '蓝屏与内核崩溃' $bsodLv $bsodDetail $bsodAdvice

# 近期驱动变更（与崩溃时间做关联提示）
if ($bsodD.RecentDrivers.Count -gt 0 -and $crashTotal -ge 1) {
    $Findings += New-Finding '近期驱动变更' '注意' ('近 ' + $bsodD.DriverDays + ' 天有 ' + $bsodD.RecentDrivers.Count + ' 项驱动更新，最早 ' + $bsodD.RecentDrivers[0].Date) '将驱动更新时间与崩溃时间轴对照，若崩溃发生在更新之后，优先回滚该驱动'
}

# BIOS 陈旧（过热降频、睡眠唤醒失败、设备异常中相当一部分源于固件缺陷）
if ($devD.BiosAgeDays -ge 730 -and ($crashTotal -ge 1 -or $pwrD.WakeFailCount -ge 1 -or $devD.ProblemCount -ge 1)) {
    $biosYrs = [math]::Round($devD.BiosAgeDays / 365.0, 1)
    $Findings += New-Finding 'BIOS 版本' '注意' ('' + $devD.BiosVendor + ' ' + $devD.BiosVersion + '，已发布约 ' + $biosYrs + ' 年') '固件已明显陈旧。过热降频、睡眠唤醒失败、设备异常中有相当比例由固件缺陷引起。在排除驱动因素后，应优先到厂商官网核对是否有更新的 BIOS/固件'
}

# --- 睡眠 / 休眠 / 唤醒
$pwrLv = '正常'; $pwrDetail = ''; $pwrAdvice = ''
$pwrBits = @()
$pwrBits += ('睡眠 ' + $pwrD.SleepCount + ' 次 / 唤醒 ' + $pwrD.WakeCount + ' 次')
if ($pwrD.WakeFailCount -gt 0) { $pwrBits += ('唤醒失败 ' + $pwrD.WakeFailCount + ' 次') }
if ($pwrD.FirmwareResumeFail.Count -gt 0) { $pwrBits += ('固件恢复失败 ' + $pwrD.FirmwareResumeFail.Count + ' 次') }
if ($pwrD.UnplannedShutdown -gt 0) { $pwrBits += ('异常掉电 ' + $pwrD.UnplannedShutdown + ' 次') }
if ($pwrD.CrashReboot -gt 0) { $pwrBits += ('蓝屏后重启 ' + $pwrD.CrashReboot + ' 次') }
if ($pwrD.FastStartupOk) { $pwrBits += $(if ($pwrD.FastStartup -eq 1) { '快速启动已开' } else { '快速启动已关' }) }
if ($pwrD.RequestBlockers -gt 0) { $pwrBits += ('' + $pwrD.RequestBlockers + ' 个程序阻止睡眠') }
if ($pwrD.HybridBlocked) { $pwrBits += '混合睡眠不可用' }
if ($pwrD.FastStartupBlocked) { $pwrBits += '快速启动已被系统策略禁用' }
$pwrDetail = ($pwrBits -join '；')

$pwrAdvice = '睡眠与唤醒记录正常'
if ($pwrD.FirmwareResumeFail.Count -ge 1 -or $pwrD.WakeFailCount -ge 2) {
    $pwrLv = '危险'
    $pwrAdvice = '睡眠/休眠恢复中断。标准处置顺序：① 关闭「快速启动」（控制面板→电源选项→选择电源按钮的功能）；② 更新 BIOS 到最新（固件对 S3/S4 恢复的支持是关键）；③ 更新显卡与存储驱动；④ 若仍失败，改用「仅睡眠」或直接关机，避开固件缺陷路径'
} elseif ($pwrD.WakeFailCount -ge 1 -or $pwrD.UnplannedShutdown -ge 1) {
    $pwrLv = '注意'
    $pwrAdvice = '存在唤醒失败或异常掉电。先关闭快速启动观察，再核对 BIOS 与显卡/网卡驱动；笔记本另需确认电池与适配器状态'
} elseif ($pwrD.FastStartup -eq 1 -and $crashTotal -ge 1) {
    $pwrLv = '注意'
    $pwrAdvice = '快速启动与现存的崩溃/关机异常常有关联，建议关闭快速启动后再观察'
} elseif ($pwrD.RequestBlockers -gt 0) {
    $pwrLv = '注意'
    $pwrAdvice = '有程序在阻止系统自动睡眠（多为播放器、下载器、远程控制软件），会导致「设置睡眠但从不睡眠」。按下方阻止列表逐个确认'
}
$Findings += New-Finding '睡眠与唤醒' $pwrLv $pwrDetail $pwrAdvice

# --- 异常设备
$devLv = '正常'; $devDetail = ''; $devAdvice = ''
if ($devD.ProblemCount -gt 0) {
    $codes = (($devD.Problem | ForEach-Object { $_.Code }) | Sort-Object -Unique) -join ','
    $devDetail = ('' + $devD.ProblemCount + ' 个设备异常（错误码 ' + $codes + '）')
    # 关键类别设备出问题才升级为「危险」；未知 USB 设备之类的边缘设备只到「注意」
    $critClasses = @('Net', 'Display', 'System', 'SCSIAdapter', 'HDC', 'Media', 'Bluetooth',
                     'SmartCard', 'AudioEndpoint', 'Camera', 'SecurityDevices', 'Keyboard', 'Mouse')
    $crit = @($devD.Problem | Where-Object { $critClasses -contains ('' + $_.Class) })
    $drvFail = @($devD.Problem | Where-Object { $_.Code -eq 43 -or $_.Code -eq 28 -or $_.Code -eq 10 -or $_.Code -eq 31 })
    if ($crit.Count -gt 0 -or $devD.ProblemCount -ge 3) {
        $devLv = '危险'
        if ($crit.Count -gt 0) { $devDetail += ('；其中关键设备 ' + (($crit | ForEach-Object { $_.Name }) -join '、')) }
        $devAdvice = '关键设备驱动加载/初始化失败。先重装该设备驱动；若设备（尤其是网卡、声卡、无线网卡、指纹、蓝牙）在睡眠唤醒后消失，基本可判定为驱动与固件在唤醒流程上的缺陷 —— 更新驱动与 BIOS 通常能解决'
    } elseif ($drvFail.Count -gt 0) {
        $devLv = '注意'
        $devAdvice = '存在驱动加载失败的提示（错误码 43/28/10/31）。若该设备在睡眠唤醒后消失，即为唤醒流程缺陷，更新驱动与 BIOS；若长期存在且不影响使用（如未接的读卡器、虚拟设备），可暂不处理'
    } else {
        $devLv = '注意'
        $devAdvice = '存在异常设备，建议在设备管理器中逐个查看错误码并重装驱动'
    }
} else {
    $devDetail = '无异常设备'
    $devAdvice = '设备状态正常'
}
$Findings += New-Finding '设备与驱动' $devLv $devDetail $devAdvice

# 硬盘健康
foreach ($p in $diskD.Physical) {
    if (('' + $p.Health) -and ('' + $p.Health) -notmatch 'Healthy') {
        $Findings += New-Finding '硬盘健康' '危险' ($p.Model + ' 报告状态 ' + $p.Health) '立即备份数据并准备更换硬盘'
    }
}
foreach ($s in $diskD.Smart) {
    if ($s.PredictFailure) {
        $Findings += New-Finding '硬盘 SMART' '危险' ('SMART 预测故障: ' + $s.Instance) '立即备份数据并准备更换硬盘'
    }
}

# 汇总
$overall = '正常'
foreach ($f in $Findings) { if ((LevelRank $f.Level) -gt (LevelRank $overall)) { $overall = $f.Level } }
$topIssues = @($Findings | Where-Object { $_.Level -ne '正常' } | Sort-Object { -1 * (LevelRank $_.Level) })

foreach ($f in $Findings) {
    $line = $f.Area + '：' + $f.Detail
    switch ($f.Level) {
        '危险' { Write-Crit $line }
        '注意' { Write-Note $line }
        default { Write-Ok  $line }
    }
}
Write-Host ''
switch ($overall) {
    '危险' { Write-Host ('总体判定：严重 —— 存在明确瓶颈，建议立即处理') -ForegroundColor Red }
    '注意' { Write-Host ('总体判定：需关注 —— 有可优化项') -ForegroundColor Yellow }
    default { Write-Host ('总体判定：健康 —— 未发现明显瓶颈') -ForegroundColor Green }
}
if ($topIssues.Count -gt 0) {
    Write-Host ('首要问题：' + $topIssues[0].Area + ' —— ' + $topIssues[0].Advice) -ForegroundColor Cyan
}

} # /verdict（模块点采模式跳过判定）

# ================================================================ 导出
$stamp    = Get-Date -Format 'yyyyMMdd_HHmmss'
$hostTag  = if ($env:COMPUTERNAME) { $env:COMPUTERNAME } else { 'UNKNOWN' }
$jsonPath = Join-Path $OutputDir ($hostTag + '_' + $stamp + '.json')
$htmlPath = Join-Path $OutputDir ($hostTag + '_' + $stamp + '.html')
$csvPath  = Join-Path $OutputDir 'fleet-summary.csv'
$elapsed  = R1(((Get-Date) - $Script:StartTime).TotalSeconds)

# --- JSON
$exportObj = [pscustomobject]@{
    Tool        = $Script:ToolName
    Version     = $Script:ToolVersion
    CollectTime = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    ElapsedSec  = $elapsed
    IsAdmin     = $Script:IsAdmin
    Modules     = $(if ($ModRun) { @($ModRun.Keys | Sort-Object) } else { $null })
    Overall     = $overall
    Findings    = $Findings
    Data        = $Data
}
try {
    $exportObj | ConvertTo-Json -Depth 8 | Out-File -LiteralPath $jsonPath -Encoding utf8
    Write-Host ''
    Write-Host ('JSON 报告已生成 : ' + $jsonPath) -ForegroundColor Green
} catch { Write-Host ('JSON 导出失败: ' + $_.Exception.Message) -ForegroundColor Red }

if ($ModRun) {
    Write-Host ('模块点采完成: ' + (($ModRun.Keys | Sort-Object) -join ','))
    return
}

# --- AI 分析简报：把关键事实压缩成几 KB 的 Markdown，可直接粘贴给任何 AI 做针对性分析
$aiBriefPath = Join-Path $OutputDir ('AI-BRIEF_' + $hostTag + '_' + $stamp + '.md')
try {
    $L = New-Object System.Collections.Generic.List[string]
    $L.Add('# DiagKit 采集简报（请求 AI 实时分析）')
    $L.Add('')
    $L.Add('你是资深 Windows 运维工程师。以下是工控机采集到的一台电脑的体检事实，请基于这些数据给出针对这台机器的分析：')
    $L.Add('1) 先用 3 句话给出总体判断（什么问题、根因方向、紧迫程度）；')
    $L.Add('2) 再按影响从大到小列出问题清单，每条给出可执行的处置动作（区分员工可自做 / 需 IT 报备）；')
    $L.Add('3) 如果简报数据不足以定位，请提出 2~5 条**只读**的后续采集命令（PowerShell，禁止任何写入/删除/停服务/改配置的操作），我来执行后回传结果；')
    $L.Add('4) 明确说明哪些现象说明硬件有问题、哪些说明是软件/管控策略问题。')
    $L.Add('')
    $L.Add('---')
    $L.Add('')
    $L.Add('## 机器概况')
    $L.Add(('- 机型：' + $ov.Manufacturer + ' ' + $ov.Model + '（序列号 ' + $ov.Serial + '）'))
    $L.Add(('- 系统：' + $ov.OS + ' ' + $ov.OSVersion + ' ' + $ov.OSArch))
    $L.Add(('- CPU：' + $ov.CpuName + '（' + $ov.Cores + ' 逻辑核）'))
    $L.Add(('- 开机时长：' + $ov.UptimeText + '；采集是否管理员权限：' + $ov.IsAdmin))
    $L.Add(('- 采集耗时：' + $elapsed + ' 秒；总体判定：' + $overall))
    $L.Add('')
    $L.Add('## 资源水位')
    $L.Add(('- 内存：' + $mem.TotalMB + ' MB 总量，已用 ' + $mem.UsedPct + '%，可用 ' + $mem.FreeMB + ' MB；提交内存 ' + $mem.CommitUsedMB + '/' + $mem.CommitTotalMB + ' MB（' + $mem.CommitPct + '%）'))
    $memSlot = ''
    if ($mem.SlotTotal -gt 0) { $memSlot = '；内存插槽 ' + $mem.SlotUsed + '/' + $mem.SlotTotal + '，主板上限 ' + $mem.MaxCapacityGB + ' GB' }
    $L.Add(('- 内存扩展：' + $(if ($memSlot) { $memSlot.TrimStart('；') } else { '插槽信息未取到' })))
    $L.Add(('- CPU 负载：均值 ' + $cpuD.LoadAvg + '%，峰值 ' + $cpuD.LoadMax + '%；磁盘活动 ' + $cpuD.DiskTimePct + '%，队列 ' + $cpuD.DiskQueue))
    foreach ($d in $diskD.Logical) {
        $L.Add(('- 磁盘 ' + $d.Drive + ' ' + $d.SizeGB + ' GB，剩余 ' + $d.FreePct + '%'))
    }
    foreach ($p in $diskD.Physical) {
        $L.Add(('- 物理盘：' + $p.Model + '（' + $p.Media + '/' + $p.Bus + '），健康 ' + $p.Health))
    }
    $L.Add(('- 进程 ' + $procD.Total + ' 个；服务运行 ' + $svcD.Running + '/' + $svcD.Total + '（自启 ' + $svcD.Auto + '）'))
    $L.Add('')
    if ($procD.TopMem.Count -gt 0) {
        $L.Add('## 内存占用 Top 8')
        foreach ($x in ($procD.TopMem | Select-Object -First 8)) {
            $L.Add(('- ' + $x.Name + '：' + $x.MemMB + ' MB'))
        }
        $L.Add('')
    }
    if ($procD.TopCpu.Count -gt 0) {
        $L.Add('## 采样窗口内 CPU 占用 Top 6')
        foreach ($x in ($procD.TopCpu | Select-Object -First 6)) {
            $L.Add(('- ' + $x.Name + '：整机 ' + $x.PctSystem + '% / 单核 ' + $x.PctOneCore + '%'))
        }
        $L.Add('')
    }
    if ($secD.Detected.Count -gt 0) {
        $L.Add('## 安全 / 管控软件栈（实时防护共 ' + $secD.RealTimeCount + ' 个）')
        foreach ($s in $secD.Detected) {
            $L.Add(('- ' + $s.Name + '（' + $s.Category + '，影响 ' + $s.Impact + '）'))
        }
        $L.Add('')
    }
    if ($Findings.Count -gt 0) {
        $L.Add('## 规则引擎判定结果')
        foreach ($f in $Findings) {
            $L.Add(('- [' + $f.Level + '] ' + $f.Area + '：' + $f.Detail))
        }
        $L.Add('')
    }
    $L.Add('## 疑难专项摘要')
    if ($thermD.SensorAvailable) {
        $L.Add(('- 温度：最高 ' + $thermD.MaxTempC + ' °C（' + $thermD.ZoneCount + ' 个传感器），主频占比 ' + $thermD.ClockPct + '%，限速事件 ' + $thermD.ThrottleCount + ' 次'))
    } else {
        $L.Add(('- 温度：传感器不可读；主频占比 ' + $thermD.ClockPct + '%，固件限速事件 ' + $thermD.ThrottleCount + ' 次（以此作为过热的间接判据）'))
    }
    $bsodBits = @()
    if ($bsodD.CrashIncidents -gt 0) { $bsodBits += ('崩溃 ' + $bsodD.CrashIncidents + ' 次（去重后）') }
    if ($bsodD.LastBugCheck) { $bsodBits += ('最近 ' + $bsodD.LastBugCheck + ' ' + $bsodD.LastBugCheckText) }
    if ($bsodD.Whea.Count -gt 0) { $bsodBits += ('WHEA 硬件错误 ' + $bsodD.Whea.Count + ' 条') }
    if ($bsodD.Tdr.Count -gt 0) { $bsodBits += ('显卡 TDR ' + $bsodD.Tdr.Count + ' 次') }
    if ($bsodBits.Count -eq 0) { $bsodBits += ('近 ' + $bsodD.Days + ' 天无崩溃') }
    $L.Add(('- 蓝屏：' + ($bsodBits -join '；')))
    $pwrBits = @()
    $pwrBits += ('睡眠 ' + $pwrD.SleepCount + ' 次 / 唤醒失败 ' + $pwrD.WakeFailCount + ' 次 / 异常掉电 ' + $pwrD.UnplannedShutdown + ' 次 / 崩溃重启 ' + $pwrD.CrashReboot + ' 次')
    if ($pwrD.S3Supported) { $pwrBits += 'S3 待机可用' }
    if ($pwrD.ModernStandby) { $pwrBits += '现代待机(S0)' }
    if ($pwrD.HybridBlocked) { $pwrBits += '混合睡眠被阻塞' }
    if ($pwrD.FastStartupBlocked) { $pwrBits += '快速启动被策略禁用' }
    if ($pwrD.RequestBlockers -gt 0) { $pwrBits += ('' + $pwrD.RequestBlockers + ' 个程序阻止睡眠') }
    $L.Add(('- 电源：' + ($pwrBits -join '；')))
    if ($devD.ProblemCount -gt 0) {
        $devBits = @()
        foreach ($p in ($devD.Problem | Select-Object -First 5)) { $devBits += ($p.Name + '(码' + $p.Code + ')') }
        $L.Add(('- 异常设备 ' + $devD.ProblemCount + ' 个：' + ($devBits -join '、')))
    } else {
        $L.Add('- 异常设备：无')
    }
    $L.Add(('- 近 14 天驱动变更 ' + $devD.RecentDrivers.Count + ' 个'))
    if ($bsodD.Timeline.Count -gt 0) {
        $L.Add('')
        $L.Add('## 崩溃/驱动/补丁时间轴（近 ' + $bsodD.Days + ' 天）')
        foreach ($t in ($bsodD.Timeline | Select-Object -First 12)) {
            $L.Add(('- ' + $t.Time + ' ' + $t.Type + ' ' + $t.Code + ' ' + $t.Detail))
        }
    }
    $L.Add('')
    $L.Add('## 数据指针')
    $L.Add(('- 本简报与全量 JSON 同目录：' + (Split-Path -Leaf $jsonPath) + '（如需更多细节可让运维把 JSON 一起发来）'))
    $L.Add(('- 可视化报告：' + (Split-Path -Leaf $htmlPath)))
    $L.Add('')
    $L.Add('注意：后续如果要在这台机器上执行你建议的命令，只允许只读查询类命令（Get-* / 查询型 wmic / powercfg /q 等）。')
    [System.IO.File]::WriteAllLines($aiBriefPath, $L, (New-Object System.Text.UTF8Encoding($true)))
    Write-Host ('AI 分析简报已生成 : ' + $aiBriefPath) -ForegroundColor Green
} catch { Write-Host ('AI 简报导出失败: ' + $_.Exception.Message) -ForegroundColor Red }

# --- CSV 汇总（多机累加）
if (-not $NoCsv) {
    try {
        $sysFreePct = 0
        if ($sysDisk) { $sysFreePct = $sysDisk.FreePct }
        $media = ''
        foreach ($p in $diskD.Physical) { $media += ('' + $p.Media + ' ') }
        $row = [pscustomobject]@{
            Hostname       = $env:COMPUTERNAME
            User           = $env:USERNAME
            Domain         = $env:USERDOMAIN
            Model          = ('' + $ov.Manufacturer + ' ' + $ov.Model)
            OS             = ('' + $ov.OS + ' ' + $ov.OSVersion)
            CollectTime    = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
            MemTotalMB     = $mem.TotalMB
            MemUsedPct     = $mem.UsedPct
            MemAvailMB     = $mem.FreeMB
            MemFreeSlots   = if ($mem.SlotTotal -and $mem.SlotUsed) { $mem.SlotTotal - $mem.SlotUsed } else { '' }
            CpuAvgPct      = $cpuD.LoadAvg
            CpuCores       = $cpuD.Cores
            SysDiskFreePct = $sysFreePct
            DiskMedia      = $media.Trim()
            DiskTimePct    = $cpuD.DiskTimePct
            ProcCount      = $procD.Total
            SvcRunning     = $svcD.Running
            SvcAuto        = $svcD.Auto
            UptimeDays     = $ov.UptimeDays
            PendingReboot  = if ($miscD.PendingReboot.Count -gt 0) { 'Y' } else { 'N' }
            RealTimeAV     = $secD.RealTimeCount
            SecurityStack  = (($secD.Detected | ForEach-Object { $_.Name }) -join '/')
            MaxTempC       = $(if ($thermD.SensorAvailable) { $thermD.MaxTempC } else { '' })
            TempLevel      = $tempLv
            ThrottleEvents = $thermD.ThrottleCount
            ClockPct       = $thermD.ClockPct
            CoolingPolicy  = $thermD.CoolingPolicy
            BatteryWearPct = $(if ($thermD.Battery.Count -gt 0) { $thermD.Battery[0].WearPct } else { '' })
            DumpCount      = $bsodD.DumpCount
            CrashIncidents = $bsodD.CrashIncidents
            BsodEvents     = $bsodD.BugCheckEvents.Count
            LastBugCheck   = $bsodD.LastBugCheck
            LastCrashTime  = $bsodD.LastCrashTime
            SuspectDrivers = (($suspectNames | Select-Object -First 3) -join '/')
            WheaEvents     = $bsodD.Whea.Count
            TdrEvents      = $bsodD.Tdr.Count
            BsodLevel      = $bsodLv
            SleepCount     = $pwrD.SleepCount
            WakeFailCount  = $pwrD.WakeFailCount
            FirmwareResumeFail = $pwrD.FirmwareResumeFail.Count
            UnplannedShutdown  = $pwrD.UnplannedShutdown
            CrashReboot    = $pwrD.CrashReboot
            FastStartup    = $(if ($pwrD.FastStartupOk) { $pwrD.FastStartup } else { '' })
            SleepLevel     = $pwrLv
            ProblemDevices = $devD.ProblemCount
            ProblemDevCodes = (($devD.Problem | ForEach-Object { $_.Code } | Sort-Object -Unique) -join '/')
            BiosVersion    = $devD.BiosVersion
            BiosAgeDays    = $devD.BiosAgeDays
            DeviceLevel    = $devLv
            TrendNote      = ('驱动变更 ' + $bsodD.RecentDrivers.Count + ' 项/' + $bsodD.DriverDays + '天；重启待' + $(if ($miscD.PendingReboot.Count -gt 0) { 'Y' } else { 'N' }))
            OverallLevel   = $overall
            TopIssues      = (($topIssues | Select-Object -First 3 | ForEach-Object { $_.Area }) -join ' | ')
            ReportFile     = (Split-Path -Leaf $htmlPath)
        }
        if (Test-Path -LiteralPath $csvPath) {
            $row | Export-Csv -LiteralPath $csvPath -Append -NoTypeInformation -Encoding UTF8
        } else {
            $row | Export-Csv -LiteralPath $csvPath -NoTypeInformation -Encoding UTF8
        }
        Write-Host ('汇总已追加     : ' + $csvPath) -ForegroundColor Green
    } catch { Write-Host ('CSV 汇总失败: ' + $_.Exception.Message) -ForegroundColor Red }
}

# --- HTML
if (-not $NoHtml) {
    try {
        $css = @'
*{box-sizing:border-box}
body{margin:0;background:#f7f6f3;color:#1f1f1d;font-family:system-ui,-apple-system,"Segoe UI","Microsoft YaHei",sans-serif;font-size:14px;line-height:1.6}
.wrap{max-width:960px;margin:0 auto;padding:28px 20px 60px}
header{display:flex;align-items:flex-start;justify-content:space-between;gap:16px;flex-wrap:wrap;margin-bottom:20px}
h1{font-size:20px;font-weight:500;margin:0}
.sub{color:#6b6a65;font-size:13px;margin-top:4px}
.banner{border-radius:12px;padding:18px 22px;margin-bottom:22px;border:1px solid rgba(0,0,0,.06)}
.banner .lv{font-size:22px;font-weight:500;margin:0 0 6px}
.banner .adv{margin:6px 0 0;font-size:13px}
.card{background:#fff;border:1px solid #e6e4de;border-radius:12px;padding:18px 20px;margin-bottom:18px}
h2{font-size:15px;font-weight:500;margin:0 0 14px;padding-bottom:8px;border-bottom:1px solid #eeece6}
h3{font-size:13px;font-weight:500;margin:18px 0 8px;color:#3a3a37}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.metric{background:#f7f6f3;border-radius:8px;padding:12px 14px}
.metric .k{font-size:12px;color:#6b6a65;margin:0}
.metric .v{font-size:20px;font-weight:500;margin:4px 0 0}
.pill{display:inline-block;font-size:12px;padding:2px 9px;border-radius:999px;margin-top:6px}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;font-weight:500;color:#6b6a65;font-size:12px;padding:6px 8px;border-bottom:1px solid #e6e4de}
td{padding:6px 8px;border-bottom:1px solid #f2f0eb;vertical-align:top}
tr:last-child td{border-bottom:none}
td.num{text-align:right;font-variant-numeric:tabular-nums}
.mono{font-family:ui-monospace,Consolas,monospace;font-size:12px;word-break:break-all}
.muted{color:#6b6a65;font-size:13px}
.bar-wrap{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:22px}
footer{color:#8a8880;font-size:12px;text-align:center;margin-top:30px;line-height:1.8}
.note{background:#f7f6f3;border-left:3px solid #c9c6bd;padding:10px 14px;border-radius:0 8px 8px 0;font-size:13px;color:#4a4a46}
'@

        $lvBg = $Script:LevelBg[$overall]
        $lvFg = $Script:LevelColor[$overall]
        $lvText = switch ($overall) { '危险' { '严重' } '注意' { '需关注' } default { '健康' } }

        $sb = New-Object System.Text.StringBuilder
        [void]$sb.Append('<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">')
        [void]$sb.Append('<meta name="viewport" content="width=device-width,initial-scale=1">')
        [void]$sb.Append('<title>体检报告 - ' + (HtmlEnc $hostTag) + '</title><style>' + $css + '</style></head><body><div class="wrap">')

        # header
        [void]$sb.Append('<header><div><h1>' + (HtmlEnc $hostTag) + ' 电脑体检报告</h1>')
        [void]$sb.Append('<div class="sub">' + (HtmlEnc $ov.UserName) + ' @ ' + (HtmlEnc $ov.Domain) + ' &nbsp;·&nbsp; 采集于 ' + (Get-Date).ToString('yyyy-MM-dd HH:mm:ss') + ' &nbsp;·&nbsp; 耗时 ' + $elapsed + ' 秒</div></div>')
        [void]$sb.Append('<div class="sub" style="text-align:right">' + (HtmlEnc $Script:ToolName) + '<br>v' + $Script:ToolVersion + ' &nbsp;|&nbsp; ' + $(if ($Script:IsAdmin) { '管理员模式' } else { '普通用户模式' }) + '</div></header>')

        # banner
        [void]$sb.Append('<div class="banner" style="background:' + $lvBg + '">')
        [void]$sb.Append('<p class="lv" style="color:' + $lvFg + '">总体判定：' + $lvText + '</p>')
        if ($topIssues.Count -gt 0) {
            [void]$sb.Append('<p class="adv" style="color:' + $lvFg + '"><strong>首要问题：' + (HtmlEnc $topIssues[0].Area) + '</strong> —— ' + (HtmlEnc $topIssues[0].Detail) + '</p>')
            [void]$sb.Append('<p class="adv" style="color:' + $lvFg + '">建议：' + (HtmlEnc $topIssues[0].Advice) + '</p>')
        } else {
            [void]$sb.Append('<p class="adv" style="color:' + $lvFg + '">未发现明显瓶颈，各项指标处于正常范围。</p>')
        }
        [void]$sb.Append('</div>')

        # 指标卡
        [void]$sb.Append('<div class="card"><h2>关键指标</h2><div class="grid">')
        $cards = @(
            @{ k = '内存占用'; v = ('' + $mem.UsedPct + '%'); lv = $memLv; s = ('' + $mem.FreeMB + ' MB 可用') }
            @{ k = '整机 CPU'; v = ('' + $cpuD.LoadAvg + '%'); lv = $cpuLv; s = ('' + $cpuD.Cores + ' 线程') }
            @{ k = '系统盘剩余'; v = $(if ($sysDisk) { '' + $sysDisk.FreePct + '%' } else { '—' }); lv = $dskLv; s = $(if ($sysDisk) { '' + $sysDisk.FreeGB + ' GB 可用' } else { '' }) }
            @{ k = '磁盘活动'; v = $(if ($cpuD.DiskTimePct -ge 0) { '' + $cpuD.DiskTimePct + '%' } else { '—' }); lv = $ioLv; s = '队列 ' + $cpuD.DiskQueue }
            @{ k = '后台规模'; v = ('' + $procD.Total); lv = $bgLv; s = ('' + $svcD.Running + ' 个服务') }
            @{ k = '连续运行'; v = ('' + $ov.UptimeDays + ' 天'); lv = $upLv; s = ('' + $ov.OS) }
        )
        foreach ($c in $cards) {
            [void]$sb.Append('<div class="metric"><p class="k">' + (HtmlEnc $c.k) + '</p><p class="v">' + (HtmlEnc $c.v) + '</p>')
            [void]$sb.Append('<span class="pill" style="background:' + $Script:LevelBg[$c.lv] + ';color:' + $Script:LevelColor[$c.lv] + '">' + (HtmlEnc $c.lv) + '</span>')
            if ($c.s) { [void]$sb.Append('<div class="muted" style="margin-top:4px;font-size:12px">' + (HtmlEnc $c.s) + '</div>') }
            [void]$sb.Append('</div>')
        }
        [void]$sb.Append('</div></div>')

        # 疑难专项指标
        [void]$sb.Append('<div class="card"><h2>疑难专项指标</h2><div class="grid">')
        $cards2 = @(
            @{ k = '峰值温度'; v = $(if ($thermD.SensorAvailable) { '' + $thermD.MaxTempC + '°C' } else { '无传感器' }); lv = $tempLv; s = $(if ($thermD.SensorAvailable) { '' + $thermD.ZoneCount + ' 个热区' } else { 'ACPI 未暴露' }) }
            @{ k = '固件限速'; v = ('' + $thermD.ThrottleCount + ' 次'); lv = $(if ($thermD.ThrottleCount -ge 3) { '注意' } elseif ($thermD.ThrottleCount -ge 1) { '注意' } else { '正常' }); s = $(if ($thermD.MaxClockMHz -gt 0) { '当前主频 ' + $thermD.ClockPct + '%' } else { '' }) }
            @{ k = '崩溃转储'; v = ('' + $bsodD.DumpCount + ' 个'); lv = $bsodLv; s = $(if ($bsodD.LastBugCheck) { '最近 ' + $bsodD.LastBugCheck } else { '近 ' + $bsodD.Days + ' 天' }) }
            @{ k = '蓝屏 / 硬件错误'; v = ('' + $bsodD.CrashIncidents); lv = $(if ($bsodD.Whea.Count -ge 1) { '危险' } elseif ($bsodD.CrashIncidents -ge 1) { '注意' } else { '正常' }); s = ('WHEA ' + $bsodD.Whea.Count + ' / TDR ' + $bsodD.Tdr.Count) }
            @{ k = '唤醒失败'; v = ('' + $pwrD.WakeFailCount + ' 次'); lv = $pwrLv; s = ('睡眠 ' + $pwrD.SleepCount + ' 次 / 唤醒 ' + $pwrD.WakeCount + ' 次') }
            @{ k = '异常设备'; v = ('' + $devD.ProblemCount + ' 个'); lv = $devLv; s = $(if ($devD.BiosVersion) { 'BIOS ' + $devD.BiosVersion } else { '' }) }
        )
        foreach ($c in $cards2) {
            [void]$sb.Append('<div class="metric"><p class="k">' + (HtmlEnc $c.k) + '</p><p class="v">' + (HtmlEnc $c.v) + '</p>')
            [void]$sb.Append('<span class="pill" style="background:' + $Script:LevelBg[$c.lv] + ';color:' + $Script:LevelColor[$c.lv] + '">' + (HtmlEnc $c.lv) + '</span>')
            if ($c.s) { [void]$sb.Append('<div class="muted" style="margin-top:4px;font-size:12px">' + (HtmlEnc $c.s) + '</div>') }
            [void]$sb.Append('</div>')
        }
        [void]$sb.Append('</div></div>')

        # 全部结论
        [void]$sb.Append('<div class="card"><h2>全部检测项</h2><table><thead><tr><th style="width:110px">项目</th><th style="width:70px">判定</th><th>实际情况</th><th style="width:38%">处置建议</th></tr></thead><tbody>')
        foreach ($f in $Findings) {
            [void]$sb.Append('<tr><td>' + (HtmlEnc $f.Area) + '</td>')
            [void]$sb.Append('<td><span class="pill" style="background:' + $Script:LevelBg[$f.Level] + ';color:' + $Script:LevelColor[$f.Level] + '">' + (HtmlEnc $f.Level) + '</span></td>')
            [void]$sb.Append('<td>' + (HtmlEnc $f.Detail) + '</td><td class="muted">' + (HtmlEnc $f.Advice) + '</td></tr>')
        }
        [void]$sb.Append('</tbody></table></div>')

        # 图表
        [void]$sb.Append('<div class="card"><h2>占用排行</h2><div class="bar-wrap">')
        $memItems = @()
        $memPalette = @('#378ADD', '#378ADD', '#378ADD', '#378ADD', '#378ADD', '#378ADD', '#85B7EB', '#85B7EB', '#85B7EB', '#85B7EB')
        $mi = 0
        foreach ($g in ($procD.TopGroup | Select-Object -First 10)) {
            $col = if ($mi -lt $memPalette.Count) { $memPalette[$mi] } else { '#85B7EB' }
            $lbl = $g.Name
            if ($g.Count -gt 1) { $lbl += ' x' + $g.Count }
            $memItems += [pscustomobject]@{ Label = $lbl; Value = $g.MemMB; Text = ('' + $g.MemMB + ' MB'); Color = $col }
            $mi++
        }
        [void]$sb.Append('<div><h3>内存占用 Top 10（按程序聚合）</h3>' + (New-BarChart -Items $memItems) + '</div>')

        $cpuItems = @()
        $ci = 0
        foreach ($x in ($procD.TopCpuGroup | Select-Object -First 10)) {
            $col = '#F0997B'
            if ($ci -lt 2) { $col = '#D85A30' }
            $lbl = '' + $x.Name
            if ($x.Count -gt 1) { $lbl += ' x' + $x.Count }
            $cpuItems += [pscustomobject]@{ Label = $lbl; Value = [double]$x.PctSystem; Text = ('' + $x.PctSystem + '% 整机'); Color = $col }
            $ci++
        }
        [void]$sb.Append('<div><h3>CPU 占用 Top 10（采样窗口 ' + $cpuD.WindowSec + ' 秒）</h3>' + (New-BarChart -Items $cpuItems) + '</div>')
        [void]$sb.Append('</div></div>')

        # 硬件
        [void]$sb.Append('<div class="card"><h2>硬件与系统</h2><table><tbody>')
        $hwRows = @(
            @('主机名 / 用户', ('' + $ov.ComputerName + ' / ' + $ov.UserName + ' / ' + $ov.Domain)),
            @('机型', ('' + $ov.Manufacturer + ' ' + $ov.Model)),
            @('序列号', ('' + $ov.Serial)),
            @('操作系统', ('' + $ov.OS + '  ' + $ov.OSVersion + '  ' + $ov.OSArch)),
            @('CPU', ('' + $ov.CpuName + '  (' + $ov.PhysCores + ' 核 / ' + $ov.Cores + ' 线程 / ' + $ov.MaxClockMHz + ' MHz)')),
            @('内存', ('' + $mem.TotalMB + ' MB，插槽 ' + $mem.SlotUsed + '/' + $mem.SlotTotal + '，上限 ' + $mem.MaxCapacityGB + ' GB')),
            @('开机时间', ('' + $ov.BootTime + '（已运行 ' + $ov.UptimeText + '）')),
            @('电源方案', ('' + $miscD.PowerPlan)),
            @('BitLocker', $(if ($miscD.BitLocker.Count -gt 0) { (($miscD.BitLocker | ForEach-Object { $_.Mount + ' ' + $_.Protection }) -join '；') } else { '未检测到' }))
        )
        foreach ($r in $hwRows) { [void]$sb.Append('<tr><td style="width:130px" class="muted">' + (HtmlEnc $r[0]) + '</td><td>' + (HtmlEnc $r[1]) + '</td></tr>') }
        [void]$sb.Append('</tbody></table>')
        if ($mem.Sticks.Count -gt 0) {
            [void]$sb.Append('<h3>内存条明细</h3><table><thead><tr><th>插槽</th><th class="num">容量</th><th class="num">频率</th><th>厂商</th><th>PN</th></tr></thead><tbody>')
            foreach ($s in $mem.Sticks) {
                [void]$sb.Append('<tr><td>' + (HtmlEnc $s.Slot) + '</td><td class="num">' + $s.SizeGB + ' GB</td><td class="num">' + $s.SpeedMHz + ' MHz</td><td>' + (HtmlEnc $s.Vendor) + '</td><td class="mono">' + (HtmlEnc $s.Part) + '</td></tr>')
            }
            [void]$sb.Append('</tbody></table>')
        }
        [void]$sb.Append('</div>')

        # 磁盘
        [void]$sb.Append('<div class="card"><h2>磁盘</h2><table><thead><tr><th>盘符</th><th>卷标</th><th class="num">总量</th><th class="num">可用</th><th class="num">可用%</th><th>文件系统</th></tr></thead><tbody>')
        foreach ($l in $diskD.Logical) {
            [void]$sb.Append('<tr><td>' + (HtmlEnc $l.Drive) + '</td><td>' + (HtmlEnc $l.Label) + '</td><td class="num">' + $l.SizeGB + ' GB</td><td class="num">' + $l.FreeGB + ' GB</td><td class="num">' + $l.FreePct + '%</td><td>' + (HtmlEnc $l.FileSystem) + '</td></tr>')
        }
        [void]$sb.Append('</tbody></table>')
        if ($diskD.Physical.Count -gt 0) {
            [void]$sb.Append('<h3>物理磁盘</h3><table><thead><tr><th>型号</th><th>介质</th><th>接口</th><th class="num">容量</th><th>健康</th></tr></thead><tbody>')
            foreach ($p in $diskD.Physical) {
                $hlv = '正常'
                if (('' + $p.Health) -notmatch 'Healthy') { $hlv = '危险' }
                [void]$sb.Append('<tr><td>' + (HtmlEnc $p.Model) + '</td><td>' + (HtmlEnc $p.Media) + '</td><td>' + (HtmlEnc $p.Bus) + '</td><td class="num">' + $p.SizeGB + ' GB</td><td><span class="pill" style="background:' + $Script:LevelBg[$hlv] + ';color:' + $Script:LevelColor[$hlv] + '">' + (HtmlEnc $p.Health) + '</span></td></tr>')
            }
            [void]$sb.Append('</tbody></table>')
        }
        [void]$sb.Append('</div>')

        # 进程
        [void]$sb.Append('<div class="card"><h2>进程明细（内存 Top ' + $procD.TopMem.Count + '）</h2>')
        [void]$sb.Append('<table><thead><tr><th>进程</th><th class="num">PID</th><th class="num">物理内存</th><th class="num">私有内存</th><th class="num">累计CPU</th><th class="num">线程</th><th>厂商</th></tr></thead><tbody>')
        foreach ($x in $procD.TopMem) {
            [void]$sb.Append('<tr><td>' + (HtmlEnc $x.Name) + '</td><td class="num">' + $x.Pid + '</td><td class="num">' + $x.MemMB + ' MB</td><td class="num">' + $x.PrivMB + ' MB</td><td class="num">' + $x.CpuSec + ' s</td><td class="num">' + $x.Threads + '</td><td class="muted">' + (HtmlEnc $x.Company) + '</td></tr>')
        }
        [void]$sb.Append('</tbody></table>')
        if ($procD.TopCpu.Count -gt 0) {
            [void]$sb.Append('<h3>CPU 占用明细（采样窗口 ' + $cpuD.WindowSec + ' 秒）</h3>')
            [void]$sb.Append('<table><thead><tr><th>进程</th><th class="num">PID</th><th class="num">占整机</th><th class="num">占单核</th><th class="num">窗口内CPU秒</th><th class="num">内存</th></tr></thead><tbody>')
            foreach ($x in ($procD.TopCpu | Select-Object -First 15)) {
                [void]$sb.Append('<tr><td>' + (HtmlEnc $x.Name) + '</td><td class="num">' + $x.Pid + '</td><td class="num">' + $x.PctSystem + '%</td><td class="num">' + $x.PctOneCore + '%</td><td class="num">' + $x.DeltaSec + ' s</td><td class="num">' + $x.MemMB + ' MB</td></tr>')
            }
            [void]$sb.Append('</tbody></table>')
        }
        [void]$sb.Append('</div>')

        # 启动项
        [void]$sb.Append('<div class="card"><h2>开机启动项</h2>')
        if ($startD.RunKeys.Count -gt 0) {
            [void]$sb.Append('<table><thead><tr><th style="width:220px">名称</th><th>命令</th><th style="width:150px">位置</th></tr></thead><tbody>')
            foreach ($k in $startD.RunKeys) {
                $hive = $k.Hive
                if ($hive -match 'HKEY_CURRENT_USER|HKCU') { $hive = '当前用户' }
                elseif ($hive -match 'WOW6432Node') { $hive = '系统(32位)' }
                else { $hive = '系统' }
                [void]$sb.Append('<tr><td>' + (HtmlEnc $k.Name) + '</td><td class="mono">' + (HtmlEnc $k.Command) + '</td><td class="muted">' + (HtmlEnc $hive) + '</td></tr>')
            }
            [void]$sb.Append('</tbody></table>')
        }
        if ($startD.Tasks.Count -gt 0) {
            [void]$sb.Append('<h3>第三方计划任务（' + $startD.Tasks.Count + '）</h3><table><thead><tr><th>任务</th><th style="width:100px">状态</th></tr></thead><tbody>')
            foreach ($t in $startD.Tasks) {
                [void]$sb.Append('<tr><td class="mono">' + (HtmlEnc ('' + $t.Path + $t.Name)) + '</td><td class="muted">' + (HtmlEnc $t.State) + '</td></tr>')
            }
            [void]$sb.Append('</tbody></table>')
        }
        [void]$sb.Append('</div>')

        # 安全软件
        [void]$sb.Append('<div class="card"><h2>安全与管控软件</h2>')
        if ($secD.Detected.Count -gt 0) {
            [void]$sb.Append('<table><thead><tr><th style="width:220px">软件</th><th style="width:110px">类别</th><th style="width:80px">性能影响</th><th>说明与建议</th></tr></thead><tbody>')
            foreach ($d in $secD.Detected) {
                $ilv = '正常'
                if ($d.Impact -eq '高') { $ilv = '危险' } elseif ($d.Impact -eq '中') { $ilv = '注意' }
                [void]$sb.Append('<tr><td>' + (HtmlEnc $d.Name) + '</td><td class="muted">' + (HtmlEnc $d.Category) + '</td>')
                [void]$sb.Append('<td><span class="pill" style="background:' + $Script:LevelBg[$ilv] + ';color:' + $Script:LevelColor[$ilv] + '">' + (HtmlEnc $d.Impact) + '</span></td>')
                [void]$sb.Append('<td class="muted">' + (HtmlEnc $d.Advice) + '</td></tr>')
            }
            [void]$sb.Append('</tbody></table>')
        } else {
            [void]$sb.Append('<p class="muted">未识别到已知的安全或管控软件。</p>')
        }
        if ($secD.AntiVirus.Count -gt 0) {
            [void]$sb.Append('<h3>已注册杀毒软件</h3><table><thead><tr><th>名称</th><th class="num">实时防护</th><th>状态值</th></tr></thead><tbody>')
            foreach ($av in $secD.AntiVirus) {
                [void]$sb.Append('<tr><td>' + (HtmlEnc $av.Name) + '</td><td class="num">' + (HtmlEnc $av.RealTime) + '</td><td class="mono">' + (HtmlEnc $av.Raw) + '</td></tr>')
            }
            [void]$sb.Append('</tbody></table>')
        }
        if ($secD.Defender) {
            [void]$sb.Append('<div class="note" style="margin-top:14px">Windows Defender：实时防护 ' + (HtmlEnc $secD.Defender.RealTimeEnabled) + '，运行模式 ' + (HtmlEnc $secD.Defender.RunningMode) + '，篡改保护 ' + (HtmlEnc $secD.Defender.TamperProtection) + '</div>')
        }
        [void]$sb.Append('</div>')

        # 服务
        [void]$sb.Append('<div class="card"><h2>服务</h2><div class="grid" style="margin-bottom:14px">')
        [void]$sb.Append('<div class="metric"><p class="k">服务总数</p><p class="v">' + $svcD.Total + '</p></div>')
        [void]$sb.Append('<div class="metric"><p class="k">运行中</p><p class="v">' + $svcD.Running + '</p></div>')
        [void]$sb.Append('<div class="metric"><p class="k">自动启动</p><p class="v">' + $svcD.Auto + '</p></div>')
        [void]$sb.Append('</div>')
        if ($svcD.TopService.Count -gt 0) {
            [void]$sb.Append('<table><thead><tr><th>服务</th><th class="num">PID</th><th>宿主进程</th><th class="num">内存</th></tr></thead><tbody>')
            foreach ($s in ($svcD.TopService | Select-Object -First 15)) {
                [void]$sb.Append('<tr><td>' + (HtmlEnc $s.Display) + '</td><td class="num">' + $s.Pid + '</td><td class="mono">' + (HtmlEnc $s.Proc) + '</td><td class="num">' + $s.MemMB + ' MB</td></tr>')
            }
            [void]$sb.Append('</tbody></table>')
        }
        [void]$sb.Append('</div>')

        # 事件日志
        if (-not $SkipEvents) {
            [void]$sb.Append('<div class="card"><h2>系统事件日志（近 ' + $evtD.Days + ' 天）</h2>')
            [void]$sb.Append('<div class="grid" style="margin-bottom:14px">')
            foreach ($lg in $evtD.Logs) {
                $cnt = 0
                if ($evtD.Total.Contains($lg)) { $cnt = $evtD.Total[$lg] }
                [void]$sb.Append('<div class="metric"><p class="k">' + (HtmlEnc $lg) + ' 错误+严重</p><p class="v">' + $cnt + '</p></div>')
            }
            [void]$sb.Append('<div class="metric"><p class="k">异常关机/蓝屏</p><p class="v">' + $evtD.Abnormal.Count + '</p></div>')
            [void]$sb.Append('</div>')
            if ($evtD.TopProvider.Count -gt 0) {
                [void]$sb.Append('<h3>错误来源 Top ' + $evtD.TopProvider.Count + '</h3><table><thead><tr><th>来源</th><th class="num">条数</th></tr></thead><tbody>')
                foreach ($tp in $evtD.TopProvider) {
                    [void]$sb.Append('<tr><td class="mono">' + (HtmlEnc $tp.Provider) + '</td><td class="num">' + $tp.Count + '</td></tr>')
                }
                [void]$sb.Append('</tbody></table>')
            }
            if ($evtD.Critical.Count -gt 0) {
                [void]$sb.Append('<h3>严重级别事件（最近 ' + $evtD.Critical.Count + ' 条）</h3><table><thead><tr><th style="width:150px">时间</th><th style="width:220px">来源</th><th>内容</th></tr></thead><tbody>')
                foreach ($c in $evtD.Critical) {
                    [void]$sb.Append('<tr><td class="muted">' + (HtmlEnc $c.Time) + '</td><td class="mono">' + (HtmlEnc $c.Provider) + ' [' + $c.Id + ']</td><td class="muted">' + (HtmlEnc $c.Message) + '</td></tr>')
                }
                [void]$sb.Append('</tbody></table>')
            }
            [void]$sb.Append('</div>')
        }

        # ============================================================ 疑难问题专项
        [void]$sb.Append('<div class="card"><h2>疑难问题专项：过热 / 蓝屏 / 睡眠唤醒</h2>')
        [void]$sb.Append('<div class="note">这三类问题现场不留痕，用户只能描述「它就黑了」「睡着就不醒了」。本节思路是先固定现场证据（传感器读数、转储文件、事件序列），再按时间轴找共同点。所有结论均标注了证据来源，可直接引用到工单。</div>')

        # --- 1 过热
        [void]$sb.Append('<h3>一、过热与散热</h3><table><tbody>')
        $tzTxt = '未取到'
        if ($thermD.Zones.Count -gt 0) { $tzTxt = (($thermD.Zones | ForEach-Object { $_.Zone + ' ' + $_.PeakC + '°C' }) -join '；') }
        $thRows = @(
            @('温度传感器', $(if ($thermD.SensorAvailable) { '可用（' + $thermD.SensorSource + '）' } else { '该机型 ACPI 未向操作系统暴露温度传感器' })),
            @('温度峰值', $(if ($thermD.SensorAvailable) { '' + $thermD.MaxTempC + ' °C' } else { '—' })),
            @('各热区峰值', $tzTxt),
            @('采样窗口', ('' + $ThermalSeconds + ' 秒，窗口内 CPU 负载 均 ' + $thermD.LoadAvg + '% / 峰 ' + $thermD.LoadMax + '%')),
            @('处理器主频', $(if ($thermD.MaxClockMHz -gt 0) { '' + $thermD.CurClockMHz + ' / ' + $thermD.MaxClockMHz + ' MHz（' + $thermD.ClockPct + '%）' } else { '—' })),
            @('散热策略', $(if ($thermD.CoolingPolicy) { $thermD.CoolingPolicy } else { '未取到' })),
            @('固件限速事件', ('' + $thermD.ThrottleCount + ' 次（近 ' + $fgDays + ' 天，来源 Kernel-Processor-Power 37/38/39）')),
            @('风扇', $(if ($thermD.Fans.Count -gt 0) { (($thermD.Fans | ForEach-Object { $_.Name + ' 状态 ' + $_.Status }) -join '；') } else { '该机型未通过 WMI 暴露风扇信息（常见，需用厂商工具或 BIOS 查看）' }))
        )
        foreach ($b in $thermD.Battery) {
            $thRows += , @('电池健康', ('设计 ' + $b.DesignMWh + ' mWh / 满充 ' + $b.FullMWh + ' mWh，损耗 ' + $b.WearPct + '%' + $(if ($b.Cycles -ge 0) { '，循环 ' + $b.Cycles + ' 次' } else { '' }) + '，电芯 ' + $b.Chemistry))
        }
        foreach ($r in $thRows) { [void]$sb.Append('<tr><td style="width:130px" class="muted">' + (HtmlEnc $r[0]) + '</td><td>' + (HtmlEnc $r[1]) + '</td></tr>') }
        [void]$sb.Append('</tbody></table>')
        [void]$sb.Append('<div class="note" style="margin-top:12px">判读要点：空闲时主频降到 30% 以下是正常的节能行为，不构成故障；只有同时出现「固件限速事件」或「温度 ≥ 85°C」时才判定为过热降频。散热策略为「被动」时系统会优先降频而不是加速风扇，高负载下体感会明显变慢。</div>')
        if ($thermD.ThrottleEvents.Count -gt 0) {
            [void]$sb.Append('<h3>固件限速事件明细</h3><table><thead><tr><th style="width:110px">时间</th><th style="width:60px">ID</th><th>内容</th></tr></thead><tbody>')
            foreach ($t in ($thermD.ThrottleEvents | Select-Object -First 15)) {
                [void]$sb.Append('<tr><td class="muted tl">' + (HtmlEnc $t.Time) + '</td><td class="num">' + $t.Id + '</td><td class="muted">' + (HtmlEnc $t.Message) + '</td></tr>')
            }
            [void]$sb.Append('</tbody></table>')
        }

        # --- 2 蓝屏
        [void]$sb.Append('<h3>二、蓝屏与内核崩溃取证</h3><div class="grid" style="margin-bottom:12px">')
        [void]$sb.Append('<div class="metric"><p class="k">崩溃次数(去重)</p><p class="v">' + $bsodD.CrashIncidents + '</p></div>')
        [void]$sb.Append('<div class="metric"><p class="k">崩溃转储文件</p><p class="v">' + $bsodD.DumpCount + '</p></div>')
        [void]$sb.Append('<div class="metric"><p class="k">蓝屏事件(1001)</p><p class="v">' + $bsodD.BugCheckEvents.Count + '</p></div>')
        [void]$sb.Append('<div class="metric"><p class="k">内核报告(LiveKernel)</p><p class="v">' + $bsodD.LiveKernelReports + '</p></div>')
        [void]$sb.Append('<div class="metric"><p class="k">WHEA 硬件错误</p><p class="v">' + $bsodD.Whea.Count + '</p></div>')
        [void]$sb.Append('<div class="metric"><p class="k">显卡超时 TDR</p><p class="v">' + $bsodD.Tdr.Count + '</p></div>')
        [void]$sb.Append('<div class="metric"><p class="k">最近崩溃</p><p class="v" style="font-size:15px">' + $(if ($bsodD.LastCrashTime) { (HtmlEnc $bsodD.LastCrashTime) } else { '无' }) + '</p></div>')
        [void]$sb.Append('</div>')
        if ($bsodD.LastBugCheck) {
            [void]$sb.Append('<div class="note">最近蓝屏代码 <strong>' + (HtmlEnc $bsodD.LastBugCheck) + '</strong>' + $(if ($bsodD.LastBugCheckText) { ' —— ' + (HtmlEnc $bsodD.LastBugCheckText) } else { '' }) + '</div>')
        }
        if ($bsodD.Dumps.Count -gt 0) {
            [void]$sb.Append('<h3>转储文件明细</h3><table><thead><tr><th style="width:130px">生成时间</th><th>文件</th><th class="num">大小</th><th style="width:100px">蓝屏代码</th><th>含义 / 嫌疑驱动</th></tr></thead><tbody>')
            foreach ($d in $bsodD.Dumps) {
                $mean = ''
                if ($d.BugCheckText) { $mean += (HtmlEnc $d.BugCheckText) }
                if ($d.Suspects.Count -gt 0) {
                    $mean += '<div class="mono" style="margin-top:4px">嫌疑驱动（按崩溃栈出现频次）：' + (HtmlEnc (($d.Suspects | ForEach-Object { $_.Name + ' ×' + $_.Hits }) -join ', ')) + '</div>'
                }
                if ($d.Error) { $mean += '<div class="muted">' + (HtmlEnc $d.Error) + '</div>' }
                if (-not $mean) { $mean = '<span class="muted">—</span>' }
                [void]$sb.Append('<tr><td class="muted tl">' + (HtmlEnc $d.Time) + '</td><td class="mono">' + (HtmlEnc $d.File) + '</td><td class="num">' + $d.SizeMB + ' MB</td><td class="mono">' + (HtmlEnc $d.BugCheckHex) + '</td><td>' + $mean + '</td></tr>')
            }
            [void]$sb.Append('</tbody></table>')
            $anySuspect = $false
            foreach ($d in $bsodD.Dumps) { if ($d.Suspects.Count -gt 0) { $anySuspect = $true } }
            if (-not $anySuspect) {
                [void]$sb.Append('<div class="note" style="margin-top:10px">未能从转储文件中提取出明确的嫌疑驱动（小内存转储只保留关键内存页，字符串频次分析可能取不到有效线索）。要得到准确结论，请用 WinDbg 打开该转储文件并执行 <span class="mono">!analyze -v</span>，输出中的 MODULE_NAME / IMAGE_NAME 即为责任驱动。手册「蓝屏」一节有完整步骤。</div>')
            }
        } else {
            [void]$sb.Append('<p class="muted">未发现崩溃转储文件。若用户明确反馈过蓝屏，检查是否已被清理工具删除，或系统未启用「小内存转储」记录。</p>')
        }
        if ($bsodD.Timeline.Count -gt 0) {
            [void]$sb.Append('<h3>崩溃时间轴（转储 + 蓝屏事件 + 异常关机合并）</h3><table><thead><tr><th style="width:150px">时间</th><th style="width:110px">类型</th><th style="width:100px">代码</th><th>详情</th></tr></thead><tbody>')
            foreach ($t in $bsodD.Timeline) {
                [void]$sb.Append('<tr><td class="muted tl">' + (HtmlEnc $t.Time) + '</td><td>' + (HtmlEnc $t.Type) + '</td><td class="mono">' + (HtmlEnc $t.Code) + '</td><td class="muted">' + (HtmlEnc $t.Detail) + '</td></tr>')
            }
            [void]$sb.Append('</tbody></table>')
            [void]$sb.Append('<div class="note" style="margin-top:10px">用法：把崩溃时间与该机的驱动更新、补丁安装时间对照。若崩溃集中出现在某次更新之后，该更新即是首要嫌疑；若时间点随机分布且伴随 WHEA 事件，则指向硬件（内存/供电/散热）。</div>')
        }
        if ($bsodD.Whea.Count -gt 0) {
            [void]$sb.Append('<h3>WHEA 硬件错误</h3><table><thead><tr><th style="width:110px">时间</th><th style="width:60px">ID</th><th style="width:80px">级别</th><th>内容</th></tr></thead><tbody>')
            foreach ($w in ($bsodD.Whea | Select-Object -First 15)) {
                [void]$sb.Append('<tr><td class="muted tl">' + (HtmlEnc $w.Time) + '</td><td class="num">' + $w.Id + '</td><td class="muted">' + (HtmlEnc $w.Level) + '</td><td class="muted">' + (HtmlEnc $w.Message) + '</td></tr>')
            }
            [void]$sb.Append('</tbody></table>')
        }
        if ($bsodD.Tdr.Count -gt 0) {
            [void]$sb.Append('<h3>显卡驱动超时（TDR）</h3><table><thead><tr><th style="width:110px">时间</th><th style="width:60px">ID</th><th>内容</th></tr></thead><tbody>')
            foreach ($t in ($bsodD.Tdr | Select-Object -First 15)) {
                [void]$sb.Append('<tr><td class="muted tl">' + (HtmlEnc $t.Time) + '</td><td class="num">' + $t.Id + '</td><td class="muted">' + (HtmlEnc $t.Message) + '</td></tr>')
            }
            [void]$sb.Append('</tbody></table>')
        }
        if (-not $NoDump -and $bsodD.Dumps.Count -eq 0 -and $bsodD.BugCheckEvents.Count -eq 0 -and $bsodD.Whea.Count -eq 0 -and $bsodD.Tdr.Count -eq 0) {
            [void]$sb.Append('<p class="muted">近 ' + $bsodD.Days + ' 天无任何崩溃、硬件错误或显卡超时记录。</p>')
        }

        # --- 3 睡眠唤醒
        [void]$sb.Append('<h3>三、睡眠 / 休眠 / 唤醒取证</h3>')
        [void]$sb.Append('<table><tbody>')
        $blkBits = @()
        if ($pwrD.S0Blocked) { $blkBits += 'S0 新式待机' }
        if ($pwrD.S3Blocked) { $blkBits += 'S3' }
        if ($pwrD.S1S2Blocked) { $blkBits += 'S1/S2' }
        if ($pwrD.HybridBlocked) { $blkBits += '混合睡眠' }
        if ($pwrD.FastStartupBlocked) { $blkBits += '快速启动' }
        if ($pwrD.HibernateBlocked) { $blkBits += '休眠' }
        $blkTxt = $(if ($blkBits.Count -gt 0) { ($blkBits -join '、') } else { '无' })
        $pwRows = @(
            @('睡眠能力', $(if ($pwrD.ModernStandby) { 'S0 新式待机（Modern Standby）' } elseif ($pwrD.S3Supported) { 'S3 传统待机' } else { '未识别' }) + $(if ($pwrD.HibernateSupported) { ' / 支持休眠' } else { ' / 不支持休眠或已禁用' })),
            @('睡眠 / 唤醒次数', ('' + $pwrD.SleepCount + ' 次 / ' + $pwrD.WakeCount + ' 次（近 ' + $fgDays + ' 天）')),
            @('唤醒失败', ('' + $pwrD.WakeFailCount + ' 次')),
            @('固件恢复失败', ('' + $pwrD.FirmwareResumeFail.Count + ' 次')),
            @('异常掉电（Kernel-Power 41）', ('' + $pwrD.UnplannedShutdown + ' 次' + $(if ($pwrD.CrashReboot -gt 0) { '，其中蓝屏后自动重启 ' + $pwrD.CrashReboot + ' 次' } else { '' }))),
            @('快速启动', $(if ($pwrD.FastStartupOk) { $(if ($pwrD.FastStartup -eq 1) { '已启用（休眠镜像恢复，是唤醒异常的高发环节）' } else { '已关闭' }) } else { '未取到（需管理员权限）' })),
            @('休眠文件 hiberfil.sys', $(if ($pwrD.HiberFileGB -gt 0) { '' + $pwrD.HiberFileGB + ' GB' } else { '不存在（休眠已关闭）' })),
            @('不可用的睡眠状态', $blkTxt),
            @('允许唤醒的设备', $(if ($pwrD.WakeArmed) { $pwrD.WakeArmed } else { '未取到' })),
            @('阻止睡眠的程序', $(if ($pwrD.RequestBlockers -gt 0) { '' + $pwrD.RequestBlockers + ' 个' } else { '无' }))
        )
        foreach ($r in $pwRows) { [void]$sb.Append('<tr><td style="width:180px" class="muted">' + (HtmlEnc $r[0]) + '</td><td>' + (HtmlEnc $r[1]) + '</td></tr>') }
        [void]$sb.Append('</tbody></table>')

        if ($pwrD.WakeFailEvents.Count -gt 0) {
            [void]$sb.Append('<h3>唤醒失败明细</h3><table><thead><tr><th style="width:130px">时间</th><th style="width:200px">现象</th><th>证据</th></tr></thead><tbody>')
            foreach ($f in $pwrD.WakeFailEvents) {
                [void]$sb.Append('<tr><td class="muted tl">' + (HtmlEnc $f.Time) + '</td><td>' + (HtmlEnc $f.Type) + '</td><td class="muted">' + (HtmlEnc $f.Evidence) + '</td></tr>')
            }
            [void]$sb.Append('</tbody></table>')
            [void]$sb.Append('<div class="note" style="margin-top:10px">判定逻辑：事件 42（进入睡眠）之后若没有 107（恢复正常唤醒），而出现 41（非正常关机）或 130-135（固件恢复失败），即说明机器「睡了没醒」。这是「休眠后无法启动」最可靠的证据链，且能直接区分责任方 —— 固件恢复失败指向 BIOS/驱动，41 指向供电或驱动，设备错误码 43 指向具体设备驱动。</div>')
        }
        if ($pwrD.WakeHistory.Count -gt 0) {
            [void]$sb.Append('<h3>唤醒源记录（最近 ' + $pwrD.WakeHistory.Count + ' 次）</h3><table><thead><tr><th style="width:110px">唤醒时间</th><th style="width:220px">唤醒源</th><th>详情</th></tr></thead><tbody>')
            foreach ($w in ($pwrD.WakeHistory | Select-Object -First 12)) {
                [void]$sb.Append('<tr><td class="muted tl">' + (HtmlEnc $w.Time) + '</td><td class="mono">' + (HtmlEnc $w.WakeSource) + '</td><td class="muted">' + (HtmlEnc $w.Message) + '</td></tr>')
            }
            [void]$sb.Append('</tbody></table>')
            [void]$sb.Append('<div class="note" style="margin-top:10px">若出现「无人操作却频繁自动唤醒」，对照上表的唤醒源，用 <span class="mono">powercfg /devicedisablewake "设备名"</span> 取消该设备的唤醒权限。</div>')
        }
        if ($pwrD.RequestBlockers -gt 0 -and $pwrD.BlockerList.Count -gt 0) {
            [void]$sb.Append('<h3>正在阻止系统睡眠的程序</h3><table><thead><tr><th>请求类型 / 进程</th></tr></thead><tbody>')
            foreach ($b in $pwrD.BlockerList) {
                [void]$sb.Append('<tr><td class="mono">' + (HtmlEnc $b) + '</td></tr>')
            }
            [void]$sb.Append('</tbody></table>')
        }
        $rawPwr = ''
        if ($pwrD.PowerCfgA) { $rawPwr += "powercfg /a`n" + $pwrD.PowerCfgA + "`n`n" }
        if ($pwrD.LastWake) { $rawPwr += "powercfg /lastwake`n" + $pwrD.LastWake + "`n`n" }
        if ($pwrD.Requests) { $rawPwr += "powercfg /requests`n" + $pwrD.Requests }
        if ($rawPwr) {
            [void]$sb.Append('<details><summary>展开原始电源配置输出（powercfg /a、/lastwake、/requests）</summary><div class="pre">' + (HtmlEnc $rawPwr) + '</div></details>')
        }

        # --- 4 设备与驱动
        [void]$sb.Append('<h3>四、设备与驱动</h3>')
        if ($devD.BiosVersion) {
            [void]$sb.Append('<div class="note">BIOS：' + (HtmlEnc $devD.BiosVendor) + ' ' + (HtmlEnc $devD.BiosVersion) + $(if ($devD.BiosDate) { '　发布日期 ' + (HtmlEnc ('' + $devD.BiosDate).Substring(0, [math]::Min(10, ('' + $devD.BiosDate).Length))) } else { '' }) + $(if ($devD.BiosAgeDays -ge 0) { '　（距今约 ' + [math]::Round($devD.BiosAgeDays / 365.0, 1) + ' 年）' } else { '' }) + '</div>')
        }
        if ($devD.ProblemCount -gt 0) {
            [void]$sb.Append('<h4 style="font-size:13px;margin:14px 0 8px">异常设备（设备管理器中带黄色感叹号）</h4>')
            [void]$sb.Append('<table><thead><tr><th>设备</th><th style="width:70px">类别</th><th style="width:70px">错误码</th><th>含义与处置</th></tr></thead><tbody>')
            foreach ($p in $devD.Problem) {
                [void]$sb.Append('<tr><td>' + (HtmlEnc $p.Name) + '<div class="mono">' + (HtmlEnc $p.DeviceId) + '</div></td><td class="muted">' + (HtmlEnc $p.Class) + '</td><td class="num">' + $p.Code + '</td><td class="muted">' + (HtmlEnc $p.Meaning) + '</td></tr>')
            }
            [void]$sb.Append('</tbody></table>')
        } else {
            [void]$sb.Append('<p class="muted">设备管理器中无异常设备。</p>')
        }
        if ($devD.Display.Count -gt 0) {
            [void]$sb.Append('<h4 style="font-size:13px;margin:14px 0 8px">显示适配器驱动</h4><table><thead><tr><th>设备</th><th>驱动版本</th><th>驱动日期</th></tr></thead><tbody>')
            foreach ($v in $devD.Display) {
                [void]$sb.Append('<tr><td>' + (HtmlEnc $v.Name) + '</td><td class="mono">' + (HtmlEnc $v.Driver) + '</td><td class="muted">' + (HtmlEnc ('' + $v.Date)) + '</td></tr>')
            }
            [void]$sb.Append('</tbody></table>')
        }
        if ($bsodD.RecentDrivers.Count -gt 0) {
            [void]$sb.Append('<h4 style="font-size:13px;margin:14px 0 8px">近 ' + $bsodD.DriverDays + ' 天驱动变更（故障关联的首要线索）</h4>')
            [void]$sb.Append('<table><thead><tr><th style="width:90px">日期</th><th>设备</th><th style="width:150px">驱动版本</th><th style="width:140px">提供商</th></tr></thead><tbody>')
            foreach ($r in ($bsodD.RecentDrivers | Select-Object -First 15)) {
                [void]$sb.Append('<tr><td class="muted tl">' + (HtmlEnc $r.Date) + '</td><td>' + (HtmlEnc $r.Name) + '</td><td class="mono">' + (HtmlEnc $r.Version) + '</td><td class="muted">' + (HtmlEnc $r.Vendor) + '</td></tr>')
            }
            [void]$sb.Append('</tbody></table>')
        }
        [void]$sb.Append('</div>')

        # 网络
        [void]$sb.Append('<div class="card"><h2>网络</h2><table><thead><tr><th>适配器</th><th>状态</th><th>速率</th><th>MAC</th></tr></thead><tbody>')
        foreach ($a in $netD.Adapters) {
            $stLv = '注意'
            if (('' + $a.Status) -eq 'Up') { $stLv = '正常' }
            [void]$sb.Append('<tr><td>' + (HtmlEnc $a.Name) + '<div class="muted" style="font-size:12px">' + (HtmlEnc $a.Desc) + '</div></td>')
            [void]$sb.Append('<td><span class="pill" style="background:' + $Script:LevelBg[$stLv] + ';color:' + $Script:LevelColor[$stLv] + '">' + (HtmlEnc $a.Status) + '</span></td>')
            [void]$sb.Append('<td class="muted">' + (HtmlEnc $a.LinkMbps) + '</td><td class="mono">' + (HtmlEnc $a.Mac) + '</td></tr>')
        }
        [void]$sb.Append('</tbody></table>')
        if ($netD.IpConfig.Count -gt 0) {
            [void]$sb.Append('<h3>IP 配置</h3><table><thead><tr><th>适配器</th><th>IP</th><th>网关</th><th>DNS</th></tr></thead><tbody>')
            foreach ($c in $netD.IpConfig) {
                [void]$sb.Append('<tr><td class="muted">' + (HtmlEnc $c.Desc) + '</td><td class="mono">' + (HtmlEnc $c.Ip) + '</td><td class="mono">' + (HtmlEnc $c.Gw) + '</td><td class="mono">' + (HtmlEnc $c.Dns) + '</td></tr>')
            }
            [void]$sb.Append('</tbody></table>')
        }
        [void]$sb.Append('</div>')

        # 补丁
        [void]$sb.Append('<div class="card"><h2>补丁与电源</h2>')
        [void]$sb.Append('<div class="note">待重启项：' + $(if ($miscD.PendingReboot.Count -gt 0) { (HtmlEnc (($miscD.PendingReboot) -join '；')) } else { '无' }) + '</div>')
        if ($miscD.Hotfix.Count -gt 0) {
            [void]$sb.Append('<h3>最近安装的补丁</h3><table><thead><tr><th>补丁号</th><th>说明</th><th>安装日期</th></tr></thead><tbody>')
            foreach ($h in $miscD.Hotfix) {
                [void]$sb.Append('<tr><td class="mono">' + (HtmlEnc $h.Id) + '</td><td class="muted">' + (HtmlEnc $h.Desc) + '</td><td class="muted">' + (HtmlEnc $h.Installed) + '</td></tr>')
            }
            [void]$sb.Append('</tbody></table>')
        }
        [void]$sb.Append('</div>')

        # footer
        [void]$sb.Append('<footer>')
        [void]$sb.Append('本报告由系统检测采集器获取（v' + $Script:ToolVersion + '）<br>')
        [void]$sb.Append('全程只读采集，未修改目标机任何设置、未安装或卸载任何软件<br>')
        [void]$sb.Append('生成时间 ' + (Get-Date).ToString('yyyy-MM-dd HH:mm:ss') + ' &nbsp;·&nbsp; 采集耗时 ' + $elapsed + ' 秒')
        if (-not $Script:IsAdmin) { [void]$sb.Append('<br><strong>注意：本次以普通用户权限运行，部分数据可能不完整，建议以管理员身份重新采集</strong>') }
        [void]$sb.Append('</footer>')

        [void]$sb.Append('</div></body></html>')

        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($htmlPath, $sb.ToString(), $utf8NoBom)
        Write-Host ('HTML 报告已生成 : ' + $htmlPath) -ForegroundColor Green
    } catch { Write-Host ('HTML 导出失败: ' + $_.Exception.Message) -ForegroundColor Red }
}

Write-Host ''
Write-Host ('采集完成，总耗时 ' + $elapsed + ' 秒。') -ForegroundColor Green
