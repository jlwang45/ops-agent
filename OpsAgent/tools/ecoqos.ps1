# ecoqos.ps1 - put processes into Windows Efficiency Mode (EcoQoS) or restore them.
#
# Usage (run through OpsAgent run_write_command so the user confirms it):
#   ecoqos.ps1 -Name ekrn,ekrnEpfw -On      enable efficiency mode (lower CPU/IO priority)
#   ecoqos.ps1 -Name ekrn -Off              restore normal scheduling
#   ecoqos.ps1 -Name ekrn -List             show current EcoQoS state
#   ecoqos.ps1 -Id 1234,5678 -On            same, by process id
#
# Notes:
#   - Efficiency Mode = SetProcessInformation(ProcessPowerThrottling) with
#     PROCESS_POWER_THROTTLING_EXECUTION_SPEED; effective on Windows 11,
#     API exists since Windows 8.1.
#   - Matching by name affects every instance of that image name.
#   - Protected / PPL processes (some security services) may reject access (win32=5)
#     even when elevated; the result is reported per process.
#   - ASCII output only, so it is safe under any console code page.

param(
    [string]$Name = '',
    [string]$Id = '',
    [switch]$On,
    [switch]$Off,
    [switch]$List
)

$ErrorActionPreference = 'Stop'

if (-not ($On -or $Off -or $List)) {
    Write-Output 'Usage: ecoqos.ps1 -Name <proc[,proc]> [-On|-Off|-List]  |  -Id <pid[,pid]> [-On|-Off|-List]'
    exit 2
}
if (($On -and $Off) -or ($List -and ($On -or $Off))) {
    Write-Output 'ERROR: choose exactly one of -On / -Off / -List'
    exit 2
}

$code = @"
using System;
using System.Runtime.InteropServices;

public static class EcoQoS
{
    [StructLayout(LayoutKind.Sequential)]
    public struct State
    {
        public uint Version;
        public uint ControlMask;
        public uint StateMask;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetProcessInformation(IntPtr h, int cls, ref State info, int len);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetProcessInformation(IntPtr h, int cls, ref State info, int len);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr h);

    // returns 1 ok, 0 call failed (err = win32), -1 open failed (err = win32)
    public static int Set(int pid, bool on, out int err)
    {
        err = 0;
        IntPtr h = OpenProcess(0x0200 | 0x1000, false, pid);
        if (h == IntPtr.Zero) { err = Marshal.GetLastWin32Error(); return -1; }
        try
        {
            State st = new State();
            st.Version = 1;
            st.ControlMask = 1;               // PROCESS_POWER_THROTTLING_EXECUTION_SPEED
            st.StateMask = on ? 1u : 0u;
            if (!SetProcessInformation(h, 4, ref st, Marshal.SizeOf(typeof(State))))
            {
                err = Marshal.GetLastWin32Error();
                return 0;
            }
            return 1;
        }
        finally { CloseHandle(h); }
    }

    // returns 1 ok (state: 1 = EcoQoS on, 0 = off), 0 call failed, -1 open failed
    public static int Get(int pid, out int state, out int err)
    {
        state = -1; err = 0;
        IntPtr h = OpenProcess(0x1000, false, pid);
        if (h == IntPtr.Zero) { err = Marshal.GetLastWin32Error(); return -1; }
        try
        {
            State st = new State();
            st.Version = 1;
            st.ControlMask = 1;
            st.StateMask = 0;
            if (!GetProcessInformation(h, 4, ref st, Marshal.SizeOf(typeof(State))))
            {
                err = Marshal.GetLastWin32Error();
                return 0;
            }
            state = (st.StateMask & 1u) != 0 ? 1 : 0;
            return 1;
        }
        finally { CloseHandle(h); }
    }
}
"@

try {
    Add-Type -TypeDefinition $code -Language CSharp | Out-Null
} catch {
    Write-Output ('FAIL  Add-Type: ' + $_.Exception.Message)
    exit 1
}

$targets = New-Object System.Collections.ArrayList
$names = @()
if ($Name) { $names = @($Name -split '[,;\s]+' | Where-Object { $_ }) }
foreach ($n in $names) {
    $pn = $n -replace '(?i)\.exe$', ''
    $ps = Get-Process -Name $pn -ErrorAction SilentlyContinue
    if ($ps) {
        foreach ($p in $ps) { [void]$targets.Add($p) }
    } else {
        Write-Output ('MISS  name=' + $pn + ' (no running process)')
    }
}

$ids = @()
if ($Id) { $ids = @($Id -split '[,;\s]+' | Where-Object { $_ }) }
foreach ($s in $ids) {
    $num = 0
    if ([int]::TryParse($s, [ref]$num)) {
        $p = Get-Process -Id $num -ErrorAction SilentlyContinue
        if ($p) { [void]$targets.Add($p) }
        else { Write-Output ('MISS  pid=' + $num + ' (no running process)') }
    } else {
        Write-Output ('SKIP  bad pid: ' + $s)
    }
}

if ($targets.Count -eq 0) {
    Write-Output 'No matching process. Nothing changed.'
    exit 1
}

$uniq = @($targets | Sort-Object Id -Unique)
$elevated = $false
try {
    $idn = [Security.Principal.WindowsIdentity]::GetCurrent()
    $pr = New-Object Security.Principal.WindowsPrincipal($idn)
    $elevated = $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} catch { }

$action = if ($List) { 'list' } elseif ($On) { 'on' } else { 'off' }
Write-Output ('EcoQoS helper  elevated=' + $elevated + '  matched=' + $uniq.Count + '  action=' + $action)

$okn = 0
$badn = 0
foreach ($p in $uniq) {
    $pname = $p.ProcessName
    $err = 0
    if ($List) {
        $st = -1
        $rc = [EcoQoS]::Get($p.Id, [ref]$st, [ref]$err)
        if ($rc -eq 1) {
            $txt = if ($st -eq 1) { 'On' } else { 'Off' }
            Write-Output ('OK    pid=' + $p.Id + ' name=' + $pname + ' ecoqos=' + $txt)
            $okn++
        } else {
            $msg = ''
            try { $msg = (New-Object System.ComponentModel.Win32Exception($err)).Message } catch { $msg = 'error' }
            Write-Output ('FAIL  pid=' + $p.Id + ' name=' + $pname + ' rc=' + $rc + ' win32=' + $err + ' ' + $msg)
            $badn++
        }
    } else {
        $rc = [EcoQoS]::Set($p.Id, [bool]$On, [ref]$err)
        if ($rc -eq 1) {
            $txt = if ($On) { 'On' } else { 'Off' }
            Write-Output ('OK    pid=' + $p.Id + ' name=' + $pname + ' ecoqos=' + $txt)
            $okn++
        } else {
            $msg = ''
            try { $msg = (New-Object System.ComponentModel.Win32Exception($err)).Message } catch { $msg = 'error' }
            Write-Output ('FAIL  pid=' + $p.Id + ' name=' + $pname + ' rc=' + $rc + ' win32=' + $err + ' ' + $msg)
            $badn++
        }
    }
}
Write-Output ('SUMMARY ok=' + $okn + ' fail=' + $badn)
if ($badn -gt 0) { exit 1 } else { exit 0 }
