# ============================================================
#  Ask-AI.ps1 —— 把 DiagKit 的 AI 分析简报发给大模型，实时出结论
#
#  用法：
#    Ask-AI.ps1                     自动取 Reports 里最新一份 AI-BRIEF_*.md
#    Ask-AI.ps1 -BriefPath <路径>   指定简报
#    Ask-AI.ps1 -Full               同时附上全量 JSON（内容多，仅疑难时用）
#
#  配置：本脚本同目录放一个 ai-config.txt，三行：
#    endpoint=https://api.xxx.com/v1        （OpenAI 兼容接口，不带 /chat/completions）
#    model=模型名
#    apikey=sk-xxxx
#  不配置则打印设置说明。默认关闭，不配 key 不会发任何数据。
# ============================================================
param(
    [string] $BriefPath,
    [string] $JsonPath,
    [switch] $Full
)

$ErrorActionPreference = 'Stop'
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

function Write-Msg($t, $color) { Write-Host $t -ForegroundColor $color }

# --- 读配置
$cfgPath = Join-Path $ScriptDir 'ai-config.txt'
if (-not (Test-Path -LiteralPath $cfgPath)) {
    Write-Msg '未找到 ai-config.txt，Ask-AI 尚未启用。' 'Yellow'
    Write-Msg '在脚本同目录创建 ai-config.txt，内容三行：' 'Gray'
    Write-Msg '  endpoint=https://你的OpenAI兼容接口地址/v1' 'Gray'
    Write-Msg '  model=模型名称' 'Gray'
    Write-Msg '  apikey=你的密钥' 'Gray'
    Write-Msg '注意：配置后，简报内容（进程/服务清单等）会发送给该接口指向的服务方，请确认符合公司数据出境/外发规定。' 'Yellow'
    exit 1
}
$endpoint = ''; $model = ''; $apikey = ''
foreach ($line in (Get-Content -LiteralPath $cfgPath -Encoding UTF8)) {
    $t = $line.Trim()
    if ($t -match '^endpoint\s*=\s*(.+)$') { $endpoint = $Matches[1].Trim() }
    elseif ($t -match '^model\s*=\s*(.+)$') { $model = $Matches[1].Trim() }
    elseif ($t -match '^apikey\s*=\s*(.+)$') { $apikey = $Matches[1].Trim() }
}
if (-not $endpoint -or -not $model -or -not $apikey) {
    Write-Msg 'ai-config.txt 不完整，需要 endpoint / model / apikey 三项。' 'Red'
    exit 1
}

# --- 找简报
if (-not $BriefPath) {
    $rep = Join-Path $ScriptDir 'Reports'
    $latest = Get-ChildItem -LiteralPath $rep -Filter 'AI-BRIEF_*.md' -ErrorAction SilentlyContinue |
              Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $latest) {
        Write-Msg ('Reports 目录里没有 AI-BRIEF 文件。请先运行 Run-Diag.cmd 生成体检报告。') 'Yellow'
        exit 1
    }
    $BriefPath = $latest.FullName
}
if (-not (Test-Path -LiteralPath $BriefPath)) {
    Write-Msg ('简报文件不存在：' + $BriefPath) 'Red'
    exit 1
}

$content = [System.IO.File]::ReadAllText($BriefPath, [System.Text.UTF8Encoding]::new($true))
if ($Full) {
    if (-not $JsonPath) {
        $latestJson = Get-ChildItem -LiteralPath (Split-Path -Parent $BriefPath) -Filter '*.json' -ErrorAction SilentlyContinue |
                      Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if ($latestJson) { $JsonPath = $latestJson.FullName }
    }
    if ($JsonPath -and (Test-Path -LiteralPath $JsonPath)) {
        $jtxt = [System.IO.File]::ReadAllText($JsonPath, [System.Text.UTF8Encoding]::new($true))
        if ($jtxt.Length -gt 120000) { $jtxt = $jtxt.Substring(0, 120000) + "`n...(JSON 过长已截断)" }
        $content += "`n`n## 附：全量 JSON（原文如下）`n----- JSON-START ----`n" + $jtxt + "`n----- JSON-END -----"
    }
}

# --- 请求
$url = $endpoint.TrimEnd('/')
if ($url -notmatch '/chat/completions$') { $url += '/chat/completions' }

$bodyObj = [ordered]@{
    model = $model
    messages = @(
        [ordered]@{ role = 'system'; content = '你是资深 Windows 运维工程师，负责分析员工电脑的体检数据。回答务实、给可执行动作，区分员工可自做与需 IT 报备的事项。' }
        [ordered]@{ role = 'user';   content = $content }
    )
    temperature = 0.2
}
$json = $bodyObj | ConvertTo-Json -Depth 6
$bytes = [System.Text.Encoding]::UTF8.GetBytes($json)

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
} catch { }

Write-Msg ('正在请求模型 ' + $model + ' ...（简报 ' + [math]::Round($bytes.Length/1KB,1) + ' KB）') 'Cyan'
try {
    $resp = Invoke-RestMethod -Uri $url -Method Post -ContentType 'application/json; charset=utf-8' `
             -Headers @{ Authorization = ('Bearer ' + $apikey) } -Body $bytes -TimeoutSec 180
    $answer = ''
    if ($resp.choices -and $resp.choices.Count -gt 0) { $answer = $resp.choices[0].message.content }
    if (-not $answer) { $answer = ($resp | ConvertTo-Json -Depth 5) }
    Write-Host ''
    Write-Host '================ AI 分析结果 ================' -ForegroundColor Green
    Write-Host $answer
    Write-Host '=============================================' -ForegroundColor Green

    # 结果同时落盘，方便留档
    $outPath = Join-Path (Split-Path -Parent $BriefPath) ('AI-ANSWER_' + (Get-Date -Format 'yyyyMMdd_HHmmss') + '.md')
    [System.IO.File]::WriteAllText($outPath, $answer, (New-Object System.Text.UTF8Encoding($true)))
    Write-Host ''
    Write-Msg ('结果已保存：' + $outPath) 'Gray'
} catch {
    Write-Msg ('请求失败：' + $_.Exception.Message) 'Red'
    if ($_.Exception.Response) {
        try {
            $sr = New-Object System.IO.StreamReader($_.Exception.Response.GetResponseStream())
            Write-Msg ('服务端返回：' + $sr.ReadToEnd()) 'Red'
        } catch { }
    }
    exit 1
}