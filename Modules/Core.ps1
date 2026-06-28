[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls11 -bor [Net.SecurityProtocolType]::Tls
[System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }
$global:SOFVersion = "5.1.0"
$global:SOStartTime = Get-Date
if (-not $global:SOBaseDir) { $global:SOBaseDir = if ($PSScriptRoot) { $PSScriptRoot } else { $pwd.ProviderPath } }
if (-not $global:SOConfig) { $global:SOConfig = @{} }
$global:SOTotalRequests = 0
$global:SOAllFindings = New-Object System.Collections.ArrayList
$global:SOCache = @{}
$global:SOCacheHit = 0
$global:SOMaxCacheSize = 500
$global:SOSeenFindings = @{}
$global:SOModuleStatus = @{}
$global:SODelayMs = 0
$global:SOThreadCount = 50
$global:SOFuzzLevel = "Aggressive"
$global:SOTorRunning = $false

function Write-TUISeparator {
    param([string]$Title = "", [ConsoleColor]$Color = "DarkGray")
    $w = $Host.UI.RawUI.WindowSize.Width - 1
    if ($w -gt 80) { $w = 80 }
    if ($Title -eq "") {
        Write-Host ("-" * $w) -ForegroundColor $Color
    } else {
        $d = $w - $Title.Length - 6
        $l = [Math]::Max(0, [Math]::Floor($d / 2))
        $r = [Math]::Max(0, $d - $l)
        Write-Host ("-" * $l + " [ " + $Title + " ] " + "-" * $r) -ForegroundColor $Color
    }
}

function Write-TUIBox {
    param([string[]]$Lines, [string]$Title = "", [ConsoleColor]$Color = "Cyan")
    $w = $Host.UI.RawUI.WindowSize.Width - 1
    if ($w -gt 78) { $w = 78 }
    $pad = $w - 4
    if ($Title -ne "") {
        Write-Host (".-" + $Title + "-" + "-" * ($pad - $Title.Length - 1) + ".") -ForegroundColor $Color
    } else {
        Write-Host ("." + "-" * $pad + ".") -ForegroundColor $Color
    }
    foreach ($line in $Lines) {
        $l = $line.Substring(0, [Math]::Min($line.Length, $pad))
        Write-Host ("| " + $l.PadRight($pad) + " |") -ForegroundColor $Color
    }
    Write-Host ("'" + "-" * $pad + "'") -ForegroundColor $Color
}

function Write-ProgressBar {
    param([int]$Current, [int]$Total, [int]$Width = 30, [string]$Label = "Progress")
    $pct = if ($Total -gt 0) { [Math]::Min(100, [Math]::Round($Current / $Total * 100)) } else { 0 }
    $filled = [Math]::Floor($Width * $pct / 100)
    $empty = $Width - $filled
    $bar = ("#" * $filled) + ("." * $empty)
    $ts = Get-Date -Format "HH:mm:ss"
    Write-Host ("[$ts] [$bar] " + $pct + "% " + $Label) -ForegroundColor Cyan
}

function Write-TUITable {
    param([string[]]$Headers, [array]$Rows, [ConsoleColor]$Color = "White")
    if ($Rows.Count -eq 0) { return }
    $cols = $Headers.Count
    $widths = @()
    for ($i = 0; $i -lt $cols; $i++) {
        $max = $Headers[$i].Length
        foreach ($row in $Rows) { $len = "$($row[$i])".Length; if ($len -gt $max) { $max = $len } }
        $widths += [Math]::Min($max + 2, 30)
    }
    $sep = "+" + (($widths | % { "-" * $_ }) -join "+") + "+"
    $top = "+" + (($widths | % { "-" * $_ }) -join "+") + "+"
    $bot = "+" + (($widths | % { "-" * $_ }) -join "+") + "+"
    $hdr = "|" + [string]::Join("|", (0..($cols-1) | % { $Headers[$_].PadLeft(($widths[$_] + $Headers[$_].Length)/2).PadRight($widths[$_]) })) + "|"
    Write-Host $top -ForegroundColor DarkCyan
    Write-Host $hdr -ForegroundColor $Color
    Write-Host $sep -ForegroundColor DarkCyan
    foreach ($row in $Rows) {
        $line = "|" + [string]::Join("|", (0..($cols-1) | % { "$($row[$_])".PadRight($widths[$_]) })) + "|"
        Write-Host $line -ForegroundColor $Color
    }
    Write-Host $bot -ForegroundColor DarkCyan
}

function Write-Banner {
    Write-Host ""
    Write-Host "  .--------------------------------------------------------------." -ForegroundColor Green
    Write-Host "  |   _____ _            _ _   _     ___  ____                    |" -ForegroundColor Green
    Write-Host "  |  / ____| |          | | | | |   / _ \/ ___|                   |" -ForegroundColor Green
    Write-Host "  | | (___ | |_ ___  ___| |_| | |  | | | \___ \                   |" -ForegroundColor Green
    Write-Host "  |  \___ \| __/ _ \/ __| __| | |  | | | |___) |                  |" -ForegroundColor Green
    Write-Host "  |  ____) | ||  __/ (__| |_| | |__| |_| / ___/                   |" -ForegroundColor Green
    Write-Host "  | |_____/ \__\___|\___|\__|_|_____\___/_/                       |" -ForegroundColor Green
    Write-Host "  |                                                               |" -ForegroundColor Green
    Write-Host "  |  v$global:SOFVersion - Security, Exploitation & Crypto Analytics Suite    |" -ForegroundColor Green
    Write-Host "  |  [ For authorized security testing only ]                     |" -ForegroundColor Green
    Write-Host "  '--------------------------------------------------------------'" -ForegroundColor Green
    Write-Host ""
}

function Write-Log {
    param([string]$Message, [ConsoleColor]$Color = "White", [string]$Prefix = "i")
    $ts = Get-Date -Format "HH:mm:ss"
    $icon = switch ($Prefix) {
        "+" { "[+]" } "-" { "[-]" } "!" { "[!]" } "*" { "[*]" } ">" { "[>]" }
        default { "[i]" }
    }
    $c = switch ($Prefix) {
        "+" { "Green" } "-" { "Red" } "!" { "Yellow" } "*" { "DarkGray" } ">" { "Magenta" }
        default { "Cyan" }
    }
    Write-Host "[$ts] " -NoNewline -ForegroundColor DarkGray
    Write-Host "$icon " -NoNewline -ForegroundColor $c
    Write-Host $Message -ForegroundColor $Color
}

function Add-Finding {
    param([string]$Type,[string]$Severity,[string]$Domain,[string]$Url,[string]$Finding,[string]$Detail,[string]$Recommendation,[string]$CveId="",[string]$CvssScore="",[int]$Confidence=80)
    if ([string]::IsNullOrEmpty($Domain)) { $Domain = "unknown" }
    $dk = "$Type|$Severity|$Url|$Finding"
    if ($global:SOSeenFindings.ContainsKey($dk)) { return $global:SOSeenFindings[$dk] }
    $o = [PSCustomObject][ordered]@{
        Type=$Type; Severity=$Severity; Domain=$Domain; Url=$Url; Finding=$Finding
        Detail=$Detail; Recommendation=$Recommendation; CveId=$CveId; CvssScore=$CvssScore
        Confidence=$Confidence; Timestamp=(Get-Date -Format "yyyy-MM-dd HH:mm:ss")
    }
    $global:SOAllFindings.Add($o) > $null
    $global:SOSeenFindings[$dk] = $o
    return $o
}

function Invoke-SafeRequest {
    param([string]$Uri,[string]$Method="GET",[hashtable]$Headers=@{},[string]$Body=$null,[int]$Timeout=8,[string]$ContentType=$null,[switch]$NoCache,[int]$Retries=2,[int]$MaximumRedirection=3)
    if ([string]::IsNullOrEmpty($Uri)) { return $null }
    $ck = "$Method|$Uri|$Body|$($Headers.Keys|Sort-Object|%{"$_=$($Headers[$_])"})"
    if (-not $NoCache -and $global:SOCache.ContainsKey($ck)) { $global:SOTotalRequests++; $global:SOCacheHit++; return $global:SOCache[$ck] }
    $global:SOTotalRequests++
    $ua = if ($Headers.ContainsKey("User-Agent")) { $Headers["User-Agent"] } else { "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Stealth-Ops/v5.1" }
    if ($global:SOTorRunning) {
        $curl = Get-Command 'curl.exe' -ErrorAction SilentlyContinue
        if ($curl) {
            $curlArgs = @('--socks5-hostname', '127.0.0.1:9050', '--max-time', "$Timeout", '-s', '-S', '-L', '-i')
            if ($Method -eq 'POST' -and $Body) { $curlArgs += '-d'; $curlArgs += $Body }
            $curlArgs += $Uri
            $raw = & $curl @curlArgs 2>$null
            if ($raw) {
                $parsed = [PSCustomObject]@{
                    StatusCode = if ($raw -match 'HTTP/[\d.]+\s+(\d+)') { [int]$Matches[1] } else { 0 }
                    Content    = if ($raw -match "(?:\r?\n){2}([\s\S]*)") { $Matches[1] } else { $raw }
                }
                if (-not $NoCache) {
                    if ($global:SOCache.Count -ge $global:SOMaxCacheSize) { $k = ($global:SOCache.Keys | Select-Object -First 1); $global:SOCache.Remove($k) }
                    $global:SOCache[$ck] = $parsed
                }
                return $parsed
            }
        }
    }
    $p = @{Uri=$Uri;Method=$Method;UseBasicParsing=$true;Headers=@{'User-Agent'=$ua};TimeoutSec=$Timeout;ErrorAction='SilentlyContinue';MaximumRedirection=$MaximumRedirection}
    if ($Headers.Count -gt 0) { foreach ($h in $Headers.Keys) { if ($h -ne 'User-Agent') { $p.Headers[$h] = $Headers[$h] } } }
    if ($Body) { $p.Body = $Body }
    if ($ContentType) { $p.ContentType = $ContentType }
    $result = $null
    for ($a = 0; $a -le $Retries; $a++) { $result = try { Invoke-WebRequest @p } catch { if ($_.Exception.Response) { $_.Exception.Response } else { $null } }; if ($result -or $a -ge $Retries) { break }; Start-Sleep -Milliseconds 200 }
    if ($result -and -not $NoCache) { if ($global:SOCache.Count -ge $global:SOMaxCacheSize) { $k = ($global:SOCache.Keys | Select-Object -First 1); $global:SOCache.Remove($k) }; $global:SOCache[$ck] = $result }
    return $result
}

function Test-Port {
    param([string]$Hostname,[int]$Port,[int]$TimeoutMs=2000)
    try { $c = New-Object System.Net.Sockets.TcpClient; $a = $c.BeginConnect($Hostname,$Port,$null,$null); $w = $a.AsyncWaitHandle.WaitOne($TimeoutMs,$false); if ($w -and $c.Connected) { $c.EndConnect($a)|Out-Null; $c.Close(); return $true }; $c.Close(); return $false } catch { return $false }
}

function Test-PortsBulk {
    param([string]$Hostname,[int[]]$Ports,[int]$TimeoutMs=600,[int]$Throttle=200)
    $open = New-Object System.Collections.ArrayList
    $sync = [System.Collections.Hashtable]::Synchronized(@{})
    $pool = [RunspaceFactory]::CreateRunspacePool(1,$Throttle); $pool.Open()
    $jobs = @(); $b = 0
    while ($b -lt $Ports.Count) {
        $bp = $Ports[$b..[Math]::Min($b+$Throttle-1,$Ports.Count-1)]; $b += $Throttle
        $ps = [PowerShell]::Create(); $ps.RunspacePool = $pool
        $null = $ps.AddScript({param($h,$pl,$t,$s) foreach($p in $pl){try{$c=New-Object System.Net.Sockets.TcpClient;$a=$c.BeginConnect($h,$p,$null,$null);if($a.AsyncWaitHandle.WaitOne($t,$false)-and$c.Connected){$c.EndConnect($a)|Out-Null;$s[$p]=$true}$c.Close()}catch{}}}).AddParameters(@($Hostname,$bp,$TimeoutMs,$sync))
        $jobs += @{ps=$ps;h=$ps.BeginInvoke()}
    }
    foreach ($j in $jobs) { try { $j.ps.EndInvoke($j.h) } catch {}; $j.ps.Dispose() }
    $pool.Close(); $pool.Dispose()
    $sync.Keys | % { $null = $open.Add($_) }
    return $open.ToArray() | Sort-Object
}

function Send-Raw {
    param([string]$Hostname,[int]$Port=80,[string]$Request,[int]$TimeoutMs=5000)
    try { $c = New-Object System.Net.Sockets.TcpClient; $a = $c.BeginConnect($Hostname,$Port,$null,$null); if (-not $a.AsyncWaitHandle.WaitOne($TimeoutMs,$false)) { $c.Close(); return $null }; $c.EndConnect($a)|Out-Null; $s = $c.GetStream(); $w = New-Object System.IO.StreamWriter($s); $w.Write($Request); $w.Flush(); Start-Sleep -Milliseconds 300; $r = New-Object System.IO.StreamReader($s); $resp = $r.ReadToEnd(); $r.Close(); $w.Close(); $c.Close(); return $resp } catch { return $null }
}

function Initialize-Wordlists { param([string]$BaseDir) }
function Get-CVE { param([string]$Keyword) return @{cve="";s=""} }
function Clear-SOCache { $global:SOCache.Clear(); $global:SOCacheHit = 0 }
function Get-SOSeverity { param([double]$s) if ($s -ge 9.0){"Critical"} elseif($s -ge 7.0){"High"} elseif($s -ge 4.0){"Medium"} elseif($s -ge 0.1){"Low"}else{"Info"} }
function Get-Hash { param([string]$s) if([string]::IsNullOrEmpty($s)){return ""}; try{$b=[System.Text.Encoding]::UTF8.GetBytes($s.Substring(0,[Math]::Min(500,$s.Length)));return[System.BitConverter]::ToString((New-Object System.Security.Cryptography.MD5CryptoServiceProvider).ComputeHash($b))}catch{return ""} }
function Invoke-WebRequestSafe { param([string]$Uri,[string]$Method="GET",[hashtable]$Headers=@{},[string]$Body=$null,[int]$Timeout=8,[string]$ContentType=$null,[switch]$NoCache,[int]$Retries=2,[int]$MaximumRedirection=3) return Invoke-SafeRequest -Uri $Uri -Method $Method -Headers $Headers -Body $Body -Timeout $Timeout -ContentType $ContentType -NoCache:$NoCache -Retries $Retries -MaximumRedirection $MaximumRedirection }
function Invoke-WebRequestParallel {
    param([string[]]$Urls,[int]$Timeout=8,[int]$Throttle=25)
    $results = @{}
    if ($Urls.Count -eq 0) { return $results }
    $pool = [RunspaceFactory]::CreateRunspacePool(1, [Math]::Min($Throttle, $Urls.Count))
    $pool.Open()
    $jobs = @()
    foreach ($url in $Urls) {
        $ps = [PowerShell]::Create(); $ps.RunspacePool = $pool
        $null = $ps.AddScript({
            param($u,$t)
            try { $r = Invoke-WebRequest -Uri $u -UseBasicParsing -TimeoutSec $t -MaximumRedirection 0 -ErrorAction SilentlyContinue; return @{Url=$u;StatusCode=$r.StatusCode;ContentLength=$r.RawContentLength} }
            catch { return @{Url=$u;StatusCode=0;ContentLength=0} }
        }).AddParameters(@($url, $Timeout))
        $jobs += @{ps=$ps;handle=$ps.BeginInvoke()}
    }
    foreach ($j in $jobs) {
        try { $r = $j.ps.EndInvoke($j.handle); if ($r -and $r.Url) { $results[$r.Url] = $r } } catch {}
        $j.ps.Dispose()
    }
    $pool.Close(); $pool.Dispose()
    return $results
}
function Test-OOBInteraction { param([string]$ChannelId,[int]$PollMs=5000) return $false }
function Test-UDPPort { param([string]$Hostname,[int]$Port,[int]$TimeoutMs=2000) return $false }
function Get-CVEScore { param([string]$Keyword) return 5.0 }
function Invoke-DeepCryptoScan { param([string]$Domain,[string]$Content,[string]$Url) }

function Get-ResponseHash {
    param($Response)
    if (-not $Response) { return "" }
    try {
        $content = $null
        if ($Response.Content -is [string]) { $content = $Response.Content }
        elseif ($Response.Content -and $Response.Content.ReadAsStringAsync) { $content = $Response.Content.ReadAsStringAsync().GetAwaiter().GetResult() }
        elseif ($Response.RawContent) { $content = $Response.RawContent }
        if ($content) { return Get-Hash $content }
    } catch {}
    return ""
}

$global:SOCoreLoaded = $true
Write-Log "Core module loaded" -Color "Green"

