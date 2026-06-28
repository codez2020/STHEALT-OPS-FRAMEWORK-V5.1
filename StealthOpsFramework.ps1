#requires -Version 5.1
# PEN StealthOps Framework v5.1 - Enterprise Security Suite
# Licensed software - Unauthorized use prohibited
# Copyright (c) 2026 PEN Security Corp. All rights reserved.

param(
    [Parameter(Position=0,Mandatory=$false)][string]$Target,
    [string]$TargetList,
    [ValidateSet("All","Web","Network","SQLi","Database","Exploit","Crypto","Backdoor","Recon","PassiveRecon","Advanced","API","Exposure","JS","JWT","OOB","Takeover","Upload","WebAdvanced")][string[]]$Module=@("All"),
    [ValidateSet("Light","Normal","Aggressive","Insane")][string]$FuzzLevel="Aggressive",
    [int]$Threads=50,[int]$Timeout=8,[string]$Output="",
    [switch]$Stealth,[switch]$NoBanner,[switch]$Quiet,[switch]$DeepExtract,[switch]$FullDump,
    [switch]$NoPortScan,[switch]$NoDirEnum,[switch]$NoSQLiScan,[switch]$Help,[switch]$ClearLogs,
    [switch]$Tor,[switch]$TorKillSwitch,
    [string]$Url="",[string]$Cookie="",[string]$Proxy="",[int]$DelayMs=0
)

if ($Help) { Get-Help $MyInvocation.MyCommand.Path -Detailed; exit }

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls11 -bor [Net.SecurityProtocolType]::Tls
[System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }

$global:SOFVersion = "5.1.0"
$global:SOStartTime = Get-Date
$global:SOTotalRequests = 0
$global:SOAllFindings = New-Object System.Collections.ArrayList
$global:SOCache = @{}
$global:SOCacheHit = 0
$global:SOSeenFindings = @{}
$global:SOOpenPorts = @()
$global:SOBaseDir = try { if ($PSScriptRoot) { $PSScriptRoot } elseif ($MyInvocation.MyCommand.Path) { Split-Path $MyInvocation.MyCommand.Path -Parent } else { [System.IO.Path]::GetDirectoryName([System.Reflection.Assembly]::GetEntryAssembly().Location) } } catch { $pwd.ProviderPath }
$global:SOConfig = @{}
$global:SOFuzzLevel = $FuzzLevel
$global:SOThreadCount = $Threads
$global:SODelayMs = $DelayMs
$global:SOTorLoaded = $false

. (Join-Path $global:SOBaseDir "Modules\Core.ps1")
$modulePaths = @(
    "WebSecurity.ps1","WebScanner.ps1","NetworkSecurity.ps1","SQLInjectionEngine.ps1",
    "DatabaseEngine.ps1","DatabaseScan.ps1","ExploitEngine.ps1","CryptoEngine.ps1",
    "Recon.ps1","PassiveRecon.ps1","AdvancedScan.ps1","APISecurity.ps1",
    "ExposureScan.ps1","JSAnalyzer.ps1","JWTScanner.ps1","OOBScanner.ps1",
    "TakeoverScan.ps1","UploadScan.ps1","WebAdvanced.ps1","Report.ps1","BackdoorEngine.ps1","TorEngine.ps1"
)
foreach ($m in $modulePaths) { $fp = Join-Path $global:SOBaseDir "Modules\$m"; if (Test-Path $fp) { . $fp } else { Write-Warning "Module: $fp not found" } }
if (-not $global:SOCoreLoaded) { Write-Error "Core module failed"; exit 1 }

$configPath = Join-Path $global:SOBaseDir "config.jsonc"
if (Test-Path $configPath) {
    try {
        $raw = Get-Content $configPath -Raw -ErrorAction Stop
        $clean = $raw -replace '(?m)^\s*//.*?$', '' -replace '(?m)^\s*#.*?$', '' -replace ',(\s*[}\]])', '$1'
        $global:SOConfig = $clean | ConvertFrom-Json -ErrorAction Stop
        if ($global:SOConfig.Threads) { $global:SOThreadCount = $global:SOConfig.Threads }
        if ($global:SOConfig.FuzzLevel) { $global:SOFuzzLevel = $global:SOConfig.FuzzLevel }
        if ($global:SOConfig.DelayMs -ge 0) { $global:SODelayMs = $global:SOConfig.DelayMs }
        if ($global:SOConfig.Timeout) { $global:SOTimeout = $global:SOConfig.Timeout }
        $global:SOTelemetryOptOut = if ($global:SOConfig.telemetry -and $global:SOConfig.telemetry.optOut) { $true } else { $false }
    } catch { Write-Log "Config parse warning: $_" "Yellow" "-" }
}

if (-not $NoBanner) {
    Write-Host @"
   STEALTH-OPS FRAMEWORK  V5.1
"@ -ForegroundColor Green
    Write-Host ""
}

$targets = @()
if ($Target) { $targets = @($Target) }
elseif ($TargetList) { if (-not (Test-Path $TargetList)) { Write-Log "Target list not found" "Red"; exit 1 }; $targets = Get-Content $TargetList | Where-Object { $_.Trim() -ne "" -and $_ -notmatch "^#" } }
if ($targets.Count -eq 0) { Write-Log "No targets provided" "Red"; exit 1 }

$runModules = if ($Module -contains "All") { @("Web","Network","SQLi","Database","Exploit","Crypto","Recon","PassiveRecon","Advanced","API","Exposure","JS","JWT","OOB","Takeover","Upload","WebAdvanced","Backdoor") } else { $Module }
if ($Stealth) { Write-Log "STEALTH MODE: Delays active" "Red" "!"; $global:SODelayMs = [Math]::Max($DelayMs, 1500) }

if ($Tor -and $global:SOTorLoaded) {
    Write-Log "[!] TOR MODE: Routing all traffic through Tor network" "Blue" "!"
    $torStarted = Start-TorProxy -AutoInstall -KillSwitch:$TorKillSwitch
    if (-not $torStarted) { Write-Log "[-] Tor failed to start, continuing without proxy" "Yellow" "-" }
    else { Write-Log "[+] Tor proxy active - your real IP is hidden" "Green" "+" }
}

if (-not $Output) { $Output = Join-Path $global:SOBaseDir "Reports" }
if (-not (Test-Path $Output)) { New-Item -ItemType Directory -Path $Output -Force | Out-Null }
Initialize-Wordlists -BaseDir $global:SOBaseDir

if ($FuzzLevel -in @("Aggressive","Insane")) {
    Write-Log "AGGRESSIVE MODE: Full intensity" "Magenta" "!"
    if ($FuzzLevel -eq "Insane") { Write-Log "INSANE MODE: Maximum intensity" "Red" "!"; $Threads = 100 }
}

Write-Log "Targets: $($targets.Count) | Modules: $($runModules -join ', ') | Threads: $Threads | Fuzz: $FuzzLevel" "Cyan"
Write-Log "Output: $Output" "Cyan"; Write-Log ""

foreach ($target in $targets) {
    $target = $target.Trim()
    $domain = if ($target -match "^https?://") { ([System.Uri]$target).Host } else { $target }
    $baseUrl = if ($Url) { $Url } else { "https://$domain" }

    Write-Host ""; Write-TUISeparator " TARGET: $domain " "Cyan"; Write-Host ""

    if ($runModules -contains "Web" -and $global:SOWebLoaded) {
        Write-Log "[MODULE] Web Security Scanner" "Magenta"
        Start-WebSecurityScan -Domain $domain -Url $baseUrl -NoDirEnum:$NoDirEnum
    }

    if ($runModules -contains "Network" -and $global:SONetworkLoaded) {
        Write-Log "[MODULE] Network Security Scanner" "Magenta"
        Start-NetworkSecurityScan -Domain $domain -SkipPortScan:$NoPortScan
    }

    if ($runModules -contains "SQLi" -and $global:SOSQLLoaded) {
        Write-Log "[MODULE] SQL Injection Engine" "Magenta"
        $sqliResults = Start-SQLiEngine -Url $baseUrl -Domain $domain -WAFDetection:$false
    }

    if ($runModules -contains "Database" -and $global:SODBLoaded) {
        Write-Log "[MODULE] Database Extraction Engine" "Magenta"
        $dbResults = Start-DatabaseExtraction -Domain $domain -Url $baseUrl -DeepExtract:$DeepExtract -FullDump:$FullDump -NoPortScan:$NoPortScan
    }

    if ($runModules -contains "Exploit" -and $global:SOExploitLoaded) {
        Write-Log "[MODULE] Exploit Assessment Engine" "Magenta"
        Start-ExploitAssessment -Domain $domain
    }

    if ($runModules -contains "Crypto" -and $global:SOCryptoLoaded) {
        Write-Log "[MODULE] Crypto Scanner & Wallet Forensics" "Magenta"
        Start-CryptoScan -Domain $domain
        Start-CryptoWalletScan -Domain $domain -Url $baseUrl
    }

    if ($runModules -contains "Recon" -and (Get-Command Start-ReconScan -ErrorAction SilentlyContinue)) {
        Write-Log "[MODULE] Full Reconnaissance" "Magenta"
        Start-ReconScan -Domain $domain -Url $baseUrl
    }

    if ($runModules -contains "PassiveRecon" -and (Get-Command Start-PassiveRecon -ErrorAction SilentlyContinue)) {
        Write-Log "[MODULE] Passive Reconnaissance" "Magenta"
        Start-PassiveRecon -Domain $domain
    }

    if ($runModules -contains "Advanced" -and (Get-Command Start-AdvancedScan -ErrorAction SilentlyContinue)) {
        Write-Log "[MODULE] Advanced Behavioral Scan" "Magenta"
        Start-AdvancedScan -Domain $domain -Url $baseUrl
    }

    if ($runModules -contains "API" -and (Get-Command Start-APISecurityScan -ErrorAction SilentlyContinue)) {
        Write-Log "[MODULE] API Security Scan" "Magenta"
        Start-APISecurityScan -Domain $domain -Url $baseUrl
    }

    if ($runModules -contains "Exposure" -and (Get-Command Start-ExposureScan -ErrorAction SilentlyContinue)) {
        Write-Log "[MODULE] Exposure & Info Leak Scan" "Magenta"
        Start-ExposureScan -Domain $domain -Url $baseUrl
    }

    if ($runModules -contains "JS" -and (Get-Command Start-JSAnalysis -ErrorAction SilentlyContinue)) {
        Write-Log "[MODULE] JavaScript Analysis" "Magenta"
        Start-JSAnalysis -Domain $domain -Url $baseUrl
    }

    if ($runModules -contains "JWT" -and (Get-Command Start-JWTScanner -ErrorAction SilentlyContinue)) {
        Write-Log "[MODULE] JWT Security Scanner" "Magenta"
        Start-JWTScanner -Domain $domain -Url $baseUrl
    }

    if ($runModules -contains "OOB" -and (Get-Command Start-OOBScanner -ErrorAction SilentlyContinue)) {
        Write-Log "[MODULE] Out-of-Band Exploitation" "Magenta"
        Start-OOBScanner -Domain $domain -Url $baseUrl
    }

    if ($runModules -contains "Takeover" -and (Get-Command Start-TakeoverScan -ErrorAction SilentlyContinue)) {
        Write-Log "[MODULE] Subdomain Takeover Scan" "Magenta"
        Start-TakeoverScan -Domain $domain
    }

    if ($runModules -contains "Upload" -and (Get-Command Start-UploadScan -ErrorAction SilentlyContinue)) {
        Write-Log "[MODULE] File Upload Security Scan" "Magenta"
        Start-UploadScan -Domain $domain -Url $baseUrl
    }

    if ($runModules -contains "WebAdvanced" -and (Get-Command Start-WebAdvancedScan -ErrorAction SilentlyContinue)) {
        Write-Log "[MODULE] Advanced Web Techniques" "Magenta"
        Start-WebAdvancedScan -Domain $domain -Url $baseUrl
    }

    if ($runModules -contains "Backdoor" -and $global:SOBackdoorLoaded) {
        Write-Log "[MODULE] Backdoor Deployment Engine" "Magenta"
        Start-BackdoorDeployment -Domain $domain -Url $baseUrl -All
    }

    $dFindings = $global:SOAllFindings | Where-Object { $_.Domain -eq $domain }
    Write-Log "Scan complete for $domain - $($dFindings.Count) findings" "Green"; Write-Log ""
}

$total = $global:SOAllFindings.Count
$critical = @($global:SOAllFindings | Where-Object { $_.Severity -eq "Critical" }).Count
$high = @($global:SOAllFindings | Where-Object { $_.Severity -eq "High" }).Count
$medium = @($global:SOAllFindings | Where-Object { $_.Severity -eq "Medium" }).Count
$low = @($global:SOAllFindings | Where-Object { $_.Severity -eq "Low" }).Count
$info = @($global:SOAllFindings | Where-Object { $_.Severity -eq "Info" }).Count
$duration = (Get-Date) - $global:SOStartTime
$durationStr = "{0:hh}:{0:mm}:{0:ss}" -f $duration

Write-TUISeparator " SCAN COMPLETE " "Green"
Write-TUIBox -Lines @(
    "  Total Findings: $total",
    "",
    "  # Critical: $critical    @ High: $high    % Medium: $medium",
    "  o Low: $low         i Info: $info",
    "",
    "  HTTP Requests: $global:SOTotalRequests     Duration: $durationStr",
    "  Threads: $global:SOThreadCount     Fuzz Level: $global:SOFuzzLevel"
) -Title "RESULTS" -Color "Green"
if ($global:SOAllFindings.Count -gt 0) {
    Write-Host ""
    Write-TUIBox -Lines @(
        "  Severity  Type                          Path",
        "  ------------------------------------------------",
        ($global:SOAllFindings | Sort-Object Severity | ForEach-Object {
            $sev = $_.Severity.PadRight(8)
            $t = $_.Type.Substring(0, [Math]::Min(30, $_.Type.Length)).PadRight(30)
            $u = $_.Url.Substring(0, [Math]::Min(40, $_.Url.Length))
            "  $sev  $t  $u"
        }) -join "`n"
    ) -Title "FINDINGS" -Color "Yellow"
}
Write-Host ""; Write-Log "Reports saved to: $Output" "Cyan" "*"
if ($ClearLogs) { Clear-SOCache }
if ($Tor -and $global:SOTorRunning) { Write-Log "Stopping Tor proxy" "Blue" "!"; Stop-TorProxy }
Write-Log "Always have explicit permission before scanning any target." "Red"



