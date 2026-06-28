$global:SOTorProxy = "socks5://127.0.0.1:9050"
$global:SOTorControlPort = 9051
$global:SOTorProcess = $null
$global:SOTorRunning = $false
$global:SOTorKillSwitch = $false

function Start-TorProxy {
    param([switch]$AutoInstall,[switch]$KillSwitch,[switch]$NewCircuit,[int]$ControlPort=9051)
    Write-Log '=== TOR PROXY ENGINE ===' 'Blue' '!'
    if ($NewCircuit) {
        if ($global:SOTorRunning) { Invoke-TorNewCircuit -ControlPort $ControlPort; return }
        else { Write-Log 'Tor not running, start Tor first' 'Yellow' '-'; return }
    }
    $torPath = Get-TorBinary
    if (-not $torPath) {
        if ($AutoInstall) { $torPath = Install-TorBundle }
        else { Write-Log 'Tor not found. Use -AutoInstall to download automatically' 'Red' '-'; return $false }
    }
    if (-not $torPath) { Write-Log 'Failed to locate Tor binary' 'Red' '-'; return $false }
    $torDir = (Get-Item $torPath).DirectoryName
    $dataDir = Join-Path $env:TEMP "tor_data_$(Get-Random -Maximum 99999)"
    if (-not (Test-Path $dataDir)) { New-Item -ItemType Directory -Path $dataDir -Force | Out-Null }
    $configPath = Join-Path $dataDir "torrc"
    $logFile = Join-Path $dataDir "tor.log"
    $config = @"
SocksPort 127.0.0.1:9050
ControlPort 127.0.0.1:$ControlPort
DataDirectory $dataDir
Log notice file $logFile
DNSPort 127.0.0.1:5353
AutomapHostsOnResolve 1
VirtualAddrNetworkIPv4 10.192.0.0/10
CircuitBuildTimeout 30
LearnCircuitBuildTimeout 0
MaxCircuitDirtiness 600
"@
    if ($KillSwitch) {
        $config += "`nExitNodes {us}"
        $config += "`nStrictNodes 1"
        $global:SOTorKillSwitch = $true
        Write-Log 'KILL SWITCH enabled: Tor only uses US exit nodes' 'Yellow' '!'
    }
    Set-Content -Path $configPath -Value $config -Encoding ASCII
    Write-Log "Starting Tor from: $torPath" 'Cyan' '*'
    Write-Log "Config: $configPath" 'Cyan' '*'
    try {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $torPath
        $psi.Arguments = "-f `"$configPath`""
        $psi.UseShellExecute = $false
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.WindowStyle = [System.Diagnostics.ProcessWindowStyle]::Hidden
        $psi.CreateNoWindow = $true
        $p = [System.Diagnostics.Process]::Start($psi)
        $global:SOTorProcess = $p
        Write-Log "Tor PID: $($p.Id)" 'Green' '+'
        Start-Sleep -Seconds 3
        $bootstrapOk = $false
        for ($i = 0; $i -lt 20; $i++) {
            if ($p.HasExited) { Write-Log 'Tor process exited prematurely' 'Red' '-'; break }
            try {
                $tc = New-Object System.Net.Sockets.TcpClient
                $tc.Connect('127.0.0.1', 9050)
                $tc.Close()
                $bootstrapOk = $true
                break
            } catch { Start-Sleep -Seconds 2 }
        }
        if ($bootstrapOk) {
            $global:SOTorRunning = $true
            Write-Log 'Tor SOCKS proxy ready on 127.0.0.1:9050' 'Green' '+'
            $ip = Invoke-TorCheckIP
            Write-Log "Tor exit IP: $ip" 'Green' '+'
            $null = Add-Finding -Type "Tor/Proxy" -Severity 'Info' -Domain 'tor' -Url '' -Finding "Tor proxy active on 127.0.0.1:9050 - Exit IP: $ip" -Detail "Tor successfully bootstrapped and routing traffic. Exit node IP: $ip. PID: $($p.Id). Kill switch: $global:SOTorKillSwitch" -Recommendation 'Verify your external IP changed before scanning' -Confidence 100
            return $true
        } else {
            Write-Log 'Tor failed to bootstrap within timeout' 'Red' '-'
            Stop-TorProxy
            return $false
        }
    } catch {
        Write-Log "Tor start failed: $_" 'Red' '-'
        return $false
    }
}

function Stop-TorProxy {
    Write-Log 'Stopping Tor proxy...' 'Cyan' '*'
    if ($global:SOTorProcess -and -not $global:SOTorProcess.HasExited) {
        try { $global:SOTorProcess.Kill(); $global:SOTorProcess.WaitForExit(5000) } catch {}
        try { $global:SOTorProcess.Dispose() } catch {}
    }
    Get-Process -Name 'tor' -ErrorAction SilentlyContinue | Where-Object { $_.Id -ne $global:SOTorProcess.Id } | ForEach-Object { try { $_.Kill() } catch {} }
    $global:SOTorProcess = $null
    $global:SOTorRunning = $false
    Write-Log 'Tor proxy stopped' 'Green' '+'
}

function Get-TorBinary {
    $paths = @("$env:ProgramFiles\Tor\tor.exe","$env:LOCALAPPDATA\Tor\tor.exe","$env:APPDATA\Tor\tor.exe","$env:USERPROFILE\scoop\apps\tor\current\tor.exe")
    $xp = "$env:ProgramFiles\Tor Expert Bundle\tor.exe"
    $extraPaths = @($xp, "${env:ProgramFiles(x86)}\Tor\tor.exe", "${env:ProgramFiles(x86)}\Tor Expert Bundle\tor.exe", $(Join-Path $global:SOBaseDir "tools\tor\tor.exe"))
    foreach ($p in $paths + $extraPaths) { if (Test-Path $p) { Write-Log "Tor binary found: $p" 'Green' '+'; return $p } }
    return $null
}

function Install-TorBundle {
    Write-Log 'Tor not found. Downloading Tor Expert Bundle...' 'Yellow' '*'
    $torDir = Join-Path $global:SOBaseDir "tools\tor"
    if (-not (Test-Path $torDir)) { New-Item -ItemType Directory -Path $torDir -Force | Out-Null }
    $torZip = Join-Path $torDir "tor-win.zip"
    $dlUrl = "https://www.torproject.org/dist/torbrowser/14.0.9/tor-win64-0.4.8.14.zip"
    Write-Log "Downloading from: $dlUrl" 'Cyan' '*'
    try {
        $wc = New-Object System.Net.WebClient
        $wc.DownloadFile($dlUrl, $torZip)
        Write-Log "Downloaded to: $torZip ($((Get-Item $torZip).Length / 1KB) KB)" 'Green' '+'
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [System.IO.Compression.ZipFile]::ExtractToDirectory($torZip, $torDir)
        $torExe = Get-ChildItem -Path $torDir -Recurse -Filter "tor.exe" | Select-Object -First 1 -ExpandProperty FullName
        if ($torExe) {
            Write-Log "Tor extracted: $torExe" 'Green' '+'
            $null = Add-Finding -Type "Tor/Install" -Severity 'Info' -Domain 'tor' -Url '' -Finding "Tor Expert Bundle installed at $torExe" -Detail "Tor downloaded and extracted successfully. Version: 0.4.8.14" -Recommendation "Verify Tor is functioning before scanning" -Confidence 100
            return $torExe
        } else {
            Write-Log 'Tor extraction failed - tor.exe not found in archive' 'Red' '-'
            return $null
        }
    } catch {
        Write-Log "Download failed: $_" 'Red' '-'
        Write-Log 'Try downloading manually from: https://www.torproject.org/download/tor/' 'Yellow' '-'
        return $null
    }
}

function Invoke-TorCheckIP {
    try {
        [System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }
        $wc = New-Object System.Net.WebClient
        $wc.Proxy = New-Object System.Net.WebProxy("socks5://127.0.0.1:9050")
        $ip = $wc.DownloadString("https://check.torproject.org/api/ip")
        $parsed = $ip | ConvertFrom-Json
        if ($parsed -and $parsed.IP) { return $parsed.IP }
        $ip2 = $wc.DownloadString("https://api.ipify.org")
        if ($ip2) { return "Tor exit: $ip2" }
        return 'Unknown'
    } catch { return 'Check failed' }
}

function Invoke-TorNewCircuit {
    param([int]$ControlPort=9051)
    Write-Log 'Requesting new Tor circuit...' 'Cyan' '*'
    try {
        $tc = New-Object System.Net.Sockets.TcpClient('127.0.0.1', $ControlPort)
        $s = $tc.GetStream()
        $w = New-Object System.IO.StreamWriter($s)
        $r = New-Object System.IO.StreamReader($s)
        $w.WriteLine('AUTHENTICATE')
        $w.Flush()
        Start-Sleep -Milliseconds 200
        $resp = $r.ReadLine()
        if ($resp -match '250') {
            $w.WriteLine('SIGNAL NEWNYM')
            $w.Flush()
            Start-Sleep -Milliseconds 500
            $resp2 = $r.ReadLine()
            if ($resp2 -match '250') {
                Write-Log 'New Tor circuit established' 'Green' '+'
                Start-Sleep -Seconds 3
                $newIp = Invoke-TorCheckIP
                Write-Log "New exit IP: $newIp" 'Green' '+'
            }
        }
        $w.Close(); $r.Close(); $tc.Close()
    } catch { Write-Log "New circuit failed: $_" 'Yellow' '-' }
}

$global:SOTorLoaded = $true
Write-Log 'Tor Proxy Engine module loaded' -Color 'Blue'
