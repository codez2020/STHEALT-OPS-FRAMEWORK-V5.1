$outFile = "$env:USERPROFILE\Desktop\socks5-proxies.txt"
$proxies = @()

Write-Host "[*] Scraping live SOCKS5 proxies..." -ForegroundColor Cyan

try {
    $r = Invoke-WebRequest -Uri "https://www.socks-proxy.net/" -UseBasicParsing -TimeoutSec 15
    $table = $r.Content -split "<tr>"
    foreach ($row in $table) {
        if ($row -match "(\d+\.\d+\.\d+\.\d+).*?(\d{4,5})") {
            $ip = $matches[1]; $port = $matches[2]
            if ($row -match "SOCKS5" -or $row -match "socks5") {
                $proxies += "$($ip):$($port)"
            }
        }
    }
} catch { Write-Host "[!] socks-proxy.net failed: $_" -ForegroundColor Yellow }

try {
    $r = Invoke-WebRequest -Uri "https://free-proxy-list.net/" -UseBasicParsing -TimeoutSec 15
    $table = $r.Content -split "<tr>"
    foreach ($row in $table) {
        if ($row -match "(\d+\.\d+\.\d+\.\d+).*?(\d{4,5})") {
            $ip = $matches[1]; $port = $matches[2]
            if ($row -match "SOCKS5" -or $row -match "socks5" -or $row -match "yes") {
                $proxies += "$($ip):$($port)"
            }
        }
    }
} catch { Write-Host "[!] free-proxy-list.net failed: $_" -ForegroundColor Yellow }

$proxies = $proxies | Select-Object -Unique | Where-Object { $_ -match "^\d+\.\d+\.\d+\.\d+:\d+$" }
$proxies | Out-File -FilePath $outFile -Encoding ascii

Write-Host "[+] Wrote $($proxies.Count) live SOCKS5 proxies to $outFile" -ForegroundColor Green
Write-Host "    Import into SocksCap64: New -> Import -> Import Proxy List from File" -ForegroundColor Cyan

if ($proxies.Count -eq 0) {
    Write-Host "[!] 0 proxies scraped. retry or check internet." -ForegroundColor Red
    Remove-Item $outFile -ErrorAction SilentlyContinue
}
