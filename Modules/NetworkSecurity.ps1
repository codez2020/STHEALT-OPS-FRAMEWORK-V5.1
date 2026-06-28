$global:SOTopPorts = @(1..65535)

function Start-NetworkSecurityScan {
    param([string]$Domain,[switch]$SkipPortScan,[switch]$SkipSSL,[switch]$SkipFirewall)
    Write-Log "=== NETWORK SECURITY SCAN ===" "Green" "!"
    if (-not $SkipPortScan) { Invoke-PortScan -Domain $Domain }
    if (-not $SkipPortScan) { Invoke-ServiceDetection -Domain $Domain }
    Invoke-SSLTLSScan -Domain $Domain
    Invoke-FirewallDetection -Domain $Domain
    Invoke-DNSTest -Domain $Domain
    Invoke-NetworkVulnScan -Domain $Domain
    Invoke-IPReputation -Domain $Domain
    Invoke-IDSDetection -Domain $Domain
    Invoke-NetworkTopology -Domain $Domain
    Invoke-ServiceVulnScan -Domain $Domain
    Invoke-NetworkAssessment -Domain $Domain
    Write-Log "=== NETWORK SECURITY SCAN COMPLETE ===" "Green" "!"
}

function Invoke-PortScan {
    param([string]$Domain)
    Write-Log "Full port scan (65535 ports) on $Domain..." "Cyan" "*"
    Write-Log "This may take several minutes. Use -SkipPortScan to bypass." "Yellow" "-"
    $open = Test-PortsBulk -Hostname $Domain -Ports $global:SOTopPorts -TimeoutMs 400 -Throttle 250
    $svcs = @{21="FTP";22="SSH";23="Telnet";25="SMTP";53="DNS";80="HTTP";110="POP3";111="RPC";135="RPC";139="NetBIOS";143="IMAP";389="LDAP";443="HTTPS";445="SMB";465="SMTPS";514="Syslog";587="SMTP";631="IPP";636="LDAPS";993="IMAPS";995="POP3S";1025="NFS";1433="MSSQL";1521="Oracle";2049="NFS";2082="cPanel";2083="cPanel SSL";3306="MySQL";3389="RDP";5432="PostgreSQL";5900="VNC";5984="CouchDB";6379="Redis";8080="HTTP-Proxy";8443="HTTPS-Alt";9090="WebLogic";9200="Elasticsearch";9300="Elasticsearch-TS";11211="Memcached";27017="MongoDB"}
    $global:SOOpenPorts = $open
    Write-Log "Open ports: $($open.Count)" "Yellow" "+"
    foreach ($p in $open) { $s = if ($svcs.ContainsKey($p)) { $svcs[$p] } else { "Unknown" }
        $null = Add-Finding -Type "Open Port" -Severity "Info" -Domain $Domain -Url "tcp://${Domain}:$p" -Finding "Port $p ($s) is open" -Detail "Port $p open on $Domain" -Recommendation "Close unnecessary ports; restrict access via firewall" -Confidence 100 }
}

function Invoke-ServiceDetection {
    param([string]$Domain)
    Write-Log "Detecting service versions..." "Cyan" "*"
    $probePorts = @{22="SSH";80="HTTP";21="FTP";25="SMTP";443="HTTPS";3306="MySQL";5432="PostgreSQL";6379="Redis";27017="MongoDB";8080="HTTP-Proxy";8443="HTTPS-Alt"}
    foreach ($p in $global:SOOpenPorts) {
        if ($probePorts.ContainsKey($p)) {
            $banner = Send-Raw -Hostname $Domain -Port $p -Request "`r`n" -TimeoutMs 3000
            if ($banner) {
                $b = $banner.Substring(0, [Math]::Min(200, $banner.Length)) -replace "`n"," " -replace "`r",""
                Write-Log "Banner on $p ($($probePorts[$p])): $b" "Gray" ">"
                $fp = Get-CVE -Keyword $b
                if ($fp.cve) { $null = Add-Finding -Type "Service Detection" -Severity "Info" -Domain $Domain -Url "tcp://${Domain}:$p" -Finding "$($probePorts[$p]) on port ${p}: $b" -Detail "Potential CVE: $($fp.cve) ($($fp.s))" -Recommendation "Keep services updated; disable unnecessary services" -Confidence 60 }
            }
        }
    }
}

function Invoke-SSLTLSScan {
    param([string]$Domain)
    Write-Log "SSL/TLS scanning $Domain..." "Cyan" "*"
    $urls = @("https://$Domain", "https://www.$Domain")
    foreach ($url in $urls) { try { $resp = Invoke-SafeRequest -Uri $url -Timeout 10 -NoCache
        if ($resp -and $resp.Content) {
            $headers = if ($resp.Headers) { $resp.Headers } else { @{} }; $c = $resp.Content
            $h = "HSTS"; $p = $false; foreach ($hk in $headers.Keys) { if ($hk -like "*Strict-Transport-Security*") { $p = $true } }; if (-not $p) { $null = Add-Finding -Type "Missing HSTS" -Severity "High" -Domain $Domain -Url $url -Finding "Missing HTTP Strict-Transport-Security header" -Detail "No HSTS header on $url" -Recommendation "Add Strict-Transport-Security header with max-age" -Confidence 95 }
            $h = "X-Frame-Options"; $p = $false; foreach ($hk in $headers.Keys) { if ($hk -like "*X-Frame-Options*") { $p = $true } }; if (-not $p) { $null = Add-Finding -Type "Missing X-Frame-Options" -Severity "High" -Domain $Domain -Url $url -Finding "Missing X-Frame-Options header" -Detail "Vulnerable to clickjacking" -Recommendation "Add DENY or SAMEORIGIN" -Confidence 95 }
            $h = "X-Content-Type-Options"; $p = $false; foreach ($hk in $headers.Keys) { if ($hk -like "*X-Content-Type-Options*") { $p = $true } }; if (-not $p) { $null = Add-Finding -Type "Missing X-Content-Type-Options" -Severity "High" -Domain $Domain -Url $url -Finding "Missing X-Content-Type-Options: nosniff" -Detail "Vulnerable to MIME sniffing" -Recommendation "Add X-Content-Type-Options: nosniff" -Confidence 95 }
            $h = "Content-Security-Policy"; $p = $false; foreach ($hk in $headers.Keys) { if ($hk -like "*Content-Security-Policy*") { $p = $true } }; if (-not $p) { $null = Add-Finding -Type "Missing CSP" -Severity "Medium" -Domain $Domain -Url $url -Finding "Missing Content-Security-Policy header" -Detail "No CSP means XSS protection relies entirely on browser defaults" -Recommendation "Add Content-Security-Policy header" -Confidence 90 }
            $h = "X-XSS-Protection"; $p = $false; foreach ($hk in $headers.Keys) { if ($hk -like "*X-XSS-Protection*") { $p = $true } }; if (-not $p) { $null = Add-Finding -Type "Missing X-XSS-Protection" -Severity "Medium" -Domain $Domain -Url $url -Finding "Missing X-XSS-Protection header" -Detail "Older browsers may not filter reflected XSS" -Recommendation "X-XSS-Protection: 1; mode=block" -Confidence 80 }
            $h = "Referrer-Policy"; $p = $false; foreach ($hk in $headers.Keys) { if ($hk -like "*Referrer-Policy*") { $p = $true } }; if (-not $p) { $null = Add-Finding -Type "Missing Referrer-Policy" -Severity "Low" -Domain $Domain -Url $url -Finding "Missing Referrer-Policy header" -Detail "Referer header may leak sensitive information" -Recommendation "Add Referrer-Policy header" -Confidence 80 }
            if ($c -match "(?i)(RC4|DES|3DES|MD5|SSLv2|SSLv3|TLSv1\.0|TLSv1_0|POODLE|Heartbleed)") { $null = Add-Finding -Type "Weak SSL/TLS" -Severity "Critical" -Domain $Domain -Url $url -Finding "Weak SSL/TLS configuration detected: $($Matches[0])" -Detail "Server uses weak cryptographic protocols or ciphers" -Recommendation "Disable SSLv2/3, TLSv1.0, RC4, DES, 3DES; enable TLSv1.2+ with strong ciphers" -Confidence 75 }
            $serverH = $null; foreach ($hk in $headers.Keys) { if ($hk -match '^Server$') { $serverH = $headers[$hk] } }; if ($serverH) { $fp = Get-CVE -Keyword $serverH; if ($fp.cve) { $null = Add-Finding -Type "Server Version" -Severity "Low" -Domain $Domain -Url $url -Finding "Server: $serverH" -Detail "Known CVE: $($fp.cve) ($($fp.s))" -Recommendation "Keep server software updated" -Confidence 75 } }
        } } catch { Write-Log "SSL/TLS check failed for $url" "Yellow" "-" } }
}

function Invoke-FirewallDetection {
    param([string]$Domain)
    Write-Log "Detecting WAF/firewall..." "Gray" "*"
    $url = "https://$Domain/?p=../../../etc/passwd' OR 1=1--<script>alert(1)</script>"
    try { $resp = Invoke-SafeRequest -Uri $url -Timeout 8; if ($resp) {
        $rc = if ($resp.StatusCode) { $resp.StatusCode } else { 0 }; $body = if ($resp.Content) { $resp.Content } else { "" }
        $waf = $null
        if ($rc -eq 406 -or $body -match "(?i)(cloudflare|cf-ray|cf-cache-status)") { $waf = "Cloudflare" }
        elseif ($rc -eq 403 -and $body -match "(?i)(ModSecurity|Request blocked|Not acceptable)") { $waf = "ModSecurity" }
        elseif ($body -match "(?i)(awswaf|AWS WAF|Amazon Web Services)") { $waf = "AWS WAF" }
        elseif ($body -match "(?i)(F5|Big-IP|ASM)") { $waf = "F5 ASM" }
        elseif ($body -match "(?i)(Akamai|GHOST)") { $waf = "Akamai" }
        elseif ($body -match "(?i)(Imperva|Incapsula)") { $waf = "Imperva" }
        elseif ($body -match "(?i)(Sucuri|CloudProxy)") { $waf = "Sucuri" }
        elseif ($body -match "(?i)(Barracuda)") { $waf = "Barracuda" }
        elseif ($body -match "(?i)(Fortinet|FortiWeb)") { $waf = "FortiWeb" }
        if ($waf) { Write-Log "WAF detected: $waf" "Yellow" "!"; $null = Add-Finding -Type "WAF/Firewall Detected" -Severity "Info" -Domain $Domain -Url $url -Finding "WAF detected: $waf" -Detail "$waf is protecting this domain" -Recommendation "May block some scan payloads; consider stealth mode" -Confidence 85 }
        else { Write-Log "No WAF detected" "Gray" "-" } } } catch {}
}

function Invoke-DNSTest {
    param([string]$Domain)
    Write-Log "DNS testing $Domain..." "Gray" "*"
    try { $entry = [System.Net.Dns]::GetHostEntry($Domain); $ips = $entry.AddressList | % { $_.IPAddressToString }; Write-Log "IPs: $($ips -join ', ')" "Cyan" ">"
        $null = Add-Finding -Type "DNS Resolution" -Severity "Info" -Domain $Domain -Url "dns://$Domain" -Finding "DNS resolves to $($ips -join ', ')" -Detail "Domain resolves to $($ips.Count) IP address(es)" -Recommendation "Ensure DNS records are correct" -Confidence 100
        $public = $ips | Where-Object { $_ -notmatch "^(10\.|172\.(1[6-9]|2[0-9]|3[01])|192\.168\.|127\.|169\.254\.)" }; if ($public.Count -gt 0) { $null = Add-Finding -Type "Public IP Exposure" -Severity "Low" -Domain $Domain -Url "dns://$Domain" -Finding "Public IP: $($public -join ', ')" -Detail "Domain resolves to public IP(s)" -Recommendation "Use CDN/WAF to mask origin IP" -Confidence 100 } }
    catch { Write-Log "DNS resolution failed" "Yellow" "-" }
}

function Invoke-NetworkVulnScan {
    param([string]$Domain)
    Write-Log "Network vulnerability checks..." "Gray" "*"
    if ($global:SOOpenPorts -contains 445) { Write-Log "SMB port 445 open - check EternalBlue/MS17-010" "Yellow" "!"; $null = Add-Finding -Type "SMB Exposed" -Severity "High" -Domain $Domain -Url "tcp://$Domain:445" -Finding "SMB port 445 exposed" -Detail "Potential EternalBlue (MS17-010) or other SMB vulnerabilities" -Recommendation "Disable SMBv1; patch MS17-010; restrict to trusted networks" -Confidence 70 }
    if ($global:SOOpenPorts -contains 3389) { Write-Log "RDP port 3389 open" "Yellow" "!"; $null = Add-Finding -Type "RDP Exposed" -Severity "High" -Domain $Domain -Url "tcp://$Domain:3389" -Finding "RDP port 3389 exposed" -Detail "Remote Desktop accessible - potential BlueKeep (CVE-2019-0708) risk" -Recommendation "Restrict RDP via VPN; enable NLA; apply patches" -Confidence 80 }
    if ($global:SOOpenPorts -contains 23) { Write-Log "Telnet port 23 open - insecure" "Red" "!"; $null = Add-Finding -Type "Telnet Exposed" -Severity "Critical" -Domain $Domain -Url "tcp://$Domain:23" -Finding "Telnet port 23 exposed" -Detail "Telnet sends credentials in cleartext" -Recommendation "Replace Telnet with SSH" -Confidence 95 }
    if ($global:SOOpenPorts -contains 21) { Write-Log "FTP port 21 open - check anonymous" "Yellow" "!"; try { $ar = Send-Raw -Hostname $Domain -Port 21 -Request "USER anonymous`r`nPASS anonymous`r`nPWD`r`n" -TimeoutMs 5000; if ($ar -match "230") { $null = Add-Finding -Type "FTP Anonymous Access" -Severity "High" -Domain $Domain -Url "ftp://$Domain:21" -Finding "Anonymous FTP login allowed" -Detail "FTP server permits anonymous access" -Recommendation "Disable anonymous FTP access" -Confidence 90 } } catch {} }
    if ($global:SOOpenPorts -contains 110 -or $global:SOOpenPorts -contains 995) { Write-Log "POP3 port open - cleartext credentials" "Yellow" "!"; $null = Add-Finding -Type "POP3 Exposed" -Severity "Medium" -Domain $Domain -Url "tcp://$Domain:110" -Finding "POP3 port open" -Detail "POP3 sends credentials in cleartext" -Recommendation "Use POP3S (995) with TLS" -Confidence 80 }
    if ($global:SOOpenPorts -contains 143 -or $global:SOOpenPorts -contains 993) { Write-Log "IMAP port open" "Yellow" "!"; $null = Add-Finding -Type "IMAP Exposed" -Severity "Medium" -Domain $Domain -Url "tcp://$Domain:143" -Finding "IMAP port open" -Detail "IMAP accessible" -Recommendation "Use IMAPS (993) with TLS" -Confidence 70 }
    if ($global:SOOpenPorts -contains 25 -or $global:SOOpenPorts -contains 465 -or $global:SOOpenPorts -contains 587) { Write-Log "SMTP port open - potential open relay" "Yellow" "!"; $null = Add-Finding -Type "SMTP Exposed" -Severity "Medium" -Domain $Domain -Url "tcp://$Domain:25" -Finding "SMTP port open" -Detail "Mail server accessible - test for open relay" -Recommendation "Restrict SMTP to authenticated users only" -Confidence 70 }
    if ($global:SOOpenPorts -contains $null -and ($global:SOOpenPorts|Measure-Object).Count -eq 0) { }
}

function Invoke-IPReputation {
    param([string]$Domain)
    Write-Log "IP reputation check..." "Gray" "*"
    try { $entry = [System.Net.Dns]::GetHostEntry($Domain); $ip = ($entry.AddressList|Select-Object -First 1).IPAddressToString
        $null = Add-Finding -Type "IP Reputation" -Severity "Info" -Domain $Domain -Url "ip://$ip" -Finding "IP: $ip" -Detail "Verify reputation at VirusTotal, AbuseIPDB" -Recommendation "Monitor IP reputation for blacklisting" -Confidence 50 }
    catch {}
}

function Invoke-IDSDetection {
    param([string]$Domain)
    Write-Log "Testing IDS/IPS detection..." "Gray" "*"
    $susPayloads = @("../../../etc/passwd","' OR 1=1--","<script>alert(1)</script>","1' OR SLEEP(5)--","`${jndi:ldap://test}")
    $detected = $false
    foreach ($pl in $susPayloads) {
        $url = "https://$Domain/?p=$([System.Net.WebUtility]::UrlEncode($pl))"
        try { $resp = Invoke-SafeRequest -Uri $url -Timeout 8; if ($resp -and $resp.StatusCode -eq 406 -or ($resp -and $resp.Content -match "(?i)(blocked|denied|rejected|forbidden|attack detected)")) {
            Write-Log "IDS/IPS detected blocking payload: $pl" "Yellow" "!"; $detected = $true; break } } catch {} }
    if (-not $detected) { Write-Log "No obvious IDS/IPS blocking" "Gray" "-" }
}

function Invoke-NetworkTopology {
    param([string]$Domain)
    Write-Log "Mapping network topology..." "Cyan" "*"
    try {
        $entry = [System.Net.Dns]::GetHostEntry($Domain)
        $ips = $entry.AddressList | Where-Object { $_.AddressFamily -eq "InterNetwork" } | ForEach-Object { $_.IPAddressToString }
        $ip = $ips | Select-Object -First 1
        if (-not $ip) { Write-Log "No IPv4 to map" "Gray" "-"; return }
        $ipParts = $ip -split '\.'
        $class = if ([int]$ipParts[0] -le 126) { "A" } elseif ([int]$ipParts[0] -le 191) { "B" } elseif ([int]$ipParts[0] -le 223) { "C" } else { "D/E" }
        $subnetMask = switch ($class) { "A" { "255.0.0.0" } "B" { "255.255.0.0" } "C" { "255.255.255.0" } default { "255.255.255.0" } }
        $networkAddr = "$($ipParts[0]).$($ipParts[1]).$($ipParts[2]).0"
        $broadcastAddr = "$($ipParts[0]).$($ipParts[1]).$($ipParts[2]).255"
        Write-Log "IP Class: $class | Mask: $subnetMask" "Gray" ">"
        Write-Log "Network: $networkAddr/$($ipParts[0])" "Gray" ">"
        Write-Log "Broadcast: $broadcastAddr" "Gray" ">"
        $null = Add-Finding -Type "Network/Topology" -Severity "Info" -Domain $Domain -Url "ip://$ip" -Finding "Network Topology: Class $class, $networkAddr/24" -Detail "IP: $ip | Class: $class | Subnet: $networkAddr/24 | Broadcast: $broadcastAddr" -Recommendation "Map adjacent hosts in same subnet for lateral movement risk" -Confidence 70
        Write-Log "Probing nearby hosts..." "Gray" "*"
        $nearbyFound = 0
        for ($lastOctet = 1; $lastOctet -le 254 -and $nearbyFound -lt 10; $lastOctet++) {
            $testIP = "$($ipParts[0]).$($ipParts[1]).$($ipParts[2]).$lastOctet"
            if ($testIP -eq $ip) { continue }
            $ping = Test-Connection -ComputerName $testIP -Count 1 -Quiet -ErrorAction SilentlyContinue
            if ($ping) {
                $nearbyFound++
                try { $nearbyHost = [System.Net.Dns]::GetHostEntry($testIP); $nhName = $nearbyHost.HostName } catch { $nhName = "unknown" }
                Write-Log "  Nearby host: $testIP ($nhName)" "Green" "+"
            }
        }
        if ($nearbyFound -gt 0) {
            $null = Add-Finding -Type "Network/Topology" -Severity "Medium" -Domain $Domain -Url "ip://$ip" -Finding "Nearby hosts: $nearbyFound active in same subnet" -Detail "Found $nearbyFound active hosts near $ip in the /24 subnet" -Recommendation "Map all adjacent hosts for full network topology" -Confidence 70
        } else { Write-Log "No nearby hosts responded to ping" "Gray" "*" }
    } catch { Write-Log "Network topology mapping failed" "Yellow" "-" }
}

function Invoke-ServiceVulnScan {
    param([string]$Domain)
    Write-Log "Scanning services for known vulnerabilities..." "Cyan" "*"
    $servicePorts = @(
        @{p=21;n="FTP";db="ftp";vulns=@("Anonymous access","Cleartext credentials","VSFTPD backdoor (CVE-2011-2523)")}
        @{p=22;n="SSH";db="openssh";vulns=@("Weak cipher support","User enumeration","CVE-2020-15778 SCP injection")}
        @{p=23;n="Telnet";db="telnet";vulns=@("Cleartext everything","Default credentials","No encryption")}
        @{p=25;n="SMTP";db="smtp";vulns=@("Open relay","User enumeration (VRFY/EXPN)","Cleartext")}
        @{p=53;n="DNS";db="dns";vulns=@("Zone transfer","Cache poisoning","Amplification DDoS")}
        @{p=80;n="HTTP";db="apache";vulns=@("Web app vulnerabilities","Directory listing","Default pages")}
        @{p=110;n="POP3";db="pop3";vulns=@("Cleartext credentials","Buffer overflow")}
        @{p=135;n="RPC";db="rpc";vulns=@("MS-RPC exposed","Remote code execution","MS08-067")}
        @{p=139;n="NetBIOS";db="smb";vulns=@("Share enumeration","User/SID enumeration","Null session")}
        @{p=143;n="IMAP";db="imap";vulns=@("Cleartext credentials","Buffer overflow")}
        @{p=161;n="SNMP";db="snmp";vulns=@("Default community strings","Information disclosure","MIB walk")}
        @{p=389;n="LDAP";db="ldap";vulns=@("Null bind","Anonymous queries","Information disclosure")}
        @{p=443;n="HTTPS";db="apache";vulns=@("SSL/TLS misconfig","Web app vulnerabilities","Heartbleed")}
        @{p=445;n="SMB";db="smb";vulns=@("EternalBlue (MS17-010)","SMB relay","SMBv1 enabled")}
        @{p=500;n="IKE";db="ipsec";vulns=@("Aggressive mode pre-shared key capture","VPN fingerprinting")}
        @{p=502;n="Modbus";db="modbus";vulns=@("No authentication","Protocol vulnerability")}
        @{p=503;n="RPC";db="rpc";vulns=@("Exposed RPC services")}
        @{p=514;n="Syslog";db="syslog";vulns=@("Cleartext logging","Log injection","Information disclosure")}
        @{p=587;n="SMTP Submission";db="smtp";vulns=@("STARTTLS downgrade","Cleartext fallback")}
        @{p=631;n="IPP";db="ipp";vulns=@("Printer information disclosure","Remote printing")}
        @{p=636;n="LDAPS";db="ldap";vulns=@("Weak certificate","Anonymous queries")}
        @{p=993;n="IMAPS";db="imap";vulns=@("TLS misconfiguration","Weak ciphers")}
        @{p=995;n="POP3S";db="pop3";vulns=@("TLS misconfiguration","Weak ciphers")}
        @{p=1433;n="MSSQL";db="mssql";vulns=@("Default SA password","SQL injection","Exposed database")}
        @{p=1521;n="Oracle DB";db="oracle";vulns=@("Default accounts (scott/tiger)","TNS poisoning","Unauthenticated access")}
        @{p=2049;n="NFS";db="nfs";vulns=@("Export listing","No root squash","Sensitive shares")}
        @{p=2082;n="cPanel";db="cpanel";vulns=@("Default credentials","Version exploits")}
        @{p=3306;n="MySQL";db="mysql";vulns=@("Default root (no password)","CVE-2023-21971","Exposed database")}
        @{p=3389;n="RDP";db="rdp";vulns=@("BlueKeep CVE-2019-0708","Credential harvesting","NLA disabled")}
        @{p=5432;n="PostgreSQL";db="postgresql";vulns=@("Default postgres account","Trust authentication","CVE-2022-2625")}
        @{p=5900;n="VNC";db="vnc";vulns=@("No authentication","Cleartext passwords","Default password")}
        @{p=5984;n="CouchDB";db="couchdb";vulns=@("Unauthenticated access","Default config")}
        @{p=6379;n="Redis";db="redis";vulns=@("No authentication","Default config","Sensitive data exposure")}
        @{p=8080;n="HTTP-Proxy";db="apache";vulns=@("Open proxy","Directory listing","Default pages")}
        @{p=8443;n="HTTPS-Alt";db="apache";vulns=@("SSL/TLS misconfig","Web app vulnerabilities")}
        @{p=9090;n="WebLogic";db="weblogic";vulns=@("CVE-2023-21839","CVE-2023-21931","Admin console exposed")}
        @{p=9200;n="Elasticsearch";db="elasticsearch";vulns=@("Unauthenticated access","Data exposure","CVE-2021-44228 Log4j")}
        @{p=9300;n="Elasticsearch-TS";db="elasticsearch";vulns=@("Cluster communication exposed")}
        @{p=11211;n="Memcached";db="memcached";vulns=@("No authentication","Amplification DDoS","Data exposure")}
        @{p=27017;n="MongoDB";db="mongodb";vulns=@("No authentication","Data exposure","Default config")}
    )
    foreach ($sv in $servicePorts) {
        if ($global:SOOpenPorts -contains $sv.p) {
            Write-Log "  Service: $($sv.n) (port $($sv.p))" "Yellow" "*"
            foreach ($v in $sv.vulns) {
                Write-Log "    - $v" "Gray" ">"
            }
            $vulnList = ($sv.vulns | Select-Object -First 3) -join "; "
            $null = Add-Finding -Type "Service/Vulnerability" -Severity "Medium" -Domain $Domain -Url "tcp://${Domain}:$($sv.p)" -Finding "$($sv.n) vulnerability assessment" -Detail "Known risks for $($sv.n): $vulnList" -Recommendation "Disable $($sv.n) if not needed; apply vendor patches; restrict access" -Confidence 65
        }
    }
}

function Invoke-NetworkAssessment {
    param([string]$Domain)
    Write-Log "Performing full network security assessment..." "Cyan" "*"
    $score = 100
    $warnings = @()
    $critical = @()
    $openCount = if ($global:SOOpenPorts) { $global:SOOpenPorts.Count } else { 0 }
    if ($openCount -gt 20) { $score -= 20; $warnings += "Excessive open ports ($openCount)" }
    if ($openCount -gt 10) { $score -= 10; $warnings += "Many open ports ($openCount)" }
    if ($global:SOOpenPorts -contains 23) { $score -= 15; $critical += "Telnet (port 23)" }
    if ($global:SOOpenPorts -contains 21) { $score -= 10; $critical += "FTP (port 21)" }
    if ($global:SOOpenPorts -contains 445) { $score -= 10; $warnings += "SMB (port 445)" }
    if ($global:SOOpenPorts -contains 3389) { $score -= 5; $warnings += "RDP (port 3389)" }
    if ($global:SOOpenPorts -contains 6379) { $score -= 10; $critical += "Redis (port 6379)" }
    if ($global:SOOpenPorts -contains 27017) { $score -= 10; $critical += "MongoDB (port 27017)" }
    if ($global:SOOpenPorts -contains 9200) { $score -= 10; $critical += "Elasticsearch (port 9200)" }
    if ($global:SOOpenPorts -contains 3306) { $score -= 10; $critical += "MySQL (port 3306)" }
    if ($global:SOOpenPorts -contains 5432) { $score -= 5; $warnings += "PostgreSQL (port 5432)" }
    if ($global:SOOpenPorts -contains 1433) { $score -= 5; $warnings += "MSSQL (port 1433)" }
    $score = [Math]::Max(0, $score)
    $grade = if ($score -ge 80) { "A" } elseif ($score -ge 60) { "B" } elseif ($score -ge 40) { "C" } elseif ($score -ge 20) { "D" } else { "F" }
    Write-Log "Network Security Score: $score/100 (Grade $grade)" "Yellow" "*"
    $detail = "Security score: $score/100 (Grade $grade). "
    if ($critical.Count -gt 0) { $detail += "CRITICAL services exposed: $($critical -join ', '). " }
    if ($warnings.Count -gt 0) { $detail += "Warnings: $($warnings -join ', '). " }
    $detail += "Total open ports: $openCount."
    $null = Add-Finding -Type "Network/Assessment" -Severity $(if ($score -lt 40){'Critical'}elseif($score -lt 70){'High'}elseif($score -lt 90){'Medium'}else{'Low'}) -Domain $Domain -Url "tcp://$Domain" -Finding "Network Security Assessment: $score/100 (Grade $grade)" -Detail $detail -Recommendation "Close unnecessary ports; disable insecure services (Telnet, FTP); use VPN; implement firewall rules" -Confidence 90
    Write-Log "Network assessment complete" "Green" "*"
}

$global:SONetworkLoaded = $true
Write-Log "Network Security module loaded with topology mapping and assessment" -Color "Green"
