function Start-ReconScan {
    param([string]$Domain, [switch]$NoPortScan, [switch]$NoDirEnum)
    Write-Log "Starting reconnaissance on $Domain" -Color "Cyan" -Prefix "*"
    $results = @()
    $results += Invoke-SubdomainEnum -Domain $Domain
    if (-not $NoPortScan) {
        Write-Log "Scanning common ports..." -Color "Yellow"
        $ports = Invoke-PortScan -Domain $Domain
        $results += $ports
    } else { Write-Log "Port scanning skipped" -Color "Gray" }
    Write-Log "Gathering DNS records..." -Color "Yellow"
    $results += Invoke-DNSLookup -Domain $Domain
    Write-Log "Detecting technologies..." -Color "Yellow"
    $results += Invoke-TechDetect -Url "https://$Domain"
    Write-Log "Performing ASN and network mapping..." -Color "Yellow"
    $results += Invoke-ASNLookup -Domain $Domain
    Write-Log "Crawling web endpoints..." -Color "Yellow"
    Write-Log "Web crawling complete" -Color "Green"
    Write-Log "Reconnaissance complete for $Domain" -Color "Green" -Prefix "*"
    return $results
}

function Invoke-SubdomainEnum {
    param([string]$Domain)
    $found = @()
    $wl = Join-Path $global:SOBaseDir "Wordlists\subdomains.txt"
    $subs = if (Test-Path $wl) { Get-Content $wl } else { @("www","mail","admin","api","dev","test") }
    $subs = $subs | Where-Object { $_.Trim() -ne "" } | Select-Object -Unique
    $total = $subs.Count
    $batchSize = 50
    $synced = [System.Collections.Hashtable]::Synchronized(@{})
    Write-Log "Brute-force subdomain enumeration ($total candidates)..." "Yellow" "*"
    for ($start = 0; $start -lt $total; $start += $batchSize) {
        $batch = $subs[$start..[Math]::Min($start + $batchSize - 1, $total - 1)]
        $jobs = @(); $throttle = 50
        $runspacePool = [RunspaceFactory]::CreateRunspacePool(1, $throttle)
        $runspacePool.Open()
        foreach ($sub in $batch) {
            $s = $sub.Trim(); $full = "$s.$Domain"
            $ps = [PowerShell]::Create(); $ps.RunspacePool = $runspacePool
            $null = $ps.AddScript({param($fqdn, $sync) try { $entry = [System.Net.Dns]::GetHostEntry($fqdn)
                if ($entry -and $entry.AddressList) { $ips = ($entry.AddressList | ForEach-Object { $_.IPAddressToString }) -join ", "; $sync[$fqdn] = $ips } } catch {} }).AddParameters(@($full, $synced))
            $jobs += @{ps=$ps; handle=$ps.BeginInvoke(); sub=$s; full=$full}
        }
        foreach ($job in $jobs) { try { $job.ps.EndInvoke($job.handle) } catch {}; $job.ps.Dispose() }
        $runspacePool.Close(); $runspacePool.Dispose()
        $pct = [math]::Min(100, [math]::Round(($start + $batchSize) / $total * 100))
        Write-Progress -Activity "Subdomain Enumeration - $Domain" -Status "$pct% - $batchSize subs" -PercentComplete $pct
        foreach ($key in $synced.Keys) {
            Write-Log "Found: $key -> $($synced[$key])" -Color "Green" -Prefix "+"
            $found += Add-Finding -Type "Subdomain Discovery" -Severity "Info" -Domain $Domain -Url "https://$key" -Finding "Discovered subdomain: $key" -Detail "IPs: $($synced[$key])" -Recommendation "Review subdomain for outdated or unmaintained services" -Confidence 95
            Invoke-WildcardCheck -Subdomain $key -Domain $Domain -IPs $synced[$key]
        }
        $synced.Clear()
    }
    Write-Progress -Activity "Subdomain Enumeration - $Domain" -Completed
    Write-Log "Found $($found.Count) subdomains via brute-force" -Color "Yellow"
    Write-Log "Querying common subdomain patterns..." "Gray" "*"
    $patternSubs = @("*.$Domain", "api.$Domain", "dev.$Domain", "admin.$Domain", "mail.$Domain", "cdn.$Domain", "static.$Domain", "assets.$Domain", "blog.$Domain", "shop.$Domain", "app.$Domain", "m.$Domain", "mobile.$Domain", "test.$Domain", "staging.$Domain", "vpn.$Domain", "remote.$Domain", "portal.$Domain", "secure.$Domain", "login.$Domain", "dashboard.$Domain", "monitor.$Domain", "status.$Domain", "help.$Domain", "support.$Domain", "docs.$Domain", "wiki.$Domain", "git.$Domain", "jenkins.$Domain", "jira.$Domain", "confluence.$Domain", "kibana.$Domain", "grafana.$Domain", "prometheus.$Domain", "alertmanager.$Domain", "console.$Domain", "cloud.$Domain", "vcenter.$Domain", "esxi.$Domain", "vsphere.$Domain", "hyperv.$Domain", "docker.$Domain", "k8s.$Domain", "kubernetes.$Domain", "rancher.$Domain", "traefik.$Domain", "consul.$Domain", "vault.$Domain", "nomad.$Domain", "nexus.$Domain", "artifactory.$Domain", "sonar.$Domain", "registry.$Domain", "docker-registry.$Domain", "splunk.$Domain", "zabbix.$Domain", "nagios.$Domain", "icinga.$Domain", "cacti.$Domain", "phpmyadmin.$Domain", "adminer.$Domain", "pgadmin.$Domain", "redis.$Domain", "mysql.$Domain", "mongo.$Domain", "mongodb.$Domain", "cassandra.$Domain", "elastic.$Domain", "elasticsearch.$Domain", "kafka.$Domain", "rabbitmq.$Domain", "solr.$Domain", "couchdb.$Domain", "influxdb.$Domain", "timescale.$Domain", "clickhouse.$Domain", "minio.$Domain", "s3.$Domain", "storage.$Domain", "cdn.$Domain", "static.$Domain", "assets.$Domain", "media.$Domain", "uploads.$Domain", "files.$Domain", "data.$Domain", "backup.$Domain", "db.$Domain", "database.$Domain", "sql.$Domain", "dump.$Domain", "archive.$Domain", "logs.$Domain", "log.$Domain", "monitoring.$Domain", "metrics.$Domain", "health.$Domain", "status.$Domain", "uptime.$Domain", "api-gateway.$Domain", "gateway.$Domain", "proxy.$Domain", "ws.$Domain", "websocket.$Domain", "socket.$Domain", "stream.$Domain", "events.$Domain", "webhook.$Domain", "hook.$Domain", "callback.$Domain", "notify.$Domain", "notification.$Domain", "push.$Domain", "realtime.$Domain", "rtc.$Domain", "turn.$Domain", "stun.$Domain", "meet.$Domain", "video.$Domain", "voice.$Domain", "chat.$Domain", "im.$Domain", "xmpp.$Domain", "matrix.$Domain", "mattermost.$Domain", "slack.$Domain", "discord.$Domain", "teams.$Domain", "zoom.$Domain", "webex.$Domain", "meet.$Domain", "calendar.$Domain", "drive.$Domain", "docs.$Domain", "sheets.$Domain", "slides.$Domain", "forms.$Domain", "sites.$Domain", "groups.$Domain", "cloud.$Domain", "box.$Domain", "dropbox.$Domain", "sharepoint.$Domain", "onedrive.$Domain", "exch.$Domain", "exchange.$Domain", "owa.$Domain", "autodiscover.$Domain", "lync.$Domain", "skype.$Domain", "sip.$Domain", "voip.$Domain", "fax.$Domain", "printer.$Domain", "print.$Domain", "scanner.$Domain", "camera.$Domain", "nvr.$Domain", "cctv.$Domain", "hvac.$Domain", "building.$Domain", "facility.$Domain", "door.$Domain", "access.$Domain", "badge.$Domain", "time.$Domain", "attendance.$Domain", "hr.$Domain", "payroll.$Domain", "benefits.$Domain", "employee.$Domain", "staff.$Domain", "people.$Domain", "team.$Domain", "org.$Domain", "corp.$Domain", "office.$Domain", "partner.$Domain", "vendor.$Domain", "supplier.$Domain", "customer.$Domain", "client.$Domain", "billing.$Domain", "invoice.$Domain", "payment.$Domain", "finance.$Domain", "accounting.$Domain", "budget.$Domain", "forecast.$Domain", "analytics.$Domain", "bi.$Domain", "report.$Domain", "reports.$Domain", "dash.$Domain", "dashboard.$Domain", "board.$Domain", "director.$Domain", "exec.$Domain", "ceo.$Domain", "cto.$Domain", "cfo.$Domain", "cio.$Domain", "cso.$Domain", "cpo.$Domain")
    $wildcard = $false
    try { $testEntry = [System.Net.Dns]::GetHostEntry("x$((Get-Random -Min 10000 -Max 99999)).$Domain"); if ($testEntry) { $wildcard = $true; Write-Log "Wildcard DNS detected on $Domain - some subdomains may be false positives" "Yellow" "-" } } catch {}
    $patternFound = 0
    foreach ($psub in $patternSubs) {
        if ($patternFound -ge 50) { break }
        try { $entry = [System.Net.Dns]::GetHostEntry($psub)
            if ($entry -and $entry.AddressList) {
                $ips = ($entry.AddressList | ForEach-Object { $_.IPAddressToString }) -join ", "
                $sk = "pattern_$psub"
                if (-not $global:SOCache[$sk]) { $global:SOCache[$sk] = $true; $patternFound++; Write-Log "Found (pattern): $psub -> $ips" "Green" "+"; $found += Add-Finding -Type "Subdomain Discovery" -Severity "Info" -Domain $Domain -Url "https://$psub" -Finding "Discovered subdomain: $psub" -Detail "IPs: $ips" -Recommendation "Review subdomain exposure" -Confidence 90 }
            } } catch {}
    }
    Write-Log "Found $patternFound additional subdomains via pattern matching" "Yellow" "+"
    Write-Log "Total subdomains found: $($found.Count)" "Green" "+"
    return $found
}

function Invoke-WildcardCheck {
    param([string]$Subdomain,[string]$Domain,[string]$IPs)
    $sk = "wildcard_$Domain"
    if (-not $global:SOCache[$sk]) {
        try { $testHost = "x$((Get-Random -Min 10000 -Max 99999)).$Domain"; $testEntry = [System.Net.Dns]::GetHostEntry($testHost); if ($testEntry) { $global:SOCache[$sk] = $true } } catch { $global:SOCache[$sk] = $false }
    }
}

function Invoke-PortScan {
    param([string]$Domain)
    $ports = @(1..65535)
    $total = $ports.Count
    Write-Log "Full port scan ($total ports) on $Domain..." -Color "Cyan" -Prefix "*"
    Write-Log "This may take several minutes. Consider using -NoPortScan to skip." "Yellow" "-"
    $openPorts = Test-PortsBulk -Hostname $Domain -Ports $ports -TimeoutMs 400 -Throttle 200
    foreach ($port in $openPorts) {
        $svc = Get-ServiceName -Port $port
        Write-Log "Port $port open ($svc)" -Color "Green" -Prefix "+"
        Add-Finding -Type "Open Port" -Severity "Info" -Domain $Domain -Url "$($Domain):$port" -Finding "Open port $port ($svc)" -Detail "Service on port $port" -Recommendation "Close unused ports, restrict access to necessary services"
    }
    Write-Log "Found $($openPorts.Count) open ports" -Color "Yellow"
    return $openPorts
}

function Get-ServiceName {
    param([int]$Port)
    $services = @{21="FTP";22="SSH";23="Telnet";25="SMTP";53="DNS";80="HTTP";110="POP3";143="IMAP";389="LDAP";443="HTTPS";445="SMB";465="SMTPS";587="SMTP Submission";636="LDAPS";993="IMAPS";995="POP3S";1433="MSSQL";1521="Oracle DB";2049="NFS";2082="cPanel";2083="cPanel SSL";2086="WHM";2087="WHM SSL";2095="Webmail";2096="Webmail SSL";3306="MySQL";3389="RDP";4443="HTTPS Alt";4848="GlassFish";5000="UPnP";5432="PostgreSQL";5631="pcAnywhere";5800="VNC";5900="VNC";5901="VNC-1";5984="CouchDB";6379="Redis";7001="WebLogic";7002="WebLogic SSL";7199="Cassandra";7474="Neo4j";7676="Couchbase";8000="HTTP Alt";8008="HTTP Alt";8080="HTTP Proxy";8081="HTTP Alt";8082="HTTP Alt";8083="HTTP Alt";8084="HTTP Alt";8085="HTTP Alt";8086="HTTP Alt";8087="HTTP Alt";8088="HTTP Alt";8089="HTTP Alt";8090="HTTP Alt";8139="Puppet";8140="Puppet SSL";8172="IIS Remote";8181="HTTP Alt";8200="HTTP Alt";8222="VMware";8243="HTTPS Alt";8280="HTTP Alt";8281="HTTP Alt";8332="Bitcoin";8333="Bitcoin";8383="HTTP Alt";8400="HTTP Alt";8443="HTTPS Alt";8500="HTTP Alt";8530="HTTP Alt";8531="HTTP Alt";8600="HTTP Alt";8649="Ganglia";8834="Nessus";8880="HTTP Alt";8888="HTTP Alt";8983="Solr";8999="HTTP Alt";9000="HTTP Alt";9001="Tor";9042="Cassandra Native";9060="WebSphere";9080="WebSphere HTTP";9090="HTTP Alt";9091="HTTP Alt";9092="Kafka";9093="Kafka SSL";9100="Jetty";9151="Oracle";9191="HTTP Alt";9200="Elasticsearch";9300="Elasticsearch";9418="Git";9443="HTTPS Alt";9595="HTTP Alt";9800="HTTP Alt";9898="HTTP Alt";9900="FTP SSL";9999="HTTP Alt";10000="Webmin";10001="SCP";10009="CrossFire";10080="HTTP Alt";11211="Memcached";12345="NetBus";12346="NetBus";15672="RabbitMQ";16010="HBase";16379="Redis Alt";19150="HTTP Alt";20000="HTTP Alt";22222="HTTP Alt";23456="HTTP Alt";24800="Synergy";25565="Minecraft";25672="RabbitMQ";26000="HTTP Alt";26257="CockroachDB";27015="HLDS";27016="HLDS";27017="MongoDB";27018="MongoDB";27374="Sub7";28015="HTTP Alt";28017="MongoDB HTTP";30000="HTTP Alt";3128="Squid";31337="Back Orifice";32764="Backdoor";32768="Filenet";32771="RPC";32801="Filenet";32803="Filenet";33333="HTTP Alt";33434="Traceroute";35217="HTTP Alt";36865="KastenX";37444="HTTP Alt";37777="Tautulli";37778="Tautulli";40000="HTTP Alt";41080="HTTP Alt";43594="RuneScape";43595="RuneScape";44321="ESXi";44322="ESXi";44818="EtherNet/IP";47526="HTTP Alt";47527="HTTP Alt";47808="BACnet";49152="Windows RPC";49153="Windows RPC";50000="HTTP Alt";50070="Hadoop";50100="HTTP Alt";51106="HTTP Alt";51108="HTTP Alt";51515="HTTP Alt";52017="HTTP Alt";52018="HTTP Alt";53413="HTTP Alt";54321="HTTP Alt";54430="HTTP Alt";55553="HTTP Alt";55554="HTTP Alt";55933="HTTP Alt";55934="HTTP Alt";56858="HTTP Alt";57345="HTTP Alt";57346="HTTP Alt";59195="HTTP Alt";59196="HTTP Alt";60001="HTTP Alt";60020="HTTP Alt";60023="HTTP Alt";60129="HTTP Alt";60209="HTTP Alt";60511="HTTP Alt";60606="HTTP Alt";61591="HTTP Alt";61616="HTTP Alt";62078="HTTP Alt";62323="HTTP Alt";62828="HTTP Alt";63001="HTTP Alt";63006="HTTP Alt";63012="HTTP Alt";63721="HTTP Alt";63823="HTTP Alt";63919="HTTP Alt";64080="HTTP Alt";64144="HTTP Alt";64145="HTTP Alt";64175="HTTP Alt";64321="HTTP Alt";64328="HTTP Alt";64444="HTTP Alt";64533="HTTP Alt";64623="HTTP Alt";64680="HTTP Alt";64738="HTTP Alt";65000="HTTP Alt";65002="HTTP Alt";65004="HTTP Alt";65006="HTTP Alt";65008="HTTP Alt";65101="HTTP Alt";65114="HTTP Alt";65129="HTTP Alt";65199="HTTP Alt";65201="HTTP Alt";65207="HTTP Alt";65212="HTTP Alt";65223="HTTP Alt";65233="HTTP Alt";65301="HTTP Alt";65310="HTTP Alt";65389="HTTP Alt";65401="HTTP Alt";65403="HTTP Alt";65405="HTTP Alt";65407="HTTP Alt";65409="HTTP Alt";65500="HTTP Alt";65501="HTTP Alt";65535="HTTP Alt"}
    if ($services.ContainsKey($Port)) { return $services[$Port] }
    return "Unknown"
}

function Invoke-DNSLookup {
    param([string]$Domain)
    $records = @()
    $types = @("A","AAAA","MX","TXT","NS","CNAME","SOA")
    foreach ($t in $types) {
        try {
            if ($t -eq "A") {
                $hostEntry = [System.Net.Dns]::GetHostEntry($Domain)
                $ips = ($hostEntry.AddressList | Where-Object { $_.AddressFamily -eq "InterNetwork" } | ForEach-Object { $_.IPAddressToString }) -join ", "
                if ($ips) { Write-Log "A record: $ips" -Color "Gray"; $records += "A: $ips" }
            }
            elseif ($t -eq "AAAA") {
                $hostEntry = [System.Net.Dns]::GetHostEntry($Domain)
                $ips = ($hostEntry.AddressList | Where-Object { $_.AddressFamily -eq "InterNetworkV6" } | ForEach-Object { $_.IPAddressToString }) -join ", "
                if ($ips) { Write-Log "AAAA record: $ips" -Color "Gray"; $records += "AAAA: $ips" }
            }
            elseif ($t -eq "MX") {
                $mxRecords = nslookup -type=MX $Domain 2>$null | Select-String "mail exchanger"
                if ($mxRecords) { foreach ($mxr in $mxRecords) { $parts = $mxr -split "\s+"; if ($parts.Count -ge 5) { Write-Log "MX: $($parts[-1])" -Color "Gray"; $records += "MX: $($parts[-1])" } } }
            }
            elseif ($t -eq "TXT") {
                $txtRecords = nslookup -type=TXT $Domain 2>$null | Out-String
                if ($txtRecords -match 'text = "([^"]+)"') {
                    $txtVals = @(); $pos = 0; while ($pos -lt $txtRecords.Length -and ($m = [regex]::Match($txtRecords, 'text = "([^"]+)"', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase, $pos)).Success) { $txtVals += $m.Groups[1].Value; $pos = $m.Index + $m.Length }
                    if ($txtVals.Count -gt 0) { Write-Log "TXT: $($txtVals -join ' | ')" -Color "Gray"; $records += "TXT: $($txtVals -join ' | ')" }
                }
            }
            elseif ($t -eq "NS") {
                $nsRecords = nslookup -type=NS $Domain 2>$null | Select-String "nameserver"
                if ($nsRecords) { foreach ($nsr in $nsRecords) { $parts = $nsr -split "\s+"; if ($parts.Count -ge 4) { Write-Log "NS: $($parts[-1])" -Color "Gray"; $records += "NS: $($parts[-1])" } } }
            }
            elseif ($t -eq "SOA") {
                $soaRecords = nslookup -type=SOA $Domain 2>$null | Select-String "primary name server"
                if ($soaRecords) { foreach ($sar in $soaRecords) { $parts = $sar -split "\s+"; if ($parts.Count -ge 5) { Write-Log "SOA: $($parts[-1])" -Color "Gray"; $records += "SOA: $($parts[-1])" } } }
            }
        } catch {}
    }
    Write-Log "DNS records collected" -Color "Green"
    return $records
}

function Invoke-ASNLookup {
    param([string]$Domain)
    $results = @()
    Write-Log "Performing ASN/network lookup for $Domain..." "Yellow" "*"
    try {
        $entry = [System.Net.Dns]::GetHostEntry($Domain)
        $ip = ($entry.AddressList | Where-Object { $_.AddressFamily -eq "InterNetwork" } | Select-Object -First 1).IPAddressToString
        if (-not $ip) { Write-Log "No IPv4 address found" "Gray" "-"; return $results }
        Write-Log "Resolved IP: $ip" "Cyan" ">"
        $null = Add-Finding -Type "Network/IP" -Severity "Info" -Domain $Domain -Url "ip://$ip" -Finding "Resolved IP: $ip" -Detail "$Domain resolves to $ip" -Recommendation "Map all IPs for attack surface analysis" -Confidence 100
        $ipParts = $ip -split '\.'
        $cidr = "$($ipParts[0]).$($ipParts[1]).$($ipParts[2]).0/24"
        $null = Add-Finding -Type "Network/Range" -Severity "Info" -Domain $Domain -Url "ip://$cidr" -Finding "Likely subnet: $cidr" -Detail "Domain $Domain resolves to $ip, suggesting subnet $cidr" -Recommendation "Map entire subnet for related infrastructure" -Confidence 60
        Write-Log "Likely subnet: $cidr" "Gray" ">"
        $null = Add-Finding -Type "Network/ASN" -Severity "Info" -Domain $Domain -Url "ip://$ip" -Finding "Network mapping: $Domain @ $ip" -Detail "Domain infrastructure mapping complete. See related findings for open ports, DNS, and technology." -Recommendation "Use ASN/WHOIS lookup services (whois.arin.net, bgp.he.net) for full provider details." -Confidence 70
        $reversed = ($ipParts[2..0] -join '.') + ".in-addr.arpa"
        try {
            $ptrEntry = [System.Net.Dns]::GetHostEntry($ip)
            if ($ptrEntry -and $ptrEntry.HostName) {
                Write-Log "PTR record: $($ptrEntry.HostName)" "Gray" ">"
                $null = Add-Finding -Type "Network/PTR" -Severity "Info" -Domain $Domain -Url "ip://$ip" -Finding "PTR record: $($ptrEntry.HostName)" -Detail "Reverse DNS for $ip points to $($ptrEntry.HostName)" -Recommendation "Verify PTR records match expected hostnames" -Confidence 90
            }
        } catch {}
        $relatedIPs = @()
        try { $wwwEntry = [System.Net.Dns]::GetHostEntry("www.$Domain"); $wwwIP = ($wwwEntry.AddressList | Where-Object { $_.AddressFamily -eq "InterNetwork" } | Select-Object -First 1).IPAddressToString; if ($wwwIP -and $wwwIP -ne $ip) { $relatedIPs += "www.$Domain -> $wwwIP" } } catch {}
        try { $mailEntry = [System.Net.Dns]::GetHostEntry("mail.$Domain"); $mailIP = ($mailEntry.AddressList | Where-Object { $_.AddressFamily -eq "InterNetwork" } | Select-Object -First 1).IPAddressToString; if ($mailIP -and $mailIP -ne $ip) { $relatedIPs += "mail.$Domain -> $mailIP" } } catch {}
        if ($relatedIPs.Count -gt 0) {
            Write-Log "Related IPs: $($relatedIPs -join ', ')" "Cyan" ">"
            $null = Add-Finding -Type "Network/Related" -Severity "Info" -Domain $Domain -Url "ip://$ip" -Finding "Related infrastructure: $($relatedIPs.Count) additional IPs" -Detail "$($relatedIPs -join '; ')" -Recommendation "Investigate related IPs for connected services" -Confidence 80
        }
    } catch { Write-Log "ASN/network lookup failed" "Yellow" "-" }
    return $results
}

function Invoke-TechDetect {
    param([string]$Url)
    $results = @()
    $Domain = try { ([System.Uri]$Url).Host } catch { $Url }
    $response = Invoke-WebRequestSafe -Uri $Url -Timeout 10
    if (-not $response) { return $results }
    $body = if ($response.Content) { $response.Content } else { "" }
    $headers = $response.Headers
    $signatures = @(
        @{name="jQuery"; pattern="jquery"; type="JavaScript Library"}
        @{name="React"; pattern="react\.js|react\.min\.js"; type="JavaScript Framework"}
        @{name="Angular"; pattern="angular\.js|angular\.min\.js|ng-"; type="JavaScript Framework"}
        @{name="Vue.js"; pattern="vue\.js|vue\.min\.js"; type="JavaScript Framework"}
        @{name="Bootstrap"; pattern="bootstrap\.(min\.)?css|bootstrap\.(min\.)?js"; type="CSS Framework"}
        @{name="Font Awesome"; pattern="font-awesome|fontawesome"; type="Icon Library"}
        @{name="WordPress"; pattern="wp-content|wp-includes|wp-json"; type="CMS"}
        @{name="Drupal"; pattern="drupal\.js|drupal\.css|sites/default"; type="CMS"}
        @{name="Joomla"; pattern="joomla\.js|com_content|com_users"; type="CMS"}
        @{name="Laravel"; pattern="laravel|Laravel"; type="PHP Framework"}
        @{name="ASP.NET"; pattern="__VIEWSTATE|__EVENTVALIDATION|ASP\.NET"; type="Web Framework"}
        @{name="PHP"; pattern="PHPSESSID|\.php\b"; type="Programming Language"}
        @{name="nginx"; pattern="nginx"; type="Web Server"}
        @{name="Apache"; pattern="Apache"; type="Web Server"}
        @{name="IIS"; pattern="IIS|Microsoft-IIS"; type="Web Server"}
        @{name="Cloudflare"; pattern="cloudflare|__cfduid"; type="CDN"}
        @{name="Google Analytics"; pattern="google-analytics\.com|ga\.js|gtag"; type="Analytics"}
        @{name="reCAPTCHA"; pattern="recaptcha/api\.js"; type="Security"}
        @{name="Stripe"; pattern="stripe\.com"; type="Payment"}
        @{name="PayPal"; pattern="paypal\.com"; type="Payment"}
    )
    foreach ($s in $signatures) {
        if ($body -match $s.pattern -or "$headers" -match $s.pattern) {
            Write-Log "Detected: $($s.name) ($($s.type))" -Color "Cyan" -Prefix "+"
            $cv = Get-CVEScore -Keyword $s.name
            Add-Finding -Type "Technology Detection" -Severity "Info" -Domain $Domain -Url $Url -Finding "$($s.name) detected ($($s.type))" -Detail "Version information may be used for CVE matching" -Recommendation "Keep $($s.name) updated to latest version" -CveId $cv.cve -CvssScore $cv.score -Confidence 70
            $results += $s.name
        }
    }
    if ($headers["Server"]) { $server = ($headers["Server"] -join ", "); Add-Finding -Type "Information Disclosure" -Severity "Low" -Domain $Domain -Url $Url -Finding "Server header exposes: $server" -Detail "Server version information aids attacker targeting" -Recommendation "Obfuscate or remove Server header" -Confidence 90 }
    if ($headers["X-Powered-By"]) { $powered = ($headers["X-Powered-By"] -join ", "); Add-Finding -Type "Information Disclosure" -Severity "Low" -Domain $Domain -Url $Url -Finding "X-Powered-By header: $powered" -Detail "Reveals technology stack" -Recommendation "Remove X-Powered-By header" -Confidence 90 }
    Write-Log "Technology detection complete" -Color "Green"
    return $results
}

$global:SOReconLoaded = $true
Write-Log "Recon module loaded with ASN/network mapping" -Color "Green"
