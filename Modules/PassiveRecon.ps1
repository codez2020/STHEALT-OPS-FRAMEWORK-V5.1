#requires -Version 5.1
# PEN Framework - Passive Reconnaissance Module (crt.sh, Wayback, GitHub)

function Start-PassiveRecon {
    param([string]$Domain)
    Write-Log "Starting passive reconnaissance on $Domain" "Cyan" "*"
    $results = @()
    $results += Invoke-CrtSearch -Domain $Domain
    $results += Invoke-WaybackMachine -Domain $Domain
    $results += Invoke-GitHubDork -Domain $Domain
    Write-Log "Passive recon complete - $($results.Count) findings" "Green" "*"
    return $results
}

function Invoke-CrtSearch {
    param([string]$Domain)
    $results = @()
    Write-Log "Querying Certificate Transparency logs (crt.sh)..." "Yellow" "*"
    try {
        $resp = Invoke-WebRequestSafe -Uri "https://crt.sh/?q=%25.$Domain&output=json" -Timeout 15
        if (-not $resp -or -not $resp.Content) { return $results }
        $entries = $resp.Content | ConvertFrom-Json -ErrorAction SilentlyContinue
        if (-not $entries) { return $results }
        $subs = @{}
        foreach ($e in $entries) {
            if ($e.name_value) {
                $e.name_value -split "`n" | ForEach-Object {
                    $s = $_.Trim().ToLower() -replace '^\*\.', ''
                    if ($s -match "$([regex]::Escape($Domain))$" -and $s -ne $Domain) { $subs[$s] = $true }
                }
            }
        }
        $found = $subs.Keys | Sort-Object
        if ($found.Count -gt 0) {
            $sample = ($found | Select-Object -First 10) -join ', '
            Add-Finding -Type "Passive/" -Severity "Info" -Domain $Domain -Url "https://crt.sh/?q=%25.$Domain" -Finding "Certificate Transparency: $($found.Count) subdomains" -Detail "Found $($found.Count) subdomains via crt.sh: $sample" -Recommendation "Review exposed subdomains for attack surface reduction." -Confidence 90
            Write-Log "  crt.sh: $($found.Count) subdomains found" "Green" "+"
        }
    } catch { Write-Log "crt.sh query failed: $_" "Yellow" "-" }
    return $results
}

function Invoke-WaybackMachine {
    param([string]$Domain)
    $results = @()
    Write-Log "Querying Wayback Machine CDX..." "Yellow" "*"
    try {
        $resp = Invoke-WebRequestSafe -Uri "https://web.archive.org/cdx/search/cdx?url=$Domain/*&output=json&collapse=urlkey&fl=original&limit=100" -Timeout 15
        if (-not $resp -or -not $resp.Content) { return $results }
        $data = $resp.Content | ConvertFrom-Json -ErrorAction SilentlyContinue
        if (-not $data -or $data.Count -le 1) { return $results }
        $urls = @()
        for ($i = 1; $i -lt $data.Count; $i++) {
            $u = $data[$i][0]
            if ($u -and $urls.Count -lt 50) { $urls += $u }
        }
        if ($urls.Count -gt 0) {
            $endpoints = @()
            foreach ($u in $urls) { try { $p = ([System.Uri]$u).AbsolutePath; if ($p -and $p.Length -gt 1 -and $p -notin $endpoints) { $endpoints += $p } } catch {} }
            $epSample = ($endpoints | Select-Object -First 8) -join ', '
            Add-Finding -Type "Passive/" -Severity "Medium" -Domain $Domain -Url "https://web.archive.org/web/*/$Domain" -Finding "Wayback Machine: $($urls.Count) historical URLs" -Detail "Found $($urls.Count) historical URLs, $($endpoints.Count) unique paths. Sample: $epSample" -Recommendation "Review archived pages for hidden endpoints, parameters, and exposed credentials." -Confidence 85
            $paramUrls = $urls | Where-Object { $_ -match '\?[a-z_]+\=' }
            if ($paramUrls.Count -gt 0) {
                $params = @{}
                foreach ($pu in $paramUrls) {
                    $qs = if ($pu -match '\?(.+)') { $matches[1] } else { '' }
                    foreach ($pair in ($qs -split '&')) {
                        $k = ($pair -split '=')[0]
                        if ($k -and $k -notin $params.Keys) { $params[$k] = $true }
                    }
                }
                if ($params.Keys.Count -gt 0) {
                    $pSample = ($params.Keys | Select-Object -First 10) -join ', '
                    Add-Finding -Type "Passive/" -Severity "Medium" -Domain $Domain -Url "https://web.archive.org/web/*/$Domain" -Finding "Historical URL Parameters: $($params.Keys.Count) discovered" -Detail "Found $($params.Keys.Count) unique URL parameters: $pSample" -Recommendation "Test discovered parameters for injection vulnerabilities." -Confidence 75
                }
            }
            Write-Log "  Wayback: $($urls.Count) URLs, $($endpoints.Count) paths" "Green" "+"
        }
    } catch { Write-Log "Wayback query failed: $_" "Yellow" "-" }
    return $results
}

function Invoke-GitHubDork {
    param([string]$Domain)
    $results = @()
    Write-Log "Searching GitHub for exposed credentials..." "Yellow" "*"
    $dorks = @(
        "`"$Domain`" password",
        "`"$Domain`" secret",
        "`"$Domain`" api_key",
        "`"$Domain`" token",
        "`"$Domain`" JDBC",
        "`"$Domain`" mongodb",
        "`"$Domain`" password filetype:env",
        "`"$Domain`" password extension:sql",
        "`"$Domain`" BEGIN RSA PRIVATE KEY",
        "`"$Domain`" -token -secret password",
        "`"$Domain`" slack token",
        "`"$Domain`" aws_key",
        "`"$Domain`" access_key",
        "`"$Domain`" secret_key",
        "`"$Domain`" connection_string",
        "`"$Domain`" conn_string",
        "`"$Domain`" jdbc_connection",
        "`"$Domain`" redis://",
        "`"$Domain`" postgresql://",
        "`"$Domain`" mysql://",
        "`"$Domain`" mongodb://",
        "`"$Domain`" GITHUB_TOKEN",
        "`"$Domain`" GITLAB_TOKEN",
        "`"$Domain`" SLACK_TOKEN",
        "`"$Domain`" API_KEY",
        "`"$Domain`" APPSECRET",
        "`"$Domain`" client_secret",
        "`"$Domain`" .npmrc _auth",
        "`"$Domain`" .netrc",
        "`"$Domain`" s3.config",
        "`"$Domain`" s3.yml",
        "`"$Domain`" .env.production",
        "`"$Domain`" .env.development",
        "`"$Domain`" secrets.yml",
        "`"$Domain`" secrets.yaml",
        "`"$Domain`" credentials.json",
        "`"$Domain`" credentials.yml",
        "`"$Domain`" config.js",
        "`"$Domain`" config.py",
        "`"$Domain`" jwt_secret",
        "`"$Domain`" encryption_key",
        "`"$Domain`" signing_key",
        "`"$Domain`" hmac_secret",
        "`"$Domain`" private_key",
        "`"$Domain`" ssh-key",
        "`"$Domain`" pem file",
        "`"$Domain`" p12 file",
        "`"$Domain`" pfx file",
        "`"$Domain`" service_account",
        "`"$Domain`" google_application_credentials",
        "`"$Domain`" azure_connection",
        "`"$Domain`" storage_account",
        "`"$Domain`" container_connection"
    )
    $found = 0
    foreach ($dork in $dorks) {
        try {
            $query = [System.Net.WebUtility]::UrlEncode($dork)
            $resp = Invoke-WebRequestSafe -Uri "https://api.github.com/search/code?q=$query&per_page=3" -Timeout 10 -Headers @{"Accept"="application/vnd.github.v3+json"}
            if ($resp -and $resp.Content) {
                $json = $resp.Content | ConvertFrom-Json -ErrorAction SilentlyContinue
                if ($json -and $json.total_count -gt 0) {
                    $found += [int]$json.total_count
                    $items = $json.items | Select-Object -First 3
                    foreach ($item in $items) {
                        if ($item.html_url) {
                            Add-Finding -Type "Leak/" -Severity "High" -Domain $Domain -Url $item.html_url -Finding "GitHub Leak: $($item.repository.full_name)" -Detail "GitHub search '$dork' found potential secrets in $($item.repository.full_name): $($item.html_url)" -Recommendation "Remove credentials from public repos. Use .gitignore and secret scanning." -Confidence 60
                        }
                    }
                }
            }
        } catch {
            if ($_.Exception.Response -and $_.Exception.Response.StatusCode -eq 403) {
                Write-Log "  GitHub API rate limited" "Yellow" "-"
                break
            }
        }
    }
    if ($found -gt 0) { Write-Log "  GitHub: $found potential leaks found" "Yellow" "+" }
    else { Write-Log "  GitHub: no leaks found (or rate limited)" "Gray" "*" }
    return $results
}

$global:SOPassiveLoaded = $true
Write-Log "Passive Recon module loaded" -Color "Green"
