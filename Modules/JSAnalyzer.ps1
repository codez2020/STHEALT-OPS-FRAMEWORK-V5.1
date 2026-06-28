#requires -Version 5.1
# PEN Framework - JavaScript Analysis & Secret Discovery Module

function Start-JSAnalysis {
    param([string]$Domain, [string]$BaseUrl = "https://$Domain")
    Write-Log "Starting JavaScript analysis on $Domain" "Cyan" "*"

    $results = @()
    $jsFiles = Invoke-JSDiscovery -Url $BaseUrl -Domain $Domain

    foreach ($jsUrl in $jsFiles) {
        $results += Invoke-JSScanner -Url $jsUrl -Domain $Domain
    }

    if ($jsFiles.Count -gt 0) {
        Write-Log "Analyzed $($jsFiles.Count) JavaScript files on $Domain" "Yellow" "*"
    } else {
        Write-Log "No JavaScript files found on $Domain" "Gray" "*"
    }

    Write-Log "JS analysis complete - $($results.Count) findings" "Green" "*"
    return $results
}

function Invoke-JSDiscovery {
    param([string]$Url, [string]$Domain)
    $results = @()

    try {
        $resp = Invoke-WebRequestSafe -Uri $Url -Timeout 10
        if (-not $resp -or -not $resp.Content) { return $results }

        $body = $resp.Content

        $scriptMatches = [regex]::Matches($body, '<script[^>]*src=["'']([^"''\s]+)["'']', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
        foreach ($m in $scriptMatches) {
            $src = $m.Groups[1].Value
            $absolute = if ($src -match '^https?://') { $src } elseif ($src -match '^//') { "https:$src" } elseif ($src -match '^/') { "https://$Domain$src" } else { "https://$Domain/$src" }
            if ($absolute -notin $results) { $results += $absolute }
        }

        $importMatches = [regex]::Matches($body, 'import\(["'']([^"''\s]+)["'']\)', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
        foreach ($m in $importMatches) {
            $src = $m.Groups[1].Value
            if ($src -match '^https?://' -and $src -notin $results) { $results += $src }
        }

        $lazyMatches = [regex]::Matches($body, '\.lazy\(\)\s*\.import\(["'']([^"''\s]+)["'']', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
        foreach ($m in $lazyMatches) {
            $src = $m.Groups[1].Value
            if ($src -match '^https?://' -and $src -notin $results) { $results += $src }
        }
    } catch {}

    return $results
}

function Invoke-JSScanner {
    param([string]$Url, [string]$Domain)
    $results = @()

    try {
        $resp = Invoke-WebRequestSafe -Uri $Url -Timeout 10
        if (-not $resp -or -not $resp.Content) { return $results }
    } catch { return $results }

    $content = $resp.Content

    if ($content.Length -gt 1000000) {
        Write-Log "Large JS file ($([math]::Round($content.Length/1024))KB): $Url" "Yellow" "*"
    }

    $s3Buckets = [regex]::Matches($content, '([a-z0-9][a-z0-9.-]*[a-z0-9])\.s3\.amazonaws\.com|([a-z0-9][a-z0-9.-]*[a-z0-9])\.s3[.-][a-z]{2}-[a-z]+-[0-9]+\.amazonaws\.com', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    if ($s3Buckets.Count -gt 0) {
        $buckets = ($s3Buckets | ForEach-Object { $_.Value }) -join ', '
        Add-Finding -Type "JS/" -Severity "High" -Domain $Domain -Url $Url -Finding "S3 Bucket Reference in JS" -Detail "Found $( $s3Buckets.Count ) S3 bucket references: $buckets" -Recommendation "Review if buckets are properly restricted." -Confidence 80
    }

    $intIPs = [regex]::Matches($content, '(?<!\.)\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|0\.0\.0\.0)\b(?!\.)')
    if ($intIPs.Count -gt 0) {
        $ips = ($intIPs | ForEach-Object { $_.Value }) -join ', '
        Add-Finding -Type "JS/" -Severity "Medium" -Domain $Domain -Url $Url -Finding "Internal IP Disclosure in JS" -Detail "Found $( $intIPs.Count ) internal IP references: $ips" -Recommendation "Verify these are not sensitive internal addresses." -Confidence 70
    }

    $apiKeyPatterns = @(
        @{pattern='AIzaSy[0-9A-Za-z_-]{33}'; type='Google API Key'; severity='Critical'}
        @{pattern='sk-[A-Za-z0-9]{32,}'; type='OpenAI API Key'; severity='Critical'}
        @{pattern='sk_live_[0-9A-Za-z]{24,}'; type='Stripe Live Key'; severity='Critical'}
        @{pattern='sk_test_[0-9A-Za-z]{24,}'; type='Stripe Test Key'; severity='High'}
        @{pattern='pk_live_[0-9A-Za-z]{24,}'; type='Stripe Publishable Live Key'; severity='Medium'}
        @{pattern='pk_test_[0-9A-Za-z]{24,}'; type='Stripe Publishable Test Key'; severity='Medium'}
        @{pattern='(?:AKIA|ASIA)[0-9A-Z]{16}'; type='AWS Access Key'; severity='Critical'}
        @{pattern='AKID[A-Z0-9]{16,}'; type='AWS Access Key ID'; severity='Critical'}
        @{pattern='SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}'; type='SendGrid API Key'; severity='Critical'}
        @{pattern='ghp_[A-Za-z0-9_]{36}'; type='GitHub Personal Access Token'; severity='Critical'}
        @{pattern='github_pat_[A-Za-z0-9_]{84}'; type='GitHub Fine-Grained Token'; severity='Critical'}
        @{pattern='gho_[A-Za-z0-9_]{36}'; type='GitHub OAuth Access Token'; severity='Critical'}
        @{pattern='ghu_[A-Za-z0-9_]{36,}'; type='GitHub User-to-Server Token'; severity='Critical'}
        @{pattern='ghr_[A-Za-z0-9_]{36,}'; type='GitHub Refresh Token'; severity='Critical'}
        @{pattern='ghs_[A-Za-z0-9_]{36,}'; type='GitHub Server-to-Server Token'; severity='Critical'}
        @{pattern='xox[baprs]-[0-9A-Za-z-]{24,}'; type='Slack Token'; severity='Critical'}
        @{pattern='xoxc-[0-9A-Za-z-]{24,}'; type='Slack Channel Token'; severity='Critical'}
        @{pattern='xoxr-[0-9A-Za-z-]{24,}'; type='Slack Bot Token'; severity='Critical'}
        @{pattern='xoxd-[0-9A-Za-z-]{24,}'; type='Slack Discovery Token'; severity='Critical'}
        @{pattern='xoxe-[0-9A-Za-z-]{24,}'; type='Slack External Token'; severity='Critical'}
        @{pattern='xoxk-[0-9A-Za-z-]{24,}'; type='Slack API Key'; severity='Critical'}
        @{pattern='-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----'; type='Private Key'; severity='Critical'}
        @{pattern='-----BEGIN PGP PRIVATE KEY-----'; type='PGP Private Key'; severity='Critical'}
        @{pattern='-----BEGIN CERTIFICATE-----'; type='Certificate'; severity='High'}
        @{pattern='basic [A-Za-z0-9+/=]{20,}'; type='HTTP Basic Auth (Base64)'; severity='High'}
        @{pattern='bearer [A-Za-z0-9\-._~+/=]{20,}'; type='JWT/Bearer Token'; severity='Critical'}
        @{pattern='[Ff][Ii][Rr][Ee][Bb][Aa][Ss][Ee]_[A-Za-z0-9]{40}'; type='Firebase Key'; severity='High'}
        @{pattern='ya29\.[A-Za-z0-9_-]{100,}'; type='Google OAuth Token'; severity='Critical'}
        @{pattern='key-[0-9A-Za-z]{32}'; type='Generic API Key'; severity='High'}
        @{pattern='password\s*[=:]\s*["'']([^"'']+)["'']'; type='Hardcoded Password'; severity='Critical'}
        @{pattern='secret\s*[=:]\s*["'']([^"'']{8,})["'']'; type='Hardcoded Secret'; severity='High'}
        @{pattern='api[_-]?key\s*[=:]\s*["'']([^"'']{8,})["'']'; type='API Key in Code'; severity='High'}
        @{pattern='token\s*[=:]\s*["'']([^"'']{8,})["'']'; type='Token in Code'; severity='High'}
        @{pattern='(mongodb(?:\+srv)?:\/\/[^\s"''<>]+)'; type='MongoDB Connection String'; severity='Critical'}
        @{pattern='(postgresql?:\/\/[^\s"''<>]+)'; type='PostgreSQL Connection String'; severity='Critical'}
        @{pattern='(mysql:\/\/[^\s"''<>]+)'; type='MySQL Connection String'; severity='Critical'}
        @{pattern='(mssql[^:]?:\/\/[^\s"''<>]+)'; type='MSSQL Connection String'; severity='Critical'}
        @{pattern='(sqlite:\/\/[^\s"''<>]+)'; type='SQLite Connection String'; severity='Critical'}
        @{pattern='(couchbase:\/\/[^\s"''<>]+)'; type='Couchbase Connection String'; severity='Critical'}
        @{pattern='(cassandra:\/\/[^\s"''<>]+)'; type='Cassandra Connection String'; severity='Critical'}
        @{pattern='(elasticsearch?:\/\/[^\s"''<>]+)'; type='Elasticsearch Connection String'; severity='Critical'}
        @{pattern='(redis:\/\/[^\s"''<>]+)'; type='Redis Connection String'; severity='Critical'}
        @{pattern='(amqp:\/\/[^\s"''<>]+)'; type='AMQP Connection String'; severity='Critical'}
        @{pattern='(rabbitmq:\/\/[^\s"''<>]+)'; type='RabbitMQ Connection String'; severity='Critical'}
        @{pattern='(kafka:\/\/[^\s"''<>]+)'; type='Kafka Connection String'; severity='Critical'}
        @{pattern='(firestore:\/\/[^\s"''<>]+)'; type='Firestore Connection String'; severity='Critical'}
        @{pattern='(s3:\/\/[^\s"''<>]+)'; type='S3 Connection String'; severity='Critical'}
        @{pattern='(gs:\/\/[^\s"''<>]+)'; type='Google Storage Connection'; severity='Critical'}
        @{pattern='GLToken_[A-Za-z0-9]{20,}'; type='GitLab Token'; severity='Critical'}
        @{pattern='glpat-[A-Za-z0-9_-]{20,}'; type='GitLab Personal Access Token'; severity='Critical'}
        @{pattern='api\.gitlab\.com.*token'; type='GitLab API Token'; severity='Critical'}
        @{pattern='api\.github\.com.*token'; type='GitHub API Token'; severity='Critical'}
        @{pattern='(https?:\/\/[^\s]+@[^\s]+)'; type='URL-embedded Credentials'; severity='High'}
        @{pattern='sq0[a-z]+-[0-9A-Za-z-_]{22,}'; type='Square Access Token'; severity='Critical'}
        @{pattern='publishable_key_[A-Za-z0-9]{32,}'; type='Publishable Key'; severity='Medium'}
        @{pattern='[0-9]+:[A-Za-z0-9_-]{35}'; type='Telegram Bot Token'; severity='Critical'}
        @{pattern='EAACEdEose0cBA[A-Za-z0-9]+'; type='Facebook Access Token'; severity='Critical'}
        @{pattern='[0-9a-f]{32}(?:\s|"|''|$)'; type='MD5 Hash Suspect'; severity='Low'}
        @{pattern='EC2[A-Za-z0-9]{20,}'; type='EC2 Key Pair'; severity='High'}
        @{pattern='PEM [A-Za-z0-9/+]{50,}'; type='PEM Encoded Key'; severity='High'}
        @{pattern='NRRA-[A-Za-z0-9_-]{20,}'; type='New Relic Admin Key'; severity='High'}
        @{pattern='NRIA-[A-Za-z0-9_-]{20,}'; type='New Relic License Key'; severity='Medium'}
        @{pattern='datadog_api_key[=:]["'']?[0-9a-f]{32}'; type='Datadog API Key'; severity='Critical'}
        @{pattern='datadog_app_key[=:]["'']?[0-9a-f]{40}'; type='Datadog App Key'; severity='High'}
        @{pattern='(DC|DO)[0-9a-f]{32}'; type='DigitalOcean API Key'; severity='Critical'}
        @{pattern='(dop_v1|dop_v1_)[A-Za-z0-9_]{40,}'; type='DigitalOcean Personal Access Token'; severity='Critical'}
        @{pattern='twilio_api_key[=:]["'']?[A-Za-z0-9]{32,}'; type='Twilio API Key'; severity='Critical'}
        @{pattern='AC[A-Za-z0-9]{32,}'; type='Twilio Account SID'; severity='High'}
        @{pattern='SK[A-Za-z0-9]{32,}'; type='Twilio Auth Token'; severity='Critical'}
        @{pattern='hubot.*token'; type='Hubot Token'; severity='High'}
        @{pattern='mailchimp.*api[_-]?key'; type='Mailchimp API Key'; severity='High'}
        @{pattern='(pk|sk|test|live)_[A-Za-z0-9]{30,}'; type='Generic Stripe Pattern'; severity='High'}
        @{pattern='(access|secret)_key\s*[=:]\s*["'']?[A-Za-z0-9\/+]{20,}["'']?'; type='Access/Secret Key Pair'; severity='Critical'}
        @{pattern='jdbc:[a-z]+:\/\/[^\s"''<>]+'; type='JDBC Connection String'; severity='Critical'}
        @{pattern='heroku.*api[_-]?key'; type='Heroku API Key'; severity='High'}
        @{pattern='(npm|yarn)_[A-Za-z0-9]{36,}'; type='npm Auth Token'; severity='Critical'}
        @{pattern='(A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}'; type='AWS Key ID (Expanded)'; severity='Critical'}
    )

    $foundAny = $false
    foreach ($ap in $apiKeyPatterns) {
        try {
            $matches = [regex]::Matches($content, $ap.pattern, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
            if ($matches.Count -gt 0) {
                $foundAny = $true
                $displays = @()
                for ($i = 0; $i -lt [math]::Min($matches.Count, 3); $i++) {
                    $val = $matches[$i].Value
                    if ($val.Length -gt 40) { $val = $val.Substring(0, 20) + '...' + $val.Substring($val.Length - 10) }
                    $displays += $val
                }
                $display = $displays -join ', '
                if ($matches.Count -gt 3) { $display += " (+$($matches.Count-3) more)" }
                Add-Finding -Type "JS/" -Severity $ap.severity -Domain $Domain -Url $Url -Finding "$($ap.type) in JS" -Detail "Found $( $matches.Count ) match(es) in ${Url}: $display" -Recommendation "Remove credentials from client-side code. Rotate exposed keys immediately." -Confidence 85
            }
        } catch {}
    }

    $endpointPatterns = @(
        '(?:/api/v[0-9]+/[a-zA-Z0-9/_-]+)'
        '(?:/graphql)'
        '(?:/rest/v[0-9]+/[a-zA-Z0-9/_-]+)'
        '(?:/wp-json/[a-zA-Z0-9/_-]+)'
        '(?:/admin/[a-zA-Z0-9/_-]+)'
        '(?:/internal/[a-zA-Z0-9/_-]+)'
        '(?:/private/[a-zA-Z0-9/_-]+)'
        '(?:/v[0-9]+/[a-zA-Z0-9/_-]{5,})'
    )

    $allEndpoints = @()
    foreach ($ep in $endpointPatterns) {
        $epMatches = [regex]::Matches($content, $ep, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
        foreach ($m in $epMatches) {
            $val = $m.Value
            if ($val -notin $allEndpoints -and $val.Length -gt 5) { $allEndpoints += $val }
        }
    }

    if ($allEndpoints.Count -gt 0) {
        $displayEndpoints = ($allEndpoints | Select-Object -First 5) -join ', '
        if ($allEndpoints.Count -gt 5) { $displayEndpoints += " (+$($allEndpoints.Count-5) more)" }
        Add-Finding -Type "JS/" -Severity "Medium" -Domain $Domain -Url $Url -Finding "API Endpoint Discovery in JS" -Detail "Found $( $allEndpoints.Count ) API/internal endpoints: $displayEndpoints" -Recommendation "Review endpoints for unauthorized access." -Confidence 60
    }

    $mapMatch = [regex]::Match($content, '//# sourceMappingURL=(\S+\.map)', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    if ($mapMatch.Success) {
        $mapUrl = $mapMatch.Groups[1].Value
        if ($mapUrl -notmatch '^https?://') {
            $base = $Url
            if ($base -match '^(.*\/)[^/]+$') { $base = $matches[1] }
            $mapUrl = $base + $mapUrl
        }
        Add-Finding -Type "JS/" -Severity "High" -Domain $Domain -Url $Url -Finding "Source Map Reference in JS" -Detail "Source map found at $mapUrl. May expose source code, API keys, and internal logic." -Recommendation "Remove source maps from production." -Confidence 80

        try {
            $mapResp = Invoke-WebRequestSafe -Uri $mapUrl -Timeout 8
            if ($mapResp -and $mapResp.Content) {
                $mapContent = $mapResp.Content
                $apiMatches = [regex]::Matches($mapContent, '((?:https?://|/)[a-zA-Z0-9/._-]+api[a-zA-Z0-9/._-]+)', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
                if ($apiMatches.Count -gt 0) {
                    $sampleEndpoints = ($apiMatches | ForEach-Object { $_.Value } | Select-Object -Unique | Select-Object -First 10) -join ', '
                    Add-Finding -Type "JS/" -Severity "Critical" -Domain $Domain -Url $mapUrl -Finding "Source Map API Endpoint Exposure" -Detail "Found $( $apiMatches.Count ) API/internal endpoints in source map: $sampleEndpoints" -Recommendation "Remove source maps from production immediately." -Confidence 90
                }

                $mapKeyPatterns = @('AIzaSy[0-9A-Za-z_-]{33}', 'sk_[a-z]+_[0-9A-Za-z]{24,}', '(?:AKIA|ASIA)[0-9A-Z]{16}', '-----BEGIN (?:RSA |EC )?PRIVATE KEY-----')
                foreach ($mkp in $mapKeyPatterns) {
                    $km = [regex]::Matches($mapContent, $mkp)
                    if ($km.Count -gt 0) {
                        Add-Finding -Type "JS/" -Severity "Critical" -Domain $Domain -Url $mapUrl -Finding "Credentials in Source Map" -Detail "Found $( $km.Count ) credential(s) in source map $mapUrl" -Recommendation "Remove source maps. Rotate exposed keys." -Confidence 95
                    }
                }
            }
        } catch {}
    }

    return $results
}

$global:SOJSLoaded = $true
Write-Log "JS Analyzer module loaded" -Color "Green"
