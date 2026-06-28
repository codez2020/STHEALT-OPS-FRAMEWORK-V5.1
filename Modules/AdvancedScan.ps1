#requires -Version 5.1
# PEN Framework - Advanced & Heuristic Detection Module
# Implements anomaly detection, fuzzing, behavior analysis, and zero-day discovery techniques

function Start-AdvancedScan {
    param([string]$Domain)
    Write-Log "Starting advanced heuristic scan on $Domain" -Color "Magenta" -Prefix "*"
    $results = @()

    # 1. Baseline profiling
    Write-Log "Building baseline profile..." -Color "Yellow"
    $baseline = Build-Baseline -Url "https://$Domain"
    Write-Log "Baseline: avg response $(if($baseline.avgTime){'{0:N0}ms' -f $baseline.avgTime}else{'?'}), $(if($baseline.avgSize){'{0:N0}' -f $baseline.avgSize}else{'?'}) bytes" -Color "Gray"

    # 2. Anomaly detection
    Write-Log "Running anomaly detection..." -Color "Yellow"
    $results += Invoke-AnomalyDetection -Url "https://$Domain" -Domain $Domain -Baseline $baseline

    # 3. Parameter fuzzing
    Write-Log "Running parameter fuzzing..." -Color "Yellow"
    $results += Invoke-FuzzEngine -Url "https://$Domain" -Domain $Domain -Baseline $baseline

    # 4. Behavioral analysis
    Write-Log "Running behavioral analysis..." -Color "Yellow"
    $results += Invoke-BehavioralAnalysis -Url "https://$Domain" -Domain $Domain

    # 5. WAF detection & fingerprinting
    Write-Log "Checking WAF presence..." -Color "Yellow"
    $results += Invoke-WAFDetect -Url "https://$Domain" -Domain $Domain

    # 6. Race condition analysis
    Write-Log "Testing for race conditions..." -Color "Yellow"
    $results += Invoke-RaceConditionTest -Url "https://$Domain" -Domain $Domain

    # 7. Logic flaw patterns
    Write-Log "Checking for logic flaws..." -Color "Yellow"
    $results += Invoke-LogicFlawDetection -Url "https://$Domain" -Domain $Domain

    # 8. Second-order injection scan
    Write-Log "Checking for second-order injections..." -Color "Yellow"
    $results += Invoke-SecondOrderScan -Url "https://$Domain" -Domain $Domain

    # 9. Cache poisoning/deception
    Write-Log "Testing cache poisoning..." -Color "Yellow"
    $results += Invoke-CachePoisonTest -Url "https://$Domain" -Domain $Domain

    # 10. HTTP method fuzzing
    Write-Log "Fuzzing HTTP methods..." -Color "Yellow"
    $results += Invoke-HTTPMethodFuzz -Url "https://$Domain" -Domain $Domain

    Write-Log "Advanced scan complete for $Domain" -Color "Green" -Prefix "*"
    return $results
}

function Build-Baseline {
    param([string]$Url, [int]$Samples = 5)
    $times = @()
    $sizes = @()
    $statuses = @()
    $hashes = @()

    for ($i = 0; $i -lt $Samples; $i++) {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $resp = Invoke-WebRequestSafe -Uri $Url -Timeout 15
        $sw.Stop()
        if ($resp) {
            $times += $sw.Elapsed.TotalMilliseconds
            $size = if ($resp.RawContentLength) { $resp.RawContentLength } else { 0 }
            $sizes += $size
            $statuses += $resp.StatusCode
            $hashes += Get-ResponseHash $resp
        }
    }

    $baseline = [PSCustomObject]@{
        avgTime = if ($times.Count -gt 0) { ($times | Measure-Object -Average).Average } else { 0 }
        avgSize = if ($sizes.Count -gt 0) { ($sizes | Measure-Object -Average).Average } else { 0 }
        stdDevTime = if ($times.Count -gt 1) { $stdDev = 0; $avg = ($times | Measure-Object -Average).Average; foreach ($t in $times) { $stdDev += [Math]::Pow($t - $avg, 2) }; [Math]::Sqrt($stdDev / ($times.Count - 1)) } else { 0 }
        stdDevSize = if ($sizes.Count -gt 1) { $stdDev = 0; $avg = ($sizes | Measure-Object -Average).Average; foreach ($s in $sizes) { $stdDev += [Math]::Pow($s - $avg, 2) }; [Math]::Sqrt($stdDev / ($sizes.Count - 1)) } else { 0 }
        commonStatus = if ($statuses.Count -gt 0) { ($statuses | Group-Object | Sort-Object Count -Descending | Select-Object -First 1).Name } else { 0 }
        responseHashes = $hashes
    }
    return $baseline
}

$Script:AnomalyLogged = @{}

function Invoke-AnomalyDetection {
    param([string]$Url, [string]$Domain, $Baseline)
    $results = @()

    # Anomalous parameter injection
    $anomalies = @(
        @{name="Array Parameter"; payload="[]"},
        @{name="Null Byte"; payload="%00"},
        @{name="Very Long String"; payload="A" * 5000},
        @{name="Very Long String 2"; payload="A" * 10000},
        @{name="Unicode Overflow"; payload="%FF%FE%00%00"},
        @{name="Negative Number"; payload="-1"},
        @{name="Float Overflow"; payload="3.40282347E+38"},
        @{name="Object Reference"; payload="[object Object]"},
        @{name="Prototype Key"; payload="__proto__"},
        @{name="Constructor"; payload="constructor"},
        @{name="ToString Bypass"; payload="toString"},
        @{name="Empty Value"; payload=""},
        @{name="Newline Injection"; payload="%0d%0a"},
        @{name="Tab Injection"; payload="%09"},
        @{name="Null Injection"; payload="%00"},
        @{name="Format String"; payload="%s%s%s%s"},
        @{name="Nested Object"; payload="[1,2,[3,4,[5,6]]]"},
        @{name="Very Deep Nesting"; payload="[" * 100 + "]" * 100},
        @{name="Duplicate Keys"; payload="a=1&a=2"},
        @{name="Mixed Encoding"; payload="%c0%ae%c0%ae/"},
        @{name="Overlong UTF-8"; payload="%c0%80"},
        @{name="Double URL Encoding"; payload="%2527%2520OR%25201%253D1"},
        @{name="Triple URL Encoding"; payload="%252527%252520OR%2525201%25253D1"},
        @{name="Unicode Normalization"; payload="⒡⒤⒧⒠"},
        @{name="Backslash Injection"; payload="\\\\test"},
        @{name="Semicolon Injection"; payload="'; DROP TABLE users--"},
        @{name="JSON Injection"; payload='{"key": "value", "__proto__": {"admin": true}}'},
        @{name="YAML Injection"; payload="---\n__proto__:\n  admin: true"},
        @{name="Null Header"; payload="%00"},
        @{name="Carriage Return"; payload="%0d"},
        @{name="Line Feed"; payload="%0a"},
        @{name="Vertical Tab"; payload="%0b"},
        @{name="Form Feed"; payload="%0c"},
        @{name="Backspace"; payload="%08"},
        @{name="Bell Character"; payload="%07"},
        @{name="Escape Sequence"; payload="%1b"},
        @{name="Delete Character"; payload="%7f"},
        @{name="UTF-16 BOM"; payload="%ff%fe"},
        @{name="UTF-8 BOM"; payload="%ef%bb%bf"},
        @{name="Unicode Right-to-Left"; payload="%e2%80%ae"},
        @{name="Unicode Left-to-Right"; payload="%e2%80%ad"}
    )

    $testedEndpoints = @("/api", "/api/v1", "/api/v2", "/api/v3", "/api/v4", "/graphql", "/login", "/register", "/search", "/admin", "/config", "/debug", "/test", "/echo", "/", "/api/health", "/api/status", "/api/metrics", "/api/info", "/api/version", "/api/user", "/api/users", "/api/profile", "/api/settings", "/api/data", "/api/query", "/api/filter", "/api/export", "/api/import", "/api/upload", "/api/download", "/api/sync", "/api/backup", "/api/restore", "/api/deploy", "/api/rollback", "/api/migrate", "/api/seed", "/api/cache", "/api/clear", "/api/flush", "/api/reset", "/api/init", "/api/process", "/api/execute", "/api/run", "/api/command", "/api/shell", "/api/exec", "/api/eval", "/api/render", "/api/compile", "/api/build", "/api/pack", "/api/decompress", "/api/encode", "/api/decode", "/api/encrypt", "/api/decrypt", "/api/sign", "/api/verify", "/api/validate", "/api/parse", "/api/convert", "/api/transform", "/api/map", "/api/reduce", "/api/fold", "/api/unfold", "/api/iterate", "/api/loop", "/api/while", "/api/for")

    foreach ($ep in $testedEndpoints) {
        $testUrl = $Url.TrimEnd('/') + $ep
        foreach ($anomaly in $anomalies) {
            $fuzzUrl = "$testUrl?input=$([System.Net.WebUtility]::UrlEncode($anomaly.payload))"
            $sw = [System.Diagnostics.Stopwatch]::StartNew()
            $resp = Invoke-WebRequestSafe -Uri $fuzzUrl -Timeout 10
            $sw.Stop()

            if ($resp) {
                $respTime = $sw.Elapsed.TotalMilliseconds
                $respSize = if ($resp.RawContentLength) { $resp.RawContentLength } else { 0 }

                # Time anomaly (potential DoS / slow DB query)
                if ($Baseline.avgTime -gt 0 -and $respTime -gt ($Baseline.avgTime * 5) -and $respTime -gt 3000) {
                    if (-not $Script:AnomalyLogged["$ep`_$($anomaly.name)`_time"]) {
                        Write-Log "Time anomaly: $ep with $($anomaly.name) - $(($respTime/1000).ToString('0.00'))s" -Color "Magenta" -Prefix "!"
                        $results += Add-Finding -Type "Anomaly Detection" -Severity "Medium" -Domain $Domain -Url $fuzzUrl -Finding "Response time anomaly on $ep with $($anomaly.name)" -Detail "Response time: $($respTime.ToString('N0'))ms vs baseline $($Baseline.avgTime.ToString('N0'))ms" -Recommendation "Investigate endpoint for potential DoS or injection" -Confidence 50
                        $Script:AnomalyLogged["$ep`_$($anomaly.name)`_time"] = $true
                    }
                }

                # Size anomaly (potential error disclosure / injection success)
                if ($Baseline.avgSize -gt 0 -and [Math]::Abs($respSize - $Baseline.avgSize) -gt ($Baseline.stdDevSize * 5) -and $respSize -gt 0) {
                    if (-not $Script:AnomalyLogged["$ep`_$($anomaly.name)`_size"]) {
                        $ratio = if ($Baseline.avgSize -gt 0) { ($respSize / $Baseline.avgSize).ToString("0.0x") } else { "?" }
                        Write-Log "Size anomaly: $ep with $($anomaly.name) - $ratio" -Color "Magenta" -Prefix "?"
                        $results += Add-Finding -Type "Anomaly Detection" -Severity "Low" -Domain $Domain -Url $fuzzUrl -Finding "Response size anomaly on $ep with $($anomaly.name)" -Detail "Size: $respSize bytes vs baseline $($Baseline.avgSize.ToString('N0')) bytes ($ratio)" -Recommendation "Investigate for information disclosure or injection" -Confidence 45
                        $Script:AnomalyLogged["$ep`_$($anomaly.name)`_size"] = $true
                    }
                }

                # Status code anomaly
                if ($resp.StatusCode -eq 500 -or $resp.StatusCode -eq 502 -or $resp.StatusCode -eq 503) {
                    if (-not $Script:AnomalyLogged["$ep`_$($anomaly.name)`_status"]) {
                        Write-Log "Status anomaly: $ep with $($anomaly.name) -> HTTP $($resp.StatusCode)" -Color "Yellow" -Prefix "?"
                        $results += Add-Finding -Type "Anomaly Detection" -Severity "Medium" -Domain $Domain -Url $fuzzUrl -Finding "HTTP $($resp.StatusCode) error on $ep with $($anomaly.name)" -Detail "Anomalous payload triggered server error" -Recommendation "Investigate error for possible injection point" -Confidence 65
                        $Script:AnomalyLogged["$ep`_$($anomaly.name)`_status"] = $true
                    }
                }

                # Error message content analysis
                if ($resp.Content) {
                    $errorPatterns = @("stack trace","at ","Error:","Exception","Fatal error","Warning:","Notice:","Parse error","SyntaxError","TypeError","ReferenceError","RangeError","undefined","null reference","Object reference","0000005","Access Violation","Segmentation fault","core dumped","SIGSEGV","SIGABRT","stackoverflow","out of memory","allowed memory","Call Stack","#0 ","#1 ","#2 ","Backtrace","Debug","TRACE","DEBUG")
                    foreach ($pat in $errorPatterns) {
                        if ($resp.Content -match $pat) {
                            if (-not $Script:AnomalyLogged["$ep`_$($anomaly.name)`_error"]) {
                                Write-Log "Error disclosure on $ep with $($anomaly.name): $pat" -Color "Red" -Prefix "!"
                                $results += Add-Finding -Type "Error Disclosure" -Severity "Medium" -Domain $Domain -Url $fuzzUrl -Finding "Error message disclosure on $ep with $($anomaly.name)" -Detail "Pattern '$pat' detected in response" -Recommendation "Disable debug mode, implement custom error pages" -Confidence 75
                                $Script:AnomalyLogged["$ep`_$($anomaly.name)`_error"] = $true
                                break
                            }
                        }
                    }
                }
            }
        }
    }

    Write-Log "Anomaly detection complete - $($results.Count) findings" -Color "Yellow"
    return $results
}

function Invoke-FuzzEngine {
    param([string]$Url, [string]$Domain, $Baseline)
    $results = @()

    $fuzzTypes = @(
        @{name="Integer Overflow"; values=@("2147483648", "-2147483649", "99999999999999999999", "0xFFFFFFFF", "NaN", "Infinity", "-Infinity", "1e999", "1e-999", "0xDEADBEEF", "0o777", "0b1010", "1.#INF", "1.#QNAN", "1.7976931348623157E+308", "2.2250738585072014E-308", "18446744073709551615", "9223372036854775807", "-9223372036854775808")}
        @{name="String Manipulation"; values=@("''", '""', "``", "NULL", "null", "undefined", "None", "True", "False", "NaN", "Infinity", "@{}=$null", "''+''", "''+true", "String.fromCharCode(0)", "new String()", "String([])", "String({})", "(function(){return ''})()", "Object.keys({})")}
        @{name="Format String"; values=@("%s", "%x", "%n", "%d", "%s%s%s%s%s%s%s%s%s%s", "%%s%%s%%s%%s", "%1\$s", "%2\$s", "%3\$d", "%4\$x", "%n", "%hn", "%hhn", "%ln", "%lln", "AAAA%n", "AAAA%n%n%n%n%n%n%n%n%n%n%n%n%n%n%n%n%n%n")}
        @{name="Type Coercion"; values=@("true", "false", "1e1", "0x1", "1.0", "[object Object]", "(1,2,3)", "{a:1}", "[1,2,3]", '{"a":1}', "new Date()", "new Array()", "(function(){return 1})()", "1+1", "1/0", "0/0", "[]+{}", "{}+[]")}
        @{name="Encoding Bypass"; values=@("%75%72%6c", "\\x75\\x72\\x6c", "\\u0075\\u0072\\u006c", "%%32%65", "%c0%ae%c0%ae", "%252e%252e%252f", "%c0%ae%c0%ae%c0%af", "%ef%bc%8f", "%ef%bc%8e", "%uff0f", "%uff0e", "%%32%65%%32%65%%32%66", "%%35%63", "%%32%30")}
        @{name="Comment Injection"; values=@("-- ","// ","/*","*/","# ","<!--","-->","--!>", "//", "/*!", "!*/", ";--", "/*!50000*/", "/*!*/", "--+", "-- -")}
        @{name="Whitespace Bypass"; values=@("%09","%0a","%0d","%0d%0a","%a0","%20","++","/**/", "%0b", "%0c", "%c2%a0", "%e1%a0%8e", "%e2%80%80", "%e2%80%81", "%e2%80%82", "%e2%80%83", "%e2%80%84", "%e2%80%85", "%e2%80%86", "%e2%80%87", "%e2%80%88", "%e2%80%89", "%e2%80%8a", "%e2%80%8b", "%e2%80%8c", "%e2%80%8d", "%e2%80%8e", "%e2%80%8f", "%e2%80%a8", "%e2%80%a9", "%ef%bb%bf")}
        @{name="Unicode Attacks"; values=@("%EF%BC%85","%EF%BC%8E","%EF%BC%8F","%EF%B9%A8","%E2%8E%AE","%E2%9D%B0","%E2%9D%B1","%E2%9F%A8","%E2%9F%A9","%E2%AB%BD","%E2%88%95", "%CB%82", "%CB%83", "%CB%84", "%CB%85", "%CB%86", "%CB%87", "%CB%8A", "%CB%89", "%CB%8A", "%CB%8B", "%CB%8C", "%CB%8D", "%CB%8E", "%CB%8F", "%CB%90", "%CB%91", "%CB%92", "%CB%93", "%CB%94", "%CB%95", "%CB%96", "%CB%97", "%CB%98", "%CB%99", "%CB%9A", "%CB%9B", "%CB%9C", "%CB%9D", "%CB%9E", "%CB%9F", "%CB%A0", "%CB%A1", "%CB%A2", "%CB%A3", "%CB%A4", "%CB%A5", "%CB%A6", "%CB%A7", "%CB%A8", "%CB%A9")}
        @{name="JSON Injection"; values=@('{"__proto__": {"admin": true}}', '{"constructor": {"prototype": {"admin": true}}}', '{"admin": true, "__proto__": {"isAdmin": true}}', '{"type": "Feature", "properties": {"__proto__": {"polluted": true}}}', '{"a": 1, "b": {"__proto__": {"c": 2}}}')}
        @{name="Prototype Pollution"; values=@('__proto__[admin]=true', '__proto__[isAdmin]=true', 'constructor[prototype][admin]=true', '__proto__[polluted]=true', '__proto__[__proto__][admin]=true')}
        @{name="NoSQL Injection"; values=@('[$ne]=1', '[$gt]=', '[$regex]=.*', '[$where]=1', '[$exists]=true', '[$nin][]=1', '[$or][][$ne]=1', '{"$ne": null}', '{"$gt": ""}', '{"$regex": ".*"}', '{"$where": "1"}')}
        @{name="Server Side Includes"; values=@('<!--#exec cmd="ls"-->', '<!--#include virtual="/etc/passwd"-->', '<!--#echo var="DOCUMENT_ROOT"-->', '<!--#fsize file="/etc/passwd"-->', '<!--#flastmod file="/etc/passwd"-->')}
    )

    $allEndpoints = @("/search", "/api/users", "/api/items", "/login", "/register", "/reset", "/forgot", "/contact", "/feedback", "/comment", "/post", "/review", "/rate", "/download", "/upload", "/import", "/export", "/process", "/callback", "/webhook")

    $fuzzLevel = if ($global:SOConfig -and $global:SOConfig.fuzzLevel) { $global:SOConfig.fuzzLevel } else { "Normal" }
    $fuzzEndpoints = if ($fuzzLevel -eq "Light") { $allEndpoints[0..4] } elseif ($fuzzLevel -eq "Aggressive") { $allEndpoints[0..14] } else { $allEndpoints[0..9] }

    $maxReqs = if ($global:SOConfig -and $global:SOConfig.fuzzRequests -gt 0) { $global:SOConfig.fuzzRequests } else { 200 }
    $reqCount = 0

    foreach ($ep in $fuzzEndpoints) {
        if ($reqCount -ge $maxReqs) { break }
        $testUrl = $Url.TrimEnd('/') + $ep
        foreach ($ft in $fuzzTypes) {
            if ($reqCount -ge $maxReqs) { break }
            foreach ($val in $ft.values) {
                if ($reqCount -ge $maxReqs) { break }
                $reqCount++
                $fuzzUrl = "$testUrl?input=$([System.Net.WebUtility]::UrlEncode($val))"
                $resp = Invoke-WebRequestSafe -Uri $fuzzUrl -Timeout 8
                if ($resp) {
                    if ($resp.StatusCode -eq 500 -or ($resp.Content -match "error|exception|warning" -and $Baseline.commonStatus -ne 500)) {
                        Write-Log "Fuzz hit: $ep - $($ft.name): $val" -Color "Magenta" -Prefix "?"
                        $results += Add-Finding -Type "Fuzzing Discovery" -Severity "Low" -Domain $Domain -Url $fuzzUrl -Finding "Interesting response at $ep with $($ft.name): $val" -Detail "HTTP $($resp.StatusCode) - possible injection point" -Recommendation "Manually test this parameter" -Confidence 40
                        break
                    }
                }
            }
        }
    }

    $fuzzCount = $global:SOTotalRequests
    Write-Log "Fuzz engine: $($results.Count) interesting responses (total requests: $fuzzCount)" -Color "Yellow"
    return $results
}

function Invoke-BehavioralAnalysis {
    param([string]$Url, [string]$Domain)
    $results = @()

    # Workflow state analysis
    $states = @(
        @{path="/login"; method="GET"; desc="Login page"},
        @{path="/login"; method="POST"; body='username=admin&password=test'; desc="Login attempt"},
        @{path="/dashboard"; method="GET"; desc="Dashboard access"},
        @{path="/admin"; method="GET"; desc="Admin access"},
        @{path="/logout"; method="GET"; desc="Logout"}
    )

    $sessionCookies = @{}
    $prevState = ""
    $stateChanged = $false

    foreach ($state in $states) {
        $fullUrl = $Url.TrimEnd('/') + $state.path
        $extraHeaders = @{"User-Agent" = if ($global:SOConfig -and $global:SOConfig.userAgent) { $global:SOConfig.userAgent } else { "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Stealth-Ops/v5.1" }}
        if ($sessionCookies.Count -gt 0) {
            $cookieStr = ($sessionCookies.Keys | ForEach-Object { "$_=$($sessionCookies[$_])" }) -join "; "
            $extraHeaders["Cookie"] = $cookieStr
        }
        $contentType = if ($state.body) { "application/x-www-form-urlencoded" } else { $null }
        $resp = Invoke-SafeRequest -Uri $fullUrl -Method $state.method -Headers $extraHeaders -Body $state.body -ContentType $contentType -Timeout 10 -NoCache
        if ($resp -and $resp.Headers["Set-Cookie"]) {
            foreach ($cookie in $resp.Headers["Set-Cookie"]) {
                if ($cookie -match '([^=]+)=([^;]+)') {
                    $sessionCookies[$matches[1]] = $matches[2]
                }
            }
        }

        # Check for improper state transitions
        if ($prevState -eq "Login page" -and $state.desc -eq "Dashboard access" -and $resp -and $resp.StatusCode -eq 200) {
            if ($resp.Content -notmatch "login|signin|authenticate") {
                $stateChanged = $true
            }
        }
        $prevState = $state.desc
    }

    if ($stateChanged) {
        $results += Add-Finding -Type "Logic Flaw" -Severity "High" -Domain $Domain -Url $Url -Finding "Possible authentication bypass via state manipulation" -Detail "Access to dashboard without proper authentication detected" -Recommendation "Enforce authentication check on all protected routes" -Confidence 60
    }

    # Rate limiting test
    $rateUrl = $Url.TrimEnd('/') + "/login"
    $rateLimited = $false
    for ($i = 0; $i -lt 20; $i++) {
        $resp = Invoke-WebRequestSafe -Uri "$rateUrl?attempt=$i" -Timeout 5
        if ($resp -and $resp.StatusCode -eq 429) {
            if (-not $rateLimited) {
                $rateLimited = $true
                Write-Log "Rate limiting detected (HTTP 429 after $i requests)" -Color "Green" -Prefix "+"
            }
        }
    }
    if (-not $rateLimited) {
        $results += Add-Finding -Type "Missing Rate Limiting" -Severity "Medium" -Domain $Domain -Url $Url -Finding "No rate limiting detected on login endpoint" -Detail "20 rapid requests without rate limit trigger" -Recommendation "Implement rate limiting on authentication endpoints" -Confidence 60
    }

    return $results
}

function Invoke-WAFDetect {
    param([string]$Url, [string]$Domain)
    $results = @()

    $normalResp = Invoke-WebRequestSafe -Uri "$Url/?test=normal" -Timeout 10
    if (-not $normalResp) { return $results }
    $normalSize = if ($normalResp.RawContentLength) { $normalResp.RawContentLength } else { 0 }

    $wafTests = @(
        @{payload="' OR 1=1--"; name="SQLi pattern"}
        @{payload="<script>alert(1)</script>"; name="XSS pattern"}
        @{payload="../../../etc/passwd"; name="Path traversal"}
        @{payload='1'' UNION SELECT @@version--'; name="Union SQLi"}
    )

    $wafDetected = $false
    foreach ($test in $wafTests) {
        $testUrl = "$Url/?test=$([System.Net.WebUtility]::UrlEncode($test.payload))"
        $resp = Invoke-WebRequestSafe -Uri $testUrl -Timeout 10
        if ($resp) {
            $respSize = if ($resp.RawContentLength) { $resp.RawContentLength } else { 0 }
            $blocked = $false
            if ($resp.StatusCode -eq 406 -or $resp.StatusCode -eq 412 -or $resp.StatusCode -eq 403) { $blocked = $true }
            elseif ($normalResp.StatusCode -eq 200 -and $resp.StatusCode -ne 200) { $blocked = $true }
            elseif ($normalSize -gt 0 -and $respSize -gt 0 -and [Math]::Abs($respSize - $normalSize) -gt $normalSize * 0.5) { $blocked = $true }

            if ($blocked -and -not $wafDetected) {
                $wafDetected = $true
                $wafName = "Unknown WAF"
                if ($resp.Headers["Server"] -match "cloudflare|CloudFlare") { $wafName = "Cloudflare" }
                elseif ($resp.Headers["X-Sucuri-ID"] -or $resp.Headers["X-Sucuri-Cache"]) { $wafName = "Sucuri" }
                elseif ($resp.Headers["X-Mod-Security"] -or $resp.Content -match "Mod_Security") { $wafName = "ModSecurity" }
                elseif ($resp.Headers["X-Frame-Options"] -match "DENY|SAMEORIGIN") { $wafName = "Generic WAF" }
                elseif ($resp.Headers["Set-Cookie"] -match "__cfduid") { $wafName = "Cloudflare" }

                Write-Log "WAF detected: $wafName" -Color "Green" -Prefix "+"
                $results += Add-Finding -Type "WAF Detection" -Severity "Info" -Domain $Domain -Url $Url -Finding "WAF detected: $wafName" -Detail "Payload blocked: $($test.name)" -Recommendation "Note WAF for bypass testing" -Confidence 85
            }
        }
    }

    # WAF bypass testing
    if ($wafDetected) {
        $bypassTests = @(
            @{payload="' OORR 1=1--"; desc="OR bypass"},
            @{payload="'/*!*/OR/**/1=1--"; desc="Comment bypass"},
            @{payload="'/**/OR/**/1=1--"; desc="Inline comment"},
            @{payload="<scr<script>ipt>alert(1)"; desc="Nested script"},
            @{payload='<%00script>alert(1)</%00script>'; desc="Null byte bypass"},
            @{payload="' OR '1'='1' /*!50000*/"; desc="MySQL version comment"}
        )
        foreach ($bt in $bypassTests) {
            $testUrl = "$Url/?test=$([System.Net.WebUtility]::UrlEncode($bt.payload))"
            $resp = Invoke-WebRequestSafe -Uri $testUrl -Timeout 8
            if ($resp -and $resp.StatusCode -eq 200) {
                $results += Add-Finding -Type "WAF Bypass" -Severity "Medium" -Domain $Domain -Url $testUrl -Finding "Possible WAF bypass: $($bt.desc)" -Detail "Payload passed WAF filter" -Recommendation "Use bypass technique for further testing" -Confidence 55
            }
        }
    }

    return $results
}

function Invoke-RaceConditionTest {
    param([string]$Url, [string]$Domain)
    $results = @()
    $raceEndpoints = @("/api/users", "/api/transfer", "/api/withdraw", "/api/order", "/api/coupon", "/api/vote", "/api/like", "/api/follow", "/api/claim", "/api/redeem")

    foreach ($ep in $raceEndpoints) {
        $testUrl = $Url.TrimEnd('/') + $ep
        $jobs = @()
        $sw = [System.Diagnostics.Stopwatch]::StartNew()

        for ($i = 0; $i -lt 5; $i++) {
            $jobs += Start-Job -ScriptBlock {
                param($u, $t, $ua)
                try {
                    $r = Invoke-WebRequest -Uri $u -Method $t -UseBasicParsing -TimeoutSec 10 -Headers @{"User-Agent"=$ua} -ErrorAction SilentlyContinue
                    return @{Status = $r.StatusCode; Length = if($r.RawContentLength){$r.RawContentLength}else{0}}
                } catch { return $null }
            } -ArgumentList $testUrl, "GET", (if ($global:SOConfig.userAgent) { $global:SOConfig.userAgent } else { "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Stealth-Ops/v5.1" })
        }

        $jobResults = $jobs | Wait-Job -Timeout 15 | Receive-Job
        $jobs | Where-Object { $_.State -eq "Running" } | Stop-Job | Out-Null
        $sw.Stop()

        $statuses = @($jobResults | Where-Object { $_ -ne $null } | ForEach-Object { $_.Status })
        if ($statuses.Count -ge 2 -and ($statuses | Select-Object -Unique).Count -gt 1) {
            $results += Add-Finding -Type "Race Condition" -Severity "High" -Domain $Domain -Url $testUrl -Finding "Possible race condition on $ep" -Detail "Inconsistent responses in concurrent requests $($sw.Elapsed.TotalMilliseconds.ToString('N0'))ms" -Recommendation "Use transactions/locks for state-changing operations" -Confidence 40
            Write-Log "Race condition possible on $ep" -Color "Yellow" -Prefix "?"
        }
    }
    return $results
}

function Invoke-LogicFlawDetection {
    param([string]$Url, [string]$Domain)
    $results = @()

    # IDOR pattern: sequential IDs
    $idorEndpoints = @("/api/users/", "/api/orders/", "/api/items/", "/api/tickets/")
    foreach ($ep in $idorEndpoints) {
        $baseUrl = $Url.TrimEnd('/') + $ep
        $ids = @(100, 101, 102, 1000, 1001, 10000, 10001)
        $prevContent = $null
        foreach ($id in $ids) {
            $resp = Invoke-WebRequestSafe -Uri "$baseUrl$id" -Timeout 8
            if ($resp -and $resp.StatusCode -eq 200) {
                $currentHash = Get-ResponseHash $resp
                if ($prevContent -and $currentHash -ne $prevContent) {
                    Write-Log "IDOR possible at $ep$id" -Color "Yellow" -Prefix "?"
                    $results += Add-Finding -Type "IDOR" -Severity "High" -Domain $Domain -Url "$baseUrl$id" -Finding "Possible IDOR at $ep" -Detail "Sequential IDs return different responses" -Recommendation "Implement access control checks for all object references" -Confidence 55
                    break
                }
                $prevContent = $currentHash
            }
        }
    }

    # Parameter pollution
    $ppEndpoints = @("/api/users", "/api/search", "/api/filter")
    foreach ($ep in $ppEndpoints) {
        $testUrl = $Url.TrimEnd('/') + $ep
        $normalResp = Invoke-WebRequestSafe -Uri "$testUrl?role=user" -Timeout 8
        $pollutedResp = Invoke-WebRequestSafe -Uri "$testUrl?role=user&role=admin" -Timeout 8

        if ($normalResp -and $pollutedResp) {
            $hash1 = Get-ResponseHash $normalResp
            $hash2 = Get-ResponseHash $pollutedResp
            if ($hash1 -ne $hash2) {
                Write-Log "Parameter pollution possible on $ep" -Color "Yellow" -Prefix "?"
                $results += Add-Finding -Type "Parameter Pollution" -Severity "Medium" -Domain $Domain -Url $testUrl -Finding "HTTP Parameter Pollution on $ep" -Detail "Duplicate role parameter changes response" -Recommendation "Use last/first parameter consistently" -Confidence 50
            }
        }
    }

    return $results
}

function Invoke-SecondOrderScan {
    param([string]$Url, [string]$Domain)
    $results = @()
    $payloads = @{ '<script>alert(1)</script>' = 'XSS'; "' OR '1'='1" = 'SQLi' }

    foreach ($payload in $payloads.Keys) {
        $storeUrl = "$Url/api/profile"
        $resp = Invoke-WebRequestSafe -Uri $storeUrl -Method POST -Body "name=$([System.Net.WebUtility]::UrlEncode($payload))&bio=test" -ContentType "application/x-www-form-urlencoded" -Timeout 8
        if ($resp -and $resp.StatusCode -eq 200) {
            $viewUrl = "$Url/api/profile"
            $viewResp = Invoke-WebRequestSafe -Uri $viewUrl -Timeout 8
            if ($viewResp -and $viewResp.Content -match [regex]::Escape($payload)) {
                $results += Add-Finding -Type "Second-Order Injection" -Severity "High" -Domain $Domain -Url $viewUrl -Finding "Second-order $($payloads[$payload]) injection" -Detail "Payload stored and reflected: $payload" -Recommendation "Sanitize output even for stored data" -Confidence 75
                Write-Log "Second-order $($payloads[$payload]) detected!" -Color "Red" -Prefix "!"
            }
        }
    }
    return $results
}

function Invoke-CachePoisonTest {
    param([string]$Url, [string]$Domain)
    $results = @()
    $poisonHeaders = @(
        @{header="X-Forwarded-Host"; value="evil.com"},
        @{header="X-Host"; value="evil.com"},
        @{header="X-Forwarded-Scheme"; value="http"},
        @{header="X-Original-URL"; value="/admin"},
        @{header="X-Rewrite-URL"; value="/admin"}
    )

    foreach ($ph in $poisonHeaders) {
        $resp = Invoke-WebRequestSafe -Uri $Url -Headers @{$ph.header=$ph.value} -Timeout 8
        if ($resp -and $resp.Content -match "evil\.com|admin") {
            $results += Add-Finding -Type "Cache Poisoning" -Severity "Medium" -Domain $Domain -Url $Url -Finding "Possible cache poisoning via $($ph.header)" -Detail "Header $($ph.header): $($ph.value) influenced response" -Recommendation "Do not use unsanitized headers in cache key" -Confidence 50
        }
    }
    return $results
}

function Invoke-HTTPMethodFuzz {
    param([string]$Url, [string]$Domain)
    $results = @()
    $methods = @("GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD", "TRACE", "CONNECT", "PROPFIND", "MOVE", "COPY", "MKCOL", "LOCK", "UNLOCK", "SEARCH", "REPORT", "MKACTIVITY", "CHECKOUT", "MERGE", "UPDATE", "PURGE", "NOTIFY", "SUBSCRIBE", "UNSUBSCRIBE", "LINK", "UNLINK")

    foreach ($method in $methods) {
        try {
            $resp = Invoke-WebRequestSafe -Uri $Url -Method $method -Timeout 8
            if ($resp -and $resp.StatusCode -ne 404 -and $resp.StatusCode -ne 405 -and $resp.StatusCode -ne 501) {
                Write-Log "Method $method returns HTTP $($resp.StatusCode)" -Color "Yellow" -Prefix ">"
                if ($method -eq "TRACE" -and $resp.StatusCode -eq 200) {
                    $results += Add-Finding -Type "HTTP Method" -Severity "Medium" -Domain $Domain -Url $Url -Finding "TRACE method enabled (XST attack)" -Detail "HTTP TRACE method is enabled" -Recommendation "Disable TRACE method" -Confidence 90
                }
                if ($method -in @("PUT","DELETE","MKCOL","PROPFIND","MOVE","COPY","LOCK","UNLOCK","PATCH")) {
                    $results += Add-Finding -Type "HTTP Method" -Severity "Medium" -Domain $Domain -Url $Url -Finding "Potentially dangerous method: $method (HTTP $($resp.StatusCode))" -Detail "Method $method is not returning 405/404" -Recommendation "Disable unnecessary HTTP methods" -Confidence 60
                }
            }
        } catch {}
    }
    return $results
}

$global:SOAdvancedLoaded = $true
Write-Log "Advanced Scan module loaded" -Color "Green"
