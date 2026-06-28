#requires -Version 5.1
# PEN Framework - Report Generation Module

function New-FinalReport {
    param(
        [string]$Domain,
        [array]$Findings,
        [string]$OutputDir,
        [string[]]$Formats = @("HTML")
    )

    if ($Findings.Count -eq 0) {
        Write-Log "No findings to report" -Color "Yellow"
        return
    }

    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $duration = (Get-Date) - $global:SOStartTime
    $durationStr = "{0:hh}:{0:mm}:{0:ss}" -f $duration
    $totalVulns = $Findings.Count

    $sevCounts = @{
        Critical = @($Findings | Where-Object { $_.Severity -eq "Critical" }).Count
        High = @($Findings | Where-Object { $_.Severity -eq "High" }).Count
        Medium = @($Findings | Where-Object { $_.Severity -eq "Medium" }).Count
        Low = @($Findings | Where-Object { $_.Severity -eq "Low" }).Count
        Info = @($Findings | Where-Object { $_.Severity -eq "Info" }).Count
    }

    $riskScore = [Math]::Min(100, [Math]::Round(
        $sevCounts.Critical * 10 + $sevCounts.High * 7 + $sevCounts.Medium * 4 + $sevCounts.Low * 1
    ))
    $uniqueDomains = ($Findings | Where-Object { $_.Domain } | ForEach-Object { $_.Domain } | Select-Object -Unique).Count
    $uniqueUrls = ($Findings | Where-Object { $_.Url } | ForEach-Object { $_.Url } | Select-Object -Unique).Count
    $findingTypes = ($Findings | ForEach-Object { $_.Type } | Select-Object -Unique)
    $topConfidence = ($Findings | Measure-Object -Property Confidence -Maximum).Maximum

    $riskLevel = if ($riskScore -ge 70) { "Critical" } elseif ($riskScore -ge 50) { "High" } elseif ($riskScore -ge 30) { "Medium" } elseif ($riskScore -ge 10) { "Low" } else { "Info" }

    Write-Log "Generating report ($($Formats -join ', '))" -Color "Cyan" -Prefix "*"

    foreach ($format in $Formats) {
        $filePath = Join-Path $OutputDir "report_$Domain.$($format.ToLower())"
        switch ($format.ToUpper()) {
            "HTML" { $html = Build-HTMLReport -Domain $Domain -Findings $Findings -Duration $durationStr -Timestamp $timestamp -RiskScore $riskScore -RiskLevel $riskLevel -SevCounts $sevCounts; Set-Content -LiteralPath $filePath -Value $html -Encoding UTF8 }
            "JSON" { $json = $Findings | ConvertTo-Json -Depth 3; Set-Content -Path $filePath -Value $json -Encoding UTF8 }
            "CSV" {
                $csv = $Findings | Select-Object Severity, Type, Url, Finding, Detail, Recommendation, Confidence, CveId, CvssScore, Timestamp | ConvertTo-Csv -NoTypeInformation
                Set-Content -Path $filePath -Value ($csv -join "`r`n") -Encoding UTF8
            }
            "TXT" {
                $txt = Build-TextReport -Domain $Domain -Findings $Findings -Duration $durationStr -Timestamp $timestamp -RiskScore $riskScore -RiskLevel $riskLevel -SevCounts $sevCounts
                Set-Content -LiteralPath $filePath -Value $txt -Encoding UTF8
            }
        }
        Write-Log "Report saved: $filePath" -Color "Green" -Prefix "+"
    }
}

function Build-HTMLReport {
    param($Domain, $Findings, $Duration, $Timestamp, $RiskScore, $RiskLevel, $SevCounts)

    $total = $Findings.Count
    $uniqueDomains = ($Findings | Where-Object { $_.Domain } | ForEach-Object { $_.Domain } | Select-Object -Unique).Count
    $uniqueUrls = ($Findings | Where-Object { $_.Url } | ForEach-Object { $_.Url } | Select-Object -Unique).Count
    $findingTypes = ($Findings | ForEach-Object { $_.Type } | Select-Object -Unique)

    $rows = ""
    foreach ($f in $Findings) {
        $badge = switch ($f.Severity) {
            "Critical" { "danger" }; "High" { "warning" }; "Medium" { "info" }; "Low" { "secondary" }; default { "secondary" }
        }
        $cveBadge = if ($f.CveId) { "<code style='color:#ff6b6b;font-size:0.85em;'>$($f.CveId) (CVSS: $($f.CvssScore))</code>" } else { "" }
        $confPct = [Math]::Min(100, [Math]::Max(0, $f.Confidence))
        $confBar = "<div style='background:#1a1a2e;border-radius:4px;height:6px;width:60px;display:inline-block;vertical-align:middle;margin-right:4px;'><div style='width:${confPct}%;background:$(if($confPct -ge 80){'#2ecc71'}elseif($confPct -ge 50){'#f1c40f'}else{'#e74c3c'});height:6px;border-radius:4px;'></div></div>$confPct%"
        $parentInfo = if ($f.ParentFinding) { "<div style='font-size:0.8em;color:#667788;margin-top:2px;'>Parent: $($f.ParentFinding)</div>" } else { "" }
        $rows += "<tr><td><span class='badge badge-$badge'>$($f.Severity)</span></td><td>$($f.Type)</td><td style='word-break:break-all;font-size:0.85em;max-width:250px;'>$($f.Url)</td><td>$($f.Finding)$parentInfo</td><td style='font-size:0.85em;color:#ccc;'>$($f.Detail)</td><td style='font-size:0.85em;color:#aabbcc;'>$($f.Recommendation)</td><td style='text-align:center;white-space:nowrap;'$confBar$cveBadge</td></tr>`n"
    }

    $cacheHitPct = if ($global:SOTotalRequests -gt 0) { [Math]::Round(($global:SOCacheHit / $global:SOTotalRequests) * 100, 1) } else { 0 }
    $c = if ($total -gt 0) { [Math]::Round(($SevCounts.Critical) / $total * 100, 1) } else { 0 }
    $h = if ($total -gt 0) { [Math]::Round(($SevCounts.High) / $total * 100, 1) } else { 0 }
    $m = if ($total -gt 0) { [Math]::Round(($SevCounts.Medium) / $total * 100, 1) } else { 0 }
    $l = if ($total -gt 0) { [Math]::Round(($SevCounts.Low) / $total * 100, 1) } else { 0 }
    $i = if ($total -gt 0) { [Math]::Round(($SevCounts.Info) / $total * 100, 1) } else { 0 }

    $sbCritical = if ($SevCounts.Critical) { "<div style='width:${c}%;background:#dc3545;transition:width 0.5s;' title='Critical $c%'></div>" } else { "" }
    $sbHigh = if ($SevCounts.High) { "<div style='width:${h}%;background:#fd7e14;transition:width 0.5s;' title='High $h%'></div>" } else { "" }
    $sbMedium = if ($SevCounts.Medium) { "<div style='width:${m}%;background:#ffc107;transition:width 0.5s;' title='Medium $m%'></div>" } else { "" }
    $sbLow = if ($SevCounts.Low) { "<div style='width:${l}%;background:#17a2b8;transition:width 0.5s;' title='Low $l%'></div>" } else { "" }
    $sbInfo = if ($SevCounts.Info) { "<div style='width:${i}%;background:#6c757d;transition:width 0.5s;' title='Info $i%'></div>" } else { "" }

    $typeSummary = ""
    foreach ($ft in ($findingTypes | Sort-Object)) {
        $fc = @($Findings | Where-Object { $_.Type -eq $ft }).Count
        $typeSummary += "<span style='display:inline-block;background:#1a1a2e;border:1px solid #2a2a4a;border-radius:4px;padding:3px 10px;margin:2px;font-size:0.8em;'>$ft <b style='color:#e94560;'>$fc</b></span>`n"
    }

    $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>PEN Framework Report - $Domain</title>
<style>
*{margin:0;padding:0;box-sizing:border-box;}
body{font-family:'Segoe UI',Tahoma,sans-serif;background:#0a0a0f;color:#e0e0e0;padding:20px;}
.container{max-width:1400px;margin:0 auto;}
.header{background:linear-gradient(135deg,#1a1a2e,#16213e);padding:30px;border-radius:12px;margin-bottom:20px;border:1px solid #2a2a4a;text-align:center;}
.header h1{color:#e94560;font-size:2em;letter-spacing:1px;text-transform:uppercase;}
.header .sub{color:#8899aa;margin-top:5px;font-size:1.1em;}
.header .meta{margin-top:12px;color:#667788;font-size:0.85em;}
.header .meta span{margin:0 10px;}
.stats-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin-bottom:20px;}
.stat-card{background:#12121c;border:1px solid #2a2a4a;border-radius:8px;padding:15px;text-align:center;transition:transform 0.2s;}
.stat-card:hover{transform:translateY(-2px);border-color:#4a4a6a;}
.stat-card .num{font-size:1.8em;font-weight:bold;}
.stat-card .lbl{color:#8899aa;font-size:0.75em;margin-top:3px;text-transform:uppercase;letter-spacing:0.3px;}
.stat-card.critical .num{color:#dc3545;}.stat-card.high .num{color:#fd7e14;}.stat-card.medium .num{color:#ffc107;}.stat-card.low .num{color:#17a2b8;}.stat-card.info .num{color:#6c757d;}
.stat-card.total .num{color:#e94560;}.stat-card.domains .num{color:#00bcd4;}.stat-card.urls .num{color:#ab47bc;}
.sev-bar{margin:20px 0;display:flex;height:24px;border-radius:12px;overflow:hidden;background:#1a1a2e;}
.risk-display{display:inline-block;padding:6px 20px;border-radius:20px;font-weight:bold;font-size:1.1em;}
.risk-display.critical{background:#dc3545;color:#fff;}.risk-display.high{background:#fd7e14;color:#fff;}.risk-display.medium{background:#ffc107;color:#000;}.risk-display.low{background:#17a2b8;color:#fff;}.risk-display.info{background:#6c757d;color:#fff;}
.summary-card{background:#12121c;border:1px solid #2a2a4a;border-radius:8px;padding:20px;margin-bottom:20px;}
.summary-card h2{color:#e0e0e0;font-weight:500;font-size:1.1em;margin-bottom:10px;border-bottom:1px solid #1a1a2e;padding-bottom:8px;}
.summary-card h2 i{color:#e94560;margin-right:8px;}
table{width:100%;border-collapse:collapse;background:#12121c;border-radius:8px;overflow:hidden;border:1px solid #2a2a4a;font-size:0.85em;}
th{background:#1a1a2e;padding:10px 12px;text-align:left;font-weight:600;color:#8899aa;font-size:0.75em;text-transform:uppercase;letter-spacing:0.5px;border-bottom:2px solid #2a2a4a;}
td{padding:10px 12px;border-bottom:1px solid #1a1a2e;vertical-align:top;}
tr:last-child td{border-bottom:none;}
tr:hover td{background:#1a1a2e;}
.badge{display:inline-block;padding:3px 10px;border-radius:12px;font-size:0.7em;font-weight:700;text-transform:uppercase;letter-spacing:0.3px;}
.badge-danger{background:#dc3545;color:#fff;}.badge-warning{background:#fd7e14;color:#fff;}.badge-info{background:#ffc107;color:#000;}.badge-secondary{background:#6c757d;color:#fff;}
.footer{text-align:center;padding:20px;color:#555;font-size:0.8em;margin-top:30px;border-top:1px solid #1a1a2e;}
h2.section{color:#e0e0e0;margin:25px 0 12px 0;font-weight:500;font-size:1.2em;}
h2.section:before{content:"# ";color:#e94560;}
.tooltip{position:relative;cursor:help;border-bottom:1px dashed #555;}
</style>
</head>
<body>
<div class="container">
<div class="header">
<h1>PEN Framework Security Report</h1>
<div class="sub">Bug Bounty Vulnerability Assessment &mdash; $Domain</div>
<div class="meta"><span>$Timestamp</span><span> $Duration</span><span> $($global:SOTotalRequests) Reqs</span><span> Cache: $cacheHitPct%</span><span> Risk: <span class="risk-display $($RiskLevel.ToLower())">$RiskScore/100 ($RiskLevel)</span></span></div>
</div>

<div class="stats-grid">
<div class="stat-card total"><div class="num">$total</div><div class="lbl">Total Findings</div></div>
<div class="stat-card domains"><div class="num">$uniqueDomains</div><div class="lbl">Domains</div></div>
<div class="stat-card urls"><div class="num">$uniqueUrls</div><div class="lbl">URLs Tested</div></div>
<div class="stat-card critical"><div class="num">$($SevCounts.Critical + 0)</div><div class="lbl">Critical</div></div>
<div class="stat-card high"><div class="num">$($SevCounts.High + 0)</div><div class="lbl">High</div></div>
<div class="stat-card medium"><div class="num">$($SevCounts.Medium + 0)</div><div class="lbl">Medium</div></div>
<div class="stat-card low"><div class="num">$($SevCounts.Low + 0)</div><div class="lbl">Low</div></div>
<div class="stat-card info"><div class="num">$($SevCounts.Info + 0)</div><div class="lbl">Info</div></div>
</div>

<div class="sev-bar">$sbCritical$sbHigh$sbMedium$sbLow$sbInfo</div>

<div class="summary-card">
<h2>&#128220; Executive Summary</h2>
<p style="color:#aabbcc;line-height:1.6;font-size:0.9em;">
Security assessment of <b>$Domain</b> completed in <b>$Duration</b> with <b>$total findings</b>
($($SevCounts.Critical + 0) critical, $($SevCounts.High + 0) high, $($SevCounts.Medium + 0) medium, $($SevCounts.Low + 0) low, $($SevCounts.Info + 0) info).
Risk score is <b>$RiskScore/100 ($RiskLevel)</b>.
</p>
</div>

<div class="summary-card">
<h2>&#128290; Finding Types</h2>
<div style="margin-top:8px;line-height:2;">$typeSummary</div>
</div>

<h2 class="section">Detailed Findings ($total)</h2>
<div style="overflow-x:auto;border-radius:8px;">
<table>
<thead><tr><th style="width:70px;">Severity</th><th style="width:100px;">Type</th><th>URL</th><th style="width:200px;">Finding</th><th style="width:200px;">Detail</th><th style="width:200px;">Recommendation</th><th style="width:100px;">Confidence</th></tr></thead>
<tbody>$rows</tbody>
</table>
</div>

</div>
<div class="footer">
<p>PEN Framework v$($global:SOFVersion) | Generated: $Timestamp | Duration: $Duration</p>
<p style="margin-top:5px;">Authorized security testing only. Report responsibly.</p>
</div>
</body>
</html>
"@
    return $html
}

function Build-TextReport {
    param($Domain, $Findings, $Duration, $Timestamp, $RiskScore, $RiskLevel, $SevCounts)

    $uniqueDomains = ($Findings | Where-Object { $_.Domain } | ForEach-Object { $_.Domain } | Select-Object -Unique).Count
    $uniqueUrls = ($Findings | Where-Object { $_.Url } | ForEach-Object { $_.Url } | Select-Object -Unique).Count
    $findingTypes = ($Findings | ForEach-Object { $_.Type } | Select-Object -Unique)

    $lines = @()
    $lines += "========================================================================"
    $lines += "  PEN FRAMEWORK SECURITY REPORT"
    $lines += "  Bug Bounty Vulnerability Assessment"
    $lines += "========================================================================"
    $lines += ""
    $lines += "  Target:        $Domain"
    $lines += "  Date:          $Timestamp"
    $lines += "  Duration:      $Duration"
    $cacheHitPct = if ($global:SOTotalRequests -gt 0) { [Math]::Round(($global:SOCacheHit / $global:SOTotalRequests) * 100, 1) } else { 0 }
    $lines += "  Fuzz Level:    $($global:SOFuzzLevel)"
    $lines += "  Worker Threads:$($global:SOThreadCount)"
    $lines += "  Total Requests:$($global:SOTotalRequests)"
    $lines += "  Cache Hit %%:  $cacheHitPct%"
    $lines += "  Risk Score:    $RiskScore/100 ($RiskLevel)"
    $lines += ""
    $lines += "------------------------------------------------------------------------"
    $lines += "  EXECUTIVE SUMMARY"
    $lines += "------------------------------------------------------------------------"
    $lines += "  Assessment of $Domain found $($Findings.Count) findings"
    $lines += "  across $uniqueDomains domain(s) and $uniqueUrls unique URLs."
    $lines += "  $($SevCounts.Critical + 0) Critical | $($SevCounts.High + 0) High | $($SevCounts.Medium + 0) Medium | $($SevCounts.Low + 0) Low | $($SevCounts.Info + 0) Info"
    $lines += "  Risk classification: $RiskLevel"
    $lines += ""
    $lines += "------------------------------------------------------------------------"
    $lines += "  SEVERITY BREAKDOWN"
    $lines += "------------------------------------------------------------------------"
    $lines += "   Critical: $($SevCounts.Critical + 0)"
    $lines += "   High:     $($SevCounts.High + 0)"
    $lines += "   Medium:   $($SevCounts.Medium + 0)"
    $lines += "   Low:      $($SevCounts.Low + 0)"
    $lines += "   Info:     $($SevCounts.Info + 0)"
    $lines += "   -------"
    $lines += "   Total:    $($Findings.Count)"
    $lines += ""
    $lines += "  Finding Types:"
    foreach ($ft in ($findingTypes | Sort-Object)) {
        $fc = @($Findings | Where-Object { $_.Type -eq $ft }).Count
        $lines += "    $ft : $fc"
    }
    $lines += ""
    $lines += "------------------------------------------------------------------------"
    $lines += "  DETAILED FINDINGS"
    $lines += "------------------------------------------------------------------------"
    $lines += ""

    $sorted = $Findings | Sort-Object @{Expression={$_.Severity};Descending=$true}, Type
    $i = 1
    foreach ($f in $sorted) {
        $lines += "  ----- Finding #$i -----"
        $lines += "    Severity:      $($f.Severity)"
        $lines += "    Type:          $($f.Type)"
        $lines += "    URL:           $($f.Url)"
        $lines += "    Domain:        $($f.Domain)"
        $lines += "    Finding:       $($f.Finding)"
        if ($f.Detail) { $lines += "    Detail:        $($f.Detail)" }
        if ($f.Recommendation) { $lines += "    Recommendation: $($f.Recommendation)" }
        if ($f.ParentFinding) { $lines += "    Parent:        $($f.ParentFinding)" }
        if ($f.CveId) { $lines += "    CVE:           $($f.CveId) (CVSS: $($f.CvssScore))" }
        $lines += "    Confidence:    $($f.Confidence)%"
        $lines += "    Timestamp:     $($f.Timestamp)"
        $lines += ""
        $i++
    }

    $lines += "========================================================================"
    $lines += "  PEN Framework v$($global:SOFVersion)"
    $lines += "  Authorized security testing only. Report responsibly."
    $lines += "========================================================================"
    return $lines -join "`r`n"
}

$global:SOReportLoaded = $true
Write-Log "Report module loaded" -Color "Green"
