#requires -Version 5.1
# PEN Framework - Exposure & Leak Detection Module (Git, .env, backups, configs)

function Start-ExposureScan {
    param([string]$Domain)
    Write-Log "Starting exposure scanning on $Domain" "Cyan" "*"

    $results = @()
    $results += Invoke-GitExposure -Domain $Domain
    $results += Invoke-ConfigExposure -Domain $Domain
    $results += Invoke-BackupFinder -Domain $Domain
    $results += Invoke-InfoLeakCheck -Domain $Domain
    $results += Invoke-CrucialDataDiscovery -Domain $Domain

    Write-Log "Exposure scan complete - $($results.Count) findings" "Green" "*"
    return $results
}

function Invoke-GitExposure {
    param([string]$Domain)
    $results = @()
    $baseUrl = "https://$Domain"

    $gitPaths = @(
        ".git/config"
        ".git/HEAD"
        ".git/index"
        ".gitignore"
        ".git/refs/heads/master"
        ".git/refs/heads/main"
        ".git/logs/HEAD"
        ".git/description"
        ".git/packed-refs"
        ".git/ORIG_HEAD"
        ".git/FETCH_HEAD"
        ".git/MERGE_HEAD"
        ".git/CHERRY_PICK_HEAD"
        ".git/REBASE_HEAD"
        ".git/REVERT_HEAD"
        ".git/BISECT_LOG"
        ".git/blame/"
        ".git/branches/"
        ".git/commondir"
        ".git/grafts"
        ".git/hooks/"
        ".git/info/"
        ".git/info/exclude"
        ".git/info/refs"
        ".git/logs/"
        ".git/modules/"
        ".git/objects/"
        ".git/refs/"
        ".git/refs/heads/"
        ".git/refs/tags/"
        ".git/refs/remotes/"
        ".git/shallow"
        ".git/svns/"
        ".gitattributes"
        ".gitconfig"
        ".gitmodules"
        ".gitkeep"
        ".svn/entries"
        ".svn/wc.db"
        ".svn/format"
        ".svn/all-wcprops"
        ".svn/entries.bak"
        ".svn/prop-base/"
        ".svn/props/"
        ".svn/text-base/"
        ".svn/tmp/"
        ".svn/lock"
        ".hg/requires"
        ".hg/store/00manifest.i"
        ".hg/store/00changelog.i"
        ".hg/hgrc"
        ".hgignore"
        ".hgtags"
        "CVS/Root"
        "CVS/Entries"
        "CVS/Repository"
        "WEB-INF/web.xml"
        "WEB-INF/classes/application.properties"
        "WEB-INF/classes/application.yml"
        "WEB-INF/classes/application.yaml"
        "WEB-INF/classes/hibernate.cfg.xml"
        "WEB-INF/classes/struts.xml"
        "WEB-INF/classes/log4j.properties"
        "WEB-INF/classes/log4j2.xml"
        "WEB-INF/classes/ehcache.xml"
        "WEB-INF/classes/quartz.properties"
        "WEB-INF/web.xml.bak"
        "lb-config/"
        ".docker/config.json"
        ".dockerignore"
        "Dockerfile"
        "docker-compose.yml"
        "docker-compose.override.yml"
        "docker-compose.prod.yml"
        "kubernetes/deployment.yaml"
        "k8s/deployment.yaml"
        "helm/Chart.yaml"
        "terraform/terraform.tfstate"
        "terraform/terraform.tfvars"
        "serverless.yml"
        "serverless.yaml"
    )

    foreach ($path in $gitPaths) {
        $testUrl = "$baseUrl/$path"
        try {
            $resp = Invoke-WebRequestSafe -Uri $testUrl -Timeout 5
            if ($resp -and $resp.StatusCode -eq 200) {
                if ($resp.Content.Length -gt 10) {
                    $sev = if ($path -match '\.git/config|\.git/HEAD|\.git/index') { "Critical" } else { "High" }
                    $c = if ($path -match '\.git') { "Git" } elseif ($path -match '\.svn') { "SVN" } elseif ($path -match '\.hg') { "Mercurial" } elseif ($path -match 'WEB-INF') { "Java" } else { "VCS" }
                    $contentSample = $resp.Content.Substring(0, [math]::Min(200, $resp.Content.Length))
                    Add-Finding -Type "Leak/" -Severity $sev -Domain $Domain -Url $testUrl -Finding "VCS/Config Exposure: $path" -Detail "Found accessible $c file at $testUrl. First 200 chars: $contentSample" -Recommendation "Restrict access to VCS metadata and configuration files. Use .htaccess or web server rules." -Confidence 95
                    Write-Log "  [EXPOSED] $path" "Red" "!"
                }
            }
        } catch {}
    }

    return $results
}

function Invoke-ConfigExposure {
    param([string]$Domain)
    $results = @()
    $baseUrl = "https://$Domain"

    $configPaths = @(
        ".env"
        ".env.production"
        ".env.development"
        ".env.local"
        ".env.example"
        "config.json"
        "config.php"
        "config.js"
        "config.yaml"
        "config.yml"
        "config.xml"
        "configuration.php"
        "settings.py"
        "settings.php"
        "appsettings.json"
        "app.config"
        "web.config"
        "database.yml"
        "database.json"
        "db.php"
        "wp-config.php"
        "wp-config.txt"
        "composer.json"
        "composer.lock"
        "package.json"
        "package-lock.json"
        "yarn.lock"
        "yarn.log"
        "npm-debug.log"
        "Dockerfile"
        "docker-compose.yml"
        "docker-compose.yaml"
        ".dockerignore"
        "Makefile"
        "Rakefile"
        "Gemfile"
        "Gemfile.lock"
        "requirements.txt"
        "Pipfile"
        "Pipfile.lock"
        "build.gradle"
        "pom.xml"
        "Procfile"
        "serverless.yml"
        "terraform.tfstate"
        "terraform.tfvars"
        ".terraform/terraform.tfstate"
        "nuget.config"
        "credentials"
        ".npmrc"
        ".yarnrc"
        ".gemrc"
        ".pypirc"
        ".netrc"
        ".aws/config"
        ".aws/credentials"
        "robots.txt"
        "sitemap.xml"
        "security.txt"
        "crossdomain.xml"
        "clientaccesspolicy.xml"
        ".well-known/security.txt"
        ".well-known/assetlinks.json"
        ".well-known/apple-app-site-association"
    )

    foreach ($path in $configPaths) {
        $testUrl = "$baseUrl/$path"
        try {
            $resp = Invoke-WebRequestSafe -Uri $testUrl -Timeout 5
            if ($resp -and $resp.StatusCode -eq 200 -and $resp.Content.Length -gt 20) {
                $contentFirst = $resp.Content.Substring(0, [math]::Min(150, $resp.Content.Length))
                $hasSensitive = $false
                if ($path -match '\.env|credentials|\.aws|secret|password|config') { $hasSensitive = ($contentFirst -match 'API_KEY|SECRET|PASSWORD|TOKEN|ACCESS_KEY|admin|root') }

                $sev = if ($hasSensitive -or $path -match '\.env|credentials|\.aws') { "Critical" } elseif ($path -match 'wp-config|web\.config|config\.xml') { "High" } else { "Medium" }
                Add-Finding -Type "Leak/" -Severity $sev -Domain $Domain -Url $testUrl -Finding "Config File Exposure: $path" -Detail "Accessible config/deployment file at $testUrl. Content preview: $contentFirst" -Recommendation "Restrict access to configuration files. Move sensitive values to environment variables." -Confidence 90
                Write-Log "  [EXPOSED] $path" "Red" "!"
            }
        } catch {}
    }

    return $results
}

function Invoke-BackupFinder {
    param([string]$Domain)
    $results = @()
    $baseUrl = "https://$Domain"

    $backupPaths = @()
    foreach ($base in @("index", "config", "backup", "db", "database", "site", "www", "app", "main", "admin", "api", "web", "server")) {
        foreach ($ext in @(".bak", ".old", ".backup", ".swp", ".swo", ".tmp", ".txt", ".save", ".orig", ".copy", "~", ".1", ".2", ".tar.gz", ".zip", ".sql", ".gz", ".tar", ".rar", ".7z")) {
            $backupPaths += "$base$ext"
        }
    }

    $backupPaths += @(
        "backup.zip"
        "backup.tar.gz"
        "backup.sql"
        "db.sql"
        "dump.sql"
        "database.sql"
        "mysql.sql"
        "site.zip"
        "www.zip"
        "app.zip"
        "index.php.bak"
        "wp-config.php.bak"
        "config.php.bak"
        ".index.php.swp"
        "Thumbs.db"
        "error.log"
        "access.log"
        "debug.log"
        "install.log"
        "upgrade.log"
        "error_log"
    )

    $checked = 0
    foreach ($path in $backupPaths) {
        $checked++
        if ($checked -gt 40) { break }
        $testUrl = "$baseUrl/$path"
        try {
            $resp = Invoke-WebRequestSafe -Uri $testUrl -Timeout 4
            if ($resp -and $resp.StatusCode -eq 200 -and $resp.Content.Length -gt 50) {
                $ext = if ($path -match '\.(zip|tar\.gz|rar|7z|tar|gz)') { "Archive" } elseif ($path -match '\.sql|\.dump') { "Database" } else { "Backup" }
                Add-Finding -Type "Leak/" -Severity "High" -Domain $Domain -Url $testUrl -Finding "Backup File Exposure: $path" -Detail "Accessible backup file at $testUrl ($([math]::Round($resp.Content.Length/1024))KB)" -Recommendation "Remove backup files from production web root." -Confidence 85
                Write-Log "  [BACKUP] $path ($($resp.Content.Length)B)" "Yellow" "*"
            }
        } catch {}
    }

    return $results
}

function Invoke-CrucialDataDiscovery {
    param([string]$Domain)
    $results = @()
    $baseUrl = "https://$Domain"
    Write-Log "Scanning for crucial data exposure (PII, credentials, dumps)..." "Yellow" "*"
    $crucialPaths = @(
        @{p="database.sql"; s="Critical"; t="Database Dump"}
        @{p="db.sql"; s="Critical"; t="Database Dump"}
        @{p="dump.sql"; s="Critical"; t="Database Dump"}
        @{p="backup.sql"; s="Critical"; t="Database Backup"}
        @{p="mysql.sql"; s="Critical"; t="MySQL Dump"}
        @{p="db_backup.sql"; s="Critical"; t="Database Backup"}
        @{p="data.sql"; s="Critical"; t="Data Dump"}
        @{p="export.sql"; s="Critical"; t="Export Dump"}
        @{p="all.sql"; s="Critical"; t="Full Dump"}
        @{p="users.sql"; s="Critical"; t="Users Table Dump"}
        @{p="passwords.txt"; s="Critical"; t="Password File"}
        @{p="password.txt"; s="Critical"; t="Password File"}
        @{p="credentials.txt"; s="Critical"; t="Credentials File"}
        @{p="accounts.txt"; s="Critical"; t="Account List"}
        @{p="emails.txt"; s="High"; t="Email List"}
        @{p="emailexport.csv"; s="High"; t="Email Export"}
        @{p="userexport.csv"; s="High"; t="User Export"}
        @{p="customers.csv"; s="Critical"; t="Customer Data Export"}
        @{p="clients.csv"; s="Critical"; t="Client Data"}
        @{p="employees.csv"; s="Critical"; t="Employee Data"}
        @{p="users.csv"; s="Critical"; t="Users Data"}
        @{p="pii.csv"; s="Critical"; t="PII Data"}
        @{p="private.txt"; s="High"; t="Private Data"}
        @{p="secret.txt"; s="High"; t="Secret Data"}
        @{p="secrets.txt"; s="High"; t="Secrets File"}
        @{p="key.txt"; s="Critical"; t="Key File"}
        @{p="keys.txt"; s="Critical"; t="Keys File"}
        @{p="api-keys.txt"; s="Critical"; t="API Keys"}
        @{p="tokens.txt"; s="Critical"; t="Token File"}
        @{p="oauth.txt"; s="Critical"; t="OAuth Tokens"}
        @{p="jwks.json"; s="High"; t="JWKS Keys"}
        @{p="openid-configuration"; s="Info"; t="OIDC Configuration"}
        @{p=".well-known/openid-configuration"; s="Info"; t="OIDC Configuration"}
        @{p=".well-known/jwks.json"; s="Info"; t="JWKS Endpoint"}
        @{p="sitemap.xml"; s="Info"; t="Sitemap"}
        @{p="robots.txt"; s="Info"; t="Robots.txt"}
        @{p="humans.txt"; s="Info"; t="Humans.txt"}
        @{p="security.txt"; s="Info"; t="Security.txt"}
        @{p="ads.txt"; s="Info"; t="Ads.txt"}
        @{p="app-ads.txt"; s="Info"; t="App Ads.txt"}
        @{p="Dockerfile"; s="Medium"; t="Dockerfile Exposure"}
        @{p="docker-compose.yml"; s="Medium"; t="Docker Compose"}
        @{p=".docker/config.json"; s="High"; t="Docker Config"}
        @{p="k8s/deployment.yaml"; s="Medium"; t="K8s Deployment"}
        @{p="kubernetes/deployment.yaml"; s="Medium"; t="K8s Deployment"}
        @{p="helm/Chart.yaml"; s="Info"; t="Helm Chart"}
        @{p="terraform.tfstate"; s="Critical"; t="Terraform State"}
        @{p="terraform.tfvars"; s="Critical"; t="Terraform Variables"}
        @{p=".terraform/terraform.tfstate"; s="Critical"; t="Terraform State"}
        @{p="serverless.yml"; s="Medium"; t="Serverless Config"}
        @{p="serverless.yaml"; s="Medium"; t="Serverless Config"}
        @{p="cloudformation.yml"; s="Medium"; t="CloudFormation"}
        @{p="samconfig.toml"; s="Medium"; t="SAM Config"}
        @{p="build.gradle"; s="Info"; t="Gradle Build"}
        @{p="pom.xml"; s="Info"; t="Maven POM"}
        @{p="package.json"; s="Info"; t="Package JSON"}
        @{p="yarn.lock"; s="Info"; t="Yarn Lock"}
        @{p="composer.json"; s="Info"; t="Composer JSON"}
        @{p="composer.lock"; s="Info"; t="Composer Lock"}
    )
    foreach ($cp in $crucialPaths) {
        $testUrl = "$baseUrl/$($cp.p)"
        try {
            $resp = Invoke-WebRequestSafe -Uri $testUrl -Timeout 5
            if ($resp -and $resp.StatusCode -eq 200 -and $resp.Content.Length -gt 30) {
                Write-Log "  [CRUCIAL] $($cp.t): $($cp.p) ($($resp.Content.Length)B)" "Red" "!"
                $contentPreview = $resp.Content.Substring(0, [Math]::Min(150, $resp.Content.Length))
                $hasSensitive = $contentPreview -match '(?i)(password|admin|root|credit.?card|ssn|social.?security|cvv|bank|routing|account.?number|secret|private.?key|token|authorization|bearer|jwt)'
                $actualSeverity = if ($hasSensitive) { "Critical" } else { $cp.s }
                Add-Finding -Type "Leak/Crucial" -Severity $actualSeverity -Domain $Domain -Url $testUrl -Finding "Crucial data exposure: $($cp.t)" -Detail "Accessible at $testUrl ($($resp.Content.Length)B). Preview: $contentPreview" -Recommendation "Immediately remove exposed data; restrict access; rotate any exposed credentials" -Confidence 95
            }
        } catch {}
    }
    return $results
}

function Invoke-InfoLeakCheck {
    param([string]$Domain)
    $results = @()
    $baseUrl = "https://$Domain"

    $leakPaths = @(
        @{path="robots.txt"; finding="robots.txt"; desc="Search crawler instructions"}
        @{path="sitemap.xml"; finding="Sitemap"; desc="Site map with URLs"}
        @{path="security.txt"; finding="security.txt"; desc="Security contact info"}
        @{path="crossdomain.xml"; finding="Crossdomain Policy"; desc="Flash crossdomain policy"}
        @{path="clientaccesspolicy.xml"; finding="Silverlight Policy"; desc="Silverlight access policy"}
        @{path="server-status"; finding="Apache Server Status"; desc="Apache mod_status"}
        @{path="server-info"; finding="Apache Server Info"; desc="Apache mod_info"}
        @{path="phpinfo.php"; finding="PHP Info"; desc="phpinfo() page"}
        @{path="info.php"; finding="PHP Info"; desc="phpinfo() page"}
        @{path="test.php"; finding="PHP Test"; desc="Test script"}
        @{path="actuator"; finding="Spring Actuator"; desc="Spring Boot health/beans/env"}
        @{path="actuator/health"; finding="Spring Health"; desc="Spring Boot health endpoint"}
        @{path="actuator/env"; finding="Spring Env"; desc="Spring Boot environment variables"}
        @{path="actuator/beans"; finding="Spring Beans"; desc="Spring Boot beans"}
        @{path="actuator/httptrace"; finding="Spring HTTP Trace"; desc="Spring Boot HTTP traces"}
        @{path="actuator/threaddump"; finding="Spring Thread Dump"; desc="Spring Boot thread dump"}
        @{path="actuator/mappings"; finding="Spring Mappings"; desc="Spring Boot endpoint mappings"}
        @{path="swagger.json"; finding="Swagger Doc"; desc="Swagger API documentation"}
        @{path="swagger/v1/swagger.json"; finding="Swagger Doc"; desc="Swagger API documentation"}
        @{path="api/swagger.json"; finding="Swagger Doc"; desc="Swagger API documentation"}
        @{path="api-docs"; finding="API Docs"; desc="API documentation"}
        @{path="v2/api-docs"; finding="Swagger v2"; desc="Swagger v2 API docs"}
        @{path="v3/api-docs"; finding="OpenAPI v3"; desc="OpenAPI v3 spec"}
        @{path="openapi.json"; finding="OpenAPI"; desc="OpenAPI specification"}
    )

    foreach ($lp in $leakPaths) {
        $testUrl = "$baseUrl/$($lp.path)"
        try {
            $resp = Invoke-WebRequestSafe -Uri $testUrl -Timeout 5
            if ($resp -and $resp.StatusCode -eq 200 -and $resp.Content.Length -gt 20) {
                $contentPreview = $resp.Content.Substring(0, [math]::Min(200, $resp.Content.Length))
                $sev = if ($lp.path -match 'actuator/(env|beans|threaddump|httptrace)|phpinfo|swagger|api-docs|openapi') { "High" } else { "Medium" }

                $isSensitive = $contentPreview -match 'AWS|SECRET|PASSWORD|ACCESS_KEY|JDBC|datasource|spring\.datasource|db\.password|env\.key'
                if ($isSensitive) { $sev = "Critical" }

                Add-Finding -Type "Leak/" -Severity $sev -Domain $Domain -Url $testUrl -Finding "Information Leak: $($lp.finding)" -Detail "Accessible endpoint at $testUrl. $($lp.desc). Content preview: $contentPreview" -Recommendation "Restrict access to $($lp.path) or disable the feature in production." -Confidence 85
                Write-Log "  [LEAK] $($lp.path)" "Yellow" "!"
            }
        } catch {}
    }

    return $results
}

$global:SOExposureLoaded = $true
Write-Log "Exposure Scan module loaded" -Color "Green"
