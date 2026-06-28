#requires -Version 5.1
# PEN Framework - Subdomain Takeover & Cloud Asset Discovery Module

function Start-TakeoverScan {
    param([string]$Domain, [string[]]$Subdomains = @())
    Write-Log "Starting subdomain takeover scan on $Domain" "Cyan" "*"

    $results = @()

    $targets = if ($Subdomains.Count -gt 0) { $Subdomains } else { @($Domain) }

    foreach ($sub in $targets) {
        $results += Test-ServiceTakeover -Hostname $sub -Domain $Domain
    }

    $results += Invoke-CloudStorageFind -Domain $Domain

    Write-Log "Takeover scan complete - $($results.Count) findings" "Green" "*"
    return $results
}

function Test-ServiceTakeover {
    param([string]$Hostname, [string]$Domain)
    $results = @()
    try {
        $cname = $null
        $cname = [System.Net.Dns]::GetHostEntry($Hostname) | Select-Object -ExpandProperty Aliases
        if (-not $cname) {
            try {
                $cnameResp = nslookup $Hostname 2>$null
                foreach ($line in $cnameResp) {
                    if ($line -match 'canonical name\s*=\s*(\S+)') { $cname = $matches[1]; break }
                }
            } catch {}
        }
    } catch { return $results }

    if (-not $cname) { return $results }

    $cnameStr = $cname.ToString().ToLower()

    $signatures = @(
        @{pattern='\.amazonaws\.com'; service='AWS S3/CloudFront'; fingerprint='NoSuchBucket|doesnotexist|404 Not Found'; severity='High'}
        @{pattern='\.cloudfront\.net'; service='AWS CloudFront'; fingerprint='x-amz-error-code|CloudFront|ERROR: The request could not be satisfied'; severity='High'}
        @{pattern='\.elb\.amazonaws\.com'; service='AWS ELB'; fingerprint='404 Not Found|Cannot GET'; severity='Medium'}
        @{pattern='\.azureedge\.net'; service='Azure CDN'; fingerprint='404|The resource you are looking for has been removed'; severity='High'}
        @{pattern='\.azurewebsites\.net'; service='Azure App Service'; fingerprint='404 Not Found|The page you are looking for cannot be found'; severity='High'}
        @{pattern='\.trafficmanager\.net'; service='Azure Traffic Manager'; fingerprint='EndpointDisabled|404 Not Found'; severity='Medium'}
        @{pattern='\.blob\.core\.windows\.net'; service='Azure Blob Storage'; fingerprint='404|PublicAccess|ResourceNotFound'; severity='High'}
        @{pattern='\.azure-api\.net'; service='Azure API Management'; fingerprint='404 Not Found|404 Page not found'; severity='Medium'}
        @{pattern='\.azure-mobile\.net'; service='Azure Mobile Apps'; fingerprint='404 Not Found|page not found'; severity='Medium'}
        @{pattern='\.redis\.cache\.windows\.net'; service='Azure Redis'; fingerprint='404|Not Found'; severity='Medium'}
        @{pattern='\.search\.windows\.net'; service='Azure Search'; fingerprint='404 Not Found|index not found'; severity='Medium'}
        @{pattern='\.github\.io'; service='GitHub Pages'; fingerprint='404 Not Found|There is not a GitHub Pages site here'; severity='High'}
        @{pattern='\.herokuapp\.com'; service='Heroku'; fingerprint='No such app|Heroku |There is nothing here'; severity='High'}
        @{pattern='\.herokussl\.com'; service='Heroku SSL'; fingerprint='No such app|There is nothing here'; severity='High'}
        @{pattern='\.firebaseio\.com'; service='Firebase'; fingerprint='Project not found|404 Not Found'; severity='High'}
        @{pattern='\.firebaseapp\.com'; service='Firebase Hosting'; fingerprint='404 Not Found|Project not found'; severity='High'}
        @{pattern='\.surge\.sh'; service='Surge'; fingerprint='project not found|404 - not found'; severity='Medium'}
        @{pattern='\.netlify\.com'; service='Netlify'; fingerprint='Not Found - Request ID|Page Not Found'; severity='High'}
        @{pattern='\.netlify\.app'; service='Netlify'; fingerprint='Not Found - Request ID|Page Not Found'; severity='High'}
        @{pattern='\.pantheonsite\.io'; service='Pantheon'; fingerprint='404|The site you are looking for could not be found'; severity='Medium'}
        @{pattern='\.pantheon\.io'; service='Pantheon'; fingerprint='404|The site you are looking for could not be found'; severity='Medium'}
        @{pattern='\.fly\.dev'; service='Fly.io'; fingerprint='404 Not Found|Page not found'; severity='Medium'}
        @{pattern='\.render\.com'; service='Render'; fingerprint='404 Not Found|Page not found'; severity='Medium'}
        @{pattern='\.onrender\.com'; service='Render'; fingerprint='404 Not Found|Page not found'; severity='Medium'}
        @{pattern='\.vercel\.app'; service='Vercel'; fingerprint='404: This page could not be found'; severity='High'}
        @{pattern='\.pages\.dev'; service='Cloudflare Pages'; fingerprint='404 Not Found|page not found'; severity='Medium'}
        @{pattern='\.workers\.dev'; service='Cloudflare Workers'; fingerprint='404 Not Found|Worker not found'; severity='Medium'}
        @{pattern='\.r2\.dev'; service='Cloudflare R2'; fingerprint='404 Not Found|bucket not found'; severity='Medium'}
        @{pattern='\.myshopify\.com'; service='Shopify'; fingerprint='Sorry, this shop is currently unavailable'; severity='High'}
        @{pattern='\.aftership\.com'; service='AfterShip'; fingerprint='Page Not Found|Oops'; severity='Medium'}
        @{pattern='\.tumblr\.com'; service='Tumblr'; fingerprint='There is nothing here'; severity='Medium'}
        @{pattern='\.wordpress\.com'; service='WordPress.com'; fingerprint='Do you want to register'; severity='Medium'}
        @{pattern='\.helpscoutdocs\.com'; service='HelpScout'; fingerprint='No site found'; severity='Medium'}
        @{pattern='\.freshdesk\.com'; service='Freshdesk'; fingerprint='Page Not Found|The page you are looking for was not found'; severity='Medium'}
        @{pattern='\.freshservice\.com'; service='Freshservice'; fingerprint='Page Not Found|site not found'; severity='Medium'}
        @{pattern='\.statuspage\.io'; service='StatusPage.io'; fingerprint='404 Not Found|Page not found'; severity='Medium'}
        @{pattern='\.atlassian\.net'; service='Atlassian'; fingerprint='The site you are looking for does not exist'; severity='High'}
        @{pattern='\.bitbucket\.io'; service='Bitbucket Pages'; fingerprint='404 Not Found|Repository not found'; severity='High'}
        @{pattern='\.zendesk\.com'; service='Zendesk'; fingerprint='Help Center Closed|This site does not exist'; severity='Medium'}
        @{pattern='\.strikingly\.com'; service='Strikingly'; fingerprint='Page Not Found'; severity='Medium'}
        @{pattern='\.simplebooklet\.com'; service='SimpleBooklet'; fingerprint='We can not find this'; severity='Medium'}
        @{pattern='\.cargo\.site'; service='Cargo'; fingerprint='404 Not Found|Site not found'; severity='Medium'}
        @{pattern='\.ucraft\.com'; service='Ucraft'; fingerprint='Page Not Found|404'; severity='Medium'}
        @{pattern='\.feedburner\.com'; service='Feedburner'; fingerprint='The page you are looking for is not here'; severity='Medium'}
        @{pattern='\.crevado\.com'; service='Crevado'; fingerprint='404 Not Found|Page not found'; severity='Low'}
        @{pattern='\.instapage\.com'; service='Instapage'; fingerprint='Page Not Found|404'; severity='Medium'}
        @{pattern='\.proposify\.com'; service='Proposify'; fingerprint='Page not found|404'; severity='Low'}
        @{pattern='\.thinkific\.com'; service='Thinkific'; fingerprint='The page you are looking for does not exist'; severity='Medium'}
        @{pattern='\.unbounce\.com'; service='Unbounce'; fingerprint='The page you requested was not found'; severity='Medium'}
        @{pattern='\.teamwork\.com'; service='Teamwork'; fingerprint='This site does not exist|No site found'; severity='Medium'}
        @{pattern='\.shortpoint\.com'; service='ShortPoint'; fingerprint='Page Not Found|404'; severity='Low'}
        @{pattern='\.hatchbuck\.com'; service='Hatchbuck'; fingerprint='Page Not Found|404'; severity='Low'}
        @{pattern='\.snapps\.site'; service='Snapps'; fingerprint='Not Found'; severity='Low'}
        @{pattern='\.mystrikingly\.com'; service='Strikingly'; fingerprint='Page Not Found'; severity='Medium'}
        @{pattern='\.glitch\.me'; service='Glitch'; fingerprint='404 Not Found|There is no project'; severity='Medium'}
        @{pattern='\.niche\.com'; service='Niche'; fingerprint='Page Not Found|404'; severity='Low'}
        @{pattern='\.digitaloceanspaces\.com'; service='DigitalOcean Spaces'; fingerprint='404 Not Found|NoSuchBucket'; severity='Medium'}
        @{pattern='\.ondigitalocean\.app'; service='DigitalOcean App Platform'; fingerprint='404 Not Found|App not found'; severity='Medium'}
        @{pattern='\.gitlab\.io'; service='GitLab Pages'; fingerprint='404 Not Found|The page you are looking for could not be found'; severity='High'}
        @{pattern='\.gitbook\.io'; service='GitBook'; fingerprint='404 Not Found|Page not found'; severity='Medium'}
        @{pattern='\.readme\.io'; service='ReadMe.io'; fingerprint='404 Not Found|Page not found'; severity='Medium'}
        @{pattern='\.tiiny\.site'; service='Tiiny.host'; fingerprint='404 Not Found|Site not found'; severity='Medium'}
        @{pattern='\.repl\.co'; service='Replit'; fingerprint='404 Not Found|Not found'; severity='Medium'}
        @{pattern='\.cyclic\.app'; service='Cyclic.sh'; fingerprint='404 Not Found|App not found'; severity='Medium'}
        @{pattern='\.railway\.app'; service='Railway'; fingerprint='404 Not Found|Project not found'; severity='Medium'}
        @{pattern='\.koyeb\.app'; service='Koyeb'; fingerprint='404 Not Found|App not found'; severity='Medium'}
        @{pattern='\.fly\.dev'; service='Fly.io'; fingerprint='404 Not Found|App not found'; severity='Medium'}
        @{pattern='\.adaptable\.app'; service='Adaptable'; fingerprint='404 Not Found|App not found'; severity='Medium'}
        @{pattern='\.cloud\.typeform\.com'; service='Typeform'; fingerprint='404 Not Found|Page not found'; severity='Low'}
        @{pattern='\.notion\.site'; service='Notion'; fingerprint='404 Not Found|Page not found'; severity='Medium'}
        @{pattern='\.kinsta\.cloud'; service='Kinsta'; fingerprint='404 Not Found|Site not found'; severity='Medium'}
        @{pattern='\.wpmudev\.host'; service='WPMU DEV'; fingerprint='404 Not Found|Site not found'; severity='Medium'}
        @{pattern='\.flywheelstaging\.com'; service='Flywheel'; fingerprint='404 Not Found|Site not found'; severity='Medium'}
        @{pattern='\.servd\.host'; service='Servd'; fingerprint='404 Not Found|Site not found'; severity='Medium'}
        @{pattern='\.fortrabbit\.app'; service='Fortrabbit'; fingerprint='404 Not Found|Site not found'; severity='Medium'}
        @{pattern='\.platformsh\.site'; service='Platform.sh'; fingerprint='404 Not Found|Site not found'; severity='Medium'}
        @{pattern='\.000webhostapp\.com'; service='000WebHost'; fingerprint='404 Not Found|Site not found'; severity='Low'}
        @{pattern='\.infinityfreeapp\.com'; service='InfinityFree'; fingerprint='404 Not Found|Site not found'; severity='Low'}
        @{pattern='\.awardspace\.net'; service='AwardSpace'; fingerprint='404 Not Found|Site not found'; severity='Low'}
        @{pattern='\.googiehost\.com'; service='GoogieHost'; fingerprint='404 Not Found|Site not found'; severity='Low'}
        @{pattern='\.byet\.org'; service='Byet'; fingerprint='404 Not Found|Site not found'; severity='Low'}
        @{pattern='\.heliohost\.us'; service='HelioHost'; fingerprint='404 Not Found|Site not found'; severity='Low'}
        @{pattern='\.pythonanywhere\.com'; service='PythonAnywhere'; fingerprint='404 Not Found|Web app not found'; severity='Medium'}
        @{pattern='\.alwaysdata\.net'; service='AlwaysData'; fingerprint='404 Not Found|Site not found'; severity='Medium'}
        @{pattern='\.openshift\.app'; service='OpenShift'; fingerprint='404 Not Found|Application not found'; severity='Medium'}
        @{pattern='\.scalingo\.app'; service='Scalingo'; fingerprint='404 Not Found|App not found'; severity='Medium'}
        @{pattern='\.clever-cloud\.com'; service='Clever Cloud'; fingerprint='404 Not Found|App not found'; severity='Medium'}
        @{pattern='\.ovh\.cloud'; service='OVHcloud'; fingerprint='404 Not Found|Site not found'; severity='Medium'}
    )

    $matched = $false
    foreach ($sig in $signatures) {
        if ($cnameStr -match $sig.pattern) {
            $matched = $true
            try {
                $resp = Invoke-WebRequestSafe -Uri "https://$Hostname" -Timeout 8
                if ($resp -and $resp.Content -match $sig.fingerprint) {
                    Add-Finding -Type "Cloud/" -Severity $sig.severity -Domain $Domain -Url "https://$Hostname" -Finding "Subdomain Takeover: $Hostname ($($sig.service))" -Detail "CNAME: $cnameStr resolves to $($sig.service) which appears unclaimed. The service returned a fingerprint matching '$($sig.fingerprint)'." -Recommendation "Remove the DNS record or claim the resource at the cloud provider." -Confidence 85
                    Add-Finding -Type "Subdomain Takeover" -Severity "Critical" -Domain $Domain -Url "https://$Hostname" -Finding "CONFIRMED Subdomain Takeover: $Hostname" -Detail "CNAME points to $($sig.service) ($cnameStr) and the service responds with a takeover fingerprint. An attacker can claim this resource and serve arbitrary content." -Recommendation "Immediately claim the resource or remove the DNS record." -Confidence 95
                }
            } catch {
                Add-Finding -Type "Cloud/" -Severity $sig.severity -Domain $Domain -Url "https://$Hostname" -Finding "Potential Subdomain Takeover: $Hostname ($($sig.service))" -Detail "CNAME: $cnameStr points to $($sig.service). Could not verify fingerprint (request failed)." -Recommendation "Manually verify if the resource is claimed." -Confidence 60
            }
            break
        }
    }

    return $results
}

function Invoke-CloudStorageFind {
    param([string]$Domain)
    $results = @()

    $mainDomain = $Domain -replace '^www\.', ''

    $bucketNames = @(
        $mainDomain,
        "$mainDomain-backup",
        "$mainDomain-assets",
        "$mainDomain-static",
        "$mainDomain-media",
        "$mainDomain-uploads",
        "$mainDomain-data",
        "$mainDomain-files",
        "$mainDomain-images",
        "$mainDomain-dev",
        "$mainDomain-prod",
        "$mainDomain-staging",
        "$mainDomain-logs",
        "$mainDomain-config",
        "$mainDomain-src",
        "$mainDomain-temp",
        "$mainDomain-test",
        "prod-$mainDomain",
        "dev-$mainDomain",
        "$mainDomain-bucket",
        "$mainDomain-storage",
        "$mainDomain-backups",
        "cdn-$mainDomain",
        "$mainDomain-cdn",
        "$mainDomain-content",
        "$mainDomain-public",
        "assets-$mainDomain",
        "static-$mainDomain",
        "$mainDomain-docs",
        "$mainDomain-downloads"
    )

    $allBucketUrls = @()
    foreach ($bucket in $bucketNames) {
        $allBucketUrls += "https://$bucket.s3.amazonaws.com"
        $allBucketUrls += "https://$bucket.s3.us-east-1.amazonaws.com"
        $allBucketUrls += "https://$bucket.s3-eu-west-1.amazonaws.com"
        $allBucketUrls += "https://$bucket.s3.ap-southeast-1.amazonaws.com"
        $allBucketUrls += "https://$bucket.s3.ap-northeast-1.amazonaws.com"
        $allBucketUrls += "https://$bucket.s3.eu-central-1.amazonaws.com"
        $allBucketUrls += "https://$bucket.s3.eu-west-2.amazonaws.com"
        $allBucketUrls += "https://$bucket.s3.sa-east-1.amazonaws.com"
        $allBucketUrls += "https://$($bucket).blob.core.windows.net"
        $allBucketUrls += "https://$($bucket).googleapis.com"
        $allBucketUrls += "https://$($bucket).storage.googleapis.com"
    }
    $batchSize = 30
    for ($i = 0; $i -lt $allBucketUrls.Count; $i += $batchSize) {
        $batch = $allBucketUrls[$i..[math]::Min($i+$batchSize-1, $allBucketUrls.Count-1)]
        $batchResponses = Invoke-WebRequestParallel -Urls $batch
        foreach ($br in $batchResponses) {
            $url = $br.Url
            $resp = $br.Response
            $bucketFromUrl = ($url -replace 'https://([^.]+)\..+','$1') -replace 'https://([^.]+)\.','$1'
            try {
                if ($resp -and $resp.Content) {
                    if ($resp.Content -match 'ListBucketResult|Contents|Key>|IsTruncated') {
                        Add-Finding -Type "Cloud/" -Severity "Critical" -Domain $Domain -Url $url -Finding "Open S3 Bucket: $bucketFromUrl" -Detail "S3 bucket $bucketFromUrl is publicly listable. Contents may be accessible." -Recommendation "Restrict bucket policies and enable block public access." -Confidence 90
                    } elseif ($resp.StatusCode -eq 200) {
                        Add-Finding -Type "Cloud/" -Severity "Medium" -Domain $Domain -Url $url -Finding "Accessible Cloud Storage: $bucketFromUrl" -Detail "Storage endpoint $url returned HTTP 200. The bucket may exist and be accessible." -Recommendation "Verify ownership and restrict access." -Confidence 50
                    }
                }
            } catch {
                if ($_.Exception.Response) {
                    $code = $_.Exception.Response.StatusCode.value__
                    if ($code -eq 403) {
                        Add-Finding -Type "Cloud/" -Severity "Low" -Domain $Domain -Url $url -Finding "Cloud Storage Exists (Access Denied): $bucketFromUrl" -Detail "Storage endpoint $url returned 403. Bucket exists but is not publicly listable." -Recommendation "Monitor for configuration changes." -Confidence 70
                    }
                }
            }
        }
    }

    return $results
}

$global:SOTakeoverLoaded = $true
Write-Log "Takeover Scan module loaded" -Color "Green"
