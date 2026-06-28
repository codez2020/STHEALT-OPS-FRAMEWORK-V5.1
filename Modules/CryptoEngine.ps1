function Start-CryptoScan {
    param([string]$Domain,[switch]$SkipCertCheck,[switch]$SkipCipherCheck)
    Write-Log "=== CRYPTO SCANNER ===" "Green" "!"
    if (-not $SkipCertCheck) { Invoke-CertificateCheck -Domain $Domain }
    if (-not $SkipCipherCheck) { Invoke-CipherCheck -Domain $Domain }
    Invoke-ProtocolCheck -Domain $Domain
    Invoke-HashCheck -Domain $Domain
    Write-Log "=== CRYPTO SCANNER COMPLETE ===" "Green" "!"
}

function Invoke-CertificateCheck {
    param([string]$Domain)
    Write-Log "Inspecting TLS certificate for $Domain..." "Cyan" "*"
    try {
        $req = [Net.WebRequest]::Create("https://$Domain")
        $req.Timeout = 10000
        $req.ServerCertificateValidationCallback = { $true }
        $req.GetResponse() | Out-Null
        $cert = $req.ServicePoint.Certificate
        if (-not $cert) { Write-Log "No certificate returned" "Yellow" "-"; return }
        $cert2 = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($cert)
        $cn = $cert2.Subject
        $issuer = $cert2.Issuer
        $expiry = $cert2.GetExpirationDateString()
        $expDate = [DateTime]::Parse($expiry)
        $now = [DateTime]::UtcNow
        $daysLeft = ($expDate - $now).Days
        $algo = $cert2.SignatureAlgorithm.FriendlyName
        try { $keyLen = $cert2.PublicKey.Key.KeySize } catch { $keyLen = 256 }
        $keyStr = if ($keyLen -gt 0) { "${keyLen}bit" } else { "unknown" }
        Write-Log "Subject: $cn" "Gray" ">"
        Write-Log "Issuer: $issuer" "Gray" ">"
        Write-Log "Expires: $expiry ($daysLeft days)" "Gray" ">"
        Write-Log "Signature: $algo | Key: $keyStr" "Gray" ">"
        $null = Add-Finding -Type "Certificate Info" -Severity "Info" -Domain $Domain -Url "https://$Domain" -Finding "TLS certificate: $cn" -Detail "Issuer: $issuer | Expires: $expiry ($daysLeft days) | Key: $keyStr | Sig: $algo" -Recommendation "Monitor certificate expiry; use strong key lengths" -Confidence 100
        if ($daysLeft -lt 0) {
            Write-Log "Certificate EXPIRED ${daysLeft} days ago!" "Red" "!"
            $null = Add-Finding -Type "Expired Certificate" -Severity "Critical" -Domain $Domain -Url "https://$Domain" -Finding "TLS certificate expired $($daysLeft * -1) days ago" -Detail "Certificate expired on $expiry" -Recommendation "Renew certificate immediately" -Confidence 100
        } elseif ($daysLeft -lt 30) {
            Write-Log "Certificate expiring in $daysLeft days" "Yellow" "!"
            $null = Add-Finding -Type "Certificate Expiring Soon" -Severity "High" -Domain $Domain -Url "https://$Domain" -Finding "TLS certificate expires in $daysLeft days" -Detail "Certificate expires on $expiry" -Recommendation "Renew certificate before expiry" -Confidence 100
        }
        if ($keyLen -gt 0 -and $keyLen -lt 2048) {
            Write-Log "Weak key length: $keyStr" "Red" "!"
            $null = Add-Finding -Type "Weak Certificate Key" -Severity "High" -Domain $Domain -Url "https://$Domain" -Finding "Weak certificate key length: $keyStr" -Detail "Key size below 2048-bit minimum" -Recommendation "Generate 2048+ bit RSA or ECDSA key" -Confidence 95
        }
        if ($algo -match '(?i)(MD2|MD4|MD5|SHA1)') {
            Write-Log "Weak signature algorithm: $algo" "Red" "!"
            $null = Add-Finding -Type "Weak Signature Algorithm" -Severity "High" -Domain $Domain -Url "https://$Domain" -Finding "Weak certificate signature: $algo" -Detail "Signature algorithm considered weak/broken" -Recommendation "Use SHA-256 or stronger for certificate signatures" -Confidence 90
        }
        Invoke-CertCryptoExtraction -Domain $Domain -Certificate $cert2
        $cert2.Dispose()
    } catch { Write-Log "Certificate check failed: $_" "Yellow" "-" }
}

function Invoke-CertCryptoExtraction {
    param([string]$Domain,$Certificate)
    Write-Log "Extracting crypto artifacts from certificate..." "Gray" "*"
    try {
        $subjectCn = ($Certificate.Subject -split ',') | Where-Object { $_ -match 'CN=' } | ForEach-Object { ($_ -split '=')[1] }
        $san = $null
        try {
            $x509Ext = [System.Security.Cryptography.X509Certificates.X509Certificate2Extensions]
            $sanExt = $Certificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' }
            if ($sanExt) { $san = [string]::Join(', ', ($sanExt.Format($false) -split ', ' | Where-Object { $_ -ne '' })) }
        } catch {}
        if ($san) {
            $subExtracted = @{}
            $san -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -match "^dns=" } | ForEach-Object { $subExtracted[$_.Replace("dns=","").Trim().ToLower()] = $true }
            if ($subExtracted.Count -gt 0) {
                Write-Log "SANs: $($subExtracted.Count) subject alternative names" "Cyan" "+"
                $null = Add-Finding -Type "Crypto/Asset" -Severity "Info" -Domain $Domain -Url "https://$Domain" -Finding "Certificate SAN: $($subExtracted.Count) domains" -Detail "Associated domains: $(($subExtracted.Keys | Select-Object -First 20) -join ', ')" -Recommendation "Map all SANs to discover related infrastructure" -Confidence 90
            }
        }
        $raw = $Certificate.GetRawCertDataString()
        if ($raw) {
            $cryptoPatterns = @(
                @{r='[13][a-km-zA-HJ-NP-Z1-9]{25,34}'; t='Bitcoin Address (P2PKH/P2SH)'; s='Medium'}
                @{r='bc1[a-zA-HJ-NP-Z0-9]{39,59}'; t='Bitcoin Bech32 Address'; s='Medium'}
                @{r='0x[a-fA-F0-9]{40}'; t='Ethereum Address'; s='Medium'}
                @{r='5[HJK][a-km-zA-HJ-NP-Z1-9]{39,50}'; t='Bitcoin WIF Private Key'; s='High'}
                @{r='L[1-5][a-km-zA-HJ-NP-Z1-9]{39,50}'; t='Bitcoin WIF Compressed Private Key'; s='High'}
                @{r='K[a-km-zA-HJ-NP-Z1-9]{39,50}'; t='Bitcoin WIF Compressed Private Key'; s='High'}
                @{r='(?:[^a-fA-F0-9]|^)[a-fA-F0-9]{64}(?:[^a-fA-F0-9]|$)'; t='Raw Hex Private Key (64 hex chars)'; s='High'}
            )
            foreach ($cp in $cryptoPatterns) {
                if ($raw -match $cp.r) { $m = $Matches[0]; Write-Log "  [CRYPTO] $($cp.t) found in certificate data: $m" "Red" "!"; $null = Add-Finding -Type "Crypto/Key" -Severity $cp.s -Domain $Domain -Url "https://$Domain" -Finding "$($cp.t) in certificate" -Detail "Pattern matched in raw certificate data: $m" -Recommendation "Review certificate for embedded crypto material" -Confidence 50 }
            }
        }
    } catch {}
}

function Invoke-CipherCheck {
    param([string]$Domain)
    Write-Log "Testing cipher strength for $Domain..." "Cyan" "*"
    $weakCiphers = @("RC4","DES","3DES","IDEA","SEED","RC2","RC5","NULL","EXPORT","LOW","MEDIUM","ANON","MD5","ADH")
    try {
        $url = "https://$Domain"
        $resp = Invoke-SafeRequest -Uri $url -Timeout 10
        if (-not $resp) { return }
        $headers = if ($resp.Headers) { $resp.Headers } else { @{} }
        $body = if ($resp.Content) { $resp.Content } else { "" }
        $cipherInfo = ""
        foreach ($hk in $headers.Keys) {
            if ($hk -match '(?i)(Strict-Transport-Security|cipher|ssl|tls|security)') { $cipherInfo += "$($headers[$hk]) " }
        }
        foreach ($wc in $weakCiphers) {
            $wcTarget = $wc.ToLower()
            if ($cipherInfo -match "(?i)$wcTarget" -or $body -match "(?i)$wcTarget") {
                Write-Log "Weak cipher reference detected: $wc" "Yellow" "!"
                $null = Add-Finding -Type "Weak Cipher Reference" -Severity "Medium" -Domain $Domain -Url $url -Finding "Weak cipher/protocol referenced: $wc" -Detail "The server or application references potentially weak cryptographic material" -Recommendation "Disable weak ciphers; enforce TLS 1.2+ with strong ciphers" -Confidence 60
            }
        }
    } catch { Write-Log "Cipher check failed" "Yellow" "-" }
}

function Invoke-ProtocolCheck {
    param([string]$Domain)
    Write-Log "Checking protocol security for $Domain..." "Gray" "*"
    try {
        $resp = Invoke-SafeRequest -Uri "https://$Domain" -Timeout 8 -NoCache
        if (-not $resp) { return }
        $headers = if ($resp.Headers) { $resp.Headers } else { @{} }
        $hsts = $false; foreach ($hk in $headers.Keys) { if ($hk -like "*Strict-Transport-Security*") { $hsts = $true } }
        if (-not $hsts) {
            Write-Log "HSTS not enabled" "Yellow" "-"
            $null = Add-Finding -Type "HSTS Not Enabled" -Severity "High" -Domain $Domain -Url "https://$Domain" -Finding "HTTP Strict-Transport-Security not enabled" -Detail "No HSTS header on HTTPS response" -Recommendation "Add Strict-Transport-Security header with max-age>=31536000" -Confidence 95
        } else { Write-Log "HSTS enabled" "Green" "+" }
        $httpResp = Invoke-SafeRequest -Uri "http://$Domain" -Timeout 5 -NoCache
        $redirectsToHttps = $false
        if ($httpResp -and $httpResp.StatusCode -ge 300 -and $httpResp.StatusCode -lt 310) {
            $loc = $null; foreach ($hk in $httpResp.Headers.Keys) { if ($hk -match '(?i)Location') { $loc = $httpResp.Headers[$hk] } }
            if ($loc -match '^https://') { $redirectsToHttps = $true }
        }
        if (-not $redirectsToHttps) {
            Write-Log "HTTP does not redirect to HTTPS" "Yellow" "-"
            $null = Add-Finding -Type "No HTTP-to-HTTPS Redirect" -Severity "Medium" -Domain $Domain -Url "http://$Domain" -Finding "HTTP does not redirect to HTTPS" -Detail "Plain HTTP available without forced HTTPS upgrade" -Recommendation "Implement 301 redirect from HTTP to HTTPS" -Confidence 90
        } else { Write-Log "HTTP redirects to HTTPS" "Green" "+" }
        $null = Add-Finding -Type "Protocol Security Check" -Severity "Info" -Domain $Domain -Url "https://$Domain" -Finding "Protocol security scan completed" -Detail "HSTS: $hsts | HTTP->HTTPS: $redirectsToHttps" -Recommendation "Review individual findings for remediation" -Confidence 100
    } catch { Write-Log "Protocol check failed" "Yellow" "-" }
}

function Invoke-HashCheck {
    param([string]$Domain)
    Write-Log "Checking hash/encryption references..." "Gray" "*"
    try {
        $resp = Invoke-SafeRequest -Uri "https://$Domain" -Timeout 8
        if (-not $resp) { return }
        $headers = if ($resp.Headers) { $resp.Headers } else { @{} }
        $body = if ($resp.Content) { $resp.Content } else { "" }
        $fullText = "$headers $body"
        Invoke-DeepCryptoScan -Domain $Domain -Content $fullText -Url "https://$Domain"
        if ($fullText -match '(?i)(password=|secret=|key=|token=|api_key|api_secret|auth_token|access_token)') {
            Write-Log "Potential secrets exposed in page content" "Yellow" "!"
        }
        if ($fullText -match '(?i)(MD5|SHA1|SHA0|DES|3DES|RC4|RC2|BLOWFISH|TWOFISH|IDEA|md5_|sha1_)') {
            Write-Log "Weak hash/encryption referenced in content" "Yellow" "!"
            $null = Add-Finding -Type "Weak Cryptography Reference" -Severity "Medium" -Domain $Domain -Url "https://$Domain" -Finding "Weak cryptographic algorithm referenced: $($Matches[0])" -Detail "Content references MD5, SHA1, DES, RC4 or similar weak algorithms" -Recommendation "Use SHA-256/384, AES, or modern algorithms" -Confidence 65
        }
        if ($fullText -match '(?i)(TLSv1\.?0|SSLv2|SSLv3|SSL 2\.0|SSL 3\.0|POODLE|Heartbleed|FREAK|Logjam|DROWN)') {
            Write-Log "Outdated protocol/vulnerability referenced" "Red" "!"
            $null = Add-Finding -Type "Outdated Crypto Protocol" -Severity "High" -Domain $Domain -Url "https://$Domain" -Finding "Outdated protocol/vulnerability referenced: $($Matches[0])" -Detail "Content references deprecated or vulnerable protocols" -Recommendation "Disable SSLv2/3, TLSv1.0; use TLS 1.2+ only" -Confidence 80
        }
    } catch {}
}

function Start-CryptoWalletScan {
    param([string]$Domain,[string]$Url)
    Write-Log "=== CRYPTO WALLET & KEY FORENSICS ===" "Green" "!"
    $targetUrl = if ($Url) { $Url } else { "https://$Domain" }
    $targetDomain = $Domain
    Write-Log "Scanning $targetDomain for crypto wallets, keys, and blockchain artifacts..." "Cyan" "*"
    $null = Invoke-WalletAddressScan -Domain $targetDomain -Content $targetUrl
    $null = Invoke-PrivateKeyScan -Domain $targetDomain -Content $targetUrl
    $null = Invoke-MnemonicScan -Domain $targetDomain -Content $targetUrl
    $null = Invoke-BlockchainAPICheck -Domain $targetDomain
    $null = Invoke-CryptoFileScan -Domain $targetDomain -BaseUrl $targetUrl
    $null = Invoke-DNSCryptoScan -Domain $targetDomain
    Write-Log "=== CRYPTO WALLET & KEY FORENSICS COMPLETE ===" "Green" "!"
}

function Invoke-WalletAddressScan {
    param([string]$Domain,[string]$Content)
    Write-Log "Scanning for cryptocurrency wallet addresses..." "Yellow" "*"
    $patterns = @(
        @{r='[13][a-km-zA-HJ-NP-Z1-9]{25,34}'; t='Bitcoin (P2PKH/P2SH)'; s='Medium'; cv=85}
        @{r='bc1[a-zA-HJ-NP-Z0-9]{39,59}'; t='Bitcoin (Bech32/SegWit)'; s='Medium'; cv=85}
        @{r='bc1p[a-zA-HJ-NP-Z0-9]{39,59}'; t='Bitcoin (Taproot)'; s='Medium'; cv=85}
        @{r='0x[a-fA-F0-9]{40}'; t='Ethereum/ERC-20'; s='Medium'; cv=90}
        @{r='L[a-km-zA-HJ-NP-Z1-9]{26,33}'; t='Litecoin (LTC)'; s='Low'; cv=70}
        @{r='M[a-km-zA-HJ-NP-Z1-9]{26,33}'; t='Litecoin (LTC)'; s='Low'; cv=70}
        @{r='D[a-km-zA-HJ-NP-Z1-9]{25,34}'; t='Dogecoin (DOGE)'; s='Low'; cv=60}
        @{r='9[a-km-zA-HJ-NP-Z1-9]{25,34}'; t='Dogecoin (DOGE)'; s='Low'; cv=60}
        @{r='4[a-km-zA-HJ-NP-Z1-9]{25,34}'; t='Monero (XMR)'; s='Low'; cv=60}
        @{r='8[a-km-zA-HJ-NP-Z1-9]{25,34}'; t='Monero (XMR)'; s='Low'; cv=60}
        @{r='r[0-9a-zA-Z]{24,34}'; t='Ripple (XRP)'; s='Low'; cv=65}
        @{r='R[0-9a-zA-Z]{24,34}'; t='Ripple (XRP)'; s='Low'; cv=65}
        @{r='bnb[a-zA-Z0-9]{39,42}'; t='Binance Chain (BNB)'; s='Low'; cv=60}
        @{r='0x[a-fA-F0-9]{40}'; t='Binance Smart Chain (BSC)'; s='Medium'; cv=85}
        @{r='T[a-km-zA-HJ-NP-Z1-9]{33}'; t='Tron (TRX)'; s='Low'; cv=60}
        @{r='tz1[a-km-zA-HJ-NP-Z1-9]{33}'; t='Tezos (XTZ)'; s='Low'; cv=60}
        @{r='cosmos1[a-z0-9]{38}'; t='Cosmos (ATOM)'; s='Low'; cv=60}
        @{r='terra1[a-z0-9]{38}'; t='Terra (LUNA)'; s='Low'; cv=60}
        @{r='5[a-km-zA-HJ-NP-Z1-9]{39,50}'; t='Bitcoin WIF Private Key'; s='Critical'; cv=95}
        @{r='L[1-5][a-km-zA-HJ-NP-Z1-9]{39,50}'; t='Bitcoin WIF Compressed Private Key'; s='Critical'; cv=95}
        @{r='K[a-km-zA-HJ-NP-Z1-9]{39,50}'; t='Bitcoin WIF Compressed Private Key'; s='Critical'; cv=95}
        @{r='0x[a-fA-F0-9]{64}'; t='Ethereum Private Key (64 hex)'; s='Critical'; cv=90}
        @{r='[a-fA-F0-9]{128}'; t='512-bit Hex Key'; s='High'; cv=70}
    )
    $found = @{}
    $content = if ($Content -match '^https?://') { $resp = Invoke-SafeRequest -Uri $Content -Timeout 10; if ($resp) { $resp.Content } else { "" } } else { $Content }
    if (-not $content) { Write-Log "No content to scan for wallet addresses" "Gray" "-"; return @() }
    foreach ($p in $patterns) {
        $matches = [regex]::Matches($content, $p.r)
        foreach ($m in $matches) {
            $addr = $m.Value
            if (-not $found.ContainsKey($addr) -and $addr -notmatch '^(0x0+|0{40}|1{25,}|[a-zA-Z]{40})$') {
                $found[$addr] = $p
                Write-Log "  [WALLET] $($p.t): $addr" $(if ($p.s -eq 'Critical'){'Red'}elseif($p.s -eq 'High'){'Yellow'}else{'Yellow'}) "!"
                $shortAddr = $addr.Substring(0, [Math]::Min(16, $addr.Length))
                $null = Add-Finding -Type "Crypto/Wallet" -Severity $p.s -Domain $Domain -Url $Content -Finding "$($p.t) address detected: ${shortAddr}..." -Detail "Cryptocurrency wallet address found: $addr" -Recommendation "Verify if this address belongs to the organization; review exposure" -Confidence $p.cv
            }
        }
    }
    Write-Log "Found $($found.Count) unique addresses/keys" "Yellow" "+"
    return $found
}

function Invoke-PrivateKeyScan {
    param([string]$Domain,[string]$Content)
    Write-Log "Scanning for private keys and sensitive crypto material..." "Yellow" "*"
    $keyPatterns = @(
        @{r='-----BEGIN (RSA |EC |DSA |PGP |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END .*?PRIVATE KEY-----'; t='PEM Private Key'; s='Critical'; cv=99}
        @{r='-----BEGIN (PGP |OPENPGP )?PRIVATE KEY BLOCK-----[\s\S]*?-----END .*?PRIVATE KEY BLOCK-----'; t='PGP Private Key'; s='Critical'; cv=99}
        @{r='-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----'; t='X.509 Certificate'; s='High'; cv=90}
        @{r='sk-[a-zA-Z0-9]{20,60}'; t='Secret/API Key (sk-)'; s='Critical'; cv=95}
        @{r='pk-[a-zA-Z0-9]{20,60}'; t='Public Key (pk-)'; s='Medium'; cv=80}
        @{r='ghp_[a-zA-Z0-9]{36}'; t='GitHub Personal Access Token'; s='Critical'; cv=95}
        @{r='gho_[a-zA-Z0-9]{36}'; t='GitHub OAuth Token'; s='Critical'; cv=95}
        @{r='github_pat_[a-zA-Z0-9]{22,84}'; t='GitHub Fine-Grained Token'; s='Critical'; cv=95}
        @{r='AKIA[0-9A-Z]{16}'; t='AWS Access Key ID'; s='Critical'; cv=95}
        @{r='(?i)(aws.?secret.?access.?key|aws.?secret.?key)\s*[:=]\s*["''"]?[a-zA-Z0-9\/+=]{40}'; t='AWS Secret Access Key'; s='Critical'; cv=95}
        @{r='(?i)(-----BEGIN EC PRIVATE KEY-----|-----BEGIN DSA PRIVATE KEY-----)'; t='EC/DSA Private Key'; s='Critical'; cv=99}
        @{r='[xX]-[Oo]auth-[tT]oken\s*[:=]\s*\S+'; t='OAuth Token'; s='High'; cv=85}
        @{r='(?i)(api[_-]?key|apikey)\s*[:=]\s*["''"]?[a-zA-Z0-9_\-]{16,64}["''"]?'; t='API Key'; s='High'; cv=80}
        @{r='(?i)(jwt|bearer)\s+[a-zA-Z0-9_\-]{20,}\.[a-zA-Z0-9_\-]{20,}\.[a-zA-Z0-9_\-]{20,}'; t='JWT/Bearer Token'; s='High'; cv=85}
        @{r='(?i)(slack[_-]?token|slack[_-]?webhook|discord[_-]?token|telegram[_-]?token)\s*[:=]\s*\S+'; t='Messaging API Token'; s='Critical'; cv=90}
        @{r='(?i)(-----BEGIN SSH2 PUBLIC KEY-----|ssh-rsa\s+AAA|ssh-ed25519\s+AAA|ecdsa-sha2-)'; t='SSH Public Key'; s='Medium'; cv=75}
        @{r='[nN][mM][sS][rR][aA][dD][iI][oO][iI][dD][eE][oO].*[a-zA-Z0-9]{60}'; t='Nostr Private Key (nsec)'; s='Critical'; cv=90}
        @{r='nsec[a-z0-9]{58,60}'; t='Nostr Private Key'; s='Critical'; cv=95}
        @{r='npub[a-z0-9]{58,60}'; t='Nostr Public Key'; s='Medium'; cv=75}
    )
    $content = if ($Content -match '^https?://') { $resp = Invoke-SafeRequest -Uri $Content -Timeout 10; if ($resp) { $resp.Content } else { "" } } else { $Content }
    if (-not $content) { Write-Log "No content to scan for keys" "Gray" "-"; return }
    foreach ($kp in $keyPatterns) {
        $matches = [regex]::Matches($content, $kp.r)
        foreach ($m in $matches) {
            $val = $m.Value
            $truncated = if ($val.Length -gt 60) { $val.Substring(0, 60) + "..." } else { $val }
            Write-Log "  [KEY] $($kp.t): $truncated" "Red" "!"
            $null = Add-Finding -Type "Crypto/Key" -Severity $kp.s -Domain $Domain -Url $Content -Finding "$($kp.t) detected" -Detail "Sensitive key material found: $truncated" -Recommendation "Remove exposed keys immediately; rotate compromised credentials" -Confidence $kp.cv
        }
    }
}

function Invoke-MnemonicScan {
    param([string]$Domain,[string]$Content)
    Write-Log "Scanning for BIP39 mnemonic seeds and recovery phrases..." "Yellow" "*"
    $bip39Words = @("abandon","ability","able","about","above","absent","absorb","abstract","absurd","abuse","access","accident","account","accuse","achieve","acid","acoustic","acquire","across","act","action","actor","actress","actual","adapt","add","addict","address","adjust","admit","adult","advance","advice","aerobic","affair","afford","afraid","again","age","agent","agree","ahead","aim","air","airport","aisle","alarm","album","alcohol","alert","alien","all","alley","allow","almost","alone","alpha","already","also","alter","always","amateur","amazing","among","amount","amused","analyst","anchor","angel","anger","angle","angry","animal","ankle","announce","annual","another","answer","antenna","antique","anxiety","any","apart","apology","appear","apple","approve","april","arch","arctic","area","arena","argue","arm","armed","armor","army","around","arrange","arrest","arrive","arrow","art","artifact","artist","artwork","ask","aspect","assault","asset","assist","assume","asthma","athlete","atom","attack","attend","attitude","attract","auction","audit","august","aunt","author","auto","autumn","average","avocado","avoid","awake","aware","away","awesome","awful","awkward","axis","baby","bachelor","bacon","badge","bag","balance","balcony","ball","bamboo","banana","banner","bar","barely","bargain","barrel","base","basic","basket","battle","beach","bean","beauty","because","become","beef","before","begin","behave","behind","believe","below","belt","bench","benefit","best","betray","better","between","beyond","bicycle","bid","bike","bind","biology","bird","birth","bitter","black","blade","blame","blanket","blast","bleak","bless","blind","blood","blossom","blouse","blue","blur","blush","board","boat","body","boil","bomb","bone","bonus","book","boost","border","boring","borrow","boss","bottom","bounce","box","boy","bracket","brain","brand","brass","brave","bread","breeze","brick","bridge","brief","bright","bring","brisk","broccoli","broken","bronze","broom","brother","brown","brush","bubble","buddy","budget","buffalo","build","bulb","bulk","bullet","bundle","bunker","burden","burger","burst","bus","business","busy","butter","buyer","buzz","cabbage","cabin","cable","cactus","cage","cake","call","calm","camera","camp","can","canal","cancel","candy","cannon","canoe","canvas","canyon","capable","capital","captain","car","carbon","card","cargo","carpet","carry","cart","case","cash","casino","castle","casual","cat","catalog","catch","category","cattle","caught","cause","caution","cave","ceiling","celery","cement","census","century","cereal","certain","chair","chalk","champion","change","chaos","chapter","charge","chase","chat","cheap","check","cheese","chef","cherry","chest","chicken","chief","child","chimney","choice","choose","chronic","chuckle","chunk","churn","cigar","cinnamon","circle","citizen","city","civil","claim","clap","clarify","claw","clay","clean","clerk","clever","click","client","cliff","climb","clinic","clip","clock","clog","close","cloth","cloud","clown","club","clump","cluster","clutch","coach","coast","coconut","code","coffee","coil","coin","collect","color","column","combine","come","comfort","comic","common","company","concert","conduct","confirm","congress","connect","consider","control","convince","cook","cool","copper","copy","coral","core","corn","correct","cost","cotton","couch","country","couple","course","cousin","cover","coyote","crack","cradle","craft","cram","crane","crash","crater","crawl","crazy","cream","credit","creek","crew","cricket","crime","crisp","critic","crop","cross","crouch","crowd","crucial","cruel","cruise","crumble","crunch","crush","cry","crystal","cube","culture","cup","cupboard","curious","current","curtain","curve","cushion","custom","cute","cycle","dad","damage","damp","dance","danger","daring","dash","daughter","dawn","day","deal","debate","debris","decade","december","decide","decline","decorate","decrease","deer","defense","define","defy","degree","delay","deliver","demand","demise","denial","dentist","deny","depart","depend","deposit","depth","deputy","derive","describe","desert","design","desk","despair","destroy","detail","detect","develop","device","devote","diagram","dial","diamond","diary","dice","diesel","diet","differ","digital","dignity","dilemma","dinner","dinosaur","direct","dirt","disagree","discover","disease","dish","dismiss","disorder","display","distance","divert","divide","divorce","dizzy","doctor","document","dog","doll","dolphin","domain","donate","donkey","donor","door","dose","double","dove","draft","dragon","drama","drastic","draw","dream","dress","drift","drill","drink","drip","drive","drop","drum","dry","duck","dumb","dune","during","dust","dutch","duty","dwarf","dynamic","eager","eagle","early","earn","earth","easily","east","easy","echo","ecology","economy","edge","edit","educate","effort","egg","eight","either","elbow","elder","electric","elegant","element","elephant","elevator","elite","else","embark","embody","embrace","emerge","emotion","employ","empower","empty","enable","enact","end","endless","endorse","enemy","energy","enforce","engage","engine","enhance","enjoy","enlist","enough","enrich","enroll","ensure","enter","entire","entry","envelope","episode","equal","equip","era","erase","erode","erosion","error","erupt","escape","essay","essence","estate","eternal","ethics","evidence","evil","evoke","evolve","exact","example","excess","exchange","excite","exclude","excuse","execute","exercise","exhaust","exhibit","exile","exist","exit","exotic","expand","expect","expire","explain","expose","express","extend","extra","eye","eyebrow","fabric","face","faculty","fade","faint","faith","fall","false","fame","family","famous","fan","fancy","fantasy","farm","fashion","fat","fatal","father","fatigue","fault","favorite","feature","february","federal","fee","feed","feel","female","fence","festival","fetch","fever","few","fiber","fiction","field","figure","file","film","filter","final","find","fine","finger","finish","fire","firm","first","fiscal","fish","fit","fitness","fix","flag","flame","flash","flat","flavor","flee","flight","flip","float","flock","floor","flower","fluid","flush","fly","foam","focus","fog","foil","fold","follow","food","foot","force","foreign","forest","forget","fork","fortune","forum","forward","fossil","foster","found","fox","fragile","frame","frequent","fresh","friend","fringe","frog","front","frost","frown","frozen","fruit","fuel","fun","funny","furnace","fury","future","gadget","gain","galaxy","gallery","game","gap","garage","garbage","garden","garlic","garment","gas","gasp","gate","gather","gauge","gaze","general","genius","genre","gentle","genuine","gesture","ghost","giant","gift","giggle","ginger","giraffe","girl","give","glad","glance","glare","glass","glide","glimpse","globe","gloom","glory","glove","glow","glue","goat","goddess","gold","good","goose","gorilla","gospel","gossip","govern","gown","grab","grace","grain","grant","grape","grass","gravity","great","green","grid","grief","grit","grocery","group","grow","grunt","guard","guess","guide","guilt","guitar","gun","gym","habit","hair","half","hammer","hamster","hand","happy","harbor","hard","harsh","harvest","hat","have","hawk","hazard","head","health","heart","heavy","hedgehog","height","hello","helmet","help","hen","hero","hidden","high","hill","hint","hip","hire","history","hobby","hockey","hold","hole","holiday","hollow","home","honey","hood","hope","horn","horror","horse","hospital","host","hotel","hour","hover","hub","huge","human","humble","humor","hundred","hungry","hunt","hurdle","hurry","hurt","husband","hybrid","ice","icon","idea","identify","idle","ignore","ill","illegal","illness","image","imitate","immense","immune","impact","impose","improve","impulse","inch","include","income","increase","index","indicate","indoor","industry","infant","inflict","inform","inhale","inherit","initial","inject","injury","inmate","inner","innocent","input","inquiry","insane","insect","inside","inspire","install","intact","interest","into","invest","invite","involve","iron","island","isolate","issue","item","ivory","jacket","jaguar","jar","jazz","jealous","jeans","jelly","jewel","job","join","joke","journey","joy","judge","juice","jump","jungle","junior","junk","just","kangaroo","keen","keep","ketchup","key","kick","kid","kidney","kind","kingdom","kiss","kit","kitchen","kite","kitten","kiwi","knee","knife","knock","know","lab","label","labor","ladder","lady","lake","lamp","language","laptop","large","later","latin","laugh","laundry","lava","law","lawn","lawsuit","layer","lazy","leader","leaf","learn","leave","lecture","left","leg","legal","legend","leisure","lemon","lend","length","lens","leopard","lesson","letter","level","liar","liberty","library","license","life","lift","light","like","limb","limit","link","lion","liquid","list","little","live","lizard","load","loan","lobster","local","lock","logic","lonely","long","loop","lottery","loud","lounge","love","loyal","lucky","luggage","lumber","lunar","lunch","luxury","lyrics","machine","mad","magic","magnet","maid","mail","main","major","make","mammal","man","manage","mandate","mango","mansion","manual","maple","marble","march","margin","marine","market","marriage","mask","mass","master","match","material","math","matrix","matter","maximum","maze","meadow","mean","measure","meat","mechanic","medal","media","melody","melt","member","memory","mention","menu","mercy","merge","merit","merry","mesh","message","metal","method","middle","midnight","milk","million","mimic","mind","minimum","minor","minute","miracle","mirror","misery","miss","mistake","mix","mixed","mixture","mobile","model","modify","mom","moment","monitor","monkey","monster","month","moon","moral","more","morning","mosquito","mother","motion","motor","mountain","mouse","move","movie","much","muffin","mule","multiply","muscle","museum","mushroom","music","must","mutual","myself","mystery","myth","naive","name","napkin","narrow","nasty","nation","nature","near","neck","need","negative","neglect","neither","nephew","nerve","nest","net","network","neutral","never","news","next","nice","night","noble","noise","nominee","noodle","normal","north","nose","notable","note","nothing","notice","novel","now","nuclear","number","nurse","nut","oak","obey","object","oblige","obscure","observe","obtain","obvious","occur","ocean","october","odor","off","offer","office","often","oil","okay","old","olive","olympic","omit","once","one","onion","online","only","open","opera","opinion","oppose","option","orange","orbit","orchard","order","ordinary","organ","orient","original","orphan","ostrich","other","outdoor","outer","output","outside","oval","oven","over","own","owner","oxygen","oyster","ozone","pact","paddle","page","pair","palace","palm","panda","panel","panic","panther","paper","parade","parent","park","parrot","party","pass","patch","path","patient","patrol","pattern","pause","pave","payment","peace","peanut","pear","peasant","pelican","pen","penalty","pencil","people","pepper","perfect","permit","person","pet","phone","photo","phrase","physical","piano","picnic","picture","piece","pig","pigeon","pill","pilot","pink","pioneer","pipe","pistol","pitch","pizza","place","planet","plastic","plate","play","playground","please","pledge","pluck","plug","plunge","poem","poet","point","polar","pole","police","pond","pony","pool","popular","portion","position","possible","post","potato","pottery","poverty","powder","power","practice","praise","predict","prefer","prepare","present","pretty","prevent","price","pride","primary","print","priority","prison","private","prize","problem","process","produce","profit","program","project","promote","proof","property","prosper","protect","proud","provide","public","pudding","pull","pulp","pulse","pumpkin","punch","pupil","puppy","purchase","purity","purpose","purse","push","put","puzzle","pyramid","quality","quantum","quarter","question","quick","quit","quiz","quote","rabbit","raccoon","race","rack","radar","radio","rail","rain","raise","rally","ramp","ranch","random","range","rapid","rare","rate","rather","raven","raw","razor","ready","real","reason","rebel","rebuild","recall","receive","recipe","record","recycle","reduce","reflect","reform","refuse","region","regret","regular","reject","relax","release","relief","rely","remain","remember","remind","remove","render","renew","rent","reopen","repair","repeat","replace","report","require","rescue","resemble","resist","resource","response","result","retire","retreat","return","reunion","reveal","review","reward","rhythm","ribbon","rice","rich","ride","ridge","rifle","right","rigid","ring","riot","ripple","risk","ritual","rival","river","road","roast","robot","robust","rocket","romance","roof","rookie","room","rose","rotate","rough","round","route","royal","rubber","rude","rug","rule","run","runway","rural","sad","saddle","sadness","safe","sail","salad","salmon","salon","salt","salute","same","sample","sand","satisfy","satoshi","sauce","sausage","save","say","scale","scan","scare","scatter","scene","scheme","school","science","scissors","scorpion","scout","scrap","screen","script","scrub","sea","search","season","seat","second","secret","section","security","seed","seek","segment","select","sell","seminar","senior","sense","sentence","series","service","session","settle","setup","seven","shadow","shaft","shallow","share","shed","shell","sheriff","shield","shift","shine","ship","shiver","shock","shoe","shoot","shop","short","shoulder","shove","shrimp","shrug","shuffle","shy","sibling","sick","side","siege","sight","sign","silent","silk","silly","silver","similar","simple","since","sing","siren","sister","situate","six","size","skate","sketch","ski","skill","skin","skirt","skull","slab","slam","sleep","slender","slice","slide","slight","slim","slogan","slot","slow","slush","small","smart","smile","smoke","smooth","snack","snake","snap","sniff","snow","soap","soccer","social","sock","soda","soft","solar","soldier","solid","solution","solve","someone","song","soon","sorry","sort","soul","sound","soup","source","south","space","spare","spatial","spawn","speak","special","speed","spell","spend","sphere","spice","spider","spike","spin","spirit","split","spoil","sponsor","spoon","sport","spot","spray","spread","spring","spy","square","squeeze","squirrel","stable","stadium","staff","stage","stairs","stamp","stand","start","state","stay","steak","steel","step","stereo","stick","still","sting","stock","stomach","stone","stool","story","stove","strategy","street","strike","strong","struggle","student","stuff","stumble","style","subject","submit","subway","success","such","sudden","suffer","sugar","suggest","suit","sun","sunny","sunset","super","supply","support","surprise","surround","survey","suspect","sustain","swallow","swamp","swap","swarm","swear","sweet","swift","swim","swing","switch","sword","symbol","symptom","syrup","system","table","tackle","tag","tail","talent","talk","tank","tape","target","task","taste","tattoo","taxi","teach","team","tell","ten","tenant","tennis","tent","term","test","text","thank","that","theme","then","theory","there","they","thing","this","thought","three","thrive","throw","thumb","thunder","ticket","tide","tiger","tilt","timber","time","tiny","tip","tired","tissue","title","toast","tobacco","today","toddler","toe","together","toilet","token","tomato","tomorrow","tone","tongue","tonight","tool","tooth","top","topic","topple","torch","tornado","tortoise","toss","total","tourist","toward","tower","town","toy","track","trade","traffic","tragic","train","transfer","trap","trash","travel","tray","treat","tree","trend","trial","tribe","trick","trigger","trim","trip","trophy","trouble","truck","true","truly","trumpet","trust","truth","try","tube","tuition","tumble","tuna","tunnel","turkey","turn","turtle","twelve","twenty","twice","twin","twist","two","type","typical","ugly","umbrella","unable","unaware","uncle","uncover","under","undo","unfair","unfold","unhappy","uniform","unique","unit","universe","unknown","unlock","until","unusual","unveil","update","upgrade","uphold","upon","upper","upset","urban","urge","usage","use","used","useful","useless","usual","utility","vacant","vacuum","vague","valid","valley","valve","van","vanish","vapor","various","vast","vault","vehicle","velvet","vendor","venture","venue","verb","verify","version","very","vessel","veteran","viable","vibrant","vicious","victory","video","view","village","vintage","violin","virtual","virus","visa","visit","visual","vital","vivid","vocal","voice","void","volcano","volume","vote","voyage","wage","wagon","wait","walk","wall","walnut","want","warfare","warm","warrior","wash","wasp","waste","water","wave","way","wealth","weapon","wear","weasel","weather","web","wedding","weekend","weird","welcome","west","wet","whale","what","wheat","wheel","when","where","whip","whisper","wide","width","wife","wild","will","win","window","wine","wing","wink","winner","winter","wire","wisdom","wise","wish","witness","wolf","woman","wonder","wood","wool","word","work","world","worry","worth","wrap","wreck","wrestle","wrist","write","wrong","yard","year","yellow","you","young","youth","zebra","zero","zone","zoo")
    $bip39Set = @{}
    foreach ($w in $bip39Words) { $bip39Set[$w] = $true }
    $content = if ($Content -match '^https?://') { $resp = Invoke-SafeRequest -Uri $Content -Timeout 10; if ($resp) { $resp.Content } else { "" } } else { $Content }
    if (-not $content) { Write-Log "No content to scan for mnemonics" "Gray" "-"; return }
    $lower = $content.ToLower()
    $words = [regex]::Split($lower, '\s+|[,;:!?.\n\r]+') | Where-Object { $_ -ne '' }
    for ($i = 0; $i -le $words.Count - 12; $i++) {
        $seq = @()
        $allMatch = $true
        for ($j = 0; $j -lt 24 -and $i + $j -lt $words.Count; $j++) {
            if ($bip39Set.ContainsKey($words[$i + $j])) { $seq += $words[$i + $j] } else { if ($j -ge 12) { break }; $allMatch = $false; break }
        }
        if ($allMatch -and $seq.Count -ge 12 -and $seq.Count -le 24 -and ($seq.Count % 3 -eq 0)) {
            $phrase = $seq -join ' '
            if (-not $global:SOCache["mnemonic_$phrase"]) {
                $global:SOCache["mnemonic_$phrase"] = $true
                Write-Log "  [MNEMONIC] BIP39 recovery phrase ($($seq.Count) words) detected!" "Red" "!"
                $null = Add-Finding -Type "Crypto/Mnemonic" -Severity "Critical" -Domain $Domain -Url $Content -Finding "BIP39 mnemonic phrase ($($seq.Count) words)" -Detail "Cryptocurrency wallet recovery phrase detected: $($phrase.Substring(0, [Math]::Min(50, $phrase.Length)))..." -Recommendation "Remove exposed mnemonic immediately; move funds to new wallet" -Confidence 95
            }
            $i += $seq.Count - 1
        }
    }
}

function Invoke-BlockchainAPICheck {
    param([string]$Domain)
    Write-Log "Checking blockchain APIs and crypto service references..." "Yellow" "*"
    $url = "https://$Domain"
    $resp = Invoke-SafeRequest -Uri $url -Timeout 10
    if (-not $resp -or -not $resp.Content) { Write-Log "No content to analyze" "Gray" "-"; return }
    $body = $resp.Content
    $cryptoRefs = @(
        @{r='blockchain\.com|blockchair\.com|etherscan\.io|etherchain\.org|btc\.com|blockcypher\.com|blockstream\.info|cryptocompare\.com|coinmarketcap\.com|coingecko\.com'; t='Blockchain Explorer/API Reference'; s='Info'; cv=60}
        @{r='web3\.(js|py)|ethers\.js|web3j|web3php|bitcoinj|bitcoinlib|bcoin|bitcore|truffle|hardhat|foundry|ganache|remix|openzeppelin|solidity'; t='Blockchain Development Framework'; s='Info'; cv=65}
        @{r='(?i)(infura\.io|alchemyapi\.io|moralis\.io|quicknode\.com|getblock\.io|nownodes\.io|chainstack\.com|ankr\.com|nodereal\.io|drpc\.org|blastapi\.io|rivet\.cloud)'; t='Blockchain Node/RPC Provider'; s='Low'; cv=70}
        @{r='(?i)(etherscan\.io/api|bscscan\.com/api|polygonscan\.com/api|snowtrace\.io/api|ftmscan\.com/api|arbiscan\.io/api)'; t='Blockchain API Key Usage'; s='Medium'; cv=75}
        @{r='(?i)(uniswap|pancakeswap|sushiswap|curve|balancer|aave|compound|lido|makerdao|yearn|convex|aura|pendle|gmx|perp|dydx|quickswap|spookyswap|traderjoe|raydium|orca|serum)'; t='DeFi Protocol Reference'; s='Low'; cv=55}
        @{r='(?i)(nft|erc-?721|erc-?1155|opensea|blur\.io|looksrare|rarible|superrare|foundation\.app|magiceden|solsea|solanart)'; t='NFT Platform Reference'; s='Low'; cv=55}
        @{r='(?i)(mint|airdrop|presale|ido|ieo|launchpad|staking|yield.?farm|liquidity.?pool|swap|bridge|cross.?chain)'; t='Crypto/DeFi Activity Reference'; s='Low'; cv=50}
    )
    $found = $false
    foreach ($cr in $cryptoRefs) {
        if ($body -match $cr.r) {
            $found = $true
            Write-Log "  [CRYPTO] $($cr.t): $($Matches[0])" "Yellow" "*"
            $null = Add-Finding -Type "Crypto/Reference" -Severity $cr.s -Domain $Domain -Url $url -Finding "$($cr.t): $($Matches[0])" -Detail "Reference to crypto/blockchain service detected" -Recommendation "Review for exposed API keys or endpoints" -Confidence $cr.cv
        }
    }
    if (-not $found) { Write-Log "No crypto service references found" "Gray" "-" }
}

function Invoke-CryptoFileScan {
    param([string]$Domain,[string]$BaseUrl)
    Write-Log "Scanning for crypto-related files and endpoints..." "Yellow" "*"
    $cryptoPaths = @(
        "/keystore","/keystore.json","/wallet","/wallet.json","/utxo","/seed","/seeds.txt",
        "/mnemonic.txt","/recovery.txt","/private.key","/privkey","/privkey.pem",
        "/bitcoin.conf","/bitcoind.conf","/litecoin.conf","/dogecoin.conf","/monero.conf",
        "/ethereum.conf","/config/bitcoin.conf","/.bitcoin/bitcoin.conf",
        "/.ethereum/keystore","/eth-keystore","/eth-account","/keyfile",
        "/contract","/contract.sol","/truffle-config.js","/hardhat.config.js",
        "/.env","/.env.secret","/wallet.dat","/crypto","/crypto.db",
        "/arbitrum","/optimism","/polygon","/avalanche","/base","/fantom",
        "/chainlink","/oracle","/coinlist","/tokenlist","/token.json",
        "/bsc","/binance","/bnb","/eth","/btc","/xrp","/sol","/solana",
        "/web3","/dapp","/nft","/metadata.json","/airdrop","/claim",
        "/stake","/swap","/bridge","/mint","/whitelist","/allowlist",
        "/blockchain","/crypto.json","/payments","/payment.json",
        "/coinbase","/coinpayments","/nowpayments","/btcpayserver",
        "/smart-contract","/contracts","/migration","/deploy",
        "/.sushiswap","/.uniswap","/.pancakeswap","/.aave","/.compound"
    )
    $found = 0
    foreach ($p in $cryptoPaths) {
        $testUrl = "$BaseUrl$p"
        try {
            $resp = Invoke-SafeRequest -Uri $testUrl -Timeout 5
            if ($resp -and $resp.StatusCode -eq 200 -and $resp.Content.Length -gt 30) {
                $found++
                $cLen = $resp.Content.Length
                $contentPreview = $resp.Content.Substring(0, [Math]::Min(100, $resp.Content.Length))
                $sev = if ($contentPreview -match '(?i)(private.key|private_key|mnemonic|seed|keystore|wallet|password|secret)') { "Critical" } else { "High" }
                Write-Log "  [CRYPTO FILE] $p ($cLen bytes)" $(if ($sev -eq 'Critical'){'Red'}else{'Yellow'}) "!"
                $null = Add-Finding -Type "Crypto/Asset" -Severity $sev -Domain $Domain -Url $testUrl -Finding "Crypto-related file exposed: $p" -Detail "Accessible crypto file at $testUrl ($cLen bytes). Preview: $contentPreview" -Recommendation "Remove crypto asset files from public web root" -Confidence 90
            }
        } catch {}
    }
    if ($found -eq 0) { Write-Log "No crypto files exposed" "Gray" "-" }
}

function Invoke-DNSCryptoScan {
    param([string]$Domain)
    Write-Log "Scanning DNS records for crypto artifacts..." "Yellow" "*"
    $txtRecord = $null
    try {
        $raw = nslookup -type=TXT $Domain 2>$null
        $txtRecord = $raw | Out-String
    } catch {}
    if (-not $txtRecord) { Write-Log "No TXT records retrieved" "Gray" "-"; return }
    $cryptoTxt = @(
        @{r='(?i)(blockchain|bitcoin|ethereum|crypto|wallet|btc|eth|xrp|xmr|ltc|doge|usdt|usdc|bsc|defi|nft|token|coin|mining|staking)'; t='Crypto-related TXT record'; s='Info'; cv=60}
        @{r='[13][a-km-zA-HJ-NP-Z1-9]{25,34}'; t='Bitcoin address in TXT record'; s='High'; cv=85}
        @{r='0x[a-fA-F0-9]{40}'; t='Ethereum address in TXT record'; s='High'; cv=85}
        @{r='(?i)(spf|dkim|dmarc|v=spf|v=DKIM)'; t='Email Security Record'; s='Info'; cv=50}
    )
    foreach ($ct in $cryptoTxt) {
        if ($txtRecord -match $ct.r) {
            Write-Log "  [DNS CRYPTO] $($ct.t)" "Yellow" "*"
            $null = Add-Finding -Type "Crypto/DNS" -Severity $ct.s -Domain $Domain -Url "dns://$Domain/TXT" -Finding "$($ct.t)" -Detail "DNS TXT record contains crypto-related content" -Recommendation "Review DNS records for unintended crypto artifacts" -Confidence $ct.cv
        }
    }
    try {
        $caaRecords = nslookup -type=CAA $Domain 2>$null | Out-String
        if ($caaRecords -and $caaRecords -match '(?i)(letsencrypt|sectigo|comodo|digicert|globalsign|ssl\.com)') {
            Write-Log "  [DNS] CAA records found: $($Matches[0])" "Gray" ">"
        }
    } catch {}
}

$global:SOCryptoLoaded = $true
Write-Log "Crypto/Wallet Forensics Engine module loaded" -Color "Green"
