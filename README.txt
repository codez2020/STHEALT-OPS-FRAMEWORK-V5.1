==============================================================================
   STEALTH-OPS FRAMEWORK V5.1 - Security, Exploitation & Crypto Analytics Suite
==============================================================================

AUTHOR:   Stealth-Ops Research Team
VERSION:  5.1.0
PLATFORM: Windows (PowerShell 5.1+ / .NET Framework 4.5+)

==============================================================================
1. OVERVIEW
==============================================================================

STEALTH-OPS FRAMEWORK V5.1 is a modular security assessment suite for ethical penetration
testing, vulnerability discovery, and cryptocurrency forensics. It combines 18 specialized
detection engines to identify security issues in web applications, network services,
and blockchain/crypto assets.

Core engines (18 total):

  - Database Extraction Engine
  - SQL Injection Engine (Full Spectrum)
  - Web Security Scanner
  - Web Scanner (Advanced)
  - Network Security Scanner
  - Exploit Assessment Engine
  - Crypto Engine & Wallet Forensics
  - Reconnaissance Engine
  - Passive Reconnaissance Engine
  - Advanced Behavioral Scan Engine
  - API Security Scanner
  - Exposure & Info Leak Scanner
  - JavaScript Analyzer
  - JWT Security Scanner
  - Out-of-Bound Exploitation Engine
  - Subdomain Takeover Scanner
  - File Upload Security Scanner
  - Web Advanced Techniques Engine

==============================================================================
2. FEATURES & CAPABILITIES
==============================================================================

  CRYPTO & WALLET FORENSICS ENGINE (NEW):
  * Bitcoin (BTC) address detection (P2PKH, P2SH, Bech32, SegWit)
  * Ethereum (ETH) address detection (0x-prefixed hex)
  * Litecoin (LTC), Dogecoin (DOGE), Monero (XMR), Ripple (XRP) addresses
  * Private key detection: WIF, Hex, Mini, Brain Wallet formats
  * BIP32/39/44 mnemonic phrase detection (12, 18, 24 words)
  * Blockchain API balance lookups for discovered addresses
  * Cross-references crypto artifacts with DNS TXT records
  * Scans web content, JS files, configs, and exposed endpoints for keys
  * TLS certificate strength analysis with wallet-key correlation

  DATABASE EXTRACTION ENGINE:
  * Database port scanning (20+ services: MySQL, PostgreSQL, MSSQL, Oracle,
    MongoDB, Redis, Cassandra, CouchDB, Memcached, Elasticsearch)
  * Database fingerprinting via HTTP indicators
  * SQL injection (error-based, UNION, boolean blind, time-based)
  * Authentication bypass via SQLi
  * DBMS file read testing (LOAD_FILE, pg_read_file)
  * DBMS command execution testing

SQL INJECTION ENGINE:
  * Error-based SQLi detection across all major DBMS
  * UNION-based data extraction with column count discovery
  * Boolean blind SQLi with response-size differential analysis
  * Time-based blind SQLi (SLEEP, BENCHMARK, WAITFOR, pg_sleep)
  * Stacked query injection testing
  * Out-of-band (OOB) exfiltration via DNS/HTTP
  * WAF/IDS detection and bypass techniques
  * NoSQL injection detection (MongoDB)
  * Automated parameter discovery in URLs and forms

WEB SECURITY SCANNER:
  * Reflected XSS detection across all parameters
  * Local/Remote File Inclusion (LFI/RFI)
  * Server-Side Request Forgery (SSRF) with cloud metadata probing
  * Remote Command Execution (RCE) tests
  * Server-Side Template Injection (SSTI)
  * XML External Entity (XXE) injection
  * CORS misconfiguration testing
  * Open redirect detection
  * Host header injection
  * HTML injection
  * CSRF token analysis
  * Security headers audit (HSTS, CSP, XFO, XSS-Protection, etc.)
  * Directory/file enumeration
  * Log4j JNDI injection
  * GraphQL introspection probing

RECONNAISSANCE ENGINE:
  * Full subdomain enumeration (common + custom wordlists)
  * DNS record analysis (A, AAAA, MX, NS, TXT, CNAME, SOA)
  * Technology fingerprinting (Wappalyzer-style headers)
  * Web crawling and content discovery
  * Port scanning integration with domain mapping
  * Reverse DNS and IP range mapping
  * Certificate transparency log search
  * GitHub dorking for leaked credentials
  * Wayback Machine historical endpoint discovery

NETWORK SECURITY SCANNER:
  * Port scanning (top 1000 ports, multi-threaded)
  * Service version detection via banners
  * SSL/TLS misconfiguration analysis (weak ciphers, protocol versions)
  * WAF/firewall fingerprinting (Cloudflare, ModSecurity, AWS WAF, F5, etc.)
  * DNS resolution and public IP exposure checks
  * SMB/RDP/Telnet/FTP exposure warnings
  * IDS/IPS evasion testing
  * IP reputation assessment
  * Full network topology mapping
  * Zero-day vulnerability pattern detection

EXPLOIT ASSESSMENT ENGINE:
  * CVE pattern matching from server headers and response signatures
  * Technology-specific exploit suggestions
  * Metasploit module recommendations based on detected services
  * Zero-day vulnerability heuristic detection
  * Automated backdoor deployment assessment
  * Post-exploitation credential extraction

==============================================================================
3. INSTALLATION
==============================================================================

No installation required. Ensure PowerShell 5.1+ on Windows.

  Set-ExecutionPolicy -Scope CurrentUser RemoteSigned -Force

For the GUI executable (StealthOps.exe), .NET Framework 4.5+ is required.

==============================================================================
4. USAGE
==============================================================================

CLI:
  .\StealthOpsFramework.ps1 -Target example.com
  .\StealthOpsFramework.ps1 -Target example.com -Module Database,Network
  .\StealthOpsFramework.ps1 -TargetList targets.txt -Module All

GUI:
  .\StealthOpsGUI.ps1
  or double-click StealthOps.exe

With bypass execution policy:
  powershell -ExecutionPolicy Bypass -File .\StealthOpsFramework.ps1 -Target example.com

==============================================================================
5. MODULES
==============================================================================

  MODULE            DESCRIPTION
  -------           -----------
  All               Runs all available modules
  Database          DB port scan, fingerprint, SQLi extraction, auth bypass
  SQLi              Advanced SQLi engine (error, union, blind, time, OOB...etc)
  Web               XSS, LFI, SSRF, RCE, SSTI, XXE, CORS, headers, dir enum
  Network           Port scan, service detection, SSL/TLS, WAF, DNS
  Exploit           CVE matching, exploit suggestions, metasploit mapping

==============================================================================
6. COMMAND REFERENCE
==============================================================================

  -Target <string>          Single domain/URL to scan
  -TargetList <string>      File containing list of targets
  -Module <string[]>        Modules: All, Database, SQLi, Web, Network, Exploit
  -Threads <int>            Parallel threads (default: 50)
  -Timeout <int>            Request timeout in seconds (default: 8)
  -Output <string>          Report output directory
  -FuzzLevel <string>       Light, Normal, Aggressive, Insane (default: Aggressive)
  -Stealth                  Enable stealth mode (delays between requests)
  -NoPortScan               Skip port scanning
  -NoDirEnum                Skip directory enumeration
  -NoSQLiScan               Skip SQL injection testing
  -DeepExtract              Deep SQLi data extraction
  -FullDump                 Full database dump via SQLi
  -Url <string>             Custom base URL for scans
  -Cookie <string>          Session cookie for authenticated scanning
  -Proxy <string>           Proxy URL (e.g. http://127.0.0.1:8080)
  -DelayMs <int>            Delay between requests in milliseconds
  -NoBanner                 Suppress startup banner
  -Quiet                    Minimal output
  -ClearLogs                Clear old report files before scan
  -Help                     Show detailed help

==============================================================================
7. DISCLAIMER
==============================================================================

This tool is intended for:
  * Authorized penetration testing
  * Bug bounty hunting on programs with clear scope
  * Security research on systems you own or have permission to test

WARNING: Unauthorized scanning is illegal in most jurisdictions. Always
obtain written permission before testing any system.

By using this software, you agree to use it only for lawful purposes and
to comply with all applicable laws.

==============================================================================
