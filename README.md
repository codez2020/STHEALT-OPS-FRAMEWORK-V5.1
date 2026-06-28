# Stealth Ops Framework V5.1

A modular, PowerShell-based security assessment suite for ethical penetration testing, vulnerability discovery, and cryptocurrency forensics. Combines 18 specialized detection engines to identify security issues in web applications, network services, and blockchain/crypto assets.

> ⚠️ **Disclaimer**: This tool is intended for authorized security testing only. Always obtain proper written permission before testing any system.

---

## Features

### 18 Core Detection Engines

| Engine | Focus Area |
|--------|-----------|
| **Database Extraction Engine** | DB port scanning, fingerprinting, SQLi extraction, auth bypass, file read, command execution |
| **SQL Injection Engine** | Error-based, UNION, boolean blind, time-based blind, stacked queries, OOB exfiltration, WAF bypass, NoSQLi |
| **Web Security Scanner** | XSS, LFI/RFI, SSRF, RCE, SSTI, XXE, CORS, open redirect, host header injection, CSRF, directory enum, Log4j, GraphQL |
| **Advanced Web Scanner** | Deep web app analysis with advanced techniques |
| **Network Security Scanner** | Port scanning, service detection, SSL/TLS analysis, WAF fingerprinting, DNS, IDS/IPS evasion |
| **Exploit Assessment Engine** | CVE pattern matching, exploit suggestions, Metasploit module mapping, zero-day heuristic detection |
| **Crypto & Wallet Forensics Engine** | BTC/ETH/LTC/DOGE/XMR/XRP address detection, private key detection (WIF/Hex/Mini/Brain), BIP32/39/44 mnemonics, blockchain API balance lookups |
| **Reconnaissance Engine** | Subdomain enumeration, DNS analysis, tech fingerprinting, web crawling, cert transparency, GitHub dorking, Wayback Machine |
| **Passive Reconnaissance Engine** | Non-intrusive data gathering |
| **Advanced Behavioral Scan Engine** | Behavioral analysis-based detection |
| **API Security Scanner** | REST/GraphQL API security testing |
| **Exposure & Info Leak Scanner** | Sensitive data exposure detection |
| **JavaScript Analyzer** | Client-side JS security analysis |
| **JWT Security Scanner** | JSON Web Token vulnerability detection |
| **Out-of-Bound Exploitation Engine** | OOB data exfiltration techniques |
| **Subdomain Takeover Scanner** | Subdomain takeover vulnerability detection |
| **File Upload Security Scanner** | Upload vulnerability testing |
| **Web Advanced Techniques Engine** | Cutting-edge web attack vectors |

---

## Quick Start

### Prerequisites
- **Windows** with PowerShell 5.1+
- .NET Framework 4.5+ (for GUI executable)

### Set Execution Policy (one-time)
```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned -Force
```

### Basic Scan
```powershell
.\StealthOpsFramework.ps1 -Target example.com
```

### Specific Modules
```powershell
.\StealthOpsFramework.ps1 -Target example.com -Module Web,Network
```

### Crypto & Wallet Forensics Scan
```powershell
.\StealthOpsFramework.ps1 -Target example.com -Module Crypto
```

### Stealth Mode
```powershell
.\StealthOpsFramework.ps1 -Target example.com -Stealth -DelayMs 2000
```

### Multiple Targets
```powershell
.\StealthOpsFramework.ps1 -TargetList targets.txt -Module All
```

---

## Parameters

| Parameter | Description | Default |
|-----------|-------------|---------|
| `-Target <domain>` | Single target URL/domain | — |
| `-TargetList <file>` | File with one target per line | — |
| `-Module <names>` | Modules: `All`, `Database`, `SQLi`, `Web`, `Network`, `Exploit`, `Crypto` | `All` |
| `-Threads <n>` | Concurrent threads | 50 |
| `-Timeout <n>` | HTTP timeout (seconds) | 8 |
| `-FuzzLevel <level>` | `Light`, `Normal`, `Aggressive`, `Insane` | `Aggressive` |
| `-Stealth` | Enable stealth mode (delays between requests) | — |
| `-DelayMs <n>` | Delay between requests (ms) | — |
| `-DeepExtract` | Deep SQLi data extraction mode | — |
| `-FullDump` | Full database dump via UNION SQLi | — |
| `-NoPortScan` | Skip port scanning | — |
| `-NoDirEnum` | Skip directory enumeration | — |
| `-NoSQLiScan` | Skip SQL injection testing | — |
| `-Proxy <url>` | HTTP proxy (e.g. `http://127.0.0.1:8080`) | — |
| `-Cookie <string>` | Session cookie for authenticated scanning | — |
| `-Output <path>` | Report output directory | `.\Reports` |
| `-NoBanner` | Suppress startup banner | — |
| `-Quiet` | Minimal console output | — |
| `-ClearLogs` | Clear old reports before scan | — |
| `-Help` | Show detailed help | — |

---

## Project Structure

```
PEN/
├── StealthOpsFramework.ps1      # Main CLI entry point
├── StealthOpsGUI.ps1            # GUI script entry point
├── StealthOps.exe               # GUI executable (built)
├── StealthOps-CLI.exe           # CLI executable (built)
├── StealthOps-CLI-TUI.exe       # TUI executable (built)
├── BugBountyScanner.ps1         # Bug bounty specialized scanner
├── Build-EXE.ps1                # Build script for executables
├── config.jsonc                 # Framework configuration
├── fetch-socks5-proxies.ps1     # SOCKS5 proxy fetcher
├── Modules/                     # 18+ detection engine modules
│   ├── Core.ps1
│   ├── DatabaseEngine.ps1
│   ├── DatabaseScan.ps1
│   ├── SQLInjectionEngine.ps1
│   ├── CryptoEngine.ps1
│   ├── WebSecurity.ps1
│   ├── AdvancedScan.ps1
│   ├── NetworkSecurity.ps1
│   ├── ExploitEngine.ps1
│   ├── Recon.ps1
│   ├── PassiveRecon.ps1
│   ├── APISecurity.ps1
│   ├── ExposureScan.ps1
│   ├── JSAnalyzer.ps1
│   ├── JWTScanner.ps1
│   ├── OOBScanner.ps1
│   ├── TakeoverScan.ps1
│   ├── BackdoorEngine.ps1
│   ├── TorEngine.ps1
│   └── Report.ps1
├── Wordlists/                   # Fuzzing and enumeration wordlists
├── Reports/                     # Generated scan reports (output)
├── DesignTemplates/             # UI/design templates
├── logos/                       # Application logos
├── payloads/                    # Attack payload collections
└── USAGE.txt                    # Detailed usage guide
```

---

## Building Executables

Install the `ps2exe` module (one-time):
```powershell
Install-Module -Name ps2exe -Force
```

Build both EXEs:
```powershell
.\Build-EXE.ps1
```

Build specific:
```powershell
.\Build-EXE.ps1 -GUI
.\Build-EXE.ps1 -CLI
```

---

## GUI Usage

Double-click `StealthOps.exe` or run:
```powershell
.\StealthOpsGUI.ps1
```

The GUI provides:
- Target/URL input fields
- Module checkboxes (Database, SQLi Engine, Web Scanner, Network Security, Exploit Engine, Crypto, All)
- Fuzz level / threads / timeout controls
- Option toggles (stealth, no-port-scan, no-dir-enum, no-sqli-test, deep-extract, full-dump, clear-logs)
- Start / Stop buttons
- Real-time color-coded console output
- Findings table with severity, type, URL, and confidence
- Resizable window (1024×600 minimum)

---

## Author

**Stealth-Ops Research Team**

Version: 5.1.0
Platform: Windows (PowerShell 5.1+ / .NET Framework 4.5+)

---

## License

See project files for license details.

---

## ⚠️ Legal Notice

This tool is intended for:
- Authorized penetration testing
- Bug bounty hunting on programs with clear scope
- Security research on systems you own or have permission to test

**Unauthorized scanning is illegal in most jurisdictions.** Always obtain written permission before testing any system.
