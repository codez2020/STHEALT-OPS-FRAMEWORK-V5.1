# STEALTH-OPS FRAMEWORK V5.1 - Build EXE
# Requires: PS2EXE module (Install-Module -Name ps2exe -Force)
# Or use: iex (New-Object Net.WebClient).DownloadString('https://ps2exe.stealthops.com/convert.ps1')

param(
    [switch]$GUI,
    [switch]$CLI,
    [string]$OutputDir = "$PSScriptRoot"
)

$ErrorActionPreference = "Stop"

Write-Host @"
 ================================
  STEALTH-OPS FRAMEWORK BUILD ENGINE V5.1
 ================================
"@ -ForegroundColor Green

$hasModule = Get-Module -ListAvailable -Name ps2exe
$hasExe = Get-Command ps2exe.ps1 -ErrorAction SilentlyContinue

if (-not $hasModule -and -not $hasExe) {
    Write-Host "[!] ps2exe module not found. Installing..." -ForegroundColor Yellow
    try {
        Install-PackageProvider -Name NuGet -Force -Scope CurrentUser | Out-Null
        Install-Module -Name ps2exe -Force -Scope CurrentUser -AllowClobber
        Import-Module ps2exe -Force
    } catch {
        Write-Host "[!] Could not install ps2exe. Downloading standalone converter..." -ForegroundColor Yellow
        $url = "https://raw.githubusercontent.com/MScholtes/PS2EXE/master/ps2exe.ps1"
        try {
            Invoke-WebRequest -Uri $url -OutFile "$OutputDir\ps2exe.ps1" -UseBasicParsing
            . "$OutputDir\ps2exe.ps1"
        } catch {
            Write-Host "[!] Failed to get ps2exe. Install manually: Install-Module -Name ps2exe -Force" -ForegroundColor Red
            exit 1
        }
    }
}

Import-Module ps2exe -Force -ErrorAction SilentlyContinue

$frameworkDir = $PSScriptRoot

if ($CLI -or (-not $GUI -and -not $CLI)) {
    $cliSource = Join-Path $frameworkDir "StealthOpsFramework.ps1"
    $cliOut = Join-Path $OutputDir "StealthOps-CLI.exe"
    if (Test-Path $cliSource) {
        Write-Host "[*] Building CLI EXE..." -ForegroundColor Cyan
        try {
            ps2exe -InputFile $cliSource -OutputFile $cliOut -NoConsole:$false -Company "Stealth-Ops" -Product "Stealth-Ops Framework" -Version "5.1.0" -Title "Stealth-Ops Framework V5.1 CLI"
            Write-Host "[+] CLI EXE: $cliOut" -ForegroundColor Green
        } catch { Write-Host "[!] CLI build failed: $_" -ForegroundColor Red }
    } else { Write-Host "[!] CLI source not found: $cliSource" -ForegroundColor Red }
}

if ($GUI -or (-not $GUI -and -not $CLI)) {
    $guiSource = Join-Path $frameworkDir "StealthOpsGUI.ps1"
    $guiOut = Join-Path $OutputDir "StealthOps.exe"
    if (Test-Path $guiSource) {
        Write-Host "[*] Building GUI EXE..." -ForegroundColor Cyan
        try {
            ps2exe -InputFile $guiSource -OutputFile $guiOut -NoConsole:$true -Company "Stealth-Ops" -Product "Stealth-Ops Framework" -Version "5.1.0" -Title "Stealth-Ops Framework V5.1 Blood Red" -IconFile ""
            Write-Host "[+] GUI EXE: $guiOut" -ForegroundColor Green
        } catch { Write-Host "[!] GUI build failed: $_" -ForegroundColor Red }
    } else { Write-Host "[!] GUI source not found: $guiSource" -ForegroundColor Red }
}

Write-Host "[*] Build complete" -ForegroundColor Green
