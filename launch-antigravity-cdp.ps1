[CmdletBinding()]
param(
    [int]$CdpPort = 0,
    [switch]$Restart,
    [switch]$Help
)

$ErrorActionPreference = 'Stop'

if ($Help) {
    Write-Host @"
Launch Google Antigravity Desktop with Chrome DevTools Protocol (CDP)

Usage:
  .\launch-antigravity-cdp.ps1 [-CdpPort 9222] [-Restart]

Options:
  -CdpPort <int>  Override CDP remote debugging port (defaults to .env AGY_CDP_PORT or 9222)
  -Restart        If Antigravity is already running without CDP, close and relaunch it with CDP enabled
  -Help           Show this help message and exit
"@
    exit 0
}

$ScriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
. (Join-Path $ScriptDir 'scripts\resolve-config.ps1')
$ResolvedConfig = Get-AgyResolvedConfig -RepoRoot $ScriptDir

$cdpHost = [string]$ResolvedConfig.cdpHost
$effectivePort = [int]$ResolvedConfig.cdpPort
$configuredExe = if ($ResolvedConfig.desktopExe) { [string]$ResolvedConfig.desktopExe } else { $null }

if ($CdpPort -gt 0) {
    $effectivePort = $CdpPort
}

if ($effectivePort -le 0) {
    Write-Host '[error] CDP is disabled (AGY_CDP_PORT=0). Set AGY_CDP_PORT > 0 in .env or pass -CdpPort 9222.' -ForegroundColor Red
    exit 1
}

$normalizedCdpHost = $cdpHost.Trim().ToLowerInvariant()
if ($normalizedCdpHost -notin @('127.0.0.1', 'localhost', '::1', '[::1]')) {
    Write-Host "[error] Refusing non-loopback AGY_CDP_HOST '$cdpHost'. Only 127.0.0.1, localhost, or ::1 is permitted." -ForegroundColor Red
    exit 1
}
if ($normalizedCdpHost -eq '::1') {
    $cdpHost = '[::1]'
}

$versionUrl = "http://${cdpHost}:${effectivePort}/json/version"
try {
    $existing = Invoke-RestMethod -Uri $versionUrl -Method Get -TimeoutSec 1
    if ($existing) {
        Write-Host "[ok] Antigravity CDP is already active at http://${cdpHost}:${effectivePort} ($($existing.Browser))" -ForegroundColor Green
        exit 0
    }
}
catch {
    # not active yet
}

$candidates = @()
if ($configuredExe) { $candidates += $configuredExe }
if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
    $candidates += (Join-Path $env:LOCALAPPDATA 'Programs\antigravity\Antigravity.exe')
    $candidates += (Join-Path $env:LOCALAPPDATA 'Programs\Antigravity\Antigravity.exe')
}

$exePath = $null
foreach ($c in $candidates) {
    if (-not [string]::IsNullOrWhiteSpace($c) -and (Test-Path -LiteralPath $c)) {
        $exePath = (Resolve-Path -LiteralPath $c).Path
        break
    }
}
if (-not $exePath) {
    Write-Host '[error] Antigravity.exe not found. Set AGY_DESKTOP_EXE in .env.' -ForegroundColor Red
    exit 1
}

$running = Get-Process -Name 'Antigravity' -ErrorAction SilentlyContinue
if ($running) {
    if (-not $Restart) {
        Write-Host "[warn] Antigravity is already running without --remote-debugging-port=${effectivePort}." -ForegroundColor Yellow
        Write-Host '       Close Antigravity first or re-run with: .\launch-antigravity-cdp.ps1 -Restart' -ForegroundColor Cyan
        exit 2
    }

    Write-Host '[cdp] Stopping running Antigravity processes before relaunch...' -ForegroundColor Yellow
    $running | Stop-Process -ErrorAction SilentlyContinue
    for ($i = 0; $i -lt 25; $i++) {
        Start-Sleep -Milliseconds 200
        if (-not (Get-Process -Name 'Antigravity' -ErrorAction SilentlyContinue)) { break }
    }
}

Write-Host "[cdp] Launching $exePath --remote-debugging-port=${effectivePort} ..." -ForegroundColor Cyan
Start-Process -FilePath $exePath -ArgumentList @("--remote-debugging-port=${effectivePort}") | Out-Null

$ready = $false
for ($attempt = 1; $attempt -le 25; $attempt++) {
    try {
        $ver = Invoke-RestMethod -Uri $versionUrl -Method Get -TimeoutSec 1
        if ($ver) {
            Write-Host "[ok] Antigravity CDP ready at http://${cdpHost}:${effectivePort} ($($ver.Browser))" -ForegroundColor Green
            $ready = $true
            break
        }
    }
    catch {
        Start-Sleep -Milliseconds 400
    }
}

if (-not $ready) {
    Write-Host "[warn] Antigravity launched, but CDP endpoint $versionUrl did not respond within 10s." -ForegroundColor Yellow
    exit 1
}
