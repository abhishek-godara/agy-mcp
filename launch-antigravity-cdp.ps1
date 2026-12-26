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
$envPath = Join-Path $ScriptDir '.env'

$cdpHost = '127.0.0.1'
$effectivePort = 9222
$configuredExe = $null

if (Test-Path -LiteralPath $envPath) {
    foreach ($rawLine in (Get-Content -LiteralPath $envPath -Encoding UTF8)) {
        $line = $rawLine.Trim()
        if ([string]::IsNullOrWhiteSpace($line) -or $line.StartsWith('#')) { continue }
        $idx = $line.IndexOf('=')
        if ($idx -lt 1) { continue }
        $k = $line.Substring(0, $idx).Trim()
        $v = $line.Substring($idx + 1).Trim().Trim('"').Trim("'")
        if ($k -eq 'AGY_CDP_HOST' -and -not [string]::IsNullOrWhiteSpace($v)) {
            $cdpHost = if ($v.ToLowerInvariant() -eq 'localhost') { '127.0.0.1' } else { $v }
        }
        elseif ($k -eq 'AGY_CDP_PORT' -and ($v -as [int]) -gt 0) {
            $effectivePort = [int]$v
        }
        elseif ($k -eq 'AGY_DESKTOP_EXE' -and -not [string]::IsNullOrWhiteSpace($v)) {
            $configuredExe = $v
        }
    }
}

if ($CdpPort -gt 0) {
    $effectivePort = $CdpPort
}

$normalizedCdpHost = $cdpHost.Trim().ToLowerInvariant()
if ($normalizedCdpHost -notin @('127.0.0.1', 'localhost', '::1', '[::1]')) {
    Write-Host "[error] Refusing non-loopback AGY_CDP_HOST '$cdpHost'. Only 127.0.0.1, localhost, or ::1 is permitted." -ForegroundColor Red
    exit 1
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
    Write-Verbose "Antigravity CDP not active yet at ${versionUrl}: $($_.Exception.Message)"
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
