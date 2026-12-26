[CmdletBinding()]
param(
    [int]$Port,
    [string]$TunnelName,
    [switch]$Tailscale,
    [switch]$QuickTunnel,
    [switch]$SkipBuild,
    [switch]$NoTunnel,
    [switch]$LaunchAntigravityCdp,
    [switch]$Help
)

$ErrorActionPreference = 'Stop'

if ($Help) {
    Write-Host @"
AGY MCP Bridge Launcher (Windows 11)

Usage:
  .\start-bridge.ps1 [options]

By default, bare .\start-bridge.ps1 starts the local MCP HTTP server without
requiring a tunnel binary (unless a tunnel is configured in .env or via flags).

Options:
  -Port <int>            Override HTTP server port (defaults to .env PORT or 3000)
  -Tailscale             Use a permanent Tailscale Funnel (also auto-selected when PUBLIC_BASE_URL is https://*.ts.net or TUNNEL_MODE=tailscale)
  -TunnelName <string>   Run a persistent named Cloudflare Tunnel ('cloudflared tunnel run <name>')
  -QuickTunnel           Launch an ephemeral Cloudflare Quick Tunnel ('cloudflared tunnel --url ...')
  -SkipBuild             Skip 'npm run build' and run existing dist/index.js
  -NoTunnel              Force local-only mode without launching or checking any tunnel (overrides .env tunnel settings)
  -LaunchAntigravityCdp  Ensure Antigravity Desktop is launched with --remote-debugging-port (calls launch-antigravity-cdp.ps1)
  -Help                  Show this help message and exit

Examples:
  .\start-bridge.ps1                  # Local MCP server (default)
  .\start-bridge.ps1 -Port 3001       # Local MCP server on a custom port
  .\start-bridge.ps1 -Tailscale       # Remote HTTPS via Tailscale Funnel
  .\start-bridge.ps1 -TunnelName agy-mcp
  .\start-bridge.ps1 -QuickTunnel     # Ephemeral Cloudflare Quick Tunnel
  .\start-bridge.ps1 -NoTunnel -Port 3000
"@
    exit 0
}

$ScriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }

function Read-DotEnvFile {
    param([string]$FilePath)
    $map = @{}
    if (-not (Test-Path -LiteralPath $FilePath)) {
        return $map
    }
    $lines = Get-Content -LiteralPath $FilePath -Encoding UTF8
    foreach ($rawLine in $lines) {
        $line = $rawLine.Trim()
        if ([string]::IsNullOrWhiteSpace($line) -or $line.StartsWith('#')) {
            continue
        }
        $eqIdx = $line.IndexOf('=')
        if ($eqIdx -lt 1) {
            continue
        }
        $key = $line.Substring(0, $eqIdx).Trim()
        $val = $line.Substring($eqIdx + 1).Trim()
        if ($val.Length -ge 2) {
            if (($val.StartsWith('"') -and $val.EndsWith('"')) -or ($val.StartsWith("'") -and $val.EndsWith("'"))) {
                $val = $val.Substring(1, $val.Length - 2)
            }
        }
        $map[$key] = $val
    }
    return $map
}

function New-RandomHexSecret {
    param([int]$ByteCount = 32)
    $bytes = New-Object byte[] $ByteCount
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($bytes)
    }
    finally {
        $rng.Dispose()
    }
    return ([System.BitConverter]::ToString($bytes)).Replace('-', '').ToLowerInvariant()
}

function Protect-PrivatePathAcl {
    param(
        [Parameter(Mandatory = $true)][string]$TargetPath,
        [switch]$IsDirectory
    )
    try {
        if (-not (Test-Path -LiteralPath $TargetPath)) { return }
        $sid = ([System.Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
        $grantRule = if ($IsDirectory) { "*${sid}:(OI)(CI)F" } else { "*${sid}:F" }
        & icacls.exe $TargetPath /inheritance:r /grant:r $grantRule 2>&1 | Out-Null
    }
    catch {
        # Best-effort on non-NTFS filesystems
    }
}

function Resolve-ExecutablePath {
    param(
        [string[]]$Names,
        [string[]]$FallbackPaths = @()
    )
    foreach ($name in $Names) {
        if ([string]::IsNullOrWhiteSpace($name)) {
            continue
        }
        $cmd = Get-Command $name -ErrorAction SilentlyContinue
        if ($cmd) {
            return $cmd.Source
        }
    }
    foreach ($candidate in $FallbackPaths) {
        if (-not [string]::IsNullOrWhiteSpace($candidate) -and (Test-Path -LiteralPath $candidate)) {
            return (Resolve-Path -LiteralPath $candidate).Path
        }
    }
    return $null
}

function Set-DotEnvLine {
    param(
        [string[]]$Lines,
        [string]$Key,
        [string]$Value
    )
    $updated = $false
    $result = New-Object System.Collections.Generic.List[string]
    foreach ($line in $Lines) {
        if ($line -match "^\s*$([regex]::Escape($Key))\s*=") {
            $result.Add("$Key=$Value")
            $updated = $true
        }
        else {
            $result.Add($line)
        }
    }
    if (-not $updated) {
        $result.Add("$Key=$Value")
    }
    return $result.ToArray()
}

function Resolve-DataDirPath {
    param(
        [Parameter(Mandatory = $true)][string]$BaseDir,
        [hashtable]$DotEnv = @{}
    )
    if ($DotEnv -and $DotEnv.ContainsKey('DATA_DIR') -and -not [string]::IsNullOrWhiteSpace($DotEnv['DATA_DIR'])) {
        $configuredDataDir = $DotEnv['DATA_DIR'].Trim()
        if ([System.IO.Path]::IsPathRooted($configuredDataDir)) {
            return [System.IO.Path]::GetFullPath($configuredDataDir)
        }
        return [System.IO.Path]::GetFullPath((Join-Path $BaseDir $configuredDataDir))
    }
    return (Join-Path $BaseDir 'data')
}

function Resolve-TunnelConfig {
    param(
        [hashtable]$DotEnv = @{},
        [switch]$NoTunnel,
        [switch]$QuickTunnel,
        [string]$TunnelName = '',
        [switch]$Tailscale
    )
    $envTunnelMode = if ($DotEnv -and $DotEnv.ContainsKey('TUNNEL_MODE')) { $DotEnv['TUNNEL_MODE'].Trim().ToLowerInvariant() } else { '' }
    $envTunnelName = if ($DotEnv -and $DotEnv.ContainsKey('CLOUDFLARE_TUNNEL_NAME')) { $DotEnv['CLOUDFLARE_TUNNEL_NAME'].Trim() } else { '' }
    $envPublicUrl = if ($DotEnv -and $DotEnv.ContainsKey('PUBLIC_BASE_URL')) { $DotEnv['PUBLIC_BASE_URL'].Trim() } else { '' }

    $resolvedMode = 'none'
    $resolvedName = $TunnelName

    if ($NoTunnel) {
        $resolvedMode = 'none'
    }
    elseif ($QuickTunnel) {
        $resolvedMode = 'cloudflare-quick'
    }
    elseif (-not [string]::IsNullOrWhiteSpace($TunnelName)) {
        $resolvedMode = 'cloudflare-named'
    }
    elseif ($Tailscale) {
        $resolvedMode = 'tailscale'
    }
    elseif ($envTunnelMode -eq 'tailscale') {
        $resolvedMode = 'tailscale'
    }
    elseif ($envTunnelMode -eq 'cloudflare-named' -and -not [string]::IsNullOrWhiteSpace($envTunnelName)) {
        $resolvedName = $envTunnelName
        $resolvedMode = 'cloudflare-named'
    }
    elseif ($envTunnelMode -eq 'cloudflare-quick') {
        $resolvedMode = 'cloudflare-quick'
    }
    elseif ($envTunnelMode -eq 'none') {
        $resolvedMode = 'none'
    }
    elseif ($envPublicUrl -match '^https://[^/]+\.ts\.net(?:/.*)?$') {
        $resolvedMode = 'tailscale'
    }
    elseif (-not [string]::IsNullOrWhiteSpace($envTunnelName)) {
        $resolvedName = $envTunnelName
        $resolvedMode = 'cloudflare-named'
    }

    return [pscustomobject]@{
        Mode       = $resolvedMode
        TunnelName = $resolvedName
    }
}

function Wait-BridgeProcess {
    param(
        [Parameter(Mandatory = $true)]$Process,
        [Parameter(Mandatory = $true)][string]$StderrLogPath
    )
    while (-not $Process.HasExited) {
        Start-Sleep -Milliseconds 500
    }
    if ($Process.ExitCode -ne 0) {
        Write-Host "[error] Bridge process exited unexpectedly with code $($Process.ExitCode)." -ForegroundColor Red
        if (Test-Path -LiteralPath $StderrLogPath) {
            Get-Content -LiteralPath $StderrLogPath -Tail 20
        }
        exit $Process.ExitCode
    }
}

Push-Location $ScriptDir
$nodeProc = $null
$hadEnvPort = Test-Path Env:PORT
$prevEnvPort = $env:PORT
$hadEnvPublicBaseUrl = Test-Path Env:PUBLIC_BASE_URL
$prevEnvPublicBaseUrl = $env:PUBLIC_BASE_URL

try {
    # 1. Check Node.js and npm
    $nodePath = Resolve-ExecutablePath -Names @('node')
    if (-not $nodePath) {
        Write-Host '[error] Node.js (>= 20) is not installed or not on PATH.' -ForegroundColor Red
        Write-Host '        Install Node.js LTS from https://nodejs.org/ or run: winget install OpenJS.NodeJS.LTS'
        exit 1
    }

    $nodeVersionRaw = (& $nodePath -v).Trim()
    $nodeMajor = 0
    if ($nodeVersionRaw -match '^v(\d+)\.') {
        $nodeMajor = [int]$Matches[1]
    }
    if ($nodeMajor -lt 20) {
        Write-Host "[error] Node.js >= 20 is required (found $nodeVersionRaw at $nodePath)." -ForegroundColor Red
        exit 1
    }
    Write-Host "[ok] node: $nodeVersionRaw ($nodePath)" -ForegroundColor Green

    $npmPath = Resolve-ExecutablePath -Names @('npm.cmd', 'npm')
    if (-not $npmPath) {
        Write-Host '[error] npm is not installed or not on PATH.' -ForegroundColor Red
        exit 1
    }
    Write-Host "[ok] npm: $npmPath" -ForegroundColor Green

    # 2. Bootstrap .env from .env.example if missing
    $envPath = Join-Path $ScriptDir '.env'
    $envExamplePath = Join-Path $ScriptDir '.env.example'

    if (-not (Test-Path -LiteralPath $envPath)) {
        if (-not (Test-Path -LiteralPath $envExamplePath)) {
            Write-Host "[error] Neither .env nor .env.example exists in $ScriptDir." -ForegroundColor Red
            exit 1
        }

        Write-Host '[setup] .env not found; bootstrapping from .env.example...' -ForegroundColor Yellow
        $envLines = Get-Content -LiteralPath $envExamplePath -Encoding UTF8
        $exampleMap = Read-DotEnvFile -FilePath $envExamplePath

        $generatedSecret = New-RandomHexSecret -ByteCount 32
        $envLines = Set-DotEnvLine -Lines $envLines -Key 'OAUTH_APPROVAL_SECRET' -Value $generatedSecret

        $configuredRoot = $exampleMap['ALLOWED_WORKSPACE_ROOT']
        if ([string]::IsNullOrWhiteSpace($configuredRoot) -or -not (Test-Path -LiteralPath $configuredRoot)) {
            $defaultRoot = $ScriptDir
            $chosenRoot = $defaultRoot
            if ([Environment]::UserInteractive -and -not [Console]::IsInputRedirected) {
                $promptInput = Read-Host "Enter ALLOWED_WORKSPACE_ROOT [press Enter for '$defaultRoot']"
                if (-not [string]::IsNullOrWhiteSpace($promptInput)) {
                    $chosenRoot = $promptInput.Trim()
                }
            }
            $envLines = Set-DotEnvLine -Lines $envLines -Key 'ALLOWED_WORKSPACE_ROOT' -Value $chosenRoot
        }

        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($envPath, ($envLines -join [Environment]::NewLine) + [Environment]::NewLine, $utf8NoBom)
        Protect-PrivatePathAcl -TargetPath $envPath
        Write-Host "[ok] Created .env with a generated OAUTH_APPROVAL_SECRET (inspect .env when approving OAuth consent)." -ForegroundColor Green
    }
    else {
        Protect-PrivatePathAcl -TargetPath $envPath
    }

    $dotEnv = Read-DotEnvFile -FilePath $envPath

    $dataDirPath = Resolve-DataDirPath -BaseDir $ScriptDir -DotEnv $dotEnv
    if (-not (Test-Path -LiteralPath $dataDirPath)) {
        New-Item -ItemType Directory -Path $dataDirPath -Force | Out-Null
    }
    Protect-PrivatePathAcl -TargetPath $dataDirPath -IsDirectory

    # 3. Resolve tunnel mode & check required tunnel CLI
    $envPublicUrl = if ($dotEnv.ContainsKey('PUBLIC_BASE_URL')) { $dotEnv['PUBLIC_BASE_URL'].Trim() } else { '' }
    $tunnelConfig = Resolve-TunnelConfig `
        -DotEnv $dotEnv `
        -NoTunnel:$NoTunnel `
        -QuickTunnel:$QuickTunnel `
        -TunnelName $TunnelName `
        -Tailscale:$Tailscale
    $resolvedTunnelMode = $tunnelConfig.Mode
    $TunnelName = $tunnelConfig.TunnelName

    $cloudflaredPath = $null
    $tailscalePath = $null
    if ($resolvedTunnelMode -eq 'tailscale') {
        $tailscaleFallbacks = @()
        if (-not [string]::IsNullOrWhiteSpace($env:ProgramFiles)) {
            $tailscaleFallbacks += (Join-Path $env:ProgramFiles 'Tailscale\tailscale.exe')
        }
        if (-not [string]::IsNullOrWhiteSpace(${env:ProgramFiles(x86)})) {
            $tailscaleFallbacks += (Join-Path ${env:ProgramFiles(x86)} 'Tailscale\tailscale.exe')
        }
        $tailscalePath = Resolve-ExecutablePath -Names @('tailscale') -FallbackPaths $tailscaleFallbacks
        if (-not $tailscalePath) {
            Write-Host ''
            Write-Host '[error] tailscale CLI is not installed on this PC.' -ForegroundColor Yellow
            Write-Host '        Install Tailscale on Windows 11 with:'
            Write-Host '          winget install --id Tailscale.Tailscale' -ForegroundColor Cyan
            exit 1
        }
        Write-Host "[ok] tailscale: $tailscalePath" -ForegroundColor Green
    }
    elseif ($resolvedTunnelMode -in @('cloudflare-quick', 'cloudflare-named')) {
        $cloudflaredFallbacks = @()
        if (-not [string]::IsNullOrWhiteSpace($env:ProgramFiles)) {
            $cloudflaredFallbacks += (Join-Path $env:ProgramFiles 'cloudflared\cloudflared.exe')
        }
        if (-not [string]::IsNullOrWhiteSpace(${env:ProgramFiles(x86)})) {
            $cloudflaredFallbacks += (Join-Path ${env:ProgramFiles(x86)} 'cloudflared\cloudflared.exe')
        }
        if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
            $cloudflaredFallbacks += (Join-Path $env:LOCALAPPDATA 'Microsoft\WinGet\Links\cloudflared.exe')
        }

        $cloudflaredPath = Resolve-ExecutablePath -Names @('cloudflared') -FallbackPaths $cloudflaredFallbacks
        if (-not $cloudflaredPath) {
            Write-Host ''
            Write-Host '[error] cloudflared is not installed on this PC.' -ForegroundColor Yellow
            Write-Host '        Install Cloudflare Tunnel CLI on Windows 11 with:'
            Write-Host '          winget install --id Cloudflare.cloudflared' -ForegroundColor Cyan
            Write-Host '        Then open a new terminal and re-run .\start-bridge.ps1'
            Write-Host '        (Or run .\start-bridge.ps1 -NoTunnel to start the local MCP server only.)'
            exit 1
        }
        Write-Host "[ok] cloudflared: $cloudflaredPath" -ForegroundColor Green
    }

    # 4. Check Antigravity CLI (agy)
    $configuredAgyBin = if (-not [string]::IsNullOrWhiteSpace($env:AGY_BIN)) {
        $env:AGY_BIN
    }
    elseif ($dotEnv.ContainsKey('AGY_BIN') -and -not [string]::IsNullOrWhiteSpace($dotEnv['AGY_BIN'])) {
        $dotEnv['AGY_BIN']
    }
    else {
        $null
    }

    $defaultUserAgy = Join-Path $env:USERPROFILE '.gemini\bin\agy.exe'
    $agyCandidates = @()
    if ($configuredAgyBin) {
        $agyCandidates += $configuredAgyBin
    }
    $agyCandidates += 'agy'

    $agyPath = Resolve-ExecutablePath -Names $agyCandidates -FallbackPaths @($defaultUserAgy)
    if ($agyPath) {
        Write-Host "[ok] agy: $agyPath" -ForegroundColor Green
    }
    else {
        Write-Host "[warn] Antigravity CLI ('agy') was not found on PATH or at $defaultUserAgy." -ForegroundColor Yellow
        Write-Host '       Set AGY_BIN in .env if installed in a custom location. Agent execution tools will report degraded until available.'
    }

    # 5. Determine effective port & host
    $effectivePort = 3000
    if ($PSBoundParameters.ContainsKey('Port')) {
        if ($Port -lt 1 -or $Port -gt 65535) {
            Write-Host "[error] -Port must be between 1 and 65535 (got $Port)." -ForegroundColor Red
            exit 1
        }
        $effectivePort = $Port
        $env:PORT = "$effectivePort"
        if ([string]::IsNullOrWhiteSpace($dotEnv['PUBLIC_BASE_URL']) -or $dotEnv['PUBLIC_BASE_URL'] -match '^http://(127\.0\.0\.1|localhost|\[::1\]):\d+$') {
            $env:PUBLIC_BASE_URL = "http://127.0.0.1:$effectivePort"
        }
    }
    elseif ($dotEnv.ContainsKey('PORT') -and ($dotEnv['PORT'] -as [int]) -gt 0) {
        $effectivePort = [int]$dotEnv['PORT']
    }

    $configuredHost = if ($dotEnv.ContainsKey('HOST') -and -not [string]::IsNullOrWhiteSpace($dotEnv['HOST'])) {
        $dotEnv['HOST'].Trim()
    }
    else {
        '127.0.0.1'
    }
    $localTargetHost = if ($configuredHost -in @('0.0.0.0', '::', '[::]')) { '127.0.0.1' } else { $configuredHost }
    $localBaseUrl = "http://${localTargetHost}:${effectivePort}"
    $healthUrl = "${localBaseUrl}/healthz"
    if ($resolvedTunnelMode -eq 'cloudflare-quick' -and -not $hadEnvPublicBaseUrl) {
        $env:PUBLIC_BASE_URL = $localBaseUrl
    }

    # 6. Build TypeScript output unless -SkipBuild
    $distEntry = Join-Path $ScriptDir 'dist\index.js'
    if (-not $SkipBuild) {
        Write-Host '[build] Running npm run build...' -ForegroundColor Cyan
        & $npmPath run build
        if ($LASTEXITCODE -ne 0) {
            Write-Host "[error] 'npm run build' failed with exit code $LASTEXITCODE." -ForegroundColor Red
            exit $LASTEXITCODE
        }
    }
    elseif (-not (Test-Path -LiteralPath $distEntry)) {
        Write-Host "[error] dist/index.js not found and -SkipBuild was specified. Run 'npm run build' first." -ForegroundColor Red
        exit 1
    }

    # 7. Stop any stale AGY MCP bridge already holding the target port cleanly
    $existingListeners = @(Get-NetTCPConnection -LocalPort $effectivePort -State Listen -ErrorAction SilentlyContinue)
    if ($existingListeners.Count -gt 0) {
        $ownerPids = $existingListeners | Select-Object -ExpandProperty OwningProcess -Unique
        foreach ($ownerPid in $ownerPids) {
            if ($ownerPid -le 0) { continue }
            $ownerProc = Get-CimInstance Win32_Process -Filter "ProcessId=$ownerPid" -ErrorAction SilentlyContinue
            $ownerCmd = if ($ownerProc -and $ownerProc.CommandLine) { $ownerProc.CommandLine } else { '' }
            $ownerName = if ($ownerProc -and $ownerProc.Name) { $ownerProc.Name } else { 'unknown' }
            if ($ownerName -eq 'node.exe' -and $ownerCmd -match 'dist[/\\]index\.js') {
                Write-Host "[restart] Stopping previous AGY MCP bridge on port $effectivePort (PID $ownerPid)..." -ForegroundColor Yellow
                Stop-Process -Id $ownerPid -Force -ErrorAction SilentlyContinue
            }
            else {
                Write-Host "[error] Port $effectivePort is already in use by PID $ownerPid ($ownerName)." -ForegroundColor Red
                Write-Host "        Stop that process or run with: .\start-bridge.ps1 -Port 3001" -ForegroundColor Yellow
                exit 1
            }
        }

        for ($w = 1; $w -le 20; $w++) {
            $stillListening = @(Get-NetTCPConnection -LocalPort $effectivePort -State Listen -ErrorAction SilentlyContinue)
            if ($stillListening.Count -eq 0) { break }
            Start-Sleep -Milliseconds 200
        }
    }

    # 8. Start Node server in background and wait for /healthz
    $logsDir = Join-Path $ScriptDir 'logs'
    if (-not (Test-Path -LiteralPath $logsDir)) {
        New-Item -ItemType Directory -Path $logsDir -Force | Out-Null
    }
    Protect-PrivatePathAcl -TargetPath $logsDir -IsDirectory
    $stdoutLog = Join-Path $logsDir 'bridge-stdout.log'
    $stderrLog = Join-Path $logsDir 'bridge-stderr.log'

    Write-Host "[start] Launching AGY MCP bridge on $localBaseUrl ..." -ForegroundColor Cyan
    $nodeProc = Start-Process `
        -FilePath $nodePath `
        -ArgumentList @('dist/index.js') `
        -WorkingDirectory $ScriptDir `
        -RedirectStandardOutput $stdoutLog `
        -RedirectStandardError $stderrLog `
        -NoNewWindow `
        -PassThru

    $ready = $false
    for ($attempt = 1; $attempt -le 30; $attempt++) {
        if ($nodeProc.HasExited) {
            break
        }
        try {
            $resp = Invoke-RestMethod -Uri $healthUrl -Method Get -TimeoutSec 2
            if ($resp -and $resp.status -eq 'ok') {
                $ready = $true
                break
            }
        }
        catch {
            Start-Sleep -Milliseconds 500
        }
    }

    if (-not $ready) {
        Write-Host "[error] AGY MCP bridge failed to become healthy at $healthUrl." -ForegroundColor Red
        if (Test-Path -LiteralPath $stderrLog) {
            Write-Host '--- Recent stderr logs ---' -ForegroundColor Yellow
            Get-Content -LiteralPath $stderrLog -Tail 30
        }
        exit 1
    }

    Write-Host "[ok] Bridge healthy at $healthUrl (PID $($nodeProc.Id); logs: $stderrLog)" -ForegroundColor Green

    if ($dotEnv.ContainsKey('OAUTH_APPROVAL_SECRET') -and -not [string]::IsNullOrWhiteSpace($dotEnv['OAUTH_APPROVAL_SECRET'])) {
        Write-Host '[auth] OAuth consent requires OAUTH_APPROVAL_SECRET from .env.' -ForegroundColor Cyan
    }
    else {
        $dataDirRel = if ($dotEnv.ContainsKey('DATA_DIR') -and -not [string]::IsNullOrWhiteSpace($dotEnv['DATA_DIR'])) { $dotEnv['DATA_DIR'] } else { './data' }
        Write-Host "[auth] OAUTH_APPROVAL_SECRET is unset; inspect $dataDirRel/oauth-approval-secret.txt for this session's passphrase." -ForegroundColor Cyan
    }

    $cdpPort = if ($dotEnv.ContainsKey('AGY_CDP_PORT') -and ($dotEnv['AGY_CDP_PORT'] -as [int]) -ge 0) { [int]$dotEnv['AGY_CDP_PORT'] } else { 9222 }
    $cdpHost = if ($dotEnv.ContainsKey('AGY_CDP_HOST') -and -not [string]::IsNullOrWhiteSpace($dotEnv['AGY_CDP_HOST'])) { $dotEnv['AGY_CDP_HOST'].Trim() } else { '127.0.0.1' }
    if ($LaunchAntigravityCdp -and $cdpPort -gt 0) {
        $cdpLauncher = Join-Path $ScriptDir 'launch-antigravity-cdp.ps1'
        if (Test-Path -LiteralPath $cdpLauncher) {
            & $cdpLauncher -CdpPort $cdpPort
        }
    }
    elseif ($cdpPort -gt 0) {
        try {
            $null = Invoke-RestMethod -Uri "http://${cdpHost}:${cdpPort}/json/version" -Method Get -TimeoutSec 1
            Write-Host "[ok] Antigravity CDP DOM control active on http://${cdpHost}:${cdpPort}" -ForegroundColor Green
        }
        catch {
            Write-Host "[tip] For <10ms CDP DOM control (instead of UIA fallback), restart Antigravity once via: .\launch-antigravity-cdp.ps1 -Restart" -ForegroundColor DarkCyan
        }
    }

    # 8. Launch or verify configured tunnel mode
    if ($resolvedTunnelMode -eq 'none') {
        Write-Host ''
        Write-Host "Local MCP endpoint: ${localBaseUrl}/mcp" -ForegroundColor Green
        Write-Host 'Running in local mode (no tunnel). Press Ctrl+C to stop.'
        Write-Host '[tip] For remote HTTPS access, re-run with -Tailscale, -QuickTunnel, -TunnelName <name>, or set TUNNEL_MODE in .env.' -ForegroundColor DarkCyan
        Wait-BridgeProcess -Process $nodeProc -StderrLogPath $stderrLog
    }
    elseif ($resolvedTunnelMode -eq 'tailscale') {
        $funnelOutput = (& $tailscalePath funnel status 2>&1 | Out-String)
        $expectedTargetPattern = ":(?:$effectivePort)(?:\s|$)"
        $funnelMatchesPort = ($funnelOutput -match '(?im)\(Funnel on\)') -and ($funnelOutput -match $expectedTargetPattern)

        if (-not $funnelMatchesPort) {
            Write-Host "[tunnel] Configuring Tailscale Funnel -> http://127.0.0.1:$effectivePort ..." -ForegroundColor Cyan
            try {
                $null = & $tailscalePath funnel --bg $effectivePort 2>&1
                $funnelOutput = (& $tailscalePath funnel status 2>&1 | Out-String)
                $funnelMatchesPort = ($funnelOutput -match '(?im)\(Funnel on\)') -and ($funnelOutput -match $expectedTargetPattern)
            }
            catch {
                $funnelMatchesPort = $false
            }
        }

        if (-not $funnelMatchesPort) {
            Write-Host "[warn] Tailscale Funnel is not routing to port $effectivePort yet." -ForegroundColor Yellow
            Write-Host "       Run once in an Administrator PowerShell: tailscale funnel --bg $effectivePort" -ForegroundColor Cyan
        }

        $funnelPublicUrl = $null
        if ($funnelOutput -match '(https://[a-zA-Z0-9.-]+\.ts\.net)') {
            $funnelPublicUrl = $Matches[1].TrimEnd('/')
        }

        $effectivePublicUrl = if ($funnelPublicUrl) { $funnelPublicUrl } elseif (-not [string]::IsNullOrWhiteSpace($envPublicUrl)) { $envPublicUrl.TrimEnd('/') } else { $localBaseUrl }
        if ($funnelPublicUrl -and $envPublicUrl -and ($funnelPublicUrl -ne $envPublicUrl.TrimEnd('/'))) {
            Write-Host "[warn] .env PUBLIC_BASE_URL ($envPublicUrl) does not match Tailscale Funnel URL ($funnelPublicUrl)." -ForegroundColor Yellow
        }

        Write-Host ''
        Write-Host "[tunnel] Tailscale Funnel active -> $effectivePublicUrl" -ForegroundColor Green
        Write-Host "Permanent MCP endpoint: ${effectivePublicUrl}/mcp" -ForegroundColor Green
        Write-Host 'Running with persistent Tailscale Funnel. Press Ctrl+C to stop the MCP bridge.'
        Wait-BridgeProcess -Process $nodeProc -StderrLogPath $stderrLog
    }
    elseif ($resolvedTunnelMode -eq 'cloudflare-named') {
        Write-Host ''
        Write-Host "[tunnel] Starting named Cloudflare Tunnel '$TunnelName' -> $localBaseUrl" -ForegroundColor Cyan
        Write-Host '         Ensure PUBLIC_BASE_URL in .env matches your configured https:// hostname.'
        Write-Host '         Press Ctrl+C to stop both the tunnel and the MCP bridge.'
        & $cloudflaredPath tunnel run $TunnelName
    }
    else {
        $publicUrl = $dotEnv['PUBLIC_BASE_URL']
        if (-not [string]::IsNullOrWhiteSpace($publicUrl) -and $publicUrl -match '^https://') {
            Write-Host ''
            Write-Host "[ok] Quick Tunnel active: temporarily overriding PUBLIC_BASE_URL -> $localBaseUrl so OAuth" -ForegroundColor Cyan
            Write-Host '     metadata auto-adapts to your new https://*.trycloudflare.com URL (for a fixed URL, fix WARP/Tailscale or use -TunnelName).'
        }
        else {
            Write-Host ''
            Write-Host '[tip] Quick Tunnel URLs change on every restart. For a permanent URL, use Tailscale Funnel' -ForegroundColor Yellow
            Write-Host '      (-Tailscale) or a Cloudflare Named Tunnel (-TunnelName <name>); see README.md.'
        }

        Write-Host ''
        Write-Host "[tunnel] Starting Cloudflare Quick Tunnel -> $localBaseUrl" -ForegroundColor Cyan
        Write-Host '         Copy the https://*.trycloudflare.com URL below and append /mcp in Gemini Connected Apps or gemini.google.com/devmode.'
        Write-Host '         Press Ctrl+C to stop both the tunnel and the MCP bridge.'
        & $cloudflaredPath tunnel --url $localBaseUrl
    }
}
finally {
    $ErrorActionPreference = 'Continue'
    if ($null -ne $nodeProc) {
        try {
            if (-not $nodeProc.HasExited) {
                Write-Host ''
                Write-Host "[stop] Stopping AGY MCP bridge (PID $($nodeProc.Id))..." -ForegroundColor Yellow
                Stop-Process -Id $nodeProc.Id -ErrorAction SilentlyContinue
                if (-not $nodeProc.WaitForExit(3000)) {
                    & taskkill /PID $nodeProc.Id /T /F 2>&1 | Out-Null
                }
                Write-Host '[ok] AGY MCP bridge stopped.' -ForegroundColor Green
            }
        }
        catch {
            Write-Host "[warn] Process cleanup notice for PID $($nodeProc.Id): $($_.Exception.Message)" -ForegroundColor Yellow
        }
    }
    if ($hadEnvPort) {
        $env:PORT = $prevEnvPort
    }
    else {
        Remove-Item Env:PORT -ErrorAction SilentlyContinue
    }
    if ($hadEnvPublicBaseUrl) {
        $env:PUBLIC_BASE_URL = $prevEnvPublicBaseUrl
    }
    else {
        Remove-Item Env:PUBLIC_BASE_URL -ErrorAction SilentlyContinue
    }
    Pop-Location
}
