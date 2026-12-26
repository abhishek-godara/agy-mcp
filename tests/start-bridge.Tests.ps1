$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$launcherPath = Join-Path $repoRoot 'start-bridge.ps1'
$envExamplePath = Join-Path $repoRoot '.env.example'

$script:Passed = 0
$script:Failed = 0

function Assert-Equal {
    param(
        [Parameter(Mandatory = $true)]$Expected,
        [Parameter(Mandatory = $true)]$Actual,
        [Parameter(Mandatory = $true)][string]$Message
    )
    if ($Expected -ne $Actual) {
        throw "$Message (expected: '$Expected', actual: '$Actual')"
    }
}

function Assert-True {
    param(
        [Parameter(Mandatory = $true)][bool]$Condition,
        [Parameter(Mandatory = $true)][string]$Message
    )
    if (-not $Condition) {
        throw $Message
    }
}

function Invoke-TestCase {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][scriptblock]$Body
    )
    try {
        & $Body
        $script:Passed++
        Write-Host "[PASS] $Name" -ForegroundColor Green
    }
    catch {
        $script:Failed++
        Write-Host "[FAIL] $Name - $($_.Exception.Message)" -ForegroundColor Red
    }
}

function Get-FreeLoopbackPort {
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $listener.Start()
    try {
        return $listener.LocalEndpoint.Port
    }
    finally {
        $listener.Stop()
    }
}

function Invoke-LauncherProcess {
    param(
        [Parameter(Mandatory = $true)][string]$ScriptPath,
        [string[]]$Arguments = @(),
        [string]$PathOverride = ''
    )
    $pwshExe = (Get-Process -Id $PID).Path
    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $pwshExe
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true

    $psi.ArgumentList.Add('-NoProfile')
    $psi.ArgumentList.Add('-ExecutionPolicy')
    $psi.ArgumentList.Add('Bypass')
    $psi.ArgumentList.Add('-File')
    $psi.ArgumentList.Add($ScriptPath)
    foreach ($arg in $Arguments) {
        $psi.ArgumentList.Add($arg)
    }

    if (-not [string]::IsNullOrWhiteSpace($PathOverride)) {
        $psi.Environment['PATH'] = $PathOverride
    }

    $proc = [System.Diagnostics.Process]::new()
    $proc.StartInfo = $psi
    $null = $proc.Start()
    # Close stdin immediately so Read-Host cannot block even in interactive sessions
    $proc.StandardInput.Close()

    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()

    if (-not $proc.WaitForExit(30000)) {
        try { $proc.Kill($true) } catch {}
        throw 'start-bridge.ps1 timed out after 30 seconds'
    }

    return [pscustomobject]@{
        ExitCode = $proc.ExitCode
        Stdout   = $stdoutTask.GetAwaiter().GetResult()
        Stderr   = $stderrTask.GetAwaiter().GetResult()
    }
}

function Write-StubBridgeServer {
    param([Parameter(Mandatory = $true)][string]$WorkDir)
    $distDir = Join-Path $WorkDir 'dist'
    New-Item -ItemType Directory -Path $distDir -Force | Out-Null
    $stubCode = @'
import http from 'node:http';
const port = Number(process.env.PORT || 3000);
const server = http.createServer((req, res) => {
  if (req.url === '/healthz') {
    res.writeHead(200, { 'Content-Type': 'application/json', Connection: 'close' });
    res.end(JSON.stringify({ status: 'ok' }));
    setTimeout(() => {
      server.close();
      process.exit(0);
    }, 300);
    return;
  }
  res.writeHead(404);
  res.end();
});
server.listen(port, '127.0.0.1');
setTimeout(() => process.exit(0), 15000).unref();
'@
    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    [System.IO.File]::WriteAllText((Join-Path $distDir 'index.js'), $stubCode, $utf8NoBom)
    [System.IO.File]::WriteAllText((Join-Path $WorkDir 'package.json'), '{"type":"module"}', $utf8NoBom)
}

function Get-PathWithoutCloudflared {
    $segments = $env:PATH -split [System.IO.Path]::PathSeparator
    $filtered = foreach ($seg in $segments) {
        if ([string]::IsNullOrWhiteSpace($seg)) { continue }
        $cfExe = Join-Path $seg 'cloudflared.exe'
        $cfBin = Join-Path $seg 'cloudflared'
        $nodeExe = Join-Path $seg 'node.exe'
        # Keep any directory that also hosts node.exe; otherwise drop directories containing cloudflared
        if (((Test-Path -LiteralPath $cfExe) -or (Test-Path -LiteralPath $cfBin)) -and -not (Test-Path -LiteralPath $nodeExe)) {
            continue
        }
        $seg
    }
    return ($filtered -join [System.IO.Path]::PathSeparator)
}

# Parse start-bridge.ps1 and load its pure helper functions for unit testing
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($launcherPath, [ref]$tokens, [ref]$parseErrors)

Invoke-TestCase 'start-bridge.ps1 parses with zero syntax errors' {
    Assert-Equal 0 $parseErrors.Count 'Expected zero PowerShell parse errors'
}

$helperNames = @('Read-DotEnvFile', 'Resolve-DataDirPath', 'Resolve-TunnelConfig')
$funcDefs = $ast.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and ($node.Name -in $helperNames)
}, $true)

foreach ($fn in $funcDefs) {
    Invoke-Expression $fn.Extent.Text
}

Invoke-TestCase 'Resolve-DataDirPath defaults to <BaseDir>/data when DATA_DIR is missing or blank' {
    $baseDir = Join-Path ([System.IO.Path]::GetTempPath()) 'agy-mcp-base'
    $expected = Join-Path $baseDir 'data'
    Assert-Equal $expected (Resolve-DataDirPath -BaseDir $baseDir -DotEnv @{}) 'Missing DATA_DIR'
    Assert-Equal $expected (Resolve-DataDirPath -BaseDir $baseDir -DotEnv @{ DATA_DIR = '   ' }) 'Blank DATA_DIR'
}

Invoke-TestCase 'Resolve-DataDirPath resolves relative DATA_DIR under BaseDir' {
    $baseDir = Join-Path ([System.IO.Path]::GetTempPath()) 'agy-mcp-base'
    $expected = [System.IO.Path]::GetFullPath((Join-Path $baseDir 'custom-state'))
    Assert-Equal $expected (Resolve-DataDirPath -BaseDir $baseDir -DotEnv @{ DATA_DIR = './custom-state' }) 'Relative DATA_DIR'
}

Invoke-TestCase 'Resolve-DataDirPath preserves absolute DATA_DIR without prefixing BaseDir' {
    $baseDir = Join-Path ([System.IO.Path]::GetTempPath()) 'agy-mcp-base'
    $absDir = Join-Path ([System.IO.Path]::GetTempPath()) 'agy-mcp-abs-data'
    $expected = [System.IO.Path]::GetFullPath($absDir)
    Assert-Equal $expected (Resolve-DataDirPath -BaseDir $baseDir -DotEnv @{ DATA_DIR = $absDir }) 'Absolute DATA_DIR'
}

Invoke-TestCase 'Resolve-TunnelConfig defaults to none when no CLI switches or .env tunnel settings exist' {
    $cfg = Resolve-TunnelConfig -DotEnv @{ PUBLIC_BASE_URL = 'http://127.0.0.1:3000'; TUNNEL_MODE = ''; CLOUDFLARE_TUNNEL_NAME = '' }
    Assert-Equal 'none' $cfg.Mode 'Default tunnel mode should be none'
}

Invoke-TestCase 'Resolve-TunnelConfig preserves CLI switch precedence over .env' {
    $envAll = @{
        TUNNEL_MODE            = 'tailscale'
        CLOUDFLARE_TUNNEL_NAME = 'env-tunnel'
        PUBLIC_BASE_URL        = 'https://box.tailnet.ts.net'
    }

    $noTunnel = Resolve-TunnelConfig -DotEnv $envAll -NoTunnel
    Assert-Equal 'none' $noTunnel.Mode '-NoTunnel should override all .env settings'

    $quick = Resolve-TunnelConfig -DotEnv $envAll -QuickTunnel
    Assert-Equal 'cloudflare-quick' $quick.Mode '-QuickTunnel should override .env settings'

    $named = Resolve-TunnelConfig -DotEnv $envAll -TunnelName 'cli-tunnel'
    Assert-Equal 'cloudflare-named' $named.Mode '-TunnelName should select cloudflare-named'
    Assert-Equal 'cli-tunnel' $named.TunnelName '-TunnelName should preserve CLI tunnel name'

    $ts = Resolve-TunnelConfig -DotEnv @{ TUNNEL_MODE = 'cloudflare-quick' } -Tailscale
    Assert-Equal 'tailscale' $ts.Mode '-Tailscale should override .env TUNNEL_MODE'
}

Invoke-TestCase 'Resolve-TunnelConfig preserves .env tunnel precedence' {
    $tsMode = Resolve-TunnelConfig -DotEnv @{ TUNNEL_MODE = 'tailscale' }
    Assert-Equal 'tailscale' $tsMode.Mode 'TUNNEL_MODE=tailscale'

    $namedMode = Resolve-TunnelConfig -DotEnv @{ TUNNEL_MODE = 'cloudflare-named'; CLOUDFLARE_TUNNEL_NAME = 'prod-tunnel' }
    Assert-Equal 'cloudflare-named' $namedMode.Mode 'TUNNEL_MODE=cloudflare-named'
    Assert-Equal 'prod-tunnel' $namedMode.TunnelName 'CLOUDFLARE_TUNNEL_NAME should be populated'

    $quickMode = Resolve-TunnelConfig -DotEnv @{ TUNNEL_MODE = 'cloudflare-quick' }
    Assert-Equal 'cloudflare-quick' $quickMode.Mode 'TUNNEL_MODE=cloudflare-quick'

    $noneMode = Resolve-TunnelConfig -DotEnv @{ TUNNEL_MODE = 'none'; PUBLIC_BASE_URL = 'https://box.tailnet.ts.net'; CLOUDFLARE_TUNNEL_NAME = 'ignored' }
    Assert-Equal 'none' $noneMode.Mode 'TUNNEL_MODE=none should override PUBLIC_BASE_URL and CLOUDFLARE_TUNNEL_NAME'

    $tsAuto = Resolve-TunnelConfig -DotEnv @{ PUBLIC_BASE_URL = 'https://box.tailnet.ts.net' }
    Assert-Equal 'tailscale' $tsAuto.Mode '*.ts.net PUBLIC_BASE_URL should auto-select tailscale'

    $namedAuto = Resolve-TunnelConfig -DotEnv @{ CLOUDFLARE_TUNNEL_NAME = 'legacy-tunnel' }
    Assert-Equal 'cloudflare-named' $namedAuto.Mode 'CLOUDFLARE_TUNNEL_NAME should auto-select cloudflare-named'
    Assert-Equal 'legacy-tunnel' $namedAuto.TunnelName 'CLOUDFLARE_TUNNEL_NAME should set TunnelName'
}

Invoke-TestCase 'End-to-end smoke test: bare start-bridge.ps1 bootstraps .env, creates DATA_DIR, and runs locally without cloudflared' {
    $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("agy-mcp-smoke-" + [System.Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tempDir -Force | Out-Null
    try {
        Copy-Item -LiteralPath $launcherPath -Destination (Join-Path $tempDir 'start-bridge.ps1')
        Copy-Item -LiteralPath $envExamplePath -Destination (Join-Path $tempDir '.env.example')
        Write-StubBridgeServer -WorkDir $tempDir

        $port = Get-FreeLoopbackPort
        $res = Invoke-LauncherProcess `
            -ScriptPath (Join-Path $tempDir 'start-bridge.ps1') `
            -Arguments @('-SkipBuild', '-Port', "$port") `
            -PathOverride (Get-PathWithoutCloudflared)

        Assert-Equal 0 $res.ExitCode "Expected exit code 0, stderr: $($res.Stderr), stdout: $($res.Stdout)"
        Assert-True (Test-Path -LiteralPath (Join-Path $tempDir '.env')) 'Expected .env to be bootstrapped'
        Assert-True (Test-Path -LiteralPath (Join-Path $tempDir 'data')) 'Expected default DATA_DIR directory to be created'

        $bootstrappedEnv = Read-DotEnvFile -FilePath (Join-Path $tempDir '.env')
        Assert-True (-not [string]::IsNullOrWhiteSpace($bootstrappedEnv['OAUTH_APPROVAL_SECRET'])) 'Expected generated OAUTH_APPROVAL_SECRET in .env'
        Assert-True ($res.Stdout -match [regex]::Escape("Local MCP endpoint: http://127.0.0.1:$port/mcp")) "Expected local endpoint in stdout: $($res.Stdout)"
        Assert-True ($res.Stdout -match '-Tailscale.*-QuickTunnel.*-TunnelName.*TUNNEL_MODE') "Expected remote tunnel hint in stdout: $($res.Stdout)"
    }
    finally {
        Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Invoke-TestCase 'End-to-end smoke test: start-bridge.ps1 creates an absolute DATA_DIR from .env without corrupting path' {
    $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("agy-mcp-abs-work-" + [System.Guid]::NewGuid().ToString('N'))
    $absDataDir = Join-Path ([System.IO.Path]::GetTempPath()) ("agy-mcp-abs-data-" + [System.Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tempDir -Force | Out-Null
    try {
        Copy-Item -LiteralPath $launcherPath -Destination (Join-Path $tempDir 'start-bridge.ps1')
        Copy-Item -LiteralPath $envExamplePath -Destination (Join-Path $tempDir '.env.example')
        Write-StubBridgeServer -WorkDir $tempDir

        $envContent = @(
            'PORT=3000'
            'HOST=127.0.0.1'
            'PUBLIC_BASE_URL=http://127.0.0.1:3000'
            "ALLOWED_WORKSPACE_ROOT=$tempDir"
            "DATA_DIR=$absDataDir"
            'OAUTH_APPROVAL_SECRET=test-secret-value'
            'AGY_CDP_PORT=0'
        ) -join [Environment]::NewLine
        $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
        [System.IO.File]::WriteAllText((Join-Path $tempDir '.env'), $envContent + [Environment]::NewLine, $utf8NoBom)

        $port = Get-FreeLoopbackPort
        $res = Invoke-LauncherProcess `
            -ScriptPath (Join-Path $tempDir 'start-bridge.ps1') `
            -Arguments @('-SkipBuild', '-Port', "$port") `
            -PathOverride (Get-PathWithoutCloudflared)

        Assert-Equal 0 $res.ExitCode "Expected exit code 0, stderr: $($res.Stderr), stdout: $($res.Stdout)"
        Assert-True (Test-Path -LiteralPath $absDataDir) "Expected absolute DATA_DIR '$absDataDir' to be created"
    }
    finally {
        Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $absDataDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host ''
Write-Host "PowerShell launcher tests complete: $($script:Passed) passed, $($script:Failed) failed."
if ($script:Failed -gt 0) {
    exit 1
}
