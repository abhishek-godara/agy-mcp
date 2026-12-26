function Get-AgyResolvedConfig {
    param(
        [Parameter(Mandatory = $true)][string]$RepoRoot,
        [string]$NodePath
    )

    $nodeExe = $NodePath
    if ([string]::IsNullOrWhiteSpace($nodeExe)) {
        $nodeCmd = Get-Command node -ErrorAction SilentlyContinue
        if ($nodeCmd) {
            $nodeExe = $nodeCmd.Source
        }
    }

    if ([string]::IsNullOrWhiteSpace($nodeExe)) {
        Write-Host '[error] Node.js (>= 22) is required to resolve agy-mcp configuration, but "node" was not found on PATH.' -ForegroundColor Red
        Write-Host '        Install Node.js 22+ from https://nodejs.org/ or run: winget install OpenJS.NodeJS.LTS' -ForegroundColor Yellow
        exit 1
    }

    $helperPath = Join-Path $RepoRoot 'dist\config-cli.js'
    if (-not (Test-Path -LiteralPath $helperPath)) {
        Write-Host "[error] Compiled config helper not found at '$helperPath'." -ForegroundColor Red
        Write-Host "        Run 'npm run build' in '$RepoRoot' first, then re-run this script." -ForegroundColor Yellow
        exit 1
    }

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $nodeExe
    $psi.Arguments = "`"$helperPath`" --cwd `"$RepoRoot`""
    $psi.WorkingDirectory = $RepoRoot
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true

    $proc = [System.Diagnostics.Process]::Start($psi)
    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()
    $proc.WaitForExit()
    $rawJson = $stdoutTask.Result
    $stderrText = $stderrTask.Result

    if ($proc.ExitCode -ne 0) {
        Write-Host "[error] Failed to resolve agy-mcp configuration via dist/config-cli.js (exit $($proc.ExitCode))." -ForegroundColor Red
        if (-not [string]::IsNullOrWhiteSpace($stderrText)) {
            Write-Host $stderrText.Trim() -ForegroundColor Yellow
        }
        exit 1
    }

    try {
        $cfg = $rawJson | ConvertFrom-Json
    }
    catch {
        Write-Host "[error] Invalid JSON returned by dist/config-cli.js: $($_.Exception.Message)" -ForegroundColor Red
        exit 1
    }

    if ($cfg.warnings) {
        foreach ($warning in @($cfg.warnings)) {
            if (-not [string]::IsNullOrWhiteSpace([string]$warning)) {
                Write-Host "[warn] $warning" -ForegroundColor Yellow
            }
        }
    }

    return $cfg
}
