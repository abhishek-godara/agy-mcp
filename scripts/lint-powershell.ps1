<#
.SYNOPSIS
Validate PowerShell script syntax and run PSScriptAnalyzer across repository scripts.

.EXAMPLE
pwsh -NoProfile -File scripts/lint-powershell.ps1
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$settingsPath = Join-Path $repoRoot 'PSScriptAnalyzerSettings.psd1'
$excludedDirs = @('node_modules', 'dist', '.git', 'logs', 'data')

if (-not (Test-Path -LiteralPath $settingsPath)) {
    Write-Host "[error] Missing PSScriptAnalyzer settings file: $settingsPath" -ForegroundColor Red
    exit 1
}

$scriptFiles = @(
    Get-ChildItem -Path $repoRoot -Filter '*.ps1' -File -Recurse |
        Where-Object {
            $relPath = [System.IO.Path]::GetRelativePath($repoRoot, $_.FullName)
            $segments = $relPath -split '[/\\]'
            $isExcluded = $false
            for ($i = 0; $i -lt ($segments.Count - 1); $i++) {
                if ($excludedDirs -contains $segments[$i].ToLowerInvariant()) {
                    $isExcluded = $true
                    break
                }
            }
            -not $isExcluded
        } |
        Sort-Object -Property FullName
)

if ($scriptFiles.Count -eq 0) {
    Write-Host '[error] No PowerShell (.ps1) files found to lint.' -ForegroundColor Red
    exit 1
}

Write-Host "Checking $($scriptFiles.Count) PowerShell script(s)..." -ForegroundColor Cyan

$parseFailureCount = 0
foreach ($file in $scriptFiles) {
    $relPath = [System.IO.Path]::GetRelativePath($repoRoot, $file.FullName)
    $tokens = $null
    $parseErrors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile(
        $file.FullName,
        [ref]$tokens,
        [ref]$parseErrors
    )

    if ($parseErrors -and $parseErrors.Count -gt 0) {
        foreach ($err in $parseErrors) {
            $line = $err.Extent.StartLineNumber
            $col = $err.Extent.StartColumnNumber
            Write-Host ("[parse error] {0}:{1}:{2}: {3}" -f $relPath, $line, $col, $err.Message) -ForegroundColor Red
            $parseFailureCount++
        }
    }
}

$analyzerModule = Get-Module -ListAvailable -Name 'PSScriptAnalyzer' |
    Sort-Object -Property Version -Descending |
    Select-Object -First 1

if (-not $analyzerModule) {
    Write-Host '[error] PSScriptAnalyzer module is not installed.' -ForegroundColor Red
    Write-Host 'Install it with:' -ForegroundColor Yellow
    Write-Host '  pwsh -NoProfile -Command "Install-Module -Name PSScriptAnalyzer -RequiredVersion 1.25.0 -Scope CurrentUser -Force"' -ForegroundColor Cyan
    exit 1
}

Import-Module -Name 'PSScriptAnalyzer' -Force

$analyzerFindings = New-Object System.Collections.Generic.List[object]
foreach ($file in $scriptFiles) {
    $relPath = [System.IO.Path]::GetRelativePath($repoRoot, $file.FullName)
    $results = @(Invoke-ScriptAnalyzer -Path $file.FullName -Settings $settingsPath)
    foreach ($finding in $results) {
        $analyzerFindings.Add([pscustomobject]@{
            Path     = $relPath
            Line     = $finding.Line
            Severity = $finding.Severity
            RuleName = $finding.RuleName
            Message  = $finding.Message
        })
    }
}

foreach ($finding in $analyzerFindings) {
    $color = if ($finding.Severity -eq 'Error') { 'Red' } else { 'Yellow' }
    Write-Host ("[{0}] {1}:{2} ({3}): {4}" -f $finding.Severity, $finding.Path, $finding.Line, $finding.RuleName, $finding.Message) -ForegroundColor $color
}

if ($parseFailureCount -gt 0 -or $analyzerFindings.Count -gt 0) {
    Write-Host ("[fail] PowerShell lint failed: {0} parse error(s), {1} analyzer finding(s)." -f $parseFailureCount, $analyzerFindings.Count) -ForegroundColor Red
    exit 1
}

Write-Host "[ok] All $($scriptFiles.Count) PowerShell script(s) passed parser and PSScriptAnalyzer checks." -ForegroundColor Green
exit 0
