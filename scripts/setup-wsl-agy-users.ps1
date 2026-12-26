[CmdletBinding()]
param(
    [string]$Distro = 'Ubuntu',
    [Alias('AccountCount')]
    [int]$Count = 0,
    [string[]]$Users = @(),
    [switch]$Status,
    [switch]$SkipEnvUpdate,
    [switch]$OpenLoginWindows,
    [switch]$Help
)

$ErrorActionPreference = 'Stop'

if ($Help) {
    Write-Host @"
WSL2 Multi-Account Antigravity CLI Setup (1 Windows primary + 0..N isolated WSL2 profiles)

Usage:
  .\scripts\setup-wsl-agy-users.ps1 [-Distro Ubuntu] [-Count 4] [-Users work,client-a] [-OpenLoginWindows] [-SkipEnvUpdate]
  .\scripts\setup-wsl-agy-users.ps1 -Status [-OpenLoginWindows] [-Count 4] [-Users work,client-a] [-Distro Ubuntu]

Options:
  -Count <N>          Total profile count (1 = Windows primary only; N >= 2 creates agy2..agyN in WSL2). Alias: -AccountCount.
  -Users <names>      Comma-separated profile names (e.g. work,client-a or primary,work,client-a). 'primary' uses Windows host; others run in WSL2.
  -Distro <name>      WSL2 distro name (default: Ubuntu).
  -Status             Report signed-in vs needs-login state without modifying anything.
  -OpenLoginWindows   Open login terminals ONLY for accounts that still need OAuth sign-in.
  -SkipEnvUpdate      Do not update .env with AGY_PROFILE_COUNT / AGY_PROFILES / AGY_WSL_DISTRO / AGY_ACCOUNT_PROFILES.

What it does:
  1. When Count=1, skips WSL2 entirely and updates/checks the Windows primary profile only.
  2. When Count>=2 or WSL users are provided, checks WSL2 features & installs Ubuntu + curl, dbus-x11, libsecret-1-0, and gnome-keyring.
  3. Creates each Linux user (e.g. agy2..agyN or custom names), installs Linux 'agy' CLI per user, and configures auto-unlock gnome-keyring in ~/.bashrc.
  4. Updates .env with AGY_PROFILE_COUNT, AGY_PROFILES (when -Users used), AGY_WSL_DISTRO, and AGY_ACCOUNT_PROFILES (keeping existing secrets intact).
"@
    exit 0
}

$ScriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$RepoRoot = Split-Path -Parent $ScriptDir

$hasExplicitCount = $PSBoundParameters.ContainsKey('Count') -or $PSBoundParameters.ContainsKey('AccountCount')
$hasExplicitUsers = $PSBoundParameters.ContainsKey('Users')
$usedCustomNames = $false
$ProfileNames = @('primary')

if ($hasExplicitUsers) {
    $parsedUsers = New-Object System.Collections.Generic.List[string]
    foreach ($item in $Users) {
        foreach ($tok in ($item -split '[,;\s]+')) {
            $clean = $tok.Trim().ToLowerInvariant()
            if ($clean -and -not $parsedUsers.Contains($clean)) {
                $parsedUsers.Add($clean)
            }
        }
    }
    $Users = @($parsedUsers | Where-Object { $_ -ne 'primary' })
    $usedCustomNames = $true
    if ($hasExplicitCount) {
        if ($Count -lt 1 -or $Count -gt 64) {
            throw "Count must be between 1 and 64 (got $Count)."
        }
        if ($Count -eq 1 -and $Users.Count -gt 0) {
            throw "Cannot combine -Count 1 with WSL users ($($Users -join ', '))."
        }
        $targetWslCount = $Count - 1
        if ($Users.Count -gt $targetWslCount) {
            $Users = @($Users | Select-Object -First $targetWslCount)
        }
        elseif ($Users.Count -lt $targetWslCount) {
            $wslList = New-Object System.Collections.Generic.List[string]
            foreach ($u in $Users) { $wslList.Add($u) }
            $suffix = $wslList.Count + 2
            while ($wslList.Count -lt $targetWslCount) {
                $candidate = "agy$suffix"
                $suffix++
                if (-not $wslList.Contains($candidate)) {
                    $wslList.Add($candidate)
                }
            }
            $Users = $wslList.ToArray()
        }
    }
    $ProfileNames = @('primary') + $Users
}
elseif ($hasExplicitCount) {
    if ($Count -lt 1 -or $Count -gt 64) {
        throw "Count must be between 1 and 64 (got $Count)."
    }
    if ($Count -eq 1) {
        $Users = @()
        $ProfileNames = @('primary')
    }
    else {
        $Users = @(2..$Count | ForEach-Object { "agy$_" })
        $ProfileNames = @('primary') + $Users
    }
}
else {
    $envFile = Join-Path $RepoRoot '.env'
    $detectedWslUsers = New-Object System.Collections.Generic.List[string]
    $detectedSinglePrimary = $false
    if (Test-Path -LiteralPath $envFile) {
        $envLines = Get-Content -LiteralPath $envFile -Encoding UTF8
        $profileLine = $envLines | Where-Object { $_ -match '^\s*AGY_ACCOUNT_PROFILES\s*=' } | Select-Object -First 1
        $profilesLine = $envLines | Where-Object { $_ -match '^\s*AGY_PROFILES\s*=' } | Select-Object -First 1
        $wslLine = $envLines | Where-Object { $_ -match '^\s*AGY_WSL_ACCOUNTS\s*=' } | Select-Object -First 1
        $countLine = $envLines | Where-Object { $_ -match '^\s*AGY_PROFILE_COUNT\s*=' } | Select-Object -First 1

        if ($profileLine -match '=(.+)$' -and -not [string]::IsNullOrWhiteSpace($Matches[1])) {
            foreach ($entry in ($Matches[1].Trim() -split ';')) {
                if ($entry -match '^\s*[^=]+=\s*wsl:[^:]+:([a-z_][a-z0-9_-]*)\s*$') {
                    if (-not $detectedWslUsers.Contains($Matches[1])) {
                        $detectedWslUsers.Add($Matches[1])
                    }
                }
            }
        }
        elseif ($profilesLine -match '=(.+)$' -and -not [string]::IsNullOrWhiteSpace($Matches[1])) {
            $usedCustomNames = $true
            foreach ($entry in ($Matches[1].Trim() -split '[,;\s]+')) {
                $clean = $entry.Trim().ToLowerInvariant()
                if ($clean -and $clean -ne 'primary' -and -not $detectedWslUsers.Contains($clean)) {
                    $detectedWslUsers.Add($clean)
                }
            }
            if ($detectedWslUsers.Count -eq 0) { $detectedSinglePrimary = $true }
        }
        elseif ($wslLine -match '=(.+)$' -and -not [string]::IsNullOrWhiteSpace($Matches[1])) {
            foreach ($entry in ($Matches[1].Trim() -split '[,;\s]+')) {
                $clean = $entry.Trim().ToLowerInvariant()
                if ($clean -and $clean -ne 'primary' -and -not $detectedWslUsers.Contains($clean)) {
                    $detectedWslUsers.Add($clean)
                }
            }
        }
        elseif ($countLine -match '=\s*(\d+)\s*$') {
            $envCount = [int]$Matches[1]
            if ($envCount -le 1) {
                $detectedSinglePrimary = $true
            }
            else {
                for ($i = 2; $i -le $envCount; $i++) {
                    $detectedWslUsers.Add("agy$i")
                }
            }
        }
    }

    if ($detectedWslUsers.Count -gt 0) {
        $Users = $detectedWslUsers.ToArray()
        $ProfileNames = @('primary') + $Users
    }
    elseif ($Status -and $detectedSinglePrimary) {
        $Users = @()
        $ProfileNames = @('primary')
    }
    elseif ($Status) {
        $Users = @()
        $ProfileNames = @('primary')
    }
    else {
        $Users = @('agy2', 'agy3')
        $ProfileNames = @('primary', 'agy2', 'agy3')
    }
}

function Test-IsAdministrator {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Resolve-WslBinary {
    $msiWsl = Join-Path $env:ProgramFiles 'WSL\wsl.exe'
    if (Test-Path -LiteralPath $msiWsl) {
        return $msiWsl
    }
    return 'wsl.exe'
}

$script:WslExe = Resolve-WslBinary

function Invoke-WslBash {
    param(
        [Parameter(Mandatory = $true)][string]$DistroName,
        [Parameter(Mandatory = $true)][string]$UserName,
        [Parameter(Mandatory = $true)][string]$ScriptText
    )
    $lfScript = $ScriptText -replace "`r", ''
    $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($lfScript))
    $runner = "echo '$b64' | base64 -d | bash -s"
    & $script:WslExe -d $DistroName -u $UserName --exec bash -c $runner
    if ($LASTEXITCODE -ne 0) {
        throw "WSL command failed for user '$UserName' in distro '$DistroName' with exit code $LASTEXITCODE."
    }
}

function Get-AgyAuthEmailFromLogFile {
    param(
        [Parameter(Mandatory = $true)][string]$LogDir
    )
    if (-not (Test-Path -LiteralPath $LogDir)) {
        return $null
    }
    $logs = Get-ChildItem -LiteralPath $LogDir -Filter 'cli-*.log' -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 3
    foreach ($file in $logs) {
        $lines = Get-Content -LiteralPath $file.FullName -TotalCount 180 -ErrorAction SilentlyContinue
        foreach ($line in $lines) {
            if ($line -match '(?:applyAuthResult:\s*email=|authenticated successfully as\s+)([^\s,;]+)') {
                $candidate = $Matches[1].Trim()
                if ($candidate -like '*@*') {
                    return $candidate
                }
            }
        }
    }
    return $null
}

function Get-WslUserAgyStatus {
    param(
        [Parameter(Mandatory = $true)][string]$DistroName,
        [Parameter(Mandatory = $true)][string]$UserName
    )
    $prevEAP = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $script:WslExe -d $DistroName -u root -- id -u $UserName 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) {
            return [PSCustomObject]@{ Status = 'NOT_PROVISIONED'; Email = $null }
        }
        $probe = @'
export PATH="$HOME/.local/bin:$PATH"
if command -v dbus-launch >/dev/null 2>&1 && [ -z "$DBUS_SESSION_BUS_ADDRESS" ]; then
  eval "$(dbus-launch --sh-syntax)" >/dev/null 2>&1 || true
fi
if command -v gnome-keyring-daemon >/dev/null 2>&1; then
  if [ -r "$HOME/.config/agy-keyring.pass" ]; then
    eval "$(cat "$HOME/.config/agy-keyring.pass" | gnome-keyring-daemon --unlock 2>/dev/null)" >/dev/null 2>&1 || true
  else
    eval "$(printf '\n' | gnome-keyring-daemon --unlock 2>/dev/null)" >/dev/null 2>&1 || true
  fi
  eval "$(gnome-keyring-daemon --start --components=secrets 2>/dev/null)" >/dev/null 2>&1 || true
fi
if ! command -v agy >/dev/null 2>&1; then
  exit 127
fi
if ! agy models >/dev/null 2>&1; then
  exit 1
fi
email=""
latest_log=$(ls -t "$HOME/.gemini/antigravity-cli/log"/cli-*.log 2>/dev/null | head -n 1)
if [ -n "$latest_log" ]; then
  email=$(grep -hE "applyAuthResult: email=|authenticated successfully as " "$latest_log" 2>/dev/null | tail -n 1 | sed -nE 's/.*(applyAuthResult: email=|authenticated successfully as )([^,[:space:]]+).*/\2/p')
fi
if [ -n "$email" ]; then
  printf '__AGY_EMAIL__:%s\n' "$email"
fi
exit 0
'@
        $lfProbe = $probe -replace "`r", ''
        $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($lfProbe))
        $probeOut = & $script:WslExe -d $DistroName -u $UserName --exec bash -c "echo '$b64' | base64 -d | bash -s" 2>$null
        $probeExit = $LASTEXITCODE
        if ($probeExit -eq 127) {
            return [PSCustomObject]@{ Status = 'MISSING_AGY_BIN'; Email = $null }
        }
        if ($probeExit -eq 0) {
            $email = $null
            foreach ($line in @($probeOut)) {
                if ("$line" -match '^__AGY_EMAIL__:(.+)$') {
                    $email = $Matches[1].Trim()
                    break
                }
            }
            return [PSCustomObject]@{ Status = 'SIGNED_IN'; Email = $email }
        }
        return [PSCustomObject]@{ Status = 'NEEDS_LOGIN'; Email = $null }
    }
    finally {
        $ErrorActionPreference = $prevEAP
    }
}

function Show-PoolLoginStatus {
    param(
        [Parameter(Mandatory = $true)][string]$DistroName,
        [Parameter(Mandatory = $true)][string[]]$WslUsers
    )
    Write-Host ''
    Write-Host '=== Antigravity CLI Multi-Account Pool Status ===' -ForegroundColor Cyan

    $seenEmails = @{}
    $winAgyStatus = 'MISSING_AGY_BIN'
    $winEmail = $null
    $agyCmd = Get-Command agy -ErrorAction SilentlyContinue
    if ($agyCmd) {
        $prevEAP = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            & $agyCmd.Source models 2>&1 | Out-Null
            if ($LASTEXITCODE -eq 0) {
                $winAgyStatus = 'SIGNED_IN'
                $winEmail = Get-AgyAuthEmailFromLogFile -LogDir (Join-Path $env:USERPROFILE '.gemini\antigravity-cli\log')
            }
            else {
                $winAgyStatus = 'NEEDS_LOGIN'
            }
        }
        finally {
            $ErrorActionPreference = $prevEAP
        }
    }
    $winSuffix = if ($winEmail) {
        $seenEmails[$winEmail.ToLowerInvariant()] = 'primary'
        " ($winEmail)"
    } else { '' }
    $winColor = if ($winAgyStatus -eq 'SIGNED_IN') { 'Green' } else { 'Yellow' }
    Write-Host ("  primary  (windows host)      : {0}{1}" -f $winAgyStatus, $winSuffix) -ForegroundColor $winColor

    $needsLoginUsers = New-Object System.Collections.Generic.List[string]
    foreach ($u in $WslUsers) {
        $info = Get-WslUserAgyStatus -DistroName $DistroName -UserName $u
        $st = $info.Status
        $em = $info.Email
        if ($st -ne 'SIGNED_IN') {
            $needsLoginUsers.Add($u)
        }
        $dupNote = ''
        if ($em) {
            $normEm = $em.ToLowerInvariant()
            if ($seenEmails.ContainsKey($normEm)) {
                $dupNote = " [DUPLICATE of $($seenEmails[$normEm])!]"
            }
            else {
                $seenEmails[$normEm] = $u
            }
        }
        $suffix = if ($em) { " ($em)$dupNote" } else { '' }
        $color = if ($dupNote) { 'Red' } elseif ($st -eq 'SIGNED_IN') { 'Green' } elseif ($st -eq 'NEEDS_LOGIN') { 'Yellow' } else { 'Red' }
        Write-Host ("  {0,-12} (wsl:{1}:{0}) : {2}{3}" -f $u, $DistroName, $st, $suffix) -ForegroundColor $color
    }
    Write-Host ''
    return [PSCustomObject]@{
        PrimaryNeedsLogin = ($winAgyStatus -eq 'NEEDS_LOGIN')
        WslNeedsLogin     = $needsLoginUsers.ToArray()
    }
}

function Open-MissingAgyLoginWindows {
    param(
        [Parameter(Mandatory = $true)][string]$DistroName,
        [Parameter(Mandatory = $true)][bool]$PrimaryNeedsLogin,
        [Parameter(Mandatory = $true)][string[]]$WslNeedsLogin
    )
    if (-not $PrimaryNeedsLogin -and $WslNeedsLogin.Count -eq 0) {
        Write-Host 'All configured accounts are already signed in!' -ForegroundColor Green
        return
    }

    Write-Host 'Next: Sign each remaining account into its own Google AI Pro account once:' -ForegroundColor Yellow
    if ($PrimaryNeedsLogin) {
        Write-Host '  powershell.exe -NoExit -Command "agy"   (primary Windows host)' -ForegroundColor Cyan
    }
    foreach ($user in $WslNeedsLogin) {
        Write-Host ("  `"{0}`" -d {1} -u {2} -- bash -lic `"agy`"" -f $script:WslExe, $DistroName, $user) -ForegroundColor Cyan
    }

    if (-not $OpenLoginWindows) {
        return
    }

    $wtCmd = Get-Command wt.exe -ErrorAction SilentlyContinue
    $firstTabOpened = $false

    if ($PrimaryNeedsLogin) {
        $escapedRepo = $RepoRoot.Replace("'", "''")
        $psCmd = @"
Set-Location '$escapedRepo'
Clear-Host
Write-Host '=== Account 1: primary (Windows Host) ===' -ForegroundColor Cyan
Write-Host 'Tip: Copy OAuth link with Ctrl+Shift+C or Right-Click (or Ctrl+Click). Do NOT press Ctrl+C!' -ForegroundColor Yellow
Write-Host ''
agy
"@
        $psB64 = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($psCmd))
        if ($wtCmd) {
            & $wtCmd.Source -w agy-login new-tab --title '1-primary' --suppressApplicationTitle powershell.exe -NoLogo -NoExit -EncodedCommand $psB64
            $firstTabOpened = $true
            Start-Sleep -Milliseconds 1200
        }
        else {
            Start-Process powershell.exe -ArgumentList @('-NoLogo', '-NoExit', '-EncodedCommand', $psB64)
        }
    }

    foreach ($user in $WslNeedsLogin) {
        $labelIdx = if ($user -match '^agy(\d+)$') { $Matches[1] } else { 'wsl' }
        $loginScript = @"
cat > "`$HOME/.agy-login.sh" << 'AGYEOF'
#!/usr/bin/env bash
cd "`$HOME"
clear
echo "=== Account ${labelIdx}: ${user} (WSL2 Ubuntu) ==="
echo "Tip: Copy OAuth link with Ctrl+Shift+C or Right-Click (or Ctrl+Click). Do NOT press Ctrl+C!"
echo ""
agy
echo ""
echo "agy exited. Type 'agy' to start again."
exec bash -li
AGYEOF
chmod 755 "`$HOME/.agy-login.sh"
"@
        Invoke-WslBash -DistroName $DistroName -UserName $user -ScriptText $loginScript

        if ($wtCmd) {
            & $wtCmd.Source -w agy-login new-tab --title "$labelIdx-$user" --suppressApplicationTitle $script:WslExe -d $DistroName -u $user -- bash -lic 'exec bash "$HOME/.agy-login.sh"'
            if (-not $firstTabOpened) {
                $firstTabOpened = $true
                Start-Sleep -Milliseconds 1200
            }
            else {
                Start-Sleep -Milliseconds 450
            }
        }
        else {
            Start-Process $script:WslExe -ArgumentList @('-d', $DistroName, '-u', $user, '--', 'bash', '-lic', 'exec bash "$HOME/.agy-login.sh"')
        }
    }
}

foreach ($u in $Users) {
    if ($u -notmatch '^[a-z_][a-z0-9_-]{0,31}$') {
        throw "Invalid Linux username '$u'. Expected lowercase POSIX username matching [a-z_][a-z0-9_-]*."
    }
}
if ($Distro -notmatch '^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$') {
    throw "Invalid WSL distro name '$Distro'."
}

if ($Status) {
    $loginState = Show-PoolLoginStatus -DistroName $Distro -WslUsers $Users
    if ($OpenLoginWindows) {
        Open-MissingAgyLoginWindows -DistroName $Distro -PrimaryNeedsLogin $loginState.PrimaryNeedsLogin -WslNeedsLogin $loginState.WslNeedsLogin
    }
    exit 0
}

function Update-PoolEnvSetting {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [string]$RepoDir,
        [string]$DistroName,
        [string[]]$WslUsers,
        [string[]]$AllProfileNames,
        [bool]$IncludeCustomNames
    )
    $envPath = Join-Path $RepoDir '.env'
    if (-not $PSCmdlet.ShouldProcess($envPath, 'Update pool environment settings')) {
        return
    }
    $totalCount = 1 + $WslUsers.Count
    $profileEntries = @('primary=windows') + @($WslUsers | ForEach-Object { "${_}=wsl:${DistroName}:${_}" })
    $profileValue = if ($WslUsers.Count -eq 0) { '' } else { $profileEntries -join ';' }
    $customProfilesValue = if ($IncludeCustomNames) { $AllProfileNames -join ',' } else { '' }

    if (Test-Path -LiteralPath $envPath) {
        $lines = Get-Content -LiteralPath $envPath -Encoding UTF8
    }
    else {
        $lines = @()
    }

    $upsertKey = {
        param([string[]]$Existing, [string]$Key, [string]$Value)
        $out = New-Object System.Collections.Generic.List[string]
        $found = $false
        foreach ($line in $Existing) {
            if ($line -match "^\s*$([regex]::Escape($Key))\s*=") {
                $out.Add("${Key}=${Value}")
                $found = $true
            }
            else {
                $out.Add($line)
            }
        }
        if (-not $found) {
            $out.Add("${Key}=${Value}")
        }
        return $out.ToArray()
    }

    $lines = & $upsertKey $lines 'AGY_PROFILE_COUNT' "$totalCount"
    $lines = & $upsertKey $lines 'AGY_PROFILES' $customProfilesValue
    $lines = & $upsertKey $lines 'AGY_WSL_DISTRO' $DistroName
    $lines = & $upsertKey $lines 'AGY_ACCOUNT_PROFILES' $profileValue
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($envPath, ($lines -join [Environment]::NewLine) + [Environment]::NewLine, $utf8NoBom)
    Write-Host "[ok] Updated $envPath -> AGY_PROFILE_COUNT=$totalCount$(if ($customProfilesValue) { ", AGY_PROFILES=$customProfilesValue" })$(if ($profileValue) { ", AGY_ACCOUNT_PROFILES=$profileValue" })" -ForegroundColor Green
}

if ($Users.Count -eq 0) {
    Write-Host '[ok] Single-profile Windows mode (-Count 1): skipping WSL2 provisioning.' -ForegroundColor Green
    if (-not $SkipEnvUpdate) {
        Update-PoolEnvSetting -RepoDir $RepoRoot -DistroName $Distro -WslUsers $Users -AllProfileNames $ProfileNames -IncludeCustomNames $usedCustomNames
    }
    $loginState = Show-PoolLoginStatus -DistroName $Distro -WslUsers @()
    Open-MissingAgyLoginWindows -DistroName $Distro -PrimaryNeedsLogin $loginState.PrimaryNeedsLogin -WslNeedsLogin @()
    Write-Host ''
    Write-Host 'Check anytime: .\scripts\setup-wsl-agy-users.ps1 -Status' -ForegroundColor DarkCyan
    Write-Host 'Start bridge:  .\start-bridge.ps1' -ForegroundColor Green
    exit 0
}

Write-Host '[1/5] Checking Windows WSL2 optional features...' -ForegroundColor Cyan
$features = Get-CimInstance Win32_OptionalFeature -Filter "Name='VirtualMachinePlatform' OR Name='Microsoft-Windows-Subsystem-Linux'" -ErrorAction SilentlyContinue
$disabledFeatures = @($features | Where-Object { $_.InstallState -ne 1 })

if ($disabledFeatures.Count -gt 0) {
    $names = ($disabledFeatures | ForEach-Object { $_.Name }) -join ', '
    Write-Host "[setup] Disabled Windows features detected: $names" -ForegroundColor Yellow
    if (-not (Test-IsAdministrator)) {
        Write-Host '[action required] Re-run this script in an Administrator PowerShell (Win + X -> Terminal (Admin)):' -ForegroundColor Yellow
        Write-Host "  cd `"$RepoRoot`"; .\scripts\setup-wsl-agy-users.ps1" -ForegroundColor Cyan
        exit 1
    }

    Write-Host '[setup] Enabling Microsoft-Windows-Subsystem-Linux and VirtualMachinePlatform...' -ForegroundColor Cyan
    & dism.exe /online /enable-feature /featurename:Microsoft-Windows-Subsystem-Linux /all /norestart
    if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 3010) {
        throw "Failed enabling Microsoft-Windows-Subsystem-Linux (exit $LASTEXITCODE)."
    }
    & dism.exe /online /enable-feature /featurename:VirtualMachinePlatform /all /norestart
    if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 3010) {
        throw "Failed enabling VirtualMachinePlatform (exit $LASTEXITCODE)."
    }

    Write-Host ''
    Write-Host '[reboot required] WSL2 features were enabled. Please REBOOT Windows once, then re-run:' -ForegroundColor Green
    Write-Host "  cd `"$RepoRoot`"; .\scripts\setup-wsl-agy-users.ps1" -ForegroundColor Cyan
    exit 0
}
Write-Host '[ok] WSL2 Windows features are enabled.' -ForegroundColor Green

Write-Host "[2/5] Checking WSL2 runtime & distro '$Distro'..." -ForegroundColor Cyan
$msiWslPath = Join-Path $env:ProgramFiles 'WSL\wsl.exe'
$probeOut = ''
$listExit = 1

if (Test-Path -LiteralPath $msiWslPath) {
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $probeOut = (& $script:WslExe --list --quiet 2>&1 | Out-String) -replace "`0", ''
        $listExit = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prevEap
    }
}

$needsWslRuntimeInstall = (-not (Test-Path -LiteralPath $msiWslPath)) -or ($probeOut -match 'REGDB_E_CLASSNOTREG|Class not registered')
if ($needsWslRuntimeInstall) {
    Write-Host '[setup] WSL2 runtime package (C:\Program Files\WSL\wsl.exe) is missing or unregistered (REGDB_E_CLASSNOTREG).' -ForegroundColor Yellow
    if (-not (Test-IsAdministrator)) {
        Write-Host '[action required] Re-run this script in Administrator PowerShell to install Microsoft.WSL:' -ForegroundColor Yellow
        Write-Host "  cd `"$RepoRoot`"; .\scripts\setup-wsl-agy-users.ps1" -ForegroundColor Cyan
        exit 1
    }

    $wingetCmd = Get-Command winget.exe -ErrorAction SilentlyContinue
    if (-not $wingetCmd) {
        throw 'winget.exe is not available. Install the latest x64 .msi from https://github.com/microsoft/WSL/releases and re-run.'
    }
    Write-Host '[setup] Installing official Microsoft.WSL runtime via winget...' -ForegroundColor Cyan
    & $wingetCmd.Source install --id Microsoft.WSL --exact --accept-package-agreements --accept-source-agreements
    if ($LASTEXITCODE -ne 0 -and -not (Test-Path -LiteralPath $msiWslPath)) {
        throw "Failed installing Microsoft.WSL via winget (exit $LASTEXITCODE)."
    }

    $script:WslExe = Resolve-WslBinary
    Write-Host "[ok] WSL runtime ready at $script:WslExe" -ForegroundColor Green

    $prevEap2 = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $probeOut = (& $script:WslExe --list --quiet 2>&1 | Out-String) -replace "`0", ''
        $listExit = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prevEap2
    }
}

$prevEap3 = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
try {
    & $script:WslExe --set-default-version 2 2>$null | Out-Null
    $rawDistros = (& $script:WslExe --list --quiet 2>$null | Out-String) -replace "`0", ''
    $listExit = $LASTEXITCODE
}
finally {
    $ErrorActionPreference = $prevEap3
}
$installedDistros = if ($listExit -eq 0) {
    @($rawDistros -split "`r?`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
} else {
    @()
}

if ($installedDistros -notcontains $Distro) {
    Write-Host "[setup] Installing WSL2 distro '$Distro'..." -ForegroundColor Yellow
    & $script:WslExe --install -d $Distro --no-launch
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[setup] Retrying '$Distro' install with --web-download..." -ForegroundColor Yellow
        & $script:WslExe --install -d $Distro --web-download --no-launch
        if ($LASTEXITCODE -ne 0) {
            throw "wsl --install -d $Distro failed with exit code $LASTEXITCODE."
        }
    }
    Write-Host "[setup] Initializing '$Distro' root filesystem..." -ForegroundColor Cyan
    if (Get-Command ubuntu.exe -ErrorAction SilentlyContinue) {
        & ubuntu.exe install --root
    }
    else {
        Write-Host "[info] Initializing '$Distro' cleanly as root..." -ForegroundColor Yellow
        & $script:WslExe -d $Distro -u root -- echo "WSL_DISTRO_READY"
    }
}

Write-Host "[3/5] Checking dbus-x11, libsecret-1-0, gnome-keyring, and curl inside '$Distro'..." -ForegroundColor Cyan
$rootSetupScript = @'
set -e
if ! command -v dbus-launch >/dev/null 2>&1 || ! command -v gnome-keyring-daemon >/dev/null 2>&1 || ! command -v curl >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -y
  apt-get install -y curl ca-certificates dbus-x11 libsecret-1-0 gnome-keyring
fi
'@
Invoke-WslBash -DistroName $Distro -UserName 'root' -ScriptText $rootSetupScript

Write-Host "[4/5] Provisioning Linux users ($($Users -join ', ')) with isolated gnome-keyring + agy CLI..." -ForegroundColor Cyan
foreach ($user in $Users) {
    $createUserScript = @"
set -e
if ! id -u '$user' >/dev/null 2>&1; then
  useradd -m -s /bin/bash '$user'
  passwd -l '$user' >/dev/null 2>&1 || true
fi
"@
    Invoke-WslBash -DistroName $Distro -UserName 'root' -ScriptText $createUserScript

    $installerSha256 = if (-not [string]::IsNullOrWhiteSpace($env:AGY_CLI_INSTALLER_SHA256)) { $env:AGY_CLI_INSTALLER_SHA256.Trim().ToLowerInvariant() } else { '' }
    $userSetupScript = @'
set -e
umask 077
export PATH="$HOME/.local/bin:$PATH"
if [ ! -x "$HOME/.local/bin/agy" ] && ! command -v agy >/dev/null 2>&1; then
  inst_dir="$HOME/.cache/agy-mcp"
  mkdir -p "$inst_dir" && chmod 700 "$inst_dir"
  tmp_inst=$(mktemp "$inst_dir/install-XXXXXX.sh")
  chmod 700 "$tmp_inst"
  curl -fsSL -o "$tmp_inst" https://antigravity.google/cli/install.sh
  expected_sha="__AGY_INSTALLER_SHA256__"
  if [ -n "$expected_sha" ]; then
    printf '%s  %s\n' "$expected_sha" "$tmp_inst" | sha256sum -c -
  fi
  bash "$tmp_inst"
  rm -f "$tmp_inst"
fi
mkdir -p "$HOME/.config" && chmod 700 "$HOME/.config"
if [ ! -f "$HOME/.config/agy-keyring.pass" ]; then
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 24 > "$HOME/.config/agy-keyring.pass"
  else
    head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$HOME/.config/agy-keyring.pass"
    printf '\n' >> "$HOME/.config/agy-keyring.pass"
  fi
  chmod 600 "$HOME/.config/agy-keyring.pass"
fi
if [ -f "$HOME/.bashrc" ] && grep -q 'agy-mcp keyring' "$HOME/.bashrc"; then
  true
else
  cat << 'EOF' >> "$HOME/.bashrc"

# >>> agy-mcp keyring >>>
export PATH="$HOME/.local/bin:$PATH"
if command -v dbus-launch >/dev/null 2>&1 && [ -z "$DBUS_SESSION_BUS_ADDRESS" ]; then
  eval "$(dbus-launch --sh-syntax)" >/dev/null 2>&1 || true
fi
if command -v gnome-keyring-daemon >/dev/null 2>&1; then
  if [ -r "$HOME/.config/agy-keyring.pass" ]; then
    eval "$(cat "$HOME/.config/agy-keyring.pass" | gnome-keyring-daemon --unlock 2>/dev/null)" >/dev/null 2>&1 || true
  else
    eval "$(printf '\n' | gnome-keyring-daemon --unlock 2>/dev/null)" >/dev/null 2>&1 || true
  fi
  eval "$(gnome-keyring-daemon --start --components=secrets 2>/dev/null)" >/dev/null 2>&1 || true
fi
# <<< agy-mcp keyring <<<
EOF
fi
'@
    $userSetupScript = $userSetupScript.Replace('__AGY_INSTALLER_SHA256__', $installerSha256)
    Invoke-WslBash -DistroName $Distro -UserName $user -ScriptText $userSetupScript
    Write-Host "[ok] Prepared WSL user '$user' (locked password, isolated 0600 keyring, agy CLI)." -ForegroundColor Green
}

if (-not $SkipEnvUpdate) {
    Write-Host '[5/5] Updating .env with AGY_PROFILE_COUNT, AGY_PROFILES, AGY_WSL_DISTRO, and AGY_ACCOUNT_PROFILES...' -ForegroundColor Cyan
    Update-PoolEnvSetting -RepoDir $RepoRoot -DistroName $Distro -WslUsers $Users -AllProfileNames $ProfileNames -IncludeCustomNames $usedCustomNames
}

$loginState = Show-PoolLoginStatus -DistroName $Distro -WslUsers $Users
Open-MissingAgyLoginWindows -DistroName $Distro -PrimaryNeedsLogin $loginState.PrimaryNeedsLogin -WslNeedsLogin $loginState.WslNeedsLogin
Write-Host ''
Write-Host 'Check anytime: .\scripts\setup-wsl-agy-users.ps1 -Status' -ForegroundColor DarkCyan
Write-Host 'Hardening tip: set `[automount]` `options = "metadata,umask=077"` in WSL `/etc/wsl.conf` so Windows files are not world-readable across Linux users.' -ForegroundColor DarkYellow
Write-Host 'If bridge is not running yet: .\start-bridge.ps1' -ForegroundColor Green
