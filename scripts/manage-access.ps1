<#
.SYNOPSIS
Manage Main Admin, restricted Gemini Web client folder ACLs, and view audit/exchange logs.

.EXAMPLE
.\scripts\manage-access.ps1 -List
.\scripts\manage-access.ps1 -SetAdmin client_main_admin -Label "Main Admin"
.\scripts\manage-access.ps1 -Assign -ClientId client_work -Folders "D:\projects\work;D:\projects\docs" -Account agy2 -Label "Work Gemini"
.\scripts\manage-access.ps1 -EnforceDefault
.\scripts\manage-access.ps1 -Logs -Tail 40
#>
[CmdletBinding()]
param(
  [switch]$List,
  [switch]$Assign,
  [string]$ClientId,
  [string]$Folders,
  [string]$AllowedAccounts,
  [string]$Account,
  [string]$Label,
  [string]$Email,
  [string]$SetAdmin,
  [string]$Remove,
  [ValidateSet('open', 'first_admin_restrict_others', 'deny_unassigned')]
  [string]$DefaultPolicy,
  [switch]$EnforceDefault,
  [switch]$Logs,
  [int]$Tail = 40,
  [ValidateSet('both', 'audit', 'exchanges')]
  [string]$LogType = 'both'
)

$ErrorActionPreference = 'Stop'

$RepoRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'resolve-config.ps1')
$ResolvedConfig = Get-AgyResolvedConfig -RepoRoot $RepoRoot
$DataDir = [string]$ResolvedConfig.dataDir
$LogsDir = [string]$ResolvedConfig.auditLogDir
$DefaultPolicyMode = if ($ResolvedConfig.defaultPolicy) { [string]$ResolvedConfig.defaultPolicy } else { 'first_admin_restrict_others' }
$PolicyPath = if ($ResolvedConfig.accessPolicyPath) { [string]$ResolvedConfig.accessPolicyPath } else { Join-Path $DataDir 'access-policy.json' }

function Ensure-Directory([string]$DirPath) {
  if (-not (Test-Path -LiteralPath $DirPath)) {
    New-Item -ItemType Directory -Path $DirPath -Force | Out-Null
  }
}

function Load-PolicyStore {
  if (-not (Test-Path -LiteralPath $PolicyPath)) {
    return [ordered]@{
      defaultPolicy = $DefaultPolicyMode
      clients = [ordered]@{}
    }
  }
  $rawText = Get-Content -LiteralPath $PolicyPath -Raw -Encoding UTF8
  if ([string]::IsNullOrWhiteSpace($rawText)) {
    return [ordered]@{
      defaultPolicy = $DefaultPolicyMode
      clients = [ordered]@{}
    }
  }
  $parsed = $rawText | ConvertFrom-Json
  $mode = if ($parsed.defaultPolicy) { [string]$parsed.defaultPolicy } else { $DefaultPolicyMode }
  $clients = [ordered]@{}
  if ($parsed.clients) {
    foreach ($prop in $parsed.clients.PSObject.Properties) {
      $val = $prop.Value
      $foldersList = New-Object System.Collections.Generic.List[string]
      if ($val.allowedFolders) {
        foreach ($f in $val.allowedFolders) {
          if (-not [string]::IsNullOrWhiteSpace([string]$f)) {
            $foldersList.Add([string]$f)
          }
        }
      }
      $entry = [ordered]@{
        clientId = if ($val.clientId) { [string]$val.clientId } else { [string]$prop.Name }
        role = if ($val.role -eq 'admin') { 'admin' } else { 'restricted' }
        allowedFolders = $foldersList.ToArray()
        createdAt = if ($val.createdAt) { [string]$val.createdAt } else { (Get-Date).ToUniversalTime().ToString('o') }
        updatedAt = if ($val.updatedAt) { [string]$val.updatedAt } else { (Get-Date).ToUniversalTime().ToString('o') }
      }
      if ($val.label) { $entry['label'] = [string]$val.label }
      if ($val.email) { $entry['email'] = [string]$val.email }
      $allowedAcctList = New-Object System.Collections.Generic.List[string]
      if ($val.allowedAccounts) {
        foreach ($a in $val.allowedAccounts) {
          if (-not [string]::IsNullOrWhiteSpace([string]$a)) {
            $allowedAcctList.Add(([string]$a).Trim().ToLowerInvariant())
          }
        }
      }
      if ($allowedAcctList.Count -gt 0) { $entry['allowedAccounts'] = $allowedAcctList.ToArray() }
      if ($val.assignedAccount) { $entry['assignedAccount'] = ([string]$val.assignedAccount).ToLowerInvariant() }
      $clients[$prop.Name] = $entry
    }
  }
  return [ordered]@{
    defaultPolicy = $mode
    clients = $clients
  }
}

function Save-PolicyStore($Store) {
  Ensure-Directory $DataDir
  $tmpPath = "$PolicyPath.tmp.$PID"
  $json = $Store | ConvertTo-Json -Depth 10
  $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
  [System.IO.File]::WriteAllText($tmpPath, "$json`n", $utf8NoBom)
  Move-Item -LiteralPath $tmpPath -Destination $PolicyPath -Force
  try {
    $sid = ([System.Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
    & icacls.exe $PolicyPath /inheritance:r /grant:r "*${sid}:F" 2>&1 | Out-Null
  } catch {}
}

function Write-ExchangeAudit([string]$Action, [string]$Outcome, [string]$TargetClient, [string]$TargetAccount) {
  Ensure-Directory $LogsDir
  $now = (Get-Date).ToUniversalTime()
  $stamp = $now.ToString('yyyy-MM-dd')
  $file = Join-Path $LogsDir "exchanges-$stamp.jsonl"
  $entry = [ordered]@{
    timestamp = $now.ToString('o')
    direction = 'access_control'
    status = 'ok'
    clientRole = 'admin'
    tool = 'manage-access.ps1'
    action = $Action
    outcome = $Outcome
  }
  if ($TargetAccount) { $entry['account'] = $TargetAccount }
  if ($TargetClient) { $entry['clientId'] = $TargetClient }
  $line = ($entry | ConvertTo-Json -Compress -Depth 6)
  $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
  [System.IO.File]::AppendAllText($file, "$line`n", $utf8NoBom)
}

function Parse-FolderList([string]$RawFolders) {
  if ([string]::IsNullOrWhiteSpace($RawFolders)) {
    return @()
  }
  $homeDir = $env:USERPROFILE
  $localAppData = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $homeDir 'AppData\Local' }
  $roamingAppData = if ($env:APPDATA) { $env:APPDATA } else { Join-Path $homeDir 'AppData\Roaming' }
  $sysRoot = if ($env:SystemRoot) { $env:SystemRoot } else { 'C:\Windows' }
  $pf = if ($env:ProgramFiles) { $env:ProgramFiles } else { 'C:\Program Files' }
  $pf86 = if (${env:ProgramFiles(x86)}) { ${env:ProgramFiles(x86)} } else { 'C:\Program Files (x86)' }

  $blockedPrefixes = @(
    $sysRoot,
    'C:\Windows',
    $pf,
    $pf86,
    $DataDir,
    $LogsDir,
    $RepoRoot,
    (Join-Path $homeDir '.gemini'),
    (Join-Path $homeDir '.ssh'),
    (Join-Path $homeDir '.aws'),
    (Join-Path $homeDir '.azure'),
    (Join-Path $homeDir '.gnupg'),
    (Join-Path $homeDir '.kube'),
    (Join-Path $homeDir '.docker'),
    (Join-Path $roamingAppData 'Antigravity'),
    (Join-Path $localAppData 'Antigravity'),
    (Join-Path $roamingAppData 'gcloud'),
    (Join-Path $localAppData 'Google\Chrome\User Data'),
    (Join-Path $localAppData 'Microsoft\Edge\User Data'),
    (Join-Path $roamingAppData 'Microsoft\Credentials'),
    (Join-Path $roamingAppData 'Microsoft\Protect'),
    (Join-Path $roamingAppData 'Microsoft\Vault')
  ) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object {
    ([System.IO.Path]::GetFullPath($_)).TrimEnd('\').ToLowerInvariant()
  }

  $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
  $out = New-Object System.Collections.Generic.List[string]
  foreach ($part in ($RawFolders -split '[;\r\n,]+')) {
    $trimmed = $part.Trim()
    if (-not $trimmed) { continue }
    if ($trimmed.StartsWith('\\') -or $trimmed.StartsWith('//')) {
      throw "Blocked UNC/device folder path '$trimmed': only local drive paths are allowed."
    }
    $full = [System.IO.Path]::GetFullPath($trimmed).TrimEnd('\')
    if (-not ($full -match '^[A-Za-z]:')) {
      throw "Folder path '$trimmed' must resolve to a local drive path."
    }
    $lowerFull = $full.ToLowerInvariant()
    foreach ($prefix in $blockedPrefixes) {
      if ($lowerFull -eq $prefix -or $lowerFull.StartsWith("$prefix\")) {
        throw "Blocked protected OS, credential, or bridge path '$full' (matched '$prefix')."
      }
    }
    if ($lowerFull -match '\\\.env(?:\.[^\\]+)?$' -or $lowerFull -match '\\user data\\') {
      throw "Blocked sensitive credential path '$full'."
    }
    if ($full -match '^[A-Za-z]:$') { $full = "$full\" }
    if ($seen.Add($full)) {
      $out.Add($full)
    }
  }
  return $out.ToArray()
}

function Parse-AccountList([string]$RawAccounts) {
  if ([string]::IsNullOrWhiteSpace($RawAccounts)) {
    return @()
  }
  $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
  $out = New-Object System.Collections.Generic.List[string]
  foreach ($part in ($RawAccounts -split '[;\r\n,]+')) {
    $clean = $part.Trim().ToLowerInvariant()
    if (-not $clean -or $clean -eq 'auto') { continue }
    if ($seen.Add($clean)) {
      $out.Add($clean)
    }
  }
  return $out.ToArray()
}

$didMutate = $false
$store = Load-PolicyStore

if ($EnforceDefault) {
  $store.defaultPolicy = 'first_admin_restrict_others'
  Save-PolicyStore $store
  Write-ExchangeAudit 'set_mode' 'defaultPolicy=first_admin_restrict_others' '' ''
  Write-Host "[ok] Updated defaultPolicy -> first_admin_restrict_others ($PolicyPath)" -ForegroundColor Green
  $didMutate = $true
}

if ($DefaultPolicy) {
  $store.defaultPolicy = $DefaultPolicy
  Save-PolicyStore $store
  Write-ExchangeAudit 'set_mode' "defaultPolicy=$DefaultPolicy" '' ''
  Write-Host "[ok] Updated defaultPolicy -> $DefaultPolicy ($PolicyPath)" -ForegroundColor Green
  $didMutate = $true
}

if ($SetAdmin) {
  $id = $SetAdmin.Trim()
  $nowIso = (Get-Date).ToUniversalTime().ToString('o')
  $existing = if ($store.clients.Contains($id)) { $store.clients[$id] } else { $null }
  $parsedFolders = if ($Folders) { Parse-FolderList $Folders } elseif ($existing) { $existing.allowedFolders } else { @() }
  $rule = [ordered]@{
    clientId = $id
    role = 'admin'
    allowedFolders = $parsedFolders
    createdAt = if ($existing) { $existing.createdAt } else { $nowIso }
    updatedAt = $nowIso
  }
  if ($Label) { $rule['label'] = $Label.Trim() } elseif ($existing -and $existing['label']) { $rule['label'] = $existing['label'] } else { $rule['label'] = 'Main Admin' }
  if ($Email) { $rule['email'] = $Email.Trim() } elseif ($existing -and $existing['email']) { $rule['email'] = $existing['email'] }
  if ($Account) { $rule['assignedAccount'] = $Account.Trim().ToLowerInvariant() } elseif ($existing -and $existing['assignedAccount']) { $rule['assignedAccount'] = $existing['assignedAccount'] }
  $store.clients[$id] = $rule
  if ($store.defaultPolicy -eq 'open') {
    $store.defaultPolicy = 'first_admin_restrict_others'
  }
  Save-PolicyStore $store
  Write-ExchangeAudit 'set_admin' "client=$id role=admin" $id $Account
  Write-Host "[ok] Promoted '$id' to Main Admin (defaultPolicy=$($store.defaultPolicy))" -ForegroundColor Green
  $didMutate = $true
}

if ($Assign) {
  if ([string]::IsNullOrWhiteSpace($ClientId)) {
    throw "-Assign requires -ClientId <client_id>"
  }
  if ([string]::IsNullOrWhiteSpace($Folders)) {
    throw "-Assign requires -Folders '<path1>;<path2>'"
  }
  $id = $ClientId.Trim()
  $folderArr = Parse-FolderList $Folders
  if ($folderArr.Count -eq 0) {
    throw "No valid folder paths parsed from -Folders."
  }
  $nowIso = (Get-Date).ToUniversalTime().ToString('o')
  $existing = if ($store.clients.Contains($id)) { $store.clients[$id] } else { $null }
  $rule = [ordered]@{
    clientId = $id
    role = if ($existing -and $existing.role -eq 'admin') { 'admin' } else { 'restricted' }
    allowedFolders = $folderArr
    createdAt = if ($existing) { $existing.createdAt } else { $nowIso }
    updatedAt = $nowIso
  }
  if ($Label) { $rule['label'] = $Label.Trim() } elseif ($existing -and $existing['label']) { $rule['label'] = $existing['label'] }
  if ($Email) { $rule['email'] = $Email.Trim() } elseif ($existing -and $existing['email']) { $rule['email'] = $existing['email'] }
  $acctArr = if ($AllowedAccounts) { Parse-AccountList $AllowedAccounts } elseif ($existing -and $existing['allowedAccounts']) { $existing['allowedAccounts'] } else { @() }
  if ($acctArr.Count -gt 0) { $rule['allowedAccounts'] = $acctArr }
  if ($Account) { $rule['assignedAccount'] = $Account.Trim().ToLowerInvariant() } elseif ($existing -and $existing['assignedAccount']) { $rule['assignedAccount'] = $existing['assignedAccount'] }
  $store.clients[$id] = $rule
  Save-PolicyStore $store
  Write-ExchangeAudit 'assign_folders' "client=$id folders=$($folderArr -join ';')" $id $Account
  Write-Host "[ok] Assigned folders for '$id' ($($rule.role)): $($folderArr -join ', ')" -ForegroundColor Green
  $didMutate = $true
}

if ($Remove) {
  $id = $Remove.Trim()
  if (-not $store.clients.Contains($id)) {
    throw "Client '$id' not found in $PolicyPath"
  }
  $store.clients.Remove($id)
  Save-PolicyStore $store
  Write-ExchangeAudit 'remove_client' "removed=$id" $id ''
  Write-Host "[ok] Removed client '$id' from access policy" -ForegroundColor Yellow
  $didMutate = $true
}

if ($Logs) {
  Write-Host "`n=== AGY MCP Access & Exchange Logs ($LogsDir) ===" -ForegroundColor Cyan
  $prefixes = switch ($LogType) {
    'audit' { @('audit') }
    'exchanges' { @('exchanges') }
    default { @('exchanges', 'audit') }
  }
  foreach ($prefix in $prefixes) {
    Write-Host "`n--- Recent $prefix entries (tail $Tail) ---" -ForegroundColor Yellow
    if (-not (Test-Path -LiteralPath $LogsDir)) {
      Write-Host "  (logs directory does not exist yet)"
      continue
    }
    $files = Get-ChildItem -LiteralPath $LogsDir -Filter "$prefix-*.jsonl" -File -ErrorAction SilentlyContinue |
      Sort-Object Name -Descending
    if (-not $files -or $files.Count -eq 0) {
      Write-Host "  (no $prefix-*.jsonl files found yet)"
      continue
    }
    $lines = Get-Content -LiteralPath $files[0].FullName -Tail $Tail -Encoding UTF8
    foreach ($line in $lines) {
      if ([string]::IsNullOrWhiteSpace($line)) { continue }
      try {
        $obj = $line | ConvertFrom-Json
        $who = if ($obj.clientLabel) { "$($obj.clientId) ($($obj.clientLabel)/$($obj.clientRole))" } elseif ($obj.clientId) { "$($obj.clientId) ($($obj.clientRole))" } else { "local" }
        $acct = if ($obj.account) { " [$($obj.account)]" } else { "" }
        $detail = if ($obj.message) { " msg=""$($obj.message)""" } elseif ($obj.error) { " err=""$($obj.error)""" } elseif ($obj.outcome) { " -> $($obj.outcome)" } elseif ($obj.action) { " ($($obj.action))" } else { "" }
        Write-Host "  [$($obj.timestamp)] $($obj.status.ToUpper()) $who$acct :: $($obj.tool)$detail"
      } catch {
        Write-Host "  $line"
      }
    }
  }
  exit 0
}

if ($List -or -not $didMutate) {
  Write-Host "`n=== Antigravity MCP Client Access Policy ===" -ForegroundColor Cyan
  Write-Host "Policy file    : $PolicyPath"
  Write-Host "Default policy : $($store.defaultPolicy)"
  if ($store.clients.Count -eq 0) {
    Write-Host "Clients        : (none configured yet; first admin via OAuth consent or -SetAdmin enables strict isolation)"
  } else {
    Write-Host ""
    foreach ($key in $store.clients.Keys) {
      $c = $store.clients[$key]
      $labelTxt = if ($c.Contains('label')) { " [$($c['label'])]" } else { "" }
      $acctTxt = if ($c.Contains('assignedAccount')) { " account=$($c['assignedAccount'])" } else { "" }
      $allowedAcctsTxt = if ($c.Contains('allowedAccounts') -and $c['allowedAccounts'].Count -gt 0) { " allowedAccounts=$($c['allowedAccounts'] -join ',')" } else { "" }
      $foldersTxt = if ($c.allowedFolders -and $c.allowedFolders.Count -gt 0) { $c.allowedFolders -join '; ' } elseif ($c.role -eq 'admin') { '<ALL ALLOWED WORKSPACES>' } else { '<NONE ASSIGNED - BLOCKED>' }
      Write-Host ("  - {0}{1} : role={2}{3}{4} | folders={5}" -f $c.clientId, $labelTxt, $c.role, $acctTxt, $allowedAcctsTxt, $foldersTxt)
    }
  }

  if (Test-Path -LiteralPath $LogsDir) {
    $auditFiles = Get-ChildItem -LiteralPath $LogsDir -Filter 'audit-*.jsonl' -File -ErrorAction SilentlyContinue |
      Sort-Object Name -Descending
    if ($auditFiles -and $auditFiles.Count -gt 0) {
      $recentClients = New-Object 'System.Collections.Generic.Dictionary[string, string]'
      foreach ($line in (Get-Content -LiteralPath $auditFiles[0].FullName -Tail 200 -Encoding UTF8)) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        try {
          $row = $line | ConvertFrom-Json
          if ($row.clientId -and -not $recentClients.ContainsKey([string]$row.clientId)) {
            $recentClients[[string]$row.clientId] = "$($row.clientRole) @ $($row.timestamp)"
          }
        } catch {}
      }
      if ($recentClients.Count -gt 0) {
        Write-Host "`nRecent OAuth client_ids seen in today's audit log:" -ForegroundColor DarkCyan
        foreach ($kv in $recentClients.GetEnumerator()) {
          Write-Host "  * $($kv.Key) ($($kv.Value))"
        }
      }
    }
  }
}
