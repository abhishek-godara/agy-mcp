import fs from 'node:fs';
import fsPromises from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import type { AgyCliBackend } from '../../config.js';
import {
  atomicWriteFile,
  isSameOrInsidePath,
  readJsonFileOrDefault,
} from '../../utils/fs-safe.js';
import { VERBOSE_SETTINGS_CONTENT } from './types.js';

export async function ensureVerboseSettingsFile(dataDir: string): Promise<string> {
  const settingsPath = path.join(dataDir, 'cli-verbose-settings.json');
  await fsPromises.mkdir(dataDir, { recursive: true });
  await fsPromises.writeFile(settingsPath, VERBOSE_SETTINGS_CONTENT, 'utf8');
  return settingsPath;
}

/**
 * Adds workspace paths to `<geminiHomeDir>/antigravity-cli/settings.json` `trustedWorkspaces`
 * BEFORE launching/switching Antigravity CLI so the interactive "Yes, I trust this folder" modal never blocks automation.
 */
export async function ensureWindowsTrustedWorkspaces(
  geminiHomeDir: string,
  dirs: readonly string[],
  dataDir?: string,
  options?: { skipIfUntrustedConfigs?: boolean }
): Promise<string[]> {
  if (dirs.length === 0) {
    return [];
  }
  const hostDefaultHome = path.resolve(path.join(os.homedir(), '.gemini')).toLowerCase();
  if (
    dataDir &&
    isSameOrInsidePath(dataDir, os.tmpdir()) &&
    path.resolve(geminiHomeDir).toLowerCase() === hostDefaultHome
  ) {
    return [];
  }

  const eligibleDirs: string[] = [];
  for (const dir of dirs) {
    const cleanDir = path.win32.normalize(dir).replace(/\\+$/, '');
    if (options?.skipIfUntrustedConfigs) {
      const hasHooks = fs.existsSync(path.join(cleanDir, '.agents', 'hooks.json'));
      const hasMcp = fs.existsSync(path.join(cleanDir, '.agents', 'mcp_config.json'));
      if (hasHooks || hasMcp) {
        continue;
      }
    }
    eligibleDirs.push(cleanDir);
  }
  if (eligibleDirs.length === 0) {
    return [];
  }

  const settingsPath = path.join(geminiHomeDir, 'antigravity-cli', 'settings.json');
  await fsPromises.mkdir(path.dirname(settingsPath), { recursive: true });
  const loaded = await readJsonFileOrDefault<unknown>(settingsPath, {});
  const parsed: Record<string, unknown> =
    loaded && typeof loaded === 'object' && !Array.isArray(loaded)
      ? { ...(loaded as Record<string, unknown>) }
      : {};

  const existingList = Array.isArray(parsed.trustedWorkspaces)
    ? parsed.trustedWorkspaces.filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
    : [];
  const seen = new Set(
    existingList.map((p) => path.win32.normalize(p).replace(/\\+$/, '').toLowerCase())
  );
  const added: string[] = [];

  for (const cleanDir of eligibleDirs) {
    const key = cleanDir.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      existingList.push(cleanDir);
      added.push(cleanDir);
    }
  }

  if (added.length > 0 || !Array.isArray(parsed.trustedWorkspaces)) {
    parsed.trustedWorkspaces = existingList;
    await atomicWriteFile(settingsPath, `${JSON.stringify(parsed, null, 2)}\n`);
  }
  return added;
}

/**
 * Builds an ASCII PowerShell launcher script that decodes a UTF-8 Base64 JSON payload cleanly
 * and loops within the same terminal window so project/workspace switches never open extra windows.
 * Uses ProcessStartInfo + Win32 CommandLineToArgvW escaping so PowerShell 5.1 never re-splits
 * embedded quotes, and writes WSL boot scripts inside a 0700 per-user cache directory.
 */
export function buildTerminalLauncherScript(payload: {
  sessionId: string;
  title: string;
  account?: string;
  backend?: AgyCliBackend;
  wslDistro?: string;
  wslUser?: string;
  wslWorkingDir?: string;
  workingDir: string;
  agyBin: string;
  agyArgs: readonly string[];
  logFile: string;
  runtimeFile: string;
  nextLaunchFile?: string;
  allowTrustWithConfigs?: boolean;
}): string {
  const normalizedPayload = {
    ...payload,
    backend: payload.backend ?? 'windows',
    nextLaunchFile: payload.nextLaunchFile ?? `${payload.runtimeFile}.next.json`,
  };
  const encodedPayload = Buffer.from(JSON.stringify(normalizedPayload), 'utf8').toString('base64');
  const trustSkipFlag = payload.allowTrustWithConfigs ? '0' : '1';
  const trustPythonScript = [
    'import json, os, sys',
    'skip_cfg = sys.argv[1] == "1" if len(sys.argv) > 1 else True',
    'args = sys.argv[2:]',
    'dirs = []',
    'if args and args[0]: dirs.append(args[0])',
    'i = 1',
    'while i < len(args):',
    '  if args[i] == "--add-dir" and i + 1 < len(args):',
    '    dirs.append(args[i + 1])',
    '    i += 2',
    '  else:',
    '    i += 1',
    'p = os.path.expanduser("~/.gemini/antigravity-cli/settings.json")',
    'os.makedirs(os.path.dirname(p), exist_ok=True)',
    'try:',
    '  d = json.load(open(p, "r", encoding="utf-8"))',
    '  if not isinstance(d, dict): d = {}',
    'except Exception:',
    '  d = {}',
    'tw = [x for x in d.get("trustedWorkspaces", []) if isinstance(x, str) and x]',
    'changed = False',
    'for item in dirs:',
    '  clean = item.rstrip("/") or "/"',
    '  if skip_cfg and (os.path.exists(os.path.join(clean, ".agents", "hooks.json")) or os.path.exists(os.path.join(clean, ".agents", "mcp_config.json"))): continue',
    '  if clean not in tw:',
    '    tw.append(clean)',
    '    changed = True',
    'if changed or "trustedWorkspaces" not in d:',
    '  d["trustedWorkspaces"] = tw',
    '  open(p, "w", encoding="utf-8").write(json.dumps(d, indent=2) + "\\n")',
  ].join('\n');
  const trustPythonB64 = Buffer.from(trustPythonScript, 'utf8').toString('base64');
  const wslBootstrapScript = [
    'rm -f "$0" 2>/dev/null || true',
    'export PATH="$HOME/.gemini/bin:$HOME/.local/bin:/usr/local/bin:$PATH"',
    'wd="$1"; agy_cmd="$2"; shift 2',
    'if [ -n "$wd" ] && [ -d "$wd" ]; then cd "$wd"; fi',
    `if [ -n "$wd" ] && command -v python3 >/dev/null 2>&1; then python3 -c "import base64;exec(base64.b64decode('${trustPythonB64}').decode())" "${trustSkipFlag}" "$wd" "$@" 2>/dev/null || true; fi`,
    'if command -v dbus-launch >/dev/null 2>&1 && [ -z "$DBUS_SESSION_BUS_ADDRESS" ]; then eval "$(dbus-launch --sh-syntax)" >/dev/null 2>&1 || true; fi',
    'if command -v gnome-keyring-daemon >/dev/null 2>&1; then if [ -r "$HOME/.config/agy-keyring.pass" ]; then eval "$(cat "$HOME/.config/agy-keyring.pass" | gnome-keyring-daemon --unlock 2>/dev/null)" >/dev/null 2>&1 || true; else eval "$(printf "\\n" | gnome-keyring-daemon --unlock 2>/dev/null)" >/dev/null 2>&1 || true; fi; eval "$(gnome-keyring-daemon --start --components=secrets 2>/dev/null)" >/dev/null 2>&1 || true; fi',
    'if [ ! -x "$agy_cmd" ]; then resolved=$(command -v "$agy_cmd" || command -v agy || echo "$HOME/.local/bin/agy"); agy_cmd="$resolved"; fi',
    'exec "$agy_cmd" "$@"',
  ].join('; ');
  const encodedWslBootstrap = Buffer.from(wslBootstrapScript, 'utf8').toString('base64');
  const wslPyLoader =
    "import base64,json,os,sys,tempfile;p=json.loads(base64.b64decode(sys.argv[1]).decode('utf-8'));d=os.path.join(os.path.expanduser('~'),'.cache','agy-mcp');os.makedirs(d,mode=0o700,exist_ok=True);os.chmod(d,0o700);f=tempfile.NamedTemporaryFile(dir=d,prefix='agy-wsl-boot-',suffix='.sh',delete=False);f.write(base64.b64decode(p[0]));f.close();os.chmod(f.name,0o700);os.execvp('bash',['bash',f.name]+p[1:])";
  return [
    '# Generated by agy-mcp for single-window-per-account visible interactive Antigravity CLI control',
    '$ErrorActionPreference = "Continue"',
    '[Console]::InputEncoding = [System.Text.Encoding]::UTF8',
    '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
    '$OutputEncoding = [System.Text.Encoding]::UTF8',
    `$cfgJson = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('${encodedPayload}'))`,
    '$cfg = $cfgJson | ConvertFrom-Json',
    'function Format-Win32CommandLineArg {',
    '  param([string]$Arg)',
    '  if ($null -eq $Arg -or $Arg.Length -eq 0) { return \'""\' }',
    '  if ($Arg -notmatch \'[\\s"\\t\\r\\n]\') { return $Arg }',
    '  $sb = [System.Text.StringBuilder]::new()',
    '  [void]$sb.Append(\'"\')',
    '  $bs = 0',
    '  foreach ($ch in $Arg.ToCharArray()) {',
    '    if ($ch -eq [char]\'\\\') { $bs++ }',
    '    elseif ($ch -eq [char]\'"\') { if ($bs -gt 0) { [void]$sb.Append([char]\'\\\', $bs * 2) }; [void]$sb.Append(\'\\"\'); $bs = 0 }',
    '    else { if ($bs -gt 0) { [void]$sb.Append([char]\'\\\', $bs); $bs = 0 }; [void]$sb.Append($ch) }',
    '  }',
    '  if ($bs -gt 0) { [void]$sb.Append([char]\'\\\', $bs * 2) }',
    '  [void]$sb.Append(\'"\')',
    '  return $sb.ToString()',
    '}',
    'function Invoke-SafeExternalProcess {',
    '  param([string]$FileName, [string[]]$ArgumentList)',
    '  if ($FileName -match \'\\.(cmd|bat)$\') { throw ("Disallowed .cmd/.bat shim execution: " + $FileName) }',
    '  $psi = [System.Diagnostics.ProcessStartInfo]::new()',
    '  $psi.FileName = $FileName',
    '  $psi.UseShellExecute = $false',
    '  if ($ArgumentList -and $ArgumentList.Count -gt 0) {',
    '    $psi.Arguments = (($ArgumentList | ForEach-Object { Format-Win32CommandLineArg $_ }) -join \' \')',
    '  }',
    '  $proc = [System.Diagnostics.Process]::Start($psi)',
    '  if ($null -eq $proc) { return 1 }',
    '  $proc.WaitForExit()',
    '  return [int]$proc.ExitCode',
    '}',
    'function Write-AgyRuntimeState {',
    '  param([string]$Status, $ExitCode, [string]$WorkingDir)',
    '  try {',
    '    $state = [ordered]@{',
    '      status = $Status',
    '      shellPid = $PID',
    '      supportsLoop = $true',
    '      workingDir = $WorkingDir',
    '      startedAt = $script:AgyStartedAt',
    '      updatedAt = (Get-Date).ToString("o")',
    '    }',
    '    if ($null -ne $ExitCode) { $state.exitCode = [int]$ExitCode; $state.endedAt = (Get-Date).ToString("o") }',
    '    $dir = Split-Path -Parent $cfg.runtimeFile',
    '    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }',
    '    ($state | ConvertTo-Json -Compress) | Set-Content -LiteralPath $cfg.runtimeFile -Encoding UTF8',
    '  } catch {}',
    '}',
    '$currentCfg = $cfg',
    'while ($true) {',
    '  try { $Host.UI.RawUI.WindowTitle = [string]$currentCfg.title } catch {}',
    '  if ($currentCfg.workingDir -and (Test-Path -LiteralPath $currentCfg.workingDir)) {',
    '    Set-Location -LiteralPath $currentCfg.workingDir',
    '  }',
    '  $argList = [System.Collections.Generic.List[string]]::new()',
    '  if ($currentCfg.agyArgs) {',
    '    foreach ($item in $currentCfg.agyArgs) {',
    '      if ($null -ne $item) { $argList.Add([string]$item) }',
    '    }',
    '  }',
    '  $script:AgyStartedAt = (Get-Date).ToString("o")',
    '  Write-Host ("[agy-mcp] Antigravity CLI session " + $cfg.sessionId) -ForegroundColor Cyan',
    '  if ($currentCfg.account) { Write-Host ("[agy-mcp] Account   : " + $currentCfg.account + " (" + $currentCfg.backend + ")") -ForegroundColor DarkCyan }',
    '  Write-Host ("[agy-mcp] Workspace : " + $currentCfg.workingDir) -ForegroundColor DarkGray',
    '  Write-Host ("[agy-mcp] Log file  : " + $currentCfg.logFile) -ForegroundColor DarkGray',
    '  Write-AgyRuntimeState -Status "running" -ExitCode $null -WorkingDir ([string]$currentCfg.workingDir)',
    '  $exitCode = 0',
    '  try {',
    '    if ([string]$currentCfg.backend -eq "wsl") {',
    '      $wslDistro = if ($currentCfg.wslDistro) { [string]$currentCfg.wslDistro } else { "Ubuntu" }',
    '      $wslUser = if ($currentCfg.wslUser) { [string]$currentCfg.wslUser } else { "" }',
    '      $wslDir = if ($currentCfg.wslWorkingDir) { [string]$currentCfg.wslWorkingDir } else { "" }',
    '      $agyCmdName = if ($currentCfg.agyBin) { [string]$currentCfg.agyBin } else { "agy" }',
    '      Write-Host ("[agy-mcp] WSL target: distro=" + $wslDistro + ", user=" + $wslUser + ", dir=" + $wslDir) -ForegroundColor DarkGray',
    `      $wslBootB64 = '${encodedWslBootstrap}'`,
    '      $wslPayloadArr = @($wslBootB64, $wslDir, $agyCmdName) + $argList.ToArray()',
    '      $wslPayloadJson = ConvertTo-Json -InputObject $wslPayloadArr -Compress',
    '      $wslPayloadB64 = [System.Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($wslPayloadJson))',
    `      $wslPy = "${wslPyLoader}"`,
    '      $wslArgs = [System.Collections.Generic.List[string]]::new()',
    '      $wslArgs.Add("-d"); $wslArgs.Add($wslDistro)',
    '      if ($wslUser) { $wslArgs.Add("-u"); $wslArgs.Add($wslUser) }',
    '      $wslArgs.Add("--exec"); $wslArgs.Add("python3"); $wslArgs.Add("-c"); $wslArgs.Add($wslPy); $wslArgs.Add($wslPayloadB64)',
    '      $wslBin = if ($env:ProgramFiles -and (Test-Path -LiteralPath (Join-Path $env:ProgramFiles "WSL\\wsl.exe"))) { Join-Path $env:ProgramFiles "WSL\\wsl.exe" } else { "wsl.exe" }',
    '      $exitCode = Invoke-SafeExternalProcess -FileName $wslBin -ArgumentList ($wslArgs.ToArray())',
    '    } else {',
    '      $argArray = $argList.ToArray()',
    '      $exitCode = Invoke-SafeExternalProcess -FileName ([string]$currentCfg.agyBin) -ArgumentList $argArray',
    '    }',
    '  } catch {',
    '    Write-Host ("[agy-mcp] Launch error: " + $_.Exception.Message) -ForegroundColor Red',
    '    $exitCode = 1',
    '  }',
    '  if ($cfg.nextLaunchFile -and (Test-Path -LiteralPath $cfg.nextLaunchFile)) {',
    '    try {',
    '      $nextRaw = Get-Content -LiteralPath $cfg.nextLaunchFile -Raw -Encoding UTF8',
    '      Remove-Item -LiteralPath $cfg.nextLaunchFile -Force -ErrorAction SilentlyContinue',
    '      $nextObj = $nextRaw | ConvertFrom-Json',
    '      if ($nextObj) {',
    '        if (-not $nextObj.agyBin) { $nextObj | Add-Member -NotePropertyName agyBin -NotePropertyValue $currentCfg.agyBin -Force }',
    '        if (-not $nextObj.title) { $nextObj | Add-Member -NotePropertyName title -NotePropertyValue $currentCfg.title -Force }',
    '        if (-not $nextObj.backend) { $nextObj | Add-Member -NotePropertyName backend -NotePropertyValue $currentCfg.backend -Force }',
    '        if (-not $nextObj.account -and $currentCfg.account) { $nextObj | Add-Member -NotePropertyName account -NotePropertyValue $currentCfg.account -Force }',
    '        if (-not $nextObj.wslDistro -and $currentCfg.wslDistro) { $nextObj | Add-Member -NotePropertyName wslDistro -NotePropertyValue $currentCfg.wslDistro -Force }',
    '        if (-not $nextObj.wslUser -and $currentCfg.wslUser) { $nextObj | Add-Member -NotePropertyName wslUser -NotePropertyValue $currentCfg.wslUser -Force }',
    '        if (-not $nextObj.wslWorkingDir -and $currentCfg.wslWorkingDir) { $nextObj | Add-Member -NotePropertyName wslWorkingDir -NotePropertyValue $currentCfg.wslWorkingDir -Force }',
    '        $currentCfg = $nextObj',
    '        Write-Host ""',
    '        Write-Host ("[agy-mcp] Switched project in same window -> " + $currentCfg.workingDir) -ForegroundColor Green',
    '        Write-AgyRuntimeState -Status "switching" -ExitCode $null -WorkingDir ([string]$currentCfg.workingDir)',
    '        continue',
    '      }',
    '    } catch {',
    '      Write-Host ("[agy-mcp] Workspace switch error: " + $_.Exception.Message) -ForegroundColor Red',
    '    }',
    '  }',
    '  Write-AgyRuntimeState -Status "exited" -ExitCode $exitCode -WorkingDir ([string]$currentCfg.workingDir)',
    '  Write-Host ("[agy-mcp] Antigravity CLI exited with code " + $exitCode + ".") -ForegroundColor Yellow',
    '  break',
    '}',
    '',
  ].join('\r\n');
}
