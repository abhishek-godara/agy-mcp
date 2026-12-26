import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import type { AppConfig, DesktopGatePolicy } from '../config.js';
import { errorResult, extractStructuredErrorDetails } from '../tools/tool-result.js';
import {
  isPathEqualOrUnder,
  normalizeWinPathForCompare,
  resolveCanonicalPath,
} from '../utils/fs-safe.js';
import { createLogger, redactSensitive } from '../utils/logger.js';
import {
  assertCallerIsAdmin,
  resolveCallerAccess,
  type CallerAccessContext,
} from './access-policy.js';
import { getCurrentToolExtra } from './caller-context.js';
import {
  appendAuditEntry,
  appendExchangeEntry,
  type AuditCategory,
} from './audit-log.js';
import {
  runWithDesktopGateLease,
  shouldGateDesktopTool,
  type DesktopGateController,
} from './desktop-gate.js';

const log = createLogger('guardrails');

export const BRIDGE_REPO_ROOT = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '..',
  '..'
);

export interface KillSwitchStatus {
  paused: boolean;
  reason?: string;
  updatedAt?: string;
  updatedBy?: string;
  stateFilePath: string;
  sentinelFilePath: string;
}

export interface CommandSafetyVerdict {
  allowed: boolean;
  requiresConfirm: boolean;
  reasons: string[];
  blockedReason?: string;
}

const KILL_SWITCH_JSON_NAME = 'kill-switch.json';
const PAUSE_SENTINEL_NAME = 'PAUSE_CONTROL';

function getKillSwitchPaths(config: Pick<AppConfig, 'dataDir'>): {
  stateFilePath: string;
  sentinelFilePath: string;
} {
  return {
    stateFilePath: path.join(config.dataDir, KILL_SWITCH_JSON_NAME),
    sentinelFilePath: path.join(config.dataDir, PAUSE_SENTINEL_NAME),
  };
}

export function getKillSwitchStatus(config: Pick<AppConfig, 'dataDir'>): KillSwitchStatus {
  const { stateFilePath, sentinelFilePath } = getKillSwitchPaths(config);
  const sentinelExists = fs.existsSync(sentinelFilePath);

  if (fs.existsSync(stateFilePath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(stateFilePath, 'utf8')) as {
        paused?: boolean;
        reason?: string;
        updatedAt?: string;
        updatedBy?: string;
      };
      const paused = sentinelExists || Boolean(parsed.paused);
      return {
        paused,
        reason:
          sentinelExists && !parsed.paused
            ? 'Paused via data/PAUSE_CONTROL sentinel file'
            : parsed.reason,
        updatedAt: parsed.updatedAt,
        updatedBy: parsed.updatedBy,
        stateFilePath,
        sentinelFilePath,
      };
    } catch {
      return {
        paused: true,
        reason: 'Kill-switch state file unreadable (failing closed)',
        stateFilePath,
        sentinelFilePath,
      };
    }
  }

  return {
    paused: sentinelExists,
    ...(sentinelExists ? { reason: 'Paused via data/PAUSE_CONTROL sentinel file' } : {}),
    stateFilePath,
    sentinelFilePath,
  };
}

export function setKillSwitchPaused(
  config: Pick<AppConfig, 'dataDir'>,
  paused: boolean,
  reason?: string,
  updatedBy = 'local'
): KillSwitchStatus {
  const { stateFilePath, sentinelFilePath } = getKillSwitchPaths(config);
  fs.mkdirSync(config.dataDir, { recursive: true });

  const statePayload = {
    paused,
    reason: reason ?? (paused ? 'Paused by operator kill switch' : 'Resumed by operator'),
    updatedAt: new Date().toISOString(),
    updatedBy,
  };
  fs.writeFileSync(stateFilePath, `${JSON.stringify(statePayload, null, 2)}\n`, 'utf8');

  if (paused) {
    fs.writeFileSync(
      sentinelFilePath,
      `Paused at ${statePayload.updatedAt}: ${statePayload.reason}\n`,
      'utf8'
    );
  } else if (fs.existsSync(sentinelFilePath)) {
    fs.rmSync(sentinelFilePath, { force: true });
  }

  return getKillSwitchStatus(config);
}

export function assertAutomationNotPaused(
  config: Pick<AppConfig, 'dataDir'>,
  actionLabel = 'automation'
): void {
  const status = getKillSwitchStatus(config);
  if (status.paused) {
    throw new Error(
      `Blocked ${actionLabel}: local Windows kill switch is PAUSED (${
        status.reason || 'paused'
      }). Resume locally with ".\\kill-switch.ps1 -Resume" or remove "${status.sentinelFilePath}".`
    );
  }
}

function normalizePathRuleEntry(p: string): string {
  try {
    return normalizeWinPathForCompare(resolveCanonicalPath(p));
  } catch {
    return normalizeWinPathForCompare(path.win32.resolve(p));
  }
}

export function isBridgeRepoProtectedPath(rawPath: string): boolean {
  const lower = normalizePathRuleEntry(rawPath);
  const bridgeLower = normalizePathRuleEntry(BRIDGE_REPO_ROOT);
  return isPathEqualOrUnder(lower, bridgeLower);
}

export function assertSafeBridgeFolderForRestricted(rawPath: string): void {
  if (isBridgeRepoProtectedPath(rawPath)) {
    throw new Error(
      `Access denied: bridge repository path "${rawPath}" cannot be accessed by restricted clients.`
    );
  }
}

function buildBlockedPathRules(
  config: Pick<AppConfig, 'dataDir' | 'osBlockedPaths'> & {
    auditLogDir?: string;
    geminiHomeDir?: string;
  }
): {
  prefixes: string[];
  protectedFiles: string[];
} {
  const homeDir = os.homedir();
  const localAppData = process.env.LOCALAPPDATA || path.win32.join(homeDir, 'AppData', 'Local');
  const roamingAppData = process.env.APPDATA || path.win32.join(homeDir, 'AppData', 'Roaming');
  const systemRoot = process.env.SystemRoot || 'C:\\Windows';
  const systemDrive = process.env.SystemDrive || 'C:';
  const programFiles = process.env.ProgramFiles || path.win32.join(systemDrive, 'Program Files');
  const programFilesX86 =
    process.env['ProgramFiles(x86)'] || path.win32.join(systemDrive, 'Program Files (x86)');

  const rawPrefixes = [
    systemRoot,
    'C:\\Windows',
    programFiles,
    programFilesX86,
    'C:\\Program Files',
    'C:\\Program Files (x86)',
    path.win32.join(systemDrive, 'Recovery'),
    path.win32.join(systemDrive, '$Recycle.Bin'),
    path.win32.join(systemDrive, 'System Volume Information'),
    path.win32.join(systemDrive, 'Boot'),
    path.win32.join(systemDrive, 'EFI'),
    // Bridge internal control, state, log, and compiled dist paths
    config.dataDir,
    config.auditLogDir ?? path.resolve(config.dataDir, '..', 'logs'),
    config.geminiHomeDir ?? path.win32.join(homeDir, '.gemini'),
    path.win32.join(homeDir, '.gemini'),
    path.win32.join(BRIDGE_REPO_ROOT, 'dist'),
    // Browser & desktop credential/profile secret stores
    path.win32.join(localAppData, 'Google', 'Chrome', 'User Data'),
    path.win32.join(localAppData, 'Microsoft', 'Edge', 'User Data'),
    path.win32.join(localAppData, 'BraveSoftware', 'Brave-Browser', 'User Data'),
    path.win32.join(localAppData, 'Vivaldi', 'User Data'),
    path.win32.join(roamingAppData, 'Opera Software'),
    path.win32.join(roamingAppData, 'Mozilla', 'Firefox', 'Profiles'),
    path.win32.join(roamingAppData, 'Antigravity'),
    path.win32.join(localAppData, 'Antigravity'),
    // Windows Credential Manager, DPAPI, Vault, Certificates
    path.win32.join(roamingAppData, 'Microsoft', 'Credentials'),
    path.win32.join(localAppData, 'Microsoft', 'Credentials'),
    path.win32.join(roamingAppData, 'Microsoft', 'Protect'),
    path.win32.join(roamingAppData, 'Microsoft', 'Vault'),
    path.win32.join(localAppData, 'Microsoft', 'Vault'),
    path.win32.join(roamingAppData, 'Microsoft', 'SystemCertificates'),
    // Developer/Cloud/SSH private key directories
    path.win32.join(homeDir, '.ssh'),
    path.win32.join(homeDir, '.aws'),
    path.win32.join(homeDir, '.azure'),
    path.win32.join(homeDir, '.gnupg'),
    path.win32.join(homeDir, '.kube'),
    path.win32.join(homeDir, '.docker'),
    path.win32.join(roamingAppData, 'gcloud'),
    ...(config.osBlockedPaths ?? []),
  ];

  const prefixes = Array.from(
    new Set(
      rawPrefixes
        .filter((p) => typeof p === 'string' && p.trim().length > 0)
        .map((p) => normalizePathRuleEntry(p))
    )
  );

  const bridgeEnvPath = path.resolve(config.dataDir, '..', '.env');
  const protectedFiles = [
    path.join(config.dataDir, 'oauth-store.json'),
    path.join(config.dataDir, 'oauth-approval-secret.txt'),
    path.join(config.dataDir, 'access-policy.json'),
    path.join(config.dataDir, 'kill-switch.json'),
    path.join(config.dataDir, 'PAUSE_CONTROL'),
    bridgeEnvPath,
    path.join(BRIDGE_REPO_ROOT, '.env'),
    path.win32.join(homeDir, '.git-credentials'),
    path.win32.join(homeDir, '.netrc'),
    path.win32.join(homeDir, '.npmrc'),
    path.win32.join(homeDir, '.pypirc'),
    path.win32.join(homeDir, '.pgpass'),
  ].map((p) => normalizePathRuleEntry(p));

  return { prefixes, protectedFiles };
}

/**
 * Resolves a local Windows path canonically and verifies it is not inside protected
 * OS directories (C:\Windows, Program Files), UNC/device namespaces, bridge internal state/logs,
 * or browser/key credential stores.
 */
export function assertSafeWindowsPath(
  rawPath: string,
  config: Pick<AppConfig, 'dataDir' | 'osBlockedPaths'> & {
    auditLogDir?: string;
    geminiHomeDir?: string;
  }
): string {
  const trimmed = rawPath.trim();
  if (!trimmed) {
    throw new Error('Path must not be empty');
  }
  if (trimmed.startsWith('\\\\') || trimmed.startsWith('//')) {
    throw new Error(`Disallowed network/device path "${rawPath}": only local drive paths are allowed`);
  }

  const canonical = resolveCanonicalPath(trimmed);
  if (!/^[A-Za-z]:\\/.test(canonical)) {
    throw new Error(`Path "${rawPath}" must resolve to a local drive path (e.g. D:\\...)`);
  }

  const lower = normalizeWinPathForCompare(canonical);
  const { prefixes, protectedFiles } = buildBlockedPathRules(config);

  for (const prefix of prefixes) {
    if (isPathEqualOrUnder(lower, prefix)) {
      throw new Error(
        `Blocked protected system or credential path "${canonical}" (matched blocked prefix "${prefix}").`
      );
    }
  }

  for (const protectedFile of protectedFiles) {
    if (lower === protectedFile) {
      throw new Error(`Blocked protected bridge security file "${canonical}".`);
    }
  }

  // Catch .env files (excluding .env.example), portable Chromium credential stores, and system folders anywhere on disk
  if (
    /\\\.env(?:\.(?!example$)[^\\]+)?$/i.test(lower) ||
    /\\user data\\(?:local state|[^\\]+\\(?:login data|cookies|web data|local state))(?:$|\\|-)/i.test(
      lower
    ) ||
    /\\windows\\system32(?:$|\\)/i.test(lower) ||
    /\\windows\\syswow64(?:$|\\)/i.test(lower)
  ) {
    throw new Error(`Blocked protected credential or Windows system path "${canonical}".`);
  }

  return canonical;
}

const HARD_BLOCKED_COMMAND_RULES: Array<{ pattern: RegExp; reason: string }> = [
  { pattern: /\b(format(?:\.com)?|diskpart|bcdedit|bootrec|mbr2gpt)\b/i, reason: 'Disk/bootloader partitioning commands are blocked' },
  { pattern: /\b(vssadmin\s+delete|wbadmin\s+delete)\b/i, reason: 'Shadow copy / backup deletion is blocked' },
  { pattern: /\breg(?:\.exe)?\s+(?:delete|import|restore)\s+(?:hklm|hkcr|hku|hkey_)/i, reason: 'Modifying system registry hives is blocked' },
  { pattern: /\b(set-mppreference|add-mppreference)\b.*disable/i, reason: 'Disabling Windows Defender is blocked' },
  { pattern: /\bnetsh\b.*\badvfirewall\b.*\b(off|disable)\b/i, reason: 'Disabling Windows Firewall is blocked' },
  { pattern: /\b(shutdown(?:\.exe)?|restart-computer|stop-computer)\b/i, reason: 'Host reboot/shutdown commands are blocked' },
  { pattern: /\b(mimikatz|sekurlsa|lsass)\b/i, reason: 'Credential dumping tools/targets are blocked' },
  { pattern: /(?:^|\s)-(?:e|en|ec|enc|encodedcommand)\b/i, reason: 'Encoded PowerShell payloads are blocked' },
  { pattern: /\b(?:frombase64string|invoke-expression|iex)\b|\|\s*iex\b/i, reason: 'Obfuscated or dynamic code execution (FromBase64String/iex) is blocked' },
  { pattern: /\b(cipher(?:\.exe)?)\s+\/w\b/i, reason: 'Free-space wiping is blocked' },
  {
    pattern: /(?:get-childitem|gci|dir|ls|get-item|get-content|gc|cat|type)\s+env:|\[(?:system\.)?environment\]::getenvironmentvariable|(?:\$|\b)env:(?:oauth|api|secret|token|key|pass)/i,
    reason: 'Direct environment secret enumeration is blocked',
  },
  {
    pattern: /([a-z]:\\+windows(?:\\+system32|\\+syswow64)?|program files(?: \(x86\))?|\\+user data\\+(?:local state|.*(?:login data|cookies|web data))|\\+\.ssh\\|\\+\.gemini(?:\\|$)|\\+oauth-store\.json|\\+oauth-approval-secret\.txt|\\+access-policy\.json|\\+kill-switch\.json|\\+pause_control|(?:\s|^|["'\\/])\.env(?:\.(?!example\b)[\w.-]+)?(?:["'\s]|$))/i,
    reason: 'Command references a protected Windows system, credential, or bridge security path',
  },
];

const DESTRUCTIVE_COMMAND_PATTERNS: Array<{ pattern: RegExp; label: string }> = [
  { pattern: /\b(rm|del|erase|rmdir|rd|remove-item|ri)\b/i, label: 'file/directory deletion' },
  { pattern: /\b(mv|move|move-item|mi|ren|rename-item|rni|clear-content|clc)\b/i, label: 'file move/rename/clear' },
  { pattern: /\b(set-content|sc|out-file|add-content)\b|>>?|2>/i, label: 'file output overwrite/redirection' },
  { pattern: /\b(stop-process|spps|taskkill(?:\.exe)?|kill)\b/i, label: 'process termination' },
  { pattern: /\b(stop-service|restart-service|set-service|net\s+stop|sc(?:\.exe)?\s+(?:stop|delete|config))\b/i, label: 'Windows service mutation' },
  { pattern: /\b(reg(?:\.exe)?|set-itemproperty|new-itemproperty|remove-itemproperty)\b/i, label: 'registry mutation' },
  { pattern: /\b(schtasks(?:\.exe)?|register-scheduledtask|unregister-scheduledtask)\b/i, label: 'scheduled task modification' },
  { pattern: /\b(winget\s+uninstall|msiexec(?:\.exe)?|choco\s+uninstall)\b/i, label: 'software install/uninstall' },
  { pattern: /\b(icacls|takeown|cacls)\b/i, label: 'ACL/ownership modification' },
  { pattern: /\bgit\s+(?:reset\s+--hard|clean\s+-[a-z]*f)/i, label: 'destructive git reset/clean' },
  { pattern: /\b(start-process|saps|invoke-webrequest|iwr|invoke-restmethod|irm|curl|wget|add-type)\b/i, label: 'process launch or network fetch' },
];

const SHELL_METACHAR_RE = /[;&|`$<>@{}\r\n]/;
const READ_ONLY_SINGLE_COMMANDS: RegExp[] = [
  /^get-date(?:\s+(?:-(?:format|uformat|displayhint|asutc)\b(?:\s+(?:"[^"]*"|'[^']*'|[\w.:/-]+))?))*$/i,
  /^get-location(?:\s+-[a-z]+)*$/i,
  /^pwd$/i,
  /^whoami(?:\s+\/[a-z]+)*$/i,
  /^hostname$/i,
  /^(?:get-childitem|gci)(?:\s+(?:-(?:path|literalpath|name|directory|file|force|depth)\b(?:\s+\d+)?|(?:"[^"]*"|'[^']*'|[a-z]:\\[^\s;|&`<>]*|[a-z0-9_.\-/\\:]+)))*$/i,
  /^(?:get-item|test-path)(?:\s+(?:-(?:path|literalpath|pathtype)\b|(?:"[^"]*"|'[^']*'|[a-z]:\\[^\s;|&`<>]*|[a-z0-9_.\-/\\:]+)))+$/i,
  /^(?:get-process|get-service|get-computerinfo)(?:\s+(?:-(?:name|id)\b|(?:"[^"]*"|'[^']*'|[a-z0-9_.-]+)))*$/i,
  /^git\s+(?:status|branch|log|diff|rev-parse)(?:\s+(?:-[a-z0-9-]+(?:\s+\d+)?|(?:"[^"]*"|'[^']*'|[a-z0-9_./:-]+)))*$/i,
  /^(?:node|npm|python|py)\s+--?version$/i,
  /^echo\s+[a-z0-9 _.-]+$/i,
];

function normalizeCommandForInspection(command: string): string {
  // Collapse PowerShell backticks and cmd carets outside normal drive slashes to thwart obfuscation.
  return command.replace(/[`^]/g, '').replace(/\s+/g, ' ').trim();
}

export function inspectShellCommand(command: string): CommandSafetyVerdict {
  const normalized = command.trim();
  if (!normalized) {
    return { allowed: false, requiresConfirm: false, reasons: [], blockedReason: 'Command must not be empty' };
  }

  const deobfuscated = normalizeCommandForInspection(normalized);
  for (const sample of [normalized, deobfuscated]) {
    for (const rule of HARD_BLOCKED_COMMAND_RULES) {
      if (rule.pattern.test(sample)) {
        return {
          allowed: false,
          requiresConfirm: false,
          reasons: [rule.reason],
          blockedReason: rule.reason,
        };
      }
    }
  }

  const reasons: string[] = [];
  for (const sample of [normalized, deobfuscated]) {
    for (const rule of DESTRUCTIVE_COMMAND_PATTERNS) {
      if (rule.pattern.test(sample) && !reasons.includes(rule.label)) {
        reasons.push(rule.label);
      }
    }
  }

  const isStrictReadOnly =
    !SHELL_METACHAR_RE.test(normalized) &&
    !/[()]/.test(normalized) &&
    READ_ONLY_SINGLE_COMMANDS.some((rx) => rx.test(normalized));

  if (!isStrictReadOnly && reasons.length === 0) {
    reasons.push('command outside strict unconfirmed read-only allowlist');
  }

  return {
    allowed: true,
    requiresConfirm: reasons.length > 0 || !isStrictReadOnly,
    reasons,
  };
}

const HARD_BLOCKED_KILL_PROCESSES = new Set([
  'system',
  'registry',
  'smss',
  'csrss',
  'wininit',
  'services',
  'lsass',
  'lsaiso',
  'winlogon',
  'fontdrvhost',
  'dwm',
  'svchost',
  'memory compression',
  'idle',
]);

export function assertSafeKillTarget(
  pid: number | undefined,
  processName: string | undefined
): void {
  if (pid !== undefined && pid === process.pid) {
    throw new Error('Refusing to terminate the active agy-mcp bridge process itself.');
  }
  if (processName) {
    const clean = processName.trim().toLowerCase().replace(/\.exe$/i, '');
    if (HARD_BLOCKED_KILL_PROCESSES.has(clean)) {
      throw new Error(
        `Refusing to terminate critical Windows system process "${processName}".`
      );
    }
  }
}

export interface AuditedToolContext {
  tool: string;
  category: AuditCategory;
  action?: string;
  target?: string;
  confirm?: boolean;
  mutating?: boolean;
  requireAdmin?: boolean;
  extra?: unknown;
  account?: string;
  authEmail?: string;
  sessionId?: string;
  pid?: number;
  hwnd?: number;
  workingDir?: string;
  requestDetails?: Record<string, unknown>;
  summary?: Record<string, unknown>;
  desktopGate?: DesktopGateController;
}

function extractResultTelemetry(result: CallToolResult): {
  account?: string;
  authEmail?: string;
  sessionId?: string;
  pid?: number;
  hwnd?: number;
  workingDir?: string;
  responseSummary?: Record<string, unknown>;
} {
  const sc = result.structuredContent;
  if (!sc || typeof sc !== 'object' || Array.isArray(sc)) {
    return {};
  }
  const obj = sc as Record<string, unknown>;
  const pidRaw = obj.launcher_pid ?? obj.pid;
  const hwndRaw = obj.hwnd;
  const responseSummary: Record<string, unknown> = {};
  for (const key of [
    'launched',
    'reused',
    'switch_strategy',
    'sent',
    'account',
    'auth_email',
    'session_id',
    'hwnd',
    'launcher_pid',
    'working_dir',
    'failed_over_from',
    'ram_freed',
    'exitCode',
  ]) {
    if (obj[key] !== undefined) {
      responseSummary[key] = obj[key];
    }
  }
  return {
    ...(typeof obj.account === 'string' ? { account: obj.account } : {}),
    ...(typeof obj.auth_email === 'string' ? { authEmail: obj.auth_email } : {}),
    ...(typeof obj.session_id === 'string' ? { sessionId: obj.session_id } : {}),
    ...(typeof pidRaw === 'number' && Number.isFinite(pidRaw) ? { pid: pidRaw } : {}),
    ...(typeof hwndRaw === 'number' && Number.isFinite(hwndRaw) ? { hwnd: hwndRaw } : {}),
    ...(typeof obj.working_dir === 'string' ? { workingDir: obj.working_dir } : {}),
    ...(Object.keys(responseSummary).length > 0 ? { responseSummary } : {}),
  };
}

/**
 * Shared execution wrapper enforcing the local kill switch, caller ACL roles,
 * and appending timestamped JSONL audit & block entries to `AUDIT_LOG_DIR` (default `./logs`).
 */
export async function runGuardedTool(
  config: Pick<AppConfig, 'dataDir'> & {
    auditLogDir?: string;
    geminiHomeDir?: string;
    osBlockedPaths?: string[];
    agyEnforceClientAcls?: boolean;
    agyEnforceClientAclsExplicit?: boolean;
    agyAdminClientIds?: string[];
    allowLocalUnauthenticated?: boolean;
    auditFailClosed?: boolean;
    desktopGatePolicy?: DesktopGatePolicy;
    desktopIdleTimeoutMs?: number;
    desktopConsentCountdownMs?: number;
    desktopTakeoverDeltaUnits?: number;
    desktopGateOverlay?: boolean;
  },
  ctx: AuditedToolContext,
  fn: (caller: CallerAccessContext) => Promise<CallToolResult>
): Promise<CallToolResult> {
  const startedAt = Date.now();
  const isMutating = ctx.mutating ?? true;
  const effectiveExtra = ctx.extra ?? getCurrentToolExtra();
  let caller: CallerAccessContext = {
    role: 'restricted',
    allowedFolders: [],
    enforced: true,
    source: 'unassigned_default_restricted',
  };

  const redactObj = (obj?: Record<string, unknown>): Record<string, unknown> | undefined =>
    obj ? (redactSensitive(obj) as Record<string, unknown>) : undefined;
  const buildBaseAudit = (status: 'ok' | 'blocked' | 'error') => ({
    tool: ctx.tool,
    category: ctx.category,
    action: ctx.action,
    target: ctx.target,
    confirm: ctx.confirm,
    status,
    durationMs: Date.now() - startedAt,
    ...(caller.clientId ? { clientId: caller.clientId } : {}),
    ...(caller.label ? { clientLabel: caller.label } : {}),
    clientRole: caller.role,
    summary: redactObj(ctx.summary),
    requestDetails: redactObj(ctx.requestDetails),
  });

  try {
    caller = await resolveCallerAccess(
      {
        dataDir: config.dataDir,
        agyEnforceClientAcls: config.agyEnforceClientAcls ?? true,
        agyEnforceClientAclsExplicit: config.agyEnforceClientAclsExplicit,
        agyAdminClientIds: config.agyAdminClientIds ?? [],
        allowLocalUnauthenticated: config.allowLocalUnauthenticated ?? false,
        osBlockedPaths: config.osBlockedPaths,
        auditLogDir: config.auditLogDir,
        geminiHomeDir: config.geminiHomeDir,
      },
      effectiveExtra
    );

    if (ctx.requireAdmin) {
      assertCallerIsAdmin(caller, `${ctx.tool}${ctx.action ? ` (${ctx.action})` : ''}`);
    }

    if (isMutating) {
      assertAutomationNotPaused(config, `${ctx.tool}${ctx.action ? ` (${ctx.action})` : ''}`);
    }

    const gatePolicy: DesktopGatePolicy = config.desktopGatePolicy ?? 'balanced';
    const shouldGate =
      Boolean(ctx.desktopGate) &&
      shouldGateDesktopTool(gatePolicy, {
        tool: ctx.tool,
        category: ctx.category,
        action: ctx.action,
        mutating: isMutating,
      });

    let result: CallToolResult;
    if (shouldGate && ctx.desktopGate) {
      const lease = await ctx.desktopGate.acquire({
        tool: ctx.tool,
        action: ctx.action,
        policy: gatePolicy,
        idleTimeoutMs: config.desktopIdleTimeoutMs ?? 10_000,
        consentCountdownMs:
          config.desktopConsentCountdownMs ??
          (gatePolicy === 'strict' ? 10_000 : gatePolicy === 'balanced' ? 3_000 : 0),
        takeoverDeltaUnits: config.desktopTakeoverDeltaUnits ?? 500,
        overlay: config.desktopGateOverlay ?? true,
      });
      try {
        result = await runWithDesktopGateLease(lease, () => fn(caller));
      } finally {
        await lease.release().catch((releaseErr) => {
          log.debug('Failed releasing desktop gate lease', { tool: ctx.tool, err: releaseErr });
        });
      }
    } else {
      result = await fn(caller);
    }

    const isErr = Boolean(result.isError);
    const resultCode =
      isErr &&
      result.structuredContent &&
      typeof result.structuredContent === 'object' &&
      !Array.isArray(result.structuredContent) &&
      typeof (result.structuredContent as Record<string, unknown>).code === 'string'
        ? String((result.structuredContent as Record<string, unknown>).code)
        : undefined;
    const resultBlocked = resultCode === 'USER_CONTROL' || resultCode === 'CONTROL_DENIED';
    const extracted = extractResultTelemetry(result);
    const finalAccount = extracted.account ?? ctx.account;
    const finalEmail = extracted.authEmail ?? ctx.authEmail;
    const finalSession = extracted.sessionId ?? ctx.sessionId;
    const finalPid = extracted.pid ?? ctx.pid;
    const finalHwnd = extracted.hwnd ?? ctx.hwnd;
    const finalDir = extracted.workingDir ?? ctx.workingDir;
    const rawErrText =
      isErr && result.content?.[0]?.type === 'text' ? result.content[0].text.slice(0, 500) : undefined;
    const errText = rawErrText ? String(redactSensitive(rawErrText)) : undefined;

    if (config.auditLogDir) {
      try {
        await appendAuditEntry(config.auditLogDir, {
          ...buildBaseAudit(resultBlocked ? 'blocked' : isErr ? 'error' : 'ok'),
          ...(finalAccount ? { account: finalAccount } : {}),
          ...(finalEmail ? { authEmail: finalEmail } : {}),
          ...(finalSession ? { sessionId: finalSession } : {}),
          ...(finalPid !== undefined ? { pid: finalPid } : {}),
          ...(finalHwnd !== undefined ? { hwnd: finalHwnd } : {}),
          ...(finalDir ? { workingDir: finalDir } : {}),
          responseSummary: redactObj(extracted.responseSummary),
          ...(errText ? { error: errText } : {}),
        });
      } catch (auditErr) {
        log.error('Failed to append audit entry', { tool: ctx.tool, err: auditErr });
        if (config.auditFailClosed && isMutating) {
          throw new Error(
            `Audit log write failed under AUDIT_FAIL_CLOSED: ${auditErr instanceof Error ? auditErr.message : String(auditErr)}`
          );
        }
      }
      if (resultBlocked) {
        try {
          await appendExchangeEntry(config.auditLogDir, {
            direction: 'tool_blocked',
            status: 'blocked',
            ...(caller.clientId ? { clientId: caller.clientId } : {}),
            ...(caller.label ? { clientLabel: caller.label } : {}),
            clientRole: caller.role,
            ...(finalAccount ? { account: finalAccount } : {}),
            ...(finalDir ? { workingDir: finalDir } : {}),
            tool: ctx.tool,
            action: ctx.action,
            error: errText,
            metadata: redactObj({
              ...(ctx.requestDetails ?? {}),
              ...(resultCode ? { code: resultCode } : {}),
            }),
          });
        } catch (exchangeErr) {
          log.error('Failed to append blocked exchange audit entry', { tool: ctx.tool, err: exchangeErr });
        }
      }
    }

    return result;
  } catch (err) {
    const rawMessage = err instanceof Error ? err.message : String(err);
    const redactedMessage = String(redactSensitive(rawMessage));
    const structuredErr = extractStructuredErrorDetails(err);
    const blocked =
      structuredErr?.code === 'USER_CONTROL' ||
      structuredErr?.code === 'CONTROL_DENIED' ||
      /blocked|refusing|paused|confirm[:\s=]+true|disallowed|access denied|restricted|visible-only|actively leased|USER_CONTROL|CONTROL_DENIED/i.test(
        rawMessage
      );
    if (config.auditLogDir) {
      try {
        await appendAuditEntry(config.auditLogDir, {
          ...buildBaseAudit(blocked ? 'blocked' : 'error'),
          ...(ctx.account ? { account: ctx.account } : {}),
          ...(ctx.authEmail ? { authEmail: ctx.authEmail } : {}),
          ...(ctx.sessionId ? { sessionId: ctx.sessionId } : {}),
          ...(ctx.pid !== undefined ? { pid: ctx.pid } : {}),
          ...(ctx.hwnd !== undefined ? { hwnd: ctx.hwnd } : {}),
          ...(ctx.workingDir ? { workingDir: ctx.workingDir } : {}),
          ...(structuredErr
            ? {
                responseSummary: {
                  code: structuredErr.code,
                  ...(structuredErr.retryAfterMs !== undefined
                    ? { retryAfterMs: structuredErr.retryAfterMs }
                    : {}),
                  ...(structuredErr.idleMs !== undefined ? { idleMs: structuredErr.idleMs } : {}),
                  ...(structuredErr.stepIndex !== undefined
                    ? { stepIndex: structuredErr.stepIndex }
                    : {}),
                  ...(structuredErr.completedSteps !== undefined
                    ? { completedSteps: structuredErr.completedSteps }
                    : {}),
                },
              }
            : {}),
          error: redactedMessage.slice(0, 500),
        });
      } catch (auditErr) {
        log.error('Failed to append failure audit entry', { tool: ctx.tool, err: auditErr });
      }

      if (blocked) {
        try {
          await appendExchangeEntry(config.auditLogDir, {
            direction: 'tool_blocked',
            status: 'blocked',
            ...(caller.clientId ? { clientId: caller.clientId } : {}),
            ...(caller.label ? { clientLabel: caller.label } : {}),
            clientRole: caller.role,
            ...(ctx.account ? { account: ctx.account } : {}),
            ...(ctx.workingDir ? { workingDir: ctx.workingDir } : {}),
            tool: ctx.tool,
            action: ctx.action,
            error: redactedMessage.slice(0, 500),
            metadata: redactObj({
              ...(ctx.requestDetails ?? {}),
              ...(structuredErr ? { code: structuredErr.code } : {}),
            }),
          });
        } catch (exchangeErr) {
          log.error('Failed to append blocked exchange audit entry', { tool: ctx.tool, err: exchangeErr });
        }
      }
    }

    return errorResult(err);
  }
}

export type GuardedToolContextInput = Omit<AuditedToolContext, 'tool'>;

/**
 * Creates a scoped wrapper around `runGuardedTool` for a tool module to eliminate
 * repetitive `config` and default `category` boilerplate across handlers.
 */
export function createGuardedRunner(
  config: Parameters<typeof runGuardedTool>[0],
  defaultCategory: AuditCategory
): (
  tool: string,
  opts: Partial<Omit<AuditedToolContext, 'tool'>>,
  fn: (caller: CallerAccessContext) => Promise<CallToolResult>
) => Promise<CallToolResult> {
  return (tool, opts, fn) =>
    runGuardedTool(config, { category: defaultCategory, ...opts, tool }, fn);
}
