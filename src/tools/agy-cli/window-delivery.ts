import { execFile, spawn, type ChildProcess, type SpawnOptions } from 'node:child_process';
import fsPromises from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import type { AppConfig } from '../../config.js';
import { assertCallerPathAllowed, type CallerAccessContext } from '../../security/access-policy.js';
import { appendExchangeEntry, type ExchangeLogEntry } from '../../security/audit-log.js';
import { createAsyncMutex } from '../../utils/async-lock.js';
import {
  atomicWriteFile,
  executableOrAliasExists,
  readJsonFileOrDefault,
} from '../../utils/fs-safe.js';
import { maskSensitiveString } from '../../utils/logger.js';
import { execWindowsTaskkill } from '../../utils/process-kill.js';
import type { GuiHelperExecFn } from '../gui-tools.js';
import { buildScreenshotToolResult, jsonResult } from '../tool-result.js';
import {
  CHILD_PID_CACHE_TTL_MS,
  MAX_LOG_TAIL_BYTES,
  QUAD_TILE_ORDER,
  SESSION_ID_PATTERN,
  type AccountPoolMap,
  type CliExecResult,
  type CliRuntimeState,
  type HelperScreenEntry,
  type HelperWindowEntry,
  type ResolvedTerminalLauncher,
  type TrackedCliSessionRecord,
  type TrackedCliSessionWithRuntime,
} from './types.js';
import { assertNotBatchShimBinary } from './wsl.js';

const execFileAsync = promisify(execFile);

const runTerminalInputMutex = createAsyncMutex();

/**
 * Serializes Windows clipboard + focus + SendInput operations across all MCP clients/accounts
 * so concurrent Gemini Web sessions never clobber each other's paste buffer or foreground focus.
 */
export function withTerminalInputLock<T>(fn: () => Promise<T>): Promise<T> {
  return runTerminalInputMutex(fn);
}

const RESTRICTED_SAFE_SLASH_COMMANDS = new Set([
  '/effort',
  '/model',
  '/plan',
  '/boost',
  '/goal',
  '/grill-me',
  '/swarm',
  '/teamwork',
  '/compact',
  '/clear',
  '/diff',
  '/context',
  '/status',
  '/help',
  '/add-dir',
]);

export function validatePromptOrKeysForRestrictedCaller(
  callerAccess: CallerAccessContext,
  config: AppConfig,
  opts: { text?: string; keys?: readonly string[]; actionLabel: string }
): void {
  if (!callerAccess.enforced || callerAccess.role === 'admin') {
    return;
  }
  if (opts.keys && opts.keys.length > 0) {
    const lowerKeys = opts.keys.map((k) => k.trim().toLowerCase());
    const hasCtrl = lowerKeys.includes('ctrl') || lowerKeys.includes('control');
    const hasAlt = lowerKeys.includes('alt');
    const hasWin = lowerKeys.some(
      (k) => k === 'win' || k === 'lwin' || k === 'rwin' || k === 'windows'
    );
    const blockedCtrlKeys = new Set(['c', 'd', 'z', 'break', 'pause']);
    if (
      hasWin ||
      (hasCtrl && lowerKeys.some((k) => blockedCtrlKeys.has(k))) ||
      (hasAlt && lowerKeys.includes('f4'))
    ) {
      throw new Error(
        `Access denied for restricted Gemini client "${callerAccess.clientId ?? 'restricted'}": interrupt/escape hotkey [${opts.keys.join('+')}] is disallowed during ${opts.actionLabel}.`
      );
    }
  }
  if (opts.text !== undefined) {
    const trimmed = opts.text.trim();
    if (trimmed.startsWith('/')) {
      const parts = trimmed.split(/\s+/);
      const slashCmd = parts[0]!.toLowerCase();
      if (!RESTRICTED_SAFE_SLASH_COMMANDS.has(slashCmd)) {
        throw new Error(
          `Access denied for restricted Gemini client "${callerAccess.clientId ?? 'restricted'}": slash command "${slashCmd}" is blocked for restricted clients.`
        );
      }
      if (slashCmd === '/add-dir' && parts.length > 1) {
        assertCallerPathAllowed(callerAccess, parts.slice(1).join(' '), config);
      }
    }
  }
}

export async function defaultExecCli(
  bin: string,
  args: readonly string[],
  opts: { cwd?: string; timeoutMs?: number } = {}
): Promise<CliExecResult> {
  try {
    assertNotBatchShimBinary(bin);
    const { stdout, stderr } = await execFileAsync(bin, [...args], {
      cwd: opts.cwd,
      shell: false,
      windowsHide: true,
      timeout: opts.timeoutMs ?? 8000,
      maxBuffer: 256 * 1024,
    });
    return { exitCode: 0, stdout: stdout ?? '', stderr: stderr ?? '' };
  } catch (err) {
    const e = err as { code?: number | string | null; stdout?: string; stderr?: string; message?: string };
    return {
      exitCode: typeof e.code === 'number' ? e.code : null,
      stdout: typeof e.stdout === 'string' ? e.stdout : '',
      stderr: typeof e.stderr === 'string' ? e.stderr : e.message ?? String(err),
    };
  }
}

export function defaultSpawnTerminal(
  command: string,
  args: readonly string[],
  options: SpawnOptions
): Pick<ChildProcess, 'pid' | 'unref' | 'on'> {
  return spawn(command, [...args], options);
}

/**
 * Finds Windows Terminal (`wt.exe`) if available, otherwise falls back to `powershell.exe`.
 */
export async function defaultFindTerminalBin(): Promise<ResolvedTerminalLauncher> {
  const localAppData = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
  const wtCandidate = path.join(localAppData, 'Microsoft', 'WindowsApps', 'wt.exe');
  if (executableOrAliasExists(wtCandidate)) {
    return { kind: 'wt', bin: wtCandidate };
  }

  try {
    const { exitCode, stdout } = await defaultExecCli('where.exe', ['wt.exe'], { timeoutMs: 3000 });
    const firstMatch = stdout.split(/\r?\n/).find((line) => line.trim().length > 0)?.trim();
    if (exitCode === 0 && firstMatch && executableOrAliasExists(firstMatch)) {
      return { kind: 'wt', bin: firstMatch };
    }
  } catch {
    // Fall back cleanly to powershell.exe
  }

  const systemRoot = process.env.SystemRoot || 'C:\\Windows';
  const psCandidate = path.join(systemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  return {
    kind: 'powershell',
    bin: executableOrAliasExists(psCandidate) ? psCandidate : 'powershell.exe',
  };
}

let childPidMapCache: { byParent: Map<number, number[]>; expiresAtMs: number } | null = null;
let childPidMapInFlight: Promise<Map<number, number[]>> | null = null;

export function invalidateChildAgyPidCache(): void {
  childPidMapCache = null;
}

async function fetchAllChildAgyPidMap(): Promise<Map<number, number[]>> {
  const nowMs = Date.now();
  if (childPidMapCache && childPidMapCache.expiresAtMs > nowMs) {
    return childPidMapCache.byParent;
  }
  if (childPidMapInFlight) {
    return childPidMapInFlight;
  }

  childPidMapInFlight = (async () => {
    const byParent = new Map<number, number[]>();
    try {
      const cmd = `@(Get-CimInstance Win32_Process -Filter "Name='agy.exe' OR Name='wsl.exe'" -ErrorAction SilentlyContinue | ForEach-Object { "$($_.ParentProcessId):$($_.ProcessId)" }) -join [Environment]::NewLine`;
      const { exitCode, stdout } = await defaultExecCli(
        'powershell.exe',
        ['-NoProfile', '-NonInteractive', '-Command', cmd],
        { timeoutMs: 4000 }
      );
      if (exitCode === 0) {
        for (const rawLine of stdout.split(/\r?\n/)) {
          const trimmed = rawLine.trim();
          const sep = trimmed.indexOf(':');
          if (sep <= 0) continue;
          const parentPid = Number.parseInt(trimmed.slice(0, sep), 10);
          const pid = Number.parseInt(trimmed.slice(sep + 1), 10);
          if (Number.isInteger(parentPid) && parentPid > 0 && Number.isInteger(pid) && pid > 0) {
            const list = byParent.get(parentPid) ?? [];
            list.push(pid);
            byParent.set(parentPid, list);
          }
        }
        childPidMapCache = {
          byParent,
          expiresAtMs: Date.now() + CHILD_PID_CACHE_TTL_MS,
        };
      }
    } catch {
      // ignore WMI query errors
    } finally {
      childPidMapInFlight = null;
    }
    return byParent;
  })();

  return childPidMapInFlight;
}

export async function defaultFindChildAgyPids(shellPid: number): Promise<number[]> {
  if (!Number.isInteger(shellPid) || shellPid <= 0 || process.platform !== 'win32') {
    return [];
  }
  const byParent = await fetchAllChildAgyPidMap();
  return [...(byParent.get(shellPid) ?? [])];
}

export async function defaultKillProcessTree(pid: number): Promise<void> {
  if (!Number.isInteger(pid) || pid <= 0 || process.platform !== 'win32') {
    return;
  }
  await execWindowsTaskkill({ pid, tree: true, timeoutMs: 5000 });
}

/**
 * Resolves which monitor should host the single visible Antigravity CLI terminal.
 * Defaults to `'secondary'` (internal laptop screen when a primary external monitor is attached).
 */
export function resolveTargetScreen(
  screens: readonly HelperScreenEntry[],
  requestedMonitorIndex: number | undefined,
  configuredMonitor: string
): HelperScreenEntry | undefined {
  if (screens.length === 0) {
    return undefined;
  }
  if (requestedMonitorIndex !== undefined) {
    return (
      screens.find((s) => s.index === requestedMonitorIndex) ??
      screens[requestedMonitorIndex] ??
      screens[0]
    );
  }
  const mode = configuredMonitor.trim().toLowerCase();
  if (mode === 'secondary' || mode === 'laptop' || mode === 'non-primary') {
    return screens.find((s) => !s.primary) ?? screens[0];
  }
  if (mode === 'primary') {
    return screens.find((s) => s.primary) ?? screens[0];
  }
  const numeric = Number.parseInt(mode, 10);
  if (Number.isInteger(numeric) && numeric >= 0) {
    return screens.find((s) => s.index === numeric) ?? screens[numeric] ?? screens[0];
  }
  return screens.find((s) => !s.primary) ?? screens[0];
}

export function computeAutoTileSnapForSlot(slotIndex: number, totalWindowsAfterLaunch: number): string {
  if (totalWindowsAfterLaunch <= 1) {
    return 'maximize';
  }
  if (totalWindowsAfterLaunch === 2) {
    return slotIndex === 0 ? 'left' : 'right';
  }
  if (slotIndex >= 4) {
    return 'maximize';
  }
  return QUAD_TILE_ORDER[slotIndex]!;
}

export function getCliDirs(config: Pick<AppConfig, 'dataDir'>): {
  sessionsDir: string;
  launchersDir: string;
} {
  return {
    sessionsDir: path.join(config.dataDir, 'cli-sessions'),
    launchersDir: path.join(config.dataDir, 'cli-launchers'),
  };
}

export function sanitizeSessionId(rawId: string): string {
  const trimmed = rawId.trim();
  if (!SESSION_ID_PATTERN.test(trimmed)) {
    throw new Error(
      `Invalid session_id "${rawId}": expected 4-64 alphanumeric, dash, or underscore characters.`
    );
  }
  return trimmed;
}

export function validateWindowTitle(rawTitle: string | undefined, fallback: string): string {
  if (rawTitle === undefined) {
    return fallback;
  }
  const cleaned = rawTitle.replace(/[\0\r\n]/g, ' ').trim();
  return cleaned.length > 0 ? cleaned.slice(0, 80) : fallback;
}

async function readMaskedLogSlice(
  filePath: string,
  maxLines: number,
  fromTail: boolean
): Promise<string[]> {
  if (maxLines <= 0) {
    return [];
  }
  try {
    const fh = await fsPromises.open(filePath, 'r');
    try {
      const stat = await fh.stat();
      if (stat.size <= 0) {
        return [];
      }
      const startPos = fromTail ? Math.max(0, stat.size - MAX_LOG_TAIL_BYTES) : 0;
      const length = fromTail ? stat.size - startPos : Math.min(stat.size, 24_576);
      const buf = Buffer.alloc(length);
      await fh.read(buf, 0, length, startPos);
      let text = buf.toString('utf8');
      if (fromTail && startPos > 0) {
        const firstNewline = text.indexOf('\n');
        if (firstNewline >= 0) {
          text = text.slice(firstNewline + 1);
        }
      }
      const lines = text
        .split(/\r?\n/)
        .map((l) => maskSensitiveString(l.trimEnd()))
        .filter((l) => l.length > 0);
      return fromTail ? lines.slice(-maxLines) : lines.slice(0, maxLines);
    } finally {
      await fh.close();
    }
  } catch {
    return [];
  }
}

export function readTailLines(filePath: string, maxLines: number): Promise<string[]> {
  return readMaskedLogSlice(filePath, maxLines, true);
}

export function readHeadLines(filePath: string, maxLines = 180): Promise<string[]> {
  return readMaskedLogSlice(filePath, maxLines, false);
}

export async function loadTrackedSessions(
  sessionsDir: string
): Promise<TrackedCliSessionWithRuntime[]> {
  let entries: string[];
  try {
    entries = await fsPromises.readdir(sessionsDir);
  } catch {
    return [];
  }

  const jsonFiles = entries.filter(
    (name) =>
      name.endsWith('.json') && !name.endsWith('.runtime.json') && !name.endsWith('.next.json')
  );
  const loaded: TrackedCliSessionWithRuntime[] = [];

  for (const fileName of jsonFiles) {
    const session = await readJsonFileOrDefault<TrackedCliSessionRecord | null>(
      path.join(sessionsDir, fileName),
      null
    );
    if (!session || typeof session.sessionId !== 'string' || session.closedAt) {
      continue;
    }
    const runtime = session.runtimeFile
      ? await readJsonFileOrDefault<CliRuntimeState | null>(session.runtimeFile, null)
      : null;
    if (runtime?.status === 'closed') {
      continue;
    }
    loaded.push({
      ...session,
      ...(runtime ? { runtime } : {}),
    });
  }

  loaded.sort((a, b) => (b.updatedAt ?? b.createdAt).localeCompare(a.updatedAt ?? a.createdAt));
  return loaded;
}

export async function saveTrackedSessionRecord(
  sessionsDir: string,
  record: TrackedCliSessionRecord,
  opts: { atomic?: boolean; bestEffort?: boolean } = {}
): Promise<void> {
  const filePath = path.join(sessionsDir, `${record.sessionId}.json`);
  const content = `${JSON.stringify(record, null, 2)}\n`;
  const op = opts.atomic
    ? atomicWriteFile(filePath, content)
    : fsPromises.writeFile(filePath, content, 'utf8');
  if (opts.bestEffort) {
    await op.catch(() => {});
  } else {
    await op;
  }
}

export async function tryListWindowsAndScreens(runHelper: GuiHelperExecFn): Promise<{
  windows: HelperWindowEntry[];
  screens: HelperScreenEntry[];
}> {
  try {
    const res = await runHelper({ action: 'list_windows' });
    const windows = Array.isArray(res.windows) ? (res.windows as HelperWindowEntry[]) : [];
    const screens = Array.isArray(res.screens) ? (res.screens as HelperScreenEntry[]) : [];
    return { windows, screens };
  } catch {
    return { windows: [], screens: [] };
  }
}

export function findMatchingWindowForSession(
  windows: readonly HelperWindowEntry[],
  session: { hwnd?: number; title?: string; titleContains?: string; processName?: string }
): HelperWindowEntry | undefined {
  if (session.hwnd !== undefined) {
    const byHwnd = windows.find((w) => w.hwnd === session.hwnd);
    if (byHwnd) return byHwnd;
  }
  const needle = (session.titleContains || session.title || '').toLowerCase();
  if (needle) {
    const byTitle = windows.find((w) => (w.title ?? '').toLowerCase().includes(needle));
    if (byTitle) return byTitle;
  }
  if (session.processName) {
    const procNeedle = session.processName.toLowerCase().replace(/\.exe$/i, '');
    const byProc = windows.find(
      (w) => (w.processName ?? '').toLowerCase().replace(/\.exe$/i, '') === procNeedle
    );
    if (byProc) return byProc;
  }
  return undefined;
}

export async function placeWindowOnTargetScreen(
  runHelper: GuiHelperExecFn,
  hwnd: number,
  targetScreen: HelperScreenEntry | undefined,
  snap: string | undefined,
  restoreFocus: boolean,
  restoreHwnd?: number
): Promise<HelperWindowEntry | undefined> {
  const monitorIndex = targetScreen?.index;
  if (monitorIndex === undefined && snap === undefined) {
    return undefined;
  }

  const manageAction =
    snap === 'maximize'
      ? 'maximize'
      : snap !== undefined
        ? `snap_${snap}`
        : 'switch_monitor';
  const extraRestore =
    restoreHwnd !== undefined && restoreHwnd !== hwnd ? { restoreHwnd } : {};

  return runTerminalInputMutex(async () => {
    try {
      const res = await runHelper({
        action: 'window_manage',
        manageAction,
        hwnd,
        ...(monitorIndex !== undefined ? { monitorIndex } : {}),
        noActivate: true,
        restoreFocus,
        ...extraRestore,
      });
      return res.window as HelperWindowEntry | undefined;
    } catch {
      return undefined;
    }
  });
}

export async function sendTerminalInputAtomic(opts: {
  runHelper: GuiHelperExecFn;
  targetPayload: Record<string, unknown>;
  text?: string;
  keys?: readonly string[];
  inputMethod: 'paste' | 'type';
  submit: boolean;
  preSubmitDelayMs: number;
  delayAfterMs: number;
  restoreFocus: boolean;
  includeScreenshot: boolean;
}): Promise<Record<string, unknown>> {
  const steps: Array<Record<string, unknown>> = [];
  const hasText = opts.text !== undefined && opts.text.length > 0;
  const hasKeys = opts.keys !== undefined && opts.keys.length > 0;

  if (hasText && opts.text !== undefined) {
    if (/^\s*\/\S+/.test(opts.text)) {
      // Clear any stray leaked VT input (e.g. 6;155t) before pasting a standalone slash command
      steps.push({
        type: 'keyboard',
        kbAction: 'hotkey',
        keys: ['ctrl', 'u'],
        waitMs: 40,
      });
    }
    steps.push({
      type: 'keyboard',
      kbAction: opts.inputMethod === 'type' ? 'type_text' : 'paste_text',
      text: opts.text,
      waitMs: opts.submit ? opts.preSubmitDelayMs : opts.delayAfterMs,
    });
    if (opts.submit) {
      steps.push({
        type: 'keyboard',
        kbAction: 'press_key',
        keys: ['enter'],
        waitMs: hasKeys ? opts.preSubmitDelayMs : opts.delayAfterMs,
      });
    }
  }

  if (hasKeys && opts.keys) {
    steps.push({
      type: 'keyboard',
      kbAction: opts.keys.length > 1 ? 'hotkey' : 'press_key',
      keys: [...opts.keys],
      waitMs: opts.delayAfterMs,
    });
  }

  return runTerminalInputMutex(() =>
    opts.runHelper({
      action: 'batch',
      ...opts.targetPayload,
      steps,
      restoreFocus: opts.restoreFocus,
      ...(opts.includeScreenshot
        ? { includeScreenshot: true, maxWidth: 1440, format: 'jpeg', quality: 80 }
        : {}),
    })
  );
}

export interface TerminalBatchVerification {
  ok: boolean;
  window?: HelperWindowEntry;
  failedStep?: Record<string, unknown>;
  error?: string;
}

export function verifyTerminalInputBatch(
  batchRes: Record<string, unknown>
): TerminalBatchVerification {
  const rawWindow = batchRes.window;
  const batchWindow =
    rawWindow && typeof rawWindow === 'object' && !Array.isArray(rawWindow)
      ? (rawWindow as HelperWindowEntry)
      : undefined;
  const batchSteps = Array.isArray(batchRes.steps)
    ? (batchRes.steps as Array<Record<string, unknown>>)
    : [];
  const failedStep = batchSteps.find((s) => s && s.ok === false);
  const ok =
    batchRes.ok !== false &&
    batchRes.allOk !== false &&
    batchRes.allSucceeded !== false &&
    batchWindow?.isForeground !== false &&
    failedStep === undefined;
  const error = !ok
    ? String(
        batchRes.error ??
          failedStep?.error ??
          (batchWindow?.isForeground === false
            ? 'Target terminal window is not in foreground; input was aborted.'
            : 'Terminal input batch failed.')
      )
    : undefined;

  return {
    ok,
    ...(batchWindow ? { window: batchWindow } : {}),
    ...(failedStep ? { failedStep } : {}),
    ...(error ? { error } : {}),
  };
}

export function buildTerminalToolResult(
  batchRes: Record<string, unknown>,
  metadata: Record<string, unknown>,
  opts?: { isError?: boolean }
): CallToolResult {
  const rawShot = batchRes.screenshot;
  if (rawShot && typeof rawShot === 'object' && !Array.isArray(rawShot)) {
    return buildScreenshotToolResult(rawShot as Record<string, unknown>, metadata, opts);
  }
  return jsonResult(metadata, opts);
}

export async function maybeCaptureScreenshotResult(
  runHelper: GuiHelperExecFn,
  hwnd: number | undefined,
  includeScreenshot: boolean | undefined,
  metadata: Record<string, unknown>
): Promise<CallToolResult> {
  if (includeScreenshot === true && hwnd !== undefined) {
    try {
      const shot = await runHelper({
        action: 'screenshot',
        hwnd,
        maxWidth: 1440,
        format: 'jpeg',
        quality: 80,
      });
      return buildScreenshotToolResult(shot, metadata);
    } catch {
      // Fall back cleanly to JSON result if capture fails
    }
  }
  return jsonResult(metadata);
}

export async function appendCliExchangeAudit(
  config: Pick<AppConfig, 'auditLogDir'>,
  callerAccess: Pick<CallerAccessContext, 'clientId' | 'label' | 'role'>,
  pool: AccountPoolMap,
  entry: Omit<
    ExchangeLogEntry,
    'timestamp' | 'clientId' | 'clientLabel' | 'clientRole' | 'authEmail'
  > & {
    authEmail?: string;
  }
): Promise<void> {
  if (!config.auditLogDir) {
    return;
  }
  const poolAuthEmail =
    entry.authEmail ??
    (entry.account ? pool[entry.account.toLowerCase()]?.authEmail : undefined);
  await appendExchangeEntry(config.auditLogDir, {
    ...entry,
    ...(callerAccess.clientId ? { clientId: callerAccess.clientId } : {}),
    ...(callerAccess.label ? { clientLabel: callerAccess.label } : {}),
    clientRole: callerAccess.role,
    ...(poolAuthEmail ? { authEmail: poolAuthEmail } : {}),
  }).catch(() => {});
}
