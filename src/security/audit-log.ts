import fsPromises from 'node:fs/promises';
import path from 'node:path';
import { maskSensitiveString, redactSensitive } from '../utils/logger.js';

export type AuditCategory =
  | 'gui'
  | 'cdp'
  | 'os'
  | 'fs'
  | 'clipboard'
  | 'lifecycle'
  | 'safety'
  | 'project'
  | 'git'
  | 'config'
  | 'agent'
  | 'access'
  | 'oauth'
  | 'health';

export type AuditStatus = 'ok' | 'blocked' | 'error';

export interface AuditLogEntry {
  timestamp: string;
  tool: string;
  category: AuditCategory;
  action?: string;
  target?: string;
  confirm?: boolean;
  status: AuditStatus;
  durationMs: number;
  clientId?: string;
  clientLabel?: string;
  clientRole?: 'admin' | 'restricted';
  account?: string;
  authEmail?: string;
  sessionId?: string;
  pid?: number;
  hwnd?: number;
  workingDir?: string;
  summary?: Record<string, unknown>;
  requestDetails?: Record<string, unknown>;
  responseSummary?: Record<string, unknown>;
  error?: string;
}

export type ExchangeDirection =
  | 'gemini_to_cli'
  | 'cli_lifecycle'
  | 'cli_failover'
  | 'access_control'
  | 'tool_blocked';

export interface ExchangeLogEntry {
  timestamp: string;
  direction: ExchangeDirection;
  status: AuditStatus;
  clientId?: string;
  clientLabel?: string;
  clientRole?: 'admin' | 'restricted';
  account?: string;
  authEmail?: string;
  sessionId?: string;
  pid?: number;
  childPids?: number[];
  hwnd?: number;
  workingDir?: string;
  tool?: string;
  action?: string;
  message?: string;
  keys?: string[];
  outcome?: string;
  error?: string;
  metadata?: Record<string, unknown>;
}

function getDailyJsonlPath(auditLogDir: string, prefix: string, date = new Date()): string {
  const yyyy = date.getUTCFullYear();
  const mm = String(date.getUTCMonth() + 1).padStart(2, '0');
  const dd = String(date.getUTCDate()).padStart(2, '0');
  return path.join(auditLogDir, `${prefix}-${yyyy}-${mm}-${dd}.jsonl`);
}

function sanitizeAuditEntry(entry: AuditLogEntry): AuditLogEntry {
  const cleaned: AuditLogEntry = {
    timestamp: entry.timestamp,
    tool: entry.tool,
    category: entry.category,
    ...(entry.action !== undefined ? { action: maskSensitiveString(entry.action) } : {}),
    ...(entry.target !== undefined ? { target: maskSensitiveString(entry.target) } : {}),
    ...(entry.confirm !== undefined ? { confirm: entry.confirm } : {}),
    status: entry.status,
    durationMs: entry.durationMs,
    ...(entry.clientId !== undefined ? { clientId: maskSensitiveString(entry.clientId) } : {}),
    ...(entry.clientLabel !== undefined
      ? { clientLabel: maskSensitiveString(entry.clientLabel) }
      : {}),
    ...(entry.clientRole !== undefined ? { clientRole: entry.clientRole } : {}),
    ...(entry.account !== undefined ? { account: maskSensitiveString(entry.account) } : {}),
    ...(entry.authEmail !== undefined ? { authEmail: maskSensitiveString(entry.authEmail) } : {}),
    ...(entry.sessionId !== undefined ? { sessionId: maskSensitiveString(entry.sessionId) } : {}),
    ...(entry.pid !== undefined ? { pid: entry.pid } : {}),
    ...(entry.hwnd !== undefined ? { hwnd: entry.hwnd } : {}),
    ...(entry.workingDir !== undefined
      ? { workingDir: maskSensitiveString(entry.workingDir) }
      : {}),
  };
  if (entry.summary !== undefined) {
    cleaned.summary = redactSensitive(entry.summary) as Record<string, unknown>;
  }
  if (entry.requestDetails !== undefined) {
    cleaned.requestDetails = redactSensitive(entry.requestDetails) as Record<string, unknown>;
  }
  if (entry.responseSummary !== undefined) {
    cleaned.responseSummary = redactSensitive(entry.responseSummary) as Record<string, unknown>;
  }
  if (entry.error !== undefined) {
    cleaned.error = maskSensitiveString(entry.error);
  }
  return cleaned;
}

function sanitizeExchangeEntry(entry: ExchangeLogEntry): ExchangeLogEntry {
  return {
    timestamp: entry.timestamp,
    direction: entry.direction,
    status: entry.status,
    ...(entry.clientId !== undefined ? { clientId: maskSensitiveString(entry.clientId) } : {}),
    ...(entry.clientLabel !== undefined
      ? { clientLabel: maskSensitiveString(entry.clientLabel) }
      : {}),
    ...(entry.clientRole !== undefined ? { clientRole: entry.clientRole } : {}),
    ...(entry.account !== undefined ? { account: maskSensitiveString(entry.account) } : {}),
    ...(entry.authEmail !== undefined ? { authEmail: maskSensitiveString(entry.authEmail) } : {}),
    ...(entry.sessionId !== undefined ? { sessionId: maskSensitiveString(entry.sessionId) } : {}),
    ...(entry.pid !== undefined ? { pid: entry.pid } : {}),
    ...(entry.childPids !== undefined ? { childPids: entry.childPids } : {}),
    ...(entry.hwnd !== undefined ? { hwnd: entry.hwnd } : {}),
    ...(entry.workingDir !== undefined
      ? { workingDir: maskSensitiveString(entry.workingDir) }
      : {}),
    ...(entry.tool !== undefined ? { tool: maskSensitiveString(entry.tool) } : {}),
    ...(entry.action !== undefined ? { action: maskSensitiveString(entry.action) } : {}),
    ...(entry.message !== undefined ? { message: maskSensitiveString(entry.message) } : {}),
    ...(entry.keys !== undefined ? { keys: entry.keys.map(maskSensitiveString) } : {}),
    ...(entry.outcome !== undefined ? { outcome: maskSensitiveString(entry.outcome) } : {}),
    ...(entry.error !== undefined ? { error: maskSensitiveString(entry.error) } : {}),
    ...(entry.metadata !== undefined
      ? { metadata: redactSensitive(entry.metadata) as Record<string, unknown> }
      : {}),
  };
}

export async function appendAuditEntry(
  auditLogDir: string,
  entry: Omit<AuditLogEntry, 'timestamp'> & { timestamp?: string }
): Promise<string> {
  const timestamp = entry.timestamp ?? new Date().toISOString();
  const safeEntry = sanitizeAuditEntry({ ...entry, timestamp });
  const filePath = getDailyJsonlPath(auditLogDir, 'audit', new Date(timestamp));

  await fsPromises.mkdir(auditLogDir, { recursive: true });
  await fsPromises.appendFile(filePath, `${JSON.stringify(safeEntry)}\n`, 'utf8');
  return filePath;
}

export async function appendExchangeEntry(
  auditLogDir: string,
  entry: Omit<ExchangeLogEntry, 'timestamp'> & { timestamp?: string }
): Promise<string> {
  const timestamp = entry.timestamp ?? new Date().toISOString();
  const safeEntry = sanitizeExchangeEntry({ ...entry, timestamp });
  const filePath = getDailyJsonlPath(auditLogDir, 'exchanges', new Date(timestamp));

  await fsPromises.mkdir(auditLogDir, { recursive: true });
  await fsPromises.appendFile(filePath, `${JSON.stringify(safeEntry)}\n`, 'utf8');
  return filePath;
}

export interface LogTailFilter {
  clientId?: string;
  account?: string;
  status?: AuditStatus;
}

async function readDailyJsonlTail<T extends { clientId?: string; account?: string; status?: AuditStatus }>(
  auditLogDir: string,
  prefix: string,
  limit: number,
  filter?: LogTailFilter
): Promise<{ files: string[]; entries: T[] }> {
  const clampedLimit = Math.max(1, Math.min(500, limit));
  const pattern = new RegExp(`^${prefix}-\\d{4}-\\d{2}-\\d{2}\\.jsonl$`, 'i');
  let fileNames: string[];
  try {
    fileNames = (await fsPromises.readdir(auditLogDir))
      .filter((name) => pattern.test(name))
      .sort()
      .reverse();
  } catch {
    return { files: [], entries: [] };
  }

  const clientFilter = filter?.clientId?.trim();
  const accountFilter = filter?.account?.trim().toLowerCase();
  const statusFilter = filter?.status;

  const entries: T[] = [];
  for (const name of fileNames) {
    if (entries.length >= clampedLimit) break;
    const raw = await fsPromises.readFile(path.join(auditLogDir, name), 'utf8').catch(() => '');
    const lines = raw
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0);
    for (let i = lines.length - 1; i >= 0 && entries.length < clampedLimit; i--) {
      try {
        const parsed = JSON.parse(lines[i]!) as T;
        if (clientFilter && parsed.clientId !== clientFilter) continue;
        if (accountFilter && parsed.account?.toLowerCase() !== accountFilter) continue;
        if (statusFilter && parsed.status !== statusFilter) continue;
        entries.push(parsed);
      } catch {
        // ignore malformed line
      }
    }
  }

  entries.reverse();
  return {
    files: fileNames.slice(0, 10),
    entries,
  };
}

export async function readAuditTail(
  auditLogDir: string,
  limit = 50,
  filter?: LogTailFilter
): Promise<{ auditLogDir: string; files: string[]; entries: AuditLogEntry[] }> {
  const res = await readDailyJsonlTail<AuditLogEntry>(auditLogDir, 'audit', limit, filter);
  return {
    auditLogDir,
    files: res.files,
    entries: res.entries,
  };
}

export async function readExchangeTail(
  auditLogDir: string,
  limit = 50,
  filter?: LogTailFilter
): Promise<{ auditLogDir: string; files: string[]; entries: ExchangeLogEntry[] }> {
  const res = await readDailyJsonlTail<ExchangeLogEntry>(auditLogDir, 'exchanges', limit, filter);
  return {
    auditLogDir,
    files: res.files,
    entries: res.entries,
  };
}
