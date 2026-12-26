import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import type * as NodePty from 'node-pty';
import type { AppConfig } from '../config.js';
import { RingBuffer } from '../jobs/ring-buffer.js';
import { createLogger, maskSensitiveString, type Logger } from '../utils/logger.js';
import { killProcessTree } from '../utils/process-kill.js';

export const SHELL_TYPES = ['powershell', 'pwsh', 'cmd'] as const;
export type ShellType = (typeof SHELL_TYPES)[number];

export type ShellSessionStatus = 'running' | 'exited' | 'terminated';

export const SHELL_CONTROL_KEYS = [
  'ctrl_c',
  'ctrl_d',
  'ctrl_z',
  'ctrl_l',
  'enter',
  'tab',
  'escape',
] as const;
export type ShellControlKey = (typeof SHELL_CONTROL_KEYS)[number];

const CONTROL_KEY_SEQUENCES: Record<ShellControlKey, string> = {
  ctrl_c: '\x03',
  ctrl_d: '\x04',
  ctrl_z: '\x1a',
  ctrl_l: '\x0c',
  enter: '\r',
  tab: '\t',
  escape: '\x1b',
};

const DEFAULT_MAX_CONCURRENT_SESSIONS = 8;
const DEFAULT_RING_BUFFER_LINES = 1000;
const DEFAULT_MAX_RETAINED_EXITED_SESSIONS = 50;
const DEFAULT_IDLE_TIMEOUT_MS = 30 * 60 * 1000;
const DEFAULT_REAPER_INTERVAL_MS = 60_000;
const DEFAULT_COLS = 120;
const DEFAULT_ROWS = 30;
const DEFAULT_READ_LENGTH = 200;
const MAX_PENDING_LINE_CHARS = 4096;

const STRIPPED_CHILD_ENV_KEYS = new Set([
  'OAUTH_APPROVAL_SECRET',
  'OAUTH_DCR_ACCESS_TOKEN',
  'OAUTH_STATIC_CLIENT_SECRET',
]);

export interface PtyDisposable {
  dispose(): void;
}

export interface PtyProcessLike {
  readonly pid: number;
  readonly cols?: number;
  readonly rows?: number;
  onData: (listener: (data: string) => void) => PtyDisposable;
  onExit: (listener: (event: { exitCode: number; signal?: number }) => void) => PtyDisposable;
  write(data: string): void;
  resize?(cols: number, rows: number): void;
  kill(signal?: string): void;
}

export interface PtySpawnOptions {
  name?: string;
  cols: number;
  rows: number;
  cwd: string;
  env?: Record<string, string | undefined>;
  useConpty?: boolean;
}

export type PtyFactory = (
  file: string,
  args: string[],
  options: PtySpawnOptions
) => PtyProcessLike;

export type KillProcessTreeFn = (
  target: number,
  opts?: { tree?: boolean; timeoutMs?: number }
) => Promise<void>;

export interface ShellSessionManagerOptions {
  config?: Partial<
    Pick<
      AppConfig,
      | 'shellSessionMaxConcurrent'
      | 'shellSessionRingBufferLines'
      | 'shellSessionMaxRetainedExited'
      | 'shellSessionIdleTimeoutMs'
    >
  >;
  ptyFactory?: PtyFactory;
  killProcessTreeFn?: KillProcessTreeFn;
  maxConcurrentSessions?: number;
  ringBufferLines?: number;
  maxRetainedExitedSessions?: number;
  idleTimeoutMs?: number;
  reaperIntervalMs?: number;
  now?: () => number;
  logger?: Logger;
}

export interface ShellSessionMetadata {
  session_id: string;
  pid: number;
  shell: ShellType;
  workingDir: string;
  status: ShellSessionStatus;
  exitCode: number | null;
  signal: number | null;
  cols: number;
  rows: number;
  createdAt: string;
  lastActivityAt: string;
  exitedAt: string | null;
  bufferedLines: number;
  totalLines: number;
  truncated: boolean;
}

export interface StartShellSessionParams {
  shell?: ShellType;
  cwd: string;
  command?: string;
  cols?: number;
  rows?: number;
  waitMs?: number;
}

export interface StartShellSessionResult extends ShellSessionMetadata {
  output: string;
  lines: string[];
}

export interface WriteShellSessionParams {
  sessionId: string;
  input?: string;
  controlKey?: ShellControlKey;
  appendNewline?: boolean;
  waitMs?: number;
}

export interface WriteShellSessionResult extends ShellSessionMetadata {
  writtenBytes: number;
  output: string;
  lines: string[];
  startOffset: number;
  nextOffset: number;
}

export interface ReadShellSessionParams {
  sessionId: string;
  offset?: number;
  length?: number;
}

export interface ReadShellSessionResult extends ShellSessionMetadata {
  lines: string[];
  output: string;
  offset: number;
  effectiveOffset: number;
  nextOffset: number;
  hasMore: boolean;
  droppedLines: number;
}

export interface ListShellSessionsParams {
  status?: 'all' | ShellSessionStatus;
}

export interface ListShellSessionsResult {
  sessions: ShellSessionMetadata[];
  activeCount: number;
  exitedCount: number;
  totalCount: number;
  maxConcurrentSessions: number;
}

export interface TerminateShellSessionResult extends ShellSessionMetadata {
  terminated: boolean;
  alreadyStopped: boolean;
}

export class ShellSessionNotFoundError extends Error {
  readonly code = 'ERR_SHELL_SESSION_NOT_FOUND';
  readonly sessionId: string;

  constructor(sessionId: string) {
    super(`Shell session not found: ${sessionId}`);
    this.name = 'ShellSessionNotFoundError';
    this.sessionId = sessionId;
  }
}

interface InternalShellSession {
  id: string;
  pid: number;
  shell: ShellType;
  workingDir: string;
  status: ShellSessionStatus;
  exitCode: number | null;
  signal: number | null;
  cols: number;
  rows: number;
  createdAtMs: number;
  createdAt: string;
  lastActivityAtMs: number;
  lastActivityAt: string;
  exitedAtMs: number | null;
  exitedAt: string | null;
  buffer: RingBuffer<string>;
  pendingLine: string;
  pty: PtyProcessLike;
  dataDisposable: PtyDisposable | null;
  exitDisposable: PtyDisposable | null;
  exitWaiters: Array<() => void>;
  terminateRequested: boolean;
  terminatePromise: Promise<TerminateShellSessionResult> | null;
}

const require = createRequire(import.meta.url);

function loadNodePty(): typeof NodePty {
  return require('node-pty') as typeof NodePty;
}

function buildSafeChildEnv(): Record<string, string | undefined> {
  const env: Record<string, string | undefined> = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (!STRIPPED_CHILD_ENV_KEYS.has(key.toUpperCase())) {
      env[key] = value;
    }
  }
  return env;
}

export const defaultPtyFactory: PtyFactory = (file, args, options) => {
  const nodePty = loadNodePty();
  return nodePty.spawn(file, args, {
    name: options.name ?? 'xterm-256color',
    cols: options.cols,
    rows: options.rows,
    cwd: options.cwd,
    env: options.env ?? buildSafeChildEnv(),
    useConpty: options.useConpty ?? true,
  });
};

export function resolveShellExecutable(shell: ShellType): { file: string; args: string[] } {
  switch (shell) {
    case 'powershell':
      return { file: 'powershell.exe', args: ['-NoLogo', '-NoProfile'] };
    case 'pwsh':
      return { file: 'pwsh.exe', args: ['-NoLogo', '-NoProfile'] };
    case 'cmd':
      return { file: 'cmd.exe', args: [] };
  }
}

export function resolveControlKeySequence(controlKey: ShellControlKey): string {
  return CONTROL_KEY_SEQUENCES[controlKey];
}

export class ShellSessionManager {
  private readonly ptyFactory: PtyFactory;
  private readonly killProcessTreeFn: KillProcessTreeFn;
  private readonly maxConcurrentSessions: number;
  private readonly ringBufferLines: number;
  private readonly maxRetainedExitedSessions: number;
  private readonly idleTimeoutMs: number;
  private readonly reaperIntervalMs: number;
  private readonly now: () => number;
  private readonly log: Logger;

  private readonly sessions = new Map<string, InternalShellSession>();
  private reaperTimer: ReturnType<typeof setInterval> | null = null;
  private isShuttingDown = false;

  constructor(options: ShellSessionManagerOptions = {}) {
    this.ptyFactory = options.ptyFactory ?? defaultPtyFactory;
    this.killProcessTreeFn = options.killProcessTreeFn ?? ((pid, opts) => killProcessTree(pid, opts));
    this.maxConcurrentSessions = Math.max(
      1,
      Math.floor(
        options.maxConcurrentSessions ??
          options.config?.shellSessionMaxConcurrent ??
          DEFAULT_MAX_CONCURRENT_SESSIONS
      )
    );
    this.ringBufferLines = Math.max(
      10,
      Math.floor(
        options.ringBufferLines ??
          options.config?.shellSessionRingBufferLines ??
          DEFAULT_RING_BUFFER_LINES
      )
    );
    this.maxRetainedExitedSessions = Math.max(
      1,
      Math.floor(
        options.maxRetainedExitedSessions ??
          options.config?.shellSessionMaxRetainedExited ??
          DEFAULT_MAX_RETAINED_EXITED_SESSIONS
      )
    );
    this.idleTimeoutMs = Math.max(
      1000,
      Math.floor(
        options.idleTimeoutMs ??
          options.config?.shellSessionIdleTimeoutMs ??
          DEFAULT_IDLE_TIMEOUT_MS
      )
    );
    this.reaperIntervalMs = Math.max(
      100,
      Math.floor(options.reaperIntervalMs ?? Math.min(DEFAULT_REAPER_INTERVAL_MS, this.idleTimeoutMs))
    );
    this.now = options.now ?? (() => Date.now());
    this.log = options.logger ?? createLogger('shell-session-manager');
  }

  private ensureReaperStarted(): void {
    if (this.reaperTimer || this.isShuttingDown) {
      return;
    }
    this.reaperTimer = setInterval(() => {
      void this.reapIdleSessions().catch((err: unknown) => {
        this.log.warn('Idle shell session reaper failed', { err });
      });
    }, this.reaperIntervalMs);
    this.reaperTimer.unref?.();
  }

  private stopReaperIfIdle(): void {
    if (!this.reaperTimer) {
      return;
    }
    if (this.getActiveSessionCount() === 0) {
      clearInterval(this.reaperTimer);
      this.reaperTimer = null;
    }
  }

  private getActiveSessionCount(): number {
    let active = 0;
    for (const session of this.sessions.values()) {
      if (session.status === 'running') {
        active += 1;
      }
    }
    return active;
  }

  private touchActivity(session: InternalShellSession): void {
    const ts = this.now();
    session.lastActivityAtMs = ts;
    session.lastActivityAt = new Date(ts).toISOString();
  }

  private toMetadata(session: InternalShellSession): ShellSessionMetadata {
    return {
      session_id: session.id,
      pid: session.pid,
      shell: session.shell,
      workingDir: session.workingDir,
      status: session.status,
      exitCode: session.exitCode,
      signal: session.signal,
      cols: session.cols,
      rows: session.rows,
      createdAt: session.createdAt,
      lastActivityAt: session.lastActivityAt,
      exitedAt: session.exitedAt,
      bufferedLines: session.buffer.size,
      totalLines: session.buffer.totalPushed,
      truncated: session.buffer.truncated,
    };
  }

  private appendOutputChunk(session: InternalShellSession, rawChunk: string): void {
    if (!rawChunk) {
      return;
    }
    this.touchActivity(session);

    // Mask chunk immediately and combine with pending partial line so secrets split across chunks
    // are also redacted before entering the ring buffer.
    const normalized = rawChunk.replace(/\r\n/g, '\n');
    const combined = `${session.pendingLine}${normalized}`;
    const parts = combined.split('\n');
    const trailing = parts.pop() ?? '';

    for (const part of parts) {
      const cleaned = part.replace(/\r+$/, '');
      session.buffer.push(maskSensitiveString(cleaned));
    }

    let maskedTrailing = maskSensitiveString(trailing);
    while (maskedTrailing.length > MAX_PENDING_LINE_CHARS) {
      session.buffer.push(maskSensitiveString(maskedTrailing.slice(0, MAX_PENDING_LINE_CHARS)));
      maskedTrailing = maskedTrailing.slice(MAX_PENDING_LINE_CHARS);
    }
    session.pendingLine = maskedTrailing;
  }

  private flushPendingLine(session: InternalShellSession): void {
    if (session.pendingLine.length > 0) {
      const cleaned = session.pendingLine.replace(/\r+$/, '');
      if (cleaned.length > 0) {
        session.buffer.push(maskSensitiveString(cleaned));
      }
      session.pendingLine = '';
    }
  }

  private notifyExitWaiters(session: InternalShellSession): void {
    const waiters = session.exitWaiters.splice(0, session.exitWaiters.length);
    for (const resolve of waiters) {
      resolve();
    }
  }

  private async waitForOutputOrExit(session: InternalShellSession, waitMs: number): Promise<void> {
    if (waitMs <= 0 || session.status !== 'running') {
      return;
    }
    await new Promise<void>((resolve) => {
      let settled = false;
      const done = () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        const idx = session.exitWaiters.indexOf(done);
        if (idx >= 0) {
          session.exitWaiters.splice(idx, 1);
        }
        resolve();
      };
      const timer = setTimeout(done, waitMs);
      session.exitWaiters.push(done);
    });
  }

  private disposeSessionListeners(session: InternalShellSession): void {
    try {
      session.dataDisposable?.dispose();
    } catch {
      // Ignore disposal errors
    }
    try {
      session.exitDisposable?.dispose();
    } catch {
      // Ignore disposal errors
    }
    session.dataDisposable = null;
    session.exitDisposable = null;
  }

  private pruneExitedSessions(): void {
    const exited: InternalShellSession[] = [];
    for (const session of this.sessions.values()) {
      if (session.status !== 'running') {
        exited.push(session);
      }
    }
    if (exited.length <= this.maxRetainedExitedSessions) {
      return;
    }
    exited.sort((a, b) => (a.exitedAtMs ?? a.lastActivityAtMs) - (b.exitedAtMs ?? b.lastActivityAtMs));
    const toRemove = exited.length - this.maxRetainedExitedSessions;
    for (let i = 0; i < toRemove; i++) {
      this.sessions.delete(exited[i]!.id);
    }
  }

  private getSessionOrThrow(sessionId: string): InternalShellSession {
    const session = this.sessions.get(sessionId);
    if (!session) {
      throw new ShellSessionNotFoundError(sessionId);
    }
    return session;
  }

  private getVirtualLines(session: InternalShellSession): {
    completed: string[];
    pending: string | null;
    droppedLines: number;
    totalCompleted: number;
  } {
    const completed = session.buffer.getAll();
    const totalCompleted = session.buffer.totalPushed;
    const droppedLines = totalCompleted - completed.length;
    const pending = session.pendingLine.length > 0 ? maskSensitiveString(session.pendingLine) : null;
    return { completed, pending, droppedLines, totalCompleted };
  }

  async startSession(params: StartShellSessionParams): Promise<StartShellSessionResult> {
    if (this.isShuttingDown) {
      throw new Error('ShellSessionManager is shutting down and cannot start new sessions.');
    }

    const activeCount = this.getActiveSessionCount();
    if (activeCount >= this.maxConcurrentSessions) {
      throw new Error(
        `Maximum concurrent shell sessions reached (${activeCount}/${this.maxConcurrentSessions}). Terminate an existing session before starting a new one.`
      );
    }

    const shell: ShellType = params.shell ?? 'powershell';
    const cols = params.cols ?? DEFAULT_COLS;
    const rows = params.rows ?? DEFAULT_ROWS;
    const waitMs = Math.max(0, Math.floor(params.waitMs ?? 500));
    const { file, args } = resolveShellExecutable(shell);

    let pty: PtyProcessLike;
    try {
      pty = this.ptyFactory(file, args, {
        name: 'xterm-256color',
        cols,
        rows,
        cwd: params.cwd,
        env: buildSafeChildEnv(),
        useConpty: true,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new Error(`Failed to spawn ConPTY session for "${shell}": ${maskSensitiveString(msg)}`);
    }

    const nowMs = this.now();
    const nowIso = new Date(nowMs).toISOString();
    const sessionId = `sh_${crypto.randomBytes(8).toString('hex')}`;

    const session: InternalShellSession = {
      id: sessionId,
      pid: pty.pid,
      shell,
      workingDir: params.cwd,
      status: 'running',
      exitCode: null,
      signal: null,
      cols,
      rows,
      createdAtMs: nowMs,
      createdAt: nowIso,
      lastActivityAtMs: nowMs,
      lastActivityAt: nowIso,
      exitedAtMs: null,
      exitedAt: null,
      buffer: new RingBuffer<string>(this.ringBufferLines),
      pendingLine: '',
      pty,
      dataDisposable: null,
      exitDisposable: null,
      exitWaiters: [],
      terminateRequested: false,
      terminatePromise: null,
    };

    session.dataDisposable = pty.onData((chunk) => {
      this.appendOutputChunk(session, chunk);
    });

    session.exitDisposable = pty.onExit(({ exitCode, signal }) => {
      this.flushPendingLine(session);
      const exitMs = this.now();
      session.exitCode = typeof exitCode === 'number' ? exitCode : null;
      session.signal = typeof signal === 'number' ? signal : null;
      session.exitedAtMs = exitMs;
      session.exitedAt = new Date(exitMs).toISOString();
      session.lastActivityAtMs = exitMs;
      session.lastActivityAt = session.exitedAt;
      if (session.status === 'running') {
        session.status = session.terminateRequested ? 'terminated' : 'exited';
      }
      this.disposeSessionListeners(session);
      this.notifyExitWaiters(session);
      this.pruneExitedSessions();
      this.stopReaperIfIdle();
    });

    this.sessions.set(sessionId, session);
    this.ensureReaperStarted();

    if (params.command !== undefined && params.command.length > 0) {
      const payload = /[\r\n]$/.test(params.command) ? params.command : `${params.command}\r`;
      pty.write(payload);
      this.touchActivity(session);
    }

    await this.waitForOutputOrExit(session, waitMs);

    const { completed, pending } = this.getVirtualLines(session);
    const lines = pending !== null ? [...completed, pending] : completed;

    return {
      ...this.toMetadata(session),
      lines,
      output: lines.join('\n'),
    };
  }

  async writeSession(params: WriteShellSessionParams): Promise<WriteShellSessionResult> {
    const session = this.getSessionOrThrow(params.sessionId);
    if (session.status !== 'running') {
      throw new Error(
        `Shell session "${session.id}" is not running (status: ${session.status}).`
      );
    }

    let payload = '';
    if (params.input !== undefined && params.input.length > 0) {
      const appendNewline = params.appendNewline ?? true;
      const endsWithNewline = /[\r\n]$/.test(params.input);
      payload += appendNewline && !endsWithNewline ? `${params.input}\r` : params.input;
    }
    if (params.controlKey) {
      payload += resolveControlKeySequence(params.controlKey);
    }
    if (payload.length === 0) {
      throw new Error('Action "write" requires either non-empty input or control_key.');
    }

    const beforeCompleted = session.buffer.totalPushed;
    const beforePending = session.pendingLine;

    session.pty.write(payload);
    this.touchActivity(session);

    const waitMs = Math.max(0, Math.floor(params.waitMs ?? 300));
    await this.waitForOutputOrExit(session, waitMs);

    const { completed, pending, droppedLines, totalCompleted } = this.getVirtualLines(session);
    const effectiveStart = Math.max(beforeCompleted, droppedLines);
    const sliceStartIdx = effectiveStart - droppedLines;
    const newCompleted = completed.slice(sliceStartIdx);
    const lines: string[] = [...newCompleted];
    if (pending !== null && (newCompleted.length > 0 || pending !== beforePending)) {
      lines.push(pending);
    }

    return {
      ...this.toMetadata(session),
      writtenBytes: Buffer.byteLength(payload, 'utf8'),
      lines,
      output: lines.join('\n'),
      startOffset: effectiveStart,
      nextOffset: totalCompleted,
    };
  }

  readSession(params: ReadShellSessionParams): ReadShellSessionResult {
    const session = this.getSessionOrThrow(params.sessionId);
    this.touchActivity(session);

    const { completed, pending, droppedLines, totalCompleted } = this.getVirtualLines(session);
    const allLines = pending !== null ? [...completed, pending] : completed;
    const totalVirtual = totalCompleted + (pending !== null ? 1 : 0);

    const requestedOffset = params.offset ?? 0;
    const requestedLength =
      params.length !== undefined
        ? Math.max(0, Math.floor(params.length))
        : requestedOffset < 0
          ? Math.abs(Math.floor(requestedOffset))
          : DEFAULT_READ_LENGTH;

    let startLogical: number;
    if (requestedOffset < 0) {
      startLogical = Math.max(droppedLines, totalVirtual + Math.floor(requestedOffset));
    } else {
      startLogical = Math.max(droppedLines, Math.floor(requestedOffset));
    }

    let lines: string[] = [];
    let endLogical = startLogical;
    if (startLogical < totalVirtual && requestedLength > 0) {
      const startIdx = startLogical - droppedLines;
      const endIdx = Math.min(allLines.length, startIdx + requestedLength);
      lines = allLines.slice(startIdx, endIdx);
      endLogical = droppedLines + endIdx;
    } else {
      startLogical = Math.min(startLogical, totalVirtual);
      endLogical = startLogical;
    }

    // Advance nextOffset only through completed lines so a subsequent poll won't skip
    // a line that is still incomplete (pendingLine) when its newline arrives later.
    const nextOffset = Math.min(endLogical, totalCompleted);
    const hasMore = endLogical < totalVirtual;

    return {
      ...this.toMetadata(session),
      lines,
      output: lines.join('\n'),
      offset: requestedOffset,
      effectiveOffset: startLogical,
      nextOffset,
      hasMore,
      droppedLines,
    };
  }

  listSessions(params: ListShellSessionsParams = {}): ListShellSessionsResult {
    const statusFilter = params.status ?? 'all';
    let activeCount = 0;
    let exitedCount = 0;
    const items: ShellSessionMetadata[] = [];

    for (const session of this.sessions.values()) {
      if (session.status === 'running') {
        activeCount += 1;
      } else {
        exitedCount += 1;
      }
      if (statusFilter === 'all' || session.status === statusFilter) {
        items.push(this.toMetadata(session));
      }
    }

    items.sort((a, b) => b.lastActivityAt.localeCompare(a.lastActivityAt));

    return {
      sessions: items,
      activeCount,
      exitedCount,
      totalCount: activeCount + exitedCount,
      maxConcurrentSessions: this.maxConcurrentSessions,
    };
  }

  async terminateSession(sessionId: string): Promise<TerminateShellSessionResult> {
    const session = this.getSessionOrThrow(sessionId);
    if (session.status !== 'running') {
      return {
        ...this.toMetadata(session),
        terminated: true,
        alreadyStopped: true,
      };
    }

    if (session.terminatePromise) {
      return session.terminatePromise;
    }

    session.terminateRequested = true;
    session.terminatePromise = (async () => {
      try {
        if (typeof session.pid === 'number' && session.pid > 0) {
          await this.killProcessTreeFn(session.pid, { tree: true, timeoutMs: 5000 }).catch(() => {});
        }
        try {
          session.pty.kill();
        } catch {
          // Process may already have exited after killProcessTree
        }
      } finally {
        this.flushPendingLine(session);
        const exitMs = this.now();
        session.status = 'terminated';
        session.exitedAtMs = session.exitedAtMs ?? exitMs;
        session.exitedAt = session.exitedAt ?? new Date(exitMs).toISOString();
        session.lastActivityAtMs = exitMs;
        session.lastActivityAt = new Date(exitMs).toISOString();
        this.disposeSessionListeners(session);
        this.notifyExitWaiters(session);
        this.pruneExitedSessions();
        this.stopReaperIfIdle();
        session.terminatePromise = null;
      }

      return {
        ...this.toMetadata(session),
        terminated: true,
        alreadyStopped: false,
      };
    })();

    return session.terminatePromise;
  }

  async reapIdleSessions(nowMs = this.now()): Promise<string[]> {
    const expiredIds: string[] = [];
    for (const session of this.sessions.values()) {
      if (session.status === 'running' && nowMs - session.lastActivityAtMs >= this.idleTimeoutMs) {
        expiredIds.push(session.id);
      }
    }
    if (expiredIds.length === 0) {
      return [];
    }
    await Promise.allSettled(expiredIds.map((id) => this.terminateSession(id)));
    this.log.info('Reaped idle shell sessions', { count: expiredIds.length, sessionIds: expiredIds });
    return expiredIds;
  }

  async shutdown(): Promise<void> {
    this.isShuttingDown = true;
    if (this.reaperTimer) {
      clearInterval(this.reaperTimer);
      this.reaperTimer = null;
    }

    const activeIds: string[] = [];
    for (const session of this.sessions.values()) {
      if (session.status === 'running') {
        activeIds.push(session.id);
      }
    }

    if (activeIds.length > 0) {
      await Promise.allSettled(activeIds.map((id) => this.terminateSession(id)));
    }
  }
}
