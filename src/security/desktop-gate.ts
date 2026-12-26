import { AsyncLocalStorage } from 'node:async_hooks';
import { spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import type { DesktopGatePolicy } from '../config.js';
import { StructuredToolError } from '../tools/tool-result.js';
import { createAsyncMutex } from '../utils/async-lock.js';
import { createLogger, maskSensitiveString } from '../utils/logger.js';
import type { AuditCategory } from './audit-log.js';

const log = createLogger('desktop-gate');

export type DesktopGateExecFn = (
  payload: Record<string, unknown>
) => Promise<Record<string, unknown>>;

export interface DesktopGateToolContext {
  tool: string;
  category: AuditCategory;
  action?: string;
  mutating?: boolean;
}

export interface DesktopGateAcquireOptions {
  tool: string;
  action?: string;
  policy: DesktopGatePolicy;
  idleTimeoutMs: number;
  consentCountdownMs: number;
  takeoverDeltaUnits: number;
  overlay: boolean;
}

export interface DesktopGateLease {
  leaseId: string;
  exec?: DesktopGateExecFn;
  release: () => Promise<void>;
}

export interface DesktopGateController {
  acquire(opts: DesktopGateAcquireOptions): Promise<DesktopGateLease>;
  shutdown(): Promise<void>;
}

export const DIRECT_INPUT_TOOLS = new Set<string>([
  'agy_gui_mouse',
  'agy_gui_keyboard',
  'agy_gui_ui_action',
  'agy_gui_batch',
  'agy_gui_send_prompt',
  'agy_gui_find_and_act',
  'agy_gui_open_and_prompt',
]);

export const WINDOW_AND_CLIPBOARD_TOOLS = new Set<string>([
  'agy_gui_focus_window',
  'win_window_manage',
  'win_clipboard',
]);

const DESKTOP_GATE_CATEGORIES = new Set<AuditCategory>([
  'gui',
  'cdp',
  'clipboard',
  'lifecycle',
  'os',
]);

/**
 * Determines whether a tool invocation must pass through the desktop control gate
 * under the configured policy:
 * - `off`: never gate
 * - `relaxed`: gate direct input tools only
 * - `balanced`: also gate window focus/management and clipboard writes
 * - `strict`: gate all non-read-only desktop tools
 */
export function shouldGateDesktopTool(
  policy: DesktopGatePolicy,
  ctx: DesktopGateToolContext
): boolean {
  if (policy === 'off') {
    return false;
  }
  if (ctx.mutating === false) {
    return false;
  }
  if (DIRECT_INPUT_TOOLS.has(ctx.tool)) {
    return true;
  }
  if (policy === 'relaxed') {
    return false;
  }
  if (WINDOW_AND_CLIPBOARD_TOOLS.has(ctx.tool)) {
    return true;
  }
  if (policy === 'balanced') {
    return false;
  }
  return DESKTOP_GATE_CATEGORIES.has(ctx.category);
}

export function buildErrorFromHelperRecord(
  record: Record<string, unknown>,
  fallbackMessage: string
): Error {
  const rawMsg =
    typeof record.error === 'string' && record.error.trim().length > 0
      ? record.error
      : fallbackMessage;
  const safeMsg = maskSensitiveString(rawMsg);
  const code =
    typeof record.code === 'string' && record.code.trim().length > 0
      ? record.code.trim()
      : undefined;

  if (!code) {
    return new Error(safeMsg);
  }

  const retryAfterMs =
    typeof record.retryAfterMs === 'number' && Number.isFinite(record.retryAfterMs)
      ? record.retryAfterMs
      : undefined;
  const idleMs =
    typeof record.idleMs === 'number' && Number.isFinite(record.idleMs)
      ? record.idleMs
      : undefined;
  const stepIndex =
    typeof record.stepIndex === 'number' && Number.isFinite(record.stepIndex)
      ? record.stepIndex
      : undefined;
  const completedSteps =
    typeof record.completedSteps === 'number' && Number.isFinite(record.completedSteps)
      ? record.completedSteps
      : undefined;

  return new StructuredToolError(safeMsg, {
    code,
    ...(retryAfterMs !== undefined ? { retryAfterMs } : {}),
    ...(idleMs !== undefined ? { idleMs } : {}),
    ...(stepIndex !== undefined ? { stepIndex } : {}),
    ...(completedSteps !== undefined ? { completedSteps } : {}),
  });
}

const activeLeaseStorage = new AsyncLocalStorage<DesktopGateLease | undefined>();

export function runWithDesktopGateLease<T>(
  lease: DesktopGateLease | undefined,
  fn: () => Promise<T>
): Promise<T> {
  return activeLeaseStorage.run(lease, fn);
}

export function getActiveDesktopGateLease(): DesktopGateLease | undefined {
  return activeLeaseStorage.getStore();
}

interface PendingMonitorRequest {
  resolve: (value: Record<string, unknown>) => void;
  reject: (err: Error) => void;
  timer: NodeJS.Timeout;
}

const MONITOR_REQUEST_TIMEOUT_MS = 90_000;
const MONITOR_INIT_TIMEOUT_MS = 10_000;

export interface NativeDesktopGateControllerOptions {
  resolveHelperBin: () => string;
  platform?: NodeJS.Platform;
}

/**
 * Manages a resident `agy-gui-helper.exe --gate-monitor` child process on Windows.
 * The monitor tracks idle time via `GetLastInputInfo`, raw physical mouse input via
 * `RIDEV_INPUTSINK`, the `Ctrl+Alt+Shift+Backspace` abort hotkey, and renders an
 * optional non-activating amber consent/lease border overlay.
 */
export class NativeDesktopGateController implements DesktopGateController {
  private readonly resolveHelperBin: () => string;
  private readonly platform: NodeJS.Platform;
  private readonly leaseLock = createAsyncMutex();
  private child: ChildProcess | undefined;
  private stdoutBuffer = '';
  private nextRequestId = 1;
  private pending = new Map<number, PendingMonitorRequest>();
  private exitHook: (() => void) | undefined;
  private startingPromise: Promise<void> | undefined;

  constructor(opts: NativeDesktopGateControllerOptions) {
    this.resolveHelperBin = opts.resolveHelperBin;
    this.platform = opts.platform ?? process.platform;
  }

  private rejectAllPending(reason: string): void {
    for (const [id, entry] of this.pending.entries()) {
      clearTimeout(entry.timer);
      this.pending.delete(id);
      entry.reject(new Error(reason));
    }
  }

  private detachExitHook(): void {
    if (this.exitHook) {
      process.off('exit', this.exitHook);
      this.exitHook = undefined;
    }
  }

  private killChildSync(): void {
    const proc = this.child;
    this.child = undefined;
    this.stdoutBuffer = '';
    if (!proc) {
      return;
    }
    try {
      proc.stdin?.end();
    } catch {
      // ignore
    }
    try {
      if (!proc.killed) {
        proc.kill();
      }
    } catch {
      // ignore
    }
  }

  private async ensureStarted(): Promise<void> {
    if (this.child && !this.child.killed && this.child.exitCode === null) {
      return;
    }
    if (this.startingPromise) {
      return this.startingPromise;
    }

    this.startingPromise = (async () => {
      if (this.platform !== 'win32') {
        throw new Error('Windows desktop gate monitor requires Windows');
      }

      const exePath = this.resolveHelperBin();
      if (!fs.existsSync(exePath)) {
        throw new Error(
          `Native GUI helper binary not found at "${exePath}". Run "npm run build" first.`
        );
      }

      const proc = spawn(exePath, ['--gate-monitor'], {
        shell: false,
        windowsHide: true,
        stdio: ['pipe', 'pipe', 'pipe'],
      });

      this.child = proc;
      this.stdoutBuffer = '';

      this.detachExitHook();
      this.exitHook = () => {
        this.killChildSync();
      };
      process.once('exit', this.exitHook);

      proc.stdout?.on('data', (chunk: Buffer) => {
        this.stdoutBuffer += chunk.toString('utf8');
        let nlIdx = this.stdoutBuffer.indexOf('\n');
        while (nlIdx !== -1) {
          const line = this.stdoutBuffer.slice(0, nlIdx).trim();
          this.stdoutBuffer = this.stdoutBuffer.slice(nlIdx + 1);
          if (line.length > 0) {
            this.handleStdoutLine(line);
          }
          nlIdx = this.stdoutBuffer.indexOf('\n');
        }
      });

      proc.stderr?.on('data', (chunk: Buffer) => {
        const text = chunk.toString('utf8').trim();
        if (text.length > 0) {
          log.warn('Desktop gate monitor stderr', { message: maskSensitiveString(text) });
        }
      });

      proc.on('error', (err) => {
        log.error('Desktop gate monitor process error', { err });
        if (this.child === proc) {
          this.child = undefined;
        }
        this.detachExitHook();
        this.rejectAllPending(`Desktop gate monitor error: ${maskSensitiveString(err.message)}`);
      });

      proc.on('close', (code) => {
        if (this.child === proc) {
          this.child = undefined;
        }
        this.detachExitHook();
        this.rejectAllPending(`Desktop gate monitor exited unexpectedly (exit=${code ?? 'null'})`);
      });

      await this.sendCommand({ cmd: 'ping' }, MONITOR_INIT_TIMEOUT_MS);
    })();

    try {
      await this.startingPromise;
    } catch (err) {
      this.killChildSync();
      this.detachExitHook();
      throw err;
    } finally {
      this.startingPromise = undefined;
    }
  }

  private handleStdoutLine(line: string): void {
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      log.warn('Ignoring non-JSON line from desktop gate monitor', {
        line: maskSensitiveString(line.slice(0, 200)),
      });
      return;
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return;
    }
    const record = parsed as Record<string, unknown>;
    const id = typeof record.id === 'number' ? record.id : undefined;
    if (id === undefined) {
      return;
    }
    const pending = this.pending.get(id);
    if (!pending) {
      return;
    }
    clearTimeout(pending.timer);
    this.pending.delete(id);

    if (record.ok !== true) {
      pending.reject(buildErrorFromHelperRecord(record, 'Desktop gate monitor command failed'));
      return;
    }
    pending.resolve(record);
  }

  private sendCommand(
    command: Record<string, unknown>,
    timeoutMs = MONITOR_REQUEST_TIMEOUT_MS
  ): Promise<Record<string, unknown>> {
    const proc = this.child;
    if (!proc || proc.killed || proc.exitCode !== null || !proc.stdin?.writable) {
      return Promise.reject(new Error('Desktop gate monitor is not running'));
    }

    const id = this.nextRequestId++;
    return new Promise<Record<string, unknown>>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`Desktop gate monitor timed out after ${timeoutMs}ms`));
      }, timeoutMs);

      this.pending.set(id, { resolve, reject, timer });

      const payload = `${JSON.stringify({ ...command, id })}\n`;
      proc.stdin!.write(payload, 'utf8', (err) => {
        if (err) {
          const entry = this.pending.get(id);
          if (entry) {
            clearTimeout(entry.timer);
            this.pending.delete(id);
            entry.reject(
              new Error(`Failed writing to desktop gate monitor: ${maskSensitiveString(err.message)}`)
            );
          }
        }
      });
    });
  }

  async acquire(opts: DesktopGateAcquireOptions): Promise<DesktopGateLease> {
    try {
      await this.ensureStarted();
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      if (opts.policy === 'balanced' || opts.policy === 'strict') {
        throw new StructuredToolError(
          `Desktop gate monitor failed to initialize under "${opts.policy}" policy (failing closed): ${maskSensitiveString(reason)}`,
          { code: 'CONTROL_DENIED' }
        );
      }
      log.warn('Desktop gate monitor unavailable under relaxed policy; proceeding without monitor', {
        tool: opts.tool,
        reason: maskSensitiveString(reason),
      });
      return {
        leaseId: 'unmonitored-relaxed',
        release: async () => {},
      };
    }

    const acquired = await this.leaseLock(async () => {
      const res = await this.sendCommand(
        {
          cmd: 'acquire',
          tool: opts.tool,
          ...(opts.action ? { action: opts.action } : {}),
          idleTimeoutMs: opts.idleTimeoutMs,
          consentCountdownMs: opts.consentCountdownMs,
          takeoverDeltaUnits: opts.takeoverDeltaUnits,
          overlay: opts.overlay,
        },
        Math.max(MONITOR_REQUEST_TIMEOUT_MS, opts.consentCountdownMs + 15_000)
      );
      return typeof res.leaseId === 'string' ? res.leaseId : `lease-${Date.now()}`;
    });

    let released = false;
    return {
      leaseId: acquired,
      exec: async (payload: Record<string, unknown>) => {
        const res = await this.sendCommand({
          cmd: 'exec',
          leaseId: acquired,
          payload,
        });
        if (res.result && typeof res.result === 'object' && !Array.isArray(res.result)) {
          return res.result as Record<string, unknown>;
        }
        return res;
      },
      release: async () => {
        if (released) {
          return;
        }
        released = true;
        try {
          if (this.child && !this.child.killed && this.child.exitCode === null) {
            await this.sendCommand({ cmd: 'release', leaseId: acquired }, 5_000);
          }
        } catch (err) {
          log.debug('Ignoring error while releasing desktop gate lease', { err });
        }
      },
    };
  }

  async shutdown(): Promise<void> {
    const proc = this.child;
    if (!proc) {
      this.detachExitHook();
      return;
    }

    try {
      if (!proc.killed && proc.exitCode === null && proc.stdin?.writable) {
        await this.sendCommand({ cmd: 'shutdown' }, 2_000).catch(() => {});
      }
    } finally {
      this.killChildSync();
      this.detachExitHook();
      this.rejectAllPending('Desktop gate monitor shut down');
    }
  }
}
