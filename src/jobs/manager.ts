import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fsPromises from 'node:fs/promises';
import path from 'node:path';
import { StringDecoder } from 'node:string_decoder';
import {
  AGY_SANDBOX_MODES,
  type AgySandboxMode,
  type AppConfig,
} from '../config.js';
import {
  assertInsideRoot,
  getErrnoCode,
  readJsonFileOrDefault,
} from '../utils/fs-safe.js';
import { createLogger, type Logger } from '../utils/logger.js';
import { isPlainObject } from '../utils/patterns.js';
import { killProcessTree } from '../utils/process-kill.js';
import {
  detectQuotaFromOutput,
  parseAgyErrorLine,
  QUOTA_EXCEEDED_MESSAGE,
} from './quota.js';
import { RingBuffer } from './ring-buffer.js';
import {
  AGY_EFFORT_LEVELS,
  type AgyEffortLevel,
  type ChildProcessLike,
  type JobCounts,
  type JobManagerOptions,
  type JobStatus,
  type JobStatusResult,
  type JobSummaryItem,
  type ListJobsResult,
  type SpawnFn,
  type StartJobParams,
  type StartJobResult,
} from './types.js';

const DEFAULT_MAX_CONCURRENT_JOBS = 4;
const DEFAULT_MAX_RETAINED_FINISHED_JOBS = 100;
const DEFAULT_TAIL_LINES = 50;
const MAX_CAPTURE_LINES = 200;
const PROCESS_CLOSE_WAIT_TIMEOUT_MS = 2000;

export class JobNotFoundError extends Error {
  readonly code = 'ERR_JOB_NOT_FOUND';
  readonly jobId: string;

  constructor(jobId: string) {
    super(`Job not found: ${jobId}`);
    this.name = 'JobNotFoundError';
    this.jobId = jobId;
  }
}

interface InternalJobRecord {
  id: string;
  status: JobStatus;
  projectPath: string;
  prompt: string;
  promptPreview: string;
  mode: AgySandboxMode;
  sandbox: boolean;
  skipPermissions: boolean;
  model?: string;
  effort?: AgyEffortLevel;
  continueRecent?: boolean;
  resumeConversationId?: string;
  addDirs?: string[];
  agent?: string;
  project?: string;
  createdAtMs: number;
  createdAt: string;
  startedAtMs: number | null;
  startedAt: string | null;
  finishedAtMs: number | null;
  finishedAt: string | null;
  exitCode: number | null;
  signal: string | null;
  conversationId: string | null;
  summary: string | null;
  error: string | null;
  quotaMessage?: string;
  logs: RingBuffer<string>;
  plainStdoutLines: string[];
  stderrLines: string[];
  agyErrors: Record<string, unknown>[];
  streamErrorPayloads: unknown[];
  lastErrorMessage: string | null;
  resultErrorMessage: string | null;
  spawnError: unknown;
  child: ChildProcessLike | null;
  timeoutHandle: ReturnType<typeof setTimeout> | null;
  timedOut: boolean;
  cancelRequested: boolean;
  settled: boolean;
  cancelPromise: Promise<JobStatusResult> | null;
  closeWaiters: Array<() => void>;
}

const isRecord = isPlainObject;

function getStringProp(obj: Record<string, unknown>, key: string): string | undefined {
  const val = obj[key];
  return typeof val === 'string' ? val : undefined;
}

function truncateText(text: string, maxLength: number): string {
  if (text.length <= maxLength) {
    return text;
  }
  return `${text.slice(0, maxLength)}...`;
}

function toOneLine(text: string): string {
  return text.replace(/\s+/g, ' ').trim();
}

function pushBounded(list: string[], line: string, max = MAX_CAPTURE_LINES): void {
  list.push(line);
  if (list.length > max) {
    list.shift();
  }
}

function extractErrorText(val: unknown): string | undefined {
  if (typeof val === 'string') {
    const trimmed = val.trim();
    return trimmed.length > 0 ? trimmed : undefined;
  }
  if (isRecord(val)) {
    const msg =
      getStringProp(val, 'message') ??
      getStringProp(val, 'short_error') ??
      getStringProp(val, 'error') ??
      getStringProp(val, 'status');
    if (msg && msg.trim().length > 0) {
      return msg.trim();
    }
    return JSON.stringify(val);
  }
  return undefined;
}

function formatStepUpdate(obj: Record<string, unknown>): string {
  const step = isRecord(obj.step_update)
    ? obj.step_update
    : isRecord(obj.step)
      ? obj.step
      : obj;

  const parts: string[] = [];
  const stepType =
    getStringProp(step, 'type') ??
    getStringProp(step, 'step_type') ??
    getStringProp(step, 'kind');
  const status = getStringProp(step, 'status');
  const toolName = getStringProp(step, 'tool_name') ?? getStringProp(step, 'tool');
  const text =
    getStringProp(step, 'message') ??
    getStringProp(step, 'summary') ??
    getStringProp(step, 'text') ??
    getStringProp(step, 'content') ??
    getStringProp(step, 'delta');

  if (stepType) {
    parts.push(stepType);
  }
  if (status) {
    parts.push(`status=${status}`);
  }
  if (toolName) {
    parts.push(`tool=${toolName}`);
  }
  if (text) {
    parts.push(truncateText(toOneLine(text), 280));
  }

  if (parts.length === 0) {
    return `[step_update] ${truncateText(JSON.stringify(obj), 300)}`;
  }
  return `[step_update] ${parts.join(' | ')}`;
}

function formatSpawnError(err: unknown, agyBin: string): string {
  const baseMessage = err instanceof Error ? err.message : String(err);
  const errno = getErrnoCode(err);

  if (
    process.platform === 'win32' &&
    errno === 'EINVAL' &&
    /\.(cmd|bat)$/i.test(agyBin)
  ) {
    return `Failed to spawn "${agyBin}" (${baseMessage}). Windows .cmd/.bat wrappers cannot be executed with shell: false; set AGY_BIN to a native executable such as agy.exe.`;
  }
  if (errno === 'ENOENT') {
    return `Antigravity CLI binary not found ("${agyBin}"). Set AGY_BIN to the full path of agy.exe.`;
  }
  return `Failed to spawn "${agyBin}": ${baseMessage}`;
}

export interface AgyCommonCliFlags {
  mode: AgySandboxMode;
  sandbox: boolean;
  skipPermissions?: boolean;
  model?: string;
  effort?: AgyEffortLevel;
  continueRecent?: boolean;
  conversationId?: string;
  addDirs?: readonly string[];
  agent?: string;
  project?: string;
  newProject?: boolean;
  remoteControl?: boolean;
  remoteAgent?: boolean;
  logFile?: string;
  settings?: string;
}

/**
 * Validates an optional single-line CLI flag value (model, agent, conversation ID, project).
 */
export function validateAgyFlagValue(
  value: string | undefined,
  fieldName: string
): string | undefined {
  if (value === undefined) {
    return undefined;
  }
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    throw new Error(`${fieldName} must be a non-empty string when provided`);
  }
  if (/[\0\r\n]/.test(trimmed)) {
    throw new Error(`${fieldName} contains invalid control characters`);
  }
  if (trimmed.startsWith('-')) {
    throw new Error(`${fieldName} must not start with "-"`);
  }
  return trimmed;
}

function appendCommonCliFlags(args: string[], params: AgyCommonCliFlags): void {
  if (params.sandbox) {
    args.push('--sandbox');
  }
  if (params.skipPermissions) {
    args.push('--dangerously-skip-permissions');
  }
  if (params.mode !== 'default') {
    args.push('--mode', params.mode);
  }
  if (params.model) {
    args.push('--model', params.model);
  }
  if (params.effort) {
    args.push('--effort', params.effort);
  }
  if (params.continueRecent && params.conversationId) {
    throw new Error('Cannot pass both continue_recent and conversation_id at the same time');
  }
  if (params.continueRecent) {
    args.push('--continue');
  }
  if (params.conversationId) {
    args.push('--conversation', params.conversationId);
  }
  if (params.agent) {
    args.push('--agent', params.agent);
  }
  if (params.project) {
    args.push('--project', params.project);
  }
  if (params.newProject) {
    args.push('--new-project');
  }
  if (params.remoteControl) {
    args.push('--remote-control');
  }
  if (params.remoteAgent) {
    args.push('--remote-agent');
  }
  if (params.addDirs && params.addDirs.length > 0) {
    for (const dir of params.addDirs) {
      args.push('--add-dir', dir);
    }
  }
  if (params.logFile) {
    args.push('--log-file', params.logFile);
  }
  if (params.settings) {
    args.push('--settings', params.settings);
  }
}

/**
 * Builds exact CLI arguments for non-interactive `agy -p` execution.
 */
export function buildAgyArgs(
  params: AgyCommonCliFlags & {
    prompt: string;
  }
): string[] {
  const args: string[] = ['-p', params.prompt, '--output-format', 'stream-json'];
  appendCommonCliFlags(args, params);
  return args;
}

/**
 * Builds exact CLI arguments for interactive terminal `agy` startup.
 */
export function buildInteractiveAgyArgs(
  params: AgyCommonCliFlags & {
    prompt?: string;
  }
): string[] {
  const args: string[] = [];
  if (params.prompt !== undefined) {
    if (params.prompt.includes('\0')) {
      throw new Error('prompt must not contain null bytes');
    }
    if (params.prompt.trim().length > 0) {
      args.push('-i', params.prompt);
    }
  }
  appendCommonCliFlags(args, params);
  return args;
}

export class JobManager {
  private readonly config: AppConfig;
  private readonly spawnFn: SpawnFn;
  private readonly customKillTree?: (child: ChildProcessLike) => Promise<void>;
  private readonly hasCustomSpawn: boolean;
  private readonly maxConcurrentJobs: number;
  private readonly maxRetainedFinishedJobs: number;
  private readonly taskTimeoutMs: number;
  private readonly log: Logger;

  private readonly jobs = new Map<string, InternalJobRecord>();
  private readonly queue: string[] = [];

  constructor(options: JobManagerOptions) {
    this.config = options.config;
    this.spawnFn = options.spawn ?? spawn;
    this.customKillTree = options.killProcessTree;
    this.hasCustomSpawn = Boolean(options.spawn);
    this.maxConcurrentJobs = options.maxConcurrentJobs ?? DEFAULT_MAX_CONCURRENT_JOBS;
    this.maxRetainedFinishedJobs =
      options.maxRetainedFinishedJobs ?? DEFAULT_MAX_RETAINED_FINISHED_JOBS;
    this.taskTimeoutMs = options.taskTimeoutMs ?? options.config.agyTaskTimeoutMs;
    this.log = options.logger ?? createLogger('job-manager');
  }

  private runningCount(): number {
    let count = 0;
    for (const job of this.jobs.values()) {
      if (job.status === 'running') {
        count += 1;
      }
    }
    return count;
  }

  private async readBridgeDefaultEffort(): Promise<AgyEffortLevel | undefined> {
    const prefsPath = path.join(this.config.dataDir, 'bridge-preferences.json');
    try {
      const prefs = await readJsonFileOrDefault<unknown>(prefsPath, null);
      if (!isRecord(prefs)) {
        return undefined;
      }
      const rawEffort = prefs.defaultEffort ?? prefs.effort;
      if (
        typeof rawEffort === 'string' &&
        (AGY_EFFORT_LEVELS as readonly string[]).includes(rawEffort)
      ) {
        return rawEffort as AgyEffortLevel;
      }
      return undefined;
    } catch (err) {
      this.log.warn('Failed to read optional bridge-preferences.json; ignoring defaultEffort', {
        prefsPath,
        error: err instanceof Error ? err.message : String(err),
      });
      return undefined;
    }
  }

  private validateModel(model: string | undefined): string | undefined {
    return validateAgyFlagValue(model, 'model');
  }

  private validateMode(mode: AgySandboxMode | undefined): AgySandboxMode {
    const effective = mode ?? this.config.agyDefaultSandboxMode;
    if (!(AGY_SANDBOX_MODES as readonly string[]).includes(effective)) {
      throw new Error(
        `Invalid mode "${effective}". Allowed values: ${AGY_SANDBOX_MODES.join(', ')}`
      );
    }
    return effective;
  }

  private validateEffort(effort: AgyEffortLevel | undefined): AgyEffortLevel | undefined {
    if (effort === undefined) {
      return undefined;
    }
    if (!(AGY_EFFORT_LEVELS as readonly string[]).includes(effort)) {
      throw new Error(
        `Invalid effort "${effort}". Allowed values: ${AGY_EFFORT_LEVELS.join(', ')}`
      );
    }
    return effort;
  }

  async startJob(params: StartJobParams): Promise<StartJobResult> {
    if (typeof params.prompt !== 'string' || params.prompt.trim().length === 0) {
      throw new Error('prompt must be a non-empty string');
    }
    if (params.prompt.includes('\0')) {
      throw new Error('prompt must not contain null bytes');
    }

    const resolvedProjectPath = assertInsideRoot(
      params.project_path,
      this.config.allowedWorkspaceRoot
    );

    let dirStat;
    try {
      dirStat = await fsPromises.stat(resolvedProjectPath);
    } catch {
      throw new Error(`Project directory does not exist: ${resolvedProjectPath}`);
    }
    if (!dirStat.isDirectory()) {
      throw new Error(`project_path is not a directory: ${resolvedProjectPath}`);
    }

    const model = this.validateModel(params.model);
    const mode = this.validateMode(params.mode);
    const effort = this.validateEffort(params.effort) ?? (await this.readBridgeDefaultEffort());
    const sandbox = params.sandbox !== false && this.config.agyUseSandbox;
    const skipPermissions = params.skip_permissions ?? Boolean(this.config.agySkipPermissions);
    const continueRecent = params.continue_recent ? true : undefined;
    const resumeConversationId = validateAgyFlagValue(params.conversation_id, 'conversation_id');
    if (continueRecent && resumeConversationId) {
      throw new Error('Cannot pass both continue_recent and conversation_id at the same time');
    }
    const agent = validateAgyFlagValue(params.agent, 'agent');
    const project = validateAgyFlagValue(params.project, 'project');

    let addDirs: string[] | undefined;
    if (params.add_dirs && params.add_dirs.length > 0) {
      addDirs = [];
      for (const rawDir of params.add_dirs) {
        const resolvedExtra = assertInsideRoot(rawDir, this.config.allowedWorkspaceRoot);
        let extraStat;
        try {
          extraStat = await fsPromises.stat(resolvedExtra);
        } catch {
          throw new Error(`add_dirs directory does not exist: ${resolvedExtra}`);
        }
        if (!extraStat.isDirectory()) {
          throw new Error(`add_dirs path is not a directory: ${resolvedExtra}`);
        }
        addDirs.push(resolvedExtra);
      }
    }

    const nowMs = Date.now();
    const jobId = crypto.randomUUID();

    const record: InternalJobRecord = {
      id: jobId,
      status: 'queued',
      projectPath: resolvedProjectPath,
      prompt: params.prompt,
      promptPreview: truncateText(toOneLine(params.prompt), 120),
      mode,
      sandbox,
      skipPermissions,
      model,
      effort,
      ...(continueRecent ? { continueRecent } : {}),
      ...(resumeConversationId ? { resumeConversationId } : {}),
      ...(addDirs ? { addDirs } : {}),
      ...(agent ? { agent } : {}),
      ...(project ? { project } : {}),
      createdAtMs: nowMs,
      createdAt: new Date(nowMs).toISOString(),
      startedAtMs: null,
      startedAt: null,
      finishedAtMs: null,
      finishedAt: null,
      exitCode: null,
      signal: null,
      conversationId: null,
      summary: null,
      error: null,
      logs: new RingBuffer<string>(this.config.jobRingBufferLines),
      plainStdoutLines: [],
      stderrLines: [],
      agyErrors: [],
      streamErrorPayloads: [],
      lastErrorMessage: null,
      resultErrorMessage: null,
      spawnError: undefined,
      child: null,
      timeoutHandle: null,
      timedOut: false,
      cancelRequested: false,
      settled: false,
      cancelPromise: null,
      closeWaiters: [],
    };

    this.jobs.set(jobId, record);

    if (this.runningCount() < this.maxConcurrentJobs) {
      this.launchJob(record);
    } else {
      this.queue.push(jobId);
      record.logs.push(
        `[bridge] Job queued (active=${this.runningCount()}/${this.maxConcurrentJobs})`
      );
      this.log.info('Queued agy job', {
        job_id: jobId,
        project_path: resolvedProjectPath,
        queue_length: this.queue.length,
      });
    }

    return {
      job_id: record.id,
      status: record.status === 'running' ? 'running' : 'queued',
      project_path: record.projectPath,
      mode: record.mode,
      sandbox: record.sandbox,
      ...(params.skip_permissions !== undefined ? { skip_permissions: record.skipPermissions } : {}),
      ...(record.model ? { model: record.model } : {}),
      ...(record.effort ? { effort: record.effort } : {}),
      ...(record.continueRecent ? { continue_recent: true } : {}),
      ...(record.resumeConversationId ? { conversation_id: record.resumeConversationId } : {}),
      ...(record.agent ? { agent: record.agent } : {}),
      ...(record.project ? { project: record.project } : {}),
      created_at: record.createdAt,
      started_at: record.startedAt,
    };
  }

  private launchJob(record: InternalJobRecord): void {
    const startMs = Date.now();
    record.status = 'running';
    record.startedAtMs = startMs;
    record.startedAt = new Date(startMs).toISOString();

    const args = buildAgyArgs({
      prompt: record.prompt,
      mode: record.mode,
      sandbox: record.sandbox,
      skipPermissions: record.skipPermissions,
      model: record.model,
      effort: record.effort,
      continueRecent: record.continueRecent,
      conversationId: record.resumeConversationId,
      addDirs: record.addDirs,
      agent: record.agent,
      project: record.project,
    });

    record.logs.push(
      `[bridge] Starting ${this.config.agyBin} in ${record.projectPath} (mode=${record.mode}, sandbox=${record.sandbox}, skipPermissions=${record.skipPermissions})`
    );
    this.log.info('Starting agy job', {
      job_id: record.id,
      project_path: record.projectPath,
      mode: record.mode,
      sandbox: record.sandbox,
      skip_permissions: record.skipPermissions,
      model: record.model,
      effort: record.effort,
    });

    record.timeoutHandle = setTimeout(() => {
      void this.handleTimeout(record);
    }, this.taskTimeoutMs);

    let child: ChildProcessLike;
    try {
      if (/\.(?:cmd|bat)$/i.test(this.config.agyBin.trim())) {
        throw new Error(
          `Refusing to execute .cmd/.bat shim "${this.config.agyBin}"; configure native agy.exe instead.`
        );
      }
      child = this.spawnFn(this.config.agyBin, args, {
        shell: false,
        windowsHide: true,
        cwd: record.projectPath,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    } catch (err) {
      record.spawnError = err;
      const errText = formatSpawnError(err, this.config.agyBin);
      record.logs.push(`[bridge:error] ${errText}`);
      this.finalizeJob(record, null, null);
      this.drainQueue();
      return;
    }

    record.child = child;

    const stdoutDecoder = new StringDecoder('utf8');
    const stderrDecoder = new StringDecoder('utf8');
    let stdoutRemainder = '';
    let stderrRemainder = '';

    child.stdout?.on('data', (chunk: Buffer | string) => {
      const text = typeof chunk === 'string' ? chunk : stdoutDecoder.write(chunk);
      stdoutRemainder += text;
      const parts = stdoutRemainder.split('\n');
      stdoutRemainder = parts.pop() ?? '';
      for (const line of parts) {
        this.handleStdoutLine(record, line);
      }
    });

    child.stderr?.on('data', (chunk: Buffer | string) => {
      const text = typeof chunk === 'string' ? chunk : stderrDecoder.write(chunk);
      stderrRemainder += text;
      const parts = stderrRemainder.split('\n');
      stderrRemainder = parts.pop() ?? '';
      for (const line of parts) {
        this.handleStderrLine(record, line);
      }
    });

    const flushStreams = (): void => {
      const tailOut = stdoutRemainder + stdoutDecoder.end();
      stdoutRemainder = '';
      if (tailOut.length > 0) {
        this.handleStdoutLine(record, tailOut);
      }

      const tailErr = stderrRemainder + stderrDecoder.end();
      stderrRemainder = '';
      if (tailErr.length > 0) {
        this.handleStderrLine(record, tailErr);
      }
    };

    child.on('error', (err: unknown) => {
      record.spawnError = err;
      const errText = formatSpawnError(err, this.config.agyBin);
      record.logs.push(`[bridge:error] ${errText}`);
      flushStreams();
      this.finalizeJob(record, null, null);
      this.resolveCloseWaiters(record);
      this.drainQueue();
    });

    child.on('close', (code: number | null, signal: NodeJS.Signals | null) => {
      flushStreams();
      this.finalizeJob(record, code, signal);
      this.resolveCloseWaiters(record);
      this.drainQueue();
    });
  }

  private handleStdoutLine(record: InternalJobRecord, rawLine: string): void {
    const line = rawLine.replace(/\r$/, '');
    if (!line.trim()) {
      return;
    }

    const trimmed = line.trim();
    if (trimmed.startsWith('{')) {
      try {
        const parsed: unknown = JSON.parse(trimmed);
        if (isRecord(parsed)) {
          this.handleStreamJsonObject(record, parsed, trimmed);
          return;
        }
      } catch {
        // Fall through to plain-text handling
      }
    }

    const agyErr = parseAgyErrorLine(trimmed);
    if (agyErr) {
      record.agyErrors.push(agyErr);
      const errText = extractErrorText(agyErr);
      if (errText) {
        record.lastErrorMessage = errText;
      }
    }

    pushBounded(record.plainStdoutLines, line);
    record.logs.push(line);
  }

  private handleStreamJsonObject(
    record: InternalJobRecord,
    obj: Record<string, unknown>,
    rawTrimmed: string
  ): void {
    const eventType = getStringProp(obj, 'event') ?? getStringProp(obj, 'type');

    if (eventType === 'init') {
      const initPayload = isRecord(obj.init) ? obj.init : obj;
      const convId =
        getStringProp(initPayload, 'conversation_id') ??
        getStringProp(initPayload, 'session_id');
      if (convId) {
        record.conversationId = convId;
      }
      const model = getStringProp(initPayload, 'model');
      const parts = ['[init]'];
      if (convId) parts.push(`conversation=${convId}`);
      if (model) parts.push(`model=${model}`);
      record.logs.push(parts.join(' '));
      return;
    }

    if (
      eventType === 'step_update' ||
      eventType === 'step' ||
      eventType === 'progress' ||
      eventType === 'assistant' ||
      eventType === 'tool_use' ||
      eventType === 'tool_result'
    ) {
      const stepObj = isRecord(obj.step_update) ? obj.step_update : obj;
      const status = getStringProp(stepObj, 'status')?.toUpperCase();
      if (stepObj.error !== undefined || status === 'ERROR' || status === 'FAILED') {
        record.streamErrorPayloads.push(stepObj);
      }
      record.logs.push(formatStepUpdate(obj));
      return;
    }

    if (eventType === 'command_result') {
      const cmd = isRecord(obj.command) ? obj.command : undefined;
      const cmdName = cmd ? getStringProp(cmd, 'name') : undefined;
      record.logs.push(`[command_result] ${cmdName ?? 'ok'}`);
      return;
    }

    if (eventType === 'result') {
      const res = isRecord(obj.result) ? obj.result : obj;
      const convId = getStringProp(res, 'conversation_id');
      if (convId) {
        record.conversationId = convId;
      }

      const responseText = getStringProp(res, 'response');
      if (responseText !== undefined) {
        record.summary = responseText;
      } else if (res.structured_output !== undefined) {
        record.summary =
          typeof res.structured_output === 'string'
            ? res.structured_output
            : JSON.stringify(res.structured_output);
      }

      const statusRaw = getStringProp(res, 'status');
      const statusUpper = statusRaw ? statusRaw.toUpperCase() : '';
      const hasError =
        res.error !== undefined ||
        (statusUpper !== '' &&
          statusUpper !== 'SUCCESS' &&
          statusUpper !== 'OK' &&
          statusUpper !== 'COMPLETED');

      if (hasError) {
        record.streamErrorPayloads.push(obj);
        const errMsg =
          extractErrorText(res.error) ??
          getStringProp(res, 'finished_reason') ??
          statusRaw ??
          'Agent reported an error result';
        record.resultErrorMessage = errMsg;
        record.logs.push(`[result:${statusUpper || 'ERROR'}] ${truncateText(errMsg, 400)}`);
      } else {
        const preview = record.summary ? truncateText(toOneLine(record.summary), 300) : 'done';
        record.logs.push(`[result:${statusUpper || 'SUCCESS'}] ${preview}`);
      }
      return;
    }

    if (eventType === 'error') {
      record.streamErrorPayloads.push(obj);
      const errMsg =
        extractErrorText(obj.error ?? obj.message ?? obj.short_error ?? obj) ?? 'Unknown error';
      record.resultErrorMessage = errMsg;
      record.logs.push(`[error] ${truncateText(errMsg, 400)}`);
      return;
    }

    if (obj.error !== undefined) {
      record.streamErrorPayloads.push(obj);
    }
    record.logs.push(`[${eventType ?? 'event'}] ${truncateText(rawTrimmed, 300)}`);
  }

  private handleStderrLine(record: InternalJobRecord, rawLine: string): void {
    const line = rawLine.replace(/\r$/, '');
    if (!line.trim()) {
      return;
    }
    pushBounded(record.stderrLines, line);
    record.logs.push(`[stderr] ${line}`);

    const agyErr = parseAgyErrorLine(line);
    if (agyErr) {
      record.agyErrors.push(agyErr);
      const errText = extractErrorText(agyErr);
      if (errText) {
        record.lastErrorMessage = errText;
      }
    }
  }

  private finalizeJob(
    record: InternalJobRecord,
    exitCode: number | null,
    signal: string | null
  ): void {
    if (record.settled) {
      return;
    }
    record.settled = true;

    if (record.timeoutHandle !== null) {
      clearTimeout(record.timeoutHandle);
      record.timeoutHandle = null;
    }

    const finishedMs = Date.now();
    record.finishedAtMs = finishedMs;
    record.finishedAt = new Date(finishedMs).toISOString();
    record.exitCode = exitCode;
    record.signal = signal;

    if (record.cancelRequested) {
      record.status = 'cancelled';
      record.error = record.error ?? 'Job cancelled';
      this.log.info('Job cancelled', { job_id: record.id, exit_code: exitCode, signal });
      this.pruneFinishedJobs();
      return;
    }

    const quota = detectQuotaFromOutput({
      exitCode,
      stdoutLines: record.plainStdoutLines,
      stderrLines: record.stderrLines,
      agyErrors: record.agyErrors,
      streamErrorPayloads: record.streamErrorPayloads,
    });

    if (quota.detected) {
      record.status = 'quota_exceeded';
      record.quotaMessage = QUOTA_EXCEEDED_MESSAGE;
      record.error = record.error ?? `Quota/rate-limit detected (${quota.reason ?? 'unknown'})`;
      record.logs.push(
        `[bridge:quota] Quota/rate-limit detected (${quota.reason ?? 'unknown'}). ${QUOTA_EXCEEDED_MESSAGE}`
      );
      this.log.warn('Job hit Antigravity quota limit', {
        job_id: record.id,
        reason: quota.reason,
        source: quota.source,
        exit_code: exitCode,
      });
      this.pruneFinishedJobs();
      return;
    }

    if (record.timedOut) {
      record.status = 'failed';
      record.error = `Task timed out after ${this.taskTimeoutMs}ms`;
      this.log.warn('Job timed out', { job_id: record.id, timeout_ms: this.taskTimeoutMs });
      this.pruneFinishedJobs();
      return;
    }

    if (record.spawnError !== undefined) {
      record.status = 'failed';
      record.error = formatSpawnError(record.spawnError, this.config.agyBin);
      this.log.error('Job failed to spawn', { job_id: record.id, error: record.error });
      this.pruneFinishedJobs();
      return;
    }

    if (exitCode === 0 && !record.resultErrorMessage) {
      record.status = 'completed';
      if (record.summary === null && record.plainStdoutLines.length > 0) {
        record.summary = record.plainStdoutLines.join('\n');
      }
      this.log.info('Job completed', {
        job_id: record.id,
        duration_ms: this.computeDurationMs(record),
      });
      this.pruneFinishedJobs();
      return;
    }

    record.status = 'failed';
    record.error =
      record.resultErrorMessage ??
      record.lastErrorMessage ??
      record.stderrLines.at(-1) ??
      (exitCode !== null
        ? `Process exited with code ${exitCode}`
        : `Process terminated by signal ${signal ?? 'unknown'}`);
    this.log.warn('Job failed', {
      job_id: record.id,
      exit_code: exitCode,
      signal,
      error: record.error,
    });
    this.pruneFinishedJobs();
  }

  private async killChildProcessTree(child: ChildProcessLike): Promise<void> {
    if (this.customKillTree) {
      await this.customKillTree(child);
      return;
    }
    if (this.hasCustomSpawn && !('spawnfile' in child)) {
      try {
        child.kill('SIGKILL');
      } catch {
        try {
          child.kill();
        } catch {
          // Already terminated
        }
      }
      return;
    }
    await killProcessTree(child);
  }

  private waitForChildClose(record: InternalJobRecord, timeoutMs: number): Promise<void> {
    if (record.settled) {
      return Promise.resolve();
    }
    return new Promise((resolve) => {
      let settled = false;
      const done = () => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          resolve();
        }
      };
      const timer = setTimeout(done, timeoutMs);
      record.closeWaiters.push(done);
    });
  }

  private resolveCloseWaiters(record: InternalJobRecord): void {
    while (record.closeWaiters.length > 0) {
      const resolve = record.closeWaiters.shift();
      resolve?.();
    }
  }

  private async handleTimeout(record: InternalJobRecord): Promise<void> {
    if (record.settled || record.cancelRequested) {
      return;
    }
    record.timedOut = true;
    record.timeoutHandle = null;
    record.logs.push(
      `[bridge:timeout] Task timed out after ${this.taskTimeoutMs}ms; terminating process tree`
    );
    if (record.child) {
      await this.killChildProcessTree(record.child);
      await this.waitForChildClose(record, PROCESS_CLOSE_WAIT_TIMEOUT_MS);
    }
    if (!record.settled) {
      this.finalizeJob(record, null, 'SIGKILL');
      this.resolveCloseWaiters(record);
      this.drainQueue();
    }
  }

  private drainQueue(): void {
    while (this.runningCount() < this.maxConcurrentJobs && this.queue.length > 0) {
      const nextId = this.queue.shift();
      if (!nextId) {
        continue;
      }
      const nextRecord = this.jobs.get(nextId);
      if (nextRecord && nextRecord.status === 'queued') {
        this.launchJob(nextRecord);
      }
    }
  }

  private pruneFinishedJobs(): void {
    if (this.maxRetainedFinishedJobs <= 0) {
      return;
    }
    const finished: InternalJobRecord[] = [];
    for (const job of this.jobs.values()) {
      if (job.status !== 'queued' && job.status !== 'running') {
        finished.push(job);
      }
    }
    if (finished.length <= this.maxRetainedFinishedJobs) {
      return;
    }
    finished.sort((a, b) => (a.finishedAtMs ?? a.createdAtMs) - (b.finishedAtMs ?? b.createdAtMs));
    const excess = finished.length - this.maxRetainedFinishedJobs;
    for (let i = 0; i < excess; i++) {
      this.jobs.delete(finished[i].id);
    }
  }

  private computeDurationMs(record: InternalJobRecord): number {
    if (record.startedAtMs === null) {
      return 0;
    }
    const endMs = record.finishedAtMs ?? Date.now();
    return Math.max(0, endMs - record.startedAtMs);
  }

  private toJobStatus(record: InternalJobRecord, tailLines?: number): JobStatusResult {
    const limit = tailLines ?? DEFAULT_TAIL_LINES;
    return {
      job_id: record.id,
      status: record.status,
      project_path: record.projectPath,
      mode: record.mode,
      sandbox: record.sandbox,
      ...(record.model ? { model: record.model } : {}),
      ...(record.effort ? { effort: record.effort } : {}),
      created_at: record.createdAt,
      started_at: record.startedAt,
      finished_at: record.finishedAt,
      duration_ms: this.computeDurationMs(record),
      exit_code: record.exitCode,
      signal: record.signal,
      conversation_id: record.conversationId,
      summary: record.summary,
      error: record.error,
      ...(record.status === 'quota_exceeded' && record.quotaMessage
        ? { quota_message: record.quotaMessage }
        : {}),
      tail_lines: record.logs.tail(limit),
      total_log_lines: record.logs.totalPushed,
    };
  }

  getJobStatus(jobId: string, tailLines?: number): JobStatusResult {
    const record = this.jobs.get(jobId);
    if (!record) {
      throw new JobNotFoundError(jobId);
    }
    return this.toJobStatus(record, tailLines);
  }

  getCounts(): JobCounts {
    const counts: JobCounts = {
      running: 0,
      queued: 0,
      completed: 0,
      failed: 0,
      quota_exceeded: 0,
      cancelled: 0,
      total: this.jobs.size,
    };
    for (const job of this.jobs.values()) {
      counts[job.status] += 1;
    }
    return counts;
  }

  listJobs(): ListJobsResult {
    const counts = this.getCounts();
    const tasks: JobSummaryItem[] = Array.from(this.jobs.values())
      .sort((a, b) => b.createdAtMs - a.createdAtMs)
      .map((record) => ({
        job_id: record.id,
        status: record.status,
        project_path: record.projectPath,
        prompt_preview: record.promptPreview,
        mode: record.mode,
        sandbox: record.sandbox,
        ...(record.model ? { model: record.model } : {}),
        ...(record.effort ? { effort: record.effort } : {}),
        created_at: record.createdAt,
        started_at: record.startedAt,
        finished_at: record.finishedAt,
        duration_ms: this.computeDurationMs(record),
        exit_code: record.exitCode,
        ...(record.status === 'quota_exceeded' && record.quotaMessage
          ? { quota_message: record.quotaMessage }
          : {}),
      }));

    return { counts, tasks };
  }

  async cancelJob(jobId: string): Promise<JobStatusResult> {
    const record = this.jobs.get(jobId);
    if (!record) {
      throw new JobNotFoundError(jobId);
    }

    if (
      record.status === 'completed' ||
      record.status === 'failed' ||
      record.status === 'quota_exceeded' ||
      record.status === 'cancelled'
    ) {
      return this.toJobStatus(record);
    }

    if (record.status === 'queued') {
      const qIndex = this.queue.indexOf(jobId);
      if (qIndex !== -1) {
        this.queue.splice(qIndex, 1);
      }
      record.cancelRequested = true;
      record.logs.push('[bridge] Job cancelled while queued');
      this.finalizeJob(record, null, null);
      return this.toJobStatus(record);
    }

    if (record.cancelPromise) {
      return record.cancelPromise;
    }

    record.cancelRequested = true;
    if (record.timeoutHandle !== null) {
      clearTimeout(record.timeoutHandle);
      record.timeoutHandle = null;
    }
    record.logs.push('[bridge] Cancellation requested; terminating process tree');

    record.cancelPromise = (async () => {
      if (record.child) {
        await this.killChildProcessTree(record.child);
        await this.waitForChildClose(record, PROCESS_CLOSE_WAIT_TIMEOUT_MS);
      }
      if (!record.settled) {
        this.finalizeJob(record, null, 'SIGKILL');
        this.resolveCloseWaiters(record);
        this.drainQueue();
      }
      return this.toJobStatus(record);
    })();

    try {
      return await record.cancelPromise;
    } finally {
      record.cancelPromise = null;
    }
  }

  async cancelAll(): Promise<string[]> {
    const cancelledIds: string[] = [];

    // Cancel queued jobs first so cancelling running jobs does not drain queued ones during shutdown.
    const queuedIds = [...this.queue];
    for (const jobId of queuedIds) {
      await this.cancelJob(jobId);
      cancelledIds.push(jobId);
    }

    const runningIds: string[] = [];
    for (const job of this.jobs.values()) {
      if (job.status === 'running') {
        runningIds.push(job.id);
      }
    }

    await Promise.allSettled(
      runningIds.map(async (jobId) => {
        await this.cancelJob(jobId);
        cancelledIds.push(jobId);
      })
    );

    return cancelledIds;
  }
}
