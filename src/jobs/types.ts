import type { ChildProcess, SpawnOptions } from 'node:child_process';
import type { EventEmitter } from 'node:events';
import type { Readable } from 'node:stream';
import type { AgySandboxMode, AppConfig } from '../config.js';
import type { Logger } from '../utils/logger.js';

export const AGY_EFFORT_LEVELS = ['low', 'medium', 'high', 'xhigh', 'max'] as const;
export type AgyEffortLevel = (typeof AGY_EFFORT_LEVELS)[number];

export type JobStatus =
  | 'queued'
  | 'running'
  | 'completed'
  | 'failed'
  | 'quota_exceeded'
  | 'cancelled';

export interface StartJobParams {
  project_path: string;
  prompt: string;
  model?: string;
  mode?: AgySandboxMode;
  effort?: AgyEffortLevel;
  sandbox?: boolean;
  skip_permissions?: boolean;
  continue_recent?: boolean;
  conversation_id?: string;
  add_dirs?: string[];
  agent?: string;
  project?: string;
}

export interface StartJobResult {
  job_id: string;
  status: 'queued' | 'running';
  project_path: string;
  mode: AgySandboxMode;
  sandbox: boolean;
  skip_permissions?: boolean;
  model?: string;
  effort?: AgyEffortLevel;
  continue_recent?: boolean;
  conversation_id?: string;
  agent?: string;
  project?: string;
  created_at: string;
  started_at: string | null;
}

export interface JobStatusResult {
  job_id: string;
  status: JobStatus;
  project_path: string;
  mode: AgySandboxMode;
  sandbox: boolean;
  model?: string;
  effort?: AgyEffortLevel;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  duration_ms: number;
  exit_code: number | null;
  signal: string | null;
  conversation_id: string | null;
  summary: string | null;
  error: string | null;
  quota_message?: string;
  tail_lines: string[];
  total_log_lines: number;
}

export interface JobSummaryItem {
  job_id: string;
  status: JobStatus;
  project_path: string;
  prompt_preview: string;
  mode: AgySandboxMode;
  sandbox: boolean;
  model?: string;
  effort?: AgyEffortLevel;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  duration_ms: number;
  exit_code: number | null;
  quota_message?: string;
}

export interface JobCounts {
  running: number;
  queued: number;
  completed: number;
  failed: number;
  quota_exceeded: number;
  cancelled: number;
  total: number;
}

export interface ListJobsResult {
  counts: JobCounts;
  tasks: JobSummaryItem[];
}

export interface ChildProcessLike extends EventEmitter {
  pid?: number;
  stdout: Readable | null;
  stderr: Readable | null;
  killed?: boolean;
  exitCode?: number | null;
  signalCode?: NodeJS.Signals | null;
  kill(signal?: NodeJS.Signals | number): boolean;
}

export type SpawnFn = (
  command: string,
  args: readonly string[],
  options: SpawnOptions
) => ChildProcessLike | ChildProcess;

export interface JobManagerOptions {
  config: AppConfig;
  spawn?: SpawnFn;
  killProcessTree?: (child: ChildProcessLike) => Promise<void>;
  maxConcurrentJobs?: number;
  maxRetainedFinishedJobs?: number;
  taskTimeoutMs?: number;
  logger?: Logger;
}
