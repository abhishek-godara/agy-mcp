import type { ChildProcess, SpawnOptions } from 'node:child_process';
import type { AgyAccountProfile, AgyCliBackend, AgySandboxMode } from '../../config.js';
import type { AgyEffortLevel } from '../../jobs/types.js';
import type { AccessPolicyStore, CallerAccessContext } from '../../security/access-policy.js';
import type { GuiHelperExecFn } from '../gui-tools.js';
import type { AppConfig } from '../../config.js';

export const SESSION_ID_PATTERN = /^[a-zA-Z0-9_-]{4,64}$/;
export const DEFAULT_TERMINAL_WAIT_MS = 1600;
export const SWITCH_EXIT_WAIT_MS = 2400;
export const MAX_CLI_SESSIONS_LISTED = 20;
export const MAX_LOG_TAIL_BYTES = 64 * 1024;
export const PROFILE_AUTH_EMAIL_CACHE_TTL_MS = 5 * 60_000;
export const WSL_LOG_SCAN_TIMEOUT_MS = 1200;
export const CHILD_PID_CACHE_TTL_MS = 250;
export const VERBOSE_SETTINGS_CONTENT = '{\n  "verbosity": "high"\n}\n';
export const QUAD_TILE_ORDER = ['top_left', 'top_right', 'bottom_left', 'bottom_right'] as const;

export interface CliExecResult {
  exitCode: number | null;
  stdout: string;
  stderr: string;
}

export type CliExecFn = (
  bin: string,
  args: readonly string[],
  opts?: { cwd?: string; timeoutMs?: number }
) => Promise<CliExecResult>;

export type TerminalSpawnFn = (
  command: string,
  args: readonly string[],
  options: SpawnOptions
) => Pick<ChildProcess, 'pid' | 'unref' | 'on'>;

export interface ResolvedTerminalLauncher {
  kind: 'wt' | 'powershell';
  bin: string;
}

export interface AgyCliToolsDeps {
  config: AppConfig;
  helperBin?: string;
  execGuiHelper?: GuiHelperExecFn;
  execCli?: CliExecFn;
  spawnTerminal?: TerminalSpawnFn;
  findTerminalBin?: () => Promise<ResolvedTerminalLauncher>;
  findChildAgyPids?: (shellPid: number) => Promise<number[]>;
  killProcessTree?: (pid: number) => Promise<void>;
}

export interface ParsedAgyModel {
  id: string;
  label: string;
}

export interface ParsedAgyConversation {
  id: string;
  size: string;
  modified: string;
  status: string;
  title: string;
}

export interface CliRuntimeState {
  status?: string;
  shellPid?: number;
  supportsLoop?: boolean;
  workingDir?: string;
  startedAt?: string;
  endedAt?: string;
  exitCode?: number | null;
}

export interface TrackedCliSessionRecord {
  sessionId: string;
  title: string;
  account?: string;
  ownerClientId?: string;
  ownerMcpSessionId?: string;
  conversationId?: string;
  backend?: AgyCliBackend;
  wslDistro?: string;
  wslUser?: string;
  wslWorkingDir?: string;
  autoSnap?: string;
  workingDir: string;
  terminalKind: 'wt' | 'powershell';
  processHint: string;
  agyBin: string;
  agyArgs: string[];
  model?: string;
  effort?: AgyEffortLevel;
  mode: AgySandboxMode;
  sandbox: boolean;
  skipPermissions: boolean;
  promptPreview?: string;
  launcherScript: string;
  logFile: string;
  runtimeFile: string;
  nextLaunchFile?: string;
  hwnd?: number;
  createdAt: string;
  updatedAt?: string;
  closedAt?: string;
}

export type TrackedCliSessionWithRuntime = TrackedCliSessionRecord & {
  runtime?: CliRuntimeState;
};

export interface HelperWindowEntry {
  hwnd?: number;
  pid?: number;
  processName?: string;
  title?: string;
  monitorDevice?: string;
  isMinimized?: boolean;
  isMaximized?: boolean;
  isForeground?: boolean;
}

export interface HelperScreenEntry {
  index: number;
  deviceName?: string;
  primary: boolean;
  bounds?: { left: number; top: number; width: number; height: number };
  workingArea?: { left: number; top: number; width: number; height: number };
}

export interface NormalizedModelAndEffort {
  model?: string;
  effort?: AgyEffortLevel;
  derivedTier?: AgyEffortLevel;
  baseModel?: string;
}

export interface InSessionSwitchPlan {
  pendingInputs: Array<{ text?: string; keys?: readonly string[] }>;
  commandsSent: string[];
  nextModel?: string;
  nextEffort?: AgyEffortLevel;
  nextMode: AgySandboxMode;
  cycledModeWithHotkey: boolean;
  openedInteractiveModelPicker: boolean;
}

export interface ToolExtraContext {
  authInfo?: { clientId?: string };
  sessionId?: string;
}

export interface AccountBindingRecord {
  account: string;
  backend: AgyCliBackend;
  wslDistro?: string;
  wslUser?: string;
  updatedAt: string;
}

export type AccountBindingsMap = Record<string, AccountBindingRecord>;

export interface ResolvedCallerAccount {
  clientId?: string;
  profile: AgyAccountProfile;
  source: 'explicit' | 'client_binding' | 'client_default' | 'default';
}

export interface AccountPoolEntry {
  status: 'available' | 'quota_exhausted';
  exhaustedAt?: string;
  cooldownUntil?: string;
  reason?: string;
  authEmail?: string;
  leasedToClientId?: string;
  leasedSessionId?: string;
  leasedAt?: string;
  updatedAt: string;
}

export type AccountPoolMap = Record<string, AccountPoolEntry>;

export interface PoolAccountStatusItem {
  account: string;
  profile: AgyAccountProfile;
  lane?: string;
  isReserve: boolean;
  state: 'active' | 'idle_stopped' | 'quota_exhausted';
  quotaStatus: 'available' | 'quota_exhausted';
  isActive: boolean;
  activeWindowCount: number;
  activeSessions: TrackedCliSessionWithRuntime[];
  activeOwnerClientIds: string[];
  activeOwnerMcpSessionIds: string[];
  exhaustedAt?: string;
  cooldownUntil?: string;
  reason?: string;
  authEmail?: string;
  activeOwnerClientId?: string;
  activeSession?: TrackedCliSessionWithRuntime;
  hwnd?: number;
  workingDir?: string;
}

export interface RetireAccountSessionResult {
  account: string;
  closedSessionIds: string[];
  closedHwnds: number[];
  previousWorkingDir?: string;
}

export interface PoolStatusReportOpts {
  snapshot: readonly PoolAccountStatusItem[];
  callerClientId?: string;
  callerAccess?: CallerAccessContext;
  accessPolicy?: AccessPolicyStore;
  logTailLines?: number;
  refreshAuthEmails?: boolean;
  persistDiscoveredEmails?: boolean;
}

export interface LaunchOrFailoverArgs {
  session_id?: string;
  new_window?: boolean;
  lane?: string;
  working_dir?: string;
  prompt?: string;
  model?: string;
  effort?: AgyEffortLevel;
  mode?: AgySandboxMode;
  sandbox?: boolean;
  skip_permissions?: boolean;
  continue_recent?: boolean;
  conversation_id?: string;
  add_dirs?: string[];
  agent?: string;
  project?: string;
  new_project?: boolean;
  remote_control?: boolean;
  remote_agent?: boolean;
  reuse_existing?: boolean;
  verbose?: boolean;
  title?: string;
  monitor_index?: number;
  snap?: 'left' | 'right' | 'top_left' | 'top_right' | 'bottom_left' | 'bottom_right' | 'maximize';
  restore_focus?: boolean;
  wait_ms?: number;
  include_screenshot?: boolean;
  account?: string;
  backend?: AgyCliBackend;
  wsl_distro?: string;
  wsl_user?: string;
  bind_to_caller?: boolean;
  failover?: boolean;
  force_takeover?: boolean;
  reason?: string;
  cooldown_minutes?: number;
}
