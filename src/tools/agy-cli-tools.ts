import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { AGY_CLI_BACKENDS, AGY_SANDBOX_MODES } from '../config.js';
import { AGY_EFFORT_LEVELS } from '../jobs/types.js';
import { createGuardedRunner } from '../security/guardrails.js';
import { assertToolActionContract, formatActionRequirementsHint } from './action-contracts.js';
import {
  logTailLinesAliasFields,
  msDurationField,
  workingDirAliasFields,
} from './schema-primitives.js';
import { createCliLaunchOrFailoverExecutor } from './agy-cli/launch-orchestrator.js';
import { ensureWindowsTrustedWorkspaces, buildTerminalLauncherScript } from './agy-cli/launcher-script.js';
import {
  buildInSessionSwitchInputs,
  detectSessionQuotaInLines,
  extractAuthEmailFromLines,
  getAgyCliReferenceData,
  normalizeModelAndEffort,
  parseAgyAgentsOutput,
  parseAgyConversationsOutput,
  parseAgyModelsOutput,
} from './agy-cli/parsers.js';
import {
  buildPoolStatusSnapshot,
  resolveCallerAccountContext,
  resolvePreferredLaneForPath,
  selectNextAvailablePoolAccount,
  sessionMatchesAccount,
  withPoolStateLock,
} from './agy-cli/pool-state.js';
import {
  handleAccessControlTool,
  handleCliInfoTool,
  handlePoolNonFailoverTool,
  handlePromptTerminalTool,
} from './agy-cli/tool-handlers.js';
import {
  DEFAULT_TERMINAL_WAIT_MS,
  type AccountBindingRecord,
  type AccountBindingsMap,
  type AccountPoolEntry,
  type AccountPoolMap,
  type AgyCliToolsDeps,
  type CliExecFn,
  type CliExecResult,
  type HelperScreenEntry,
  type HelperWindowEntry,
  type InSessionSwitchPlan,
  type NormalizedModelAndEffort,
  type ParsedAgyConversation,
  type ParsedAgyModel,
  type PoolAccountStatusItem,
  type ResolvedCallerAccount,
  type ResolvedTerminalLauncher,
  type TerminalSpawnFn,
  type ToolExtraContext,
  type TrackedCliSessionRecord,
} from './agy-cli/types.js';
import {
  computeAutoTileSnapForSlot,
  defaultExecCli,
  defaultFindChildAgyPids,
  defaultFindTerminalBin,
  defaultKillProcessTree,
  defaultSpawnTerminal,
  getCliDirs,
  resolveTargetScreen,
  withTerminalInputLock,
} from './agy-cli/window-delivery.js';
import {
  sanitizeAccountName,
  sanitizeWslDistro,
  sanitizeWslUser,
  translateArgsForWsl,
  windowsPathToWslPath,
} from './agy-cli/wsl.js';
import { execNativeGuiHelper, type GuiHelperExecFn } from './gui-tools.js';

export {
  buildInSessionSwitchInputs,
  buildPoolStatusSnapshot,
  buildTerminalLauncherScript,
  computeAutoTileSnapForSlot,
  defaultFindTerminalBin,
  detectSessionQuotaInLines,
  ensureWindowsTrustedWorkspaces,
  extractAuthEmailFromLines,
  getAgyCliReferenceData,
  normalizeModelAndEffort,
  parseAgyAgentsOutput,
  parseAgyConversationsOutput,
  parseAgyModelsOutput,
  resolveCallerAccountContext,
  resolvePreferredLaneForPath,
  resolveTargetScreen,
  sanitizeAccountName,
  sanitizeWslDistro,
  sanitizeWslUser,
  selectNextAvailablePoolAccount,
  sessionMatchesAccount,
  translateArgsForWsl,
  windowsPathToWslPath,
  withPoolStateLock,
  withTerminalInputLock,
  type AccountBindingRecord,
  type AccountBindingsMap,
  type AccountPoolEntry,
  type AccountPoolMap,
  type AgyCliToolsDeps,
  type CliExecFn,
  type CliExecResult,
  type HelperScreenEntry,
  type HelperWindowEntry,
  type InSessionSwitchPlan,
  type NormalizedModelAndEffort,
  type ParsedAgyConversation,
  type ParsedAgyModel,
  type PoolAccountStatusItem,
  type ResolvedCallerAccount,
  type ResolvedTerminalLauncher,
  type TerminalSpawnFn,
  type ToolExtraContext,
  type TrackedCliSessionRecord,
};

/**
 * Registers single-window-per-account visible Antigravity CLI launch, prompt/command, and capability tools.
 */
export function registerAgyCliTools(server: McpServer, deps: AgyCliToolsDeps): void {
  const { config } = deps;
  const runCli = deps.execCli ?? defaultExecCli;
  const runTerminalSpawn = deps.spawnTerminal ?? defaultSpawnTerminal;
  const resolveTerminalBin = deps.findTerminalBin ?? defaultFindTerminalBin;
  const findChildAgyPids = deps.findChildAgyPids ?? defaultFindChildAgyPids;
  const killProcessTree = deps.killProcessTree ?? defaultKillProcessTree;
  const runHelper: GuiHelperExecFn =
    deps.execGuiHelper ?? ((payload) => execNativeGuiHelper(payload, deps.helperBin));
  const { sessionsDir, launchersDir } = getCliDirs(config);

  const guarded = createGuardedRunner(config, 'lifecycle');

  const executeLaunchOrFailover = createCliLaunchOrFailoverExecutor({
    config,
    sessionsDir,
    launchersDir,
    runHelper,
    runTerminalSpawn,
    resolveTerminalBin,
    findChildAgyPids,
    killProcessTree,
  });

  const handlerDeps = {
    config,
    sessionsDir,
    runCli,
    runHelper,
    findChildAgyPids,
    killProcessTree,
  };

  server.registerTool(
    'agy_cli_launch_terminal',
    {
      title: 'Open or Switch Visible Antigravity CLI Terminal (Per-Account Window)',
      description:
        `Opens or reuses ONE persistent visible Antigravity CLI (\`agy\`) terminal window PER connected Google account / \`account\` slot (\`primary\` on native Windows by default, plus optional \`agy2\`..\`agyN\` or custom \`AGY_PROFILES\` on WSL2 Linux with isolated \`gnome-keyring\` OAuth logins) on your laptop/secondary screen (\`AGY_TERMINAL_MONITOR=secondary\` default) with automatic tiling (\`maximize\` for 1 window -> \`left\`/\`right\` for 2 -> \`top_left\`/\`top_right\`/\`bottom_left\` square grid for 3 -> 4-quadrant split for 4, and 5th+ window \`maximize\` on top). Pre-seeds \`trustedWorkspaces\` automatically so the "Yes, I trust this folder" modal never blocks execution, and enforces per-client assigned folder ACLs for non-admin accounts. ${formatActionRequirementsHint('agy_cli_launch_terminal')}`,
      inputSchema: {
        ...workingDirAliasFields({
          description:
            'Starting or target workspace folder on the PC (defaults to ALLOWED_WORKSPACE_ROOT; blocked for system/credential dirs)',
        }),
        prompt: z
          .string()
          .min(1)
          .optional()
          .describe(
            'Optional prompt to run immediately inside the visible terminal (`-i` on fresh start, or pasted into the active CLI session when reusing)'
          ),
        model: z
          .string()
          .min(1)
          .optional()
          .describe(
            'Optional model slug (e.g. gemini-4-hydrogen-low, gemini-4-hydrogen-medium, gemini-4-hydrogen-high, gemini-4-hydrogen-xhigh). When reusing an active Hydrogen session, switches live via `/effort <tier>` inside the same window with zero restart.'
          ),
        effort: z
          .enum(AGY_EFFORT_LEVELS)
          .optional()
          .describe(
            'Reasoning effort level (low | medium | high | xhigh | max); switches live via `/effort <tier>` in an active window and omits redundant `--effort` on suffixed slugs.'
          ),
        mode: z
          .enum(AGY_SANDBOX_MODES)
          .optional()
          .describe(
            'Execution mode via `--mode`: auto | accept-edits | plan | default (default omits --mode; falls back to AGY_DEFAULT_SANDBOX_MODE)'
          ),
        sandbox: z
          .boolean()
          .optional()
          .describe('Pass `--sandbox` terminal containment (defaults to AGY_USE_SANDBOX env setting)'),
        skip_permissions: z
          .boolean()
          .optional()
          .describe(
            'Pass `--dangerously-skip-permissions` to auto-approve tool calls in this terminal (defaults to AGY_SKIP_PERMISSIONS env setting)'
          ),
        continue_recent: z
          .boolean()
          .optional()
          .describe('Pass `-c` (--continue) to resume the most recent conversation'),
        conversation_id: z
          .string()
          .min(1)
          .optional()
          .describe('Pass `--conversation <id>` (-r/--resume) to resume a saved conversation ID'),
        add_dirs: z
          .array(z.string().min(1))
          .max(12)
          .optional()
          .describe(
            'Additional workspace directories attached via repeatable `--add-dir` (or `/add-dir` when reusing)'
          ),
        agent: z.string().min(1).optional().describe('Custom agent name passed via `--agent`'),
        project: z.string().min(1).optional().describe('Project name or ID passed via `--project`'),
        new_project: z.boolean().optional().describe('Create a new project via `--new-project`'),
        remote_control: z
          .boolean()
          .optional()
          .describe('Start Remote Control connection on launch via `--remote-control`'),
        remote_agent: z
          .boolean()
          .optional()
          .describe('Use remote agents via `--remote-agent`'),
        reuse_existing: z
          .boolean()
          .optional()
          .default(true)
          .describe(
            'Default true: stay in the existing open AGY-CLI terminal window (switching directories in-place) rather than opening a second window'
          ),
        verbose: z
          .boolean()
          .optional()
          .describe(
            'Show full live tool calls and shell commands in the terminal (`--settings {"verbosity":"high"}`, defaults to AGY_CLI_VERBOSE=true)'
          ),
        title: z
          .string()
          .min(1)
          .max(80)
          .optional()
          .describe('Custom terminal window title when opening a fresh window (defaults to AGY-CLI-<sessionId>)'),
        monitor_index: z
          .number()
          .int()
          .min(0)
          .max(8)
          .optional()
          .describe(
            'Optional monitor index override (when omitted, defaults to AGY_TERMINAL_MONITOR, e.g. secondary laptop screen)'
          ),
        snap: z
          .enum(['left', 'right', 'top_left', 'top_right', 'bottom_left', 'bottom_right', 'maximize'])
          .optional()
          .describe('Optional window snap or maximize layout (defaults to maximize when placing onto the secondary laptop screen)'),
        restore_focus: z
          .boolean()
          .optional()
          .default(true)
          .describe('Default true: restore keyboard focus back to your main screen app right after placing/sending to the terminal'),
        wait_ms: msDurationField({
          min: 0,
          max: 10000,
          description: `Wait duration in ms while the terminal opens or switches visually (default ${DEFAULT_TERMINAL_WAIT_MS})`,
        }),
        delay_ms: msDurationField({
          min: 0,
          max: 10000,
          description: `Backward-compatible alias for wait_ms (default ${DEFAULT_TERMINAL_WAIT_MS})`,
        }),
        include_screenshot: z
          .boolean()
          .optional()
          .describe('Opt-in: capture a screenshot of the terminal window (default false)'),
        session_id: z
          .string()
          .min(1)
          .optional()
          .describe(
            'Optional existing CLI session_id to target/reuse or restart explicitly (useful when multiple windows are open on the same account)'
          ),
        new_window: z
          .boolean()
          .optional()
          .describe(
            'Set true to open a separate parallel visible tiled CLI window instead of reusing an existing window (supports multiple projects or conversations on the same AGY account)'
          ),
        lane: z
          .string()
          .min(1)
          .max(48)
          .optional()
          .describe(
            'Optional workload pool lane override (e.g. "dev", "research", "reserve"); otherwise auto-matched by working_dir'
          ),
        account: z
          .string()
          .min(1)
          .max(48)
          .optional()
          .describe(
            'Optional account slot (e.g. "primary", "agy2", "work", or "auto"). When omitted or "auto", picks the next free account in your workload lane (failing over to reserve only when needed), and isolates separate Gemini Web chats automatically.'
          ),
        backend: z
          .enum(AGY_CLI_BACKENDS)
          .optional()
          .describe(
            'Execution backend for this account: "windows" (native host) or "wsl" (WSL2 Linux user with isolated gnome-keyring OAuth login)'
          ),
        wsl_distro: z
          .string()
          .min(1)
          .max(64)
          .optional()
          .describe('Optional WSL2 Linux distro name when using backend="wsl" (defaults to AGY_WSL_DISTRO, e.g. "Ubuntu")'),
        wsl_user: z
          .string()
          .min(1)
          .max(32)
          .optional()
          .describe('Optional WSL2 Linux username when using backend="wsl" (e.g. "agy2", "agy3") for separate OAuth keyring isolation'),
        bind_to_caller: z
          .boolean()
          .optional()
          .describe('When authenticated over OAuth, persistently bind this Google Gemini Web client to the selected/specified account (default true)'),
        failover: z
          .boolean()
          .optional()
          .describe(
            'Set true when the current account hit quota limit: cleanly closes/kills its terminal window, marks it quota_exhausted, and opens the next free pool account in the same workspace.'
          ),
        force_takeover: z
          .boolean()
          .optional()
          .describe(
            'Default false: prevent stealing or taking over a CLI window actively leased to a different Gemini Web client unless explicitly overridden'
          ),
        reason: z
          .string()
          .min(1)
          .max(200)
          .optional()
          .describe('Optional quota/failover reason recorded when failover=true'),
        cooldown_minutes: z
          .number()
          .int()
          .min(1)
          .max(10080)
          .optional()
          .describe('Cooldown minutes when failover=true marks an account exhausted (defaults to AGY_ACCOUNT_COOLDOWN_MINUTES)'),
      },
    },
    async (args, extra) => {
      const workingDir = args.working_dir ?? args.project_path;
      const waitMs = args.wait_ms ?? args.delay_ms ?? DEFAULT_TERMINAL_WAIT_MS;
      return guarded(
        'agy_cli_launch_terminal',
        {
          action: args.failover ? 'failover' : 'launch',
          target: workingDir ?? args.account ?? config.allowedWorkspaceRoot,
          extra,
          ...(args.account ? { account: args.account } : {}),
          ...(workingDir ? { workingDir } : {}),
          requestDetails: {
            ...(args.session_id ? { session_id: args.session_id } : {}),
            ...(args.new_window !== undefined ? { new_window: args.new_window } : {}),
            ...(args.lane ? { lane: args.lane } : {}),
            ...(workingDir ? { working_dir: workingDir } : {}),
            ...(args.account ? { account: args.account } : {}),
            ...(args.model ? { model: args.model } : {}),
            ...(args.effort ? { effort: args.effort } : {}),
            ...(args.add_dirs ? { add_dirs: args.add_dirs } : {}),
            ...(args.failover !== undefined ? { failover: args.failover } : {}),
          },
        },
        () => {
          assertToolActionContract('agy_cli_launch_terminal', args as Record<string, unknown>);
          return executeLaunchOrFailover(
            { ...args, working_dir: workingDir, wait_ms: waitMs },
            extra as ToolExtraContext | undefined
          );
        }
      );
    }
  );

  server.registerTool(
    'agy_cli_prompt_terminal',
    {
      title: 'Send Prompt, Slash Command, or Keys to Visible Antigravity CLI Terminal',
      description:
        'Sends any prompt, live slash command (e.g. "/effort low|medium|high|xhigh" to switch Hydrogen model tier LIVE in the same window with zero restart, "/model", "/model <id> <prompt>", "/add-dir <path>", "/plan <task>", "/boost <task>", "/goal <objective>", "/swarm <task>", "/compact", "/clear", "/diff"), or hotkeys (["shift","tab"], ["ctrl","c"], ["enter"], ["y"]) atomically into the running visible AGY-CLI terminal window and immediately restores keyboard focus back to your main screen (`restore_focus=true`).',
      inputSchema: {
        session_id: z
          .string()
          .min(1)
          .optional()
          .describe('Session ID from agy_cli_launch_terminal (auto-resolves window title and hwnd)'),
        account: z
          .string()
          .min(1)
          .max(48)
          .optional()
          .describe('Optional account slot name (e.g. "primary", "agy2", "agy3") to target that account window safely'),
        ...workingDirAliasFields({
          description:
            'Optional workspace directory to disambiguate when multiple CLI windows are open on the same account',
        }),
        hwnd: z
          .number()
          .int()
          .positive()
          .optional()
          .describe('Explicit window handle of the target terminal window'),
        process_name: z
          .string()
          .min(1)
          .optional()
          .describe('Optional host process name override (e.g. "WindowsTerminal" or "powershell")'),
        title_contains: z
          .string()
          .min(1)
          .optional()
          .describe('Case-insensitive window title filter (defaults to session title or "AGY-CLI")'),
        text: z
          .string()
          .optional()
          .describe(
            'Prompt text or slash command to enter into the CLI prompt box (e.g. "/effort low", "/effort xhigh", "/model gemini-4-hydrogen-xhigh refactor X", or any natural language task)'
          ),
        keys: z
          .array(z.string().min(1))
          .min(1)
          .max(6)
          .optional()
          .describe(
            'Optional key or hotkey chord to press (e.g. ["shift","tab"], ["ctrl","c"], ["tab"], ["esc"], ["up"], ["down"], ["enter"]). Runs alone or after text.'
          ),
        input_method: z
          .enum(['paste', 'type'])
          .optional()
          .default('paste')
          .describe('"paste" (clipboard + Ctrl+V, best for prompts) or "type" (Unicode keystrokes)'),
        submit: z
          .boolean()
          .optional()
          .default(true)
          .describe('Press Enter automatically after sending text (default true; set false to stage or inspect typeahead menu)'),
        pre_submit_delay_ms: z
          .number()
          .int()
          .min(0)
          .max(3000)
          .optional()
          .default(140)
          .describe('Delay in ms between entering text and pressing Enter (default 140)'),
        wait_ms: msDurationField({
          min: 0,
          max: 10000,
          description: 'Settle delay in ms after the final keystroke (default 250)',
        }),
        delay_after_ms: msDurationField({
          min: 0,
          max: 10000,
          description: 'Backward-compatible alias for wait_ms (default 250)',
        }),
        restore_focus: z
          .boolean()
          .optional()
          .default(true)
          .describe('Default true: restore keyboard focus back to your previous main-screen app right after submitting'),
        include_screenshot: z
          .boolean()
          .optional()
          .describe('Opt-in: capture a screenshot of the terminal window afterward (default false)'),
        force_takeover: z
          .boolean()
          .optional()
          .describe('Default false: prevent accidentally prompting a CLI window actively leased to a different Gemini Web client'),
      },
    },
    async (args, extra) =>
      guarded(
        'agy_cli_prompt_terminal',
        {
          action: args.text ? 'prompt' : `keys:${(args.keys ?? []).join('+')}`,
          target:
            args.session_id ??
            args.account ??
            args.title_contains ??
            (args.hwnd !== undefined ? `hwnd:${args.hwnd}` : 'AGY-CLI'),
          extra,
          ...(args.account ? { account: args.account } : {}),
          requestDetails: {
            ...(args.session_id ? { session_id: args.session_id } : {}),
            ...(args.account ? { account: args.account } : {}),
            ...(args.text ? { text_preview: args.text.slice(0, 140) } : {}),
            ...(args.keys ? { keys: args.keys } : {}),
            ...(args.submit !== undefined ? { submit: args.submit } : {}),
            ...(args.force_takeover !== undefined ? { force_takeover: args.force_takeover } : {}),
          },
        },
        (callerAccess) =>
          handlePromptTerminalTool(
            handlerDeps,
            {
              ...args,
              working_dir: args.working_dir ?? args.project_path,
              delay_after_ms: args.wait_ms ?? args.delay_after_ms ?? 250,
            },
            callerAccess,
            extra
          )
      )
  );

  server.registerTool(
    'agy_cli_info',
    {
      title: 'Get Antigravity CLI Models, Sessions, Screens & Switches',
      description:
        'Queries live `agy --version`, available models (`agy models`), custom agents (`agy agents`), recent saved conversations (`agy conversations list`), active/recent visible AGY-CLI terminal sessions + `--log-file` tails, attached display screens (primary vs secondary/laptop), open terminal windows, and the complete Antigravity CLI flag/model-switch/slash-command reference.',
      inputSchema: {
        include_conversations: z
          .boolean()
          .optional()
          .default(true)
          .describe('Include recent saved CLI conversations from `agy conversations list`'),
        conversations_limit: z
          .number()
          .int()
          .min(1)
          .max(100)
          .optional()
          .default(15)
          .describe('Maximum conversations to list (default 15)'),
        session_id: z
          .string()
          .min(1)
          .optional()
          .describe('Optional visible terminal session ID to return detailed log tail for'),
        ...logTailLinesAliasFields({
          min: 0,
          max: 300,
          defaultValue: 40,
          description: 'How many trailing log lines to read from session `--log-file` (default 40)',
        }),
      },
      annotations: {
        readOnlyHint: true,
      },
    },
    async (args, extra) =>
      guarded(
        'agy_cli_info',
        {
          action: 'info',
          target: args.session_id ?? 'overview',
          mutating: false,
          extra,
        },
        (callerAccess) =>
          handleCliInfoTool(
            handlerDeps,
            { ...args, log_tail_lines: args.log_tail_lines ?? args.tail_lines ?? 40 },
            callerAccess,
            extra
          )
      )
  );

  server.registerTool(
    'agy_cli_pool',
    {
      title: 'Manage Multi-Account Antigravity CLI Pool, Quota Failover & RAM',
      description:
        'Coordinates 1..N Antigravity CLI accounts (e.g. primary on Windows + optional WSL2 profiles via AGY_PROFILE_COUNT or AGY_PROFILES) across concurrent Gemini Web sessions. Supports inspecting live leases/RAM/quota status (`status`), closing an exhausted CLI terminal and automatically launching the next free account in the same workspace (`failover`), shutting down idle or unneeded windows at 0 RAM (`close`, `shutdown_others`), and managing cooldowns (`mark_exhausted`, `mark_available`, `reset_all`).',
      inputSchema: {
        action: z
          .enum([
            'status',
            'failover',
            'close',
            'shutdown_others',
            'mark_exhausted',
            'mark_available',
            'reset_all',
          ])
          .optional()
          .default('status')
          .describe(
            'Pool operation: status (default), failover (close exhausted CLI & launch next free account), close, shutdown_others, mark_exhausted, mark_available, or reset_all'
          ),
        account: z
          .string()
          .min(1)
          .max(48)
          .optional()
          .describe(
            'Target account slot (e.g. "primary", "agy2", or custom profile name). For status/failover/close, defaults to caller active or bound account; for shutdown_others, specifies which account window to KEEP open.'
          ),
        session_id: z
          .string()
          .min(1)
          .optional()
          .describe(
            'Optional CLI session_id when closing or failing over a specific window cleanly without disturbing sibling windows on the same account'
          ),
        lane: z
          .string()
          .min(1)
          .max(48)
          .optional()
          .describe('Optional workload lane for action="failover" replacement launch'),
        reason: z
          .string()
          .min(1)
          .max(200)
          .optional()
          .describe('Optional quota/failover reason saved when marking an account quota_exhausted'),
        cooldown_minutes: z
          .number()
          .int()
          .min(1)
          .max(10080)
          .optional()
          .describe('Cooldown minutes when marking an account exhausted (defaults to AGY_ACCOUNT_COOLDOWN_MINUTES, 300)'),
        ...workingDirAliasFields({
          description:
            'Optional workspace directory for action="failover" replacement launch (defaults to retired session workspace)',
        }),
        prompt: z
          .string()
          .min(1)
          .optional()
          .describe('Optional continuation prompt to send immediately on the newly opened failover CLI window'),
        model: z
          .string()
          .min(1)
          .optional()
          .describe('Optional model slug for action="failover" replacement launch'),
        effort: z
          .enum(AGY_EFFORT_LEVELS)
          .optional()
          .describe('Optional effort tier for action="failover" replacement launch'),
        force_takeover: z
          .boolean()
          .optional()
          .describe('Default false: override cross-client active lease lock when closing or failing over an account owned by another Gemini Web session'),
        ...logTailLinesAliasFields({
          min: 0,
          max: 200,
          defaultValue: 30,
          description: 'Lines to inspect from active session `--log-file` tails for quota detection (default 30)',
        }),
        refresh_emails: z
          .boolean()
          .optional()
          .describe('Force re-scanning local/WSL CLI logs for account emails instead of returning cached account-pool.json emails'),
        monitor_index: z
          .number()
          .int()
          .min(0)
          .max(8)
          .optional()
          .describe('Optional monitor index override for action="failover" launch'),
        snap: z
          .enum(['left', 'right', 'top_left', 'top_right', 'bottom_left', 'bottom_right', 'maximize'])
          .optional()
          .describe('Optional window snap layout for action="failover" launch'),
        restore_focus: z
          .boolean()
          .optional()
          .default(true)
          .describe('Default true: restore keyboard focus back after failover launch'),
        wait_ms: msDurationField({
          min: 0,
          max: 10000,
          description: `Wait duration in ms when failover launches the replacement CLI terminal (default ${DEFAULT_TERMINAL_WAIT_MS})`,
        }),
        delay_ms: msDurationField({
          min: 0,
          max: 10000,
          description: `Backward-compatible alias for wait_ms (default ${DEFAULT_TERMINAL_WAIT_MS})`,
        }),
      },
    },
    async (args, extra) => {
      const action = args.action ?? 'status';
      const workingDir = args.working_dir ?? args.project_path;
      const waitMs = args.wait_ms ?? args.delay_ms ?? DEFAULT_TERMINAL_WAIT_MS;
      const logTailLines = args.log_tail_lines ?? args.tail_lines ?? 30;
      if (action === 'failover') {
        return guarded(
          'agy_cli_pool',
          {
            action: 'failover',
            target: args.account ?? workingDir ?? 'auto',
            extra,
            ...(args.account ? { account: args.account } : {}),
            ...(workingDir ? { workingDir } : {}),
            requestDetails: {
              action: 'failover',
              ...(args.account ? { account: args.account } : {}),
              ...(workingDir ? { working_dir: workingDir } : {}),
              ...(args.reason ? { reason: args.reason } : {}),
              ...(args.force_takeover !== undefined ? { force_takeover: args.force_takeover } : {}),
            },
          },
          () =>
            executeLaunchOrFailover(
              {
                session_id: args.session_id,
                lane: args.lane,
                account: args.account,
                reason: args.reason,
                cooldown_minutes: args.cooldown_minutes,
                working_dir: workingDir,
                prompt: args.prompt,
                model: args.model,
                effort: args.effort,
                force_takeover: args.force_takeover,
                monitor_index: args.monitor_index,
                snap: args.snap,
                restore_focus: args.restore_focus,
                wait_ms: waitMs,
                failover: true,
              },
              extra as ToolExtraContext | undefined
            )
        );
      }

      return guarded(
        'agy_cli_pool',
        {
          action,
          target: args.account ?? 'pool',
          mutating: action !== 'status',
          extra,
          ...(args.account ? { account: args.account } : {}),
          requestDetails: {
            action,
            ...(args.account ? { account: args.account } : {}),
            ...(args.reason ? { reason: args.reason } : {}),
            ...(args.force_takeover !== undefined ? { force_takeover: args.force_takeover } : {}),
          },
        },
        (callerAccess) =>
          handlePoolNonFailoverTool(
            handlerDeps,
            { ...args, log_tail_lines: logTailLines },
            callerAccess,
            extra
          )
      );
    }
  );

  server.registerTool(
    'agy_cli_access_control',
    {
      title: 'Manage Main Admin, Per-Account Folder ACLs & Exchange Logs',
      description:
        'Identifies your current Gemini Web client role/folder access (`who_am_i`), or allows the Main Admin Antigravity account to assign restricted project folders (`assign_folders`), manage client roles/pins (`set_client`, `remove_client`), configure enforcement mode (`set_mode`), and inspect full per-account audit & prompt/command exchange logs (`logs`).',
      inputSchema: {
        action: z
          .enum([
            'who_am_i',
            'status',
            'assign_folders',
            'set_client',
            'remove_client',
            'set_mode',
            'logs',
          ])
          .optional()
          .default('status')
          .describe(
            'Access control operation: who_am_i (safe for any client), or admin-only status / assign_folders / set_client / remove_client / set_mode / logs'
          ),
        client_id: z
          .string()
          .min(1)
          .max(128)
          .optional()
          .describe('Target OAuth client_id to configure, inspect logs for, or remove'),
        label: z
          .string()
          .min(1)
          .max(80)
          .optional()
          .describe('Friendly human label for the Gemini Web client (e.g. "Work Gemini", "Main Admin")'),
        email: z
          .string()
          .min(1)
          .max(160)
          .optional()
          .describe('Optional Google account email associated with this OAuth client'),
        role: z
          .enum(['admin', 'restricted'])
          .optional()
          .describe('Client role: admin (Main Admin with full PC control) or restricted (project-folder sandboxed)'),
        allowed_folders: z
          .array(z.string().min(1))
          .max(24)
          .optional()
          .describe('Allowed workspace root folder paths assigned to a restricted Gemini client'),
        allowed_accounts: z
          .array(z.string().min(1).max(48))
          .max(16)
          .optional()
          .describe(
            'Optional allowed AGY CLI account slots for a restricted client (e.g. ["work","client-a"])'
          ),
        assigned_account: z
          .string()
          .min(1)
          .max(48)
          .optional()
          .describe('Optional preferred or pinned CLI account slot for this client (e.g. "agy2", "auto")'),
        default_policy: z
          .enum(['open', 'first_admin_restrict_others', 'deny_unassigned'])
          .optional()
          .describe('Default policy for new/unlisted OAuth clients'),
        log_type: z
          .enum(['both', 'audit', 'exchanges'])
          .optional()
          .default('both')
          .describe('Which JSONL logs to return for action="logs": both (default), audit, or exchanges'),
        account: z
          .string()
          .min(1)
          .max(48)
          .optional()
          .describe('Optional CLI account slot filter when action="logs"'),
        status: z
          .enum(['ok', 'blocked', 'error'])
          .optional()
          .describe('Optional outcome status filter when action="logs"'),
        limit: z
          .number()
          .int()
          .min(1)
          .max(300)
          .optional()
          .default(50)
          .describe('Maximum entries to return per log stream for action="logs" (default 50)'),
      },
    },
    async (args, extra) => {
      const action = args.action ?? 'status';
      const isWhoAmI = action === 'who_am_i';
      const isMutating =
        action === 'assign_folders' ||
        action === 'set_client' ||
        action === 'remove_client' ||
        action === 'set_mode';

      return guarded(
        'agy_cli_access_control',
        {
          action,
          target: args.client_id ?? args.default_policy ?? 'policy',
          mutating: isMutating,
          requireAdmin: !isWhoAmI,
          extra,
          ...(args.account ? { account: args.account } : {}),
          requestDetails: {
            action,
            ...(args.client_id ? { client_id: args.client_id } : {}),
            ...(args.label ? { label: args.label } : {}),
            ...(args.role ? { role: args.role } : {}),
            ...(args.allowed_folders ? { allowed_folders: args.allowed_folders } : {}),
            ...(args.allowed_accounts ? { allowed_accounts: args.allowed_accounts } : {}),
            ...(args.assigned_account ? { assigned_account: args.assigned_account } : {}),
            ...(args.default_policy ? { default_policy: args.default_policy } : {}),
            ...(args.log_type ? { log_type: args.log_type } : {}),
            ...(args.status ? { status: args.status } : {}),
            ...(args.limit !== undefined ? { limit: args.limit } : {}),
          },
        },
        (callerAccess) => handleAccessControlTool(config, args, callerAccess)
      );
    }
  );
}
