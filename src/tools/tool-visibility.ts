import type { AppConfig } from '../config.js';
import type { CallerAccessContext } from '../security/access-policy.js';

export const TOOL_GROUPS = [
  'core',
  'workspace',
  'config',
  'gui',
  'windows',
  'agent',
] as const;

export type ToolGroup = (typeof TOOL_GROUPS)[number];

const TOOL_GROUP_SET: ReadonlySet<string> = new Set<string>(TOOL_GROUPS);

export const BUILTIN_TOOL_PROFILES: Readonly<Record<string, readonly ToolGroup[]>> = {
  full: TOOL_GROUPS,
  default: TOOL_GROUPS,
  all: TOOL_GROUPS,
  core: ['core'],
  workspace: ['core', 'workspace'],
  config: ['core', 'workspace', 'config'],
  gui: ['core', 'gui'],
  windows: ['core', 'windows'],
  agent: ['core', 'workspace', 'agent'],
};

export interface ToolVisibilityMetadata {
  requireAdmin: boolean;
  requiresHeadless: boolean;
  group: ToolGroup;
}

export interface ToolVisibilityScope {
  caller?: CallerAccessContext;
  strictVisibleMode: boolean;
  toolProfile?: string;
}

/**
 * Authoritative visibility metadata for every registered MCP tool across all 8 tool modules.
 *
 * Counts:
 * - Total: 60 tools
 * - Admin-only: 31 tools (4 agent + 6 config + 13 gui + 8 windows)
 * - Non-admin: 29 tools (1 health + 5 agy-cli + 2 project + 6 git + 11 config + 4 windows fs)
 * - Headless-only (blocked when AGY_STRICT_VISIBLE_MODE=true): 4 tools (agent module)
 */
export const TOOL_VISIBILITY_REGISTRY: Readonly<Record<string, ToolVisibilityMetadata>> = {
  // Health (1) — core, non-admin
  health_check: { requireAdmin: false, requiresHeadless: false, group: 'core' },

  // Visible Antigravity CLI Terminal Control & Access (5) — core, non-admin
  // (`agy_cli_access_control` permits `who_am_i` for restricted callers; admin actions stay guarded at runtime)
  agy_cli_launch_terminal: { requireAdmin: false, requiresHeadless: false, group: 'core' },
  agy_cli_prompt_terminal: { requireAdmin: false, requiresHeadless: false, group: 'core' },
  agy_cli_info: { requireAdmin: false, requiresHeadless: false, group: 'core' },
  agy_cli_pool: { requireAdmin: false, requiresHeadless: false, group: 'core' },
  agy_cli_access_control: { requireAdmin: false, requiresHeadless: false, group: 'core' },

  // Projects (2) — workspace, non-admin
  list_projects: { requireAdmin: false, requiresHeadless: false, group: 'workspace' },
  create_project: { requireAdmin: false, requiresHeadless: false, group: 'workspace' },

  // Git & worktrees (6) — workspace, non-admin
  git_status: { requireAdmin: false, requiresHeadless: false, group: 'workspace' },
  git_diff: { requireAdmin: false, requiresHeadless: false, group: 'workspace' },
  git_checkout: { requireAdmin: false, requiresHeadless: false, group: 'workspace' },
  create_worktree: { requireAdmin: false, requiresHeadless: false, group: 'workspace' },
  list_worktrees: { requireAdmin: false, requiresHeadless: false, group: 'workspace' },
  remove_worktree: { requireAdmin: false, requiresHeadless: false, group: 'workspace' },

  // Folder-scoped filesystem tools (4) — workspace, non-admin
  win_fs_list: { requireAdmin: false, requiresHeadless: false, group: 'workspace' },
  win_fs_read: { requireAdmin: false, requiresHeadless: false, group: 'workspace' },
  win_fs_write: { requireAdmin: false, requiresHeadless: false, group: 'workspace' },
  win_fs_manage: { requireAdmin: false, requiresHeadless: false, group: 'workspace' },

  // Config & customizations (17) — 11 non-admin, 6 admin-only
  get_settings: { requireAdmin: true, requiresHeadless: false, group: 'config' },
  update_model_or_mode: { requireAdmin: true, requiresHeadless: false, group: 'config' },
  list_mcp_servers: { requireAdmin: false, requiresHeadless: false, group: 'config' },
  add_mcp_server: { requireAdmin: true, requiresHeadless: false, group: 'config' },
  remove_mcp_server: { requireAdmin: true, requiresHeadless: false, group: 'config' },
  list_hooks: { requireAdmin: false, requiresHeadless: false, group: 'config' },
  add_hook: { requireAdmin: true, requiresHeadless: false, group: 'config' },
  remove_hook: { requireAdmin: true, requiresHeadless: false, group: 'config' },
  list_skills: { requireAdmin: false, requiresHeadless: false, group: 'config' },
  add_or_update_skill: { requireAdmin: false, requiresHeadless: false, group: 'config' },
  remove_skill: { requireAdmin: false, requiresHeadless: false, group: 'config' },
  list_custom_agents: { requireAdmin: false, requiresHeadless: false, group: 'config' },
  add_or_update_custom_agent: { requireAdmin: false, requiresHeadless: false, group: 'config' },
  remove_custom_agent: { requireAdmin: false, requiresHeadless: false, group: 'config' },
  list_rules: { requireAdmin: false, requiresHeadless: false, group: 'config' },
  add_or_update_rule: { requireAdmin: false, requiresHeadless: false, group: 'config' },
  remove_rule: { requireAdmin: false, requiresHeadless: false, group: 'config' },

  // Async headless agent tasks (4) — agent, admin-only, requiresHeadless
  start_agent_task: { requireAdmin: true, requiresHeadless: true, group: 'agent' },
  get_task_status: { requireAdmin: true, requiresHeadless: true, group: 'agent' },
  list_tasks: { requireAdmin: true, requiresHeadless: true, group: 'agent' },
  cancel_task: { requireAdmin: true, requiresHeadless: true, group: 'agent' },

  // Windows & Antigravity Desktop GUI Control (13) — gui, admin-only
  agy_gui_list_windows: { requireAdmin: true, requiresHeadless: false, group: 'gui' },
  agy_gui_focus_window: { requireAdmin: true, requiresHeadless: false, group: 'gui' },
  agy_gui_screenshot: { requireAdmin: true, requiresHeadless: false, group: 'gui' },
  agy_gui_inspect_ui: { requireAdmin: true, requiresHeadless: false, group: 'gui' },
  agy_gui_ui_action: { requireAdmin: true, requiresHeadless: false, group: 'gui' },
  agy_gui_mouse: { requireAdmin: true, requiresHeadless: false, group: 'gui' },
  agy_gui_keyboard: { requireAdmin: true, requiresHeadless: false, group: 'gui' },
  agy_gui_send_prompt: { requireAdmin: true, requiresHeadless: false, group: 'gui' },
  agy_gui_wait_and_capture: { requireAdmin: true, requiresHeadless: false, group: 'gui' },
  agy_gui_find_and_act: { requireAdmin: true, requiresHeadless: false, group: 'gui' },
  agy_gui_open_and_prompt: { requireAdmin: true, requiresHeadless: false, group: 'gui' },
  agy_gui_batch: { requireAdmin: true, requiresHeadless: false, group: 'gui' },
  agy_gui_cdp: { requireAdmin: true, requiresHeadless: false, group: 'gui' },

  // Windows OS, Process, Clipboard & Safety (8) — windows, admin-only
  win_app_launch: { requireAdmin: true, requiresHeadless: false, group: 'windows' },
  win_window_manage: { requireAdmin: true, requiresHeadless: false, group: 'windows' },
  win_shell_exec: { requireAdmin: true, requiresHeadless: false, group: 'windows' },
  win_process_list: { requireAdmin: true, requiresHeadless: false, group: 'windows' },
  win_process_kill: { requireAdmin: true, requiresHeadless: false, group: 'windows' },
  win_clipboard: { requireAdmin: true, requiresHeadless: false, group: 'windows' },
  win_system_info: { requireAdmin: true, requiresHeadless: false, group: 'windows' },
  win_safety_control: { requireAdmin: true, requiresHeadless: false, group: 'windows' },
};

const DEFAULT_FAIL_CLOSED_METADATA: ToolVisibilityMetadata = {
  requireAdmin: true,
  requiresHeadless: false,
  group: 'windows',
};

export function getToolVisibilityMetadata(toolName: string): ToolVisibilityMetadata {
  return TOOL_VISIBILITY_REGISTRY[toolName] ?? DEFAULT_FAIL_CLOSED_METADATA;
}

/**
 * Validates and normalizes a tool profile specification.
 * Accepts either a built-in profile name (`full`, `default`, `all`, `core`, `workspace`,
 * `config`, `gui`, `windows`, `agent`) or a comma-separated list of tool groups
 * (e.g. `core,workspace`, `core,config`).
 */
export function normalizeToolProfile(raw: string | undefined): string | undefined {
  if (raw === undefined) {
    return undefined;
  }
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) {
    return undefined;
  }

  if (Object.prototype.hasOwnProperty.call(BUILTIN_TOOL_PROFILES, trimmed)) {
    return trimmed === 'default' || trimmed === 'all' ? 'full' : trimmed;
  }

  const parts = trimmed
    .split(',')
    .map((p) => p.trim())
    .filter((p) => p.length > 0);
  if (parts.length === 0) {
    return undefined;
  }

  const seen = new Set<ToolGroup>();
  const normalized: ToolGroup[] = [];
  for (const part of parts) {
    if (!TOOL_GROUP_SET.has(part)) {
      throw new Error(
        `Invalid tool profile "${raw}": unknown group or profile "${part}". Allowed profiles: ${Object.keys(BUILTIN_TOOL_PROFILES).join(', ')}; or comma-separated groups: ${TOOL_GROUPS.join(', ')}.`
      );
    }
    const group = part as ToolGroup;
    if (!seen.has(group)) {
      seen.add(group);
      normalized.push(group);
    }
  }

  return normalized.join(',');
}

/**
 * Resolves a normalized or raw tool profile specification into its permitted set of ToolGroups.
 */
export function resolveToolProfileGroups(profile: string | undefined): Set<ToolGroup> {
  const normalized = normalizeToolProfile(profile) ?? 'full';
  const builtin = BUILTIN_TOOL_PROFILES[normalized];
  if (builtin) {
    return new Set<ToolGroup>(builtin);
  }
  const groups = new Set<ToolGroup>();
  for (const part of normalized.split(',')) {
    if (TOOL_GROUP_SET.has(part)) {
      groups.add(part as ToolGroup);
    }
  }
  return groups;
}

export function isCallerRestricted(caller?: CallerAccessContext): boolean {
  return Boolean(caller && caller.enforced && caller.role !== 'admin');
}

export function resolveEffectiveToolProfile(
  config: Pick<AppConfig, 'agyToolProfile' | 'agyRestrictedToolProfile'>,
  caller?: CallerAccessContext
): string {
  if (caller?.toolProfile) {
    return normalizeToolProfile(caller.toolProfile) ?? 'full';
  }
  if (isCallerRestricted(caller) && config.agyRestrictedToolProfile) {
    return normalizeToolProfile(config.agyRestrictedToolProfile) ?? 'full';
  }
  return normalizeToolProfile(config.agyToolProfile) ?? 'full';
}

export function isToolVisible(toolName: string, scope: ToolVisibilityScope): boolean {
  const meta = getToolVisibilityMetadata(toolName);

  if (meta.requiresHeadless && scope.strictVisibleMode) {
    return false;
  }

  if (meta.requireAdmin && isCallerRestricted(scope.caller)) {
    return false;
  }

  const allowedGroups = resolveToolProfileGroups(scope.toolProfile);
  if (!allowedGroups.has(meta.group)) {
    return false;
  }

  return true;
}

export interface InstructionBuildOptions {
  isAdmin: boolean;
  strictVisibleMode: boolean;
  activeGroups: ReadonlySet<ToolGroup>;
}

/**
 * Composes session-scoped MCP server instructions from modular sections matching
 * the caller's role, runtime mode, and active tool groups.
 */
export function buildServerInstructions(options: InstructionBuildOptions): string {
  const { isAdmin, strictVisibleMode, activeGroups } = options;
  const hasCore = activeGroups.has('core');
  const hasWorkspace = activeGroups.has('workspace');
  const hasConfig = activeGroups.has('config');
  const hasGui = isAdmin && activeGroups.has('gui');
  const hasWindows = isAdmin && activeGroups.has('windows');
  const hasHeadlessAgent = isAdmin && !strictVisibleMode && activeGroups.has('agent');

  const lines: string[] = [];

  if (isAdmin && (hasWindows || hasGui)) {
    lines.push(
      'You are connected to the Antigravity CLI (`agy`) & Full Windows Control MCP Bridge on the user Windows PC.'
    );
  } else {
    lines.push(
      'You are connected to the Antigravity CLI (`agy`) MCP Bridge on the user Windows PC.'
    );
  }

  if (hasCore) {
    lines.push(
      '',
      'SINGLE-WINDOW-PER-ACCOUNT, STRICT VISIBLE EXECUTION & EXACT TILING RULES (CRITICAL — FOLLOW STRICTLY):'
    );

    if (hasHeadlessAgent) {
      lines.push(
        '- STRICT VISIBLE WINDOWS ONLY: Keep ONE persistent visible Antigravity CLI terminal window PER active Google account slot (`AGY-CLI-<account>-...`) on your laptop/secondary screen (`AGY_TERMINAL_MONITOR=secondary` default) with tracked PIDs/HWNDs and `restore_focus=true`. Prefer visible interactive terminals over silent headless `start_agent_task` execution.'
      );
    } else {
      lines.push(
        '- STRICT VISIBLE WINDOWS ONLY: Keep ONE persistent visible Antigravity CLI terminal window PER active Google account slot (`AGY-CLI-<account>-...`) on your laptop/secondary screen (`AGY_TERMINAL_MONITOR=secondary` default) with tracked PIDs/HWNDs and `restore_focus=true` so every action stays visible in an interactive terminal.'
      );
    }

    lines.push(
      '- EXACT SECONDARY-SCREEN SPLIT TILING: Multiple open CLI windows automatically tile across the second screen: 1 window -> `maximize`; 2 windows -> 50/50 split (`left`, `right`); 3 windows -> 2x2 square grid (`top_left`, `top_right`, `bottom_left`, bottom-right empty); 4 windows -> all 4 quadrants (`top_left`, `top_right`, `bottom_left`, `bottom_right`); 5+ windows -> slots 1-4 remain tiled behind and window 5+ opens `maximize` on top for easy switching.',
      '- AUTO PRE-TRUSTED WORKSPACES: `trustedWorkspaces` in `settings.json` is automatically seeded BEFORE launch/project-switch (Windows & WSL2) so the `"Yes, I trust this folder"` prompt never blocks automation.'
    );

    if (isAdmin) {
      lines.push(
        '- MAIN ADMIN VS PER-ACCOUNT FOLDER & ACCOUNT ACLS: When client ACLs are active, only the Main Admin account (`role="admin"`) has unrestricted OS/GUI/pool-wide control and assigns project folders + allowed account slots via `agy_cli_access_control` (or OAuth consent / `scripts/manage-access.ps1`). Restricted Gemini Web accounts (`role="restricted"`) are strictly confined to their assigned `allowed_folders` and optional `allowed_accounts` with `--sandbox` enabled, and all tool calls + prompt/command exchanges are recorded to `logs/audit-*.jsonl` and `logs/exchanges-*.jsonl`.'
      );
    } else {
      lines.push(
        '- RESTRICTED WORKSPACE SCOPE: Your session is confined to your assigned `allowed_folders` and optional `allowed_accounts` with `--sandbox` enabled. All tool calls and prompt/command exchanges are audited.'
      );
    }

    lines.push(
      '- PER-CHAT & MULTI-WINDOW-PER-ACCOUNT ROUTING: Multiple Gemini Web chats—even on the SAME Google account—are isolated per chat session (`mcpSessionId`) and CLI `session_id`: calling `agy_cli_launch_terminal()` with `account="auto"` picks the next free account in your workload lane without hijacking other chats, OR passing an active `account` from a second chat (or `new_window=true` / distinct `working_dir` / `conversation_id`) opens a separate visible tiled window on that same account. Always pass `session_id` to `agy_cli_prompt_terminal` / `agy_cli_pool(action="close")` when you have multiple windows open on one account.',
      '- WORKLOAD LANES, RESERVE POOL & QUOTA FAILOVER: `AGY_ACCOUNT_LANES` routes folders to primary lanes (e.g. `dev` vs `research`) and holds `reserve` slots at 0 MB RAM until primary lane slots are busy or hit quota (`RESOURCE_EXHAUSTED` / 429). On quota limit, immediately call `agy_cli_pool(action="failover")` (or `agy_cli_launch_terminal(failover=true)`) to close the exhausted window and launch the next free lane/reserve account cleanly.'
    );

    if (isAdmin) {
      lines.push(
        '- RAM OPTIMIZATION: Idle pool accounts stay completely closed at 0 MB RAM until claimed. Use `agy_cli_pool(action="status")` to check all accounts/leases/quota logs, and (Main Admin) `agy_cli_pool(action="shutdown_others")` or `agy_cli_pool(action="close", account=...)` to shut down unneeded CLI windows.'
      );
    } else {
      lines.push(
        '- RAM OPTIMIZATION: Idle pool accounts stay closed until claimed. Use `agy_cli_pool(action="status")` to check your active sessions/leases and `agy_cli_pool(action="close", session_id=...)` to close your own finished CLI window.'
      );
    }

    if (hasWindows) {
      lines.push(
        '- NEVER bypass `agy_cli_launch_terminal` by starting `wt.exe`/`powershell.exe`/`agy.exe` via `win_shell_exec` or `win_app_launch`, and NEVER call `win_window_manage` on main-screen windows or Antigravity Desktop IDE windows for CLI work.'
      );
    }

    lines.push(
      '- To switch to a different project/folder inside YOUR account window (within your allowed folders), call `agy_cli_launch_terminal(working_dir="<new_path>", prompt="...")` with `reuse_existing=true` (default) — it pre-trusts the folder and switches workspaces cleanly IN-PLACE inside that exact same terminal window.'
    );

    if (hasWindows || hasHeadlessAgent) {
      const avoidedTools = [
        ...(hasWindows ? ['`win_shell_exec`'] : []),
        ...(hasWorkspace ? ['chains of `win_fs_*`'] : []),
        ...(hasHeadlessAgent ? ['headless `start_agent_task`'] : []),
      ].join(', ');
      lines.push(
        `- LIVE COMMAND VISIBILITY: Perform exploration, edits, builds, tests, and multi-step work by prompting your visible \`agy\` CLI terminal (\`agy_cli_launch_terminal\` / \`agy_cli_prompt_terminal\`), NOT silently behind the scenes via ${avoidedTools}. \`--settings {"verbosity":"high"}\` is enabled automatically so every tool call and shell command renders live.`
      );
    } else {
      lines.push(
        '- LIVE COMMAND VISIBILITY: Perform exploration, edits, builds, tests, and multi-step work by prompting your visible `agy` CLI terminal (`agy_cli_launch_terminal` / `agy_cli_prompt_terminal`). `--settings {"verbosity":"high"}` is enabled automatically so every tool call and shell command renders live.'
      );
    }

    lines.push(
      '- Call `agy_cli_info`, `agy_cli_pool(action="status")`, or `agy_cli_access_control(action="who_am_i")` to inspect your caller role/allowed folders, live pool state, PIDs/HWNDs, `auth_email`, screens, active terminal sessions, and CLI reference.',
      '',
      'MODEL, EFFORT & MODE SWITCHES YOU CONTROL (IN THE SAME TERMINAL WINDOW):'
    );

    if (hasWindows) {
      lines.push(
        '- NEVER terminate, close, or open a new `wt.exe` / terminal window (`win_shell_exec` `Start-Process wt.exe`, `win_app_close`, `win_process_kill`) to switch models or effort!'
      );
    } else {
      lines.push(
        '- Switch models or effort in-place inside your active terminal window instead of closing and relaunching it.'
      );
    }

    lines.push(
      '- Switch Hydrogen tiers (`low`, `medium`, `high`, `xhigh`) LIVE in the already-open terminal via `agy_cli_prompt_terminal(text="/effort low")` (or `medium`, `high`, `xhigh`) — you can also call `agy_cli_launch_terminal(model=...)`, which automatically stays in-session and types `/effort <tier>` into the same window.',
      '- Live `agy models` slugs: `gemini-4-hydrogen-low`, `gemini-4-hydrogen-medium`, `gemini-4-hydrogen-high`, `gemini-4-hydrogen-xhigh`. Never combine `--model gemini-4-hydrogen-<tier>` with `--effort` on startup (`agy` rejects `--effort` on effort-suffixed slugs; only unsuffixed models take `--effort`).',
      '- Other mid-session controls via `agy_cli_prompt_terminal`: `/model` opens the interactive model picker; `/model <model> <prompt>` runs one turn on another model; `keys: ["shift","tab"]` cycles execution modes (`default` -> `accept-edits` -> `auto` -> `plan`); `/add-dir <path>`, `/plan <task>`, `/compact`, `/clear`.',
      '- Launch flags (`agy_cli_launch_terminal` fresh start): `--model <id>`, `--effort <tier>` (unsuffixed models only), `--mode <auto|accept-edits|plan>`, `-i "<prompt>"`, `-c` / `--continue`, `-r <id>` / `--conversation <id>`, `--add-dir <dir>`, `--agent <name>`, `--project <id-or-name>`, `--sandbox`.',
      '  * Core slash commands: `/plan [task]`, `/boost <task>`, `/goal <objective>`, `/grill-me [task]`, `/swarm <task>`, `/teamwork <task>`, `/add-dir <path>`, `/compact [msg]`, `/clear`, `/fork`, `/resume`, `/rewind`, `/diff`, `/context`, `/agents`, `/skills`, `/mcp`, `/plugin`, `/usage`, `/copy`, `/exit`.',
      '  * Confirm/control keys: `["y"]` + Enter approves tool prompts, `["ctrl","c"]` interrupts active turns (twice exits), `["tab"]` accepts slash autocomplete.'
    );
  }

  if (isAdmin && hasConfig) {
    lines.push(
      '- Persistent defaults (`Main Admin` only): `update_model_or_mode` updates `~/.gemini/antigravity-cli/settings.json` and `bridge-preferences.json`.'
    );
  }

  if (hasHeadlessAgent) {
    lines.push(
      '- Silent headless execution (`start_agent_task` + `get_task_status`): Main Admin only when `AGY_STRICT_VISIBLE_MODE=false`.'
    );
  }

  if (hasWorkspace && !isAdmin) {
    lines.push(
      '',
      'WORKSPACE, GIT & FOLDER-SCOPED FILE TOOLS:',
      '- Use `list_projects`, `create_project`, `git_*`, and `win_fs_*` strictly inside your assigned `allowed_folders`.'
    );
  }

  if (hasConfig && !isAdmin) {
    lines.push(
      '- Project config tools (`list_mcp_servers`, `list_hooks`, and project-scoped `*_skill`, `*_custom_agent`, `*_rule`) operate within your assigned folders.'
    );
  }

  if (isAdmin && (hasWindows || hasGui)) {
    lines.push('', 'DIRECT WINDOWS OS & GUI AUTOMATION (MAIN ADMIN ONLY WHEN ACLS ENABLED):');
    if (hasWindows && hasGui) {
      lines.push(
        '- Direct OS process/shell tools (`win_shell_exec`, `win_process_*`, `win_clipboard`, `win_system_info`), app/window automation (`agy_gui_*`, `win_app_launch`, `win_window_manage`), and cross-workspace `win_fs_*` are reserved for the Main Admin account (`role="admin"`). Restricted clients can only use `win_fs_*` / `git_*` / `list_projects` inside their assigned `allowed_folders`.'
      );
    } else if (hasWindows) {
      lines.push(
        '- Direct OS process/shell tools (`win_shell_exec`, `win_process_*`, `win_clipboard`, `win_system_info`, `win_app_launch`, `win_window_manage`) are reserved for the Main Admin account (`role="admin"`).'
      );
    } else if (hasGui) {
      lines.push(
        '- Desktop GUI automation tools (`agy_gui_*`) are reserved for the Main Admin account (`role="admin"`).'
      );
    }
    lines.push(
      '- Keep screenshots opt-in (`include_screenshot=false` by default), pass `confirm=true` only for explicitly requested destructive operations, and inspect audit/exchange logs with `agy_cli_access_control(action="logs")` or `win_safety_control(action="audit_tail")`.'
    );
  }

  return lines.join('\n');
}
