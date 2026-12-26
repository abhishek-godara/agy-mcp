/**
 * Centralized tool safety metadata table linked to guardrails and MCP server registration.
 *
 * Every registered tool in `agy-mcp` must have an entry here so `tools/list` exposes
 * complete, consistent MCP annotations (`readOnlyHint`, `destructiveHint`,
 * `idempotentHint`, `openWorldHint`) derived from guardrail semantics.
 */

export interface ToolAnnotations {
  readOnlyHint: boolean;
  destructiveHint: boolean;
  idempotentHint: boolean;
  openWorldHint: boolean;
}

export interface ToolSafetyMetadata {
  /** Matches `mutating` in `runGuardedTool`: false means strictly read-only. */
  mutating: boolean;
  /** True when the tool can destroy data, terminate processes/windows, or run arbitrary destructive commands. */
  destructive: boolean;
  /** True when repeated identical invocations have no additional side effect. */
  idempotent: boolean;
  /** True when the tool interacts with external/open-world systems (OS, shell, network, browsers, external apps). */
  openWorld: boolean;
}

export const TOOL_SAFETY_METADATA: Readonly<Record<string, ToolSafetyMetadata>> = {
  // ---------------------------------------------------------------------------
  // Health (1 tool)
  // ---------------------------------------------------------------------------
  health_check: { mutating: false, destructive: false, idempotent: true, openWorld: true },

  // ---------------------------------------------------------------------------
  // Agent tasks (4 tools)
  // ---------------------------------------------------------------------------
  start_agent_task: { mutating: true, destructive: false, idempotent: false, openWorld: true },
  get_task_status: { mutating: false, destructive: false, idempotent: true, openWorld: false },
  list_tasks: { mutating: false, destructive: false, idempotent: true, openWorld: false },
  cancel_task: { mutating: true, destructive: true, idempotent: true, openWorld: true },

  // ---------------------------------------------------------------------------
  // Agy CLI visible terminals, pool, and ACLs (5 tools)
  // ---------------------------------------------------------------------------
  agy_cli_launch_terminal: { mutating: true, destructive: false, idempotent: false, openWorld: true },
  agy_cli_prompt_terminal: { mutating: true, destructive: false, idempotent: false, openWorld: true },
  agy_cli_info: { mutating: false, destructive: false, idempotent: true, openWorld: true },
  agy_cli_pool: { mutating: true, destructive: true, idempotent: false, openWorld: true },
  agy_cli_access_control: { mutating: true, destructive: false, idempotent: true, openWorld: false },

  // ---------------------------------------------------------------------------
  // Projects (2 tools)
  // ---------------------------------------------------------------------------
  list_projects: { mutating: false, destructive: false, idempotent: true, openWorld: false },
  create_project: { mutating: true, destructive: false, idempotent: false, openWorld: false },

  // ---------------------------------------------------------------------------
  // Git & Worktrees (6 tools)
  // ---------------------------------------------------------------------------
  git_status: { mutating: false, destructive: false, idempotent: true, openWorld: false },
  git_diff: { mutating: false, destructive: false, idempotent: true, openWorld: false },
  git_checkout: { mutating: true, destructive: false, idempotent: true, openWorld: false },
  create_worktree: { mutating: true, destructive: false, idempotent: false, openWorld: false },
  list_worktrees: { mutating: false, destructive: false, idempotent: true, openWorld: false },
  remove_worktree: { mutating: true, destructive: true, idempotent: true, openWorld: false },

  // ---------------------------------------------------------------------------
  // Antigravity Config, MCP, Hooks, Skills, Agents, Rules (17 tools)
  // ---------------------------------------------------------------------------
  get_settings: { mutating: false, destructive: false, idempotent: true, openWorld: false },
  update_model_or_mode: { mutating: true, destructive: false, idempotent: true, openWorld: false },
  list_mcp_servers: { mutating: false, destructive: false, idempotent: true, openWorld: false },
  add_mcp_server: { mutating: true, destructive: false, idempotent: true, openWorld: false },
  remove_mcp_server: { mutating: true, destructive: true, idempotent: true, openWorld: false },
  list_hooks: { mutating: false, destructive: false, idempotent: true, openWorld: false },
  add_hook: { mutating: true, destructive: false, idempotent: true, openWorld: false },
  remove_hook: { mutating: true, destructive: true, idempotent: true, openWorld: false },
  list_skills: { mutating: false, destructive: false, idempotent: true, openWorld: false },
  add_or_update_skill: { mutating: true, destructive: false, idempotent: true, openWorld: false },
  remove_skill: { mutating: true, destructive: true, idempotent: true, openWorld: false },
  list_custom_agents: { mutating: false, destructive: false, idempotent: true, openWorld: false },
  add_or_update_custom_agent: { mutating: true, destructive: false, idempotent: true, openWorld: false },
  remove_custom_agent: { mutating: true, destructive: true, idempotent: true, openWorld: false },
  list_rules: { mutating: false, destructive: false, idempotent: true, openWorld: false },
  add_or_update_rule: { mutating: true, destructive: false, idempotent: true, openWorld: false },
  remove_rule: { mutating: true, destructive: true, idempotent: true, openWorld: false },

  // ---------------------------------------------------------------------------
  // GUI & CDP Automation (13 tools)
  // ---------------------------------------------------------------------------
  agy_gui_list_windows: { mutating: false, destructive: false, idempotent: true, openWorld: true },
  agy_gui_focus_window: { mutating: true, destructive: false, idempotent: true, openWorld: true },
  agy_gui_screenshot: { mutating: false, destructive: false, idempotent: true, openWorld: true },
  agy_gui_inspect_ui: { mutating: false, destructive: false, idempotent: true, openWorld: true },
  agy_gui_ui_action: { mutating: true, destructive: false, idempotent: false, openWorld: true },
  agy_gui_mouse: { mutating: true, destructive: false, idempotent: false, openWorld: true },
  agy_gui_keyboard: { mutating: true, destructive: false, idempotent: false, openWorld: true },
  agy_gui_send_prompt: { mutating: true, destructive: false, idempotent: false, openWorld: true },
  agy_gui_wait_and_capture: { mutating: false, destructive: false, idempotent: true, openWorld: true },
  agy_gui_find_and_act: { mutating: true, destructive: false, idempotent: false, openWorld: true },
  agy_gui_open_and_prompt: { mutating: true, destructive: false, idempotent: false, openWorld: true },
  agy_gui_batch: { mutating: true, destructive: false, idempotent: false, openWorld: true },
  agy_gui_cdp: { mutating: true, destructive: false, idempotent: false, openWorld: true },

  // ---------------------------------------------------------------------------
  // Windows OS Control (12 tools)
  // ---------------------------------------------------------------------------
  win_app_launch: { mutating: true, destructive: false, idempotent: false, openWorld: true },
  win_window_manage: { mutating: true, destructive: true, idempotent: false, openWorld: true },
  win_shell_exec: { mutating: true, destructive: true, idempotent: false, openWorld: true },
  win_process_list: { mutating: false, destructive: false, idempotent: true, openWorld: true },
  win_process_kill: { mutating: true, destructive: true, idempotent: true, openWorld: true },
  win_fs_list: { mutating: false, destructive: false, idempotent: true, openWorld: false },
  win_fs_read: { mutating: false, destructive: false, idempotent: true, openWorld: false },
  win_fs_write: { mutating: true, destructive: true, idempotent: false, openWorld: false },
  win_fs_manage: { mutating: true, destructive: true, idempotent: false, openWorld: false },
  win_clipboard: { mutating: true, destructive: false, idempotent: true, openWorld: true },
  win_system_info: { mutating: false, destructive: false, idempotent: true, openWorld: true },
  win_safety_control: { mutating: true, destructive: false, idempotent: true, openWorld: false },
};

/**
 * Derives complete MCP annotations from centralized guardrail safety metadata.
 */
export function deriveToolAnnotations(meta: ToolSafetyMetadata): ToolAnnotations {
  return {
    readOnlyHint: !meta.mutating,
    destructiveHint: meta.mutating ? meta.destructive : false,
    idempotentHint: meta.idempotent,
    openWorldHint: meta.openWorld,
  };
}

/**
 * Returns the centralized safety metadata for a registered tool name.
 */
export function getToolSafetyMetadata(toolName: string): ToolSafetyMetadata {
  const meta = TOOL_SAFETY_METADATA[toolName];
  if (!meta) {
    throw new Error(
      `Tool "${toolName}" is missing an entry in TOOL_SAFETY_METADATA (src/security/tool-metadata.ts).`
    );
  }
  return meta;
}

/**
 * Returns derived MCP annotations for a registered tool name.
 */
export function getToolAnnotations(toolName: string): ToolAnnotations {
  return deriveToolAnnotations(getToolSafetyMetadata(toolName));
}

/**
 * Resolves complete MCP annotations for a tool and validates that any inline annotations
 * passed to `server.registerTool` do not contradict the centralized safety metadata.
 */
export function resolveAndValidateToolAnnotations(
  toolName: string,
  explicit?: Partial<Record<keyof ToolAnnotations, unknown>>
): ToolAnnotations {
  const derived = getToolAnnotations(toolName);
  if (explicit && typeof explicit === 'object') {
    const keys: Array<keyof ToolAnnotations> = [
      'readOnlyHint',
      'destructiveHint',
      'idempotentHint',
      'openWorldHint',
    ];
    for (const key of keys) {
      if (explicit[key] !== undefined && explicit[key] !== derived[key]) {
        throw new Error(
          `Tool "${toolName}" declared annotations.${key}=${String(explicit[key])}, which contradicts TOOL_SAFETY_METADATA (${String(derived[key])}).`
        );
      }
    }
  }
  return derived;
}
