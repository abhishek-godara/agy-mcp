import { z } from 'zod';

/**
 * Shared flat, OpenAPI-compatible Zod schema primitives and alias normalization rules.
 *
 * Rules:
 * - Never emit `anyOf`, `oneOf`, `propertyNames`, or `additionalProperties` so Gemini
 *   Connected Apps OpenAPI schema validation passes cleanly.
 * - Aliased fields omit `.default(...)` in Zod so the centralized `normalizeToolInput`
 *   wrapper can distinguish caller-supplied values from defaults and reject true conflicts.
 */

export interface AliasGroupRule {
  /** Canonical parameter name exposed in schemas. */
  canonical: string;
  /** Accepted backward-compatible alias parameter names. */
  aliases: string[];
  /** When true, at least one key in [canonical, ...aliases] must be provided. */
  required?: boolean;
  /** Optional legacy key that the tool handler reads (defaults to canonical). */
  handlerKey?: string;
}

// -----------------------------------------------------------------------------
// Shared Zod Schema Primitives
// -----------------------------------------------------------------------------

export function directoryPathField(description: string): z.ZodOptional<z.ZodString> {
  return z.string().min(1).optional().describe(description);
}

export function workingDirAliasFields(options: {
  description: string;
  aliasDescription?: string;
}): {
  working_dir: z.ZodOptional<z.ZodString>;
  project_path: z.ZodOptional<z.ZodString>;
} {
  return {
    working_dir: directoryPathField(options.description),
    project_path: directoryPathField(
      options.aliasDescription ?? 'Backward-compatible alias for working_dir.'
    ),
  };
}

export function fsPathAliasFields(options: {
  description: string;
}): {
  path: z.ZodOptional<z.ZodString>;
  working_dir: z.ZodOptional<z.ZodString>;
  project_path: z.ZodOptional<z.ZodString>;
} {
  return {
    path: directoryPathField(options.description),
    working_dir: directoryPathField('Backward-compatible alias for path.'),
    project_path: directoryPathField('Backward-compatible alias for path.'),
  };
}

export function maxOutputCharsAliasFields(options: {
  min: number;
  max: number;
  defaultValue: number;
  description?: string;
}): {
  max_output_chars: z.ZodOptional<z.ZodNumber>;
  max_chars: z.ZodOptional<z.ZodNumber>;
} {
  const desc =
    options.description ??
    `Maximum output characters to return (default ${options.defaultValue}).`;
  return {
    max_output_chars: z.number().int().min(options.min).max(options.max).optional().describe(desc),
    max_chars: z
      .number()
      .int()
      .min(options.min)
      .max(options.max)
      .optional()
      .describe(`Backward-compatible alias for max_output_chars (default ${options.defaultValue}).`),
  };
}

export function logTailLinesAliasFields(options: {
  min: number;
  max: number;
  defaultValue: number;
  description?: string;
}): {
  log_tail_lines: z.ZodOptional<z.ZodNumber>;
  tail_lines: z.ZodOptional<z.ZodNumber>;
} {
  const desc =
    options.description ??
    `Maximum number of recent log lines to return (default ${options.defaultValue}).`;
  return {
    log_tail_lines: z.number().int().min(options.min).max(options.max).optional().describe(desc),
    tail_lines: z
      .number()
      .int()
      .min(options.min)
      .max(options.max)
      .optional()
      .describe(`Backward-compatible alias for log_tail_lines (default ${options.defaultValue}).`),
  };
}

export function entryLimitAliasFields(options: {
  min: number;
  max: number;
  defaultValue: number;
  description?: string;
}): {
  limit: z.ZodOptional<z.ZodNumber>;
  max_entries: z.ZodOptional<z.ZodNumber>;
} {
  const desc =
    options.description ?? `Maximum number of entries to return (default ${options.defaultValue}).`;
  return {
    limit: z.number().int().min(options.min).max(options.max).optional().describe(desc),
    max_entries: z
      .number()
      .int()
      .min(options.min)
      .max(options.max)
      .optional()
      .describe(`Backward-compatible alias for limit (default ${options.defaultValue}).`),
  };
}

export function msDurationField(options: {
  min: number;
  max: number;
  description: string;
}): z.ZodOptional<z.ZodNumber> {
  return z.number().int().min(options.min).max(options.max).optional().describe(options.description);
}

// -----------------------------------------------------------------------------
// Centralized Per-Tool Alias Rules
// -----------------------------------------------------------------------------

const REQUIRED_WORKING_DIR_RULE: AliasGroupRule = {
  canonical: 'working_dir',
  aliases: ['project_path'],
  required: true,
  handlerKey: 'project_path',
};

const OPTIONAL_WORKING_DIR_PROJECT_RULE: AliasGroupRule = {
  canonical: 'working_dir',
  aliases: ['project_path'],
  required: false,
  handlerKey: 'project_path',
};

const OPTIONAL_WORKING_DIR_RULE: AliasGroupRule = {
  canonical: 'working_dir',
  aliases: ['project_path'],
  required: false,
};

export const TOOL_ALIAS_RULES: Readonly<Record<string, readonly AliasGroupRule[]>> = {
  // Agent tools
  start_agent_task: [REQUIRED_WORKING_DIR_RULE],
  get_task_status: [
    {
      canonical: 'log_tail_lines',
      aliases: ['tail_lines'],
      handlerKey: 'tail_lines',
    },
  ],

  // Agy CLI tools
  agy_cli_launch_terminal: [
    OPTIONAL_WORKING_DIR_RULE,
    { canonical: 'wait_ms', aliases: ['delay_ms'] },
  ],
  agy_cli_prompt_terminal: [
    OPTIONAL_WORKING_DIR_RULE,
    { canonical: 'wait_ms', aliases: ['delay_after_ms'], handlerKey: 'delay_after_ms' },
  ],
  agy_cli_info: [{ canonical: 'log_tail_lines', aliases: ['tail_lines'] }],
  agy_cli_pool: [
    OPTIONAL_WORKING_DIR_RULE,
    { canonical: 'log_tail_lines', aliases: ['tail_lines'] },
    { canonical: 'wait_ms', aliases: ['delay_ms'] },
  ],

  // Git tools
  git_status: [REQUIRED_WORKING_DIR_RULE],
  git_diff: [
    REQUIRED_WORKING_DIR_RULE,
    { canonical: 'max_output_chars', aliases: ['max_chars'], handlerKey: 'max_chars' },
  ],
  git_checkout: [REQUIRED_WORKING_DIR_RULE],
  create_worktree: [REQUIRED_WORKING_DIR_RULE],
  list_worktrees: [REQUIRED_WORKING_DIR_RULE],
  remove_worktree: [REQUIRED_WORKING_DIR_RULE],

  // Config tools (project-scoped)
  list_mcp_servers: [OPTIONAL_WORKING_DIR_PROJECT_RULE],
  add_mcp_server: [OPTIONAL_WORKING_DIR_PROJECT_RULE],
  remove_mcp_server: [OPTIONAL_WORKING_DIR_PROJECT_RULE],
  list_hooks: [OPTIONAL_WORKING_DIR_PROJECT_RULE],
  add_hook: [OPTIONAL_WORKING_DIR_PROJECT_RULE],
  remove_hook: [OPTIONAL_WORKING_DIR_PROJECT_RULE],
  list_skills: [OPTIONAL_WORKING_DIR_PROJECT_RULE],
  add_or_update_skill: [OPTIONAL_WORKING_DIR_PROJECT_RULE],
  remove_skill: [OPTIONAL_WORKING_DIR_PROJECT_RULE],
  list_custom_agents: [OPTIONAL_WORKING_DIR_PROJECT_RULE],
  add_or_update_custom_agent: [OPTIONAL_WORKING_DIR_PROJECT_RULE],
  remove_custom_agent: [OPTIONAL_WORKING_DIR_PROJECT_RULE],
  list_rules: [OPTIONAL_WORKING_DIR_PROJECT_RULE],
  add_or_update_rule: [OPTIONAL_WORKING_DIR_PROJECT_RULE],
  remove_rule: [OPTIONAL_WORKING_DIR_PROJECT_RULE],

  // GUI tools
  agy_gui_screenshot: [
    { canonical: 'wait_ms', aliases: ['delay_ms'], handlerKey: 'delay_ms' },
  ],
  agy_gui_keyboard: [
    { canonical: 'wait_ms', aliases: ['delay_after_ms'], handlerKey: 'delay_after_ms' },
  ],
  agy_gui_wait_and_capture: [
    { canonical: 'wait_ms', aliases: ['delay_ms'], handlerKey: 'delay_ms' },
  ],
  agy_gui_find_and_act: [
    { canonical: 'timeout_ms', aliases: ['wait_timeout_ms'], handlerKey: 'wait_timeout_ms' },
    { canonical: 'wait_ms', aliases: ['wait_after_ms'], handlerKey: 'wait_after_ms' },
  ],
  agy_gui_open_and_prompt: [
    {
      canonical: 'timeout_ms',
      aliases: ['chat_ready_timeout_ms'],
      handlerKey: 'chat_ready_timeout_ms',
    },
  ],

  // Windows tools
  win_app_launch: [
    OPTIONAL_WORKING_DIR_RULE,
    { canonical: 'wait_ms', aliases: ['wait_for_window_ms'], handlerKey: 'wait_for_window_ms' },
  ],
  win_shell_exec: [
    OPTIONAL_WORKING_DIR_RULE,
    { canonical: 'max_output_chars', aliases: ['max_chars'] },
  ],
  win_fs_list: [
    { canonical: 'path', aliases: ['working_dir', 'project_path'], required: true },
    { canonical: 'limit', aliases: ['max_entries'], handlerKey: 'max_entries' },
  ],
  win_clipboard: [
    { canonical: 'max_output_chars', aliases: ['max_chars'], handlerKey: 'max_chars' },
  ],
};

/**
 * Normalizes tool arguments by resolving canonical/alias parameter groups and rejecting
 * conflicting duplicate values or missing required aliased parameters.
 */
export function normalizeToolInput(
  toolName: string,
  rawArgs: unknown
): Record<string, unknown> | unknown {
  const rules = TOOL_ALIAS_RULES[toolName];
  if (!rules || rules.length === 0) {
    return rawArgs;
  }
  if (!rawArgs || typeof rawArgs !== 'object' || Array.isArray(rawArgs)) {
    return rawArgs;
  }

  const normalized: Record<string, unknown> = { ...(rawArgs as Record<string, unknown>) };

  for (const rule of rules) {
    const keys = [rule.canonical, ...rule.aliases];
    const provided: Array<[string, unknown]> = [];
    for (const key of keys) {
      if (normalized[key] !== undefined) {
        provided.push([key, normalized[key]]);
      }
    }

    if (provided.length === 0) {
      if (rule.required) {
        throw new Error(
          `Invalid arguments for "${toolName}": missing required parameter "${rule.canonical}" (accepted aliases: ${rule.aliases.join(', ')}).`
        );
      }
      continue;
    }

    const firstVal = provided[0]![1];
    for (let i = 1; i < provided.length; i++) {
      if (provided[i]![1] !== firstVal) {
        const pairs = provided.map(([k, v]) => `${k}=${JSON.stringify(v)}`).join(', ');
        throw new Error(
          `Conflicting arguments for "${toolName}" parameter "${rule.canonical}": received ${pairs}. Provide only one parameter or matching values.`
        );
      }
    }

    normalized[rule.canonical] = firstVal;
    if (rule.handlerKey && rule.handlerKey !== rule.canonical) {
      normalized[rule.handlerKey] = firstVal;
    }
  }

  return normalized;
}
