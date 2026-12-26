/**
 * Structured action-to-required-fields contracts and concise error hints for flat
 * multi-action tools (`agy_gui_cdp`, `agy_gui_find_and_act`, `agy_gui_open_and_prompt`,
 * `agy_cli_launch_terminal`).
 */

export interface ActionFieldRequirement {
  /** Keys that must all be provided (non-empty string / defined value) for this action. */
  required?: readonly string[];
  /** Groups where at least one key from each group must be provided. */
  requiredOneOf?: readonly (readonly string[])[];
  /** Mutually exclusive parameter pairs that cannot be combined in the same call. */
  mutuallyExclusive?: readonly (readonly [string, string])[];
  /** Concise human-readable requirement hint for this action. */
  summary: string;
}

export interface ToolActionContract {
  /** Name of the action discriminator field, if present. */
  actionField?: string;
  /** Default action when actionField is omitted. */
  defaultAction?: string;
  /** Optional resolver for tools whose mode is inferred from boolean/enum flags. */
  resolveAction?: (args: Record<string, unknown>) => string;
  /** Action name -> required fields contract. */
  actions: Readonly<Record<string, ActionFieldRequirement>>;
}

const FIND_AND_ACT_TARGET_GROUP = ['name', 'automation_id', 'control_type', 'selector'] as const;

const FIND_AND_ACT_STANDARD: ActionFieldRequirement = {
  requiredOneOf: [FIND_AND_ACT_TARGET_GROUP],
  summary: 'Requires at least one of: name, automation_id, control_type, selector.',
};

export const TOOL_ACTION_CONTRACTS: Readonly<Record<string, ToolActionContract>> = {
  agy_gui_cdp: {
    actionField: 'action',
    actions: {
      status: {
        summary: 'No additional required keys (optional: cdp_port).',
      },
      list_targets: {
        summary: 'No additional required keys (optional: cdp_port).',
      },
      navigate: {
        required: ['url'],
        summary: 'Requires url and confirm=true.',
      },
      inspect_dom: {
        summary: 'No additional required keys (optional: target_id, title_contains, url_contains, search, region).',
      },
      read_chat: {
        summary: 'No additional required keys (optional: target_id, title_contains, url_contains, max_messages).',
      },
      click_dom: {
        requiredOneOf: [['selector', 'name', 'role']],
        summary: 'Requires at least one of: selector, name, role.',
      },
      send_prompt: {
        required: ['prompt'],
        summary: 'Requires prompt.',
      },
      open_and_prompt: {
        required: ['prompt'],
        requiredOneOf: [['url', 'target_name', 'name', 'selector']],
        summary: 'Requires prompt and at least one of: url, target_name, name, selector (plus confirm=true for external url).',
      },
    },
  },

  agy_gui_find_and_act: {
    actionField: 'action',
    defaultAction: 'click',
    actions: {
      click: FIND_AND_ACT_STANDARD,
      double_click: FIND_AND_ACT_STANDARD,
      right_click: FIND_AND_ACT_STANDARD,
      invoke: FIND_AND_ACT_STANDARD,
      select: FIND_AND_ACT_STANDARD,
      toggle: FIND_AND_ACT_STANDARD,
      expand: FIND_AND_ACT_STANDARD,
      collapse: FIND_AND_ACT_STANDARD,
      focus: FIND_AND_ACT_STANDARD,
      set_value: {
        required: ['text'],
        requiredOneOf: [FIND_AND_ACT_TARGET_GROUP],
        summary: 'Requires text and at least one of: name, automation_id, control_type, selector.',
      },
    },
  },

  agy_gui_open_and_prompt: {
    defaultAction: 'open_and_prompt',
    actions: {
      open_and_prompt: {
        required: ['prompt'],
        requiredOneOf: [['url', 'target_name', 'target_automation_id', 'selector']],
        summary: 'Requires prompt and at least one of: url, target_name, target_automation_id, selector (plus confirm=true for external url).',
      },
    },
  },

  agy_cli_launch_terminal: {
    resolveAction: (args) => {
      if (args.failover === true) return 'failover';
      if (args.backend === 'wsl') return 'wsl';
      return 'launch';
    },
    actions: {
      launch: {
        mutuallyExclusive: [['continue_recent', 'conversation_id']],
        summary: 'All keys optional; do not combine continue_recent=true with conversation_id.',
      },
      failover: {
        mutuallyExclusive: [['continue_recent', 'conversation_id']],
        summary: 'Failover mode (failover=true): optional account, working_dir/project_path, reason, cooldown_minutes; do not combine continue_recent=true with conversation_id.',
      },
      wsl: {
        mutuallyExclusive: [['continue_recent', 'conversation_id']],
        summary: 'WSL mode (backend="wsl"): optional wsl_distro, wsl_user, account, working_dir/project_path; do not combine continue_recent=true with conversation_id.',
      },
    },
  },
};

function isPresentValue(value: unknown): boolean {
  if (value === undefined || value === null) return false;
  if (typeof value === 'string') return value.length > 0;
  return true;
}

function isTruthyFlag(value: unknown): boolean {
  if (typeof value === 'boolean') return value;
  return isPresentValue(value);
}

/**
 * Validates tool arguments against `TOOL_ACTION_CONTRACTS` and throws a concise error
 * reporting the exact required keys for the selected action.
 */
export function assertToolActionContract(
  toolName: string,
  args: Record<string, unknown>
): void {
  const contract = TOOL_ACTION_CONTRACTS[toolName];
  if (!contract) {
    return;
  }

  const selectedAction = contract.resolveAction
    ? contract.resolveAction(args)
    : contract.actionField && typeof args[contract.actionField] === 'string'
      ? (args[contract.actionField] as string)
      : contract.defaultAction ?? 'default';

  const rule = contract.actions[selectedAction];
  if (!rule) {
    return;
  }

  const missingRequired: string[] = [];
  if (rule.required) {
    for (const key of rule.required) {
      if (!isPresentValue(args[key])) {
        missingRequired.push(key);
      }
    }
  }

  const missingOneOf: string[] = [];
  if (rule.requiredOneOf) {
    for (const group of rule.requiredOneOf) {
      if (!group.some((key) => isPresentValue(args[key]))) {
        missingOneOf.push(`one of [${group.join(', ')}]`);
      }
    }
  }

  if (missingRequired.length > 0 || missingOneOf.length > 0) {
    const parts: string[] = [];
    if (missingRequired.length > 0) {
      parts.push(`missing required key(s): ${missingRequired.join(', ')}`);
    }
    if (missingOneOf.length > 0) {
      parts.push(`missing ${missingOneOf.join(' and ')}`);
    }
    throw new Error(
      `Invalid arguments for ${toolName} (action="${selectedAction}"): ${parts.join('; ')}. ${rule.summary}`
    );
  }

  if (rule.mutuallyExclusive) {
    for (const [keyA, keyB] of rule.mutuallyExclusive) {
      if (isTruthyFlag(args[keyA]) && isTruthyFlag(args[keyB])) {
        throw new Error(
          `Invalid arguments for ${toolName} (action="${selectedAction}"): cannot combine "${keyA}" and "${keyB}". ${rule.summary}`
        );
      }
    }
  }
}

/**
 * Formats a concise one-line summary of action-to-required-fields for schema descriptions.
 */
export function formatActionRequirementsHint(toolName: string): string {
  const contract = TOOL_ACTION_CONTRACTS[toolName];
  if (!contract) return '';
  const entries = Object.entries(contract.actions).map(([action, req]) => `${action}: ${req.summary}`);
  return `Action requirements — ${entries.join(' | ')}`;
}
