import type { AgySandboxMode } from '../../config.js';
import {
  detectQuotaInStructuredPayload,
  detectQuotaInText,
  parseAgyErrorLine,
} from '../../jobs/quota.js';
import type { AgyEffortLevel } from '../../jobs/types.js';
import type {
  InSessionSwitchPlan,
  NormalizedModelAndEffort,
  ParsedAgyConversation,
  ParsedAgyModel,
  TrackedCliSessionRecord,
} from './types.js';

const SUFFIXED_MODEL_PATTERN = /^(.+)-(low|medium|high|xhigh|max)$/i;
const HYDROGEN_LABEL_PATTERN = /^\s*gemini[\s-]+4[\s-]+hydrogen\s*\((low|medium|high|xhigh)\)\s*$/i;
const AUTH_EMAIL_PATTERN = /(?:applyAuthResult:\s*email=|authenticated successfully as\s+)([^\s,;]+)/i;

export const AGY_MODE_CYCLE_ORDER: readonly AgySandboxMode[] = [
  'default',
  'accept-edits',
  'auto',
  'plan',
] as const;

export function computeModeCycleSteps(
  currentMode: AgySandboxMode,
  targetMode: AgySandboxMode
): number {
  if (currentMode === targetMode) {
    return 0;
  }
  const currentIndex = AGY_MODE_CYCLE_ORDER.indexOf(currentMode);
  const targetIndex = AGY_MODE_CYCLE_ORDER.indexOf(targetMode);
  if (currentIndex < 0 || targetIndex < 0) {
    return 1;
  }
  const cycleLen = AGY_MODE_CYCLE_ORDER.length;
  return (targetIndex - currentIndex + cycleLen) % cycleLen;
}

/**
 * Normalizes `--model` and `--effort` combinations before invoking `agy`.
 * Effort-suffixed slugs (e.g. `gemini-4-hydrogen-high`) reject `--effort` at CLI startup,
 * so any explicit `effort` override is folded into the suffix while omitting `--effort`.
 */
export function normalizeModelAndEffort(
  model: string | undefined,
  effort: AgyEffortLevel | undefined
): NormalizedModelAndEffort {
  const rawTrimmed = model?.trim() || undefined;
  if (!rawTrimmed) {
    return {
      ...(effort !== undefined ? { effort, derivedTier: effort } : {}),
    };
  }

  const labelMatch = HYDROGEN_LABEL_PATTERN.exec(rawTrimmed);
  const canonicalModel = labelMatch
    ? `gemini-4-hydrogen-${labelMatch[1]!.toLowerCase()}`
    : rawTrimmed;

  const suffixMatch = SUFFIXED_MODEL_PATTERN.exec(canonicalModel);
  if (suffixMatch) {
    const rawBase = suffixMatch[1]!;
    const embeddedTier = suffixMatch[2]!.toLowerCase() as AgyEffortLevel;
    if (effort !== undefined) {
      const targetSuffix = effort === 'max' ? 'xhigh' : effort;
      return {
        model: `${rawBase}-${targetSuffix}`,
        derivedTier: targetSuffix as AgyEffortLevel,
        baseModel: rawBase.toLowerCase(),
      };
    }
    return {
      model: `${rawBase}-${embeddedTier}`,
      derivedTier: embeddedTier,
      baseModel: rawBase.toLowerCase(),
    };
  }

  return {
    model: canonicalModel,
    ...(effort !== undefined ? { effort, derivedTier: effort } : {}),
    baseModel: canonicalModel.toLowerCase(),
  };
}

/**
 * Plans visible slash commands and hotkeys to apply model, effort, mode, and `--add-dir`
 * updates directly inside an already-running terminal window without closing or restarting `agy`.
 */
export function buildInSessionSwitchInputs(opts: {
  session: Pick<TrackedCliSessionRecord, 'model' | 'effort' | 'mode' | 'agyArgs'>;
  requestedModel?: string;
  requestedEffort?: AgyEffortLevel;
  requestedMode?: AgySandboxMode;
  remoteControl?: boolean;
  addDirs: readonly string[];
  prompt?: string;
}): InSessionSwitchPlan {
  const nextNorm = normalizeModelAndEffort(
    opts.requestedModel ?? opts.session.model,
    opts.requestedEffort ?? (opts.requestedModel ? undefined : opts.session.effort)
  );
  const sessionNorm = normalizeModelAndEffort(opts.session.model, opts.session.effort);
  const modelOrEffortChanged =
    (opts.requestedModel !== undefined && nextNorm.model !== sessionNorm.model) ||
    (opts.requestedEffort !== undefined &&
      (nextNorm.derivedTier !== sessionNorm.derivedTier ||
        nextNorm.effort !== sessionNorm.effort));

  const sameFamilyEffortSwitch =
    Boolean(nextNorm.derivedTier) &&
    (!sessionNorm.baseModel || !nextNorm.baseModel || sessionNorm.baseModel === nextNorm.baseModel);

  const pendingInputs: Array<{ text?: string; keys?: readonly string[] }> = [];
  const commandsSent: string[] = [];
  let promptHandled = false;
  let cycledModeWithHotkey = false;
  let openedInteractiveModelPicker = false;

  if (modelOrEffortChanged) {
    if (sameFamilyEffortSwitch && nextNorm.derivedTier) {
      const tier =
        nextNorm.derivedTier === 'max' &&
        nextNorm.baseModel &&
        nextNorm.baseModel.startsWith('gemini-4-hydrogen')
          ? 'xhigh'
          : nextNorm.derivedTier;
      const cmd = `/effort ${tier}`;
      pendingInputs.push({ text: cmd });
      commandsSent.push(cmd);
    } else if (
      opts.prompt &&
      opts.prompt.trim().length > 0 &&
      !opts.prompt.trimStart().startsWith('/')
    ) {
      const targetModel = nextNorm.model ?? opts.requestedModel ?? '';
      const cmd = `/model ${targetModel} ${opts.prompt}`;
      pendingInputs.push({ text: cmd });
      commandsSent.push(cmd);
      promptHandled = true;
    } else {
      pendingInputs.push({ text: '/model' });
      commandsSent.push('/model');
      openedInteractiveModelPicker = true;
    }
  }

  const modeChanged = opts.requestedMode !== undefined && opts.requestedMode !== opts.session.mode;
  const canUsePlanPrefix =
    modeChanged &&
    opts.requestedMode === 'plan' &&
    Boolean(opts.prompt && opts.prompt.trim().length > 0) &&
    !promptHandled &&
    !opts.prompt!.trimStart().startsWith('/');
  const nextMode = canUsePlanPrefix
    ? opts.session.mode
    : (opts.requestedMode ?? opts.session.mode);

  if (modeChanged && !canUsePlanPrefix && opts.requestedMode !== undefined) {
    const cycleSteps = computeModeCycleSteps(opts.session.mode, opts.requestedMode);
    for (let i = 0; i < cycleSteps; i++) {
      pendingInputs.push({ keys: ['shift', 'tab'] });
      commandsSent.push('hotkey:shift+tab');
    }
    cycledModeWithHotkey = cycleSteps > 0;
  }

  if (opts.remoteControl === true && !opts.session.agyArgs.includes('--remote-control')) {
    pendingInputs.push({ text: '/remote-control on' });
    commandsSent.push('/remote-control on');
  }

  for (const dir of opts.addDirs) {
    const cmd = `/add-dir ${dir}`;
    pendingInputs.push({ text: cmd });
    commandsSent.push(cmd);
  }

  if (opts.prompt && !promptHandled) {
    const finalText = canUsePlanPrefix ? `/plan ${opts.prompt}` : opts.prompt;
    pendingInputs.push({ text: finalText });
    if (canUsePlanPrefix) {
      commandsSent.push('/plan <prompt>');
    }
  }

  return {
    pendingInputs,
    commandsSent,
    ...(nextNorm.model ? { nextModel: nextNorm.model } : {}),
    ...(nextNorm.effort ? { nextEffort: nextNorm.effort } : {}),
    nextMode,
    cycledModeWithHotkey,
    openedInteractiveModelPicker,
  };
}

/**
 * Parses `agy models` stdout lines (`<id>\t<label>`) into structured model records.
 */
export function parseAgyModelsOutput(raw: string): ParsedAgyModel[] {
  const models: ParsedAgyModel[] = [];
  for (const rawLine of raw.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || /^no models/i.test(line)) {
      continue;
    }
    const tabParts = line.split('\t').map((p) => p.trim()).filter(Boolean);
    if (tabParts.length >= 2) {
      models.push({ id: tabParts[0]!, label: tabParts.slice(1).join(' ') });
      continue;
    }
    const wsMatch = /^(\S+)\s{2,}(.+)$/.exec(line);
    if (wsMatch?.[1] && wsMatch[2]) {
      models.push({ id: wsMatch[1].trim(), label: wsMatch[2].trim() });
      continue;
    }
    models.push({ id: line, label: line });
  }
  return models;
}

/**
 * Parses `agy agents` stdout lines into agent names.
 */
export function parseAgyAgentsOutput(raw: string): string[] {
  return raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !/^no (custom )?agents/i.test(line));
}

/**
 * Parses `agy conversations list` table output into structured conversation entries.
 */
export function parseAgyConversationsOutput(raw: string): {
  summary?: string;
  conversations: ParsedAgyConversation[];
} {
  const lines = raw.split(/\r?\n/).map((l) => l.trimEnd());
  let summary: string | undefined;
  const conversations: ParsedAgyConversation[] = [];

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) {
      continue;
    }
    if (/^saved conversations:/i.test(line) || /^no saved conversations/i.test(line)) {
      summary = line;
      continue;
    }
    if (/^ID\s+SIZE\s+MODIFIED/i.test(line)) {
      continue;
    }
    const match =
      /^([0-9a-fA-F-]{8,})\s{2,}(\S+(?:\s+[KMGTP]?B)?)\s{2,}(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2})\s{2,}(\S+)\s{2,}(.+)$/.exec(
        line
      );
    if (match) {
      conversations.push({
        id: match[1]!.trim(),
        size: match[2]!.trim(),
        modified: match[3]!.trim(),
        status: match[4]!.trim(),
        title: match[5]!.trim(),
      });
    }
  }

  return { ...(summary ? { summary } : {}), conversations };
}

/**
 * Extracts the authenticated Google email from Antigravity CLI startup/oauth log lines.
 */
export function extractAuthEmailFromLines(lines: readonly string[]): string | undefined {
  for (let i = lines.length - 1; i >= 0; i--) {
    const match = AUTH_EMAIL_PATTERN.exec(lines[i]!);
    if (match?.[1] && match[1].includes('@')) {
      return match[1].trim();
    }
  }
  return undefined;
}

/**
 * Scans CLI log lines (newest first) using shared Antigravity quota detectors.
 */
export function detectSessionQuotaInLines(lines: readonly string[]): {
  detected: boolean;
  reason?: string;
  line?: string;
} {
  for (let i = lines.length - 1; i >= 0; i--) {
    const line = lines[i]!;
    const parsedErr = parseAgyErrorLine(line);
    if (parsedErr) {
      const reason = detectQuotaInStructuredPayload(parsedErr);
      if (reason) {
        return { detected: true, reason, line };
      }
    }
    const textReason = detectQuotaInText(line, { allowBare429: false });
    if (textReason) {
      return { detected: true, reason: textReason, line };
    }
  }
  return { detected: false };
}

/**
 * Authoritative Antigravity CLI flag, model-switching, and slash-command reference.
 */
export function getAgyCliReferenceData(): Record<string, unknown> {
  return {
    binary: 'agy (Antigravity CLI)',
    settings_path: '~/.gemini/antigravity-cli/settings.json',
    single_window_and_laptop_screen_policy: {
      reuse_existing:
        'Default true: keeps ONE persistent visible terminal window PER connected Google account / account slot (`AGY-CLI-<account>-...`) and switches workspaces inside that account window without stealing another account window.',
      multi_account_wsl:
        'Run 1 to N separate OAuth `agy` logins simultaneously by pairing native Windows (Account 1: `primary`) with isolated WSL2 Linux users (`agy2`..`agyN` via `AGY_PROFILE_COUNT`, or custom names via `AGY_PROFILES`), each with its own `gnome-keyring` OAuth session.',
      exclusive_leases_and_anti_hijacking:
        'Each active account window tracks the OAuth `clientId` that leased it. Calling `agy_cli_launch_terminal()` with `account="auto"` (or omitted) automatically skips accounts busy with another Gemini Web session or `quota_exhausted`, claims the next free idle account, and rejects cross-client prompting/takeover unless `force_takeover=true`.',
      automatic_quota_failover:
        'On quota limit / 429 (`RESOURCE_EXHAUSTED`), call `agy_cli_pool(action="failover")` (or `agy_cli_launch_terminal(failover=true)`): cleanly closes/kills the exhausted CLI terminal window (0 RAM), puts it in cooldown (`AGY_ACCOUNT_COOLDOWN_MINUTES`), and immediately opens the next free account in the same workspace.',
      ram_optimization:
        'Unlaunched pool accounts stay completely closed at 0 MB RAM. Call `agy_cli_pool(action="shutdown_others")` or `agy_cli_pool(action="close", account=...)` at any time to terminate idle CLI windows.',
      clipboard_focus_mutex:
        'All terminal paste/focus actions share an in-bridge serialization mutex so concurrent Gemini Web accounts never corrupt clipboard/focus.',
      in_session_model_switching:
        'NEVER kill, exit, or reopen the terminal window to change models/effort: Hydrogen tiers (`low`, `medium`, `high`, `xhigh`) switch live inside the active window via `/effort <tier>`.',
      monitor_default:
        'Defaults to AGY_TERMINAL_MONITOR (secondary / laptop screen) with auto-tiling (`maximize` for 1 window, `left`/`right` for 2, `left`/`top_right`/`bottom_right` for 3) and `restore_focus=true`.',
      live_verbosity:
        'Launches with --settings {"verbosity":"high"} by default so every tool call and shell command appears live in the terminal.',
    },
    startup_flags: {
      interactive_initial_prompt:
        '-i "<prompt>" or --prompt-interactive "<prompt>" (runs initial prompt then stays open interactively)',
      headless_print:
        '-p "<prompt>" / --print / --prompt with --output-format text|json|stream-json and optional --json-schema',
      model_select:
        '--model <slug-or-display-name> (live slugs from `agy models`: gemini-4-hydrogen-low, gemini-4-hydrogen-medium, gemini-4-hydrogen-high, gemini-4-hydrogen-xhigh)',
      effort_select:
        '--effort <low|medium|high|xhigh|max> (unsuffixed adjustable models only — never pass --effort alongside a suffixed slug like gemini-4-hydrogen-high)',
      mode_select: '--mode <accept-edits|auto|plan> (omit for default mode)',
      permissions: '--dangerously-skip-permissions (auto-approve tool calls) OR --sandbox (OS containment)',
      session_continuity: '-c / --continue (most recent) OR -r <id> / --conversation <id> / --resume <id>',
      workspace_scope: '--project <name-or-id>, --new-project, repeatable --add-dir <dir>, --agent <name>',
      remote_features: '--remote-control (enable remote control on startup), --remote-agent',
      diagnostics: '--log-file <path>',
      session_settings: '--settings <json-or-path> (e.g. {"verbosity":"high"})',
    },
    model_and_mode_switching: {
      in_session_hydrogen_tier_preferred:
        'PREFERRED LIVE SWITCH (NO RESTART): Send `/effort low`, `/effort medium`, `/effort high`, or `/effort xhigh` via `agy_cli_prompt_terminal` (or call `agy_cli_launch_terminal(model=...)`) to type the switch command directly in the open window without closing or restarting `agy`.',
      at_launch:
        'Fresh window launch only: pass `--model gemini-4-hydrogen-<low|medium|high|xhigh>` (without `--effort`), or `--effort <tier>` on an unsuffixed model.',
      mid_session_single_turn:
        'Send `/model <model-id-or-name> <prompt>` via agy_cli_prompt_terminal to run one turn on another model without changing default.',
      mid_session_persistent:
        'Send `/model` (no arguments) via agy_cli_prompt_terminal to open the interactive model picker (note: `/model <id>` without a prompt errors in agy CLI; use `/effort <tier>` for immediate Hydrogen variant switching).',
      mid_session_effort:
        'Send `/effort <low|medium|high|xhigh>` (or `/effort` for interactive gauge) via agy_cli_prompt_terminal.',
      mid_session_mode:
        'Send hotkey ["shift","tab"] via agy_cli_prompt_terminal to cycle modes (or prefix a prompt with `/plan <task>`).',
      config_file_default:
        'Call update_model_or_mode to save bridge-preferences.json defaultEffort or settings.json model/agentMode/permissions.',
    },
    interactive_slash_commands: {
      models_and_config: [
        '/model [model prompt]',
        '/effort [low|medium|high|xhigh|max]',
        '/config (alias /settings)',
        '/permissions',
        '/title [on|off]',
      ],
      reasoning_and_planning: [
        '/plan [task]',
        '/boost <task>',
        '/goal <objective>',
        '/grill-me [task]',
        '/swarm <task>',
        '/swarm board',
        '/teamwork <task>',
      ],
      workspace_and_tools: [
        '/add-dir <path>',
        '/agents',
        '/skills [reload]',
        '/mcp',
        '/plugin (alias /plugins)',
        '/hooks',
        '/codesearch <query> (alias /cs, /search)',
        '/open <path>',
        '/browser <task>',
        '/tasks',
      ],
      conversations_and_review: [
        '/continue or --continue',
        '/resume (alias /switch, /conversation)',
        '/compact [message]',
        '/fork (alias /branch)',
        '/rewind (alias /undo)',
        '/rename <name>',
        '/clear (alias /new)',
        '/diff',
        '/artifact',
        '/context',
        '/copy [n|btw]',
        '/btw <query>',
        '/usage (alias /quota)',
        '/credits',
        '/remote-control [on|off]',
        '/help',
        '/exit (alias /quit)',
      ],
    },
    keybindings: {
      submit_prompt: 'Enter',
      newline_without_submit: 'Shift+Enter or Ctrl+J',
      cycle_mode: 'Shift+Tab',
      paste: 'Ctrl+V',
      interrupt_turn: 'Ctrl+C (twice exits CLI)',
      exit_empty_prompt: 'Ctrl+D',
      autocomplete_slash: 'Tab',
      approve_or_reject_tool: 'y / n',
      toggle_trajectory: 'Ctrl+O',
      review_artifact: 'Ctrl+R',
    },
    subcommands: [
      'agy models',
      'agy agents',
      'agy conversations list|clean|compact',
      'agy mcp add|remove|list|enable|disable',
      'agy plugin install|uninstall|list|enable|disable',
      'agy remote-control start|status|stop',
      'agy acp',
      'agy update',
    ],
  };
}
