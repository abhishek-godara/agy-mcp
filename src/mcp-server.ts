import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import type { AppConfig } from './config.js';
import type { JobManager } from './jobs/manager.js';
import { runWithToolExtra } from './security/caller-context.js';
import { resolveAndValidateToolAnnotations, type ToolAnnotations } from './security/guardrails.js';
import { registerAgentTools } from './tools/agent-tools.js';
import { registerAgyCliTools, type AgyCliToolsDeps } from './tools/agy-cli-tools.js';
import { registerConfigTools } from './tools/config-tools.js';
import { registerGitTools } from './tools/git-tools.js';
import { registerGuiTools, type GuiHelperExecFn } from './tools/gui-tools.js';
import type { CdpClientApi } from './tools/cdp-client.js';
import { registerHealthTools } from './tools/health-tools.js';
import { registerProjectTools } from './tools/project-tools.js';
import { normalizeToolInput } from './tools/schema-primitives.js';
import { errorResult } from './tools/tool-result.js';
import { registerWindowsTools, type ShellExecFn } from './tools/windows-tools.js';

export interface CreateAgyMcpServerDeps {
  config: AppConfig;
  jobManager: JobManager;
  execAgyVersion?: () => Promise<string>;
  guiHelperBin?: string;
  execGuiHelper?: GuiHelperExecFn;
  execShell?: ShellExecFn;
  cdpClient?: CdpClientApi;
  agyCliDeps?: Partial<Omit<AgyCliToolsDeps, 'config'>>;
}

const UNSUPPORTED_OPENAPI_SCHEMA_KEYS = new Set([
  '$schema',
  'propertyNames',
  'additionalProperties',
]);

function stripUnsupportedSchemaKeywords(node: unknown): unknown {
  if (Array.isArray(node)) {
    return node.map((item) => stripUnsupportedSchemaKeywords(item));
  }
  if (!node || typeof node !== 'object') {
    return node;
  }

  const record = node as Record<string, unknown>;
  const cleaned: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(record)) {
    if (UNSUPPORTED_OPENAPI_SCHEMA_KEYS.has(key)) {
      continue;
    }
    cleaned[key] = stripUnsupportedSchemaKeywords(value);
  }
  return cleaned;
}

function sanitizeListToolsResponse(result: unknown): unknown {
  if (!result || typeof result !== 'object') {
    return result;
  }
  const obj = result as { tools?: unknown[] };
  if (!Array.isArray(obj.tools)) {
    return result;
  }

  return {
    ...obj,
    tools: obj.tools.map((tool) => {
      if (!tool || typeof tool !== 'object') {
        return tool;
      }
      const typedTool = tool as Record<string, unknown>;
      const nextTool: Record<string, unknown> = { ...typedTool };
      if (typedTool.inputSchema !== undefined) {
        nextTool.inputSchema = stripUnsupportedSchemaKeywords(typedTool.inputSchema);
      }
      if (typedTool.outputSchema !== undefined) {
        nextTool.outputSchema = stripUnsupportedSchemaKeywords(typedTool.outputSchema);
      }
      return nextTool;
    }),
  };
}

/**
 * Constructs a configured McpServer instance with all Antigravity bridge tools registered.
 */
export function createAgyMcpServer({
  config,
  jobManager,
  execAgyVersion,
  guiHelperBin,
  execGuiHelper,
  execShell,
  cdpClient,
  agyCliDeps,
}: CreateAgyMcpServerDeps): McpServer {
  const server = new McpServer(
    {
      name: 'agy-mcp-bridge',
      version: '3.0.0',
    },
    {
      instructions: [
        'You are connected to the Antigravity CLI (`agy`) & Full Windows Control MCP Bridge on the user Windows PC.',
        '',
        'SINGLE-WINDOW-PER-ACCOUNT, STRICT VISIBLE EXECUTION & EXACT TILING RULES (CRITICAL — FOLLOW STRICTLY):',
        '- STRICT VISIBLE WINDOWS ONLY: Keep ONE persistent visible Antigravity CLI terminal window PER active Google account slot (`AGY-CLI-<account>-...`) on your laptop/secondary screen (`AGY_TERMINAL_MONITOR=secondary` default) with tracked PIDs/HWNDs and `restore_focus=true`. When `AGY_STRICT_VISIBLE_MODE=true` or when operating as a restricted account, silent headless `start_agent_task` execution is DISABLED so every action stays visible in an interactive terminal.',
        '- EXACT SECONDARY-SCREEN SPLIT TILING: Multiple open CLI windows automatically tile across the second screen: 1 window -> `maximize`; 2 windows -> 50/50 split (`left`, `right`); 3 windows -> 2x2 square grid (`top_left`, `top_right`, `bottom_left`, bottom-right empty); 4 windows -> all 4 quadrants (`top_left`, `top_right`, `bottom_left`, `bottom_right`); 5+ windows -> slots 1-4 remain tiled behind and window 5+ opens `maximize` on top for easy switching.',
        '- AUTO PRE-TRUSTED WORKSPACES: `trustedWorkspaces` in `settings.json` is automatically seeded BEFORE launch/project-switch (Windows & WSL2) so the `"Yes, I trust this folder"` prompt never blocks automation.',
        '- MAIN ADMIN VS PER-ACCOUNT FOLDER & ACCOUNT ACLS: When client ACLs are active, only the Main Admin account (`role="admin"`) has unrestricted OS/GUI/pool-wide control and assigns project folders + allowed account slots via `agy_cli_access_control` (or OAuth consent / `scripts/manage-access.ps1`). Restricted Gemini Web accounts (`role="restricted"`) are strictly confined to their assigned `allowed_folders` and optional `allowed_accounts` with `--sandbox` enabled, and all tool calls + prompt/command exchanges are recorded to `logs/audit-*.jsonl` and `logs/exchanges-*.jsonl`.',
        '- PER-CHAT & MULTI-WINDOW-PER-ACCOUNT ROUTING: Multiple Gemini Web chats—even on the SAME Google account—are isolated per chat session (`mcpSessionId`) and CLI `session_id`: calling `agy_cli_launch_terminal()` with `account="auto"` picks the next free account in your workload lane without hijacking other chats, OR passing an active `account` from a second chat (or `new_window=true` / distinct `working_dir` / `conversation_id`) opens a separate visible tiled window on that same account. Always pass `session_id` to `agy_cli_prompt_terminal` / `agy_cli_pool(action="close")` when you have multiple windows open on one account.',
        '- WORKLOAD LANES, RESERVE POOL & QUOTA FAILOVER: `AGY_ACCOUNT_LANES` routes folders to primary lanes (e.g. `dev` vs `research`) and holds `reserve` slots at 0 MB RAM until primary lane slots are busy or hit quota (`RESOURCE_EXHAUSTED` / 429). On quota limit, immediately call `agy_cli_pool(action="failover")` (or `agy_cli_launch_terminal(failover=true)`) to close the exhausted window and launch the next free lane/reserve account cleanly.',
        '- RAM OPTIMIZATION: Idle pool accounts stay completely closed at 0 MB RAM until claimed. Use `agy_cli_pool(action="status")` to check all accounts/leases/quota logs, and (Main Admin) `agy_cli_pool(action="shutdown_others")` or `agy_cli_pool(action="close", account=...)` to shut down unneeded CLI windows.',
        '- NEVER bypass `agy_cli_launch_terminal` by starting `wt.exe`/`powershell.exe`/`agy.exe` via `win_shell_exec` or `win_app_launch`, and NEVER call `win_window_manage` on main-screen windows or Antigravity Desktop IDE windows for CLI work.',
        '- To switch to a different project/folder inside YOUR account window (within your allowed folders), call `agy_cli_launch_terminal(working_dir="<new_path>", prompt="...")` with `reuse_existing=true` (default) — it pre-trusts the folder and switches workspaces cleanly IN-PLACE inside that exact same terminal window.',
        '- LIVE COMMAND VISIBILITY: Perform exploration, edits, builds, tests, and multi-step work by prompting your visible `agy` CLI terminal (`agy_cli_launch_terminal` / `agy_cli_prompt_terminal`), NOT silently behind the scenes via `win_shell_exec`, chains of `win_fs_*`, or headless `start_agent_task`. `--settings {"verbosity":"high"}` is enabled automatically so every tool call and shell command renders live.',
        '- Call `agy_cli_info`, `agy_cli_pool(action="status")`, or `agy_cli_access_control(action="who_am_i")` to inspect your caller role/allowed folders, live pool state, PIDs/HWNDs, `auth_email`, screens, active terminal sessions, and CLI reference.',
        '',
        'MODEL, EFFORT & MODE SWITCHES YOU CONTROL (IN THE SAME TERMINAL WINDOW):',
        '- NEVER terminate, close, or open a new `wt.exe` / terminal window (`win_shell_exec` `Start-Process wt.exe`, `win_app_close`, `win_process_kill`) to switch models or effort!',
        '- Switch Hydrogen tiers (`low`, `medium`, `high`, `xhigh`) LIVE in the already-open terminal via `agy_cli_prompt_terminal(text="/effort low")` (or `medium`, `high`, `xhigh`) — you can also call `agy_cli_launch_terminal(model=...)`, which automatically stays in-session and types `/effort <tier>` into the same window.',
        '- Live `agy models` slugs: `gemini-4-hydrogen-low`, `gemini-4-hydrogen-medium`, `gemini-4-hydrogen-high`, `gemini-4-hydrogen-xhigh`. Never combine `--model gemini-4-hydrogen-<tier>` with `--effort` on startup (`agy` rejects `--effort` on effort-suffixed slugs; only unsuffixed models take `--effort`).',
        '- Other mid-session controls via `agy_cli_prompt_terminal`: `/model` opens the interactive model picker; `/model <model> <prompt>` runs one turn on another model; `keys: ["shift","tab"]` cycles execution modes (`default` -> `accept-edits` -> `auto` -> `plan`); `/add-dir <path>`, `/plan <task>`, `/compact`, `/clear`.',
        '- Launch flags (`agy_cli_launch_terminal` fresh start): `--model <id>`, `--effort <tier>` (unsuffixed models only), `--mode <auto|accept-edits|plan>`, `-i "<prompt>"`, `-c` / `--continue`, `-r <id>` / `--conversation <id>`, `--add-dir <dir>`, `--agent <name>`, `--project <id-or-name>`, `--dangerously-skip-permissions`, `--sandbox`, `--remote-control`.',
        '  * Core slash commands: `/plan [task]`, `/boost <task>`, `/goal <objective>`, `/grill-me [task]`, `/swarm <task>`, `/teamwork <task>`, `/add-dir <path>`, `/compact [msg]`, `/clear`, `/fork`, `/resume`, `/rewind`, `/diff`, `/context`, `/agents`, `/skills`, `/mcp`, `/plugin`, `/usage`, `/copy`, `/exit`.',
        '  * Confirm/control keys: `["y"]` + Enter approves tool prompts, `["ctrl","c"]` interrupts active turns (twice exits), `["tab"]` accepts slash autocomplete.',
        '- Persistent defaults (`Main Admin` only): `update_model_or_mode` updates `~/.gemini/antigravity-cli/settings.json` and `bridge-preferences.json`.',
        '- Silent headless execution (`start_agent_task` + `get_task_status`): Main Admin only when `AGY_STRICT_VISIBLE_MODE=false`.',
        '',
        'DIRECT WINDOWS OS & GUI AUTOMATION (MAIN ADMIN ONLY WHEN ACLS ENABLED):',
        '- Direct OS process/shell tools (`win_shell_exec`, `win_process_*`, `win_clipboard`, `win_system_info`), app/window automation (`agy_gui_*`, `win_app_launch`, `win_window_manage`), and cross-workspace `win_fs_*` are reserved for the Main Admin account (`role="admin"`). Restricted clients can only use `win_fs_*` / `git_*` / `list_projects` inside their assigned `allowed_folders`.',
        '- Keep screenshots opt-in (`include_screenshot=false` by default), pass `confirm=true` only for explicitly requested destructive operations, and inspect audit/exchange logs with `agy_cli_access_control(action="logs")` or `win_safety_control(action="audit_tail")`.',
      ].join('\n'),
    }
  );

  // Strip JSON Schema keywords rejected by Gemini Connected Apps' OpenAPI schema validator
  // (`$schema`, `propertyNames`, `additionalProperties`) from `tools/list` responses.
  const origSetRequestHandler = server.server.setRequestHandler.bind(server.server) as (
    schema: unknown,
    handler: (request: unknown, extra: unknown) => Promise<unknown> | unknown
  ) => void;
  server.server.setRequestHandler = ((
    schema: unknown,
    handler: (request: unknown, extra: unknown) => Promise<unknown> | unknown
  ) => {
    if (schema === (ListToolsRequestSchema as unknown)) {
      origSetRequestHandler(schema, async (request, extra) => {
        const result = await handler(request, extra);
        return sanitizeListToolsResponse(result);
      });
      return;
    }
    origSetRequestHandler(schema, handler);
  }) as typeof server.server.setRequestHandler;

  // Bind every tool invocation's `extra` request metadata (including OAuth `authInfo.clientId`)
  // into AsyncLocalStorage so guardrails, ACL checks, and audit logs always identify the caller,
  // derive/validate complete MCP annotations from centralized guardrail metadata, and normalize
  // canonical/alias input parameters before invoking tool handlers.
  const origRegisterTool = server.registerTool.bind(server) as (
    name: string,
    def: { inputSchema?: unknown; annotations?: Partial<Record<keyof ToolAnnotations, unknown>> },
    cb: (...args: unknown[]) => unknown
  ) => unknown;
  server.registerTool = ((
    name: string,
    def: { inputSchema?: unknown; annotations?: Partial<Record<keyof ToolAnnotations, unknown>> },
    cb: (...args: unknown[]) => unknown
  ) => {
    const resolvedAnnotations = resolveAndValidateToolAnnotations(name, def?.annotations);
    const enrichedDef = {
      ...def,
      annotations: resolvedAnnotations,
    };
    const hasSchema = Boolean(
      def && typeof def === 'object' && 'inputSchema' in def && def.inputSchema !== undefined
    );
    const wrapped = (...callArgs: unknown[]) => {
      const extra = hasSchema ? callArgs[1] : callArgs[0];
      if (hasSchema) {
        try {
          const normalized = normalizeToolInput(name, callArgs[0]);
          return runWithToolExtra(extra, () => cb(normalized, ...callArgs.slice(1)));
        } catch (err) {
          return errorResult(err);
        }
      }
      return runWithToolExtra(extra, () => cb(...callArgs));
    };
    return origRegisterTool(name, enrichedDef, wrapped);
  }) as typeof server.registerTool;

  registerHealthTools(server, {
    config,
    jobManager,
    ...(execAgyVersion ? { execAgyVersion } : {}),
  });
  registerAgentTools(server, { config, jobManager });
  registerAgyCliTools(server, {
    config,
    ...(guiHelperBin ? { helperBin: guiHelperBin } : {}),
    ...(execGuiHelper ? { execGuiHelper } : {}),
    ...(agyCliDeps ?? {}),
  });
  registerProjectTools(server, { config });
  registerGitTools(server, { config });
  registerConfigTools(server, { config });
  registerGuiTools(server, {
    config,
    ...(guiHelperBin ? { helperBin: guiHelperBin } : {}),
    ...(execGuiHelper ? { execGuiHelper } : {}),
    ...(cdpClient ? { cdpClient } : {}),
  });
  registerWindowsTools(server, {
    config,
    ...(guiHelperBin ? { helperBin: guiHelperBin } : {}),
    ...(execGuiHelper ? { execGuiHelper } : {}),
    ...(execShell ? { execShell } : {}),
  });

  return server;
}
