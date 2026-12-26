import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { z } from 'zod';
import { resolveDefaultAppDataDir, type AppConfig } from '../config.js';
import type { AuditCategory } from '../security/audit-log.js';
import { getCurrentToolExtra } from '../security/caller-context.js';
import { runGuardedTool } from '../security/guardrails.js';
import { maskSensitiveString } from '../utils/logger.js';
import { createCdpClient, type CdpClientApi, type GuiRegion } from './cdp-client.js';
import {
  buildScreenshotToolResult,
  cleanHelperRecord,
  formatActionOrScreenshotResult,
  jsonResult,
} from './tool-result.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const GUI_HELPER_TIMEOUT_MS = 60_000;

function isHighImpactKeyChord(keys: readonly string[] | undefined): boolean {
  if (!keys || keys.length === 0) {
    return false;
  }
  const normalized = keys.map((k) => k.trim().toLowerCase());
  const hasWin = normalized.some((k) => k === 'win' || k === 'lwin' || k === 'rwin' || k === 'windows');
  if (hasWin) {
    return true;
  }
  const joined = [...normalized].sort().join('+');
  return (
    joined === 'alt+f4' ||
    joined === 'ctrl+alt+del' ||
    joined === 'ctrl+alt+delete' ||
    joined === 'ctrl+shift+esc' ||
    joined === 'alt+ctrl+del' ||
    joined === 'ctrl+q'
  );
}

function isExternalNavigationUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    const proto = parsed.protocol.toLowerCase();
    if (proto === 'about:' || proto === 'vscode:' || proto === 'vscode-file:') {
      return false;
    }
    const host = parsed.hostname.toLowerCase();
    return host !== '127.0.0.1' && host !== 'localhost' && host !== '[::1]';
  } catch {
    return true;
  }
}

export type GuiHelperExecFn = (payload: Record<string, unknown>) => Promise<Record<string, unknown>>;

export interface GuiToolsDeps {
  helperBin?: string;
  execGuiHelper?: GuiHelperExecFn;
  cdpClient?: CdpClientApi;
  config?: Pick<
    AppConfig,
    'cdpHost' | 'cdpPort' | 'cdpPorts' | 'desktopExe' | 'dataDir' | 'auditLogDir' | 'osBlockedPaths'
  > &
    Partial<
      Pick<
        AppConfig,
        | 'agyEnforceClientAcls'
        | 'agyEnforceClientAclsExplicit'
        | 'agyAdminClientIds'
        | 'allowLocalUnauthenticated'
        | 'auditFailClosed'
        | 'cdpAllowHttp'
        | 'geminiHomeDir'
      >
    >;
}

const pendingHelperCompiles = new Map<string, Promise<string>>();

function getGuiHelperCachePath(dataDir?: string): string {
  const baseDir =
    dataDir && dataDir.trim().length > 0 ? path.resolve(dataDir) : resolveDefaultAppDataDir();
  return path.join(baseDir, 'native', 'agy-gui-helper.exe');
}

export function resolveGuiHelperSourcePath(): string | undefined {
  const candidates = [
    path.resolve(__dirname, '..', '..', 'native', 'AgyGuiHelper.cs'),
    path.resolve(process.cwd(), 'native', 'AgyGuiHelper.cs'),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  return undefined;
}

export function resolveGuiHelperBin(explicitPath?: string, dataDir?: string): string {
  if (explicitPath && explicitPath.trim().length > 0) {
    return path.resolve(explicitPath);
  }

  const cachePath = getGuiHelperCachePath(dataDir);
  const candidates = [
    path.resolve(__dirname, '..', 'native', 'agy-gui-helper.exe'),
    path.resolve(process.cwd(), 'dist', 'native', 'agy-gui-helper.exe'),
    cachePath,
  ];

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }

  return candidates[0]!;
}

async function compileGuiHelperToCache(dataDir?: string): Promise<string> {
  const outExe = getGuiHelperCachePath(dataDir);
  if (fs.existsSync(outExe)) {
    return outExe;
  }

  const inflight = pendingHelperCompiles.get(outExe);
  if (inflight) {
    return inflight;
  }

  const compilePromise = (async (): Promise<string> => {
    const srcPath = resolveGuiHelperSourcePath();
    if (!srcPath) {
      throw new Error(
        'Native GUI helper source "native/AgyGuiHelper.cs" not found. Reinstall agy-mcp or run "npm run build".'
      );
    }

    const fxDir = path.join(
      process.env.WINDIR ?? 'C:\\Windows',
      'Microsoft.NET',
      'Framework64',
      'v4.0.30319'
    );
    const cscPath = path.join(fxDir, 'csc.exe');
    if (!fs.existsSync(cscPath)) {
      throw new Error(`Windows C# compiler not found at "${cscPath}"`);
    }

    fs.mkdirSync(path.dirname(outExe), { recursive: true });
    const refs = [
      path.join(fxDir, 'System.Drawing.dll'),
      path.join(fxDir, 'System.Windows.Forms.dll'),
      path.join(fxDir, 'System.Web.Extensions.dll'),
      path.join(fxDir, 'WPF', 'UIAutomationClient.dll'),
      path.join(fxDir, 'WPF', 'UIAutomationTypes.dll'),
      path.join(fxDir, 'WPF', 'WindowsBase.dll'),
    ];
    const args = [
      '/nologo',
      '/target:exe',
      '/optimize+',
      `/out:${outExe}`,
      ...refs.map((r) => `/reference:${r}`),
      srcPath,
    ];

    await new Promise<void>((resolve, reject) => {
      execFile(
        cscPath,
        args,
        {
          shell: false,
          windowsHide: true,
          timeout: GUI_HELPER_TIMEOUT_MS,
        },
        (err, _stdout, stderr) => {
          if (err) {
            const details = stderr?.trim() || err.message;
            reject(
              new Error(
                `Failed to compile native GUI helper into "${outExe}": ${maskSensitiveString(details)}`
              )
            );
            return;
          }
          resolve();
        }
      );
    });

    if (!fs.existsSync(outExe)) {
      throw new Error(`Native GUI helper compilation finished without producing "${outExe}".`);
    }
    return outExe;
  })();

  pendingHelperCompiles.set(outExe, compilePromise);
  try {
    return await compilePromise;
  } finally {
    pendingHelperCompiles.delete(outExe);
  }
}

export async function ensureGuiHelperBin(
  explicitPath?: string,
  dataDir?: string
): Promise<string> {
  const exePath = resolveGuiHelperBin(explicitPath, dataDir);
  if (fs.existsSync(exePath)) {
    return exePath;
  }

  if (explicitPath && explicitPath.trim().length > 0) {
    throw new Error(
      `Native GUI helper binary not found at "${exePath}". Run "npm run build" first.`
    );
  }

  if (process.platform === 'win32') {
    return compileGuiHelperToCache(dataDir);
  }

  throw new Error(
    `Native GUI helper binary not found at "${exePath}". Run "npm run build" first.`
  );
}

export async function execNativeGuiHelper(
  payload: Record<string, unknown>,
  helperBin?: string,
  dataDir?: string
): Promise<Record<string, unknown>> {
  if (process.platform !== 'win32') {
    throw new Error('Windows desktop GUI control tools require Windows');
  }

  const exePath = await ensureGuiHelperBin(helperBin, dataDir);

  return new Promise<Record<string, unknown>>((resolve, reject) => {
    const child = spawn(exePath, [], {
      shell: false,
      windowsHide: true,
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let settled = false;

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        try {
          child.kill();
        } catch {
          // ignore
        }
        reject(new Error(`Native GUI helper timed out after ${GUI_HELPER_TIMEOUT_MS}ms`));
      }
    }, GUI_HELPER_TIMEOUT_MS);

    child.stdout?.on('data', (chunk: Buffer) => stdoutChunks.push(chunk));
    child.stderr?.on('data', (chunk: Buffer) => stderrChunks.push(chunk));

    child.on('error', (err) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(new Error(`Failed to run native GUI helper: ${maskSensitiveString(err.message)}`));
      }
    });

    child.on('close', (code) => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timer);

      const stdout = Buffer.concat(stdoutChunks).toString('utf8').trim();
      const stderr = Buffer.concat(stderrChunks).toString('utf8').trim();

      let parsed: unknown;
      try {
        parsed = stdout.length > 0 ? JSON.parse(stdout) : null;
      } catch {
        reject(
          new Error(
            `Native GUI helper returned invalid JSON (exit=${code ?? 'null'}): ${maskSensitiveString(
              stderr || stdout || 'empty output'
            )}`
          )
        );
        return;
      }

      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        reject(new Error('Native GUI helper returned an unexpected payload shape'));
        return;
      }

      const record = parsed as Record<string, unknown>;
      if (record.ok !== true) {
        const msg =
          typeof record.error === 'string' && record.error.trim().length > 0
            ? record.error
            : stderr || `Native GUI helper failed (exit=${code ?? 'null'})`;
        reject(new Error(maskSensitiveString(msg)));
        return;
      }

      resolve(record);
    });

    child.stdin?.end(JSON.stringify(payload), 'utf8');
  });
}

interface WindowTargetArgs {
  hwnd?: number;
  process_name?: string;
  title_contains?: string;
  desktop?: boolean;
}

function buildWindowTargetPayload(args: WindowTargetArgs): Record<string, unknown> {
  return {
    ...(args.hwnd !== undefined ? { hwnd: args.hwnd } : {}),
    ...(args.process_name !== undefined ? { processName: args.process_name } : {}),
    ...(args.title_contains !== undefined ? { titleContains: args.title_contains } : {}),
    ...(args.desktop === true ? { desktop: true } : {}),
  };
}

function describeTargetLabel(args: WindowTargetArgs): string | undefined {
  if (args.desktop) return 'virtual-desktop';
  if (args.process_name) return args.process_name;
  if (args.title_contains) return args.title_contains;
  if (args.hwnd !== undefined) return `hwnd:${args.hwnd}`;
  return undefined;
}

export const WindowTargetFields = {
  hwnd: z
    .number()
    .int()
    .positive()
    .optional()
    .describe('Optional specific window handle (from agy_gui_list_windows)'),
  process_name: z
    .string()
    .min(1)
    .optional()
    .describe(
      'Optional target Windows process name (e.g. "Antigravity", "SLDWORKS", "chrome", "msedge", "brave", "explorer", "Code", "notepad")'
    ),
  title_contains: z
    .string()
    .min(1)
    .optional()
    .describe('Optional case-insensitive window title filter'),
};

const REGION_ENUM = [
  'all',
  'sidebar',
  'left',
  'chat',
  'right',
  'editor',
  'center',
  'header',
  'ribbon',
  'toolbar',
  'bottom',
] as const;

const RegionField = z
  .enum(REGION_ENUM)
  .optional()
  .default('all')
  .describe(
    'Scope scan to a window region ("sidebar"/"left", "chat"/"right", "editor"/"center", "header"/"ribbon"/"toolbar", "bottom", or "all")'
  );

const BackendField = z
  .enum(['auto', 'cdp', 'uia'])
  .optional()
  .default('auto')
  .describe(
    'Control backend: "auto" (uses <10ms Chrome DevTools DOM control for Chromium/Electron apps if enabled, else Windows UIA), "cdp", or "uia"'
  );

const BatchStepSchema = z.object({
  type: z
    .enum([
      'focus_window',
      'find_and_act',
      'mouse',
      'keyboard',
      'wait_for_ui',
      'send_prompt',
      'sleep',
    ])
    .describe('Step operation type'),
  hwnd: z.number().int().positive().optional().describe('Optional window handle switch for this step'),
  process_name: z
    .string()
    .min(1)
    .optional()
    .describe('Optional app switch for this step (e.g. "chrome", "SLDWORKS", "explorer", "Antigravity")'),
  title_contains: z.string().min(1).optional().describe('Optional window title switch for this step'),
  desktop: z.boolean().optional().describe('Target full virtual desktop for mouse/keyboard in this step'),
  window_state: z
    .enum(['focus', 'restore', 'maximize', 'minimize', 'normal'])
    .optional()
    .describe('For focus_window: desired window state'),
  action: z
    .string()
    .optional()
    .describe(
      'Sub-action: for find_and_act ("click","double_click","right_click","invoke","select","toggle","set_value","focus","expand","collapse"), mouse ("click","double_click","right_click","middle_click","move","drag","scroll"), or keyboard ("paste_text","type_text","press_key","hotkey")'
    ),
  name: z.string().optional().describe('For find_and_act/wait_for_ui: UI control Name substring/exact'),
  automation_id: z.string().optional().describe('For find_and_act/wait_for_ui: AutomationId filter'),
  control_type: z
    .string()
    .optional()
    .describe('For find_and_act/wait_for_ui: UIA ControlType (Button, Edit, ListItem, TreeItem, TabItem, MenuItem)'),
  exact_match: z.boolean().optional().describe('Require exact case-insensitive match'),
  match_index: z.number().int().min(0).max(200).optional().describe('0-based index when multiple controls match'),
  region: z.enum(REGION_ENUM).optional().describe('Optional window region filter for find_and_act / wait_for_ui'),
  text: z
    .string()
    .optional()
    .describe('Text for set_value, keyboard paste_text/type_text, or send_prompt prompt'),
  keys: z
    .array(z.string().min(1))
    .min(1)
    .max(6)
    .optional()
    .describe('For keyboard press_key/hotkey: e.g. ["ctrl","l"], ["win","r"], ["ctrl","shift","p"]'),
  x: z.number().optional().describe('X coordinate for mouse (or scroll anchor for find_and_act)'),
  y: z.number().optional().describe('Y coordinate for mouse (or scroll anchor for find_and_act)'),
  end_x: z.number().optional().describe('Drag destination X coordinate'),
  end_y: z.number().optional().describe('Drag destination Y coordinate'),
  coord_space: z.enum(['window', 'screen']).optional().describe('Coordinate space for x/y'),
  image_width: z.number().int().min(1).max(10000).optional(),
  image_height: z.number().int().min(1).max(10000).optional(),
  scroll_delta: z.number().int().min(-2400).max(2400).optional(),
  scroll_horizontal: z.number().int().min(-2400).max(2400).optional(),
  max_scrolls: z.number().int().min(0).max(30).optional().describe('Max local scroll steps for find_and_act'),
  scroll_direction: z.enum(['down', 'up', 'down_then_up']).optional(),
  scroll_container_name: z.string().optional(),
  state: z.enum(['present', 'absent', 'enabled']).optional().describe('Condition for wait_for_ui'),
  submit: z.boolean().optional().describe('For send_prompt: press Enter after pasting (default true)'),
  clear_first: z.boolean().optional().describe('Select all before entering text'),
  wait_ms: z
    .number()
    .int()
    .min(0)
    .max(15000)
    .optional()
    .describe('Duration/timeout in ms (sleep duration, wait_for_ui timeout, or post-step wait)'),
});

function validateAndSerializeBatchSteps(
  steps: Array<z.infer<typeof BatchStepSchema>>
): Array<Record<string, unknown>> {
  return steps.map((step, index) => {
    switch (step.type) {
      case 'find_and_act': {
        if (!step.name && !step.automation_id && !step.control_type) {
          throw new Error(
            `Step ${index} (find_and_act): provide at least one of name, automation_id, or control_type`
          );
        }
        const sub = (step.action ?? 'click').toLowerCase();
        if (sub === 'set_value' && step.text === undefined) {
          throw new Error(`Step ${index} (find_and_act set_value): text is required`);
        }
        break;
      }
      case 'mouse': {
        if (step.x === undefined || step.y === undefined) {
          throw new Error(`Step ${index} (mouse): x and y coordinates are required`);
        }
        const sub = (step.action ?? 'click').toLowerCase();
        if (sub === 'drag' && (step.end_x === undefined || step.end_y === undefined)) {
          throw new Error(`Step ${index} (mouse drag): end_x and end_y are required`);
        }
        break;
      }
      case 'keyboard': {
        const sub = (step.action ?? 'paste_text').toLowerCase();
        if ((sub === 'paste_text' || sub === 'type_text') && !step.text) {
          throw new Error(`Step ${index} (keyboard ${sub}): text is required`);
        }
        if ((sub === 'press_key' || sub === 'hotkey') && (!step.keys || step.keys.length === 0)) {
          throw new Error(`Step ${index} (keyboard ${sub}): keys array is required`);
        }
        break;
      }
      case 'wait_for_ui': {
        if (!step.name && !step.automation_id && !step.control_type) {
          throw new Error(
            `Step ${index} (wait_for_ui): provide at least one of name, automation_id, or control_type`
          );
        }
        break;
      }
      case 'send_prompt': {
        if (!step.text) {
          throw new Error(`Step ${index} (send_prompt): text is required`);
        }
        break;
      }
      case 'focus_window':
      case 'sleep':
        break;
    }

    return {
      type: step.type,
      ...buildWindowTargetPayload(step),
      ...(step.window_state !== undefined ? { windowState: step.window_state } : {}),
      ...(step.action !== undefined ? { action: step.action } : {}),
      ...(step.name !== undefined ? { name: step.name } : {}),
      ...(step.automation_id !== undefined ? { automationId: step.automation_id } : {}),
      ...(step.control_type !== undefined ? { controlType: step.control_type } : {}),
      ...(step.exact_match !== undefined ? { exactMatch: step.exact_match } : {}),
      ...(step.match_index !== undefined ? { matchIndex: step.match_index } : {}),
      ...(step.region !== undefined ? { region: step.region } : {}),
      ...(step.text !== undefined ? { text: step.text } : {}),
      ...(step.keys !== undefined ? { keys: step.keys } : {}),
      ...(step.x !== undefined
        ? step.type === 'find_and_act'
          ? { scrollX: step.x }
          : { x: step.x }
        : {}),
      ...(step.y !== undefined
        ? step.type === 'find_and_act'
          ? { scrollY: step.y }
          : { y: step.y }
        : {}),
      ...(step.end_x !== undefined ? { endX: step.end_x } : {}),
      ...(step.end_y !== undefined ? { endY: step.end_y } : {}),
      ...(step.coord_space !== undefined ? { coordSpace: step.coord_space } : {}),
      ...(step.image_width !== undefined ? { imageWidth: step.image_width } : {}),
      ...(step.image_height !== undefined ? { imageHeight: step.image_height } : {}),
      ...(step.scroll_delta !== undefined ? { scrollDelta: step.scroll_delta } : {}),
      ...(step.scroll_horizontal !== undefined ? { scrollHorizontal: step.scroll_horizontal } : {}),
      ...(step.max_scrolls !== undefined ? { maxScrolls: step.max_scrolls } : {}),
      ...(step.scroll_direction !== undefined ? { scrollDirection: step.scroll_direction } : {}),
      ...(step.scroll_container_name !== undefined
        ? { scrollContainerName: step.scroll_container_name }
        : {}),
      ...(step.state !== undefined ? { state: step.state } : {}),
      ...(step.submit !== undefined ? { submit: step.submit } : {}),
      ...(step.clear_first !== undefined ? { clearFirst: step.clear_first } : {}),
      ...(step.wait_ms !== undefined ? { waitMs: step.wait_ms } : {}),
    };
  });
}

export function registerGuiTools(server: McpServer, deps: GuiToolsDeps = {}): void {
  const runHelper: GuiHelperExecFn =
    deps.execGuiHelper ??
    ((payload) => execNativeGuiHelper(payload, deps.helperBin, deps.config?.dataDir));
  const cdpClient: CdpClientApi | undefined =
    deps.cdpClient ??
    (deps.config && (deps.config.cdpPort > 0 || deps.config.cdpPorts.length > 0)
      ? createCdpClient(deps.config)
      : undefined);

  async function executeGuarded(
    tool: string,
    opts: { category?: AuditCategory; action?: string; target?: string; confirm?: boolean; mutating?: boolean },
    fn: () => Promise<CallToolResult>
  ): Promise<CallToolResult> {
    if (!deps.config) {
      throw new Error(`Security guardrail error: ${tool} cannot execute without AppConfig security context`);
    }
    return runGuardedTool(
      deps.config,
      {
        tool,
        category: opts.category ?? 'gui',
        action: opts.action,
        target: opts.target,
        confirm: opts.confirm,
        mutating: opts.mutating ?? true,
        requireAdmin: true,
        extra: getCurrentToolExtra(),
      },
      fn
    );
  }

  async function maybeAttachHelperScreenshot(
    metadata: Record<string, unknown>,
    opts: WindowTargetArgs & {
      include_screenshot?: boolean;
      max_width?: number;
    }
  ): Promise<CallToolResult> {
    if (!opts.include_screenshot) {
      return jsonResult(metadata);
    }
    const shot = await runHelper({
      action: 'screenshot',
      ...buildWindowTargetPayload(opts),
      focusFirst: false,
      delayMs: 0,
      maxWidth: opts.max_width ?? 1440,
      format: 'jpeg',
      quality: 80,
      drawCursor: false,
    });
    return buildScreenshotToolResult(shot, metadata);
  }

  server.registerTool(
    'agy_gui_list_windows',
    {
      title: 'List Visible Windows Across Monitors',
      description:
        'List visible top-level Windows application windows (process name, title, handle, PID, screen bounds across primary and secondary monitors) and display geometry. Filter optionally by process_name or title_contains.',
      inputSchema: {
        process_name: WindowTargetFields.process_name,
        title_contains: WindowTargetFields.title_contains,
        antigravity_only: z
          .boolean()
          .optional()
          .describe('Optional filter to restrict listing to Antigravity windows only (default false = all apps)'),
      },
      annotations: {
        readOnlyHint: true,
        idempotentHint: true,
      },
    },
    async (args) =>
      executeGuarded(
        'agy_gui_list_windows',
        { action: 'list_windows', target: describeTargetLabel(args) ?? 'all-windows', mutating: false },
        async () => {
          const res = await runHelper({
            action: 'list_windows',
            ...(args.process_name !== undefined ? { processName: args.process_name } : {}),
            ...(args.title_contains !== undefined ? { titleContains: args.title_contains } : {}),
            ...(args.antigravity_only === true ? { antigravityOnly: true } : {}),
          });
          return jsonResult(cleanHelperRecord(res, ['ok', 'screenshot']));
        }
      )
  );

  server.registerTool(
    'agy_gui_focus_window',
    {
      title: 'Focus or Resize Application Window',
      description:
        'Bring any target Windows application (matched by process_name, title_contains, or hwnd) to the foreground, restore/maximize/minimize it, or move/resize it on screen.',
      inputSchema: {
        ...WindowTargetFields,
        window_state: z
          .enum(['focus', 'restore', 'maximize', 'minimize', 'normal'])
          .optional()
          .default('focus')
          .describe('Window state action (default "focus" preserves maximized state and restores if minimized)'),
        move_bounds: z
          .object({
            left: z.number().int().describe('Target screen X coordinate (can be negative on left monitor)'),
            top: z.number().int().describe('Target screen Y coordinate'),
            width: z.number().int().min(200).max(10000).describe('Window width in pixels'),
            height: z.number().int().min(200).max(10000).describe('Window height in pixels'),
          })
          .optional()
          .describe('Optional screen bounds to move/resize the target window'),
      },
    },
    async ({ hwnd, process_name, title_contains, window_state, move_bounds }) =>
      executeGuarded(
        'agy_gui_focus_window',
        {
          action: window_state ?? 'focus',
          target: describeTargetLabel({ hwnd, process_name, title_contains }) ?? 'active-window',
        },
        async () => {
          const res = await runHelper({
            action: 'focus_window',
            ...buildWindowTargetPayload({ hwnd, process_name, title_contains }),
            windowState: window_state ?? 'focus',
            ...(move_bounds !== undefined ? { bounds: move_bounds } : {}),
          });
          return jsonResult(cleanHelperRecord(res, ['ok', 'screenshot']));
        }
      )
  );

  server.registerTool(
    'agy_gui_screenshot',
    {
      title: 'Capture Window or Full Desktop Screenshot',
      description:
        'Capture a live screenshot of any Windows application window or the full multi-monitor desktop (desktop=true). Use compact DOM/UIA inspection first to avoid JPEG overhead when text is enough.',
      inputSchema: {
        ...WindowTargetFields,
        desktop: z
          .boolean()
          .optional()
          .default(false)
          .describe('Capture the entire multi-monitor virtual desktop instead of a single window'),
        focus_first: z
          .boolean()
          .optional()
          .default(false)
          .describe('Bring target window to the foreground before capturing'),
        delay_ms: z
          .number()
          .int()
          .min(0)
          .max(15000)
          .optional()
          .default(0)
          .describe('Optional delay in milliseconds before taking the screenshot (0-15000)'),
        max_width: z
          .number()
          .int()
          .min(320)
          .max(4096)
          .optional()
          .default(1440)
          .describe('Maximum output image width in pixels (aspect preserved, default 1440)'),
        format: z
          .enum(['jpeg', 'png'])
          .optional()
          .default('jpeg')
          .describe('Image encoding format (default "jpeg")'),
        quality: z
          .number()
          .int()
          .min(20)
          .max(100)
          .optional()
          .default(80)
          .describe('JPEG quality 20-100 (default 80)'),
        draw_cursor: z
          .boolean()
          .optional()
          .default(true)
          .describe('Overlay a small red/white ring at the current cursor position if inside the capture bounds'),
        use_print_window: z
          .boolean()
          .optional()
          .default(false)
          .describe('Use Win32 PrintWindow instead of screen capture if window is partially occluded'),
      },
      annotations: {
        readOnlyHint: true,
      },
    },
    async ({
      hwnd,
      process_name,
      title_contains,
      desktop,
      focus_first,
      delay_ms,
      max_width,
      format,
      quality,
      draw_cursor,
      use_print_window,
    }) =>
      executeGuarded(
        'agy_gui_screenshot',
        {
          action: 'screenshot',
          target: describeTargetLabel({ hwnd, process_name, title_contains, desktop }) ?? 'active-window',
          mutating: false,
        },
        async () => {
          const res = await runHelper({
            action: 'screenshot',
            ...buildWindowTargetPayload({ hwnd, process_name, title_contains, desktop }),
            focusFirst: focus_first ?? false,
            delayMs: delay_ms ?? 0,
            maxWidth: max_width ?? 1440,
            format: format ?? 'jpeg',
            quality: quality ?? 80,
            drawCursor: draw_cursor ?? true,
            usePrintWindow: use_print_window ?? false,
          });
          return buildScreenshotToolResult(res);
        }
      )
  );

  server.registerTool(
    'agy_gui_inspect_ui',
    {
      title: 'Inspect Application UI Controls (Compact, Depth & Region-Scoped)',
      description:
        'Inspect interactive UI controls in any Windows app (Win32, WPF, Qt, SolidWorks, Office, Chrome, Antigravity) using compact mode (strips CSS bloat), adjustable depth (up to 45 for deep trees), region scoping, and optional CDP DOM acceleration.',
      inputSchema: {
        ...WindowTargetFields,
        search: z
          .string()
          .optional()
          .describe('Optional case-insensitive filter matching control name, type, value, or automationId'),
        control_type: z
          .string()
          .optional()
          .describe('Optional ControlType filter (e.g. Button, Edit, MenuItem, TreeItem, TabItem)'),
        region: RegionField,
        compact: z
          .boolean()
          .optional()
          .default(true)
          .describe(
            'Compact output (default true): strips CSS class strings and redundant UIA metadata (~75% smaller)'
          ),
        backend: BackendField,
        interactive_only: z
          .boolean()
          .optional()
          .default(true)
          .describe('When true (default) and search is empty, return interactive controls only'),
        include_offscreen: z
          .boolean()
          .optional()
          .default(false)
          .describe('Include offscreen or zero-size accessibility elements (forces UIA scan)'),
        max_depth: z
          .number()
          .int()
          .min(1)
          .max(45)
          .optional()
          .default(14)
          .describe('Maximum UI Automation tree traversal depth (1-45; raise for deep SolidWorks/Qt/Office trees)'),
        max_elements: z
          .number()
          .int()
          .min(1)
          .max(400)
          .optional()
          .default(90)
          .describe('Maximum matching elements to return (default 90 in compact mode)'),
      },
      annotations: {
        readOnlyHint: true,
      },
    },
    async ({
      hwnd,
      process_name,
      title_contains,
      search,
      control_type,
      region,
      compact,
      backend,
      interactive_only,
      include_offscreen,
      max_depth,
      max_elements,
    }) =>
      executeGuarded(
        'agy_gui_inspect_ui',
        {
          action: 'inspect_ui',
          target: describeTargetLabel({ hwnd, process_name, title_contains }) ?? 'active-window',
          mutating: false,
        },
        async () => {
          const chosenBackend = backend ?? 'auto';
          const effectiveCompact = compact ?? true;
          const effectiveRegion: GuiRegion = region ?? 'all';
          const isNonChromiumNamedProcess =
            Boolean(process_name) &&
            !/^(?:antigravity|chrome|msedge|brave|vivaldi|code)(?:\.exe)?$/i.test(process_name!);
          const canTryCdp =
            Boolean(cdpClient) &&
            chosenBackend !== 'uia' &&
            hwnd === undefined &&
            !include_offscreen &&
            !control_type &&
            !isNonChromiumNamedProcess;

          if (canTryCdp && cdpClient) {
            try {
              const cdpRes = await cdpClient.inspectDom({
                titleContains: title_contains ?? process_name,
                search,
                region: effectiveRegion,
                compact: effectiveCompact,
                interactiveOnly: interactive_only ?? true,
                maxElements: max_elements ?? (effectiveCompact ? 90 : 160),
              });
              if (chosenBackend === 'cdp' || cdpRes.elements.length > 0) {
                return jsonResult(cdpRes as unknown as Record<string, unknown>);
              }
            } catch (err) {
              if (chosenBackend === 'cdp') {
                throw err;
              }
            }
          } else if (chosenBackend === 'cdp') {
            throw new Error('CDP backend requested but no Chromium target/port is configured.');
          }

          const res = await runHelper({
            action: 'inspect_ui',
            ...buildWindowTargetPayload({ hwnd, process_name, title_contains }),
            ...(search !== undefined ? { search } : {}),
            ...(control_type !== undefined ? { controlType: control_type } : {}),
            region: effectiveRegion,
            compact: effectiveCompact,
            interactiveOnly: interactive_only ?? true,
            includeOffscreen: include_offscreen ?? false,
            maxDepth: max_depth ?? 14,
            maxElements: max_elements ?? (effectiveCompact ? 90 : 160),
          });
          return jsonResult({
            backendUsed: 'uia',
            ...cleanHelperRecord(res, ['ok', 'screenshot']),
          });
        }
      )
  );

  server.registerTool(
    'agy_gui_ui_action',
    {
      title: 'Act on Windows UI Control',
      description:
        'Focus a target Windows application window and invoke, toggle, select, expand/collapse, focus, set text on, or click a UI Automation control. Prefer agy_gui_find_and_act if scrolling/waiting may be needed.',
      inputSchema: {
        ...WindowTargetFields,
        action: z
          .enum(['invoke', 'set_value', 'focus', 'toggle', 'select', 'expand', 'collapse', 'click_bounds'])
          .describe('UI Automation action to perform on the matched control'),
        name: z.string().optional().describe('Control Name filter (exact or case-insensitive substring)'),
        automation_id: z.string().optional().describe('Control AutomationId filter'),
        control_type: z
          .string()
          .optional()
          .describe('Control type filter (e.g. Button, Edit, Document, MenuItem, TabItem, CheckBox)'),
        exact_match: z
          .boolean()
          .optional()
          .default(false)
          .describe('Require exact case-insensitive match instead of substring match'),
        match_index: z
          .number()
          .int()
          .min(0)
          .max(200)
          .optional()
          .default(0)
          .describe('0-based index when multiple controls match (default 0)'),
        max_depth: z.number().int().min(1).max(45).optional().default(14),
        text: z.string().optional().describe('Text to enter when action is "set_value"'),
        clear_first: z
          .boolean()
          .optional()
          .default(true)
          .describe('Select all and replace existing text when falling back to focus+paste (default true)'),
        include_screenshot: z
          .boolean()
          .optional()
          .describe('Opt-in: capture a screenshot after the action (default false)'),
      },
    },
    async ({
      hwnd,
      process_name,
      title_contains,
      action,
      name,
      automation_id,
      control_type,
      exact_match,
      match_index,
      max_depth,
      text,
      clear_first,
      include_screenshot,
    }) =>
      executeGuarded(
        'agy_gui_ui_action',
        {
          action,
          target: name ?? automation_id ?? describeTargetLabel({ hwnd, process_name, title_contains }),
        },
        async () => {
          if (!name && !automation_id && !control_type) {
            throw new Error('Provide at least one of name, automation_id, or control_type');
          }
          if (action === 'set_value' && text === undefined) {
            throw new Error('text is required when action is "set_value"');
          }

          const res = await runHelper({
            action: 'ui_action',
            uiAction: action,
            ...buildWindowTargetPayload({ hwnd, process_name, title_contains }),
            ...(name !== undefined ? { name } : {}),
            ...(automation_id !== undefined ? { automationId: automation_id } : {}),
            ...(control_type !== undefined ? { controlType: control_type } : {}),
            exactMatch: exact_match ?? false,
            matchIndex: match_index ?? 0,
            ...(max_depth !== undefined ? { maxDepth: max_depth } : {}),
            ...(text !== undefined ? { text } : {}),
            clearFirst: clear_first ?? true,
            ...(include_screenshot === true ? { includeScreenshot: true } : {}),
          });
          return formatActionOrScreenshotResult(res);
        }
      )
  );

  server.registerTool(
    'agy_gui_mouse',
    {
      title: 'Mouse Action in Target Window or Desktop',
      description:
        'Click, double-click, right-click, move, drag, or scroll inside a target app window (matched by process_name, title_contains, or hwnd) or anywhere on the multi-monitor desktop (desktop=true).',
      inputSchema: {
        ...WindowTargetFields,
        desktop: z
          .boolean()
          .optional()
          .describe('Allow screen coordinates anywhere on the virtual desktop instead of clamping to a window'),
        action: z
          .enum(['click', 'double_click', 'right_click', 'middle_click', 'move', 'drag', 'scroll'])
          .describe('Mouse operation'),
        x: z.number().describe('X coordinate (window-relative by default, or screen X if coord_space="screen")'),
        y: z.number().describe('Y coordinate (window-relative by default, or screen Y if coord_space="screen")'),
        end_x: z.number().optional().describe('Target X coordinate when action="drag"'),
        end_y: z.number().optional().describe('Target Y coordinate when action="drag"'),
        coord_space: z
          .enum(['window', 'screen'])
          .optional()
          .default('window')
          .describe('Coordinate system: "window" (relative to target top-left, default) or "screen"'),
        image_width: z
          .number()
          .int()
          .min(1)
          .max(10000)
          .optional()
          .describe('Optional capturedWidth from agy_gui_screenshot when x/y were measured on a scaled screenshot'),
        image_height: z
          .number()
          .int()
          .min(1)
          .max(10000)
          .optional()
          .describe('Optional capturedHeight from agy_gui_screenshot when x/y were measured on a scaled screenshot'),
        scroll_delta: z
          .number()
          .int()
          .min(-2400)
          .max(2400)
          .optional()
          .default(-360)
          .describe('Vertical wheel delta for action="scroll" (negative scrolls down, positive scrolls up)'),
        scroll_horizontal: z
          .number()
          .int()
          .min(-2400)
          .max(2400)
          .optional()
          .default(0)
          .describe('Horizontal wheel delta for action="scroll"'),
        focus_first: z
          .boolean()
          .optional()
          .describe('Focus the target window before executing mouse action (default true except for move)'),
        include_screenshot: z
          .boolean()
          .optional()
          .describe('Opt-in: capture a screenshot after the mouse action (default false)'),
      },
    },
    async ({
      hwnd,
      process_name,
      title_contains,
      desktop,
      action,
      x,
      y,
      end_x,
      end_y,
      coord_space,
      image_width,
      image_height,
      scroll_delta,
      scroll_horizontal,
      focus_first,
      include_screenshot,
    }) =>
      executeGuarded(
        'agy_gui_mouse',
        {
          action: `${action}@${Math.round(x)},${Math.round(y)}`,
          target: describeTargetLabel({ hwnd, process_name, title_contains, desktop }) ?? 'active-window',
        },
        async () => {
          if (action === 'drag' && (end_x === undefined || end_y === undefined)) {
            throw new Error('end_x and end_y are required when action is "drag"');
          }
          const res = await runHelper({
            action: 'mouse',
            mouseAction: action,
            ...buildWindowTargetPayload({ hwnd, process_name, title_contains, desktop }),
            x,
            y,
            ...(end_x !== undefined ? { endX: end_x } : {}),
            ...(end_y !== undefined ? { endY: end_y } : {}),
            coordSpace: coord_space ?? (desktop ? 'screen' : 'window'),
            ...(image_width !== undefined ? { imageWidth: image_width } : {}),
            ...(image_height !== undefined ? { imageHeight: image_height } : {}),
            scrollDelta: scroll_delta ?? -360,
            scrollHorizontal: scroll_horizontal ?? 0,
            focusFirst: desktop ? false : focus_first ?? action !== 'move',
            ...(include_screenshot === true ? { includeScreenshot: true } : {}),
          });
          return formatActionOrScreenshotResult(res);
        }
      )
  );

  server.registerTool(
    'agy_gui_keyboard',
    {
      title: 'Keyboard Input in Target Window or Desktop',
      description:
        'Focus any target window (or send directly to active foreground desktop when desktop=true) and type Unicode text, paste multi-line text, or press a key / hotkey chord (such as ["win","r"], ["ctrl","l"], ["alt","f"], or ["ctrl","shift","p"]).',
      inputSchema: {
        ...WindowTargetFields,
        desktop: z
          .boolean()
          .optional()
          .describe('Send keys directly without switching window focus (useful for global shortcuts like ["win","r"])'),
        action: z
          .enum(['paste_text', 'type_text', 'press_key', 'hotkey'])
          .describe('Keyboard operation (paste_text uses clipboard+Ctrl+V and is best for prompts/code)'),
        text: z.string().optional().describe('Text to type or paste (for paste_text / type_text)'),
        keys: z
          .array(z.string().min(1))
          .min(1)
          .max(6)
          .optional()
          .describe('Key or hotkey combination, e.g. ["enter"] or ["ctrl","l"]'),
        delay_after_ms: z
          .number()
          .int()
          .min(0)
          .max(10000)
          .optional()
          .default(120)
          .describe('Wait duration after keystroke in milliseconds (default 120)'),
        include_screenshot: z
          .boolean()
          .optional()
          .describe('Opt-in: capture a screenshot after keystroke (default false)'),
        confirm: z
          .boolean()
          .optional()
          .describe('Required true for desktop=true or high-impact system hotkeys (Win+*, Alt+F4, Ctrl+Alt+Del, Ctrl+Shift+Esc)'),
      },
    },
    async ({ hwnd, process_name, title_contains, desktop, action, text, keys, delay_after_ms, include_screenshot, confirm }) =>
      executeGuarded(
        'agy_gui_keyboard',
        {
          action: action === 'hotkey' || action === 'press_key' ? `${action}:${(keys ?? []).join('+')}` : action,
          target: describeTargetLabel({ hwnd, process_name, title_contains, desktop }) ?? 'active-window',
          confirm,
        },
        async () => {
          if ((action === 'paste_text' || action === 'type_text') && !text) {
            throw new Error(`text is required when action is "${action}"`);
          }
          if ((action === 'press_key' || action === 'hotkey') && (!keys || keys.length === 0)) {
            throw new Error(`keys array is required when action is "${action}"`);
          }
          if ((desktop === true || isHighImpactKeyChord(keys)) && confirm !== true) {
            throw new Error(
              'High-impact desktop keyboard input or system hotkey (Win+*, Alt+F4, Ctrl+Alt+Del) requires confirm: true.'
            );
          }
          const res = await runHelper({
            action: 'keyboard',
            kbAction: action,
            ...buildWindowTargetPayload({ hwnd, process_name, title_contains, desktop }),
            ...(text !== undefined ? { text } : {}),
            ...(keys !== undefined ? { keys } : {}),
            delayAfterMs: delay_after_ms ?? 120,
            ...(include_screenshot === true ? { includeScreenshot: true } : {}),
          });
          return formatActionOrScreenshotResult(res);
        }
      )
  );

  server.registerTool(
    'agy_gui_send_prompt',
    {
      title: 'Send Prompt or Input to Chat/App GUI',
      description:
        'Send text/prompt into Antigravity or any target app chat/input box (uses fast CDP DOM insertion when enabled, or native focus+paste fallback). Screenshots are opt-in (default false).',
      inputSchema: {
        ...WindowTargetFields,
        prompt: z.string().min(1).describe('Prompt or text to enter into the target chat/input field'),
        submit: z
          .boolean()
          .optional()
          .default(true)
          .describe('Press Enter after pasting/inserting (default true)'),
        clear_existing: z
          .boolean()
          .optional()
          .default(false)
          .describe('Select all existing text before entering prompt (default false)'),
        wait_ms: z
          .number()
          .int()
          .min(0)
          .max(15000)
          .optional()
          .default(400)
          .describe('Wait duration in milliseconds after submitting (default 400)'),
        include_screenshot: z
          .boolean()
          .optional()
          .default(false)
          .describe('Opt-in: return a JPEG screenshot after submitting (default false)'),
        max_width: z
          .number()
          .int()
          .min(320)
          .max(4096)
          .optional()
          .default(1440)
          .describe('Maximum screenshot width if include_screenshot=true (default 1440)'),
        backend: BackendField,
        x: z.number().optional().describe('Optional explicit X coordinate of the input box (forces UIA click)'),
        y: z.number().optional().describe('Optional explicit Y coordinate of the input box (forces UIA click)'),
        coord_space: z
          .enum(['window', 'screen'])
          .optional()
          .default('window')
          .describe('Coordinate system if x/y are provided'),
        image_width: z.number().int().min(1).max(10000).optional(),
        image_height: z.number().int().min(1).max(10000).optional(),
      },
    },
    async ({
      hwnd,
      process_name,
      title_contains,
      prompt,
      submit,
      clear_existing,
      wait_ms,
      include_screenshot,
      max_width,
      backend,
      x,
      y,
      coord_space,
      image_width,
      image_height,
    }) =>
      executeGuarded(
        'agy_gui_send_prompt',
        {
          action: submit ? 'send_and_submit' : 'send_draft',
          target: describeTargetLabel({ hwnd, process_name, title_contains }) ?? 'Antigravity',
        },
        async () => {
          const chosenBackend = backend ?? 'auto';
          const wantScreenshot = include_screenshot ?? false;
          const canTryCdp =
            Boolean(cdpClient) &&
            chosenBackend !== 'uia' &&
            hwnd === undefined &&
            x === undefined &&
            y === undefined;

          if (canTryCdp && cdpClient) {
            try {
              const cdpRes = await cdpClient.sendPrompt({
                prompt,
                titleContains: title_contains ?? process_name,
                submit: submit ?? true,
                clearExisting: clear_existing ?? false,
                waitMs: wait_ms ?? 400,
                readResponse: true,
              });
              return maybeAttachHelperScreenshot(cdpRes as unknown as Record<string, unknown>, {
                hwnd,
                process_name,
                title_contains,
                include_screenshot: wantScreenshot,
                max_width,
              });
            } catch (err) {
              if (chosenBackend === 'cdp') {
                throw err;
              }
            }
          } else if (chosenBackend === 'cdp') {
            throw new Error('CDP client is unavailable (check AGY_CDP_PORT).');
          }

          const res = await runHelper({
            action: 'send_prompt',
            ...buildWindowTargetPayload({ hwnd, process_name, title_contains }),
            prompt,
            submit: submit ?? true,
            clearExisting: clear_existing ?? false,
            waitMs: wait_ms ?? 400,
            includeScreenshot: wantScreenshot,
            maxWidth: max_width ?? 1440,
            ...(x !== undefined ? { x } : {}),
            ...(y !== undefined ? { y } : {}),
            coordSpace: coord_space ?? 'window',
            ...(image_width !== undefined ? { imageWidth: image_width } : {}),
            ...(image_height !== undefined ? { imageHeight: image_height } : {}),
          });

          return formatActionOrScreenshotResult(res);
        }
      )
  );

  server.registerTool(
    'agy_gui_wait_and_capture',
    {
      title: 'Wait and Capture Window Screenshot',
      description:
        'Wait for UI progress in any Windows application and capture a fresh screenshot (plus optional compact UI summary).',
      inputSchema: {
        ...WindowTargetFields,
        desktop: z.boolean().optional().default(false),
        delay_ms: z
          .number()
          .int()
          .min(0)
          .max(15000)
          .optional()
          .default(2000)
          .describe('Wait duration in milliseconds before capturing (default 2000, max 15000)'),
        include_ui_summary: z
          .boolean()
          .optional()
          .default(false)
          .describe('Also inspect interactive UI elements alongside the screenshot'),
        search: z
          .string()
          .optional()
          .describe('Optional filter for UI elements when include_ui_summary=true'),
        region: RegionField,
        compact: z
          .boolean()
          .optional()
          .default(true)
          .describe('Use compact UI summary without CSS class bloat (default true)'),
        focus_first: z
          .boolean()
          .optional()
          .default(false)
          .describe('Focus the target window before capturing'),
        max_width: z.number().int().min(320).max(4096).optional().default(1440),
      },
      annotations: {
        readOnlyHint: true,
      },
    },
    async ({
      hwnd,
      process_name,
      title_contains,
      desktop,
      delay_ms,
      include_ui_summary,
      search,
      region,
      compact,
      focus_first,
      max_width,
    }) =>
      executeGuarded(
        'agy_gui_wait_and_capture',
        {
          action: 'wait_and_capture',
          target: describeTargetLabel({ hwnd, process_name, title_contains, desktop }) ?? 'active-window',
          mutating: false,
        },
        async () => {
          const shot = await runHelper({
            action: 'screenshot',
            ...buildWindowTargetPayload({ hwnd, process_name, title_contains, desktop }),
            focusFirst: focus_first ?? false,
            delayMs: delay_ms ?? 2000,
            maxWidth: max_width ?? 1440,
            format: 'jpeg',
            quality: 80,
            drawCursor: true,
          });

          let extra: Record<string, unknown> | undefined;
          if (include_ui_summary && !desktop) {
            const ui = await runHelper({
              action: 'inspect_ui',
              ...buildWindowTargetPayload({ hwnd, process_name, title_contains }),
              ...(search !== undefined ? { search } : {}),
              region: region ?? 'all',
              compact: compact ?? true,
              interactiveOnly: true,
              maxDepth: 14,
              maxElements: 60,
            });
            extra = {
              uiMatchedCount: ui.matchedCount,
              uiElements: ui.elements,
            };
          }

          return buildScreenshotToolResult(shot, extra);
        }
      )
  );

  server.registerTool(
    'agy_gui_find_and_act',
    {
      title: 'Compound Find (Scroll Locally) and Act on UI Control',
      description:
        'Replaces multi-turn scroll + inspect + click loops in one call for any Windows app. Finds a UI element by name/id/type (via CDP DOM or local UIA ScrollIntoView + wheel scrolling) and acts on it.',
      inputSchema: {
        ...WindowTargetFields,
        name: z.string().optional().describe('Control Name or text to find'),
        automation_id: z.string().optional().describe('Optional AutomationId filter (forces UIA)'),
        control_type: z
          .string()
          .optional()
          .describe('Optional ControlType/role (Button, ListItem, TreeItem, TabItem, Edit, MenuItem, etc.)'),
        selector: z.string().optional().describe('Optional CSS selector when using CDP backend'),
        exact_match: z.boolean().optional().default(false),
        match_index: z.number().int().min(0).max(200).optional().default(0),
        max_depth: z.number().int().min(1).max(45).optional().default(14),
        region: RegionField,
        action: z
          .enum([
            'click',
            'double_click',
            'right_click',
            'invoke',
            'select',
            'toggle',
            'expand',
            'collapse',
            'set_value',
            'focus',
          ])
          .optional()
          .default('click')
          .describe('Action to execute once the element is found'),
        text: z.string().optional().describe('Text to enter when action="set_value"'),
        clear_first: z.boolean().optional().default(true),
        max_scrolls: z
          .number()
          .int()
          .min(0)
          .max(30)
          .optional()
          .default(6)
          .describe('Maximum local scroll attempts if element is offscreen/virtualized (default 6)'),
        scroll_delta: z.number().int().min(-2400).max(2400).optional().default(-480),
        scroll_direction: z.enum(['down', 'up', 'down_then_up']).optional().default('down'),
        scroll_container_name: z.string().optional(),
        scroll_x: z.number().optional(),
        scroll_y: z.number().optional(),
        coord_space: z.enum(['window', 'screen']).optional().default('window'),
        image_width: z.number().int().min(1).max(10000).optional(),
        image_height: z.number().int().min(1).max(10000).optional(),
        wait_timeout_ms: z.number().int().min(0).max(15000).optional().default(1500),
        wait_after_ms: z.number().int().min(0).max(15000).optional().default(200),
        include_screenshot: z.boolean().optional().default(false),
        max_width: z.number().int().min(320).max(4096).optional().default(1440),
        backend: BackendField,
      },
    },
    async (args) =>
      executeGuarded(
        'agy_gui_find_and_act',
        {
          action: args.action ?? 'click',
          target: args.name ?? args.selector ?? args.automation_id ?? describeTargetLabel(args),
        },
        async () => {
          if (!args.name && !args.automation_id && !args.control_type && !args.selector) {
            throw new Error(
              'Provide at least one of name, automation_id, control_type, or selector'
            );
          }
          const chosenAction = args.action ?? 'click';
          if (chosenAction === 'set_value' && args.text === undefined) {
            throw new Error('text is required when action is "set_value"');
          }

          const chosenBackend = args.backend ?? 'auto';
          const wantScreenshot = args.include_screenshot ?? false;
          const cdpEligibleAction =
            chosenAction === 'click' ||
            chosenAction === 'double_click' ||
            chosenAction === 'invoke' ||
            chosenAction === 'select' ||
            chosenAction === 'set_value';
          const canTryCdp =
            Boolean(cdpClient) &&
            chosenBackend !== 'uia' &&
            args.hwnd === undefined &&
            !args.automation_id &&
            cdpEligibleAction;

          if (canTryCdp && cdpClient) {
            try {
              const cdpRes = await cdpClient.clickDom({
                titleContains: args.title_contains ?? args.process_name,
                selector: args.selector,
                name: args.name,
                role: args.control_type,
                exactMatch: args.exact_match ?? false,
                matchIndex: args.match_index ?? 0,
                doubleClick: chosenAction === 'double_click',
                setText: chosenAction === 'set_value' ? args.text : undefined,
                clearFirst: args.clear_first ?? true,
                region: args.region ?? 'all',
              });
              return maybeAttachHelperScreenshot(cdpRes as unknown as Record<string, unknown>, {
                hwnd: args.hwnd,
                process_name: args.process_name,
                title_contains: args.title_contains,
                include_screenshot: wantScreenshot,
                max_width: args.max_width,
              });
            } catch (err) {
              if (chosenBackend === 'cdp') {
                throw err;
              }
            }
          } else if (chosenBackend === 'cdp') {
            throw new Error(
              'Requested CDP backend is unavailable or unsupported for this UIA-only option.'
            );
          }

          if (!args.name && !args.automation_id && !args.control_type) {
            throw new Error(
              'selector-only targeting requires CDP backend; provide name, automation_id, or control_type for UIA'
            );
          }

          const res = await runHelper({
            action: 'find_and_act',
            uiAction: chosenAction,
            ...buildWindowTargetPayload(args),
            ...(args.name !== undefined ? { name: args.name } : {}),
            ...(args.automation_id !== undefined ? { automationId: args.automation_id } : {}),
            ...(args.control_type !== undefined ? { controlType: args.control_type } : {}),
            exactMatch: args.exact_match ?? false,
            matchIndex: args.match_index ?? 0,
            ...(args.max_depth !== undefined ? { maxDepth: args.max_depth } : {}),
            region: args.region ?? 'all',
            ...(args.text !== undefined ? { text: args.text } : {}),
            clearFirst: args.clear_first ?? true,
            maxScrolls: args.max_scrolls ?? 6,
            scrollDelta: args.scroll_delta ?? -480,
            scrollDirection: args.scroll_direction ?? 'down',
            ...(args.scroll_container_name !== undefined
              ? { scrollContainerName: args.scroll_container_name }
              : {}),
            ...(args.scroll_x !== undefined ? { scrollX: args.scroll_x } : {}),
            ...(args.scroll_y !== undefined ? { scrollY: args.scroll_y } : {}),
            coordSpace: args.coord_space ?? 'window',
            ...(args.image_width !== undefined ? { imageWidth: args.image_width } : {}),
            ...(args.image_height !== undefined ? { imageHeight: args.image_height } : {}),
            waitTimeoutMs: args.wait_timeout_ms ?? 1500,
            waitAfterMs: args.wait_after_ms ?? 200,
            includeScreenshot: wantScreenshot,
            maxWidth: args.max_width ?? 1440,
            compact: true,
          });
          return formatActionOrScreenshotResult(res);
        }
      )
  );

  server.registerTool(
    'agy_gui_open_and_prompt',
    {
      title: 'One-Shot Open Target Item/URL and Submit Prompt',
      description:
        'Replaces 5-7 turn navigation loops with a single call: jumps to url via <10ms CDP OR searches/scrolls locally for target_name in Antigravity or another app, opens it, waits locally for input readiness, and submits prompt. Screenshots are opt-in (default false).',
      inputSchema: {
        ...WindowTargetFields,
        target_name: z
          .string()
          .min(1)
          .optional()
          .describe('Project, workspace, conversation, tab, or button name to find/scroll to and open'),
        url: z
          .string()
          .min(1)
          .optional()
          .describe('Optional direct URL to jump to in <10ms via CDP instead of scrolling'),
        target_control_type: z
          .string()
          .optional()
          .describe('Optional control type / ARIA role filter for target_name'),
        target_automation_id: z.string().optional().describe('Optional AutomationId filter'),
        selector: z.string().optional().describe('Optional CSS selector when using CDP DOM'),
        exact_match: z.boolean().optional().default(false),
        match_index: z.number().int().min(0).max(200).optional().default(0),
        region: RegionField,
        click_mode: z.enum(['click', 'double_click', 'invoke', 'select']).optional().default('click'),
        max_scrolls: z.number().int().min(0).max(30).optional().default(8),
        scroll_delta: z.number().int().min(-2400).max(2400).optional().default(-480),
        scroll_direction: z.enum(['down', 'up', 'down_then_up']).optional().default('down'),
        scroll_container_name: z.string().optional(),
        scroll_x: z.number().optional(),
        scroll_y: z.number().optional(),
        coord_space: z.enum(['window', 'screen']).optional().default('window'),
        image_width: z.number().int().min(1).max(10000).optional(),
        image_height: z.number().int().min(1).max(10000).optional(),
        settle_ms: z.number().int().min(0).max(10000).optional().default(300),
        chat_ready_timeout_ms: z.number().int().min(0).max(15000).optional().default(3000),
        prompt: z.string().min(1).describe('Prompt to enter after opening the target'),
        submit: z.boolean().optional().default(true),
        clear_existing: z.boolean().optional().default(false),
        wait_ms: z.number().int().min(0).max(15000).optional().default(400),
        chat_x: z.number().optional().describe('Optional explicit X coordinate of input box'),
        chat_y: z.number().optional().describe('Optional explicit Y coordinate of input box'),
        include_screenshot: z.boolean().optional().default(false),
        max_width: z.number().int().min(320).max(4096).optional().default(1440),
        backend: BackendField,
        confirm: z
          .boolean()
          .optional()
          .describe('Required true when navigating to an external URL via CDP'),
      },
    },
    async (args) =>
      executeGuarded(
        'agy_gui_open_and_prompt',
        {
          action: 'open_and_prompt',
          target: args.url ?? args.target_name ?? describeTargetLabel(args) ?? 'Antigravity',
          confirm: args.confirm,
        },
        async () => {
          if (!args.url && !args.target_name && !args.target_automation_id && !args.selector) {
            throw new Error(
              'Provide target_name (or url / target_automation_id / selector) to open before sending prompt'
            );
          }
          if (args.url && isExternalNavigationUrl(args.url) && args.confirm !== true) {
            throw new Error(
              `Navigating to external URL "${args.url}" via agy_gui_open_and_prompt requires confirm: true.`
            );
          }

          const chosenBackend = args.backend ?? 'auto';
          const wantScreenshot = args.include_screenshot ?? false;
          const canTryCdp =
            Boolean(cdpClient) &&
            chosenBackend !== 'uia' &&
            args.hwnd === undefined &&
            !args.target_automation_id &&
            args.chat_x === undefined &&
            args.chat_y === undefined;

          if (canTryCdp && cdpClient) {
            try {
              const cdpRes = await cdpClient.openAndPrompt({
                url: args.url,
                targetName: args.target_name,
                targetRole: args.target_control_type,
                selector: args.selector,
                exactMatch: args.exact_match ?? false,
                titleContains: args.title_contains ?? args.process_name,
                settleMs: args.settle_ms ?? 250,
                chatReadyTimeoutMs: args.chat_ready_timeout_ms ?? 3000,
                prompt: args.prompt,
                submit: args.submit ?? true,
                clearExisting: args.clear_existing ?? false,
                waitMs: args.wait_ms ?? 400,
                readResponse: true,
              });
              return maybeAttachHelperScreenshot(cdpRes as unknown as Record<string, unknown>, {
                hwnd: args.hwnd,
                process_name: args.process_name,
                title_contains: args.title_contains,
                include_screenshot: wantScreenshot,
                max_width: args.max_width,
              });
            } catch (err) {
              if (chosenBackend === 'cdp' || (args.url && !args.target_name)) {
                throw err;
              }
            }
          } else if (chosenBackend === 'cdp' || (args.url && !args.target_name)) {
            throw new Error(
              'Direct URL navigation requires CDP (enable remote debugging with .\\launch-antigravity-cdp.ps1), or pass target_name for UIA fallback.'
            );
          }

          const res = await runHelper({
            action: 'open_and_prompt',
            ...buildWindowTargetPayload(args),
            ...(args.target_name !== undefined ? { targetName: args.target_name } : {}),
            ...(args.target_control_type !== undefined
              ? { targetControlType: args.target_control_type }
              : {}),
            ...(args.target_automation_id !== undefined
              ? { targetAutomationId: args.target_automation_id }
              : {}),
            exactMatch: args.exact_match ?? false,
            matchIndex: args.match_index ?? 0,
            region: args.region ?? 'all',
            clickMode: args.click_mode ?? 'click',
            maxScrolls: args.max_scrolls ?? 8,
            scrollDelta: args.scroll_delta ?? -480,
            scrollDirection: args.scroll_direction ?? 'down',
            ...(args.scroll_container_name !== undefined
              ? { scrollContainerName: args.scroll_container_name }
              : {}),
            ...(args.scroll_x !== undefined ? { scrollX: args.scroll_x } : {}),
            ...(args.scroll_y !== undefined ? { scrollY: args.scroll_y } : {}),
            coordSpace: args.coord_space ?? 'window',
            ...(args.image_width !== undefined ? { imageWidth: args.image_width } : {}),
            ...(args.image_height !== undefined ? { imageHeight: args.image_height } : {}),
            settleMs: args.settle_ms ?? 350,
            chatReadyTimeoutMs: args.chat_ready_timeout_ms ?? 3000,
            prompt: args.prompt,
            submit: args.submit ?? true,
            clearExisting: args.clear_existing ?? false,
            waitMs: args.wait_ms ?? 400,
            ...(args.chat_x !== undefined ? { chatX: args.chat_x } : {}),
            ...(args.chat_y !== undefined ? { chatY: args.chat_y } : {}),
            includeScreenshot: wantScreenshot,
            maxWidth: args.max_width ?? 1440,
            compact: true,
          });

          return formatActionOrScreenshotResult(res);
        }
      )
  );

  server.registerTool(
    'agy_gui_batch',
    {
      title: 'Compound Multi-App GUI Batch Sequence',
      description:
        'Execute 1-25 sequential GUI steps (focus_window, find_and_act, mouse, keyboard, wait_for_ui, send_prompt, sleep) inside one local call across one or multiple apps (using process_name/title_contains per batch or per step). Screenshots and UI summaries are opt-in.',
      inputSchema: {
        ...WindowTargetFields,
        desktop: z
          .boolean()
          .optional()
          .describe('Allow desktop-wide mouse/keyboard execution across apps/taskbar'),
        steps: z
          .array(BatchStepSchema)
          .min(1)
          .max(25)
          .describe('Ordered list of 1-25 GUI steps to run sequentially in one local batch'),
        stop_on_error: z.boolean().optional().default(true),
        include_ui_summary: z.boolean().optional().default(false),
        region: RegionField,
        search: z.string().optional().describe('Optional UI filter when include_ui_summary=true'),
        include_screenshot: z.boolean().optional().default(false),
        max_width: z.number().int().min(320).max(4096).optional().default(1440),
        confirm: z
          .boolean()
          .optional()
          .describe('Required true when batch contains desktop=true or high-impact system hotkeys'),
      },
    },
    async ({
      hwnd,
      process_name,
      title_contains,
      desktop,
      steps,
      stop_on_error,
      include_ui_summary,
      region,
      search,
      include_screenshot,
      max_width,
      confirm,
    }) =>
      executeGuarded(
        'agy_gui_batch',
        {
          action: `batch:${steps.length}_steps`,
          target: describeTargetLabel({ hwnd, process_name, title_contains, desktop }) ?? 'active-window',
          confirm,
        },
        async () => {
          const hasHighImpactStep =
            desktop === true ||
            steps.some(
              (s) =>
                s.desktop === true ||
                (s.type === 'keyboard' && isHighImpactKeyChord(s.keys))
            );
          if (hasHighImpactStep && confirm !== true) {
            throw new Error(
              'agy_gui_batch with desktop=true or high-impact system hotkeys requires confirm: true.'
            );
          }
          const serializedSteps = validateAndSerializeBatchSteps(steps);
          const res = await runHelper({
            action: 'batch',
            ...buildWindowTargetPayload({ hwnd, process_name, title_contains, desktop }),
            steps: serializedSteps,
            stopOnError: stop_on_error ?? true,
            includeUiSummary: include_ui_summary ?? false,
            region: region ?? 'all',
            ...(search !== undefined ? { search } : {}),
            compact: true,
            includeScreenshot: include_screenshot ?? false,
            maxWidth: max_width ?? 1440,
          });
          return formatActionOrScreenshotResult(res);
        }
      )
  );

  server.registerTool(
    'agy_gui_cdp',
    {
      title: 'Direct Chromium/Electron DOM Control via CDP (Multi-App)',
      description:
        'Sub-10ms Chrome DevTools Protocol (CDP) control across any local Chromium/Electron app running with remote debugging (Antigravity, Chrome, Edge, Brave, VS Code). Supports multi-port scanning, direct URL navigation, compact DOM inspection, reading text/chat, and clicking/submitting in DOM.',
      inputSchema: {
        action: z
          .enum([
            'status',
            'list_targets',
            'navigate',
            'inspect_dom',
            'read_chat',
            'click_dom',
            'send_prompt',
            'open_and_prompt',
          ])
          .describe('Direct CDP operation'),
        cdp_port: z
          .number()
          .int()
          .min(1)
          .max(65535)
          .optional()
          .describe('Optional specific Chromium remote debugging port (default probes configured ports e.g. 9222, 9223, 9224)'),
        target_id: z.string().optional().describe('Optional specific CDP target ID from list_targets'),
        title_contains: z.string().optional().describe('Filter CDP target by tab/window title'),
        url_contains: z.string().optional().describe('Filter CDP target by URL'),
        url: z.string().optional().describe('Target URL for navigate or open_and_prompt'),
        target_name: z.string().optional().describe('Text/aria-label of element to open in open_and_prompt'),
        selector: z.string().optional().describe('CSS selector for click_dom or open_and_prompt'),
        name: z.string().optional().describe('Text/aria-label for click_dom or inspect_dom'),
        role: z.string().optional().describe('ARIA role filter for click_dom'),
        exact_match: z.boolean().optional().default(false),
        match_index: z.number().int().min(0).max(200).optional().default(0),
        double_click: z.boolean().optional().default(false),
        set_text: z.string().optional().describe('For click_dom: insert text after clicking'),
        clear_first: z.boolean().optional().default(false),
        prompt: z.string().optional().describe('Prompt text for send_prompt / open_and_prompt'),
        submit: z.boolean().optional().default(true),
        wait_ms: z.number().int().min(0).max(15000).optional(),
        search: z.string().optional().describe('Filter string for inspect_dom'),
        region: RegionField,
        compact: z
          .boolean()
          .optional()
          .default(true)
          .describe('Compact DOM output (default true): strips CSS class strings'),
        interactive_only: z.boolean().optional().default(true),
        max_elements: z.number().int().min(1).max(400).optional().default(90),
        max_messages: z.number().int().min(1).max(40).optional().default(8),
        include_screenshot: z.boolean().optional().default(false),
        max_width: z.number().int().min(320).max(4096).optional().default(1440),
        confirm: z
          .boolean()
          .optional()
          .describe('Required true when action is "navigate" or "open_and_prompt" with external url'),
      },
    },
    async (args) => {
      const readOnlyActions = new Set(['status', 'list_targets', 'inspect_dom', 'read_chat']);
      return executeGuarded(
        'agy_gui_cdp',
        {
          category: 'cdp',
          action: args.action,
          target: args.url ?? args.target_id ?? args.title_contains ?? args.url_contains ?? args.name,
          confirm: args.confirm,
          mutating: !readOnlyActions.has(args.action),
        },
        async () => {
          const activeCdp =
            cdpClient ??
            createCdpClient({
              host: deps.config?.cdpHost ?? '127.0.0.1',
              port: deps.config?.cdpPort && deps.config.cdpPort > 0 ? deps.config.cdpPort : 9222,
              ports: deps.config?.cdpPorts,
              allowHttp: deps.config?.cdpAllowHttp,
            });

          let result: Record<string, unknown>;
          switch (args.action) {
            case 'status':
              result = (await activeCdp.getStatus(args.cdp_port)) as unknown as Record<string, unknown>;
              break;
            case 'list_targets':
              result = (await activeCdp.listTargets(args.cdp_port)) as unknown as Record<
                string,
                unknown
              >;
              break;
            case 'navigate':
              if (!args.url) throw new Error('url is required when action is "navigate"');
              if (args.confirm !== true) {
                throw new Error(
                  `CDP navigation to "${args.url}" via agy_gui_cdp requires confirm: true.`
                );
              }
              result = (await activeCdp.navigate({
                url: args.url,
                port: args.cdp_port,
                targetId: args.target_id,
                titleContains: args.title_contains,
                urlContains: args.url_contains,
                waitMs: args.wait_ms,
              })) as unknown as Record<string, unknown>;
              break;
            case 'inspect_dom':
              result = (await activeCdp.inspectDom({
                port: args.cdp_port,
                targetId: args.target_id,
                titleContains: args.title_contains,
                urlContains: args.url_contains,
                search: args.search ?? args.name,
                region: args.region ?? 'all',
                compact: args.compact ?? true,
                interactiveOnly: args.interactive_only ?? true,
                maxElements: args.max_elements,
              })) as unknown as Record<string, unknown>;
              break;
            case 'read_chat':
              result = (await activeCdp.readChat({
                port: args.cdp_port,
                targetId: args.target_id,
                titleContains: args.title_contains,
                urlContains: args.url_contains,
                maxMessages: args.max_messages,
              })) as unknown as Record<string, unknown>;
              break;
            case 'click_dom':
              if (!args.selector && !args.name && !args.role) {
                throw new Error('Provide selector, name, or role when action is "click_dom"');
              }
              result = (await activeCdp.clickDom({
                port: args.cdp_port,
                targetId: args.target_id,
                titleContains: args.title_contains,
                urlContains: args.url_contains,
                selector: args.selector,
                name: args.name,
                role: args.role,
                exactMatch: args.exact_match ?? false,
                matchIndex: args.match_index ?? 0,
                doubleClick: args.double_click ?? false,
                setText: args.set_text,
                clearFirst: args.clear_first ?? false,
                region: args.region ?? 'all',
              })) as unknown as Record<string, unknown>;
              break;
            case 'send_prompt':
              if (!args.prompt) throw new Error('prompt is required when action is "send_prompt"');
              result = (await activeCdp.sendPrompt({
                prompt: args.prompt,
                port: args.cdp_port,
                targetId: args.target_id,
                titleContains: args.title_contains,
                urlContains: args.url_contains,
                submit: args.submit ?? true,
                clearExisting: args.clear_first ?? false,
                waitMs: args.wait_ms,
                readResponse: true,
              })) as unknown as Record<string, unknown>;
              break;
            case 'open_and_prompt':
              if (!args.prompt) {
                throw new Error('prompt is required when action is "open_and_prompt"');
              }
              if (!args.url && !args.target_name && !args.selector && !args.name) {
                throw new Error(
                  'Provide url, target_name/name, or selector when action is "open_and_prompt"'
                );
              }
              if (args.url && isExternalNavigationUrl(args.url) && args.confirm !== true) {
                throw new Error(
                  `CDP open_and_prompt navigation to external URL "${args.url}" requires confirm: true.`
                );
              }
              result = (await activeCdp.openAndPrompt({
                url: args.url,
                port: args.cdp_port,
                targetName: args.target_name ?? args.name,
                targetRole: args.role,
                selector: args.selector,
                exactMatch: args.exact_match ?? false,
                targetId: args.target_id,
                titleContains: args.title_contains,
                urlContains: args.url_contains,
                settleMs: 250,
                chatReadyTimeoutMs: 2500,
                prompt: args.prompt,
                submit: args.submit ?? true,
                clearExisting: args.clear_first ?? false,
                waitMs: args.wait_ms,
                readResponse: true,
              })) as unknown as Record<string, unknown>;
              break;
          }

          return maybeAttachHelperScreenshot(result, {
            title_contains: args.title_contains,
            include_screenshot: args.include_screenshot ?? false,
            max_width: args.max_width,
          });
        }
      );
    }
  );
}
