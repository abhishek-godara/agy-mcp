import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import fsPromises from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import type { AppConfig } from '../config.js';
import { assertCallerPathAllowed, type CallerAccessContext } from '../security/access-policy.js';
import { readAuditTail, readExchangeTail } from '../security/audit-log.js';
import {
  assertSafeKillTarget,
  BRIDGE_REPO_ROOT,
  createGuardedRunner,
  getKillSwitchStatus,
  inspectShellCommand,
  isBridgeRepoProtectedPath,
  runGuardedTool,
  setKillSwitchPaused,
} from '../security/guardrails.js';
import { atomicWriteFile, backupFile, executableOrAliasExists } from '../utils/fs-safe.js';
import { maskSensitiveString } from '../utils/logger.js';
import { execWindowsTaskkill, killProcessTree } from '../utils/process-kill.js';
import {
  SHELL_CONTROL_KEYS,
  SHELL_TYPES,
  ShellSessionManager,
} from '../shell/session-manager.js';
import { execNativeGuiHelper, WindowTargetFields, type GuiHelperExecFn } from './gui-tools.js';
import { cleanHelperRecord, jsonResult } from './tool-result.js';

const execFileAsync = promisify(execFile);

export type ShellExecFn = (opts: {
  shell: 'powershell' | 'cmd';
  command: string;
  cwd: string;
  timeoutMs: number;
  maxOutputChars: number;
}) => Promise<{
  exitCode: number | null;
  timedOut: boolean;
  stdout: string;
  stderr: string;
  truncated: boolean;
  durationMs: number;
}>;

export interface WindowsToolsDeps {
  config: AppConfig;
  helperBin?: string;
  execGuiHelper?: GuiHelperExecFn;
  execShell?: ShellExecFn;
  shellSessionManager?: ShellSessionManager;
}

const DISALLOWED_APP_BINARIES = new Set([
  'format.com',
  'format.exe',
  'diskpart.exe',
  'bcdedit.exe',
  'bootrec.exe',
  'vssadmin.exe',
  'wbadmin.exe',
  'cipher.exe',
  'reg.exe',
  'regedit.exe',
  'shutdown.exe',
  'takeown.exe',
  'icacls.exe',
  'taskkill.exe',
  'powershell.exe',
  'powershell_ise.exe',
  'pwsh.exe',
  'cmd.exe',
  'wt.exe',
  'wscript.exe',
  'cscript.exe',
  'mshta.exe',
  'rundll32.exe',
  'regsvr32.exe',
  'certutil.exe',
  'bitsadmin.exe',
  'msiexec.exe',
  'schtasks.exe',
  'sc.exe',
  'net.exe',
  'net1.exe',
  'wbemtest.exe',
  'wmic.exe',
]);

const DISALLOWED_CHROMIUM_FLAGS = [
  '--gpu-launcher',
  '--utility-cmd-prefix',
  '--renderer-cmd-prefix',
  '--ppapi-flash-path',
  '--load-extension',
  '--disable-extensions-except',
  '--disable-web-security',
  '--no-sandbox',
];

function validateLaunchArguments(
  launchArgs: readonly string[],
  isChromiumLike: boolean,
  caller: CallerAccessContext,
  config: AppConfig
): void {
  for (let i = 0; i < launchArgs.length; i++) {
    const rawArg = launchArgs[i]!;
    if (/[\x00\r\n]/.test(rawArg)) {
      throw new Error('Launch argument must not contain null bytes or newlines');
    }
    if (!isChromiumLike) {
      continue;
    }
    const lower = rawArg.toLowerCase();
    for (const badFlag of DISALLOWED_CHROMIUM_FLAGS) {
      if (lower === badFlag || lower.startsWith(`${badFlag}=`)) {
        throw new Error(`Disallowed Chromium/Electron launch flag "${badFlag}"`);
      }
    }
    if (lower.startsWith('--remote-debugging-address')) {
      const eqIdx = rawArg.indexOf('=');
      const addrVal = eqIdx >= 0 ? rawArg.slice(eqIdx + 1) : launchArgs[i + 1] ?? '';
      const cleanAddr = addrVal.trim().toLowerCase();
      if (cleanAddr !== '127.0.0.1' && cleanAddr !== 'localhost' && cleanAddr !== '::1' && cleanAddr !== '[::1]') {
        throw new Error(
          `Blocked non-loopback --remote-debugging-address="${addrVal}"; only loopback addresses are allowed.`
        );
      }
    }
    if (lower === '--user-data-dir' || lower.startsWith('--user-data-dir=')) {
      const eqIdx = rawArg.indexOf('=');
      const dirVal = eqIdx >= 0 ? rawArg.slice(eqIdx + 1) : launchArgs[i + 1] ?? '';
      assertCallerPathAllowed(caller, dirVal, config);
    }
  }
}

function assertSafeFsMutationTarget(
  safePath: string,
  caller: CallerAccessContext,
  actionDesc: string
): void {
  if (isBridgeRepoProtectedPath(safePath)) {
    throw new Error(
      `Refusing to ${actionDesc} protected bridge repository path "${safePath}" via win_fs_*.`
    );
  }
  const normalized = path.win32.normalize(safePath).replace(/\//g, '\\').toLowerCase();
  const isSensitiveProjectControlFile =
    normalized.endsWith('\\.agents\\hooks.json') ||
    normalized.endsWith('\\.agents\\mcp_config.json') ||
    normalized.includes('\\.git\\hooks\\') ||
    normalized.endsWith('\\.git\\hooks') ||
    normalized.endsWith('\\.git\\config');
  if (caller.enforced && caller.role !== 'admin' && isSensitiveProjectControlFile) {
    throw new Error(
      `Access denied for restricted client: cannot ${actionDesc} execution-config path "${safePath}".`
    );
  }
}

function resolveKnownAppExecutable(
  rawTarget: string,
  config: AppConfig
): { kind: 'exe' | 'url'; target: string; isChromiumLike: boolean; normalizedName: string; fromAlias: boolean } {
  const trimmed = rawTarget.trim();
  if (!trimmed) {
    throw new Error('target must not be empty');
  }

  // Direct HTTP/HTTPS URL handling
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)) {
    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      throw new Error(`Invalid URL "${rawTarget}"`);
    }
    const proto = parsed.protocol.toLowerCase();
    if (proto !== 'https:' && proto !== 'http:') {
      throw new Error(`Disallowed URL scheme "${proto}" in win_app_launch (only http/https URLs allowed).`);
    }
    return {
      kind: 'url',
      target: parsed.toString(),
      isChromiumLike: false,
      normalizedName: 'url',
      fromAlias: true,
    };
  }

  const localAppData = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
  const systemRoot = process.env.SystemRoot || 'C:\\Windows';
  const pf = process.env.ProgramFiles || 'C:\\Program Files';
  const pf86 = process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)';

  const edgeCandidates = [
    path.join(pf86, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
    path.join(pf, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
  ];
  const codeCandidates = [
    path.join(localAppData, 'Programs', 'Microsoft VS Code', 'Code.exe'),
    path.join(pf, 'Microsoft VS Code', 'Code.exe'),
  ];
  const sldworksCandidates = [
    path.join(pf, 'SOLIDWORKS Corp', 'SOLIDWORKS', 'SLDWORKS.exe'),
    path.join(pf, 'SOLIDWORKS Corp', 'SOLIDWORKS (2)', 'SLDWORKS.exe'),
  ];

  const aliasMap: Record<string, { candidates: string[]; chromium?: boolean }> = {
    antigravity: {
      candidates: [
        ...(config.desktopExe ? [config.desktopExe] : []),
        path.join(localAppData, 'Programs', 'antigravity', 'Antigravity.exe'),
        path.join(localAppData, 'Programs', 'Antigravity', 'Antigravity.exe'),
      ],
      chromium: true,
    },
    chrome: {
      candidates: [
        path.join(pf, 'Google', 'Chrome', 'Application', 'chrome.exe'),
        path.join(pf86, 'Google', 'Chrome', 'Application', 'chrome.exe'),
        path.join(localAppData, 'Google', 'Chrome', 'Application', 'chrome.exe'),
      ],
      chromium: true,
    },
    edge: { candidates: edgeCandidates, chromium: true },
    msedge: { candidates: edgeCandidates, chromium: true },
    brave: {
      candidates: [
        path.join(pf, 'BraveSoftware', 'Brave-Browser', 'Application', 'brave.exe'),
        path.join(pf86, 'BraveSoftware', 'Brave-Browser', 'Application', 'brave.exe'),
        path.join(localAppData, 'BraveSoftware', 'Brave-Browser', 'Application', 'brave.exe'),
      ],
      chromium: true,
    },
    code: { candidates: codeCandidates, chromium: true },
    vscode: { candidates: codeCandidates, chromium: true },
    sldworks: { candidates: sldworksCandidates },
    solidworks: { candidates: sldworksCandidates },
    explorer: { candidates: [path.join(systemRoot, 'explorer.exe')] },
    notepad: { candidates: [path.join(systemRoot, 'System32', 'notepad.exe')] },
    calc: { candidates: [path.join(systemRoot, 'System32', 'calc.exe')] },
  };

  const aliasKey = trimmed.toLowerCase().replace(/\.exe$/i, '');
  const entry = aliasMap[aliasKey];
  if (entry) {
    for (const candidate of entry.candidates) {
      if (executableOrAliasExists(candidate)) {
        return {
          kind: 'exe',
          target: candidate,
          isChromiumLike: Boolean(entry.chromium),
          normalizedName: aliasKey,
          fromAlias: true,
        };
      }
    }
    if (aliasKey === 'explorer' || aliasKey === 'notepad' || aliasKey === 'calc') {
      return {
        kind: 'exe',
        target: `${aliasKey}.exe`,
        isChromiumLike: false,
        normalizedName: aliasKey,
        fromAlias: true,
      };
    }
    throw new Error(`Application "${rawTarget}" was not found at standard Windows install paths.`);
  }

  // Explicit executable path validation
  if (trimmed.startsWith('\\\\') || trimmed.startsWith('//')) {
    throw new Error('Disallowed network UNC executable path.');
  }
  const baseLower = path.basename(trimmed).toLowerCase();
  if (DISALLOWED_APP_BINARIES.has(baseLower)) {
    throw new Error(`Launching "${baseLower}" via win_app_launch is blocked for safety.`);
  }
  if (/\.(?:bat|cmd|ps1|vbs|vbe|js|jse|wsf|wsh|hta)$/i.test(baseLower)) {
    throw new Error(`Launching scripting/batch extension "${baseLower}" via win_app_launch is blocked; use win_shell_exec.`);
  }

  const resolvedExe = path.win32.resolve(trimmed);
  if (!executableOrAliasExists(resolvedExe)) {
    throw new Error(`Executable or alias "${rawTarget}" does not exist.`);
  }
  if (!/\.(?:exe|lnk)$/i.test(resolvedExe)) {
    throw new Error(`Target "${resolvedExe}" must be a .exe or .lnk application path.`);
  }
  const isChromium = /(?:chrome|msedge|brave|vivaldi|code|antigravity)\.exe$/i.test(baseLower);
  return {
    kind: 'exe',
    target: resolvedExe,
    isChromiumLike: isChromium,
    normalizedName: baseLower.replace(/\.exe$/i, ''),
    fromAlias: false,
  };
}

async function defaultRunShell(opts: {
  shell: 'powershell' | 'cmd';
  command: string;
  cwd: string;
  timeoutMs: number;
  maxOutputChars: number;
}): Promise<{
  exitCode: number | null;
  timedOut: boolean;
  stdout: string;
  stderr: string;
  truncated: boolean;
  durationMs: number;
}> {
  const t0 = Date.now();
  const exe = opts.shell === 'cmd' ? 'cmd.exe' : 'powershell.exe';
  const args =
    opts.shell === 'cmd'
      ? ['/d', '/s', '/c', opts.command]
      : ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', opts.command];

  return new Promise((resolve, reject) => {
    const child = spawn(exe, args, {
      cwd: opts.cwd,
      shell: false,
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    const outChunks: Buffer[] = [];
    const errChunks: Buffer[] = [];
    let totalBytes = 0;
    const byteCap = Math.max(4096, opts.maxOutputChars * 4);
    let hitCap = false;
    let timedOut = false;
    let settled = false;

    const timer = setTimeout(() => {
      timedOut = true;
      void killProcessTree(child);
    }, opts.timeoutMs);

    const pushChunk = (arr: Buffer[], chunk: Buffer) => {
      if (totalBytes >= byteCap) {
        hitCap = true;
        return;
      }
      const remaining = byteCap - totalBytes;
      const slice = chunk.length > remaining ? chunk.subarray(0, remaining) : chunk;
      if (chunk.length > remaining) hitCap = true;
      arr.push(slice);
      totalBytes += slice.length;
    };

    child.stdout?.on('data', (c: Buffer) => pushChunk(outChunks, c));
    child.stderr?.on('data', (c: Buffer) => pushChunk(errChunks, c));

    child.on('error', (err) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(new Error(`Failed launching ${exe}: ${maskSensitiveString(err.message)}`));
      }
    });

    child.on('close', (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);

      let stdout = maskSensitiveString(Buffer.concat(outChunks).toString('utf8'));
      let stderr = maskSensitiveString(Buffer.concat(errChunks).toString('utf8'));
      let truncated = hitCap;

      if (stdout.length > opts.maxOutputChars) {
        stdout = stdout.slice(0, opts.maxOutputChars) + '\n... [truncated]';
        truncated = true;
      }
      if (stderr.length > opts.maxOutputChars) {
        stderr = stderr.slice(0, opts.maxOutputChars) + '\n... [truncated]';
        truncated = true;
      }

      resolve({
        exitCode: code,
        timedOut,
        stdout,
        stderr,
        truncated,
        durationMs: Date.now() - t0,
      });
    });
  });
}

function globPatternToRegex(pattern: string): RegExp {
  const escaped = pattern
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*/g, '.*')
    .replace(/\?/g, '.');
  return new RegExp(`^${escaped}$`, 'i');
}

function assertShellSessionInputSafe(rawText: string, confirm: boolean | undefined): void {
  const stripped = rawText.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '');
  const trimmedFull = stripped.trim();
  if (!trimmedFull) {
    return;
  }

  const samples = new Set<string>([trimmedFull]);
  for (const line of stripped.split(/\r\n|\r|\n/)) {
    const trimmedLine = line.trim();
    if (trimmedLine.length > 0) {
      samples.add(trimmedLine);
    }
  }

  const confirmReasons: string[] = [];
  for (const sample of samples) {
    const verdict = inspectShellCommand(sample);
    if (!verdict.allowed) {
      throw new Error(`Blocked unsafe command: ${verdict.blockedReason}`);
    }
    if (verdict.requiresConfirm) {
      for (const reason of verdict.reasons) {
        if (!confirmReasons.includes(reason)) {
          confirmReasons.push(reason);
        }
      }
    }
  }

  if (confirmReasons.length > 0 && confirm !== true) {
    throw new Error(
      `Command triggers destructive/mutating guardrails (${confirmReasons.join(
        ', '
      )}); re-run with confirm: true if intended.`
    );
  }
}

export function registerWindowsTools(server: McpServer, deps: WindowsToolsDeps): void {
  const { config } = deps;
  const runHelper: GuiHelperExecFn =
    deps.execGuiHelper ?? ((payload) => execNativeGuiHelper(payload, deps.helperBin));
  const runShell: ShellExecFn = deps.execShell ?? defaultRunShell;
  let localShellSessionManager: ShellSessionManager | undefined = deps.shellSessionManager;
  const getShellSessionManager = (): ShellSessionManager => {
    if (!localShellSessionManager) {
      localShellSessionManager = new ShellSessionManager({ config });
    }
    return localShellSessionManager;
  };

  const guarded = createGuardedRunner(config, 'os');

  // -------------------------------------------------------------------------
  // Layer 1 App Lifecycle & Window Layout
  // -------------------------------------------------------------------------

  server.registerTool(
    'win_app_launch',
    {
      title: 'Launch Windows App or URL',
      description:
        'Launch any Windows desktop application (by alias like "chrome", "msedge", "brave", "code", "antigravity", "sldworks", "explorer", "notepad", "pwsh" or full .exe path) or open an http/https URL in Chrome/Edge cleanly. Optionally enables CDP remote debugging for Chromium apps.',
      inputSchema: {
        target: z
          .string()
          .min(1)
          .describe('App alias ("chrome","msedge","brave","code","antigravity","sldworks","explorer","notepad"), full .exe path, or https:// URL'),
        args: z.array(z.string()).max(20).optional().describe('Optional CLI arguments passed safely (no shell)'),
        working_dir: z
          .string()
          .optional()
          .describe('Optional working directory (validated against blocked system/credential paths)'),
        enable_cdp: z
          .boolean()
          .optional()
          .default(false)
          .describe('Pass --remote-debugging-port for Chromium/Electron apps'),
        cdp_port: z.number().int().min(1024).max(65535).optional().describe('CDP port when enable_cdp=true (default 9223 for browsers, 9222 for Antigravity)'),
        cdp_user_data_dir: z
          .string()
          .optional()
          .describe('Optional isolated browser profile directory so CDP launches cleanly alongside an existing browser'),
        wait_for_window_ms: z
          .number()
          .int()
          .min(0)
          .max(10000)
          .optional()
          .default(800)
          .describe('Optional settle delay before returning launched process info'),
        confirm: z
          .boolean()
          .optional()
          .describe('Required true when launching a custom non-alias executable path'),
      },
    },
    async (args) =>
      guarded(
        'win_app_launch',
        { category: 'lifecycle', action: 'launch', target: args.target, confirm: args.confirm, requireAdmin: true },
        async (caller) => {
          const resolved = resolveKnownAppExecutable(args.target, config);
          if (!resolved.fromAlias && resolved.kind === 'exe' && args.confirm !== true) {
            throw new Error(
              `Launching custom non-alias executable "${args.target}" via win_app_launch requires confirm: true.`
            );
          }
          const launchArgs: string[] = [...(args.args ?? [])];
          validateLaunchArguments(
            launchArgs,
            resolved.isChromiumLike || resolved.kind === 'url',
            caller,
            config
          );
          let workingDir = config.allowedWorkspaceRoot;
          if (args.working_dir) {
            workingDir = assertCallerPathAllowed(caller, args.working_dir, config);
          }

          let executable = resolved.target;
          if (resolved.kind === 'url') {
            // Find an installed Chromium browser or explorer.exe to open URL with shell: false
            const browserPriority = ['chrome', 'msedge', 'brave', 'explorer'] as const;
            let chosenBrowser: { target: string; isChromiumLike: boolean; normalizedName: string } | null = null;
            for (const b of browserPriority) {
              try {
                const bRes = resolveKnownAppExecutable(b, config);
                chosenBrowser = {
                  target: bRes.target,
                  isChromiumLike: bRes.isChromiumLike,
                  normalizedName: bRes.normalizedName,
                };
                break;
              } catch {
                // try next
              }
            }
            if (!chosenBrowser) {
              throw new Error('Could not resolve a local browser to open URL.');
            }
            executable = chosenBrowser.target;
            if (args.enable_cdp && chosenBrowser.isChromiumLike) {
              if (!args.cdp_user_data_dir) {
                throw new Error(
                  'enable_cdp=true on a browser requires an isolated cdp_user_data_dir to protect default browser credentials.'
                );
              }
              const port = args.cdp_port ?? 9223;
              launchArgs.push(`--remote-debugging-port=${port}`);
              launchArgs.push(`--user-data-dir=${assertCallerPathAllowed(caller, args.cdp_user_data_dir, config)}`);
            }
            launchArgs.push(resolved.target);
          } else if (args.enable_cdp && resolved.isChromiumLike) {
            if (resolved.normalizedName !== 'antigravity' && !args.cdp_user_data_dir) {
              throw new Error(
                'enable_cdp=true on Chromium browsers/editors requires an explicit isolated cdp_user_data_dir.'
              );
            }
            const port =
              args.cdp_port ?? (resolved.normalizedName === 'antigravity' ? config.cdpPort || 9222 : 9223);
            launchArgs.push(`--remote-debugging-port=${port}`);
            if (args.cdp_user_data_dir) {
              launchArgs.push(`--user-data-dir=${assertCallerPathAllowed(caller, args.cdp_user_data_dir, config)}`);
            }
          }

          const child = spawn(executable, launchArgs, {
            cwd: workingDir,
            shell: false,
            detached: true,
            stdio: 'ignore',
          });
          child.unref();

          const waitMs = args.wait_for_window_ms ?? 800;
          if (waitMs > 0) {
            await new Promise((r) => setTimeout(r, waitMs));
          }

          return jsonResult({
            launched: true,
            pid: child.pid ?? null,
            executable,
            args: launchArgs,
            workingDir,
          });
        }
      )
  );

  server.registerTool(
    'win_window_manage',
    {
      title: 'Manage, Snap, Tile, or Close Any Window',
      description:
        'Control window lifecycle and layout for any app (SolidWorks, Chrome, Explorer, VS Code, Antigravity): focus, minimize, maximize, restore, snap/tile halves or quadrants on any monitor, move to another monitor, move/resize, or close cleanly (close requires confirm=true).',
      inputSchema: {
        ...WindowTargetFields,
        action: z
          .enum([
            'focus',
            'minimize',
            'maximize',
            'restore',
            'snap_left',
            'snap_right',
            'snap_top_left',
            'snap_top_right',
            'snap_bottom_left',
            'snap_bottom_right',
            'switch_monitor',
            'move_resize',
            'close',
          ])
          .describe('Window layout or lifecycle action'),
        monitor_index: z
          .number()
          .int()
          .min(0)
          .max(10)
          .optional()
          .describe('Monitor index from agy_gui_list_windows / win_system_info for snapping or switch_monitor'),
        bounds: z
          .object({
            left: z.number().int(),
            top: z.number().int(),
            width: z.number().int().min(200).max(10000),
            height: z.number().int().min(150).max(10000),
          })
          .optional()
          .describe('Target bounds when action="move_resize"'),
        confirm: z
          .boolean()
          .optional()
          .describe('Must be true when action="close" (prevents closing active apps accidentally)'),
      },
    },
    async ({ hwnd, process_name, title_contains, action, monitor_index, bounds, confirm }) =>
      guarded(
        'win_window_manage',
        {
          category: 'lifecycle',
          action,
          target: process_name ?? title_contains ?? (hwnd !== undefined ? `hwnd:${hwnd}` : 'active-window'),
          confirm,
          requireAdmin: true,
        },
        async () => {
          if (action === 'close' && confirm !== true) {
            throw new Error('Closing a window via win_window_manage(action="close") requires confirm: true.');
          }
          if (action === 'switch_monitor' && monitor_index === undefined) {
            throw new Error('monitor_index is required when action="switch_monitor".');
          }
          if (action === 'move_resize' && !bounds) {
            throw new Error('bounds is required when action="move_resize".');
          }

          const res = await runHelper({
            action: 'window_manage',
            manageAction: action,
            ...(hwnd !== undefined ? { hwnd } : {}),
            ...(process_name !== undefined ? { processName: process_name } : {}),
            ...(title_contains !== undefined ? { titleContains: title_contains } : {}),
            ...(monitor_index !== undefined ? { monitorIndex: monitor_index } : {}),
            ...(bounds !== undefined ? { bounds } : {}),
          });
          return jsonResult(cleanHelperRecord(res));
        }
      )
  );

  // -------------------------------------------------------------------------
  // Layer 2 Direct OS Tools (Shell, Processes, Filesystem, Clipboard, SysInfo)
  // -------------------------------------------------------------------------

  server.registerTool(
    'win_shell_exec',
    {
      title: 'Run Scoped Windows PowerShell / CMD Command',
      description:
        'Execute PowerShell or CMD commands directly on Windows with working directory containment, timeout, and bounded stdout/stderr capture. Hard-blocks dangerous system/credential operations; destructive/mutating commands require confirm=true.',
      inputSchema: {
        command: z.string().min(1).max(8000).describe('PowerShell or CMD command to run'),
        shell: z.enum(['powershell', 'cmd']).optional().default('powershell'),
        working_dir: z
          .string()
          .optional()
          .describe('Working directory (defaults to allowedWorkspaceRoot; must pass system/credential path safety check)'),
        timeout_ms: z.number().int().min(1000).max(120000).optional().default(30000),
        max_output_chars: z.number().int().min(500).max(100000).optional().default(24000),
        confirm: z
          .boolean()
          .optional()
          .describe('Required true for file/registry/service/process mutating or destructive commands'),
      },
    },
    async ({ command, shell, working_dir, timeout_ms, max_output_chars, confirm }) =>
      guarded(
        'win_shell_exec',
        {
          category: 'os',
          action: shell ?? 'powershell',
          target: command.slice(0, 120),
          confirm,
          requireAdmin: true,
          requestDetails: { shell: shell ?? 'powershell', command: command.slice(0, 500), working_dir },
        },
        async (caller) => {
          const verdict = inspectShellCommand(command);
          if (!verdict.allowed) {
            throw new Error(`Blocked unsafe command: ${verdict.blockedReason}`);
          }
          if (verdict.requiresConfirm && confirm !== true) {
            throw new Error(
              `Command triggers destructive/mutating guardrails (${verdict.reasons.join(
                ', '
              )}); re-run with confirm: true if intended.`
            );
          }

          const cwd = working_dir
            ? assertCallerPathAllowed(caller, working_dir, config)
            : config.allowedWorkspaceRoot;

          const res = await runShell({
            shell: shell ?? 'powershell',
            command,
            cwd,
            timeoutMs: timeout_ms ?? 30000,
            maxOutputChars: max_output_chars ?? 24000,
          });
          return jsonResult({
            shell: shell ?? 'powershell',
            workingDir: cwd,
            confirmed: Boolean(confirm),
            ...res,
          });
        }
      )
  );

  server.registerTool(
    'win_shell_session',
    {
      title: 'Manage Persistent Interactive Windows ConPTY Shell Sessions',
      description:
        'Start, interact with, paginate output from, list, and terminate persistent Windows ConPTY shell sessions (powershell, pwsh, cmd) for dev servers, REPLs, SSH, and interactive CLIs. Enforces admin ACL, kill switch, path safety, command inspection, secret redaction, and bounded output buffering.',
      inputSchema: {
        action: z
          .enum(['start', 'write', 'read', 'list', 'terminate'])
          .describe('Session lifecycle action: start, write, read, list, or terminate'),
        session_id: z
          .string()
          .min(1)
          .optional()
          .describe('Target session ID (required for write, read, and terminate)'),
        shell: z
          .enum(SHELL_TYPES)
          .optional()
          .default('powershell')
          .describe('Shell type for action="start" (powershell, pwsh, or cmd)'),
        working_dir: z
          .string()
          .optional()
          .describe('Working directory for action="start" (defaults to allowedWorkspaceRoot; validated against blocked paths)'),
        command: z
          .string()
          .max(8000)
          .optional()
          .describe('Optional initial command to run on action="start"'),
        input: z
          .string()
          .max(8000)
          .optional()
          .describe('Text input to send to stdin on action="write"'),
        control_key: z
          .enum(SHELL_CONTROL_KEYS)
          .optional()
          .describe('Optional control sequence to send on action="write" (ctrl_c, ctrl_d, ctrl_z, ctrl_l, enter, tab, escape)'),
        append_newline: z
          .boolean()
          .optional()
          .default(true)
          .describe('Automatically append carriage return after input on action="write" (default true)'),
        cols: z
          .number()
          .int()
          .min(20)
          .max(500)
          .optional()
          .default(120)
          .describe('Optional PTY column width for action="start" (default 120)'),
        rows: z
          .number()
          .int()
          .min(5)
          .max(200)
          .optional()
          .default(30)
          .describe('Optional PTY row height for action="start" (default 30)'),
        wait_ms: z
          .number()
          .int()
          .min(0)
          .max(15000)
          .optional()
          .describe('Brief wait in ms for initial output on start (default 500) or newly captured output on write (default 300)'),
        offset: z
          .number()
          .int()
          .optional()
          .describe('Line offset for action="read" (0-based logical line index, or negative tail offset such as -50)'),
        length: z
          .number()
          .int()
          .min(1)
          .max(5000)
          .optional()
          .describe('Maximum number of lines to return on action="read" (default 200)'),
        status: z
          .enum(['all', 'running', 'exited', 'terminated'])
          .optional()
          .default('all')
          .describe('Optional status filter for action="list"'),
        confirm: z
          .boolean()
          .optional()
          .describe('Required true for destructive/mutating commands on action="start" or action="write"'),
      },
    },
    async ({
      action,
      session_id,
      shell,
      working_dir,
      command,
      input,
      control_key,
      append_newline,
      cols,
      rows,
      wait_ms,
      offset,
      length,
      status,
      confirm,
    }) =>
      guarded(
        'win_shell_session',
        {
          category: 'os',
          action,
          target: session_id ?? (command ? command.slice(0, 120) : shell ?? 'powershell'),
          confirm,
          mutating: true,
          requireAdmin: true,
          ...(session_id ? { sessionId: session_id } : {}),
          ...(working_dir ? { workingDir: working_dir } : {}),
          requestDetails: {
            action,
            ...(session_id ? { session_id } : {}),
            ...(action === 'start' ? { shell: shell ?? 'powershell', cols: cols ?? 120, rows: rows ?? 30 } : {}),
            ...(working_dir ? { working_dir } : {}),
            ...(command ? { command: command.slice(0, 500) } : {}),
            ...(input ? { input: input.slice(0, 500) } : {}),
            ...(control_key ? { control_key } : {}),
            ...(offset !== undefined ? { offset } : {}),
            ...(length !== undefined ? { length } : {}),
          },
        },
        async (caller) => {
          const manager = getShellSessionManager();

          switch (action) {
            case 'start': {
              if (command !== undefined && command.length > 0) {
                assertShellSessionInputSafe(command, confirm);
              }
              const cwd = working_dir
                ? assertCallerPathAllowed(caller, working_dir, config)
                : config.allowedWorkspaceRoot;
              const started = await manager.startSession({
                shell: shell ?? 'powershell',
                cwd,
                ...(command !== undefined ? { command } : {}),
                cols: cols ?? 120,
                rows: rows ?? 30,
                ...(wait_ms !== undefined ? { waitMs: wait_ms } : {}),
              });
              return jsonResult({
                action,
                confirmed: Boolean(confirm),
                ...started,
              });
            }

            case 'write': {
              if (!session_id) {
                throw new Error('session_id is required when action="write".');
              }
              if ((input === undefined || input.length === 0) && !control_key) {
                throw new Error('Provide either input or control_key when action="write".');
              }
              if (input !== undefined && input.length > 0) {
                assertShellSessionInputSafe(input, confirm);
              }
              const written = await manager.writeSession({
                sessionId: session_id,
                ...(input !== undefined ? { input } : {}),
                ...(control_key !== undefined ? { controlKey: control_key } : {}),
                appendNewline: append_newline ?? true,
                ...(wait_ms !== undefined ? { waitMs: wait_ms } : {}),
              });
              return jsonResult({
                action,
                confirmed: Boolean(confirm),
                ...written,
              });
            }

            case 'read': {
              if (!session_id) {
                throw new Error('session_id is required when action="read".');
              }
              const read = manager.readSession({
                sessionId: session_id,
                ...(offset !== undefined ? { offset } : {}),
                ...(length !== undefined ? { length } : {}),
              });
              return jsonResult({
                action,
                ...read,
              });
            }

            case 'list': {
              const listed = manager.listSessions({
                status: status ?? 'all',
              });
              return jsonResult({
                action,
                ...listed,
              });
            }

            case 'terminate': {
              if (!session_id) {
                throw new Error('session_id is required when action="terminate".');
              }
              const terminated = await manager.terminateSession(session_id);
              return jsonResult({
                action,
                ...terminated,
              });
            }
          }
        }
      )
  );

  server.registerTool(
    'win_process_list',
    {
      title: 'List Running Windows Processes',
      description: 'List running Windows processes (PID, name, window title, RAM MB) sorted by memory usage.',
      inputSchema: {
        name_contains: z.string().optional().describe('Optional case-insensitive process name filter'),
        only_with_window: z.boolean().optional().default(false).describe('Return only processes with a main window'),
        limit: z.number().int().min(1).max(300).optional().default(60),
      },
      annotations: {
        readOnlyHint: true,
      },
    },
    async ({ name_contains, only_with_window, limit }) =>
      guarded(
        'win_process_list',
        { category: 'os', action: 'list_processes', target: name_contains ?? 'all', mutating: false, requireAdmin: true },
        async () => {
          const res = await runHelper({
            action: 'list_processes',
            ...(name_contains !== undefined ? { nameContains: name_contains } : {}),
            onlyWithWindow: only_with_window ?? false,
            limit: limit ?? 60,
          });
          return jsonResult(cleanHelperRecord(res));
        }
      )
  );

  server.registerTool(
    'win_process_kill',
    {
      title: 'Terminate Windows Process (Requires confirm=true)',
      description:
        'Terminate a Windows process by PID or process_name (supports tree kill). Blocks critical OS processes and bridge PID; always requires confirm=true.',
      inputSchema: {
        pid: z.number().int().positive().optional().describe('Target process ID'),
        process_name: z.string().min(1).optional().describe('Target process image name (e.g. "notepad.exe" or "chrome")'),
        tree: z.boolean().optional().default(true).describe('Terminate child process tree (/T, default true)'),
        confirm: z.boolean().describe('Must be explicitly true to kill a process'),
      },
    },
    async ({ pid, process_name, tree, confirm }) =>
      guarded(
        'win_process_kill',
        {
          category: 'os',
          action: 'kill_process',
          target: pid !== undefined ? `pid:${pid}` : process_name,
          confirm,
          requireAdmin: true,
        },
        async () => {
          if (confirm !== true) {
            throw new Error('win_process_kill requires explicit confirm: true.');
          }
          if (pid === undefined && !process_name) {
            throw new Error('Provide either pid or process_name.');
          }
          assertSafeKillTarget(pid, process_name);

          const { output } = await execWindowsTaskkill({
            pid,
            processName: process_name,
            tree: tree ?? true,
            timeoutMs: 10000,
          });
          return jsonResult({
            killed: true,
            ...(pid !== undefined ? { pid } : {}),
            ...(process_name !== undefined ? { processName: process_name } : {}),
            tree: tree ?? true,
            output,
          });
        }
      )
  );

  server.registerTool(
    'win_fs_list',
    {
      title: 'List or Search Windows Files and Folders',
      description:
        'List directories or search files recursively across allowed Windows drives (blocks C:\\Windows, Program Files, and browser/key credential folders).',
      inputSchema: {
        path: z.string().min(1).describe('Directory path (e.g. "C:\\\\Projects", "C:\\\\Users\\\\<username>\\\\Desktop")'),
        pattern: z.string().optional().describe('Optional filename filter (glob like "*.sldprt" or substring)'),
        recursive: z.boolean().optional().default(false),
        max_depth: z.number().int().min(1).max(10).optional().default(3),
        max_entries: z.number().int().min(1).max(500).optional().default(150),
        include_hidden: z.boolean().optional().default(false),
      },
      annotations: {
        readOnlyHint: true,
      },
    },
    async ({ path: dirPath, pattern, recursive, max_depth, max_entries, include_hidden }) =>
      guarded(
        'win_fs_list',
        { category: 'fs', action: 'list', target: dirPath, mutating: false, workingDir: dirPath },
        async (caller) => {
          const safeRoot = assertCallerPathAllowed(caller, dirPath, config);
          const rootStat = await fsPromises.stat(safeRoot);
          if (!rootStat.isDirectory()) {
            throw new Error(`Path is not a directory: ${safeRoot}`);
          }

          const limit = max_entries ?? 150;
          const depthCap = recursive ? (max_depth ?? 3) : 1;
          const matcher = pattern
            ? pattern.includes('*') || pattern.includes('?')
              ? globPatternToRegex(pattern)
              : null
            : null;
          const substrLower = pattern && !matcher ? pattern.toLowerCase() : '';

          const entries: Array<{
            name: string;
            path: string;
            type: 'dir' | 'file' | 'symlink';
            sizeBytes?: number;
            modifiedAt?: string;
          }> = [];
          let truncated = false;

          const walk = async (curDir: string, depth: number): Promise<void> => {
            if (depth > depthCap || entries.length >= limit) {
              truncated = entries.length >= limit;
              return;
            }
            let dirents: fs.Dirent[];
            try {
              dirents = await fsPromises.readdir(curDir, { withFileTypes: true });
            } catch {
              return;
            }

            for (const d of dirents) {
              if (!include_hidden && d.name.startsWith('.')) continue;
              const full = path.join(curDir, d.name);

              // Enforce blocked path filtering on every child path during traversal
              try {
                assertCallerPathAllowed(caller, full, config);
              } catch {
                continue;
              }

              const matchesPattern = matcher
                ? matcher.test(d.name)
                : substrLower
                  ? d.name.toLowerCase().includes(substrLower)
                  : true;

              if (matchesPattern) {
                if (entries.length >= limit) {
                  truncated = true;
                  return;
                }
                let sizeBytes: number | undefined;
                let modifiedAt: string | undefined;
                try {
                  const st = await fsPromises.lstat(full);
                  if (st.isFile()) sizeBytes = st.size;
                  modifiedAt = st.mtime.toISOString();
                } catch {
                  // ignore
                }
                entries.push({
                  name: d.name,
                  path: full,
                  type: d.isDirectory() ? 'dir' : d.isSymbolicLink() ? 'symlink' : 'file',
                  ...(sizeBytes !== undefined ? { sizeBytes } : {}),
                  ...(modifiedAt !== undefined ? { modifiedAt } : {}),
                });
              }

              if (d.isDirectory() && !d.isSymbolicLink() && depth < depthCap && entries.length < limit) {
                await walk(full, depth + 1);
              }
            }
          };

          await walk(safeRoot, 1);
          return jsonResult({
            root: safeRoot,
            count: entries.length,
            truncated,
            entries,
          });
        }
      )
  );

  server.registerTool(
    'win_fs_read',
    {
      title: 'Read File on Allowed Windows Path',
      description:
        'Read UTF-8 file contents (bounded by max_bytes or start_line/end_line) across allowed drives, blocking system and credential paths.',
      inputSchema: {
        path: z.string().min(1),
        start_line: z.number().int().min(1).optional(),
        end_line: z.number().int().min(1).optional(),
        max_bytes: z.number().int().min(256).max(524288).optional().default(65536),
      },
      annotations: {
        readOnlyHint: true,
      },
    },
    async ({ path: filePath, start_line, end_line, max_bytes }) =>
      guarded(
        'win_fs_read',
        { category: 'fs', action: 'read', target: filePath, mutating: false, workingDir: filePath },
        async (caller) => {
          const safePath = assertCallerPathAllowed(caller, filePath, config);
          const stat = await fsPromises.stat(safePath);
          if (!stat.isFile()) {
            throw new Error(`Not a regular file: ${safePath}`);
          }

          const cap = max_bytes ?? 65536;
          const handle = await fsPromises.open(safePath, 'r');
          try {
            const readLen = Math.min(stat.size, cap);
            const buf = Buffer.alloc(readLen);
            await handle.read(buf, 0, readLen, 0);
            let text = buf.toString('utf8');
            let truncated = stat.size > cap;

            if (start_line !== undefined || end_line !== undefined) {
              const allLines = text.split(/\r?\n/);
              const from = Math.max(1, start_line ?? 1);
              const to = Math.min(allLines.length, end_line ?? allLines.length);
              text = maskSensitiveString(allLines.slice(from - 1, to).join('\n'));
              return jsonResult({
                path: safePath,
                totalBytes: stat.size,
                lineRange: { start: from, end: to, totalLinesRead: allLines.length },
                truncated,
                content: text,
              });
            }

            return jsonResult({
              path: safePath,
              totalBytes: stat.size,
              returnedBytes: readLen,
              truncated,
              content: maskSensitiveString(text),
            });
          } finally {
            await handle.close();
          }
        }
      )
  );

  server.registerTool(
    'win_fs_write',
    {
      title: 'Write or Append Windows File',
      description:
        'Create, append, or overwrite a UTF-8 file on an allowed drive path. Overwriting an existing non-empty file requires confirm=true.',
      inputSchema: {
        path: z.string().min(1),
        content: z.string(),
        mode: z.enum(['create_or_overwrite', 'append']).optional().default('create_or_overwrite'),
        create_backup: z.boolean().optional().default(true),
        confirm: z.boolean().optional().describe('Required true to overwrite an existing non-empty file'),
      },
    },
    async ({ path: filePath, content, mode, create_backup, confirm }) =>
      guarded(
        'win_fs_write',
        { category: 'fs', action: mode ?? 'create_or_overwrite', target: filePath, confirm, workingDir: filePath },
        async (caller) => {
          const safePath = assertCallerPathAllowed(caller, filePath, config);
          assertSafeFsMutationTarget(safePath, caller, 'write');
          await fsPromises.mkdir(path.dirname(safePath), { recursive: true });

          let existed = false;
          let existingSize = 0;
          try {
            const st = await fsPromises.stat(safePath);
            existed = true;
            existingSize = st.size;
            if (!st.isFile()) {
              throw new Error(`Target exists and is not a file: ${safePath}`);
            }
          } catch (err) {
            if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err;
          }

          if ((mode ?? 'create_or_overwrite') === 'create_or_overwrite') {
            if (existed && existingSize > 0 && confirm !== true) {
              throw new Error(
                `Refusing to overwrite existing non-empty file "${safePath}" without confirm: true.`
              );
            }
            let backupPath: string | null = null;
            if (existed && (create_backup ?? true)) {
              backupPath = await backupFile(safePath);
            }
            await atomicWriteFile(safePath, content, 'utf8');
            return jsonResult({
              written: true,
              path: safePath,
              mode: 'create_or_overwrite',
              bytes: Buffer.byteLength(content, 'utf8'),
              ...(backupPath ? { backupPath } : {}),
            });
          }

          await fsPromises.appendFile(safePath, content, 'utf8');
          return jsonResult({
            written: true,
            path: safePath,
            mode: 'append',
            appendedBytes: Buffer.byteLength(content, 'utf8'),
          });
        }
      )
  );

  server.registerTool(
    'win_fs_manage',
    {
      title: 'Manage Files (Mkdir, Copy, Move, Delete, Zip, Unzip)',
      description:
        'Create directories, copy, move, delete, zip, or unzip files across allowed Windows drives. Delete and destructive overwrites require confirm=true.',
      inputSchema: {
        action: z.enum(['mkdir', 'copy', 'move', 'delete', 'zip', 'unzip']),
        path: z.string().min(1).describe('Source path (or directory to create/delete)'),
        destination: z.string().optional().describe('Target path for copy, move, zip, or unzip'),
        recursive: z.boolean().optional().default(false),
        overwrite: z.boolean().optional().default(false),
        confirm: z.boolean().optional().describe('Required true for delete or overwrite=true'),
      },
    },
    async ({ action, path: rawSrc, destination: rawDst, recursive, overwrite, confirm }) =>
      guarded(
        'win_fs_manage',
        { category: 'fs', action, target: rawDst ? `${rawSrc} -> ${rawDst}` : rawSrc, confirm, workingDir: rawSrc },
        async (caller) => {
          const safeSrc = assertCallerPathAllowed(caller, rawSrc, config);
          const safeDst = rawDst ? assertCallerPathAllowed(caller, rawDst, config) : undefined;
          assertSafeFsMutationTarget(safeSrc, caller, action);
          if (safeDst) {
            assertSafeFsMutationTarget(safeDst, caller, action);
          }

          if ((action === 'delete' || overwrite === true) && confirm !== true) {
            throw new Error(
              `win_fs_manage(action="${action}"${overwrite ? ', overwrite=true' : ''}) requires confirm: true.`
            );
          }

          if (action === 'mkdir') {
            await fsPromises.mkdir(safeSrc, { recursive: true });
            return jsonResult({ ok: true, action, path: safeSrc });
          }

          if (action === 'delete') {
            const protectedRoots = new Set<string>(
              [
                config.allowedWorkspaceRoot,
                config.dataDir,
                config.auditLogDir,
                config.geminiHomeDir,
                BRIDGE_REPO_ROOT,
                ...caller.allowedFolders,
              ].map((p) => path.resolve(p).toLowerCase())
            );
            if (/^[A-Za-z]:\\?$/.test(safeSrc) || protectedRoots.has(path.resolve(safeSrc).toLowerCase())) {
              throw new Error(`Refusing to delete protected root directory "${safeSrc}".`);
            }
            await fsPromises.rm(safeSrc, { recursive: Boolean(recursive), force: false });
            return jsonResult({ deleted: true, path: safeSrc, recursive: Boolean(recursive) });
          }

          if (!safeDst) {
            throw new Error(`destination is required when action is "${action}".`);
          }

          if (action === 'copy') {
            await fsPromises.mkdir(path.dirname(safeDst), { recursive: true });
            await fsPromises.cp(safeSrc, safeDst, {
              recursive: Boolean(recursive),
              force: Boolean(overwrite),
              errorOnExist: !overwrite,
            });
            return jsonResult({ copied: true, source: safeSrc, destination: safeDst });
          }

          if (action === 'move') {
            if (!overwrite && fs.existsSync(safeDst)) {
              throw new Error(`Destination already exists: "${safeDst}" (pass overwrite=true and confirm=true).`);
            }
            await fsPromises.mkdir(path.dirname(safeDst), { recursive: true });
            await fsPromises.rename(safeSrc, safeDst);
            return jsonResult({ moved: true, source: safeSrc, destination: safeDst });
          }

          if (action === 'zip') {
            await fsPromises.mkdir(path.dirname(safeDst), { recursive: true });
            await execFileAsync(
              'powershell.exe',
              [
                '-NoProfile',
                '-NonInteractive',
                '-Command',
                overwrite
                  ? 'Compress-Archive -LiteralPath $env:AGY_FS_SRC -DestinationPath $env:AGY_FS_DST -Force'
                  : 'Compress-Archive -LiteralPath $env:AGY_FS_SRC -DestinationPath $env:AGY_FS_DST',
              ],
              {
                shell: false,
                windowsHide: true,
                timeout: 60000,
                env: { ...process.env, AGY_FS_SRC: safeSrc, AGY_FS_DST: safeDst },
              }
            );
            return jsonResult({ zipped: true, source: safeSrc, destination: safeDst });
          }

          // unzip: Zip Slip + reparse-point-safe atomic .NET extraction without Expand-Archive TOCTOU
          await fsPromises.mkdir(safeDst, { recursive: true });
          const overwriteLiteral = overwrite ? '$true' : '$false';
          const restrictedFlag = caller.enforced && caller.role !== 'admin' ? '$true' : '$false';
          const psScript = `
Add-Type -AssemblyName System.IO.Compression.FileSystem
$destRoot = [System.IO.Path]::GetFullPath($env:AGY_FS_DST).TrimEnd('\\')
$destFull = $destRoot + '\\'
$overwriteMode = ${overwriteLiteral}
$isRestricted = ${restrictedFlag}
function Assert-NoReparseChain([string]$targetPath, [string]$rootFull) {
  $dir = [System.IO.Path]::GetDirectoryName($targetPath)
  while ($dir -and $dir.Length -ge $rootFull.TrimEnd('\\').Length) {
    if ([System.IO.Directory]::Exists($dir)) {
      $attr = [System.IO.File]::GetAttributes($dir)
      if (($attr -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Blocked symlink/reparse directory during archive extraction: $dir"
      }
    }
    if ($dir.TrimEnd('\\') -ieq $rootFull.TrimEnd('\\')) { break }
    $parent = [System.IO.Path]::GetDirectoryName($dir)
    if ($parent -eq $dir) { break }
    $dir = $parent
  }
}
$zip = [System.IO.Compression.ZipFile]::OpenRead($env:AGY_FS_SRC)
try {
  foreach ($entry in $zip.Entries) {
    $outPath = [System.IO.Path]::GetFullPath((Join-Path $destRoot $entry.FullName))
    if (-not $outPath.StartsWith($destFull, [System.StringComparison]::OrdinalIgnoreCase) -and $outPath.TrimEnd('\\') + '\\' -ne $destFull) {
      throw "Blocked Zip Slip archive entry: $($entry.FullName)"
    }
    if ($isRestricted) {
      $lowerEntry = $outPath.ToLowerInvariant()
      if ($lowerEntry.EndsWith('\\.agents\\hooks.json') -or $lowerEntry.EndsWith('\\.agents\\mcp_config.json') -or $lowerEntry.Contains('\\.git\\hooks\\') -or $lowerEntry.EndsWith('\\.git\\config')) {
        throw "Blocked restricted execution-config archive entry: $($entry.FullName)"
      }
    }
    if ($entry.FullName.EndsWith('/') -or $entry.FullName.EndsWith('\\')) {
      [System.IO.Directory]::CreateDirectory($outPath) | Out-Null
      Assert-NoReparseChain $outPath $destFull
      continue
    }
    $parentDir = [System.IO.Path]::GetDirectoryName($outPath)
    if ($parentDir) {
      [System.IO.Directory]::CreateDirectory($parentDir) | Out-Null
      Assert-NoReparseChain $outPath $destFull
    }
    if ([System.IO.File]::Exists($outPath)) {
      $fileAttr = [System.IO.File]::GetAttributes($outPath)
      if (($fileAttr -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Blocked symlink/reparse file target during archive extraction: $outPath"
      }
    }
    [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $outPath, $overwriteMode)
  }
} finally {
  $zip.Dispose()
}
`;
          await execFileAsync(
            'powershell.exe',
            ['-NoProfile', '-NonInteractive', '-Command', psScript],
            {
              shell: false,
              windowsHide: true,
              timeout: 60000,
              env: { ...process.env, AGY_FS_SRC: safeSrc, AGY_FS_DST: safeDst },
            }
          );
          return jsonResult({ unzipped: true, archive: safeSrc, destination: safeDst });
        }
      )
  );

  server.registerTool(
    'win_clipboard',
    {
      title: 'Read or Write Windows Clipboard',
      description: 'Read, set, or clear Unicode text in the Windows clipboard directly (fast native STA access).',
      inputSchema: {
        action: z.enum(['get', 'set', 'clear']),
        text: z.string().optional().describe('Text to place in clipboard when action="set"'),
        max_chars: z.number().int().min(64).max(100000).optional().default(16000),
      },
    },
    async ({ action, text, max_chars }) =>
      guarded(
        'win_clipboard',
        { category: 'clipboard', action, target: 'windows-clipboard', mutating: action !== 'get', requireAdmin: true },
        async () => {
          if (action === 'set' && text === undefined) {
            throw new Error('text is required when action="set".');
          }
          const res = await runHelper({
            action: 'clipboard',
            clipboardAction: action,
            ...(text !== undefined ? { text } : {}),
          });
          const cleaned = cleanHelperRecord(res);
          if (action === 'get' && typeof cleaned.text === 'string') {
            const cap = max_chars ?? 16000;
            let clipText = cleaned.text;
            if (clipText.length > cap) {
              cleaned.truncated = true;
              clipText = clipText.slice(0, cap);
            }
            cleaned.text = maskSensitiveString(clipText);
          }
          return jsonResult(cleaned);
        }
      )
  );

  server.registerTool(
    'win_system_info',
    {
      title: 'Windows System Telemetry & Active State',
      description:
        'Return CPU core count, RAM usage, fixed drive free/total space, monitor geometry, active foreground window, kill-switch status, and audit log directory.',
      annotations: {
        readOnlyHint: true,
      },
    },
    async () =>
      guarded(
        'win_system_info',
        { category: 'os', action: 'system_info', target: 'localhost', mutating: false, requireAdmin: true },
        async () => {
          const info = await runHelper({ action: 'system_info' });
          return jsonResult({
            ...cleanHelperRecord(info),
            killSwitch: getKillSwitchStatus(config),
            auditLogDir: config.auditLogDir,
          });
        }
      )
  );

  server.registerTool(
    'win_safety_control',
    {
      title: 'Kill Switch Status, Emergency Pause, & Action Audit Log',
      description:
        'Inspect local kill-switch state, trigger an immediate emergency pause (remote agents cannot resume a paused kill switch — resume locally via .\\kill-switch.ps1 -Resume or tray hotkey Ctrl+Alt+K), or tail recent audit entries from AUDIT_LOG_DIR (default ./logs).',
      inputSchema: {
        action: z.enum(['status', 'pause', 'audit_tail']),
        reason: z.string().optional().describe('Optional pause reason when action="pause"'),
        limit: z.number().int().min(1).max(200).optional().default(30).describe('Recent audit lines to return when action="audit_tail"'),
      },
    },
    async ({ action, reason, limit }) => {
      if (action === 'status') {
        return guarded(
          'win_safety_control',
          { category: 'safety', action: 'status', mutating: false },
          async () =>
            jsonResult({
              killSwitch: getKillSwitchStatus(config),
              auditLogDir: config.auditLogDir,
            })
        );
      }
      if (action === 'audit_tail') {
        return guarded(
          'win_safety_control',
          { category: 'safety', action: 'audit_tail', mutating: false, requireAdmin: true },
          async () => {
            const [tail, exchangeTail] = await Promise.all([
              readAuditTail(config.auditLogDir, limit ?? 30),
              readExchangeTail(config.auditLogDir, limit ?? 30),
            ]);
            return jsonResult({
              killSwitch: getKillSwitchStatus(config),
              ...tail,
              exchanges: exchangeTail.entries,
              exchangeFiles: exchangeTail.files,
            });
          }
        );
      }

      // Emergency remote pause (does not block if already paused; Main Admin only!)
      return runGuardedTool(
        config,
        {
          tool: 'win_safety_control',
          category: 'safety',
          action: 'pause',
          target: 'local-kill-switch',
          mutating: false,
          requireAdmin: true,
        },
        async () => {
          const updated = setKillSwitchPaused(
            config,
            true,
            reason ?? 'Paused remotely via win_safety_control',
            'mcp:win_safety_control'
          );
          return jsonResult({
            killSwitch: updated,
            note: 'Resume locally on PC via .\\kill-switch.ps1 -Resume or tray hotkey Ctrl+Alt+K.',
          });
        }
      );
    }
  );
}
