import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import fsPromises from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { afterEach, describe, expect, it } from 'vitest';
import { loadConfig } from '../src/config.js';
import { buildAgyArgs, buildInteractiveAgyArgs } from '../src/jobs/manager.js';
import { setKillSwitchPaused } from '../src/security/guardrails.js';
import {
  buildTerminalLauncherScript,
  parseAgyAgentsOutput,
  parseAgyConversationsOutput,
  parseAgyModelsOutput,
  registerAgyCliTools,
  resolveTargetScreen,
  type AgyCliToolsDeps,
  type HelperScreenEntry,
} from '../src/tools/agy-cli-tools.js';
import type { GuiHelperExecFn } from '../src/tools/gui-tools.js';

function parseJsonResult<T>(result: CallToolResult): T {
  const textPart = result.content.find((c) => c.type === 'text');
  if (!textPart || textPart.type !== 'text') {
    throw new Error('Expected text content in tool result');
  }
  return JSON.parse(textPart.text) as T;
}

describe('Visible Antigravity CLI Terminal Control', () => {
  const closers: Array<() => Promise<void>> = [];
  const tempRoots: string[] = [];

  afterEach(async () => {
    while (closers.length > 0) {
      await closers.pop()!().catch(() => {});
    }
    while (tempRoots.length > 0) {
      await fsPromises.rm(tempRoots.pop()!, { recursive: true, force: true }).catch(() => {});
    }
  });

  async function setupCliTestClient(overrides: Partial<Omit<AgyCliToolsDeps, 'config'>> = {}) {
    const rootDir = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'agy-cli-test-'));
    tempRoots.push(rootDir);
    const workspaceDir = path.join(rootDir, 'workspace');
    const dataDir = path.join(rootDir, 'data');
    const auditLogDir = path.join(rootDir, 'logs');
    await Promise.all([
      fsPromises.mkdir(workspaceDir, { recursive: true }),
      fsPromises.mkdir(dataDir, { recursive: true }),
    ]);

    const config = loadConfig({
      ALLOWED_WORKSPACE_ROOT: workspaceDir,
      DATA_DIR: dataDir,
      AUDIT_LOG_DIR: auditLogDir,
      AGY_BIN: 'C:\\Users\\Test\\.gemini\\bin\\agy.exe',
      AGY_DEFAULT_SANDBOX_MODE: 'default',
      AGY_USE_SANDBOX: 'false',
      AGY_SKIP_PERMISSIONS: 'true',
      AGY_TERMINAL_MONITOR: 'secondary',
      AGY_CLI_VERBOSE: 'true',
      AGY_ALLOW_LOCAL_UNAUTHENTICATED: 'true',
      LOG_LEVEL: 'silent',
    });

    const helperCalls: Array<Record<string, unknown>> = [];
    const spawnCalls: Array<{ command: string; args: readonly string[]; cwd: unknown; windowsHide: unknown }> = [];
    const cliCalls: Array<readonly string[]> = [];
    const killedPids: number[] = [];

    const mockScreens: HelperScreenEntry[] = [
      {
        index: 0,
        deviceName: '\\\\.\\DISPLAY5',
        primary: true,
        bounds: { left: 0, top: 0, width: 1568, height: 1080 },
        workingArea: { left: 0, top: 0, width: 1568, height: 1032 },
      },
      {
        index: 1,
        deviceName: '\\\\.\\DISPLAY1',
        primary: false,
        bounds: { left: -1920, top: 0, width: 1536, height: 960 },
        workingArea: { left: -1920, top: 0, width: 1536, height: 912 },
      },
    ];

    const mockHelper: GuiHelperExecFn =
      overrides.execGuiHelper ??
      (async (payload) => {
        helperCalls.push(payload);
        if (payload.action === 'list_windows') {
          return {
            ok: true,
            screens: mockScreens,
            windows: [
              {
                hwnd: 99123,
                pid: 4500,
                processName: 'WindowsTerminal',
                title: 'AGY-CLI-testwin - PowerShell',
                monitorDevice: '\\\\.\\DISPLAY1',
              },
              {
                hwnd: 55111,
                pid: 2200,
                processName: 'explorer',
                title: 'File Explorer',
                monitorDevice: '\\\\.\\DISPLAY5',
                isForeground: true,
              },
            ],
          };
        }
        if (payload.action === 'window_manage') {
          return {
            ok: true,
            manageAction: payload.manageAction,
            focusRestored: payload.restoreFocus === true,
            window: {
              hwnd: payload.hwnd ?? 99123,
              processName: 'WindowsTerminal',
              title: 'AGY-CLI-testwin',
              monitorDevice: '\\\\.\\DISPLAY1',
            },
          };
        }
        if (payload.action === 'batch') {
          return {
            ok: true,
            allSucceeded: true,
            focusRestored: payload.restoreFocus === true,
            window: {
              hwnd: payload.hwnd ?? 99123,
              processName: 'WindowsTerminal',
              title: 'AGY-CLI-testwin',
            },
            ...(payload.includeScreenshot
              ? {
                  screenshot: {
                    imageBase64: 'dGVzdA==',
                    mimeType: 'image/jpeg',
                    width: 800,
                    height: 600,
                  },
                }
              : {}),
          };
        }
        if (payload.action === 'focus_window') {
          return {
            ok: true,
            window: {
              hwnd: payload.hwnd ?? 99123,
              processName: 'WindowsTerminal',
              title: 'AGY-CLI-testwin',
            },
          };
        }
        if (payload.action === 'screenshot') {
          return {
            ok: true,
            imageBase64: 'dGVzdA==',
            mimeType: 'image/jpeg',
            width: 800,
            height: 600,
          };
        }
        return { ok: true };
      });

    const mockSpawn: NonNullable<AgyCliToolsDeps['spawnTerminal']> =
      overrides.spawnTerminal ??
      ((command, args, options) => {
        spawnCalls.push({
          command,
          args,
          cwd: options.cwd,
          windowsHide: options.windowsHide,
        });
        const emitter = new EventEmitter() as EventEmitter & { pid?: number; unref?: () => void };
        emitter.pid = 7777;
        emitter.unref = () => {};
        return emitter;
      });

    const mockExecCli: NonNullable<AgyCliToolsDeps['execCli']> =
      overrides.execCli ??
      (async (_bin, args) => {
        cliCalls.push(args);
        if (args[0] === '--version') {
          return { exitCode: 0, stdout: '1.5.20\n', stderr: '' };
        }
        if (args[0] === 'models') {
          return {
            exitCode: 0,
            stdout:
              'gemini-4-hydrogen-high\tGemini 4 Hydrogen (High)\ngemini-4-hydrogen-xhigh\tGemini 4 Hydrogen (XHigh)\n',
            stderr: '',
          };
        }
        if (args[0] === 'agents') {
          return { exitCode: 0, stdout: 'reviewer\nplanner\n', stderr: '' };
        }
        if (args[0] === 'conversations') {
          return {
            exitCode: 0,
            stdout: [
              'Saved conversations: 1 (total 640.0 KB)',
              '',
              'ID                                    SIZE      MODIFIED          STATUS  TITLE',
              '20e88214-2437-40f1-919b-d8821df77677  608.0 KB  2026-11-30 08:19  idle    Fix build pipeline',
            ].join('\n'),
            stderr: '',
          };
        }
        return { exitCode: 0, stdout: '', stderr: '' };
      });

    const server = new McpServer({ name: 'cli-test', version: '1.0.0' });
    registerAgyCliTools(server, {
      config,
      execGuiHelper: mockHelper,
      spawnTerminal: mockSpawn,
      execCli: mockExecCli,
      findTerminalBin: overrides.findTerminalBin ?? (async () => ({ kind: 'wt', bin: 'wt.exe' })),
      findChildAgyPids: overrides.findChildAgyPids ?? (async () => []),
      killProcessTree:
        overrides.killProcessTree ??
        (async (pid) => {
          killedPids.push(pid);
        }),
    });

    const client = new Client({ name: 'cli-test-client', version: '1.0.0' });
    const [ct, st] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(st), client.connect(ct)]);
    closers.push(async () => {
      await client.close();
      await server.close();
    });

    return {
      client,
      config,
      rootDir,
      workspaceDir,
      dataDir,
      auditLogDir,
      helperCalls,
      spawnCalls,
      cliCalls,
      killedPids,
    };
  }

  it('builds headless and interactive CLI arguments cleanly and rejects conflicts', () => {
    const headlessArgs = buildAgyArgs({
      prompt: 'Inspect repo',
      mode: 'accept-edits',
      sandbox: false,
      skipPermissions: true,
      model: 'gemini-4-hydrogen-xhigh',
      effort: 'xhigh',
      continueRecent: true,
      addDirs: ['D:\\shared'],
      agent: 'planner',
      project: 'demo',
    });
    expect(headlessArgs).toEqual([
      '-p',
      'Inspect repo',
      '--output-format',
      'stream-json',
      '--dangerously-skip-permissions',
      '--mode',
      'accept-edits',
      '--model',
      'gemini-4-hydrogen-xhigh',
      '--effort',
      'xhigh',
      '--continue',
      '--agent',
      'planner',
      '--project',
      'demo',
      '--add-dir',
      'D:\\shared',
    ]);

    const interactiveArgs = buildInteractiveAgyArgs({
      prompt: 'Hello "world" $HOME\nLine 2',
      mode: 'plan',
      sandbox: true,
      conversationId: '20e88214-2437-40f1-919b-d8821df77677',
      remoteControl: true,
      logFile: 'D:\\agy-mcp\\data\\cli.log',
    });
    expect(interactiveArgs).toEqual([
      '-i',
      'Hello "world" $HOME\nLine 2',
      '--sandbox',
      '--mode',
      'plan',
      '--conversation',
      '20e88214-2437-40f1-919b-d8821df77677',
      '--remote-control',
      '--log-file',
      'D:\\agy-mcp\\data\\cli.log',
    ]);

    expect(() =>
      buildInteractiveAgyArgs({
        mode: 'default',
        sandbox: false,
        continueRecent: true,
        conversationId: 'abc-123',
      })
    ).toThrow(/continue_recent and conversation_id/i);
  });

  it('parses agy models, agents, and conversations output cleanly', () => {
    expect(
      parseAgyModelsOutput(
        'gemini-4-hydrogen-high\tGemini 4 Hydrogen (High)\ngemini-4-hydrogen-low  Gemini 4 Hydrogen (Low)\n'
      )
    ).toEqual([
      { id: 'gemini-4-hydrogen-high', label: 'Gemini 4 Hydrogen (High)' },
      { id: 'gemini-4-hydrogen-low', label: 'Gemini 4 Hydrogen (Low)' },
    ]);

    expect(parseAgyAgentsOutput('planner\nreviewer\n')).toEqual(['planner', 'reviewer']);

    expect(
      parseAgyConversationsOutput(
        [
          'Saved conversations: 2 (total 1.2 MB)',
          '',
          'ID                                    SIZE      MODIFIED          STATUS  TITLE',
          '14a0b969-e4a4-435e-884a-86e7608f2f55  416.0 KB  2026-11-30 20:51  idle    (untitled)',
        ].join('\n')
      )
    ).toEqual({
      summary: 'Saved conversations: 2 (total 1.2 MB)',
      conversations: [
        {
          id: '14a0b969-e4a4-435e-884a-86e7608f2f55',
          size: '416.0 KB',
          modified: '2026-11-30 20:51',
          status: 'idle',
          title: '(untitled)',
        },
      ],
    });
  });

  it('encodes multiline prompts and special characters safely in Base64 PowerShell launcher scripts', () => {
    const complexPrompt = 'Line 1 "quotes" \'single\' `$env:PATH & dir\nSecond line';
    const script = buildTerminalLauncherScript({
      sessionId: 'cli-abcd1234',
      title: 'AGY-CLI-abcd1234',
      workingDir: 'D:\\agy-mcp',
      agyBin: 'C:\\Users\\Test\\.gemini\\bin\\agy.exe',
      agyArgs: ['-i', complexPrompt, '--model', 'gemini-4-hydrogen-high'],
      logFile: 'D:\\agy-mcp\\data\\cli.log',
      runtimeFile: 'D:\\agy-mcp\\data\\cli.runtime.json',
    });

    const match = /FromBase64String\('([^']+)'\)/.exec(script);
    expect(match?.[1]).toBeTruthy();
    const decoded = JSON.parse(Buffer.from(match![1]!, 'base64').toString('utf8')) as {
      agyArgs: string[];
      title: string;
    };
    expect(decoded.title).toBe('AGY-CLI-abcd1234');
    expect(decoded.agyArgs).toEqual(['-i', complexPrompt, '--model', 'gemini-4-hydrogen-high']);
  });

  it('launches a visible Windows Terminal session, persists session state, and snaps window', async () => {
    const { client, workspaceDir, dataDir, spawnCalls, helperCalls } = await setupCliTestClient();
    const extraDir = path.join(workspaceDir, 'extra-repo');
    await fsPromises.mkdir(extraDir, { recursive: true });

    const res = await client.callTool({
      name: 'agy_cli_launch_terminal',
      arguments: {
        working_dir: workspaceDir,
        prompt: 'Inspect all tests',
        model: 'gemini-4-hydrogen-xhigh',
        effort: 'xhigh',
        mode: 'auto',
        add_dirs: [extraDir],
        title: 'AGY-CLI-testwin',
        monitor_index: 1,
        snap: 'right',
        wait_ms: 0,
      },
    });
    expect(res.isError).toBeFalsy();

    const payload = parseJsonResult<{
      launched: boolean;
      session_id: string;
      terminal_kind: string;
      hwnd: number;
      skip_permissions: boolean;
      model: string;
    }>(res);
    expect(payload.launched).toBe(true);
    expect(payload.terminal_kind).toBe('wt');
    expect(payload.hwnd).toBe(99123);
    expect(payload.skip_permissions).toBe(true);
    expect(payload.model).toBe('gemini-4-hydrogen-xhigh');

    expect(spawnCalls).toHaveLength(1);
    expect(spawnCalls[0]!.command).toBe('wt.exe');
    expect(spawnCalls[0]!.windowsHide).toBe(false);
    expect(spawnCalls[0]!.args).toContain('--suppressApplicationTitle');
    expect(spawnCalls[0]!.args).toContain('AGY-CLI-testwin');

    expect(helperCalls.some((c) => c.action === 'window_manage' && c.manageAction === 'snap_right' && c.monitorIndex === 1)).toBe(true);

    const savedSession = JSON.parse(
      fs.readFileSync(path.join(dataDir, 'cli-sessions', `${payload.session_id}.json`), 'utf8')
    ) as { agyArgs: string[]; launcherScript: string };
    expect(savedSession.agyArgs).toContain('--dangerously-skip-permissions');
    expect(savedSession.agyArgs).toContain('--model');
    expect(savedSession.agyArgs).toContain('gemini-4-hydrogen-xhigh');
    expect(fs.existsSync(savedSession.launcherScript)).toBe(true);
  });

  it('falls back to visible powershell.exe when Windows Terminal is absent and sends follow-up prompt + hotkeys', async () => {
    const { client, workspaceDir, spawnCalls, helperCalls } = await setupCliTestClient({
      findTerminalBin: async () => ({ kind: 'powershell', bin: 'powershell.exe' }),
    });

    const launchRes = await client.callTool({
      name: 'agy_cli_launch_terminal',
      arguments: {
        working_dir: workspaceDir,
        title: 'AGY-CLI-testwin',
        wait_ms: 0,
      },
    });
    expect(launchRes.isError).toBeFalsy();
    const launched = parseJsonResult<{ session_id: string; terminal_kind: string }>(launchRes);
    expect(launched.terminal_kind).toBe('powershell');
    expect(spawnCalls[0]!.command).toBe('powershell.exe');
    expect(spawnCalls[0]!.args).not.toContain('-NoExit');

    const promptRes = await client.callTool({
      name: 'agy_cli_prompt_terminal',
      arguments: {
        session_id: launched.session_id,
        text: '/model gemini-4-hydrogen-high summarize git status',
        keys: ['shift', 'tab'],
        include_screenshot: true,
      },
    });
    expect(promptRes.isError).toBeFalsy();
    expect(promptRes.content.some((c) => c.type === 'image')).toBe(true);

    const batchCalls = helperCalls.filter((c) => c.action === 'batch');
    expect(batchCalls).toHaveLength(1);
    expect(batchCalls[0]).toMatchObject({
      hwnd: 99123,
      restoreFocus: true,
      includeScreenshot: true,
    });
    const steps = batchCalls[0]!.steps as Array<Record<string, unknown>>;
    expect(steps).toHaveLength(4);
    expect(steps[0]).toMatchObject({
      type: 'keyboard',
      kbAction: 'hotkey',
      keys: ['ctrl', 'u'],
    });
    expect(steps[1]).toMatchObject({
      type: 'keyboard',
      kbAction: 'paste_text',
      text: '/model gemini-4-hydrogen-high summarize git status',
    });
    expect(steps[2]).toMatchObject({
      type: 'keyboard',
      kbAction: 'press_key',
      keys: ['enter'],
    });
    expect(steps[3]).toMatchObject({
      type: 'keyboard',
      kbAction: 'hotkey',
      keys: ['shift', 'tab'],
    });
  });

  it('defaults to secondary laptop monitor with --pos=..., --settings verbosity, and reuses the single window across projects', async () => {
    const dualScreens: HelperScreenEntry[] = [
      { index: 0, deviceName: '\\\\.\\DISPLAY5', primary: true, workingArea: { left: 0, top: 0, width: 1568, height: 1032 } },
      { index: 1, deviceName: '\\\\.\\DISPLAY1', primary: false, workingArea: { left: -1920, top: 0, width: 1536, height: 912 } },
    ];
    expect(resolveTargetScreen(dualScreens, undefined, 'secondary')?.index).toBe(1);
    expect(resolveTargetScreen(dualScreens, undefined, 'primary')?.index).toBe(0);

    let childAgyAlive = true;
    const { client, workspaceDir, dataDir, spawnCalls, helperCalls, killedPids } = await setupCliTestClient({
      findChildAgyPids: async () => (childAgyAlive ? [8801] : []),
      killProcessTree: async (pid) => {
        killedPids.push(pid);
        childAgyAlive = false;
      },
    });

    const projectA = path.join(workspaceDir, 'proj-a');
    const projectB = path.join(workspaceDir, 'proj-b');
    await Promise.all([
      fsPromises.mkdir(projectA, { recursive: true }),
      fsPromises.mkdir(projectB, { recursive: true }),
    ]);

    // 1. First call launches ONE visible terminal onto secondary laptop monitor (DISPLAY1, --pos=-1900,20)
    const first = await client.callTool({
      name: 'agy_cli_launch_terminal',
      arguments: {
        working_dir: projectA,
        prompt: 'Inspect project A',
        title: 'AGY-CLI-testwin',
        wait_ms: 0,
      },
    });
    expect(first.isError).toBeFalsy();
    const firstPayload = parseJsonResult<{
      launched: boolean;
      reused: boolean;
      session_id: string;
      monitor_index: number;
      snap: string;
      focus_restored: boolean;
    }>(first);
    expect(firstPayload.launched).toBe(true);
    expect(firstPayload.reused).toBe(false);
    expect(firstPayload.monitor_index).toBe(1);
    expect(firstPayload.snap).toBe('maximize');
    expect(firstPayload.focus_restored).toBe(true);

    expect(spawnCalls).toHaveLength(1);
    expect(spawnCalls[0]!.args).toContain('--pos=-1900,20');
    expect(
      helperCalls.some(
        (c) =>
          c.action === 'window_manage' &&
          c.manageAction === 'maximize' &&
          c.monitorIndex === 1 &&
          c.noActivate === true &&
          c.restoreFocus === true &&
          c.restoreHwnd === 55111
      )
    ).toBe(true);

    const savedFirst = JSON.parse(
      fs.readFileSync(path.join(dataDir, 'cli-sessions', `${firstPayload.session_id}.json`), 'utf8')
    ) as { agyArgs: string[] };
    const settingsIdx = savedFirst.agyArgs.indexOf('--settings');
    expect(settingsIdx).toBeGreaterThan(-1);
    const settingsFilePath = savedFirst.agyArgs[settingsIdx + 1]!;
    expect(settingsFilePath).toMatch(/cli-verbose-settings\.json$/);
    expect(JSON.parse(fs.readFileSync(settingsFilePath, 'utf8'))).toEqual({ verbosity: 'high' });

    // 2. Same working_dir call reuses in-session without spawning a second window
    const sameDirPrompt = await client.callTool({
      name: 'agy_cli_launch_terminal',
      arguments: {
        working_dir: projectA,
        prompt: 'Run tests in A',
        wait_ms: 0,
      },
    });
    expect(sameDirPrompt.isError).toBeFalsy();
    const samePayload = parseJsonResult<{ launched: boolean; reused: boolean; switch_strategy: string }>(
      sameDirPrompt
    );
    expect(samePayload.launched).toBe(false);
    expect(samePayload.reused).toBe(true);
    expect(samePayload.switch_strategy).toBe('in_session');
    expect(spawnCalls).toHaveLength(1);

    // Simulate live PowerShell runtime state created inside the terminal window
    fs.writeFileSync(
      path.join(dataDir, 'cli-sessions', `${firstPayload.session_id}.runtime.json`),
      JSON.stringify({ status: 'running', shellPid: 22000, supportsLoop: true }),
      'utf8'
    );

    // 3. Switching to DIFFERENT project_b stays inside the exact same window (never spawns wt.exe again)
    const switchDir = await client.callTool({
      name: 'agy_cli_launch_terminal',
      arguments: {
        working_dir: projectB,
        prompt: 'Build project B',
        wait_ms: 0,
      },
    });
    expect(switchDir.isError).toBeFalsy();
    const switchPayload = parseJsonResult<{
      launched: boolean;
      reused: boolean;
      switch_strategy: string;
      session_id: string;
      working_dir: string;
    }>(switchDir);
    expect(switchPayload.launched).toBe(false);
    expect(switchPayload.reused).toBe(true);
    expect(switchPayload.switch_strategy).toBe('restarted_in_same_window');
    expect(switchPayload.session_id).toBe(firstPayload.session_id);
    expect(switchPayload.working_dir).toBe(fs.realpathSync.native(projectB));
    expect(spawnCalls).toHaveLength(1);
    expect(killedPids).toEqual([8801]);
  });

  it('enforces blocked Windows paths and kill-switch on terminal tools', async () => {
    const { client, config, workspaceDir } = await setupCliTestClient();

    const blockedPathRes = await client.callTool({
      name: 'agy_cli_launch_terminal',
      arguments: {
        working_dir: 'C:\\Windows\\System32',
        wait_ms: 0,
      },
    });
    expect(blockedPathRes.isError).toBe(true);
    expect(JSON.stringify(blockedPathRes.content)).toMatch(/Blocked protected/i);

    setKillSwitchPaused(config, true, 'Emergency stop test', 'vitest');
    const pausedRes = await client.callTool({
      name: 'agy_cli_launch_terminal',
      arguments: {
        working_dir: workspaceDir,
        wait_ms: 0,
      },
    });
    expect(pausedRes.isError).toBe(true);
    expect(JSON.stringify(pausedRes.content)).toMatch(/kill switch is PAUSED/i);
  });

  it('returns live models, conversations, tracked session logs, and complete CLI reference via agy_cli_info', async () => {
    const { client, workspaceDir, dataDir } = await setupCliTestClient();

    const launchRes = await client.callTool({
      name: 'agy_cli_launch_terminal',
      arguments: {
        working_dir: workspaceDir,
        prompt: 'Audit logs',
        wait_ms: 0,
      },
    });
    const launched = parseJsonResult<{ session_id: string; log_file: string }>(launchRes);
    await fsPromises.writeFile(
      launched.log_file,
      'I1201 17:55:00 starting session\nI1201 17:55:02 Stream goroutine exited\n',
      'utf8'
    );

    const infoRes = await client.callTool({
      name: 'agy_cli_info',
      arguments: {
        session_id: launched.session_id,
        log_tail_lines: 10,
      },
    });
    expect(infoRes.isError).toBeFalsy();

    const info = parseJsonResult<{
      version: string;
      models: Array<{ id: string; label: string }>;
      agents: string[];
      conversations: Array<{ id: string; status: string }>;
      tracked_terminal_sessions: Array<{ session_id: string; log_tail?: string[] }>;
      cli_reference: {
        model_and_mode_switching: Record<string, string>;
        interactive_slash_commands: { models_and_config: string[] };
      };
    }>(infoRes);

    expect(info.version).toBe('1.5.20');
    expect(info.models).toEqual([
      { id: 'gemini-4-hydrogen-high', label: 'Gemini 4 Hydrogen (High)' },
      { id: 'gemini-4-hydrogen-xhigh', label: 'Gemini 4 Hydrogen (XHigh)' },
    ]);
    expect(info.agents).toEqual(['reviewer', 'planner']);
    expect(info.conversations[0]?.id).toBe('20e88214-2437-40f1-919b-d8821df77677');
    expect(info.tracked_terminal_sessions[0]?.session_id).toBe(launched.session_id);
    expect(info.tracked_terminal_sessions[0]?.log_tail).toEqual([
      'I1201 17:55:00 starting session',
      'I1201 17:55:02 Stream goroutine exited',
    ]);
    expect(info.cli_reference.interactive_slash_commands.models_and_config).toContain(
      '/model [model prompt]'
    );
    expect(fs.existsSync(path.join(dataDir, 'cli-sessions'))).toBe(true);
  });
});
