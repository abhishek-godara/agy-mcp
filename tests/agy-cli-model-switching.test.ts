import fsPromises from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { afterEach, describe, expect, it } from 'vitest';
import { loadConfig } from '../src/config.js';
import { JobManager } from '../src/jobs/manager.js';
import { createAgyMcpServer } from '../src/mcp-server.js';
import {
  buildInSessionSwitchInputs,
  getAgyCliReferenceData,
  normalizeModelAndEffort,
  registerAgyCliTools,
  type HelperWindowEntry,
} from '../src/tools/agy-cli-tools.js';

function parseToolJson(result: CallToolResult): Record<string, unknown> {
  const textBlock = result.content.find((c) => c.type === 'text');
  if (!textBlock || textBlock.type !== 'text') {
    throw new Error('Expected text content block');
  }
  return JSON.parse(textBlock.text) as Record<string, unknown>;
}

function decodeBase64PayloadFromPs1(scriptContent: string): Record<string, unknown> {
  const match = /FromBase64String\('([A-Za-z0-9+/=]+)'\)/.exec(scriptContent);
  if (!match?.[1]) {
    throw new Error('Could not find Base64 payload in generated PowerShell script');
  }
  return JSON.parse(Buffer.from(match[1], 'base64').toString('utf8')) as Record<string, unknown>;
}

describe('Live In-Window Model & Effort Switching', () => {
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

  it('normalizeModelAndEffort folds effort onto suffixed slugs and avoids conflicting --effort', () => {
    expect(normalizeModelAndEffort('gemini-4-hydrogen-high', undefined)).toEqual({
      model: 'gemini-4-hydrogen-high',
      derivedTier: 'high',
      baseModel: 'gemini-4-hydrogen',
    });

    expect(normalizeModelAndEffort('gemini-4-hydrogen-high', 'xhigh')).toEqual({
      model: 'gemini-4-hydrogen-xhigh',
      derivedTier: 'xhigh',
      baseModel: 'gemini-4-hydrogen',
    });

    expect(normalizeModelAndEffort('Gemini 4 Hydrogen (Low)', undefined)).toEqual({
      model: 'gemini-4-hydrogen-low',
      derivedTier: 'low',
      baseModel: 'gemini-4-hydrogen',
    });

    expect(normalizeModelAndEffort('Orchestrator (Neon)', 'high')).toEqual({
      model: 'Orchestrator (Neon)',
      effort: 'high',
      derivedTier: 'high',
      baseModel: 'orchestrator (neon)',
    });
  });

  it('buildInSessionSwitchInputs plans live /effort, /plan, Shift+Tab, and /model commands without restarting', () => {
    const baseSession = {
      model: undefined as string | undefined,
      effort: undefined,
      mode: 'default' as const,
      agyArgs: ['--settings', 'cli-verbose-settings.json'],
    };

    const firstTier = buildInSessionSwitchInputs({
      session: baseSession,
      requestedModel: 'gemini-4-hydrogen-low',
      addDirs: [],
    });
    expect(firstTier.commandsSent).toEqual(['/effort low']);
    expect(firstTier.pendingInputs).toEqual([{ text: '/effort low' }]);
    expect(firstTier.nextModel).toBe('gemini-4-hydrogen-low');

    const switchWithPrompt = buildInSessionSwitchInputs({
      session: { ...baseSession, model: 'gemini-4-hydrogen-low' },
      requestedModel: 'gemini-4-hydrogen-xhigh',
      addDirs: [],
      prompt: 'review diff',
    });
    expect(switchWithPrompt.commandsSent).toEqual(['/effort xhigh']);
    expect(switchWithPrompt.pendingInputs).toEqual([
      { text: '/effort xhigh' },
      { text: 'review diff' },
    ]);

    const sameTierPromptOnly = buildInSessionSwitchInputs({
      session: { ...baseSession, model: 'gemini-4-hydrogen-xhigh' },
      requestedModel: 'gemini-4-hydrogen-xhigh',
      addDirs: [],
      prompt: 'git status',
    });
    expect(sameTierPromptOnly.commandsSent).toEqual([]);
    expect(sameTierPromptOnly.pendingInputs).toEqual([{ text: 'git status' }]);

    const planWithPrompt = buildInSessionSwitchInputs({
      session: { ...baseSession, model: 'gemini-4-hydrogen-xhigh' },
      requestedMode: 'plan',
      addDirs: [],
      prompt: 'design refactor',
    });
    expect(planWithPrompt.pendingInputs).toEqual([{ text: '/plan design refactor' }]);
    expect(planWithPrompt.cycledModeWithHotkey).toBe(false);

    const hotkeyModeCycle = buildInSessionSwitchInputs({
      session: { ...baseSession, mode: 'plan' },
      requestedMode: 'auto',
      addDirs: [],
    });
    expect(hotkeyModeCycle.pendingInputs).toEqual([{ keys: ['shift', 'tab'] }]);
    expect(hotkeyModeCycle.cycledModeWithHotkey).toBe(true);

    const diffFamilyWithPrompt = buildInSessionSwitchInputs({
      session: { ...baseSession, model: 'Orchestrator (Neon)' },
      requestedModel: 'gemini-4-hydrogen-medium',
      addDirs: [],
      prompt: 'explain file',
    });
    expect(diffFamilyWithPrompt.pendingInputs).toEqual([
      { text: '/model gemini-4-hydrogen-medium explain file' },
    ]);

    const diffFamilyPickerOnly = buildInSessionSwitchInputs({
      session: { ...baseSession, model: 'Orchestrator (Neon)' },
      requestedModel: 'gemini-4-hydrogen-medium',
      addDirs: [],
    });
    expect(diffFamilyPickerOnly.pendingInputs).toEqual([{ text: '/model' }]);
    expect(diffFamilyPickerOnly.openedInteractiveModelPicker).toBe(true);
  });

  it('switches Hydrogen tiers live inside the same open terminal window with zero process restarts', async () => {
    const rootDir = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'agy-cli-switch-test-'));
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
      AGY_BIN: 'C:\\mock\\agy.exe',
      AGY_TERMINAL_MONITOR: 'secondary',
      AGY_ALLOW_LOCAL_UNAUTHENTICATED: 'true',
      LOG_LEVEL: 'silent',
    });

    const screens = [
      {
        index: 0,
        deviceName: '\\\\.\\DISPLAY5',
        primary: true,
        bounds: { left: 0, top: 0, width: 1568, height: 1080 },
        workingArea: { left: 0, top: 0, width: 1568, height: 1040 },
      },
      {
        index: 1,
        deviceName: '\\\\.\\DISPLAY1',
        primary: false,
        bounds: { left: -1920, top: 0, width: 1920, height: 1200 },
        workingArea: { left: -1920, top: 0, width: 1920, height: 1160 },
      },
    ];

    const windows: HelperWindowEntry[] = [];
    const batchPayloads: Array<Record<string, unknown>> = [];
    const spawnCalls: Array<{ cmd: string; args: readonly string[] }> = [];
    const killedPids: number[] = [];

    const mockHelper = async (payload: Record<string, unknown>): Promise<Record<string, unknown>> => {
      if (payload.action === 'list_windows') {
        return { ok: true, windows, screens };
      }
      if (payload.action === 'window_manage') {
        const win = windows.find((w) => w.hwnd === payload.hwnd) ?? windows[0];
        return { ok: true, window: win };
      }
      if (payload.action === 'batch') {
        batchPayloads.push(payload);
        const win = windows.find((w) => w.hwnd === payload.hwnd) ?? windows[0];
        return { ok: true, focusRestored: payload.restoreFocus === true, window: win };
      }
      return { ok: true };
    };

    const server = new McpServer({ name: 'switch-test', version: '1.0.0' });
    registerAgyCliTools(server, {
      config,
      execGuiHelper: mockHelper,
      execCli: async (bin, args) => {
        if (args[0] === '--version') {
          return { exitCode: 0, stdout: '1.5.20', stderr: '' };
        }
        if (args[0] === 'models') {
          return {
            exitCode: 0,
            stdout:
              'gemini-4-hydrogen-high\tGemini 4 Hydrogen (High)\n' +
              'gemini-4-hydrogen-xhigh\tGemini 4 Hydrogen (XHigh)\n' +
              'gemini-4-hydrogen-low\tGemini 4 Hydrogen (Low)\n',
            stderr: '',
          };
        }
        return { exitCode: 0, stdout: '', stderr: '', ...(bin ? {} : {}) };
      },
      findTerminalBin: async () => ({
        kind: 'wt',
        bin: 'C:\\Users\\TestUser\\AppData\\Local\\Microsoft\\WindowsApps\\wt.exe',
      }),
      findChildAgyPids: async () => [77123],
      killProcessTree: async (pid) => {
        killedPids.push(pid);
      },
      spawnTerminal: (cmd, args) => {
        spawnCalls.push({ cmd, args: [...args] });
        const titleIdx = args.indexOf('--title');
        const title = titleIdx >= 0 ? args[titleIdx + 1]! : 'AGY-CLI-test';
        windows.push({
          hwnd: 991234,
          pid: 6100,
          processName: 'WindowsTerminal',
          title,
          monitorDevice: '\\\\.\\DISPLAY1',
        });
        return { pid: 6100, unref: () => {}, on: () => ({} as never) };
      },
    });

    const client = new Client({ name: 'switch-test-client', version: '1.0.0' });
    const [ct, st] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(st), client.connect(ct)]);
    closers.push(async () => {
      await client.close();
      await server.close();
    });

    // 1. Fresh launch with suffixed model + explicit effort override folds cleanly (no --effort flag!)
    const launchRes = (await client.callTool({
      name: 'agy_cli_launch_terminal',
      arguments: {
        working_dir: workspaceDir,
        model: 'gemini-4-hydrogen-high',
        effort: 'xhigh',
        wait_ms: 0,
      },
    })) as CallToolResult;
    const launchMeta = parseToolJson(launchRes);
    const sessionId = String(launchMeta.session_id);
    expect(launchMeta.launched).toBe(true);
    expect(launchMeta.model).toBe('gemini-4-hydrogen-xhigh');
    expect(launchMeta.effort).toBeUndefined();
    expect(spawnCalls).toHaveLength(1);

    const fileFlagIdx = spawnCalls[0]!.args.indexOf('-File');
    const launcherPs1 = await fsPromises.readFile(spawnCalls[0]!.args[fileFlagIdx + 1]!, 'utf8');
    const decodedLaunch = decodeBase64PayloadFromPs1(launcherPs1);
    const initialAgyArgs = decodedLaunch.agyArgs as string[];
    expect(initialAgyArgs).toContain('--model');
    expect(initialAgyArgs).toContain('gemini-4-hydrogen-xhigh');
    expect(initialAgyArgs).not.toContain('--effort');

    // 2. Switch to Low via agy_cli_launch_terminal: stays live in same window, types /effort low
    const switchLowRes = (await client.callTool({
      name: 'agy_cli_launch_terminal',
      arguments: {
        working_dir: workspaceDir,
        model: 'gemini-4-hydrogen-low',
        wait_ms: 0,
      },
    })) as CallToolResult;
    const switchLowMeta = parseToolJson(switchLowRes);
    expect(switchLowMeta.launched).toBe(false);
    expect(switchLowMeta.reused).toBe(true);
    expect(switchLowMeta.switch_strategy).toBe('in_session');
    expect(switchLowMeta.model).toBe('gemini-4-hydrogen-low');
    expect(switchLowMeta.commands_sent).toEqual(['/effort low']);
    expect(spawnCalls).toHaveLength(1);
    expect(killedPids).toEqual([]);

    expect(batchPayloads).toHaveLength(1);
    const firstBatchSteps = batchPayloads[0]!.steps as Array<Record<string, unknown>>;
    expect(firstBatchSteps[0]).toMatchObject({ kbAction: 'hotkey', keys: ['ctrl', 'u'] });
    expect(firstBatchSteps[1]).toMatchObject({ kbAction: 'paste_text', text: '/effort low' });
    expect(firstBatchSteps[2]).toMatchObject({ kbAction: 'press_key', keys: ['enter'] });
    expect(batchPayloads[0]!.restoreFocus).toBe(true);

    // 3. Switch to XHigh + prompt in one call: types /effort xhigh then prompt in same window
    const switchXHighRes = (await client.callTool({
      name: 'agy_cli_launch_terminal',
      arguments: {
        working_dir: workspaceDir,
        model: 'gemini-4-hydrogen-xhigh',
        prompt: 'check git status',
        wait_ms: 0,
      },
    })) as CallToolResult;
    const switchXHighMeta = parseToolJson(switchXHighRes);
    expect(switchXHighMeta.switch_strategy).toBe('in_session');
    expect(switchXHighMeta.commands_sent).toEqual(['/effort xhigh']);
    expect(spawnCalls).toHaveLength(1);
    expect(killedPids).toEqual([]);

    expect(batchPayloads).toHaveLength(3);
    expect((batchPayloads[1]!.steps as Array<Record<string, unknown>>)[1]).toMatchObject({
      text: '/effort xhigh',
    });
    expect(batchPayloads[1]!.restoreFocus).toBe(false);
    expect((batchPayloads[2]!.steps as Array<Record<string, unknown>>)[0]).toMatchObject({
      text: 'check git status',
    });
    expect(batchPayloads[2]!.restoreFocus).toBe(true);

    // 4. Direct prompt `/effort medium` syncs tracked session model
    await client.callTool({
      name: 'agy_cli_prompt_terminal',
      arguments: {
        session_id: sessionId,
        text: '/effort medium',
      },
    });

    const infoRes = (await client.callTool({
      name: 'agy_cli_info',
      arguments: { session_id: sessionId, include_conversations: false, log_tail_lines: 0 },
    })) as CallToolResult;
    const infoMeta = parseToolJson(infoRes);
    const sessions = infoMeta.tracked_terminal_sessions as Array<Record<string, unknown>>;
    expect(sessions[0]?.model).toBe('gemini-4-hydrogen-medium');
  });

  it('documents live /effort switching cleanly in reference data and MCP server instructions', async () => {
    const ref = getAgyCliReferenceData();
    const policy = ref.single_window_and_laptop_screen_policy as Record<string, string>;
    const switching = ref.model_and_mode_switching as Record<string, string>;
    expect(policy.in_session_model_switching).toContain('/effort <tier>');
    expect(switching.in_session_hydrogen_tier_preferred).toContain('/effort low');
    expect(switching.in_session_hydrogen_tier_preferred).toContain('/effort xhigh');

    const rootDir = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'agy-instr-test-'));
    tempRoots.push(rootDir);
    const config = loadConfig({
      ALLOWED_WORKSPACE_ROOT: rootDir,
      DATA_DIR: path.join(rootDir, 'data'),
      AUDIT_LOG_DIR: path.join(rootDir, 'logs'),
      LOG_LEVEL: 'silent',
    });
    const jobManager = new JobManager({ config });
    const mcpServer = createAgyMcpServer({ config, jobManager });
    const client = new Client({ name: 'instr-client', version: '1.0.0' });
    const [ct, st] = InMemoryTransport.createLinkedPair();
    await Promise.all([mcpServer.connect(st), client.connect(ct)]);
    closers.push(async () => {
      await client.close();
      await mcpServer.close();
    });

    const instructions = client.getInstructions() ?? '';
    expect(instructions).toContain('NEVER terminate, close, or open a new');
    expect(instructions).toContain('agy_cli_prompt_terminal(text="/effort low")');
    expect(instructions).toContain('rejects `--effort` on effort-suffixed slugs');
  });
});
