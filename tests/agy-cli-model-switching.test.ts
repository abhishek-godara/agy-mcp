import fsPromises from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { afterEach, describe, expect, it } from 'vitest';
import { loadConfig, type AgySandboxMode } from '../src/config.js';
import { JobManager } from '../src/jobs/manager.js';
import { createAgyMcpServer } from '../src/mcp-server.js';
import { createGuardedRunner } from '../src/security/guardrails.js';
import {
  AGY_MODE_CYCLE_ORDER,
  buildInSessionSwitchInputs,
  computeModeCycleSteps,
  getAgyCliReferenceData,
  normalizeModelAndEffort,
  registerAgyCliTools,
  verifyTerminalInputBatch,
  type HelperWindowEntry,
  type TrackedCliSessionRecord,
} from '../src/tools/agy-cli-tools.js';
import { reuseMatchedSessionWindow } from '../src/tools/agy-cli/launch-orchestrator.js';
import { buildTerminalToolResult } from '../src/tools/agy-cli/window-delivery.js';
import { buildScreenshotToolResult, jsonResult } from '../src/tools/tool-result.js';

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
    expect(planWithPrompt.nextMode).toBe('default');

    const hotkeyModeCycle = buildInSessionSwitchInputs({
      session: { ...baseSession, mode: 'plan' },
      requestedMode: 'auto',
      addDirs: [],
    });
    expect(hotkeyModeCycle.pendingInputs).toEqual([
      { keys: ['shift', 'tab'] },
      { keys: ['shift', 'tab'] },
      { keys: ['shift', 'tab'] },
    ]);
    expect(hotkeyModeCycle.commandsSent).toEqual([
      'hotkey:shift+tab',
      'hotkey:shift+tab',
      'hotkey:shift+tab',
    ]);
    expect(hotkeyModeCycle.cycledModeWithHotkey).toBe(true);
    expect(hotkeyModeCycle.nextMode).toBe('auto');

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

  it('computes exact Shift+Tab press counts across all 12 pairs of the 4-mode cycle and preserves mode on /plan <prompt>', () => {
    expect(AGY_MODE_CYCLE_ORDER).toEqual(['default', 'accept-edits', 'auto', 'plan']);

    const expectedPairs: Array<[AgySandboxMode, AgySandboxMode, number]> = [
      ['default', 'accept-edits', 1],
      ['default', 'auto', 2],
      ['default', 'plan', 3],
      ['accept-edits', 'auto', 1],
      ['accept-edits', 'plan', 2],
      ['accept-edits', 'default', 3],
      ['auto', 'plan', 1],
      ['auto', 'default', 2],
      ['auto', 'accept-edits', 3],
      ['plan', 'default', 1],
      ['plan', 'accept-edits', 2],
      ['plan', 'auto', 3],
    ];

    for (const mode of AGY_MODE_CYCLE_ORDER) {
      expect(computeModeCycleSteps(mode, mode)).toBe(0);
      const sameModePlan = buildInSessionSwitchInputs({
        session: { model: undefined, effort: undefined, mode, agyArgs: [] },
        requestedMode: mode,
        addDirs: [],
      });
      expect(sameModePlan.pendingInputs).toEqual([]);
      expect(sameModePlan.cycledModeWithHotkey).toBe(false);
      expect(sameModePlan.nextMode).toBe(mode);
    }

    for (const [fromMode, toMode, expectedPresses] of expectedPairs) {
      expect(computeModeCycleSteps(fromMode, toMode)).toBe(expectedPresses);
      const plan = buildInSessionSwitchInputs({
        session: { model: undefined, effort: undefined, mode: fromMode, agyArgs: [] },
        requestedMode: toMode,
        addDirs: [],
      });
      expect(plan.pendingInputs).toEqual(
        Array.from({ length: expectedPresses }, () => ({ keys: ['shift', 'tab'] }))
      );
      expect(plan.commandsSent).toEqual(
        Array.from({ length: expectedPresses }, () => 'hotkey:shift+tab')
      );
      expect(plan.cycledModeWithHotkey).toBe(true);
      expect(plan.nextMode).toBe(toMode);
    }

    // Single-turn `/plan <prompt>` keeps persistent session.mode unchanged
    for (const fromMode of ['default', 'accept-edits', 'auto'] as const) {
      const plan = buildInSessionSwitchInputs({
        session: { model: undefined, effort: undefined, mode: fromMode, agyArgs: [] },
        requestedMode: 'plan',
        addDirs: [],
        prompt: 'draft architecture',
      });
      expect(plan.pendingInputs).toEqual([{ text: '/plan draft architecture' }]);
      expect(plan.commandsSent).toEqual(['/plan <prompt>']);
      expect(plan.cycledModeWithHotkey).toBe(false);
      expect(plan.nextMode).toBe(fromMode);
    }
  });

  it('verifyTerminalInputBatch and result builders propagate isError while preserving metadata and screenshots', () => {
    expect(verifyTerminalInputBatch({ ok: true, allOk: true, allSucceeded: true, window: { isForeground: true } })).toEqual({
      ok: true,
      window: { isForeground: true },
    });

    expect(verifyTerminalInputBatch({ allOk: false, error: 'batch failed' })).toMatchObject({
      ok: false,
      error: 'batch failed',
    });

    expect(verifyTerminalInputBatch({ allSucceeded: false })).toMatchObject({
      ok: false,
      error: 'Terminal input batch failed.',
    });

    expect(verifyTerminalInputBatch({ window: { hwnd: 42, isForeground: false } })).toMatchObject({
      ok: false,
      window: { hwnd: 42, isForeground: false },
      error: 'Target terminal window is not in foreground; input was aborted.',
    });

    expect(
      verifyTerminalInputBatch({
        steps: [
          { stepIndex: 0, ok: true },
          { stepIndex: 1, ok: false, error: 'Paste step timed out' },
        ],
      })
    ).toMatchObject({
      ok: false,
      error: 'Paste step timed out',
      failedStep: { stepIndex: 1, ok: false, error: 'Paste step timed out' },
    });

    const jsonErr = jsonResult({ sent: false, error: 'boom' }, { isError: true });
    expect(jsonErr.isError).toBe(true);
    expect(jsonErr.structuredContent).toEqual({ sent: false, error: 'boom' });

    const jsonOk = jsonResult({ sent: true });
    expect(jsonOk.isError).toBeUndefined();

    const shotErr = buildScreenshotToolResult(
      { imageBase64: 'dGVzdA==', mimeType: 'image/jpeg', width: 100, height: 80 },
      { sent: false, error: 'not focused' },
      { isError: true }
    );
    expect(shotErr.isError).toBe(true);
    expect(shotErr.content[0]).toMatchObject({ type: 'image', data: 'dGVzdA==', mimeType: 'image/jpeg' });
    expect(shotErr.structuredContent).toMatchObject({ sent: false, error: 'not focused', width: 100 });

    const termErr = buildTerminalToolResult(
      { screenshot: { imageBase64: 'dGVzdA==', mimeType: 'image/jpeg' } },
      { sent: false, error: 'focus lost', window: { isForeground: false } },
      { isError: true }
    );
    expect(termErr.isError).toBe(true);
    expect(termErr.content[0]).toMatchObject({ type: 'image', data: 'dGVzdA==' });
    expect(termErr.structuredContent).toMatchObject({
      sent: false,
      error: 'focus lost',
      window: { isForeground: false },
    });
  });

  it('agy_cli_prompt_terminal returns isError: true and writes status: error to both audit logs on batch failure', async () => {
    const cases: Array<{ label: string; batchResponse: Record<string, unknown>; expectedError: string }> = [
      {
        label: 'allOk === false',
        batchResponse: { allOk: false, error: 'Helper reported allOk=false', window: { hwnd: 55101, isForeground: true } },
        expectedError: 'Helper reported allOk=false',
      },
      {
        label: 'allSucceeded === false',
        batchResponse: { allSucceeded: false, error: 'Helper reported allSucceeded=false', window: { hwnd: 55101, isForeground: true } },
        expectedError: 'Helper reported allSucceeded=false',
      },
      {
        label: 'window.isForeground === false',
        batchResponse: {
          allSucceeded: true,
          window: { hwnd: 55101, isForeground: false },
          screenshot: { imageBase64: 'dGVzdA==', mimeType: 'image/jpeg' },
        },
        expectedError: 'not in foreground',
      },
      {
        label: 'step ok === false',
        batchResponse: {
          window: { hwnd: 55101, isForeground: true },
          steps: [{ stepIndex: 0, ok: false, error: 'Clipboard write failed' }],
        },
        expectedError: 'Clipboard write failed',
      },
    ];

    for (const testCase of cases) {
      const rootDir = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'agy-prompt-err-'));
      tempRoots.push(rootDir);
      const dataDir = path.join(rootDir, 'data');
      const auditLogDir = path.join(rootDir, 'logs');
      await Promise.all([
        fsPromises.mkdir(path.join(dataDir, 'cli-sessions'), { recursive: true }),
        fsPromises.mkdir(auditLogDir, { recursive: true }),
      ]);

      const sessionId = 'sess-prompt-err';
      await fsPromises.writeFile(
        path.join(dataDir, 'cli-sessions', `${sessionId}.json`),
        JSON.stringify({
          sessionId,
          title: 'AGY-CLI-prompt-err',
          account: 'primary',
          backend: 'windows',
          workingDir: path.join(rootDir, 'workspace'),
          terminalKind: 'wt',
          processHint: 'WindowsTerminal',
          agyBin: 'agy.exe',
          agyArgs: [],
          mode: 'default',
          sandbox: false,
          skipPermissions: false,
          launcherScript: 'launcher.ps1',
          logFile: path.join(auditLogDir, 'cli.log'),
          runtimeFile: path.join(dataDir, 'cli-sessions', `${sessionId}.runtime.json`),
          hwnd: 55101,
          createdAt: new Date().toISOString(),
        }),
        'utf8'
      );

      const config = loadConfig({
        ALLOWED_WORKSPACE_ROOT: rootDir,
        DATA_DIR: dataDir,
        AUDIT_LOG_DIR: auditLogDir,
        AGY_BIN: 'C:\\mock\\agy.exe',
        AGY_ALLOW_LOCAL_UNAUTHENTICATED: 'true',
        LOG_LEVEL: 'silent',
      });

      const server = new McpServer({ name: 'prompt-err-test', version: '1.0.0' });
      registerAgyCliTools(server, {
        config,
        execGuiHelper: async (payload) => {
          if (payload.action === 'list_windows') {
            return {
              ok: true,
              windows: [
                {
                  hwnd: 55101,
                  processName: 'WindowsTerminal',
                  title: 'AGY-CLI-prompt-err',
                  isForeground: true,
                },
              ],
            };
          }
          if (payload.action === 'batch') {
            return testCase.batchResponse;
          }
          return { ok: true };
        },
      });

      const client = new Client({ name: 'prompt-err-client', version: '1.0.0' });
      const [ct, st] = InMemoryTransport.createLinkedPair();
      await Promise.all([server.connect(st), client.connect(ct)]);
      closers.push(async () => {
        await client.close();
        await server.close();
      });

      const result = (await client.callTool({
        name: 'agy_cli_prompt_terminal',
        arguments: {
          session_id: sessionId,
          text: 'hello world',
          include_screenshot: true,
        },
      })) as CallToolResult;

      expect(result.isError, testCase.label).toBe(true);
      const meta = parseToolJson(result);
      expect(meta.sent, testCase.label).toBe(false);
      expect(meta.submitted, testCase.label).toBe(false);
      expect(String(meta.error ?? ''), testCase.label).toContain(testCase.expectedError);

      if (testCase.batchResponse.screenshot) {
        expect(result.content.some((c) => c.type === 'image'), testCase.label).toBe(true);
      }

      const logFiles = await fsPromises.readdir(auditLogDir);
      const primaryAuditFile = logFiles.find((f) => f.startsWith('audit-') && f.endsWith('.jsonl'));
      const exchangeAuditFile = logFiles.find((f) => f.startsWith('exchanges-') && f.endsWith('.jsonl'));
      expect(primaryAuditFile, testCase.label).toBeDefined();
      expect(exchangeAuditFile, testCase.label).toBeDefined();

      const primaryEntries = (await fsPromises.readFile(path.join(auditLogDir, primaryAuditFile!), 'utf8'))
        .trim()
        .split('\n')
        .map((line) => JSON.parse(line) as Record<string, unknown>);
      const exchangeEntries = (await fsPromises.readFile(path.join(auditLogDir, exchangeAuditFile!), 'utf8'))
        .trim()
        .split('\n')
        .map((line) => JSON.parse(line) as Record<string, unknown>);

      expect(primaryEntries[primaryEntries.length - 1]?.status, testCase.label).toBe('error');
      expect(exchangeEntries[exchangeEntries.length - 1]?.status, testCase.label).toBe('error');
    }
  });

  it('in-session reuse aborts on the first failed step, keeps saved session unchanged, and logs status: error in both audit logs', async () => {
    const rootDir = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'agy-reuse-fail-'));
    tempRoots.push(rootDir);
    const workspaceDir = path.join(rootDir, 'workspace');
    const dataDir = path.join(rootDir, 'data');
    const sessionsDir = path.join(dataDir, 'cli-sessions');
    const launchersDir = path.join(dataDir, 'cli-launchers');
    const auditLogDir = path.join(rootDir, 'logs');
    await Promise.all([
      fsPromises.mkdir(workspaceDir, { recursive: true }),
      fsPromises.mkdir(sessionsDir, { recursive: true }),
      fsPromises.mkdir(launchersDir, { recursive: true }),
      fsPromises.mkdir(auditLogDir, { recursive: true }),
    ]);

    const config = loadConfig({
      ALLOWED_WORKSPACE_ROOT: workspaceDir,
      DATA_DIR: dataDir,
      AUDIT_LOG_DIR: auditLogDir,
      AGY_BIN: 'C:\\mock\\agy.exe',
      AGY_ALLOW_LOCAL_UNAUTHENTICATED: 'true',
      LOG_LEVEL: 'silent',
    });

    const initialUpdatedAt = '2026-01-01T00:00:00.000Z';
    const initialSession: TrackedCliSessionRecord = {
      sessionId: 'sess-reuse-fail',
      title: 'AGY-CLI-reuse-fail',
      account: 'primary',
      backend: 'windows',
      workingDir: workspaceDir,
      terminalKind: 'wt',
      processHint: 'WindowsTerminal',
      agyBin: config.agyBin,
      agyArgs: [],
      model: 'gemini-4-hydrogen-low',
      mode: 'plan',
      sandbox: false,
      skipPermissions: false,
      launcherScript: path.join(launchersDir, 'sess-reuse-fail.ps1'),
      logFile: path.join(sessionsDir, 'sess-reuse-fail.log'),
      runtimeFile: path.join(sessionsDir, 'sess-reuse-fail.runtime.json'),
      hwnd: 88201,
      createdAt: initialUpdatedAt,
      updatedAt: initialUpdatedAt,
    };
    const sessionFilePath = path.join(sessionsDir, `${initialSession.sessionId}.json`);
    await fsPromises.writeFile(sessionFilePath, JSON.stringify(initialSession, null, 2), 'utf8');

    const batchCalls: Array<Record<string, unknown>> = [];
    let persistLeaseCalled = false;

    const guarded = createGuardedRunner(config, 'lifecycle');
    const result = await guarded(
      'agy_cli_launch_terminal',
      {
        action: 'launch',
        target: workspaceDir,
        account: 'primary',
        workingDir: workspaceDir,
      },
      (callerAccess) =>
        reuseMatchedSessionWindow({
          deps: {
            config,
            sessionsDir,
            launchersDir,
            runHelper: async (payload) => {
              if (payload.action === 'batch') {
                batchCalls.push(payload);
                if (batchCalls.length === 2) {
                  return {
                    allSucceeded: false,
                    window: { hwnd: 88201, isForeground: false, title: initialSession.title },
                    steps: [
                      {
                        stepIndex: 0,
                        type: 'keyboard',
                        ok: false,
                        error: 'Window lost foreground focus on 2nd Shift+Tab',
                      },
                    ],
                  };
                }
                return {
                  ok: true,
                  allSucceeded: true,
                  window: { hwnd: 88201, isForeground: true, title: initialSession.title },
                };
              }
              return { ok: true };
            },
            runTerminalSpawn: () => {
              throw new Error('should not spawn');
            },
            resolveTerminalBin: async () => ({ kind: 'wt', bin: 'wt.exe' }),
            findChildAgyPids: async () => [4321],
            killProcessTree: async () => {},
          },
          args: {
            working_dir: workspaceDir,
            mode: 'auto',
            prompt: 'run tests now',
          },
          callerAccess,
          profile: { account: 'primary', backend: 'windows' },
          bindingSource: 'default',
          matchedSession: { ...initialSession, runtime: { status: 'running', shellPid: 4320 } },
          matchedWin: { hwnd: 88201, pid: 4320, processName: 'WindowsTerminal', title: initialSession.title, isForeground: true },
          siblingSessions: [],
          workingDir: workspaceDir,
          addDirs: [],
          mode: 'auto',
          sandbox: false,
          skipPermissions: false,
          restoreFocus: true,
          isRestrictedCaller: false,
          isWslBackend: false,
          pool: {},
          persistLease: async () => {
            persistLeaseCalled = true;
          },
        })
    );

    // plan -> auto requires 3 Shift+Tab presses + 1 prompt = 4 steps total,
    // but step index 1 (2nd call) failed, so the loop must stop after 2 calls.
    expect(batchCalls).toHaveLength(2);
    expect(persistLeaseCalled).toBe(false);
    expect(result.isError).toBe(true);

    const meta = parseToolJson(result);
    expect(meta.sent).toBe(false);
    expect(meta.reused).toBe(true);
    expect(meta.mode).toBe('plan');
    expect(meta.failed_step_index).toBe(1);
    expect(meta.completed_steps).toBe(1);
    expect(meta.total_steps).toBe(4);
    expect(String(meta.error ?? '')).toContain('Window lost foreground focus');
    expect((meta.window as Record<string, unknown>)?.isForeground).toBe(false);

    // Saved session record on disk must remain completely unchanged
    const savedOnDisk = JSON.parse(await fsPromises.readFile(sessionFilePath, 'utf8')) as TrackedCliSessionRecord;
    expect(savedOnDisk.mode).toBe('plan');
    expect(savedOnDisk.model).toBe('gemini-4-hydrogen-low');
    expect(savedOnDisk.updatedAt).toBe(initialUpdatedAt);

    // Both primary and exchange audit logs must record status: 'error'
    const logFiles = await fsPromises.readdir(auditLogDir);
    const primaryAuditFile = logFiles.find((f) => f.startsWith('audit-') && f.endsWith('.jsonl'));
    const exchangeAuditFile = logFiles.find((f) => f.startsWith('exchanges-') && f.endsWith('.jsonl'));
    expect(primaryAuditFile).toBeDefined();
    expect(exchangeAuditFile).toBeDefined();

    const primaryEntries = (await fsPromises.readFile(path.join(auditLogDir, primaryAuditFile!), 'utf8'))
      .trim()
      .split('\n')
      .map((line) => JSON.parse(line) as Record<string, unknown>);
    const exchangeEntries = (await fsPromises.readFile(path.join(auditLogDir, exchangeAuditFile!), 'utf8'))
      .trim()
      .split('\n')
      .map((line) => JSON.parse(line) as Record<string, unknown>);

    expect(primaryEntries).toHaveLength(1);
    expect(primaryEntries[0]?.status).toBe('error');
    expect(exchangeEntries).toHaveLength(1);
    expect(exchangeEntries[0]?.status).toBe('error');
  });
});
