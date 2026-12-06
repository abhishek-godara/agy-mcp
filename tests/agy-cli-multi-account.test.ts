import fsPromises from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import express from 'express';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { afterEach, describe, expect, it } from 'vitest';
import { loadConfig, parseAgyAccountLanes, parseAgyAccountProfiles } from '../src/config.js';
import { JobManager } from '../src/jobs/manager.js';
import { createAgyMcpServer } from '../src/mcp-server.js';
import {
  buildPoolStatusReport,
  buildPoolStatusSnapshot,
  getEffectiveAccountProfiles,
} from '../src/tools/agy-cli/pool-state.js';
import {
  buildTerminalLauncherScript,
  computeAutoTileSnapForSlot,
  detectSessionQuotaInLines,
  ensureWindowsTrustedWorkspaces,
  extractAuthEmailFromLines,
  registerAgyCliTools,
  resolveCallerAccountContext,
  resolvePreferredLaneForPath,
  translateArgsForWsl,
  windowsPathToWslPath,
  withTerminalInputLock,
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

describe('Multi-Account & WSL2 Per-User CLI Control', () => {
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

  it('parses AGY_ACCOUNT_PROFILES shorthand and JSON cleanly', () => {
    const shorthand = parseAgyAccountProfiles(
      'primary=windows;agy2=wsl:Ubuntu:agy2;agy3=wsl:agy3',
      'Ubuntu'
    );
    expect(shorthand).toEqual({
      primary: { account: 'primary', backend: 'windows' },
      agy2: { account: 'agy2', backend: 'wsl', wslDistro: 'Ubuntu', wslUser: 'agy2' },
      agy3: { account: 'agy3', backend: 'wsl', wslDistro: 'Ubuntu', wslUser: 'agy3' },
    });

    const jsonProfiles = parseAgyAccountProfiles(
      JSON.stringify({
        main: { backend: 'windows' },
        work: { backend: 'wsl', wslDistro: 'Ubuntu-24.04', wslUser: 'agy2' },
      }),
      'Ubuntu'
    );
    expect(jsonProfiles.work).toEqual({
      account: 'work',
      backend: 'wsl',
      wslDistro: 'Ubuntu-24.04',
      wslUser: 'agy2',
    });

    expect(() => parseAgyAccountProfiles('bad=unknown:x', 'Ubuntu')).toThrow();
  });

  it('converts Windows and WSL UNC paths and translates WSL CLI path arguments', () => {
    expect(windowsPathToWslPath('D:\\agy-mcp')).toBe('/mnt/d/agy-mcp');
    expect(windowsPathToWslPath('C:\\Users\\TestUser\\My Project\\')).toBe(
      '/mnt/c/Users/TestUser/My Project'
    );
    expect(windowsPathToWslPath('\\\\wsl.localhost\\Ubuntu\\home\\agy2\\proj')).toBe(
      '/home/agy2/proj'
    );

    const translated = translateArgsForWsl([
      '--model',
      'gemini-4-hydrogen-high',
      '--add-dir',
      'D:\\extra-repo',
      '--log-file',
      'D:\\agy-mcp\\data\\cli-sessions\\cli-1.log',
      '--settings',
      'D:\\agy-mcp\\data\\cli-verbose-settings.json',
    ]);
    expect(translated).toEqual([
      '--model',
      'gemini-4-hydrogen-high',
      '--add-dir',
      '/mnt/d/extra-repo',
      '--log-file',
      '/mnt/d/agy-mcp/data/cli-sessions/cli-1.log',
      '--settings',
      '/mnt/d/agy-mcp/data/cli-verbose-settings.json',
    ]);
  });

  it('serializes concurrent clipboard/focus inputs cleanly via withTerminalInputLock', async () => {
    const events: string[] = [];
    const p1 = withTerminalInputLock(async () => {
      events.push('start-1');
      await new Promise((r) => setTimeout(r, 30));
      events.push('end-1');
      return 1;
    });
    const p2 = withTerminalInputLock(async () => {
      events.push('start-2');
      await new Promise((r) => setTimeout(r, 15));
      events.push('end-2-err');
      throw new Error('boom');
    });
    const p3 = withTerminalInputLock(async () => {
      events.push('start-3');
      await new Promise((r) => setTimeout(r, 10));
      events.push('end-3');
      return 3;
    });

    await expect(p1).resolves.toBe(1);
    await expect(p2).rejects.toThrow('boom');
    await expect(p3).resolves.toBe(3);
    expect(events).toEqual(['start-1', 'end-1', 'start-2', 'end-2-err', 'start-3', 'end-3']);
  });

  it('computes exact 1/2/3/4/5+ auto-tiling and emits WSL launcher trust bootstrap payload', () => {
    expect(computeAutoTileSnapForSlot(0, 1)).toBe('maximize');
    expect(computeAutoTileSnapForSlot(0, 2)).toBe('left');
    expect(computeAutoTileSnapForSlot(1, 2)).toBe('right');
    expect(computeAutoTileSnapForSlot(0, 3)).toBe('top_left');
    expect(computeAutoTileSnapForSlot(1, 3)).toBe('top_right');
    expect(computeAutoTileSnapForSlot(2, 3)).toBe('bottom_left');
    expect(computeAutoTileSnapForSlot(0, 4)).toBe('top_left');
    expect(computeAutoTileSnapForSlot(1, 4)).toBe('top_right');
    expect(computeAutoTileSnapForSlot(2, 4)).toBe('bottom_left');
    expect(computeAutoTileSnapForSlot(3, 4)).toBe('bottom_right');
    expect(computeAutoTileSnapForSlot(0, 5)).toBe('top_left');
    expect(computeAutoTileSnapForSlot(3, 5)).toBe('bottom_right');
    expect(computeAutoTileSnapForSlot(4, 5)).toBe('maximize');
    expect(computeAutoTileSnapForSlot(5, 6)).toBe('maximize');

    const ps1 = buildTerminalLauncherScript({
      sessionId: 'cli-wsl2',
      title: 'AGY-CLI-agy2-wsl2',
      account: 'agy2',
      backend: 'wsl',
      wslDistro: 'Ubuntu',
      wslUser: 'agy2',
      wslWorkingDir: '/mnt/d/proj-two',
      workingDir: 'D:\\proj-two',
      agyBin: 'agy',
      agyArgs: ['--log-file', '/mnt/d/agy-mcp/data/cli-sessions/cli-wsl2.log'],
      logFile: 'D:\\agy-mcp\\data\\cli-sessions\\cli-wsl2.log',
      runtimeFile: 'D:\\agy-mcp\\data\\cli-sessions\\cli-wsl2.runtime.json',
    });
    const payload = decodeBase64PayloadFromPs1(ps1);
    expect(payload.backend).toBe('wsl');
    expect(payload.wslDistro).toBe('Ubuntu');
    expect(payload.wslUser).toBe('agy2');
    expect(payload.wslWorkingDir).toBe('/mnt/d/proj-two');
    expect(ps1).toContain('Invoke-SafeExternalProcess -FileName $wslBin');

    const bootMatch = /\$wslBootB64\s*=\s*'([A-Za-z0-9+/=]+)'/.exec(ps1);
    expect(bootMatch?.[1]).toBeTruthy();
    const wslBoot = Buffer.from(bootMatch![1]!, 'base64').toString('utf8');
    const pyMatch = /b64decode\('([A-Za-z0-9+/=]+)'\)/.exec(wslBoot);
    expect(pyMatch?.[1]).toBeTruthy();
    const pyScript = Buffer.from(pyMatch![1]!, 'base64').toString('utf8');
    expect(pyScript).toContain('trustedWorkspaces');
    expect(pyScript).toContain('settings.json');
  });

  it('runs 3 accounts (primary Windows + agy2 WSL + agy3 WSL) simultaneously without window hijacking', async () => {
    const rootDir = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'agy-multi-acc-'));
    tempRoots.push(rootDir);
    const workspaceRoot = path.join(rootDir, 'workspace');
    const proj1 = path.join(workspaceRoot, 'proj-one');
    const proj2 = path.join(workspaceRoot, 'proj-two');
    const proj2Next = path.join(workspaceRoot, 'proj-two-next');
    const proj3 = path.join(workspaceRoot, 'proj-three');
    const dataDir = path.join(rootDir, 'data');
    const auditLogDir = path.join(rootDir, 'logs');
    await Promise.all([
      fsPromises.mkdir(proj1, { recursive: true }),
      fsPromises.mkdir(proj2, { recursive: true }),
      fsPromises.mkdir(proj2Next, { recursive: true }),
      fsPromises.mkdir(proj3, { recursive: true }),
      fsPromises.mkdir(dataDir, { recursive: true }),
    ]);

    const config = loadConfig({
      ALLOWED_WORKSPACE_ROOT: workspaceRoot,
      DATA_DIR: dataDir,
      AUDIT_LOG_DIR: auditLogDir,
      AGY_BIN: 'C:\\mock\\agy.exe',
      AGY_TERMINAL_MONITOR: 'secondary',
      AGY_WSL_DISTRO: 'Ubuntu',
      AGY_ACCOUNT_PROFILES: 'primary=windows;agy2=wsl:Ubuntu:agy2;agy3=wsl:Ubuntu:agy3',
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
        workingArea: { left: -1920, top: 0, width: 1920, height: 1140 },
      },
    ];

    const windows: HelperWindowEntry[] = [];
    const windowSnaps: Array<{ hwnd: number; manageAction: string }> = [];
    const batchPayloads: Array<Record<string, unknown>> = [];
    const spawnCalls: Array<{ cmd: string; args: readonly string[] }> = [];
    let nextHwnd = 200100;

    let wslSwitchedOut = false;
    const mockHelper = async (payload: Record<string, unknown>): Promise<Record<string, unknown>> => {
      if (payload.action === 'list_windows') {
        return { ok: true, windows, screens };
      }
      if (payload.action === 'window_manage') {
        windowSnaps.push({
          hwnd: Number(payload.hwnd),
          manageAction: String(payload.manageAction),
        });
        const win = windows.find((w) => w.hwnd === payload.hwnd) ?? windows[0];
        return { ok: true, window: win };
      }
      if (payload.action === 'batch') {
        batchPayloads.push(payload);
        const steps = Array.isArray(payload.steps) ? (payload.steps as Array<Record<string, unknown>>) : [];
        if (steps.some((s) => s.text === '/exit')) {
          wslSwitchedOut = true;
        }
        const win = windows.find((w) => w.hwnd === payload.hwnd) ?? windows[0];
        return { ok: true, focusRestored: payload.restoreFocus === true, window: win };
      }
      return { ok: true };
    };

    const server = new McpServer({ name: 'multi-acc-test', version: '1.0.0' });
    registerAgyCliTools(server, {
      config,
      execGuiHelper: mockHelper,
      execCli: async (_bin, args) => {
        if (args[0] === '--version') return { exitCode: 0, stdout: '1.5.20', stderr: '' };
        if (args[0] === 'models') {
          return { exitCode: 0, stdout: 'gemini-4-hydrogen-high\tGemini 4 Hydrogen (High)\n', stderr: '' };
        }
        return { exitCode: 0, stdout: '', stderr: '' };
      },
      findTerminalBin: async () => ({
        kind: 'wt',
        bin: 'C:\\Users\\TestUser\\AppData\\Local\\Microsoft\\WindowsApps\\wt.exe',
      }),
      findChildAgyPids: async () => (wslSwitchedOut ? [] : [88001]),
      killProcessTree: async () => {
        wslSwitchedOut = true;
      },
      spawnTerminal: (cmd, args) => {
        spawnCalls.push({ cmd, args: [...args] });
        const titleIdx = args.indexOf('--title');
        const title = titleIdx >= 0 ? args[titleIdx + 1]! : 'AGY-CLI-test';
        const hwnd = nextHwnd++;
        windows.push({
          hwnd,
          pid: 7000 + windows.length,
          processName: 'WindowsTerminal',
          title,
          monitorDevice: '\\\\.\\DISPLAY1',
        });
        return { pid: 7000 + windows.length, unref: () => {}, on: () => ({} as never) };
      },
    });

    const client = new Client({ name: 'multi-acc-client', version: '1.0.0' });
    const [ct, st] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(st), client.connect(ct)]);
    closers.push(async () => {
      await client.close();
      await server.close();
    });

    // Account 1 (primary native Windows) -> maximized
    const r1 = parseToolJson(
      (await client.callTool({
        name: 'agy_cli_launch_terminal',
        arguments: { account: 'primary', working_dir: proj1, wait_ms: 0 },
      })) as CallToolResult
    );
    expect(r1.launched).toBe(true);
    expect(r1.account).toBe('primary');
    expect(r1.backend).toBe('windows');
    expect(r1.snap).toBe('maximize');

    // Account 2 (WSL Ubuntu user agy2) -> auto-tiles primary to left, opens agy2 on right!
    const r2 = parseToolJson(
      (await client.callTool({
        name: 'agy_cli_launch_terminal',
        arguments: { account: 'agy2', working_dir: proj2, wait_ms: 0 },
      })) as CallToolResult
    );
    expect(r2.launched).toBe(true);
    expect(r2.account).toBe('agy2');
    expect(r2.backend).toBe('wsl');
    expect(r2.wsl_distro).toBe('Ubuntu');
    expect(r2.wsl_user).toBe('agy2');
    expect(r2.wsl_working_dir).toBe(windowsPathToWslPath(proj2));
    expect(r2.snap).toBe('right');
    expect(r2.hwnd).not.toBe(r1.hwnd);

    // Account 3 (WSL Ubuntu user agy3) -> square 3-window layout: top_left (primary), top_right (agy2), bottom_left (agy3)
    const r3 = parseToolJson(
      (await client.callTool({
        name: 'agy_cli_launch_terminal',
        arguments: { account: 'agy3', working_dir: proj3, wait_ms: 0 },
      })) as CallToolResult
    );
    expect(r3.launched).toBe(true);
    expect(r3.account).toBe('agy3');
    expect(r3.backend).toBe('wsl');
    expect(r3.wsl_user).toBe('agy3');
    expect(r3.snap).toBe('bottom_left');
    expect(r3.hwnd).not.toBe(r1.hwnd);
    expect(r3.hwnd).not.toBe(r2.hwnd);
    expect(spawnCalls).toHaveLength(3);

    expect(windowSnaps).toEqual([
      { hwnd: Number(r1.hwnd), manageAction: 'maximize' },
      { hwnd: Number(r1.hwnd), manageAction: 'snap_left' },
      { hwnd: Number(r2.hwnd), manageAction: 'snap_right' },
      { hwnd: Number(r1.hwnd), manageAction: 'snap_top_left' },
      { hwnd: Number(r2.hwnd), manageAction: 'snap_top_right' },
      { hwnd: Number(r3.hwnd), manageAction: 'snap_bottom_left' },
    ]);

    // Prompting agy2 targets ONLY agy2's hwnd and never touches primary/agy3
    const p2 = parseToolJson(
      (await client.callTool({
        name: 'agy_cli_prompt_terminal',
        arguments: { account: 'agy2', text: '/effort low' },
      })) as CallToolResult
    );
    expect(p2.hwnd).toBe(r2.hwnd);
    expect(p2.account).toBe('agy2');
    expect(batchPayloads.at(-1)?.hwnd).toBe(r2.hwnd);

    // Switching projects on agy2 restarts inside agy2's SAME window preserving WSL config!
    const r2Switch = parseToolJson(
      (await client.callTool({
        name: 'agy_cli_launch_terminal',
        arguments: { account: 'agy2', working_dir: proj2Next, wait_ms: 0 },
      })) as CallToolResult
    );
    expect(r2Switch.reused).toBe(true);
    expect(r2Switch.switch_strategy).toBe('restarted_in_same_window');
    expect(r2Switch.hwnd).toBe(r2.hwnd);
    expect(r2Switch.backend).toBe('wsl');
    expect(r2Switch.wsl_user).toBe('agy2');
    expect(spawnCalls).toHaveLength(3);

    // Switch launcher written for agy2 preserves WSL fields & /mnt/... paths
    const switchPs1 = await fsPromises.readFile(
      path.join(dataDir, 'cli-launchers', `${r2.session_id}-switch.ps1`),
      'utf8'
    );
    const nextPayloadJson = decodeBase64PayloadFromPs1(switchPs1);
    expect(nextPayloadJson.backend).toBe('wsl');
    expect(nextPayloadJson.wslUser).toBe('agy2');
    expect(nextPayloadJson.wslWorkingDir).toBe(windowsPathToWslPath(proj2Next));

    // Unlaunched account refuses to hijack another open account's terminal
    const errRes = (await client.callTool({
      name: 'agy_cli_prompt_terminal',
      arguments: { account: 'agy4', text: 'hello' },
    })) as CallToolResult;
    expect(errRes.isError).toBe(true);
  });

  it('isolates two OAuth clientIds over StreamableHTTP and persists account bindings', async () => {
    const rootDir = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'agy-oauth-clients-'));
    tempRoots.push(rootDir);
    const workspaceRoot = path.join(rootDir, 'workspace');
    const dirA = path.join(workspaceRoot, 'repo-a');
    const dirB = path.join(workspaceRoot, 'repo-b');
    const dataDir = path.join(rootDir, 'data');
    const auditLogDir = path.join(rootDir, 'logs');
    await Promise.all([
      fsPromises.mkdir(dirA, { recursive: true }),
      fsPromises.mkdir(dirB, { recursive: true }),
      fsPromises.mkdir(dataDir, { recursive: true }),
    ]);

    const config = loadConfig({
      ALLOWED_WORKSPACE_ROOT: workspaceRoot,
      DATA_DIR: dataDir,
      AUDIT_LOG_DIR: auditLogDir,
      AGY_BIN: 'C:\\mock\\agy.exe',
      AGY_ACCOUNT_PROFILES: 'primary=windows;agy2=wsl:Ubuntu:agy2',
      AGY_ENFORCE_CLIENT_ACLS: 'false',
      LOG_LEVEL: 'silent',
    });

    const windows: HelperWindowEntry[] = [];
    const batchHwnds: number[] = [];
    let nextHwnd = 300100;

    const sharedDeps = {
      config,
      execGuiHelper: async (payload: Record<string, unknown>) => {
        if (payload.action === 'list_windows') {
          return {
            ok: true,
            windows,
            screens: [{ index: 0, deviceName: '\\\\.\\DISPLAY1', primary: false }],
          };
        }
        if (payload.action === 'window_manage') {
          return { ok: true, window: windows.find((w) => w.hwnd === payload.hwnd) };
        }
        if (payload.action === 'batch') {
          batchHwnds.push(Number(payload.hwnd));
          return { ok: true, focusRestored: true, window: windows.find((w) => w.hwnd === payload.hwnd) };
        }
        return { ok: true };
      },
      execCli: async () => ({ exitCode: 0, stdout: '1.5.20', stderr: '' }),
      findTerminalBin: async () => ({ kind: 'powershell' as const, bin: 'powershell.exe' }),
      findChildAgyPids: async () => [99001],
      spawnTerminal: (_cmd: string, args: readonly string[]) => {
        const hwnd = nextHwnd++;
        const fileIdx = args.indexOf('-File');
        const titleHint = fileIdx >= 0 ? path.basename(args[fileIdx + 1]!, '.ps1') : `win-${hwnd}`;
        windows.push({ hwnd, pid: hwnd, processName: 'powershell', title: titleHint });
        return { pid: hwnd, unref: () => {}, on: () => ({} as never) };
      },
    };

    const app = express();
    app.use(express.json());
    const transports = new Map<string, StreamableHTTPServerTransport>();

    app.post('/mcp', async (req, res) => {
      const authHeader = req.headers.authorization ?? '';
      const clientId = authHeader === 'Bearer tok-google-2' ? 'agy_client_google_2' : 'agy_client_google_1';
      (req as express.Request & { auth?: unknown }).auth = {
        token: authHeader.replace(/^Bearer\s+/i, ''),
        clientId,
        scopes: ['mcp:tools'],
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
      };

      const sid = req.headers['mcp-session-id'] as string | undefined;
      if (sid && transports.has(sid)) {
        await transports.get(sid)!.handleRequest(req, res, req.body);
        return;
      }

      const mcpServer = new McpServer({ name: 'http-multi-test', version: '1.0.0' });
      registerAgyCliTools(mcpServer, sharedDeps);
      let transport!: StreamableHTTPServerTransport;
      transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: () => `sid-${Math.random().toString(36).slice(2, 10)}`,
        onsessioninitialized: (newSid) => {
          transports.set(newSid, transport);
        },
      });
      await mcpServer.connect(transport);
      await transport.handleRequest(req, res, req.body);
    });

    const httpServer = http.createServer(app);
    await new Promise<void>((resolve) => httpServer.listen(0, '127.0.0.1', resolve));
    const port = (httpServer.address() as { port: number }).port;
    const mcpUrl = new URL(`http://127.0.0.1:${port}/mcp`);

    const client1 = new Client({ name: 'google-account-1', version: '1.0.0' });
    const t1 = new StreamableHTTPClientTransport(mcpUrl, {
      requestInit: { headers: { Authorization: 'Bearer tok-google-1' } },
    });
    const client2 = new Client({ name: 'google-account-2', version: '1.0.0' });
    const t2 = new StreamableHTTPClientTransport(mcpUrl, {
      requestInit: { headers: { Authorization: 'Bearer tok-google-2' } },
    });

    await Promise.all([client1.connect(t1), client2.connect(t2)]);
    closers.push(async () => {
      await client1.close().catch(() => {});
      await client2.close().catch(() => {});
      await new Promise<void>((resolve) => httpServer.close(() => resolve()));
    });

    // Google Account 1 launches without specifying account -> isolated client slot on Windows
    const c1Launch = parseToolJson(
      (await client1.callTool({
        name: 'agy_cli_launch_terminal',
        arguments: { working_dir: dirA, wait_ms: 0 },
      })) as CallToolResult
    );
    expect(c1Launch.launched).toBe(true);
    expect(c1Launch.backend).toBe('windows');

    // Google Account 2 launches targeting account='agy2' -> persistently binds to WSL agy2!
    const c2Launch = parseToolJson(
      (await client2.callTool({
        name: 'agy_cli_launch_terminal',
        arguments: { account: 'agy2', working_dir: dirB, wait_ms: 0 },
      })) as CallToolResult
    );
    expect(c2Launch.launched).toBe(true);
    expect(c2Launch.account).toBe('agy2');
    expect(c2Launch.backend).toBe('wsl');
    expect(c2Launch.wsl_user).toBe('agy2');
    expect(c2Launch.hwnd).not.toBe(c1Launch.hwnd);

    // Subsequent prompt from Google Account 2 WITHOUT passing `account` still routes to agy2!
    const c2Prompt = parseToolJson(
      (await client2.callTool({
        name: 'agy_cli_prompt_terminal',
        arguments: { text: '/effort xhigh' },
      })) as CallToolResult
    );
    expect(c2Prompt.account).toBe('agy2');
    expect(c2Prompt.hwnd).toBe(c2Launch.hwnd);

    // Subsequent prompt from Google Account 1 WITHOUT passing `account` routes ONLY to Account 1's window!
    const c1Prompt = parseToolJson(
      (await client1.callTool({
        name: 'agy_cli_prompt_terminal',
        arguments: { text: 'git status' },
      })) as CallToolResult
    );
    expect(c1Prompt.hwnd).toBe(c1Launch.hwnd);
    expect(batchHwnds).toEqual([Number(c2Launch.hwnd), Number(c1Launch.hwnd)]);

    // Verify helper resolves saved client binding cleanly
    const savedBindings = JSON.parse(
      await fsPromises.readFile(path.join(dataDir, 'account-bindings.json'), 'utf8')
    );
    const resolved = resolveCallerAccountContext({
      args: {},
      extra: { authInfo: { clientId: 'agy_client_google_2' } },
      config,
      bindings: savedBindings,
    });
    expect(resolved.source).toBe('client_binding');
    expect(resolved.profile.account).toBe('agy2');
    expect(resolved.profile.backend).toBe('wsl');
    expect(resolved.profile.wslUser).toBe('agy2');
  });

  it('parses an 8-account pool, cooldown minutes, and detects quota errors in CLI log lines', () => {
    const eightProfileSpec =
      'primary=windows;' +
      ['agy2', 'agy3', 'agy4', 'agy5', 'agy6', 'agy7', 'agy8']
        .map((u) => `${u}=wsl:Ubuntu:${u}`)
        .join(';');
    const profiles = parseAgyAccountProfiles(eightProfileSpec, 'Ubuntu');
    expect(Object.keys(profiles)).toEqual([
      'primary',
      'agy2',
      'agy3',
      'agy4',
      'agy5',
      'agy6',
      'agy7',
      'agy8',
    ]);
    expect(profiles.primary).toEqual({ account: 'primary', backend: 'windows' });
    expect(profiles.agy8).toEqual({
      account: 'agy8',
      backend: 'wsl',
      wslDistro: 'Ubuntu',
      wslUser: 'agy8',
    });

    const cfg = loadConfig({
      AGY_ACCOUNT_PROFILES: eightProfileSpec,
      AGY_ACCOUNT_COOLDOWN_MINUTES: '420',
      LOG_LEVEL: 'silent',
    });
    expect(cfg.agyAccountCooldownMinutes).toBe(420);

    expect(detectSessionQuotaInLines(['Starting interactive session...', 'Tool Bash done'])).toEqual({
      detected: false,
    });

    const hit = detectSessionQuotaInLines([
      'Running build step...',
      'ERROR: {"error":{"code":429,"status":"RESOURCE_EXHAUSTED","message":"Quota exceeded for model"}}',
    ]);
    expect(hit.detected).toBe(true);
    expect(hit.reason).toBeTruthy();
  });

  it('coordinates 8-account exclusive leases, anti-hijacking, quota failover, and 0-RAM shutdown', async () => {
    const rootDir = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'agy-pool-8acc-'));
    tempRoots.push(rootDir);
    const workspaceRoot = path.join(rootDir, 'workspace');
    const dir1 = path.join(workspaceRoot, 'project-alpha');
    const dir2 = path.join(workspaceRoot, 'project-beta');
    const dataDir = path.join(rootDir, 'data');
    const auditLogDir = path.join(rootDir, 'logs');
    await Promise.all([
      fsPromises.mkdir(dir1, { recursive: true }),
      fsPromises.mkdir(dir2, { recursive: true }),
      fsPromises.mkdir(dataDir, { recursive: true }),
    ]);

    const eightAccountProfiles =
      'primary=windows;' +
      ['agy2', 'agy3', 'agy4', 'agy5', 'agy6', 'agy7', 'agy8']
        .map((u) => `${u}=wsl:Ubuntu:${u}`)
        .join(';');

    const config = loadConfig({
      ALLOWED_WORKSPACE_ROOT: workspaceRoot,
      DATA_DIR: dataDir,
      AUDIT_LOG_DIR: auditLogDir,
      AGY_BIN: 'C:\\mock\\agy.exe',
      AGY_ACCOUNT_PROFILES: eightAccountProfiles,
      AGY_ACCOUNT_COOLDOWN_MINUTES: '300',
      AGY_ALLOW_LOCAL_UNAUTHENTICATED: 'true',
      AGY_ENFORCE_CLIENT_ACLS: 'false',
      LOG_LEVEL: 'silent',
    });

    let windows: HelperWindowEntry[] = [];
    const closedHwnds: number[] = [];
    const killedPids: number[] = [];
    const batchHwnds: number[] = [];
    const spawnCalls: Array<{ title: string; hwnd: number; shellPid: number }> = [];
    let nextHwnd = 400100;
    let nextPid = 91000;

    const sharedDeps = {
      config,
      execGuiHelper: async (payload: Record<string, unknown>) => {
        if (payload.action === 'list_windows') {
          return {
            ok: true,
            windows: [...windows],
            screens: [{ index: 0, deviceName: '\\\\.\\DISPLAY1', primary: false }],
          };
        }
        if (payload.action === 'window_manage') {
          const hwnd = Number(payload.hwnd);
          if (payload.manageAction === 'close') {
            closedHwnds.push(hwnd);
            windows = windows.filter((w) => w.hwnd !== hwnd);
            return { ok: true, closed: true };
          }
          return { ok: true, window: windows.find((w) => w.hwnd === hwnd) };
        }
        if (payload.action === 'batch') {
          const hwnd = Number(payload.hwnd);
          batchHwnds.push(hwnd);
          return { ok: true, focusRestored: true, window: windows.find((w) => w.hwnd === hwnd) };
        }
        return { ok: true };
      },
      execCli: async () => ({ exitCode: 0, stdout: '1.5.20', stderr: '' }),
      findTerminalBin: async () => ({
        kind: 'wt' as const,
        bin: 'C:\\Users\\TestUser\\AppData\\Local\\Microsoft\\WindowsApps\\wt.exe',
      }),
      findChildAgyPids: async (shellPid: number) => [shellPid + 1000],
      killProcessTree: async (pid: number) => {
        killedPids.push(pid);
      },
      spawnTerminal: (_cmd: string, args: readonly string[]) => {
        const hwnd = nextHwnd++;
        const shellPid = nextPid++;
        const titleIdx = args.indexOf('--title');
        const title = titleIdx >= 0 ? args[titleIdx + 1]! : `AGY-CLI-${hwnd}`;
        const fileIdx = args.indexOf('-File');
        const ps1Path = fileIdx >= 0 ? args[fileIdx + 1]! : '';
        const sessionId = path.basename(ps1Path, '.ps1');
        // Write runtime state so retire/failover exercises process kill paths
        if (sessionId) {
          const runtimePath = path.join(dataDir, 'cli-sessions', `${sessionId}.runtime.json`);
          void fsPromises.writeFile(
            runtimePath,
            JSON.stringify({ sessionId, status: 'running', shellPid }, null, 2),
            'utf8'
          );
        }
        windows.push({
          hwnd,
          pid: shellPid,
          processName: 'WindowsTerminal',
          title,
          monitorDevice: '\\\\.\\DISPLAY1',
        });
        spawnCalls.push({ title, hwnd, shellPid });
        return { pid: shellPid, unref: () => {}, on: () => ({} as never) };
      },
    };

    const app = express();
    app.use(express.json());
    const transports = new Map<string, StreamableHTTPServerTransport>();

    app.post('/mcp', async (req, res) => {
      const authHeader = req.headers.authorization ?? '';
      const clientId =
        authHeader === 'Bearer tok-web-2' ? 'gemini_web_account_2' : 'gemini_web_account_1';
      (req as express.Request & { auth?: unknown }).auth = {
        token: authHeader.replace(/^Bearer\s+/i, ''),
        clientId,
        scopes: ['mcp:tools'],
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
      };

      const sid = req.headers['mcp-session-id'] as string | undefined;
      if (sid && transports.has(sid)) {
        await transports.get(sid)!.handleRequest(req, res, req.body);
        return;
      }

      const mcpServer = new McpServer({ name: 'pool-http-test', version: '1.0.0' });
      registerAgyCliTools(mcpServer, sharedDeps);
      let transport!: StreamableHTTPServerTransport;
      transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: () => `sid-${Math.random().toString(36).slice(2, 10)}`,
        onsessioninitialized: (newSid) => {
          transports.set(newSid, transport);
        },
      });
      await mcpServer.connect(transport);
      await transport.handleRequest(req, res, req.body);
    });

    const httpServer = http.createServer(app);
    await new Promise<void>((resolve) => httpServer.listen(0, '127.0.0.1', resolve));
    const port = (httpServer.address() as { port: number }).port;
    const mcpUrl = new URL(`http://127.0.0.1:${port}/mcp`);

    const client1 = new Client({ name: 'gemini-web-1', version: '1.0.0' });
    const t1 = new StreamableHTTPClientTransport(mcpUrl, {
      requestInit: { headers: { Authorization: 'Bearer tok-web-1' } },
    });
    const client2 = new Client({ name: 'gemini-web-2', version: '1.0.0' });
    const t2 = new StreamableHTTPClientTransport(mcpUrl, {
      requestInit: { headers: { Authorization: 'Bearer tok-web-2' } },
    });

    await Promise.all([client1.connect(t1), client2.connect(t2)]);
    closers.push(async () => {
      await client1.close().catch(() => {});
      await client2.close().catch(() => {});
      await new Promise<void>((resolve) => httpServer.close(() => resolve()));
    });

    // 1. Gemini Web #1 launches without account -> auto-claims `primary`, leaves agy2..agy8 stopped!
    const launch1 = parseToolJson(
      (await client1.callTool({
        name: 'agy_cli_launch_terminal',
        arguments: { working_dir: dir1, wait_ms: 0 },
      })) as CallToolResult
    );
    expect(launch1.launched).toBe(true);
    expect(launch1.account).toBe('primary');
    expect(launch1.account_binding_source).toBe('pool_auto');
    expect(spawnCalls).toHaveLength(1);

    // 2. Gemini Web #2 launches with account="auto" -> skips busy `primary`, auto-claims `agy2`!
    const launch2 = parseToolJson(
      (await client2.callTool({
        name: 'agy_cli_launch_terminal',
        arguments: { account: 'auto', working_dir: dir2, wait_ms: 0 },
      })) as CallToolResult
    );
    expect(launch2.launched).toBe(true);
    expect(launch2.account).toBe('agy2');
    expect(launch2.backend).toBe('wsl');
    expect(launch2.wsl_user).toBe('agy2');
    expect(spawnCalls).toHaveLength(2); // agy3..agy8 remain closed at 0 RAM!

    // 3. Cross-client anti-hijacking: client2 CANNOT prompt, launch/steal, or close client1's active `primary`
    const hijackPrompt = (await client2.callTool({
      name: 'agy_cli_prompt_terminal',
      arguments: { account: 'primary', text: 'rm -rf /' },
    })) as CallToolResult;
    expect(hijackPrompt.isError).toBe(true);

    const hijackLaunch = (await client2.callTool({
      name: 'agy_cli_launch_terminal',
      arguments: { account: 'primary', working_dir: dir2, wait_ms: 0 },
    })) as CallToolResult;
    expect(hijackLaunch.isError).toBe(true);

    const hijackClose = (await client2.callTool({
      name: 'agy_cli_pool',
      arguments: { action: 'close', account: 'primary' },
    })) as CallToolResult;
    expect(hijackClose.isError).toBe(true);

    // shutdown_others from client2 preserves client1's active `primary`
    const shutOthers2 = parseToolJson(
      (await client2.callTool({
        name: 'agy_cli_pool',
        arguments: { action: 'shutdown_others' },
      })) as CallToolResult
    );
    expect(shutOthers2.kept_account).toBe('agy2');
    expect(shutOthers2.closed_accounts).toEqual([]);
    expect(shutOthers2.skipped_leased_to_other_clients).toEqual([
      { account: 'primary', owner_client_id: 'gemini_web_account_1' },
    ]);

    // 4. Simulate quota limit reached in client1's log -> status & prompt detect it automatically
    await fsPromises.writeFile(
      String(launch1.log_file),
      'Assistant ready\nERROR: RESOURCE_EXHAUSTED: You have reached your quota limit\n',
      'utf8'
    );

    const statusBefore = parseToolJson(
      (await client1.callTool({
        name: 'agy_cli_pool',
        arguments: { action: 'status' },
      })) as CallToolResult
    );
    const primaryStatus = (statusBefore.accounts as Array<Record<string, unknown>>).find(
      (a) => a.account === 'primary'
    );
    expect(primaryStatus?.quota_detected_in_log).toBe(true);
    expect((statusBefore.counts as Record<string, number>).active).toBe(2);
    expect((statusBefore.counts as Record<string, number>).idle_stopped).toBe(6);

    const promptWarn = parseToolJson(
      (await client1.callTool({
        name: 'agy_cli_prompt_terminal',
        arguments: { text: 'retry' },
      })) as CallToolResult
    );
    expect((promptWarn.quota_warning as Record<string, unknown>)?.detected).toBe(true);

    // 5. Automatic failover on client1: closes & kills `primary`, skips leased `agy2`, launches `agy3` in `dir1`!
    const failRes = parseToolJson(
      (await client1.callTool({
        name: 'agy_cli_pool',
        arguments: { action: 'failover', wait_ms: 0 },
      })) as CallToolResult
    );
    expect(failRes.launched).toBe(true);
    expect(failRes.failed_over_from).toBe('primary');
    expect(failRes.account).toBe('agy3');
    expect(failRes.backend).toBe('wsl');
    expect(failRes.wsl_user).toBe('agy3');
    expect(failRes.working_dir).toBe(dir1);
    expect(closedHwnds).toContain(Number(launch1.hwnd));
    expect(killedPids.length).toBeGreaterThanOrEqual(2); // child agy pid + shellPid
    expect(spawnCalls).toHaveLength(3);

    // Client1's subsequent prompt without explicit account automatically routes to `agy3`!
    const promptAfterFailover = parseToolJson(
      (await client1.callTool({
        name: 'agy_cli_prompt_terminal',
        arguments: { text: 'continue refactor' },
      })) as CallToolResult
    );
    expect(promptAfterFailover.account).toBe('agy3');
    expect(promptAfterFailover.hwnd).toBe(failRes.hwnd);

    // Trying to launch exhausted `primary` directly is rejected while in cooldown
    const retryExhausted = (await client1.callTool({
      name: 'agy_cli_launch_terminal',
      arguments: { account: 'primary', working_dir: dir1, wait_ms: 0 },
    })) as CallToolResult;
    expect(retryExhausted.isError).toBe(true);

    // Marking `primary` available restores it cleanly to idle_stopped (0 RAM)
    const markedAvail = parseToolJson(
      (await client1.callTool({
        name: 'agy_cli_pool',
        arguments: { action: 'mark_available', account: 'primary' },
      })) as CallToolResult
    );
    expect((markedAvail.pool_entry as Record<string, unknown>).status).toBe('available');

    // agy_cli_launch_terminal(failover: true) from client1 skips `primary`? Wait: primary is now available & free -> or opens first free un-leased account (`primary`)!
    // Mark `primary` exhausted again so failover picks `agy4` cleanly
    await client1.callTool({
      name: 'agy_cli_pool',
      arguments: { action: 'mark_exhausted', account: 'primary', reason: 'test_cooldown' },
    });
    const failRes2 = parseToolJson(
      (await client1.callTool({
        name: 'agy_cli_launch_terminal',
        arguments: { failover: true, working_dir: dir1, wait_ms: 0 },
      })) as CallToolResult
    );
    expect(failRes2.failed_over_from).toBe('agy3');
    expect(failRes2.account).toBe('agy4');
    expect(closedHwnds).toContain(Number(failRes.hwnd));

    // Close `agy4` explicitly -> frees RAM (`idle_stopped`), while `agy2` stays untouched!
    const close4 = parseToolJson(
      (await client1.callTool({
        name: 'agy_cli_pool',
        arguments: { action: 'close', account: 'agy4' },
      })) as CallToolResult
    );
    expect(close4.ram_freed).toBe(true);
    expect(closedHwnds).toContain(Number(failRes2.hwnd));
    expect((close4.pool_summary as Record<string, Record<string, number>>).counts.active).toBe(1); // Only client2's agy2 remains open!
  });

  it('extracts signed-in email from CLI logs and flags duplicate emails across pool slots', async () => {
    expect(
      extractAuthEmailFromLines([
        'I1204 19:36:10.763674 server_oauth.go:221] applyAuthResult: email=pro1@example.com, authMethod=consumer, quotaProject=',
      ])
    ).toBe('pro1@example.com');
    expect(
      extractAuthEmailFromLines([
        'I1204 19:36:10.763679 server_oauth.go:226] OAuth: authenticated successfully as pro2@example.com',
      ])
    ).toBe('pro2@example.com');
    expect(extractAuthEmailFromLines(['You are not logged into Antigravity.'])).toBeUndefined();

    const rootDir = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'agy-email-pool-'));
    tempRoots.push(rootDir);
    const workspaceRoot = path.join(rootDir, 'workspace');
    const dataDir = path.join(rootDir, 'data');
    const auditLogDir = path.join(rootDir, 'logs');
    await Promise.all([
      fsPromises.mkdir(workspaceRoot, { recursive: true }),
      fsPromises.mkdir(dataDir, { recursive: true }),
    ]);

    const config = loadConfig({
      ALLOWED_WORKSPACE_ROOT: workspaceRoot,
      DATA_DIR: dataDir,
      AUDIT_LOG_DIR: auditLogDir,
      AGY_BIN: 'C:\\mock\\agy.exe',
      AGY_ACCOUNT_PROFILES: 'primary=windows;agy2=wsl:Ubuntu:agy2',
      AGY_ALLOW_LOCAL_UNAUTHENTICATED: 'true',
      LOG_LEVEL: 'silent',
    });

    const windows: HelperWindowEntry[] = [];
    let nextHwnd = 500100;
    const server = new McpServer({ name: 'email-pool-test', version: '1.0.0' });
    registerAgyCliTools(server, {
      config,
      execGuiHelper: async (payload) => {
        if (payload.action === 'list_windows') {
          return { ok: true, windows, screens: [{ index: 0, deviceName: '\\\\.\\DISPLAY1', primary: false }] };
        }
        return { ok: true, window: windows[0] };
      },
      execCli: async () => ({ exitCode: 0, stdout: '1.5.20', stderr: '' }),
      findTerminalBin: async () => ({ kind: 'wt', bin: 'wt.exe' }),
      findChildAgyPids: async () => [],
      spawnTerminal: (_cmd, args) => {
        const hwnd = nextHwnd++;
        const titleIdx = args.indexOf('--title');
        const title = titleIdx >= 0 ? args[titleIdx + 1]! : `AGY-CLI-${hwnd}`;
        windows.push({ hwnd, pid: hwnd, processName: 'WindowsTerminal', title });
        return { pid: hwnd, unref: () => {}, on: () => ({} as never) };
      },
    });

    const client = new Client({ name: 'email-client', version: '1.0.0' });
    const [ct, st] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(st), client.connect(ct)]);
    closers.push(async () => {
      await client.close();
      await server.close();
    });

    const l1 = parseToolJson(
      (await client.callTool({
        name: 'agy_cli_launch_terminal',
        arguments: { account: 'primary', working_dir: workspaceRoot, wait_ms: 0 },
      })) as CallToolResult
    );
    const l2 = parseToolJson(
      (await client.callTool({
        name: 'agy_cli_launch_terminal',
        arguments: { account: 'agy2', working_dir: workspaceRoot, wait_ms: 0 },
      })) as CallToolResult
    );

    await fsPromises.writeFile(
      String(l1.log_file),
      'server_oauth.go:221] applyAuthResult: email=same.user@example.com, authMethod=consumer\n',
      'utf8'
    );
    await fsPromises.writeFile(
      String(l2.log_file),
      'server_oauth.go:226] OAuth: authenticated successfully as same.user@example.com\n',
      'utf8'
    );

    const status = parseToolJson(
      (await client.callTool({
        name: 'agy_cli_pool',
        arguments: { action: 'status' },
      })) as CallToolResult
    );
    const accs = status.accounts as Array<Record<string, unknown>>;
    expect(accs.find((a) => a.account === 'primary')?.auth_email).toBe('same.user@example.com');
    expect(accs.find((a) => a.account === 'agy2')?.auth_email).toBe('same.user@example.com');
    expect(status.duplicate_email_warnings).toEqual([
      { email: 'same.user@example.com', accounts: ['primary', 'agy2'] },
    ]);
  });

  it('pre-seeds trustedWorkspaces before Windows launch and tiles 4th quadrant + 5th maximize on top', async () => {
    const rootDir = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'agy-trust-tile5-'));
    tempRoots.push(rootDir);
    const workspaceRoot = path.join(rootDir, 'workspace');
    const projMain = path.join(workspaceRoot, 'proj-main');
    const projExtra = path.join(workspaceRoot, 'proj-extra');
    const geminiHome = path.join(rootDir, 'gemini-home');
    const dataDir = path.join(rootDir, 'data');
    const auditLogDir = path.join(rootDir, 'logs');
    await Promise.all([
      fsPromises.mkdir(projMain, { recursive: true }),
      fsPromises.mkdir(projExtra, { recursive: true }),
      fsPromises.mkdir(dataDir, { recursive: true }),
    ]);

    // Pre-existing settings.json preserves custom keys while idempotently appending trustedWorkspaces
    const settingsPath = path.join(geminiHome, 'antigravity-cli', 'settings.json');
    await fsPromises.mkdir(path.dirname(settingsPath), { recursive: true });
    await fsPromises.writeFile(
      settingsPath,
      JSON.stringify({ theme: 'dark', trustedWorkspaces: ['D:\\Existing'] }, null, 2),
      'utf8'
    );
    const firstAdded = await ensureWindowsTrustedWorkspaces(geminiHome, [projMain, projExtra], dataDir);
    expect(firstAdded.length).toBe(2);
    const secondAdded = await ensureWindowsTrustedWorkspaces(geminiHome, [projMain], dataDir);
    expect(secondAdded).toEqual([]);
    const savedSettings = JSON.parse(await fsPromises.readFile(settingsPath, 'utf8')) as {
      theme?: string;
      trustedWorkspaces?: string[];
    };
    expect(savedSettings.theme).toBe('dark');
    expect(savedSettings.trustedWorkspaces).toEqual([
      'D:\\Existing',
      path.win32.normalize(projMain),
      path.win32.normalize(projExtra),
    ]);

    const config = loadConfig({
      ALLOWED_WORKSPACE_ROOT: workspaceRoot,
      GEMINI_HOME_DIR: geminiHome,
      DATA_DIR: dataDir,
      AUDIT_LOG_DIR: auditLogDir,
      AGY_BIN: 'C:\\mock\\agy.exe',
      AGY_ACCOUNT_PROFILES:
        'primary=windows;agy2=wsl:Ubuntu:agy2;agy3=wsl:Ubuntu:agy3;agy4=wsl:Ubuntu:agy4;agy5=wsl:Ubuntu:agy5',
      AGY_ALLOW_LOCAL_UNAUTHENTICATED: 'true',
      LOG_LEVEL: 'silent',
    });

    const windows: HelperWindowEntry[] = [];
    const snapHistory: Array<{ hwnd: number; manageAction: string }> = [];
    let nextHwnd = 600100;
    const server = new McpServer({ name: 'tile5-test', version: '1.0.0' });
    registerAgyCliTools(server, {
      config,
      execGuiHelper: async (payload) => {
        if (payload.action === 'list_windows') {
          return {
            ok: true,
            windows,
            screens: [{ index: 1, deviceName: '\\\\.\\DISPLAY1', primary: false }],
          };
        }
        if (payload.action === 'window_manage') {
          snapHistory.push({ hwnd: Number(payload.hwnd), manageAction: String(payload.manageAction) });
          return { ok: true, window: windows.find((w) => w.hwnd === Number(payload.hwnd)) };
        }
        return { ok: true };
      },
      execCli: async () => ({ exitCode: 0, stdout: '1.5.20', stderr: '' }),
      findTerminalBin: async () => ({ kind: 'wt', bin: 'wt.exe' }),
      findChildAgyPids: async () => [],
      spawnTerminal: (_cmd, args) => {
        const hwnd = nextHwnd++;
        const titleIdx = args.indexOf('--title');
        const title = titleIdx >= 0 ? args[titleIdx + 1]! : `AGY-CLI-${hwnd}`;
        windows.push({ hwnd, pid: hwnd, processName: 'WindowsTerminal', title });
        return { pid: hwnd, unref: () => {}, on: () => ({} as never) };
      },
    });

    const client = new Client({ name: 'tile5-client', version: '1.0.0' });
    const [ct, st] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(st), client.connect(ct)]);
    closers.push(async () => {
      await client.close();
      await server.close();
    });

    const launches: Array<Record<string, unknown>> = [];
    for (const acc of ['primary', 'agy2', 'agy3', 'agy4', 'agy5']) {
      launches.push(
        parseToolJson(
          (await client.callTool({
            name: 'agy_cli_launch_terminal',
            arguments: { account: acc, working_dir: projMain, wait_ms: 0 },
          })) as CallToolResult
        )
      );
    }

    expect(launches[0]!.snap).toBe('maximize');
    expect(launches[1]!.snap).toBe('right');
    expect(launches[2]!.snap).toBe('bottom_left');
    expect(launches[3]!.snap).toBe('bottom_right');
    // 5th window opens maximized on top while slots 1-4 remain tiled in quadrants
    expect(launches[4]!.snap).toBe('maximize');
    expect(snapHistory.slice(-1)).toEqual([
      { hwnd: Number(launches[4]!.hwnd), manageAction: 'maximize' },
    ]);

    // Launching Windows account also wrote `projExtra` into settings.json automatically
    await client.callTool({
      name: 'agy_cli_launch_terminal',
      arguments: { account: 'primary', working_dir: projExtra, wait_ms: 0 },
    });
    const afterSettings = JSON.parse(await fsPromises.readFile(settingsPath, 'utf8')) as {
      trustedWorkspaces?: string[];
    };
    expect(afterSettings.trustedWorkspaces).toContain(path.win32.normalize(projExtra));
  });

  it('enforces strict visible mode, Main Admin vs folder-restricted Gemini clients, --sandbox containment, and full exchange logs', async () => {
    const rootDir = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'agy-acl-logs-'));
    tempRoots.push(rootDir);
    const workspaceRoot = path.join(rootDir, 'workspaces');
    const dirA = path.join(workspaceRoot, 'project-a');
    const dirB = path.join(workspaceRoot, 'project-b');
    const geminiHome = path.join(rootDir, 'gemini-home');
    const dataDir = path.join(rootDir, 'data');
    const auditLogDir = path.join(rootDir, 'logs');
    await Promise.all([
      fsPromises.mkdir(dirA, { recursive: true }),
      fsPromises.mkdir(dirB, { recursive: true }),
      fsPromises.mkdir(dataDir, { recursive: true }),
      fsPromises.mkdir(geminiHome, { recursive: true }),
    ]);

    const config = loadConfig({
      ALLOWED_WORKSPACE_ROOT: workspaceRoot,
      GEMINI_HOME_DIR: geminiHome,
      DATA_DIR: dataDir,
      AUDIT_LOG_DIR: auditLogDir,
      AGY_BIN: 'C:\\mock\\agy.exe',
      AGY_ACCOUNT_PROFILES: 'primary=windows;agy2=wsl:Ubuntu:agy2;agy3=wsl:Ubuntu:agy3',
      AGY_STRICT_VISIBLE_MODE: 'true',
      AGY_ENFORCE_CLIENT_ACLS: 'true',
      AGY_ADMIN_CLIENT_IDS: 'gemini_main_admin',
      LOG_LEVEL: 'silent',
    });

    const jobManager = new JobManager({ config });
    const windows: HelperWindowEntry[] = [];
    let nextHwnd = 700100;
    let nextPid = 81000;

    const app = express();
    app.use(express.json());
    const transports = new Map<string, StreamableHTTPServerTransport>();

    app.post('/mcp', async (req, res) => {
      const auth = String(req.headers.authorization ?? '');
      const clientId =
        auth === 'Bearer tok-admin'
          ? 'gemini_main_admin'
          : auth === 'Bearer tok-worker-a'
            ? 'gemini_restricted_a'
            : 'gemini_unassigned';
      (req as express.Request & { auth?: unknown }).auth = {
        token: auth.replace(/^Bearer\s+/i, ''),
        clientId,
        scopes: ['mcp:tools'],
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
      };

      const sid = req.headers['mcp-session-id'] as string | undefined;
      if (sid && transports.has(sid)) {
        await transports.get(sid)!.handleRequest(req, res, req.body);
        return;
      }

      const mcpServer = createAgyMcpServer({
        config,
        jobManager,
        agyCliDeps: {
          execGuiHelper: async (payload) => {
            if (payload.action === 'list_windows') {
              return {
                ok: true,
                windows: [...windows],
                screens: [{ index: 1, deviceName: '\\\\.\\DISPLAY1', primary: false }],
              };
            }
            if (payload.action === 'window_manage') {
              return { ok: true, window: windows.find((w) => w.hwnd === Number(payload.hwnd)) };
            }
            if (payload.action === 'batch') {
              return {
                ok: true,
                focusRestored: true,
                window: windows.find((w) => w.hwnd === Number(payload.hwnd)) ?? windows[0],
              };
            }
            return { ok: true };
          },
          execCli: async () => ({ exitCode: 0, stdout: '1.5.20', stderr: '' }),
          findTerminalBin: async () => ({ kind: 'wt', bin: 'wt.exe' }),
          findChildAgyPids: async (shellPid) => [shellPid + 100],
          spawnTerminal: (_cmd, args) => {
            const hwnd = nextHwnd++;
            const shellPid = nextPid++;
            const titleIdx = args.indexOf('--title');
            const title = titleIdx >= 0 ? args[titleIdx + 1]! : `AGY-CLI-${hwnd}`;
            windows.push({ hwnd, pid: shellPid, processName: 'WindowsTerminal', title });
            return { pid: shellPid, unref: () => {}, on: () => ({} as never) };
          },
        },
      });

      let transport!: StreamableHTTPServerTransport;
      transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: () => `sid-${Math.random().toString(36).slice(2, 10)}`,
        onsessioninitialized: (newSid) => {
          transports.set(newSid, transport);
        },
      });
      await mcpServer.connect(transport);
      await transport.handleRequest(req, res, req.body);
    });

    const httpServer = http.createServer(app);
    await new Promise<void>((resolve) => httpServer.listen(0, '127.0.0.1', resolve));
    const port = (httpServer.address() as { port: number }).port;
    const mcpUrl = new URL(`http://127.0.0.1:${port}/mcp`);

    const makeClient = async (name: string, token: string): Promise<Client> => {
      const c = new Client({ name, version: '1.0.0' });
      const t = new StreamableHTTPClientTransport(mcpUrl, {
        requestInit: { headers: { Authorization: `Bearer ${token}` } },
      });
      await c.connect(t);
      return c;
    };

    const [adminClient, workerAClient, unassignedClient] = await Promise.all([
      makeClient('main-admin', 'tok-admin'),
      makeClient('worker-a', 'tok-worker-a'),
      makeClient('unassigned', 'tok-unassigned'),
    ]);
    closers.push(async () => {
      await Promise.allSettled([adminClient.close(), workerAClient.close(), unassignedClient.close()]);
      await new Promise<void>((resolve) => httpServer.close(() => resolve()));
    });

    // 1. Unassigned client cannot launch anywhere until Main Admin assigns folders
    const whoUnassigned = parseToolJson(
      (await unassignedClient.callTool({
        name: 'agy_cli_access_control',
        arguments: { action: 'who_am_i' },
      })) as CallToolResult
    );
    expect((whoUnassigned.caller_access as Record<string, unknown>).role).toBe('restricted');
    expect((whoUnassigned.caller_access as Record<string, unknown>).allowedFolders).toEqual([]);

    const deniedUnassignedLaunch = (await unassignedClient.callTool({
      name: 'agy_cli_launch_terminal',
      arguments: { working_dir: dirA, wait_ms: 0 },
    })) as CallToolResult;
    expect(deniedUnassignedLaunch.isError).toBe(true);

    // 2. Main Admin assigns `dirA` + slot `agy2` to `gemini_restricted_a`
    const assignRes = parseToolJson(
      (await adminClient.callTool({
        name: 'agy_cli_access_control',
        arguments: {
          action: 'assign_folders',
          client_id: 'gemini_restricted_a',
          label: 'Work Gemini',
          allowed_folders: [dirA],
          assigned_account: 'agy2',
        },
      })) as CallToolResult
    );
    expect((assignRes.client as Record<string, unknown>).role).toBe('restricted');
    expect((assignRes.client as Record<string, unknown>).allowedFolders).toEqual([dirA]);
    expect((assignRes.client as Record<string, unknown>).assignedAccount).toBe('agy2');

    // 3. Restricted client launches visibly in `dirA`: forced `--sandbox`, `skip_permissions: false`, pinned to `agy2`
    const workerLaunch = parseToolJson(
      (await workerAClient.callTool({
        name: 'agy_cli_launch_terminal',
        arguments: {
          working_dir: dirA,
          sandbox: false,
          skip_permissions: true,
          wait_ms: 0,
        },
      })) as CallToolResult
    );
    expect(workerLaunch.launched).toBe(true);
    expect(workerLaunch.account).toBe('agy2');
    expect(workerLaunch.sandbox).toBe(true);
    expect(workerLaunch.skip_permissions).toBe(false);

    const workerPrompt = parseToolJson(
      (await workerAClient.callTool({
        name: 'agy_cli_prompt_terminal',
        arguments: { text: 'build the app' },
      })) as CallToolResult
    );
    expect(workerPrompt.sent).toBe(true);
    expect(workerPrompt.account).toBe('agy2');

    // Restricted client is blocked from `dirB` and `list_projects` hides `dirB`
    const blockedDirB = (await workerAClient.callTool({
      name: 'agy_cli_launch_terminal',
      arguments: { working_dir: dirB, wait_ms: 0 },
    })) as CallToolResult;
    expect(blockedDirB.isError).toBe(true);

    const workerProjects = parseToolJson(
      (await workerAClient.callTool({
        name: 'list_projects',
        arguments: {},
      })) as CallToolResult
    );
    const listedPaths = ((workerProjects.projects as Array<Record<string, unknown>>) ?? []).map(
      (p) => p.path
    );
    expect(listedPaths).toEqual([dirA]);

    // Restricted client is blocked from OS/GUI/headless/admin tools and takeover
    for (const [toolName, toolArgs] of [
      ['win_shell_exec', { command: 'whoami' }],
      ['agy_gui_list_windows', {}],
      ['start_agent_task', { working_dir: dirA, prompt: 'hidden' }],
      ['agy_cli_pool', { action: 'reset_all' }],
      ['agy_cli_access_control', { action: 'assign_folders', client_id: 'x', allowed_folders: [dirA] }],
      ['agy_cli_prompt_terminal', { text: 'hijack', force_takeover: true }],
    ] as const) {
      const denied = (await workerAClient.callTool({
        name: toolName,
        arguments: { ...toolArgs },
      })) as CallToolResult;
      expect(denied.isError, `Expected ${toolName} to be denied for restricted client`).toBe(true);
    }

    // 4. Even Main Admin cannot invoke hidden headless `start_agent_task` while AGY_STRICT_VISIBLE_MODE=true
    const deniedHeadlessAdmin = (await adminClient.callTool({
      name: 'start_agent_task',
      arguments: { working_dir: dirB, prompt: 'shadow process' },
    })) as CallToolResult;
    expect(deniedHeadlessAdmin.isError).toBe(true);

    // 5. Main Admin inspects full audit + message exchange logs
    const logsRes = parseToolJson(
      (await adminClient.callTool({
        name: 'agy_cli_access_control',
        arguments: { action: 'logs', log_type: 'both', limit: 100 },
      })) as CallToolResult
    );
    const auditEntries = ((logsRes.audit as Record<string, unknown>).entries ?? []) as Array<
      Record<string, unknown>
    >;
    const exchangeEntries = ((logsRes.exchanges as Record<string, unknown>).entries ?? []) as Array<
      Record<string, unknown>
    >;

    expect(
      auditEntries.some(
        (e) =>
          e.tool === 'agy_cli_prompt_terminal' &&
          e.clientId === 'gemini_restricted_a' &&
          e.clientLabel === 'Work Gemini' &&
          e.account === 'agy2' &&
          e.status === 'ok'
      )
    ).toBe(true);
    expect(
      auditEntries.some(
        (e) => e.tool === 'win_shell_exec' && e.clientId === 'gemini_restricted_a' && e.status === 'blocked'
      )
    ).toBe(true);

    expect(
      exchangeEntries.some(
        (e) =>
          e.direction === 'gemini_to_cli' &&
          e.clientId === 'gemini_restricted_a' &&
          e.account === 'agy2' &&
          e.message === 'build the app' &&
          typeof e.hwnd === 'number'
      )
    ).toBe(true);
    expect(
      exchangeEntries.some((e) => e.direction === 'tool_blocked' && e.clientId === 'gemini_restricted_a')
    ).toBe(true);
    expect(
      exchangeEntries.some((e) => e.direction === 'access_control' && e.action === 'assign_folders')
    ).toBe(true);
  });

  it('supports multiple parallel Gemini Web chats under the same Google account AND multiple tiled windows on the same CLI account across different projects or conversations', async () => {
    const rootDir = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'agy-same-acct-chats-'));
    tempRoots.push(rootDir);
    const workspaceRoot = path.join(rootDir, 'workspaces');
    const comp1 = path.join(workspaceRoot, 'research-proj-1');
    const comp2 = path.join(workspaceRoot, 'research-proj-2');
    const appCoreDir = path.join(workspaceRoot, 'app-core');
    const geminiHome = path.join(rootDir, 'gemini-home');
    const dataDir = path.join(rootDir, 'data');
    const auditLogDir = path.join(rootDir, 'logs');
    await Promise.all([
      fsPromises.mkdir(comp1, { recursive: true }),
      fsPromises.mkdir(comp2, { recursive: true }),
      fsPromises.mkdir(appCoreDir, { recursive: true }),
      fsPromises.mkdir(dataDir, { recursive: true }),
      fsPromises.mkdir(geminiHome, { recursive: true }),
    ]);

    const config = loadConfig({
      ALLOWED_WORKSPACE_ROOT: workspaceRoot,
      GEMINI_HOME_DIR: geminiHome,
      DATA_DIR: dataDir,
      AUDIT_LOG_DIR: auditLogDir,
      AGY_BIN: 'C:\\mock\\agy.exe',
      AGY_ACCOUNT_PROFILES: 'primary=windows;agy2=wsl:Ubuntu:agy2;agy3=wsl:Ubuntu:agy3',
      AGY_ENFORCE_CLIENT_ACLS: 'false',
      LOG_LEVEL: 'silent',
    });

    const jobManager = new JobManager({ config });
    let windows: HelperWindowEntry[] = [];
    const batchPayloads: Array<Record<string, unknown>> = [];
    const closedHwnds: number[] = [];
    let nextHwnd = 800100;
    let nextPid = 92000;

    const app = express();
    app.use(express.json());
    const transports = new Map<string, StreamableHTTPServerTransport>();

    app.post('/mcp', async (req, res) => {
      // ALL chats authenticate as the EXACT SAME Google Gemini Web account!
      (req as express.Request & { auth?: unknown }).auth = {
        token: 'tok-same-google',
        clientId: 'same_google_account',
        scopes: ['mcp:tools'],
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
      };

      const sid = req.headers['mcp-session-id'] as string | undefined;
      if (sid && transports.has(sid)) {
        await transports.get(sid)!.handleRequest(req, res, req.body);
        return;
      }

      const mcpServer = createAgyMcpServer({
        config,
        jobManager,
        agyCliDeps: {
          execGuiHelper: async (payload) => {
            if (payload.action === 'list_windows') {
              return {
                ok: true,
                windows: [...windows],
                screens: [{ index: 1, deviceName: '\\\\.\\DISPLAY1', primary: false }],
              };
            }
            if (payload.action === 'window_manage') {
              const hwnd = Number(payload.hwnd);
              if (payload.manageAction === 'close') {
                closedHwnds.push(hwnd);
                windows = windows.filter((w) => w.hwnd !== hwnd);
                return { ok: true, closed: true };
              }
              return { ok: true, window: windows.find((w) => w.hwnd === hwnd) };
            }
            if (payload.action === 'batch') {
              batchPayloads.push(payload);
              return {
                ok: true,
                focusRestored: true,
                window: windows.find((w) => w.hwnd === Number(payload.hwnd)),
              };
            }
            return { ok: true };
          },
          execCli: async () => ({ exitCode: 0, stdout: '1.5.20', stderr: '' }),
          findTerminalBin: async () => ({ kind: 'wt', bin: 'wt.exe' }),
          findChildAgyPids: async () => [],
          killProcessTree: async () => {},
          spawnTerminal: (_cmd, args) => {
            const hwnd = nextHwnd++;
            const pid = nextPid++;
            const titleIdx = args.indexOf('--title');
            const title = titleIdx >= 0 ? args[titleIdx + 1]! : `AGY-CLI-${hwnd}`;
            windows.push({ hwnd, pid, processName: 'WindowsTerminal', title });
            return { pid, unref: () => {}, on: () => ({} as never) };
          },
        },
      });

      let transport!: StreamableHTTPServerTransport;
      transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: () => `chat-mcp-${Math.random().toString(36).slice(2, 10)}`,
        onsessioninitialized: (newSid) => {
          transports.set(newSid, transport);
        },
      });
      await mcpServer.connect(transport);
      await transport.handleRequest(req, res, req.body);
    });

    const httpServer = http.createServer(app);
    await new Promise<void>((resolve) => httpServer.listen(0, '127.0.0.1', resolve));
    const port = (httpServer.address() as { port: number }).port;
    const mcpUrl = new URL(`http://127.0.0.1:${port}/mcp`);

    const openSameGoogleChat = async (name: string): Promise<Client> => {
      const c = new Client({ name, version: '1.0.0' });
      const t = new StreamableHTTPClientTransport(mcpUrl, {
        requestInit: { headers: { Authorization: 'Bearer tok-same-google' } },
      });
      await c.connect(t);
      return c;
    };

    const [chat1, chat2, chat3, chat4] = await Promise.all([
      openSameGoogleChat('gemini-chat-1'),
      openSameGoogleChat('gemini-chat-2'),
      openSameGoogleChat('gemini-chat-3'),
      openSameGoogleChat('gemini-chat-4'),
    ]);
    closers.push(async () => {
      await Promise.allSettled([chat1.close(), chat2.close(), chat3.close(), chat4.close()]);
      await new Promise<void>((resolve) => httpServer.close(() => resolve()));
    });

    // Case 1: Chat 1 launches (no account) -> gets `primary`; Chat 2 (SAME Google account) gets `agy2` in parallel!
    const l1 = parseToolJson(
      (await chat1.callTool({
        name: 'agy_cli_launch_terminal',
        arguments: { working_dir: comp1, wait_ms: 0 },
      })) as CallToolResult
    );
    expect(l1.launched).toBe(true);
    expect(l1.account).toBe('primary');
    expect(l1.snap).toBe('maximize');

    const l2 = parseToolJson(
      (await chat2.callTool({
        name: 'agy_cli_launch_terminal',
        arguments: { working_dir: comp2, wait_ms: 0 },
      })) as CallToolResult
    );
    expect(l2.launched).toBe(true);
    expect(l2.account).toBe('agy2');
    expect(l2.hwnd).not.toBe(l1.hwnd);
    expect(l2.snap).toBe('right');

    // Case 2: Chat 3 (SAME Google account) opens a 2nd window on the SAME `primary` account in a DIFFERENT project (`appCoreDir`)!
    const l3 = parseToolJson(
      (await chat3.callTool({
        name: 'agy_cli_launch_terminal',
        arguments: { account: 'primary', working_dir: appCoreDir, wait_ms: 0 },
      })) as CallToolResult
    );
    expect(l3.launched).toBe(true);
    expect(l3.account).toBe('primary');
    expect(l3.session_id).not.toBe(l1.session_id);
    expect(l3.hwnd).not.toBe(l1.hwnd);
    expect(l3.hwnd).not.toBe(l2.hwnd);
    expect(l3.snap).toBe('bottom_left');

    // Case 3: Chat 4 opens SAME `primary` account AND SAME `comp1` folder for a DIFFERENT conversation!
    const l4 = parseToolJson(
      (await chat4.callTool({
        name: 'agy_cli_launch_terminal',
        arguments: {
          account: 'primary',
          working_dir: comp1,
          conversation_id: 'conv-ensemble-check',
          wait_ms: 0,
        },
      })) as CallToolResult
    );
    expect(l4.launched).toBe(true);
    expect(l4.account).toBe('primary');
    expect(l4.session_id).not.toBe(l1.session_id);
    expect(l4.session_id).not.toBe(l3.session_id);
    expect(l4.hwnd).not.toBe(l1.hwnd);
    expect(l4.hwnd).not.toBe(l3.hwnd);
    expect(l4.snap).toBe('bottom_right');

    // Also within Chat 1 itself, `new_window: true` opens a 5th window maximized on top cleanly!
    const l5 = parseToolJson(
      (await chat1.callTool({
        name: 'agy_cli_launch_terminal',
        arguments: { account: 'primary', working_dir: comp1, new_window: true, wait_ms: 0 },
      })) as CallToolResult
    );
    expect(l5.launched).toBe(true);
    expect(l5.snap).toBe('maximize');

    // Prompting from Chat 3 automatically hits Chat 3's `primary` app-core window (not Chat 1 or Chat 4)!
    const p3 = parseToolJson(
      (await chat3.callTool({
        name: 'agy_cli_prompt_terminal',
        arguments: { text: 'check workspace integration' },
      })) as CallToolResult
    );
    expect(p3.session_id).toBe(l3.session_id);
    expect(p3.hwnd).toBe(l3.hwnd);
    expect(p3.working_dir).toBe(appCoreDir);

    // Prompting Chat 1 explicitly via `session_id` still targets `l1`'s exact comp1 window despite `l5` opened inside Chat 1
    const p1 = parseToolJson(
      (await chat1.callTool({
        name: 'agy_cli_prompt_terminal',
        arguments: { session_id: String(l1.session_id), text: 'run baseline CV' },
      })) as CallToolResult
    );
    expect(p1.hwnd).toBe(l1.hwnd);
    expect(batchPayloads.slice(-2).map((b) => b.hwnd)).toEqual([l3.hwnd, l1.hwnd]);

    // Closing Chat 3's window closes ONLY `l3` and preserves Chat 1 (`l1`), Chat 4 (`l4`), and Chat 1's 2nd window (`l5`)!
    const close3 = parseToolJson(
      (await chat3.callTool({
        name: 'agy_cli_pool',
        arguments: { action: 'close', session_id: String(l3.session_id) },
      })) as CallToolResult
    );
    expect(close3.closed_session_ids).toEqual([l3.session_id]);
    expect(closedHwnds).toEqual([Number(l3.hwnd)]);

    const statusAfterClose = close3.pool_summary as Record<string, unknown>;
    const primaryInfo = (statusAfterClose.accounts as Array<Record<string, unknown>>).find(
      (a) => a.account === 'primary'
    );
    expect(primaryInfo?.state).toBe('active');
    expect(primaryInfo?.active_window_count).toBe(3); // l1, l4, l5 remain alive!
  });

  it('parses AGY_ACCOUNT_LANES, routes Research vs Dev lanes, pulls Reserve on failover, enforces allowed_accounts, and reports utilization', async () => {
    const rootDir = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'agy-lanes-reserve-'));
    tempRoots.push(rootDir);
    const workspaceRoot = rootDir;
    const researchDir = path.join(workspaceRoot, 'Research', 'exp-a');
    const appCoreDir = path.join(workspaceRoot, 'app-core');
    const geminiHome = path.join(rootDir, 'gemini-home');
    const dataDir = path.join(rootDir, 'data');
    const auditLogDir = path.join(rootDir, 'logs');
    await Promise.all([
      fsPromises.mkdir(researchDir, { recursive: true }),
      fsPromises.mkdir(appCoreDir, { recursive: true }),
      fsPromises.mkdir(dataDir, { recursive: true }),
      fsPromises.mkdir(geminiHome, { recursive: true }),
    ]);

    const lanesSpec =
      `dev:accounts=primary,agy2|folders=${appCoreDir};` +
      `research:accounts=agy3,agy4|folders=${path.join(workspaceRoot, 'Research')};` +
      `reserve:accounts=agy5,agy6`;
    const parsedLanes = parseAgyAccountLanes(lanesSpec);
    expect(parsedLanes.dev?.accounts).toEqual(['primary', 'agy2']);
    expect(parsedLanes.dev?.isReserve).toBe(false);
    expect(parsedLanes.research?.accounts).toEqual(['agy3', 'agy4']);
    expect(parsedLanes.reserve?.isReserve).toBe(true);
    expect(resolvePreferredLaneForPath(parsedLanes, researchDir)).toBe('research');
    expect(resolvePreferredLaneForPath(parsedLanes, appCoreDir)).toBe('dev');

    const config = loadConfig({
      ALLOWED_WORKSPACE_ROOT: workspaceRoot,
      GEMINI_HOME_DIR: geminiHome,
      DATA_DIR: dataDir,
      AUDIT_LOG_DIR: auditLogDir,
      AGY_BIN: 'C:\\mock\\agy.exe',
      AGY_ACCOUNT_PROFILES:
        'primary=windows;agy2=wsl:Ubuntu:agy2;agy3=wsl:Ubuntu:agy3;agy4=wsl:Ubuntu:agy4;agy5=wsl:Ubuntu:agy5;agy6=wsl:Ubuntu:agy6',
      AGY_ACCOUNT_LANES: lanesSpec,
      AGY_STRICT_VISIBLE_MODE: 'true',
      AGY_ENFORCE_CLIENT_ACLS: 'true',
      AGY_ADMIN_CLIENT_IDS: 'main_admin_client',
      LOG_LEVEL: 'silent',
    });

    const jobManager = new JobManager({ config });
    let windows: HelperWindowEntry[] = [];
    let nextHwnd = 900100;
    let nextPid = 95000;

    const app = express();
    app.use(express.json());
    const transports = new Map<string, StreamableHTTPServerTransport>();

    app.post('/mcp', async (req, res) => {
      const auth = String(req.headers.authorization ?? '');
      const clientId =
        auth === 'Bearer tok-admin' ? 'main_admin_client' : 'research_restricted_client';
      (req as express.Request & { auth?: unknown }).auth = {
        token: auth.replace(/^Bearer\s+/i, ''),
        clientId,
        scopes: ['mcp:tools'],
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
      };

      const sid = req.headers['mcp-session-id'] as string | undefined;
      if (sid && transports.has(sid)) {
        await transports.get(sid)!.handleRequest(req, res, req.body);
        return;
      }

      const mcpServer = createAgyMcpServer({
        config,
        jobManager,
        agyCliDeps: {
          execGuiHelper: async (payload) => {
            if (payload.action === 'list_windows') {
              return {
                ok: true,
                windows: [...windows],
                screens: [{ index: 1, deviceName: '\\\\.\\DISPLAY1', primary: false }],
              };
            }
            if (payload.action === 'window_manage') {
              const hwnd = Number(payload.hwnd);
              if (payload.manageAction === 'close') {
                windows = windows.filter((w) => w.hwnd !== hwnd);
                return { ok: true, closed: true };
              }
              return { ok: true, window: windows.find((w) => w.hwnd === hwnd) };
            }
            return { ok: true };
          },
          execCli: async () => ({ exitCode: 0, stdout: '1.5.20', stderr: '' }),
          findTerminalBin: async () => ({ kind: 'wt', bin: 'wt.exe' }),
          findChildAgyPids: async () => [],
          killProcessTree: async () => {},
          spawnTerminal: (_cmd, args) => {
            const hwnd = nextHwnd++;
            const pid = nextPid++;
            const titleIdx = args.indexOf('--title');
            const title = titleIdx >= 0 ? args[titleIdx + 1]! : `AGY-CLI-${hwnd}`;
            windows.push({ hwnd, pid, processName: 'WindowsTerminal', title });
            return { pid, unref: () => {}, on: () => ({} as never) };
          },
        },
      });

      let transport!: StreamableHTTPServerTransport;
      transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: () => `lane-mcp-${Math.random().toString(36).slice(2, 10)}`,
        onsessioninitialized: (newSid) => {
          transports.set(newSid, transport);
        },
      });
      await mcpServer.connect(transport);
      await transport.handleRequest(req, res, req.body);
    });

    const httpServer = http.createServer(app);
    await new Promise<void>((resolve) => httpServer.listen(0, '127.0.0.1', resolve));
    const port = (httpServer.address() as { port: number }).port;
    const mcpUrl = new URL(`http://127.0.0.1:${port}/mcp`);

    const makeClient = async (name: string, token: string): Promise<Client> => {
      const c = new Client({ name, version: '1.0.0' });
      const t = new StreamableHTTPClientTransport(mcpUrl, {
        requestInit: { headers: { Authorization: `Bearer ${token}` } },
      });
      await c.connect(t);
      return c;
    };

    const [adminClient, researchChat1, researchChat2] = await Promise.all([
      makeClient('main-admin', 'tok-admin'),
      makeClient('research-1', 'tok-research'),
      makeClient('research-2', 'tok-research'),
    ]);
    closers.push(async () => {
      await Promise.allSettled([adminClient.close(), researchChat1.close(), researchChat2.close()]);
      await new Promise<void>((resolve) => httpServer.close(() => resolve()));
    });

    // Main Admin scopes Research client to Research folder AND Research+Reserve accounts only (never dev `primary`/`agy2`)
    await adminClient.callTool({
      name: 'agy_cli_access_control',
      arguments: {
        action: 'assign_folders',
        client_id: 'research_restricted_client',
        label: 'Research Runner',
        allowed_folders: [path.join(workspaceRoot, 'Research')],
        allowed_accounts: ['agy3', 'agy4', 'agy5', 'agy6'],
      },
    });

    // Research client cannot explicitly grab Dev slot `primary`!
    const deniedDevAcct = (await researchChat1.callTool({
      name: 'agy_cli_launch_terminal',
      arguments: { account: 'primary', working_dir: researchDir, wait_ms: 0 },
    })) as CallToolResult;
    expect(deniedDevAcct.isError).toBe(true);

    // Research Chat 1 auto-routes to `research` lane -> `agy3`; Chat 2 auto-routes to `agy4` (Reserve `agy5`/`agy6` stay 0 RAM!)
    const r1 = parseToolJson(
      (await researchChat1.callTool({
        name: 'agy_cli_launch_terminal',
        arguments: { working_dir: researchDir, wait_ms: 0 },
      })) as CallToolResult
    );
    expect(r1.account).toBe('agy3');
    expect(r1.lane).toBe('research');

    const r2 = parseToolJson(
      (await researchChat2.callTool({
        name: 'agy_cli_launch_terminal',
        arguments: { working_dir: researchDir, wait_ms: 0 },
      })) as CallToolResult
    );
    expect(r2.account).toBe('agy4');

    // When `agy3` hits quota in Chat 1, failover skips Dev (`primary`,`agy2`) and pulls `agy5` from Reserve!
    const failR1 = parseToolJson(
      (await researchChat1.callTool({
        name: 'agy_cli_pool',
        arguments: { action: 'failover', reason: '429 quota exceeded', wait_ms: 0 },
      })) as CallToolResult
    );
    expect(failR1.failed_over_from).toBe('agy3');
    expect(failR1.account).toBe('agy5');
    expect(failR1.account_binding_source).toBe('pool_reserve_failover');

    // Admin launching in app-core (`dev` lane) claims `primary` untouched by Research workload
    const d1 = parseToolJson(
      (await adminClient.callTool({
        name: 'agy_cli_launch_terminal',
        arguments: { working_dir: appCoreDir, wait_ms: 0 },
      })) as CallToolResult
    );
    expect(d1.account).toBe('primary');
    expect(d1.lane).toBe('dev');

    // Pool status shows exact lane utilization and unused headroom (`agy2`, `agy6`)
    const poolStatus = parseToolJson(
      (await adminClient.callTool({
        name: 'agy_cli_pool',
        arguments: { action: 'status' },
      })) as CallToolResult
    );
    const utilization = poolStatus.utilization as Record<string, unknown>;
    expect(utilization.active_accounts).toBe(3); // primary, agy4, agy5
    expect(utilization.reserve_ready_count).toBe(1); // agy6 still ready
    expect(utilization.unused_quota_accounts).toEqual(['agy2', 'agy6']);
  });

  it('persists discovered auth_email in account-pool.json for idle accounts and emits self-cleaning WSL bootstrap', async () => {
    const ps1 = buildTerminalLauncherScript({
      sessionId: 'cli-wsl-clean',
      title: 'AGY-CLI-agy2-clean',
      account: 'agy2',
      backend: 'wsl',
      wslDistro: 'Ubuntu',
      wslUser: 'agy2',
      wslWorkingDir: '/mnt/d/proj',
      workingDir: 'D:\\proj',
      agyBin: 'agy',
      agyArgs: [],
      logFile: 'D:\\agy-mcp\\data\\cli-sessions\\cli-wsl-clean.log',
      runtimeFile: 'D:\\agy-mcp\\data\\cli-sessions\\cli-wsl-clean.runtime.json',
    });
    expect(ps1).toContain('$wslArgs.Add("--exec"); $wslArgs.Add("python3"); $wslArgs.Add("-c")');
    expect(ps1).not.toContain('/tmp/.agy-wsl-boot-');
    expect(ps1).toContain("'.cache','agy-mcp'");
    expect(ps1).toContain('NamedTemporaryFile');
    expect(ps1).toContain('0o700');
    const bootMatch = /\$wslBootB64\s*=\s*'([A-Za-z0-9+/=]+)'/.exec(ps1);
    expect(bootMatch?.[1]).toBeTruthy();
    const wslBoot = Buffer.from(bootMatch![1]!, 'base64').toString('utf8');
    expect(wslBoot).toContain('rm -f "$0"');
    expect(wslBoot).toContain('$HOME/.gemini/bin');

    const rootDir = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'agy-email-cache-'));
    tempRoots.push(rootDir);
    const workspaceRoot = path.join(rootDir, 'workspace');
    const dataDir = path.join(rootDir, 'data');
    const auditLogDir = path.join(rootDir, 'logs');
    await Promise.all([
      fsPromises.mkdir(workspaceRoot, { recursive: true }),
      fsPromises.mkdir(dataDir, { recursive: true }),
    ]);

    const config = loadConfig({
      ALLOWED_WORKSPACE_ROOT: workspaceRoot,
      DATA_DIR: dataDir,
      AUDIT_LOG_DIR: auditLogDir,
      AGY_BIN: 'C:\\mock\\agy.exe',
      AGY_ACCOUNT_PROFILES: 'primary=windows;agy2=wsl:Ubuntu:agy2',
      AGY_ALLOW_LOCAL_UNAUTHENTICATED: 'true',
      LOG_LEVEL: 'silent',
    });

    const windows: HelperWindowEntry[] = [];
    let nextHwnd = 610100;
    const server = new McpServer({ name: 'email-cache-test', version: '1.0.0' });
    registerAgyCliTools(server, {
      config,
      execGuiHelper: async (payload) => {
        if (payload.action === 'list_windows') {
          return { ok: true, windows, screens: [{ index: 0, deviceName: '\\\\.\\DISPLAY1', primary: false }] };
        }
        return { ok: true, window: windows[0] };
      },
      execCli: async () => ({ exitCode: 0, stdout: '1.5.20', stderr: '' }),
      findTerminalBin: async () => ({ kind: 'wt', bin: 'wt.exe' }),
      findChildAgyPids: async () => [],
      spawnTerminal: (_cmd, args) => {
        const hwnd = nextHwnd++;
        const titleIdx = args.indexOf('--title');
        const title = titleIdx >= 0 ? args[titleIdx + 1]! : `AGY-CLI-${hwnd}`;
        windows.push({ hwnd, pid: hwnd, processName: 'WindowsTerminal', title });
        return { pid: hwnd, unref: () => {}, on: () => ({} as never) };
      },
    });

    const client = new Client({ name: 'email-cache-client', version: '1.0.0' });
    const [ct, st] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(st), client.connect(ct)]);
    closers.push(async () => {
      await client.close();
      await server.close();
    });

    const launched = parseToolJson(
      (await client.callTool({
        name: 'agy_cli_launch_terminal',
        arguments: { account: 'agy2', working_dir: workspaceRoot, wait_ms: 0 },
      })) as CallToolResult
    );
    await fsPromises.writeFile(
      String(launched.log_file),
      'server_oauth.go:226] OAuth: authenticated successfully as cached.agy2@example.com\n',
      'utf8'
    );

    const firstStatus = parseToolJson(
      (await client.callTool({
        name: 'agy_cli_pool',
        arguments: { action: 'status' },
      })) as CallToolResult
    );
    const firstAccs = firstStatus.accounts as Array<Record<string, unknown>>;
    expect(firstAccs.find((a) => a.account === 'agy2')?.auth_email).toBe('cached.agy2@example.com');

    const savedPool = JSON.parse(
      await fsPromises.readFile(path.join(dataDir, 'account-pool.json'), 'utf8')
    ) as Record<string, { authEmail?: string }>;
    expect(savedPool.agy2?.authEmail).toBe('cached.agy2@example.com');

    // Close the active window (`windows` cleared so agy2 becomes idle_stopped) -> cached authEmail persists
    windows.length = 0;
    await client.callTool({
      name: 'agy_cli_pool',
      arguments: { action: 'close', account: 'agy2' },
    });

    const idleStatus = parseToolJson(
      (await client.callTool({
        name: 'agy_cli_pool',
        arguments: { action: 'status', refresh_emails: false },
      })) as CallToolResult
    );
    const idleAccs = idleStatus.accounts as Array<Record<string, unknown>>;
    expect(idleAccs.find((a) => a.account === 'agy2')?.state).toBe('idle_stopped');
    expect(idleAccs.find((a) => a.account === 'agy2')?.auth_email).toBe('cached.agy2@example.com');
  });

  it('rejects prompt delivery when focus/batch fails (sent: false, effort not mutated)', async () => {
    const tmpDir = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'agy-focus-fail-'));
    tempRoots.push(tmpDir);
    const dataDir = path.join(tmpDir, 'data');
    const logsDir = path.join(tmpDir, 'logs');
    await fsPromises.mkdir(dataDir, { recursive: true });
    await fsPromises.mkdir(logsDir, { recursive: true });
    const projectDir = path.join(tmpDir, 'workspace', 'focus-fail-project');
    await fsPromises.mkdir(projectDir, { recursive: true });

    const { registerAgyCliTools } = await import('../src/tools/agy-cli-tools.js');
    const server = new McpServer({ name: 'test-focus-fail', version: '0.0.1' });

    const windows: Array<Record<string, unknown>> = [
      {
        hwnd: 99101,
        processName: 'WindowsTerminal',
        title: 'AGY-CLI [primary] - focus-fail-project',
        isForeground: false,
        isMinimized: false,
        bounds: { left: 0, top: 0, width: 1200, height: 800 },
      },
    ];

    const runHelper = async (cmd: Record<string, unknown>) => {
      if (cmd.action === 'list_windows') {
        return { windows: [...windows] };
      }
      if (cmd.action === 'batch') {
        return {
          allSucceeded: false,
          window: { ...windows[0], isForeground: false },
          steps: [
            {
              stepIndex: 0,
              type: 'keyboard',
              ok: false,
              error: 'Target window is not in foreground (hwnd=99101); aborted keyboard step to prevent misdirected input.',
            },
          ],
        };
      }
      return { ok: true, windows: [...windows] };
    };

    registerAgyCliTools(server, {
      config: {
        dataDir,
        allowedRoots: [tmpDir],
        allowLocalUnauthenticated: true,
      } as never,
      execGuiHelper: runHelper,
    });

    const client = new Client({ name: 'focus-fail-client', version: '0.0.1' });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
    closers.push(async () => {
      await client.close();
      await server.close();
    });

    const sessionId = 'sess-focus-fail';
    await fsPromises.mkdir(path.join(dataDir, 'cli-sessions'), { recursive: true });
    await fsPromises.writeFile(
      path.join(dataDir, 'cli-sessions', `${sessionId}.json`),
      JSON.stringify({
        sessionId,
        account: 'primary',
        backend: 'windows',
        workingDir: projectDir,
        hwnd: 99101,
        model: 'gemini-4-hydrogen-low',
        effort: 'low',
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      }),
      'utf8'
    );

    const res = parseToolJson(
      (await client.callTool({
        name: 'agy_cli_prompt_terminal',
        arguments: {
          session_id: sessionId,
          text: '/effort high',
          submit: true,
        },
      })) as CallToolResult
    );

    expect(res.sent).toBe(false);
    expect(res.submitted).toBe(false);
    expect(String(res.error ?? '')).toContain('not in foreground');

    const savedSession = JSON.parse(
      await fsPromises.readFile(path.join(dataDir, 'cli-sessions', `${sessionId}.json`), 'utf8')
    ) as { effort?: string; model?: string };
    expect(savedSession.effort).toBe('low');
    expect(savedSession.model).toBe('gemini-4-hydrogen-low');
  });

  it('verifies /effort <tier> via logFile and retries Enter once if unconfirmed', async () => {
    const tmpDir = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'agy-effort-verify-'));
    tempRoots.push(tmpDir);
    const dataDir = path.join(tmpDir, 'data');
    const logsDir = path.join(tmpDir, 'logs');
    await fsPromises.mkdir(dataDir, { recursive: true });
    await fsPromises.mkdir(logsDir, { recursive: true });
    const projectDir = path.join(tmpDir, 'workspace', 'effort-verify-project');
    await fsPromises.mkdir(projectDir, { recursive: true });

    const { registerAgyCliTools } = await import('../src/tools/agy-cli-tools.js');
    const server = new McpServer({ name: 'test-effort-verify', version: '0.0.1' });

    const logFile = path.join(logsDir, 'effort-verify.log');
    await fsPromises.writeFile(logFile, 'initial startup log line\n', 'utf8');

    const windows: Array<Record<string, unknown>> = [
      {
        hwnd: 99202,
        processName: 'WindowsTerminal',
        title: 'AGY-CLI [primary] - effort-verify-project',
        isForeground: true,
        isMinimized: false,
        bounds: { left: 0, top: 0, width: 1200, height: 800 },
      },
    ];

    let batchCalls = 0;
    const runHelper = async (cmd: Record<string, unknown>) => {
      if (cmd.action === 'list_windows') {
        return { windows: [...windows] };
      }
      if (cmd.action === 'batch') {
        batchCalls += 1;
        if (batchCalls === 2) {
          // Second batch call is the Enter retry; append the expected override line
          await fsPromises.appendFile(
            logFile,
            'Propagating selected model override to backend: gemini-4-hydrogen-high (effort=high)\n',
            'utf8'
          );
        }
        return {
          allSucceeded: true,
          window: { ...windows[0], isForeground: true },
          steps: [{ stepIndex: 0, type: 'keyboard', ok: true }],
        };
      }
      return { ok: true, windows: [...windows] };
    };

    registerAgyCliTools(server, {
      config: {
        dataDir,
        allowedRoots: [tmpDir],
        allowLocalUnauthenticated: true,
      } as never,
      execGuiHelper: runHelper,
    });

    const client = new Client({ name: 'effort-verify-client', version: '0.0.1' });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
    closers.push(async () => {
      await client.close();
      await server.close();
    });

    const sessionId = 'sess-effort-verify';
    await fsPromises.mkdir(path.join(dataDir, 'cli-sessions'), { recursive: true });
    await fsPromises.writeFile(
      path.join(dataDir, 'cli-sessions', `${sessionId}.json`),
      JSON.stringify({
        sessionId,
        account: 'primary',
        backend: 'windows',
        workingDir: projectDir,
        hwnd: 99202,
        logFile,
        model: 'gemini-4-hydrogen-low',
        effort: 'low',
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      }),
      'utf8'
    );

    const res = parseToolJson(
      (await client.callTool({
        name: 'agy_cli_prompt_terminal',
        arguments: {
          session_id: sessionId,
          text: '/effort high',
          submit: true,
        },
      })) as CallToolResult
    );

    expect(res.sent).toBe(true);
    expect(res.submitted).toBe(true);
    expect(res.verified).toBe(true);
    expect(batchCalls).toBe(2);

    const savedSession = JSON.parse(
      await fsPromises.readFile(path.join(dataDir, 'cli-sessions', `${sessionId}.json`), 'utf8')
    ) as { effort?: string; model?: string };
    expect(savedSession.effort === 'high' || savedSession.model === 'gemini-4-hydrogen-high').toBe(true);
  });

  it('defaults to AGY_PROFILE_COUNT=1 (Windows primary only, zero WSL2 required)', async () => {
    const tmpDir = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'agy-profile-1-'));
    tempRoots.push(tmpDir);

    const defaultCfg = loadConfig({});
    expect(defaultCfg.agyProfileCount).toBe(1);
    expect(defaultCfg.agyProfiles).toEqual(['primary']);
    expect(defaultCfg.agyAccountProfiles).toEqual({
      primary: { account: 'primary', backend: 'windows' },
    });

    const explicitOne = loadConfig({
      DATA_DIR: path.join(tmpDir, 'data'),
      AGY_PROFILE_COUNT: '1',
      LOG_LEVEL: 'silent',
    });
    expect(explicitOne.agyProfileCount).toBe(1);
    expect(explicitOne.agyProfiles).toEqual(['primary']);
    expect(explicitOne.agyAccountProfiles).toEqual({
      primary: { account: 'primary', backend: 'windows' },
    });

    const resolved = resolveCallerAccountContext({
      args: {},
      config: explicitOne,
      bindings: {},
    });
    expect(resolved.source).toBe('default');
    expect(resolved.profile).toEqual({ account: 'primary', backend: 'windows' });

    const snapshot = buildPoolStatusSnapshot({
      config: explicitOne,
      pool: {},
      trackedSessions: [],
      windows: [],
    });
    expect(snapshot).toHaveLength(1);
    expect(snapshot[0]?.account).toBe('primary');
    expect(snapshot[0]?.profile).toEqual({ account: 'primary', backend: 'windows' });

    const report = await buildPoolStatusReport(explicitOne, async () => [], { snapshot });
    expect(report.profile_count).toBe(1);
    expect(report.configured_pool_accounts).toEqual(['primary']);
  });

  it('expands AGY_PROFILE_COUNT=4 to primary (Windows) + agy2..agy4 (WSL2) in config and pool-state', async () => {
    const tmpDir = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'agy-profile-4-'));
    tempRoots.push(tmpDir);

    const cfg = loadConfig({
      DATA_DIR: path.join(tmpDir, 'data'),
      AGY_PROFILE_COUNT: '4',
      AGY_WSL_DISTRO: 'Ubuntu-24.04',
      LOG_LEVEL: 'silent',
    });
    expect(cfg.agyProfileCount).toBe(4);
    expect(cfg.agyProfiles).toEqual(['primary', 'agy2', 'agy3', 'agy4']);
    expect(cfg.agyAccountProfiles).toEqual({
      primary: { account: 'primary', backend: 'windows' },
      agy2: { account: 'agy2', backend: 'wsl', wslDistro: 'Ubuntu-24.04', wslUser: 'agy2' },
      agy3: { account: 'agy3', backend: 'wsl', wslDistro: 'Ubuntu-24.04', wslUser: 'agy3' },
      agy4: { account: 'agy4', backend: 'wsl', wslDistro: 'Ubuntu-24.04', wslUser: 'agy4' },
    });

    // Also verify pool-state derives 4 profiles from agyProfileCount even when agyAccountProfiles is empty
    const directSnapshot = buildPoolStatusSnapshot({
      config: {
        agyProfileCount: 4,
        agyWslDistro: 'Ubuntu',
        agyAccountProfiles: {},
      },
      pool: {},
      trackedSessions: [],
      windows: [],
    });
    expect(directSnapshot.map((s) => [s.account, s.profile.backend])).toEqual([
      ['primary', 'windows'],
      ['agy2', 'wsl'],
      ['agy3', 'wsl'],
      ['agy4', 'wsl'],
    ]);
    const report = await buildPoolStatusReport(
      { dataDir: path.join(tmpDir, 'data'), agyProfileCount: 4, agyWslDistro: 'Ubuntu' },
      async () => [],
      { snapshot: directSnapshot }
    );
    expect(report.profile_count).toBe(4);
    expect(report.configured_pool_accounts).toEqual(['primary', 'agy2', 'agy3', 'agy4']);
  });

  it('supports custom AGY_PROFILES names, count padding/slicing, and AGY_WSL_ACCOUNTS backward compatibility', () => {
    const customCfg = loadConfig({
      AGY_PROFILES: 'primary,work,client-a',
      AGY_WSL_DISTRO: 'Ubuntu',
      LOG_LEVEL: 'silent',
    });
    expect(customCfg.agyProfileCount).toBe(3);
    expect(customCfg.agyProfiles).toEqual(['primary', 'work', 'client-a']);
    expect(customCfg.agyAccountProfiles).toEqual({
      primary: { account: 'primary', backend: 'windows' },
      work: { account: 'work', backend: 'wsl', wslDistro: 'Ubuntu', wslUser: 'work' },
      'client-a': {
        account: 'client-a',
        backend: 'wsl',
        wslDistro: 'Ubuntu',
        wslUser: 'client-a',
      },
    });

    const singleCustom = loadConfig({ AGY_PROFILES: 'solo', LOG_LEVEL: 'silent' });
    expect(singleCustom.agyProfileCount).toBe(1);
    expect(singleCustom.agyAccountProfiles).toEqual({
      solo: { account: 'solo', backend: 'windows' },
    });

    const paddedCustom = loadConfig({
      AGY_PROFILES: 'primary,work',
      AGY_PROFILE_COUNT: '4',
      LOG_LEVEL: 'silent',
    });
    expect(paddedCustom.agyProfiles).toEqual(['primary', 'work', 'agy3', 'agy4']);

    const slicedCustom = loadConfig({
      AGY_PROFILES: 'primary,work,client-a',
      AGY_PROFILE_COUNT: '2',
      LOG_LEVEL: 'silent',
    });
    expect(slicedCustom.agyProfiles).toEqual(['primary', 'work']);

    const legacyWsl = loadConfig({
      AGY_WSL_ACCOUNTS: 'agy2,agy3',
      AGY_WSL_DISTRO: 'Ubuntu',
      LOG_LEVEL: 'silent',
    });
    expect(legacyWsl.agyProfileCount).toBe(3);
    expect(legacyWsl.agyProfiles).toEqual(['primary', 'agy2', 'agy3']);
    expect(legacyWsl.agyAccountProfiles.agy3).toEqual({
      account: 'agy3',
      backend: 'wsl',
      wslDistro: 'Ubuntu',
      wslUser: 'agy3',
    });

    // Pool-state helper derives custom AGY_PROFILES directly too
    const poolDerived = getEffectiveAccountProfiles({
      agyProfiles: ['primary', 'work', 'client-a'],
      agyWslDistro: 'Ubuntu',
    });
    expect(Object.keys(poolDerived)).toEqual(['primary', 'work', 'client-a']);

    expect(() => loadConfig({ AGY_PROFILE_COUNT: '0' })).toThrow(/AGY_PROFILE_COUNT/i);
    expect(() => loadConfig({ AGY_PROFILES: 'primary,bad user!' })).toThrow(/AGY_PROFILES/i);
  });
});
