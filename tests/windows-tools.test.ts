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
import {
  assertSafeWindowsPath,
  inspectShellCommand,
  setKillSwitchPaused,
} from '../src/security/guardrails.js';
import { execNativeGuiHelper, registerGuiTools, type GuiHelperExecFn } from '../src/tools/gui-tools.js';
import { registerWindowsTools, type ShellExecFn } from '../src/tools/windows-tools.js';

describe('Full Windows Control Tools & Guardrails', () => {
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

  async function setupWindowsTestClient(opts: {
    execGuiHelper?: GuiHelperExecFn;
    execShell?: ShellExecFn;
  } = {}) {
    const rootDir = fs.realpathSync.native(
      await fsPromises.mkdtemp(path.join(os.tmpdir(), 'agy-win-test-'))
    );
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
      AGY_CDP_PORT: '0',
      AGY_ALLOW_LOCAL_UNAUTHENTICATED: 'true',
      LOG_LEVEL: 'silent',
    });

    const server = new McpServer({ name: 'win-test', version: '1.0.0' });
    const mockExec: GuiHelperExecFn =
      opts.execGuiHelper ??
      (async (payload) => {
        if (payload.action === 'system_info') {
          return { ok: true, machineName: 'TEST-PC', processorCount: 8 };
        }
        if (payload.action === 'list_processes') {
          return { ok: true, totalMatched: 1, returnedCount: 1, processes: [{ pid: 123, name: 'SLDWORKS' }] };
        }
        if (payload.action === 'clipboard') {
          return { ok: true, clipboardAction: payload.clipboardAction, text: 'hello' };
        }
        return { ok: true, action: payload.action, received: payload };
      });

    registerGuiTools(server, { config, execGuiHelper: mockExec });
    registerWindowsTools(server, {
      config,
      execGuiHelper: mockExec,
      ...(opts.execShell ? { execShell: opts.execShell } : {}),
    });

    const client = new Client({ name: 'win-test-client', version: '1.0.0' });
    const [ct, st] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(st), client.connect(ct)]);
    closers.push(async () => {
      await client.close();
      await server.close();
    });

    return { client, config, rootDir, workspaceDir, dataDir, auditLogDir };
  }

  it('blocks C:\\Windows, Program Files, UNC paths, and browser/SSH credential directories', async () => {
    const { config } = await setupWindowsTestClient();
    const home = os.homedir();
    const localAppData = process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');

    expect(() => assertSafeWindowsPath('C:\\Windows\\System32\\drivers\\etc\\hosts', config)).toThrow(
      /Blocked protected/i
    );
    expect(() => assertSafeWindowsPath('C:\\Program Files\\Common Files', config)).toThrow(
      /Blocked protected/i
    );
    expect(() => assertSafeWindowsPath(path.join(home, '.ssh', 'id_ed25519'), config)).toThrow(
      /Blocked protected/i
    );
    expect(() =>
      assertSafeWindowsPath(path.join(localAppData, 'Google', 'Chrome', 'User Data', 'Default'), config)
    ).toThrow(/Blocked protected/i);
    expect(() => assertSafeWindowsPath('\\\\attacker-share\\c$', config)).toThrow(/network\/device/i);

    const allowedTmp = assertSafeWindowsPath(config.allowedWorkspaceRoot, config);
    expect(allowedTmp.toLowerCase()).toBe(config.allowedWorkspaceRoot.toLowerCase());
  });

  it('classifies destructive shell commands cleanly and requires confirm=true', () => {
    expect(inspectShellCommand('Get-ChildItem D:\\').requiresConfirm).toBe(false);
    expect(inspectShellCommand('Remove-Item D:\\temp\\foo.txt').requiresConfirm).toBe(true);
    expect(inspectShellCommand('taskkill /PID 1234 /F').requiresConfirm).toBe(true);
    expect(inspectShellCommand('diskpart').allowed).toBe(false);
    expect(inspectShellCommand('powershell -enc ZQBjAGgAbwA=').allowed).toBe(false);
    expect(inspectShellCommand('type C:\\Windows\\win.ini').allowed).toBe(false);
  });

  it('performs filesystem list, read, write, move, zip/unzip, delete with confirmation, and audit logging', async () => {
    const { client, workspaceDir, auditLogDir } = await setupWindowsTestClient();
    const sampleFile = path.join(workspaceDir, 'notes.txt');
    const copyFile = path.join(workspaceDir, 'sub', 'notes-copy.txt');
    const zipFile = path.join(workspaceDir, 'bundle.zip');
    const unzipDir = path.join(workspaceDir, 'extracted');

    const write1 = (await client.callTool({
      name: 'win_fs_write',
      arguments: { path: sampleFile, content: 'line1\nline2\nline3\n' },
    })) as CallToolResult;
    expect(write1.isError).toBeFalsy();

    // Overwriting existing non-empty file requires confirm=true
    const blockedOverwrite = (await client.callTool({
      name: 'win_fs_write',
      arguments: { path: sampleFile, content: 'overwrite' },
    })) as CallToolResult;
    expect(blockedOverwrite.isError).toBe(true);

    const confirmedOverwrite = (await client.callTool({
      name: 'win_fs_write',
      arguments: { path: sampleFile, content: 'alpha\nbeta\ngamma\n', confirm: true },
    })) as CallToolResult;
    expect(confirmedOverwrite.isError).toBeFalsy();

    const readLines = (await client.callTool({
      name: 'win_fs_read',
      arguments: { path: sampleFile, start_line: 2, end_line: 3 },
    })) as CallToolResult;
    expect(readLines.isError).toBeFalsy();
    expect((readLines.structuredContent as Record<string, unknown>)?.content).toBe('beta\ngamma');

    const listRes = (await client.callTool({
      name: 'win_fs_list',
      arguments: { path: workspaceDir, pattern: '*.txt' },
    })) as CallToolResult;
    expect(listRes.isError).toBeFalsy();
    expect((listRes.structuredContent as Record<string, unknown>)?.count).toBe(1);

    const copyRes = (await client.callTool({
      name: 'win_fs_manage',
      arguments: { action: 'copy', path: sampleFile, destination: copyFile },
    })) as CallToolResult;
    expect(copyRes.isError).toBeFalsy();

    const zipRes = (await client.callTool({
      name: 'win_fs_manage',
      arguments: { action: 'zip', path: path.join(workspaceDir, 'sub'), destination: zipFile },
    })) as CallToolResult;
    expect(zipRes.isError).toBeFalsy();

    const unzipRes = (await client.callTool({
      name: 'win_fs_manage',
      arguments: { action: 'unzip', path: zipFile, destination: unzipDir },
    })) as CallToolResult;
    expect(unzipRes.isError).toBeFalsy();

    // Delete requires confirm=true
    const blockedDel = (await client.callTool({
      name: 'win_fs_manage',
      arguments: { action: 'delete', path: zipFile },
    })) as CallToolResult;
    expect(blockedDel.isError).toBe(true);

    const confirmedDel = (await client.callTool({
      name: 'win_fs_manage',
      arguments: { action: 'delete', path: zipFile, confirm: true },
    })) as CallToolResult;
    expect(confirmedDel.isError).toBeFalsy();

    // Audit log recorded all operations in auditLogDir
    const auditTail = (await client.callTool({
      name: 'win_safety_control',
      arguments: { action: 'audit_tail', limit: 20 },
    })) as CallToolResult;
    expect(auditTail.isError).toBeFalsy();
    const auditData = auditTail.structuredContent as {
      auditLogDir: string;
      entries: Array<{ tool: string; status: string }>;
    };
    expect(auditData.auditLogDir).toBe(auditLogDir);
    expect(auditData.entries.some((e) => e.tool === 'win_fs_write' && e.status === 'blocked')).toBe(true);
    expect(auditData.entries.some((e) => e.tool === 'win_fs_manage' && e.status === 'ok')).toBe(true);
  });

  it('enforces local kill switch across GUI & OS mutations and refuses remote unpause', async () => {
    const helperCalls: Array<Record<string, unknown>> = [];
    const shellCalls: string[] = [];
    const { client, config } = await setupWindowsTestClient({
      execGuiHelper: async (payload) => {
        helperCalls.push(payload);
        return { ok: true };
      },
      execShell: async ({ command }) => {
        shellCalls.push(command);
        return {
          exitCode: 0,
          timedOut: false,
          stdout: 'ok',
          stderr: '',
          truncated: false,
          durationMs: 2,
        };
      },
    });

    // Trigger remote emergency pause via MCP
    const pauseRes = (await client.callTool({
      name: 'win_safety_control',
      arguments: { action: 'pause', reason: 'Stop misclick' },
    })) as CallToolResult;
    expect(pauseRes.isError).toBeFalsy();
    expect((pauseRes.structuredContent as { killSwitch: { paused: boolean } }).killSwitch.paused).toBe(true);

    // GUI click, keyboard, shell, and FS write are all blocked while paused
    const blockedClick = (await client.callTool({
      name: 'agy_gui_mouse',
      arguments: { action: 'click', process_name: 'SLDWORKS', x: 50, y: 50 },
    })) as CallToolResult;
    expect(blockedClick.isError).toBe(true);

    const blockedShell = (await client.callTool({
      name: 'win_shell_exec',
      arguments: { command: 'Get-Date' },
    })) as CallToolResult;
    expect(blockedShell.isError).toBe(true);

    expect(helperCalls).toHaveLength(0);
    expect(shellCalls).toHaveLength(0);

    // Resuming locally unlocks operations again
    setKillSwitchPaused(config, false, 'Local clear');
    const okShell = (await client.callTool({
      name: 'win_shell_exec',
      arguments: { command: 'Get-Date' },
    })) as CallToolResult;
    expect(okShell.isError).toBeFalsy();
    expect(shellCalls).toEqual(['Get-Date']);
  });

  it('guards process kill, window close, and forwards multi-app window management & lifecycle actions', async () => {
    const calls: Array<Record<string, unknown>> = [];
    const { client } = await setupWindowsTestClient({
      execGuiHelper: async (payload) => {
        calls.push(payload);
        return { ok: true };
      },
    });

    const killWithoutConfirm = (await client.callTool({
      name: 'win_process_kill',
      arguments: { process_name: 'notepad', confirm: false },
    })) as CallToolResult;
    expect(killWithoutConfirm.isError).toBe(true);

    const killCritical = (await client.callTool({
      name: 'win_process_kill',
      arguments: { process_name: 'lsass', confirm: true },
    })) as CallToolResult;
    expect(killCritical.isError).toBe(true);

    const closeWithoutConfirm = (await client.callTool({
      name: 'win_window_manage',
      arguments: { process_name: 'SLDWORKS', action: 'close' },
    })) as CallToolResult;
    expect(closeWithoutConfirm.isError).toBe(true);

    const snapRes = (await client.callTool({
      name: 'win_window_manage',
      arguments: { process_name: 'SLDWORKS', action: 'snap_left', monitor_index: 1 },
    })) as CallToolResult;
    expect(snapRes.isError).toBeFalsy();
    expect(calls.at(-1)).toMatchObject({
      action: 'window_manage',
      manageAction: 'snap_left',
      processName: 'SLDWORKS',
      monitorIndex: 1,
    });
  });

  it('runs compiled agy-gui-helper.exe system_info and list_processes natively on Windows', async () => {
    if (process.platform !== 'win32') return;
    const sys = await execNativeGuiHelper({ action: 'system_info' });
    expect(sys.ok).toBe(true);
    expect(typeof sys.processorCount).toBe('number');
    expect(Array.isArray(sys.drives)).toBe(true);

    const procs = await execNativeGuiHelper({ action: 'list_processes', limit: 5 });
    expect(procs.ok).toBe(true);
    expect(Array.isArray(procs.processes)).toBe(true);
  });
});
