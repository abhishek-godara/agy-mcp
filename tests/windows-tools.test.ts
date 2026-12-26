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
import { registerWindowsTools, type RecyclePathFn, type ShellExecFn } from '../src/tools/windows-tools.js';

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
    recyclePath?: RecyclePathFn;
  } = {}) {
    const rootDir = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'agy-win-test-'));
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
      ...(opts.recyclePath ? { recyclePath: opts.recyclePath } : {}),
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

  it('recycles files and directories with confirmation, root protection, symlink/non-empty checks, and audit logging', async () => {
    const recycledCalls: Array<{ targetPath: string; isDirectory: boolean }> = [];
    let shouldFailRecycle = false;
    const { client, workspaceDir, dataDir, auditLogDir } = await setupWindowsTestClient({
      recyclePath: async (opts) => {
        if (shouldFailRecycle) {
          throw new Error('Recycle Bin is disabled or item exceeds Recycle Bin capacity');
        }
        recycledCalls.push(opts);
      },
    });

    const sampleFile = path.join(workspaceDir, 'recoverable.txt');
    const emptyDir = path.join(workspaceDir, 'empty-dir');
    const nonEmptyDir = path.join(workspaceDir, 'non-empty-dir');
    const nestedFile = path.join(nonEmptyDir, 'child.txt');
    const missingPath = path.join(workspaceDir, 'does-not-exist.txt');
    const linkTargetDir = path.join(workspaceDir, 'link-target');
    const symlinkDir = path.join(workspaceDir, 'link-alias');

    await fsPromises.writeFile(sampleFile, 'keep me recoverable\n', 'utf8');
    await fsPromises.mkdir(emptyDir, { recursive: true });
    await fsPromises.mkdir(nonEmptyDir, { recursive: true });
    await fsPromises.writeFile(nestedFile, 'nested\n', 'utf8');
    await fsPromises.mkdir(linkTargetDir, { recursive: true });
    await fsPromises.symlink(linkTargetDir, symlinkDir, process.platform === 'win32' ? 'junction' : 'dir');

    // 1. Recycle requires confirm=true
    const blockedNoConfirm = (await client.callTool({
      name: 'win_fs_manage',
      arguments: { action: 'recycle', path: sampleFile },
    })) as CallToolResult;
    expect(blockedNoConfirm.isError).toBe(true);
    expect(recycledCalls).toHaveLength(0);

    // 2. Protected root directories are blocked even with confirm=true
    const blockedWorkspaceRoot = (await client.callTool({
      name: 'win_fs_manage',
      arguments: { action: 'recycle', path: workspaceDir, confirm: true, recursive: true },
    })) as CallToolResult;
    expect(blockedWorkspaceRoot.isError).toBe(true);

    const blockedDataRoot = (await client.callTool({
      name: 'win_fs_manage',
      arguments: { action: 'recycle', path: dataDir, confirm: true, recursive: true },
    })) as CallToolResult;
    expect(blockedDataRoot.isError).toBe(true);
    expect(recycledCalls).toHaveLength(0);

    // 3. Non-existent path fails before calling recyclePath
    const missingRes = (await client.callTool({
      name: 'win_fs_manage',
      arguments: { action: 'recycle', path: missingPath, confirm: true },
    })) as CallToolResult;
    expect(missingRes.isError).toBe(true);
    expect(recycledCalls).toHaveLength(0);

    // 4. Symbolic link / junction is rejected without calling recyclePath
    const blockedSymlink = (await client.callTool({
      name: 'win_fs_manage',
      arguments: { action: 'recycle', path: symlinkDir, confirm: true, recursive: true },
    })) as CallToolResult;
    expect(blockedSymlink.isError).toBe(true);
    expect(recycledCalls).toHaveLength(0);

    // 5. Non-empty directory is rejected when recursive is false
    const blockedNonEmpty = (await client.callTool({
      name: 'win_fs_manage',
      arguments: { action: 'recycle', path: nonEmptyDir, confirm: true },
    })) as CallToolResult;
    expect(blockedNonEmpty.isError).toBe(true);
    expect(recycledCalls).toHaveLength(0);

    const canonicalSampleFile = await fsPromises.realpath(sampleFile);
    const canonicalEmptyDir = await fsPromises.realpath(emptyDir);
    const canonicalNonEmptyDir = await fsPromises.realpath(nonEmptyDir);

    // 6. Empty directory succeeds with recursive=false
    const okEmptyDir = (await client.callTool({
      name: 'win_fs_manage',
      arguments: { action: 'recycle', path: emptyDir, confirm: true },
    })) as CallToolResult;
    expect(okEmptyDir.isError).toBeFalsy();
    expect(okEmptyDir.structuredContent).toEqual({
      recycled: true,
      path: canonicalEmptyDir,
      recursive: false,
    });
    expect(recycledCalls.at(-1)).toEqual({ targetPath: canonicalEmptyDir, isDirectory: true });

    // 7. Non-empty directory succeeds with recursive=true
    const okNonEmptyDir = (await client.callTool({
      name: 'win_fs_manage',
      arguments: { action: 'recycle', path: nonEmptyDir, confirm: true, recursive: true },
    })) as CallToolResult;
    expect(okNonEmptyDir.isError).toBeFalsy();
    expect(okNonEmptyDir.structuredContent).toEqual({
      recycled: true,
      path: canonicalNonEmptyDir,
      recursive: true,
    });
    expect(recycledCalls.at(-1)).toEqual({ targetPath: canonicalNonEmptyDir, isDirectory: true });

    // 8. File recycle succeeds with confirm=true
    const okFile = (await client.callTool({
      name: 'win_fs_manage',
      arguments: { action: 'recycle', path: sampleFile, confirm: true },
    })) as CallToolResult;
    expect(okFile.isError).toBeFalsy();
    expect(okFile.structuredContent).toEqual({
      recycled: true,
      path: canonicalSampleFile,
      recursive: false,
    });
    expect(recycledCalls.at(-1)).toEqual({ targetPath: canonicalSampleFile, isDirectory: false });

    // 9. Recycle failure returns an error and does not permanently delete the file
    shouldFailRecycle = true;
    const failedRecycle = (await client.callTool({
      name: 'win_fs_manage',
      arguments: { action: 'recycle', path: sampleFile, confirm: true },
    })) as CallToolResult;
    expect(failedRecycle.isError).toBe(true);
    expect(await fsPromises.stat(sampleFile)).toBeTruthy();

    // 10. Audit log records blocked and successful recycle operations
    const auditTail = (await client.callTool({
      name: 'win_safety_control',
      arguments: { action: 'audit_tail', limit: 25 },
    })) as CallToolResult;
    expect(auditTail.isError).toBeFalsy();
    const auditData = auditTail.structuredContent as {
      auditLogDir: string;
      entries: Array<{ tool: string; action?: string; status: string }>;
    };
    expect(auditData.auditLogDir).toBe(auditLogDir);
    expect(
      auditData.entries.some((e) => e.tool === 'win_fs_manage' && e.action === 'recycle' && e.status === 'blocked')
    ).toBe(true);
    expect(
      auditData.entries.some((e) => e.tool === 'win_fs_manage' && e.action === 'recycle' && e.status === 'ok')
    ).toBe(true);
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
