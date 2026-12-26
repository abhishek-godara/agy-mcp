import fsPromises from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { afterEach, describe, expect, it } from 'vitest';
import { createBridgeApp } from '../src/app.js';
import { loadConfig } from '../src/config.js';
import { readAuditTail } from '../src/security/audit-log.js';
import { setKillSwitchPaused } from '../src/security/guardrails.js';
import {
  ShellSessionManager,
  ShellSessionNotFoundError,
  type PtyFactory,
  type PtyProcessLike,
  type PtySpawnOptions,
} from '../src/shell/session-manager.js';
import { registerWindowsTools } from '../src/tools/windows-tools.js';

class MockPtyProcess implements PtyProcessLike {
  readonly pid: number;
  readonly cols: number;
  readonly rows: number;
  readonly file: string;
  readonly args: string[];
  readonly options: PtySpawnOptions;
  readonly writes: string[] = [];
  killCount = 0;

  private dataListeners = new Set<(data: string) => void>();
  private exitListeners = new Set<(event: { exitCode: number; signal?: number }) => void>();
  private exited = false;

  constructor(pid: number, file: string, args: string[], options: PtySpawnOptions) {
    this.pid = pid;
    this.file = file;
    this.args = args;
    this.options = options;
    this.cols = options.cols;
    this.rows = options.rows;
  }

  onData(listener: (data: string) => void) {
    this.dataListeners.add(listener);
    return {
      dispose: () => {
        this.dataListeners.delete(listener);
      },
    };
  }

  onExit(listener: (event: { exitCode: number; signal?: number }) => void) {
    this.exitListeners.add(listener);
    return {
      dispose: () => {
        this.exitListeners.delete(listener);
      },
    };
  }

  write(data: string): void {
    this.writes.push(data);
  }

  kill(): void {
    this.killCount += 1;
    if (!this.exited) {
      this.emitExit(1, 9);
    }
  }

  emitData(chunk: string): void {
    for (const listener of Array.from(this.dataListeners)) {
      listener(chunk);
    }
  }

  emitExit(exitCode: number, signal?: number): void {
    if (this.exited) return;
    this.exited = true;
    for (const listener of Array.from(this.exitListeners)) {
      listener({ exitCode, ...(signal !== undefined ? { signal } : {}) });
    }
  }
}

function createMockPtyHarness(onSpawn?: (pty: MockPtyProcess) => void) {
  let nextPid = 41000;
  const spawned: MockPtyProcess[] = [];
  const killedPids: number[] = [];

  const ptyFactory: PtyFactory = (file, args, options) => {
    const pty = new MockPtyProcess(nextPid++, file, args, options);
    spawned.push(pty);
    onSpawn?.(pty);
    return pty;
  };

  const killProcessTreeFn = async (pid: number) => {
    killedPids.push(pid);
  };

  return { spawned, killedPids, ptyFactory, killProcessTreeFn };
}

describe('ConPTY ShellSessionManager & win_shell_session MCP tool', () => {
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

  async function createTestDirs() {
    const rootDir = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'agy-shell-test-'));
    tempRoots.push(rootDir);
    const workspaceDir = path.join(rootDir, 'workspace');
    const dataDir = path.join(rootDir, 'data');
    const auditLogDir = path.join(rootDir, 'logs');
    await Promise.all([
      fsPromises.mkdir(workspaceDir, { recursive: true }),
      fsPromises.mkdir(dataDir, { recursive: true }),
    ]);
    return { rootDir, workspaceDir, dataDir, auditLogDir };
  }

  it('spawns powershell, pwsh, and cmd with ConPTY dimensions and runs interactive REPL workflow', async () => {
    const harness = createMockPtyHarness((pty) => {
      // Simulate interactive REPL prompt without trailing newline
      setTimeout(() => {
        pty.emitData('Python 3.12.0\r\n>>> ');
      }, 5);
    });

    const manager = new ShellSessionManager({
      ptyFactory: harness.ptyFactory,
      killProcessTreeFn: harness.killProcessTreeFn,
      ringBufferLines: 100,
    });
    closers.push(() => manager.shutdown());

    const started = await manager.startSession({
      shell: 'pwsh',
      cwd: 'D:\\workspace',
      command: 'python',
      cols: 160,
      rows: 45,
      waitMs: 40,
    });

    expect(harness.spawned).toHaveLength(1);
    const pty = harness.spawned[0]!;
    expect(pty.file).toBe('pwsh.exe');
    expect(pty.args).toEqual(['-NoLogo', '-NoProfile']);
    expect(pty.options.useConpty).toBe(true);
    expect(pty.options.cols).toBe(160);
    expect(pty.options.rows).toBe(45);
    expect(pty.options.cwd).toBe('D:\\workspace');
    expect(pty.writes).toEqual(['python\r']);

    expect(started.status).toBe('running');
    expect(started.pid).toBe(pty.pid);
    expect(started.shell).toBe('pwsh');
    expect(started.cols).toBe(160);
    expect(started.rows).toBe(45);
    expect(started.lines).toEqual(['Python 3.12.0', '>>> ']);

    // Write interactive REPL expression and receive response
    const writePromise = manager.writeSession({
      sessionId: started.session_id,
      input: 'print(21 * 2)',
      waitMs: 40,
    });
    setTimeout(() => {
      pty.emitData('print(21 * 2)\r\n42\r\n>>> ');
    }, 5);
    const writeRes = await writePromise;

    expect(pty.writes[1]).toBe('print(21 * 2)\r');
    expect(writeRes.lines).toEqual(['>>> print(21 * 2)', '42', '>>> ']);

    // Send Ctrl+C control key
    const ctrlPromise = manager.writeSession({
      sessionId: started.session_id,
      controlKey: 'ctrl_c',
      waitMs: 30,
    });
    setTimeout(() => {
      pty.emitData('^C\r\nKeyboardInterrupt\r\n>>> ');
    }, 5);
    const ctrlRes = await ctrlPromise;
    expect(pty.writes[2]).toBe('\x03');
    expect(ctrlRes.output).toContain('KeyboardInterrupt');

    // Also verify cmd shell executable resolution
    const cmdStarted = await manager.startSession({
      shell: 'cmd',
      cwd: 'D:\\workspace',
      waitMs: 10,
    });
    expect(harness.spawned[1]!.file).toBe('cmd.exe');
    expect(cmdStarted.shell).toBe('cmd');

    // Terminate cleanly and verify killProcessTree + pty.kill
    const termRes = await manager.terminateSession(started.session_id);
    expect(termRes.terminated).toBe(true);
    expect(termRes.alreadyStopped).toBe(false);
    expect(termRes.status).toBe('terminated');
    expect(harness.killedPids).toContain(pty.pid);
    expect(pty.killCount).toBe(1);

    // Writing to a terminated session fails cleanly
    await expect(
      manager.writeSession({ sessionId: started.session_id, input: 'whoami', waitMs: 0 })
    ).rejects.toThrow(/not running/i);

    // Repeat terminate is idempotent
    const repeatTerm = await manager.terminateSession(started.session_id);
    expect(repeatTerm.alreadyStopped).toBe(true);
  });

  it('paginates RingBuffer output with positive offsets, negative tail offsets, and bounded truncation', async () => {
    const harness = createMockPtyHarness();
    const manager = new ShellSessionManager({
      ptyFactory: harness.ptyFactory,
      killProcessTreeFn: harness.killProcessTreeFn,
      ringBufferLines: 20,
    });
    closers.push(() => manager.shutdown());

    const started = await manager.startSession({
      shell: 'powershell',
      cwd: 'D:\\workspace',
      waitMs: 0,
    });
    const pty = harness.spawned[0]!;

    // Emit 15 lines first (no truncation yet)
    for (let i = 0; i < 15; i++) {
      pty.emitData(`line-${i}\r\n`);
    }

    const page1 = manager.readSession({ sessionId: started.session_id, offset: 0, length: 6 });
    expect(page1.lines).toEqual(['line-0', 'line-1', 'line-2', 'line-3', 'line-4', 'line-5']);
    expect(page1.effectiveOffset).toBe(0);
    expect(page1.nextOffset).toBe(6);
    expect(page1.hasMore).toBe(true);
    expect(page1.truncated).toBe(false);

    const page2 = manager.readSession({
      sessionId: started.session_id,
      offset: page1.nextOffset,
      length: 10,
    });
    expect(page2.lines).toHaveLength(9);
    expect(page2.lines[0]).toBe('line-6');
    expect(page2.lines[8]).toBe('line-14');
    expect(page2.nextOffset).toBe(15);
    expect(page2.hasMore).toBe(false);

    // Negative tail offset
    const tail = manager.readSession({ sessionId: started.session_id, offset: -4 });
    expect(tail.lines).toEqual(['line-11', 'line-12', 'line-13', 'line-14']);
    expect(tail.effectiveOffset).toBe(11);
    expect(tail.hasMore).toBe(false);

    // Negative tail offset with explicit length
    const tailSlice = manager.readSession({ sessionId: started.session_id, offset: -5, length: 2 });
    expect(tailSlice.lines).toEqual(['line-10', 'line-11']);
    expect(tailSlice.hasMore).toBe(true);

    // Overflow RingBuffer capacity (push 35 more lines -> 50 total, buffer holds last 20: line-30..line-49)
    for (let i = 15; i < 50; i++) {
      pty.emitData(`line-${i}\r\n`);
    }

    const afterWrap = manager.readSession({ sessionId: started.session_id, offset: 0, length: 5 });
    expect(afterWrap.truncated).toBe(true);
    expect(afterWrap.bufferedLines).toBe(20);
    expect(afterWrap.totalLines).toBe(50);
    expect(afterWrap.droppedLines).toBe(30);
    expect(afterWrap.effectiveOffset).toBe(30);
    expect(afterWrap.lines).toEqual(['line-30', 'line-31', 'line-32', 'line-33', 'line-34']);
    expect(afterWrap.nextOffset).toBe(35);
    expect(afterWrap.hasMore).toBe(true);

    expect(() => manager.readSession({ sessionId: 'sh_missing' })).toThrow(ShellSessionNotFoundError);
  });

  it('masks sensitive secrets in PTY output including secrets split across chunks', async () => {
    const harness = createMockPtyHarness();
    const manager = new ShellSessionManager({
      ptyFactory: harness.ptyFactory,
      killProcessTreeFn: harness.killProcessTreeFn,
    });
    closers.push(() => manager.shutdown());

    const started = await manager.startSession({
      shell: 'powershell',
      cwd: 'D:\\workspace',
      waitMs: 0,
    });
    const pty = harness.spawned[0]!;

    pty.emitData('Authorization: Bearer super_secret_token_value_123456\r\n');
    // Secret split across two chunks
    pty.emitData('API_KEY=sk-proj-');
    pty.emitData('1234567890abcdefghijklmnop\r\n');
    pty.emitData('token=ghp_1234567890abcdefghijklmnop');

    const read = manager.readSession({ sessionId: started.session_id, offset: 0, length: 10 });
    expect(read.output).not.toContain('super_secret_token_value_123456');
    expect(read.output).not.toContain('sk-proj-1234567890abcdefghijklmnop');
    expect(read.output).not.toContain('ghp_1234567890abcdefghijklmnop');
    expect(read.output).toContain('[REDACTED]');
  });

  it('enforces max concurrent sessions, prunes retained exited sessions, and reaps idle sessions', async () => {
    let fakeNow = 1_700_000_000_000;
    const harness = createMockPtyHarness();
    const manager = new ShellSessionManager({
      ptyFactory: harness.ptyFactory,
      killProcessTreeFn: harness.killProcessTreeFn,
      maxConcurrentSessions: 2,
      maxRetainedExitedSessions: 2,
      idleTimeoutMs: 60_000,
      now: () => fakeNow,
    });
    closers.push(() => manager.shutdown());

    const s1 = await manager.startSession({ cwd: 'D:\\workspace', waitMs: 0 });
    const s2 = await manager.startSession({ cwd: 'D:\\workspace', waitMs: 0 });

    // Exceeding concurrent cap fails
    await expect(manager.startSession({ cwd: 'D:\\workspace', waitMs: 0 })).rejects.toThrow(
      /Maximum concurrent shell sessions reached/i
    );

    // Advance time 40s, touch s2 so only s1 becomes idle at +70s
    fakeNow += 40_000;
    manager.readSession({ sessionId: s2.session_id });

    fakeNow += 30_000;
    const reaped = await manager.reapIdleSessions();
    expect(reaped).toEqual([s1.session_id]);

    const listAfterReap = manager.listSessions();
    expect(listAfterReap.activeCount).toBe(1);
    expect(listAfterReap.exitedCount).toBe(1);

    // Start & exit two more sessions to verify maxRetainedExitedSessions=2 prunes the oldest exited session
    fakeNow += 1_000;
    const s3 = await manager.startSession({ cwd: 'D:\\workspace', waitMs: 0 });
    harness.spawned[2]!.emitExit(0);

    fakeNow += 1_000;
    const s4 = await manager.startSession({ cwd: 'D:\\workspace', waitMs: 0 });
    harness.spawned[3]!.emitExit(0);

    const listed = manager.listSessions();
    expect(listed.activeCount).toBe(1);
    expect(listed.exitedCount).toBe(2);
    const ids = listed.sessions.map((s) => s.session_id);
    expect(ids).not.toContain(s1.session_id);
    expect(ids).toContain(s2.session_id);
    expect(ids).toContain(s3.session_id);
    expect(ids).toContain(s4.session_id);
  });

  it('enforces guardrails, confirm=true, kill switch, admin ACL, and audit logging via win_shell_session MCP tool', async () => {
    const { workspaceDir, dataDir, auditLogDir } = await createTestDirs();
    const config = loadConfig({
      ALLOWED_WORKSPACE_ROOT: workspaceDir,
      DATA_DIR: dataDir,
      AUDIT_LOG_DIR: auditLogDir,
      AGY_CDP_PORT: '0',
      AGY_ALLOW_LOCAL_UNAUTHENTICATED: 'true',
      LOG_LEVEL: 'silent',
    });

    const harness = createMockPtyHarness((pty) => {
      setTimeout(() => pty.emitData('ready\r\n'), 5);
    });
    const manager = new ShellSessionManager({
      config,
      ptyFactory: harness.ptyFactory,
      killProcessTreeFn: harness.killProcessTreeFn,
    });
    closers.push(() => manager.shutdown());

    const server = new McpServer({ name: 'shell-session-test', version: '1.0.0' });
    registerWindowsTools(server, { config, shellSessionManager: manager });
    const client = new Client({ name: 'shell-session-client', version: '1.0.0' });
    const [ct, st] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(st), client.connect(ct)]);
    closers.push(async () => {
      await client.close();
      await server.close();
    });

    // 1. Unsafe command blocked on start
    const blockedStart = (await client.callTool({
      name: 'win_shell_session',
      arguments: { action: 'start', command: 'diskpart', wait_ms: 0 },
    })) as CallToolResult;
    expect(blockedStart.isError).toBe(true);
    expect(harness.spawned).toHaveLength(0);

    // 2. Mutating command rejected on start without confirm=true
    const unconfirmedStart = (await client.callTool({
      name: 'win_shell_session',
      arguments: { action: 'start', command: 'Remove-Item foo.txt', wait_ms: 0 },
    })) as CallToolResult;
    expect(unconfirmedStart.isError).toBe(true);
    expect(harness.spawned).toHaveLength(0);

    // 3. Protected working_dir path rejected on start
    const blockedDir = (await client.callTool({
      name: 'win_shell_session',
      arguments: { action: 'start', working_dir: '\\\\attacker\\share', wait_ms: 0 },
    })) as CallToolResult;
    expect(blockedDir.isError).toBe(true);
    expect(harness.spawned).toHaveLength(0);

    // 4. Read-only initial command succeeds without confirm
    const started = (await client.callTool({
      name: 'win_shell_session',
      arguments: { action: 'start', shell: 'powershell', command: 'whoami', wait_ms: 30 },
    })) as CallToolResult;
    expect(started.isError).toBeFalsy();
    const startData = started.structuredContent as { session_id: string; pid: number; status: string };
    expect(startData.session_id).toMatch(/^sh_/);
    expect(startData.status).toBe('running');

    // 5. Unsafe command blocked on write (even with control char prefix)
    const blockedWrite = (await client.callTool({
      name: 'win_shell_session',
      arguments: {
        action: 'write',
        session_id: startData.session_id,
        input: '\x03powershell -enc ZQBjAGgAbwA=',
        confirm: true,
        wait_ms: 0,
      },
    })) as CallToolResult;
    expect(blockedWrite.isError).toBe(true);

    // 6. Mutating command on write requires confirm=true
    const unconfirmedWrite = (await client.callTool({
      name: 'win_shell_session',
      arguments: {
        action: 'write',
        session_id: startData.session_id,
        input: 'npm run dev',
        wait_ms: 0,
      },
    })) as CallToolResult;
    expect(unconfirmedWrite.isError).toBe(true);

    // 7. Mutating command on write succeeds with confirm=true
    const confirmedWrite = (await client.callTool({
      name: 'win_shell_session',
      arguments: {
        action: 'write',
        session_id: startData.session_id,
        input: 'npm run dev',
        confirm: true,
        wait_ms: 10,
      },
    })) as CallToolResult;
    expect(confirmedWrite.isError).toBeFalsy();

    // 8. Pure control key succeeds without confirm=true
    const ctrlWrite = (await client.callTool({
      name: 'win_shell_session',
      arguments: {
        action: 'write',
        session_id: startData.session_id,
        control_key: 'ctrl_c',
        wait_ms: 0,
      },
    })) as CallToolResult;
    expect(ctrlWrite.isError).toBeFalsy();

    // 9. Read & list succeed
    const readRes = (await client.callTool({
      name: 'win_shell_session',
      arguments: { action: 'read', session_id: startData.session_id, offset: 0, length: 20 },
    })) as CallToolResult;
    expect(readRes.isError).toBeFalsy();
    expect((readRes.structuredContent as { output: string }).output).toContain('ready');

    const listRes = (await client.callTool({
      name: 'win_shell_session',
      arguments: { action: 'list' },
    })) as CallToolResult;
    expect(listRes.isError).toBeFalsy();
    expect((listRes.structuredContent as { activeCount: number }).activeCount).toBe(1);

    // 10. Kill switch blocks EVERY action (including read, list, terminate)
    setKillSwitchPaused(config, true, 'Emergency pause');
    for (const args of [
      { action: 'start', wait_ms: 0 },
      { action: 'write', session_id: startData.session_id, control_key: 'ctrl_c', wait_ms: 0 },
      { action: 'read', session_id: startData.session_id },
      { action: 'list' },
      { action: 'terminate', session_id: startData.session_id },
    ]) {
      const res = (await client.callTool({
        name: 'win_shell_session',
        arguments: args,
      })) as CallToolResult;
      expect(res.isError).toBe(true);
    }

    // Resume locally and terminate cleanly
    setKillSwitchPaused(config, false, 'Resumed');
    const termRes = (await client.callTool({
      name: 'win_shell_session',
      arguments: { action: 'terminate', session_id: startData.session_id },
    })) as CallToolResult;
    expect(termRes.isError).toBeFalsy();
    expect((termRes.structuredContent as { status: string }).status).toBe('terminated');

    // Verify audit log recorded ok and blocked entries
    const auditTail = await readAuditTail(auditLogDir, 50);
    expect(auditTail.entries.some((e) => e.tool === 'win_shell_session' && e.action === 'start' && e.status === 'ok')).toBe(true);
    expect(auditTail.entries.some((e) => e.tool === 'win_shell_session' && e.action === 'read' && e.status === 'blocked')).toBe(true);
    expect(auditTail.entries.some((e) => e.tool === 'win_shell_session' && e.action === 'terminate' && e.status === 'ok')).toBe(true);
  });

  it('denies restricted callers via requireAdmin ACL policy', async () => {
    const { workspaceDir, dataDir, auditLogDir } = await createTestDirs();
    const config = loadConfig({
      ALLOWED_WORKSPACE_ROOT: workspaceDir,
      DATA_DIR: dataDir,
      AUDIT_LOG_DIR: auditLogDir,
      AGY_CDP_PORT: '0',
      AGY_ALLOW_LOCAL_UNAUTHENTICATED: 'false',
      AGY_ENFORCE_CLIENT_ACLS: 'true',
      LOG_LEVEL: 'silent',
    });

    const harness = createMockPtyHarness();
    const manager = new ShellSessionManager({
      config,
      ptyFactory: harness.ptyFactory,
      killProcessTreeFn: harness.killProcessTreeFn,
    });
    closers.push(() => manager.shutdown());

    const server = new McpServer({ name: 'acl-test', version: '1.0.0' });
    registerWindowsTools(server, { config, shellSessionManager: manager });
    const client = new Client({ name: 'restricted-client', version: '1.0.0' });
    const [ct, st] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(st), client.connect(ct)]);
    closers.push(async () => {
      await client.close();
      await server.close();
    });

    const denied = (await client.callTool({
      name: 'win_shell_session',
      arguments: { action: 'list' },
    })) as CallToolResult;
    expect(denied.isError).toBe(true);
    expect(denied.content[0]?.type === 'text' ? denied.content[0].text : '').toMatch(/requires the Main Admin/i);
  });

  it('terminates all active shell sessions when createBridgeApp().close() is called', async () => {
    const { workspaceDir, dataDir, auditLogDir } = await createTestDirs();
    const config = loadConfig({
      ALLOWED_WORKSPACE_ROOT: workspaceDir,
      DATA_DIR: dataDir,
      AUDIT_LOG_DIR: auditLogDir,
      AGY_CDP_PORT: '0',
      LOG_LEVEL: 'silent',
    });

    const harness = createMockPtyHarness();
    const shellSessionManager = new ShellSessionManager({
      config,
      ptyFactory: harness.ptyFactory,
      killProcessTreeFn: harness.killProcessTreeFn,
    });

    const bridge = createBridgeApp({ config, shellSessionManager });

    const s1 = await bridge.shellSessionManager.startSession({ cwd: workspaceDir, waitMs: 0 });
    const s2 = await bridge.shellSessionManager.startSession({ cwd: workspaceDir, waitMs: 0 });
    expect(bridge.shellSessionManager.listSessions().activeCount).toBe(2);

    await bridge.close();

    expect(bridge.shellSessionManager.listSessions().activeCount).toBe(0);
    expect(harness.killedPids).toEqual(expect.arrayContaining([s1.pid, s2.pid]));
    expect(harness.spawned[0]!.killCount).toBe(1);
    expect(harness.spawned[1]!.killCount).toBe(1);
  });
});
