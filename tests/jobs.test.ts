import { spawn, type ChildProcess } from 'node:child_process';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { afterEach, describe, expect, it } from 'vitest';
import { loadConfig, type AppConfig } from '../src/config.js';
import {
  assertDirectoryExists,
  buildAgyArgs,
  JobManager,
  JobNotFoundError,
} from '../src/jobs/manager.js';
import {
  detectQuotaFromOutput,
  detectQuotaInText,
  parseAgyErrorLine,
  QUOTA_EXCEEDED_MESSAGE,
} from '../src/jobs/quota.js';
import { RingBuffer } from '../src/jobs/ring-buffer.js';
import type { ChildProcessLike, SpawnFn } from '../src/jobs/types.js';
import { registerAgentTools } from '../src/tools/agent-tools.js';
import { registerHealthTools } from '../src/tools/health-tools.js';

interface FakeProcess extends ChildProcessLike {
  stdout: PassThrough;
  stderr: PassThrough;
  killCalls: Array<NodeJS.Signals | number | undefined>;
  emitClose: (code: number | null, signal?: NodeJS.Signals | null) => void;
}

function createFakeProcess(pid = 424242): FakeProcess {
  const emitter = new EventEmitter() as FakeProcess;
  emitter.pid = pid;
  emitter.stdout = new PassThrough();
  emitter.stderr = new PassThrough();
  emitter.killed = false;
  emitter.exitCode = null;
  emitter.signalCode = null;
  emitter.killCalls = [];
  emitter.kill = (signal?: NodeJS.Signals | number): boolean => {
    emitter.killCalls.push(signal);
    emitter.killed = true;
    return true;
  };
  emitter.emitClose = (code: number | null, signal: NodeJS.Signals | null = null) => {
    emitter.exitCode = code;
    emitter.signalCode = signal;
    emitter.stdout.end();
    emitter.stderr.end();
    emitter.emit('close', code, signal);
  };
  return emitter;
}

function createTempContext(): {
  rootDir: string;
  workspaceDir: string;
  projectDir: string;
  dataDir: string;
  geminiHomeDir: string;
  config: AppConfig;
} {
  const rootDir = fs.realpathSync.native(
    fs.mkdtempSync(path.join(os.tmpdir(), 'agy-mcp-jobs-test-'))
  );
  const workspaceDir = path.join(rootDir, 'workspace');
  const projectDir = path.join(workspaceDir, 'demo-project');
  const dataDir = path.join(rootDir, 'data');
  const geminiHomeDir = path.join(rootDir, 'gemini-home');

  fs.mkdirSync(projectDir, { recursive: true });
  fs.mkdirSync(dataDir, { recursive: true });
  fs.mkdirSync(geminiHomeDir, { recursive: true });

  const config = loadConfig({
    ALLOWED_WORKSPACE_ROOT: workspaceDir,
    DATA_DIR: dataDir,
    GEMINI_HOME_DIR: geminiHomeDir,
    AGY_BIN: 'agy.exe',
    AGY_DEFAULT_SANDBOX_MODE: 'auto',
    AGY_USE_SANDBOX: 'true',
    AGY_TASK_TIMEOUT_MS: '30000',
    AGY_STRICT_VISIBLE_MODE: 'false',
    AGY_ALLOW_LOCAL_UNAUTHENTICATED: 'true',
    JOB_RING_BUFFER_LINES: '20',
    LOG_LEVEL: 'silent',
  });

  return { rootDir, workspaceDir, projectDir, dataDir, geminiHomeDir, config };
}

function isPidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    return code === 'EPERM';
  }
}

async function waitForCondition(
  predicate: () => boolean | Promise<boolean>,
  timeoutMs = 5000,
  intervalMs = 25
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await predicate()) {
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, intervalMs));
  }
  throw new Error(`Timed out after ${timeoutMs}ms waiting for condition`);
}

describe('RingBuffer', () => {
  it('retains only the newest capacity items without unbounded growth', () => {
    const rb = new RingBuffer<string>(5);
    for (let i = 1; i <= 12; i++) {
      rb.push(`line-${i}`);
    }

    expect(rb.capacity).toBe(5);
    expect(rb.size).toBe(5);
    expect(rb.totalPushed).toBe(12);
    expect(rb.truncated).toBe(true);
    expect(rb.getAll()).toEqual(['line-8', 'line-9', 'line-10', 'line-11', 'line-12']);
    expect(rb.tail(3)).toEqual(['line-10', 'line-11', 'line-12']);
    expect(rb.tail(0)).toEqual([]);
    expect(rb.tail(99)).toEqual(['line-8', 'line-9', 'line-10', 'line-11', 'line-12']);

    rb.clear();
    expect(rb.size).toBe(0);
    expect(rb.totalPushed).toBe(0);
    expect(rb.getAll()).toEqual([]);
  });

  it('rejects non-positive or non-integer capacities', () => {
    expect(() => new RingBuffer<string>(0)).toThrow();
    expect(() => new RingBuffer<string>(-4)).toThrow();
    expect(() => new RingBuffer<string>(2.5)).toThrow();
  });
});

describe('Quota & Rate-Limit Detection', () => {
  it.each([
    'HTTP 429 Too Many Requests',
    'RESOURCE_EXHAUSTED',
    'resource_exhausted: upstream',
    'Your AI credits balance is too low to continue.',
    'Organization spend-cap reached',
    'Account prepaid-balance exhausted',
    'Reached weekly quota limit',
    'Exceeded daily quota for model',
    'API quota exceeded',
    'Request hit rate limit',
    'google.rpc.QuotaFailure details',
  ])('detects quota signal in text: %s', (sample) => {
    expect(detectQuotaInText(sample)).not.toBeNull();
  });

  it('parses AGY_ERROR JSON lines and detects 429 / gRPC 8 / RESOURCE_EXHAUSTED', () => {
    const parsed = parseAgyErrorLine(
      'AGY_ERROR: {"short_error":"Too many requests","canonical_status":"RESOURCE_EXHAUSTED","http_code":429,"retryable":false}'
    );
    expect(parsed).not.toBeNull();

    const res1 = detectQuotaFromOutput({
      exitCode: 3,
      agyErrors: parsed ? [parsed] : [],
    });
    expect(res1.detected).toBe(true);
    expect(res1.source).toBe('agy_error');
    expect(res1.message).toBe(QUOTA_EXCEEDED_MESSAGE);

    const res2 = detectQuotaFromOutput({
      exitCode: 3,
      agyErrors: [{ short_error: 'exhausted', grpc_code: 8 }],
    });
    expect(res2.detected).toBe(true);
    expect(res2.reason).toBe('RESOURCE_EXHAUSTED');
  });

  it('avoids false positives on bare 429 when process succeeds and handles non-quota exit code 3 failures', () => {
    const okResult = detectQuotaFromOutput({
      exitCode: 0,
      stdoutLines: ['Updated line 429 in src/app.ts'],
    });
    expect(okResult.detected).toBe(false);

    const serverError = detectQuotaFromOutput({
      exitCode: 3,
      agyErrors: [{ short_error: 'internal error', http_code: 500, status: 'INTERNAL' }],
      stderrLines: ['AGY_ERROR: {"short_error":"internal error","http_code":500}'],
    });
    expect(serverError.detected).toBe(false);
  });
});

describe('JobManager (deterministic mocked spawn)', () => {
  const tempRoots: string[] = [];
  const managers: JobManager[] = [];

  afterEach(async () => {
    while (managers.length > 0) {
      const manager = managers.pop();
      if (manager) {
        await manager.cancelAll();
      }
    }
    while (tempRoots.length > 0) {
      const dir = tempRoots.pop();
      if (dir) {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  it('builds exact agy CLI arguments for defaults, overrides, and mode=default', () => {
    expect(
      buildAgyArgs({
        prompt: 'Inspect repo',
        mode: 'auto',
        sandbox: true,
      })
    ).toEqual(['-p', 'Inspect repo', '--output-format', 'stream-json', '--sandbox', '--mode', 'auto']);

    expect(
      buildAgyArgs({
        prompt: 'Plan change',
        mode: 'default',
        sandbox: false,
        model: 'gemini-4-hydrogen-high',
        effort: 'xhigh',
      })
    ).toEqual([
      '-p',
      'Plan change',
      '--output-format',
      'stream-json',
      '--model',
      'gemini-4-hydrogen-high',
      '--effort',
      'xhigh',
    ]);

    expect(
      buildAgyArgs({
        prompt: 'Edit freely',
        mode: 'default',
        sandbox: false,
        skipPermissions: true,
      })
    ).toEqual([
      '-p',
      'Edit freely',
      '--output-format',
      'stream-json',
      '--dangerously-skip-permissions',
    ]);
  });

  it('starts jobs immediately without blocking, parses NDJSON stream-json, and uses bridge-preferences effort fallback', async () => {
    const ctx = createTempContext();
    tempRoots.push(ctx.rootDir);

    fs.writeFileSync(
      path.join(ctx.dataDir, 'bridge-preferences.json'),
      JSON.stringify({ defaultEffort: 'high' }),
      'utf8'
    );

    const spawned: Array<{
      command: string;
      args: readonly string[];
      cwd: unknown;
      shell: unknown;
      windowsHide: unknown;
      proc: FakeProcess;
    }> = [];

    const mockSpawn: SpawnFn = (command, args, options) => {
      const proc = createFakeProcess();
      spawned.push({
        command,
        args,
        cwd: options.cwd,
        shell: options.shell,
        windowsHide: options.windowsHide,
        proc,
      });
      return proc;
    };

    const manager = new JobManager({ config: ctx.config, spawn: mockSpawn });
    managers.push(manager);

    const startBegin = Date.now();
    const started = await manager.startJob({
      project_path: ctx.projectDir,
      prompt: 'Fix the failing test',
      model: 'gemini-4-hydrogen-high',
    });
    const elapsedMs = Date.now() - startBegin;

    expect(elapsedMs).toBeLessThan(500);
    expect(started.status).toBe('running');
    expect(started.effort).toBe('high');
    expect(started.sandbox).toBe(true);
    expect(started.mode).toBe('auto');

    expect(spawned).toHaveLength(1);
    expect(spawned[0].command).toBe('agy.exe');
    expect(spawned[0].shell).toBe(false);
    expect(spawned[0].windowsHide).toBe(true);
    expect(spawned[0].cwd).toBe(fs.realpathSync.native(ctx.projectDir));
    expect(spawned[0].args).toEqual([
      '-p',
      'Fix the failing test',
      '--output-format',
      'stream-json',
      '--sandbox',
      '--mode',
      'auto',
      '--model',
      'gemini-4-hydrogen-high',
      '--effort',
      'high',
    ]);

    const proc = spawned[0].proc;
    // Emit split NDJSON chunks across writes
    proc.stdout.write('{"event":"init","conversation_id":"conv-123","model":"gemini-4-hydrogen-high"}\n{"event":"step_');
    proc.stdout.write('update","step_update":{"type":"tool_use","tool_name":"read_file","status":"ok"}}\n');
    proc.stdout.write(
      '{"event":"result","result":{"conversation_id":"conv-123","status":"SUCCESS","response":"All tests fixed cleanly."}}\n'
    );
    proc.emitClose(0);

    await waitForCondition(() => manager.getJobStatus(started.job_id).status === 'completed');

    const status = manager.getJobStatus(started.job_id, 10);
    expect(status.status).toBe('completed');
    expect(status.exit_code).toBe(0);
    expect(status.conversation_id).toBe('conv-123');
    expect(status.summary).toBe('All tests fixed cleanly.');
    expect(status.quota_message).toBeUndefined();
    expect(status.tail_lines.some((line) => line.includes('[init] conversation=conv-123'))).toBe(true);
    expect(status.tail_lines.some((line) => line.includes('tool=read_file'))).toBe(true);
    expect(status.tail_lines.some((line) => line.includes('[result:SUCCESS]'))).toBe(true);
  });

  it('falls back gracefully to plain text output when stream-json is not emitted', async () => {
    const ctx = createTempContext();
    tempRoots.push(ctx.rootDir);

    let proc!: FakeProcess;
    const manager = new JobManager({
      config: ctx.config,
      spawn: () => {
        proc = createFakeProcess();
        return proc;
      },
    });
    managers.push(manager);

    const started = await manager.startJob({
      project_path: ctx.projectDir,
      prompt: 'Plain text response',
      mode: 'default',
      sandbox: false,
    });

    proc.stdout.write('Plain line 1\nPlain line 2\n');
    proc.emitClose(0);

    await waitForCondition(() => manager.getJobStatus(started.job_id).status === 'completed');
    const status = manager.getJobStatus(started.job_id);
    expect(status.summary).toBe('Plain line 1\nPlain line 2');
    expect(status.tail_lines).toContain('Plain line 1');
    expect(status.tail_lines).toContain('Plain line 2');
  });

  it('transitions jobs to quota_exceeded with exact manual-switch message on AGY_ERROR / stream-json / stderr quota hits', async () => {
    const ctx = createTempContext();
    tempRoots.push(ctx.rootDir);

    const procs: FakeProcess[] = [];
    const manager = new JobManager({
      config: ctx.config,
      spawn: () => {
        const proc = createFakeProcess();
        procs.push(proc);
        return proc;
      },
    });
    managers.push(manager);

    const jobA = await manager.startJob({ project_path: ctx.projectDir, prompt: 'Task A' });
    procs[0].stderr.write(
      'AGY_ERROR: {"short_error":"Your AI credits balance is too low to continue.","http_code":429}\n'
    );
    procs[0].emitClose(3);

    const jobB = await manager.startJob({ project_path: ctx.projectDir, prompt: 'Task B' });
    procs[1].stdout.write(
      '{"event":"result","result":{"status":"ERROR","error":"RESOURCE_EXHAUSTED: weekly quota"}}\n'
    );
    procs[1].emitClose(3);

    await waitForCondition(
      () =>
        manager.getJobStatus(jobA.job_id).status === 'quota_exceeded' &&
        manager.getJobStatus(jobB.job_id).status === 'quota_exceeded'
    );

    const statusA = manager.getJobStatus(jobA.job_id);
    const statusB = manager.getJobStatus(jobB.job_id);
    expect(statusA.exit_code).toBe(3);
    expect(statusA.quota_message).toBe(QUOTA_EXCEEDED_MESSAGE);
    expect(statusB.quota_message).toBe(QUOTA_EXCEEDED_MESSAGE);
  });

  it('enforces maxConcurrentJobs queueing and cancels queued jobs cleanly', async () => {
    const ctx = createTempContext();
    tempRoots.push(ctx.rootDir);

    const procs: FakeProcess[] = [];
    const manager = new JobManager({
      config: ctx.config,
      maxConcurrentJobs: 1,
      spawn: () => {
        const proc = createFakeProcess();
        procs.push(proc);
        return proc;
      },
    });
    managers.push(manager);

    const j1 = await manager.startJob({ project_path: ctx.projectDir, prompt: 'First' });
    const j2 = await manager.startJob({ project_path: ctx.projectDir, prompt: 'Second' });
    const j3 = await manager.startJob({ project_path: ctx.projectDir, prompt: 'Third' });

    expect(j1.status).toBe('running');
    expect(j2.status).toBe('queued');
    expect(j3.status).toBe('queued');
    expect(procs).toHaveLength(1);

    // Cancel j2 while still queued -> never spawns
    const cancelled2 = await manager.cancelJob(j2.job_id);
    expect(cancelled2.status).toBe('cancelled');
    expect(procs).toHaveLength(1);

    // Finish j1 -> j3 auto-launches
    procs[0].emitClose(0);
    await waitForCondition(() => manager.getJobStatus(j3.job_id).status === 'running');
    expect(procs).toHaveLength(2);

    procs[1].emitClose(0);
    await waitForCondition(() => manager.getJobStatus(j3.job_id).status === 'completed');
  });

  it('enforces taskTimeoutMs and kills the process tree', async () => {
    const ctx = createTempContext();
    tempRoots.push(ctx.rootDir);

    let killCalled = false;
    let proc!: FakeProcess;

    const manager = new JobManager({
      config: ctx.config,
      taskTimeoutMs: 80,
      spawn: () => {
        proc = createFakeProcess();
        return proc;
      },
      killProcessTree: async () => {
        killCalled = true;
        proc.emitClose(null, 'SIGKILL');
      },
    });
    managers.push(manager);

    const started = await manager.startJob({
      project_path: ctx.projectDir,
      prompt: 'Hang forever',
    });

    await waitForCondition(() => manager.getJobStatus(started.job_id).status === 'failed');
    const status = manager.getJobStatus(started.job_id);
    expect(killCalled).toBe(true);
    expect(status.status).toBe('failed');
    expect(status.error).toContain('timed out');
  });

  it('rejects project_path outside ALLOWED_WORKSPACE_ROOT and flags disguised as model names', async () => {
    const ctx = createTempContext();
    tempRoots.push(ctx.rootDir);
    const outsideDir = path.join(ctx.rootDir, 'outside');
    fs.mkdirSync(outsideDir, { recursive: true });

    let spawnCount = 0;
    const manager = new JobManager({
      config: ctx.config,
      spawn: () => {
        spawnCount += 1;
        return createFakeProcess();
      },
    });
    managers.push(manager);

    await expect(
      manager.startJob({ project_path: outsideDir, prompt: 'Escape' })
    ).rejects.toThrow(/outside/i);
    await expect(
      manager.startJob({ project_path: '../outside', prompt: 'Escape relative' })
    ).rejects.toThrow(/outside/i);
    await expect(
      manager.startJob({
        project_path: ctx.projectDir,
        prompt: 'Bad model',
        model: '--dangerously-skip-permissions',
      })
    ).rejects.toThrow(/start with "-"/);

    expect(spawnCount).toBe(0);
    expect(() => manager.getJobStatus('missing-id')).toThrow(JobNotFoundError);
  });

  it('passes --dangerously-skip-permissions when AGY_SKIP_PERMISSIONS=true', async () => {
    const ctx = createTempContext();
    tempRoots.push(ctx.rootDir);

    const fullPermConfig = loadConfig({
      ALLOWED_WORKSPACE_ROOT: ctx.workspaceDir,
      DATA_DIR: ctx.dataDir,
      GEMINI_HOME_DIR: ctx.geminiHomeDir,
      AGY_BIN: 'agy.exe',
      AGY_DEFAULT_SANDBOX_MODE: 'default',
      AGY_USE_SANDBOX: 'false',
      AGY_SKIP_PERMISSIONS: 'true',
      LOG_LEVEL: 'silent',
    });

    const spawnedArgs: Array<readonly string[]> = [];
    const manager = new JobManager({
      config: fullPermConfig,
      spawn: (_cmd, args) => {
        spawnedArgs.push(args);
        const proc = createFakeProcess();
        setTimeout(() => proc.emitClose(0), 5);
        return proc;
      },
    });
    managers.push(manager);

    const started = await manager.startJob({
      project_path: ctx.projectDir,
      prompt: 'Run with full access',
    });
    expect(started.sandbox).toBe(false);
    expect(started.mode).toBe('default');
    expect(spawnedArgs[0]).toEqual([
      '-p',
      'Run with full access',
      '--output-format',
      'stream-json',
      '--dangerously-skip-permissions',
    ]);
    await waitForCondition(() => manager.getJobStatus(started.job_id).status === 'completed');
  });

  it('bounds log retention to JOB_RING_BUFFER_LINES', async () => {
    const ctx = createTempContext();
    tempRoots.push(ctx.rootDir);

    let proc!: FakeProcess;
    const manager = new JobManager({
      config: ctx.config, // JOB_RING_BUFFER_LINES = 20
      spawn: () => {
        proc = createFakeProcess();
        return proc;
      },
    });
    managers.push(manager);

    const started = await manager.startJob({
      project_path: ctx.projectDir,
      prompt: 'Emit lots of lines',
    });

    for (let i = 1; i <= 50; i++) {
      proc.stdout.write(`log-line-${i}\n`);
    }
    proc.emitClose(0);

    await waitForCondition(() => manager.getJobStatus(started.job_id).status === 'completed');
    const status = manager.getJobStatus(started.job_id, 100);
    expect(status.tail_lines).toHaveLength(20);
    expect(status.tail_lines[0]).toBe('log-line-31');
    expect(status.tail_lines[19]).toBe('log-line-50');
    expect(status.total_log_lines).toBeGreaterThanOrEqual(51);
  });

  it('blocks Windows .cmd/.bat shims safely without shell: true and cancels all jobs on cancelAll()', async () => {
    const ctx = createTempContext();
    tempRoots.push(ctx.rootDir);

    expect(() =>
      loadConfig({
        ALLOWED_WORKSPACE_ROOT: ctx.workspaceDir,
        DATA_DIR: ctx.dataDir,
        GEMINI_HOME_DIR: ctx.geminiHomeDir,
        AGY_BIN: 'C:\\fake\\agy.cmd',
        LOG_LEVEL: 'silent',
      })
    ).toThrow(/\.cmd\/\.bat shim/i);

    const cmdConfig = { ...ctx.config, agyBin: 'C:\\fake\\agy.cmd' };
    const cmdManager = new JobManager({ config: cmdConfig });
    managers.push(cmdManager);

    const failedJob = await cmdManager.startJob({
      project_path: ctx.projectDir,
      prompt: 'Should never use cmd.exe',
    });

    await waitForCondition(() => cmdManager.getJobStatus(failedJob.job_id).status === 'failed');
    const failedStatus = cmdManager.getJobStatus(failedJob.job_id);
    expect(failedStatus.error).toContain('.cmd/.bat shim');

    const procs: FakeProcess[] = [];
    const queueManager = new JobManager({
      config: ctx.config,
      maxConcurrentJobs: 1,
      spawn: () => {
        const proc = createFakeProcess();
        procs.push(proc);
        return proc;
      },
    });
    managers.push(queueManager);

    const j1 = await queueManager.startJob({ project_path: ctx.projectDir, prompt: 'Running job' });
    const j2 = await queueManager.startJob({ project_path: ctx.projectDir, prompt: 'Queued job' });

    const cancelAllPromise = queueManager.cancelAll();
    setTimeout(() => procs[0]?.emitClose(1), 20);
    const cancelledIds = await cancelAllPromise;

    expect(cancelledIds).toContain(j1.job_id);
    expect(cancelledIds).toContain(j2.job_id);
    expect(queueManager.getJobStatus(j1.job_id).status).toBe('cancelled');
    expect(queueManager.getJobStatus(j2.job_id).status).toBe('cancelled');
    // Queued job must NOT have spawned during shutdown
    expect(procs).toHaveLength(1);
  });

  it('validates directory existence with exact error messages via assertDirectoryExists and startJob', async () => {
    const ctx = createTempContext();
    tempRoots.push(ctx.rootDir);

    const missingPath = path.join(ctx.workspaceDir, 'does-not-exist');
    const filePath = path.join(ctx.workspaceDir, 'not-a-dir.txt');
    fs.writeFileSync(filePath, 'hello', 'utf8');

    await expect(
      assertDirectoryExists(ctx.projectDir, 'Working directory', 'working_dir')
    ).resolves.toBeUndefined();
    await expect(
      assertDirectoryExists(missingPath, 'Working directory', 'working_dir')
    ).rejects.toThrow(`Working directory does not exist: ${missingPath}`);
    await expect(
      assertDirectoryExists(filePath, 'Working directory', 'working_dir')
    ).rejects.toThrow(`working_dir is not a directory: ${filePath}`);

    const manager = new JobManager({
      config: ctx.config,
      spawn: () => createFakeProcess(),
    });
    managers.push(manager);

    await expect(
      manager.startJob({ project_path: missingPath, prompt: 'Test missing project' })
    ).rejects.toThrow(`Project directory does not exist: ${missingPath}`);
    await expect(
      manager.startJob({ project_path: filePath, prompt: 'Test file project' })
    ).rejects.toThrow(`project_path is not a directory: ${filePath}`);
    await expect(
      manager.startJob({
        project_path: ctx.projectDir,
        prompt: 'Test missing add_dir',
        add_dirs: [missingPath],
      })
    ).rejects.toThrow(`add_dirs directory does not exist: ${missingPath}`);
    await expect(
      manager.startJob({
        project_path: ctx.projectDir,
        prompt: 'Test file add_dir',
        add_dirs: [filePath],
      })
    ).rejects.toThrow(`add_dirs path is not a directory: ${filePath}`);
  });

  it('falls back to SIGKILL settlement and drains queue when timed-out or cancelled child never emits close', async () => {
    const ctx = createTempContext();
    tempRoots.push(ctx.rootDir);

    const procs: FakeProcess[] = [];
    const manager = new JobManager({
      config: ctx.config,
      maxConcurrentJobs: 1,
      taskTimeoutMs: 50,
      spawn: () => {
        const proc = createFakeProcess();
        procs.push(proc);
        return proc;
      },
      killProcessTree: async () => {
        // Intentionally never emit 'close' to exercise SIGKILL fallback settlement
      },
    });
    managers.push(manager);

    const j1 = await manager.startJob({
      project_path: ctx.projectDir,
      prompt: 'Hung timeout job',
    });
    const j2 = await manager.startJob({
      project_path: ctx.projectDir,
      prompt: 'Queued behind timeout job',
    });

    await waitForCondition(() => manager.getJobStatus(j1.job_id).status === 'failed', 5000);
    const j1Status = manager.getJobStatus(j1.job_id);
    expect(j1Status.signal).toBe('SIGKILL');
    expect(j1Status.error).toContain('timed out');

    // Queue should have drained and launched j2
    await waitForCondition(() => manager.getJobStatus(j2.job_id).status === 'running', 2000);
    const cancelled = await manager.cancelJob(j2.job_id);
    expect(cancelled.status).toBe('cancelled');
    expect(cancelled.signal).toBe('SIGKILL');
  }, 10000);

  it('projects identical shared base fields in getJobStatus and listJobs including optional fields', async () => {
    const ctx = createTempContext();
    tempRoots.push(ctx.rootDir);

    const procs: FakeProcess[] = [];
    const manager = new JobManager({
      config: ctx.config,
      spawn: () => {
        const proc = createFakeProcess();
        procs.push(proc);
        return proc;
      },
    });
    managers.push(manager);

    const j1 = await manager.startJob({
      project_path: ctx.projectDir,
      prompt: 'Quota job with optional model and effort',
      model: 'gemini-3-pro-high',
      effort: 'high',
    });
    procs[0].stderr.write(
      'AGY_ERROR: {"short_error":"Too many requests","canonical_status":"RESOURCE_EXHAUSTED","http_code":429}\n'
    );
    procs[0].emitClose(3);

    const j2 = await manager.startJob({
      project_path: ctx.projectDir,
      prompt: 'Minimal job without optional fields',
    });
    procs[1].emitClose(0);

    await waitForCondition(() => manager.getJobStatus(j1.job_id).status === 'quota_exceeded');
    await waitForCondition(() => manager.getJobStatus(j2.job_id).status === 'completed');

    const listed = manager.listJobs();
    for (const jobId of [j1.job_id, j2.job_id]) {
      const status = manager.getJobStatus(jobId);
      const summary = listed.tasks.find((t) => t.job_id === jobId);
      expect(summary).toBeDefined();
      expect(summary).toMatchObject({
        job_id: status.job_id,
        status: status.status,
        project_path: status.project_path,
        mode: status.mode,
        sandbox: status.sandbox,
        created_at: status.created_at,
        started_at: status.started_at,
        finished_at: status.finished_at,
        duration_ms: status.duration_ms,
        exit_code: status.exit_code,
      });
      expect(summary?.model).toBe(status.model);
      expect(summary?.effort).toBe(status.effort);
      expect(summary?.quota_message).toBe(status.quota_message);
    }

    const j1Summary = listed.tasks.find((t) => t.job_id === j1.job_id)!;
    expect(j1Summary.model).toBe('gemini-3-pro-high');
    expect(j1Summary.effort).toBe('high');
    expect(j1Summary.quota_message).toBe(QUOTA_EXCEEDED_MESSAGE);

    const j2Summary = listed.tasks.find((t) => t.job_id === j2.job_id)!;
    expect('model' in j2Summary).toBe(false);
    expect('effort' in j2Summary).toBe(false);
    expect('quota_message' in j2Summary).toBe(false);
  });
});

describe('Real Subprocess Spawn + Windows Process-Tree Cancellation', () => {
  const tempRoots: string[] = [];
  const managers: JobManager[] = [];

  afterEach(async () => {
    while (managers.length > 0) {
      const manager = managers.pop();
      if (manager) {
        await manager.cancelAll();
      }
    }
    while (tempRoots.length > 0) {
      const dir = tempRoots.pop();
      if (dir) {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  it('spawns a real Node subprocess + grandchild tree and terminates the entire tree on cancelJob', async () => {
    const ctx = createTempContext();
    tempRoots.push(ctx.rootDir);

    const pidFile = path.join(ctx.projectDir, 'grandchild.pid');
    const helperScript = path.join(ctx.rootDir, 'mock-agy-tree.mjs');

    // Real helper script mimicking `agy --output-format stream-json` while holding a grandchild alive.
    fs.writeFileSync(
      helperScript,
      `
import { spawn } from 'node:child_process';
import fs from 'node:fs';

const pidFile = process.env.TEST_GRANDCHILD_PID_FILE;
const grandchild = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], {
  stdio: 'ignore',
  windowsHide: true,
});
fs.writeFileSync(pidFile, String(grandchild.pid), 'utf8');
console.log(JSON.stringify({ event: 'init', conversation_id: 'real-conv-1' }));
console.log(JSON.stringify({ event: 'step_update', step_update: { type: 'running', message: 'working' } }));
setInterval(() => {}, 1000);
`,
      'utf8'
    );

    const realNodeWrapper: SpawnFn = (_command, args, options): ChildProcess => {
      return spawn(process.execPath, [helperScript, ...args], {
        ...options,
        shell: false,
        windowsHide: true,
        env: {
          ...process.env,
          TEST_GRANDCHILD_PID_FILE: pidFile,
        },
      });
    };

    const manager = new JobManager({
      config: ctx.config,
      spawn: realNodeWrapper,
    });
    managers.push(manager);

    const started = await manager.startJob({
      project_path: ctx.projectDir,
      prompt: 'Run real subprocess tree',
    });
    expect(started.status).toBe('running');

    await waitForCondition(() => {
      if (!fs.existsSync(pidFile)) return false;
      const status = manager.getJobStatus(started.job_id);
      return status.conversation_id === 'real-conv-1';
    });

    const grandchildPid = Number(fs.readFileSync(pidFile, 'utf8').trim());
    expect(Number.isInteger(grandchildPid) && grandchildPid > 0).toBe(true);
    expect(isPidAlive(grandchildPid)).toBe(true);

    const cancelled = await manager.cancelJob(started.job_id);
    expect(cancelled.status).toBe('cancelled');

    await waitForCondition(() => !isPidAlive(grandchildPid), 5000);
    expect(isPidAlive(grandchildPid)).toBe(false);
  });
});

describe('MCP Tools (health_check + agent-tools via McpServer)', () => {
  const tempRoots: string[] = [];
  const managers: JobManager[] = [];

  afterEach(async () => {
    while (managers.length > 0) {
      const manager = managers.pop();
      if (manager) {
        await manager.cancelAll();
      }
    }
    while (tempRoots.length > 0) {
      const dir = tempRoots.pop();
      if (dir) {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  it('registers and executes health_check, start_agent_task, get_task_status, list_tasks, and cancel_task end-to-end', async () => {
    const ctx = createTempContext();
    tempRoots.push(ctx.rootDir);

    // Populate some config files in isolated geminiHomeDir
    fs.mkdirSync(path.join(ctx.geminiHomeDir, 'antigravity-cli'), { recursive: true });
    fs.writeFileSync(
      path.join(ctx.geminiHomeDir, 'antigravity-cli', 'settings.json'),
      JSON.stringify({ agentMode: 'auto' }),
      'utf8'
    );
    fs.mkdirSync(path.join(ctx.geminiHomeDir, 'config', 'skills'), { recursive: true });

    const procs: FakeProcess[] = [];
    const manager = new JobManager({
      config: ctx.config,
      spawn: () => {
        const proc = createFakeProcess();
        procs.push(proc);
        return proc;
      },
    });
    managers.push(manager);

    const server = new McpServer({ name: 'agy-mcp-test', version: '0.1.0' });
    registerHealthTools(server, {
      config: ctx.config,
      jobManager: manager,
      execAgyVersion: async () => '1.5.11',
    });
    registerAgentTools(server, { config: ctx.config, jobManager: manager });

    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'test-client', version: '0.1.0' });

    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);

    try {
      const listed = await client.listTools();
      const toolNames = listed.tools.map((t) => t.name).sort();
      expect(toolNames).toEqual([
        'cancel_task',
        'get_task_status',
        'health_check',
        'list_tasks',
        'start_agent_task',
      ]);

      // 1. start_agent_task
      const startRes = await client.callTool({
        name: 'start_agent_task',
        arguments: {
          project_path: ctx.projectDir,
          prompt: 'Verify MCP tool flow',
          mode: 'plan',
          effort: 'medium',
        },
      });
      expect(startRes.isError).not.toBe(true);
      const startPayload = startRes.structuredContent as { job_id: string; status: string };
      expect(startPayload.status).toBe('running');
      expect(typeof startPayload.job_id).toBe('string');

      // 2. health_check while job is running
      const healthRes = await client.callTool({ name: 'health_check', arguments: {} });
      expect(healthRes.isError).not.toBe(true);
      const health = healthRes.structuredContent as {
        status: string;
        agyVersion: string;
        agyBin: string;
        allowedWorkspaceRoot: string;
        jobs: { running: number; queued: number; total: number };
        paths: Record<string, { path: string; exists: boolean }>;
      };
      expect(health.status).toBe('ok');
      expect(health.agyVersion).toBe('1.5.11');
      expect(health.agyBin).toBe('agy.exe');
      expect(health.allowedWorkspaceRoot).toBe(ctx.config.allowedWorkspaceRoot);
      expect(health.jobs.running).toBe(1);
      expect(health.jobs.queued).toBe(0);
      expect(health.jobs.total).toBe(1);
      expect(health.paths['settings.json'].exists).toBe(true);
      expect(health.paths.skills.exists).toBe(true);
      expect(health.paths['mcp_config.json'].exists).toBe(false);
      expect(health.paths['hooks.json'].exists).toBe(false);
      expect(health.paths.agents.exists).toBe(false);
      expect(health.paths.dataDir.exists).toBe(true);

      // 3. list_tasks
      const listRes = await client.callTool({ name: 'list_tasks', arguments: {} });
      const listPayload = listRes.structuredContent as {
        counts: { running: number; total: number };
        tasks: Array<{ job_id: string; status: string }>;
      };
      expect(listPayload.counts.running).toBe(1);
      expect(listPayload.tasks).toHaveLength(1);
      expect(listPayload.tasks[0].job_id).toBe(startPayload.job_id);

      // 4. Emit quota failure and verify get_task_status
      procs[0].stderr.write('429 RESOURCE_EXHAUSTED\n');
      procs[0].emitClose(3);

      await waitForCondition(async () => {
        const res = await client.callTool({
          name: 'get_task_status',
          arguments: { job_id: startPayload.job_id, tail_lines: 10 },
        });
        const sc = res.structuredContent as { status: string };
        return sc.status === 'quota_exceeded';
      });

      const statusRes = await client.callTool({
        name: 'get_task_status',
        arguments: { job_id: startPayload.job_id },
      });
      const statusPayload = statusRes.structuredContent as {
        status: string;
        quota_message?: string;
        exit_code: number | null;
      };
      expect(statusPayload.status).toBe('quota_exceeded');
      expect(statusPayload.exit_code).toBe(3);
      expect(statusPayload.quota_message).toBe(QUOTA_EXCEEDED_MESSAGE);

      // 5. Start second job and cancel_task
      const start2 = await client.callTool({
        name: 'start_agent_task',
        arguments: {
          project_path: ctx.projectDir,
          prompt: 'Long job to cancel',
        },
      });
      const job2Id = (start2.structuredContent as { job_id: string }).job_id;
      const cancelPromise = client.callTool({
        name: 'cancel_task',
        arguments: { job_id: job2Id },
      });
      // Simulate process closing upon kill
      setTimeout(() => procs[1]?.emitClose(1), 20);
      const cancelRes = await cancelPromise;
      expect((cancelRes.structuredContent as { status: string }).status).toBe('cancelled');

      // 6. Error handling for path traversal and unknown job_id
      const escapeRes = await client.callTool({
        name: 'start_agent_task',
        arguments: {
          project_path: 'C:\\Windows\\System32',
          prompt: 'Bad path',
        },
      });
      expect(escapeRes.isError).toBe(true);

      const unknownStatus = await client.callTool({
        name: 'get_task_status',
        arguments: { job_id: 'does-not-exist' },
      });
      expect(unknownStatus.isError).toBe(true);
    } finally {
      await client.close();
      await server.close();
    }
  });

  it('executes real --version check via health_check and degrades gracefully when binary is missing', async () => {
    const ctx = createTempContext();
    tempRoots.push(ctx.rootDir);

    const nodeConfig = loadConfig({
      ALLOWED_WORKSPACE_ROOT: ctx.workspaceDir,
      DATA_DIR: ctx.dataDir,
      GEMINI_HOME_DIR: ctx.geminiHomeDir,
      AGY_BIN: process.execPath,
      AGY_ALLOW_LOCAL_UNAUTHENTICATED: 'true',
      LOG_LEVEL: 'silent',
    });
    const nodeManager = new JobManager({ config: nodeConfig });
    managers.push(nodeManager);

    const okServer = new McpServer({ name: 'agy-mcp-health-ok', version: '0.1.0' });
    registerHealthTools(okServer, { config: nodeConfig, jobManager: nodeManager });
    const [okClientT, okServerT] = InMemoryTransport.createLinkedPair();
    const okClient = new Client({ name: 'ok-client', version: '0.1.0' });
    await Promise.all([okServer.connect(okServerT), okClient.connect(okClientT)]);

    try {
      const res = await okClient.callTool({ name: 'health_check', arguments: {} });
      const payload = res.structuredContent as {
        status: string;
        agyAvailable: boolean;
        agyVersion: string | null;
      };
      expect(payload.status).toBe('ok');
      expect(payload.agyAvailable).toBe(true);
      expect(payload.agyVersion).toBe(process.version);
    } finally {
      await okClient.close();
      await okServer.close();
    }

    const missingConfig = loadConfig({
      ALLOWED_WORKSPACE_ROOT: ctx.workspaceDir,
      DATA_DIR: ctx.dataDir,
      GEMINI_HOME_DIR: ctx.geminiHomeDir,
      AGY_BIN: path.join(ctx.rootDir, 'nonexistent-agy.exe'),
      AGY_ALLOW_LOCAL_UNAUTHENTICATED: 'true',
      LOG_LEVEL: 'silent',
    });
    const missingManager = new JobManager({ config: missingConfig });
    managers.push(missingManager);

    const degServer = new McpServer({ name: 'agy-mcp-health-deg', version: '0.1.0' });
    registerHealthTools(degServer, { config: missingConfig, jobManager: missingManager });
    const [degClientT, degServerT] = InMemoryTransport.createLinkedPair();
    const degClient = new Client({ name: 'deg-client', version: '0.1.0' });
    await Promise.all([degServer.connect(degServerT), degClient.connect(degClientT)]);

    try {
      const res = await degClient.callTool({ name: 'health_check', arguments: {} });
      const payload = res.structuredContent as {
        status: string;
        agyAvailable: boolean;
        agyVersion: string | null;
        agyError?: string;
      };
      expect(payload.status).toBe('degraded');
      expect(payload.agyAvailable).toBe(false);
      expect(payload.agyVersion).toBeNull();
      expect(typeof payload.agyError).toBe('string');
    } finally {
      await degClient.close();
      await degServer.close();
    }
  });
});
