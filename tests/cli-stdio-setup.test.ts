import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import request from 'supertest';
import { afterEach, describe, expect, it } from 'vitest';
import { createBridgeApp } from '../src/app.js';
import { parseCliArgs, runCli } from '../src/cli-runner.js';
import {
  mergeCodexTomlConfig,
  mergeJsonClientConfig,
  resolveClientDefinitions,
  runSetupCommand,
} from '../src/cli-setup.js';
import { loadConfig, resolveDefaultAppDataDir } from '../src/config.js';
import { resolveGuiHelperBin, resolveGuiHelperSourcePath } from '../src/tools/gui-tools.js';

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('CLI argument parsing', () => {
  it('defaults to stdio transport when invoked directly or with serve', () => {
    expect(parseCliArgs([])).toEqual({ command: 'serve', transport: 'stdio' });
    expect(parseCliArgs(['serve'])).toEqual({ command: 'serve', transport: 'stdio' });
    expect(parseCliArgs(['--transport', 'stdio'])).toEqual({ command: 'serve', transport: 'stdio' });
    expect(parseCliArgs(['serve', '-t', 'stdio'])).toEqual({ command: 'serve', transport: 'stdio' });
  });

  it('supports http transport via --transport http', () => {
    expect(parseCliArgs(['--transport', 'http'])).toEqual({ command: 'serve', transport: 'http' });
    expect(parseCliArgs(['serve', '--transport=http'])).toEqual({ command: 'serve', transport: 'http' });
  });

  it('parses setup options and rejects invalid transports or unknown clients', () => {
    expect(parseCliArgs(['setup', '--dry-run'])).toEqual({
      command: 'setup',
      dryRun: true,
      json: false,
    });
    expect(
      parseCliArgs(['setup', '--client', 'claude,vscode', '--workspace', 'D:\\projects', '--json'])
    ).toEqual({
      command: 'setup',
      dryRun: false,
      json: true,
      clients: ['claude-desktop', 'vscode'],
      workspace: 'D:\\projects',
    });

    expect(() => parseCliArgs(['serve', '--transport', 'sse'])).toThrow(/Unsupported transport/i);
    expect(() => parseCliArgs(['setup', '--client', 'unknown-client'])).toThrow(/Unknown client/i);
  });
});

describe('CLI user-writable runtime directories', () => {
  it('resolves platform-appropriate user app data directories', () => {
    expect(
      resolveDefaultAppDataDir({ LOCALAPPDATA: 'C:\\Users\\dev\\AppData\\Local' }, 'win32', 'C:\\Users\\dev')
    ).toBe('C:\\Users\\dev\\AppData\\Local\\agy-mcp');

    expect(resolveDefaultAppDataDir({}, 'win32', 'C:\\Users\\dev')).toBe(
      'C:\\Users\\dev\\AppData\\Local\\agy-mcp'
    );

    expect(resolveDefaultAppDataDir({}, 'darwin', '/Users/dev')).toBe(
      '/Users/dev/Library/Application Support/agy-mcp'
    );

    expect(resolveDefaultAppDataDir({ XDG_DATA_HOME: '/tmp/xdg-data' }, 'linux', '/home/dev')).toBe(
      '/tmp/xdg-data/agy-mcp'
    );
  });

  it('defaults DATA_DIR and AUDIT_LOG_DIR to user app dir in CLI mode while honoring explicit overrides', () => {
    const fakeHome = makeTempDir('agy-cli-home-');
    const env: Record<string, string | undefined> = {
      LOCALAPPDATA: path.join(fakeHome, 'LocalAppData'),
      XDG_DATA_HOME: path.join(fakeHome, 'xdg-data'),
    };

    const cliCfg = loadConfig(env, { useUserAppDir: true, homeDir: fakeHome });
    const expectedBase = resolveDefaultAppDataDir(env, process.platform, fakeHome);
    expect(cliCfg.dataDir).toBe(path.resolve(path.join(expectedBase, 'data')));
    expect(cliCfg.auditLogDir).toBe(path.resolve(path.join(expectedBase, 'logs')));
    expect(cliCfg.allowLocalUnauthenticated).toBe(false);

    const customData = path.join(fakeHome, 'custom-data');
    const customLogs = path.join(fakeHome, 'custom-logs');
    const overrideCfg = loadConfig(
      { ...env, DATA_DIR: customData, AUDIT_LOG_DIR: customLogs },
      { useUserAppDir: true, homeDir: fakeHome }
    );
    expect(overrideCfg.dataDir).toBe(path.resolve(customData));
    expect(overrideCfg.auditLogDir).toBe(path.resolve(customLogs));
  });
});

describe('agy-mcp setup subcommand', () => {
  it('outputs valid stdio configuration snippets for all 5 clients in --dry-run mode without writing files', () => {
    const fakeHome = makeTempDir('agy-setup-dry-');
    let stdout = '';
    let stderr = '';

    const summary = runSetupCommand({
      dryRun: true,
      homeDir: fakeHome,
      env: {
        APPDATA: path.join(fakeHome, 'AppData', 'Roaming'),
        XDG_CONFIG_HOME: path.join(fakeHome, '.config'),
      },
      writeStdout: (text) => {
        stdout += text;
      },
      writeStderr: (text) => {
        stderr += text;
      },
    });

    expect(summary.hasErrors).toBe(false);
    expect(stderr).toBe('');
    expect(summary.results).toHaveLength(5);

    const byId = new Map(summary.results.map((r) => [r.id, r]));
    for (const id of ['claude-desktop', 'cursor', 'vscode', 'gemini-cli', 'codex'] as const) {
      const entry = byId.get(id);
      expect(entry).toBeDefined();
      expect(entry!.action).toBe('dry-run');
      expect(fs.existsSync(entry!.configPath)).toBe(false);
    }

    // Validate JSON snippets
    for (const id of ['claude-desktop', 'cursor', 'gemini-cli'] as const) {
      const parsed = JSON.parse(byId.get(id)!.snippet) as {
        mcpServers: { 'agy-mcp': { command: string; args: string[] } };
      };
      expect(parsed.mcpServers['agy-mcp']).toEqual({
        command: 'npx',
        args: ['-y', 'agy-mcp'],
      });
    }

    const vscodeParsed = JSON.parse(byId.get('vscode')!.snippet) as {
      servers: { 'agy-mcp': { type: string; command: string; args: string[] } };
    };
    expect(vscodeParsed.servers['agy-mcp']).toEqual({
      type: 'stdio',
      command: 'npx',
      args: ['-y', 'agy-mcp'],
    });

    // Validate Codex TOML snippet
    const codexSnippet = byId.get('codex')!.snippet;
    expect(codexSnippet).toContain('[mcp_servers.agy-mcp]');
    expect(codexSnippet).toContain('command = "npx"');
    expect(codexSnippet).toContain('args = ["-y", "agy-mcp"]');

    expect(stdout).toContain('Claude Desktop');
    expect(stdout).toContain('Cursor');
    expect(stdout).toContain('VS Code');
    expect(stdout).toContain('Gemini CLI');
    expect(stdout).toContain('Codex');
  });

  it('creates backups before modifying existing configs and preserves existing entries across JSON and TOML', () => {
    const fakeHome = makeTempDir('agy-setup-write-');
    const env = {
      APPDATA: path.join(fakeHome, 'AppData', 'Roaming'),
      XDG_CONFIG_HOME: path.join(fakeHome, '.config'),
    };
    const clients = resolveClientDefinitions({ env, homeDir: fakeHome });
    const cursor = clients.find((c) => c.id === 'cursor')!;
    const codex = clients.find((c) => c.id === 'codex')!;

    // Seed existing Cursor and Codex configs
    fs.mkdirSync(path.dirname(cursor.configPath), { recursive: true });
    const originalCursor = JSON.stringify(
      {
        mcpServers: {
          other: { command: 'node', args: ['other.js'] },
        },
        theme: 'dark',
      },
      null,
      2
    );
    fs.writeFileSync(cursor.configPath, originalCursor, 'utf8');

    fs.mkdirSync(path.dirname(codex.configPath), { recursive: true });
    const originalCodex = 'model = "gpt-5"\n\n[mcp_servers.existing]\ncommand = "echo"\n';
    fs.writeFileSync(codex.configPath, originalCodex, 'utf8');

    const fixedDate = new Date('2026-12-26T12:00:00.000Z');
    const summary = runSetupCommand({
      homeDir: fakeHome,
      env,
      now: () => fixedDate,
      writeStdout: () => {},
      writeStderr: () => {},
    });

    expect(summary.hasErrors).toBe(false);
    const cursorRes = summary.results.find((r) => r.id === 'cursor')!;
    const codexRes = summary.results.find((r) => r.id === 'codex')!;
    const claudeRes = summary.results.find((r) => r.id === 'claude-desktop')!;

    expect(cursorRes.action).toBe('updated');
    expect(cursorRes.backupPath).toBeDefined();
    expect(fs.readFileSync(cursorRes.backupPath!, 'utf8')).toBe(originalCursor);

    const updatedCursor = JSON.parse(fs.readFileSync(cursor.configPath, 'utf8')) as {
      theme: string;
      mcpServers: Record<string, unknown>;
    };
    expect(updatedCursor.theme).toBe('dark');
    expect(updatedCursor.mcpServers.other).toEqual({ command: 'node', args: ['other.js'] });
    expect(updatedCursor.mcpServers['agy-mcp']).toEqual({
      command: 'npx',
      args: ['-y', 'agy-mcp'],
    });

    expect(codexRes.action).toBe('updated');
    expect(codexRes.backupPath).toBeDefined();
    expect(fs.readFileSync(codexRes.backupPath!, 'utf8')).toBe(originalCodex);
    const updatedCodex = fs.readFileSync(codex.configPath, 'utf8');
    expect(updatedCodex).toContain('model = "gpt-5"');
    expect(updatedCodex).toContain('[mcp_servers.existing]');
    expect(updatedCodex).toContain('[mcp_servers.agy-mcp]');

    // Re-merging Codex TOML is idempotent (does not duplicate [mcp_servers.agy-mcp])
    const reMergedCodex = mergeCodexTomlConfig(updatedCodex);
    expect(reMergedCodex.match(/\[mcp_servers\.agy-mcp\]/g)).toHaveLength(1);

    // Undetected client was skipped
    expect(claudeRes.action).toBe('skipped');
  });

  it('refuses to overwrite malformed JSON configs', () => {
    const fakeHome = makeTempDir('agy-setup-badjson-');
    const env = {
      APPDATA: path.join(fakeHome, 'AppData', 'Roaming'),
      XDG_CONFIG_HOME: path.join(fakeHome, '.config'),
    };
    const clients = resolveClientDefinitions({ env, homeDir: fakeHome });
    const cursor = clients.find((c) => c.id === 'cursor')!;
    fs.mkdirSync(path.dirname(cursor.configPath), { recursive: true });
    fs.writeFileSync(cursor.configPath, '{ invalid json', 'utf8');

    const summary = runSetupCommand({
      homeDir: fakeHome,
      env,
      clients: ['cursor'],
      writeStdout: () => {},
      writeStderr: () => {},
    });

    expect(summary.hasErrors).toBe(true);
    expect(summary.results[0]!.action).toBe('error');
    expect(fs.readFileSync(cursor.configPath, 'utf8')).toBe('{ invalid json');
    expect(() => mergeJsonClientConfig('[]', cursor)).toThrow(/JSON object/i);
  });
});

describe('GUI helper resolution for packaged installs', () => {
  it('resolves agy-gui-helper.exe from user dataDir cache when present', () => {
    const tempDataDir = makeTempDir('agy-gui-cache-');
    const cachedBin = path.join(tempDataDir, 'native', 'agy-gui-helper.exe');
    fs.mkdirSync(path.dirname(cachedBin), { recursive: true });
    fs.writeFileSync(cachedBin, 'stub', 'utf8');

    // If dist/native/agy-gui-helper.exe does not exist (e.g., non-Windows build or npm install without prebuilt exe),
    // resolveGuiHelperBin finds the user dataDir cached binary.
    const distNativeExe = path.resolve(process.cwd(), 'dist', 'native', 'agy-gui-helper.exe');
    const resolved = resolveGuiHelperBin(undefined, tempDataDir);
    if (!fs.existsSync(distNativeExe)) {
      expect(resolved).toBe(cachedBin);
    } else {
      expect(fs.existsSync(resolved)).toBe(true);
    }

    expect(resolveGuiHelperSourcePath()).toMatch(/AgyGuiHelper\.cs$/);
  });
});

describe('End-to-end stdio transport & HTTP auth isolation', () => {
  it('starts dist/cli.js over stdio from an outside directory with clean stdout and local admin tool execution', async () => {
    const cliEntry = path.resolve(process.cwd(), 'dist', 'cli.js');
    expect(fs.existsSync(cliEntry)).toBe(true);

    const outsideCwd = makeTempDir('agy-stdio-cwd-');
    const dataDir = makeTempDir('agy-stdio-data-');
    const auditLogDir = makeTempDir('agy-stdio-logs-');

    const child = spawn(process.execPath, [cliEntry], {
      cwd: outsideCwd,
      env: {
        ...process.env,
        DATA_DIR: dataDir,
        AUDIT_LOG_DIR: auditLogDir,
        ALLOWED_WORKSPACE_ROOT: outsideCwd,
        // Explicitly set false to verify stdio mode still enables local single-user access automatically
        AGY_ALLOW_LOCAL_UNAUTHENTICATED: 'false',
        LOG_LEVEL: 'info',
      },
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    const stdoutLines: string[] = [];
    const responses = new Map<number, Record<string, unknown>>();
    let buffer = '';

    const waitForResponse = (id: number, timeoutMs = 10_000): Promise<Record<string, unknown>> =>
      new Promise((resolve, reject) => {
        const existing = responses.get(id);
        if (existing) {
          resolve(existing);
          return;
        }
        const timer = setTimeout(() => {
          reject(new Error(`Timed out waiting for JSON-RPC response id=${id}`));
        }, timeoutMs);

        const check = setInterval(() => {
          const hit = responses.get(id);
          if (hit) {
            clearTimeout(timer);
            clearInterval(check);
            resolve(hit);
          }
        }, 20);
      });

    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk: string) => {
      buffer += chunk;
      let idx = buffer.indexOf('\n');
      while (idx !== -1) {
        const line = buffer.slice(0, idx).replace(/\r$/, '');
        buffer = buffer.slice(idx + 1);
        if (line.length > 0) {
          stdoutLines.push(line);
          const parsed = JSON.parse(line) as Record<string, unknown>;
          if (typeof parsed.id === 'number') {
            responses.set(parsed.id, parsed);
          }
        }
        idx = buffer.indexOf('\n');
      }
    });

    try {
      const send = (msg: Record<string, unknown>) => {
        child.stdin.write(`${JSON.stringify(msg)}\n`);
      };

      send({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-03-26',
          capabilities: {},
          clientInfo: { name: 'vitest-stdio-client', version: '1.0.0' },
        },
      });

      const initResp = await waitForResponse(1);
      expect(initResp.error).toBeUndefined();
      const initResult = initResp.result as { serverInfo?: { name?: string } };
      expect(initResult.serverInfo?.name).toBe('agy-mcp-bridge');

      send({
        jsonrpc: '2.0',
        method: 'notifications/initialized',
        params: {},
      });

      send({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/list',
        params: {},
      });

      const listResp = await waitForResponse(2);
      expect(listResp.error).toBeUndefined();
      const listResult = listResp.result as { tools?: Array<{ name: string }> };
      expect(Array.isArray(listResult.tools)).toBe(true);
      expect(listResult.tools!.length).toBeGreaterThan(10);
      expect(listResult.tools!.some((t) => t.name === 'health_check')).toBe(true);

      // Call a local tool without OAuth tokens and without AGY_ALLOW_LOCAL_UNAUTHENTICATED=true
      send({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: {
          name: 'health_check',
          arguments: {},
        },
      });

      const callResp = await waitForResponse(3);
      expect(callResp.error).toBeUndefined();
      const callResult = callResp.result as {
        isError?: boolean;
        structuredContent?: Record<string, unknown>;
      };
      expect(callResult.isError).toBeFalsy();
      // Full admin health_check includes dataDir/workspace telemetry (unlike restricted callers)
      expect(callResult.structuredContent).toBeDefined();
      expect(callResult.structuredContent!.allowedWorkspaceRoot).toBe(path.resolve(outsideCwd));

      // Verify every single stdout line was valid JSON-RPC 2.0 (zero log/banner leakage)
      expect(stdoutLines.length).toBeGreaterThanOrEqual(3);
      for (const line of stdoutLines) {
        const parsed = JSON.parse(line) as { jsonrpc?: string };
        expect(parsed.jsonrpc).toBe('2.0');
      }
    } finally {
      child.stdin.end();
      child.kill();
    }
  });

  it('keeps HTTP /mcp protected with OAuth 2.1 (HTTP 401 without bearer token)', async () => {
    const tempRoot = makeTempDir('agy-http-auth-');
    const cfg = loadConfig(
      {
        ALLOWED_WORKSPACE_ROOT: tempRoot,
        DATA_DIR: path.join(tempRoot, 'data'),
        AUDIT_LOG_DIR: path.join(tempRoot, 'logs'),
        LOG_LEVEL: 'silent',
      },
      { useUserAppDir: true }
    );
    expect(cfg.allowLocalUnauthenticated).toBe(false);

    const { app, oauthProvider, close } = createBridgeApp({ config: cfg });
    await oauthProvider.initialize();
    try {
      const res = await request(app)
        .post('/mcp')
        .set('Host', '127.0.0.1:3000')
        .send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });

      expect(res.status).toBe(401);
    } finally {
      await close();
    }
  });

  it('dispatches runCli setup --dry-run cleanly with exit code 0', async () => {
    let out = '';
    const code = await runCli(['setup', '--dry-run'], {
      writeStdout: (text) => {
        out += text;
      },
      writeStderr: () => {},
    });
    expect(code).toBe(0);
    expect(out).toContain('Claude Desktop');
    expect(out).toContain('Codex');
  });
});
