import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import fsPromises from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { loadConfig } from '../src/config.js';
import { resolveCliConfig } from '../src/config-cli.js';
import { DEFAULT_ACCESS_POLICY_MODE } from '../src/security/access-policy.js';
import { getLogLevel, setLogLevel } from '../src/utils/logger.js';

const REPO_ROOT = path.resolve(import.meta.dirname, '..');

describe('Unified Config Resolution & Node CLI Helper', () => {
  const tempDirs: string[] = [];

  afterEach(async () => {
    vi.restoreAllMocks();
    while (tempDirs.length > 0) {
      await fsPromises.rm(tempDirs.pop()!, { recursive: true, force: true }).catch(() => {});
    }
  });

  it('returns an empty cdpPorts list when AGY_CDP_PORT=0 even when AGY_CDP_PORTS is set', () => {
    const disabledWithList = loadConfig({
      AGY_CDP_PORT: '0',
      AGY_CDP_PORTS: '9222,9223,9224',
      LOG_LEVEL: 'silent',
    });
    expect(disabledWithList.cdpPort).toBe(0);
    expect(disabledWithList.cdpPorts).toEqual([]);

    const disabledWithoutList = loadConfig({
      AGY_CDP_PORT: '0',
      LOG_LEVEL: 'silent',
    });
    expect(disabledWithoutList.cdpPort).toBe(0);
    expect(disabledWithoutList.cdpPorts).toEqual([]);

    const enabledWithList = loadConfig({
      AGY_CDP_PORT: '9222',
      AGY_CDP_PORTS: '9222,9223,9224',
      LOG_LEVEL: 'silent',
    });
    expect(enabledWithList.cdpPort).toBe(9222);
    expect(enabledWithList.cdpPorts).toEqual([9222, 9223, 9224]);
  });

  it('logs a startup warning when AGY_ACCOUNT_PROFILES or AGY_WSL_ACCOUNTS shadows AGY_PROFILE_COUNT or AGY_PROFILES', () => {
    const previousLevel = getLogLevel();
    setLogLevel('info');
    const stderrSpy = vi.spyOn(process.stderr, 'write').mockImplementation(() => true);

    try {
      const cfgAccountOverride = loadConfig({
        AGY_PROFILE_COUNT: '3',
        AGY_PROFILES: 'primary,work,client-a',
        AGY_ACCOUNT_PROFILES: 'primary=windows;agy2=wsl:Ubuntu:agy2',
        LOG_LEVEL: 'info',
      });
      expect(cfgAccountOverride.configWarnings.length).toBeGreaterThan(0);
      expect(cfgAccountOverride.configWarnings[0]).toMatch(/AGY_ACCOUNT_PROFILES/i);
      expect(cfgAccountOverride.configWarnings[0]).toMatch(/AGY_PROFILE_COUNT/i);
      expect(cfgAccountOverride.configWarnings[0]).toMatch(/AGY_PROFILES/i);
      expect(stderrSpy).toHaveBeenCalled();
      const firstCallOutput = stderrSpy.mock.calls.map((c) => String(c[0])).join('\n');
      expect(firstCallOutput).toMatch(/AGY_ACCOUNT_PROFILES/);

      stderrSpy.mockClear();

      const cfgWslOverride = loadConfig({
        AGY_PROFILE_COUNT: '1',
        AGY_WSL_ACCOUNTS: 'agy2,agy3',
        LOG_LEVEL: 'info',
      });
      expect(cfgWslOverride.configWarnings.length).toBeGreaterThan(0);
      expect(cfgWslOverride.configWarnings[0]).toMatch(/AGY_WSL_ACCOUNTS/i);
      expect(cfgWslOverride.configWarnings[0]).toMatch(/deprecated/i);
      expect(cfgWslOverride.configWarnings[0]).toMatch(/AGY_PROFILE_COUNT/i);
      expect(stderrSpy).toHaveBeenCalled();
      const secondCallOutput = stderrSpy.mock.calls.map((c) => String(c[0])).join('\n');
      expect(secondCallOutput).toMatch(/AGY_WSL_ACCOUNTS/);
    } finally {
      setLogLevel(previousLevel);
    }
  });

  it('resolves custom DATA_DIR, AUDIT_LOG_DIR, defaultPolicy, normalized [::1], warnings, and omits all secrets via resolveCliConfig', async () => {
    const tmpDir = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'agy-config-cli-'));
    tempDirs.push(tmpDir);

    const envFile = path.join(tmpDir, '.env');
    await fsPromises.writeFile(
      envFile,
      [
        'DATA_DIR=./custom-data',
        'AUDIT_LOG_DIR=./custom-logs',
        'AGY_CDP_HOST=::1',
        'AGY_CDP_PORT=9222',
        'AGY_PROFILE_COUNT=2',
        'AGY_ACCOUNT_PROFILES=primary=windows;agy2=wsl:Ubuntu:agy2',
        'OAUTH_APPROVAL_SECRET=super-secret-approval-value-12345',
        'OAUTH_STATIC_CLIENT_ID=static-client-id',
        'OAUTH_STATIC_CLIENT_SECRET=super-secret-client-value-67890',
        'OAUTH_DCR_ACCESS_TOKEN=super-secret-dcr-token-abcde',
      ].join('\n'),
      'utf8'
    );

    const resolved = resolveCliConfig({ cwd: tmpDir, envFile });
    expect(resolved.dataDir).toBe(path.resolve(tmpDir, 'custom-data'));
    expect(resolved.auditLogDir).toBe(path.resolve(tmpDir, 'custom-logs'));
    expect(resolved.accessPolicyPath).toBe(
      path.join(path.resolve(tmpDir, 'custom-data'), 'access-policy.json')
    );
    expect(resolved.defaultPolicy).toBe(DEFAULT_ACCESS_POLICY_MODE);
    expect(resolved.defaultPolicy).toBe('first_admin_restrict_others');
    expect(resolved.cdpHost).toBe('[::1]');
    expect(resolved.cdpPort).toBe(9222);
    expect(resolved.warnings.some((w) => /AGY_ACCOUNT_PROFILES/i.test(w))).toBe(true);

    const serialized = JSON.stringify(resolved);
    expect(serialized).not.toContain('super-secret-approval-value-12345');
    expect(serialized).not.toContain('super-secret-client-value-67890');
    expect(serialized).not.toContain('super-secret-dcr-token-abcde');
    expect(serialized).not.toContain('oauthApprovalSecret');
    expect(serialized).not.toContain('oauthStaticClientSecret');
    expect(serialized).not.toContain('oauthDcrAccessToken');
  });

  it('executes compiled dist/config-cli.js end-to-end and prints clean JSON without secrets', async () => {
    const distCliPath = path.join(REPO_ROOT, 'dist', 'config-cli.js');
    if (!fs.existsSync(distCliPath)) {
      return;
    }

    const tmpDir = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'agy-config-cli-bin-'));
    tempDirs.push(tmpDir);

    await fsPromises.writeFile(
      path.join(tmpDir, '.env'),
      [
        'DATA_DIR=./ops-data',
        'AUDIT_LOG_DIR=./ops-logs',
        'AGY_CDP_HOST=::1',
        'AGY_CDP_PORT=0',
        'AGY_CDP_PORTS=9222,9223,9224',
        'OAUTH_APPROVAL_SECRET=cli-secret-must-not-print',
      ].join('\n'),
      'utf8'
    );

    const stdout = execFileSync(process.execPath, [distCliPath, '--cwd', tmpDir], {
      cwd: tmpDir,
      encoding: 'utf8',
      env: {
        PATH: process.env.PATH,
        HOME: process.env.HOME,
        USERPROFILE: process.env.USERPROFILE,
      },
    });

    const parsed = JSON.parse(stdout) as Record<string, unknown>;
    expect(parsed.dataDir).toBe(path.resolve(tmpDir, 'ops-data'));
    expect(parsed.auditLogDir).toBe(path.resolve(tmpDir, 'ops-logs'));
    expect(parsed.defaultPolicy).toBe('first_admin_restrict_others');
    expect(parsed.cdpHost).toBe('[::1]');
    expect(parsed.cdpPort).toBe(0);
    expect(parsed.cdpPorts).toEqual([]);
    expect(stdout).not.toContain('cli-secret-must-not-print');
  });

  it('aligns Node.js 22+ requirement across package.json, start-bridge.ps1, README.md, CONTRIBUTING.md, and CI', () => {
    const pkg = JSON.parse(
      fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8')
    ) as { engines?: { node?: string } };
    expect(pkg.engines?.node).toBe('>=22.0.0');

    const startBridge = fs.readFileSync(path.join(REPO_ROOT, 'start-bridge.ps1'), 'utf8');
    expect(startBridge).toContain('$nodeMajor -lt 22');
    expect(startBridge).toContain('Node.js >= 22 is required');
    expect(startBridge).not.toContain('$nodeMajor -lt 20');

    const readme = fs.readFileSync(path.join(REPO_ROOT, 'README.md'), 'utf8');
    expect(readme).toContain('Node.js 22+');

    const contributing = fs.readFileSync(path.join(REPO_ROOT, 'CONTRIBUTING.md'), 'utf8');
    expect(contributing).toContain('Node.js 22+');

    const ci = fs.readFileSync(path.join(REPO_ROOT, '.github', 'workflows', 'ci.yml'), 'utf8');
    expect(ci).toContain("node-version: '22'");
  });

  it('keeps .env.example and operator PowerShell scripts aligned with the Node config helper', () => {
    const envExample = fs.readFileSync(path.join(REPO_ROOT, '.env.example'), 'utf8');
    expect(envExample).not.toMatch(/^\s*AGY_CDP_PORTS=/m);
    expect(envExample).toMatch(/^#\s*AGY_CDP_PORTS=9222,9223,9224/m);
    expect(envExample).toMatch(/Deprecated[\s\S]*AGY_WSL_ACCOUNTS/i);

    const resolveConfigPs1 = fs.readFileSync(
      path.join(REPO_ROOT, 'scripts', 'resolve-config.ps1'),
      'utf8'
    );
    expect(resolveConfigPs1).toContain('dist\\config-cli.js');
    expect(resolveConfigPs1).toContain('npm run build');

    const manageAccessPs1 = fs.readFileSync(
      path.join(REPO_ROOT, 'scripts', 'manage-access.ps1'),
      'utf8'
    );
    expect(manageAccessPs1).toContain('Get-AgyResolvedConfig');
    expect(manageAccessPs1).toContain('first_admin_restrict_others');
    expect(manageAccessPs1).not.toMatch(/defaultPolicy\s*=\s*'open'/);

    const launchCdpPs1 = fs.readFileSync(
      path.join(REPO_ROOT, 'launch-antigravity-cdp.ps1'),
      'utf8'
    );
    expect(launchCdpPs1).toContain('Get-AgyResolvedConfig');
    expect(launchCdpPs1).toContain('http://${cdpHost}:${effectivePort}/json/version');

    const setupWslPs1 = fs.readFileSync(
      path.join(REPO_ROOT, 'scripts', 'setup-wsl-agy-users.ps1'),
      'utf8'
    );
    expect(setupWslPs1).toContain('Get-AgyResolvedConfig');
    expect(setupWslPs1).not.toContain("@('primary', 'agy2', 'agy3')");
    expect(setupWslPs1).toContain('if ($WriteExplicitAccountProfiles)');

    const startBridgePs1 = fs.readFileSync(path.join(REPO_ROOT, 'start-bridge.ps1'), 'utf8');
    const nodeCheckIdx = startBridgePs1.indexOf('$nodeMajor -lt 22');
    const bootstrapIdx = startBridgePs1.indexOf('Bootstrap .env from .env.example');
    const helperIdx = startBridgePs1.indexOf('Get-AgyResolvedConfig');
    expect(nodeCheckIdx).toBeGreaterThan(-1);
    expect(bootstrapIdx).toBeGreaterThan(nodeCheckIdx);
    expect(helperIdx).toBeGreaterThan(bootstrapIdx);
  });
});
