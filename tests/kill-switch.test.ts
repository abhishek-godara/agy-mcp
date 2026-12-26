import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  BRIDGE_REPO_ROOT,
  assertAutomationNotPaused,
  getKillSwitchStatus,
} from '../src/security/guardrails.js';

const REPO_KILL_SWITCH_SCRIPT = path.join(BRIDGE_REPO_ROOT, 'kill-switch.ps1');
const IS_WINDOWS = process.platform === 'win32';

const tempDirs: string[] = [];

function createIsolatedKillSwitchEnv(): {
  tempDir: string;
  scriptPath: string;
  dataDir: string;
  statePath: string;
  sentinelPath: string;
} {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agy-kill-switch-test-'));
  tempDirs.push(tempDir);
  const scriptPath = path.join(tempDir, 'kill-switch.ps1');
  fs.copyFileSync(REPO_KILL_SWITCH_SCRIPT, scriptPath);
  const dataDir = path.join(tempDir, 'data');
  return {
    tempDir,
    scriptPath,
    dataDir,
    statePath: path.join(dataDir, 'kill-switch.json'),
    sentinelPath: path.join(dataDir, 'PAUSE_CONTROL'),
  };
}

function runKillSwitch(
  tempDir: string,
  scriptPath: string,
  args: string[] = []
): { status: number | null; stdout: string; stderr: string } {
  const result = spawnSync(
    'powershell.exe',
    ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', scriptPath, ...args],
    {
      cwd: tempDir,
      encoding: 'utf8',
      timeout: 15_000,
    }
  );
  if (result.error) {
    throw result.error;
  }
  return {
    status: result.status,
    stdout: result.stdout ?? '',
    stderr: result.stderr ?? '',
  };
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe('kill-switch.ps1 contract', () => {
  it('documents bare invocation as default immediate pause and removes dead toggle-or-not-status branch', () => {
    const content = fs.readFileSync(REPO_KILL_SWITCH_SCRIPT, 'utf8');
    expect(content).toContain('.\\kill-switch.ps1 [-Reason "..."]');
    expect(content).toContain('Pause all remote automation immediately (default)');
    expect(content).not.toContain('if ($Toggle -or (-not $Status))');
    expect(content).toMatch(/if \(\$Status\) \{[\s\S]*ConvertTo-Json -Depth 3[\s\S]*exit 0[\s\S]*\}\s*Set-KillState -Paused \$true -Why \$Reason\s*exit 0/);
  });
});

describe.runIf(IS_WINDOWS)('kill-switch.ps1 CLI on Windows', () => {
  it('pauses immediately on bare invocation and blocks assertAutomationNotPaused', () => {
    const { tempDir, scriptPath, dataDir, statePath, sentinelPath } = createIsolatedKillSwitchEnv();

    const res = runKillSwitch(tempDir, scriptPath);
    expect(res.status, res.stderr).toBe(0);
    expect(res.stdout).toContain('[PAUSED]');
    expect(fs.existsSync(statePath)).toBe(true);
    expect(fs.existsSync(sentinelPath)).toBe(true);

    const status = getKillSwitchStatus({ dataDir });
    expect(status.paused).toBe(true);
    expect(status.reason).toBe('Paused by local Windows kill switch');
    expect(status.updatedBy).toBe('local-kill-switch.ps1');

    expect(() => assertAutomationNotPaused({ dataDir }, 'test_action')).toThrow(
      /Blocked test_action: local Windows kill switch is PAUSED \(Paused by local Windows kill switch\)/
    );
  });

  it('stays paused when invoked bare twice in a row instead of toggling back to active', () => {
    const { tempDir, scriptPath, dataDir, sentinelPath } = createIsolatedKillSwitchEnv();

    const first = runKillSwitch(tempDir, scriptPath);
    expect(first.status, first.stderr).toBe(0);
    expect(getKillSwitchStatus({ dataDir }).paused).toBe(true);

    const second = runKillSwitch(tempDir, scriptPath);
    expect(second.status, second.stderr).toBe(0);
    expect(second.stdout).toContain('[PAUSED]');
    expect(fs.existsSync(sentinelPath)).toBe(true);
    expect(getKillSwitchStatus({ dataDir }).paused).toBe(true);
    expect(() => assertAutomationNotPaused({ dataDir }, 'repeat_action')).toThrow(
      /local Windows kill switch is PAUSED/
    );
  });

  it('records a custom -Reason when invoked without -Pause', () => {
    const { tempDir, scriptPath, dataDir } = createIsolatedKillSwitchEnv();

    const res = runKillSwitch(tempDir, scriptPath, ['-Reason', 'Emergency bare pause']);
    expect(res.status, res.stderr).toBe(0);

    const status = getKillSwitchStatus({ dataDir });
    expect(status.paused).toBe(true);
    expect(status.reason).toBe('Emergency bare pause');
    expect(() => assertAutomationNotPaused({ dataDir }, 'custom_reason_action')).toThrow(
      /Emergency bare pause/
    );
  });

  it('reports current state via -Status without mutating data directory', () => {
    const { tempDir, scriptPath, statePath, sentinelPath } = createIsolatedKillSwitchEnv();

    const initial = runKillSwitch(tempDir, scriptPath, ['-Status']);
    expect(initial.status, initial.stderr).toBe(0);
    const initialJson = JSON.parse(initial.stdout) as { Paused: boolean; Reason: string };
    expect(initialJson.Paused).toBe(false);
    expect(fs.existsSync(statePath)).toBe(false);
    expect(fs.existsSync(sentinelPath)).toBe(false);

    const paused = runKillSwitch(tempDir, scriptPath);
    expect(paused.status, paused.stderr).toBe(0);

    const after = runKillSwitch(tempDir, scriptPath, ['-Status']);
    expect(after.status, after.stderr).toBe(0);
    const afterJson = JSON.parse(after.stdout) as { Paused: boolean; Reason: string };
    expect(afterJson.Paused).toBe(true);
    expect(afterJson.Reason).toBe('Paused by local Windows kill switch');
  });

  it('resumes automation via -Resume and unblocks assertAutomationNotPaused', () => {
    const { tempDir, scriptPath, dataDir, sentinelPath } = createIsolatedKillSwitchEnv();

    expect(runKillSwitch(tempDir, scriptPath).status).toBe(0);
    expect(() => assertAutomationNotPaused({ dataDir }, 'blocked_action')).toThrow(/PAUSED/);

    const resumed = runKillSwitch(tempDir, scriptPath, ['-Resume']);
    expect(resumed.status, resumed.stderr).toBe(0);
    expect(resumed.stdout).toContain('[ACTIVE]');
    expect(fs.existsSync(sentinelPath)).toBe(false);
    expect(getKillSwitchStatus({ dataDir }).paused).toBe(false);
    expect(() => assertAutomationNotPaused({ dataDir }, 'resumed_action')).not.toThrow();
  });

  it('toggles between paused and active states via -Toggle', () => {
    const { tempDir, scriptPath, dataDir } = createIsolatedKillSwitchEnv();

    const pauseToggle = runKillSwitch(tempDir, scriptPath, ['-Toggle']);
    expect(pauseToggle.status, pauseToggle.stderr).toBe(0);
    expect(getKillSwitchStatus({ dataDir }).paused).toBe(true);
    expect(() => assertAutomationNotPaused({ dataDir }, 'toggled_pause')).toThrow(/PAUSED/);

    const resumeToggle = runKillSwitch(tempDir, scriptPath, ['-Toggle']);
    expect(resumeToggle.status, resumeToggle.stderr).toBe(0);
    const status = getKillSwitchStatus({ dataDir });
    expect(status.paused).toBe(false);
    expect(status.reason).toBe('Toggled active by user');
    expect(() => assertAutomationNotPaused({ dataDir }, 'toggled_resume')).not.toThrow();
  });

  it('supports explicit -Pause -Reason', () => {
    const { tempDir, scriptPath, dataDir, sentinelPath } = createIsolatedKillSwitchEnv();

    const res = runKillSwitch(tempDir, scriptPath, ['-Pause', '-Reason', 'Maintenance window']);
    expect(res.status, res.stderr).toBe(0);
    expect(fs.existsSync(sentinelPath)).toBe(true);

    const status = getKillSwitchStatus({ dataDir });
    expect(status.paused).toBe(true);
    expect(status.reason).toBe('Maintenance window');
    expect(() => assertAutomationNotPaused({ dataDir }, 'maintenance_action')).toThrow(
      /Maintenance window/
    );
  });

  it('prints usage with -Help without mutating state', () => {
    const { tempDir, scriptPath, statePath, sentinelPath } = createIsolatedKillSwitchEnv();

    const res = runKillSwitch(tempDir, scriptPath, ['-Help']);
    expect(res.status, res.stderr).toBe(0);
    expect(res.stdout).toContain('.\\kill-switch.ps1 [-Reason "..."]');
    expect(res.stdout).toContain('-Pause');
    expect(res.stdout).toContain('-Resume');
    expect(res.stdout).toContain('-Toggle');
    expect(res.stdout).toContain('-Status');
    expect(res.stdout).toContain('-Tray');
    expect(fs.existsSync(statePath)).toBe(false);
    expect(fs.existsSync(sentinelPath)).toBe(false);
  });
});
