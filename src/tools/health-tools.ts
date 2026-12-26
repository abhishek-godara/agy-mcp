import { execFile } from 'node:child_process';
import path from 'node:path';
import { promisify } from 'node:util';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { AppConfig } from '../config.js';
import type { JobManager } from '../jobs/manager.js';
import { getKillSwitchStatus, runGuardedTool } from '../security/guardrails.js';
import { pathExists } from '../utils/fs-safe.js';
import { maskSensitiveString } from '../utils/logger.js';
import { createCdpClient } from './cdp-client.js';
import { resolveGuiHelperBin } from './gui-tools.js';
import { jsonResult } from './tool-result.js';

const execFileAsync = promisify(execFile);

export interface HealthToolsDeps {
  config: AppConfig;
  jobManager: JobManager;
  execAgyVersion?: () => Promise<string>;
}

export interface PathStatus {
  path: string;
  exists: boolean;
}

async function readAgyVersion(config: AppConfig): Promise<string> {
  const { stdout } = await execFileAsync(config.agyBin, ['--version'], {
    shell: false,
    windowsHide: true,
    timeout: 5000,
    maxBuffer: 64 * 1024,
  });
  const trimmed = stdout.trim();
  if (!trimmed) {
    throw new Error('agy --version produced empty output');
  }
  const firstLine = trimmed.split(/\r?\n/, 1)[0]?.trim();
  return firstLine || trimmed;
}

export function registerHealthTools(server: McpServer, deps: HealthToolsDeps): void {
  server.registerTool(
    'health_check',
    {
      title: 'Antigravity Bridge Health Check',
      description:
        'Checks agy CLI availability and version, active/queued job counts, allowed workspace root, and existence of global Antigravity config paths.',
      annotations: {
        readOnlyHint: true,
        idempotentHint: true,
      },
    },
    async (extra) =>
      runGuardedTool(
        deps.config,
        {
          tool: 'health_check',
          category: 'health',
          action: 'check',
          mutating: false,
          extra,
        },
        async (caller) => {
          let agyVersion: string | null = null;
          let agyAvailable = false;
          let agyError: string | undefined;

          try {
            agyVersion = deps.execAgyVersion
              ? await deps.execAgyVersion()
              : await readAgyVersion(deps.config);
            agyAvailable = true;
          } catch (err) {
            agyAvailable = false;
            agyError = maskSensitiveString(err instanceof Error ? err.message : String(err));
          }

          const paused = getKillSwitchStatus(deps.config).paused;
          if (caller.enforced && caller.role !== 'admin') {
            return jsonResult({
              status: agyAvailable ? 'ok' : 'degraded',
              agyAvailable,
              killSwitchPaused: paused,
              assignedFoldersCount: caller.allowedFolders.length,
            });
          }

          const counts = deps.jobManager.getCounts();

          const settingsPath = path.join(
            deps.config.geminiHomeDir,
            'antigravity-cli',
            'settings.json'
          );
          const mcpConfigPath = path.join(deps.config.geminiHomeDir, 'config', 'mcp_config.json');
          const hooksPath = path.join(deps.config.geminiHomeDir, 'config', 'hooks.json');
          const skillsPath = path.join(deps.config.geminiHomeDir, 'config', 'skills');
          const agentsPath = path.join(deps.config.geminiHomeDir, 'config', 'agents');
          const dataDirPath = deps.config.dataDir;
          const guiHelperPath = resolveGuiHelperBin(undefined, deps.config.dataDir);
          const cdpClient = createCdpClient(deps.config);

          const [
            settingsExists,
            mcpConfigExists,
            hooksExists,
            skillsExists,
            agentsExists,
            dataDirExists,
            guiHelperExists,
            cdpStatus,
          ] = await Promise.all([
            pathExists(settingsPath),
            pathExists(mcpConfigPath),
            pathExists(hooksPath),
            pathExists(skillsPath),
            pathExists(agentsPath),
            pathExists(dataDirPath),
            pathExists(guiHelperPath),
            cdpClient.getStatus(),
          ]);

          const payload: Record<string, unknown> = {
            status: agyAvailable ? 'ok' : 'degraded',
            agyVersion,
            agyAvailable,
            ...(agyError ? { agyError } : {}),
            agyBin: deps.config.agyBin,
            ...(deps.config.desktopExe ? { desktopExe: deps.config.desktopExe } : {}),
            guiHelperAvailable: guiHelperExists,
            killSwitchPaused: paused,
            auditLogDir: deps.config.auditLogDir,
            cdpAvailable: cdpStatus.cdpAvailable,
            cdpEndpoint: cdpStatus.cdpEndpoint,
            cdpPortsConfigured: deps.config.cdpPorts,
            cdpTargetsCount: cdpStatus.targetsCount,
            ...(cdpStatus.cdpAvailable ? {} : { cdpLaunchHint: cdpStatus.launchHint }),
            allowedWorkspaceRoot: deps.config.allowedWorkspaceRoot,
            geminiHomeDir: deps.config.geminiHomeDir,
            executionDefaults: {
              mode: deps.config.agyDefaultSandboxMode,
              sandbox: deps.config.agyUseSandbox,
              skipPermissions: Boolean(deps.config.agySkipPermissions),
            },
            jobs: {
              running: counts.running,
              queued: counts.queued,
              total: counts.total,
              completed: counts.completed,
              failed: counts.failed,
              quota_exceeded: counts.quota_exceeded,
              cancelled: counts.cancelled,
            },
            paths: {
              'settings.json': { path: settingsPath, exists: settingsExists } satisfies PathStatus,
              'mcp_config.json': { path: mcpConfigPath, exists: mcpConfigExists } satisfies PathStatus,
              'hooks.json': { path: hooksPath, exists: hooksExists } satisfies PathStatus,
              skills: { path: skillsPath, exists: skillsExists } satisfies PathStatus,
              agents: { path: agentsPath, exists: agentsExists } satisfies PathStatus,
              dataDir: { path: dataDirPath, exists: dataDirExists } satisfies PathStatus,
              guiHelper: { path: guiHelperPath, exists: guiHelperExists } satisfies PathStatus,
            },
          };

          return jsonResult(payload);
        }
      )
  );
}
