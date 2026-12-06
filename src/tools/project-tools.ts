import { execFile } from 'node:child_process';
import fsPromises from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import type { AppConfig } from '../config.js';
import {
  assertCallerPathAllowed,
  type CallerAccessContext,
} from '../security/access-policy.js';
import { getCurrentToolExtra } from '../security/caller-context.js';
import { runGuardedTool } from '../security/guardrails.js';
import {
  assertInsideRoot,
  getErrnoCode,
  PathContainmentError,
  resolveCanonicalPath,
} from '../utils/fs-safe.js';
import { jsonResult } from './tool-result.js';

const execFileAsync = promisify(execFile);

export interface WorkspaceToolDeps {
  config: AppConfig;
}

const WINDOWS_RESERVED_NAMES = new Set([
  'CON',
  'PRN',
  'AUX',
  'NUL',
  'COM1',
  'COM2',
  'COM3',
  'COM4',
  'COM5',
  'COM6',
  'COM7',
  'COM8',
  'COM9',
  'LPT1',
  'LPT2',
  'LPT3',
  'LPT4',
  'LPT5',
  'LPT6',
  'LPT7',
  'LPT8',
  'LPT9',
]);

const SAFE_SEGMENT_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

/**
 * Validates single-segment identifiers (project, skill, agent, rule, MCP server, hook IDs)
 * against path traversal, slashes, colons, null bytes, leading dashes/dots, and Windows device names.
 */
export function assertSafeSegmentName(rawName: string, label = 'name'): string {
  if (typeof rawName !== 'string') {
    throw new Error(`Invalid ${label}: must be a string`);
  }
  if (rawName.length === 0 || rawName.trim().length === 0) {
    throw new Error(`Invalid ${label}: must not be empty`);
  }
  if (rawName !== rawName.trim()) {
    throw new Error(`Invalid ${label} "${rawName}": must not have leading or trailing whitespace`);
  }
  if (/[\x00-\x1f\x7f]/.test(rawName)) {
    throw new Error(`Invalid ${label}: must not contain null bytes or control characters`);
  }
  if (rawName.includes('..') || rawName.includes('/') || rawName.includes('\\') || rawName.includes(':')) {
    throw new Error(
      `Invalid ${label} "${rawName}": must not contain path traversal (".."), slashes, or colons`
    );
  }
  if (rawName.startsWith('-') || rawName.startsWith('.') || rawName.endsWith('.')) {
    throw new Error(
      `Invalid ${label} "${rawName}": must not start with "-" or ".", or end with "."`
    );
  }
  if (!SAFE_SEGMENT_PATTERN.test(rawName)) {
    throw new Error(
      `Invalid ${label} "${rawName}": only ASCII letters, digits, ".", "_", and "-" are allowed (max 128 chars)`
    );
  }
  const stem = rawName.split('.')[0]?.toUpperCase() ?? '';
  if (WINDOWS_RESERVED_NAMES.has(stem)) {
    throw new Error(`Invalid ${label} "${rawName}": reserved Windows device name`);
  }
  return rawName;
}

/**
 * Resolves `projectPath` inside `allowedRoot` and verifies it exists as a directory.
 */
export async function resolveExistingProjectDir(
  projectPath: string,
  allowedRoot: string,
  caller?: CallerAccessContext,
  config?: Pick<AppConfig, 'dataDir' | 'osBlockedPaths'>
): Promise<string> {
  let canonicalProjectPath: string;
  if (caller && caller.enforced && caller.role !== 'admin' && config) {
    canonicalProjectPath = assertCallerPathAllowed(caller, projectPath, config);
  } else {
    canonicalProjectPath = assertInsideRoot(projectPath, allowedRoot, { allowRoot: true });
  }
  let stat;
  try {
    stat = await fsPromises.stat(canonicalProjectPath);
  } catch (err) {
    if (getErrnoCode(err) === 'ENOENT') {
      throw new Error(`Project directory does not exist: ${canonicalProjectPath}`);
    }
    throw err;
  }
  if (!stat.isDirectory()) {
    throw new Error(`Project path is not a directory: ${canonicalProjectPath}`);
  }
  return canonicalProjectPath;
}

async function isGitRepository(dirPath: string): Promise<boolean> {
  try {
    await fsPromises.lstat(path.join(dirPath, '.git'));
    return true;
  } catch {
    return false;
  }
}

export interface ProjectSummary {
  name: string;
  path: string;
  isGitRepo: boolean;
}

export function registerProjectTools(
  server: McpServer,
  { config }: WorkspaceToolDeps
): void {
  server.registerTool(
    'list_projects',
    {
      title: 'List Projects',
      description:
        'List project directories directly inside the configured allowedWorkspaceRoot, including whether each is a Git repository.',
    },
    async () =>
      runGuardedTool(
        config,
        { tool: 'list_projects', category: 'project', action: 'list', mutating: false, extra: getCurrentToolExtra() },
        async (caller) => {
          if (caller.enforced && caller.role !== 'admin') {
            const projects: ProjectSummary[] = [];
            for (const folder of caller.allowedFolders) {
              try {
                const canonicalFolder = resolveCanonicalPath(folder);
                const st = await fsPromises.stat(canonicalFolder);
                if (!st.isDirectory()) continue;
                projects.push({
                  name: path.basename(canonicalFolder) || canonicalFolder,
                  path: canonicalFolder,
                  isGitRepo: await isGitRepository(canonicalFolder),
                });
              } catch {
                // skip nonexistent assigned folder
              }
            }
            return jsonResult({
              allowedWorkspaceRoot: caller.allowedFolders[0] ?? config.allowedWorkspaceRoot,
              assignedFolders: caller.allowedFolders,
              count: projects.length,
              projects,
            });
          }

          const canonicalRoot = resolveCanonicalPath(config.allowedWorkspaceRoot);
        let rootStat;
        try {
          rootStat = await fsPromises.stat(canonicalRoot);
        } catch (err) {
          if (getErrnoCode(err) === 'ENOENT') {
            return jsonResult({
              allowedWorkspaceRoot: canonicalRoot,
              count: 0,
              projects: [],
            });
          }
          throw err;
        }

        if (!rootStat.isDirectory()) {
          throw new Error(`allowedWorkspaceRoot is not a directory: ${canonicalRoot}`);
        }

        const entries = await fsPromises.readdir(canonicalRoot, { withFileTypes: true });
        const projects: ProjectSummary[] = [];

        for (const entry of entries) {
          if (
            entry.name.startsWith('.') ||
            (process.platform === 'win32' && entry.name.startsWith('$'))
          ) {
            continue;
          }

          const candidatePath = path.join(canonicalRoot, entry.name);
          let canonicalEntryPath: string;
          try {
            canonicalEntryPath = assertInsideRoot(candidatePath, canonicalRoot, {
              allowRoot: false,
            });
          } catch (err) {
            if (err instanceof PathContainmentError) {
              continue;
            }
            throw err;
          }

          let isDir = entry.isDirectory();
          if (entry.isSymbolicLink()) {
            try {
              const targetStat = await fsPromises.stat(canonicalEntryPath);
              isDir = targetStat.isDirectory();
            } catch {
              continue;
            }
          }

          if (!isDir) {
            continue;
          }

          projects.push({
            name: entry.name,
            path: canonicalEntryPath,
            isGitRepo: await isGitRepository(canonicalEntryPath),
          });
        }

        projects.sort((a, b) => a.name.localeCompare(b.name));

        return jsonResult({
          allowedWorkspaceRoot: canonicalRoot,
          count: projects.length,
          projects,
        });
      })
  );

  server.registerTool(
    'create_project',
    {
      title: 'Create Project',
      description:
        'Create a new project directory directly inside allowedWorkspaceRoot, optionally initializing a Git repository.',
      inputSchema: {
        name: z.string().min(1).describe('Project directory name (no slashes, "..", or colons)'),
        init_git: z
          .boolean()
          .optional()
          .default(false)
          .describe('Whether to initialize a Git repository inside the new project directory'),
      },
    },
    async ({ name, init_git }, extra) =>
      runGuardedTool(
        config,
        { tool: 'create_project', category: 'project', action: 'create', target: name, extra },
        async (caller) => {
          const safeName = assertSafeSegmentName(name, 'project name');
          const parentRoot =
            caller.enforced && caller.role !== 'admin'
              ? caller.allowedFolders[0] ?? config.allowedWorkspaceRoot
              : config.allowedWorkspaceRoot;
          if (caller.enforced && caller.role !== 'admin' && caller.allowedFolders.length === 0) {
            throw new Error(
              `Access denied for restricted Gemini client "${caller.clientId ?? 'restricted'}": no project folders assigned yet.`
            );
          }
          await fsPromises.mkdir(parentRoot, { recursive: true });
          const canonicalRoot = resolveCanonicalPath(parentRoot);
          const candidatePath = path.join(canonicalRoot, safeName);
          const targetPath =
            caller.enforced && caller.role !== 'admin'
              ? assertCallerPathAllowed(caller, candidatePath, config)
              : assertInsideRoot(candidatePath, canonicalRoot, { allowRoot: false });

        try {
          await fsPromises.lstat(targetPath);
          throw new Error(`Project "${safeName}" already exists at ${targetPath}`);
        } catch (err) {
          if (getErrnoCode(err) !== 'ENOENT') {
            throw err;
          }
        }

        await fsPromises.mkdir(targetPath, { recursive: false });

        let isGitRepo = false;
        let gitInitOutput: string | undefined;
        if (init_git) {
          const { stdout, stderr } = await execFileAsync(
            'git',
            ['-c', 'core.hooksPath=__agy_disabled_hooks__', '-c', 'core.fsmonitor=false', 'init'],
            {
              shell: false,
              windowsHide: true,
              cwd: targetPath,
              env: {
                ...process.env,
                GIT_CONFIG_NOSYSTEM: '1',
                GIT_TERMINAL_PROMPT: '0',
              },
            }
          );
          isGitRepo = true;
          gitInitOutput = [stdout.trim(), stderr.trim()].filter(Boolean).join('\n') || undefined;
        }

        return jsonResult({
          created: true,
          name: safeName,
          path: targetPath,
          isGitRepo,
          ...(gitInitOutput ? { gitInitOutput } : {}),
        });
      })
  );
}
