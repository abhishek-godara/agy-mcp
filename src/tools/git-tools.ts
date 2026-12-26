import { execFile } from 'node:child_process';
import fsPromises from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import {
  assertCallerPathAllowed,
  type CallerAccessContext,
} from '../security/access-policy.js';
import { createGuardedRunner } from '../security/guardrails.js';
import { assertInsideRoot, getErrnoCode, isSameOrInsidePath } from '../utils/fs-safe.js';
import { maskSensitiveString } from '../utils/logger.js';
import {
  resolveExistingProjectDir,
  type WorkspaceToolDeps,
} from './project-tools.js';
import { maxOutputCharsAliasFields, workingDirAliasFields } from './schema-primitives.js';
import { jsonResult } from './tool-result.js';

const execFileAsync = promisify(execFile);

const DEFAULT_DIFF_MAX_CHARS = 16_000;
const MAX_DIFF_MAX_CHARS = 200_000;
const GIT_TIMEOUT_MS = 30_000;
const GIT_MAX_BUFFER_BYTES = 10 * 1024 * 1024;

export interface GitStatusEntry {
  indexStatus: string;
  worktreeStatus: string;
  status: string;
  path: string;
  origPath?: string;
}

export interface ParsedGitStatus {
  branch: string | null;
  upstream: string | null;
  ahead: number;
  behind: number;
  detached: boolean;
  initialCommit: boolean;
  clean: boolean;
  entries: GitStatusEntry[];
  porcelain: string;
}

export interface WorktreeEntry {
  path: string;
  head?: string;
  branch?: string;
  branchRef?: string;
  detached: boolean;
  bare: boolean;
  locked?: string | boolean;
  prunable?: string | boolean;
}

/**
 * Validates a Git branch name against path traversal, flag injection (leading `-`),
 * and invalid git ref syntax (`git-check-ref-format`). Allows hierarchical names like `feature/foo`.
 */
export function assertSafeBranchName(rawBranch: string): string {
  if (typeof rawBranch !== 'string' || rawBranch.length === 0 || rawBranch.trim().length === 0) {
    throw new Error('Invalid branch name: must be a non-empty string');
  }
  if (rawBranch !== rawBranch.trim()) {
    throw new Error(`Invalid branch name "${rawBranch}": must not have leading or trailing whitespace`);
  }
  if (rawBranch.length > 255) {
    throw new Error(`Invalid branch name "${rawBranch}": exceeds 255 characters`);
  }
  if (/[\x00-\x20\x7f]/.test(rawBranch)) {
    throw new Error('Invalid branch name: must not contain null bytes, control chars, or whitespace');
  }
  if (rawBranch.startsWith('-')) {
    throw new Error(`Invalid branch name "${rawBranch}": must not start with "-"`);
  }
  if (rawBranch === '@') {
    throw new Error('Invalid branch name "@": reserved in git');
  }
  if (
    rawBranch.includes('..') ||
    rawBranch.includes('\\') ||
    rawBranch.includes(':') ||
    rawBranch.includes('@{') ||
    rawBranch.includes('//') ||
    /[~^?*[\]]/.test(rawBranch)
  ) {
    throw new Error(
      `Invalid branch name "${rawBranch}": contains forbidden traversal or git revision characters`
    );
  }
  if (rawBranch.startsWith('/') || rawBranch.endsWith('/') || rawBranch.endsWith('.')) {
    throw new Error(
      `Invalid branch name "${rawBranch}": must not start/end with "/" or end with "."`
    );
  }

  const segments = rawBranch.split('/');
  for (const segment of segments) {
    if (
      segment.length === 0 ||
      segment.startsWith('.') ||
      segment.endsWith('.') ||
      segment.endsWith('.lock')
    ) {
      throw new Error(`Invalid branch name "${rawBranch}": invalid branch path segment "${segment}"`);
    }
  }

  return rawBranch;
}

async function runGit(
  args: string[],
  cwd: string
): Promise<{ stdout: string; stderr: string }> {
  const effectiveArgs =
    args[0] === 'diff' && !args.includes('--no-ext-diff')
      ? [args[0], '--no-ext-diff', ...args.slice(1)]
      : args;
  const safeGitArgs = [
    '-c',
    'core.hooksPath=__agy_disabled_hooks__',
    '-c',
    'core.fsmonitor=false',
    '-c',
    'protocol.ext.allow=never',
    '-c',
    'core.sshCommand=false',
    ...effectiveArgs,
  ];
  try {
    const result = await execFileAsync('git', safeGitArgs, {
      shell: false,
      windowsHide: true,
      cwd,
      timeout: GIT_TIMEOUT_MS,
      maxBuffer: GIT_MAX_BUFFER_BYTES,
      env: {
        ...process.env,
        GIT_CONFIG_NOSYSTEM: '1',
        GIT_TERMINAL_PROMPT: '0',
      },
    });
    return {
      stdout: result.stdout,
      stderr: result.stderr,
    };
  } catch (err) {
    const execErr = err as {
      stderr?: string;
      stdout?: string;
      message?: string;
    };
    const detail =
      execErr.stderr?.trim() ||
      execErr.stdout?.trim() ||
      execErr.message ||
      String(err);
    throw new Error(maskSensitiveString(`git ${args[0] ?? ''} failed: ${detail}`));
  }
}

export function parseGitStatusPorcelain(rawOutput: string): ParsedGitStatus {
  const normalized = rawOutput.replace(/\r\n/g, '\n').replace(/\n+$/, '');
  const lines = normalized.length === 0 ? [] : normalized.split('\n');

  let branch: string | null = null;
  let upstream: string | null = null;
  let ahead = 0;
  let behind = 0;
  let detached = false;
  let initialCommit = false;
  const entries: GitStatusEntry[] = [];

  for (const line of lines) {
    if (line.startsWith('## ')) {
      const header = line.slice(3);
      if (header === 'HEAD (no branch)') {
        detached = true;
        branch = null;
        continue;
      }

      const noCommitsMatch = /^(?:No commits yet on|Initial commit on)\s+(.+)$/.exec(header);
      if (noCommitsMatch) {
        initialCommit = true;
        branch = noCommitsMatch[1] ?? null;
        continue;
      }

      const trackingMatch = /^([^.\s]+(?:\.[^.\s]+)*?)\.\.\.([^\s]+)(?:\s+\[(.+)\])?$/.exec(
        header
      );
      if (trackingMatch) {
        branch = trackingMatch[1] ?? null;
        upstream = trackingMatch[2] ?? null;
        const stats = trackingMatch[3] ?? '';
        const aheadMatch = /ahead (\d+)/.exec(stats);
        const behindMatch = /behind (\d+)/.exec(stats);
        ahead = aheadMatch ? Number.parseInt(aheadMatch[1], 10) : 0;
        behind = behindMatch ? Number.parseInt(behindMatch[1], 10) : 0;
      } else {
        branch = header;
      }
      continue;
    }

    if (line.length < 4) {
      continue;
    }

    const status = line.slice(0, 2);
    const indexStatus = line[0] ?? ' ';
    const worktreeStatus = line[1] ?? ' ';
    const pathPart = line.slice(3);

    const renameIdx = pathPart.indexOf(' -> ');
    if ((indexStatus === 'R' || indexStatus === 'C') && renameIdx !== -1) {
      entries.push({
        indexStatus,
        worktreeStatus,
        status,
        origPath: pathPart.slice(0, renameIdx),
        path: pathPart.slice(renameIdx + 4),
      });
    } else {
      entries.push({
        indexStatus,
        worktreeStatus,
        status,
        path: pathPart,
      });
    }
  }

  return {
    branch,
    upstream,
    ahead,
    behind,
    detached,
    initialCommit,
    clean: entries.length === 0,
    entries,
    porcelain: normalized,
  };
}

export function parseGitWorktreePorcelain(rawOutput: string): WorktreeEntry[] {
  const normalized = rawOutput.replace(/\r\n/g, '\n').trim();
  if (normalized.length === 0) {
    return [];
  }

  const blocks = normalized.split(/\n{2,}/);
  const worktrees: WorktreeEntry[] = [];

  for (const block of blocks) {
    const lines = block.split('\n');
    let entryPath: string | undefined;
    let head: string | undefined;
    let branch: string | undefined;
    let branchRef: string | undefined;
    let detached = false;
    let bare = false;
    let locked: string | boolean | undefined;
    let prunable: string | boolean | undefined;

    for (const line of lines) {
      if (line.startsWith('worktree ')) {
        entryPath = path.resolve(line.slice('worktree '.length));
      } else if (line.startsWith('HEAD ')) {
        head = line.slice('HEAD '.length);
      } else if (line.startsWith('branch ')) {
        branchRef = line.slice('branch '.length);
        branch = branchRef.startsWith('refs/heads/')
          ? branchRef.slice('refs/heads/'.length)
          : branchRef;
      } else if (line === 'detached') {
        detached = true;
      } else if (line === 'bare') {
        bare = true;
      } else if (line === 'locked') {
        locked = true;
      } else if (line.startsWith('locked ')) {
        locked = line.slice('locked '.length);
      } else if (line === 'prunable') {
        prunable = true;
      } else if (line.startsWith('prunable ')) {
        prunable = line.slice('prunable '.length);
      }
    }

    if (entryPath) {
      worktrees.push({
        path: entryPath,
        ...(head ? { head } : {}),
        ...(branch ? { branch } : {}),
        ...(branchRef ? { branchRef } : {}),
        detached,
        bare,
        ...(locked !== undefined ? { locked } : {}),
        ...(prunable !== undefined ? { prunable } : {}),
      });
    }
  }

  return worktrees;
}

function resolveWorktreeTargetPaths(
  _projectPathInput: string,
  worktreePathInput: string,
  caller: CallerAccessContext,
  config: WorkspaceToolDeps['config'],
  resolvedProjectDir: string
): string {
  const worktreePath =
    caller.enforced && caller.role !== 'admin'
      ? assertCallerPathAllowed(caller, worktreePathInput, config)
      : assertInsideRoot(worktreePathInput, config.allowedWorkspaceRoot, {
          allowRoot: false,
        });
  if (isSameOrInsidePath(worktreePath, path.join(resolvedProjectDir, '.git'))) {
    throw new Error('worktree_path must not be inside the repository .git directory');
  }
  const sameAsMain = isSameOrInsidePath(worktreePath, resolvedProjectDir) &&
    isSameOrInsidePath(resolvedProjectDir, worktreePath);
  if (sameAsMain) {
    throw new Error(
      'worktree_path must be distinct from project_path (cannot operate on the main repository working tree)'
    );
  }
  return worktreePath;
}

export function registerGitTools(
  server: McpServer,
  { config }: WorkspaceToolDeps
): void {
  const runGitGuarded = createGuardedRunner(config, 'git');
  const guardedGit = (
    tool: string,
    opts: { action: string; target?: string; mutating?: boolean },
    extra: unknown,
    fn: (caller: CallerAccessContext) => Promise<ReturnType<typeof jsonResult>>
  ) => runGitGuarded(tool, { ...opts, extra }, fn);

  const resolveProjectPathArg = (
    toolName: string,
    workingDir?: string,
    projectPath?: string
  ): string => {
    const resolved = workingDir ?? projectPath;
    if (!resolved) {
      throw new Error(
        `Invalid arguments for "${toolName}": missing required parameter "working_dir" (accepted aliases: project_path).`
      );
    }
    return resolved;
  };

  server.registerTool(
    'git_status',
    {
      title: 'Git Status',
      description:
        'Return concise git branch tracking info and porcelain working tree status for a project inside allowedWorkspaceRoot.',
      inputSchema: {
        ...workingDirAliasFields({
          description: 'Project directory path inside allowedWorkspaceRoot',
        }),
      },
    },
    async ({ working_dir, project_path }, extra) => {
      const targetDir = resolveProjectPathArg('git_status', working_dir, project_path);
      return guardedGit('git_status', { action: 'status', target: targetDir, mutating: false }, extra, async (caller) => {
        const projectPath = await resolveExistingProjectDir(
          targetDir,
          config.allowedWorkspaceRoot,
          caller,
          config
        );
        const { stdout } = await runGit(['status', '--porcelain=v1', '-b', '--'], projectPath);
        const parsed = parseGitStatusPorcelain(stdout);
        return jsonResult({
          projectPath,
          ...parsed,
        });
      });
    }
  );

  server.registerTool(
    'git_diff',
    {
      title: 'Git Diff',
      description:
        'Return working-tree or staged git diff for a project inside allowedWorkspaceRoot, safely truncated to max_output_chars (alias: max_chars).',
      inputSchema: {
        ...workingDirAliasFields({
          description: 'Project directory path inside allowedWorkspaceRoot',
        }),
        staged: z.boolean().optional().default(false).describe('Show staged (--cached) diff'),
        ...maxOutputCharsAliasFields({
          min: 100,
          max: MAX_DIFF_MAX_CHARS,
          defaultValue: DEFAULT_DIFF_MAX_CHARS,
          description: 'Maximum characters of diff output to return (default 16000)',
        }),
      },
    },
    async ({ working_dir, project_path, staged, max_output_chars, max_chars }, extra) => {
      const targetDir = resolveProjectPathArg('git_diff', working_dir, project_path);
      return guardedGit('git_diff', { action: 'diff', target: targetDir, mutating: false }, extra, async (caller) => {
        const projectPath = await resolveExistingProjectDir(
          targetDir,
          config.allowedWorkspaceRoot,
          caller,
          config
        );
        const args = staged ? ['diff', '--staged', '--'] : ['diff', '--'];
        const { stdout } = await runGit(args, projectPath);
        const limit = max_output_chars ?? max_chars ?? DEFAULT_DIFF_MAX_CHARS;
        const truncated = stdout.length > limit;
        const diff = truncated
          ? `${stdout.slice(0, limit)}\n... [truncated ${stdout.length - limit} chars]`
          : stdout;

        return jsonResult({
          projectPath,
          staged: Boolean(staged),
          totalChars: stdout.length,
          maxChars: limit,
          truncated,
          diff,
        });
      });
    }
  );

  server.registerTool(
    'git_checkout',
    {
      title: 'Git Checkout',
      description:
        'Switch to an existing branch or create and checkout a new branch inside a project under allowedWorkspaceRoot.',
      inputSchema: {
        ...workingDirAliasFields({
          description: 'Project directory path inside allowedWorkspaceRoot',
        }),
        branch: z.string().min(1).describe('Target branch name'),
        create_new: z
          .boolean()
          .optional()
          .default(false)
          .describe('Create the branch with git checkout -b'),
      },
    },
    async ({ working_dir, project_path, branch, create_new }, extra) => {
      const targetDir = resolveProjectPathArg('git_checkout', working_dir, project_path);
      return guardedGit('git_checkout', { action: 'checkout', target: targetDir }, extra, async (caller) => {
        const projectPath = await resolveExistingProjectDir(
          targetDir,
          config.allowedWorkspaceRoot,
          caller,
          config
        );
        const safeBranch = assertSafeBranchName(branch);
        const args = create_new
          ? ['checkout', '-b', safeBranch]
          : ['checkout', '--end-of-options', safeBranch];
        const { stdout, stderr } = await runGit(args, projectPath);
        const output = [stdout.trim(), stderr.trim()].filter(Boolean).join('\n');

        return jsonResult({
          projectPath,
          branch: safeBranch,
          created: Boolean(create_new),
          output,
        });
      });
    }
  );

  server.registerTool(
    'create_worktree',
    {
      title: 'Create Git Worktree',
      description:
        'Create a new Git worktree for a project, validating both working_dir/project_path and worktree_path inside allowedWorkspaceRoot.',
      inputSchema: {
        ...workingDirAliasFields({
          description: 'Main repository path inside allowedWorkspaceRoot',
        }),
        branch: z.string().min(1).describe('Branch name to checkout or create in the worktree'),
        worktree_path: z
          .string()
          .min(1)
          .describe('Target worktree directory path inside allowedWorkspaceRoot'),
        create_branch: z
          .boolean()
          .optional()
          .default(false)
          .describe('Create a new branch (-b) for this worktree'),
      },
    },
    async ({ working_dir, project_path, branch, worktree_path, create_branch }, extra) => {
      const targetDir = resolveProjectPathArg('create_worktree', working_dir, project_path);
      return guardedGit('create_worktree', { action: 'create_worktree', target: targetDir }, extra, async (caller) => {
        const projectPath = await resolveExistingProjectDir(
          targetDir,
          config.allowedWorkspaceRoot,
          caller,
          config
        );
        const safeBranch = assertSafeBranchName(branch);
        const worktreePath = resolveWorktreeTargetPaths(
          projectPath,
          worktree_path,
          caller,
          config,
          projectPath
        );

        try {
          await fsPromises.lstat(worktreePath);
          throw new Error(`Target worktree_path already exists: ${worktreePath}`);
        } catch (err) {
          if (getErrnoCode(err) !== 'ENOENT') {
            throw err;
          }
        }

        await fsPromises.mkdir(path.dirname(worktreePath), { recursive: true });
        const args = create_branch
          ? ['worktree', 'add', '-b', safeBranch, '--', worktreePath]
          : ['worktree', 'add', '--', worktreePath, safeBranch];
        const { stdout, stderr } = await runGit(args, projectPath);
        const output = [stdout.trim(), stderr.trim()].filter(Boolean).join('\n');

        return jsonResult({
          created: true,
          projectPath,
          worktreePath,
          branch: safeBranch,
          createdBranch: Boolean(create_branch),
          output,
        });
      });
    }
  );

  server.registerTool(
    'list_worktrees',
    {
      title: 'List Git Worktrees',
      description:
        'List all Git worktrees for a project inside allowedWorkspaceRoot using git worktree list --porcelain.',
      inputSchema: {
        ...workingDirAliasFields({
          description: 'Project directory path inside allowedWorkspaceRoot',
        }),
      },
    },
    async ({ working_dir, project_path }, extra) => {
      const targetDir = resolveProjectPathArg('list_worktrees', working_dir, project_path);
      return guardedGit('list_worktrees', { action: 'list_worktrees', target: targetDir, mutating: false }, extra, async (caller) => {
        const projectPath = await resolveExistingProjectDir(
          targetDir,
          config.allowedWorkspaceRoot,
          caller,
          config
        );
        const { stdout } = await runGit(['worktree', 'list', '--porcelain'], projectPath);
        const worktrees = parseGitWorktreePorcelain(stdout);

        return jsonResult({
          projectPath,
          count: worktrees.length,
          worktrees,
        });
      });
    }
  );

  server.registerTool(
    'remove_worktree',
    {
      title: 'Remove Git Worktree',
      description:
        'Remove a Git worktree after validating both working_dir/project_path and worktree_path inside allowedWorkspaceRoot.',
      inputSchema: {
        ...workingDirAliasFields({
          description: 'Main repository path inside allowedWorkspaceRoot',
        }),
        worktree_path: z
          .string()
          .min(1)
          .describe('Worktree directory path inside allowedWorkspaceRoot'),
        force: z
          .boolean()
          .optional()
          .default(false)
          .describe('Force removal even if worktree has uncommitted changes'),
      },
    },
    async ({ working_dir, project_path, worktree_path, force }, extra) => {
      const targetDir = resolveProjectPathArg('remove_worktree', working_dir, project_path);
      return guardedGit('remove_worktree', { action: 'remove_worktree', target: targetDir }, extra, async (caller) => {
        const projectPath = await resolveExistingProjectDir(
          targetDir,
          config.allowedWorkspaceRoot,
          caller,
          config
        );
        const worktreePath = resolveWorktreeTargetPaths(
          projectPath,
          worktree_path,
          caller,
          config,
          projectPath
        );

        const args = [
          'worktree',
          'remove',
          ...(force ? ['--force'] : []),
          '--',
          worktreePath,
        ];
        const { stdout, stderr } = await runGit(args, projectPath);
        const output = [stdout.trim(), stderr.trim()].filter(Boolean).join('\n');

        return jsonResult({
          removed: true,
          projectPath,
          worktreePath,
          force: Boolean(force),
          output,
        });
      });
    }
  );
}
