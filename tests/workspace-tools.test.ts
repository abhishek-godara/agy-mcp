import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { AppConfig } from '../src/config.js';
import { registerConfigTools } from '../src/tools/config-tools.js';
import { registerGitTools } from '../src/tools/git-tools.js';
import { registerProjectTools } from '../src/tools/project-tools.js';
import { getLogLevel, setLogLevel } from '../src/utils/logger.js';

const execFileAsync = promisify(execFile);

interface TestContext {
  tmpRoot: string;
  workspaceRoot: string;
  dataDir: string;
  geminiHomeDir: string;
  outsideDir: string;
  config: AppConfig;
  server: McpServer;
  client: Client;
}

async function runGitTestCmd(args: string[], cwd: string): Promise<string> {
  const { stdout } = await execFileAsync('git', args, {
    shell: false,
    windowsHide: true,
    cwd,
  });
  return stdout.trim();
}

async function setupTestContext(): Promise<TestContext> {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'agy-mcp-workspace-test-'));
  const workspaceRoot = path.join(tmpRoot, 'workspace');
  const dataDir = path.join(tmpRoot, 'data');
  const geminiHomeDir = path.join(tmpRoot, 'gemini-home');
  const outsideDir = path.join(tmpRoot, 'outside');

  fs.mkdirSync(workspaceRoot, { recursive: true });
  fs.mkdirSync(dataDir, { recursive: true });
  fs.mkdirSync(geminiHomeDir, { recursive: true });
  fs.mkdirSync(outsideDir, { recursive: true });

  const config: AppConfig = {
    port: 0,
    host: '127.0.0.1',
    publicBaseUrl: 'http://127.0.0.1:3000',
    allowedWorkspaceRoot: workspaceRoot,
    dataDir,
    auditLogDir: path.join(tmpRoot, 'logs'),
    geminiHomeDir,
    oauthApprovalSecret: 'test-approval-secret',
    isApprovalSecretEphemeral: false,
    allowedTunnelHosts: [],
    trustedProxyIps: ['127.0.0.1', '::1'],
    oauthAllowDcr: true,
    oauthMaxDcrClients: 150,
    auditFailClosed: false,
    allowLocalUnauthenticated: true,
    cdpAllowHttp: false,
    agyBin: 'agy',
    cdpHost: '127.0.0.1',
    cdpPort: 9222,
    cdpPorts: [9222],
    osBlockedPaths: [],
    agyDefaultSandboxMode: 'auto',
    agyUseSandbox: true,
    agyTerminalMonitor: 'secondary',
    agyCliVerbose: true,
    agyWslDistro: 'Ubuntu',
    agyProfileCount: 1,
    agyProfiles: ['primary'],
    agyAccountProfiles: {},
    agyAccountCooldownMinutes: 300,
    agyStrictVisibleMode: true,
    agyEnforceClientAcls: true,
    agyAdminClientIds: [],
    agyTaskTimeoutMs: 60_000,
    jobRingBufferLines: 200,
    logLevel: 'silent',
  };

  const server = new McpServer({ name: 'agy-mcp-test', version: '0.1.0' });
  registerProjectTools(server, { config });
  registerGitTools(server, { config });
  registerConfigTools(server, { config });

  const client = new Client({ name: 'workspace-test-client', version: '0.1.0' });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);

  return {
    tmpRoot,
    workspaceRoot,
    dataDir,
    geminiHomeDir,
    outsideDir,
    config,
    server,
    client,
  };
}

async function callToolJson<T = Record<string, unknown>>(
  client: Client,
  name: string,
  args: Record<string, unknown> = {}
): Promise<{ isError: boolean; text: string; data: T | null }> {
  const res = (await client.callTool({ name, arguments: args })) as CallToolResult;
  const firstText = res.content.find((item) => item.type === 'text');
  const text = firstText && 'text' in firstText ? firstText.text : '';
  const isError = Boolean(res.isError);
  if (isError) {
    return { isError, text, data: null };
  }
  const parsed = text ? (JSON.parse(text) as T) : (res.structuredContent as T | null);
  return { isError, text, data: parsed };
}

describe('workspace tools (projects, git/worktrees, customizations & settings)', () => {
  let ctx: TestContext;
  let previousLogLevel = getLogLevel();

  beforeEach(async () => {
    previousLogLevel = getLogLevel();
    setLogLevel('silent');
    ctx = await setupTestContext();
  });

  afterEach(async () => {
    await ctx.client.close().catch(() => undefined);
    await ctx.server.close().catch(() => undefined);
    fs.rmSync(ctx.tmpRoot, { recursive: true, force: true });
    setLogLevel(previousLogLevel);
  });

  it('registers all expected project, git, and customization tools', async () => {
    const listed = await ctx.client.listTools();
    const names = new Set(listed.tools.map((t) => t.name));

    const expected = [
      'list_projects',
      'create_project',
      'git_status',
      'git_diff',
      'git_checkout',
      'create_worktree',
      'list_worktrees',
      'remove_worktree',
      'get_settings',
      'update_model_or_mode',
      'list_mcp_servers',
      'add_mcp_server',
      'remove_mcp_server',
      'list_hooks',
      'add_hook',
      'remove_hook',
      'list_skills',
      'add_or_update_skill',
      'remove_skill',
      'list_custom_agents',
      'add_or_update_custom_agent',
      'remove_custom_agent',
      'list_rules',
      'add_or_update_rule',
      'remove_rule',
    ];

    for (const toolName of expected) {
      expect(names.has(toolName)).toBe(true);
    }
  });

  describe('project tools & path/name security', () => {
    it('creates projects with optional git init and lists only non-hidden directories inside root', async () => {
      const initial = await callToolJson<{ count: number; projects: unknown[] }>(
        ctx.client,
        'list_projects'
      );
      expect(initial.isError).toBe(false);
      expect(initial.data?.count).toBe(0);

      // Noise entries that list_projects must skip
      fs.writeFileSync(path.join(ctx.workspaceRoot, 'notes.txt'), 'ignore', 'utf8');
      fs.mkdirSync(path.join(ctx.workspaceRoot, '.hidden'), { recursive: true });

      const alphaRes = await callToolJson<{
        created: boolean;
        name: string;
        path: string;
        isGitRepo: boolean;
      }>(ctx.client, 'create_project', { name: 'alpha', init_git: true });
      expect(alphaRes.isError).toBe(false);
      expect(alphaRes.data?.created).toBe(true);
      expect(alphaRes.data?.isGitRepo).toBe(true);
      expect(fs.existsSync(path.join(ctx.workspaceRoot, 'alpha', '.git'))).toBe(true);

      const betaRes = await callToolJson<{
        created: boolean;
        isGitRepo: boolean;
      }>(ctx.client, 'create_project', { name: 'beta' });
      expect(betaRes.isError).toBe(false);
      expect(betaRes.data?.isGitRepo).toBe(false);

      const listed = await callToolJson<{
        count: number;
        projects: Array<{ name: string; path: string; isGitRepo: boolean }>;
      }>(ctx.client, 'list_projects');
      expect(listed.isError).toBe(false);
      expect(listed.data?.count).toBe(2);
      expect(listed.data?.projects.map((p) => ({ name: p.name, isGitRepo: p.isGitRepo }))).toEqual([
        { name: 'alpha', isGitRepo: true },
        { name: 'beta', isGitRepo: false },
      ]);

      const duplicate = await callToolJson(ctx.client, 'create_project', { name: 'alpha' });
      expect(duplicate.isError).toBe(true);
      expect(duplicate.text).toMatch(/already exists/i);
    });

    it('rejects traversal, slashes, colons, leading dashes, null bytes, and reserved names', async () => {
      const badNames = [
        '../escape',
        '..',
        'sub/dir',
        'sub\\dir',
        'file:ads',
        '-flag',
        '.hidden',
        'trailing.',
        'CON',
        'bad\0name',
      ];

      for (const badName of badNames) {
        const res = await callToolJson(ctx.client, 'create_project', { name: badName });
        expect(res.isError, `Expected failure for name "${badName}"`).toBe(true);
      }
    });
  });

  describe('git & worktree tools', () => {
    async function initCommittedRepo(name: string): Promise<string> {
      const created = await callToolJson<{ path: string }>(ctx.client, 'create_project', {
        name,
        init_git: true,
      });
      expect(created.isError).toBe(false);
      const repoPath = created.data!.path;

      await runGitTestCmd(['config', 'user.email', 'test@example.com'], repoPath);
      await runGitTestCmd(['config', 'user.name', 'Test User'], repoPath);
      await runGitTestCmd(['checkout', '-b', 'main'], repoPath).catch(() => undefined);
      fs.writeFileSync(path.join(repoPath, 'README.md'), '# Initial\n', 'utf8');
      await runGitTestCmd(['add', 'README.md'], repoPath);
      await runGitTestCmd(['commit', '-m', 'Initial commit'], repoPath);
      return repoPath;
    }

    it('supports status, diff (unstaged/staged/truncated), checkout, and worktree lifecycle', async () => {
      const repoPath = await initCommittedRepo('git-app');

      // Clean status
      const cleanStatus = await callToolJson<{ branch: string; clean: boolean }>(
        ctx.client,
        'git_status',
        { project_path: repoPath }
      );
      expect(cleanStatus.isError).toBe(false);
      expect(cleanStatus.data?.clean).toBe(true);
      expect(cleanStatus.data?.branch).toBeTruthy();

      // Modify tracked file + add untracked file
      const longBody = `Line\n${'x'.repeat(800)}\n`;
      fs.writeFileSync(path.join(repoPath, 'README.md'), longBody, 'utf8');
      fs.writeFileSync(path.join(repoPath, 'untracked.txt'), 'hello\n', 'utf8');

      const dirtyStatus = await callToolJson<{
        clean: boolean;
        entries: Array<{ status: string; path: string }>;
      }>(ctx.client, 'git_status', { project_path: repoPath });
      expect(dirtyStatus.isError).toBe(false);
      expect(dirtyStatus.data?.clean).toBe(false);
      expect(dirtyStatus.data?.entries).toEqual(
        expect.arrayContaining([
          expect.objectContaining({ status: ' M', path: 'README.md' }),
          expect.objectContaining({ status: '??', path: 'untracked.txt' }),
        ])
      );

      // Unstaged truncated diff
      const truncatedDiff = await callToolJson<{
        truncated: boolean;
        totalChars: number;
        diff: string;
      }>(ctx.client, 'git_diff', { project_path: repoPath, max_chars: 120 });
      expect(truncatedDiff.isError).toBe(false);
      expect(truncatedDiff.data?.truncated).toBe(true);
      expect(truncatedDiff.data?.totalChars).toBeGreaterThan(120);
      expect(truncatedDiff.data?.diff).toContain('[truncated');

      // Staged diff
      await runGitTestCmd(['add', 'README.md'], repoPath);
      const stagedDiff = await callToolJson<{
        staged: boolean;
        truncated: boolean;
        diff: string;
      }>(ctx.client, 'git_diff', { project_path: repoPath, staged: true });
      expect(stagedDiff.isError).toBe(false);
      expect(stagedDiff.data?.staged).toBe(true);
      expect(stagedDiff.data?.truncated).toBe(false);
      expect(stagedDiff.data?.diff).toContain('+Line');

      // Checkout new hierarchical branch and switch back
      const checkoutNew = await callToolJson<{ branch: string; created: boolean }>(
        ctx.client,
        'git_checkout',
        { project_path: repoPath, branch: 'feature/auth-flow', create_new: true }
      );
      expect(checkoutNew.isError).toBe(false);
      expect(checkoutNew.data?.branch).toBe('feature/auth-flow');
      expect(checkoutNew.data?.created).toBe(true);

      const checkoutMain = await callToolJson<{ branch: string; created: boolean }>(
        ctx.client,
        'git_checkout',
        { project_path: repoPath, branch: cleanStatus.data!.branch, create_new: false }
      );
      expect(checkoutMain.isError).toBe(false);
      expect(checkoutMain.data?.created).toBe(false);

      // Create worktree for existing branch & another with new branch
      const wtExisting = path.join(ctx.workspaceRoot, 'wt-auth');
      const createWt1 = await callToolJson<{
        created: boolean;
        worktreePath: string;
        branch: string;
      }>(ctx.client, 'create_worktree', {
        project_path: repoPath,
        branch: 'feature/auth-flow',
        worktree_path: wtExisting,
        create_branch: false,
      });
      expect(createWt1.isError).toBe(false);
      expect(createWt1.data?.created).toBe(true);
      expect(fs.existsSync(path.join(wtExisting, 'README.md'))).toBe(true);

      const wtNewBranch = path.join(ctx.workspaceRoot, 'wt-new');
      const createWt2 = await callToolJson<{
        created: boolean;
        createdBranch: boolean;
        branch: string;
      }>(ctx.client, 'create_worktree', {
        project_path: repoPath,
        branch: 'feat/wt-branch',
        worktree_path: wtNewBranch,
        create_branch: true,
      });
      expect(createWt2.isError).toBe(false);
      expect(createWt2.data?.createdBranch).toBe(true);

      // List worktrees
      const listWt = await callToolJson<{
        count: number;
        worktrees: Array<{ path: string; branch?: string }>;
      }>(ctx.client, 'list_worktrees', { project_path: repoPath });
      expect(listWt.isError).toBe(false);
      expect(listWt.data?.count).toBe(3);
      expect(listWt.data?.worktrees.map((w) => w.branch)).toEqual(
        expect.arrayContaining([cleanStatus.data!.branch, 'feature/auth-flow', 'feat/wt-branch'])
      );

      // Dirty worktree fails without force, succeeds with force
      fs.writeFileSync(path.join(wtExisting, 'dirty.txt'), 'dirty', 'utf8');
      const rmNoForce = await callToolJson(ctx.client, 'remove_worktree', {
        project_path: repoPath,
        worktree_path: wtExisting,
        force: false,
      });
      expect(rmNoForce.isError).toBe(true);

      const rmForce = await callToolJson<{ removed: boolean }>(ctx.client, 'remove_worktree', {
        project_path: repoPath,
        worktree_path: wtExisting,
        force: true,
      });
      expect(rmForce.isError).toBe(false);
      expect(rmForce.data?.removed).toBe(true);

      const rmClean = await callToolJson<{ removed: boolean }>(ctx.client, 'remove_worktree', {
        project_path: repoPath,
        worktree_path: wtNewBranch,
      });
      expect(rmClean.isError).toBe(false);
      expect(rmClean.data?.removed).toBe(true);
    });

    it('blocks outside-root paths and branch flag/traversal injection', async () => {
      const repoPath = await initCommittedRepo('sec-repo');

      const outsideStatus = await callToolJson(ctx.client, 'git_status', {
        project_path: ctx.outsideDir,
      });
      expect(outsideStatus.isError).toBe(true);
      expect(outsideStatus.text).toMatch(/outside allowed root/i);

      const traversalDiff = await callToolJson(ctx.client, 'git_diff', {
        project_path: '../outside',
      });
      expect(traversalDiff.isError).toBe(true);

      const badWtPath = await callToolJson(ctx.client, 'create_worktree', {
        project_path: repoPath,
        branch: 'feat/ok',
        worktree_path: path.join(ctx.outsideDir, 'escaped-wt'),
        create_branch: true,
      });
      expect(badWtPath.isError).toBe(true);
      expect(badWtPath.text).toMatch(/outside allowed root/i);

      const rootAsWt = await callToolJson(ctx.client, 'create_worktree', {
        project_path: repoPath,
        branch: 'feat/ok',
        worktree_path: ctx.workspaceRoot,
        create_branch: true,
      });
      expect(rootAsWt.isError).toBe(true);

      for (const badBranch of ['-f', '--orphan', 'a..b', 'bad\\branch', 'bad:ref', 'HEAD~1']) {
        const res = await callToolJson(ctx.client, 'git_checkout', {
          project_path: repoPath,
          branch: badBranch,
        });
        expect(res.isError, `Expected branch rejection for "${badBranch}"`).toBe(true);
      }

      // Symlink/junction pointing outside allowedWorkspaceRoot must be hidden from list_projects and rejected
      const junctionPath = path.join(ctx.workspaceRoot, 'escaped-link');
      fs.symlinkSync(
        ctx.outsideDir,
        junctionPath,
        process.platform === 'win32' ? 'junction' : 'dir'
      );

      const projectsAfterLink = await callToolJson<{
        projects: Array<{ name: string }>;
      }>(ctx.client, 'list_projects');
      expect(projectsAfterLink.data?.projects.map((p) => p.name)).not.toContain('escaped-link');

      const junctionStatus = await callToolJson(ctx.client, 'git_status', {
        project_path: junctionPath,
      });
      expect(junctionStatus.isError).toBe(true);
      expect(junctionStatus.text).toMatch(/outside allowed root/i);

      // Relative project_path and worktree_path inside allowedWorkspaceRoot resolve safely
      const relStatus = await callToolJson<{ clean: boolean }>(ctx.client, 'git_status', {
        project_path: 'sec-repo',
      });
      expect(relStatus.isError).toBe(false);
      expect(relStatus.data?.clean).toBe(true);

      const relWt = await callToolJson<{ created: boolean; worktreePath: string }>(
        ctx.client,
        'create_worktree',
        {
          project_path: 'sec-repo',
          branch: 'feat/rel',
          worktree_path: 'sec-repo-wt-rel',
          create_branch: true,
        }
      );
      expect(relWt.isError).toBe(false);
      expect(relWt.data?.created).toBe(true);
    });
  });

  describe('settings & bridge preferences', () => {
    it('reads settings, updates model/mode/effort, creates .bak backups, and notes --effort behavior', async () => {
      // Seed global app config with a sensitive field to ensure redaction
      const appConfigPath = path.join(ctx.geminiHomeDir, 'config', 'config.json');
      fs.mkdirSync(path.dirname(appConfigPath), { recursive: true });
      fs.writeFileSync(
        appConfigPath,
        JSON.stringify({
          userSettings: {
            theme: 'dark',
            api_token: 'super-secret-value',
          },
        }),
        'utf8'
      );

      const initial = await callToolJson<{
        paths: {
          cliSettingsPath: string;
          appConfigPath: string;
          bridgePreferencesPath: string;
        };
        cliSettings: Record<string, unknown>;
        bridgePreferences: Record<string, unknown>;
        appUserSettings: Record<string, unknown> | null;
      }>(ctx.client, 'get_settings');
      expect(initial.isError).toBe(false);
      expect(initial.data?.paths.cliSettingsPath).toBe(
        fs.realpathSync.native(ctx.geminiHomeDir)
          ? path.join(fs.realpathSync.native(ctx.geminiHomeDir), 'antigravity-cli', 'settings.json')
          : ''
      );
      expect(initial.data?.appUserSettings).toEqual({
        theme: 'dark',
        api_token: '[REDACTED]',
      });

      const firstUpdate = await callToolJson<{
        updated: boolean;
        cliSettings: { model?: string; agentMode?: string };
        bridgePreferences: { defaultEffort?: string };
        backups: { cliSettingsBackupPath: string | null; bridgePreferencesBackupPath: string | null };
        note: string;
      }>(ctx.client, 'update_model_or_mode', {
        model: 'gemini-4-hydrogen-high',
        mode: 'auto',
        effort: 'xhigh',
      });
      expect(firstUpdate.isError).toBe(false);
      expect(firstUpdate.data?.cliSettings).toEqual({
        model: 'gemini-4-hydrogen-high',
        agentMode: 'auto',
      });
      expect(firstUpdate.data?.bridgePreferences.defaultEffort).toBe('xhigh');
      expect(firstUpdate.data?.backups.cliSettingsBackupPath).toBeNull();
      expect(firstUpdate.data?.note).toContain('--effort');

      const secondUpdate = await callToolJson<{
        cliSettings: { model?: string; agentMode?: string };
        bridgePreferences: { defaultEffort?: string };
        backups: { cliSettingsBackupPath: string | null; bridgePreferencesBackupPath: string | null };
      }>(ctx.client, 'update_model_or_mode', {
        model: 'claude-sonnet-4-6',
        effort: 'medium',
      });
      expect(secondUpdate.isError).toBe(false);
      expect(secondUpdate.data?.cliSettings).toEqual({
        model: 'claude-sonnet-4-6',
        agentMode: 'auto',
      });
      expect(secondUpdate.data?.bridgePreferences.defaultEffort).toBe('medium');
      expect(secondUpdate.data?.backups.cliSettingsBackupPath).toMatch(/settings\.json\.bak$/);
      expect(secondUpdate.data?.backups.bridgePreferencesBackupPath).toMatch(
        /bridge-preferences\.json\.bak$/
      );

      const bakSettings = JSON.parse(
        fs.readFileSync(
          path.join(ctx.geminiHomeDir, 'antigravity-cli', 'settings.json.bak'),
          'utf8'
        )
      ) as { model?: string };
      expect(bakSettings.model).toBe('gemini-4-hydrogen-high');
    });
  });

  describe('MCP servers, hooks, skills, custom agents & rules (global and project scopes)', () => {
    async function createProject(name: string): Promise<string> {
      const res = await callToolJson<{ path: string }>(ctx.client, 'create_project', { name });
      expect(res.isError).toBe(false);
      return res.data!.path;
    }

    it('manages MCP servers in global and project scope with validation, redaction, and .bak backups', async () => {
      const projectPath = await createProject('mcp-proj');

      // Add stdio server globally (with secret env)
      const addGlobal = await callToolJson<{
        path: string;
        backupPath: string | null;
        server: { command?: string; env?: Record<string, string> };
      }>(ctx.client, 'add_mcp_server', {
        scope: 'global',
        name: 'sqlite-helper',
        config: {
          command: 'npx',
          args: ['-y', 'sqlite-mcp'],
          env_json: JSON.stringify({ DB_MODE: 'ro', API_KEY: 'secret-123' }),
        },
      });
      expect(addGlobal.isError).toBe(false);
      expect(addGlobal.data?.backupPath).toBeNull();
      expect(addGlobal.data?.server.env).toEqual({
        DB_MODE: 'ro',
        API_KEY: '[REDACTED]',
      });

      // Raw file retains real env value
      const rawGlobal = JSON.parse(
        fs.readFileSync(path.join(ctx.geminiHomeDir, 'config', 'mcp_config.json'), 'utf8')
      ) as { mcpServers: Record<string, { env: Record<string, string> }> };
      expect(rawGlobal.mcpServers['sqlite-helper']?.env.API_KEY).toBe('secret-123');

      // Add remote Streamable HTTP server in project scope, then update & remove
      const addProj = await callToolJson(ctx.client, 'add_mcp_server', {
        scope: 'project',
        project_path: projectPath,
        name: 'remote-mcp',
        config: { url: 'https://example.com/mcp' },
      });
      expect(addProj.isError).toBe(false);

      const updateProj = await callToolJson<{ backupPath: string | null }>(
        ctx.client,
        'add_mcp_server',
        {
          scope: 'project',
          project_path: projectPath,
          name: 'remote-mcp',
          config: { serverUrl: 'https://example.com/v2/mcp', timeoutSeconds: 120 },
        }
      );
      expect(updateProj.isError).toBe(false);
      expect(updateProj.data?.backupPath).toMatch(/mcp_config\.json\.bak$/);

      const listProj = await callToolJson<{
        count: number;
        mcpServers: Record<string, { serverUrl?: string }>;
      }>(ctx.client, 'list_mcp_servers', {
        scope: 'project',
        project_path: projectPath,
      });
      expect(listProj.data?.count).toBe(1);
      expect(listProj.data?.mcpServers['remote-mcp']?.serverUrl).toBe(
        'https://example.com/v2/mcp'
      );

      const rmProj = await callToolJson<{ removed: boolean; backupPath: string | null }>(
        ctx.client,
        'remove_mcp_server',
        {
          scope: 'project',
          project_path: projectPath,
          name: 'remote-mcp',
        }
      );
      expect(rmProj.isError).toBe(false);
      expect(rmProj.data?.removed).toBe(true);
      expect(rmProj.data?.backupPath).toMatch(/mcp_config\.json\.bak$/);

      // Invalid configs and bad scope paths rejected
      expect(
        (
          await callToolJson(ctx.client, 'add_mcp_server', {
            scope: 'global',
            name: 'bad-empty',
            config: {},
          })
        ).isError
      ).toBe(true);
      expect(
        (
          await callToolJson(ctx.client, 'add_mcp_server', {
            scope: 'global',
            name: 'bad-url',
            config: { url: 'ftp://example.com/mcp' },
          })
        ).isError
      ).toBe(true);
      expect(
        (
          await callToolJson(ctx.client, 'list_mcp_servers', {
            scope: 'project',
            project_path: ctx.outsideDir,
          })
        ).isError
      ).toBe(true);
    });

    it('manages hooks with schema validation, hook_id or embedded id/name, and .bak backups', async () => {
      const projectPath = await createProject('hooks-proj');

      // Explicit hook_id
      const addById = await callToolJson<{ hook_id: string; path: string }>(
        ctx.client,
        'add_hook',
        {
          scope: 'global',
          hook_id: 'lint-checker',
          hook_config: {
            PostToolUse: [
              {
                matcher: 'run_command',
                hooks: [{ type: 'command', command: 'npm run lint', timeout: 15 }],
              },
            ],
          },
        }
      );
      expect(addById.isError).toBe(false);
      expect(addById.data?.hook_id).toBe('lint-checker');

      // Embedded id/name in hook_config on project scope
      const addEmbedded = await callToolJson<{ hook_id: string }>(ctx.client, 'add_hook', {
        scope: 'project',
        project_path: projectPath,
        hook_config: {
          name: 'pre-stop-guard',
          enabled: true,
          Stop: [{ command: 'node check.js' }],
        },
      });
      expect(addEmbedded.isError).toBe(false);
      expect(addEmbedded.data?.hook_id).toBe('pre-stop-guard');

      // Verify stored hooks.json strips embedded name/id from the hook spec object
      const savedHooks = JSON.parse(
        fs.readFileSync(path.join(projectPath, '.agents', 'hooks.json'), 'utf8')
      ) as Record<string, Record<string, unknown>>;
      expect(savedHooks['pre-stop-guard']).toEqual({
        enabled: true,
        Stop: [{ command: 'node check.js' }],
      });

      const listGlobal = await callToolJson<{ count: number }>(ctx.client, 'list_hooks', {
        scope: 'global',
      });
      expect(listGlobal.data?.count).toBe(1);

      // Update & remove global hook -> creates .bak
      const removeGlobal = await callToolJson<{ removed: boolean; backupPath: string | null }>(
        ctx.client,
        'remove_hook',
        { scope: 'global', hook_id: 'lint-checker' }
      );
      expect(removeGlobal.isError).toBe(false);
      expect(removeGlobal.data?.backupPath).toMatch(/hooks\.json\.bak$/);

      // Invalid hook schema and mismatched/traversal hook IDs rejected
      const invalidHook = await callToolJson(ctx.client, 'add_hook', {
        scope: 'global',
        hook_id: 'broken-hook',
        hook_config: { UnknownEvent: [] },
      });
      expect(invalidHook.isError).toBe(true);
      expect(invalidHook.text).toContain('Validation error:');

      const mismatchedHook = await callToolJson(ctx.client, 'add_hook', {
        scope: 'global',
        hook_id: 'one-id',
        hook_config: { id: 'other-id', Stop: [{ command: 'echo ok' }] },
      });
      expect(mismatchedHook.isError).toBe(true);

      const addByEmbeddedId = await callToolJson<{ hook_id: string }>(ctx.client, 'add_hook', {
        scope: 'global',
        hook_config: { id: 'session-banner', SessionStart: [{ command: 'echo hi' }] },
      });
      expect(addByEmbeddedId.isError).toBe(false);
      expect(addByEmbeddedId.data?.hook_id).toBe('session-banner');

      for (const badName of ['../bad', 'a/b', 'x:y', '-bad']) {
        expect(
          (
            await callToolJson(ctx.client, 'add_mcp_server', {
              scope: 'global',
              name: badName,
              config: { command: 'node' },
            })
          ).isError
        ).toBe(true);
        expect(
          (
            await callToolJson(ctx.client, 'add_or_update_skill', {
              scope: 'global',
              name: badName,
              content: '# x',
            })
          ).isError
        ).toBe(true);
        expect(
          (
            await callToolJson(ctx.client, 'add_or_update_custom_agent', {
              scope: 'global',
              name: badName,
              content: '# x',
            })
          ).isError
        ).toBe(true);
      }
    });

    it('manages skills across global (all 3 discovery dirs) and project scopes with .bak backups', async () => {
      const projectPath = await createProject('skills-proj');

      // Place legacy/CLI global skills to verify multi-dir listing
      const cliSkillDir = path.join(ctx.geminiHomeDir, 'antigravity-cli', 'skills', 'cli-only');
      const rootSkillDir = path.join(ctx.geminiHomeDir, 'skills', 'legacy-only');
      fs.mkdirSync(cliSkillDir, { recursive: true });
      fs.mkdirSync(rootSkillDir, { recursive: true });
      fs.writeFileSync(
        path.join(cliSkillDir, 'SKILL.md'),
        '---\nname: cli-only\ndescription: CLI skill\n---\n# CLI\n',
        'utf8'
      );
      fs.writeFileSync(
        path.join(rootSkillDir, 'SKILL.md'),
        '---\nname: legacy-only\ndescription: Legacy skill\n---\n# Legacy\n',
        'utf8'
      );

      const addGlobal = await callToolJson<{ path: string; backupPath: string | null }>(
        ctx.client,
        'add_or_update_skill',
        {
          scope: 'global',
          name: 'deploy-helper',
          content: '---\nname: deploy-helper\ndescription: Helps deploy\n---\n# Deploy\n',
        }
      );
      expect(addGlobal.isError).toBe(false);
      expect(addGlobal.data?.backupPath).toBeNull();

      const updateGlobal = await callToolJson<{ updated: boolean; backupPath: string | null }>(
        ctx.client,
        'add_or_update_skill',
        {
          scope: 'global',
          name: 'deploy-helper',
          content: '---\nname: deploy-helper\ndescription: Helps deploy v2\n---\n# Deploy v2\n',
        }
      );
      expect(updateGlobal.isError).toBe(false);
      expect(updateGlobal.data?.updated).toBe(true);
      expect(updateGlobal.data?.backupPath).toMatch(/SKILL\.md\.bak$/);

      const globalSkills = await callToolJson<{
        count: number;
        skills: Array<{ folderName: string; description: string | null }>;
      }>(ctx.client, 'list_skills', { scope: 'global' });
      expect(globalSkills.data?.count).toBe(3);
      expect(globalSkills.data?.skills.map((s) => s.folderName)).toEqual(
        expect.arrayContaining(['deploy-helper', 'cli-only', 'legacy-only'])
      );

      // Project skill + remove with .bak
      await callToolJson(ctx.client, 'add_or_update_skill', {
        scope: 'project',
        project_path: projectPath,
        name: 'proj-skill',
        content: '---\nname: proj-skill\ndescription: Project skill\n---\n# Body\n',
      });
      const rmProjSkill = await callToolJson<{ removed: boolean; backupPath: string | null }>(
        ctx.client,
        'remove_skill',
        { scope: 'project', project_path: projectPath, name: 'proj-skill' }
      );
      expect(rmProjSkill.isError).toBe(false);
      expect(rmProjSkill.data?.backupPath).toMatch(/SKILL\.md\.bak$/);
      expect(fs.existsSync(rmProjSkill.data!.backupPath!)).toBe(true);

      const afterRm = await callToolJson<{ count: number }>(ctx.client, 'list_skills', {
        scope: 'project',
        project_path: projectPath,
      });
      expect(afterRm.data?.count).toBe(0);
    });

    it('manages custom agents (flat & nested) and rules with .bak backups', async () => {
      const projectPath = await createProject('agents-rules-proj');

      // Seed nested <name>/agent.md and root AGENTS.md
      const nestedAgentPath = path.join(projectPath, '.agents', 'agents', 'reviewer', 'agent.md');
      fs.mkdirSync(path.dirname(nestedAgentPath), { recursive: true });
      fs.writeFileSync(
        nestedAgentPath,
        '---\nname: reviewer\ndescription: Reviews code\n---\nCheck diffs.\n',
        'utf8'
      );
      fs.writeFileSync(path.join(projectPath, 'AGENTS.md'), '# Project guidelines\n', 'utf8');

      // Updating nested agent updates agent.md in place with .bak backup
      const updateNested = await callToolJson<{ path: string; backupPath: string | null }>(
        ctx.client,
        'add_or_update_custom_agent',
        {
          scope: 'project',
          project_path: projectPath,
          name: 'reviewer',
          content: '---\nname: reviewer\ndescription: Reviews code strictly\n---\nCheck all diffs.\n',
        }
      );
      expect(updateNested.isError).toBe(false);
      expect(updateNested.data?.path).toMatch(/reviewer[\\/]agent\.md$/);
      expect(updateNested.data?.backupPath).toMatch(/agent\.md\.bak$/);

      // Add flat global custom agent + remove it
      const addFlatGlobal = await callToolJson<{ path: string }>(
        ctx.client,
        'add_or_update_custom_agent',
        {
          scope: 'global',
          name: 'architect',
          content: '---\nname: architect\ndescription: Designs systems\n---\nSystem prompt.\n',
        }
      );
      expect(addFlatGlobal.isError).toBe(false);
      expect(addFlatGlobal.data?.path).toMatch(/architect\.md$/);

      const listAgents = await callToolJson<{
        count: number;
        agents: Array<{ name: string; layout: string }>;
      }>(ctx.client, 'list_custom_agents', {
        scope: 'project',
        project_path: projectPath,
      });
      expect(listAgents.data?.agents).toEqual([
        expect.objectContaining({ name: 'reviewer', layout: 'directory' }),
      ]);

      const rmAgent = await callToolJson<{ removed: boolean; backupPath: string | null }>(
        ctx.client,
        'remove_custom_agent',
        { scope: 'global', name: 'architect' }
      );
      expect(rmAgent.isError).toBe(false);
      expect(rmAgent.data?.backupPath).toMatch(/architect\.md\.bak$/);

      // Rules: add, update (.bak), list (detects AGENTS.md too), remove (.bak)
      await callToolJson(ctx.client, 'add_or_update_rule', {
        scope: 'project',
        project_path: projectPath,
        name: 'ts-style',
        content: '---\ntrigger: always_on\n---\nUse strict TypeScript.\n',
      });
      const updateRule = await callToolJson<{ backupPath: string | null }>(
        ctx.client,
        'add_or_update_rule',
        {
          scope: 'project',
          project_path: projectPath,
          name: 'ts-style',
          content: '---\ntrigger: always_on\n---\nUse strict TypeScript and ESM.\n',
        }
      );
      expect(updateRule.data?.backupPath).toMatch(/ts-style\.md\.bak$/);

      const listRules = await callToolJson<{
        count: number;
        rules: Array<{ name: string }>;
        rootRuleFiles: string[];
      }>(ctx.client, 'list_rules', { scope: 'project', project_path: projectPath });
      expect(listRules.data?.count).toBe(1);
      expect(listRules.data?.rules[0]?.name).toBe('ts-style');
      expect(listRules.data?.rootRuleFiles.some((f) => f.endsWith('AGENTS.md'))).toBe(true);

      const rmRule = await callToolJson<{ removed: boolean; backupPath: string | null }>(
        ctx.client,
        'remove_rule',
        { scope: 'project', project_path: projectPath, name: 'ts-style' }
      );
      expect(rmRule.isError).toBe(false);
      expect(rmRule.data?.backupPath).toMatch(/ts-style\.md\.bak$/);
    });
  });
});
