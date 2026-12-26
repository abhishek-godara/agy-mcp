import { execFile } from 'node:child_process';
import fsPromises from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { afterEach, describe, expect, it } from 'vitest';
import type { AppConfig } from '../src/config.js';
import { JobManager } from '../src/jobs/manager.js';
import { createAgyMcpServer } from '../src/mcp-server.js';
import {
  resolveAndValidateToolAnnotations,
  TOOL_SAFETY_METADATA,
} from '../src/security/guardrails.js';
import { TOOL_ACTION_CONTRACTS } from '../src/tools/action-contracts.js';
import { normalizeToolInput } from '../src/tools/schema-primitives.js';

const execFileAsync = promisify(execFile);

const tempDirs: string[] = [];

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) {
      await fsPromises.rm(dir, { recursive: true, force: true });
    }
  }
});

async function makeTempDir(prefix: string): Promise<string> {
  const dir = await fsPromises.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function makeTestConfig(rootDir: string): AppConfig {
  return {
    port: 3100,
    host: '127.0.0.1',
    publicBaseUrl: 'http://127.0.0.1:3100',
    allowedWorkspaceRoot: rootDir,
    geminiHomeDir: path.join(rootDir, '.gemini'),
    dataDir: path.join(rootDir, '.data'),
    agyBin: 'agy',
    agyDefaultSandboxMode: 'auto',
    agyUseSandbox: false,
    agySkipPermissions: false,
    agyStrictVisibleMode: false,
    agyEnforceClientAcls: false,
    agyEnforceClientAclsExplicit: true,
    agyAdminClientIds: [],
    allowLocalUnauthenticated: true,
    auditFailClosed: false,
    agyAccountProfiles: [{ name: 'primary', backend: 'windows' }],
    agyAccountCooldownMinutes: 300,
    agyAccountLanes: [],
    agyCliVerbose: true,
    agyTerminalMonitor: 'secondary',
    cdpHost: '127.0.0.1',
    cdpPort: 9222,
    cdpPorts: [9222],
    cdpAllowHttp: false,
    oauthTrustedProxyIps: ['127.0.0.1', '::1'],
    oauthAllowedHosts: ['127.0.0.1', 'localhost'],
    oauthStaticRedirectUris: [],
    oauthAllowDynamicRegistration: true,
    oauthMaxDcrClients: 20,
    oauthRequireApproval: false,
    accessTokenTtlSec: 3600,
    refreshTokenTtlSec: 86400,
    maxConcurrentJobs: 2,
    jobTimeoutMs: 60000,
    auditLogDir: path.join(rootDir, '.logs'),
    osBlockedPaths: [],
  };
}

function getToolText(result: CallToolResult): string {
  const first = result.content[0];
  return first && first.type === 'text' ? first.text : '';
}

async function createConnectedClient(opts?: {
  rootDir?: string;
  execShell?: Parameters<typeof createAgyMcpServer>[0]['execShell'];
  execCli?: NonNullable<Parameters<typeof createAgyMcpServer>[0]['agyCliDeps']>['execCli'];
}) {
  const rootDir = opts?.rootDir ?? (await makeTempDir('agy-contracts-'));
  const config = makeTestConfig(rootDir);
  const jobManager = new JobManager({ config });
  const server = createAgyMcpServer({
    config,
    jobManager,
    execAgyVersion: async () => 'agy 1.5.11-test',
    ...(opts?.execShell ? { execShell: opts.execShell } : {}),
    ...(opts?.execCli
      ? {
          agyCliDeps: {
            execCli: opts.execCli,
            execGuiHelper: async () => ({ ok: true, windows: [], screens: [] }),
          },
        }
      : {
          agyCliDeps: {
            execCli: async () => ({ exitCode: 0, stdout: '', stderr: '' }),
            execGuiHelper: async () => ({ ok: true, windows: [], screens: [] }),
          },
        }),
  });

  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await server.connect(clientTransport);
  const client = new Client({ name: 'tool-contracts-test', version: '1.0.0' });
  await client.connect(serverTransport);

  return {
    rootDir,
    config,
    jobManager,
    client,
    close: async () => {
      await client.close();
      await server.close();
    },
  };
}

describe('MCP tool annotations, parameter aliases, and action contracts', () => {
  it('exposes complete boolean MCP annotations on all 60 tools and keeps schemas OpenAPI-clean', async () => {
    const ctx = await createConnectedClient();
    try {
      const { tools } = await ctx.client.listTools();
      expect(tools).toHaveLength(60);

      const byName = new Map(tools.map((t) => [t.name, t]));

      // Every tool must expose explicit boolean annotations for all 4 MCP hints
      for (const tool of tools) {
        expect(tool.annotations, `${tool.name} missing annotations`).toBeDefined();
        expect(typeof tool.annotations?.readOnlyHint, `${tool.name}.readOnlyHint`).toBe('boolean');
        expect(typeof tool.annotations?.destructiveHint, `${tool.name}.destructiveHint`).toBe('boolean');
        expect(typeof tool.annotations?.idempotentHint, `${tool.name}.idempotentHint`).toBe('boolean');
        expect(typeof tool.annotations?.openWorldHint, `${tool.name}.openWorldHint`).toBe('boolean');
        // Invariant: a read-only tool is never destructive
        if (tool.annotations?.readOnlyHint) {
          expect(tool.annotations.destructiveHint, `${tool.name} readOnly + destructive`).toBe(false);
        }
      }

      // All 10 previously unannotated read-only tools (mutating: false) + 12 existing read-only tools
      const requiredReadOnlyTools = [
        'get_settings',
        'list_mcp_servers',
        'list_hooks',
        'list_skills',
        'list_custom_agents',
        'list_rules',
        'git_status',
        'git_diff',
        'list_worktrees',
        'list_projects',
        'health_check',
        'get_task_status',
        'list_tasks',
        'agy_cli_info',
        'agy_gui_list_windows',
        'agy_gui_screenshot',
        'agy_gui_inspect_ui',
        'agy_gui_wait_and_capture',
        'win_process_list',
        'win_fs_list',
        'win_fs_read',
        'win_system_info',
      ];
      for (const name of requiredReadOnlyTools) {
        const tool = byName.get(name);
        expect(tool, `Expected tool ${name}`).toBeDefined();
        expect(tool?.annotations?.readOnlyHint, `${name} readOnlyHint`).toBe(true);
        expect(tool?.annotations?.destructiveHint, `${name} destructiveHint`).toBe(false);
      }

      // All destructive tools must declare destructiveHint: true and readOnlyHint: false
      const requiredDestructiveTools = [
        'win_process_kill',
        'win_shell_exec',
        'win_fs_manage',
        'remove_worktree',
        'cancel_task',
        'remove_mcp_server',
        'remove_hook',
        'remove_skill',
        'remove_custom_agent',
        'remove_rule',
        'win_fs_write',
        'win_window_manage',
        'agy_cli_pool',
      ];
      for (const name of requiredDestructiveTools) {
        const tool = byName.get(name);
        expect(tool, `Expected tool ${name}`).toBeDefined();
        expect(tool?.annotations?.destructiveHint, `${name} destructiveHint`).toBe(true);
        expect(tool?.annotations?.readOnlyHint, `${name} readOnlyHint`).toBe(false);
      }

      // Guardrail metadata table matches the exact set of 60 registered tools
      expect(Object.keys(TOOL_SAFETY_METADATA).sort()).toEqual(tools.map((t) => t.name).sort());

      // OpenAPI schema hygiene: no forbidden JSON Schema keywords anywhere
      const forbidden = new Set(['$schema', 'propertyNames', 'additionalProperties', 'anyOf', 'oneOf']);
      const assertCleanSchema = (node: unknown, label: string): void => {
        if (Array.isArray(node)) {
          node.forEach((item, idx) => assertCleanSchema(item, `${label}[${idx}]`));
          return;
        }
        if (!node || typeof node !== 'object') return;
        for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
          expect(forbidden.has(k), `Forbidden keyword "${k}" at ${label}`).toBe(false);
          assertCleanSchema(v, `${label}.${k}`);
        }
      };
      for (const tool of tools) {
        assertCleanSchema(tool.inputSchema, `${tool.name}.inputSchema`);
      }
    } finally {
      await ctx.close();
    }
  });

  it('validates centralized annotation consistency and rejects unknown or contradictory tools', () => {
    expect(() => resolveAndValidateToolAnnotations('nonexistent_tool')).toThrow(
      /missing an entry in TOOL_SAFETY_METADATA/i
    );
    expect(() =>
      resolveAndValidateToolAnnotations('git_status', { readOnlyHint: false })
    ).toThrow(/contradicts TOOL_SAFETY_METADATA/i);
    expect(resolveAndValidateToolAnnotations('git_status', { readOnlyHint: true })).toEqual({
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    });
  });

  it('accepts both canonical parameter names and legacy aliases across Git, Agent, CLI, and Windows tools, and rejects conflicts', async () => {
    const rootDir = await makeTempDir('agy-alias-');
    const repoDir = path.join(rootDir, 'demo-repo');
    await fsPromises.mkdir(repoDir, { recursive: true });
    await execFileAsync('git', ['init'], { cwd: repoDir });
    await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: repoDir });
    await execFileAsync('git', ['config', 'user.name', 'Test User'], { cwd: repoDir });
    await fsPromises.writeFile(path.join(repoDir, 'hello.txt'), 'line1\n', 'utf8');
    await execFileAsync('git', ['add', 'hello.txt'], { cwd: repoDir });
    await execFileAsync('git', ['commit', '-m', 'init'], { cwd: repoDir });
    await fsPromises.writeFile(path.join(repoDir, 'hello.txt'), 'line1\n' + 'x'.repeat(400) + '\n', 'utf8');

    const observedShellLimits: number[] = [];
    const ctx = await createConnectedClient({
      rootDir,
      execShell: async (opts) => {
        observedShellLimits.push(opts.maxOutputChars);
        return {
          exitCode: 0,
          stdout: 'ok',
          stderr: '',
          truncated: false,
          durationMs: 5,
        };
      },
    });

    try {
      // 1. Git tools: canonical working_dir + max_output_chars vs legacy project_path + max_chars
      const statusCanonical = (await ctx.client.callTool({
        name: 'git_status',
        arguments: { working_dir: repoDir },
      })) as CallToolResult;
      expect(statusCanonical.isError).toBeFalsy();

      const statusLegacy = (await ctx.client.callTool({
        name: 'git_status',
        arguments: { project_path: repoDir },
      })) as CallToolResult;
      expect(statusLegacy.isError).toBeFalsy();

      // Identical duplicate values succeed cleanly
      const statusMatching = (await ctx.client.callTool({
        name: 'git_status',
        arguments: { working_dir: repoDir, project_path: repoDir },
      })) as CallToolResult;
      expect(statusMatching.isError).toBeFalsy();

      // Conflicting duplicate values return a clear validation error
      const statusConflict = (await ctx.client.callTool({
        name: 'git_status',
        arguments: { working_dir: repoDir, project_path: path.join(rootDir, 'other') },
      })) as CallToolResult;
      expect(statusConflict.isError).toBe(true);
      expect(getToolText(statusConflict)).toMatch(/Conflicting arguments.*working_dir/i);

      // Missing required aliased directory returns a clear error
      const statusMissing = (await ctx.client.callTool({
        name: 'git_status',
        arguments: {},
      })) as CallToolResult;
      expect(statusMissing.isError).toBe(true);
      expect(getToolText(statusMissing)).toMatch(/missing required parameter "working_dir"/i);

      // git_diff with canonical max_output_chars and legacy max_chars
      const diffCanonical = (await ctx.client.callTool({
        name: 'git_diff',
        arguments: { working_dir: repoDir, max_output_chars: 120 },
      })) as CallToolResult;
      expect(diffCanonical.isError).toBeFalsy();
      expect(JSON.parse(getToolText(diffCanonical)).maxChars).toBe(120);

      const diffLegacy = (await ctx.client.callTool({
        name: 'git_diff',
        arguments: { project_path: repoDir, max_chars: 150 },
      })) as CallToolResult;
      expect(diffLegacy.isError).toBeFalsy();
      expect(JSON.parse(getToolText(diffLegacy)).maxChars).toBe(150);

      const diffConflict = (await ctx.client.callTool({
        name: 'git_diff',
        arguments: { working_dir: repoDir, max_output_chars: 120, max_chars: 150 },
      })) as CallToolResult;
      expect(diffConflict.isError).toBe(true);
      expect(getToolText(diffConflict)).toMatch(/Conflicting arguments.*max_output_chars/i);

      // 2. Agent tool: get_task_status with canonical log_tail_lines vs legacy tail_lines
      // (job_id doesn't exist so handler returns job-not-found, proving validation passed vs conflict error)
      const taskCanonical = (await ctx.client.callTool({
        name: 'get_task_status',
        arguments: { job_id: 'missing-job', log_tail_lines: 25 },
      })) as CallToolResult;
      expect(getToolText(taskCanonical)).not.toMatch(/Conflicting arguments/i);

      const taskLegacy = (await ctx.client.callTool({
        name: 'get_task_status',
        arguments: { job_id: 'missing-job', tail_lines: 25 },
      })) as CallToolResult;
      expect(getToolText(taskLegacy)).not.toMatch(/Conflicting arguments/i);

      const taskConflict = (await ctx.client.callTool({
        name: 'get_task_status',
        arguments: { job_id: 'missing-job', log_tail_lines: 25, tail_lines: 10 },
      })) as CallToolResult;
      expect(taskConflict.isError).toBe(true);
      expect(getToolText(taskConflict)).toMatch(/Conflicting arguments.*log_tail_lines/i);

      // 3. CLI tool: agy_cli_info with canonical log_tail_lines vs legacy tail_lines
      const cliCanonical = (await ctx.client.callTool({
        name: 'agy_cli_info',
        arguments: { include_conversations: false, log_tail_lines: 15 },
      })) as CallToolResult;
      expect(cliCanonical.isError).toBeFalsy();

      const cliLegacy = (await ctx.client.callTool({
        name: 'agy_cli_info',
        arguments: { include_conversations: false, tail_lines: 15 },
      })) as CallToolResult;
      expect(cliLegacy.isError).toBeFalsy();

      const cliConflict = (await ctx.client.callTool({
        name: 'agy_cli_info',
        arguments: { include_conversations: false, log_tail_lines: 15, tail_lines: 5 },
      })) as CallToolResult;
      expect(cliConflict.isError).toBe(true);
      expect(getToolText(cliConflict)).toMatch(/Conflicting arguments.*log_tail_lines/i);

      // 4. Windows tool: win_shell_exec with canonical max_output_chars vs legacy max_chars
      const shellCanonical = (await ctx.client.callTool({
        name: 'win_shell_exec',
        arguments: { command: 'echo hello', max_output_chars: 1200 },
      })) as CallToolResult;
      expect(shellCanonical.isError).toBeFalsy();

      const shellLegacy = (await ctx.client.callTool({
        name: 'win_shell_exec',
        arguments: { command: 'echo hello', max_chars: 1400 },
      })) as CallToolResult;
      expect(shellLegacy.isError).toBeFalsy();
      expect(observedShellLimits).toEqual([1200, 1400]);

      const shellConflict = (await ctx.client.callTool({
        name: 'win_shell_exec',
        arguments: { command: 'echo hello', max_output_chars: 1200, max_chars: 1400 },
      })) as CallToolResult;
      expect(shellConflict.isError).toBe(true);
      expect(getToolText(shellConflict)).toMatch(/Conflicting arguments.*max_output_chars/i);

      // Direct unit check on normalizeToolInput for delay/timeout aliases
      expect(normalizeToolInput('agy_gui_find_and_act', { wait_timeout_ms: 900, wait_after_ms: 150 })).toMatchObject({
        timeout_ms: 900,
        wait_timeout_ms: 900,
        wait_ms: 150,
        wait_after_ms: 150,
      });
      expect(() =>
        normalizeToolInput('agy_gui_find_and_act', { timeout_ms: 900, wait_timeout_ms: 1000 })
      ).toThrow(/Conflicting arguments.*timeout_ms/i);
    } finally {
      await ctx.close();
    }
  });

  it('reports exact required keys for invalid multi-action calls on flat GUI and CLI tools', async () => {
    expect(Object.keys(TOOL_ACTION_CONTRACTS).sort()).toEqual([
      'agy_cli_launch_terminal',
      'agy_gui_cdp',
      'agy_gui_find_and_act',
      'agy_gui_open_and_prompt',
    ]);

    const ctx = await createConnectedClient();
    try {
      // agy_gui_cdp: navigate without url
      const cdpNavigate = (await ctx.client.callTool({
        name: 'agy_gui_cdp',
        arguments: { action: 'navigate' },
      })) as CallToolResult;
      expect(cdpNavigate.isError).toBe(true);
      expect(getToolText(cdpNavigate)).toMatch(/agy_gui_cdp \(action="navigate"\).*missing required key\(s\): url/i);

      // agy_gui_cdp: click_dom without selector/name/role
      const cdpClick = (await ctx.client.callTool({
        name: 'agy_gui_cdp',
        arguments: { action: 'click_dom' },
      })) as CallToolResult;
      expect(cdpClick.isError).toBe(true);
      expect(getToolText(cdpClick)).toMatch(/agy_gui_cdp \(action="click_dom"\).*one of \[selector, name, role\]/i);

      // agy_gui_cdp: open_and_prompt without prompt or target
      const cdpOpenPrompt = (await ctx.client.callTool({
        name: 'agy_gui_cdp',
        arguments: { action: 'open_and_prompt' },
      })) as CallToolResult;
      expect(cdpOpenPrompt.isError).toBe(true);
      expect(getToolText(cdpOpenPrompt)).toMatch(
        /agy_gui_cdp \(action="open_and_prompt"\).*missing required key\(s\): prompt.*one of \[url, target_name, name, selector\]/i
      );

      // agy_gui_find_and_act: set_value without text or element target
      const findSetValue = (await ctx.client.callTool({
        name: 'agy_gui_find_and_act',
        arguments: { action: 'set_value', name: 'Search' },
      })) as CallToolResult;
      expect(findSetValue.isError).toBe(true);
      expect(getToolText(findSetValue)).toMatch(
        /agy_gui_find_and_act \(action="set_value"\).*missing required key\(s\): text/i
      );

      // agy_gui_open_and_prompt: missing target
      const openPromptMissing = (await ctx.client.callTool({
        name: 'agy_gui_open_and_prompt',
        arguments: { prompt: 'Run tests' },
      })) as CallToolResult;
      expect(openPromptMissing.isError).toBe(true);
      expect(getToolText(openPromptMissing)).toMatch(
        /agy_gui_open_and_prompt \(action="open_and_prompt"\).*one of \[url, target_name, target_automation_id, selector\]/i
      );

      // agy_cli_launch_terminal: mutually exclusive continue_recent + conversation_id
      const cliConflict = (await ctx.client.callTool({
        name: 'agy_cli_launch_terminal',
        arguments: { continue_recent: true, conversation_id: 'conv-123' },
      })) as CallToolResult;
      expect(cliConflict.isError).toBe(true);
      expect(getToolText(cliConflict)).toMatch(
        /agy_cli_launch_terminal \(action="launch"\).*cannot combine "continue_recent" and "conversation_id"/i
      );
    } finally {
      await ctx.close();
    }
  });
});
