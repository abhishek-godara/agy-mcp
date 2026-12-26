import crypto from 'node:crypto';
import fsPromises from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import type {
  OAuthClientInformationFull,
  OAuthTokens,
} from '@modelcontextprotocol/sdk/shared/auth.js';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { afterEach, describe, expect, it } from 'vitest';
import { createBridgeApp, type BridgeAppContext } from '../src/app.js';
import { loadConfig, type AppConfig } from '../src/config.js';
import { saveAccessPolicy } from '../src/security/access-policy.js';
import {
  TOOL_VISIBILITY_REGISTRY,
  buildServerInstructions,
  normalizeToolProfile,
  resolveToolProfileGroups,
} from '../src/tools/tool-visibility.js';

const HEADLESS_AGENT_TOOLS = [
  'start_agent_task',
  'get_task_status',
  'list_tasks',
  'cancel_task',
] as const;

const ADMIN_ONLY_TOOLS = Object.entries(TOOL_VISIBILITY_REGISTRY)
  .filter(([, meta]) => meta.requireAdmin)
  .map(([name]) => name)
  .sort();

const NON_ADMIN_TOOLS = Object.entries(TOOL_VISIBILITY_REGISTRY)
  .filter(([, meta]) => !meta.requireAdmin)
  .map(([name]) => name)
  .sort();

interface RunningTestServer {
  baseUrl: string;
  server: http.Server;
  bridge: BridgeAppContext;
  rootDir: string;
  workspaceDir: string;
  dataDir: string;
  geminiHomeDir: string;
  approvalSecret: string;
}

const activeResources: Array<{
  closeServer: () => Promise<void>;
  rootDir: string;
}> = [];

function createPkcePair(): { codeVerifier: string; codeChallenge: string } {
  const codeVerifier = crypto.randomBytes(32).toString('base64url');
  const codeChallenge = crypto
    .createHash('sha256')
    .update(codeVerifier, 'ascii')
    .digest('base64url');
  return { codeVerifier, codeChallenge };
}

function extractCsrfToken(html: string): string {
  const match = /name="csrf_token"\s+value="([^"]+)"/.exec(html);
  if (!match?.[1]) {
    throw new Error(`Missing csrf_token in consent HTML:\n${html}`);
  }
  return match[1];
}

function parseToolJson<T>(result: unknown): T {
  const callResult = result as CallToolResult;
  const firstContent = callResult.content[0];
  if (!firstContent || firstContent.type !== 'text') {
    throw new Error('Expected text content in CallToolResult');
  }
  return JSON.parse(firstContent.text) as T;
}

async function startTestBridgeServer(
  envOverrides: Record<string, string> = {}
): Promise<RunningTestServer> {
  const rootDir = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'agy-visibility-test-'));
  const workspaceDir = path.join(rootDir, 'workspace');
  const dataDir = path.join(rootDir, 'data');
  const geminiHomeDir = path.join(rootDir, 'gemini-home');
  await Promise.all([
    fsPromises.mkdir(workspaceDir, { recursive: true }),
    fsPromises.mkdir(dataDir, { recursive: true }),
    fsPromises.mkdir(geminiHomeDir, { recursive: true }),
  ]);

  const approvalSecret = envOverrides.OAUTH_APPROVAL_SECRET ?? 'visibility-test-secret-12345';

  const server = http.createServer();
  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', resolve);
  });

  const addr = server.address();
  if (!addr || typeof addr === 'string') {
    throw new Error('Failed to bind ephemeral HTTP test port');
  }
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  const config: AppConfig = loadConfig({
    PORT: String(addr.port),
    HOST: '127.0.0.1',
    PUBLIC_BASE_URL: baseUrl,
    ALLOWED_WORKSPACE_ROOT: workspaceDir,
    DATA_DIR: dataDir,
    AUDIT_LOG_DIR: path.join(rootDir, 'logs'),
    GEMINI_HOME_DIR: geminiHomeDir,
    OAUTH_APPROVAL_SECRET: approvalSecret,
    AGY_BIN: 'agy.exe',
    AGY_CDP_PORT: '0',
    LOG_LEVEL: 'silent',
    ...envOverrides,
  });

  const bridge = createBridgeApp({
    config,
    rateLimit: false,
    execAgyVersion: async () => 'agy 1.5.11-test',
  });
  await bridge.oauthProvider.initialize();
  server.on('request', bridge.app);

  const closeServer = async (): Promise<void> => {
    await bridge.close();
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
      server.closeAllConnections?.();
    });
  };

  activeResources.push({ closeServer, rootDir });

  return {
    baseUrl,
    server,
    bridge,
    rootDir,
    workspaceDir,
    dataDir,
    geminiHomeDir,
    approvalSecret,
  };
}

async function performOAuthPkceFlow(params: {
  baseUrl: string;
  approvalSecret: string;
  clientName?: string;
}): Promise<{ clientId: string; tokens: OAuthTokens }> {
  const redirectUri = 'http://127.0.0.1:6274/oauth/callback';

  const registerRes = await fetch(`${params.baseUrl}/oauth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      client_name: params.clientName ?? 'Visibility Test Client',
      redirect_uris: [redirectUri],
      token_endpoint_auth_method: 'client_secret_post',
    }),
  });
  expect(registerRes.status).toBe(201);
  const clientInfo = (await registerRes.json()) as OAuthClientInformationFull;

  const { codeVerifier, codeChallenge } = createPkcePair();
  const state = `state-${crypto.randomUUID()}`;
  const resource = `${params.baseUrl}/mcp`;

  const authQuery = new URLSearchParams({
    response_type: 'code',
    client_id: clientInfo.client_id,
    redirect_uri: redirectUri,
    code_challenge: codeChallenge,
    code_challenge_method: 'S256',
    scope: 'mcp:tools',
    state,
    resource,
  });

  const consentPageRes = await fetch(`${params.baseUrl}/oauth/authorize?${authQuery.toString()}`);
  expect(consentPageRes.status).toBe(200);
  const csrfToken = extractCsrfToken(await consentPageRes.text());

  const formBody = new URLSearchParams({
    csrf_token: csrfToken,
    decision: 'approve',
    approval_secret: params.approvalSecret,
    client_id: clientInfo.client_id,
    redirect_uri: redirectUri,
    code_challenge: codeChallenge,
    state,
    scope: 'mcp:tools',
    resource,
  });

  const approveRes = await fetch(`${params.baseUrl}/oauth/authorize`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: formBody.toString(),
    redirect: 'manual',
  });
  expect(approveRes.status).toBe(302);
  const callbackUrl = new URL(approveRes.headers.get('location')!);
  const code = callbackUrl.searchParams.get('code')!;

  const tokenBody = new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    code_verifier: codeVerifier,
    redirect_uri: redirectUri,
    client_id: clientInfo.client_id,
    client_secret: clientInfo.client_secret!,
    resource,
  });

  const tokenRes = await fetch(`${params.baseUrl}/oauth/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: tokenBody.toString(),
  });
  expect(tokenRes.status).toBe(200);
  const tokens = (await tokenRes.json()) as OAuthTokens;
  return { clientId: clientInfo.client_id, tokens };
}

async function connectMcpClient(baseUrl: string, accessToken: string, name: string): Promise<{
  client: Client;
  transport: StreamableHTTPClientTransport;
}> {
  const transport = new StreamableHTTPClientTransport(new URL(`${baseUrl}/mcp`), {
    requestInit: {
      headers: {
        Authorization: `Bearer ${accessToken}`,
      },
    },
  });
  const client = new Client({ name, version: '1.0.0' });
  await client.connect(transport);
  return { client, transport };
}

afterEach(async () => {
  while (activeResources.length > 0) {
    const item = activeResources.pop()!;
    await item.closeServer().catch(() => {});
    await fsPromises.rm(item.rootDir, { recursive: true, force: true }).catch(() => {});
  }
});

describe('Tool Visibility Registry, Profiles & Modular Instructions', () => {
  it('classifies all 60 tools into 31 admin-only, 29 non-admin, and 4 headless tools', () => {
    expect(Object.keys(TOOL_VISIBILITY_REGISTRY)).toHaveLength(60);
    expect(ADMIN_ONLY_TOOLS).toHaveLength(31);
    expect(NON_ADMIN_TOOLS).toHaveLength(29);

    const headlessTools = Object.entries(TOOL_VISIBILITY_REGISTRY)
      .filter(([, meta]) => meta.requiresHeadless)
      .map(([name]) => name)
      .sort();
    expect(headlessTools).toEqual([...HEADLESS_AGENT_TOOLS].sort());
  });

  it('validates and normalizes built-in and comma-separated tool profiles', () => {
    expect(normalizeToolProfile(undefined)).toBeUndefined();
    expect(normalizeToolProfile('')).toBeUndefined();
    expect(normalizeToolProfile('default')).toBe('full');
    expect(normalizeToolProfile('ALL')).toBe('full');
    expect(normalizeToolProfile('core')).toBe('core');
    expect(normalizeToolProfile('core, workspace, core')).toBe('core,workspace');
    expect(resolveToolProfileGroups('core')).toEqual(new Set(['core']));
    expect(resolveToolProfileGroups('workspace')).toEqual(new Set(['core', 'workspace']));
    expect(resolveToolProfileGroups('core,config')).toEqual(new Set(['core', 'config']));
    expect(() => normalizeToolProfile('core,unknown_group')).toThrow(/Invalid tool profile/i);
  });

  it('builds reduced modular instructions for restricted sessions omitting GUI, Windows OS shell, and headless agent sections', () => {
    const fullAdminInstructions = buildServerInstructions({
      isAdmin: true,
      strictVisibleMode: false,
      activeGroups: resolveToolProfileGroups('full'),
    });
    const restrictedInstructions = buildServerInstructions({
      isAdmin: false,
      strictVisibleMode: true,
      activeGroups: resolveToolProfileGroups('full'),
    });
    const coreOnlyRestricted = buildServerInstructions({
      isAdmin: false,
      strictVisibleMode: true,
      activeGroups: resolveToolProfileGroups('core'),
    });

    expect(restrictedInstructions.length).toBeLessThan(fullAdminInstructions.length);
    expect(coreOnlyRestricted.length).toBeLessThan(restrictedInstructions.length);

    expect(fullAdminInstructions).toContain('DIRECT WINDOWS OS & GUI AUTOMATION');
    expect(fullAdminInstructions).toContain('start_agent_task');
    expect(fullAdminInstructions).toContain('update_model_or_mode');

    expect(restrictedInstructions).not.toContain('DIRECT WINDOWS OS & GUI AUTOMATION');
    expect(restrictedInstructions).not.toContain('agy_gui_*');
    expect(restrictedInstructions).not.toContain('win_shell_exec');
    expect(restrictedInstructions).not.toContain('start_agent_task');
    expect(restrictedInstructions).not.toContain('update_model_or_mode');
    expect(restrictedInstructions).toContain('agy_cli_launch_terminal');
    expect(restrictedInstructions).toContain('/model');
  });
});

describe('Role- and Mode-Scoped Per-Session Tool Registration E2E', () => {
  it('omits all 4 headless agent tools from tools/list when AGY_STRICT_VISIBLE_MODE=true and retains all 60 tools when false', async () => {
    // 1. Strict visible mode enabled (default)
    const strictSrv = await startTestBridgeServer({
      AGY_ENFORCE_CLIENT_ACLS: 'false',
      AGY_STRICT_VISIBLE_MODE: 'true',
    });
    const strictAuth = await performOAuthPkceFlow({
      baseUrl: strictSrv.baseUrl,
      approvalSecret: strictSrv.approvalSecret,
    });
    const strictConn = await connectMcpClient(
      strictSrv.baseUrl,
      strictAuth.tokens.access_token,
      'admin-strict'
    );
    const strictTools = (await strictConn.client.listTools()).tools.map((t) => t.name);
    expect(strictTools).toHaveLength(56);
    for (const headlessName of HEADLESS_AGENT_TOOLS) {
      expect(strictTools).not.toContain(headlessName);
    }
    expect(strictConn.client.getInstructions()).not.toContain('start_agent_task');
    await strictConn.transport.terminateSession();
    await strictConn.client.close();

    // 2. Strict visible mode disabled
    const headlessSrv = await startTestBridgeServer({
      AGY_ENFORCE_CLIENT_ACLS: 'false',
      AGY_STRICT_VISIBLE_MODE: 'false',
    });
    const headlessAuth = await performOAuthPkceFlow({
      baseUrl: headlessSrv.baseUrl,
      approvalSecret: headlessSrv.approvalSecret,
    });
    const headlessConn = await connectMcpClient(
      headlessSrv.baseUrl,
      headlessAuth.tokens.access_token,
      'admin-headless'
    );
    const headlessTools = (await headlessConn.client.listTools()).tools.map((t) => t.name);
    expect(headlessTools).toHaveLength(60);
    for (const headlessName of HEADLESS_AGENT_TOOLS) {
      expect(headlessTools).toContain(headlessName);
    }
    expect(headlessConn.client.getInstructions()).toContain('start_agent_task');
    await headlessConn.transport.terminateSession();
    await headlessConn.client.close();
  });

  it('gives restricted OAuth clients at most the 29 non-admin tools and reduced instructions while keeping OpenAPI-clean schemas', async () => {
    const srv = await startTestBridgeServer({
      AGY_ENFORCE_CLIENT_ACLS: 'true',
      AGY_STRICT_VISIBLE_MODE: 'false',
    });

    const restrictedAuth = await performOAuthPkceFlow({
      baseUrl: srv.baseUrl,
      approvalSecret: srv.approvalSecret,
      clientName: 'Restricted Gemini Web',
    });

    const conn = await connectMcpClient(
      srv.baseUrl,
      restrictedAuth.tokens.access_token,
      'restricted-client'
    );

    const listRes = await conn.client.listTools();
    const names = listRes.tools.map((t) => t.name).sort();
    expect(names).toEqual(NON_ADMIN_TOOLS);
    expect(names).toHaveLength(29);

    for (const adminTool of ADMIN_ONLY_TOOLS) {
      expect(names).not.toContain(adminTool);
    }

    // Verify reduced instructions omit admin-only sections
    const instructions = conn.client.getInstructions() ?? '';
    expect(instructions).not.toContain('DIRECT WINDOWS OS & GUI AUTOMATION');
    expect(instructions).not.toContain('agy_gui_*');
    expect(instructions).not.toContain('win_shell_exec');
    expect(instructions).not.toContain('start_agent_task');
    expect(instructions).toContain('agy_cli_launch_terminal');

    // Verify OpenAPI schema sanitization still strips $schema, propertyNames, additionalProperties
    const forbiddenSchemaKeys = new Set(['$schema', 'propertyNames', 'additionalProperties']);
    const assertCleanSchema = (node: unknown, label: string): void => {
      if (Array.isArray(node)) {
        node.forEach((item, idx) => assertCleanSchema(item, `${label}[${idx}]`));
        return;
      }
      if (!node || typeof node !== 'object') return;
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
        expect(forbiddenSchemaKeys.has(k), `Unexpected key "${k}" at ${label}`).toBe(false);
        assertCleanSchema(v, `${label}.${k}`);
      }
    };
    for (const tool of listRes.tools) {
      assertCleanSchema(tool.inputSchema, `${tool.name}.inputSchema`);
    }

    // Direct invocation of a hidden admin tool must fail
    const deniedGui = (await conn.client.callTool({
      name: 'agy_gui_list_windows',
      arguments: {},
    })) as CallToolResult;
    expect(deniedGui.isError).toBe(true);

    await conn.transport.terminateSession();
    await conn.client.close();
  });

  it('supports environment tool profile defaults and per-client overrides in access-policy.json', async () => {
    const srv = await startTestBridgeServer({
      AGY_ENFORCE_CLIENT_ACLS: 'true',
      AGY_STRICT_VISIBLE_MODE: 'true',
      AGY_RESTRICTED_TOOL_PROFILE: 'core',
    });

    const restrictedDefaultAuth = await performOAuthPkceFlow({
      baseUrl: srv.baseUrl,
      approvalSecret: srv.approvalSecret,
      clientName: 'Restricted Core Default',
    });
    const restrictedOverrideAuth = await performOAuthPkceFlow({
      baseUrl: srv.baseUrl,
      approvalSecret: srv.approvalSecret,
      clientName: 'Restricted Workspace Override',
    });

    const nowIso = new Date().toISOString();
    await saveAccessPolicy(srv.dataDir, {
      defaultPolicy: 'first_admin_restrict_others',
      clients: {
        [restrictedOverrideAuth.clientId]: {
          clientId: restrictedOverrideAuth.clientId,
          role: 'restricted',
          allowedFolders: [],
          toolProfile: 'workspace',
          createdAt: nowIso,
          updatedAt: nowIso,
        },
      },
    });

    const coreConn = await connectMcpClient(
      srv.baseUrl,
      restrictedDefaultAuth.tokens.access_token,
      'restricted-core'
    );
    const coreTools = (await coreConn.client.listTools()).tools.map((t) => t.name).sort();
    expect(coreTools).toEqual([
      'agy_cli_access_control',
      'agy_cli_info',
      'agy_cli_launch_terminal',
      'agy_cli_pool',
      'agy_cli_prompt_terminal',
      'health_check',
    ]);

    const workspaceConn = await connectMcpClient(
      srv.baseUrl,
      restrictedOverrideAuth.tokens.access_token,
      'restricted-workspace'
    );
    const workspaceTools = (await workspaceConn.client.listTools()).tools.map((t) => t.name).sort();
    expect(workspaceTools).toHaveLength(18);
    expect(workspaceTools).toContain('git_status');
    expect(workspaceTools).toContain('list_projects');
    expect(workspaceTools).toContain('win_fs_read');
    expect(workspaceTools).not.toContain('list_skills');
    expect(workspaceTools).not.toContain('win_shell_exec');

    await coreConn.transport.terminateSession();
    await coreConn.client.close();
    await workspaceConn.transport.terminateSession();
    await workspaceConn.client.close();
  });

  it('reflects mid-session role and profile updates via agy_cli_access_control on subsequent tools/list calls without restart', async () => {
    const srv = await startTestBridgeServer({
      AGY_ENFORCE_CLIENT_ACLS: 'true',
      AGY_STRICT_VISIBLE_MODE: 'true',
    });

    const adminAuth = await performOAuthPkceFlow({
      baseUrl: srv.baseUrl,
      approvalSecret: srv.approvalSecret,
      clientName: 'Main Admin',
    });
    const workerAuth = await performOAuthPkceFlow({
      baseUrl: srv.baseUrl,
      approvalSecret: srv.approvalSecret,
      clientName: 'Dynamic Worker',
    });

    const nowIso = new Date().toISOString();
    await saveAccessPolicy(srv.dataDir, {
      defaultPolicy: 'first_admin_restrict_others',
      clients: {
        [adminAuth.clientId]: {
          clientId: adminAuth.clientId,
          label: 'Main Admin',
          role: 'admin',
          allowedFolders: [],
          createdAt: nowIso,
          updatedAt: nowIso,
        },
        [workerAuth.clientId]: {
          clientId: workerAuth.clientId,
          label: 'Dynamic Worker',
          role: 'restricted',
          allowedFolders: [],
          createdAt: nowIso,
          updatedAt: nowIso,
        },
      },
    });

    const adminConn = await connectMcpClient(srv.baseUrl, adminAuth.tokens.access_token, 'admin');
    const workerConn = await connectMcpClient(srv.baseUrl, workerAuth.tokens.access_token, 'worker');

    // Initial state: worker is restricted (29 non-admin tools), admin has 56 (strict visible mode)
    const workerInitial = (await workerConn.client.listTools()).tools.map((t) => t.name).sort();
    expect(workerInitial).toEqual(NON_ADMIN_TOOLS);

    const adminInitial = (await adminConn.client.listTools()).tools.map((t) => t.name);
    expect(adminInitial).toHaveLength(56);

    // 1. Admin narrows worker's tool_profile to "core" mid-session via agy_cli_access_control
    const narrowRes = (await adminConn.client.callTool({
      name: 'agy_cli_access_control',
      arguments: {
        action: 'set_client',
        client_id: workerAuth.clientId,
        role: 'restricted',
        tool_profile: 'core',
      },
    })) as CallToolResult;
    expect(narrowRes.isError).toBeFalsy();
    const narrowJson = parseToolJson<{ client: { toolProfile?: string } }>(narrowRes);
    expect(narrowJson.client.toolProfile).toBe('core');

    // Immediately reflected on worker's next tools/list call (same session, no restart)
    const workerCore = (await workerConn.client.listTools()).tools.map((t) => t.name).sort();
    expect(workerCore).toHaveLength(6);
    expect(workerCore).not.toContain('git_status');

    // Calling excluded tool directly is blocked
    const blockedGit = (await workerConn.client.callTool({
      name: 'git_status',
      arguments: { project_path: srv.workspaceDir },
    })) as CallToolResult;
    expect(blockedGit.isError).toBe(true);

    // 2. Admin promotes worker to role="admin" with tool_profile="full" mid-session
    const promoteRes = (await adminConn.client.callTool({
      name: 'agy_cli_access_control',
      arguments: {
        action: 'set_client',
        client_id: workerAuth.clientId,
        role: 'admin',
        tool_profile: 'full',
      },
    })) as CallToolResult;
    expect(promoteRes.isError).toBeFalsy();

    // Immediately reflected on worker's next tools/list call: 56 admin tools (still omitting 4 headless tools under strict visible mode)
    const workerPromoted = (await workerConn.client.listTools()).tools.map((t) => t.name);
    expect(workerPromoted).toHaveLength(56);
    expect(workerPromoted).toContain('win_shell_exec');
    expect(workerPromoted).toContain('agy_gui_list_windows');
    expect(workerPromoted).not.toContain('start_agent_task');

    // 3. Admin demotes worker back to restricted mid-session
    const demoteRes = (await adminConn.client.callTool({
      name: 'agy_cli_access_control',
      arguments: {
        action: 'set_client',
        client_id: workerAuth.clientId,
        role: 'restricted',
        tool_profile: 'full',
      },
    })) as CallToolResult;
    expect(demoteRes.isError).toBeFalsy();

    // Before even calling tools/list, runtime guards must block unauthorized admin call
    const blockedBeforeList = (await workerConn.client.callTool({
      name: 'win_shell_exec',
      arguments: { command: 'whoami' },
    })) as CallToolResult;
    expect(blockedBeforeList.isError).toBe(true);

    // Subsequent tools/list drops admin tools again
    const workerDemoted = (await workerConn.client.listTools()).tools.map((t) => t.name).sort();
    expect(workerDemoted).toEqual(NON_ADMIN_TOOLS);

    await adminConn.transport.terminateSession();
    await adminConn.client.close();
    await workerConn.transport.terminateSession();
    await workerConn.client.close();
  });
});
