import crypto from 'node:crypto';
import fsPromises from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import {
  UnauthorizedError,
  type OAuthClientProvider,
} from '@modelcontextprotocol/sdk/client/auth.js';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import {
  OAuthMetadataSchema,
  OAuthProtectedResourceMetadataSchema,
  type OAuthClientInformationFull,
  type OAuthClientInformationMixed,
  type OAuthClientMetadata,
  type OAuthTokens,
} from '@modelcontextprotocol/sdk/shared/auth.js';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { afterEach, describe, expect, it } from 'vitest';
import { createBridgeApp, type BridgeAppContext } from '../src/app.js';
import { loadConfig, type AppConfig } from '../src/config.js';

const EXPECTED_TOOL_NAMES = [
  // Health (1)
  'health_check',
  // Agent tasks (4)
  'start_agent_task',
  'get_task_status',
  'list_tasks',
  'cancel_task',
  // Visible Antigravity CLI Terminal Control & Access (5)
  'agy_cli_launch_terminal',
  'agy_cli_prompt_terminal',
  'agy_cli_info',
  'agy_cli_pool',
  'agy_cli_access_control',
  // Projects (2)
  'list_projects',
  'create_project',
  // Git & worktrees (6)
  'git_status',
  'git_diff',
  'git_checkout',
  'create_worktree',
  'list_worktrees',
  'remove_worktree',
  // Config & customizations (17)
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
  // Rules
  'list_rules',
  'add_or_update_rule',
  'remove_rule',
  // Windows & Antigravity Desktop GUI Control (13)
  'agy_gui_list_windows',
  'agy_gui_focus_window',
  'agy_gui_screenshot',
  'agy_gui_inspect_ui',
  'agy_gui_ui_action',
  'agy_gui_mouse',
  'agy_gui_keyboard',
  'agy_gui_send_prompt',
  'agy_gui_wait_and_capture',
  'agy_gui_find_and_act',
  'agy_gui_open_and_prompt',
  'agy_gui_batch',
  'agy_gui_cdp',
  // Full Windows OS, Filesystem, Lifecycle & Safety Guardrails (12)
  'win_app_launch',
  'win_window_manage',
  'win_shell_exec',
  'win_process_list',
  'win_process_kill',
  'win_fs_list',
  'win_fs_read',
  'win_fs_write',
  'win_fs_manage',
  'win_clipboard',
  'win_system_info',
  'win_safety_control',
] as const;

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
  const rootDir = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'agy-mcp-http-test-'));
  const workspaceDir = path.join(rootDir, 'workspace');
  const dataDir = path.join(rootDir, 'data');
  const geminiHomeDir = path.join(rootDir, 'gemini-home');
  await Promise.all([
    fsPromises.mkdir(workspaceDir, { recursive: true }),
    fsPromises.mkdir(dataDir, { recursive: true }),
    fsPromises.mkdir(geminiHomeDir, { recursive: true }),
  ]);

  const approvalSecret = envOverrides.OAUTH_APPROVAL_SECRET ?? 'test-approval-passphrase-12345';

  // Bind to port 0 first, then load config with exact loopback URL unless overridden.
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
    PUBLIC_BASE_URL: envOverrides.PUBLIC_BASE_URL ?? baseUrl,
    ALLOWED_WORKSPACE_ROOT: workspaceDir,
    DATA_DIR: dataDir,
    AUDIT_LOG_DIR: path.join(rootDir, 'logs'),
    GEMINI_HOME_DIR: geminiHomeDir,
    OAUTH_APPROVAL_SECRET: approvalSecret,
    AGY_BIN: 'agy.exe',
    AGY_CDP_PORT: '0',
    AGY_ENFORCE_CLIENT_ACLS: 'false',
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

async function performFullOAuthPkceFlow(params: {
  baseUrl: string;
  approvalSecret: string;
  redirectUri?: string;
  clientName?: string;
}): Promise<{ clientId: string; clientSecret?: string; tokens: OAuthTokens }> {
  const redirectUri = params.redirectUri ?? 'http://127.0.0.1:6274/oauth/callback';

  // 1. Dynamic Client Registration (RFC 7591)
  const registerRes = await fetch(`${params.baseUrl}/oauth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      client_name: params.clientName ?? 'HTTP E2E Client',
      redirect_uris: [redirectUri],
      token_endpoint_auth_method: 'client_secret_post',
    }),
  });
  expect(registerRes.status).toBe(201);
  const clientInfo = (await registerRes.json()) as OAuthClientInformationFull;
  expect(clientInfo.client_id).toBeTruthy();
  expect(clientInfo.client_secret).toBeTruthy();

  // 2. Authorization request + consent approval
  const { codeVerifier, codeChallenge } = createPkcePair();
  const state = 'e2e-oauth-state-99';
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
  const consentHtml = await consentPageRes.text();
  const csrfToken = extractCsrfToken(consentHtml);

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
  const location = approveRes.headers.get('location');
  expect(location).toBeTruthy();

  const callbackUrl = new URL(location!);
  expect(callbackUrl.origin + callbackUrl.pathname).toBe(redirectUri);
  expect(callbackUrl.searchParams.get('state')).toBe(state);
  const code = callbackUrl.searchParams.get('code');
  expect(code).toBeTruthy();

  // 3. Token exchange
  const tokenBody = new URLSearchParams({
    grant_type: 'authorization_code',
    code: code!,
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
  expect(tokens.access_token).toBeTruthy();
  expect(tokens.token_type).toBe('Bearer');
  expect(tokens.refresh_token).toBeTruthy();

  return {
    clientId: clientInfo.client_id,
    clientSecret: clientInfo.client_secret,
    tokens,
  };
}

/**
 * Helper sending a raw HTTP request with explicit Host header (fetch forbids overriding Host).
 */
function rawHttpRequest(params: {
  port: number;
  method: string;
  path: string;
  headers?: Record<string, string>;
}): Promise<{ status: number; headers: http.IncomingHttpHeaders; body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: '127.0.0.1',
        port: params.port,
        method: params.method,
        path: params.path,
        headers: params.headers,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer) => chunks.push(chunk));
        res.on('end', () => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      }
    );
    req.on('error', reject);
    req.end();
  });
}

afterEach(async () => {
  while (activeResources.length > 0) {
    const item = activeResources.pop()!;
    await item.closeServer().catch(() => {});
    await fsPromises.rm(item.rootDir, { recursive: true, force: true }).catch(() => {});
  }
});

describe('Streamable HTTP MCP Bridge E2E', () => {
  it('serves unauthenticated /healthz, challenges unauthenticated /mcp with 401 WWW-Authenticate, and handles discovery + Cloudflare Tunnel headers', async () => {
    const { baseUrl, server } = await startTestBridgeServer({
      ALLOWED_TUNNEL_HOSTS: 'agy.custom-domain.example',
    });
    const port = (server.address() as { port: number }).port;

    // 1. /healthz returns minimal ok JSON with no paths/secrets
    const healthRes = await fetch(`${baseUrl}/healthz`);
    expect(healthRes.status).toBe(200);
    const healthJson = (await healthRes.json()) as Record<string, unknown>;
    expect(healthJson).toEqual({ status: 'ok', service: 'agy-mcp-bridge' });

    // 2. Unauthenticated /mcp endpoints emit 401 + RFC 9728 WWW-Authenticate
    for (const method of ['POST', 'GET', 'DELETE'] as const) {
      const unauthRes = await fetch(`${baseUrl}/mcp`, {
        method,
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
        },
        body: method === 'POST' ? JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }) : undefined,
      });
      expect(unauthRes.status).toBe(401);
      const wwwAuth = unauthRes.headers.get('www-authenticate');
      expect(wwwAuth).toBeTruthy();
      expect(wwwAuth).toContain('Bearer ');
      expect(wwwAuth).toContain(
        `resource_metadata="${baseUrl}/.well-known/oauth-protected-resource/mcp"`
      );
    }

    // 3. CORS preflight OPTIONS /mcp succeeds without auth and exposes Mcp-Session-Id
    const preflightRes = await fetch(`${baseUrl}/mcp`, { method: 'OPTIONS' });
    expect(preflightRes.status).toBe(204);
    expect(preflightRes.headers.get('access-control-allow-origin')).toBe('*');
    expect(preflightRes.headers.get('access-control-expose-headers')).toContain('Mcp-Session-Id');

    // 4. Local discovery endpoints conform to SDK schemas
    const asMetaRes = await fetch(`${baseUrl}/.well-known/oauth-authorization-server`);
    expect(asMetaRes.status).toBe(200);
    const asMeta = OAuthMetadataSchema.parse(await asMetaRes.json());
    expect(asMeta.issuer).toBe(baseUrl);

    const prmRes = await fetch(`${baseUrl}/.well-known/oauth-protected-resource/mcp`);
    expect(prmRes.status).toBe(200);
    const prmMeta = OAuthProtectedResourceMetadataSchema.parse(await prmRes.json());
    expect(prmMeta.resource).toBe(`${baseUrl}/mcp`);

    // 5. Cloudflare Quick Tunnel Host + X-Forwarded-Proto are NOT blocked and resolve HTTPS URLs
    const quickTunnelRaw = await rawHttpRequest({
      port,
      method: 'GET',
      path: '/.well-known/oauth-protected-resource/mcp',
      headers: {
        Host: 'bright-river.trycloudflare.com',
        'X-Forwarded-Proto': 'https',
      },
    });
    expect(quickTunnelRaw.status).toBe(200);
    const quickPrm = JSON.parse(quickTunnelRaw.body) as {
      resource: string;
      authorization_servers: string[];
    };
    expect(quickPrm.resource).toBe('https://bright-river.trycloudflare.com/mcp');
    expect(quickPrm.authorization_servers).toEqual(['https://bright-river.trycloudflare.com']);

    // 5b. Tailscale Funnel *.ts.net Host + X-Forwarded-Proto are permitted
    const tailscaleRaw = await rawHttpRequest({
      port,
      method: 'GET',
      path: '/.well-known/oauth-protected-resource/mcp',
      headers: {
        Host: 'bridge.example.ts.net',
        'X-Forwarded-Proto': 'https',
      },
    });
    expect(tailscaleRaw.status).toBe(200);
    const tailscalePrm = JSON.parse(tailscaleRaw.body) as {
      resource: string;
      authorization_servers: string[];
    };
    expect(tailscalePrm.resource).toBe('https://bridge.example.ts.net/mcp');
    expect(tailscalePrm.authorization_servers).toEqual(['https://bridge.example.ts.net']);

    // 6. Custom domain via X-Forwarded-Proto + X-Forwarded-Host works on discovery and /mcp 401
    const customDomainAs = await rawHttpRequest({
      port,
      method: 'GET',
      path: '/.well-known/oauth-authorization-server',
      headers: {
        Host: 'agy.custom-domain.example',
        'X-Forwarded-Proto': 'https',
        'X-Forwarded-Host': 'agy.custom-domain.example',
      },
    });
    expect(customDomainAs.status).toBe(200);
    expect(JSON.parse(customDomainAs.body).issuer).toBe('https://agy.custom-domain.example');

    const customDomainMcp401 = await rawHttpRequest({
      port,
      method: 'POST',
      path: '/mcp',
      headers: {
        Host: 'agy.custom-domain.example',
        'X-Forwarded-Proto': 'https',
        'X-Forwarded-Host': 'agy.custom-domain.example',
      },
    });
    expect(customDomainMcp401.status).toBe(401);
    expect(customDomainMcp401.headers['www-authenticate']).toContain(
      'resource_metadata="https://agy.custom-domain.example/.well-known/oauth-protected-resource/mcp"'
    );

    // 7. Plain unforwarded Host spoofing (DNS rebinding attempt) is still rejected with 403
    const spoofedRes = await rawHttpRequest({
      port,
      method: 'GET',
      path: '/healthz',
      headers: { Host: 'evil.attacker.invalid' },
    });
    expect(spoofedRes.status).toBe(403);
  });

  it('completes OAuth 2.1 DCR + PKCE S256 consent + token exchange, connects official MCP Client over StreamableHTTP, lists all 60 tools, and executes tools', async () => {
    const { baseUrl, workspaceDir, approvalSecret } = await startTestBridgeServer();

    const { tokens } = await performFullOAuthPkceFlow({
      baseUrl,
      approvalSecret,
    });

    const transport = new StreamableHTTPClientTransport(new URL(`${baseUrl}/mcp`), {
      requestInit: {
        headers: {
          Authorization: `Bearer ${tokens.access_token}`,
        },
      },
    });
    const client = new Client({
      name: 'agy-mcp-http-e2e-test',
      version: '1.0.0',
    });

    await client.connect(transport);
    expect(transport.sessionId).toBeTruthy();
    expect(client.getServerVersion()).toEqual({
      name: 'agy-mcp-bridge',
      version: '3.0.0',
    });

    // Verify all 60 registered tools are exposed over HTTP with Gemini/OpenAPI-clean schemas
    const listToolsRes = await client.listTools();
    const actualNames = listToolsRes.tools.map((t) => t.name).sort();
    expect(actualNames).toEqual([...EXPECTED_TOOL_NAMES].sort());
    expect(actualNames).toHaveLength(60);
    expect(client.getInstructions()).toContain('agy_cli_launch_terminal');
    expect(client.getInstructions()).toContain('agy_cli_pool');
    expect(client.getInstructions()).toContain('/model');

    const forbiddenSchemaKeys = new Set([
      '$schema',
      'propertyNames',
      'additionalProperties',
      'anyOf',
      'oneOf',
    ]);
    const assertCleanSchema = (node: unknown, pathLabel: string): void => {
      if (Array.isArray(node)) {
        node.forEach((item, idx) => assertCleanSchema(item, `${pathLabel}[${idx}]`));
        return;
      }
      if (!node || typeof node !== 'object') {
        return;
      }
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
        expect(forbiddenSchemaKeys.has(k), `Unexpected schema keyword "${k}" at ${pathLabel}`).toBe(
          false
        );
        assertCleanSchema(v, `${pathLabel}.${k}`);
      }
    };
    for (const tool of listToolsRes.tools) {
      assertCleanSchema(tool.inputSchema, `${tool.name}.inputSchema`);
      expect(tool.annotations, `${tool.name} missing annotations`).toBeDefined();
      expect(typeof tool.annotations?.readOnlyHint).toBe('boolean');
      expect(typeof tool.annotations?.destructiveHint).toBe('boolean');
      expect(typeof tool.annotations?.idempotentHint).toBe('boolean');
      expect(typeof tool.annotations?.openWorldHint).toBe('boolean');
    }

    // Call health_check over real HTTP
    const healthCall = await client.callTool({
      name: 'health_check',
      arguments: {},
    });
    expect(healthCall.isError).toBeFalsy();
    const healthPayload = parseToolJson<{
      status: string;
      agyVersion: string;
      agyAvailable: boolean;
      allowedWorkspaceRoot: string;
    }>(healthCall);
    expect(healthPayload.status).toBe('ok');
    expect(healthPayload.agyVersion).toBe('agy 1.5.11-test');
    expect(healthPayload.agyAvailable).toBe(true);
    expect(healthPayload.allowedWorkspaceRoot.toLowerCase()).toBe(workspaceDir.toLowerCase());

    // Call create_project over real HTTP
    const createCall = await client.callTool({
      name: 'create_project',
      arguments: {
        name: 'alpha-app',
        init_git: false,
      },
    });
    expect(createCall.isError).toBeFalsy();
    const createPayload = parseToolJson<{
      created: boolean;
      name: string;
      path: string;
      isGitRepo: boolean;
    }>(createCall);
    expect(createPayload.created).toBe(true);
    expect(createPayload.name).toBe('alpha-app');
    expect(createPayload.isGitRepo).toBe(false);

    // Verify directory exists on disk inside workspaceDir
    const stat = await fsPromises.stat(path.join(workspaceDir, 'alpha-app'));
    expect(stat.isDirectory()).toBe(true);

    // Call list_projects over real HTTP and confirm alpha-app appears
    const listProjectsCall = await client.callTool({
      name: 'list_projects',
      arguments: {},
    });
    expect(listProjectsCall.isError).toBeFalsy();
    const listProjectsPayload = parseToolJson<{
      count: number;
      projects: Array<{ name: string; path: string; isGitRepo: boolean }>;
    }>(listProjectsCall);
    expect(listProjectsPayload.count).toBe(1);
    expect(listProjectsPayload.projects[0]?.name).toBe('alpha-app');

    // Verify path-traversal / invalid segment name still fails safely over HTTP
    const invalidCreate = await client.callTool({
      name: 'create_project',
      arguments: { name: '../escape' },
    });
    expect(invalidCreate.isError).toBe(true);

    const terminatedSessionId = transport.sessionId!;
    await transport.terminateSession();
    await client.close();

    // Terminated session ID must return 404 on subsequent requests
    const postAfterDelete = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${tokens.access_token}`,
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        'Mcp-Session-Id': terminatedSessionId,
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 99, method: 'tools/list' }),
    });
    expect(postAfterDelete.status).toBe(404);
  });

  it('supports official SDK StreamableHTTPClientTransport OAuthClientProvider discovery + finishAuth handshake', async () => {
    const { baseUrl, approvalSecret } = await startTestBridgeServer();
    const redirectUrl = new URL('http://127.0.0.1:6275/callback');

    let storedClientInfo: OAuthClientInformationMixed | undefined;
    let storedTokens: OAuthTokens | undefined;
    let storedVerifier = '';
    let capturedAuthUrl: URL | undefined;

    const authProvider: OAuthClientProvider = {
      get redirectUrl() {
        return redirectUrl;
      },
      get clientMetadata(): OAuthClientMetadata {
        return {
          client_name: 'SDK Auto-OAuth Test Client',
          redirect_uris: [redirectUrl.href],
          grant_types: ['authorization_code', 'refresh_token'],
          response_types: ['code'],
          token_endpoint_auth_method: 'client_secret_post',
        };
      },
      clientInformation() {
        return storedClientInfo;
      },
      saveClientInformation(info) {
        storedClientInfo = info;
      },
      tokens() {
        return storedTokens;
      },
      saveTokens(tokens) {
        storedTokens = tokens;
      },
      redirectToAuthorization(authUrl) {
        capturedAuthUrl = authUrl;
      },
      saveCodeVerifier(verifier) {
        storedVerifier = verifier;
      },
      codeVerifier() {
        return storedVerifier;
      },
    };

    const firstTransport = new StreamableHTTPClientTransport(new URL(`${baseUrl}/mcp`), {
      authProvider,
    });
    const firstClient = new Client({ name: 'sdk-oauth-test', version: '1.0.0' });

    await expect(firstClient.connect(firstTransport)).rejects.toThrow(UnauthorizedError);
    expect(capturedAuthUrl).toBeDefined();
    expect(storedClientInfo?.client_id).toBeTruthy();

    // User approves consent in browser at capturedAuthUrl
    const consentGet = await fetch(capturedAuthUrl!.href);
    expect(consentGet.status).toBe(200);
    const csrfToken = extractCsrfToken(await consentGet.text());

    const postParams = new URLSearchParams({
      csrf_token: csrfToken,
      decision: 'approve',
      approval_secret: approvalSecret,
    });
    for (const key of ['client_id', 'redirect_uri', 'code_challenge', 'state', 'scope', 'resource']) {
      const val = capturedAuthUrl!.searchParams.get(key);
      if (val !== null) {
        postParams.set(key, val);
      }
    }

    const consentPost = await fetch(`${baseUrl}/oauth/authorize`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: postParams.toString(),
      redirect: 'manual',
    });
    expect(consentPost.status).toBe(302);
    const redirected = new URL(consentPost.headers.get('location')!);
    const authCode = redirected.searchParams.get('code');
    expect(authCode).toBeTruthy();

    await firstTransport.finishAuth(authCode!);
    expect(storedTokens?.access_token).toBeTruthy();
    await firstTransport.close().catch(() => {});

    // Connect cleanly using the acquired tokens via authProvider
    const authedTransport = new StreamableHTTPClientTransport(new URL(`${baseUrl}/mcp`), {
      authProvider,
    });
    const authedClient = new Client({ name: 'sdk-oauth-test', version: '1.0.0' });
    await authedClient.connect(authedTransport);

    const toolsRes = await authedClient.listTools();
    expect(toolsRes.tools).toHaveLength(EXPECTED_TOOL_NAMES.length);

    await authedTransport.terminateSession();
    await authedClient.close();
  });

  it('enforces MCP session HTTP semantics (400 missing session, 404 unknown session, 405 unsupported method) and cleans up on close()', async () => {
    const { baseUrl, bridge, approvalSecret } = await startTestBridgeServer();
    const { tokens } = await performFullOAuthPkceFlow({ baseUrl, approvalSecret });

    const authHeaders = {
      Authorization: `Bearer ${tokens.access_token}`,
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
    };

    // Missing mcp-session-id on non-initialize POST -> 400 JSON-RPC
    const missingSessionPost = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
    });
    expect(missingSessionPost.status).toBe(400);
    const missingBody = (await missingSessionPost.json()) as { error: { code: number } };
    expect(missingBody.error.code).toBe(-32000);

    // Missing mcp-session-id on GET / DELETE -> 400 JSON-RPC
    for (const method of ['GET', 'DELETE'] as const) {
      const res = await fetch(`${baseUrl}/mcp`, {
        method,
        headers: {
          Authorization: `Bearer ${tokens.access_token}`,
          Accept: 'text/event-stream',
        },
      });
      expect(res.status).toBe(400);
    }

    // Unknown mcp-session-id on POST / GET / DELETE -> 404 JSON-RPC
    for (const method of ['POST', 'GET', 'DELETE'] as const) {
      const res = await fetch(`${baseUrl}/mcp`, {
        method,
        headers: {
          ...authHeaders,
          'Mcp-Session-Id': 'nonexistent-session-id',
        },
        body:
          method === 'POST'
            ? JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' })
            : undefined,
      });
      expect(res.status).toBe(404);
      const body = (await res.json()) as { error: { code: number } };
      expect(body.error.code).toBe(-32001);
    }

    // Unsupported HTTP method on /mcp -> 405
    const putRes = await fetch(`${baseUrl}/mcp`, {
      method: 'PUT',
      headers: { Authorization: `Bearer ${tokens.access_token}` },
    });
    expect(putRes.status).toBe(405);
    expect(putRes.headers.get('allow')).toContain('POST');

    // Active session is torn down when bridge.close() is invoked
    const transport = new StreamableHTTPClientTransport(new URL(`${baseUrl}/mcp`), {
      requestInit: {
        headers: { Authorization: `Bearer ${tokens.access_token}` },
      },
    });
    const client = new Client({ name: 'close-test-client', version: '1.0.0' });
    await client.connect(transport);
    const activeSessionId = transport.sessionId!;
    expect(activeSessionId).toBeTruthy();

    await bridge.close();

    const postAfterClose = await fetch(`${baseUrl}/mcp`, {
      method: 'POST',
      headers: {
        ...authHeaders,
        'Mcp-Session-Id': activeSessionId,
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/list' }),
    });
    expect(postAfterClose.status).toBe(404);
  });
});
