import { randomUUID } from 'node:crypto';
import express, {
  type Express,
  type NextFunction,
  type Request,
  type RequestHandler,
  type Response,
} from 'express';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { isInitializeRequest } from '@modelcontextprotocol/sdk/types.js';
import { config as defaultConfig, type AppConfig } from './config.js';
import { JobManager } from './jobs/manager.js';
import { createAgyMcpServer } from './mcp-server.js';
import {
  NativeDesktopGateController,
  type DesktopGateController,
} from './security/desktop-gate.js';
import { resolveGuiHelperBin } from './tools/gui-tools.js';
import {
  applyCorsHeaders,
  extractHostnameFromHostHeader,
  firstHeaderValue,
  isAllowedHostOrTunnel,
  isTrustedProxyRequest,
} from './http/security-middleware.js';
import { createOAuthProvider, type AgyOAuthProvider } from './oauth/provider.js';
import { createOAuthRouter, requireMcpAuth } from './oauth/router.js';
import type { OAuthStore } from './oauth/store.js';
import type { OAuthRouterOptions } from './oauth/types.js';
import { createLogger } from './utils/logger.js';

const log = createLogger('bridge-app');

const LOOPBACK_HOSTNAMES = new Set(['localhost', '127.0.0.1', '[::1]']);

interface ActiveMcpSession {
  server: McpServer;
  transport: StreamableHTTPServerTransport;
  ownerClientId: string;
}

export interface BridgeAppOptions {
  config?: AppConfig;
  jobManager?: JobManager;
  rateLimit?: OAuthRouterOptions['rateLimit'];
  execAgyVersion?: () => Promise<string>;
  desktopGate?: DesktopGateController;
}

export interface BridgeAppContext {
  app: Express;
  config: AppConfig;
  jobManager: JobManager;
  oauthProvider: AgyOAuthProvider;
  oauthStore: OAuthStore;
  close: () => Promise<void>;
}

function sendJsonRpcError(
  res: Response,
  status: number,
  code: number,
  message: string
): void {
  res.status(status).json({
    jsonrpc: '2.0',
    error: { code, message },
    id: null,
  });
}

function buildAllowedStaticHostnames(config: AppConfig): Set<string> {
  const allowed = new Set<string>(LOOPBACK_HOSTNAMES);

  try {
    const parsedPublic = new URL(config.publicBaseUrl);
    allowed.add(parsedPublic.hostname.toLowerCase());
  } catch {
    // config.publicBaseUrl is already Zod-validated in loadConfig
  }

  const rawHost = config.host.trim().toLowerCase();
  if (rawHost && rawHost !== '0.0.0.0' && rawHost !== '::' && rawHost !== '[::]') {
    allowed.add(rawHost.includes(':') && !rawHost.startsWith('[') ? `[${rawHost}]` : rawHost);
  }

  return allowed;
}

/**
 * Validates incoming Host and optional X-Forwarded-Host headers against DNS rebinding
 * while permitting loopback hosts, PUBLIC_BASE_URL, *.trycloudflare.com / *.ts.net,
 * and explicitly configured ALLOWED_TUNNEL_HOSTS when coming from a trusted proxy.
 */
function createHostValidationMiddleware(config: AppConfig): RequestHandler {
  const allowedStaticHosts = buildAllowedStaticHostnames(config);

  return (req, res, next) => {
    const rawHost = firstHeaderValue(req.headers.host);
    if (!rawHost) {
      sendJsonRpcError(res, 403, -32000, 'Missing Host header');
      return;
    }

    const hostname = extractHostnameFromHostHeader(rawHost);
    if (!hostname) {
      sendJsonRpcError(res, 403, -32000, 'Invalid Host header');
      return;
    }

    const forwardedHostRaw = firstHeaderValue(req.get('x-forwarded-host'));
    if (forwardedHostRaw) {
      const forwardedHostname = extractHostnameFromHostHeader(forwardedHostRaw);
      if (
        !forwardedHostname ||
        !isTrustedProxyRequest(req, config) ||
        (!allowedStaticHosts.has(forwardedHostname) &&
          !isAllowedHostOrTunnel(forwardedHostname, config))
      ) {
        log.warn('Blocked disallowed X-Forwarded-Host header', {
          forwardedHost: forwardedHostRaw,
          remoteAddress: req.socket?.remoteAddress ?? req.ip,
          path: req.path,
        });
        sendJsonRpcError(res, 403, -32000, 'Disallowed X-Forwarded-Host header');
        return;
      }
    }

    if (allowedStaticHosts.has(hostname) || isAllowedHostOrTunnel(hostname, config)) {
      next();
      return;
    }

    log.warn('Blocked disallowed Host header', { host: rawHost, path: req.path });
    sendJsonRpcError(res, 403, -32000, `Disallowed Host: ${hostname}`);
  };
}

function mcpCorsMiddleware(req: Request, res: Response, next: NextFunction): void {
  applyCorsHeaders(
    res,
    'GET, POST, DELETE, OPTIONS',
    'Content-Type, Accept, Authorization, Mcp-Session-Id, MCP-Protocol-Version, Last-Event-ID',
    'Mcp-Session-Id'
  );

  if (req.method === 'OPTIONS') {
    res.status(204).end();
    return;
  }
  next();
}

function extractSessionIdHeader(
  req: Request
): { ok: true; sessionId?: string } | { ok: false; message: string } {
  const raw = req.headers['mcp-session-id'];
  if (raw === undefined) {
    return { ok: true, sessionId: undefined };
  }
  if (Array.isArray(raw)) {
    return { ok: false, message: 'Bad Request: Multiple Mcp-Session-Id headers are not allowed' };
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return { ok: false, message: 'Bad Request: Mcp-Session-Id header must not be empty' };
  }
  return { ok: true, sessionId: trimmed };
}

/**
 * Builds the Express application with OAuth 2.1 endpoints, health probe,
 * bearer-authenticated Streamable HTTP MCP transport, and lifecycle cleanup.
 */
export function createBridgeApp(options: BridgeAppOptions = {}): BridgeAppContext {
  const resolvedConfig = options.config ?? defaultConfig;
  const jobManager = options.jobManager ?? new JobManager({ config: resolvedConfig });
  const desktopGate: DesktopGateController =
    options.desktopGate ??
    new NativeDesktopGateController({
      resolveHelperBin: () => resolveGuiHelperBin(),
    });
  const oauthProvider = createOAuthProvider(resolvedConfig);
  const oauthStore = oauthProvider.store;
  const providerInitPromise = oauthProvider.initialize().catch((err: unknown) => {
    log.error('Failed to initialize OAuth provider', { err });
  });

  const sessions = new Map<string, ActiveMcpSession>();
  let isClosing = false;
  let closePromise: Promise<void> | undefined;

  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 'loopback');

  app.use((req, res, next) => {
    const startMs = Date.now();
    res.on('finish', () => {
      const level = res.statusCode >= 500 ? 'error' : res.statusCode >= 400 ? 'warn' : 'info';
      const pathOnly = req.originalUrl.split('?')[0];
      const rpcMethod =
        pathOnly === '/mcp' &&
        req.body &&
        typeof req.body === 'object' &&
        typeof (req.body as { method?: unknown }).method === 'string'
          ? (req.body as { method: string }).method
          : undefined;
      log[level]('HTTP request completed', {
        method: req.method,
        path: pathOnly,
        ...(rpcMethod ? { rpcMethod } : {}),
        status: res.statusCode,
        durationMs: Date.now() - startMs,
        host: firstHeaderValue(req.headers.host),
        hasAuth: Boolean(req.headers.authorization),
        hasSessionId: Boolean(req.headers['mcp-session-id']),
      });
    });
    next();
  });

  app.use(createHostValidationMiddleware(resolvedConfig));

  app.get('/healthz', (_req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.status(200).json({
      status: 'ok',
      service: 'agy-mcp-bridge',
    });
  });

  app.use(
    createOAuthRouter({
      provider: oauthProvider,
      config: {
        publicBaseUrl: resolvedConfig.publicBaseUrl,
        dataDir: resolvedConfig.dataDir,
        auditLogDir: resolvedConfig.auditLogDir,
        osBlockedPaths: resolvedConfig.osBlockedPaths,
        allowedTunnelHosts: resolvedConfig.allowedTunnelHosts,
        trustedProxyIps: resolvedConfig.trustedProxyIps,
        allowDcr: resolvedConfig.oauthAllowDcr,
        dcrAccessToken: resolvedConfig.oauthDcrAccessToken,
        auditFailClosed: resolvedConfig.auditFailClosed,
      },
      rateLimit: options.rateLimit,
    })
  );

  const mcpAuth = requireMcpAuth({
    verifier: oauthProvider,
    config: {
      publicBaseUrl: resolvedConfig.publicBaseUrl,
      allowedTunnelHosts: resolvedConfig.allowedTunnelHosts,
      trustedProxyIps: resolvedConfig.trustedProxyIps,
    },
    requiredScopes: ['mcp:tools'],
  });

  app.options('/mcp', mcpCorsMiddleware);
  app.use('/mcp', mcpCorsMiddleware, mcpAuth);

  app.use(express.json({ limit: '2mb' }));
  app.use(express.urlencoded({ extended: false }));

  const assertSessionOwner = (
    existing: ActiveMcpSession,
    req: Request,
    res: Response
  ): boolean => {
    const callerClientId = req.auth?.clientId;
    if (!callerClientId || existing.ownerClientId !== callerClientId) {
      log.warn('Blocked cross-client MCP session access attempt', {
        sessionOwner: existing.ownerClientId,
        callerClientId,
        method: req.method,
        path: req.path,
      });
      sendJsonRpcError(res, 403, -32000, 'Forbidden: session belongs to a different OAuth client');
      return false;
    }
    return true;
  };

  app.post('/mcp', async (req, res) => {
    const sessionHeader = extractSessionIdHeader(req);
    if (!sessionHeader.ok) {
      sendJsonRpcError(res, 400, -32000, sessionHeader.message);
      return;
    }

    const sessionId = sessionHeader.sessionId;
    if (sessionId) {
      const existing = sessions.get(sessionId);
      if (!existing) {
        sendJsonRpcError(res, 404, -32001, 'Session not found');
        return;
      }
      if (!assertSessionOwner(existing, req, res)) {
        return;
      }
      await existing.transport.handleRequest(req, res, req.body);
      return;
    }

    if (!isInitializeRequest(req.body)) {
      sendJsonRpcError(res, 400, -32000, 'Bad Request: Mcp-Session-Id header is required');
      return;
    }

    if (isClosing) {
      sendJsonRpcError(res, 503, -32000, 'Server is shutting down');
      return;
    }

    const ownerClientId = req.auth?.clientId;
    if (!ownerClientId) {
      sendJsonRpcError(res, 401, -32000, 'Missing authenticated OAuth client_id');
      return;
    }

    const server = createAgyMcpServer({
      config: resolvedConfig,
      jobManager,
      execAgyVersion: options.execAgyVersion,
      desktopGate,
    });

    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: () => randomUUID(),
      onsessioninitialized: (sid) => {
        sessions.set(sid, { server, transport, ownerClientId });
        log.debug('Initialized MCP session', { sessionId: sid, ownerClientId });
      },
      onsessionclosed: (sid) => {
        sessions.delete(sid);
        log.debug('Closed MCP session via DELETE', { sessionId: sid });
      },
    });

    transport.onclose = () => {
      const sid = transport.sessionId;
      if (sid) {
        sessions.delete(sid);
      }
    };

    transport.onerror = (err) => {
      log.warn('MCP transport error', {
        sessionId: transport.sessionId,
        error: err.message,
      });
    };

    await server.connect(transport);
    try {
      await transport.handleRequest(req, res, req.body);
    } finally {
      if (!transport.sessionId || !sessions.has(transport.sessionId)) {
        await server.close().catch(() => {});
      }
    }
  });

  const handleSessionRequest: RequestHandler = async (req, res) => {
    const sessionHeader = extractSessionIdHeader(req);
    if (!sessionHeader.ok) {
      sendJsonRpcError(res, 400, -32000, sessionHeader.message);
      return;
    }

    const sessionId = sessionHeader.sessionId;
    if (!sessionId) {
      sendJsonRpcError(res, 400, -32000, 'Bad Request: Mcp-Session-Id header is required');
      return;
    }

    const existing = sessions.get(sessionId);
    if (!existing) {
      sendJsonRpcError(res, 404, -32001, 'Session not found');
      return;
    }
    if (!assertSessionOwner(existing, req, res)) {
      return;
    }

    await existing.transport.handleRequest(req, res);
  };

  app.get('/mcp', handleSessionRequest);
  app.delete('/mcp', handleSessionRequest);

  app.all('/mcp', (_req, res) => {
    res.setHeader('Allow', 'GET, POST, DELETE, OPTIONS');
    sendJsonRpcError(res, 405, -32000, 'Method not allowed.');
  });

  app.use((err: unknown, req: Request, res: Response, next: NextFunction) => {
    if (res.headersSent) {
      next(err);
      return;
    }

    const bodyErr =
      err && typeof err === 'object' ? (err as { type?: string; status?: number }) : undefined;
    if (bodyErr?.type === 'entity.parse.failed') {
      sendJsonRpcError(res, 400, -32700, 'Parse error: Invalid JSON');
      return;
    }
    if (bodyErr?.type === 'entity.too.large') {
      sendJsonRpcError(res, 413, -32000, 'Request body too large');
      return;
    }

    log.error('Unhandled request error', { method: req.method, path: req.path, err });
    sendJsonRpcError(res, 500, -32603, 'Internal Server Error');
  });

  const close = async (): Promise<void> => {
    if (closePromise) {
      return closePromise;
    }
    isClosing = true;
    closePromise = (async () => {
      const activeSessions = Array.from(sessions.values());
      sessions.clear();

      await Promise.allSettled(
        activeSessions.map(async ({ server, transport }) => {
          await server.close().catch(() => {});
          await transport.close().catch(() => {});
        })
      );

      await desktopGate.shutdown().catch(() => {});
      await jobManager.cancelAll();
      await providerInitPromise;
    })();
    return closePromise;
  };

  return {
    app,
    config: resolvedConfig,
    jobManager,
    oauthProvider,
    oauthStore,
    close,
  };
}
