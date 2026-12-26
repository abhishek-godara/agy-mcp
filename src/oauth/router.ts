import express, { type NextFunction, type Request, type RequestHandler, type Response, type Router } from 'express';
import { z } from 'zod';
import {
  AccessDeniedError,
  InsufficientScopeError,
  InvalidClientError,
  InvalidGrantError,
  InvalidRequestError,
  InvalidScopeError,
  InvalidTargetError,
  InvalidTokenError,
  MethodNotAllowedError,
  OAuthError,
  ServerError,
  TooManyRequestsError,
  UnsupportedGrantTypeError,
  UnsupportedResponseTypeError,
} from '@modelcontextprotocol/sdk/server/auth/errors.js';
import '@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js';
import { OAuthTokenRevocationRequestSchema } from '@modelcontextprotocol/sdk/shared/auth.js';
import {
  parseAccountsInputString,
  parseFoldersInputString,
  upsertClientAccessRule,
} from '../security/access-policy.js';
import {
  applyCorsHeaders,
  extractHostnameFromHostHeader,
  firstHeaderValue,
  isAllowedHostOrTunnel,
  isTrustedProxyRequest,
  resolveClientIpKey,
  type TrustedProxyHostConfig,
} from '../http/security-middleware.js';
import { appendAuditEntry, appendExchangeEntry } from '../security/audit-log.js';
import { createLogger } from '../utils/logger.js';
import { renderConsentErrorPage, renderConsentPage } from './consent-views.js';
import {
  ApprovalSecretError,
  ConsentSessionError,
  MAX_APPROVAL_FAILURES,
  comparableResource,
  normalizeScopes,
} from './provider.js';
import {
  ClientRegistrationLimitError,
  isValidRedirectUri,
  timingSafeEqualText,
} from './store.js';
import {
  SUPPORTED_CLIENT_AUTH_METHODS,
  type OAuthClientInformationFull,
  type OAuthMetadata,
  type OAuthProtectedResourceMetadata,
  type OAuthRouterOptions,
  type RequireMcpAuthOptions,
} from './types.js';

const log = createLogger('oauth-router');

const CODE_CHALLENGE_PATTERN = /^[A-Za-z0-9_-]{43}$/;

function isLoopbackBaseUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    const host = parsed.hostname.toLowerCase();
    return (
      parsed.protocol === 'http:' &&
      (host === '127.0.0.1' || host === 'localhost' || host === '[::1]')
    );
  } catch {
    return false;
  }
}

function resolveForwardedScheme(
  req: Pick<Request, 'get' | 'protocol' | 'secure'>
): 'http' | 'https' | undefined {
  const forwardedProtoRaw = firstHeaderValue(req.get('x-forwarded-proto'))?.toLowerCase();
  if (forwardedProtoRaw === 'http' || forwardedProtoRaw === 'https') {
    return forwardedProtoRaw;
  }

  const cfVisitorRaw = firstHeaderValue(req.get('cf-visitor'));
  if (cfVisitorRaw) {
    try {
      const parsed = JSON.parse(cfVisitorRaw) as { scheme?: unknown };
      if (parsed.scheme === 'http' || parsed.scheme === 'https') {
        return parsed.scheme;
      }
    } catch {
      // Ignore malformed Cf-Visitor header
    }
  }

  const fallback = (req.secure ? 'https' : req.protocol || 'http').toLowerCase();
  if (fallback === 'http' || fallback === 'https') {
    return fallback;
  }
  return undefined;
}

/**
 * Resolves the externally visible base URL (no trailing slash) from config.publicBaseUrl,
 * honoring forwarded headers only from trusted proxy IPs and explicitly allowed or known
 * tunnel hosts when config.publicBaseUrl is a local loopback default.
 */
export function resolvePublicBaseUrl(
  req: Pick<Request, 'get' | 'protocol' | 'secure'> & {
    ip?: string;
    socket?: { remoteAddress?: string };
  },
  config: TrustedProxyHostConfig
): string {
  const configured = config.publicBaseUrl.replace(/\/+$/, '');
  if (!isLoopbackBaseUrl(configured)) {
    return configured;
  }

  const forwardedProtoRaw = firstHeaderValue(req.get('x-forwarded-proto'));
  const forwardedHostRaw = firstHeaderValue(req.get('x-forwarded-host'));
  const cfVisitorRaw = firstHeaderValue(req.get('cf-visitor'));

  if (!forwardedProtoRaw && !forwardedHostRaw && !cfVisitorRaw) {
    return configured;
  }

  if (!isTrustedProxyRequest(req, config)) {
    log.warn('Ignoring forwarded proxy headers from untrusted remote address', {
      remoteAddress: req.socket?.remoteAddress ?? req.ip,
      forwardedHost: forwardedHostRaw,
    });
    return configured;
  }

  const proto = resolveForwardedScheme(req);
  if (!proto) {
    return configured;
  }

  const rawCandidateHost = forwardedHostRaw ?? firstHeaderValue(req.get('host'));
  if (!rawCandidateHost) {
    return configured;
  }
  const hostname = extractHostnameFromHostHeader(rawCandidateHost);
  if (!hostname || !isAllowedHostOrTunnel(hostname, config)) {
    log.warn('Ignoring forwarded proxy host not in tunnel/static allowlist', {
      candidateHost: rawCandidateHost,
      forwardedHost: forwardedHostRaw,
    });
    return configured;
  }

  try {
    const candidate = new URL(`${proto}://${rawCandidateHost}`);
    return candidate.origin;
  } catch {
    return configured;
  }
}

function sanitizeHeaderParam(value: string): string {
  return value.replace(/[\r\n"]/g, ' ').trim();
}

function setNoStoreHeaders(res: Response): void {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Pragma', 'no-cache');
}

function createCorsAndMethodGuard(methods: string[]): RequestHandler {
  const allowHeader = [...methods, 'OPTIONS'].join(', ');
  return (req, res, next) => {
    applyCorsHeaders(res, allowHeader, 'Content-Type, Authorization, MCP-Protocol-Version');
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }
    if (!methods.includes(req.method)) {
      res.setHeader('Allow', allowHeader);
      const err = new MethodNotAllowedError(`HTTP method ${req.method} is not allowed`);
      res.status(405).json(err.toResponseObject());
      return;
    }
    next();
  };
}

function acceptsHtml(req: Pick<Request, 'get'>): boolean {
  const acceptHeader = req.get('accept');
  if (!acceptHeader) {
    return false;
  }
  for (const part of acceptHeader.split(',')) {
    const segments = part.split(';').map((segment) => segment.trim().toLowerCase());
    const mediaType = segments[0];
    if (mediaType !== 'text/html') {
      continue;
    }
    const qParam = segments.slice(1).find((segment) => segment.startsWith('q='));
    if (qParam) {
      const qValue = Number.parseFloat(qParam.slice(2));
      if (Number.isNaN(qValue) || qValue <= 0) {
        continue;
      }
    }
    return true;
  }
  return false;
}

function createSimpleRateLimiter(
  windowMs: number,
  maxRequests: number,
  config?: Pick<TrustedProxyHostConfig, 'trustedProxyIps'>
): RequestHandler {
  const buckets = new Map<string, { count: number; resetAt: number }>();

  return (req, res, next) => {
    const now = Date.now();
    if (buckets.size > 5000) {
      for (const [key, entry] of buckets.entries()) {
        if (entry.resetAt <= now) {
          buckets.delete(key);
        }
      }
    }

    const key = resolveClientIpKey(req, config);
    const existing = buckets.get(key);
    if (!existing || existing.resetAt <= now) {
      buckets.set(key, { count: 1, resetAt: now + windowMs });
      next();
      return;
    }

    existing.count += 1;
    if (existing.count > maxRequests) {
      const retryAfterSeconds = Math.max(1, Math.ceil((existing.resetAt - now) / 1000));
      res.setHeader('Retry-After', String(retryAfterSeconds));
      if (acceptsHtml(req)) {
        res
          .status(429)
          .type('html')
          .send(
            renderConsentErrorPage(
              'Too Many Requests',
              'You have made too many authorization requests in a short period.',
              {
                retryAfterSeconds,
                errorCode: 'too_many_requests',
                recoverySteps: [
                  'Wait until the rate-limit cooldown finishes before trying again.',
                  'Return to your MCP client and restart the OAuth authorization flow.',
                ],
              }
            )
          );
        return;
      }
      const err = new TooManyRequestsError('Too many requests; please retry later');
      res.status(429).json(err.toResponseObject());
      return;
    }
    next();
  };
}

function handleOAuthRouteError(
  res: Response,
  err: unknown,
  warnMsg: string,
  errorMsg: string,
  warnMeta?: Record<string, unknown>
): void {
  if (err instanceof OAuthError) {
    if (warnMsg) {
      log.warn(warnMsg, {
        ...warnMeta,
        error: err.errorCode,
        message: err.message,
      });
    }
    const status = err instanceof ServerError ? 500 : 400;
    res.status(status).json(err.toResponseObject());
    return;
  }
  log.error(errorMsg, { ...warnMeta, err });
  res.status(500).json(new ServerError('Internal Server Error').toResponseObject());
}

function jsonBodySyntaxErrorHandler(
  err: unknown,
  _req: Request,
  res: Response,
  next: NextFunction
): void {
  if (err && typeof err === 'object' && 'type' in err && (err as { type?: string }).type === 'entity.parse.failed') {
    const oauthErr = new InvalidRequestError('Malformed JSON request body');
    res.status(400).json(oauthErr.toResponseObject());
    return;
  }
  next(err);
}

function createErrorRedirectUrl(
  redirectUri: string,
  error: OAuthError,
  state?: string
): string {
  const url = new URL(redirectUri);
  url.searchParams.set('error', error.errorCode);
  url.searchParams.set('error_description', error.message);
  if (error.errorUri) {
    url.searchParams.set('error_uri', error.errorUri);
  }
  if (state !== undefined) {
    url.searchParams.set('state', state);
  }
  return url.href;
}

function decodeFormComponentSafe(value: string): string | undefined {
  try {
    return decodeURIComponent(value.replace(/\+/g, ' '));
  } catch {
    return undefined;
  }
}

interface ParsedClientAuth {
  clientId: string;
  clientSecret?: string;
  usedBasicHeader: boolean;
}

function parseClientAuthCredentials(req: Request): ParsedClientAuth {
  const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
  const authHeader = req.headers.authorization;

  if (authHeader !== undefined) {
    const parts = authHeader.split(' ');
    if (parts.length !== 2 || parts[0].toLowerCase() !== 'basic' || !parts[1]) {
      throw new InvalidClientError('Malformed Authorization Basic header');
    }

    const token = parts[1];
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(token)) {
      throw new InvalidClientError('Invalid base64 encoding in Authorization header');
    }

    const decoded = Buffer.from(token, 'base64').toString('utf8');
    const colonIdx = decoded.indexOf(':');
    if (colonIdx === -1) {
      throw new InvalidClientError('Authorization Basic credentials must contain client_id:client_secret');
    }

    const rawId = decoded.slice(0, colonIdx);
    const rawSecret = decoded.slice(colonIdx + 1);
    if (!rawId) {
      throw new InvalidClientError('Missing client_id in Authorization header');
    }

    if (body.client_secret !== undefined) {
      throw new InvalidRequestError(
        'Client credentials must not be supplied in both Authorization header and request body'
      );
    }

    if (body.client_id !== undefined) {
      if (typeof body.client_id !== 'string') {
        throw new InvalidRequestError('Invalid client_id parameter');
      }
      const decodedId = decodeFormComponentSafe(rawId);
      if (body.client_id !== rawId && body.client_id !== decodedId) {
        throw new InvalidRequestError(
          'client_id in request body does not match Authorization Basic header'
        );
      }
    }

    return {
      clientId: rawId,
      clientSecret: rawSecret,
      usedBasicHeader: true,
    };
  }

  const clientId = body.client_id;
  if (typeof clientId !== 'string' || clientId.length === 0) {
    throw new InvalidRequestError('Missing or invalid client_id');
  }

  let clientSecret: string | undefined;
  if (body.client_secret !== undefined) {
    if (typeof body.client_secret !== 'string') {
      throw new InvalidRequestError('Invalid client_secret parameter');
    }
    clientSecret = body.client_secret;
  }

  return {
    clientId,
    clientSecret,
    usedBasicHeader: false,
  };
}

function assertClientAuthMethodAllowed(
  client: OAuthClientInformationFull,
  usedBasicHeader: boolean,
  clientSecretProvided: boolean,
  isStatic: boolean
): void {
  if (isStatic) {
    return;
  }
  const method = client.token_endpoint_auth_method ?? 'client_secret_post';
  if (method === 'none') {
    if (usedBasicHeader || clientSecretProvided) {
      throw new InvalidClientError('Public client must not present client credentials');
    }
  } else if (method === 'client_secret_basic' && !usedBasicHeader) {
    throw new InvalidClientError('Client must authenticate using HTTP Basic (client_secret_basic)');
  } else if (method === 'client_secret_post' && usedBasicHeader) {
    throw new InvalidClientError(
      'Client must authenticate using POST body credentials (client_secret_post)'
    );
  }
}

async function authenticateRequestClient(
  req: Request,
  provider: OAuthRouterOptions['provider']
): Promise<{ client: OAuthClientInformationFull; usedBasicHeader: boolean }> {
  const creds = parseClientAuthCredentials(req);
  const secretProvided = creds.clientSecret !== undefined && creds.clientSecret.length > 0;

  try {
    const client = await provider.authenticateClient(creds.clientId, creds.clientSecret);
    assertClientAuthMethodAllowed(
      client,
      creds.usedBasicHeader,
      secretProvided,
      provider.store.isStaticClient(client.client_id)
    );
    return { client, usedBasicHeader: creds.usedBasicHeader };
  } catch (err) {
    if (creds.usedBasicHeader && err instanceof InvalidClientError) {
      const decodedId = decodeFormComponentSafe(creds.clientId) ?? creds.clientId;
      const decodedSecret =
        creds.clientSecret !== undefined
          ? decodeFormComponentSafe(creds.clientSecret)
          : undefined;

      if (decodedId !== creds.clientId || (decodedSecret !== undefined && decodedSecret !== creds.clientSecret)) {
        try {
          const client = await provider.authenticateClient(decodedId, decodedSecret ?? creds.clientSecret);
          assertClientAuthMethodAllowed(
            client,
            true,
            secretProvided,
            provider.store.isStaticClient(client.client_id)
          );
          return { client, usedBasicHeader: true };
        } catch {
          // Fall through and throw the original InvalidClientError
        }
      }
    }
    throw err;
  }
}

function sendClientAuthError(res: Response, err: unknown, usedBasicHeader: boolean): void {
  if (err instanceof InvalidClientError && usedBasicHeader) {
    res.setHeader('WWW-Authenticate', 'Basic realm="agy-mcp"');
    res.status(401).json(err.toResponseObject());
    return;
  }
  handleOAuthRouteError(
    res,
    err,
    '',
    'Unexpected error during OAuth client authentication'
  );
}

const AuthorizeClientSchema = z.object({
  client_id: z.string().min(1),
  redirect_uri: z.string().optional(),
});

const AuthorizeRequestSchema = z.object({
  response_type: z.string().min(1),
  code_challenge: z.string().regex(CODE_CHALLENGE_PATTERN, 'Invalid code_challenge format'),
  code_challenge_method: z.string().min(1),
  scope: z.string().optional(),
  state: z.string().optional(),
  resource: z.string().optional(),
});

const AuthorizePostBodySchema = z.object({
  csrf_token: z.string().min(1),
  decision: z.enum(['approve', 'deny']).optional(),
  approval_secret: z.string().optional(),
  client_id: z.string().optional(),
  redirect_uri: z.string().optional(),
  code_challenge: z.string().optional(),
  state: z.string().optional(),
  scope: z.string().optional(),
  resource: z.string().optional(),
  client_label: z.string().max(80).optional(),
  access_role: z.enum(['admin', 'restricted', '']).optional(),
  allowed_folders: z.string().max(2000).optional(),
  assigned_account: z.string().max(48).optional(),
  allowed_accounts: z.string().max(400).optional(),
});

const TokenGrantBaseSchema = z.object({
  grant_type: z.string().min(1),
});

const AuthorizationCodeTokenSchema = z.object({
  code: z.string().min(1),
  code_verifier: z.string().min(1),
  redirect_uri: z.string().optional(),
  resource: z.string().optional(),
});

const RefreshTokenGrantSchema = z.object({
  refresh_token: z.string().min(1),
  scope: z.string().optional(),
  resource: z.string().optional(),
});

function verifySameOriginIfPresent(
  req: Request,
  expectedBaseUrl: string,
  config?: TrustedProxyHostConfig
): boolean {
  const originHeader = req.get('origin')?.trim();
  const secFetchSite = firstHeaderValue(req.get('sec-fetch-site'))?.toLowerCase();

  if (!originHeader) {
    return secFetchSite !== 'cross-site';
  }

  // Some browsers, sandboxed popups, and webviews serialize Origin as "null" on form POST.
  // Allow opaque Origin: null unless Sec-Fetch-Site explicitly signals cross-site; csrf_token
  // and approval_secret still strictly guard the POST handler.
  if (originHeader.toLowerCase() === 'null') {
    if (secFetchSite === 'cross-site') {
      log.warn('Rejected cross-site null-origin OAuth authorize submission', {
        secFetchSite,
        expectedBaseUrl,
      });
      return false;
    }
    return true;
  }

  try {
    const requestOrigin = new URL(originHeader).origin;
    const expectedOrigin = new URL(expectedBaseUrl).origin;
    if (requestOrigin === expectedOrigin) {
      return true;
    }

    const forwardedHost = firstHeaderValue(req.get('x-forwarded-host'));
    const rawHost =
      forwardedHost && isTrustedProxyRequest(req, config)
        ? forwardedHost
        : firstHeaderValue(req.get('host'));
    const hostname = rawHost ? extractHostnameFromHostHeader(rawHost) : undefined;
    if (rawHost && hostname && isAllowedHostOrTunnel(hostname, config)) {
      const proto = resolveForwardedScheme(req);
      if (proto && requestOrigin === new URL(`${proto}://${rawHost}`).origin) {
        return true;
      }
      // If behind an HTTPS tunnel whose forwarded proto header was stripped on POST, allow
      // matching HTTPS origin for an allowlisted/tunnel Host when Sec-Fetch-Site is not cross-site.
      if (secFetchSite !== 'cross-site' && requestOrigin === new URL(`https://${rawHost}`).origin) {
        return true;
      }
    }

    log.warn('Rejected cross-origin OAuth authorize submission', {
      origin: originHeader,
      secFetchSite,
      host: firstHeaderValue(req.get('host')),
      forwardedHost: firstHeaderValue(req.get('x-forwarded-host')),
      forwardedProto: firstHeaderValue(req.get('x-forwarded-proto')),
      expectedBaseUrl,
    });
    return false;
  } catch {
    log.warn('Rejected malformed Origin header on OAuth authorize submission', {
      origin: originHeader,
      secFetchSite,
      expectedBaseUrl,
    });
    return false;
  }
}

export function createOAuthRouter(options: OAuthRouterOptions): Router {
  const { provider } = options;
  const config = options.config ?? { publicBaseUrl: provider.publicBaseUrl };
  const scopesSupported = options.scopesSupported ?? provider.scopesSupported;
  const resourceName = options.resourceName ?? 'AGY MCP Server';
  const router = express.Router();

  const applyRateLimit =
    options.rateLimit === false
      ? undefined
      : createSimpleRateLimiter(
          options.rateLimit?.windowMs ?? 60_000,
          options.rateLimit?.maxRequests ?? 120,
          config
        );

  const applyAuthorizePostRateLimit =
    options.rateLimit === false
      ? undefined
      : createSimpleRateLimiter(60_000, 20, config);

  const APPROVAL_COOLDOWN_MS = 15 * 60_000;
  const failedApprovalBuckets = new Map<string, { count: number; resetAt: number }>();
  const recordFailedApprovalAttempt = (
    req: Request
  ): { cooldownHit: boolean; retryAfterSeconds: number } => {
    const key = resolveClientIpKey(req, config);
    const now = Date.now();
    const existing = failedApprovalBuckets.get(key);
    if (!existing || existing.resetAt <= now) {
      const resetAt = now + APPROVAL_COOLDOWN_MS;
      failedApprovalBuckets.set(key, { count: 1, resetAt });
      return {
        cooldownHit: false,
        retryAfterSeconds: Math.max(1, Math.ceil((resetAt - now) / 1000)),
      };
    }
    existing.count += 1;
    return {
      cooldownHit: existing.count > 10,
      retryAfterSeconds: Math.max(1, Math.ceil((existing.resetAt - now) / 1000)),
    };
  };
  const getApprovalCooldownRemainingSeconds = (req: Request): number => {
    if (options.rateLimit === false) {
      return 0;
    }
    const key = resolveClientIpKey(req, config);
    const existing = failedApprovalBuckets.get(key);
    const now = Date.now();
    if (!existing || existing.resetAt <= now || existing.count <= 10) {
      return 0;
    }
    return Math.max(1, Math.ceil((existing.resetAt - now) / 1000));
  };

  const emitOAuthAudit = async (entry: {
    action: string;
    status: 'ok' | 'blocked' | 'error';
    clientId?: string;
    summary?: Record<string, unknown>;
  }): Promise<void> => {
    if (!config.auditLogDir) {
      return;
    }
    try {
      await appendAuditEntry(config.auditLogDir, {
        tool: 'oauth_router',
        category: 'oauth',
        action: entry.action,
        status: entry.status,
        durationMs: 0,
        ...(entry.clientId ? { clientId: entry.clientId } : {}),
        ...(entry.summary ? { summary: entry.summary } : {}),
      });
    } catch (auditErr) {
      log.warn('Failed to append OAuth audit entry', { action: entry.action, err: auditErr });
    }
  };

  const authServerMetadataHandler: RequestHandler = (req, res) => {
    const baseUrl = resolvePublicBaseUrl(req, config);
    const metadata: OAuthMetadata = {
      issuer: baseUrl,
      authorization_endpoint: `${baseUrl}/oauth/authorize`,
      token_endpoint: `${baseUrl}/oauth/token`,
      registration_endpoint: `${baseUrl}/oauth/register`,
      revocation_endpoint: `${baseUrl}/oauth/revoke`,
      scopes_supported: [...scopesSupported],
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: [...SUPPORTED_CLIENT_AUTH_METHODS],
      revocation_endpoint_auth_methods_supported: [...SUPPORTED_CLIENT_AUTH_METHODS],
    };
    res.status(200).json(metadata);
  };

  const protectedResourceMetadataHandler: RequestHandler = (req, res) => {
    const baseUrl = resolvePublicBaseUrl(req, config);
    const metadata: OAuthProtectedResourceMetadata = {
      resource: `${baseUrl}/mcp`,
      authorization_servers: [baseUrl],
      bearer_methods_supported: ['header'],
      scopes_supported: [...scopesSupported],
      resource_name: resourceName,
    };
    res.status(200).json(metadata);
  };

  router.all(
    '/.well-known/oauth-authorization-server',
    createCorsAndMethodGuard(['GET']),
    authServerMetadataHandler
  );

  router.all(
    '/.well-known/oauth-protected-resource',
    createCorsAndMethodGuard(['GET']),
    protectedResourceMetadataHandler
  );

  router.all(
    '/.well-known/oauth-protected-resource/mcp',
    createCorsAndMethodGuard(['GET']),
    protectedResourceMetadataHandler
  );

  const registerRouter = express.Router();
  registerRouter.use(createCorsAndMethodGuard(['POST']));
  if (applyRateLimit) {
    registerRouter.use(applyRateLimit);
  }
  registerRouter.use(express.json({ limit: '64kb' }));
  registerRouter.use(jsonBodySyntaxErrorHandler);
  registerRouter.post('/', async (req, res) => {
    setNoStoreHeaders(res);
    if (config.allowDcr === false) {
      await emitOAuthAudit({
        action: 'register_dynamic_client',
        status: 'blocked',
        summary: { reason: 'dcr_disabled' },
      });
      res.status(403).json({
        error: 'access_denied',
        error_description: 'Dynamic client registration is disabled on this server',
      });
      return;
    }
    if (config.dcrAccessToken) {
      const authHeader = req.headers.authorization;
      const bearerMatch = authHeader ? /^Bearer\s+(\S+)$/i.exec(authHeader.trim()) : null;
      const providedToken = bearerMatch?.[1] ?? '';
      if (!providedToken || !timingSafeEqualText(providedToken, config.dcrAccessToken)) {
        await emitOAuthAudit({
          action: 'register_dynamic_client',
          status: 'blocked',
          summary: { reason: 'invalid_initial_access_token' },
        });
        res.status(401).json(
          new InvalidTokenError('Valid initial access token required for client registration').toResponseObject()
        );
        return;
      }
    }
    try {
      const client = await provider.registerDynamicClient(req.body);
      await emitOAuthAudit({
        action: 'register_dynamic_client',
        status: 'ok',
        clientId: client.client_id,
        summary: {
          authMethod: client.token_endpoint_auth_method,
          redirectUris: client.redirect_uris,
        },
      });
      res.status(201).json(client);
    } catch (err) {
      if (err instanceof ClientRegistrationLimitError) {
        await emitOAuthAudit({
          action: 'register_dynamic_client',
          status: 'blocked',
          summary: { reason: 'client_quota_exceeded', message: err.message },
        });
        res.setHeader('Retry-After', '60');
        res.status(429).json({
          error: 'too_many_requests',
          error_description: err.message,
        });
        return;
      }
      if (err instanceof OAuthError) {
        await emitOAuthAudit({
          action: 'register_dynamic_client',
          status: 'blocked',
          summary: { error: err.errorCode, message: err.message },
        });
      }
      handleOAuthRouteError(
        res,
        err,
        'Rejected dynamic client registration',
        'Dynamic client registration failed unexpectedly'
      );
    }
  });
  router.use('/oauth/register', registerRouter);

  const authorizeRouter = express.Router();
  authorizeRouter.use((req, res, next) => {
    setNoStoreHeaders(res);
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'same-origin');
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"
    );
    if (req.method !== 'GET' && req.method !== 'POST') {
      res.setHeader('Allow', 'GET, POST');
      res.status(405).json(new MethodNotAllowedError(`HTTP method ${req.method} is not allowed`).toResponseObject());
      return;
    }
    next();
  });
  if (applyRateLimit) {
    authorizeRouter.use(applyRateLimit);
  }
  authorizeRouter.use(express.urlencoded({ extended: false, limit: '32kb' }));

  authorizeRouter.get('/', async (req, res) => {
    await provider.initialize();
    const baseUrl = resolvePublicBaseUrl(req, config);

    let client: OAuthClientInformationFull;
    let redirectUri: string;
    let redirectUriExplicit = true;

    try {
      const parsedClient = AuthorizeClientSchema.safeParse(req.query);
      if (!parsedClient.success) {
        throw new InvalidRequestError('Missing or invalid client_id or redirect_uri parameter');
      }

      const foundClient = await provider.clientsStore.getClient(parsedClient.data.client_id);
      if (!foundClient) {
        throw new InvalidClientError('Unknown client_id');
      }
      client = foundClient;

      if (parsedClient.data.redirect_uri !== undefined) {
        const requestedRedirect = parsedClient.data.redirect_uri;
        const allowed = await provider.isRedirectUriAllowed(client.client_id, requestedRedirect);
        if (!allowed) {
          throw new InvalidRequestError('Unregistered or disallowed redirect_uri');
        }
        redirectUri = requestedRedirect;
        redirectUriExplicit = true;
      } else if (
        !provider.store.isStaticClient(client.client_id) &&
        client.redirect_uris.length === 1 &&
        isValidRedirectUri(client.redirect_uris[0])
      ) {
        redirectUri = client.redirect_uris[0];
        redirectUriExplicit = false;
      } else {
        throw new InvalidRequestError('redirect_uri parameter is required');
      }
    } catch (err) {
      if (acceptsHtml(req)) {
        if (err instanceof OAuthError) {
          log.warn('Rejected OAuth authorization request', {
            error: err.errorCode,
            message: err.message,
          });
          const status = err instanceof ServerError ? 500 : 400;
          if (err instanceof InvalidClientError) {
            res
              .status(status)
              .type('html')
              .send(
                renderConsentErrorPage(
                  'Unknown MCP Client',
                  'The requesting client ID is not registered with this AGY MCP server.',
                  {
                    errorCode: err.errorCode,
                    recoverySteps: [
                      'Remove and re-add the server in your MCP client so it registers a fresh client ID.',
                      'If you use a static client, verify OAUTH_STATIC_CLIENT_ID in your server .env file.',
                      'Start the OAuth sign-in flow again from your MCP client.',
                    ],
                  }
                )
              );
            return;
          }
          res
            .status(status)
            .type('html')
            .send(
              renderConsentErrorPage('Invalid Authorization Request', err.message, {
                errorCode: err.errorCode,
                recoverySteps: [
                  'Start the OAuth authorization flow directly from your MCP client instead of opening a copied or edited URL.',
                  'Verify that your client callback URL matches its registered HTTPS or localhost redirect URI.',
                  'If the issue persists, reconnect the server in your MCP client to re-register.',
                ],
              })
            );
          return;
        }
        log.error('Pre-redirect authorization error', { err });
        res
          .status(500)
          .type('html')
          .send(
            renderConsentErrorPage(
              'Authorization Request Failed',
              'An unexpected server error occurred while validating this authorization request.',
              {
                errorCode: 'server_error',
                recoverySteps: [
                  'Check the AGY MCP server logs for details about the error.',
                  'Return to your MCP client and restart the OAuth authorization flow.',
                ],
              }
            )
          );
        return;
      }
      handleOAuthRouteError(
        res,
        err,
        'Rejected OAuth authorization request',
        'Pre-redirect authorization error'
      );
      return;
    }

    const rawState = typeof req.query.state === 'string' ? req.query.state : undefined;

    try {
      if (req.query.state !== undefined && typeof req.query.state !== 'string') {
        throw new InvalidRequestError('Duplicate state parameter is not allowed');
      }

      const rawResponseType = req.query.response_type;
      if (typeof rawResponseType === 'string' && rawResponseType !== 'code') {
        throw new UnsupportedResponseTypeError('Only response_type=code is supported');
      }

      if (
        req.query.code_challenge_method !== undefined &&
        req.query.code_challenge_method !== 'S256'
      ) {
        throw new InvalidRequestError('Only code_challenge_method=S256 is supported');
      }

      const parsedParams = AuthorizeRequestSchema.safeParse(req.query);
      if (!parsedParams.success) {
        throw new InvalidRequestError('Invalid authorization request parameters');
      }

      let normalizedResource: string | undefined;
      if (parsedParams.data.resource !== undefined) {
        if (!provider.isAcceptableResource(parsedParams.data.resource, baseUrl)) {
          throw new InvalidTargetError('Requested resource is not valid for this server');
        }
        normalizedResource = comparableResource(parsedParams.data.resource);
      }

      const scopes = normalizeScopes(parsedParams.data.scope);
      const supportedSet = new Set(scopesSupported);
      if (scopes.some((scopeName) => !supportedSet.has(scopeName))) {
        throw new InvalidScopeError(
          `Requested scope is not supported. Supported scopes: ${scopesSupported.join(' ')}`
        );
      }
      const session = provider.createConsentSession({
        client,
        redirectUri,
        redirectUriExplicit,
        codeChallenge: parsedParams.data.code_challenge,
        scopes,
        state: parsedParams.data.state,
        resource: normalizedResource,
      });

      res.status(200).type('html').send(renderConsentPage({ session }));
    } catch (err) {
      const oauthErr = err instanceof OAuthError ? err : new ServerError('Internal Server Error');
      res.redirect(302, createErrorRedirectUrl(redirectUri, oauthErr, rawState));
    }
  });

  authorizeRouter.post('/', ...(applyAuthorizePostRateLimit ? [applyAuthorizePostRateLimit] : []), async (req, res) => {
    await provider.initialize();
    const baseUrl = resolvePublicBaseUrl(req, config);

    if (!verifySameOriginIfPresent(req, baseUrl, config)) {
      res
        .status(403)
        .type('html')
        .send(
          renderConsentErrorPage(
            'Cross-Origin Request Blocked',
            'Cross-origin authorization submission was rejected for security.',
            {
              errorCode: 'cross_origin_rejected',
              recoverySteps: [
                'Open the authorization link directly in your browser rather than submitting from another site.',
                'Return to your MCP client and start a fresh OAuth authorization flow.',
              ],
            }
          )
        );
      return;
    }
    const cooldownRemainingSeconds = getApprovalCooldownRemainingSeconds(req);
    if (cooldownRemainingSeconds > 0) {
      res.setHeader('Retry-After', String(cooldownRemainingSeconds));
      res
        .status(429)
        .type('html')
        .send(
          renderConsentErrorPage(
            'Too Many Approval Attempts',
            'Too many invalid approval passphrase attempts from this address. Approval is temporarily paused.',
            {
              retryAfterSeconds: cooldownRemainingSeconds,
              errorCode: 'too_many_requests',
              recoverySteps: [
                'Wait until the cooldown finishes before trying again.',
                'Verify your approval passphrase in your server .env file or data/oauth-approval-secret.txt.',
                'Restart the OAuth authorization flow from your MCP client.',
              ],
            }
          )
        );
      return;
    }

    const parsedBody = AuthorizePostBodySchema.safeParse(req.body ?? {});
    if (!parsedBody.success) {
      res
        .status(400)
        .type('html')
        .send(
          renderConsentErrorPage(
            'Invalid Authorization Form',
            'The submitted authorization form is missing required fields or contains invalid values.',
            {
              errorCode: 'invalid_request',
              recoverySteps: [
                'Return to your MCP client and start a fresh OAuth authorization request.',
                'Submit the consent form again without altering hidden fields.',
              ],
            }
          )
        );
      return;
    }

    const body = parsedBody.data;
    const existingSession = provider.getConsentSession(body.csrf_token);
    if (!existingSession) {
      res
        .status(403)
        .type('html')
        .send(
          renderConsentErrorPage(
            'Authorization Session Expired',
            'This authorization session has expired (sessions last 10 minutes) or was already used.',
            {
              errorCode: 'session_expired',
              recoverySteps: [
                'Close this tab and return to your MCP client.',
                'Restart the sign-in or connection flow to open a fresh authorization page.',
              ],
            }
          )
        );
      return;
    }

    if (body.decision === 'deny') {
      const denied = provider.denyConsentSession(body.csrf_token);
      if (!denied) {
        res
          .status(403)
          .type('html')
          .send(
            renderConsentErrorPage(
              'Authorization Session Expired',
              'This authorization session is no longer valid or was already completed.',
              {
                errorCode: 'session_expired',
                recoverySteps: [
                  'No access was granted to the requesting client.',
                  'If you still want to connect, restart the OAuth flow from your MCP client.',
                ],
              }
            )
          );
        return;
      }
      const err = new AccessDeniedError('Authorization request was denied by the owner');
      res.redirect(302, createErrorRedirectUrl(denied.redirectUri, err, denied.state));
      return;
    }

    try {
      const approved = await provider.approveConsentSession({
        csrfToken: body.csrf_token,
        approvalSecret: body.approval_secret ?? '',
        clientId: body.client_id,
        redirectUri: body.redirect_uri,
        codeChallenge: body.code_challenge,
        state: body.state,
        scope: body.scope,
        resource: body.resource,
      });

      const hasPolicyInput = Boolean(
        (body.access_role && body.access_role.length > 0) ||
          (body.allowed_folders && body.allowed_folders.trim().length > 0) ||
          (body.client_label && body.client_label.trim().length > 0) ||
          (body.assigned_account && body.assigned_account.trim().length > 0) ||
          (body.allowed_accounts && body.allowed_accounts.trim().length > 0)
      );
      if (hasPolicyInput && config?.dataDir) {
        const folders = parseFoldersInputString(body.allowed_folders);
        const accounts = parseAccountsInputString(body.allowed_accounts);
        const role = body.access_role === 'admin' ? 'admin' : 'restricted';
        const effectiveClientId = body.client_id ?? existingSession.clientId;
        await upsertClientAccessRule({
          config: {
            dataDir: config.dataDir,
            osBlockedPaths: config.osBlockedPaths ?? [],
          },
          clientId: effectiveClientId,
          role,
          ...(body.client_label?.trim() ? { label: body.client_label.trim() } : {}),
          ...(body.allowed_folders !== undefined ? { allowedFolders: folders } : {}),
          ...(body.allowed_accounts !== undefined ? { allowedAccounts: accounts } : {}),
          ...(body.assigned_account?.trim()
            ? { assignedAccount: body.assigned_account.trim() }
            : {}),
        });
        if (config.auditLogDir) {
          try {
            await appendAuditEntry(config.auditLogDir, {
              tool: 'oauth_authorize',
              category: 'access',
              action: 'approve_client_policy',
              status: 'ok',
              durationMs: 0,
              clientId: effectiveClientId,
              ...(body.client_label?.trim() ? { clientLabel: body.client_label.trim() } : {}),
              clientRole: role,
              summary: {
                allowedFolders: folders,
                allowedAccounts: accounts.length > 0 ? accounts : undefined,
                assignedAccount: body.assigned_account?.trim() || undefined,
              },
            });
            await appendExchangeEntry(config.auditLogDir, {
              direction: 'access_control',
              status: 'ok',
              clientId: effectiveClientId,
              ...(body.client_label?.trim() ? { clientLabel: body.client_label.trim() } : {}),
              clientRole: role,
              tool: 'oauth_authorize',
              action: 'grant_oauth_policy',
              metadata: {
                allowedFolders: folders,
                allowedAccounts: accounts.length > 0 ? accounts : undefined,
                assignedAccount: body.assigned_account?.trim() || undefined,
              },
            });
          } catch (auditErr) {
            log.warn('Failed to write OAuth policy audit entry', { err: auditErr });
            if (config.auditFailClosed) {
              res
                .status(503)
                .type('html')
                .send(
                  renderConsentErrorPage(
                    'Security Audit Log Unavailable',
                    'Unable to record the required security audit log entry, so authorization was blocked.',
                    {
                      errorCode: 'audit_unavailable',
                      recoverySteps: [
                        'Check that the server audit log directory exists and is writable.',
                        'Inspect the AGY MCP server logs for disk or permission errors.',
                        'Restart authorization from your MCP client once the server issue is resolved.',
                      ],
                    }
                  )
                );
              return;
            }
          }
        }
      }

      const callbackUrl = new URL(approved.redirectUri);
      callbackUrl.searchParams.set('code', approved.code);
      if (approved.state !== undefined) {
        callbackUrl.searchParams.set('state', approved.state);
      }
      res.redirect(302, callbackUrl.href);
    } catch (err) {
      if (err instanceof ApprovalSecretError) {
        if (err.code === 'approval_secret_not_configured') {
          res
            .status(503)
            .type('html')
            .send(
              renderConsentErrorPage(
                'Server Approval Passphrase Not Configured',
                'The server does not have an approval passphrase configured and cannot approve clients.',
                {
                  errorCode: err.code,
                  recoverySteps: [
                    'Set OAUTH_APPROVAL_SECRET in your server .env file (or remove any empty override so the server generates data/oauth-approval-secret.txt).',
                    'Restart the AGY MCP server.',
                    'Start the OAuth authorization flow again from your MCP client.',
                  ],
                }
              )
            );
          return;
        }
        const failedAttempts = (existingSession.failedAttempts ?? 0) + 1;
        const { cooldownHit, retryAfterSeconds } = recordFailedApprovalAttempt(req);
        await emitOAuthAudit({
          action: 'approval_secret_failed',
          status: 'blocked',
          clientId: existingSession.clientId,
          summary: { failedAttempts, cooldownHit },
        });
        if (failedAttempts >= MAX_APPROVAL_FAILURES || (options.rateLimit !== false && cooldownHit)) {
          res.setHeader('Retry-After', String(retryAfterSeconds));
          res
            .status(429)
            .type('html')
            .send(
              renderConsentErrorPage(
                'Too Many Failed Passphrase Attempts',
                'Maximum invalid approval passphrase attempts exceeded for this session.',
                {
                  retryAfterSeconds,
                  errorCode: 'too_many_requests',
                  recoverySteps: [
                    'Verify your approval passphrase in your server .env file or data/oauth-approval-secret.txt.',
                    'Wait until the cooldown expires, then restart the OAuth authorization flow from your MCP client.',
                  ],
                }
              )
            );
          return;
        }
        const retryClient = await provider.clientsStore.getClient(existingSession.clientId);
        if (retryClient) {
          const retrySession = provider.createConsentSession({
            client: retryClient,
            redirectUri: existingSession.redirectUri,
            redirectUriExplicit: existingSession.redirectUriExplicit,
            codeChallenge: existingSession.codeChallenge,
            scopes: existingSession.scopes,
            state: existingSession.state,
            resource: existingSession.resource,
            failedAttempts,
          });
          res
            .status(403)
            .type('html')
            .send(
              renderConsentPage({
                session: retrySession,
                errorMessage: 'Invalid approval passphrase. Authorization was not granted.',
              })
            );
          return;
        }
        res
          .status(403)
          .type('html')
          .send(
            renderConsentErrorPage(
              'Authorization Denied',
              'The approval passphrase was incorrect and the client registration is no longer available.',
              {
                errorCode: err.code,
                recoverySteps: [
                  'Verify your approval passphrase in your server .env file or data/oauth-approval-secret.txt.',
                  'Reconnect from your MCP client to re-register and start a new authorization flow.',
                ],
              }
            )
          );
        return;
      }

      if (err instanceof ConsentSessionError) {
        res
          .status(err.status)
          .type('html')
          .send(
            renderConsentErrorPage('Authorization Session Mismatch', err.message, {
              errorCode: 'consent_session_error',
              recoverySteps: [
                'Close any stale authorization tabs and return to your MCP client.',
                'Start a fresh OAuth authorization flow and submit the newly opened consent page.',
              ],
            })
          );
        return;
      }

      log.error('Unexpected error during POST /oauth/authorize', { err });
      res
        .status(500)
        .type('html')
        .send(
          renderConsentErrorPage(
            'Unexpected Server Error',
            'An unexpected error occurred while processing your authorization request.',
            {
              errorCode: 'server_error',
              recoverySteps: [
                'Check the AGY MCP server logs for details about the error.',
                'Return to your MCP client and retry the authorization flow.',
              ],
            }
          )
        );
    }
  });
  router.use('/oauth/authorize', authorizeRouter);

  const tokenRouter = express.Router();
  tokenRouter.use(createCorsAndMethodGuard(['POST']));
  if (applyRateLimit) {
    tokenRouter.use(applyRateLimit);
  }
  tokenRouter.use(express.urlencoded({ extended: false, limit: '32kb' }));
  tokenRouter.use(express.json({ limit: '32kb' }));
  tokenRouter.use(jsonBodySyntaxErrorHandler);

  tokenRouter.post('/', async (req, res) => {
    setNoStoreHeaders(res);
    const baseUrl = resolvePublicBaseUrl(req, config);
    let usedBasicHeader = false;

    let client: OAuthClientInformationFull;
    try {
      const authResult = await authenticateRequestClient(req, provider);
      client = authResult.client;
      usedBasicHeader = authResult.usedBasicHeader;
    } catch (err) {
      const bodyKeys =
        req.body && typeof req.body === 'object' ? Object.keys(req.body as Record<string, unknown>) : [];
      log.warn('OAuth /oauth/token client authentication failed', {
        usedBasicHeader: Boolean(req.headers.authorization),
        bodyKeys,
        error: err instanceof OAuthError ? err.errorCode : 'unexpected_error',
        message: err instanceof Error ? err.message : String(err),
      });
      sendClientAuthError(res, err, Boolean(req.headers.authorization));
      return;
    }

    try {
      const baseGrant = TokenGrantBaseSchema.safeParse(req.body ?? {});
      if (!baseGrant.success) {
        throw new InvalidRequestError('Missing or invalid grant_type');
      }

      const { grant_type } = baseGrant.data;

      if (grant_type === 'authorization_code') {
        const parsedGrant = AuthorizationCodeTokenSchema.safeParse(req.body);
        if (!parsedGrant.success) {
          throw new InvalidRequestError('Missing required parameters for authorization_code grant');
        }
        const { code, code_verifier, redirect_uri, resource } = parsedGrant.data;
        let resourceUrl: URL | undefined;
        if (resource !== undefined) {
          try {
            resourceUrl = new URL(resource);
          } catch {
            throw new InvalidTargetError('Malformed resource parameter');
          }
        }

        const tokens = await provider.exchangeAuthorizationCode(
          client,
          code,
          code_verifier,
          redirect_uri,
          resourceUrl,
          baseUrl
        );
        res.status(200).json(tokens);
        return;
      }

      if (grant_type === 'refresh_token') {
        const parsedRefresh = RefreshTokenGrantSchema.safeParse(req.body);
        if (!parsedRefresh.success) {
          throw new InvalidRequestError('Missing required parameters for refresh_token grant');
        }
        const { refresh_token, scope, resource } = parsedRefresh.data;
        let resourceUrl: URL | undefined;
        if (resource !== undefined) {
          try {
            resourceUrl = new URL(resource);
          } catch {
            throw new InvalidTargetError('Malformed resource parameter');
          }
        }

        const scopes = scope !== undefined ? normalizeScopes(scope) : undefined;
        const tokens = await provider.exchangeRefreshToken(
          client,
          refresh_token,
          scopes,
          resourceUrl,
          baseUrl
        );
        res.status(200).json(tokens);
        return;
      }

      throw new UnsupportedGrantTypeError(`Unsupported grant_type: ${grant_type}`);
    } catch (err) {
      if (err instanceof InvalidGrantError || err instanceof OAuthError) {
        const bodyKeys =
          req.body && typeof req.body === 'object' ? Object.keys(req.body as Record<string, unknown>) : [];
        await emitOAuthAudit({
          action: 'oauth_token_rejected',
          status: 'blocked',
          clientId: client.client_id,
          summary: { error: err.errorCode, message: err.message },
        });
        if (err instanceof InvalidClientError) {
          sendClientAuthError(res, err, usedBasicHeader);
          return;
        }
        handleOAuthRouteError(
          res,
          err,
          'OAuth /oauth/token grant rejected',
          'Unexpected error on /oauth/token',
          { clientId: client.client_id, usedBasicHeader, bodyKeys }
        );
        return;
      }
      handleOAuthRouteError(res, err, '', 'Unexpected error on /oauth/token');
    }
  });
  router.use('/oauth/token', tokenRouter);

  const revokeRouter = express.Router();
  revokeRouter.use(createCorsAndMethodGuard(['POST']));
  if (applyRateLimit) {
    revokeRouter.use(applyRateLimit);
  }
  revokeRouter.use(express.urlencoded({ extended: false, limit: '32kb' }));
  revokeRouter.use(express.json({ limit: '32kb' }));
  revokeRouter.use(jsonBodySyntaxErrorHandler);

  revokeRouter.post('/', async (req, res) => {
    setNoStoreHeaders(res);

    let client: OAuthClientInformationFull;
    try {
      const authResult = await authenticateRequestClient(req, provider);
      client = authResult.client;
    } catch (err) {
      sendClientAuthError(res, err, Boolean(req.headers.authorization));
      return;
    }

    try {
      const parsed = OAuthTokenRevocationRequestSchema.safeParse(req.body ?? {});
      if (!parsed.success || parsed.data.token.length === 0) {
        throw new InvalidRequestError('Missing or invalid token parameter');
      }

      if (provider.revokeToken) {
        await provider.revokeToken(client, parsed.data);
      }
      await emitOAuthAudit({
        action: 'revoke_token',
        status: 'ok',
        clientId: client.client_id,
        summary: { tokenTypeHint: parsed.data.token_type_hint },
      });
      res.status(200).json({});
    } catch (err) {
      handleOAuthRouteError(
        res,
        err,
        'Rejected OAuth token revocation',
        'Unexpected error on /oauth/revoke'
      );
    }
  });
  router.use('/oauth/revoke', revokeRouter);

  return router;
}

/**
 * Express middleware enforcing OAuth 2.1 Bearer authentication for MCP endpoints.
 * Emits RFC 9728 WWW-Authenticate resource_metadata challenge on 401/403 and attaches `req.auth`.
 */
export function requireMcpAuth(options: RequireMcpAuthOptions): RequestHandler {
  const { verifier, requiredScopes = [] } = options;
  const fallbackBaseUrl =
    options.config?.publicBaseUrl ?? options.publicBaseUrl ?? 'http://127.0.0.1:3000';
  const baseConfig: TrustedProxyHostConfig = {
    publicBaseUrl: fallbackBaseUrl,
    allowedTunnelHosts: options.config?.allowedTunnelHosts,
    trustedProxyIps: options.config?.trustedProxyIps,
  };

  return async (req, res, next) => {
    const baseUrl = resolvePublicBaseUrl(req, baseConfig);
    const resourceMetadataUrl = `${baseUrl}/.well-known/oauth-protected-resource/mcp`;

    const buildChallenge = (errorCode: string, description: string): string => {
      let header = `Bearer resource_metadata="${resourceMetadataUrl}", error="${sanitizeHeaderParam(
        errorCode
      )}", error_description="${sanitizeHeaderParam(description)}"`;
      if (requiredScopes.length > 0) {
        header += `, scope="${sanitizeHeaderParam(requiredScopes.join(' '))}"`;
      }
      return header;
    };

    try {
      const authHeader = req.headers.authorization;
      if (!authHeader) {
        throw new InvalidTokenError('Missing Authorization header');
      }

      const match = /^Bearer\s+(\S+)$/i.exec(authHeader.trim());
      if (!match || !match[1]) {
        throw new InvalidTokenError("Invalid Authorization header format, expected 'Bearer <token>'");
      }

      const token = match[1];
      const authInfo = await verifier.verifyAccessToken(token);

      if (typeof authInfo.expiresAt !== 'number' || Number.isNaN(authInfo.expiresAt)) {
        throw new InvalidTokenError('Token has no valid expiration time');
      }
      if (authInfo.expiresAt <= Math.floor(Date.now() / 1000)) {
        throw new InvalidTokenError('Access token has expired');
      }

      if (authInfo.resource !== undefined) {
        const tokenResource = comparableResource(authInfo.resource.href);
        const expectedMcp = comparableResource(`${baseUrl}/mcp`);
        const expectedRoot = comparableResource(baseUrl);
        if (tokenResource !== expectedMcp && tokenResource !== expectedRoot) {
          throw new InvalidTokenError('Token was not issued for this resource');
        }
      }

      if (requiredScopes.length > 0) {
        const hasAllScopes = requiredScopes.every((scope) => authInfo.scopes.includes(scope));
        if (!hasAllScopes) {
          throw new InsufficientScopeError('Insufficient scope');
        }
      }

      req.auth = authInfo;
      next();
    } catch (err) {
      if (err instanceof InvalidTokenError || err instanceof InsufficientScopeError) {
        res.setHeader('WWW-Authenticate', buildChallenge(err.errorCode, err.message));
        res.status(err instanceof InsufficientScopeError ? 403 : 401).json(err.toResponseObject());
        return;
      }
      handleOAuthRouteError(
        res,
        err,
        '',
        'Unexpected error in requireMcpAuth middleware'
      );
    }
  };
}
