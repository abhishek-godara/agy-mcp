import crypto from 'node:crypto';
import path from 'node:path';
import { z } from 'zod';
import {
  InvalidClientError,
  InvalidClientMetadataError,
  InvalidGrantError,
  InvalidRequestError,
  InvalidScopeError,
  InvalidTargetError,
  InvalidTokenError,
} from '@modelcontextprotocol/sdk/server/auth/errors.js';
import type { Response } from 'express';
import type { AppConfig } from '../config.js';
import { atomicWriteFile, restrictPathToCurrentUser } from '../utils/fs-safe.js';
import { createLogger } from '../utils/logger.js';
import {
  OAuthStore,
  isValidRedirectUri,
  sha256Hex,
  timingSafeEqualText,
} from './store.js';
import {
  DEFAULT_SCOPES_SUPPORTED,
  type AuthInfo,
  type AuthorizationParams,
  type OAuthClientInformationFull,
  type OAuthProviderOptions,
  type OAuthRegisteredClientsStore,
  type OAuthServerProvider,
  type OAuthTokenRevocationRequest,
  type OAuthTokenVerifier,
  type OAuthTokens,
  type PendingConsentSession,
  type StoredAccessTokenRecord,
  type StoredAuthCodeRecord,
  type StoredRefreshTokenRecord,
} from './types.js';

const log = createLogger('oauth-provider');

const DEFAULT_ACCESS_TOKEN_TTL_SECONDS = 3600;
const DEFAULT_REFRESH_TOKEN_TTL_SECONDS = 30 * 24 * 60 * 60;
const DEFAULT_AUTH_CODE_TTL_SECONDS = 300;
const DEFAULT_CONSENT_TTL_SECONDS = 600;
const DEFAULT_REFRESH_GRACE_WINDOW_MS = 10_000;
const MAX_PENDING_CONSENTS = 1000;
const MAX_AUTH_CODES = 1000;
export const MAX_APPROVAL_FAILURES = 5;

const PKCE_VERIFIER_PATTERN = /^[A-Za-z0-9._~-]{43,128}$/;

const SafeHttpUrlSchema = z.string().refine(
  (value) => {
    try {
      const parsed = new URL(value);
      return parsed.protocol === 'https:' || parsed.protocol === 'http:';
    } catch {
      return false;
    }
  },
  { message: 'URL must use http: or https: scheme' }
);

const OptionalSafeHttpUrlSchema = z.union([
  SafeHttpUrlSchema,
  z.literal('').transform(() => undefined),
]).optional();

const DynamicClientRegistrationSchema = z
  .object({
    redirect_uris: z
      .array(z.string())
      .min(1, 'redirect_uris must include at least one redirect URI')
      .refine(
        (uris) => uris.every((uri) => isValidRedirectUri(uri)),
        'All redirect_uris must be valid HTTPS URLs or loopback HTTP URLs (localhost/127.0.0.1/[::1]) without fragments or wildcards'
      ),
    token_endpoint_auth_method: z
      .enum(['none', 'client_secret_post', 'client_secret_basic'])
      .optional(),
    grant_types: z
      .array(z.string())
      .optional()
      .refine(
        (grants) =>
          grants === undefined ||
          (grants.length > 0 &&
            grants.every((g) => g === 'authorization_code' || g === 'refresh_token') &&
            grants.includes('authorization_code')),
        'grant_types must only contain supported grant types and include authorization_code'
      ),
    response_types: z
      .array(z.string())
      .optional()
      .refine(
        (types) => types === undefined || (types.length > 0 && types.every((t) => t === 'code')),
        'response_types only supports ["code"]'
      ),
    client_name: z.string().trim().min(1).max(256).optional(),
    client_uri: SafeHttpUrlSchema.optional(),
    logo_uri: OptionalSafeHttpUrlSchema,
    scope: z.string().trim().max(512).optional(),
    contacts: z.array(z.string().trim().min(1).max(256)).max(20).optional(),
    tos_uri: OptionalSafeHttpUrlSchema,
    policy_uri: OptionalSafeHttpUrlSchema,
    jwks_uri: SafeHttpUrlSchema.optional(),
    software_id: z.string().trim().min(1).max(256).optional(),
    software_version: z.string().trim().min(1).max(128).optional(),
  })
  .strip();

export class ApprovalSecretError extends Error {
  readonly status = 403;
  readonly code: 'invalid_approval_secret' | 'approval_secret_not_configured';

  constructor(
    message: string,
    code: 'invalid_approval_secret' | 'approval_secret_not_configured' = 'invalid_approval_secret'
  ) {
    super(message);
    this.name = 'ApprovalSecretError';
    this.code = code;
  }
}

export class ConsentSessionError extends Error {
  readonly status: number;

  constructor(message: string, status = 403) {
    super(message);
    this.name = 'ConsentSessionError';
    this.status = status;
  }
}

export function normalizeScopes(scopeInput?: string | string[]): string[] {
  if (!scopeInput) {
    return [];
  }
  const rawList = Array.isArray(scopeInput) ? scopeInput : scopeInput.split(/\s+/);
  const seen = new Set<string>();
  const normalized: string[] = [];
  for (const item of rawList) {
    const trimmed = item.trim();
    if (trimmed.length > 0 && !seen.has(trimmed)) {
      seen.add(trimmed);
      normalized.push(trimmed);
    }
  }
  return normalized;
}

export function comparableResource(value: string | URL): string {
  const text = typeof value === 'string' ? value : value.href;
  const hashIdx = text.indexOf('#');
  const withoutHash = hashIdx === -1 ? text : text.slice(0, hashIdx);
  return withoutHash.replace(/\/+$/, '');
}

function isAppConfig(input: AppConfig | OAuthProviderOptions): input is AppConfig {
  return 'allowedWorkspaceRoot' in input && 'port' in input;
}

function toProviderOptions(configOrOptions: AppConfig | OAuthProviderOptions): OAuthProviderOptions {
  if (!isAppConfig(configOrOptions)) {
    return configOrOptions;
  }
  return {
    dataDir: configOrOptions.dataDir,
    publicBaseUrl: configOrOptions.publicBaseUrl,
    oauthApprovalSecret: configOrOptions.oauthApprovalSecret,
    isApprovalSecretEphemeral: configOrOptions.isApprovalSecretEphemeral,
    oauthStaticClientId: configOrOptions.oauthStaticClientId,
    oauthStaticClientSecret: configOrOptions.oauthStaticClientSecret,
    staticRedirectUris: configOrOptions.oauthStaticRedirectUris,
    maxDcrClients: configOrOptions.oauthMaxDcrClients,
  };
}

interface GraceCacheEntry {
  tokens: OAuthTokens;
  familyId: string;
  expiresAtMs: number;
}

export class AgyOAuthProvider implements OAuthServerProvider, OAuthTokenVerifier {
  readonly store: OAuthStore;
  readonly publicBaseUrl: string;
  readonly dataDir: string;
  readonly scopesSupported: string[];
  readonly accessTokenTtlSeconds: number;
  readonly refreshTokenTtlSeconds: number;
  readonly authCodeTtlSeconds: number;
  readonly consentTtlSeconds: number;
  readonly refreshGraceWindowMs: number;

  private readonly approvalSecret: string;
  private readonly isApprovalSecretEphemeral: boolean;
  private readonly pendingConsents = new Map<string, PendingConsentSession>();
  private readonly authCodes = new Map<string, StoredAuthCodeRecord>();
  private readonly refreshGraceCache = new Map<string, GraceCacheEntry>();
  private initPromise?: Promise<void>;

  constructor(configOrOptions: AppConfig | OAuthProviderOptions) {
    const opts = toProviderOptions(configOrOptions);
    this.dataDir = path.resolve(opts.dataDir);
    this.publicBaseUrl = opts.publicBaseUrl.replace(/\/+$/, '');
    this.approvalSecret = opts.oauthApprovalSecret;
    this.isApprovalSecretEphemeral = opts.isApprovalSecretEphemeral ?? false;
    this.scopesSupported = opts.scopesSupported ? [...opts.scopesSupported] : [...DEFAULT_SCOPES_SUPPORTED];
    this.accessTokenTtlSeconds = opts.accessTokenTtlSeconds ?? DEFAULT_ACCESS_TOKEN_TTL_SECONDS;
    this.refreshTokenTtlSeconds = opts.refreshTokenTtlSeconds ?? DEFAULT_REFRESH_TOKEN_TTL_SECONDS;
    this.authCodeTtlSeconds = opts.authCodeTtlSeconds ?? DEFAULT_AUTH_CODE_TTL_SECONDS;
    this.consentTtlSeconds = opts.consentTtlSeconds ?? DEFAULT_CONSENT_TTL_SECONDS;
    this.refreshGraceWindowMs = opts.refreshGraceWindowMs ?? DEFAULT_REFRESH_GRACE_WINDOW_MS;

    this.store = new OAuthStore({
      dataDir: this.dataDir,
      storeFilePath: opts.storeFilePath,
      maxDcrClients: opts.maxDcrClients,
      staticClient: opts.oauthStaticClientId
        ? {
            clientId: opts.oauthStaticClientId,
            clientSecret: opts.oauthStaticClientSecret,
            redirectUris: opts.staticRedirectUris,
          }
        : undefined,
    });
  }

  get clientsStore(): OAuthRegisteredClientsStore {
    return this.store;
  }

  async initialize(): Promise<void> {
    if (!this.initPromise) {
      this.initPromise = this.performInitialize();
    }
    return this.initPromise;
  }

  private async performInitialize(): Promise<void> {
    await this.store.initialize();
    await restrictPathToCurrentUser(this.store.storePath);

    if (!this.approvalSecret || this.approvalSecret.trim().length === 0) {
      log.error(
        'OAUTH_APPROVAL_SECRET is empty; OAuth consent approval requests will fail closed until configured'
      );
      return;
    }

    if (this.isApprovalSecretEphemeral) {
      const secretFilePath = path.join(this.dataDir, 'oauth-approval-secret.txt');
      await atomicWriteFile(secretFilePath, `${this.approvalSecret}\n`, 'utf8');
      await restrictPathToCurrentUser(secretFilePath);
      log.warn(
        'OAUTH_APPROVAL_SECRET is not configured; wrote ephemeral startup approval passphrase to local file (set OAUTH_APPROVAL_SECRET in .env for a persistent passphrase)',
        { filePath: secretFilePath }
      );
    }
  }

  async isRedirectUriAllowed(clientId: string, redirectUri: string): Promise<boolean> {
    return this.store.isRedirectUriAllowed(clientId, redirectUri);
  }

  isAcceptableResource(resourceUrl: string, requestBaseUrl?: string): boolean {
    let parsed: URL;
    try {
      parsed = new URL(resourceUrl);
    } catch {
      return false;
    }

    if (parsed.hash || (parsed.protocol !== 'http:' && parsed.protocol !== 'https:')) {
      return false;
    }

    const candidate = comparableResource(parsed.href);
    const candidates = new Set<string>([
      comparableResource(`${this.publicBaseUrl}/mcp`),
      comparableResource(this.publicBaseUrl),
    ]);
    if (requestBaseUrl) {
      const cleanBase = requestBaseUrl.replace(/\/+$/, '');
      candidates.add(comparableResource(`${cleanBase}/mcp`));
      candidates.add(comparableResource(cleanBase));
    }
    return candidates.has(candidate);
  }

  async registerDynamicClient(input: unknown): Promise<OAuthClientInformationFull> {
    await this.initialize();
    const parsed = DynamicClientRegistrationSchema.safeParse(input);
    if (!parsed.success) {
      const details = parsed.error.issues
        .map((issue) => `${issue.path.join('.') || 'client'}: ${issue.message}`)
        .join('; ');
      throw new InvalidClientMetadataError(details);
    }
    return this.store.registerClient(parsed.data);
  }

  async authenticateClient(
    clientId: string,
    clientSecret?: string
  ): Promise<OAuthClientInformationFull> {
    await this.initialize();
    const stored = await this.store.getStoredClient(clientId);
    if (!stored) {
      throw new InvalidClientError('Unknown client_id');
    }

    if (stored.client_secret_hash) {
      if (!clientSecret) {
        throw new InvalidClientError('Client secret is required');
      }
      if (
        stored.client_secret_expires_at &&
        stored.client_secret_expires_at > 0 &&
        stored.client_secret_expires_at < Math.floor(Date.now() / 1000)
      ) {
        throw new InvalidClientError('Client secret has expired');
      }
      const valid = await this.store.verifyClientSecret(clientId, clientSecret);
      if (!valid) {
        throw new InvalidClientError('Invalid client_secret');
      }
    } else if (clientSecret !== undefined && clientSecret.length > 0) {
      throw new InvalidClientError('Public client must not provide a client_secret');
    }

    const publicInfo = await this.store.getClient(clientId);
    if (!publicInfo) {
      throw new InvalidClientError('Unknown client_id');
    }
    return publicInfo;
  }

  private pruneConsentSessions(nowMs: number): void {
    for (const [token, session] of this.pendingConsents.entries()) {
      if (session.expiresAt <= nowMs) {
        this.pendingConsents.delete(token);
      }
    }
    while (this.pendingConsents.size >= MAX_PENDING_CONSENTS) {
      const oldestKey = this.pendingConsents.keys().next().value;
      if (oldestKey === undefined) {
        break;
      }
      this.pendingConsents.delete(oldestKey);
    }
  }

  private pruneAuthCodes(nowMs: number): void {
    for (const [hash, record] of this.authCodes.entries()) {
      const expired = record.expiresAt <= nowMs;
      const staleUsed = record.usedAt !== undefined && nowMs - record.usedAt > this.authCodeTtlSeconds * 1000;
      if (expired || staleUsed) {
        this.authCodes.delete(hash);
      }
    }
    while (this.authCodes.size >= MAX_AUTH_CODES) {
      const oldestKey = this.authCodes.keys().next().value;
      if (oldestKey === undefined) {
        break;
      }
      this.authCodes.delete(oldestKey);
    }
  }

  private pruneGraceCache(nowMs: number): void {
    for (const [hash, entry] of this.refreshGraceCache.entries()) {
      if (entry.expiresAtMs <= nowMs) {
        this.refreshGraceCache.delete(hash);
      }
    }
  }

  createConsentSession(input: {
    client: OAuthClientInformationFull;
    redirectUri: string;
    redirectUriExplicit?: boolean;
    codeChallenge: string;
    scopes: string[];
    state?: string;
    resource?: string;
    failedAttempts?: number;
  }): PendingConsentSession {
    const nowMs = Date.now();
    this.pruneConsentSessions(nowMs);

    const csrfToken = crypto.randomBytes(32).toString('base64url');
    const session: PendingConsentSession = {
      csrfToken,
      clientId: input.client.client_id,
      clientName: input.client.client_name ?? input.client.client_id,
      redirectUri: input.redirectUri,
      redirectUriExplicit: input.redirectUriExplicit ?? true,
      codeChallenge: input.codeChallenge,
      codeChallengeMethod: 'S256',
      scopes: [...input.scopes],
      state: input.state,
      resource: input.resource,
      createdAt: nowMs,
      expiresAt: nowMs + this.consentTtlSeconds * 1000,
      failedAttempts: input.failedAttempts ?? 0,
    };
    this.pendingConsents.set(csrfToken, session);
    return session;
  }

  getConsentSession(csrfToken: string): PendingConsentSession | undefined {
    const session = this.pendingConsents.get(csrfToken);
    if (!session) {
      return undefined;
    }
    if (session.expiresAt <= Date.now()) {
      this.pendingConsents.delete(csrfToken);
      return undefined;
    }
    return session;
  }

  denyConsentSession(csrfToken: string): { redirectUri: string; state?: string } | undefined {
    const session = this.getConsentSession(csrfToken);
    if (!session) {
      return undefined;
    }
    this.pendingConsents.delete(csrfToken);
    return {
      redirectUri: session.redirectUri,
      state: session.state,
    };
  }

  async approveConsentSession(input: {
    csrfToken: string;
    approvalSecret: string;
    clientId?: string;
    redirectUri?: string;
    codeChallenge?: string;
    state?: string;
    scope?: string;
    resource?: string;
  }): Promise<{ code: string; redirectUri: string; state?: string }> {
    await this.initialize();

    const session = this.getConsentSession(input.csrfToken);
    if (!session) {
      throw new ConsentSessionError('Invalid or expired authorization form token', 403);
    }

    // Consume the single-use CSRF token immediately so it cannot be replayed.
    this.pendingConsents.delete(input.csrfToken);

    if (
      (input.clientId !== undefined && input.clientId !== session.clientId) ||
      (input.redirectUri !== undefined && input.redirectUri !== session.redirectUri) ||
      (input.codeChallenge !== undefined && input.codeChallenge !== session.codeChallenge) ||
      (input.state !== undefined && input.state !== (session.state ?? '')) ||
      (input.resource !== undefined && input.resource !== (session.resource ?? ''))
    ) {
      throw new ConsentSessionError('Authorization form parameters do not match pending session', 400);
    }

    if (input.scope !== undefined) {
      const submittedScopes = normalizeScopes(input.scope).join(' ');
      const expectedScopes = session.scopes.join(' ');
      if (submittedScopes !== expectedScopes) {
        throw new ConsentSessionError('Authorization form scopes do not match pending session', 400);
      }
    }

    if (!this.approvalSecret || this.approvalSecret.trim().length === 0) {
      throw new ApprovalSecretError(
        'Server approval secret is not configured; set OAUTH_APPROVAL_SECRET',
        'approval_secret_not_configured'
      );
    }

    if (!input.approvalSecret || !timingSafeEqualText(input.approvalSecret, this.approvalSecret)) {
      throw new ApprovalSecretError('Invalid approval passphrase');
    }

    const nowMs = Date.now();
    this.pruneAuthCodes(nowMs);

    const code = crypto.randomBytes(32).toString('base64url');
    const codeHash = sha256Hex(code);
    const authRecord: StoredAuthCodeRecord = {
      codeHash,
      clientId: session.clientId,
      redirectUri: session.redirectUri,
      redirectUriExplicit: session.redirectUriExplicit,
      codeChallenge: session.codeChallenge,
      codeChallengeMethod: 'S256',
      scopes: [...session.scopes],
      resource: session.resource,
      issuedAt: nowMs,
      expiresAt: nowMs + this.authCodeTtlSeconds * 1000,
    };
    this.authCodes.set(codeHash, authRecord);

    log.info('Issued OAuth authorization code', {
      clientId: session.clientId,
      scopes: session.scopes,
    });

    return {
      code,
      redirectUri: session.redirectUri,
      state: session.state,
    };
  }

  /**
   * Implements OAuthServerProvider.authorize for programmatic callers.
   * HTTP requests through router.ts use the consent UI flow directly.
   */
  async authorize(
    client: OAuthClientInformationFull,
    params: AuthorizationParams,
    res: Response
  ): Promise<void> {
    await this.initialize();
    const allowed = await this.isRedirectUriAllowed(client.client_id, params.redirectUri);
    if (!allowed) {
      throw new InvalidRequestError('Unregistered or disallowed redirect_uri');
    }

    const resourceStr = params.resource ? params.resource.href : undefined;
    if (resourceStr && !this.isAcceptableResource(resourceStr)) {
      throw new InvalidTargetError('Requested resource is not valid for this server');
    }

    const session = this.createConsentSession({
      client,
      redirectUri: params.redirectUri,
      codeChallenge: params.codeChallenge,
      scopes: params.scopes ?? [],
      state: params.state,
      resource: resourceStr,
    });

    const redirectUrl = new URL('/oauth/authorize', this.publicBaseUrl);
    redirectUrl.searchParams.set('response_type', 'code');
    redirectUrl.searchParams.set('client_id', client.client_id);
    redirectUrl.searchParams.set('redirect_uri', params.redirectUri);
    redirectUrl.searchParams.set('code_challenge', params.codeChallenge);
    redirectUrl.searchParams.set('code_challenge_method', 'S256');
    if (params.scopes && params.scopes.length > 0) {
      redirectUrl.searchParams.set('scope', params.scopes.join(' '));
    }
    if (params.state) {
      redirectUrl.searchParams.set('state', params.state);
    }
    if (resourceStr) {
      redirectUrl.searchParams.set('resource', resourceStr);
    }
    redirectUrl.searchParams.set('tx', session.csrfToken);
    res.redirect(302, redirectUrl.href);
  }

  async challengeForAuthorizationCode(
    client: OAuthClientInformationFull,
    authorizationCode: string
  ): Promise<string> {
    await this.initialize();
    const codeHash = sha256Hex(authorizationCode);
    const record = this.authCodes.get(codeHash);
    if (!record || record.usedAt !== undefined || record.expiresAt <= Date.now()) {
      throw new InvalidGrantError('Invalid or expired authorization code');
    }
    if (record.clientId !== client.client_id) {
      throw new InvalidGrantError('Authorization code was not issued to this client');
    }
    return record.codeChallenge;
  }

  private buildTokenPair(params: {
    clientId: string;
    scopes: string[];
    resource?: string;
    familyId: string;
  }): {
    tokens: OAuthTokens;
    accessTokenRecord: StoredAccessTokenRecord;
    refreshTokenRecord: StoredRefreshTokenRecord;
  } {
    const nowSec = Math.floor(Date.now() / 1000);
    const rawAccessToken = crypto.randomBytes(32).toString('base64url');
    const rawRefreshToken = crypto.randomBytes(32).toString('base64url');

    const accessTokenRecord: StoredAccessTokenRecord = {
      tokenHash: sha256Hex(rawAccessToken),
      clientId: params.clientId,
      scopes: [...params.scopes],
      resource: params.resource,
      familyId: params.familyId,
      issuedAt: nowSec,
      expiresAt: nowSec + this.accessTokenTtlSeconds,
    };

    const refreshTokenRecord: StoredRefreshTokenRecord = {
      tokenHash: sha256Hex(rawRefreshToken),
      clientId: params.clientId,
      scopes: [...params.scopes],
      resource: params.resource,
      familyId: params.familyId,
      issuedAt: nowSec,
      expiresAt: nowSec + this.refreshTokenTtlSeconds,
    };

    const tokens: OAuthTokens = {
      access_token: rawAccessToken,
      token_type: 'Bearer',
      expires_in: this.accessTokenTtlSeconds,
      refresh_token: rawRefreshToken,
    };
    if (params.scopes.length > 0) {
      tokens.scope = params.scopes.join(' ');
    }

    return { tokens, accessTokenRecord, refreshTokenRecord };
  }

  async exchangeAuthorizationCode(
    client: OAuthClientInformationFull,
    authorizationCode: string,
    codeVerifier?: string,
    redirectUri?: string,
    resource?: URL,
    requestBaseUrl?: string
  ): Promise<OAuthTokens> {
    await this.initialize();

    const codeHash = sha256Hex(authorizationCode);
    const record = this.authCodes.get(codeHash);
    if (!record) {
      throw new InvalidGrantError('Invalid authorization code');
    }

    if (record.usedAt !== undefined) {
      if (record.issuedFamilyId) {
        await this.store.revokeFamily(record.issuedFamilyId);
        this.clearGraceCacheForFamily(record.issuedFamilyId);
      }
      throw new InvalidGrantError('Authorization code has already been used');
    }

    if (record.expiresAt <= Date.now()) {
      this.authCodes.delete(codeHash);
      throw new InvalidGrantError('Authorization code has expired');
    }

    if (record.clientId !== client.client_id) {
      throw new InvalidGrantError('Authorization code was not issued to this client');
    }

    if (record.redirectUriExplicit) {
      if (!redirectUri || redirectUri !== record.redirectUri) {
        throw new InvalidGrantError('redirect_uri does not match authorization request');
      }
    } else if (redirectUri !== undefined && redirectUri !== record.redirectUri) {
      throw new InvalidGrantError('redirect_uri does not match authorization request');
    }

    if (!codeVerifier || !PKCE_VERIFIER_PATTERN.test(codeVerifier)) {
      record.usedAt = Date.now();
      throw new InvalidGrantError('Missing or malformed PKCE code_verifier');
    }

    const expectedChallenge = crypto
      .createHash('sha256')
      .update(codeVerifier, 'ascii')
      .digest('base64url');
    if (!timingSafeEqualText(expectedChallenge, record.codeChallenge)) {
      record.usedAt = Date.now();
      throw new InvalidGrantError('code_verifier does not match code_challenge');
    }

    let effectiveResource = record.resource;
    if (resource) {
      if (resource.hash || !this.isAcceptableResource(resource.href, requestBaseUrl)) {
        throw new InvalidTargetError('Requested resource is not valid for this server');
      }
      if (record.resource && comparableResource(resource.href) !== comparableResource(record.resource)) {
        throw new InvalidGrantError('resource does not match authorization request');
      }
      effectiveResource = comparableResource(resource.href);
    } else if (effectiveResource) {
      effectiveResource = comparableResource(effectiveResource);
    }

    const familyId = crypto.randomUUID();
    record.usedAt = Date.now();
    record.issuedFamilyId = familyId;

    const { tokens, accessTokenRecord, refreshTokenRecord } = this.buildTokenPair({
      clientId: client.client_id,
      scopes: record.scopes,
      resource: effectiveResource,
      familyId,
    });

    await this.store.saveTokens({
      accessTokenRecord,
      refreshTokenRecord,
    });

    log.info('Exchanged authorization code for tokens', {
      clientId: client.client_id,
      familyId,
    });

    return tokens;
  }

  async exchangeRefreshToken(
    client: OAuthClientInformationFull,
    refreshToken: string,
    scopes?: string[],
    resource?: URL,
    requestBaseUrl?: string
  ): Promise<OAuthTokens> {
    await this.initialize();
    const nowMs = Date.now();
    this.pruneGraceCache(nowMs);

    const oldRefreshHash = sha256Hex(refreshToken);

    const resolveRefreshGrantParams = (record: StoredRefreshTokenRecord) => {
      const requestedScopes = scopes ? normalizeScopes(scopes) : undefined;
      let effectiveScopes = [...record.scopes];
      if (requestedScopes && requestedScopes.length > 0) {
        const grantedSet = new Set(record.scopes);
        if (!requestedScopes.every((s) => grantedSet.has(s))) {
          throw new InvalidScopeError('Requested scope exceeds original grant');
        }
        effectiveScopes = requestedScopes;
      }

      let effectiveResource = record.resource;
      if (resource) {
        if (resource.hash || !this.isAcceptableResource(resource.href, requestBaseUrl)) {
          throw new InvalidTargetError('Requested resource is not valid for this server');
        }
        if (
          record.resource &&
          comparableResource(resource.href) !== comparableResource(record.resource)
        ) {
          throw new InvalidGrantError('resource does not match original grant');
        }
        effectiveResource = comparableResource(resource.href);
      }

      return { effectiveScopes, effectiveResource };
    };

    let cachedByThisCall = false;
    const issueAndCacheRotation = (record: { familyId: string }) => {
      const { effectiveScopes, effectiveResource } = resolveRefreshGrantParams(record as any);
      const built = this.buildTokenPair({
        clientId: client.client_id,
        scopes: effectiveScopes,
        resource: effectiveResource,
        familyId: record.familyId,
      });
      if (this.refreshGraceWindowMs > 0) {
        this.refreshGraceCache.set(oldRefreshHash, {
          tokens: built.tokens,
          familyId: record.familyId,
          expiresAtMs: Date.now() + this.refreshGraceWindowMs,
        });
        cachedByThisCall = true;
      }
      return {
        accessTokenRecord: built.accessTokenRecord,
        refreshTokenRecord: built.refreshTokenRecord,
        result: built.tokens,
      };
    };

    try {
      const outcome = await this.store.rotateRefreshToken<OAuthTokens>({
        rawRefreshToken: refreshToken,
        clientId: client.client_id,
        graceWindowMs: this.refreshGraceWindowMs,
        onActive: (record) => issueAndCacheRotation(record),
        onGraceHit: (record) => {
          resolveRefreshGrantParams(record);
          const cached = this.refreshGraceCache.get(oldRefreshHash);
          if (cached && cached.expiresAtMs > Date.now()) {
            return cached.tokens;
          }
          return issueAndCacheRotation(record);
        },
      });

      switch (outcome.status) {
        case 'not_found':
        case 'wrong_client':
        case 'revoked':
        case 'expired':
          throw new InvalidGrantError('Invalid, expired, or revoked refresh token');
        case 'replayed':
          this.clearGraceCacheForFamily(outcome.familyId);
          log.warn('Refresh token replay detected outside grace window; family revoked', {
            clientId: client.client_id,
            familyId: outcome.familyId,
          });
          throw new InvalidGrantError('Refresh token was already rotated');
        case 'rotated':
          return outcome.result;
        case 'grace_hit':
          log.debug('Handled refresh token retry within grace window', {
            clientId: client.client_id,
            familyId: outcome.record.familyId,
          });
          return outcome.result;
      }
    } catch (err) {
      if (cachedByThisCall) {
        this.refreshGraceCache.delete(oldRefreshHash);
      }
      throw err;
    }
  }

  async verifyAccessToken(token: string): Promise<AuthInfo> {
    await this.initialize();
    const record = await this.store.getAccessTokenByRaw(token);
    if (!record) {
      throw new InvalidTokenError('Invalid or expired access token');
    }

    return {
      token,
      clientId: record.clientId,
      scopes: [...record.scopes],
      expiresAt: record.expiresAt,
      resource: record.resource ? new URL(record.resource) : undefined,
      extra: {
        familyId: record.familyId,
      },
    };
  }

  async revokeToken(
    client: OAuthClientInformationFull,
    request: OAuthTokenRevocationRequest
  ): Promise<void> {
    await this.initialize();
    const tokenHash = sha256Hex(request.token);
    const refreshRecord = await this.store.getRefreshTokenByRaw(request.token);

    await this.store.revokeToken({
      rawToken: request.token,
      clientId: client.client_id,
      tokenTypeHint: request.token_type_hint,
    });

    this.refreshGraceCache.delete(tokenHash);
    if (refreshRecord && refreshRecord.clientId === client.client_id) {
      this.clearGraceCacheForFamily(refreshRecord.familyId);
    }
  }

  private clearGraceCacheForFamily(familyId: string): void {
    for (const [hash, entry] of this.refreshGraceCache.entries()) {
      if (entry.familyId === familyId) {
        this.refreshGraceCache.delete(hash);
      }
    }
  }
}

export function createOAuthProvider(
  configOrOptions: AppConfig | OAuthProviderOptions
): AgyOAuthProvider {
  return new AgyOAuthProvider(configOrOptions);
}
