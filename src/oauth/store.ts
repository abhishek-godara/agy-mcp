import crypto from 'node:crypto';
import path from 'node:path';
import { z } from 'zod';
import {
  quarantineCorruptFile,
  readJsonFileOrDefault,
  restrictPathToCurrentUser,
  writeFileWithBackup,
} from '../utils/fs-safe.js';
import { createLogger } from '../utils/logger.js';
import {
  SUPPORTED_CLIENT_AUTH_METHODS,
  type ClientAuthMethod,
  type OAuthClientInformationFull,
  type OAuthRegisteredClientsStore,
  type PersistedOAuthStore,
  type StaticClientConfig,
  type StoredAccessTokenRecord,
  type StoredClientRecord,
  type StoredRefreshTokenRecord,
} from './types.js';

const log = createLogger('oauth-store');

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);
const MAX_ROTATED_RETENTION_MS = 7 * 24 * 60 * 60 * 1000;
const STALE_DCR_CLIENT_RETENTION_SEC = 24 * 60 * 60;
const DEFAULT_MAX_DCR_CLIENTS = 150;
const CLIENT_SECRET_HASH_RE = /^(?:[a-f0-9]{64}|scrypt\$[a-f0-9]{32}\$[a-f0-9]{64})$/i;

export class ClientRegistrationLimitError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ClientRegistrationLimitError';
  }
}

const StoredClientRecordSchema = z.object({
  client_id: z.string().min(1),
  client_secret_hash: z.string().regex(CLIENT_SECRET_HASH_RE).optional(),
  client_id_issued_at: z.number(),
  client_secret_expires_at: z.number().optional(),
  redirect_uris: z.array(z.string().min(1)).min(1),
  token_endpoint_auth_method: z.enum(['none', 'client_secret_post', 'client_secret_basic']),
  grant_types: z.array(z.string()).default(['authorization_code', 'refresh_token']),
  response_types: z.array(z.string()).default(['code']),
  client_name: z.string().optional(),
  client_uri: z.string().optional(),
  logo_uri: z.string().optional(),
  scope: z.string().optional(),
  contacts: z.array(z.string()).optional(),
  tos_uri: z.string().optional(),
  policy_uri: z.string().optional(),
  jwks_uri: z.string().optional(),
  software_id: z.string().optional(),
  software_version: z.string().optional(),
});

const StoredAccessTokenRecordSchema = z.object({
  tokenHash: z.string().regex(/^[a-f0-9]{64}$/i),
  clientId: z.string().min(1),
  scopes: z.array(z.string()),
  resource: z.string().optional(),
  familyId: z.string().min(1),
  issuedAt: z.number(),
  expiresAt: z.number(),
});

const StoredRefreshTokenRecordSchema = z.object({
  tokenHash: z.string().regex(/^[a-f0-9]{64}$/i),
  clientId: z.string().min(1),
  scopes: z.array(z.string()),
  resource: z.string().optional(),
  familyId: z.string().min(1),
  issuedAt: z.number(),
  expiresAt: z.number(),
  rotatedAt: z.number().optional(),
  graceExpiresAt: z.number().optional(),
  replacedByTokenHash: z.string().optional(),
  revokedAt: z.number().optional(),
});

const PersistedOAuthStoreSchema = z.object({
  version: z.literal(1),
  clients: z.record(z.string(), StoredClientRecordSchema).default({}),
  refreshTokens: z.record(z.string(), StoredRefreshTokenRecordSchema).default({}),
  accessTokens: z.record(z.string(), StoredAccessTokenRecordSchema).default({}),
});

export function sha256Hex(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

export function timingSafeEqualText(a: string, b: string): boolean {
  if (a.length === 0 || b.length === 0) {
    return false;
  }
  const digestA = crypto.createHash('sha256').update(a, 'utf8').digest();
  const digestB = crypto.createHash('sha256').update(b, 'utf8').digest();
  return crypto.timingSafeEqual(digestA, digestB);
}

export function timingSafeEqualSha256Hex(hashA: string, hashB: string): boolean {
  if (!/^[a-f0-9]{64}$/i.test(hashA) || !/^[a-f0-9]{64}$/i.test(hashB)) {
    return false;
  }
  const bufA = Buffer.from(hashA.toLowerCase(), 'hex');
  const bufB = Buffer.from(hashB.toLowerCase(), 'hex');
  return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
}

export function hashClientSecret(secret: string): string {
  const saltHex = crypto.randomBytes(16).toString('hex');
  const derivedHex = crypto.scryptSync(secret, saltHex, 32).toString('hex');
  return `scrypt$${saltHex}$${derivedHex}`;
}

export function verifyClientSecretHash(storedHash: string, providedSecret: string): boolean {
  if (storedHash.startsWith('scrypt$')) {
    const parts = storedHash.split('$');
    if (parts.length !== 3) {
      return false;
    }
    const [, saltHex, expectedHex] = parts;
    if (!saltHex || !expectedHex || !/^[a-f0-9]{32}$/i.test(saltHex) || !/^[a-f0-9]{64}$/i.test(expectedHex)) {
      return false;
    }
    const derived = crypto.scryptSync(providedSecret, saltHex.toLowerCase(), 32);
    const expected = Buffer.from(expectedHex.toLowerCase(), 'hex');
    return derived.length === expected.length && crypto.timingSafeEqual(derived, expected);
  }
  return timingSafeEqualSha256Hex(storedHash, sha256Hex(providedSecret));
}

/**
 * Validates that an OAuth redirect URI is strictly HTTPS or loopback HTTP
 * (localhost / 127.0.0.1 / [::1]), with no fragments, credentials, or wildcards.
 */
export function isValidRedirectUri(rawUri: string): boolean {
  if (typeof rawUri !== 'string' || rawUri.trim().length === 0 || rawUri !== rawUri.trim()) {
    return false;
  }
  if (rawUri.includes('*')) {
    return false;
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUri);
  } catch {
    return false;
  }

  if (parsed.hash || parsed.username || parsed.password || !parsed.hostname) {
    return false;
  }

  if (parsed.protocol === 'https:') {
    return !parsed.hostname.includes('*');
  }

  if (parsed.protocol === 'http:') {
    return LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase());
  }

  return false;
}

/**
 * Matches a requested redirect_uri against a registered redirect_uri.
 * Requires exact match for HTTPS and port-pinned loopback URIs.
 * Allows ephemeral ports only when the registered URI is loopback without an explicit port (RFC 8252 §7.3).
 */
export function redirectUriMatches(requested: string, registered: string): boolean {
  if (requested === registered) {
    return true;
  }

  let reqUrl: URL;
  let regUrl: URL;
  try {
    reqUrl = new URL(requested);
    regUrl = new URL(registered);
  } catch {
    return false;
  }

  if (reqUrl.hash || regUrl.hash) {
    return false;
  }

  const reqHost = reqUrl.hostname.toLowerCase();
  const regHost = regUrl.hostname.toLowerCase();
  if (!LOOPBACK_HOSTS.has(reqHost) || !LOOPBACK_HOSTS.has(regHost)) {
    return false;
  }

  // Only allow ephemeral port matching when the registered URI omitted an explicit port
  if (regUrl.port !== '') {
    return false;
  }

  return (
    reqUrl.protocol === regUrl.protocol &&
    reqHost === regHost &&
    reqUrl.pathname === regUrl.pathname &&
    reqUrl.search === regUrl.search
  );
}

function emptyStore(): PersistedOAuthStore {
  return {
    version: 1,
    clients: {},
    refreshTokens: {},
    accessTokens: {},
  };
}

function salvageOAuthStore(raw: unknown): {
  store: PersistedOAuthStore;
  salvaged: { clients: number; refreshTokens: number; accessTokens: number };
  dropped: { clients: number; refreshTokens: number; accessTokens: number };
} {
  const store = emptyStore();
  const salvaged = { clients: 0, refreshTokens: 0, accessTokens: 0 };
  const dropped = { clients: 0, refreshTokens: 0, accessTokens: 0 };

  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { store, salvaged, dropped };
  }

  const obj = raw as Record<string, unknown>;

  if (obj.clients && typeof obj.clients === 'object' && !Array.isArray(obj.clients)) {
    for (const [key, value] of Object.entries(obj.clients as Record<string, unknown>)) {
      const parsed = StoredClientRecordSchema.safeParse(value);
      if (parsed.success) {
        store.clients[key] = parsed.data;
        salvaged.clients++;
      } else {
        dropped.clients++;
      }
    }
  }

  if (obj.refreshTokens && typeof obj.refreshTokens === 'object' && !Array.isArray(obj.refreshTokens)) {
    for (const [key, value] of Object.entries(obj.refreshTokens as Record<string, unknown>)) {
      const parsed = StoredRefreshTokenRecordSchema.safeParse(value);
      if (parsed.success) {
        store.refreshTokens[key] = parsed.data;
        salvaged.refreshTokens++;
      } else {
        dropped.refreshTokens++;
      }
    }
  }

  if (obj.accessTokens && typeof obj.accessTokens === 'object' && !Array.isArray(obj.accessTokens)) {
    for (const [key, value] of Object.entries(obj.accessTokens as Record<string, unknown>)) {
      const parsed = StoredAccessTokenRecordSchema.safeParse(value);
      if (parsed.success) {
        store.accessTokens[key] = parsed.data;
        salvaged.accessTokens++;
      } else {
        dropped.accessTokens++;
      }
    }
  }

  return { store, salvaged, dropped };
}

function toPublicClientInfo(record: StoredClientRecord): OAuthClientInformationFull {
  const info: OAuthClientInformationFull = {
    client_id: record.client_id,
    client_id_issued_at: record.client_id_issued_at,
    redirect_uris: [...record.redirect_uris],
    token_endpoint_auth_method: record.token_endpoint_auth_method,
    grant_types: [...record.grant_types],
    response_types: [...record.response_types],
  };

  if (record.client_secret_expires_at !== undefined) {
    info.client_secret_expires_at = record.client_secret_expires_at;
  }
  if (record.client_name !== undefined) {
    info.client_name = record.client_name;
  }
  if (record.client_uri !== undefined) {
    info.client_uri = record.client_uri;
  }
  if (record.logo_uri !== undefined) {
    info.logo_uri = record.logo_uri;
  }
  if (record.scope !== undefined) {
    info.scope = record.scope;
  }
  if (record.contacts !== undefined) {
    info.contacts = [...record.contacts];
  }
  if (record.tos_uri !== undefined) {
    info.tos_uri = record.tos_uri;
  }
  if (record.policy_uri !== undefined) {
    info.policy_uri = record.policy_uri;
  }
  if (record.jwks_uri !== undefined) {
    info.jwks_uri = record.jwks_uri;
  }
  if (record.software_id !== undefined) {
    info.software_id = record.software_id;
  }
  if (record.software_version !== undefined) {
    info.software_version = record.software_version;
  }

  return info;
}

export interface OAuthStoreOptions {
  dataDir: string;
  storeFilePath?: string;
  staticClient?: StaticClientConfig;
  maxDcrClients?: number;
}

export class OAuthStore implements OAuthRegisteredClientsStore {
  readonly storePath: string;
  private readonly staticClientRecord?: StoredClientRecord;
  private readonly staticClientRedirectUris?: string[];
  private readonly maxDcrClients: number;
  private state: PersistedOAuthStore = emptyStore();
  private initPromise?: Promise<void>;
  private writeChain: Promise<void> = Promise.resolve();
  private aclApplied = false;
  private backupAclApplied = false;

  constructor(options: OAuthStoreOptions) {
    this.storePath = path.resolve(
      options.storeFilePath ?? path.join(options.dataDir, 'oauth-store.json')
    );
    this.maxDcrClients = Math.max(1, options.maxDcrClients ?? DEFAULT_MAX_DCR_CLIENTS);

    if (options.staticClient?.clientId) {
      const configuredUris = options.staticClient.redirectUris?.filter((uri) => uri.trim().length > 0);
      if (configuredUris && configuredUris.length > 0) {
        for (const uri of configuredUris) {
          if (!isValidRedirectUri(uri)) {
            throw new Error(`Invalid static OAuth client redirect_uri: ${uri}`);
          }
        }
        this.staticClientRedirectUris = [...configuredUris];
      }

      const hasSecret = Boolean(options.staticClient.clientSecret);
      this.staticClientRecord = {
        client_id: options.staticClient.clientId,
        client_secret_hash: options.staticClient.clientSecret
          ? hashClientSecret(options.staticClient.clientSecret)
          : undefined,
        client_id_issued_at: Math.floor(Date.now() / 1000),
        client_secret_expires_at: hasSecret ? 0 : undefined,
        redirect_uris: this.staticClientRedirectUris ?? [],
        token_endpoint_auth_method: hasSecret ? 'client_secret_basic' : 'none',
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        client_name: options.staticClient.clientName ?? 'Configured Static Client',
      };
    }
  }

  async initialize(): Promise<void> {
    if (!this.initPromise) {
      this.initPromise = this.loadFromDisk();
    }
    return this.initPromise;
  }

  private async ensureInitialized(): Promise<void> {
    await this.initialize();
  }

  private async loadFromDisk(): Promise<void> {
    let recoveredFromCorruptJson = false;
    let quarantinePath: string | null = null;

    const raw = await readJsonFileOrDefault<unknown>(this.storePath, emptyStore(), {
      retryPartialReads: true,
      quarantineOnCorrupt: true,
      fallbackToBackup: true,
      onRecovery: (event) => {
        recoveredFromCorruptJson = true;
        quarantinePath = event.quarantinePath;
        log.warn('Recovered corrupt OAuth store JSON', {
          filePath: event.filePath,
          quarantinePath: event.quarantinePath,
          recoveredFromBackup: event.recoveredFromBackup,
          usedDefault: event.usedDefault,
          reason: event.error.message,
        });
      },
    });

    let recoveredFromSchemaMismatch = false;
    const parsed = PersistedOAuthStoreSchema.safeParse(raw);
    if (!parsed.success) {
      recoveredFromSchemaMismatch = true;
      const details = parsed.error.issues
        .map((issue) => `${issue.path.join('.') || 'store'}: ${issue.message}`)
        .join('; ');

      if (!quarantinePath) {
        try {
          quarantinePath = await quarantineCorruptFile(this.storePath, {
            restrictToCurrentUser: true,
          });
        } catch (err) {
          log.warn('Failed to quarantine invalid OAuth store file', {
            filePath: this.storePath,
            reason: err instanceof Error ? err.message : String(err),
          });
        }
      }

      const { store: salvagedStore, salvaged, dropped } = salvageOAuthStore(raw);
      this.state = salvagedStore;

      log.warn('Recovered OAuth store after schema validation failure', {
        filePath: this.storePath,
        quarantinePath,
        details,
        salvaged,
        dropped,
      });
    } else {
      this.state = {
        version: 1,
        clients: { ...parsed.data.clients },
        refreshTokens: { ...parsed.data.refreshTokens },
        accessTokens: { ...parsed.data.accessTokens },
      };
    }

    const pruned = this.pruneExpiredInMemory(Date.now());
    const recovered = recoveredFromCorruptJson || recoveredFromSchemaMismatch;
    if (recovered) {
      try {
        await this.persistStateNow({ backup: false });
      } catch (err) {
        log.warn('Failed to persist recovered OAuth store; continuing with in-memory state', {
          filePath: this.storePath,
          reason: err instanceof Error ? err.message : String(err),
        });
      }
    } else if (pruned > 0) {
      await this.persistStateNow();
    }

    log.debug('Loaded OAuth store', {
      clients: Object.keys(this.state.clients).length,
      refreshTokens: Object.keys(this.state.refreshTokens).length,
      accessTokens: Object.keys(this.state.accessTokens).length,
      recovered,
    });
  }

  private pruneExpiredInMemory(nowMs: number): number {
    const nowSec = Math.floor(nowMs / 1000);
    let removed = 0;

    for (const [hash, record] of Object.entries(this.state.accessTokens)) {
      if (record.expiresAt <= nowSec) {
        delete this.state.accessTokens[hash];
        removed++;
      }
    }

    for (const [hash, record] of Object.entries(this.state.refreshTokens)) {
      const expired = record.expiresAt <= nowSec;
      const staleRotated =
        record.rotatedAt !== undefined &&
        nowMs - record.rotatedAt > MAX_ROTATED_RETENTION_MS &&
        (record.graceExpiresAt ?? 0) <= nowMs;
      const staleRevoked =
        record.revokedAt !== undefined && nowMs - record.revokedAt > MAX_ROTATED_RETENTION_MS;

      if (expired || staleRotated || staleRevoked) {
        delete this.state.refreshTokens[hash];
        removed++;
      }
    }

    return removed;
  }

  private pruneStaleDcrClientsInMemory(nowMs: number): number {
    const nowSec = Math.floor(nowMs / 1000);
    const activeClientIds = new Set<string>();
    for (const access of Object.values(this.state.accessTokens)) {
      if (access.expiresAt > nowSec) {
        activeClientIds.add(access.clientId);
      }
    }
    for (const refresh of Object.values(this.state.refreshTokens)) {
      if (refresh.revokedAt === undefined && refresh.expiresAt > nowSec) {
        activeClientIds.add(refresh.clientId);
      }
    }

    let removed = 0;
    for (const [clientId, client] of Object.entries(this.state.clients)) {
      const ageSec = nowSec - client.client_id_issued_at;
      if (ageSec > STALE_DCR_CLIENT_RETENTION_SEC && !activeClientIds.has(clientId)) {
        delete this.state.clients[clientId];
        removed++;
      }
    }
    return removed;
  }

  private async persistStateNow(options?: { backup?: boolean }): Promise<void> {
    this.pruneExpiredInMemory(Date.now());
    const serialized = `${JSON.stringify(this.state, null, 2)}\n`;
    const { backupPath } = await writeFileWithBackup(this.storePath, serialized, {
      encoding: 'utf8',
      backup: options?.backup ?? true,
    });
    if (!this.aclApplied) {
      this.aclApplied = true;
      await restrictPathToCurrentUser(this.storePath);
    }
    if (backupPath && !this.backupAclApplied) {
      this.backupAclApplied = true;
      await restrictPathToCurrentUser(backupPath);
    }
  }

  private async runSerialized<T>(fn: () => Promise<T> | T): Promise<T> {
    await this.ensureInitialized();
    const resultPromise = this.writeChain.then(() => fn());
    this.writeChain = resultPromise.then(
      () => undefined,
      () => undefined
    );
    return resultPromise;
  }

  isStaticClient(clientId: string): boolean {
    return this.staticClientRecord !== undefined && this.staticClientRecord.client_id === clientId;
  }

  async getStoredClient(clientId: string): Promise<StoredClientRecord | undefined> {
    await this.ensureInitialized();
    const dynamicClient = this.state.clients[clientId];
    if (dynamicClient) {
      return dynamicClient;
    }
    if (this.staticClientRecord && this.staticClientRecord.client_id === clientId) {
      return this.staticClientRecord;
    }
    return undefined;
  }

  async getClient(clientId: string): Promise<OAuthClientInformationFull | undefined> {
    const record = await this.getStoredClient(clientId);
    return record ? toPublicClientInfo(record) : undefined;
  }

  async verifyClientSecret(clientId: string, providedSecret: string): Promise<boolean> {
    const record = await this.getStoredClient(clientId);
    if (!record || !record.client_secret_hash) {
      return false;
    }
    if (
      record.client_secret_expires_at &&
      record.client_secret_expires_at > 0 &&
      record.client_secret_expires_at < Math.floor(Date.now() / 1000)
    ) {
      return false;
    }
    return verifyClientSecretHash(record.client_secret_hash, providedSecret);
  }

  async isRedirectUriAllowed(clientId: string, redirectUri: string): Promise<boolean> {
    if (!isValidRedirectUri(redirectUri)) {
      return false;
    }
    const record = await this.getStoredClient(clientId);
    if (!record) {
      return false;
    }
    if (this.isStaticClient(clientId)) {
      if (this.staticClientRedirectUris && this.staticClientRedirectUris.length > 0) {
        return this.staticClientRedirectUris.some((registered) =>
          redirectUriMatches(redirectUri, registered)
        );
      }
      // Fail closed when OAUTH_STATIC_REDIRECT_URIS is unset or empty.
      return false;
    }
    return record.redirect_uris.some((registered) => redirectUriMatches(redirectUri, registered));
  }

  async registerClient(
    clientInput: Omit<OAuthClientInformationFull, 'client_id' | 'client_id_issued_at'> & {
      client_id?: string;
      client_secret?: string;
      client_id_issued_at?: number;
    }
  ): Promise<OAuthClientInformationFull> {
    if (!Array.isArray(clientInput.redirect_uris) || clientInput.redirect_uris.length === 0) {
      throw new Error('redirect_uris must be a non-empty array');
    }
    for (const uri of clientInput.redirect_uris) {
      if (!isValidRedirectUri(uri)) {
        throw new Error(`Invalid redirect_uri: ${uri}`);
      }
    }

    return this.runSerialized(async () => {
      const nowMs = Date.now();
      this.pruneExpiredInMemory(nowMs);
      this.pruneStaleDcrClientsInMemory(nowMs);
      if (Object.keys(this.state.clients).length >= this.maxDcrClients) {
        throw new ClientRegistrationLimitError(
          `Dynamic client registration limit (${this.maxDcrClients}) reached`
        );
      }

      const authMethodRaw = clientInput.token_endpoint_auth_method ?? 'client_secret_post';
      const authMethod: ClientAuthMethod = SUPPORTED_CLIENT_AUTH_METHODS.includes(
        authMethodRaw as ClientAuthMethod
      )
        ? (authMethodRaw as ClientAuthMethod)
        : 'client_secret_post';

      const isPublic = authMethod === 'none';
      const issuedAt = clientInput.client_id_issued_at ?? Math.floor(Date.now() / 1000);

      let clientId = clientInput.client_id;
      if (!clientId || this.state.clients[clientId] || this.isStaticClient(clientId)) {
        do {
          clientId = `agy_${crypto.randomUUID()}`;
        } while (this.state.clients[clientId] || this.isStaticClient(clientId));
      }

      const plainSecret = isPublic
        ? undefined
        : clientInput.client_secret ?? crypto.randomBytes(32).toString('hex');
      const secretExpiresAt = isPublic ? undefined : clientInput.client_secret_expires_at ?? 0;

      const stored: StoredClientRecord = {
        client_id: clientId,
        client_secret_hash: plainSecret ? hashClientSecret(plainSecret) : undefined,
        client_id_issued_at: issuedAt,
        client_secret_expires_at: secretExpiresAt,
        redirect_uris: [...clientInput.redirect_uris],
        token_endpoint_auth_method: authMethod,
        grant_types: clientInput.grant_types ? [...clientInput.grant_types] : ['authorization_code', 'refresh_token'],
        response_types: clientInput.response_types ? [...clientInput.response_types] : ['code'],
        client_name: clientInput.client_name,
        client_uri: clientInput.client_uri,
        logo_uri: clientInput.logo_uri,
        scope: clientInput.scope,
        contacts: clientInput.contacts ? [...clientInput.contacts] : undefined,
        tos_uri: clientInput.tos_uri,
        policy_uri: clientInput.policy_uri,
        jwks_uri: clientInput.jwks_uri,
        software_id: clientInput.software_id,
        software_version: clientInput.software_version,
      };

      this.state.clients[clientId] = stored;
      await this.persistStateNow();

      const response = toPublicClientInfo(stored);
      if (plainSecret !== undefined) {
        response.client_secret = plainSecret;
      }
      return response;
    });
  }

  private revokeFamilyInMemory(familyId: string, nowMs: number): number {
    let changed = 0;
    for (const [accHash, access] of Object.entries(this.state.accessTokens)) {
      if (access.familyId === familyId) {
        delete this.state.accessTokens[accHash];
        changed++;
      }
    }
    for (const sibling of Object.values(this.state.refreshTokens)) {
      if (sibling.familyId === familyId && sibling.revokedAt === undefined) {
        sibling.revokedAt = nowMs;
        sibling.graceExpiresAt = undefined;
        changed++;
      }
    }
    return changed;
  }

  private commitGraceReplacement(
    record: StoredRefreshTokenRecord,
    pair: {
      accessTokenRecord: StoredAccessTokenRecord;
      refreshTokenRecord: StoredRefreshTokenRecord;
    },
    nowMs: number
  ): void {
    const priorReplacementHash = record.replacedByTokenHash;
    if (priorReplacementHash && priorReplacementHash !== pair.refreshTokenRecord.tokenHash) {
      const priorRecord = this.state.refreshTokens[priorReplacementHash];
      if (priorRecord && priorRecord.revokedAt === undefined) {
        priorRecord.revokedAt = nowMs;
        priorRecord.graceExpiresAt = undefined;
      }
    }
    this.state.accessTokens[pair.accessTokenRecord.tokenHash] = pair.accessTokenRecord;
    this.state.refreshTokens[pair.refreshTokenRecord.tokenHash] = pair.refreshTokenRecord;
    record.replacedByTokenHash = pair.refreshTokenRecord.tokenHash;
  }

  async rotateRefreshToken<TResult>(params: {
    rawRefreshToken: string;
    clientId: string;
    graceWindowMs: number;
    onActive: (record: StoredRefreshTokenRecord) => {
      accessTokenRecord: StoredAccessTokenRecord;
      refreshTokenRecord: StoredRefreshTokenRecord;
      result: TResult;
    };
    onGraceHit?: (record: StoredRefreshTokenRecord) => TResult | {
      accessTokenRecord: StoredAccessTokenRecord;
      refreshTokenRecord: StoredRefreshTokenRecord;
      result: TResult;
    };
  }): Promise<
    | { status: 'not_found' | 'wrong_client' | 'revoked' | 'expired' }
    | { status: 'replayed'; familyId: string }
    | { status: 'rotated' | 'grace_hit'; result: TResult; record: StoredRefreshTokenRecord }
  > {
    return this.runSerialized(async () => {
      const tokenHash = sha256Hex(params.rawRefreshToken);
      const record = this.state.refreshTokens[tokenHash];
      if (!record) {
        return { status: 'not_found' };
      }
      if (record.clientId !== params.clientId) {
        return { status: 'wrong_client' };
      }
      if (record.revokedAt !== undefined) {
        return { status: 'revoked' };
      }

      const nowMs = Date.now();
      const nowSec = Math.floor(nowMs / 1000);
      if (record.expiresAt <= nowSec) {
        return { status: 'expired' };
      }

      if (record.rotatedAt !== undefined) {
        if (record.graceExpiresAt !== undefined && nowMs <= record.graceExpiresAt) {
          if (params.onGraceHit) {
            const graceOutcome = params.onGraceHit(record);
            if (
              graceOutcome &&
              typeof graceOutcome === 'object' &&
              'accessTokenRecord' in graceOutcome &&
              'refreshTokenRecord' in graceOutcome
            ) {
              this.commitGraceReplacement(record, graceOutcome, nowMs);
              await this.persistStateNow();
              return { status: 'grace_hit', result: graceOutcome.result, record };
            }
            return { status: 'grace_hit', result: graceOutcome, record };
          }
          const built = params.onActive(record);
          this.commitGraceReplacement(record, built, nowMs);
          await this.persistStateNow();
          return { status: 'grace_hit', result: built.result, record };
        }

        // Replay outside grace window: revoke the entire token family immediately.
        this.revokeFamilyInMemory(record.familyId, nowMs);
        await this.persistStateNow();
        return { status: 'replayed', familyId: record.familyId };
      }

      const built = params.onActive(record);
      this.state.accessTokens[built.accessTokenRecord.tokenHash] = built.accessTokenRecord;
      this.state.refreshTokens[built.refreshTokenRecord.tokenHash] = built.refreshTokenRecord;
      record.rotatedAt = nowMs;
      record.graceExpiresAt = params.graceWindowMs > 0 ? nowMs + params.graceWindowMs : undefined;
      record.replacedByTokenHash = built.refreshTokenRecord.tokenHash;
      await this.persistStateNow();
      return { status: 'rotated', result: built.result, record };
    });
  }

  async saveTokens(params: {
    accessTokenRecord: StoredAccessTokenRecord;
    refreshTokenRecord?: StoredRefreshTokenRecord;
    rotatedFromRefreshHash?: string;
    graceExpiresAt?: number;
    rotatedAt?: number;
  }): Promise<void> {
    return this.runSerialized(async () => {
      this.state.accessTokens[params.accessTokenRecord.tokenHash] = params.accessTokenRecord;

      if (params.refreshTokenRecord) {
        this.state.refreshTokens[params.refreshTokenRecord.tokenHash] = params.refreshTokenRecord;
      }

      if (params.rotatedFromRefreshHash) {
        const previous = this.state.refreshTokens[params.rotatedFromRefreshHash];
        if (previous) {
          previous.rotatedAt = params.rotatedAt ?? Date.now();
          previous.graceExpiresAt = params.graceExpiresAt;
          previous.replacedByTokenHash = params.refreshTokenRecord?.tokenHash;
        }
      }

      await this.persistStateNow();
    });
  }

  async getAccessTokenByRaw(rawToken: string): Promise<StoredAccessTokenRecord | undefined> {
    await this.ensureInitialized();
    const tokenHash = sha256Hex(rawToken);
    const record = this.state.accessTokens[tokenHash];
    if (!record) {
      return undefined;
    }
    if (record.expiresAt <= Math.floor(Date.now() / 1000)) {
      return undefined;
    }
    return record;
  }

  async getRefreshTokenByRaw(rawToken: string): Promise<StoredRefreshTokenRecord | undefined> {
    await this.ensureInitialized();
    const tokenHash = sha256Hex(rawToken);
    return this.state.refreshTokens[tokenHash];
  }

  async revokeFamily(familyId: string): Promise<number> {
    return this.runSerialized(async () => {
      const changed = this.revokeFamilyInMemory(familyId, Date.now());
      if (changed > 0) {
        await this.persistStateNow();
      }
      return changed;
    });
  }

  async revokeToken(params: {
    rawToken: string;
    clientId: string;
    tokenTypeHint?: string;
  }): Promise<boolean> {
    return this.runSerialized(async () => {
      const tokenHash = sha256Hex(params.rawToken);
      const nowMs = Date.now();
      let revoked = false;

      const tryRevokeAccess = (): boolean => {
        const access = this.state.accessTokens[tokenHash];
        if (!access || access.clientId !== params.clientId) {
          return false;
        }
        delete this.state.accessTokens[tokenHash];
        return true;
      };

      const tryRevokeRefresh = (): boolean => {
        const refresh = this.state.refreshTokens[tokenHash];
        if (!refresh || refresh.clientId !== params.clientId) {
          return false;
        }
        let changed = false;
        if (refresh.revokedAt === undefined) {
          refresh.revokedAt = nowMs;
          refresh.graceExpiresAt = undefined;
          changed = true;
        }
        // Revoke entire family so rotated descendants and access tokens cannot be used after logout/revocation.
        for (const [accHash, access] of Object.entries(this.state.accessTokens)) {
          if (access.familyId === refresh.familyId && access.clientId === params.clientId) {
            delete this.state.accessTokens[accHash];
            changed = true;
          }
        }
        for (const sibling of Object.values(this.state.refreshTokens)) {
          if (
            sibling.familyId === refresh.familyId &&
            sibling.clientId === params.clientId &&
            sibling.revokedAt === undefined
          ) {
            sibling.revokedAt = nowMs;
            sibling.graceExpiresAt = undefined;
            changed = true;
          }
        }
        return changed;
      };

      if (params.tokenTypeHint === 'refresh_token') {
        revoked = tryRevokeRefresh() || tryRevokeAccess();
      } else {
        revoked = tryRevokeAccess() || tryRevokeRefresh();
      }

      if (revoked) {
        await this.persistStateNow();
      }
      return revoked;
    });
  }
}
