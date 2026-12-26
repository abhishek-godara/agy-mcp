import type {
  AuthorizationParams,
  OAuthServerProvider,
  OAuthTokenVerifier,
} from '@modelcontextprotocol/sdk/server/auth/provider.js';
import type { OAuthRegisteredClientsStore } from '@modelcontextprotocol/sdk/server/auth/clients.js';
import type { AuthInfo } from '@modelcontextprotocol/sdk/server/auth/types.js';
import type {
  OAuthClientInformationFull,
  OAuthClientMetadata,
  OAuthMetadata,
  OAuthProtectedResourceMetadata,
  OAuthTokenRevocationRequest,
  OAuthTokens,
} from '@modelcontextprotocol/sdk/shared/auth.js';

export type {
  AuthInfo,
  AuthorizationParams,
  OAuthClientInformationFull,
  OAuthClientMetadata,
  OAuthMetadata,
  OAuthProtectedResourceMetadata,
  OAuthRegisteredClientsStore,
  OAuthServerProvider,
  OAuthTokenRevocationRequest,
  OAuthTokens,
  OAuthTokenVerifier,
};

export type ClientAuthMethod = 'none' | 'client_secret_post' | 'client_secret_basic';

export const SUPPORTED_CLIENT_AUTH_METHODS: readonly ClientAuthMethod[] = [
  'none',
  'client_secret_post',
  'client_secret_basic',
] as const;

export const DEFAULT_SCOPES_SUPPORTED: readonly string[] = ['mcp:tools'] as const;

export interface StoredClientRecord {
  client_id: string;
  client_secret_hash?: string;
  client_id_issued_at: number;
  client_secret_expires_at?: number;
  redirect_uris: string[];
  token_endpoint_auth_method: ClientAuthMethod;
  grant_types: string[];
  response_types: string[];
  client_name?: string;
  client_uri?: string;
  logo_uri?: string;
  scope?: string;
  contacts?: string[];
  tos_uri?: string;
  policy_uri?: string;
  jwks_uri?: string;
  software_id?: string;
  software_version?: string;
}

export interface StoredAccessTokenRecord {
  tokenHash: string;
  clientId: string;
  scopes: string[];
  resource?: string;
  familyId: string;
  issuedAt: number;
  expiresAt: number;
}

export interface StoredRefreshTokenRecord {
  tokenHash: string;
  clientId: string;
  scopes: string[];
  resource?: string;
  familyId: string;
  issuedAt: number;
  expiresAt: number;
  rotatedAt?: number;
  graceExpiresAt?: number;
  replacedByTokenHash?: string;
  revokedAt?: number;
}

export interface PersistedOAuthStore {
  version: 1;
  clients: Record<string, StoredClientRecord>;
  refreshTokens: Record<string, StoredRefreshTokenRecord>;
  accessTokens: Record<string, StoredAccessTokenRecord>;
}

export interface StaticClientConfig {
  clientId: string;
  clientSecret?: string;
  redirectUris?: string[];
  clientName?: string;
}

export interface OAuthProviderOptions {
  dataDir: string;
  publicBaseUrl: string;
  oauthApprovalSecret: string;
  isApprovalSecretEphemeral?: boolean;
  oauthStaticClientId?: string;
  oauthStaticClientSecret?: string;
  staticRedirectUris?: string[];
  maxDcrClients?: number;
  storeFilePath?: string;
  accessTokenTtlSeconds?: number;
  refreshTokenTtlSeconds?: number;
  authCodeTtlSeconds?: number;
  consentTtlSeconds?: number;
  refreshGraceWindowMs?: number;
  scopesSupported?: string[];
}

export interface PendingConsentSession {
  csrfToken: string;
  clientId: string;
  clientName: string;
  redirectUri: string;
  redirectUriExplicit: boolean;
  codeChallenge: string;
  codeChallengeMethod: 'S256';
  scopes: string[];
  state?: string;
  resource?: string;
  createdAt: number;
  expiresAt: number;
  failedAttempts?: number;
}

export interface StoredAuthCodeRecord {
  codeHash: string;
  clientId: string;
  redirectUri: string;
  redirectUriExplicit: boolean;
  codeChallenge: string;
  codeChallengeMethod: 'S256';
  scopes: string[];
  resource?: string;
  issuedAt: number;
  expiresAt: number;
  usedAt?: number;
  issuedFamilyId?: string;
}

export interface OAuthRouterOptions {
  provider: OAuthServerProvider & {
    publicBaseUrl: string;
    scopesSupported: string[];
    initialize(): Promise<void>;
    createConsentSession(input: {
      client: OAuthClientInformationFull;
      redirectUri: string;
      redirectUriExplicit?: boolean;
      codeChallenge: string;
      scopes: string[];
      state?: string;
      resource?: string;
      failedAttempts?: number;
    }): PendingConsentSession;
    getConsentSession(csrfToken: string): PendingConsentSession | undefined;
    approveConsentSession(input: {
      csrfToken: string;
      approvalSecret: string;
      clientId?: string;
      redirectUri?: string;
      codeChallenge?: string;
      state?: string;
      scope?: string;
      resource?: string;
    }): Promise<{ code: string; redirectUri: string; state?: string }>;
    denyConsentSession(csrfToken: string): { redirectUri: string; state?: string } | undefined;
    authenticateClient(clientId: string, clientSecret?: string): Promise<OAuthClientInformationFull>;
    registerDynamicClient(input: unknown): Promise<OAuthClientInformationFull>;
    isRedirectUriAllowed(clientId: string, redirectUri: string): Promise<boolean>;
    isAcceptableResource(resourceUrl: string, requestBaseUrl?: string): boolean;
    store: {
      isStaticClient(clientId: string): boolean;
    };
    exchangeAuthorizationCode(
      client: OAuthClientInformationFull,
      authorizationCode: string,
      codeVerifier?: string,
      redirectUri?: string,
      resource?: URL,
      requestBaseUrl?: string
    ): Promise<OAuthTokens>;
    exchangeRefreshToken(
      client: OAuthClientInformationFull,
      refreshToken: string,
      scopes?: string[],
      resource?: URL,
      requestBaseUrl?: string
    ): Promise<OAuthTokens>;
  };
  config?: {
    publicBaseUrl: string;
    dataDir?: string;
    auditLogDir?: string;
    geminiHomeDir?: string;
    osBlockedPaths?: string[];
    allowedTunnelHosts?: string[];
    trustedProxyIps?: string[];
    allowDcr?: boolean;
    dcrAccessToken?: string;
    auditFailClosed?: boolean;
  };
  scopesSupported?: string[];
  resourceName?: string;
  rateLimit?:
    | false
    | {
        windowMs?: number;
        maxRequests?: number;
      };
}

export interface RequireMcpAuthOptions {
  verifier: OAuthTokenVerifier;
  config?: {
    publicBaseUrl: string;
    allowedTunnelHosts?: string[];
    trustedProxyIps?: string[];
  };
  publicBaseUrl?: string;
  requiredScopes?: string[];
}
