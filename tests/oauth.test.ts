import crypto from 'node:crypto';
import fsPromises from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import express, { type Express } from 'express';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  OAuthClientInformationFullSchema,
  OAuthMetadataSchema,
  OAuthProtectedResourceMetadataSchema,
  OAuthTokensSchema,
} from '@modelcontextprotocol/sdk/shared/auth.js';
import { loadConfig } from '../src/config.js';
import { AgyOAuthProvider, createOAuthProvider } from '../src/oauth/provider.js';
import { createOAuthRouter, requireMcpAuth } from '../src/oauth/router.js';
import type { OAuthProviderOptions } from '../src/oauth/types.js';
import { loadAccessPolicy, saveAccessPolicy } from '../src/security/access-policy.js';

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
  if (!match || !match[1]) {
    throw new Error(`Could not find csrf_token in HTML response:\n${html}`);
  }
  return match[1];
}

function buildTestApp(
  provider: AgyOAuthProvider,
  options?: {
    requiredScopes?: string[];
    rateLimit?: false;
    allowedTunnelHosts?: string[];
    dataDir?: string;
    osBlockedPaths?: string[];
    auditLogDir?: string;
    geminiHomeDir?: string;
  }
): Express {
  const app = express();
  app.use(
    createOAuthRouter({
      provider,
      config: {
        publicBaseUrl: provider.publicBaseUrl,
        ...(options?.allowedTunnelHosts ? { allowedTunnelHosts: options.allowedTunnelHosts } : {}),
        ...(options?.dataDir ? { dataDir: options.dataDir } : {}),
        ...(options?.osBlockedPaths ? { osBlockedPaths: options.osBlockedPaths } : {}),
        ...(options?.auditLogDir ? { auditLogDir: options.auditLogDir } : {}),
        ...(options?.geminiHomeDir ? { geminiHomeDir: options.geminiHomeDir } : {}),
      },
      rateLimit: options?.rateLimit ?? false,
    })
  );

  const authMiddleware = requireMcpAuth({
    verifier: provider,
    config: { publicBaseUrl: provider.publicBaseUrl },
    requiredScopes: options?.requiredScopes,
  });

  app.get('/mcp', authMiddleware, (req, res) => {
    res.status(200).json({
      ok: true,
      auth: {
        clientId: req.auth?.clientId,
        scopes: req.auth?.scopes,
        expiresAt: req.auth?.expiresAt,
        resource: req.auth?.resource?.href,
      },
    });
  });

  app.post('/mcp', authMiddleware, (req, res) => {
    res.status(200).json({ ok: true, clientId: req.auth?.clientId });
  });

  return app;
}

async function authorizeAndGetCode(params: {
  app: Express;
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  approvalSecret: string;
  scope?: string;
  state?: string;
  resource?: string;
  forwardedHeaders?: Record<string, string>;
}): Promise<{ code: string; state?: string }> {
  const query = new URLSearchParams({
    response_type: 'code',
    client_id: params.clientId,
    redirect_uri: params.redirectUri,
    code_challenge: params.codeChallenge,
    code_challenge_method: 'S256',
  });
  if (params.scope !== undefined) {
    query.set('scope', params.scope);
  }
  if (params.state !== undefined) {
    query.set('state', params.state);
  }
  if (params.resource !== undefined) {
    query.set('resource', params.resource);
  }

  let getReq = request(params.app).get(`/oauth/authorize?${query.toString()}`);
  if (params.forwardedHeaders) {
    for (const [k, v] of Object.entries(params.forwardedHeaders)) {
      getReq = getReq.set(k, v);
    }
  }
  const consentRes = await getReq;
  expect(consentRes.status).toBe(200);
  const csrfToken = extractCsrfToken(consentRes.text);

  let postReq = request(params.app)
    .post('/oauth/authorize')
    .type('form')
    .send({
      csrf_token: csrfToken,
      client_id: params.clientId,
      redirect_uri: params.redirectUri,
      code_challenge: params.codeChallenge,
      ...(params.state !== undefined ? { state: params.state } : {}),
      ...(params.scope !== undefined ? { scope: params.scope } : {}),
      ...(params.resource !== undefined ? { resource: params.resource } : {}),
      approval_secret: params.approvalSecret,
      decision: 'approve',
    });
  if (params.forwardedHeaders) {
    for (const [k, v] of Object.entries(params.forwardedHeaders)) {
      postReq = postReq.set(k, v);
    }
  }

  const approveRes = await postReq;
  expect(approveRes.status).toBe(302);
  const location = approveRes.headers.location;
  expect(location).toBeTruthy();
  const redirectUrl = new URL(location);
  const code = redirectUrl.searchParams.get('code');
  expect(code).toBeTruthy();
  return {
    code: code!,
    state: redirectUrl.searchParams.get('state') ?? undefined,
  };
}

describe('OAuth 2.1 + PKCE Server', () => {
  let tempDir: string;
  const approvalSecret = 'super-secret-owner-passphrase-123';

  beforeEach(async () => {
    tempDir = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'agy-mcp-oauth-test-'));
  });

  afterEach(async () => {
    vi.useRealTimers();
    await fsPromises.rm(tempDir, { recursive: true, force: true });
  });

  function createTestProvider(overrides?: Partial<OAuthProviderOptions>): AgyOAuthProvider {
    const cfg = loadConfig({
      PORT: '3000',
      HOST: '127.0.0.1',
      DATA_DIR: tempDir,
      OAUTH_APPROVAL_SECRET: approvalSecret,
    });
    return createOAuthProvider({
      dataDir: cfg.dataDir,
      publicBaseUrl: overrides?.publicBaseUrl ?? cfg.publicBaseUrl,
      oauthApprovalSecret: overrides?.oauthApprovalSecret ?? cfg.oauthApprovalSecret,
      isApprovalSecretEphemeral: overrides?.isApprovalSecretEphemeral ?? false,
      oauthStaticClientId: overrides?.oauthStaticClientId,
      oauthStaticClientSecret: overrides?.oauthStaticClientSecret,
      staticRedirectUris: overrides?.staticRedirectUris,
      accessTokenTtlSeconds: overrides?.accessTokenTtlSeconds,
      refreshTokenTtlSeconds: overrides?.refreshTokenTtlSeconds,
      authCodeTtlSeconds: overrides?.authCodeTtlSeconds,
      refreshGraceWindowMs: overrides?.refreshGraceWindowMs,
    });
  }

  describe('Discovery Endpoints (RFC 8414 & RFC 9728)', () => {
    it('serves RFC 8414 and both RFC 9728 metadata endpoints matching SDK schemas', async () => {
      const provider = createTestProvider({ publicBaseUrl: 'https://mcp.example.com' });
      const app = buildTestApp(provider);

      const asRes = await request(app).get('/.well-known/oauth-authorization-server');
      expect(asRes.status).toBe(200);
      expect(asRes.headers['access-control-allow-origin']).toBe('*');

      const parsedAs = OAuthMetadataSchema.parse(asRes.body);
      expect(parsedAs).toMatchObject({
        issuer: 'https://mcp.example.com',
        authorization_endpoint: 'https://mcp.example.com/oauth/authorize',
        token_endpoint: 'https://mcp.example.com/oauth/token',
        registration_endpoint: 'https://mcp.example.com/oauth/register',
        revocation_endpoint: 'https://mcp.example.com/oauth/revoke',
        code_challenge_methods_supported: ['S256'],
        grant_types_supported: ['authorization_code', 'refresh_token'],
        token_endpoint_auth_methods_supported: ['none', 'client_secret_post', 'client_secret_basic'],
        response_types_supported: ['code'],
      });

      for (const prmPath of [
        '/.well-known/oauth-protected-resource',
        '/.well-known/oauth-protected-resource/mcp',
      ]) {
        const prmRes = await request(app).get(prmPath);
        expect(prmRes.status).toBe(200);
        expect(prmRes.headers['access-control-allow-origin']).toBe('*');
        const parsedPrm = OAuthProtectedResourceMetadataSchema.parse(prmRes.body);
        expect(parsedPrm).toMatchObject({
          resource: 'https://mcp.example.com/mcp',
          authorization_servers: ['https://mcp.example.com'],
        });
      }
    });

    it('derives public base URL from X-Forwarded-Proto and Host/X-Forwarded-Host behind Cloudflare Tunnel', async () => {
      const provider = createTestProvider({ publicBaseUrl: 'http://127.0.0.1:3000' });
      const app = buildTestApp(provider, { allowedTunnelHosts: ['proxy.example.org'] });

      const prmRes = await request(app)
        .get('/.well-known/oauth-protected-resource/mcp')
        .set('X-Forwarded-Proto', 'https')
        .set('Host', 'demo-tunnel.trycloudflare.com');

      expect(prmRes.status).toBe(200);
      expect(prmRes.body.resource).toBe('https://demo-tunnel.trycloudflare.com/mcp');
      expect(prmRes.body.authorization_servers).toEqual(['https://demo-tunnel.trycloudflare.com']);

      const asRes = await request(app)
        .get('/.well-known/oauth-authorization-server')
        .set('X-Forwarded-Proto', 'https')
        .set('X-Forwarded-Host', 'proxy.example.org');

      expect(asRes.status).toBe(200);
      expect(asRes.body.issuer).toBe('https://proxy.example.org');
      expect(asRes.body.token_endpoint).toBe('https://proxy.example.org/oauth/token');
    });

    it('ignores plain Host spoofing and malformed forwarded headers', async () => {
      const provider = createTestProvider({ publicBaseUrl: 'http://127.0.0.1:3000' });
      const app = buildTestApp(provider);

      const spoofedHost = await request(app)
        .get('/.well-known/oauth-protected-resource')
        .set('Host', 'evil.attacker.com');
      expect(spoofedHost.body.resource).toBe('http://127.0.0.1:3000/mcp');

      const badForwarded = await request(app)
        .get('/.well-known/oauth-protected-resource')
        .set('X-Forwarded-Proto', 'https')
        .set('X-Forwarded-Host', 'evil.com/path@bad');
      expect(badForwarded.body.resource).toBe('http://127.0.0.1:3000/mcp');
    });
  });

  describe('Dynamic Client Registration (RFC 7591)', () => {
    it('registers confidential and public clients with valid HTTPS or loopback redirect URIs', async () => {
      const provider = createTestProvider();
      const app = buildTestApp(provider);

      const confRes = await request(app)
        .post('/oauth/register')
        .send({
          client_name: 'Gemini Client',
          redirect_uris: ['https://gemini.example.com/callback', 'http://127.0.0.1:6274/oauth/callback'],
          token_endpoint_auth_method: 'client_secret_post',
        });

      expect(confRes.status).toBe(201);
      expect(confRes.headers['cache-control']).toBe('no-store');
      const confClient = OAuthClientInformationFullSchema.parse(confRes.body);
      expect(confClient.client_id).toBeTruthy();
      expect(confClient.client_secret).toBeTruthy();
      expect(confClient.token_endpoint_auth_method).toBe('client_secret_post');

      const pubRes = await request(app)
        .post('/oauth/register')
        .send({
          client_name: 'CLI Public Client',
          redirect_uris: ['http://localhost:8910/cb'],
          token_endpoint_auth_method: 'none',
        });

      expect(pubRes.status).toBe(201);
      const pubClient = OAuthClientInformationFullSchema.parse(pubRes.body);
      expect(pubClient.client_id).toBeTruthy();
      expect(pubClient.client_secret).toBeUndefined();
      expect(pubClient.token_endpoint_auth_method).toBe('none');
    });

    it('rejects non-loopback HTTP, wildcard, fragment, javascript:, and empty redirect_uris', async () => {
      const provider = createTestProvider();
      const app = buildTestApp(provider);

      const invalidPayloads = [
        { redirect_uris: [] },
        { redirect_uris: ['http://remote-client.example.com/cb'] },
        { redirect_uris: ['https://*.example.com/cb'] },
        { redirect_uris: ['https://example.com/*'] },
        { redirect_uris: ['https://example.com/cb#frag'] },
        { redirect_uris: ['javascript:alert(1)'] },
        { redirect_uris: ['https://user:pass@example.com/cb'] },
        {
          redirect_uris: ['https://example.com/cb'],
          token_endpoint_auth_method: 'private_key_jwt',
        },
        {
          redirect_uris: ['https://example.com/cb'],
          response_types: ['token'],
        },
      ];

      for (const payload of invalidPayloads) {
        const res = await request(app).post('/oauth/register').send(payload);
        expect(res.status).toBe(400);
        expect(res.body.error).toBe('invalid_client_metadata');
      }

      const badJsonRes = await request(app)
        .post('/oauth/register')
        .set('Content-Type', 'application/json')
        .send('{bad json');
      expect(badJsonRes.status).toBe(400);
      expect(badJsonRes.body.error).toBe('invalid_request');
    });
  });

  describe('Static Client Fallback', () => {
    it('supports client_secret_basic and client_secret_post with configured or HTTPS redirect URIs', async () => {
      const provider = createTestProvider({
        oauthStaticClientId: 'static-gemini-id',
        oauthStaticClientSecret: 'static-gemini-secret-xyz',
        staticRedirectUris: ['https://gemini.example.com/oauth/callback'],
      });
      const app = buildTestApp(provider);
      const { codeVerifier, codeChallenge } = createPkcePair();
      const redirectUri = 'https://gemini.example.com/oauth/callback';

      // Invalid non-HTTPS non-loopback redirect URI must be rejected directly
      const badRedirectRes = await request(app).get(
        `/oauth/authorize?${new URLSearchParams({
          response_type: 'code',
          client_id: 'static-gemini-id',
          redirect_uri: 'http://evil.example.com/cb',
          code_challenge: codeChallenge,
          code_challenge_method: 'S256',
        }).toString()}`
      );
      expect(badRedirectRes.status).toBe(400);

      // Authorize with valid HTTPS redirect URI
      const { code } = await authorizeAndGetCode({
        app,
        clientId: 'static-gemini-id',
        redirectUri,
        codeChallenge,
        approvalSecret,
        state: 'st-basic',
      });

      // Exchange via client_secret_basic
      const basicHeader = `Basic ${Buffer.from(
        'static-gemini-id:static-gemini-secret-xyz',
        'utf8'
      ).toString('base64')}`;

      const tokenRes = await request(app)
        .post('/oauth/token')
        .set('Authorization', basicHeader)
        .type('form')
        .send({
          grant_type: 'authorization_code',
          code,
          code_verifier: codeVerifier,
          redirect_uri: redirectUri,
        });

      expect(tokenRes.status).toBe(200);
      const tokens = OAuthTokensSchema.parse(tokenRes.body);
      expect(tokens.access_token).toBeTruthy();
      expect(tokens.refresh_token).toBeTruthy();

      // Refresh via client_secret_post
      const refreshRes = await request(app)
        .post('/oauth/token')
        .type('form')
        .send({
          grant_type: 'refresh_token',
          client_id: 'static-gemini-id',
          client_secret: 'static-gemini-secret-xyz',
          refresh_token: tokens.refresh_token!,
        });

      expect(refreshRes.status).toBe(200);
      expect(refreshRes.body.access_token).toBeTruthy();
      expect(refreshRes.body.refresh_token).not.toBe(tokens.refresh_token);

      // Wrong secret via Basic returns 401 with WWW-Authenticate: Basic
      const badBasicRes = await request(app)
        .post('/oauth/token')
        .set(
          'Authorization',
          `Basic ${Buffer.from('static-gemini-id:wrong-secret', 'utf8').toString('base64')}`
        )
        .type('form')
        .send({
          grant_type: 'refresh_token',
          refresh_token: refreshRes.body.refresh_token,
        });
      expect(badBasicRes.status).toBe(401);
      expect(badBasicRes.headers['www-authenticate']).toContain('Basic');
      expect(badBasicRes.body.error).toBe('invalid_client');
    });

    it('restricts static client redirect_uris when staticRedirectUris is explicitly configured', async () => {
      const provider = createTestProvider({
        oauthStaticClientId: 'static-locked',
        oauthStaticClientSecret: 'secret-locked',
        staticRedirectUris: ['https://allowed.example.com/cb'],
      });
      const app = buildTestApp(provider);
      const { codeChallenge } = createPkcePair();

      const disallowed = await request(app).get(
        `/oauth/authorize?${new URLSearchParams({
          response_type: 'code',
          client_id: 'static-locked',
          redirect_uri: 'https://other.example.com/cb',
          code_challenge: codeChallenge,
          code_challenge_method: 'S256',
        }).toString()}`
      );
      expect(disallowed.status).toBe(400);
      expect(disallowed.body.error).toBe('invalid_request');
    });
  });

  describe('Consent UI, Approval Secret & PKCE Flow', () => {
    it('escapes HTML in consent UI and enforces CSRF + approval_secret', async () => {
      const provider = createTestProvider();
      const app = buildTestApp(provider);

      const regRes = await request(app)
        .post('/oauth/register')
        .send({
          client_name: '<script>alert("xss")</script>',
          redirect_uris: ['http://127.0.0.1:4321/callback'],
          token_endpoint_auth_method: 'none',
        });
      expect(regRes.status).toBe(201);
      const clientId = regRes.body.client_id as string;
      const redirectUri = 'http://127.0.0.1:4321/callback';
      const { codeVerifier, codeChallenge } = createPkcePair();

      const consentRes = await request(app).get(
        `/oauth/authorize?${new URLSearchParams({
          response_type: 'code',
          client_id: clientId,
          redirect_uri: redirectUri,
          code_challenge: codeChallenge,
          code_challenge_method: 'S256',
          scope: 'mcp:tools',
          state: 'state-123',
        }).toString()}`
      );
      expect(consentRes.status).toBe(200);
      expect(consentRes.headers['x-frame-options']).toBe('DENY');
      expect(consentRes.headers['cache-control']).toBe('no-store');
      expect(consentRes.text).not.toContain('<script>alert("xss")</script>');
      expect(consentRes.text).toContain('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;');
      expect(consentRes.text).toContain('http://127.0.0.1:4321/callback');
      expect(consentRes.text).toContain('mcp:tools');

      const csrf1 = extractCsrfToken(consentRes.text);

      // Missing / wrong approval secret must return 403 and NOT redirect with a code
      const wrongSecretRes = await request(app)
        .post('/oauth/authorize')
        .type('form')
        .send({
          csrf_token: csrf1,
          client_id: clientId,
          redirect_uri: redirectUri,
          code_challenge: codeChallenge,
          state: 'state-123',
          scope: 'mcp:tools',
          approval_secret: 'wrong-passphrase',
          decision: 'approve',
        });
      expect(wrongSecretRes.status).toBe(403);
      expect(wrongSecretRes.headers.location).toBeUndefined();

      // Replaying consumed csrf1 must fail with 403 even with the right secret
      const replayCsrfRes = await request(app)
        .post('/oauth/authorize')
        .type('form')
        .send({
          csrf_token: csrf1,
          approval_secret: approvalSecret,
          decision: 'approve',
        });
      expect(replayCsrfRes.status).toBe(403);

      // Cross-origin Origin header must be rejected
      const csrf2 = extractCsrfToken(wrongSecretRes.text);
      const crossOriginRes = await request(app)
        .post('/oauth/authorize')
        .set('Origin', 'https://evil.example.com')
        .type('form')
        .send({
          csrf_token: csrf2,
          approval_secret: approvalSecret,
          decision: 'approve',
        });
      expect(crossOriginRes.status).toBe(403);

      // Retry with fresh CSRF token from the 403 page and valid approval secret succeeds
      const approveRes = await request(app)
        .post('/oauth/authorize')
        .type('form')
        .send({
          csrf_token: csrf2,
          client_id: clientId,
          redirect_uri: redirectUri,
          code_challenge: codeChallenge,
          state: 'state-123',
          scope: 'mcp:tools',
          approval_secret: approvalSecret,
          decision: 'approve',
        });
      expect(approveRes.status).toBe(302);
      const callback = new URL(approveRes.headers.location);
      expect(callback.searchParams.get('state')).toBe('state-123');
      const code = callback.searchParams.get('code')!;
      expect(code).toBeTruthy();

      // Exchange code with valid PKCE verifier
      const tokenRes = await request(app)
        .post('/oauth/token')
        .type('form')
        .send({
          grant_type: 'authorization_code',
          client_id: clientId,
          code,
          code_verifier: codeVerifier,
          redirect_uri: redirectUri,
        });
      expect(tokenRes.status).toBe(200);
      expect(tokenRes.body.access_token).toBeTruthy();
    });

    it('handles Origin: null safely (rejects cross-site, allows same-origin) and Cf-Visitor HTTPS tunnels', async () => {
      const provider = createTestProvider();
      const app = buildTestApp(provider);

      const regRes = await request(app)
        .post('/oauth/register')
        .send({
          client_name: 'Cloudflare Tunnel Client',
          redirect_uris: ['https://oauth-redirect.googleusercontent.com/r/demo'],
          token_endpoint_auth_method: 'client_secret_post',
        });
      expect(regRes.status).toBe(201);
      const clientId = regRes.body.client_id as string;
      const redirectUri = 'https://oauth-redirect.googleusercontent.com/r/demo';
      const { codeChallenge } = createPkcePair();

      const consent1 = await request(app)
        .get(
          `/oauth/authorize?${new URLSearchParams({
            response_type: 'code',
            client_id: clientId,
            redirect_uri: redirectUri,
            code_challenge: codeChallenge,
            code_challenge_method: 'S256',
          }).toString()}`
        )
        .set('Host', 'demo.trycloudflare.com')
        .set('Cf-Visitor', '{"scheme":"https"}');
      expect(consent1.status).toBe(200);
      expect(consent1.headers['referrer-policy']).toBe('same-origin');
      const csrf1 = extractCsrfToken(consent1.text);

      // Origin: null + Sec-Fetch-Site: cross-site must be rejected
      const crossSiteNull = await request(app)
        .post('/oauth/authorize')
        .set('Host', 'demo.trycloudflare.com')
        .set('Origin', 'null')
        .set('Sec-Fetch-Site', 'cross-site')
        .type('form')
        .send({
          csrf_token: csrf1,
          approval_secret: approvalSecret,
          decision: 'approve',
        });
      expect(crossSiteNull.status).toBe(403);

      // Origin: null + Sec-Fetch-Site: same-origin succeeds with valid CSRF & approval_secret
      const sameOriginNull = await request(app)
        .post('/oauth/authorize')
        .set('Host', 'demo.trycloudflare.com')
        .set('Origin', 'null')
        .set('Sec-Fetch-Site', 'same-origin')
        .type('form')
        .send({
          csrf_token: csrf1,
          approval_secret: approvalSecret,
          decision: 'approve',
        });
      expect(sameOriginNull.status).toBe(302);
      expect(new URL(sameOriginNull.headers.location).searchParams.get('code')).toBeTruthy();

      // Cf-Visitor https + matching HTTPS Origin succeeds even without X-Forwarded-Proto
      const consent2 = await request(app)
        .get(
          `/oauth/authorize?${new URLSearchParams({
            response_type: 'code',
            client_id: clientId,
            redirect_uri: redirectUri,
            code_challenge: codeChallenge,
            code_challenge_method: 'S256',
          }).toString()}`
        )
        .set('Host', 'demo.trycloudflare.com')
        .set('Cf-Visitor', '{"scheme":"https"}');
      const csrf2 = extractCsrfToken(consent2.text);

      const cfVisitorApprove = await request(app)
        .post('/oauth/authorize')
        .set('Host', 'demo.trycloudflare.com')
        .set('Cf-Visitor', '{"scheme":"https"}')
        .set('Origin', 'https://demo.trycloudflare.com')
        .type('form')
        .send({
          csrf_token: csrf2,
          approval_secret: approvalSecret,
          decision: 'approve',
        });
      expect(cfVisitorApprove.status).toBe(302);
      expect(new URL(cfVisitorApprove.headers.location).searchParams.get('code')).toBeTruthy();
    });

    it('rejects PKCE code_challenge_method=plain, verifier mismatch, redirect mismatch, code reuse, and expired code', async () => {
      const provider = createTestProvider({ authCodeTtlSeconds: 300 });
      const app = buildTestApp(provider);

      const regRes = await request(app)
        .post('/oauth/register')
        .send({
          redirect_uris: ['http://127.0.0.1:5000/cb', 'http://127.0.0.1:5001/cb'],
          token_endpoint_auth_method: 'none',
        });
      const clientId = regRes.body.client_id as string;
      const redirectUri = 'http://127.0.0.1:5000/cb';

      // Reject plain challenge method via error redirect
      const plainRes = await request(app).get(
        `/oauth/authorize?${new URLSearchParams({
          response_type: 'code',
          client_id: clientId,
          redirect_uri: redirectUri,
          code_challenge: 'plain-challenge-value',
          code_challenge_method: 'plain',
          state: 'st-plain',
        }).toString()}`
      );
      expect(plainRes.status).toBe(302);
      const plainLoc = new URL(plainRes.headers.location);
      expect(plainLoc.searchParams.get('error')).toBe('invalid_request');
      expect(plainLoc.searchParams.get('state')).toBe('st-plain');

      // 1) PKCE verifier mismatch rejection
      const pair1 = createPkcePair();
      const { code: code1 } = await authorizeAndGetCode({
        app,
        clientId,
        redirectUri,
        codeChallenge: pair1.codeChallenge,
        approvalSecret,
      });
      const wrongVerifier = createPkcePair().codeVerifier;
      const mismatchRes = await request(app)
        .post('/oauth/token')
        .type('form')
        .send({
          grant_type: 'authorization_code',
          client_id: clientId,
          code: code1,
          code_verifier: wrongVerifier,
          redirect_uri: redirectUri,
        });
      expect(mismatchRes.status).toBe(400);
      expect(mismatchRes.body.error).toBe('invalid_grant');

      // 2) redirect_uri mismatch rejection
      const pair2 = createPkcePair();
      const { code: code2 } = await authorizeAndGetCode({
        app,
        clientId,
        redirectUri,
        codeChallenge: pair2.codeChallenge,
        approvalSecret,
      });
      const badRedirectToken = await request(app)
        .post('/oauth/token')
        .type('form')
        .send({
          grant_type: 'authorization_code',
          client_id: clientId,
          code: code2,
          code_verifier: pair2.codeVerifier,
          redirect_uri: 'http://127.0.0.1:5001/cb',
        });
      expect(badRedirectToken.status).toBe(400);
      expect(badRedirectToken.body.error).toBe('invalid_grant');

      // 3) Auth code replay revokes the previously issued token family
      const pair3 = createPkcePair();
      const { code: code3 } = await authorizeAndGetCode({
        app,
        clientId,
        redirectUri,
        codeChallenge: pair3.codeChallenge,
        approvalSecret,
      });
      const okToken = await request(app)
        .post('/oauth/token')
        .type('form')
        .send({
          grant_type: 'authorization_code',
          client_id: clientId,
          code: code3,
          code_verifier: pair3.codeVerifier,
          redirect_uri: redirectUri,
        });
      expect(okToken.status).toBe(200);
      const issuedAccess = okToken.body.access_token as string;

      // Before replay, token works
      expect(
        (await request(app).get('/mcp').set('Authorization', `Bearer ${issuedAccess}`)).status
      ).toBe(200);

      // Replay auth code
      const replayRes = await request(app)
        .post('/oauth/token')
        .type('form')
        .send({
          grant_type: 'authorization_code',
          client_id: clientId,
          code: code3,
          code_verifier: pair3.codeVerifier,
          redirect_uri: redirectUri,
        });
      expect(replayRes.status).toBe(400);
      expect(replayRes.body.error).toBe('invalid_grant');

      // Access token issued from replayed code is now revoked
      expect(
        (await request(app).get('/mcp').set('Authorization', `Bearer ${issuedAccess}`)).status
      ).toBe(401);

      // 4) Expired authorization code (5-minute TTL)
      vi.useFakeTimers();
      vi.setSystemTime(new Date('2026-11-30T10:00:00Z'));
      const pair4 = createPkcePair();
      const { code: code4 } = await authorizeAndGetCode({
        app,
        clientId,
        redirectUri,
        codeChallenge: pair4.codeChallenge,
        approvalSecret,
      });
      vi.setSystemTime(new Date('2026-11-30T10:05:01Z'));
      const expiredRes = await request(app)
        .post('/oauth/token')
        .type('form')
        .send({
          grant_type: 'authorization_code',
          client_id: clientId,
          code: code4,
          code_verifier: pair4.codeVerifier,
          redirect_uri: redirectUri,
        });
      expect(expiredRes.status).toBe(400);
      expect(expiredRes.body.error).toBe('invalid_grant');
    });

    it('writes ephemeral startup approval secret to DATA_DIR when OAUTH_APPROVAL_SECRET is unset and fails closed when empty', async () => {
      const ephemeralCfg = loadConfig({
        PORT: '3000',
        HOST: '127.0.0.1',
        DATA_DIR: tempDir,
      });
      expect(ephemeralCfg.isApprovalSecretEphemeral).toBe(true);

      const ephemeralProvider = createOAuthProvider(ephemeralCfg);
      const ephemeralApp = buildTestApp(ephemeralProvider);

      const regRes = await request(ephemeralApp)
        .post('/oauth/register')
        .send({
          redirect_uris: ['http://127.0.0.1:4444/cb'],
          token_endpoint_auth_method: 'none',
        });
      const clientId = regRes.body.client_id as string;
      const { codeChallenge } = createPkcePair();

      const consentRes = await request(ephemeralApp).get(
        `/oauth/authorize?${new URLSearchParams({
          response_type: 'code',
          client_id: clientId,
          redirect_uri: 'http://127.0.0.1:4444/cb',
          code_challenge: codeChallenge,
          code_challenge_method: 'S256',
        }).toString()}`
      );
      expect(consentRes.status).toBe(200);
      const secretFile = path.join(tempDir, 'oauth-approval-secret.txt');
      const diskSecret = (await fsPromises.readFile(secretFile, 'utf8')).trim();
      expect(diskSecret).toBe(ephemeralCfg.oauthApprovalSecret);

      // Empty approval secret fails closed with 503
      const emptySecretProvider = createTestProvider({ oauthApprovalSecret: '' });
      const emptyApp = buildTestApp(emptySecretProvider);
      const reg2 = await request(emptyApp)
        .post('/oauth/register')
        .send({
          redirect_uris: ['http://127.0.0.1:4445/cb'],
          token_endpoint_auth_method: 'none',
        });
      const c2 = await request(emptyApp).get(
        `/oauth/authorize?${new URLSearchParams({
          response_type: 'code',
          client_id: reg2.body.client_id,
          redirect_uri: 'http://127.0.0.1:4445/cb',
          code_challenge: codeChallenge,
          code_challenge_method: 'S256',
        }).toString()}`
      );
      const csrf = extractCsrfToken(c2.text);
      const failClosedRes = await request(emptyApp)
        .post('/oauth/authorize')
        .type('form')
        .send({
          csrf_token: csrf,
          approval_secret: 'anything',
          decision: 'approve',
        });
      expect(failClosedRes.status).toBe(503);
    });

    it('handles owner Deny action with access_denied redirect', async () => {
      const provider = createTestProvider();
      const app = buildTestApp(provider);
      const regRes = await request(app)
        .post('/oauth/register')
        .send({
          redirect_uris: ['http://127.0.0.1:4555/cb'],
          token_endpoint_auth_method: 'none',
        });
      const { codeChallenge } = createPkcePair();
      const consentRes = await request(app).get(
        `/oauth/authorize?${new URLSearchParams({
          response_type: 'code',
          client_id: regRes.body.client_id,
          redirect_uri: 'http://127.0.0.1:4555/cb',
          code_challenge: codeChallenge,
          code_challenge_method: 'S256',
          state: 'deny-state',
        }).toString()}`
      );
      const csrf = extractCsrfToken(consentRes.text);
      const denyRes = await request(app)
        .post('/oauth/authorize')
        .type('form')
        .send({
          csrf_token: csrf,
          decision: 'deny',
        });
      expect(denyRes.status).toBe(302);
      const loc = new URL(denyRes.headers.location);
      expect(loc.searchParams.get('error')).toBe('access_denied');
      expect(loc.searchParams.get('state')).toBe('deny-state');
    });

    it('approves default-role metadata entry without creating a restricted rule with empty allowedFolders', async () => {
      const provider = createTestProvider();
      const app = buildTestApp(provider, { dataDir: tempDir });

      const regRes = await request(app)
        .post('/oauth/register')
        .send({
          client_name: 'Label Only Client',
          redirect_uris: ['http://127.0.0.1:4601/cb'],
          token_endpoint_auth_method: 'none',
        });
      expect(regRes.status).toBe(201);
      const clientId = regRes.body.client_id as string;
      const redirectUri = 'http://127.0.0.1:4601/cb';
      const { codeChallenge } = createPkcePair();

      const consentRes = await request(app).get(
        `/oauth/authorize?${new URLSearchParams({
          response_type: 'code',
          client_id: clientId,
          redirect_uri: redirectUri,
          code_challenge: codeChallenge,
          code_challenge_method: 'S256',
          state: 'meta-default',
        }).toString()}`
      );
      expect(consentRes.status).toBe(200);
      expect(consentRes.text).toContain('id="allowed_folders"');
      expect(consentRes.text).toContain('maxlength="2000"');
      const csrf = extractCsrfToken(consentRes.text);

      const approveRes = await request(app)
        .post('/oauth/authorize')
        .type('form')
        .send({
          csrf_token: csrf,
          client_id: clientId,
          redirect_uri: redirectUri,
          code_challenge: codeChallenge,
          state: 'meta-default',
          approval_secret: approvalSecret,
          client_label: 'Friendly Client',
          access_role: '',
          allowed_folders: '',
          assigned_account: '',
          allowed_accounts: '',
          decision: 'approve',
        });
      expect(approveRes.status).toBe(302);
      expect(new URL(approveRes.headers.location).searchParams.get('code')).toBeTruthy();

      const policy = await loadAccessPolicy(tempDir);
      expect(policy.clients[clientId]).toBeUndefined();
    });

    it('preserves existing restricted rule when re-authorizing with default access_role and updated metadata', async () => {
      const provider = createTestProvider();
      const app = buildTestApp(provider, { dataDir: tempDir });

      const regRes = await request(app)
        .post('/oauth/register')
        .send({
          client_name: 'Existing Restricted Client',
          redirect_uris: ['http://127.0.0.1:4602/cb'],
          token_endpoint_auth_method: 'none',
        });
      const clientId = regRes.body.client_id as string;
      const redirectUri = 'http://127.0.0.1:4602/cb';
      const { codeChallenge } = createPkcePair();

      const nowIso = new Date().toISOString();
      await saveAccessPolicy(tempDir, {
        defaultPolicy: 'first_admin_restrict_others',
        clients: {
          [clientId]: {
            clientId,
            label: 'Old Label',
            role: 'restricted',
            allowedFolders: [],
            createdAt: nowIso,
            updatedAt: nowIso,
          },
        },
      });

      const consentRes = await request(app).get(
        `/oauth/authorize?${new URLSearchParams({
          response_type: 'code',
          client_id: clientId,
          redirect_uri: redirectUri,
          code_challenge: codeChallenge,
          code_challenge_method: 'S256',
        }).toString()}`
      );
      const csrf = extractCsrfToken(consentRes.text);

      const approveRes = await request(app)
        .post('/oauth/authorize')
        .type('form')
        .send({
          csrf_token: csrf,
          client_id: clientId,
          redirect_uri: redirectUri,
          code_challenge: codeChallenge,
          approval_secret: approvalSecret,
          client_label: 'Updated Label',
          access_role: '',
          allowed_folders: '',
          decision: 'approve',
        });
      expect(approveRes.status).toBe(302);

      const policy = await loadAccessPolicy(tempDir);
      expect(policy.clients[clientId]?.role).toBe('restricted');
      expect(policy.clients[clientId]?.label).toBe('Updated Label');
    });

    it('pre-validates role/folder consistency and invalid or blocked paths with HTTP 400, preserving form state without consuming passphrase attempts', async () => {
      const auditLogDir = path.join(tempDir, 'custom-audit-logs');
      const geminiHomeDir = path.join(tempDir, 'custom-gemini-home');
      const provider = createTestProvider();
      const app = buildTestApp(provider, {
        dataDir: tempDir,
        auditLogDir,
        geminiHomeDir,
      });

      const regRes = await request(app)
        .post('/oauth/register')
        .send({
          client_name: 'Policy Validation Client',
          redirect_uris: ['http://127.0.0.1:4603/cb'],
          token_endpoint_auth_method: 'none',
        });
      const clientId = regRes.body.client_id as string;
      const redirectUri = 'http://127.0.0.1:4603/cb';
      const { codeChallenge } = createPkcePair();

      const consentRes = await request(app).get(
        `/oauth/authorize?${new URLSearchParams({
          response_type: 'code',
          client_id: clientId,
          redirect_uri: redirectUri,
          code_challenge: codeChallenge,
          code_challenge_method: 'S256',
          state: 'validate-flow',
        }).toString()}`
      );
      expect(consentRes.status).toBe(200);
      const csrf1 = extractCsrfToken(consentRes.text);

      // 1) Restricted role with empty allowed_folders -> 400 with inline guidance and preserved fields
      const emptyRestrictedRes = await request(app)
        .post('/oauth/authorize')
        .type('form')
        .send({
          csrf_token: csrf1,
          client_id: clientId,
          redirect_uri: redirectUri,
          code_challenge: codeChallenge,
          state: 'validate-flow',
          approval_secret: approvalSecret,
          client_label: 'Project A Client',
          access_role: 'restricted',
          allowed_folders: '   ',
          assigned_account: 'agy2',
          allowed_accounts: 'agy2,agy3',
          decision: 'approve',
        });
      expect(emptyRestrictedRes.status).toBe(400);
      expect(emptyRestrictedRes.headers.location).toBeUndefined();
      expect(emptyRestrictedRes.text).toContain('error-banner');
      expect(emptyRestrictedRes.text).toContain('Restricted access policy requires');
      expect(emptyRestrictedRes.text).toContain('value="Project A Client"');
      expect(emptyRestrictedRes.text).toContain('<option value="restricted" selected>');
      expect(emptyRestrictedRes.text).toContain('value="agy2"');
      expect(emptyRestrictedRes.text).toContain('value="agy2,agy3"');
      expect(emptyRestrictedRes.text).not.toContain(approvalSecret);

      // Old CSRF token must be rotated (single-use)
      const replay1 = await request(app)
        .post('/oauth/authorize')
        .type('form')
        .send({
          csrf_token: csrf1,
          approval_secret: approvalSecret,
          decision: 'approve',
        });
      expect(replay1.status).toBe(403);

      const csrf2 = extractCsrfToken(emptyRestrictedRes.text);
      expect(csrf2).not.toBe(csrf1);

      // 2) allowed_folders provided while access_role is empty -> 400 with inline guidance
      const defaultWithFolderRes = await request(app)
        .post('/oauth/authorize')
        .type('form')
        .send({
          csrf_token: csrf2,
          client_id: clientId,
          redirect_uri: redirectUri,
          code_challenge: codeChallenge,
          state: 'validate-flow',
          approval_secret: approvalSecret,
          client_label: 'Project A Client',
          access_role: '',
          allowed_folders: 'D:\\ProjectA',
          decision: 'approve',
        });
      expect(defaultWithFolderRes.status).toBe(400);
      expect(defaultWithFolderRes.text).toContain('Assigned Project Folders require selecting the Restricted');
      expect(defaultWithFolderRes.text).toContain('value="D:\\ProjectA"');
      expect(defaultWithFolderRes.text).not.toContain(approvalSecret);

      const csrf3 = extractCsrfToken(defaultWithFolderRes.text);

      // 3) Invalid / blocked path in allowed_folders -> 400 (NOT 500), no auth code minted, inputs preserved
      const blockedPathRes = await request(app)
        .post('/oauth/authorize')
        .type('form')
        .send({
          csrf_token: csrf3,
          client_id: clientId,
          redirect_uri: redirectUri,
          code_challenge: codeChallenge,
          state: 'validate-flow',
          approval_secret: approvalSecret,
          client_label: 'Project A Client',
          access_role: 'restricted',
          allowed_folders: '\\\\evil-server\\share',
          assigned_account: 'agy2',
          allowed_accounts: 'agy2,agy3',
          decision: 'approve',
        });
      expect(blockedPathRes.status).toBe(400);
      expect(blockedPathRes.headers.location).toBeUndefined();
      expect(blockedPathRes.text).toContain('error-banner');
      expect(blockedPathRes.text).toContain('only local drive paths are allowed');
      expect(blockedPathRes.text).toContain('value="Project A Client"');
      expect(blockedPathRes.text).toContain('<option value="restricted" selected>');
      expect(blockedPathRes.text).toContain('value="\\\\evil-server\\share"');
      expect(blockedPathRes.text).not.toContain(approvalSecret);

      let nextCsrf = extractCsrfToken(blockedPathRes.text);

      // On Windows, also verify auditLogDir and geminiHomeDir from router config are blocked during consent
      if (process.platform === 'win32') {
        const auditDirBlocked = await request(app)
          .post('/oauth/authorize')
          .type('form')
          .send({
            csrf_token: nextCsrf,
            client_id: clientId,
            redirect_uri: redirectUri,
            code_challenge: codeChallenge,
            state: 'validate-flow',
            approval_secret: approvalSecret,
            access_role: 'restricted',
            allowed_folders: auditLogDir,
            decision: 'approve',
          });
        expect(auditDirBlocked.status).toBe(400);
        expect(auditDirBlocked.text).toContain('Blocked protected');
        nextCsrf = extractCsrfToken(auditDirBlocked.text);

        const geminiDirBlocked = await request(app)
          .post('/oauth/authorize')
          .type('form')
          .send({
            csrf_token: nextCsrf,
            client_id: clientId,
            redirect_uri: redirectUri,
            code_challenge: codeChallenge,
            state: 'validate-flow',
            approval_secret: approvalSecret,
            access_role: 'restricted',
            allowed_folders: geminiHomeDir,
            decision: 'approve',
          });
        expect(geminiDirBlocked.status).toBe(400);
        expect(geminiDirBlocked.text).toContain('Blocked protected');
        nextCsrf = extractCsrfToken(geminiDirBlocked.text);
      }

      // 4) Policy validation errors must NOT have incremented failedAttempts:
      // a wrong passphrase next must still report 4 attempts remaining out of 5.
      const wrongPassAfter400 = await request(app)
        .post('/oauth/authorize')
        .type('form')
        .send({
          csrf_token: nextCsrf,
          client_id: clientId,
          redirect_uri: redirectUri,
          code_challenge: codeChallenge,
          state: 'validate-flow',
          approval_secret: 'wrong-pass',
          client_label: 'Project A Client',
          access_role: 'admin',
          allowed_folders: '',
          assigned_account: 'agy2',
          allowed_accounts: 'agy2,agy3',
          decision: 'approve',
        });
      expect(wrongPassAfter400.status).toBe(403);
      expect(wrongPassAfter400.text).toContain('4 attempts remaining out of 5');

      const finalCsrf = extractCsrfToken(wrongPassAfter400.text);

      // 5) Immediate correction and approval succeeds with 302
      const validFolder = path.join(tempDir, 'valid-project');
      const retryBody =
        process.platform === 'win32'
          ? {
              csrf_token: finalCsrf,
              client_id: clientId,
              redirect_uri: redirectUri,
              code_challenge: codeChallenge,
              state: 'validate-flow',
              approval_secret: approvalSecret,
              client_label: 'Project A Client',
              access_role: 'restricted',
              allowed_folders: validFolder,
              assigned_account: 'agy2',
              allowed_accounts: 'agy2,agy3',
              decision: 'approve',
            }
          : {
              csrf_token: finalCsrf,
              client_id: clientId,
              redirect_uri: redirectUri,
              code_challenge: codeChallenge,
              state: 'validate-flow',
              approval_secret: approvalSecret,
              client_label: 'Project A Client',
              access_role: 'admin',
              allowed_folders: '',
              assigned_account: 'agy2',
              allowed_accounts: 'agy2,agy3',
              decision: 'approve',
            };
      const approveRes = await request(app)
        .post('/oauth/authorize')
        .type('form')
        .send(retryBody);
      expect(approveRes.status).toBe(302);
      const callback = new URL(approveRes.headers.location);
      expect(callback.searchParams.get('code')).toBeTruthy();
      expect(callback.searchParams.get('state')).toBe('validate-flow');

      const policy = await loadAccessPolicy(tempDir);
      expect(policy.clients[clientId]?.label).toBe('Project A Client');
      expect(policy.clients[clientId]?.role).toBe(
        process.platform === 'win32' ? 'restricted' : 'admin'
      );
    });

    it('preserves escaped non-secret fields, clears approval_secret, and displays exact remaining attempts on passphrase retry', async () => {
      const provider = createTestProvider();
      const app = buildTestApp(provider, { dataDir: tempDir });

      const regRes = await request(app)
        .post('/oauth/register')
        .send({
          client_name: 'Retry UX Client',
          redirect_uris: ['http://127.0.0.1:4604/cb'],
          token_endpoint_auth_method: 'none',
        });
      const clientId = regRes.body.client_id as string;
      const redirectUri = 'http://127.0.0.1:4604/cb';
      const { codeChallenge } = createPkcePair();

      const consentRes = await request(app).get(
        `/oauth/authorize?${new URLSearchParams({
          response_type: 'code',
          client_id: clientId,
          redirect_uri: redirectUri,
          code_challenge: codeChallenge,
          code_challenge_method: 'S256',
        }).toString()}`
      );
      let csrf = extractCsrfToken(consentRes.text);

      const xssLabel = 'Admin"><script>alert(1)</script>';
      const badSecret = 'definitely-wrong-secret-xyz';

      for (let attempt = 1; attempt <= 4; attempt += 1) {
        const res = await request(app)
          .post('/oauth/authorize')
          .type('form')
          .send({
            csrf_token: csrf,
            client_id: clientId,
            redirect_uri: redirectUri,
            code_challenge: codeChallenge,
            approval_secret: badSecret,
            client_label: xssLabel,
            access_role: 'admin',
            allowed_folders: '',
            assigned_account: 'primary',
            allowed_accounts: 'primary,agy2',
            decision: 'approve',
          });
        expect(res.status).toBe(403);
        const remaining = 5 - attempt;
        const unit = remaining === 1 ? 'attempt' : 'attempts';
        expect(res.text).toContain(`${remaining} ${unit} remaining out of 5`);
        // Non-secret fields preserved and HTML-escaped
        expect(res.text).not.toContain(xssLabel);
        expect(res.text).toContain(
          'value="Admin&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;"'
        );
        expect(res.text).toContain('<option value="admin" selected>');
        expect(res.text).toContain('value="primary"');
        expect(res.text).toContain('value="primary,agy2"');
        // Passphrase is never echoed back
        expect(res.text).not.toContain(badSecret);

        csrf = extractCsrfToken(res.text);
      }

      // 5th failed attempt hits MAX_APPROVAL_FAILURES and returns 429
      const lockoutRes = await request(app)
        .post('/oauth/authorize')
        .type('form')
        .send({
          csrf_token: csrf,
          client_id: clientId,
          redirect_uri: redirectUri,
          code_challenge: codeChallenge,
          approval_secret: badSecret,
          decision: 'approve',
        });
      expect(lockoutRes.status).toBe(429);
      expect(lockoutRes.text).toContain('Too Many Failed Attempts');
    });
  });

  describe('Refresh Token Rotation, Persistence & Revocation', () => {
    it('persists hashed secrets/tokens to oauth-store.json and survives server restart', async () => {
      const provider1 = createTestProvider();
      const app1 = buildTestApp(provider1);

      const regRes = await request(app1)
        .post('/oauth/register')
        .send({
          client_name: 'Persistent Gemini',
          redirect_uris: ['https://gemini.example.com/cb'],
          token_endpoint_auth_method: 'client_secret_post',
        });
      expect(regRes.status).toBe(201);
      const clientId = regRes.body.client_id as string;
      const clientSecret = regRes.body.client_secret as string;
      const redirectUri = 'https://gemini.example.com/cb';

      const { codeVerifier, codeChallenge } = createPkcePair();
      const { code } = await authorizeAndGetCode({
        app: app1,
        clientId,
        redirectUri,
        codeChallenge,
        approvalSecret,
        scope: 'mcp:tools',
        resource: 'http://127.0.0.1:3000/mcp',
      });

      const tokenRes = await request(app1)
        .post('/oauth/token')
        .type('form')
        .send({
          grant_type: 'authorization_code',
          client_id: clientId,
          client_secret: clientSecret,
          code,
          code_verifier: codeVerifier,
          redirect_uri: redirectUri,
        });
      expect(tokenRes.status).toBe(200);
      const access1 = tokenRes.body.access_token as string;
      const refresh1 = tokenRes.body.refresh_token as string;

      // Verify disk store hashes secrets and never stores plaintext credentials
      const storeFilePath = path.join(tempDir, 'oauth-store.json');
      const rawDiskText = await fsPromises.readFile(storeFilePath, 'utf8');
      expect(rawDiskText).not.toContain(clientSecret);
      expect(rawDiskText).not.toContain(access1);
      expect(rawDiskText).not.toContain(refresh1);

      // Simulate full server restart by instantiating a brand new provider + Express app
      const provider2 = createTestProvider();
      const app2 = buildTestApp(provider2);

      // Previously issued access token remains valid after reload
      const mcpBeforeRefresh = await request(app2)
        .get('/mcp')
        .set('Authorization', `Bearer ${access1}`);
      expect(mcpBeforeRefresh.status).toBe(200);
      expect(mcpBeforeRefresh.body.auth.clientId).toBe(clientId);

      // Previously issued refresh token rotates cleanly after reload
      const refreshRes = await request(app2)
        .post('/oauth/token')
        .type('form')
        .send({
          grant_type: 'refresh_token',
          client_id: clientId,
          client_secret: clientSecret,
          refresh_token: refresh1,
        });
      expect(refreshRes.status).toBe(200);
      expect(refreshRes.body.access_token).not.toBe(access1);
      expect(refreshRes.body.refresh_token).not.toBe(refresh1);

      const mcpAfterRefresh = await request(app2)
        .get('/mcp')
        .set('Authorization', `Bearer ${refreshRes.body.access_token}`);
      expect(mcpAfterRefresh.status).toBe(200);
    });

    it('allows transient retry within grace window and revokes token family on replay outside grace window', async () => {
      vi.useFakeTimers();
      vi.setSystemTime(new Date('2026-11-30T12:00:00Z'));

      const provider = createTestProvider({ refreshGraceWindowMs: 5000 });
      const app = buildTestApp(provider);

      const regRes = await request(app)
        .post('/oauth/register')
        .send({
          redirect_uris: ['http://127.0.0.1:6001/cb'],
          token_endpoint_auth_method: 'none',
        });
      const clientId = regRes.body.client_id as string;
      const { codeVerifier, codeChallenge } = createPkcePair();
      const { code } = await authorizeAndGetCode({
        app,
        clientId,
        redirectUri: 'http://127.0.0.1:6001/cb',
        codeChallenge,
        approvalSecret,
      });

      const tokRes = await request(app)
        .post('/oauth/token')
        .type('form')
        .send({
          grant_type: 'authorization_code',
          client_id: clientId,
          code,
          code_verifier: codeVerifier,
          redirect_uri: 'http://127.0.0.1:6001/cb',
        });
      const rt1 = tokRes.body.refresh_token as string;

      // Rotate RT1 -> RT2
      const rot1 = await request(app)
        .post('/oauth/token')
        .type('form')
        .send({
          grant_type: 'refresh_token',
          client_id: clientId,
          refresh_token: rt1,
        });
      expect(rot1.status).toBe(200);
      const rt2 = rot1.body.refresh_token as string;
      const at2 = rot1.body.access_token as string;

      // Transient client retry within 5s grace window succeeds idempotently
      vi.advanceTimersByTime(2000);
      const retryWithinGrace = await request(app)
        .post('/oauth/token')
        .type('form')
        .send({
          grant_type: 'refresh_token',
          client_id: clientId,
          refresh_token: rt1,
        });
      expect(retryWithinGrace.status).toBe(200);
      expect(retryWithinGrace.body.refresh_token).toBe(rt2);
      expect(retryWithinGrace.body.access_token).toBe(at2);

      // Replay RT1 after grace window expires -> rejected AND revokes entire family (RT2 + AT2)
      vi.advanceTimersByTime(4000);
      const replayAfterGrace = await request(app)
        .post('/oauth/token')
        .type('form')
        .send({
          grant_type: 'refresh_token',
          client_id: clientId,
          refresh_token: rt1,
        });
      expect(replayAfterGrace.status).toBe(400);
      expect(replayAfterGrace.body.error).toBe('invalid_grant');

      // RT2 and AT2 must both be revoked now
      const useRt2 = await request(app)
        .post('/oauth/token')
        .type('form')
        .send({
          grant_type: 'refresh_token',
          client_id: clientId,
          refresh_token: rt2,
        });
      expect(useRt2.status).toBe(400);
      expect(useRt2.body.error).toBe('invalid_grant');

      const useAt2 = await request(app)
        .get('/mcp')
        .set('Authorization', `Bearer ${at2}`);
      expect(useAt2.status).toBe(401);
    });

    it('revokes access and refresh tokens via POST /oauth/revoke (RFC 7009)', async () => {
      const provider = createTestProvider();
      const app = buildTestApp(provider);

      const regRes = await request(app)
        .post('/oauth/register')
        .send({
          redirect_uris: ['http://127.0.0.1:7001/cb'],
          token_endpoint_auth_method: 'none',
        });
      const clientId = regRes.body.client_id as string;
      const pair1 = createPkcePair();
      const { code: code1 } = await authorizeAndGetCode({
        app,
        clientId,
        redirectUri: 'http://127.0.0.1:7001/cb',
        codeChallenge: pair1.codeChallenge,
        approvalSecret,
      });
      const tok1 = await request(app)
        .post('/oauth/token')
        .type('form')
        .send({
          grant_type: 'authorization_code',
          client_id: clientId,
          code: code1,
          code_verifier: pair1.codeVerifier,
          redirect_uri: 'http://127.0.0.1:7001/cb',
        });

      // Revoke access token only
      const revAccess = await request(app)
        .post('/oauth/revoke')
        .type('form')
        .send({
          client_id: clientId,
          token: tok1.body.access_token,
          token_type_hint: 'access_token',
        });
      expect(revAccess.status).toBe(200);
      expect(
        (await request(app).get('/mcp').set('Authorization', `Bearer ${tok1.body.access_token}`)).status
      ).toBe(401);

      // Refresh still works until refresh token itself is revoked
      const refreshed = await request(app)
        .post('/oauth/token')
        .type('form')
        .send({
          grant_type: 'refresh_token',
          client_id: clientId,
          refresh_token: tok1.body.refresh_token,
        });
      expect(refreshed.status).toBe(200);
      expect(
        (await request(app).get('/mcp').set('Authorization', `Bearer ${refreshed.body.access_token}`))
          .status
      ).toBe(200);

      // Revoke refresh token -> invalidates refresh token AND family's access token
      const revRefresh = await request(app)
        .post('/oauth/revoke')
        .type('form')
        .send({
          client_id: clientId,
          token: refreshed.body.refresh_token,
          token_type_hint: 'refresh_token',
        });
      expect(revRefresh.status).toBe(200);

      const useRevokedAccess = await request(app)
        .get('/mcp')
        .set('Authorization', `Bearer ${refreshed.body.access_token}`);
      expect(useRevokedAccess.status).toBe(401);

      const useRevokedRefresh = await request(app)
        .post('/oauth/token')
        .type('form')
        .send({
          grant_type: 'refresh_token',
          client_id: clientId,
          refresh_token: refreshed.body.refresh_token,
        });
      expect(useRevokedRefresh.status).toBe(400);

      // Revoking unknown token returns 200 per RFC 7009
      const revUnknown = await request(app)
        .post('/oauth/revoke')
        .type('form')
        .send({
          client_id: clientId,
          token: 'non-existent-token',
        });
      expect(revUnknown.status).toBe(200);
    });
  });

  describe('/mcp Bearer Protection (requireMcpAuth)', () => {
    it('returns 401 with RFC 9728 WWW-Authenticate on missing, invalid, expired, or wrong-resource tokens and 200 on valid tokens', async () => {
      vi.useFakeTimers();
      vi.setSystemTime(new Date('2026-11-30T14:00:00Z'));

      const provider = createTestProvider({
        publicBaseUrl: 'http://127.0.0.1:3000',
        accessTokenTtlSeconds: 60,
      });
      const app = buildTestApp(provider, { requiredScopes: ['mcp:tools'] });

      // Missing token -> 401 + local resource_metadata
      const noAuth = await request(app).post('/mcp').send({});
      expect(noAuth.status).toBe(401);
      expect(noAuth.headers['www-authenticate']).toContain('Bearer ');
      expect(noAuth.headers['www-authenticate']).toContain(
        'resource_metadata="http://127.0.0.1:3000/.well-known/oauth-protected-resource/mcp"'
      );

      // Missing token via Cloudflare Tunnel forwarded headers -> 401 + tunnel resource_metadata
      const tunnelNoAuth = await request(app)
        .post('/mcp')
        .set('X-Forwarded-Proto', 'https')
        .set('Host', 'my-agy.trycloudflare.com')
        .send({});
      expect(tunnelNoAuth.status).toBe(401);
      expect(tunnelNoAuth.headers['www-authenticate']).toContain(
        'resource_metadata="https://my-agy.trycloudflare.com/.well-known/oauth-protected-resource/mcp"'
      );

      // Invalid token -> 401
      const badToken = await request(app)
        .get('/mcp')
        .set('Authorization', 'Bearer bogus-token-123');
      expect(badToken.status).toBe(401);
      expect(badToken.headers['www-authenticate']).toContain('error="invalid_token"');

      // Register and issue token without required scope -> 403 insufficient_scope
      const regRes = await request(app)
        .post('/oauth/register')
        .send({
          redirect_uris: ['http://127.0.0.1:8088/cb'],
          token_endpoint_auth_method: 'none',
        });
      const clientId = regRes.body.client_id as string;

      const pairNoScope = createPkcePair();
      const { code: codeNoScope } = await authorizeAndGetCode({
        app,
        clientId,
        redirectUri: 'http://127.0.0.1:8088/cb',
        codeChallenge: pairNoScope.codeChallenge,
        approvalSecret,
      });
      const tokNoScope = await request(app)
        .post('/oauth/token')
        .type('form')
        .send({
          grant_type: 'authorization_code',
          client_id: clientId,
          code: codeNoScope,
          code_verifier: pairNoScope.codeVerifier,
          redirect_uri: 'http://127.0.0.1:8088/cb',
        });
      const insufficientRes = await request(app)
        .get('/mcp')
        .set('Authorization', `Bearer ${tokNoScope.body.access_token}`);
      expect(insufficientRes.status).toBe(403);
      expect(insufficientRes.headers['www-authenticate']).toContain('error="insufficient_scope"');

      // Issue valid scoped token via tunnel headers -> 200 on tunnel /mcp, 401 on wrong host/resource
      const pairScoped = createPkcePair();
      const { code: codeScoped } = await authorizeAndGetCode({
        app,
        clientId,
        redirectUri: 'http://127.0.0.1:8088/cb',
        codeChallenge: pairScoped.codeChallenge,
        approvalSecret,
        scope: 'mcp:tools',
        resource: 'https://my-agy.trycloudflare.com/mcp',
        forwardedHeaders: {
          'X-Forwarded-Proto': 'https',
          Host: 'my-agy.trycloudflare.com',
        },
      });
      const tokScoped = await request(app)
        .post('/oauth/token')
        .set('X-Forwarded-Proto', 'https')
        .set('Host', 'my-agy.trycloudflare.com')
        .type('form')
        .send({
          grant_type: 'authorization_code',
          client_id: clientId,
          code: codeScoped,
          code_verifier: pairScoped.codeVerifier,
          redirect_uri: 'http://127.0.0.1:8088/cb',
        });
      expect(tokScoped.status).toBe(200);

      // Valid request on matching resource -> 200 + req.auth attached
      const okMcp = await request(app)
        .get('/mcp')
        .set('X-Forwarded-Proto', 'https')
        .set('Host', 'my-agy.trycloudflare.com')
        .set('Authorization', `Bearer ${tokScoped.body.access_token}`);
      expect(okMcp.status).toBe(200);
      expect(okMcp.body.auth).toMatchObject({
        clientId,
        scopes: ['mcp:tools'],
        resource: 'https://my-agy.trycloudflare.com/mcp',
      });

      // Same token replayed against wrong resource origin -> 401
      const wrongResourceMcp = await request(app)
        .get('/mcp')
        .set('Authorization', `Bearer ${tokScoped.body.access_token}`);
      expect(wrongResourceMcp.status).toBe(401);

      // Advance past 60s access token expiry -> 401
      vi.advanceTimersByTime(61_000);
      const expiredMcp = await request(app)
        .get('/mcp')
        .set('X-Forwarded-Proto', 'https')
        .set('Host', 'my-agy.trycloudflare.com')
        .set('Authorization', `Bearer ${tokScoped.body.access_token}`);
      expect(expiredMcp.status).toBe(401);
    });

    it('rejects duplicate auth methods, cross-client revocation, scope escalation on refresh, and handles concurrent retries safely', async () => {
      const provider = createTestProvider({ refreshGraceWindowMs: 5000 });
      const app = buildTestApp(provider);

      const regA = await request(app)
        .post('/oauth/register')
        .send({
          client_name: 'Client A',
          redirect_uris: ['https://a.example.com/cb'],
          token_endpoint_auth_method: 'client_secret_basic',
        });
      const regB = await request(app)
        .post('/oauth/register')
        .send({
          client_name: 'Client B',
          redirect_uris: ['https://b.example.com/cb'],
          token_endpoint_auth_method: 'client_secret_post',
        });

      const clientA = regA.body as { client_id: string; client_secret: string };
      const clientB = regB.body as { client_id: string; client_secret: string };

      const pairA = createPkcePair();
      const { code } = await authorizeAndGetCode({
        app,
        clientId: clientA.client_id,
        redirectUri: 'https://a.example.com/cb',
        codeChallenge: pairA.codeChallenge,
        approvalSecret,
        scope: 'mcp:tools',
      });

      // Reject simultaneous Basic header and client_secret in body
      const basicA = `Basic ${Buffer.from(`${clientA.client_id}:${clientA.client_secret}`).toString(
        'base64'
      )}`;
      const dualAuthRes = await request(app)
        .post('/oauth/token')
        .set('Authorization', basicA)
        .type('form')
        .send({
          grant_type: 'authorization_code',
          client_id: clientA.client_id,
          client_secret: clientA.client_secret,
          code,
          code_verifier: pairA.codeVerifier,
          redirect_uri: 'https://a.example.com/cb',
        });
      expect(dualAuthRes.status).toBe(400);
      expect(dualAuthRes.body.error).toBe('invalid_request');

      // Normal Basic auth exchange
      const tokRes = await request(app)
        .post('/oauth/token')
        .set('Authorization', basicA)
        .type('form')
        .send({
          grant_type: 'authorization_code',
          code,
          code_verifier: pairA.codeVerifier,
          redirect_uri: 'https://a.example.com/cb',
        });
      expect(tokRes.status).toBe(200);
      const accessA = tokRes.body.access_token as string;
      const refreshA = tokRes.body.refresh_token as string;

      // Client B cannot revoke Client A's token
      const crossRevoke = await request(app)
        .post('/oauth/revoke')
        .type('form')
        .send({
          client_id: clientB.client_id,
          client_secret: clientB.client_secret,
          token: accessA,
        });
      expect(crossRevoke.status).toBe(200);
      expect(
        (await request(app).get('/mcp').set('Authorization', `Bearer ${accessA}`)).status
      ).toBe(200);

      // Refresh scope escalation must fail with invalid_scope
      const escalateRes = await request(app)
        .post('/oauth/token')
        .set('Authorization', basicA)
        .type('form')
        .send({
          grant_type: 'refresh_token',
          refresh_token: refreshA,
          scope: 'mcp:tools admin:all',
        });
      expect(escalateRes.status).toBe(400);
      expect(escalateRes.body.error).toBe('invalid_scope');

      // Concurrent refresh retries with same refresh token must serialize cleanly
      const [r1, r2] = await Promise.all([
        request(app).post('/oauth/token').set('Authorization', basicA).type('form').send({
          grant_type: 'refresh_token',
          refresh_token: refreshA,
        }),
        request(app).post('/oauth/token').set('Authorization', basicA).type('form').send({
          grant_type: 'refresh_token',
          refresh_token: refreshA,
        }),
      ]);
      expect(r1.status).toBe(200);
      expect(r2.status).toBe(200);
      expect(r1.body.refresh_token).toBe(r2.body.refresh_token);

      // Method guards return 405
      const badMethod = await request(app).get('/oauth/token');
      expect(badMethod.status).toBe(405);
    });
  });
});
