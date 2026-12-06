import type { Request, Response } from 'express';

export const SAFE_HOST_PATTERN = /^(?:[a-zA-Z0-9.-]+|\[[0-9a-fA-F:]+\])(?::\d{1,5})?$/;
export const DEFAULT_TRUSTED_PROXY_IPS = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1']);
export const PLAUSIBLE_IP_PATTERN = /^[a-f0-9:.[\]%]{3,64}$/i;

export interface TrustedProxyHostConfig {
  publicBaseUrl: string;
  allowedTunnelHosts?: string[];
  trustedProxyIps?: string[];
}

export function firstHeaderValue(header: string | undefined): string | undefined {
  if (!header) {
    return undefined;
  }
  const first = header.split(',')[0]?.trim();
  return first && first.length > 0 ? first : undefined;
}

export function normalizeIpAddress(rawIp: string | undefined): string | undefined {
  if (!rawIp) {
    return undefined;
  }
  let cleaned = rawIp.trim().toLowerCase();
  const zoneIdx = cleaned.indexOf('%');
  if (zoneIdx !== -1) {
    cleaned = cleaned.slice(0, zoneIdx);
  }
  if (cleaned.startsWith('::ffff:')) {
    const v4 = cleaned.slice('::ffff:'.length);
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(v4)) {
      return v4;
    }
  }
  return cleaned;
}

export function isTrustedProxyRequest(
  req: { ip?: string; socket?: { remoteAddress?: string } },
  config?: Pick<TrustedProxyHostConfig, 'trustedProxyIps'>
): boolean {
  const remoteRaw = req.socket?.remoteAddress ?? req.ip;
  const normalizedRemote = normalizeIpAddress(remoteRaw);
  if (!normalizedRemote) {
    return false;
  }

  const configuredList = config?.trustedProxyIps;
  if (configuredList !== undefined) {
    for (const entry of configuredList) {
      const normalizedEntry = normalizeIpAddress(entry);
      if (normalizedEntry && normalizedEntry === normalizedRemote) {
        return true;
      }
    }
    return false;
  }

  return (
    DEFAULT_TRUSTED_PROXY_IPS.has(normalizedRemote) ||
    DEFAULT_TRUSTED_PROXY_IPS.has(remoteRaw!.trim().toLowerCase())
  );
}

export function extractHostnameFromHostHeader(rawHost: string): string | undefined {
  if (!SAFE_HOST_PATTERN.test(rawHost)) {
    return undefined;
  }
  try {
    return new URL(`http://${rawHost}`).hostname.toLowerCase();
  } catch {
    return undefined;
  }
}

export function isAllowedHostOrTunnel(
  hostname: string,
  config?: TrustedProxyHostConfig
): boolean {
  const lower = hostname.trim().toLowerCase();
  if (!lower) {
    return false;
  }
  if (
    lower === 'localhost' ||
    lower === '127.0.0.1' ||
    lower === '[::1]' ||
    lower === '::1'
  ) {
    return true;
  }
  if (
    (lower.endsWith('.trycloudflare.com') &&
      lower.length > '.trycloudflare.com'.length &&
      !lower.startsWith('.')) ||
    (lower.endsWith('.ts.net') && lower.length > '.ts.net'.length && !lower.startsWith('.'))
  ) {
    return true;
  }
  if (config?.publicBaseUrl) {
    try {
      const parsedPublic = new URL(config.publicBaseUrl);
      if (parsedPublic.hostname.toLowerCase() === lower) {
        return true;
      }
    } catch {
      // ignore malformed URL
    }
  }
  if (config?.allowedTunnelHosts) {
    for (const allowedHost of config.allowedTunnelHosts) {
      const candidate = extractHostnameFromHostHeader(allowedHost) ?? allowedHost.toLowerCase();
      if (candidate === lower) {
        return true;
      }
    }
  }
  return false;
}

export function applyCorsHeaders(
  res: Response,
  methods: string,
  allowedHeaders: string,
  exposeHeaders?: string
): void {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', methods);
  res.setHeader('Access-Control-Allow-Headers', allowedHeaders);
  if (exposeHeaders) {
    res.setHeader('Access-Control-Expose-Headers', exposeHeaders);
  }
  res.setHeader('Access-Control-Max-Age', '86400');
}

export function resolveClientIpKey(
  req: Request,
  config?: Pick<TrustedProxyHostConfig, 'trustedProxyIps'>
): string {
  const direct = req.socket?.remoteAddress || req.ip || 'unknown';
  if (isTrustedProxyRequest(req, config)) {
    const cfIp = firstHeaderValue(req.get('cf-connecting-ip'));
    if (cfIp && PLAUSIBLE_IP_PATTERN.test(cfIp)) {
      return `cf:${cfIp.toLowerCase()}`;
    }
    const xff = firstHeaderValue(req.get('x-forwarded-for'));
    if (xff && PLAUSIBLE_IP_PATTERN.test(xff)) {
      return `xff:${xff.toLowerCase()}`;
    }
  }
  return direct;
}
