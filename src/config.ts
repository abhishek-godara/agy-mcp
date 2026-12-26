import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import dotenv from 'dotenv';
import { z } from 'zod';
import { setLogLevel, type LogLevel } from './utils/logger.js';
import {
  ACCOUNT_NAME_PATTERN,
  splitDelimitedList,
  WSL_DISTRO_PATTERN,
  WSL_USER_PATTERN,
} from './utils/patterns.js';

dotenv.config({ quiet: true });

export const AGY_SANDBOX_MODES = ['auto', 'accept-edits', 'plan', 'default'] as const;
export type AgySandboxMode = (typeof AGY_SANDBOX_MODES)[number];

export const AGY_CLI_BACKENDS = ['windows', 'wsl'] as const;
export type AgyCliBackend = (typeof AGY_CLI_BACKENDS)[number];

export const DESKTOP_GATE_POLICIES = ['relaxed', 'balanced', 'strict', 'off'] as const;
export type DesktopGatePolicy = (typeof DESKTOP_GATE_POLICIES)[number];

export interface AgyAccountProfile {
  account: string;
  backend: AgyCliBackend;
  wslDistro?: string;
  wslUser?: string;
  wslAgyBin?: string;
}

export interface AgyAccountLaneConfig {
  name: string;
  accounts: string[];
  folders: string[];
  isReserve: boolean;
}

export interface AppConfig {
  port: number;
  host: string;
  publicBaseUrl: string;
  allowedWorkspaceRoot: string;
  dataDir: string;
  auditLogDir: string;
  geminiHomeDir: string;
  oauthStaticClientId?: string;
  oauthStaticClientSecret?: string;
  oauthStaticRedirectUris?: string[];
  oauthApprovalSecret: string;
  isApprovalSecretEphemeral: boolean;
  allowedTunnelHosts: string[];
  trustedProxyIps: string[];
  oauthAllowDcr: boolean;
  oauthDcrAccessToken?: string;
  oauthMaxDcrClients: number;
  auditFailClosed: boolean;
  allowLocalUnauthenticated: boolean;
  cdpAllowHttp: boolean;
  agyBin: string;
  desktopExe?: string;
  cdpHost: string;
  cdpPort: number;
  cdpPorts: number[];
  osBlockedPaths: string[];
  agyDefaultSandboxMode: AgySandboxMode;
  agyUseSandbox: boolean;
  agySkipPermissions?: boolean;
  agyTerminalMonitor: string;
  agyCliVerbose: boolean;
  agyWslDistro: string;
  agyProfileCount: number;
  agyProfiles: string[];
  agyAccountProfiles: Record<string, AgyAccountProfile>;
  agyAccountLanes?: Record<string, AgyAccountLaneConfig>;
  agyAccountCooldownMinutes: number;
  agyStrictVisibleMode: boolean;
  agyEnforceClientAcls: boolean;
  agyEnforceClientAclsExplicit?: boolean;
  agyAdminClientIds: string[];
  agyTaskTimeoutMs: number;
  jobRingBufferLines: number;
  desktopGatePolicy: DesktopGatePolicy;
  desktopIdleTimeoutMs: number;
  desktopConsentCountdownMs: number;
  desktopTakeoverDeltaUnits: number;
  desktopGateOverlay: boolean;
  logLevel: LogLevel;
}

const LOG_LEVELS = ['debug', 'info', 'warn', 'error', 'silent'] as const;

function optionalTrimmedString(value: string | undefined): string | undefined {
  if (value === undefined) {
    return undefined;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function defaultPublicHost(host: string): string {
  if (host === '0.0.0.0' || host === '::') {
    return '127.0.0.1';
  }
  if (host.includes(':') && !host.startsWith('[')) {
    return `[${host}]`;
  }
  return host;
}

function resolveDefaultAgyBin(): string {
  const localAppData = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
  const candidates = [
    path.join(os.homedir(), '.gemini', 'bin', 'agy.exe'),
    path.join(localAppData, 'Programs', 'antigravity', 'bin', 'agy.exe'),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  return 'agy';
}

function validateSafeAgyBin(rawBin: string): string {
  const trimmed = rawBin.trim();
  if (/\.(cmd|bat)$/i.test(trimmed)) {
    throw new Error(
      `Invalid environment configuration: AGY_BIN "${trimmed}" uses a .cmd/.bat shim which is disallowed for security; configure agy.exe instead`
    );
  }
  return trimmed;
}

const DEFAULT_TRUSTED_PROXY_IPS = ['127.0.0.1', '::1', '::ffff:127.0.0.1'];

function parseStaticRedirectUris(rawUris: string | undefined): string[] | undefined {
  const text = optionalTrimmedString(rawUris);
  if (!text) {
    return undefined;
  }
  const entries = text
    .split(/[,;\r\n]+/)
    .map((v) => v.trim())
    .filter((v) => v.length > 0);
  const validated: string[] = [];
  for (const entry of entries) {
    let parsed: URL;
    try {
      parsed = new URL(entry);
    } catch {
      throw new Error(
        `Invalid environment configuration: OAUTH_STATIC_REDIRECT_URIS contains invalid URL "${entry}"`
      );
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new Error(
        `Invalid environment configuration: OAUTH_STATIC_REDIRECT_URIS entry "${entry}" must use http: or https:`
      );
    }
    validated.push(entry);
  }
  return Array.from(new Set(validated));
}

function parseAllowedTunnelHosts(rawHosts: string | undefined): string[] {
  const text = optionalTrimmedString(rawHosts);
  if (!text) {
    return [];
  }
  return Array.from(
    new Set(
      text
        .split(/[,;\r\n]+/)
        .map((v) => v.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, ''))
        .filter((v) => v.length > 0)
    )
  );
}

function parseTrustedProxyIps(rawIps: string | undefined): string[] {
  const text = optionalTrimmedString(rawIps);
  if (!text) {
    return [...DEFAULT_TRUSTED_PROXY_IPS];
  }
  const normalized = text.trim().toLowerCase();
  if (normalized === 'none' || normalized === 'false' || normalized === 'off') {
    return [];
  }
  return Array.from(
    new Set(
      text
        .split(/[,;\r\n]+/)
        .map((v) => v.trim().toLowerCase())
        .filter((v) => v.length > 0)
    )
  );
}

function resolveDefaultDesktopExe(): string | undefined {
  const localAppData = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
  const candidates = [
    path.join(localAppData, 'Programs', 'antigravity', 'Antigravity.exe'),
    path.join(localAppData, 'Programs', 'Antigravity', 'Antigravity.exe'),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  return undefined;
}

function normalizeCdpHost(rawHost: string): string {
  const host = rawHost.trim().toLowerCase();
  if (host === 'localhost' || host === '127.0.0.1') {
    return '127.0.0.1';
  }
  if (host === '::1' || host === '[::1]') {
    return '[::1]';
  }
  throw new Error(
    `Invalid AGY_CDP_HOST "${rawHost}": CDP host must be loopback (127.0.0.1, localhost, or ::1)`
  );
}

function parseBooleanEnv(value: string | undefined, defaultValue: boolean, varName: string): boolean {
  if (value === undefined) {
    return defaultValue;
  }
  const normalized = value.trim().toLowerCase();
  if (normalized === 'true' || normalized === '1' || normalized === 'yes' || normalized === 'on') {
    return true;
  }
  if (normalized === 'false' || normalized === '0' || normalized === 'no' || normalized === 'off') {
    return false;
  }
  throw new Error(
    `Invalid environment configuration: ${varName} must be a boolean ("true" or "false"), got "${value}"`
  );
}

function normalizePublicBaseUrl(rawUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid PUBLIC_BASE_URL "${rawUrl}": must be a valid HTTP or HTTPS URL`);
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(
      `Invalid PUBLIC_BASE_URL "${rawUrl}": protocol must be http: or https:`
    );
  }
  if (parsed.search || parsed.hash) {
    throw new Error(
      `Invalid PUBLIC_BASE_URL "${rawUrl}": must not contain query parameters or hash fragments`
    );
  }

  const trimmedPath = parsed.pathname.replace(/\/+$/, '');
  return `${parsed.origin}${trimmedPath}`;
}

const RawEnvSchema = z.object({
  PORT: z.coerce
    .number()
    .int('PORT must be an integer')
    .min(0, 'PORT must be between 0 and 65535')
    .max(65535, 'PORT must be between 0 and 65535')
    .default(3000),
  HOST: z
    .string()
    .trim()
    .min(1, 'HOST must not be empty')
    .default('127.0.0.1'),
  PUBLIC_BASE_URL: z.string().optional(),
  ALLOWED_WORKSPACE_ROOT: z.string().optional(),
  DATA_DIR: z.string().optional(),
  AUDIT_LOG_DIR: z.string().optional(),
  GEMINI_HOME_DIR: z.string().optional(),
  OAUTH_STATIC_CLIENT_ID: z.string().optional(),
  OAUTH_STATIC_CLIENT_SECRET: z.string().optional(),
  OAUTH_STATIC_REDIRECT_URIS: z.string().optional(),
  OAUTH_APPROVAL_SECRET: z.string().optional(),
  ALLOWED_TUNNEL_HOSTS: z.string().optional(),
  TRUSTED_PROXY_IPS: z.string().optional(),
  OAUTH_ALLOW_DCR: z.string().optional(),
  OAUTH_DCR_ACCESS_TOKEN: z.string().optional(),
  OAUTH_MAX_DCR_CLIENTS: z.coerce
    .number()
    .int('OAUTH_MAX_DCR_CLIENTS must be an integer')
    .min(1, 'OAUTH_MAX_DCR_CLIENTS must be at least 1')
    .max(10_000, 'OAUTH_MAX_DCR_CLIENTS must not exceed 10000')
    .default(150),
  AUDIT_FAIL_CLOSED: z.string().optional(),
  AGY_ALLOW_LOCAL_UNAUTHENTICATED: z.string().optional(),
  AGY_CDP_ALLOW_HTTP: z.string().optional(),
  AGY_BIN: z.string().optional(),
  AGY_DESKTOP_EXE: z.string().optional(),
  AGY_CDP_HOST: z.string().trim().min(1).default('127.0.0.1'),
  AGY_CDP_PORT: z.coerce
    .number()
    .int('AGY_CDP_PORT must be an integer')
    .min(0, 'AGY_CDP_PORT must be between 0 and 65535')
    .max(65535, 'AGY_CDP_PORT must be between 0 and 65535')
    .default(9222),
  AGY_CDP_PORTS: z.string().optional(),
  OS_BLOCKED_PATHS: z.string().optional(),
  AGY_DEFAULT_SANDBOX_MODE: z.enum(AGY_SANDBOX_MODES).default('auto'),
  AGY_USE_SANDBOX: z.string().optional(),
  AGY_SKIP_PERMISSIONS: z.string().optional(),
  AGY_TERMINAL_MONITOR: z.string().trim().min(1).default('secondary'),
  AGY_CLI_VERBOSE: z.string().optional(),
  AGY_WSL_DISTRO: z.string().trim().min(1).default('Ubuntu'),
  AGY_PROFILE_COUNT: z.coerce
    .number()
    .int('AGY_PROFILE_COUNT must be an integer')
    .min(1, 'AGY_PROFILE_COUNT must be at least 1')
    .max(256, 'AGY_PROFILE_COUNT must not exceed 256')
    .optional(),
  AGY_PROFILES: z.string().optional(),
  AGY_WSL_ACCOUNTS: z.string().optional(),
  AGY_ACCOUNT_PROFILES: z.string().optional(),
  AGY_ACCOUNT_LANES: z.string().optional(),
  AGY_ACCOUNT_COOLDOWN_MINUTES: z.coerce
    .number()
    .int('AGY_ACCOUNT_COOLDOWN_MINUTES must be an integer')
    .min(1, 'AGY_ACCOUNT_COOLDOWN_MINUTES must be at least 1 minute')
    .max(10080, 'AGY_ACCOUNT_COOLDOWN_MINUTES must not exceed 10080 minutes')
    .default(300),
  AGY_STRICT_VISIBLE_MODE: z.string().optional(),
  AGY_ENFORCE_CLIENT_ACLS: z.string().optional(),
  AGY_ADMIN_CLIENT_IDS: z.string().optional(),
  AGY_TASK_TIMEOUT_MS: z.coerce
    .number()
    .int('AGY_TASK_TIMEOUT_MS must be an integer')
    .min(1000, 'AGY_TASK_TIMEOUT_MS must be at least 1000 ms')
    .default(300_000),
  JOB_RING_BUFFER_LINES: z.coerce
    .number()
    .int('JOB_RING_BUFFER_LINES must be an integer')
    .min(10, 'JOB_RING_BUFFER_LINES must be at least 10')
    .max(100_000, 'JOB_RING_BUFFER_LINES must not exceed 100000')
    .default(500),
  AGY_DESKTOP_GATE_POLICY: z.enum(DESKTOP_GATE_POLICIES).default('balanced'),
  AGY_DESKTOP_IDLE_TIMEOUT_MS: z.coerce
    .number()
    .int('AGY_DESKTOP_IDLE_TIMEOUT_MS must be an integer')
    .min(0, 'AGY_DESKTOP_IDLE_TIMEOUT_MS must be at least 0 ms')
    .max(300_000, 'AGY_DESKTOP_IDLE_TIMEOUT_MS must not exceed 300000 ms')
    .default(10_000),
  AGY_DESKTOP_CONSENT_COUNTDOWN_MS: z.coerce
    .number()
    .int('AGY_DESKTOP_CONSENT_COUNTDOWN_MS must be an integer')
    .min(0, 'AGY_DESKTOP_CONSENT_COUNTDOWN_MS must be at least 0 ms')
    .max(60_000, 'AGY_DESKTOP_CONSENT_COUNTDOWN_MS must not exceed 60000 ms')
    .optional(),
  AGY_DESKTOP_TAKEOVER_DELTA_UNITS: z.coerce
    .number()
    .int('AGY_DESKTOP_TAKEOVER_DELTA_UNITS must be an integer')
    .min(50, 'AGY_DESKTOP_TAKEOVER_DELTA_UNITS must be at least 50')
    .max(50_000, 'AGY_DESKTOP_TAKEOVER_DELTA_UNITS must not exceed 50000')
    .default(500),
  AGY_DESKTOP_GATE_OVERLAY: z.string().optional(),
  LOG_LEVEL: z.enum(LOG_LEVELS).default('info'),
});

function preprocessEnv(env: Record<string, string | undefined>): Record<string, unknown> {
  const cleaned: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(env)) {
    const normalized = optionalTrimmedString(value);
    if (normalized !== undefined) {
      cleaned[key] = normalized;
    }
  }
  if (typeof cleaned.LOG_LEVEL === 'string') {
    cleaned.LOG_LEVEL = cleaned.LOG_LEVEL.toLowerCase();
  }
  if (typeof cleaned.AGY_DEFAULT_SANDBOX_MODE === 'string') {
    cleaned.AGY_DEFAULT_SANDBOX_MODE = cleaned.AGY_DEFAULT_SANDBOX_MODE.toLowerCase();
  }
  if (typeof cleaned.AGY_DESKTOP_GATE_POLICY === 'string') {
    cleaned.AGY_DESKTOP_GATE_POLICY = cleaned.AGY_DESKTOP_GATE_POLICY.toLowerCase();
  }
  return cleaned;
}

function parseCdpPorts(rawPorts: string | undefined, primaryPort: number): number[] {
  if (primaryPort <= 0 && !optionalTrimmedString(rawPorts)) {
    return [];
  }
  const seen = new Set<number>();
  const ports: number[] = [];
  const add = (p: number) => {
    if (Number.isInteger(p) && p > 0 && p <= 65535 && !seen.has(p)) {
      seen.add(p);
      ports.push(p);
    }
  };
  add(primaryPort);
  const text = optionalTrimmedString(rawPorts);
  if (text) {
    for (const part of text.split(',')) {
      const parsed = Number.parseInt(part.trim(), 10);
      add(parsed);
    }
  } else {
    // Include common secondary Chromium/VS Code remote debugging ports alongside primary
    add(9223);
    add(9224);
  }
  return ports;
}

function parseBlockedPathsList(rawList: string | undefined): string[] {
  const text = optionalTrimmedString(rawList);
  if (!text) return [];
  return text
    .split(';')
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
}

const ACCOUNT_KEY_PATTERN = ACCOUNT_NAME_PATTERN;

function buildGeneratedAgyProfile(
  key: string,
  backend: AgyCliBackend,
  defaultWslDistro: string
): AgyAccountProfile {
  if (backend === 'windows') {
    return { account: key, backend: 'windows' };
  }
  const wslDistro = defaultWslDistro.trim();
  if (!WSL_DISTRO_PATTERN.test(wslDistro)) {
    throw new Error(`Invalid AGY_WSL_DISTRO "${defaultWslDistro}" for profile "${key}"`);
  }
  if (!WSL_USER_PATTERN.test(key)) {
    throw new Error(
      `Invalid WSL profile name "${key}": expected lowercase POSIX username [a-z_][a-z0-9_-]* (or configure explicit mapping in AGY_ACCOUNT_PROFILES)`
    );
  }
  return {
    account: key,
    backend: 'wsl',
    wslDistro,
    wslUser: key,
  };
}

export function buildAgyAccountProfilesFromNames(
  names: readonly string[],
  defaultWslDistro: string
): Record<string, AgyAccountProfile> {
  const profiles: Record<string, AgyAccountProfile> = {};
  const normalized: string[] = [];
  const seen = new Set<string>();
  for (const raw of names) {
    const key = raw.trim().toLowerCase();
    if (!key) continue;
    if (!ACCOUNT_KEY_PATTERN.test(key)) {
      throw new Error(`Invalid profile name "${raw}"`);
    }
    if (!seen.has(key)) {
      seen.add(key);
      normalized.push(key);
    }
  }
  const hasPrimary = normalized.includes('primary');
  normalized.forEach((key, idx) => {
    const isWindows = hasPrimary ? key === 'primary' : idx === 0;
    profiles[key] = buildGeneratedAgyProfile(
      key,
      isWindows ? 'windows' : 'wsl',
      defaultWslDistro
    );
  });
  return profiles;
}

export function resolveAgyProfilePool(opts: {
  profileCount?: number;
  rawProfiles?: string;
  rawAccountProfiles?: string;
  rawWslAccounts?: string;
  defaultWslDistro: string;
}): {
  agyProfileCount: number;
  agyProfiles: string[];
  agyAccountProfiles: Record<string, AgyAccountProfile>;
} {
  const defaultWslDistro = opts.defaultWslDistro.trim() || 'Ubuntu';
  const explicitProfilesText = optionalTrimmedString(opts.rawAccountProfiles);
  const customNamesText = optionalTrimmedString(opts.rawProfiles);
  const wslAccountsText = optionalTrimmedString(opts.rawWslAccounts);

  const mergeWslAccounts = (target: Record<string, AgyAccountProfile>) => {
    if (!wslAccountsText) return;
    if (wslAccountsText.startsWith('{') || wslAccountsText.includes('=')) {
      const parsedWsl = parseAgyAccountProfiles(wslAccountsText, defaultWslDistro);
      for (const [k, v] of Object.entries(parsedWsl)) {
        if (!target[k]) {
          target[k] = v;
        }
      }
      return;
    }
    if (/^\d+$/.test(wslAccountsText)) {
      const extraCount = Number.parseInt(wslAccountsText, 10);
      if (extraCount < 0 || extraCount > 255) {
        throw new Error(`Invalid AGY_WSL_ACCOUNTS count "${wslAccountsText}"`);
      }
      if (!target.primary) {
        target.primary = buildGeneratedAgyProfile('primary', 'windows', defaultWslDistro);
      }
      for (let i = 2; i <= extraCount + 1; i++) {
        const key = `agy${i}`;
        if (!target[key]) {
          target[key] = buildGeneratedAgyProfile(key, 'wsl', defaultWslDistro);
        }
      }
      return;
    }
    if (!target.primary) {
      target.primary = buildGeneratedAgyProfile('primary', 'windows', defaultWslDistro);
    }
    for (const rawName of splitDelimitedList(wslAccountsText)) {
      const key = rawName.trim().toLowerCase();
      if (!ACCOUNT_KEY_PATTERN.test(key)) {
        throw new Error(`Invalid AGY_WSL_ACCOUNTS entry "${rawName}"`);
      }
      if (!target[key]) {
        target[key] = buildGeneratedAgyProfile(
          key,
          key === 'primary' ? 'windows' : 'wsl',
          defaultWslDistro
        );
      }
    }
  };

  if (explicitProfilesText) {
    const parsedExplicit = parseAgyAccountProfiles(explicitProfilesText, defaultWslDistro);
    mergeWslAccounts(parsedExplicit);
    const keys = Object.keys(parsedExplicit);
    if (keys.length > 0) {
      return {
        agyProfileCount: keys.length,
        agyProfiles: keys,
        agyAccountProfiles: parsedExplicit,
      };
    }
  }

  if (customNamesText) {
    const parsedNames: string[] = [];
    const seen = new Set<string>();
    for (const raw of splitDelimitedList(customNamesText)) {
      const key = raw.trim().toLowerCase();
      if (!ACCOUNT_KEY_PATTERN.test(key)) {
        throw new Error(`Invalid AGY_PROFILES entry "${raw}"`);
      }
      if (!seen.has(key)) {
        seen.add(key);
        parsedNames.push(key);
      }
    }

    if (parsedNames.length > 0) {
      let finalNames = [...parsedNames];
      if (opts.profileCount !== undefined) {
        if (finalNames.length > opts.profileCount) {
          finalNames = finalNames.slice(0, opts.profileCount);
        } else if (finalNames.length < opts.profileCount) {
          let suffix = finalNames.length + 1;
          const used = new Set(finalNames);
          while (finalNames.length < opts.profileCount) {
            const candidate = `agy${suffix++}`;
            if (!used.has(candidate)) {
              used.add(candidate);
              finalNames.push(candidate);
            }
          }
        }
      }
      const generated = buildAgyAccountProfilesFromNames(finalNames, defaultWslDistro);
      mergeWslAccounts(generated);
      const keys = Object.keys(generated);
      return {
        agyProfileCount: keys.length,
        agyProfiles: keys,
        agyAccountProfiles: generated,
      };
    }
  }

  if (wslAccountsText) {
    const fromWsl: Record<string, AgyAccountProfile> = {};
    mergeWslAccounts(fromWsl);
    if (opts.profileCount !== undefined) {
      let suffix = Object.keys(fromWsl).length + 1;
      while (Object.keys(fromWsl).length < opts.profileCount) {
        const candidate = `agy${suffix++}`;
        if (!fromWsl[candidate]) {
          fromWsl[candidate] = buildGeneratedAgyProfile(candidate, 'wsl', defaultWslDistro);
        }
      }
    }
    const keys = Object.keys(fromWsl);
    return {
      agyProfileCount: keys.length,
      agyProfiles: keys,
      agyAccountProfiles: fromWsl,
    };
  }

  const count = opts.profileCount ?? 1;
  const orderedNames = Array.from({ length: count }, (_, idx) =>
    idx === 0 ? 'primary' : `agy${idx + 1}`
  );
  const agyAccountProfiles = buildAgyAccountProfilesFromNames(orderedNames, defaultWslDistro);
  return {
    agyProfileCount: orderedNames.length,
    agyProfiles: orderedNames,
    agyAccountProfiles,
  };
}

export function parseAgyAccountProfiles(
  rawValue: string | undefined,
  defaultWslDistro: string
): Record<string, AgyAccountProfile> {
  const text = optionalTrimmedString(rawValue);
  if (!text) {
    return {};
  }

  const profiles: Record<string, AgyAccountProfile> = {};
  const register = (rawKey: string, profile: Partial<AgyAccountProfile>) => {
    const key = rawKey.trim().toLowerCase();
    if (!ACCOUNT_KEY_PATTERN.test(key)) {
      throw new Error(`Invalid AGY_ACCOUNT_PROFILES account key "${rawKey}"`);
    }
    const backend: AgyCliBackend = profile.backend === 'wsl' ? 'wsl' : 'windows';
    if (backend === 'wsl') {
      const wslDistro = (profile.wslDistro ?? defaultWslDistro).trim();
      const wslUser = (profile.wslUser ?? key).trim();
      if (!WSL_DISTRO_PATTERN.test(wslDistro)) {
        throw new Error(`Invalid wslDistro "${wslDistro}" for account "${key}"`);
      }
      if (!WSL_USER_PATTERN.test(wslUser)) {
        throw new Error(`Invalid wslUser "${wslUser}" for account "${key}"`);
      }
      profiles[key] = {
        account: key,
        backend: 'wsl',
        wslDistro,
        wslUser,
        ...(optionalTrimmedString(profile.wslAgyBin)
          ? { wslAgyBin: profile.wslAgyBin!.trim() }
          : {}),
      };
      return;
    }
    profiles[key] = { account: key, backend: 'windows' };
  };

  if (text.startsWith('{')) {
    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(text);
    } catch {
      throw new Error('Invalid AGY_ACCOUNT_PROFILES JSON');
    }
    if (!parsedJson || typeof parsedJson !== 'object' || Array.isArray(parsedJson)) {
      throw new Error('AGY_ACCOUNT_PROFILES JSON must be an object');
    }
    for (const [k, v] of Object.entries(parsedJson as Record<string, unknown>)) {
      if (!v || typeof v !== 'object' || Array.isArray(v)) {
        throw new Error(`AGY_ACCOUNT_PROFILES entry "${k}" must be an object`);
      }
      const entry = v as Record<string, unknown>;
      register(k, {
        backend: entry.backend === 'wsl' ? 'wsl' : 'windows',
        wslDistro: typeof entry.wslDistro === 'string' ? entry.wslDistro : undefined,
        wslUser: typeof entry.wslUser === 'string' ? entry.wslUser : undefined,
        wslAgyBin: typeof entry.wslAgyBin === 'string' ? entry.wslAgyBin : undefined,
      });
    }
    return profiles;
  }

  // Shorthand format: primary=windows;agy2=wsl:Ubuntu:agy2;agy3=wsl:agy3
  for (const part of text.split(';')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx < 1) {
      throw new Error(`Invalid AGY_ACCOUNT_PROFILES entry "${trimmed}": expected <name>=<spec>`);
    }
    const key = trimmed.slice(0, eqIdx).trim();
    const spec = trimmed.slice(eqIdx + 1).trim();
    const tokens = spec.split(':').map((t) => t.trim()).filter(Boolean);
    if (tokens[0]?.toLowerCase() === 'windows') {
      register(key, { backend: 'windows' });
    } else if (tokens[0]?.toLowerCase() === 'wsl') {
      if (tokens.length === 1) {
        register(key, { backend: 'wsl' });
      } else if (tokens.length === 2) {
        register(key, { backend: 'wsl', wslUser: tokens[1] });
      } else if (tokens.length >= 3) {
        register(key, {
          backend: 'wsl',
          wslDistro: tokens[1],
          wslUser: tokens[2],
          ...(tokens[3] ? { wslAgyBin: tokens[3] } : {}),
        });
      }
    } else {
      throw new Error(
        `Invalid AGY_ACCOUNT_PROFILES backend "${spec}" for "${key}": expected windows or wsl[:distro][:user]`
      );
    }
  }

  return profiles;
}

export function parseAgyAccountLanes(
  rawValue: string | undefined
): Record<string, AgyAccountLaneConfig> {
  const text = optionalTrimmedString(rawValue);
  if (!text) {
    return {};
  }

  const RESERVE_LANE_NAME_RE = /^(reserve|scrap|overflow|backup|spare)$/i;
  const lanes: Record<string, AgyAccountLaneConfig> = {};

  const normalizeAccounts = (items: readonly string[]): string[] => {
    const out: string[] = [];
    const seen = new Set<string>();
    for (const raw of items) {
      const clean = raw.trim().toLowerCase();
      if (!clean || !ACCOUNT_KEY_PATTERN.test(clean) || seen.has(clean)) continue;
      seen.add(clean);
      out.push(clean);
    }
    return out;
  };

  const normalizeFolders = (items: readonly string[]): string[] => {
    const out: string[] = [];
    const seen = new Set<string>();
    for (const raw of items) {
      const trimmed = raw.trim();
      if (!trimmed) continue;
      const norm = path.win32.resolve(trimmed).replace(/\\+$/, '');
      const key = norm.toLowerCase();
      if (!seen.has(key)) {
        seen.add(key);
        out.push(norm.match(/^[A-Za-z]:$/) ? `${norm}\\` : norm);
      }
    }
    return out;
  };

  if (text.startsWith('{') || text.startsWith('[')) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch (err) {
      throw new Error(
        `Invalid AGY_ACCOUNT_LANES JSON: ${err instanceof Error ? err.message : String(err)}`
      );
    }
    const entries: Array<{
      name?: string;
      accounts?: unknown;
      folders?: unknown;
      isReserve?: unknown;
      reserve?: unknown;
    }> = Array.isArray(parsed)
      ? (parsed as Array<Record<string, unknown>>)
      : parsed && typeof parsed === 'object'
        ? Object.entries(parsed as Record<string, unknown>).map(([k, v]) => ({
            ...(v && typeof v === 'object' ? (v as Record<string, unknown>) : {}),
            name: k,
          }))
        : [];
    for (const entry of entries) {
      const name = String(entry.name ?? '').trim().toLowerCase();
      if (!name || !ACCOUNT_KEY_PATTERN.test(name)) continue;
      const accounts = Array.isArray(entry.accounts)
        ? normalizeAccounts(entry.accounts.map(String))
        : [];
      const folders = Array.isArray(entry.folders)
        ? normalizeFolders(entry.folders.map(String))
        : [];
      const isReserve = Boolean(entry.isReserve ?? entry.reserve ?? RESERVE_LANE_NAME_RE.test(name));
      lanes[name] = { name, accounts, folders, isReserve };
    }
    return lanes;
  }

  for (const rawSegment of text.split(';')) {
    const segment = rawSegment.trim();
    if (!segment) continue;

    // Supports either `name:accounts=a,b|folders=D:\X,D:\Y|reserve=true` or `name=a,b`
    const colonIdx = segment.indexOf(':');
    const eqIdx = segment.indexOf('=');
    if (colonIdx > 0 && (eqIdx === -1 || colonIdx < eqIdx)) {
      const name = segment.slice(0, colonIdx).trim().toLowerCase();
      if (!ACCOUNT_KEY_PATTERN.test(name)) {
        throw new Error(`Invalid lane name in AGY_ACCOUNT_LANES: "${name}"`);
      }
      const attrs = segment.slice(colonIdx + 1).trim();
      let accounts: string[] = [];
      let folders: string[] = [];
      let isReserve = RESERVE_LANE_NAME_RE.test(name);
      for (const kvRaw of attrs.split('|')) {
        const kv = kvRaw.trim();
        if (!kv) continue;
        const innerEq = kv.indexOf('=');
        if (innerEq <= 0) continue;
        const k = kv.slice(0, innerEq).trim().toLowerCase();
        const v = kv.slice(innerEq + 1).trim();
        if (k === 'accounts') {
          accounts = normalizeAccounts(v.split(','));
        } else if (k === 'folders') {
          folders = normalizeFolders(v.split(','));
        } else if (k === 'reserve' || k === 'is_reserve') {
          isReserve = ['1', 'true', 'yes', 'on'].includes(v.toLowerCase());
        }
      }
      lanes[name] = { name, accounts, folders, isReserve };
      continue;
    }

    if (eqIdx > 0) {
      const name = segment.slice(0, eqIdx).trim().toLowerCase();
      if (!ACCOUNT_KEY_PATTERN.test(name)) {
        throw new Error(`Invalid lane name in AGY_ACCOUNT_LANES: "${name}"`);
      }
      const rhs = segment.slice(eqIdx + 1).trim();
      const [acctPart, folderPart] = rhs.split('@', 2);
      const accounts = normalizeAccounts((acctPart ?? '').split(','));
      const folders = folderPart ? normalizeFolders(folderPart.split(',')) : [];
      lanes[name] = {
        name,
        accounts,
        folders,
        isReserve: RESERVE_LANE_NAME_RE.test(name),
      };
      continue;
    }

    throw new Error(`Invalid AGY_ACCOUNT_LANES entry "${segment}".`);
  }

  return lanes;
}

export function loadConfig(env: Record<string, string | undefined> = process.env): AppConfig {
  const prepared = preprocessEnv(env);
  const parsed = RawEnvSchema.safeParse(prepared);

  if (!parsed.success) {
    const details = parsed.error.issues
      .map((issue) => `${issue.path.join('.') || 'config'}: ${issue.message}`)
      .join('; ');
    throw new Error(`Invalid environment configuration: ${details}`);
  }

  const raw = parsed.data;
  const publicBaseUrl = normalizePublicBaseUrl(
    raw.PUBLIC_BASE_URL ?? `http://${defaultPublicHost(raw.HOST)}:${raw.PORT}`
  );

  const allowedWorkspaceRoot = path.resolve(raw.ALLOWED_WORKSPACE_ROOT ?? process.cwd());
  const dataDir = path.resolve(raw.DATA_DIR ?? path.join(process.cwd(), 'data'));
  const auditLogDir = path.resolve(raw.AUDIT_LOG_DIR ?? path.join(process.cwd(), 'logs'));
  const geminiHomeDir = path.resolve(
    raw.GEMINI_HOME_DIR ?? path.join(os.homedir(), '.gemini')
  );

  const oauthStaticClientId = optionalTrimmedString(raw.OAUTH_STATIC_CLIENT_ID);
  const oauthStaticClientSecret = optionalTrimmedString(raw.OAUTH_STATIC_CLIENT_SECRET);
  const oauthStaticRedirectUris = parseStaticRedirectUris(raw.OAUTH_STATIC_REDIRECT_URIS);
  if (oauthStaticClientSecret && !oauthStaticClientId) {
    throw new Error(
      'Invalid environment configuration: OAUTH_STATIC_CLIENT_SECRET requires OAUTH_STATIC_CLIENT_ID'
    );
  }

  const explicitApprovalSecret = optionalTrimmedString(raw.OAUTH_APPROVAL_SECRET);
  const isApprovalSecretEphemeral = explicitApprovalSecret === undefined;
  const oauthApprovalSecret =
    explicitApprovalSecret ?? crypto.randomBytes(32).toString('hex');

  const allowedTunnelHosts = parseAllowedTunnelHosts(raw.ALLOWED_TUNNEL_HOSTS);
  const trustedProxyIps = parseTrustedProxyIps(raw.TRUSTED_PROXY_IPS);
  const oauthAllowDcr = parseBooleanEnv(raw.OAUTH_ALLOW_DCR, true, 'OAUTH_ALLOW_DCR');
  const oauthDcrAccessToken = optionalTrimmedString(raw.OAUTH_DCR_ACCESS_TOKEN);
  const oauthMaxDcrClients = raw.OAUTH_MAX_DCR_CLIENTS;
  const auditFailClosed = parseBooleanEnv(raw.AUDIT_FAIL_CLOSED, false, 'AUDIT_FAIL_CLOSED');
  const allowLocalUnauthenticated = parseBooleanEnv(
    raw.AGY_ALLOW_LOCAL_UNAUTHENTICATED,
    false,
    'AGY_ALLOW_LOCAL_UNAUTHENTICATED'
  );
  const cdpAllowHttp = parseBooleanEnv(raw.AGY_CDP_ALLOW_HTTP, false, 'AGY_CDP_ALLOW_HTTP');

  const explicitAgyBin = optionalTrimmedString(raw.AGY_BIN);
  const agyBin = explicitAgyBin ? validateSafeAgyBin(explicitAgyBin) : resolveDefaultAgyBin();
  const desktopExe = optionalTrimmedString(raw.AGY_DESKTOP_EXE) ?? resolveDefaultDesktopExe();
  const cdpHost = normalizeCdpHost(raw.AGY_CDP_HOST);
  const cdpPort = raw.AGY_CDP_PORT;
  const cdpPorts = parseCdpPorts(raw.AGY_CDP_PORTS, cdpPort);
  const osBlockedPaths = parseBlockedPathsList(raw.OS_BLOCKED_PATHS);
  const agyUseSandbox = parseBooleanEnv(raw.AGY_USE_SANDBOX, true, 'AGY_USE_SANDBOX');
  const agySkipPermissions = parseBooleanEnv(
    raw.AGY_SKIP_PERMISSIONS,
    false,
    'AGY_SKIP_PERMISSIONS'
  );
  const agyTerminalMonitor = raw.AGY_TERMINAL_MONITOR.toLowerCase();
  const agyCliVerbose = parseBooleanEnv(raw.AGY_CLI_VERBOSE, true, 'AGY_CLI_VERBOSE');
  const agyWslDistro = raw.AGY_WSL_DISTRO;
  const profilePool = resolveAgyProfilePool({
    profileCount: raw.AGY_PROFILE_COUNT,
    rawProfiles: raw.AGY_PROFILES,
    rawAccountProfiles: raw.AGY_ACCOUNT_PROFILES,
    rawWslAccounts: raw.AGY_WSL_ACCOUNTS,
    defaultWslDistro: agyWslDistro,
  });
  const agyProfileCount = profilePool.agyProfileCount;
  const agyProfiles = profilePool.agyProfiles;
  const agyAccountProfiles = profilePool.agyAccountProfiles;
  const agyAccountLanes = parseAgyAccountLanes(raw.AGY_ACCOUNT_LANES);
  const agyAccountCooldownMinutes = raw.AGY_ACCOUNT_COOLDOWN_MINUTES;
  const agyStrictVisibleMode = parseBooleanEnv(
    raw.AGY_STRICT_VISIBLE_MODE,
    true,
    'AGY_STRICT_VISIBLE_MODE'
  );
  const agyEnforceClientAclsExplicit = raw.AGY_ENFORCE_CLIENT_ACLS !== undefined;
  const agyEnforceClientAcls = parseBooleanEnv(
    raw.AGY_ENFORCE_CLIENT_ACLS,
    true,
    'AGY_ENFORCE_CLIENT_ACLS'
  );
  const agyAdminClientIds = raw.AGY_ADMIN_CLIENT_IDS
    ? Array.from(new Set(splitDelimitedList(raw.AGY_ADMIN_CLIENT_IDS)))
    : [];
  const desktopGatePolicy = raw.AGY_DESKTOP_GATE_POLICY;
  const desktopIdleTimeoutMs = raw.AGY_DESKTOP_IDLE_TIMEOUT_MS;
  const desktopConsentCountdownMs =
    raw.AGY_DESKTOP_CONSENT_COUNTDOWN_MS ??
    (desktopGatePolicy === 'strict'
      ? 10_000
      : desktopGatePolicy === 'balanced'
        ? 3_000
        : 0);
  const desktopTakeoverDeltaUnits = raw.AGY_DESKTOP_TAKEOVER_DELTA_UNITS;
  const desktopGateOverlay = parseBooleanEnv(
    raw.AGY_DESKTOP_GATE_OVERLAY,
    true,
    'AGY_DESKTOP_GATE_OVERLAY'
  );

  return {
    port: raw.PORT,
    host: raw.HOST,
    publicBaseUrl,
    allowedWorkspaceRoot,
    dataDir,
    auditLogDir,
    geminiHomeDir,
    oauthStaticClientId,
    oauthStaticClientSecret,
    oauthStaticRedirectUris,
    oauthApprovalSecret,
    isApprovalSecretEphemeral,
    allowedTunnelHosts,
    trustedProxyIps,
    oauthAllowDcr,
    oauthDcrAccessToken,
    oauthMaxDcrClients,
    auditFailClosed,
    allowLocalUnauthenticated,
    cdpAllowHttp,
    agyBin,
    desktopExe,
    cdpHost,
    cdpPort,
    cdpPorts,
    osBlockedPaths,
    agyDefaultSandboxMode: raw.AGY_DEFAULT_SANDBOX_MODE,
    agyUseSandbox,
    agySkipPermissions,
    agyTerminalMonitor,
    agyCliVerbose,
    agyWslDistro,
    agyProfileCount,
    agyProfiles,
    agyAccountProfiles,
    agyAccountLanes,
    agyAccountCooldownMinutes,
    agyStrictVisibleMode,
    agyEnforceClientAcls,
    agyEnforceClientAclsExplicit,
    agyAdminClientIds,
    agyTaskTimeoutMs: raw.AGY_TASK_TIMEOUT_MS,
    jobRingBufferLines: raw.JOB_RING_BUFFER_LINES,
    desktopGatePolicy,
    desktopIdleTimeoutMs,
    desktopConsentCountdownMs,
    desktopTakeoverDeltaUnits,
    desktopGateOverlay,
    logLevel: raw.LOG_LEVEL,
  };
}

export const config: AppConfig = loadConfig(process.env);
setLogLevel(config.logLevel);
