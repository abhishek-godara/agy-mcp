import fs from 'node:fs';
import path from 'node:path';
import type { AppConfig } from '../config.js';
import {
  assertInsideRoot,
  normalizeWinPathForCompare,
  quarantineCorruptFile,
  readJsonFileOrDefault,
  restrictPathToCurrentUser,
  writeFileWithBackup,
} from '../utils/fs-safe.js';
import { createAsyncMutex } from '../utils/async-lock.js';
import { createLogger } from '../utils/logger.js';
import { ACCOUNT_NAME_PATTERN, splitDelimitedList } from '../utils/patterns.js';
import { assertSafeBridgeFolderForRestricted, assertSafeWindowsPath } from './guardrails.js';

const log = createLogger('access-policy');

export type ClientAccessRole = 'admin' | 'restricted';
export type AccessPolicyDefaultMode = 'open' | 'first_admin_restrict_others' | 'deny_unassigned';

export interface ClientAccessRule {
  clientId: string;
  label?: string;
  email?: string;
  role: ClientAccessRole;
  allowedFolders: string[];
  allowedAccounts?: string[];
  assignedAccount?: string;
  createdAt: string;
  updatedAt: string;
}

export interface AccessPolicyStore {
  defaultPolicy: AccessPolicyDefaultMode;
  clients: Record<string, ClientAccessRule>;
}

export interface ToolExtraAuthLike {
  authInfo?: {
    clientId?: string;
  };
}

export interface CallerAccessContext {
  clientId?: string;
  label?: string;
  email?: string;
  role: ClientAccessRole;
  allowedFolders: string[];
  allowedAccounts?: string[];
  assignedAccount?: string;
  enforced: boolean;
  source:
    | 'local_unauthenticated'
    | 'env_admin'
    | 'policy_rule'
    | 'unassigned_default_restricted'
    | 'policy_open';
}

const DEFAULT_POLICY_STORE: AccessPolicyStore = {
  defaultPolicy: 'first_admin_restrict_others',
  clients: {},
};

/**
 * Serializes updates to `data/access-policy.json` across concurrent requests.
 */
export const withAccessPolicyLock = createAsyncMutex();

export function extractCallerClientId(extra: unknown): string | undefined {
  if (!extra || typeof extra !== 'object') {
    return undefined;
  }
  const authInfo = (extra as ToolExtraAuthLike).authInfo;
  if (!authInfo || typeof authInfo.clientId !== 'string') {
    return undefined;
  }
  const trimmed = authInfo.clientId.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

export function normalizePolicyFolderList(
  rawFolders: readonly string[],
  config: Pick<AppConfig, 'dataDir' | 'osBlockedPaths'> & {
    auditLogDir?: string;
    geminiHomeDir?: string;
  }
): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of rawFolders) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const canonical = assertSafeWindowsPath(trimmed, config);
    assertSafeBridgeFolderForRestricted(canonical);
    const key = normalizeWinPathForCompare(canonical);
    if (!seen.has(key)) {
      seen.add(key);
      out.push(canonical);
    }
  }
  return out;
}

export function parseFoldersInputString(raw: string | undefined): string[] {
  return splitDelimitedList(raw);
}

export function normalizePolicyAccountList(rawAccounts: readonly string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of rawAccounts) {
    const clean = raw.trim().toLowerCase();
    if (!clean || clean === 'auto' || !ACCOUNT_NAME_PATTERN.test(clean) || seen.has(clean)) {
      continue;
    }
    seen.add(clean);
    out.push(clean);
  }
  return out;
}

export function parseAccountsInputString(raw: string | undefined): string[] {
  return normalizePolicyAccountList(splitDelimitedList(raw));
}

async function loadAccessPolicyInternal(
  dataDir: string,
  extraConfig?: { osBlockedPaths?: string[]; auditLogDir?: string; geminiHomeDir?: string }
): Promise<{ store: AccessPolicyStore; fileExists: boolean }> {
  const policyPath = path.join(dataDir, 'access-policy.json');
  const fileExists = fs.existsSync(policyPath);
  let recoveredFromCorrupt = false;
  let usedFailClosedDefault = false;

  const raw = await readJsonFileOrDefault<unknown>(policyPath, DEFAULT_POLICY_STORE, {
    retryPartialReads: true,
    quarantineOnCorrupt: true,
    fallbackToBackup: true,
    onRecovery: (event) => {
      recoveredFromCorrupt = true;
      usedFailClosedDefault = event.usedDefault;
      log.warn('Recovered corrupt access policy file', {
        filePath: event.filePath,
        quarantinePath: event.quarantinePath,
        recoveredFromBackup: event.recoveredFromBackup,
        usedFailClosedDefault: event.usedDefault,
        reason: event.error.message,
      });
    },
  });

  if (usedFailClosedDefault) {
    return {
      store: { defaultPolicy: 'deny_unassigned', clients: {} },
      fileExists: true,
    };
  }

  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    if (fileExists || recoveredFromCorrupt) {
      let quarantinePath: string | null = null;
      if (!recoveredFromCorrupt) {
        try {
          quarantinePath = await quarantineCorruptFile(policyPath, {
            restrictToCurrentUser: true,
          });
        } catch (err) {
          log.warn('Failed to quarantine malformed access policy file', {
            filePath: policyPath,
            reason: err instanceof Error ? err.message : String(err),
          });
        }
      }
      log.warn('Access policy file had invalid root JSON shape; enforcing fail-closed fallback', {
        filePath: policyPath,
        quarantinePath,
      });
      return { store: { defaultPolicy: 'deny_unassigned', clients: {} }, fileExists: true };
    }
    return { store: { defaultPolicy: DEFAULT_POLICY_STORE.defaultPolicy, clients: {} }, fileExists };
  }
  const obj = raw as Record<string, unknown>;
  const mode = obj.defaultPolicy;
  const defaultPolicy: AccessPolicyDefaultMode =
    mode === 'open' || mode === 'first_admin_restrict_others' || mode === 'deny_unassigned'
      ? mode
      : DEFAULT_POLICY_STORE.defaultPolicy;

  const pathValidationCfg = {
    dataDir,
    osBlockedPaths: extraConfig?.osBlockedPaths ?? [],
    auditLogDir: extraConfig?.auditLogDir,
    geminiHomeDir: extraConfig?.geminiHomeDir,
  };

  const clients: Record<string, ClientAccessRule> = {};
  if (obj.clients && typeof obj.clients === 'object' && !Array.isArray(obj.clients)) {
    for (const [key, val] of Object.entries(obj.clients as Record<string, unknown>)) {
      if (!val || typeof val !== 'object' || Array.isArray(val)) continue;
      const entry = val as Record<string, unknown>;
      const role: ClientAccessRole = entry.role === 'admin' ? 'admin' : 'restricted';
      const rawFolders = Array.isArray(entry.allowedFolders)
        ? entry.allowedFolders.filter((f): f is string => typeof f === 'string' && f.trim().length > 0)
        : [];
      const allowedFolders: string[] = [];
      for (const rawFolder of rawFolders) {
        try {
          const canonical = assertSafeWindowsPath(rawFolder, pathValidationCfg);
          if (role !== 'admin') {
            assertSafeBridgeFolderForRestricted(canonical);
          }
          allowedFolders.push(canonical);
        } catch (err) {
          log.warn('Dropping unsafe allowedFolder from loaded access policy', {
            clientId: key,
            folder: rawFolder,
            reason: err instanceof Error ? err.message : String(err),
          });
        }
      }
      const allowedAccounts = Array.isArray(entry.allowedAccounts)
        ? normalizePolicyAccountList(
            entry.allowedAccounts.filter((a): a is string => typeof a === 'string')
          )
        : undefined;
      clients[key] = {
        clientId: typeof entry.clientId === 'string' ? entry.clientId : key,
        ...(typeof entry.label === 'string' && entry.label.trim() ? { label: entry.label.trim() } : {}),
        ...(typeof entry.email === 'string' && entry.email.trim() ? { email: entry.email.trim() } : {}),
        role,
        allowedFolders,
        ...(allowedAccounts && allowedAccounts.length > 0 ? { allowedAccounts } : {}),
        ...(typeof entry.assignedAccount === 'string' && entry.assignedAccount.trim()
          ? { assignedAccount: entry.assignedAccount.trim().toLowerCase() }
          : {}),
        createdAt: typeof entry.createdAt === 'string' ? entry.createdAt : new Date().toISOString(),
        updatedAt: typeof entry.updatedAt === 'string' ? entry.updatedAt : new Date().toISOString(),
      };
    }
  }

  return { store: { defaultPolicy, clients }, fileExists };
}

export async function loadAccessPolicy(
  dataDir: string,
  extraConfig?: { osBlockedPaths?: string[]; auditLogDir?: string; geminiHomeDir?: string }
): Promise<AccessPolicyStore> {
  const { store } = await loadAccessPolicyInternal(dataDir, extraConfig);
  return store;
}

export async function saveAccessPolicy(
  dataDir: string,
  store: AccessPolicyStore
): Promise<AccessPolicyStore> {
  const policyPath = path.join(dataDir, 'access-policy.json');
  const { backupPath } = await writeFileWithBackup(
    policyPath,
    `${JSON.stringify(store, null, 2)}\n`,
    { encoding: 'utf8', backup: true }
  );
  await restrictPathToCurrentUser(policyPath);
  if (backupPath) {
    await restrictPathToCurrentUser(backupPath);
  }
  return store;
}

export async function upsertClientAccessRule(opts: {
  config: Pick<AppConfig, 'dataDir' | 'osBlockedPaths'> & {
    auditLogDir?: string;
    geminiHomeDir?: string;
  };
  clientId: string;
  role: ClientAccessRole;
  label?: string;
  email?: string;
  allowedFolders?: readonly string[];
  allowedAccounts?: readonly string[];
  assignedAccount?: string;
  setDefaultPolicy?: AccessPolicyDefaultMode;
}): Promise<AccessPolicyStore> {
  const clientId = opts.clientId.trim();
  if (!clientId) {
    throw new Error('clientId must not be empty');
  }
  return withAccessPolicyLock(async () => {
    const store = await loadAccessPolicy(opts.config.dataDir, opts.config);
    const nowIso = new Date().toISOString();
    const existing = store.clients[clientId];
    const nextFolders =
      opts.allowedFolders !== undefined
        ? normalizePolicyFolderList(opts.allowedFolders, opts.config)
        : existing?.allowedFolders ?? [];
    const nextAccounts =
      opts.allowedAccounts !== undefined
        ? normalizePolicyAccountList(opts.allowedAccounts)
        : existing?.allowedAccounts;

    const nextAssigned =
      opts.assignedAccount !== undefined
        ? opts.assignedAccount.trim().toLowerCase() || undefined
        : existing?.assignedAccount;

    store.clients[clientId] = {
      clientId,
      role: opts.role,
      allowedFolders: nextFolders,
      ...(nextAccounts && nextAccounts.length > 0 ? { allowedAccounts: nextAccounts } : {}),
      ...(opts.label !== undefined
        ? opts.label.trim()
          ? { label: opts.label.trim() }
          : {}
        : existing?.label
          ? { label: existing.label }
          : {}),
      ...(opts.email !== undefined
        ? opts.email.trim()
          ? { email: opts.email.trim() }
          : {}
        : existing?.email
          ? { email: existing.email }
          : {}),
      ...(nextAssigned ? { assignedAccount: nextAssigned } : {}),
      createdAt: existing?.createdAt ?? nowIso,
      updatedAt: nowIso,
    };

    if (opts.setDefaultPolicy) {
      store.defaultPolicy = opts.setDefaultPolicy;
    } else if (opts.role === 'admin' && store.defaultPolicy === 'open') {
      store.defaultPolicy = 'first_admin_restrict_others';
    }

    return saveAccessPolicy(opts.config.dataDir, store);
  });
}

export async function resolveCallerAccess(
  config: Pick<AppConfig, 'dataDir' | 'agyEnforceClientAcls' | 'agyAdminClientIds'> & {
    allowLocalUnauthenticated?: boolean;
    agyEnforceClientAclsExplicit?: boolean;
    osBlockedPaths?: string[];
    auditLogDir?: string;
    geminiHomeDir?: string;
  },
  extra?: unknown,
  preloadedStore?: AccessPolicyStore
): Promise<CallerAccessContext> {
  const clientId = extractCallerClientId(extra);
  if (!clientId) {
    if (config.allowLocalUnauthenticated) {
      return {
        role: 'admin',
        allowedFolders: [],
        enforced: false,
        source: 'local_unauthenticated',
      };
    }
    return {
      role: 'restricted',
      allowedFolders: [],
      enforced: true,
      source: 'unassigned_default_restricted',
    };
  }

  let store: AccessPolicyStore;
  let fileExists = true;
  if (preloadedStore) {
    store = preloadedStore;
    fileExists = fs.existsSync(path.join(config.dataDir, 'access-policy.json'));
  } else {
    const loaded = await loadAccessPolicyInternal(config.dataDir, config);
    store = loaded.store;
    fileExists = loaded.fileExists;
  }
  const existingRule = store.clients[clientId];
  const isEnvAdmin = config.agyAdminClientIds.includes(clientId);
  const anyAdminExists =
    config.agyAdminClientIds.length > 0 ||
    Object.values(store.clients).some((rule) => rule.role === 'admin');
  // Respect explicit AGY_ENFORCE_CLIENT_ACLS=false when no on-disk policy file overrides it.
  const policyForcesAcls = fileExists && store.defaultPolicy !== 'open';
  const aclsActive = Boolean(config.agyEnforceClientAcls || policyForcesAcls || anyAdminExists);

  if (isEnvAdmin) {
    return {
      clientId,
      ...(existingRule?.label ? { label: existingRule.label } : {}),
      ...(existingRule?.email ? { email: existingRule.email } : {}),
      role: 'admin',
      allowedFolders: existingRule?.allowedFolders ?? [],
      ...(existingRule?.allowedAccounts?.length
        ? { allowedAccounts: existingRule.allowedAccounts }
        : {}),
      ...(existingRule?.assignedAccount ? { assignedAccount: existingRule.assignedAccount } : {}),
      enforced: aclsActive,
      source: 'env_admin',
    };
  }

  if (existingRule) {
    return {
      clientId,
      ...(existingRule.label ? { label: existingRule.label } : {}),
      ...(existingRule.email ? { email: existingRule.email } : {}),
      role: existingRule.role,
      allowedFolders: existingRule.allowedFolders,
      ...(existingRule.allowedAccounts?.length
        ? { allowedAccounts: existingRule.allowedAccounts }
        : {}),
      ...(existingRule.assignedAccount ? { assignedAccount: existingRule.assignedAccount } : {}),
      enforced: aclsActive || existingRule.role === 'restricted',
      source: 'policy_rule',
    };
  }

  if (!aclsActive) {
    return {
      clientId,
      role: 'admin',
      allowedFolders: [],
      enforced: false,
      source: 'policy_open',
    };
  }

  return {
    clientId,
    role: 'restricted',
    allowedFolders: [],
    enforced: true,
    source: 'unassigned_default_restricted',
  };
}

export function assertCallerIsAdmin(caller: CallerAccessContext, actionLabel: string): void {
  if (!caller.enforced || caller.role === 'admin') {
    return;
  }
  const who = caller.clientId
    ? `"${caller.clientId}"${caller.label ? ` (${caller.label})` : ''}`
    : 'unauthenticated caller';
  throw new Error(
    `Access denied for Gemini client ${who}: ${actionLabel} requires the Main Admin Antigravity account. Restricted accounts can only operate visibly inside their assigned project folders.`
  );
}

/**
 * Verifies a local path against OS/credential blocklists AND, for restricted OAuth clients,
 * confines access strictly inside one of the client's assigned `allowedFolders`.
 */
export function assertCallerPathAllowed(
  caller: CallerAccessContext,
  rawPath: string,
  config: Pick<AppConfig, 'dataDir' | 'osBlockedPaths'> & {
    auditLogDir?: string;
    geminiHomeDir?: string;
  }
): string {
  const canonical = assertSafeWindowsPath(rawPath, config);
  if (!caller.enforced || caller.role === 'admin') {
    return canonical;
  }

  assertSafeBridgeFolderForRestricted(canonical);

  if (caller.allowedFolders.length === 0) {
    const who = caller.clientId
      ? `"${caller.clientId}"${caller.label ? ` (${caller.label})` : ''}`
      : 'this account';
    throw new Error(
      `Access denied for restricted Gemini client ${who}: no project folders have been assigned yet. Ask the Main Admin account to assign project folder(s) via agy_cli_access_control or .\\scripts\\manage-access.ps1.`
    );
  }

  for (const allowedRoot of caller.allowedFolders) {
    try {
      return assertInsideRoot(canonical, allowedRoot, { allowRoot: true });
    } catch {
      // Try next assigned folder
    }
  }

  throw new Error(
    `Access denied: path "${canonical}" is outside the assigned project folders for Gemini client "${caller.clientId ?? 'restricted'}" (${caller.allowedFolders.join(', ')}).`
  );
}

/**
 * Returns the effective set of CLI account slots accessible to the caller, combining
 * explicit `allowedAccounts` and single-slot `assignedAccount` fallback for restricted clients.
 */
export function getEffectiveAllowedAccounts(caller: CallerAccessContext): string[] | undefined {
  if (!caller.enforced || caller.role === 'admin') {
    return undefined;
  }
  const combined = new Set<string>();
  if (caller.allowedAccounts) {
    for (const acct of caller.allowedAccounts) {
      const clean = acct.trim().toLowerCase();
      if (clean && clean !== 'auto') {
        combined.add(clean);
      }
    }
  }
  if (caller.assignedAccount) {
    const clean = caller.assignedAccount.trim().toLowerCase();
    if (clean && clean !== 'auto') {
      combined.add(clean);
    }
  }
  return combined.size > 0 ? Array.from(combined) : undefined;
}

/**
 * Verifies that a restricted Gemini Web client is allowed to use the target `agy` CLI account slot.
 */
export function assertCallerAccountAllowed(caller: CallerAccessContext, account: string): void {
  const effectiveAllowed = getEffectiveAllowedAccounts(caller);
  if (!effectiveAllowed) {
    return;
  }
  const cleanAccount = account.trim().toLowerCase();
  if (!cleanAccount || cleanAccount === 'auto') {
    return;
  }
  if (!effectiveAllowed.includes(cleanAccount)) {
    throw new Error(
      `Access denied for Gemini client "${caller.clientId ?? 'restricted'}": CLI account slot "${cleanAccount}" is not in allowedAccounts [${effectiveAllowed.join(', ')}].`
    );
  }
}
