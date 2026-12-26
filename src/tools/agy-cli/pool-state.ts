import crypto from 'node:crypto';
import fsPromises from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {
  resolveAgyProfilePool,
  type AgyAccountLaneConfig,
  type AgyAccountProfile,
  type AppConfig,
} from '../../config.js';
import {
  getEffectiveAllowedAccounts,
  type AccessPolicyStore,
  type CallerAccessContext,
} from '../../security/access-policy.js';
import { createAsyncMutex } from '../../utils/async-lock.js';
import {
  atomicWriteFile,
  isSameOrInsidePath,
  normalizeWinPathForCompare,
  readJsonFileOrDefault,
} from '../../utils/fs-safe.js';
import { createLogger, maskSensitiveString } from '../../utils/logger.js';
import { WSL_USER_PATTERN } from '../../utils/patterns.js';
import { detectSessionQuotaInLines, extractAuthEmailFromLines } from './parsers.js';
import {
  PROFILE_AUTH_EMAIL_CACHE_TTL_MS,
  WSL_LOG_SCAN_TIMEOUT_MS,
  type AccountBindingsMap,
  type AccountPoolMap,
  type HelperWindowEntry,
  type PoolAccountStatusItem,
  type PoolStatusReportOpts,
  type ResolvedCallerAccount,
  type RetireAccountSessionResult,
  type ToolExtraContext,
  type TrackedCliSessionRecord,
  type TrackedCliSessionWithRuntime,
} from './types.js';
import {
  findMatchingWindowForSession,
  readHeadLines,
  readTailLines,
  saveTrackedSessionRecord,
  withTerminalInputLock,
} from './window-delivery.js';
import { sanitizeAccountName, sanitizeWslDistro, sanitizeWslUser } from './wsl.js';
import type { GuiHelperExecFn } from '../gui-tools.js';

const log = createLogger('agy-pool-state');
const runPoolStateMutex = createAsyncMutex();

/**
 * Serializes pool allocation, lease checks, and quota failover transitions so concurrent
 * Gemini Web callers never race onto the same CLI account.
 */
export function withPoolStateLock<T>(fn: () => Promise<T>): Promise<T> {
  return runPoolStateMutex(fn);
}

function buildClientDefaultAccount(clientId: string): string {
  const hash = crypto.createHash('sha256').update(clientId).digest('hex').slice(0, 8);
  return `client-${hash}`;
}

export function getEffectiveAccountProfiles(
  config: Partial<
    Pick<AppConfig, 'agyAccountProfiles' | 'agyProfiles' | 'agyProfileCount' | 'agyWslDistro'>
  >
): Record<string, AgyAccountProfile> {
  const existing = config.agyAccountProfiles;
  if (existing && Object.keys(existing).length > 0) {
    return existing;
  }
  if ((config.agyProfiles && config.agyProfiles.length > 0) || config.agyProfileCount !== undefined) {
    return resolveAgyProfilePool({
      profileCount: config.agyProfileCount,
      rawProfiles: config.agyProfiles?.join(','),
      defaultWslDistro: config.agyWslDistro ?? 'Ubuntu',
    }).agyAccountProfiles;
  }
  return existing ?? {};
}

function getDefaultPrimaryProfile(
  config: Partial<
    Pick<AppConfig, 'agyAccountProfiles' | 'agyProfiles' | 'agyProfileCount' | 'agyWslDistro'>
  >
): AgyAccountProfile {
  const profiles = getEffectiveAccountProfiles(config);
  if (profiles.primary) {
    return profiles.primary;
  }
  const entries = Object.values(profiles);
  return (
    entries.find((p) => p.backend === 'windows') ??
    entries[0] ?? { account: 'default', backend: 'windows' }
  );
}

export function deriveProfileFromSession(
  config: Partial<
    Pick<AppConfig, 'agyAccountProfiles' | 'agyProfiles' | 'agyProfileCount' | 'agyWslDistro'>
  >,
  accountName: string,
  session?: Pick<TrackedCliSessionRecord, 'backend' | 'wslDistro' | 'wslUser'>
): AgyAccountProfile {
  const key = accountName.toLowerCase();
  const cfgProfile = getEffectiveAccountProfiles(config)[key];
  if (cfgProfile) {
    return cfgProfile;
  }
  const backend = session?.backend ?? 'windows';
  return {
    account: key,
    backend,
    ...(backend === 'wsl'
      ? {
          wslDistro: session?.wslDistro ?? config.agyWslDistro ?? 'Ubuntu',
          ...(session?.wslUser ? { wslUser: session.wslUser } : {}),
        }
      : {}),
  };
}

/**
 * Resolves which AGY CLI account & backend (`windows` vs `wsl`) a caller controls based on
 * explicit tool args, persisted OAuth clientId bindings, `AGY_PROFILE_COUNT`/`AGY_PROFILES`/`AGY_ACCOUNT_PROFILES`, or default slot.
 */
export function resolveCallerAccountContext(opts: {
  args: {
    account?: string;
    backend?: 'windows' | 'wsl';
    wsl_distro?: string;
    wsl_user?: string;
  };
  extra?: ToolExtraContext;
  config: Partial<
    Pick<AppConfig, 'agyWslDistro' | 'agyAccountProfiles' | 'agyProfiles' | 'agyProfileCount'>
  >;
  bindings: AccountBindingsMap;
}): ResolvedCallerAccount {
  const effectiveProfiles = getEffectiveAccountProfiles(opts.config);
  const defaultWslDistro = opts.config.agyWslDistro ?? 'Ubuntu';
  const clientId = opts.extra?.authInfo?.clientId?.trim() || undefined;
  const rawAccountLower = opts.args.account?.trim().toLowerCase();
  const explicitAccount =
    rawAccountLower === 'auto' ? undefined : sanitizeAccountName(opts.args.account);
  const explicitWslUser = sanitizeWslUser(opts.args.wsl_user);
  const explicitWslDistro = sanitizeWslDistro(opts.args.wsl_distro);
  const hasExplicitTarget = Boolean(
    explicitAccount || explicitWslUser || opts.args.backend || explicitWslDistro
  );

  if (hasExplicitTarget) {
    const account =
      explicitAccount ??
      explicitWslUser ??
      (clientId && opts.bindings[clientId]?.account
        ? opts.bindings[clientId]!.account
        : clientId
          ? buildClientDefaultAccount(clientId)
          : getDefaultPrimaryProfile(opts.config).account);
    const cfgProfile = effectiveProfiles[account];
    const backend =
      opts.args.backend ??
      (explicitWslUser || explicitWslDistro ? 'wsl' : cfgProfile?.backend ?? 'windows');

    if (backend === 'wsl') {
      const wslDistro = explicitWslDistro ?? cfgProfile?.wslDistro ?? defaultWslDistro;
      const wslUser =
        explicitWslUser ??
        cfgProfile?.wslUser ??
        (WSL_USER_PATTERN.test(account) ? account : undefined);
      if (!wslUser) {
        throw new Error(
          `WSL backend requires a Linux username via wsl_user (e.g. "agy2") or AGY_PROFILES / AGY_ACCOUNT_PROFILES.`
        );
      }
      return {
        clientId,
        source: 'explicit',
        profile: {
          account,
          backend: 'wsl',
          wslDistro,
          wslUser,
          ...(cfgProfile?.wslAgyBin ? { wslAgyBin: cfgProfile.wslAgyBin } : {}),
        },
      };
    }

    return {
      clientId,
      source: 'explicit',
      profile: {
        account,
        backend: 'windows',
      },
    };
  }

  if (clientId) {
    const bound = opts.bindings[clientId];
    if (bound) {
      const cfgProfile = effectiveProfiles[bound.account];
      return {
        clientId,
        source: 'client_binding',
        profile: {
          account: bound.account,
          backend: bound.backend,
          ...(bound.backend === 'wsl'
            ? {
                wslDistro: bound.wslDistro ?? cfgProfile?.wslDistro ?? defaultWslDistro,
                wslUser: bound.wslUser ?? cfgProfile?.wslUser,
                ...(cfgProfile?.wslAgyBin ? { wslAgyBin: cfgProfile.wslAgyBin } : {}),
              }
            : {}),
        },
      };
    }

    return {
      clientId,
      source: 'client_default',
      profile: {
        account: buildClientDefaultAccount(clientId),
        backend: 'windows',
      },
    };
  }

  return {
    source: 'default',
    profile: getDefaultPrimaryProfile(opts.config),
  };
}

/**
 * Resolves the workload lane (e.g. `dev`, `research`, `reserve`) for a workspace directory or explicit lane arg.
 */
export function resolvePreferredLaneForPath(
  lanes: Record<string, AgyAccountLaneConfig> | undefined,
  workingDir?: string,
  explicitLane?: string
): string | undefined {
  if (!lanes || Object.keys(lanes).length === 0) {
    if (explicitLane?.trim()) {
      return explicitLane.trim().toLowerCase();
    }
    return undefined;
  }
  if (explicitLane?.trim()) {
    const clean = explicitLane.trim().toLowerCase();
    if (!lanes[clean]) {
      throw new Error(
        `Unknown pool lane "${clean}". Configured lanes: ${Object.keys(lanes).join(', ')}`
      );
    }
    return clean;
  }
  if (!workingDir) {
    return undefined;
  }
  const normTarget = normalizeWinPathForCompare(workingDir);
  let bestLane: string | undefined;
  let bestLen = -1;
  for (const lane of Object.values(lanes)) {
    for (const rawFolder of lane.folders) {
      const normFolder = normalizeWinPathForCompare(rawFolder);
      if (
        normTarget === normFolder ||
        normTarget.startsWith(normFolder.endsWith('\\') ? normFolder : `${normFolder}\\`)
      ) {
        if (normFolder.length > bestLen) {
          bestLen = normFolder.length;
          bestLane = lane.name;
        }
      }
    }
  }
  return bestLane;
}

export function sessionMatchesAccount(
  session: Pick<TrackedCliSessionRecord, 'account'>,
  targetAccount: string
): boolean {
  return (session.account ?? 'default').toLowerCase() === targetAccount.toLowerCase();
}

/**
 * Reconciles configured account profiles, lanes, persisted quota/lease state, and ALL live windows
 * (including multiple concurrent CLI windows opened on the same account).
 */
export function buildPoolStatusSnapshot(opts: {
  config: Partial<
    Pick<
      AppConfig,
      'agyAccountProfiles' | 'agyProfiles' | 'agyProfileCount' | 'agyWslDistro' | 'agyAccountLanes'
    >
  >;
  pool: AccountPoolMap;
  trackedSessions: readonly TrackedCliSessionWithRuntime[];
  windows: readonly HelperWindowEntry[];
  nowMs?: number;
}): PoolAccountStatusItem[] {
  const nowMs = opts.nowMs ?? Date.now();
  const effectiveProfiles = getEffectiveAccountProfiles(opts.config);
  const orderedKeys: string[] = [];
  const seen = new Set<string>();
  const addKey = (k: string | undefined) => {
    const clean = k?.trim().toLowerCase();
    if (clean && !seen.has(clean)) {
      seen.add(clean);
      orderedKeys.push(clean);
    }
  };

  for (const k of Object.keys(effectiveProfiles)) addKey(k);
  for (const k of Object.keys(opts.pool)) addKey(k);
  for (const s of opts.trackedSessions) addKey(s.account ?? 'default');

  const accountLaneMap = new Map<string, { lane: string; isReserve: boolean }>();
  for (const lane of Object.values(opts.config.agyAccountLanes ?? {})) {
    for (const acc of lane.accounts) {
      const prev = accountLaneMap.get(acc);
      if (!prev || (prev.isReserve && !lane.isReserve)) {
        accountLaneMap.set(acc, { lane: lane.name, isReserve: lane.isReserve });
      }
    }
  }

  return orderedKeys.map((acc) => {
    const laneMeta = accountLaneMap.get(acc);
    const matchingSessions = opts.trackedSessions.filter(
      (s) => sessionMatchesAccount(s, acc) && !s.closedAt && s.runtime?.status !== 'closed'
    );
    const activeSessions: TrackedCliSessionWithRuntime[] = [];
    let primaryActiveWin: HelperWindowEntry | undefined;

    for (const s of matchingSessions) {
      const win = findMatchingWindowForSession(opts.windows, {
        hwnd: s.hwnd,
        title: s.title,
      });
      if (win?.hwnd) {
        const enriched = s.hwnd === win.hwnd ? s : { ...s, hwnd: win.hwnd };
        activeSessions.push(enriched);
        if (!primaryActiveWin) {
          primaryActiveWin = win;
        }
        continue;
      }
      if (opts.windows.length === 0 && s.runtime?.status === 'running') {
        activeSessions.push(s);
      }
    }

    const activeSession = activeSessions[0];
    const poolEntry = opts.pool[acc];
    let quotaStatus: 'available' | 'quota_exhausted' =
      poolEntry?.status === 'quota_exhausted' ? 'quota_exhausted' : 'available';
    if (quotaStatus === 'quota_exhausted' && poolEntry?.cooldownUntil) {
      const untilMs = Date.parse(poolEntry.cooldownUntil);
      if (!Number.isNaN(untilMs) && untilMs <= nowMs) {
        quotaStatus = 'available';
      }
    }

    const isActive = activeSessions.length > 0;
    const ownerClientSet = new Set<string>();
    const ownerMcpSet = new Set<string>();
    for (const s of activeSessions) {
      if (s.ownerClientId) ownerClientSet.add(s.ownerClientId);
      if (s.ownerMcpSessionId) ownerMcpSet.add(s.ownerMcpSessionId);
    }
    if (ownerClientSet.size === 0 && isActive && poolEntry?.leasedToClientId) {
      ownerClientSet.add(poolEntry.leasedToClientId);
    }
    const activeOwnerClientIds = [...ownerClientSet];
    const activeOwnerMcpSessionIds = [...ownerMcpSet];
    const activeOwnerClientId =
      activeSession?.ownerClientId ??
      activeOwnerClientIds[0] ??
      (isActive ? poolEntry?.leasedToClientId : undefined);
    const state: 'active' | 'idle_stopped' | 'quota_exhausted' =
      quotaStatus === 'quota_exhausted' ? 'quota_exhausted' : isActive ? 'active' : 'idle_stopped';

    const profile = deriveProfileFromSession(opts.config, acc, activeSession);

    return {
      account: acc,
      profile,
      ...(laneMeta ? { lane: laneMeta.lane, isReserve: laneMeta.isReserve } : { isReserve: false }),
      state,
      quotaStatus,
      isActive,
      activeWindowCount: activeSessions.length,
      activeSessions,
      activeOwnerClientIds,
      activeOwnerMcpSessionIds,
      ...(quotaStatus === 'quota_exhausted' && poolEntry?.exhaustedAt
        ? { exhaustedAt: poolEntry.exhaustedAt }
        : {}),
      ...(quotaStatus === 'quota_exhausted' && poolEntry?.cooldownUntil
        ? { cooldownUntil: poolEntry.cooldownUntil }
        : {}),
      ...(quotaStatus === 'quota_exhausted' && poolEntry?.reason ? { reason: poolEntry.reason } : {}),
      ...(poolEntry?.authEmail ? { authEmail: poolEntry.authEmail } : {}),
      ...(activeOwnerClientId ? { activeOwnerClientId } : {}),
      ...(activeSession ? { activeSession } : {}),
      ...(primaryActiveWin?.hwnd ?? activeSession?.hwnd
        ? { hwnd: primaryActiveWin?.hwnd ?? activeSession?.hwnd }
        : {}),
      ...(activeSession?.workingDir ? { workingDir: activeSession.workingDir } : {}),
    };
  });
}

/**
 * Picks the next available pool account respecting lane affinity, reserve overflow, and caller ownership.
 */
export function selectNextAvailablePoolAccount(
  snapshot: readonly PoolAccountStatusItem[],
  opts: {
    callerClientId?: string;
    callerMcpSessionId?: string;
    excludeAccounts?: ReadonlySet<string>;
    configuredAccountsOnly?: ReadonlySet<string>;
    allowedAccounts?: ReadonlySet<string>;
    lanes?: Record<string, AgyAccountLaneConfig>;
    preferredLane?: string;
    allowReserve?: boolean;
    allowMultiWindowShareSameClient?: boolean;
  } = {}
): PoolAccountStatusItem | undefined {
  const canUseBase = (item: PoolAccountStatusItem): boolean => {
    if (opts.configuredAccountsOnly && !opts.configuredAccountsOnly.has(item.account)) {
      return false;
    }
    if (opts.excludeAccounts?.has(item.account)) {
      return false;
    }
    if (opts.allowedAccounts && opts.allowedAccounts.size > 0 && !opts.allowedAccounts.has(item.account)) {
      return false;
    }
    if (item.quotaStatus === 'quota_exhausted') {
      return false;
    }
    return true;
  };

  const preferredAccounts =
    opts.preferredLane && opts.lanes?.[opts.preferredLane]
      ? new Set(opts.lanes[opts.preferredLane]!.accounts)
      : undefined;

  const isOwnedByOtherClient = (item: PoolAccountStatusItem): boolean => {
    if (!item.isActive) return false;
    if (!opts.callerClientId) {
      return item.activeOwnerClientIds.length > 0;
    }
    return item.activeOwnerClientIds.some((id) => id !== opts.callerClientId);
  };

  // Tier 1: Idle accounts in the matched workload lane
  if (preferredAccounts) {
    for (const item of snapshot) {
      if (!canUseBase(item) || item.isActive) continue;
      if (preferredAccounts.has(item.account)) {
        return item;
      }
    }
  }

  // Tier 2: Idle non-reserve accounts (either unassigned or any non-reserve when no lane matched)
  for (const item of snapshot) {
    if (!canUseBase(item) || item.isActive || item.isReserve) continue;
    if (preferredAccounts && item.lane && item.lane !== opts.preferredLane) {
      continue;
    }
    return item;
  }

  // Tier 3: Idle Reserve ("scrap") pool accounts held at 0 RAM for overflow / failover
  if (opts.allowReserve !== false) {
    for (const item of snapshot) {
      if (!canUseBase(item) || item.isActive || !item.isReserve) continue;
      return item;
    }
  }

  // Tier 4: Fallback if caller specified an isolated lane and even reserve is exhausted: check other non-reserve lanes
  if (preferredAccounts) {
    for (const item of snapshot) {
      if (!canUseBase(item) || item.isActive || item.isReserve) continue;
      return item;
    }
  }

  // Tier 5: Parallel multi-window sharing on an active slot owned ONLY by this SAME Google account
  if (opts.allowMultiWindowShareSameClient) {
    const shareCandidates = snapshot
      .filter((item) => {
        if (!canUseBase(item) || isOwnedByOtherClient(item)) return false;
        if (preferredAccounts && item.lane && item.lane !== opts.preferredLane && !item.isReserve) {
          return false;
        }
        return true;
      })
      .sort((a, b) => a.activeWindowCount - b.activeWindowCount);
    if (shareCandidates[0]) {
      return shareCandidates[0];
    }
    const anyShare = snapshot
      .filter((item) => canUseBase(item) && !isOwnedByOtherClient(item))
      .sort((a, b) => a.activeWindowCount - b.activeWindowCount);
    if (anyShare[0]) {
      return anyShare[0];
    }
  }

  return undefined;
}

const profileAuthEmailCache = new Map<string, { email?: string; cachedAtMs: number }>();

async function withTimeoutMs<T>(promise: Promise<T>, timeoutMs: number, fallback: T): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<T>((resolve) => {
        timer = setTimeout(() => resolve(fallback), timeoutMs);
      }),
    ]);
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}

export async function loadAccountBindings(dataDir: string): Promise<AccountBindingsMap> {
  const bindingsPath = path.join(dataDir, 'account-bindings.json');
  const raw = await readJsonFileOrDefault<unknown>(bindingsPath, {}, {
    retryPartialReads: true,
    quarantineOnCorrupt: true,
    fallbackToBackup: true,
    onRecovery: (event) => {
      log.warn('Recovered corrupt account bindings file', {
        filePath: event.filePath,
        quarantinePath: event.quarantinePath,
        recoveredFromBackup: event.recoveredFromBackup,
        usedDefault: event.usedDefault,
        reason: event.error.message,
      });
    },
  });
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return {};
  }
  return raw as AccountBindingsMap;
}

export async function saveAccountBinding(
  dataDir: string,
  clientId: string,
  profile: AgyAccountProfile
): Promise<AccountBindingsMap> {
  const bindingsPath = path.join(dataDir, 'account-bindings.json');
  const existing = await loadAccountBindings(dataDir);
  const next: AccountBindingsMap = {
    ...existing,
    [clientId]: {
      account: profile.account,
      backend: profile.backend,
      ...(profile.wslDistro ? { wslDistro: profile.wslDistro } : {}),
      ...(profile.wslUser ? { wslUser: profile.wslUser } : {}),
      updatedAt: new Date().toISOString(),
    },
  };
  await fsPromises.mkdir(dataDir, { recursive: true });
  await atomicWriteFile(bindingsPath, `${JSON.stringify(next, null, 2)}\n`);
  return next;
}

export async function loadAccountPool(dataDir: string): Promise<AccountPoolMap> {
  const poolPath = path.join(dataDir, 'account-pool.json');
  const raw = await readJsonFileOrDefault<unknown>(poolPath, {}, {
    retryPartialReads: true,
    quarantineOnCorrupt: true,
    fallbackToBackup: true,
    onRecovery: (event) => {
      log.warn('Recovered corrupt account pool file', {
        filePath: event.filePath,
        quarantinePath: event.quarantinePath,
        recoveredFromBackup: event.recoveredFromBackup,
        usedDefault: event.usedDefault,
        reason: event.error.message,
      });
    },
  });
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return {};
  }
  return raw as AccountPoolMap;
}

export async function saveAccountPool(dataDir: string, pool: AccountPoolMap): Promise<AccountPoolMap> {
  const poolPath = path.join(dataDir, 'account-pool.json');
  await fsPromises.mkdir(dataDir, { recursive: true });
  await atomicWriteFile(poolPath, `${JSON.stringify(pool, null, 2)}\n`);
  return pool;
}

export async function resolveProfileCliAuthEmail(
  item: PoolAccountStatusItem,
  dataDir: string,
  opts?: { forceRefresh?: boolean }
): Promise<string | undefined> {
  const forceRefresh = opts?.forceRefresh === true;

  if (item.activeSession?.logFile && !item.activeSession.logFile.startsWith('\\\\')) {
    const head = await readHeadLines(item.activeSession.logFile, 180);
    const fromSession = extractAuthEmailFromLines(head);
    if (fromSession) {
      return fromSession;
    }
  }

  if (item.authEmail && !forceRefresh) {
    return item.authEmail;
  }

  const cacheKey = `${path.resolve(dataDir).toLowerCase()}::${item.account}`;
  const cached = profileAuthEmailCache.get(cacheKey);
  if (!forceRefresh && cached && Date.now() - cached.cachedAtMs < PROFILE_AUTH_EMAIL_CACHE_TTL_MS) {
    return cached.email ?? item.authEmail;
  }

  if (!isSameOrInsidePath(dataDir, os.tmpdir())) {
    const logDir =
      item.profile.backend === 'wsl'
        ? item.profile.wslUser
          ? `\\\\wsl.localhost\\${item.profile.wslDistro ?? 'Ubuntu'}\\home\\${item.profile.wslUser}\\.gemini\\antigravity-cli\\log`
          : undefined
        : path.join(os.homedir(), '.gemini', 'antigravity-cli', 'log');
    if (logDir) {
      const scanLogDir = async (): Promise<string | undefined> => {
        try {
          const entries = await fsPromises.readdir(logDir);
          const cliLogs = entries
            .filter((n) => n.startsWith('cli-') && n.endsWith('.log'))
            .sort()
            .reverse();
          for (const name of cliLogs.slice(0, 2)) {
            const head = await readHeadLines(path.join(logDir, name), 180);
            const found = extractAuthEmailFromLines(head);
            if (found) {
              return found;
            }
            if (head.some((l) => /not logged into antigravity/i.test(l))) {
              break;
            }
          }
        } catch {
          // UNC / log directory unavailable
        }
        return undefined;
      };
      const found =
        item.profile.backend === 'wsl'
          ? await withTimeoutMs(scanLogDir(), WSL_LOG_SCAN_TIMEOUT_MS, undefined)
          : await scanLogDir();
      profileAuthEmailCache.set(cacheKey, {
        email: found ?? item.authEmail,
        cachedAtMs: Date.now(),
      });
      if (found) {
        return found;
      }
      return item.authEmail;
    }
  }

  return item.authEmail;
}

export async function cacheDiscoveredAuthEmails(
  dataDir: string,
  updates: ReadonlyArray<{ account: string; authEmail: string }>
): Promise<void> {
  if (updates.length === 0) {
    return;
  }
  await runPoolStateMutex(async () => {
    const pool = await loadAccountPool(dataDir);
    let dirty = false;
    const nowIso = new Date().toISOString();
    for (const u of updates) {
      const accKey = u.account.toLowerCase();
      const prev = pool[accKey];
      if (prev?.authEmail === u.authEmail) {
        continue;
      }
      pool[accKey] = {
        ...(prev ?? {}),
        status: prev?.status ?? 'available',
        authEmail: u.authEmail,
        updatedAt: prev?.updatedAt ?? nowIso,
      };
      dirty = true;
    }
    if (dirty) {
      await saveAccountPool(dataDir, pool);
    }
  });
}

export async function persistAccountLeaseAndBinding(opts: {
  dataDir: string;
  pool: AccountPoolMap;
  accountBindings: AccountBindingsMap;
  profile: AgyAccountProfile;
  callerClientId?: string;
  bindToCaller?: boolean;
  leasedSessionId: string;
  sessionLogFile?: string;
}): Promise<AccountBindingsMap> {
  const nowIso = new Date().toISOString();
  const accKey = opts.profile.account.toLowerCase();
  let nextBindings = opts.accountBindings;
  if (opts.callerClientId && opts.bindToCaller !== false) {
    nextBindings = await saveAccountBinding(opts.dataDir, opts.callerClientId, opts.profile);
  }
  const detectedEmail = opts.sessionLogFile
    ? extractAuthEmailFromLines(await readHeadLines(opts.sessionLogFile, 180))
    : undefined;
  const authEmail = detectedEmail ?? opts.pool[accKey]?.authEmail;
  opts.pool[accKey] = {
    status: 'available',
    ...(authEmail ? { authEmail } : {}),
    ...(opts.callerClientId ? { leasedToClientId: opts.callerClientId } : {}),
    leasedSessionId: opts.leasedSessionId,
    leasedAt: nowIso,
    updatedAt: nowIso,
  };
  await saveAccountPool(opts.dataDir, opts.pool);
  return nextBindings;
}

export function assertCanControlAccount(opts: {
  snapshot: readonly PoolAccountStatusItem[];
  targetAccount: string;
  callerClientId?: string;
  forceTakeover?: boolean;
  actionDescription?: string;
}): PoolAccountStatusItem | undefined {
  const key = opts.targetAccount.trim().toLowerCase();
  const item = opts.snapshot.find((entry) => entry.account === key);
  const otherClientOwner = item?.isActive
    ? item.activeOwnerClientIds.find((id) => !opts.callerClientId || id !== opts.callerClientId)
    : undefined;
  if (item?.isActive && opts.callerClientId && otherClientOwner && opts.forceTakeover !== true) {
    throw new Error(
      `Account "${key}" is currently active and leased to another Gemini Web session (${otherClientOwner}). ` +
        `Cannot ${opts.actionDescription ?? 'control'} another active session's CLI window unless force_takeover=true. ` +
        `Use account="auto" or call agy_cli_pool(action="status") to claim a free account.`
    );
  }
  return item;
}

export function inferTargetAccount(opts: {
  explicitAccount?: string;
  explicitSessionId?: string;
  snapshot: readonly PoolAccountStatusItem[];
  callerClientId?: string;
  callerMcpSessionId?: string;
  bindings: AccountBindingsMap;
  trackedSessions: readonly TrackedCliSessionRecord[];
}): string | undefined {
  if (opts.explicitSessionId) {
    const explicitSess = opts.trackedSessions.find(
      (s) => s.sessionId === opts.explicitSessionId && !s.closedAt
    );
    if (explicitSess?.account) {
      return explicitSess.account.toLowerCase();
    }
  }
  const raw = opts.explicitAccount?.trim().toLowerCase();
  if (raw && raw !== 'auto') {
    return sanitizeAccountName(raw);
  }
  if (opts.callerMcpSessionId) {
    const mcpOwned = opts.snapshot.find(
      (item) =>
        item.isActive && item.activeOwnerMcpSessionIds.includes(opts.callerMcpSessionId!)
    );
    if (mcpOwned) {
      return mcpOwned.account;
    }
  }
  if (opts.callerClientId) {
    const activeOwned = opts.snapshot.find(
      (item) => item.isActive && item.activeOwnerClientIds.includes(opts.callerClientId!)
    );
    if (activeOwned) {
      return activeOwned.account;
    }
    const bound = opts.bindings[opts.callerClientId]?.account;
    if (bound) {
      return bound.toLowerCase();
    }
  }
  const activeSessions = opts.snapshot.filter((item) => item.isActive);
  if (activeSessions.length === 1) {
    return activeSessions[0]!.account;
  }
  if (opts.trackedSessions[0]?.account) {
    return opts.trackedSessions[0].account.toLowerCase();
  }
  return activeSessions[0]?.account ?? opts.snapshot[0]?.account;
}

export async function retireAccountSession(opts: {
  config: Pick<AppConfig, 'agyAccountCooldownMinutes'>;
  sessionsDir: string;
  runHelper: GuiHelperExecFn;
  findChildAgyPids: (shellPid: number) => Promise<number[]>;
  killProcessTree: (pid: number) => Promise<void>;
  account: string;
  pool: AccountPoolMap;
  trackedSessions: readonly TrackedCliSessionWithRuntime[];
  windows: readonly HelperWindowEntry[];
  onlySessionIds?: ReadonlySet<string>;
  markExhausted?: boolean;
  reason?: string;
  cooldownMinutes?: number;
}): Promise<RetireAccountSessionResult> {
  const accKey = opts.account.trim().toLowerCase();
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const matching = opts.trackedSessions.filter(
    (s) =>
      sessionMatchesAccount(s, accKey) &&
      !s.closedAt &&
      s.runtime?.status !== 'closed' &&
      (!opts.onlySessionIds || opts.onlySessionIds.has(s.sessionId))
  );
  const previousWorkingDir = matching[0]?.workingDir;
  const closedSessionIds: string[] = [];
  const closedHwnds: number[] = [];
  const closedHwndSet = new Set<number>();

  const closeHwndWindow = async (hwnd: number): Promise<void> => {
    await withTerminalInputLock(() =>
      opts.runHelper({
        action: 'window_manage',
        manageAction: 'close',
        hwnd,
        noActivate: true,
        restoreFocus: false,
      })
    ).catch(() => {});
    if (!closedHwndSet.has(hwnd)) {
      closedHwndSet.add(hwnd);
      closedHwnds.push(hwnd);
    }
  };

  for (const s of matching) {
    const matchedWin = findMatchingWindowForSession(opts.windows, {
      hwnd: s.hwnd,
      title: s.title,
    });
    const winHwnd = matchedWin?.hwnd ?? s.hwnd;
    if (s.runtime?.shellPid) {
      const childPids = await opts.findChildAgyPids(s.runtime.shellPid).catch(() => []);
      for (const pid of childPids) {
        await opts.killProcessTree(pid).catch(() => {});
      }
      await opts.killProcessTree(s.runtime.shellPid).catch(() => {});
    }
    if (winHwnd !== undefined) {
      await closeHwndWindow(winHwnd);
    }
    if (s.runtimeFile) {
      await atomicWriteFile(
        s.runtimeFile,
        `${JSON.stringify(
          {
            ...(s.runtime ?? {}),
            status: 'closed',
            closedAt: nowIso,
            updatedAt: nowIso,
          },
          null,
          2
        )}\n`
      ).catch(() => {});
    }
    await saveTrackedSessionRecord(
      opts.sessionsDir,
      { ...s, closedAt: nowIso, updatedAt: nowIso },
      { atomic: true, bestEffort: true }
    );
    closedSessionIds.push(s.sessionId);
  }

  const closedSet = new Set(closedSessionIds);
  const remainingForAccount = opts.trackedSessions.filter(
    (s) =>
      sessionMatchesAccount(s, accKey) &&
      !s.closedAt &&
      s.runtime?.status !== 'closed' &&
      !closedSet.has(s.sessionId)
  );

  if (accKey !== 'default' && !opts.onlySessionIds && remainingForAccount.length === 0) {
    const claimedByOthers = new Set(
      opts.trackedSessions
        .filter((s) => typeof s.hwnd === 'number' && !sessionMatchesAccount(s, accKey))
        .map((s) => s.hwnd!)
    );
    const needle = `agy-cli-${accKey}`;
    for (const w of opts.windows) {
      if (
        typeof w.hwnd === 'number' &&
        !closedHwndSet.has(w.hwnd) &&
        !claimedByOthers.has(w.hwnd) &&
        (w.title ?? '').toLowerCase().includes(needle)
      ) {
        await closeHwndWindow(w.hwnd);
      }
    }
  }

  const prevEntry = opts.pool[accKey];
  if (opts.markExhausted) {
    const cooldownMin = opts.cooldownMinutes ?? opts.config.agyAccountCooldownMinutes;
    const cooldownUntil = new Date(nowMs + cooldownMin * 60_000).toISOString();
    opts.pool[accKey] = {
      status: 'quota_exhausted',
      exhaustedAt: nowIso,
      cooldownUntil,
      reason: opts.reason ?? 'quota_exhausted',
      ...(prevEntry?.authEmail ? { authEmail: prevEntry.authEmail } : {}),
      updatedAt: nowIso,
    };
  } else {
    const nextStatus =
      prevEntry?.status === 'quota_exhausted' &&
      (!prevEntry.cooldownUntil || Date.parse(prevEntry.cooldownUntil) > nowMs)
        ? 'quota_exhausted'
        : 'available';
    const remainingOwner = remainingForAccount[0];
    opts.pool[accKey] = {
      status: nextStatus,
      ...(prevEntry?.authEmail ? { authEmail: prevEntry.authEmail } : {}),
      ...(remainingOwner?.ownerClientId
        ? { leasedToClientId: remainingOwner.ownerClientId }
        : {}),
      ...(remainingOwner?.sessionId ? { leasedSessionId: remainingOwner.sessionId } : {}),
      ...(remainingOwner && prevEntry?.leasedAt ? { leasedAt: prevEntry.leasedAt } : {}),
      ...(nextStatus === 'quota_exhausted' && prevEntry?.exhaustedAt
        ? { exhaustedAt: prevEntry.exhaustedAt }
        : {}),
      ...(nextStatus === 'quota_exhausted' && prevEntry?.cooldownUntil
        ? { cooldownUntil: prevEntry.cooldownUntil }
        : {}),
      ...(nextStatus === 'quota_exhausted' && prevEntry?.reason
        ? { reason: prevEntry.reason }
        : {}),
      updatedAt: nowIso,
    };
  }

  return {
    account: accKey,
    closedSessionIds,
    closedHwnds,
    ...(previousWorkingDir ? { previousWorkingDir } : {}),
  };
}

export async function buildPoolStatusReport(
  config: Pick<AppConfig, 'dataDir'> &
    Partial<
      Pick<
        AppConfig,
        'agyAccountProfiles' | 'agyProfiles' | 'agyProfileCount' | 'agyWslDistro' | 'agyAccountLanes'
      >
    >,
  findChildAgyPids: (shellPid: number) => Promise<number[]>,
  opts: PoolStatusReportOpts
): Promise<Record<string, unknown>> {
  const effectiveProfiles = getEffectiveAccountProfiles(config);
  const tailLimit = opts.logTailLines ?? 30;
  const isRestrictedCaller = Boolean(
    opts.callerAccess?.enforced && opts.callerAccess.role !== 'admin'
  );
  const effectiveAllowed = opts.callerAccess
    ? getEffectiveAllowedAccounts(opts.callerAccess)
    : undefined;
  const allowedAccountSet = effectiveAllowed ? new Set(effectiveAllowed) : undefined;
  const visibleSnapshot = isRestrictedCaller
    ? opts.snapshot.filter((item) => {
        const ownedByCaller = Boolean(
          opts.callerClientId && item.activeOwnerClientIds.includes(opts.callerClientId)
        );
        if (allowedAccountSet) {
          return allowedAccountSet.has(item.account) || ownedByCaller;
        }
        return ownedByCaller || !item.isActive;
      })
    : opts.snapshot;

  let activeCount = 0;
  let totalActiveWindows = 0;
  let idleCount = 0;
  let idlePrimaryCount = 0;
  let idleReserveCount = 0;
  let exhaustedCount = 0;
  const unusedQuotaAccounts: string[] = [];
  const discoveredEmailsToCache: Array<{ account: string; authEmail: string }> = [];

  const accounts = await Promise.all(
    visibleSnapshot.map(async (item) => {
      totalActiveWindows += item.activeWindowCount;
      if (item.state === 'active') activeCount++;
      else if (item.state === 'quota_exhausted') exhaustedCount++;
      else {
        idleCount++;
        unusedQuotaAccounts.push(item.account);
        if (item.isReserve) idleReserveCount++;
        else idlePrimaryCount++;
      }

      const ownedByCaller = Boolean(
        opts.callerClientId && item.activeOwnerClientIds.includes(opts.callerClientId)
      );
      const ownerRule =
        item.activeOwnerClientId && opts.accessPolicy
          ? opts.accessPolicy.clients[item.activeOwnerClientId]
          : undefined;
      const canSeeDetails = !isRestrictedCaller || !item.isActive || ownedByCaller;

      let quotaLogCheck: { detected: boolean; reason?: string; line?: string } = {
        detected: false,
      };
      if (canSeeDetails && item.isActive && tailLimit > 0 && item.activeSession?.logFile) {
        const lines = await readTailLines(item.activeSession.logFile, tailLimit);
        quotaLogCheck = detectSessionQuotaInLines(lines);
      }
      const authEmail = !isRestrictedCaller
        ? await resolveProfileCliAuthEmail(item, config.dataDir, {
            forceRefresh: opts.refreshAuthEmails,
          })
        : undefined;
      if (authEmail && authEmail !== item.authEmail) {
        discoveredEmailsToCache.push({ account: item.account, authEmail });
      }
      const shellPid =
        !isRestrictedCaller && canSeeDetails ? item.activeSession?.runtime?.shellPid : undefined;
      const childPids =
        !isRestrictedCaller && canSeeDetails && shellPid !== undefined
          ? await findChildAgyPids(shellPid).catch(() => [])
          : undefined;

      const visibleWindows = isRestrictedCaller
        ? item.activeSessions.filter((s) => s.ownerClientId === opts.callerClientId)
        : item.activeSessions;

      return {
        account: item.account,
        backend: item.profile.backend,
        ...(!isRestrictedCaller && item.lane ? { lane: item.lane } : {}),
        is_reserve: item.isReserve,
        ...(!isRestrictedCaller && item.profile.wslDistro ? { wsl_distro: item.profile.wslDistro } : {}),
        ...(!isRestrictedCaller && item.profile.wslUser ? { wsl_user: item.profile.wslUser } : {}),
        ...(!isRestrictedCaller && authEmail ? { auth_email: authEmail } : {}),
        state: item.state,
        quota_status: item.quotaStatus,
        is_active: item.isActive,
        active_window_count: isRestrictedCaller ? visibleWindows.length : item.activeWindowCount,
        window_visible: Boolean(item.hwnd !== undefined),
        ram_footprint: item.isActive ? 'running' : 'stopped_0_ram',
        ...(!isRestrictedCaller && canSeeDetails && item.activeOwnerClientId
          ? { owner_client_id: item.activeOwnerClientId }
          : {}),
        ...(!isRestrictedCaller && canSeeDetails && ownerRule?.label
          ? { owner_label: ownerRule.label }
          : {}),
        ...(!isRestrictedCaller && canSeeDetails && ownerRule?.role
          ? { owner_role: ownerRule.role }
          : {}),
        ...(!isRestrictedCaller && canSeeDetails && ownerRule?.allowedFolders.length
          ? { owner_allowed_folders: ownerRule.allowedFolders }
          : {}),
        owned_by_caller: ownedByCaller,
        ...(canSeeDetails && item.activeSession ? { session_id: item.activeSession.sessionId } : {}),
        ...(canSeeDetails && item.hwnd !== undefined ? { hwnd: item.hwnd } : {}),
        ...(shellPid !== undefined ? { shell_pid: shellPid } : {}),
        ...(childPids && childPids.length > 0 ? { child_pids: childPids } : {}),
        ...(canSeeDetails && item.activeSession?.autoSnap ? { snap: item.activeSession.autoSnap } : {}),
        ...(canSeeDetails && item.workingDir ? { working_dir: item.workingDir } : {}),
        ...(visibleWindows.length > 0
          ? {
              active_windows: visibleWindows.map((w) => ({
                session_id: w.sessionId,
                title: w.title,
                working_dir: w.workingDir,
                ...(w.conversationId ? { conversation_id: w.conversationId } : {}),
                ...(!isRestrictedCaller && w.ownerClientId ? { owner_client_id: w.ownerClientId } : {}),
                ...(!isRestrictedCaller && w.ownerMcpSessionId
                  ? { owner_mcp_session_id: w.ownerMcpSessionId }
                  : {}),
                ...(typeof w.hwnd === 'number' ? { hwnd: w.hwnd } : {}),
                ...(!isRestrictedCaller && w.runtime?.shellPid !== undefined
                  ? { shell_pid: w.runtime.shellPid }
                  : {}),
                ...(w.autoSnap ? { snap: w.autoSnap } : {}),
              })),
            }
          : {}),
        ...(item.exhaustedAt ? { exhausted_at: item.exhaustedAt } : {}),
        ...(item.cooldownUntil ? { cooldown_until: item.cooldownUntil } : {}),
        ...(item.reason ? { reason: maskSensitiveString(item.reason) } : {}),
        quota_detected_in_log: quotaLogCheck.detected,
        ...(canSeeDetails && quotaLogCheck.detected && quotaLogCheck.reason
          ? { quota_detected_reason: quotaLogCheck.reason }
          : {}),
        ...(canSeeDetails && quotaLogCheck.detected && quotaLogCheck.line
          ? { quota_detected_line: maskSensitiveString(quotaLogCheck.line) }
          : {}),
      };
    })
  );

  const emailMap = new Map<string, string[]>();
  for (const acc of accounts) {
    const em = typeof acc.auth_email === 'string' ? acc.auth_email.toLowerCase() : undefined;
    if (em) {
      const list = emailMap.get(em) ?? [];
      list.push(String(acc.account));
      emailMap.set(em, list);
    }
  }
  const duplicateEmailWarnings = isRestrictedCaller
    ? []
    : [...emailMap.entries()]
        .filter(([, owners]) => owners.length > 1)
        .map(([email, owners]) => ({ email, accounts: owners }));

  const lanesSummary = isRestrictedCaller
    ? []
    : Object.values(config.agyAccountLanes ?? {}).map((lane) => {
        const laneItems = opts.snapshot.filter((item) => lane.accounts.includes(item.account));
        return {
          lane: lane.name,
          is_reserve: lane.isReserve,
          accounts: lane.accounts,
          folders: lane.folders,
          active: laneItems.filter((i) => i.state === 'active').length,
          idle_ready: laneItems.filter((i) => i.state === 'idle_stopped').length,
          quota_exhausted: laneItems.filter((i) => i.state === 'quota_exhausted').length,
        };
      });

  if (opts.persistDiscoveredEmails && discoveredEmailsToCache.length > 0) {
    await cacheDiscoveredAuthEmails(config.dataDir, discoveredEmailsToCache).catch(() => {});
  }

  return {
    profile_count: isRestrictedCaller
      ? visibleSnapshot.length
      : Object.keys(effectiveProfiles).length,
    configured_pool_accounts: isRestrictedCaller
      ? visibleSnapshot.map((s) => s.account)
      : Object.keys(effectiveProfiles),
    ...(lanesSummary.length > 0 ? { lanes: lanesSummary } : {}),
    counts: {
      total: accounts.length,
      active: activeCount,
      active_windows: totalActiveWindows,
      idle_stopped: idleCount,
      idle_primary: idlePrimaryCount,
      idle_reserve: idleReserveCount,
      quota_exhausted: exhaustedCount,
    },
    utilization: {
      active_accounts: activeCount,
      active_windows: totalActiveWindows,
      unused_quota_accounts: unusedQuotaAccounts,
      reserve_ready_count: idleReserveCount,
      headroom_available: idleCount > 0,
    },
    ...(duplicateEmailWarnings.length > 0
      ? { duplicate_email_warnings: duplicateEmailWarnings }
      : {}),
    ...(opts.callerClientId ? { caller_client_id: opts.callerClientId } : {}),
    ...(opts.callerAccess
      ? {
          caller_access: {
            role: opts.callerAccess.role,
            ...(opts.callerAccess.label ? { label: opts.callerAccess.label } : {}),
            enforced: opts.callerAccess.enforced,
            allowed_folders: opts.callerAccess.allowedFolders,
            ...(opts.callerAccess.allowedAccounts?.length
              ? { allowed_accounts: opts.callerAccess.allowedAccounts }
              : {}),
            ...(opts.callerAccess.assignedAccount
              ? { assigned_account: opts.callerAccess.assignedAccount }
              : {}),
          },
        }
      : {}),
    accounts,
  };
}

export async function buildFilteredPoolSummary(opts: {
  config: Pick<AppConfig, 'dataDir'> &
    Partial<
      Pick<
        AppConfig,
        'agyAccountProfiles' | 'agyProfiles' | 'agyProfileCount' | 'agyAccountLanes' | 'agyWslDistro'
      >
    >;
  findChildAgyPids: (shellPid: number) => Promise<number[]>;
  pool: AccountPoolMap;
  trackedSessions: readonly TrackedCliSessionWithRuntime[];
  windows: readonly HelperWindowEntry[];
  closedHwnds?: readonly number[];
  closedSessionIds?: readonly string[];
  callerClientId?: string;
  callerAccess: CallerAccessContext;
  accessPolicy: AccessPolicyStore;
}): Promise<Record<string, unknown>> {
  const closedHwndSet = new Set(opts.closedHwnds ?? []);
  const closedSessionSet = new Set(opts.closedSessionIds ?? []);
  const remainingSnapshot = buildPoolStatusSnapshot({
    config: opts.config,
    pool: opts.pool,
    trackedSessions:
      closedSessionSet.size > 0
        ? opts.trackedSessions.filter((s) => !closedSessionSet.has(s.sessionId))
        : opts.trackedSessions,
    windows:
      closedHwndSet.size > 0
        ? opts.windows.filter((w) => w.hwnd === undefined || !closedHwndSet.has(w.hwnd))
        : opts.windows,
  });
  return buildPoolStatusReport(opts.config, opts.findChildAgyPids, {
    snapshot: remainingSnapshot,
    callerClientId: opts.callerClientId,
    callerAccess: opts.callerAccess,
    accessPolicy: opts.accessPolicy,
    logTailLines: 0,
  });
}
