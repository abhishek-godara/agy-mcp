import crypto from 'node:crypto';
import fs from 'node:fs';
import fsPromises from 'node:fs/promises';
import path from 'node:path';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import type { AgyAccountProfile, AppConfig } from '../../config.js';
import { buildInteractiveAgyArgs, validateAgyFlagValue } from '../../jobs/manager.js';
import type { AgyEffortLevel } from '../../jobs/types.js';
import {
  assertCallerAccountAllowed,
  assertCallerIsAdmin,
  assertCallerPathAllowed,
  getEffectiveAllowedAccounts,
  loadAccessPolicy,
  type CallerAccessContext,
} from '../../security/access-policy.js';
import { resolveCallerAccess } from '../../security/access-policy.js';
import { maskSensitiveString } from '../../utils/logger.js';
import { normalizeWinPathForCompare } from '../../utils/fs-safe.js';
import type { GuiHelperExecFn } from '../gui-tools.js';
import {
  buildTerminalLauncherScript,
  ensureVerboseSettingsFile,
  ensureWindowsTrustedWorkspaces,
} from './launcher-script.js';
import {
  buildInSessionSwitchInputs,
  detectSessionQuotaInLines,
  normalizeModelAndEffort,
} from './parsers.js';
import {
  assertCanControlAccount,
  buildPoolStatusSnapshot,
  deriveProfileFromSession,
  getEffectiveAccountProfiles,
  inferTargetAccount,
  loadAccountBindings,
  loadAccountPool,
  persistAccountLeaseAndBinding,
  resolveCallerAccountContext,
  resolvePreferredLaneForPath,
  retireAccountSession,
  saveAccountPool,
  selectNextAvailablePoolAccount,
  sessionMatchesAccount,
  withPoolStateLock,
} from './pool-state.js';
import {
  DEFAULT_TERMINAL_WAIT_MS,
  SWITCH_EXIT_WAIT_MS,
  type AccountBindingsMap,
  type AccountPoolMap,
  type HelperScreenEntry,
  type HelperWindowEntry,
  type LaunchOrFailoverArgs,
  type PoolAccountStatusItem,
  type ResolvedTerminalLauncher,
  type RetireAccountSessionResult,
  type TerminalSpawnFn,
  type ToolExtraContext,
  type TrackedCliSessionRecord,
  type TrackedCliSessionWithRuntime,
} from './types.js';
import {
  appendCliExchangeAudit,
  buildTerminalToolResult,
  computeAutoTileSnapForSlot,
  findMatchingWindowForSession,
  invalidateChildAgyPidCache,
  loadTrackedSessions,
  maybeCaptureScreenshotResult,
  placeWindowOnTargetScreen,
  readTailLines,
  resolveTargetScreen,
  sanitizeSessionId,
  saveTrackedSessionRecord,
  sendTerminalInputAtomic,
  tryListWindowsAndScreens,
  validatePromptOrKeysForRestrictedCaller,
  validateWindowTitle,
  verifyTerminalInputBatch,
  type TerminalBatchVerification,
} from './window-delivery.js';
import {
  assertNotBatchShimBinary,
  sanitizeWslDistro,
  sanitizeWslUser,
  translateArgsForWsl,
  windowsPathToWslPath,
} from './wsl.js';

export interface LaunchOrchestratorDeps {
  config: AppConfig;
  sessionsDir: string;
  launchersDir: string;
  runHelper: GuiHelperExecFn;
  runTerminalSpawn: TerminalSpawnFn;
  resolveTerminalBin: () => Promise<ResolvedTerminalLauncher>;
  findChildAgyPids: (shellPid: number) => Promise<number[]>;
  killProcessTree: (pid: number) => Promise<void>;
}

interface LaunchAccountSelection {
  profile: AgyAccountProfile;
  bindingSource: string;
  explicitReuseSessionId?: string;
  activeWindows: HelperWindowEntry[];
  activeTrackedSessions: TrackedCliSessionWithRuntime[];
  retireInfo?: RetireAccountSessionResult;
}

function formatUnavailablePoolSummary(
  snapshot: readonly PoolAccountStatusItem[],
  includeCooldownUntil: boolean
): string {
  return snapshot
    .map((item) => {
      if (item.quotaStatus === 'quota_exhausted') {
        const suffix =
          includeCooldownUntil && item.cooldownUntil ? `(until ${item.cooldownUntil})` : '';
        return `${item.account}=quota_exhausted${suffix}`;
      }
      return `${item.account}=${item.state}${item.activeOwnerClientId ? `(${item.activeOwnerClientId})` : ''}`;
    })
    .join(', ');
}

async function resolveLaunchAccountSelection(opts: {
  deps: LaunchOrchestratorDeps;
  args: LaunchOrFailoverArgs;
  callerAccess: CallerAccessContext;
  callerAccount: ReturnType<typeof resolveCallerAccountContext>;
  callerMcpSessionId?: string;
  requestedExplicitSessionId?: string;
  requestedConversationId?: string;
  hasExplicitAccountTarget: boolean;
  preferredLane?: string;
  accountBindings: AccountBindingsMap;
  pool: AccountPoolMap;
  trackedSessions: TrackedCliSessionWithRuntime[];
  windows: HelperWindowEntry[];
  initialSnapshot: PoolAccountStatusItem[];
}): Promise<LaunchAccountSelection> {
  const { deps, args, callerAccess, callerAccount, callerMcpSessionId, accountBindings, pool } = opts;
  const { config } = deps;
  const callerClientId = callerAccount.clientId;
  const effectiveProfiles = getEffectiveAccountProfiles(config);
  const configuredKeys = Object.keys(effectiveProfiles).map((k) => k.toLowerCase());
  const hasConfiguredPool = configuredKeys.length > 0;
  const configuredSet = hasConfiguredPool ? new Set(configuredKeys) : undefined;
  const effectiveAllowedAccounts = getEffectiveAllowedAccounts(callerAccess);
  const allowedAccountsSet = effectiveAllowedAccounts
    ? new Set(effectiveAllowedAccounts)
    : undefined;

  const hasLiveWindowForSession = (s: TrackedCliSessionWithRuntime): boolean => {
    if (s.closedAt || s.runtime?.status === 'closed') return false;
    if (opts.windows.length === 0) return s.runtime?.status === 'running';
    return Boolean(
      findMatchingWindowForSession(opts.windows, {
        hwnd: s.hwnd,
        title: s.title,
      })?.hwnd
    );
  };

  const wantsNewWindow =
    args.failover === true || args.reuse_existing === false || args.new_window === true;

  if (args.failover === true) {
    const failTargetSession = opts.requestedExplicitSessionId
      ? opts.trackedSessions.find(
          (s) => s.sessionId === opts.requestedExplicitSessionId && !s.closedAt
        )
      : callerMcpSessionId
        ? opts.trackedSessions.find(
            (s) =>
              s.ownerMcpSessionId === callerMcpSessionId &&
              hasLiveWindowForSession(s) &&
              (!opts.hasExplicitAccountTarget ||
                sessionMatchesAccount(s, callerAccount.profile.account))
          )
        : undefined;

    const failedAccount =
      failTargetSession?.account?.toLowerCase() ??
      inferTargetAccount({
        explicitAccount: args.account,
        explicitSessionId: opts.requestedExplicitSessionId,
        snapshot: opts.initialSnapshot,
        callerClientId,
        callerMcpSessionId,
        bindings: accountBindings,
        trackedSessions: opts.trackedSessions,
      });
    if (!failedAccount) {
      throw new Error(
        'Cannot failover: no active or configured account could be determined. Configure AGY_PROFILE_COUNT, AGY_PROFILES, or AGY_ACCOUNT_PROFILES, or pass `account`.'
      );
    }
    assertCallerAccountAllowed(callerAccess, failedAccount);

    const failedItem = assertCanControlAccount({
      snapshot: opts.initialSnapshot,
      targetAccount: failedAccount,
      callerClientId,
      forceTakeover: args.force_takeover,
      actionDescription: 'failover and close',
    });
    if (callerAccess.enforced && callerAccess.role !== 'admin') {
      const callerOwnsFailed = failTargetSession
        ? failTargetSession.ownerClientId === callerClientId
        : Boolean(failedItem && failedItem.activeOwnerClientIds.includes(callerClientId!));
      if (failedItem?.isActive && !callerOwnsFailed) {
        throw new Error(
          `Access denied for restricted Gemini client "${callerClientId ?? 'restricted'}": cannot failover account "${failedAccount}" because it is not leased to your client.`
        );
      }
    }

    let detectedReason = args.reason?.trim() || undefined;
    const logSource = failTargetSession?.logFile ?? failedItem?.activeSession?.logFile;
    if (!detectedReason && logSource) {
      const lines = await readTailLines(logSource, 40);
      const quotaHit = detectSessionQuotaInLines(lines);
      if (quotaHit.detected) {
        detectedReason = quotaHit.reason ?? 'quota_exhausted';
      }
    }

    const onlyIds = failTargetSession ? new Set([failTargetSession.sessionId]) : undefined;
    const retireInfo = await retireAccountSession({
      config,
      sessionsDir: deps.sessionsDir,
      runHelper: deps.runHelper,
      findChildAgyPids: deps.findChildAgyPids,
      killProcessTree: deps.killProcessTree,
      account: failedAccount,
      pool,
      trackedSessions: opts.trackedSessions,
      windows: opts.windows,
      ...(onlyIds ? { onlySessionIds: onlyIds } : {}),
      markExhausted: true,
      ...(detectedReason ? { reason: detectedReason } : {}),
      ...(args.cooldown_minutes !== undefined ? { cooldownMinutes: args.cooldown_minutes } : {}),
    });

    const closedHwndSet = new Set(retireInfo.closedHwnds);
    const closedSessionSet = new Set(retireInfo.closedSessionIds);
    const activeWindows = opts.windows.filter(
      (w) => w.hwnd === undefined || !closedHwndSet.has(w.hwnd)
    );
    const activeTrackedSessions = opts.trackedSessions.filter(
      (s) => !closedSessionSet.has(s.sessionId)
    );

    const nextSnapshot = buildPoolStatusSnapshot({
      config,
      pool,
      trackedSessions: activeTrackedSessions,
      windows: activeWindows,
    });
    const failoverLane =
      opts.preferredLane ??
      resolvePreferredLaneForPath(config.agyAccountLanes, retireInfo.previousWorkingDir, args.lane);
    const nextCandidate = selectNextAvailablePoolAccount(nextSnapshot, {
      callerClientId,
      callerMcpSessionId,
      excludeAccounts: new Set([failedAccount]),
      configuredAccountsOnly: configuredSet,
      allowedAccounts: allowedAccountsSet,
      lanes: config.agyAccountLanes,
      preferredLane: failoverLane,
      allowReserve: true,
      allowMultiWindowShareSameClient: false,
    });
    if (!nextCandidate) {
      await saveAccountPool(config.dataDir, pool);
      throw new Error(
        `Closed exhausted account "${failedAccount}", but no free replacement account is currently available in the pool [${formatUnavailablePoolSummary(nextSnapshot, true)}]. Call agy_cli_pool(action="mark_available", account=...) after cooldown or add more accounts.`
      );
    }

    return {
      profile: nextCandidate.profile,
      bindingSource: nextCandidate.isReserve ? 'pool_reserve_failover' : 'pool_failover',
      activeWindows,
      activeTrackedSessions,
      retireInfo,
    };
  }

  if (opts.requestedExplicitSessionId) {
    const explicitSession = opts.trackedSessions.find(
      (s) => s.sessionId === opts.requestedExplicitSessionId && !s.closedAt
    );
    if (!explicitSession) {
      throw new Error(`Unknown or closed CLI terminal session_id: ${opts.requestedExplicitSessionId}`);
    }
    if (
      callerClientId &&
      explicitSession.ownerClientId &&
      explicitSession.ownerClientId !== callerClientId &&
      args.force_takeover !== true
    ) {
      throw new Error(
        `Session "${opts.requestedExplicitSessionId}" is leased to another Gemini Web session (${explicitSession.ownerClientId}). Pass force_takeover=true (Main Admin) to override.`
      );
    }
    const targetAccName = (explicitSession.account ?? 'default').toLowerCase();
    assertCallerAccountAllowed(callerAccess, targetAccName);
    return {
      profile: deriveProfileFromSession(config, targetAccName, explicitSession),
      bindingSource: 'explicit_session',
      explicitReuseSessionId: explicitSession.sessionId,
      activeWindows: opts.windows,
      activeTrackedSessions: opts.trackedSessions,
    };
  }

  if (!opts.hasExplicitAccountTarget && hasConfiguredPool) {
    const matchesConv = (s: TrackedCliSessionWithRuntime) =>
      !opts.requestedConversationId ||
      !s.conversationId ||
      s.conversationId === opts.requestedConversationId;
    const slotHealthy = (s: TrackedCliSessionWithRuntime) =>
      opts.initialSnapshot.find((item) => item.account === (s.account ?? 'default').toLowerCase())
        ?.quotaStatus !== 'quota_exhausted';

    const callerChatSession = wantsNewWindow
      ? undefined
      : callerMcpSessionId
        ? opts.trackedSessions.find(
            (s) =>
              s.ownerMcpSessionId === callerMcpSessionId &&
              hasLiveWindowForSession(s) &&
              slotHealthy(s) &&
              matchesConv(s)
          )
        : callerClientId
          ? opts.trackedSessions.find(
              (s) =>
                s.ownerClientId === callerClientId &&
                !s.ownerMcpSessionId &&
                hasLiveWindowForSession(s) &&
                slotHealthy(s) &&
                matchesConv(s)
            )
          : opts.trackedSessions.find(
              (s) =>
                !s.ownerClientId &&
                !s.ownerMcpSessionId &&
                hasLiveWindowForSession(s) &&
                slotHealthy(s) &&
                matchesConv(s)
            );

    if (callerChatSession) {
      const accKey = (callerChatSession.account ?? 'default').toLowerCase();
      assertCallerAccountAllowed(callerAccess, accKey);
      return {
        profile: deriveProfileFromSession(config, accKey, callerChatSession),
        bindingSource: callerMcpSessionId ? 'mcp_chat_active' : 'pool_client_active',
        explicitReuseSessionId: callerChatSession.sessionId,
        activeWindows: opts.windows,
        activeTrackedSessions: opts.trackedSessions,
      };
    }

    const pinnedItem = callerAccess.assignedAccount
      ? opts.initialSnapshot.find((i) => i.account === callerAccess.assignedAccount)
      : undefined;
    const bound = callerClientId ? accountBindings[callerClientId] : undefined;
    const boundItem = bound
      ? opts.initialSnapshot.find((i) => i.account === bound.account.toLowerCase())
      : undefined;

    if (
      pinnedItem &&
      (!configuredSet || configuredSet.has(pinnedItem.account)) &&
      (!allowedAccountsSet || allowedAccountsSet.has(pinnedItem.account)) &&
      pinnedItem.quotaStatus === 'available' &&
      !(
        pinnedItem.isActive &&
        pinnedItem.activeOwnerClientIds.some((id) => !callerClientId || id !== callerClientId)
      )
    ) {
      return {
        profile: pinnedItem.profile,
        bindingSource: 'access_policy_assigned',
        activeWindows: opts.windows,
        activeTrackedSessions: opts.trackedSessions,
      };
    }

    if (
      !wantsNewWindow &&
      boundItem &&
      !boundItem.isActive &&
      (!configuredSet || configuredSet.has(boundItem.account)) &&
      (!allowedAccountsSet || allowedAccountsSet.has(boundItem.account)) &&
      (!opts.preferredLane || !boundItem.lane || boundItem.lane === opts.preferredLane) &&
      boundItem.quotaStatus === 'available'
    ) {
      return {
        profile: boundItem.profile,
        bindingSource: 'client_binding',
        activeWindows: opts.windows,
        activeTrackedSessions: opts.trackedSessions,
      };
    }

    const autoPick = selectNextAvailablePoolAccount(opts.initialSnapshot, {
      callerClientId,
      callerMcpSessionId,
      configuredAccountsOnly: configuredSet,
      allowedAccounts: allowedAccountsSet,
      lanes: config.agyAccountLanes,
      preferredLane: opts.preferredLane,
      allowReserve: true,
      allowMultiWindowShareSameClient: true,
    });
    if (!autoPick) {
      throw new Error(
        `No free pool accounts are currently available [${formatUnavailablePoolSummary(opts.initialSnapshot, false)}]. All eligible accounts are either leased to other Gemini sessions or in quota cooldown.`
      );
    }

    return {
      profile: autoPick.profile,
      bindingSource: autoPick.isActive
        ? 'pool_same_client_multi_window'
        : autoPick.isReserve
          ? 'pool_reserve_auto'
          : 'pool_auto',
      activeWindows: opts.windows,
      activeTrackedSessions: opts.trackedSessions,
    };
  }

  const profile = callerAccount.profile;
  const existingItem = assertCanControlAccount({
    snapshot: opts.initialSnapshot,
    targetAccount: profile.account,
    callerClientId,
    forceTakeover: args.force_takeover,
    actionDescription: 'launch or reuse',
  });
  if (existingItem?.quotaStatus === 'quota_exhausted' && args.force_takeover !== true) {
    throw new Error(
      `Account "${profile.account}" is marked quota_exhausted` +
        (existingItem.cooldownUntil ? ` until ${existingItem.cooldownUntil}` : '') +
        `${existingItem.reason ? ` (${existingItem.reason})` : ''}. Call agy_cli_launch_terminal(account="auto") or agy_cli_pool(action="failover") to claim a free account, or agy_cli_pool(action="mark_available", account="${profile.account}") / force_takeover=true to override.`
    );
  }
  return {
    profile,
    bindingSource: callerAccount.source,
    activeWindows: opts.windows,
    activeTrackedSessions: opts.trackedSessions,
  };
}

export async function reuseMatchedSessionWindow(opts: {
  deps: LaunchOrchestratorDeps;
  args: LaunchOrFailoverArgs;
  callerAccess: CallerAccessContext;
  callerClientId?: string;
  callerMcpSessionId?: string;
  profile: AgyAccountProfile;
  bindingSource: string;
  matchedSession: TrackedCliSessionWithRuntime;
  matchedWin: HelperWindowEntry;
  siblingSessions: readonly TrackedCliSessionWithRuntime[];
  targetScreen?: HelperScreenEntry;
  effectiveSnap?: string;
  workingDir: string;
  addDirs: readonly string[];
  requestedModel?: string;
  requestedEffort?: AgyEffortLevel;
  mode: AppConfig['agyDefaultSandboxMode'];
  sandbox: boolean;
  skipPermissions: boolean;
  conversationId?: string;
  agent?: string;
  project?: string;
  restoreFocus: boolean;
  isRestrictedCaller: boolean;
  isWslBackend: boolean;
  settingsFile?: string;
  pool: AccountPoolMap;
  persistLease: (leasedSessionId: string, sessionLogFile?: string) => Promise<void>;
}): Promise<CallToolResult> {
  const { deps, args, matchedSession, profile } = opts;
  const { config, sessionsDir, launchersDir, runHelper, findChildAgyPids, killProcessTree } = deps;
  let matchedWin = opts.matchedWin;
  const hwnd = matchedWin.hwnd!;

  const wrongMonitor =
    Boolean(opts.targetScreen?.deviceName) &&
    Boolean(matchedWin.monitorDevice) &&
    matchedWin.monitorDevice !== opts.targetScreen?.deviceName;
  const reuseSnap =
    args.snap ??
    (matchedSession.autoSnap
      ? computeAutoTileSnapForSlot(opts.siblingSessions.length, opts.siblingSessions.length + 1)
      : opts.effectiveSnap);
  const shouldPlace =
    args.monitor_index !== undefined ||
    args.snap !== undefined ||
    wrongMonitor ||
    Boolean(matchedSession.autoSnap && reuseSnap && matchedSession.autoSnap !== reuseSnap);

  if (shouldPlace) {
    const movedWin = await placeWindowOnTargetScreen(
      runHelper,
      hwnd,
      opts.targetScreen,
      reuseSnap,
      opts.restoreFocus
    );
    if (movedWin) {
      matchedWin = movedWin;
    }
  }

  const workingDirChanged =
    normalizeWinPathForCompare(opts.workingDir) !==
    normalizeWinPathForCompare(matchedSession.workingDir);
  const runtime = matchedSession.runtime;
  const shellPid = runtime?.shellPid;
  let childPids = shellPid ? await findChildAgyPids(shellPid) : [];
  const looksRunning = runtime?.status !== 'exited' || childPids.length > 0;
  const backendChanged =
    profile.backend !== (matchedSession.backend ?? 'windows') ||
    (opts.isWslBackend &&
      (profile.wslUser !== matchedSession.wslUser ||
        profile.wslDistro !== matchedSession.wslDistro));

  const hardRestartRequired =
    !looksRunning ||
    workingDirChanged ||
    backendChanged ||
    (args.sandbox !== undefined && args.sandbox !== matchedSession.sandbox) ||
    (args.skip_permissions !== undefined &&
      args.skip_permissions !== matchedSession.skipPermissions) ||
    args.continue_recent === true ||
    opts.conversationId !== undefined ||
    opts.agent !== undefined ||
    opts.project !== undefined ||
    args.new_project === true ||
    args.remote_agent === true;

  if (!hardRestartRequired) {
    const effectiveAddDirs =
      (matchedSession.backend ?? 'windows') === 'wsl'
        ? opts.addDirs.map((dir) => windowsPathToWslPath(dir))
        : opts.addDirs;
    const plan = buildInSessionSwitchInputs({
      session: matchedSession,
      requestedModel: opts.requestedModel,
      requestedEffort: opts.requestedEffort,
      requestedMode: args.mode,
      remoteControl: args.remote_control,
      addDirs: effectiveAddDirs,
      prompt: args.prompt,
    });

    let batchRes: Record<string, unknown> = {};
    let batchVerification: TerminalBatchVerification | undefined;
    let failedStepIndex: number | undefined;
    let failedInputStep: { text?: string; keys?: readonly string[] } | undefined;

    if (plan.pendingInputs.length > 0) {
      for (let i = 0; i < plan.pendingInputs.length; i++) {
        const inputStep = plan.pendingInputs[i]!;
        const isLast = i === plan.pendingInputs.length - 1;
        batchRes = await sendTerminalInputAtomic({
          runHelper,
          targetPayload: { hwnd },
          ...(inputStep.text ? { text: inputStep.text } : {}),
          ...(inputStep.keys ? { keys: inputStep.keys } : {}),
          inputMethod: 'paste',
          submit: Boolean(inputStep.text),
          preSubmitDelayMs: 140,
          delayAfterMs: isLast ? 250 : 350,
          restoreFocus: isLast ? opts.restoreFocus : false,
          includeScreenshot: isLast && args.include_screenshot === true,
        });
        const verification = verifyTerminalInputBatch(batchRes);
        batchVerification = verification;
        if (!verification.ok) {
          failedStepIndex = i;
          failedInputStep = inputStep;
          break;
        }
      }
    }

    if (batchVerification && !batchVerification.ok) {
      const batchError = batchVerification.error ?? 'Terminal input batch failed.';
      const failedWindow = batchVerification.window ?? matchedWin;
      await appendCliExchangeAudit(config, opts.callerAccess, opts.pool, {
        direction: 'cli_lifecycle',
        status: 'error',
        account: profile.account,
        sessionId: matchedSession.sessionId,
        ...(shellPid !== undefined ? { pid: shellPid } : {}),
        hwnd,
        workingDir: matchedSession.workingDir,
        tool: args.failover ? 'agy_cli_pool' : 'agy_cli_launch_terminal',
        action: 'reuse_in_session',
        ...(args.prompt ? { message: args.prompt } : {}),
        error: batchError,
        outcome: `failed:${batchError}`,
        metadata: {
          failed_step_index: failedStepIndex,
          completed_steps: failedStepIndex ?? 0,
          total_steps: plan.pendingInputs.length,
          ...(failedInputStep?.text ? { failed_step_text: failedInputStep.text.slice(0, 140) } : {}),
          ...(failedInputStep?.keys ? { failed_step_keys: failedInputStep.keys } : {}),
          ...(batchVerification.failedStep ? { batch_failed_step: batchVerification.failedStep } : {}),
        },
      });

      const errorMeta: Record<string, unknown> = {
        launched: false,
        reused: true,
        sent: false,
        error: batchError,
        switch_strategy: 'in_session',
        session_id: matchedSession.sessionId,
        account: profile.account,
        account_binding_source: opts.bindingSource,
        backend: matchedSession.backend ?? 'windows',
        ...(matchedSession.wslDistro ? { wsl_distro: matchedSession.wslDistro } : {}),
        ...(matchedSession.wslUser ? { wsl_user: matchedSession.wslUser } : {}),
        title: matchedSession.title,
        hwnd,
        window: failedWindow,
        working_dir: matchedSession.workingDir,
        mode: matchedSession.mode,
        ...(matchedSession.model ? { model: matchedSession.model } : {}),
        ...(matchedSession.effort ? { effort: matchedSession.effort } : {}),
        failed_step_index: failedStepIndex,
        completed_steps: failedStepIndex ?? 0,
        total_steps: plan.pendingInputs.length,
        ...(failedInputStep
          ? {
              failed_step: {
                ...(failedInputStep.text ? { text_preview: failedInputStep.text.slice(0, 140) } : {}),
                ...(failedInputStep.keys ? { keys: failedInputStep.keys } : {}),
              },
            }
          : {}),
        ...(batchVerification.failedStep ? { batch_failed_step: batchVerification.failedStep } : {}),
        ...(opts.targetScreen ? { monitor_index: opts.targetScreen.index } : {}),
        ...(typeof batchRes.focusRestored === 'boolean'
          ? { focus_restored: batchRes.focusRestored }
          : {}),
      };
      return buildTerminalToolResult(batchRes, errorMeta, { isError: true });
    }

    const { model: _prevModel, effort: _prevEffort, ...sessionBase } = matchedSession;
    const updatedSession: TrackedCliSessionRecord = {
      ...sessionBase,
      account: profile.account,
      ...(opts.callerClientId
        ? { ownerClientId: opts.callerClientId }
        : sessionBase.ownerClientId
          ? { ownerClientId: sessionBase.ownerClientId }
          : {}),
      ...(opts.callerMcpSessionId
        ? { ownerMcpSessionId: opts.callerMcpSessionId }
        : sessionBase.ownerMcpSessionId
          ? { ownerMcpSessionId: sessionBase.ownerMcpSessionId }
          : {}),
      ...(opts.conversationId
        ? { conversationId: opts.conversationId }
        : sessionBase.conversationId
          ? { conversationId: sessionBase.conversationId }
          : {}),
      ...(args.snap !== undefined
        ? { autoSnap: undefined }
        : reuseSnap
          ? { autoSnap: reuseSnap }
          : {}),
      ...(plan.nextModel ? { model: plan.nextModel } : {}),
      ...(plan.nextEffort ? { effort: plan.nextEffort } : {}),
      mode: plan.nextMode,
      hwnd,
      updatedAt: new Date().toISOString(),
      ...(args.prompt ? { promptPreview: args.prompt.slice(0, 140) } : {}),
    };
    await saveTrackedSessionRecord(sessionsDir, updatedSession);
    await opts.persistLease(matchedSession.sessionId, matchedSession.logFile);
    await appendCliExchangeAudit(config, opts.callerAccess, opts.pool, {
      direction: 'cli_lifecycle',
      status: 'ok',
      account: profile.account,
      sessionId: matchedSession.sessionId,
      ...(shellPid !== undefined ? { pid: shellPid } : {}),
      hwnd,
      workingDir: matchedSession.workingDir,
      tool: args.failover ? 'agy_cli_pool' : 'agy_cli_launch_terminal',
      action: 'reuse_in_session',
      ...(args.prompt ? { message: args.prompt } : {}),
      outcome: plan.commandsSent.length > 0 ? plan.commandsSent.join('; ') : 'window_focused_or_kept',
    });

    if (plan.pendingInputs.length === 0 && args.include_screenshot === true) {
      return maybeCaptureScreenshotResult(runHelper, hwnd, true, {
        launched: false,
        reused: true,
        switch_strategy: 'in_session',
        session_id: matchedSession.sessionId,
        account: profile.account,
        account_binding_source: opts.bindingSource,
        backend: matchedSession.backend ?? 'windows',
        ...(matchedSession.wslDistro ? { wsl_distro: matchedSession.wslDistro } : {}),
        ...(matchedSession.wslUser ? { wsl_user: matchedSession.wslUser } : {}),
        title: matchedSession.title,
        hwnd,
        working_dir: matchedSession.workingDir,
        mode: updatedSession.mode,
        ...(updatedSession.model ? { model: updatedSession.model } : {}),
        ...(updatedSession.effort ? { effort: updatedSession.effort } : {}),
        ...(opts.targetScreen ? { monitor_index: opts.targetScreen.index } : {}),
      });
    }

    const meta = {
      launched: false,
      reused: true,
      switch_strategy: 'in_session',
      session_id: matchedSession.sessionId,
      account: profile.account,
      account_binding_source: opts.bindingSource,
      backend: matchedSession.backend ?? 'windows',
      ...(matchedSession.wslDistro ? { wsl_distro: matchedSession.wslDistro } : {}),
      ...(matchedSession.wslUser ? { wsl_user: matchedSession.wslUser } : {}),
      title: matchedSession.title,
      hwnd,
      window: matchedWin,
      working_dir: matchedSession.workingDir,
      mode: updatedSession.mode,
      ...(updatedSession.model ? { model: updatedSession.model } : {}),
      ...(updatedSession.effort ? { effort: updatedSession.effort } : {}),
      ...(plan.commandsSent.length > 0 ? { commands_sent: plan.commandsSent } : {}),
      ...(plan.cycledModeWithHotkey
        ? {
            mode_switch_note:
              'Sent Shift+Tab in-session to cycle execution mode without restarting the window.',
          }
        : {}),
      ...(plan.openedInteractiveModelPicker
        ? {
            model_switch_note:
              'Opened interactive /model selector inside the active terminal window without restarting.',
          }
        : {}),
      ...(opts.targetScreen ? { monitor_index: opts.targetScreen.index } : {}),
      ...(typeof batchRes.focusRestored === 'boolean'
        ? { focus_restored: batchRes.focusRestored }
        : {}),
    };
    return buildTerminalToolResult(batchRes, meta);
  }

  // Switch project, backend, or OS/launch-only flags INSIDE THIS ACCOUNT'S EXACT SAME WINDOW
  const nextLogFile = path.join(sessionsDir, `${matchedSession.sessionId}-${Date.now()}.log`);
  const nextLaunchFile = matchedSession.nextLaunchFile ?? `${matchedSession.runtimeFile}.next.json`;
  const normalizedRestart = normalizeModelAndEffort(
    opts.requestedModel ?? matchedSession.model,
    opts.requestedEffort ?? (opts.requestedModel ? undefined : matchedSession.effort)
  );
  const effectiveModel = normalizedRestart.model;
  const effectiveEffort = normalizedRestart.effort;
  const rawNextAgyArgs = buildInteractiveAgyArgs({
    prompt: args.prompt,
    mode: opts.mode,
    sandbox: opts.sandbox,
    skipPermissions: opts.skipPermissions,
    model: effectiveModel,
    effort: effectiveEffort,
    continueRecent: args.continue_recent,
    conversationId: opts.conversationId,
    addDirs: opts.addDirs.length > 0 ? opts.addDirs : undefined,
    agent: opts.agent,
    project: opts.project,
    newProject: args.new_project,
    remoteControl: args.remote_control,
    remoteAgent: args.remote_agent,
    logFile: nextLogFile,
    settings: opts.settingsFile,
  });
  const restartAgyBin = opts.isWslBackend ? (profile.wslAgyBin ?? 'agy') : config.agyBin;
  const restartWslWorkingDir = opts.isWslBackend
    ? windowsPathToWslPath(opts.workingDir)
    : undefined;
  const nextAgyArgs = opts.isWslBackend ? translateArgsForWsl(rawNextAgyArgs) : rawNextAgyArgs;

  await fsPromises.writeFile(
    nextLaunchFile,
    JSON.stringify({
      sessionId: matchedSession.sessionId,
      title: matchedSession.title,
      account: profile.account,
      backend: profile.backend,
      ...(profile.wslDistro ? { wslDistro: profile.wslDistro } : {}),
      ...(profile.wslUser ? { wslUser: profile.wslUser } : {}),
      ...(restartWslWorkingDir ? { wslWorkingDir: restartWslWorkingDir } : {}),
      workingDir: opts.workingDir,
      agyBin: restartAgyBin,
      agyArgs: nextAgyArgs,
      logFile: nextLogFile,
      runtimeFile: matchedSession.runtimeFile,
      nextLaunchFile,
    }),
    'utf8'
  );

  if (looksRunning) {
    await sendTerminalInputAtomic({
      runHelper,
      targetPayload: { hwnd },
      text: '/exit',
      keys: undefined,
      inputMethod: 'paste',
      submit: true,
      preSubmitDelayMs: 120,
      delayAfterMs: 250,
      restoreFocus: opts.restoreFocus,
      includeScreenshot: false,
    }).catch(() => {});

    const deadline = Date.now() + SWITCH_EXIT_WAIT_MS;
    while (Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 200));
      if (!fs.existsSync(nextLaunchFile)) {
        break;
      }
      if (shellPid) {
        invalidateChildAgyPidCache();
        childPids = await findChildAgyPids(shellPid);
        if (childPids.length === 0) {
          break;
        }
      }
    }

    if (shellPid && fs.existsSync(nextLaunchFile)) {
      invalidateChildAgyPidCache();
      const stubbornPids = await findChildAgyPids(shellPid);
      for (const pid of stubbornPids) {
        await killProcessTree(pid).catch(() => {});
      }
      await new Promise((r) => setTimeout(r, 350));
    }
  }

  if (fs.existsSync(nextLaunchFile)) {
    if (shellPid) {
      invalidateChildAgyPidCache();
      const remainingPids = await findChildAgyPids(shellPid);
      if (remainingPids.length > 0) {
        await fsPromises.rm(nextLaunchFile, { force: true }).catch(() => {});
        throw new Error(
          `Refusing to paste workspace switch script: child agy/wsl process (${remainingPids.join(', ')}) did not exit cleanly.`
        );
      }
    } else {
      const winChildPids = matchedWin.pid
        ? await findChildAgyPids(matchedWin.pid).catch(() => [])
        : [];
      if (winChildPids.length > 0 || runtime?.status === 'running') {
        await fsPromises.rm(nextLaunchFile, { force: true }).catch(() => {});
        throw new Error(
          'Refusing to paste workspace switch script: target CLI runtime is still active without a verified shell PID exit.'
        );
      }
    }
    await fsPromises.rm(nextLaunchFile, { force: true }).catch(() => {});
    const switchScript = path.join(launchersDir, `${matchedSession.sessionId}-switch.ps1`);
    const switchContent = buildTerminalLauncherScript({
      sessionId: matchedSession.sessionId,
      title: matchedSession.title,
      account: profile.account,
      backend: profile.backend,
      wslDistro: profile.wslDistro,
      wslUser: profile.wslUser,
      wslWorkingDir: restartWslWorkingDir,
      workingDir: opts.workingDir,
      agyBin: restartAgyBin,
      agyArgs: nextAgyArgs,
      logFile: nextLogFile,
      runtimeFile: matchedSession.runtimeFile,
      nextLaunchFile,
      allowTrustWithConfigs: !opts.isRestrictedCaller,
    });
    await fsPromises.writeFile(switchScript, switchContent, 'utf8');
    await sendTerminalInputAtomic({
      runHelper,
      targetPayload: { hwnd },
      text: `& '${switchScript.replace(/'/g, "''")}'`,
      inputMethod: 'paste',
      submit: true,
      preSubmitDelayMs: 120,
      delayAfterMs: 300,
      restoreFocus: opts.restoreFocus,
      includeScreenshot: false,
    });
  }

  const waitSwitchMs = Math.min(args.wait_ms ?? DEFAULT_TERMINAL_WAIT_MS, 1500);
  if (waitSwitchMs > 0) {
    await new Promise((r) => setTimeout(r, waitSwitchMs));
  }

  const {
    model: _prevRestartModel,
    effort: _prevRestartEffort,
    wslDistro: _prevRestartDistro,
    wslUser: _prevRestartUser,
    wslWorkingDir: _prevRestartWslDir,
    ...restartSessionBase
  } = matchedSession;
  const updatedRecord: TrackedCliSessionRecord = {
    ...restartSessionBase,
    account: profile.account,
    ...(opts.callerClientId
      ? { ownerClientId: opts.callerClientId }
      : restartSessionBase.ownerClientId
        ? { ownerClientId: restartSessionBase.ownerClientId }
        : {}),
    ...(opts.callerMcpSessionId
      ? { ownerMcpSessionId: opts.callerMcpSessionId }
      : restartSessionBase.ownerMcpSessionId
        ? { ownerMcpSessionId: restartSessionBase.ownerMcpSessionId }
        : {}),
    ...(opts.conversationId
      ? { conversationId: opts.conversationId }
      : restartSessionBase.conversationId
        ? { conversationId: restartSessionBase.conversationId }
        : {}),
    backend: profile.backend,
    ...(profile.wslDistro ? { wslDistro: profile.wslDistro } : {}),
    ...(profile.wslUser ? { wslUser: profile.wslUser } : {}),
    ...(restartWslWorkingDir ? { wslWorkingDir: restartWslWorkingDir } : {}),
    workingDir: opts.workingDir,
    agyBin: restartAgyBin,
    agyArgs: nextAgyArgs,
    ...(effectiveModel ? { model: effectiveModel } : {}),
    ...(effectiveEffort ? { effort: effectiveEffort } : {}),
    mode: opts.mode,
    sandbox: opts.sandbox,
    skipPermissions: opts.skipPermissions,
    ...(args.prompt ? { promptPreview: args.prompt.slice(0, 140) } : {}),
    logFile: nextLogFile,
    nextLaunchFile,
    hwnd,
    updatedAt: new Date().toISOString(),
  };
  await saveTrackedSessionRecord(sessionsDir, updatedRecord);
  await opts.persistLease(matchedSession.sessionId, nextLogFile);
  await appendCliExchangeAudit(config, opts.callerAccess, opts.pool, {
    direction: 'cli_lifecycle',
    status: 'ok',
    account: profile.account,
    sessionId: matchedSession.sessionId,
    ...(shellPid !== undefined ? { pid: shellPid } : {}),
    hwnd,
    workingDir: opts.workingDir,
    tool: args.failover ? 'agy_cli_pool' : 'agy_cli_launch_terminal',
    action: 'restarted_in_same_window',
    ...(args.prompt ? { message: args.prompt } : {}),
    outcome: `restarted_in_same_window -> ${opts.workingDir}`,
  });

  const switchMeta = {
    launched: false,
    reused: true,
    switch_strategy: 'restarted_in_same_window',
    session_id: matchedSession.sessionId,
    account: profile.account,
    account_binding_source: opts.bindingSource,
    backend: profile.backend,
    ...(profile.wslDistro ? { wsl_distro: profile.wslDistro } : {}),
    ...(profile.wslUser ? { wsl_user: profile.wslUser } : {}),
    title: matchedSession.title,
    hwnd,
    window: matchedWin,
    working_dir: opts.workingDir,
    mode: opts.mode,
    sandbox: opts.sandbox,
    skip_permissions: opts.skipPermissions,
    ...(effectiveModel ? { model: effectiveModel } : {}),
    ...(effectiveEffort ? { effort: effectiveEffort } : {}),
    ...(opts.targetScreen ? { monitor_index: opts.targetScreen.index } : {}),
    log_file: nextLogFile,
    focus_restored: opts.restoreFocus,
  };

  return maybeCaptureScreenshotResult(runHelper, hwnd, args.include_screenshot, switchMeta);
}

async function launchFreshSessionWindow(opts: {
  deps: LaunchOrchestratorDeps;
  args: LaunchOrFailoverArgs;
  callerAccess: CallerAccessContext;
  callerClientId?: string;
  callerMcpSessionId?: string;
  profile: AgyAccountProfile;
  bindingSource: string;
  preferredLane?: string;
  retireInfo?: RetireAccountSessionResult;
  siblingSessions: readonly TrackedCliSessionWithRuntime[];
  targetScreen?: HelperScreenEntry;
  effectiveSnap?: string;
  recordedAutoSnap?: string;
  preLaunchForegroundHwnd?: number;
  workingDir: string;
  addDirs: readonly string[];
  model?: string;
  effort?: AgyEffortLevel;
  mode: AppConfig['agyDefaultSandboxMode'];
  sandbox: boolean;
  skipPermissions: boolean;
  verbose: boolean;
  conversationId?: string;
  agent?: string;
  project?: string;
  restoreFocus: boolean;
  isRestrictedCaller: boolean;
  isWslBackend: boolean;
  settingsFile?: string;
  pool: AccountPoolMap;
  persistLease: (leasedSessionId: string, sessionLogFile?: string) => Promise<void>;
}): Promise<CallToolResult> {
  const { deps, args, profile } = opts;
  const { config, sessionsDir, launchersDir, runHelper, runTerminalSpawn, resolveTerminalBin } = deps;

  const sessionId = `cli-${crypto.randomBytes(4).toString('hex')}`;
  const defaultTitle =
    profile.account === 'default'
      ? `AGY-CLI-${sessionId.slice(4)}`
      : `AGY-CLI-${profile.account}-${sessionId.slice(4)}`;
  const windowTitle = validateWindowTitle(args.title, defaultTitle);

  const launcherScript = path.join(launchersDir, `${sessionId}.ps1`);
  const logFile = path.join(sessionsDir, `${sessionId}.log`);
  const runtimeFile = path.join(sessionsDir, `${sessionId}.runtime.json`);
  const nextLaunchFile = path.join(sessionsDir, `${sessionId}.next.json`);

  const rawAgyArgs = buildInteractiveAgyArgs({
    prompt: args.prompt,
    mode: opts.mode,
    sandbox: opts.sandbox,
    skipPermissions: opts.skipPermissions,
    model: opts.model,
    effort: opts.effort,
    continueRecent: args.continue_recent,
    conversationId: opts.conversationId,
    addDirs: opts.addDirs.length > 0 ? opts.addDirs : undefined,
    agent: opts.agent,
    project: opts.project,
    newProject: args.new_project,
    remoteControl: args.remote_control,
    remoteAgent: args.remote_agent,
    logFile,
    settings: opts.settingsFile,
  });
  const effectiveAgyBin = opts.isWslBackend ? (profile.wslAgyBin ?? 'agy') : config.agyBin;
  const wslWorkingDir = opts.isWslBackend ? windowsPathToWslPath(opts.workingDir) : undefined;
  const agyArgs = opts.isWslBackend ? translateArgsForWsl(rawAgyArgs) : rawAgyArgs;

  const scriptContent = buildTerminalLauncherScript({
    sessionId,
    title: windowTitle,
    account: profile.account,
    backend: profile.backend,
    wslDistro: profile.wslDistro,
    wslUser: profile.wslUser,
    wslWorkingDir,
    workingDir: opts.workingDir,
    agyBin: effectiveAgyBin,
    agyArgs,
    logFile,
    runtimeFile,
    nextLaunchFile,
    allowTrustWithConfigs: !opts.isRestrictedCaller,
  });
  await fsPromises.writeFile(launcherScript, scriptContent, 'utf8');

  const terminal = await resolveTerminalBin();
  const posArea = opts.targetScreen?.workingArea ?? opts.targetScreen?.bounds;
  const wtPosFlags = posArea ? [`--pos=${posArea.left + 20},${posArea.top + 20}`] : [];

  const spawnArgs =
    terminal.kind === 'wt'
      ? [
          '-w',
          'new',
          ...wtPosFlags,
          '--title',
          windowTitle,
          '--suppressApplicationTitle',
          '-d',
          opts.workingDir,
          'powershell.exe',
          '-NoLogo',
          '-ExecutionPolicy',
          'Bypass',
          '-File',
          launcherScript,
        ]
      : ['-NoLogo', '-ExecutionPolicy', 'Bypass', '-File', launcherScript];

  const child = runTerminalSpawn(terminal.bin, spawnArgs, {
    cwd: opts.workingDir,
    shell: false,
    detached: true,
    windowsHide: false,
    stdio: 'ignore',
  });
  let spawnError: Error | null = null;
  child.on?.('error', (err: Error) => {
    spawnError = err;
  });
  child.unref?.();

  const waitMs = args.wait_ms ?? DEFAULT_TERMINAL_WAIT_MS;
  if (waitMs > 0) {
    await new Promise((r) => setTimeout(r, waitMs));
  } else {
    await Promise.resolve();
  }
  if (spawnError) {
    throw new Error(
      `Failed to launch terminal "${terminal.bin}": ${maskSensitiveString(
        (spawnError as Error).message
      )}`
    );
  }

  let discoveredHwnd: number | undefined;
  let matchedWindow: HelperWindowEntry | undefined;
  const knownSiblingHwnds = new Set(
    opts.siblingSessions.map((s) => s.hwnd).filter((h): h is number => typeof h === 'number')
  );
  if (opts.retireInfo) {
    for (const h of opts.retireInfo.closedHwnds) knownSiblingHwnds.add(h);
  }
  const { windows: afterWindows } = await tryListWindowsAndScreens(runHelper);
  const unclaimedAfterWindows = afterWindows.filter(
    (w) => w.hwnd === undefined || !knownSiblingHwnds.has(w.hwnd)
  );
  matchedWindow = findMatchingWindowForSession(unclaimedAfterWindows, {
    title: windowTitle,
    processName: terminal.kind === 'wt' ? 'WindowsTerminal' : 'powershell',
  });
  if (matchedWindow?.hwnd) {
    discoveredHwnd = matchedWindow.hwnd;
  }

  if (discoveredHwnd && (opts.targetScreen !== undefined || opts.effectiveSnap !== undefined)) {
    if (args.snap === undefined && opts.siblingSessions.length > 0 && opts.targetScreen) {
      const totalAfter = opts.siblingSessions.length + 1;
      for (let idx = 0; idx < opts.siblingSessions.length; idx++) {
        const sibling = opts.siblingSessions[idx]!;
        const desiredSiblingSnap = computeAutoTileSnapForSlot(idx, totalAfter);
        if (sibling.autoSnap && sibling.autoSnap !== desiredSiblingSnap && sibling.hwnd) {
          await placeWindowOnTargetScreen(
            runHelper,
            sibling.hwnd,
            opts.targetScreen,
            desiredSiblingSnap,
            false,
            opts.preLaunchForegroundHwnd
          );
          await saveTrackedSessionRecord(
            sessionsDir,
            {
              ...sibling,
              autoSnap: desiredSiblingSnap,
              updatedAt: new Date().toISOString(),
            },
            { bestEffort: true }
          );
        }
      }
    }

    const movedWin = await placeWindowOnTargetScreen(
      runHelper,
      discoveredHwnd,
      opts.targetScreen,
      opts.effectiveSnap,
      opts.restoreFocus,
      opts.preLaunchForegroundHwnd
    );
    if (movedWin) {
      matchedWindow = movedWin;
    }
  }

  const record: TrackedCliSessionRecord = {
    sessionId,
    title: windowTitle,
    account: profile.account,
    ...(opts.callerClientId ? { ownerClientId: opts.callerClientId } : {}),
    ...(opts.callerMcpSessionId ? { ownerMcpSessionId: opts.callerMcpSessionId } : {}),
    ...(opts.conversationId ? { conversationId: opts.conversationId } : {}),
    backend: profile.backend,
    ...(profile.wslDistro ? { wslDistro: profile.wslDistro } : {}),
    ...(profile.wslUser ? { wslUser: profile.wslUser } : {}),
    ...(wslWorkingDir ? { wslWorkingDir } : {}),
    ...(opts.recordedAutoSnap ? { autoSnap: opts.recordedAutoSnap } : {}),
    workingDir: opts.workingDir,
    terminalKind: terminal.kind,
    processHint: terminal.kind === 'wt' ? 'WindowsTerminal' : 'powershell',
    agyBin: effectiveAgyBin,
    agyArgs,
    ...(opts.model ? { model: opts.model } : {}),
    ...(opts.effort ? { effort: opts.effort } : {}),
    mode: opts.mode,
    sandbox: opts.sandbox,
    skipPermissions: opts.skipPermissions,
    ...(args.prompt ? { promptPreview: args.prompt.slice(0, 140) } : {}),
    launcherScript,
    logFile,
    runtimeFile,
    nextLaunchFile,
    ...(discoveredHwnd ? { hwnd: discoveredHwnd } : {}),
    createdAt: new Date().toISOString(),
  };
  await saveTrackedSessionRecord(sessionsDir, record);
  await opts.persistLease(sessionId, logFile);
  await appendCliExchangeAudit(config, opts.callerAccess, opts.pool, {
    direction: opts.retireInfo ? 'cli_failover' : 'cli_lifecycle',
    status: 'ok',
    account: profile.account,
    sessionId,
    ...(child.pid ? { pid: child.pid } : {}),
    ...(discoveredHwnd !== undefined ? { hwnd: discoveredHwnd } : {}),
    workingDir: opts.workingDir,
    tool: opts.retireInfo ? 'agy_cli_pool' : 'agy_cli_launch_terminal',
    action: opts.retireInfo ? 'failover_launch' : 'fresh_launch',
    ...(args.prompt ? { message: args.prompt } : {}),
    outcome: opts.retireInfo
      ? `failed_over_from:${opts.retireInfo.account} -> ${profile.account}`
      : `launched:${profile.account}`,
    metadata: {
      snap: opts.effectiveSnap,
      trusted_preseeded: true,
      monitor_index: opts.targetScreen?.index,
    },
  });

  const summaryMetadata: Record<string, unknown> = {
    launched: true,
    reused: false,
    session_id: sessionId,
    account: profile.account,
    account_binding_source: opts.bindingSource,
    ...(opts.preferredLane ? { lane: opts.preferredLane } : {}),
    ...(opts.callerMcpSessionId ? { mcp_session_id: opts.callerMcpSessionId } : {}),
    ...(opts.pool[profile.account.toLowerCase()]?.authEmail
      ? { auth_email: opts.pool[profile.account.toLowerCase()]!.authEmail }
      : {}),
    trusted_workspace_preseeded: true,
    backend: profile.backend,
    ...(profile.wslDistro ? { wsl_distro: profile.wslDistro } : {}),
    ...(profile.wslUser ? { wsl_user: profile.wslUser } : {}),
    ...(wslWorkingDir ? { wsl_working_dir: wslWorkingDir } : {}),
    ...(opts.retireInfo
      ? {
          failed_over_from: opts.retireInfo.account,
          closed_session_ids: opts.retireInfo.closedSessionIds,
          closed_hwnds: opts.retireInfo.closedHwnds,
        }
      : {}),
    title: windowTitle,
    terminal_kind: terminal.kind,
    terminal_bin: terminal.bin,
    launcher_pid: child.pid ?? null,
    working_dir: opts.workingDir,
    mode: opts.mode,
    sandbox: opts.sandbox,
    skip_permissions: opts.skipPermissions,
    verbose_live_commands: opts.verbose,
    ...(opts.model ? { model: opts.model } : {}),
    ...(opts.effort ? { effort: opts.effort } : {}),
    ...(opts.targetScreen
      ? { monitor_index: opts.targetScreen.index, monitor_device: opts.targetScreen.deviceName }
      : {}),
    ...(opts.effectiveSnap ? { snap: opts.effectiveSnap } : {}),
    focus_restored: opts.restoreFocus,
    ...(discoveredHwnd ? { hwnd: discoveredHwnd, window: matchedWindow } : {}),
    log_file: logFile,
    next_hint:
      'Keep using this account window (`account="' +
      profile.account +
      '"`): call agy_cli_prompt_terminal(session_id="' +
      sessionId +
      '", text="/effort xhigh") to switch models/prompts live without restarting, or agy_cli_pool(action="failover") if quota is reached.',
  };

  return maybeCaptureScreenshotResult(
    runHelper,
    discoveredHwnd,
    args.include_screenshot,
    summaryMetadata
  );
}

export function createCliLaunchOrFailoverExecutor(deps: LaunchOrchestratorDeps) {
  const { config, sessionsDir, launchersDir, runHelper } = deps;

  return async function executeLaunchOrFailover(
    args: LaunchOrFailoverArgs,
    extra?: ToolExtraContext
  ): Promise<CallToolResult> {
    return withPoolStateLock(async () => {
      await Promise.all([
        fsPromises.mkdir(sessionsDir, { recursive: true }),
        fsPromises.mkdir(launchersDir, { recursive: true }),
      ]);

      let [accountBindings, pool, trackedSessions, windowScan, accessPolicy] = await Promise.all([
        loadAccountBindings(config.dataDir),
        loadAccountPool(config.dataDir),
        loadTrackedSessions(sessionsDir),
        tryListWindowsAndScreens(runHelper),
        loadAccessPolicy(config.dataDir),
      ]);
      const { windows, screens } = windowScan;
      const callerAccess = await resolveCallerAccess(config, extra, accessPolicy);
      if (args.force_takeover) {
        assertCallerIsAdmin(callerAccess, 'forcing takeover of another active session');
      }
      if (sanitizeWslUser(args.wsl_user) || sanitizeWslDistro(args.wsl_distro)) {
        assertCallerIsAdmin(callerAccess, 'overriding explicit WSL distro or user');
      }
      validatePromptOrKeysForRestrictedCaller(callerAccess, config, {
        text: args.prompt,
        actionLabel: 'agy_cli_launch_terminal',
      });
      const initialSnapshot = buildPoolStatusSnapshot({
        config,
        pool,
        trackedSessions,
        windows,
      });

      const callerAccount = resolveCallerAccountContext({
        args: {
          account: args.account,
          backend: args.backend,
          wsl_distro: args.wsl_distro,
          wsl_user: args.wsl_user,
        },
        extra,
        config,
        bindings: accountBindings,
      });
      const callerClientId = callerAccount.clientId;
      const callerMcpSessionId = extra?.sessionId?.trim() || undefined;
      const requestedConversationId = validateAgyFlagValue(args.conversation_id, 'conversation_id');
      const requestedExplicitSessionId = args.session_id
        ? sanitizeSessionId(args.session_id)
        : undefined;
      const rawAccountLower = args.account?.trim().toLowerCase();
      const isAutoAccount = rawAccountLower === 'auto';
      const hasExplicitAccountTarget = Boolean(
        (rawAccountLower && !isAutoAccount) ||
          sanitizeWslUser(args.wsl_user) ||
          args.backend ||
          sanitizeWslDistro(args.wsl_distro)
      );
      if (
        hasExplicitAccountTarget &&
        callerAccess.enforced &&
        callerAccess.role !== 'admin' &&
        callerAccess.assignedAccount &&
        callerAccount.profile.account.toLowerCase() !== callerAccess.assignedAccount
      ) {
        throw new Error(
          `Access denied: Gemini client "${callerClientId ?? 'restricted'}" is pinned to CLI slot "${callerAccess.assignedAccount}" and cannot switch to "${callerAccount.profile.account}".`
        );
      }
      if (hasExplicitAccountTarget) {
        assertCallerAccountAllowed(callerAccess, callerAccount.profile.account);
      }

      const workingDirHintForLane =
        args.working_dir ??
        (callerAccess.enforced && callerAccess.role !== 'admin'
          ? callerAccess.allowedFolders[0]
          : undefined);
      const preferredLane = resolvePreferredLaneForPath(
        config.agyAccountLanes,
        workingDirHintForLane,
        args.lane
      );

      const selection = await resolveLaunchAccountSelection({
        deps,
        args,
        callerAccess,
        callerAccount,
        callerMcpSessionId,
        requestedExplicitSessionId,
        requestedConversationId,
        hasExplicitAccountTarget,
        preferredLane,
        accountBindings,
        pool,
        trackedSessions,
        windows,
        initialSnapshot,
      });

      const {
        profile,
        bindingSource,
        explicitReuseSessionId,
        activeWindows,
        activeTrackedSessions,
        retireInfo,
      } = selection;

      let effectiveWorkingDirInput: string;
      if (args.working_dir) {
        effectiveWorkingDirInput = args.working_dir;
      } else if (retireInfo?.previousWorkingDir) {
        effectiveWorkingDirInput = retireInfo.previousWorkingDir;
      } else if (callerAccess.enforced && callerAccess.role !== 'admin') {
        if (callerAccess.allowedFolders.length === 0) {
          throw new Error(
            `Access denied for restricted Gemini client "${callerClientId ?? 'restricted'}": no project folders are assigned yet. Ask the Main Admin account to assign folder(s) via agy_cli_access_control.`
          );
        }
        effectiveWorkingDirInput = callerAccess.allowedFolders[0]!;
      } else {
        effectiveWorkingDirInput = config.allowedWorkspaceRoot;
      }
      const workingDir = assertCallerPathAllowed(callerAccess, effectiveWorkingDirInput, config);

      let dirStat: fs.Stats;
      try {
        dirStat = await fsPromises.stat(workingDir);
      } catch {
        throw new Error(`Working directory does not exist: ${workingDir}`);
      }
      if (!dirStat.isDirectory()) {
        throw new Error(`working_dir is not a directory: ${workingDir}`);
      }

      const addDirs: string[] = [];
      if (args.add_dirs && args.add_dirs.length > 0) {
        for (const rawExtra of args.add_dirs) {
          const resolvedExtra = assertCallerPathAllowed(callerAccess, rawExtra, config);
          let extraStat: fs.Stats;
          try {
            extraStat = await fsPromises.stat(resolvedExtra);
          } catch {
            throw new Error(`add_dirs directory does not exist: ${resolvedExtra}`);
          }
          if (!extraStat.isDirectory()) {
            throw new Error(`add_dirs path is not a directory: ${resolvedExtra}`);
          }
          addDirs.push(resolvedExtra);
        }
      }

      const requestedModel = validateAgyFlagValue(args.model, 'model');
      const requestedEffort = args.effort;
      const normalizedStartup = normalizeModelAndEffort(requestedModel, requestedEffort);
      const model = normalizedStartup.model;
      const effort = normalizedStartup.effort;
      const mode = args.mode ?? config.agyDefaultSandboxMode;
      const isRestrictedCaller = callerAccess.enforced && callerAccess.role !== 'admin';
      const sandbox = isRestrictedCaller ? true : (args.sandbox ?? config.agyUseSandbox);
      const skipPermissions = isRestrictedCaller
        ? false
        : (args.skip_permissions ?? Boolean(config.agySkipPermissions));
      const conversationId = validateAgyFlagValue(args.conversation_id, 'conversation_id');
      const agent = validateAgyFlagValue(args.agent, 'agent');
      const project = validateAgyFlagValue(args.project, 'project');
      const restoreFocus = args.restore_focus !== false;
      const reuseExisting = args.failover
        ? false
        : args.reuse_existing !== false && args.new_window !== true;
      const verbose = args.verbose ?? config.agyCliVerbose;
      const settingsFile = verbose ? await ensureVerboseSettingsFile(config.dataDir) : undefined;
      const isWslBackend = profile.backend === 'wsl';
      if (!isWslBackend) {
        assertNotBatchShimBinary(config.agyBin);
        await ensureWindowsTrustedWorkspaces(
          config.geminiHomeDir,
          [workingDir, ...addDirs],
          config.dataDir,
          { skipIfUntrustedConfigs: isRestrictedCaller }
        ).catch(() => []);
      }

      const preLaunchForegroundHwnd = activeWindows.find(
        (w) => w.isForeground === true && typeof w.hwnd === 'number'
      )?.hwnd;
      const targetScreen = resolveTargetScreen(
        screens,
        args.monitor_index,
        config.agyTerminalMonitor
      );

      const accountSessions = activeTrackedSessions.filter((s) =>
        sessionMatchesAccount(s, profile.account)
      );

      let matchedSession: TrackedCliSessionWithRuntime | undefined;
      let matchedWin: HelperWindowEntry | undefined;

      if (reuseExisting && activeWindows.length > 0) {
        const compatibleCandidates = explicitReuseSessionId
          ? accountSessions.filter((s) => s.sessionId === explicitReuseSessionId)
          : accountSessions.filter((s) => {
              if (conversationId && s.conversationId && s.conversationId !== conversationId) {
                return false;
              }
              if (callerMcpSessionId) {
                return (
                  s.ownerMcpSessionId === callerMcpSessionId ||
                  (!s.ownerMcpSessionId &&
                    s.ownerClientId === callerClientId &&
                    normalizeWinPathForCompare(s.workingDir) ===
                      normalizeWinPathForCompare(workingDir))
                );
              }
              if (callerClientId) {
                return !s.ownerMcpSessionId && s.ownerClientId === callerClientId;
              }
              return !s.ownerMcpSessionId && !s.ownerClientId;
            });

        for (const candidate of compatibleCandidates) {
          const win = findMatchingWindowForSession(activeWindows, {
            hwnd: candidate.hwnd,
            title: candidate.title,
          });
          if (win?.hwnd) {
            matchedSession = candidate;
            matchedWin = win;
            break;
          }
        }
      }

      const siblingSessions = activeTrackedSessions
        .filter(
          (s) =>
            (!matchedSession || s.sessionId !== matchedSession.sessionId) &&
            typeof s.hwnd === 'number' &&
            activeWindows.some((w) => w.hwnd === s.hwnd)
        )
        .sort((a, b) => a.createdAt.localeCompare(b.createdAt));

      const hasSecondaryOrMulti = Boolean(
        targetScreen && (!targetScreen.primary || screens.length > 1)
      );
      const effectiveSnap =
        args.snap ??
        (hasSecondaryOrMulti
          ? computeAutoTileSnapForSlot(siblingSessions.length, siblingSessions.length + 1)
          : undefined);
      const recordedAutoSnap = args.snap === undefined ? effectiveSnap : undefined;

      const persistLease = async (
        leasedSessionId: string,
        sessionLogFile?: string
      ): Promise<void> => {
        accountBindings = await persistAccountLeaseAndBinding({
          dataDir: config.dataDir,
          pool,
          accountBindings,
          profile,
          callerClientId,
          bindToCaller: args.bind_to_caller,
          leasedSessionId,
          sessionLogFile,
        });
      };

      if (reuseExisting && activeWindows.length > 0 && matchedWin?.hwnd && matchedSession) {
        return reuseMatchedSessionWindow({
          deps,
          args,
          callerAccess,
          callerClientId,
          callerMcpSessionId,
          profile,
          bindingSource,
          matchedSession,
          matchedWin,
          siblingSessions,
          targetScreen,
          effectiveSnap,
          workingDir,
          addDirs,
          requestedModel,
          requestedEffort,
          mode,
          sandbox,
          skipPermissions,
          conversationId,
          agent,
          project,
          restoreFocus,
          isRestrictedCaller,
          isWslBackend,
          settingsFile,
          pool,
          persistLease,
        });
      }

      return launchFreshSessionWindow({
        deps,
        args,
        callerAccess,
        callerClientId,
        callerMcpSessionId,
        profile,
        bindingSource,
        preferredLane,
        retireInfo,
        siblingSessions,
        targetScreen,
        effectiveSnap,
        recordedAutoSnap,
        preLaunchForegroundHwnd,
        workingDir,
        addDirs,
        model,
        effort,
        mode,
        sandbox,
        skipPermissions,
        verbose,
        conversationId,
        agent,
        project,
        restoreFocus,
        isRestrictedCaller,
        isWslBackend,
        settingsFile,
        pool,
        persistLease,
      });
    });
  };
}
