import fsPromises from 'node:fs/promises';
import path from 'node:path';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import type { AppConfig } from '../../config.js';
import type { AgyEffortLevel } from '../../jobs/types.js';
import {
  assertCallerAccountAllowed,
  assertCallerIsAdmin,
  assertCallerPathAllowed,
  loadAccessPolicy,
  normalizePolicyAccountList,
  normalizePolicyFolderList,
  saveAccessPolicy,
  upsertClientAccessRule,
  withAccessPolicyLock,
  type CallerAccessContext,
} from '../../security/access-policy.js';
import { readAuditTail, readExchangeTail } from '../../security/audit-log.js';
import { assertSafeWindowsPath } from '../../security/guardrails.js';
import { normalizeWinPathForCompare, readJsonFileOrDefault } from '../../utils/fs-safe.js';
import { maskSensitiveString } from '../../utils/logger.js';
import type { GuiHelperExecFn } from '../gui-tools.js';
import { jsonResult } from '../tool-result.js';
import { resolveEffectiveToolProfile } from '../tool-visibility.js';
import { ensureWindowsTrustedWorkspaces } from './launcher-script.js';
import {
  detectSessionQuotaInLines,
  getAgyCliReferenceData,
  normalizeModelAndEffort,
  parseAgyAgentsOutput,
  parseAgyConversationsOutput,
  parseAgyModelsOutput,
} from './parsers.js';
import {
  assertCanControlAccount,
  buildFilteredPoolSummary,
  buildPoolStatusReport,
  buildPoolStatusSnapshot,
  getEffectiveAccountProfiles,
  inferTargetAccount,
  loadAccountBindings,
  loadAccountPool,
  resolveCallerAccountContext,
  retireAccountSession,
  saveAccountPool,
  sessionMatchesAccount,
  withPoolStateLock,
} from './pool-state.js';
import {
  MAX_CLI_SESSIONS_LISTED,
  type CliExecFn,
  type CliExecResult,
  type HelperWindowEntry,
  type ToolExtraContext,
  type TrackedCliSessionRecord,
  type TrackedCliSessionWithRuntime,
} from './types.js';
import {
  appendCliExchangeAudit,
  buildTerminalToolResult,
  findMatchingWindowForSession,
  loadTrackedSessions,
  readTailLines,
  resolveTargetScreen,
  sanitizeSessionId,
  saveTrackedSessionRecord,
  sendTerminalInputAtomic,
  tryListWindowsAndScreens,
  validatePromptOrKeysForRestrictedCaller,
} from './window-delivery.js';
import { sanitizeAccountName } from './wsl.js';

export interface ToolHandlerDeps {
  config: AppConfig;
  sessionsDir: string;
  runCli: CliExecFn;
  runHelper: GuiHelperExecFn;
  findChildAgyPids: (shellPid: number) => Promise<number[]>;
  killProcessTree: (pid: number) => Promise<void>;
}

export async function handlePromptTerminalTool(
  deps: ToolHandlerDeps,
  args: {
    session_id?: string;
    account?: string;
    working_dir?: string;
    hwnd?: number;
    process_name?: string;
    title_contains?: string;
    text?: string;
    keys?: string[];
    input_method?: 'paste' | 'type';
    submit?: boolean;
    pre_submit_delay_ms?: number;
    delay_after_ms?: number;
    restore_focus?: boolean;
    include_screenshot?: boolean;
    force_takeover?: boolean;
  },
  callerAccess: CallerAccessContext,
  extra: unknown
): Promise<CallToolResult> {
  const { config, sessionsDir, runHelper, findChildAgyPids } = deps;
  const hasText = args.text !== undefined && args.text.length > 0;
  const hasKeys = args.keys !== undefined && args.keys.length > 0;
  if (!hasText && !hasKeys) {
    throw new Error('Provide either non-empty `text` or `keys` to send to the terminal.');
  }
  if (args.text?.includes('\0')) {
    throw new Error('text must not contain null bytes');
  }
  validatePromptOrKeysForRestrictedCaller(callerAccess, config, {
    text: args.text,
    keys: args.keys,
    actionLabel: 'agy_cli_prompt_terminal',
  });

  const [bindings, pool, trackedSessions, windowScan] = await Promise.all([
    loadAccountBindings(config.dataDir),
    loadAccountPool(config.dataDir),
    loadTrackedSessions(sessionsDir),
    tryListWindowsAndScreens(runHelper),
  ]);
  const callerAccount = resolveCallerAccountContext({
    args: { account: args.account },
    extra: extra as ToolExtraContext | undefined,
    config,
    bindings,
  });
  const callerClientId = callerAccount.clientId;
  const callerMcpSessionId = (extra as ToolExtraContext | undefined)?.sessionId?.trim() || undefined;
  const windows = windowScan.windows;

  const isOpenWindowForSession = (s: TrackedCliSessionWithRuntime): boolean => {
    if (s.closedAt || s.runtime?.status === 'closed') return false;
    if (windows.length === 0) return s.runtime?.status !== 'exited';
    return Boolean(findMatchingWindowForSession(windows, { hwnd: s.hwnd, title: s.title })?.hwnd);
  };

  let sessionRecord: TrackedCliSessionWithRuntime | null = null;
  if (args.session_id) {
    const safeId = sanitizeSessionId(args.session_id);
    const trackedMatch = trackedSessions.find((s) => s.sessionId === safeId);
    const rawSession =
      trackedMatch ??
      (await readJsonFileOrDefault<TrackedCliSessionRecord | null>(
        path.join(sessionsDir, `${safeId}.json`),
        null
      ));
    if (!rawSession) {
      throw new Error(`Unknown CLI terminal session_id: ${safeId}`);
    }
    if (rawSession.closedAt) {
      throw new Error(
        `CLI terminal session "${safeId}" has been closed/retired. Call agy_cli_launch_terminal(account="auto") to open or claim an active session.`
      );
    }
    sessionRecord = rawSession;
  } else if (args.hwnd === undefined && !args.title_contains && !args.process_name) {
    const filterByWorkingDir = (list: TrackedCliSessionWithRuntime[]) => {
      if (!args.working_dir) return list;
      const canonicalTarget = assertSafeWindowsPath(args.working_dir, config);
      return list.filter(
        (s) => normalizeWinPathForCompare(s.workingDir) === normalizeWinPathForCompare(canonicalTarget)
      );
    };

    const openTracked = trackedSessions.filter(
      (s) => !s.closedAt && s.runtime?.status !== 'closed'
    );
    const mcpCandidates = callerMcpSessionId
      ? filterByWorkingDir(
          openTracked.filter(
            (s) =>
              s.ownerMcpSessionId === callerMcpSessionId &&
              (!args.account || sessionMatchesAccount(s, callerAccount.profile.account)) &&
              isOpenWindowForSession(s)
          )
        )
      : [];

    if (mcpCandidates.length === 1) {
      sessionRecord = mcpCandidates[0]!;
    } else if (mcpCandidates.length > 1) {
      const summary = mcpCandidates
        .map(
          (s) =>
            `${s.sessionId} (${s.account ?? 'default'}, ${s.workingDir}${s.hwnd ? `, hwnd:${s.hwnd}` : ''})`
        )
        .join('; ');
      throw new Error(
        `Multiple CLI windows are open in this Gemini chat: [${summary}]. Pass session_id (or working_dir / account) to target the exact window.`
      );
    } else {
      const accountCandidates = filterByWorkingDir(
        openTracked.filter(
          (s) =>
            sessionMatchesAccount(s, callerAccount.profile.account) &&
            (!callerClientId || !s.ownerClientId || s.ownerClientId === callerClientId)
        )
      );
      const liveAccountCandidates = accountCandidates.filter(
        (s) => isOpenWindowForSession(s) && s.runtime?.status !== 'exited'
      );
      const nonExitedAccountCandidates = accountCandidates.filter(
        (s) => s.runtime?.status !== 'exited'
      );
      const disambiguateList =
        liveAccountCandidates.length > 0
          ? liveAccountCandidates
          : nonExitedAccountCandidates.length > 0
            ? nonExitedAccountCandidates
            : accountCandidates;

      if (disambiguateList.length > 1) {
        const summary = disambiguateList
          .map((s) => `${s.sessionId} (${s.workingDir}${s.hwnd ? `, hwnd:${s.hwnd}` : ''})`)
          .join('; ');
        throw new Error(
          `Multiple open CLI windows found for account "${callerAccount.profile.account}": [${summary}]. Pass session_id (or working_dir) to choose which conversation/project window to prompt.`
        );
      }
      sessionRecord = disambiguateList[0] ?? null;
    }
  }

  let targetHwnd = args.hwnd;
  const defaultTitleNeedle =
    callerAccount.profile.account === 'default'
      ? 'AGY-CLI'
      : `AGY-CLI-${callerAccount.profile.account}`;
  const desiredTitle = args.title_contains ?? sessionRecord?.title ?? defaultTitleNeedle;
  const desiredProcess = args.process_name ?? sessionRecord?.processHint ?? 'WindowsTerminal';

  if (windows.length > 0 && targetHwnd === undefined) {
    const otherSessionHwnds = new Set(
      trackedSessions
        .filter((s) => {
          if (typeof s.hwnd !== 'number') return false;
          if (sessionRecord) return s.sessionId !== sessionRecord.sessionId;
          return !sessionMatchesAccount(s, callerAccount.profile.account);
        })
        .map((s) => s.hwnd!)
    );
    const allowedWindows =
      otherSessionHwnds.size > 0 && !args.title_contains
        ? windows.filter((w) => w.hwnd === undefined || !otherSessionHwnds.has(w.hwnd))
        : windows;

    const isMultiProfile = Object.keys(getEffectiveAccountProfiles(config)).length > 1;
    if (
      !sessionRecord &&
      !args.session_id &&
      !args.title_contains &&
      !args.process_name &&
      ((callerAccount.profile.account !== 'default' && (isMultiProfile || Boolean(args.account))) ||
        otherSessionHwnds.size > 0)
    ) {
      const titleWin = findMatchingWindowForSession(allowedWindows, {
        titleContains: defaultTitleNeedle,
      });
      if (!titleWin?.hwnd) {
        throw new Error(
          `No open AGY-CLI window found for account "${callerAccount.profile.account}". Call agy_cli_launch_terminal first to open this account's terminal window.`
        );
      }
      targetHwnd = titleWin.hwnd;
    } else {
      const matched =
        findMatchingWindowForSession(allowedWindows, {
          hwnd: sessionRecord?.hwnd,
          titleContains: args.title_contains ?? sessionRecord?.title,
        }) ??
        findMatchingWindowForSession(allowedWindows, {
          titleContains: defaultTitleNeedle,
        }) ??
        (otherSessionHwnds.size === 0
          ? findMatchingWindowForSession(allowedWindows, {
              processName: desiredProcess,
            })
          : undefined);
      if (matched?.hwnd) {
        targetHwnd = matched.hwnd;
      }
    }
  }

  if (!sessionRecord && targetHwnd !== undefined) {
    sessionRecord = trackedSessions.find((s) => s.hwnd === targetHwnd) ?? null;
  }

  if (args.force_takeover) {
    assertCallerIsAdmin(callerAccess, 'forcing takeover of another active session');
  }

  if (callerAccess.enforced && callerAccess.role !== 'admin') {
    if (!sessionRecord) {
      throw new Error(
        `Access denied for restricted Gemini client "${callerClientId ?? 'restricted'}": cannot target untracked terminal windows directly. Launch or claim a visible session via agy_cli_launch_terminal inside your assigned folders first.`
      );
    }
    if (sessionRecord.ownerClientId !== callerClientId) {
      throw new Error(
        `Access denied for restricted Gemini client "${callerClientId ?? 'restricted'}": session "${sessionRecord.sessionId}" is not leased to your client.`
      );
    }
    assertCallerPathAllowed(callerAccess, sessionRecord.workingDir, config);
  }

  if (sessionRecord?.runtime?.status === 'exited' || sessionRecord?.runtime?.status === 'closed') {
    throw new Error(
      `CLI terminal session "${sessionRecord.sessionId}" is in status "${sessionRecord.runtime.status}"; refusing to send input to a bare shell.`
    );
  }

  const resolvedWindowForLiveness =
    targetHwnd !== undefined
      ? windows.find((w) => w.hwnd === targetHwnd)
      : findMatchingWindowForSession(windows, {
          hwnd: sessionRecord?.hwnd,
          title: sessionRecord?.title,
          titleContains: desiredTitle,
        });
  const liveShellPid = sessionRecord?.runtime?.shellPid ?? resolvedWindowForLiveness?.pid;
  const mustVerifyLiveAgyChild =
    sessionRecord?.runtime?.shellPid !== undefined ||
    (callerAccess.enforced && callerAccess.role !== 'admin');
  if (mustVerifyLiveAgyChild) {
    if (liveShellPid === undefined) {
      throw new Error(
        'Cannot verify an active agy/wsl child process in the target terminal window; refusing to paste input.'
      );
    }
    const liveChildPids = await findChildAgyPids(liveShellPid).catch(() => []);
    if (liveChildPids.length === 0) {
      throw new Error(
        `Target terminal (shellPid=${liveShellPid}) has no live agy/wsl child process; refusing to paste input into a bare shell.`
      );
    }
  }

  if (callerClientId) {
    const targetAccountKey = (
      sessionRecord?.account ?? callerAccount.profile.account
    ).toLowerCase();
    const snapshot = buildPoolStatusSnapshot({
      config,
      pool,
      trackedSessions,
      windows,
    });
    const snapshotItem = snapshot.find((item) => item.account === targetAccountKey);
    const otherClientOwner = sessionRecord
      ? sessionRecord.ownerClientId && sessionRecord.ownerClientId !== callerClientId
        ? sessionRecord.ownerClientId
        : undefined
      : snapshotItem?.activeOwnerClientIds.find((id) => id !== callerClientId) ??
        (pool[targetAccountKey]?.leasedToClientId &&
        pool[targetAccountKey]?.leasedToClientId !== callerClientId
          ? pool[targetAccountKey]!.leasedToClientId
          : undefined);
    if (otherClientOwner && args.force_takeover !== true) {
      throw new Error(
        `Target CLI account "${targetAccountKey}" is actively leased to another Gemini Web session (${otherClientOwner}). Cannot send input to another session's terminal unless force_takeover=true.`
      );
    }
  }

  const targetPayload: Record<string, unknown> =
    targetHwnd !== undefined
      ? { hwnd: targetHwnd }
      : {
          processName: desiredProcess,
          titleContains: desiredTitle,
        };

  const effortCmdMatch =
    args.submit !== false && args.text
      ? /^\s*\/effort\s+(low|medium|high|xhigh|max)\s*$/i.exec(args.text)
      : null;
  const isStandaloneSlashCmd = Boolean(args.text && /^\s*\/\S+/.test(args.text));
  const defaultPreSubmitDelayMs =
    isStandaloneSlashCmd && process.platform === 'win32' ? 300 : 140;

  let preEffortLogSize = 0;
  let hasEffortLogFile = false;
  if (effortCmdMatch && sessionRecord?.logFile) {
    const st = await fsPromises.stat(sessionRecord.logFile).catch(() => null);
    if (st) {
      hasEffortLogFile = true;
      preEffortLogSize = st.size;
    }
  }

  const batchRes = await sendTerminalInputAtomic({
    runHelper,
    targetPayload,
    text: args.text,
    keys: args.keys,
    inputMethod: args.input_method ?? 'paste',
    submit: args.submit !== false,
    preSubmitDelayMs: args.pre_submit_delay_ms ?? defaultPreSubmitDelayMs,
    delayAfterMs: args.delay_after_ms ?? 250,
    restoreFocus: args.restore_focus !== false,
    includeScreenshot: args.include_screenshot === true,
  });

  const batchWindow = batchRes.window as HelperWindowEntry | undefined;
  const resolvedHwnd = batchWindow?.hwnd ?? targetHwnd;
  const batchSteps = Array.isArray(batchRes.steps)
    ? (batchRes.steps as Array<Record<string, unknown>>)
    : [];
  const failedStep = batchSteps.find((s) => s && s.ok === false);
  const batchOk =
    batchRes.allOk !== false &&
    batchRes.allSucceeded !== false &&
    batchWindow?.isForeground !== false;
  const batchError = !batchOk
    ? String(
        batchRes.error ??
          failedStep?.error ??
          (batchWindow?.isForeground === false
            ? 'Target terminal window is not in foreground; input was aborted.'
            : 'Terminal input batch failed.')
      )
    : undefined;

  let effortVerified: boolean | undefined;
  if (batchOk && effortCmdMatch && hasEffortLogFile && sessionRecord?.logFile) {
    const requestedTier = effortCmdMatch[1]!.toLowerCase();
    const checkEffortLog = async (): Promise<boolean> => {
      const raw = await fsPromises.readFile(sessionRecord!.logFile!, 'utf8').catch(() => '');
      const slice =
        preEffortLogSize > 0 && raw.length >= preEffortLogSize ? raw.slice(preEffortLogSize) : raw;
      const pattern = new RegExp(
        `Propagating selected model override to backend[^\\n]*\\b${requestedTier}\\b`,
        'i'
      );
      return pattern.test(slice);
    };
    await new Promise((r) => setTimeout(r, 350));
    effortVerified = await checkEffortLog();
    if (!effortVerified) {
      await sendTerminalInputAtomic({
        runHelper,
        targetPayload,
        keys: ['enter'],
        inputMethod: 'paste',
        submit: false,
        preSubmitDelayMs: 0,
        delayAfterMs: 250,
        restoreFocus: args.restore_focus !== false,
        includeScreenshot: false,
      }).catch(() => {});
      await new Promise((r) => setTimeout(r, 350));
      effortVerified = await checkEffortLog();
    }
  }

  if (
    batchOk &&
    sessionRecord &&
    ((resolvedHwnd && sessionRecord.hwnd !== resolvedHwnd) ||
      (effortCmdMatch && effortVerified !== false))
  ) {
    const {
      model: _oldPromptModel,
      effort: _oldPromptEffort,
      ...promptSessionBase
    } = sessionRecord;
    const syncedNorm = effortCmdMatch
      ? normalizeModelAndEffort(
          sessionRecord.model,
          effortCmdMatch[1]!.toLowerCase() as AgyEffortLevel
        )
      : normalizeModelAndEffort(sessionRecord.model, sessionRecord.effort);
    const updated: TrackedCliSessionRecord = {
      ...promptSessionBase,
      ...(syncedNorm.model ? { model: syncedNorm.model } : {}),
      ...(syncedNorm.effort ? { effort: syncedNorm.effort } : {}),
      ...(resolvedHwnd ? { hwnd: resolvedHwnd } : {}),
      updatedAt: new Date().toISOString(),
    };
    await saveTrackedSessionRecord(sessionsDir, updated, { bestEffort: true });
  }

  let quotaWarning:
    | {
        detected: boolean;
        reason?: string;
        line?: string;
        recommended_action: string;
      }
    | undefined;
  if (sessionRecord?.logFile) {
    const logLines = await readTailLines(sessionRecord.logFile, 30);
    const detected = detectSessionQuotaInLines(logLines);
    if (detected.detected) {
      quotaWarning = {
        detected: true,
        ...(detected.reason ? { reason: detected.reason } : {}),
        ...(detected.line ? { line: detected.line } : {}),
        recommended_action:
          'Quota limit detected in terminal logs. Call agy_cli_pool(action="failover") or agy_cli_launch_terminal(failover=true) to close this CLI window and switch cleanly to the next free account.',
      };
    }
  }

  const targetAccount = sessionRecord?.account ?? callerAccount.profile.account;
  const targetAuthEmail = pool[targetAccount.toLowerCase()]?.authEmail;
  const targetShellPid = sessionRecord?.runtime?.shellPid;

  await appendCliExchangeAudit(config, callerAccess, pool, {
    direction: 'gemini_to_cli',
    status: batchOk ? 'ok' : 'error',
    account: targetAccount,
    ...(targetAuthEmail ? { authEmail: targetAuthEmail } : {}),
    ...(sessionRecord ? { sessionId: sessionRecord.sessionId } : {}),
    ...(targetShellPid !== undefined ? { pid: targetShellPid } : {}),
    ...(resolvedHwnd !== undefined ? { hwnd: resolvedHwnd } : {}),
    ...(sessionRecord?.workingDir ? { workingDir: sessionRecord.workingDir } : {}),
    tool: 'agy_cli_prompt_terminal',
    action: hasText ? 'prompt' : 'keys',
    ...(hasText ? { message: args.text } : {}),
    ...(hasKeys ? { keys: args.keys } : {}),
    ...(batchError ? { error: batchError } : {}),
    outcome: !batchOk
      ? `failed:${batchError}`
      : quotaWarning?.detected
        ? `sent_quota_warning:${quotaWarning.reason ?? 'detected'}`
        : 'sent',
    metadata: {
      submitted: batchOk && args.submit !== false,
      ...(effortVerified !== undefined ? { verified: effortVerified } : {}),
      ...(quotaWarning ? { quota_warning: quotaWarning } : {}),
    },
  });

  const metadata: Record<string, unknown> = {
    sent: batchOk,
    ...(batchError ? { error: batchError } : {}),
    account: targetAccount,
    ...(targetAuthEmail ? { auth_email: targetAuthEmail } : {}),
    backend: sessionRecord?.backend ?? callerAccount.profile.backend,
    ...(sessionRecord ? { session_id: sessionRecord.sessionId } : {}),
    ...(targetShellPid !== undefined ? { pid: targetShellPid } : {}),
    ...(resolvedHwnd !== undefined ? { hwnd: resolvedHwnd } : {}),
    ...(sessionRecord?.workingDir ? { working_dir: sessionRecord.workingDir } : {}),
    ...(batchWindow ? { window: batchWindow } : {}),
    ...(hasText
      ? { text_preview: args.text!.slice(0, 140), submitted: batchOk && args.submit !== false }
      : {}),
    ...(hasKeys ? { keys: args.keys } : {}),
    ...(effortVerified !== undefined ? { verified: effortVerified } : {}),
    focus_restored: batchRes.focusRestored ?? args.restore_focus !== false,
    ...(quotaWarning ? { quota_warning: quotaWarning } : {}),
  };

  return buildTerminalToolResult(batchRes, metadata);
}

export async function handleCliInfoTool(
  deps: ToolHandlerDeps,
  args: {
    include_conversations?: boolean;
    conversations_limit?: number;
    session_id?: string;
    log_tail_lines?: number;
  },
  callerAccess: CallerAccessContext,
  extra: unknown
): Promise<CallToolResult> {
  const { config, sessionsDir, runCli, runHelper, findChildAgyPids } = deps;
  const convLimit = args.conversations_limit ?? 15;
  const tailLines = args.log_tail_lines ?? 40;
  const specificSessionId = args.session_id ? sanitizeSessionId(args.session_id) : undefined;
  const isRestrictedCaller = callerAccess.enforced && callerAccess.role !== 'admin';

  const [
    versionRes,
    modelsRes,
    agentsRes,
    conversationsRes,
    trackedSessions,
    windowScan,
    accountBindings,
    accountPool,
    accessPolicy,
  ] = await Promise.all([
    runCli(config.agyBin, ['--version'], { timeoutMs: 5000 }),
    runCli(config.agyBin, ['models'], { timeoutMs: 8000 }),
    runCli(config.agyBin, ['agents'], { timeoutMs: 6000 }),
    args.include_conversations === false || isRestrictedCaller
      ? Promise.resolve<CliExecResult | null>(null)
      : runCli(
          config.agyBin,
          ['conversations', 'list', '--limit', String(convLimit), '--sort', 'age'],
          { timeoutMs: 8000 }
        ),
    loadTrackedSessions(sessionsDir),
    tryListWindowsAndScreens(runHelper),
    loadAccountBindings(config.dataDir),
    loadAccountPool(config.dataDir),
    loadAccessPolicy(config.dataDir),
  ]);

  const callerAccount = resolveCallerAccountContext({
    args: {},
    extra: extra as ToolExtraContext | undefined,
    config,
    bindings: accountBindings,
  });

  const openWindows = windowScan.windows;
  const poolSnapshot = buildPoolStatusSnapshot({
    config,
    pool: accountPool,
    trackedSessions,
    windows: openWindows,
  });
  const poolReport = await buildPoolStatusReport(config, findChildAgyPids, {
    snapshot: poolSnapshot,
    callerClientId: callerAccount.clientId,
    callerAccess,
    accessPolicy,
    logTailLines: Math.min(tailLines, 40),
    persistDiscoveredEmails: true,
  });
  const allTerminalWindows = openWindows.filter((w) => {
    const proc = (w.processName ?? '').toLowerCase();
    const title = (w.title ?? '').toLowerCase();
    return (
      proc.includes('windowsterminal') ||
      proc === 'powershell' ||
      proc === 'pwsh' ||
      proc === 'cmd' ||
      title.includes('agy-cli')
    );
  });

  const visibleTrackedSessions = isRestrictedCaller
    ? trackedSessions.filter((s) => s.ownerClientId === callerAccess.clientId)
    : trackedSessions;
  const visibleSessionHwnds = new Set(
    visibleTrackedSessions.map((s) => s.hwnd).filter((h): h is number => typeof h === 'number')
  );
  const visibleSessionTitles = visibleTrackedSessions
    .map((s) => s.title.toLowerCase())
    .filter(Boolean);
  const terminalWindows = isRestrictedCaller
    ? allTerminalWindows.filter(
        (w) =>
          (typeof w.hwnd === 'number' && visibleSessionHwnds.has(w.hwnd)) ||
          visibleSessionTitles.some((t) => (w.title ?? '').toLowerCase().includes(t))
      )
    : allTerminalWindows;

  const visibleAccountBindings = isRestrictedCaller
    ? callerAccess.clientId && accountBindings[callerAccess.clientId]
      ? { [callerAccess.clientId]: accountBindings[callerAccess.clientId] }
      : {}
    : accountBindings;

  const selectedSessions = specificSessionId
    ? visibleTrackedSessions.filter((s) => s.sessionId === specificSessionId)
    : visibleTrackedSessions.slice(0, MAX_CLI_SESSIONS_LISTED);

  const sessionsWithLogs = await Promise.all(
    selectedSessions.map(async (s) => {
      const matchedWin = findMatchingWindowForSession(terminalWindows, {
        hwnd: s.hwnd,
        title: s.title,
      });
      const lines =
        tailLines > 0 && (specificSessionId || s === selectedSessions[0])
          ? (await readTailLines(s.logFile, tailLines)).map((line) => maskSensitiveString(line))
          : [];
      return {
        session_id: s.sessionId,
        account: s.account ?? 'default',
        backend: s.backend ?? 'windows',
        ...(!isRestrictedCaller && s.wslDistro ? { wsl_distro: s.wslDistro } : {}),
        ...(!isRestrictedCaller && s.wslUser ? { wsl_user: s.wslUser } : {}),
        ...(!isRestrictedCaller && s.ownerClientId ? { owner_client_id: s.ownerClientId } : {}),
        title: s.title,
        working_dir: s.workingDir,
        terminal_kind: s.terminalKind,
        mode: s.mode,
        sandbox: s.sandbox,
        skip_permissions: s.skipPermissions,
        ...(s.model ? { model: s.model } : {}),
        ...(s.effort ? { effort: s.effort } : {}),
        ...(s.promptPreview ? { prompt_preview: maskSensitiveString(s.promptPreview) } : {}),
        ...(matchedWin?.hwnd ?? s.hwnd ? { hwnd: matchedWin?.hwnd ?? s.hwnd } : {}),
        window_visible: Boolean(matchedWin),
        created_at: s.createdAt,
        ...(s.updatedAt ? { updated_at: s.updatedAt } : {}),
        ...(!isRestrictedCaller && s.runtime ? { runtime: s.runtime } : {}),
        ...(!isRestrictedCaller ? { log_file: s.logFile } : {}),
        ...(lines.length > 0 ? { log_tail: lines } : {}),
      };
    })
  );

  const parsedModels = parseAgyModelsOutput(modelsRes.stdout);
  const parsedAgents = parseAgyAgentsOutput(agentsRes.stdout);
  const parsedConversations = conversationsRes
    ? parseAgyConversationsOutput(conversationsRes.stdout)
    : null;
  const defaultTargetScreen = resolveTargetScreen(
    windowScan.screens,
    undefined,
    config.agyTerminalMonitor
  );

  return jsonResult({
    ...(!isRestrictedCaller ? { agy_bin: config.agyBin } : {}),
    version:
      versionRes.stdout.trim().split(/\r?\n/)[0]?.trim() ||
      versionRes.stderr.trim() ||
      'unknown',
    models: parsedModels,
    models_raw: maskSensitiveString(modelsRes.stdout.trim()),
    agents: parsedAgents,
    ...(parsedConversations
      ? {
          conversations: parsedConversations.conversations,
          ...(parsedConversations.summary
            ? { conversations_summary: parsedConversations.summary }
            : {}),
        }
      : {}),
    ...(!isRestrictedCaller
      ? {
          screens: windowScan.screens,
          configured_terminal_monitor: config.agyTerminalMonitor,
          ...(defaultTargetScreen ? { default_target_screen: defaultTargetScreen } : {}),
          agy_profile_count: config.agyProfileCount,
          agy_profiles: config.agyProfiles,
          agy_wsl_distro: config.agyWslDistro,
          configured_account_profiles: getEffectiveAccountProfiles(config),
          configured_account_lanes: config.agyAccountLanes ?? {},
        }
      : {}),
    caller_access: callerAccess,
    caller_account_context: {
      ...(callerAccount.clientId ? { caller_client_id: callerAccount.clientId } : {}),
      source: callerAccount.source,
      account: callerAccount.profile.account,
      backend: callerAccount.profile.backend,
      ...(!isRestrictedCaller ? callerAccount.profile : {}),
    },
    account_bindings: visibleAccountBindings,
    account_pool: poolReport,
    tracked_terminal_sessions: sessionsWithLogs,
    open_terminal_windows: terminalWindows,
    cli_reference: getAgyCliReferenceData(),
  });
}

export async function handlePoolNonFailoverTool(
  deps: ToolHandlerDeps,
  args: {
    action?: string;
    account?: string;
    session_id?: string;
    reason?: string;
    cooldown_minutes?: number;
    force_takeover?: boolean;
    log_tail_lines?: number;
    refresh_emails?: boolean;
  },
  callerAccess: CallerAccessContext,
  extra: unknown
): Promise<CallToolResult> {
  const { config, sessionsDir, runHelper, findChildAgyPids, killProcessTree } = deps;
  const action = args.action ?? 'status';

  if (action === 'status') {
    const [bindings, pool, trackedSessions, windowScan, accessPolicy] = await Promise.all([
      loadAccountBindings(config.dataDir),
      loadAccountPool(config.dataDir),
      loadTrackedSessions(sessionsDir),
      tryListWindowsAndScreens(runHelper),
      loadAccessPolicy(config.dataDir),
    ]);
    const callerAccount = resolveCallerAccountContext({
      args: {},
      extra: extra as ToolExtraContext | undefined,
      config,
      bindings,
    });
    const snapshot = buildPoolStatusSnapshot({
      config,
      pool,
      trackedSessions,
      windows: windowScan.windows,
    });
    const report = await buildPoolStatusReport(config, findChildAgyPids, {
      snapshot,
      callerClientId: callerAccount.clientId,
      callerAccess,
      accessPolicy,
      logTailLines: args.log_tail_lines ?? 30,
      refreshAuthEmails: args.refresh_emails,
      persistDiscoveredEmails: true,
    });
    return jsonResult({
      action: 'status',
      ...report,
    });
  }

  if (args.force_takeover) {
    assertCallerIsAdmin(callerAccess, 'forcing takeover in agy_cli_pool');
  }
  if (action === 'reset_all' || action === 'mark_available' || action === 'shutdown_others') {
    assertCallerIsAdmin(callerAccess, `pool action "${action}"`);
  }

  return withPoolStateLock(async () => {
    const [bindings, pool, trackedSessions, windowScan, accessPolicy] = await Promise.all([
      loadAccountBindings(config.dataDir),
      loadAccountPool(config.dataDir),
      loadTrackedSessions(sessionsDir),
      tryListWindowsAndScreens(runHelper),
      loadAccessPolicy(config.dataDir),
    ]);
    const callerAccount = resolveCallerAccountContext({
      args: {},
      extra: extra as ToolExtraContext | undefined,
      config,
      bindings,
    });
    const callerClientId = callerAccount.clientId;
    const callerMcpSessionId = (extra as ToolExtraContext | undefined)?.sessionId?.trim() || undefined;
    const snapshot = buildPoolStatusSnapshot({
      config,
      pool,
      trackedSessions,
      windows: windowScan.windows,
    });

    if (action === 'close' || action === 'mark_exhausted') {
      const explicitCloseSid = args.session_id ? sanitizeSessionId(args.session_id) : undefined;
      const explicitCloseSess = explicitCloseSid
        ? trackedSessions.find((s) => s.sessionId === explicitCloseSid && !s.closedAt)
        : undefined;
      if (explicitCloseSid && !explicitCloseSess) {
        throw new Error(`Unknown or already closed CLI session_id: ${explicitCloseSid}`);
      }
      const targetAccount =
        explicitCloseSess?.account?.toLowerCase() ??
        inferTargetAccount({
          explicitAccount: args.account,
          explicitSessionId: explicitCloseSid,
          snapshot,
          callerClientId,
          callerMcpSessionId,
          bindings,
          trackedSessions,
        });
      if (!targetAccount) {
        throw new Error(
          `No account could be inferred for action="${action}". Pass account="..." or session_id="..." explicitly.`
        );
      }
      assertCallerAccountAllowed(callerAccess, targetAccount);
      if (callerAccess.enforced && callerAccess.role !== 'admin') {
        const targetSnap = snapshot.find((item) => item.account === targetAccount.toLowerCase());
        const callerOwnsExplicit = explicitCloseSess
          ? explicitCloseSess.ownerClientId === callerClientId
          : Boolean(
              targetSnap &&
                targetSnap.isActive &&
                targetSnap.activeOwnerClientIds.includes(callerClientId!)
            );
        if (!callerOwnsExplicit) {
          throw new Error(
            `Access denied for restricted Gemini client "${callerClientId ?? 'restricted'}": cannot ${action} account "${targetAccount}" because it is not actively leased to your session.`
          );
        }
      }
      assertCanControlAccount({
        snapshot,
        targetAccount,
        callerClientId,
        forceTakeover: args.force_takeover,
        actionDescription: action === 'close' ? 'close' : 'mark quota_exhausted',
      });
      const mcpOwnedForTarget =
        !explicitCloseSid && callerMcpSessionId
          ? trackedSessions.filter(
              (s) =>
                sessionMatchesAccount(s, targetAccount) &&
                !s.closedAt &&
                s.ownerMcpSessionId === callerMcpSessionId
            )
          : [];
      const onlySessionIds = explicitCloseSid
        ? new Set([explicitCloseSid])
        : mcpOwnedForTarget.length > 0 && args.force_takeover !== true
          ? new Set(mcpOwnedForTarget.map((s) => s.sessionId))
          : undefined;

      const retire = await retireAccountSession({
        config,
        sessionsDir,
        runHelper,
        findChildAgyPids,
        killProcessTree,
        account: targetAccount,
        pool,
        trackedSessions,
        windows: windowScan.windows,
        ...(onlySessionIds ? { onlySessionIds } : {}),
        markExhausted: action === 'mark_exhausted',
        ...(args.reason ? { reason: args.reason } : {}),
        ...(args.cooldown_minutes !== undefined ? { cooldownMinutes: args.cooldown_minutes } : {}),
      });
      await saveAccountPool(config.dataDir, pool);

      await appendCliExchangeAudit(config, callerAccess, pool, {
        direction: 'cli_lifecycle',
        status: 'ok',
        account: retire.account,
        ...(retire.previousWorkingDir ? { workingDir: retire.previousWorkingDir } : {}),
        tool: 'agy_cli_pool',
        action,
        outcome: `closed_sessions:${retire.closedSessionIds.length}`,
        metadata: {
          closed_session_ids: retire.closedSessionIds,
          closed_hwnds: retire.closedHwnds,
          ...(args.reason ? { reason: args.reason } : {}),
        },
      });

      const summary = await buildFilteredPoolSummary({
        config,
        findChildAgyPids,
        pool,
        trackedSessions,
        windows: windowScan.windows,
        closedHwnds: retire.closedHwnds,
        closedSessionIds: retire.closedSessionIds,
        callerClientId,
        callerAccess,
        accessPolicy,
      });

      return jsonResult({
        action,
        account: retire.account,
        closed_session_ids: retire.closedSessionIds,
        closed_hwnds: retire.closedHwnds,
        ram_freed: retire.closedSessionIds.length > 0 || retire.closedHwnds.length > 0,
        pool_entry: pool[retire.account],
        pool_summary: summary,
      });
    }

    if (action === 'mark_available') {
      const targetAccount = inferTargetAccount({
        explicitAccount: args.account,
        snapshot,
        callerClientId,
        callerMcpSessionId,
        bindings,
        trackedSessions,
      });
      if (!targetAccount) {
        throw new Error(
          'No account could be inferred for action="mark_available". Pass account="..." explicitly.'
        );
      }
      const prev = pool[targetAccount];
      const nowIso = new Date().toISOString();
      pool[targetAccount] = {
        status: 'available',
        ...(prev?.authEmail ? { authEmail: prev.authEmail } : {}),
        ...(prev?.leasedToClientId ? { leasedToClientId: prev.leasedToClientId } : {}),
        ...(prev?.leasedSessionId ? { leasedSessionId: prev.leasedSessionId } : {}),
        ...(prev?.leasedAt ? { leasedAt: prev.leasedAt } : {}),
        updatedAt: nowIso,
      };
      await saveAccountPool(config.dataDir, pool);
      await appendCliExchangeAudit(config, callerAccess, pool, {
        direction: 'cli_lifecycle',
        status: 'ok',
        account: targetAccount,
        tool: 'agy_cli_pool',
        action: 'mark_available',
        outcome: 'marked_available',
      });
      const summary = await buildFilteredPoolSummary({
        config,
        findChildAgyPids,
        pool,
        trackedSessions,
        windows: windowScan.windows,
        callerClientId,
        callerAccess,
        accessPolicy,
      });
      return jsonResult({
        action: 'mark_available',
        account: targetAccount,
        pool_entry: pool[targetAccount],
        pool_summary: summary,
      });
    }

    if (action === 'shutdown_others') {
      const rawKeep = args.account?.trim().toLowerCase();
      const keepAccount =
        rawKeep && rawKeep !== 'auto'
          ? sanitizeAccountName(rawKeep)
          : callerClientId
            ? snapshot.find((item) => item.isActive && item.activeOwnerClientId === callerClientId)
                ?.account ?? bindings[callerClientId]?.account?.toLowerCase()
            : undefined;

      const closedAccounts: string[] = [];
      const closedSessionIds: string[] = [];
      const closedHwnds: number[] = [];
      const skippedLeasedToOthers: Array<{ account: string; owner_client_id: string }> = [];

      for (const item of snapshot) {
        if (!item.isActive) continue;
        if (keepAccount && item.account === keepAccount) continue;
        const otherOwner = item.activeOwnerClientIds.find(
          (id) => callerClientId && id !== callerClientId
        );
        if (callerClientId && otherOwner && args.force_takeover !== true) {
          skippedLeasedToOthers.push({
            account: item.account,
            owner_client_id: otherOwner,
          });
          continue;
        }
        const retire = await retireAccountSession({
          config,
          sessionsDir,
          runHelper,
          findChildAgyPids,
          killProcessTree,
          account: item.account,
          pool,
          trackedSessions,
          windows: windowScan.windows,
          markExhausted: false,
        });
        closedAccounts.push(retire.account);
        closedSessionIds.push(...retire.closedSessionIds);
        closedHwnds.push(...retire.closedHwnds);
      }

      await saveAccountPool(config.dataDir, pool);
      await appendCliExchangeAudit(config, callerAccess, pool, {
        direction: 'cli_lifecycle',
        status: 'ok',
        ...(keepAccount ? { account: keepAccount } : {}),
        tool: 'agy_cli_pool',
        action: 'shutdown_others',
        outcome: `closed:${closedAccounts.join(',') || 'none'}`,
        metadata: {
          closed_accounts: closedAccounts,
          closed_session_ids: closedSessionIds,
          closed_hwnds: closedHwnds,
        },
      });
      const summary = await buildFilteredPoolSummary({
        config,
        findChildAgyPids,
        pool,
        trackedSessions,
        windows: windowScan.windows,
        closedHwnds,
        closedSessionIds,
        callerClientId,
        callerAccess,
        accessPolicy,
      });
      return jsonResult({
        action: 'shutdown_others',
        ...(keepAccount ? { kept_account: keepAccount } : {}),
        closed_accounts: closedAccounts,
        closed_session_ids: closedSessionIds,
        closed_hwnds: closedHwnds,
        skipped_leased_to_other_clients: skippedLeasedToOthers,
        pool_summary: summary,
      });
    }

    // action === 'reset_all'
    const closedAccounts: string[] = [];
    const closedSessionIds: string[] = [];
    const closedHwnds: number[] = [];
    const clearedAccounts: string[] = [];
    const skippedLeasedToOthers: Array<{ account: string; owner_client_id: string }> = [];
    const nowIso = new Date().toISOString();

    for (const item of snapshot) {
      const otherOwner = item.activeOwnerClientIds.find(
        (id) => callerClientId && id !== callerClientId
      );
      if (callerClientId && item.isActive && otherOwner && args.force_takeover !== true) {
        skippedLeasedToOthers.push({
          account: item.account,
          owner_client_id: otherOwner,
        });
        continue;
      }
      if (item.isActive) {
        const retire = await retireAccountSession({
          config,
          sessionsDir,
          runHelper,
          findChildAgyPids,
          killProcessTree,
          account: item.account,
          pool,
          trackedSessions,
          windows: windowScan.windows,
          markExhausted: false,
        });
        closedAccounts.push(retire.account);
        closedSessionIds.push(...retire.closedSessionIds);
        closedHwnds.push(...retire.closedHwnds);
      }
      pool[item.account] = {
        status: 'available',
        updatedAt: nowIso,
      };
      clearedAccounts.push(item.account);
    }

    await saveAccountPool(config.dataDir, pool);
    await appendCliExchangeAudit(config, callerAccess, pool, {
      direction: 'cli_lifecycle',
      status: 'ok',
      tool: 'agy_cli_pool',
      action: 'reset_all',
      outcome: `cleared:${clearedAccounts.length}`,
      metadata: {
        closed_accounts: closedAccounts,
        cleared_accounts: clearedAccounts,
      },
    });
    const summary = await buildFilteredPoolSummary({
      config,
      findChildAgyPids,
      pool,
      trackedSessions,
      windows: windowScan.windows,
      closedHwnds,
      closedSessionIds,
      callerClientId,
      callerAccess,
      accessPolicy,
    });
    return jsonResult({
      action: 'reset_all',
      closed_accounts: closedAccounts,
      closed_session_ids: closedSessionIds,
      closed_hwnds: closedHwnds,
      cleared_accounts: clearedAccounts,
      skipped_leased_to_other_clients: skippedLeasedToOthers,
      pool_summary: summary,
    });
  });
}

export async function handleAccessControlTool(
  config: AppConfig,
  args: {
    action?: string;
    client_id?: string;
    label?: string;
    email?: string;
    role?: 'admin' | 'restricted';
    allowed_folders?: string[];
    allowed_accounts?: string[];
    assigned_account?: string;
    tool_profile?: string;
    default_policy?: 'open' | 'first_admin_restrict_others' | 'deny_unassigned';
    log_type?: 'both' | 'audit' | 'exchanges';
    account?: string;
    status?: 'ok' | 'blocked' | 'error';
    limit?: number;
  },
  callerAccess: CallerAccessContext
): Promise<CallToolResult> {
  const action = args.action ?? 'status';
  if (action === 'who_am_i') {
    return jsonResult({
      action: 'who_am_i',
      strict_visible_mode: config.agyStrictVisibleMode,
      enforce_client_acls: config.agyEnforceClientAcls,
      effective_tool_profile: resolveEffectiveToolProfile(config, callerAccess),
      caller_access: callerAccess,
    });
  }

  if (action === 'status') {
    const policy = await loadAccessPolicy(config.dataDir);
    const clients = Object.values(policy.clients).sort((a, b) => {
      if (a.role !== b.role) return a.role === 'admin' ? -1 : 1;
      return a.clientId.localeCompare(b.clientId);
    });
    return jsonResult({
      action: 'status',
      strict_visible_mode: config.agyStrictVisibleMode,
      enforce_client_acls: config.agyEnforceClientAcls,
      default_tool_profile: config.agyToolProfile,
      ...(config.agyRestrictedToolProfile
        ? { restricted_tool_profile: config.agyRestrictedToolProfile }
        : {}),
      default_policy: policy.defaultPolicy,
      env_admin_client_ids: config.agyAdminClientIds,
      caller_access: callerAccess,
      configured_account_lanes: config.agyAccountLanes ?? {},
      clients,
      audit_log_dir: config.auditLogDir,
    });
  }

  if (action === 'logs') {
    const limit = args.limit ?? 50;
    const logType = args.log_type ?? 'both';
    const filter = {
      ...(args.client_id ? { clientId: args.client_id } : {}),
      ...(args.account ? { account: args.account } : {}),
      ...(args.status ? { status: args.status } : {}),
    };
    const [audit, exchanges] = await Promise.all([
      logType === 'both' || logType === 'audit'
        ? readAuditTail(config.auditLogDir, limit, filter)
        : Promise.resolve(undefined),
      logType === 'both' || logType === 'exchanges'
        ? readExchangeTail(config.auditLogDir, limit, filter)
        : Promise.resolve(undefined),
    ]);
    return jsonResult({
      action: 'logs',
      audit_log_dir: config.auditLogDir,
      log_type: logType,
      filter,
      ...(audit ? { audit } : {}),
      ...(exchanges ? { exchanges } : {}),
    });
  }

  if (action === 'set_mode') {
    if (!args.default_policy) {
      throw new Error('set_mode requires default_policy');
    }
    const nextPolicy = await withAccessPolicyLock(async () => {
      const store = await loadAccessPolicy(config.dataDir);
      store.defaultPolicy = args.default_policy!;
      return saveAccessPolicy(config.dataDir, store);
    });
    await appendCliExchangeAudit(config, callerAccess, {}, {
      direction: 'access_control',
      status: 'ok',
      tool: 'agy_cli_access_control',
      action: 'set_mode',
      outcome: `default_policy=${nextPolicy.defaultPolicy}`,
    });
    return jsonResult({
      action: 'set_mode',
      default_policy: nextPolicy.defaultPolicy,
    });
  }

  if (action === 'remove_client') {
    const targetId = args.client_id?.trim();
    if (!targetId) {
      throw new Error('remove_client requires client_id');
    }
    const nextPolicy = await withAccessPolicyLock(async () => {
      const store = await loadAccessPolicy(config.dataDir);
      const existing = store.clients[targetId];
      if (!existing) {
        throw new Error(`Unknown client_id in access policy: ${targetId}`);
      }
      if (existing.role === 'admin') {
        const otherAdmins =
          config.agyAdminClientIds.filter((id) => id !== targetId).length +
          Object.values(store.clients).filter((c) => c.clientId !== targetId && c.role === 'admin')
            .length;
        if (otherAdmins === 0) {
          throw new Error(
            'Refusing to remove the only remaining Main Admin client from access policy.'
          );
        }
      }
      delete store.clients[targetId];
      return saveAccessPolicy(config.dataDir, store);
    });
    await appendCliExchangeAudit(config, callerAccess, {}, {
      direction: 'access_control',
      status: 'ok',
      tool: 'agy_cli_access_control',
      action: 'remove_client',
      outcome: `removed:${targetId}`,
    });
    return jsonResult({
      action: 'remove_client',
      removed_client_id: targetId,
      remaining_clients: Object.keys(nextPolicy.clients).length,
    });
  }

  // assign_folders or set_client
  const targetId = args.client_id?.trim();
  if (!targetId) {
    throw new Error(`${action} requires client_id`);
  }
  const existingPolicy = await loadAccessPolicy(config.dataDir);
  const existingRule = existingPolicy.clients[targetId];
  const nextRole = args.role ?? existingRule?.role ?? 'restricted';
  const normalizedFolders =
    args.allowed_folders !== undefined
      ? normalizePolicyFolderList(args.allowed_folders, config)
      : existingRule?.allowedFolders ?? [];
  const normalizedAccounts =
    args.allowed_accounts !== undefined
      ? normalizePolicyAccountList(args.allowed_accounts)
      : existingRule?.allowedAccounts;

  if (action === 'assign_folders' && args.allowed_folders === undefined) {
    throw new Error('assign_folders requires non-empty allowed_folders');
  }
  if (nextRole === 'restricted' && action === 'assign_folders' && normalizedFolders.length === 0) {
    throw new Error('assign_folders requires at least one valid folder path');
  }

  const updatedPolicy = await upsertClientAccessRule({
    config,
    clientId: targetId,
    role: nextRole,
    ...(args.label !== undefined ? { label: args.label } : {}),
    ...(args.email !== undefined ? { email: args.email } : {}),
    allowedFolders: normalizedFolders,
    ...(normalizedAccounts !== undefined ? { allowedAccounts: normalizedAccounts } : {}),
    ...(args.assigned_account !== undefined ? { assignedAccount: args.assigned_account } : {}),
    ...(args.tool_profile !== undefined ? { toolProfile: args.tool_profile } : {}),
    ...(args.default_policy ? { setDefaultPolicy: args.default_policy } : {}),
  });

  if (normalizedFolders.length > 0) {
    await ensureWindowsTrustedWorkspaces(
      config.geminiHomeDir,
      normalizedFolders,
      config.dataDir,
      { skipIfUntrustedConfigs: true }
    ).catch(() => []);
  }

  const savedRule = updatedPolicy.clients[targetId]!;
  await appendCliExchangeAudit(config, callerAccess, {}, {
    direction: 'access_control',
    status: 'ok',
    tool: 'agy_cli_access_control',
    action,
    ...(savedRule.assignedAccount ? { account: savedRule.assignedAccount } : {}),
    outcome: `${targetId}:${savedRule.role}:${savedRule.allowedFolders.join(';')}`,
    metadata: {
      target_client_id: targetId,
      target_role: savedRule.role,
      allowed_folders: savedRule.allowedFolders,
      ...(savedRule.allowedAccounts?.length ? { allowed_accounts: savedRule.allowedAccounts } : {}),
      ...(savedRule.assignedAccount ? { assigned_account: savedRule.assignedAccount } : {}),
      ...(savedRule.toolProfile ? { tool_profile: savedRule.toolProfile } : {}),
    },
  });

  return jsonResult({
    action,
    default_policy: updatedPolicy.defaultPolicy,
    client: savedRule,
  });
}
