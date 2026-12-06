import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { AppConfig } from '../config.js';
import {
  buildFocusChatInputScript,
  buildInspectDomScript,
  buildLocateAndClickDomScript,
  buildReadChatScript,
} from './cdp-dom-scripts.js';

export type GuiRegion =
  | 'all'
  | 'sidebar'
  | 'left'
  | 'chat'
  | 'right'
  | 'editor'
  | 'center'
  | 'header'
  | 'ribbon'
  | 'toolbar'
  | 'bottom';

export interface CdpTargetInfo {
  id: string;
  title: string;
  type: string;
  url: string;
  port?: number;
  webSocketDebuggerUrl?: string;
}

export interface CdpConnectionConfig {
  host: string;
  port: number;
  ports?: number[];
  devToolsActivePortPath?: string;
  allowHttp?: boolean;
}

export interface CdpWebSocketLike {
  readyState: number;
  onopen: ((event: unknown) => void) | null;
  onmessage: ((event: { data: unknown }) => void) | null;
  onerror: ((event: unknown) => void) | null;
  onclose: ((event: unknown) => void) | null;
  send(data: string): void;
  close(): void;
}

export type CdpWebSocketFactory = (url: string) => CdpWebSocketLike;

export interface CdpRuntimeDeps {
  fetchFn?: typeof fetch;
  webSocketFactory?: CdpWebSocketFactory;
}

export interface CdpStatusResult {
  cdpAvailable: boolean;
  cdpEndpoint: string;
  port: number;
  activePorts?: number[];
  browser?: string;
  targetsCount: number;
  targets: Array<{ id: string; title: string; type: string; url: string; port?: number }>;
  error?: string;
  launchHint: string;
}

export interface CdpDomElement {
  tag: string;
  role?: string;
  name?: string;
  value?: string;
  disabled?: boolean;
  x: number;
  y: number;
  w: number;
  h: number;
  className?: string;
  selector?: string;
}

export interface CdpInspectResult {
  backendUsed: 'cdp';
  target: { id: string; title: string; type: string; url: string };
  compact: boolean;
  region: GuiRegion;
  scannedCount: number;
  matchedCount: number;
  truncated: boolean;
  elements: CdpDomElement[];
  durationMs: number;
}

export interface CdpNavigateResult {
  backendUsed: 'cdp';
  target: { id: string; title: string; type: string; url: string };
  navigatedUrl: string;
  frameId?: string;
  durationMs: number;
}

export interface CdpReadChatResult {
  backendUsed: 'cdp';
  target: { id: string; title: string; type: string; url: string };
  isBusy: boolean;
  actionButtons: Array<{ name: string; x: number; y: number }>;
  messagesCount: number;
  messages: string[];
  durationMs: number;
}

export interface CdpClickResult {
  backendUsed: 'cdp';
  target: { id: string; title: string; type: string; url: string };
  matchedElement: CdpDomElement;
  methodUsed: string;
  durationMs: number;
}

export interface CdpSendPromptResult {
  backendUsed: 'cdp';
  target: { id: string; title: string; type: string; url: string };
  locatedVia: string;
  submitted: boolean;
  promptLength: number;
  isBusy?: boolean;
  latestMessages?: string[];
  actionButtons?: Array<{ name: string; x: number; y: number }>;
  durationMs: number;
}

export interface CdpOpenAndPromptResult extends CdpSendPromptResult {
  openedVia: 'url' | 'dom_click';
  openedTarget?: CdpDomElement;
  navigatedUrl?: string;
}

export interface CdpClientApi {
  getStatus(port?: number): Promise<CdpStatusResult>;
  listTargets(port?: number): Promise<{ endpoint: string; targets: CdpTargetInfo[] }>;
  navigate(opts: {
    url: string;
    port?: number;
    targetId?: string;
    titleContains?: string;
    urlContains?: string;
    waitMs?: number;
  }): Promise<CdpNavigateResult>;
  inspectDom(opts: {
    port?: number;
    targetId?: string;
    titleContains?: string;
    urlContains?: string;
    search?: string;
    region?: GuiRegion;
    compact?: boolean;
    interactiveOnly?: boolean;
    maxElements?: number;
  }): Promise<CdpInspectResult>;
  readChat(opts?: {
    port?: number;
    targetId?: string;
    titleContains?: string;
    urlContains?: string;
    maxMessages?: number;
  }): Promise<CdpReadChatResult>;
  clickDom(opts: {
    port?: number;
    targetId?: string;
    titleContains?: string;
    urlContains?: string;
    selector?: string;
    name?: string;
    role?: string;
    exactMatch?: boolean;
    matchIndex?: number;
    doubleClick?: boolean;
    setText?: string;
    clearFirst?: boolean;
    region?: GuiRegion;
  }): Promise<CdpClickResult>;
  sendPrompt(opts: {
    prompt: string;
    port?: number;
    targetId?: string;
    titleContains?: string;
    urlContains?: string;
    submit?: boolean;
    clearExisting?: boolean;
    waitMs?: number;
    readResponse?: boolean;
  }): Promise<CdpSendPromptResult>;
  openAndPrompt(opts: {
    url?: string;
    port?: number;
    targetName?: string;
    targetRole?: string;
    selector?: string;
    exactMatch?: boolean;
    targetId?: string;
    titleContains?: string;
    urlContains?: string;
    settleMs?: number;
    chatReadyTimeoutMs?: number;
    prompt: string;
    submit?: boolean;
    clearExisting?: boolean;
    waitMs?: number;
    readResponse?: boolean;
  }): Promise<CdpOpenAndPromptResult>;
}

const DEFAULT_HTTP_PROBE_TIMEOUT_MS = 500;
const DEFAULT_CDP_CMD_TIMEOUT_MS = 6000;

function defaultWebSocketFactory(url: string): CdpWebSocketLike {
  const GlobalWs = (globalThis as unknown as { WebSocket?: new (u: string) => CdpWebSocketLike })
    .WebSocket;
  if (!GlobalWs) {
    throw new Error('Node global WebSocket is unavailable (requires Node 21+)');
  }
  return new GlobalWs(url);
}

function getDefaultDevToolsActivePortPath(): string {
  const appData = process.env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming');
  return path.join(appData, 'Antigravity', 'DevToolsActivePort');
}

function readDevToolsActivePort(filePath?: string): number | undefined {
  if (!filePath) return undefined;
  try {
    if (!fs.existsSync(filePath)) return undefined;
    const raw = fs.readFileSync(filePath, 'utf8');
    const firstLine = raw.split(/\r?\n/, 1)[0]?.trim();
    const parsed = firstLine ? Number.parseInt(firstLine, 10) : NaN;
    if (Number.isInteger(parsed) && parsed > 0 && parsed <= 65535) {
      return parsed;
    }
  } catch {
    // ignore unreadable port hint file
  }
  return undefined;
}

function buildLaunchHint(port: number): string {
  const effectivePort = port > 0 ? port : 9222;
  return `Launch Antigravity Desktop with ".\\launch-antigravity-cdp.ps1" (or "Antigravity.exe --remote-debugging-port=${effectivePort}") to enable sub-10ms CDP DOM control.`;
}

function normalizeEndpoint(host: string, port: number): string {
  return `http://${host}:${port}`;
}

function isLoopbackCdpHostname(rawHostname: string): boolean {
  const lower = rawHostname.trim().toLowerCase();
  return lower === '127.0.0.1' || lower === 'localhost' || lower === '::1' || lower === '[::1]';
}

function validateSafeCdpWebSocketUrl(wsUrl: string): void {
  let parsed: URL;
  try {
    parsed = new URL(wsUrl);
  } catch {
    throw new Error(`Invalid CDP WebSocket URL "${wsUrl}"`);
  }
  const proto = parsed.protocol.toLowerCase();
  if (proto !== 'ws:' && proto !== 'wss:') {
    throw new Error(`Disallowed CDP WebSocket protocol "${proto}"`);
  }
  if (!isLoopbackCdpHostname(parsed.hostname)) {
    throw new Error(
      `Blocked non-loopback CDP WebSocket host "${parsed.hostname}"; only loopback CDP endpoints are permitted.`
    );
  }
}

export function validateSafeCdpUrl(rawUrl: string, allowHttp = false): void {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid URL "${rawUrl}"`);
  }
  const proto = parsed.protocol.toLowerCase();
  const allowed = new Set(['https:', 'vscode:', 'vscode-file:', 'about:']);
  if (proto === 'http:') {
    if (!allowHttp && !isLoopbackCdpHostname(parsed.hostname)) {
      throw new Error(
        `Disallowed non-loopback http: URL "${rawUrl}" in CDP navigation (set AGY_CDP_ALLOW_HTTP=true to allow plaintext HTTP).`
      );
    }
    return;
  }
  if (!allowed.has(proto)) {
    throw new Error(`Disallowed URL scheme "${proto}" for Antigravity CDP navigation`);
  }
}

function filterDebuggableTargets(raw: unknown): CdpTargetInfo[] {
  if (!Array.isArray(raw)) return [];
  const targets: CdpTargetInfo[] = [];
  for (const item of raw) {
    if (!item || typeof item !== 'object') continue;
    const rec = item as Record<string, unknown>;
    const id = typeof rec.id === 'string' ? rec.id : '';
    const title = typeof rec.title === 'string' ? rec.title : '';
    const type = typeof rec.type === 'string' ? rec.type : '';
    const url = typeof rec.url === 'string' ? rec.url : '';
    const webSocketDebuggerUrl =
      typeof rec.webSocketDebuggerUrl === 'string' ? rec.webSocketDebuggerUrl : undefined;
    if (!id || url.startsWith('devtools://')) continue;
    if (type !== 'page' && type !== 'webview' && type !== 'iframe' && type !== 'app') continue;
    targets.push({ id, title, type, url, webSocketDebuggerUrl });
  }
  return targets;
}

function scoreTargetPriority(target: CdpTargetInfo): number {
  let score = 0;
  const hay = `${target.title} ${target.url}`.toLowerCase();
  if (target.type === 'webview') score += 40;
  if (target.type === 'page') score += 30;
  if (hay.includes('antigravity') || hay.includes('cascade') || hay.includes('chat')) score += 25;
  if (hay.includes('vscode-webview://')) score += 15;
  if (hay.includes('worker') || hay.includes('background')) score -= 30;
  return score;
}

function selectCandidateTargets(
  targets: CdpTargetInfo[],
  opts: { targetId?: string; titleContains?: string; urlContains?: string }
): CdpTargetInfo[] {
  const withWs = targets.filter((t) => Boolean(t.webSocketDebuggerUrl));
  if (opts.targetId) {
    const exact = withWs.filter((t) => t.id === opts.targetId);
    if (exact.length === 0) {
      throw new Error(`No debuggable CDP target found with id "${opts.targetId}".`);
    }
    return exact;
  }

  let filtered = withWs;
  if (opts.titleContains) {
    const needle = opts.titleContains.toLowerCase();
    filtered = filtered.filter((t) => t.title.toLowerCase().includes(needle));
  }
  if (opts.urlContains) {
    const needle = opts.urlContains.toLowerCase();
    filtered = filtered.filter((t) => t.url.toLowerCase().includes(needle));
  }

  return [...filtered].sort((a, b) => scoreTargetPriority(b) - scoreTargetPriority(a));
}

class CdpRpcSession {
  private readonly ws: CdpWebSocketLike;
  private nextId = 1;
  private readonly pending = new Map<
    number,
    { resolve: (value: unknown) => void; reject: (reason: Error) => void; timer: NodeJS.Timeout }
  >();
  private closed = false;

  private constructor(ws: CdpWebSocketLike) {
    this.ws = ws;
    this.ws.onmessage = (event) => {
      try {
        const text = typeof event.data === 'string' ? event.data : String(event.data);
        const msg = JSON.parse(text) as {
          id?: number;
          result?: unknown;
          error?: { message?: string; code?: number };
        };
        if (typeof msg.id !== 'number') return;
        const entry = this.pending.get(msg.id);
        if (!entry) return;
        this.pending.delete(msg.id);
        clearTimeout(entry.timer);
        if (msg.error) {
          entry.reject(new Error(msg.error.message || `CDP error ${msg.error.code ?? ''}`.trim()));
        } else {
          entry.resolve(msg.result);
        }
      } catch {
        // ignore malformed frames
      }
    };

    this.ws.onclose = () => {
      this.closed = true;
      for (const [, entry] of this.pending) {
        clearTimeout(entry.timer);
        entry.reject(new Error('CDP WebSocket closed unexpectedly'));
      }
      this.pending.clear();
    };
  }

  static async connect(
    wsUrl: string,
    wsFactory: CdpWebSocketFactory,
    timeoutMs = DEFAULT_CDP_CMD_TIMEOUT_MS
  ): Promise<CdpRpcSession> {
    validateSafeCdpWebSocketUrl(wsUrl);
    return new Promise<CdpRpcSession>((resolve, reject) => {
      let settled = false;
      const ws = wsFactory(wsUrl);
      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          try {
            ws.close();
          } catch {
            // ignore
          }
          reject(new Error(`Timed out connecting to CDP target (${timeoutMs}ms)`));
        }
      }, timeoutMs);

      ws.onopen = () => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          resolve(new CdpRpcSession(ws));
        }
      };
      ws.onerror = () => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          reject(new Error(`Failed connecting to CDP WebSocket at ${wsUrl}`));
        }
      };
      ws.onclose = () => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          reject(new Error(`CDP WebSocket closed during handshake (${wsUrl})`));
        }
      };
    });
  }

  async send<T = Record<string, unknown>>(
    method: string,
    params: Record<string, unknown> = {},
    timeoutMs = DEFAULT_CDP_CMD_TIMEOUT_MS
  ): Promise<T> {
    if (this.closed) {
      throw new Error('CDP session is closed');
    }
    const id = this.nextId++;
    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`CDP command "${method}" timed out after ${timeoutMs}ms`));
      }, timeoutMs);
      this.pending.set(id, {
        resolve: (value) => resolve(value as T),
        reject,
        timer,
      });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  async evaluate<T>(expression: string, timeoutMs = DEFAULT_CDP_CMD_TIMEOUT_MS): Promise<T> {
    const resp = await this.send<{
      result?: { value?: T };
      exceptionDetails?: { text?: string; exception?: { description?: string } };
    }>(
      'Runtime.evaluate',
      {
        expression,
        returnByValue: true,
        awaitPromise: true,
      },
      timeoutMs
    );

    if (resp.exceptionDetails) {
      const msg =
        resp.exceptionDetails.exception?.description ||
        resp.exceptionDetails.text ||
        'CDP Runtime.evaluate exception';
      throw new Error(msg);
    }

    return resp.result?.value as T;
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    for (const [, entry] of this.pending) {
      clearTimeout(entry.timer);
      entry.reject(new Error('CDP session closed'));
    }
    this.pending.clear();
    try {
      this.ws.close();
    } catch {
      // ignore
    }
  }
}

async function withCdpSession<T>(
  wsUrl: string,
  wsFactory: CdpWebSocketFactory,
  fn: (session: CdpRpcSession) => Promise<T>,
  timeoutMs = DEFAULT_CDP_CMD_TIMEOUT_MS
): Promise<T> {
  const session = await CdpRpcSession.connect(wsUrl, wsFactory, timeoutMs);
  try {
    return await fn(session);
  } finally {
    session.close();
  }
}

export function createCdpClient(
  connCfg:
    | CdpConnectionConfig
    | (Pick<AppConfig, 'cdpHost' | 'cdpPort' | 'cdpPorts'> &
        Partial<Pick<AppConfig, 'cdpAllowHttp'>>),
  deps: CdpRuntimeDeps = {}
): CdpClientApi {
  const host = 'cdpHost' in connCfg ? connCfg.cdpHost : connCfg.host;
  if (!isLoopbackCdpHostname(host)) {
    throw new Error(`CDP host "${host}" must be a loopback address.`);
  }
  const allowHttp =
    'cdpAllowHttp' in connCfg
      ? Boolean(connCfg.cdpAllowHttp)
      : 'allowHttp' in connCfg
        ? Boolean(connCfg.allowHttp)
        : false;
  const configuredPort = 'cdpPort' in connCfg ? connCfg.cdpPort : connCfg.port;
  const configuredPorts =
    'cdpPorts' in connCfg && Array.isArray(connCfg.cdpPorts)
      ? connCfg.cdpPorts
      : 'ports' in connCfg && Array.isArray(connCfg.ports)
        ? connCfg.ports
        : configuredPort > 0
          ? [configuredPort]
          : [];
  const devToolsActivePortPath =
    'cdpPort' in connCfg
      ? configuredPort > 0
        ? getDefaultDevToolsActivePortPath()
        : undefined
      : connCfg.devToolsActivePortPath;
  const fetchFn = deps.fetchFn ?? fetch;
  const wsFactory = deps.webSocketFactory ?? defaultWebSocketFactory;

  function resolveCandidatePorts(overridePort?: number): number[] {
    if (overridePort !== undefined) {
      if (overridePort <= 0 || overridePort > 65535) {
        throw new Error(`Invalid CDP port ${overridePort}: expected 1..65535`);
      }
      return [overridePort];
    }
    const seen = new Set<number>();
    const list: number[] = [];
    const add = (p: number | undefined) => {
      if (p !== undefined && Number.isInteger(p) && p > 0 && p <= 65535 && !seen.has(p)) {
        seen.add(p);
        list.push(p);
      }
    };
    add(configuredPort);
    for (const p of configuredPorts) add(p);
    add(readDevToolsActivePort(devToolsActivePortPath));
    return list;
  }

  async function listTargetsInternal(
    overridePort?: number
  ): Promise<{ endpoint: string; port: number; activePorts: number[]; targets: CdpTargetInfo[] }> {
    const candidatePorts = resolveCandidatePorts(overridePort);
    if (candidatePorts.length === 0) {
      throw new Error('CDP is disabled (AGY_CDP_PORT=0).');
    }

    const probeResults = await Promise.allSettled(
      candidatePorts.map(async (p) => {
        const endpoint = normalizeEndpoint(host, p);
        const res = await fetchFn(`${endpoint}/json/list`, {
          signal: AbortSignal.timeout(DEFAULT_HTTP_PROBE_TIMEOUT_MS),
        });
        if (!res.ok) {
          throw new Error(`HTTP ${res.status} from ${endpoint}/json/list`);
        }
        const raw = (await res.json()) as unknown;
        const targets = filterDebuggableTargets(raw).map((t) => ({ ...t, port: p }));
        return { port: p, endpoint, targets };
      })
    );

    const activePorts: number[] = [];
    const allTargets: CdpTargetInfo[] = [];
    let firstEndpoint = normalizeEndpoint(host, candidatePorts[0]!);
    let firstPort = candidatePorts[0]!;
    let firstError = '';

    for (const r of probeResults) {
      if (r.status === 'fulfilled') {
        if (activePorts.length === 0) {
          firstEndpoint = r.value.endpoint;
          firstPort = r.value.port;
        }
        activePorts.push(r.value.port);
        allTargets.push(...r.value.targets);
      } else if (!firstError) {
        firstError = r.reason instanceof Error ? r.reason.message : String(r.reason);
      }
    }

    if (activePorts.length === 0) {
      throw new Error(
        `No Chromium/Electron CDP endpoints active on ${host} ports [${candidatePorts.join(
          ', '
        )}] (${firstError}). ${buildLaunchHint(candidatePorts[0]!)}`
      );
    }

    return { endpoint: firstEndpoint, port: firstPort, activePorts, targets: allTargets };
  }

  async function dispatchMouseClick(session: CdpRpcSession, x: number, y: number, doubleClick = false): Promise<void> {
    await session.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x, y });
    const clicks = doubleClick ? 2 : 1;
    for (let i = 1; i <= clicks; i++) {
      await session.send('Input.dispatchMouseEvent', {
        type: 'mousePressed',
        x,
        y,
        button: 'left',
        clickCount: i,
      });
      await session.send('Input.dispatchMouseEvent', {
        type: 'mouseReleased',
        x,
        y,
        button: 'left',
        clickCount: i,
      });
    }
  }

  async function sendKey(session: CdpRpcSession, key: string, code: string, windowsVirtualKeyCode: number, modifiers = 0): Promise<void> {
    await session.send('Input.dispatchKeyEvent', {
      type: 'rawKeyDown',
      key,
      code,
      windowsVirtualKeyCode,
      modifiers,
    });
    await session.send('Input.dispatchKeyEvent', {
      type: 'keyUp',
      key,
      code,
      windowsVirtualKeyCode,
      modifiers,
    });
  }

  async function clearAndInsertText(
    session: CdpRpcSession,
    text: string,
    clearExisting: boolean
  ): Promise<void> {
    if (clearExisting) {
      await sendKey(session, 'a', 'KeyA', 65, 2);
      await sendKey(session, 'Backspace', 'Backspace', 8, 0);
    }
    await session.send('Input.insertText', { text });
  }

  async function resolveTargetsToScan(
    opts: { targetId?: string; titleContains?: string; urlContains?: string; port?: number },
    emptyErrorMessage: string
  ): Promise<{ explicit: boolean; targetsToScan: CdpTargetInfo[] }> {
    const { targets } = await listTargetsInternal(opts.port);
    const candidates = selectCandidateTargets(targets, {
      targetId: opts.targetId,
      titleContains: opts.titleContains,
      urlContains: opts.urlContains,
    });
    if (candidates.length === 0) {
      throw new Error(emptyErrorMessage);
    }
    const explicit = Boolean(opts.targetId || opts.titleContains || opts.urlContains);
    return {
      explicit,
      targetsToScan: explicit ? candidates.slice(0, 1) : candidates.slice(0, 5),
    };
  }

  return {
    async getStatus(overridePort?: number): Promise<CdpStatusResult> {
      const probePort = overridePort ?? (configuredPort > 0 ? configuredPort : 9222);
      const defaultEndpoint = normalizeEndpoint(host, probePort);
      if (configuredPort <= 0 && overridePort === undefined) {
        return {
          cdpAvailable: false,
          cdpEndpoint: defaultEndpoint,
          port: configuredPort,
          targetsCount: 0,
          targets: [],
          error: 'CDP probing disabled (AGY_CDP_PORT=0)',
          launchHint: buildLaunchHint(9222),
        };
      }

      try {
        const { endpoint, port, activePorts, targets } = await listTargetsInternal(overridePort);
        let browser: string | undefined;
        try {
          const verRes = await fetchFn(`${endpoint}/json/version`, {
            signal: AbortSignal.timeout(500),
          });
          if (verRes.ok) {
            const verJson = (await verRes.json()) as { Browser?: string };
            browser = verJson.Browser;
          }
        } catch {
          // optional
        }

        return {
          cdpAvailable: true,
          cdpEndpoint: endpoint,
          port,
          activePorts,
          ...(browser ? { browser } : {}),
          targetsCount: targets.length,
          targets: targets.map((t) => ({
            id: t.id,
            title: t.title,
            type: t.type,
            url: t.url,
            ...(t.port !== undefined ? { port: t.port } : {}),
          })),
          launchHint: buildLaunchHint(port),
        };
      } catch (err) {
        return {
          cdpAvailable: false,
          cdpEndpoint: defaultEndpoint,
          port: probePort,
          targetsCount: 0,
          targets: [],
          error: err instanceof Error ? err.message : String(err),
          launchHint: buildLaunchHint(probePort),
        };
      }
    },

    async listTargets(overridePort?: number) {
      const { endpoint, targets } = await listTargetsInternal(overridePort);
      return { endpoint, targets };
    },

    async navigate(opts): Promise<CdpNavigateResult> {
      const t0 = Date.now();
      validateSafeCdpUrl(opts.url, allowHttp);
      const { targetsToScan } = await resolveTargetsToScan(
        opts,
        'No debuggable Antigravity CDP target found to navigate.'
      );
      const chosen = targetsToScan[0];
      if (!chosen?.webSocketDebuggerUrl) {
        throw new Error('No debuggable Antigravity CDP target found to navigate.');
      }

      const navRes = await withCdpSession(chosen.webSocketDebuggerUrl, wsFactory, async (session) => {
        const result = await session.send<{ frameId?: string; errorText?: string }>('Page.navigate', {
          url: opts.url,
        });
        if (result.errorText) {
          throw new Error(`Page.navigate failed: ${result.errorText}`);
        }
        if ((opts.waitMs ?? 0) > 0) {
          await new Promise((r) => setTimeout(r, opts.waitMs));
        }
        return result;
      });

      return {
        backendUsed: 'cdp',
        target: { id: chosen.id, title: chosen.title, type: chosen.type, url: opts.url },
        navigatedUrl: opts.url,
        ...(navRes.frameId ? { frameId: navRes.frameId } : {}),
        durationMs: Date.now() - t0,
      };
    },

    async inspectDom(opts): Promise<CdpInspectResult> {
      const t0 = Date.now();
      const compact = opts.compact ?? true;
      const region = opts.region ?? 'all';
      const interactiveOnly = opts.interactiveOnly ?? true;
      const maxElements = Math.max(1, Math.min(400, opts.maxElements ?? (compact ? 90 : 160)));

      const { explicit: explicitTarget, targetsToScan } = await resolveTargetsToScan(
        opts,
        'No matching Chromium/Electron CDP targets found.'
      );

      let chosen = targetsToScan[0]!;
      let bestEval: {
        scannedCount: number;
        matchedCount: number;
        truncated: boolean;
        elements: CdpDomElement[];
      } | null = null;

      for (const candidate of targetsToScan) {
        if (!candidate.webSocketDebuggerUrl) continue;
        const evalRes = await withCdpSession(candidate.webSocketDebuggerUrl, wsFactory, (session) =>
          session.evaluate<{
            scannedCount: number;
            matchedCount: number;
            truncated: boolean;
            elements: CdpDomElement[];
          }>(
            buildInspectDomScript({
              search: opts.search ?? '',
              region,
              compact,
              interactiveOnly,
              maxElements,
              isSubframe: candidate.type === 'webview' || candidate.type === 'iframe',
            })
          )
        );
        if (!bestEval || evalRes.elements.length > bestEval.elements.length) {
          chosen = candidate;
          bestEval = evalRes;
        }
        if (evalRes.elements.length > 0 && (explicitTarget || candidate.type === 'page')) {
          break;
        }
      }

      return {
        backendUsed: 'cdp',
        target: { id: chosen.id, title: chosen.title, type: chosen.type, url: chosen.url },
        compact,
        region,
        scannedCount: bestEval?.scannedCount ?? 0,
        matchedCount: bestEval?.matchedCount ?? 0,
        truncated: bestEval?.truncated ?? false,
        elements: bestEval?.elements ?? [],
        durationMs: Date.now() - t0,
      };
    },

    async readChat(opts = {}): Promise<CdpReadChatResult> {
      const t0 = Date.now();
      const maxMessages = Math.max(1, Math.min(40, opts.maxMessages ?? 8));
      const { targetsToScan } = await resolveTargetsToScan(
        opts,
        'No debuggable Chromium/Electron CDP targets found to read content.'
      );

      let chosen = targetsToScan[0]!;
      let bestChat: {
        isBusy: boolean;
        actionButtons: Array<{ name: string; x: number; y: number }>;
        messagesCount: number;
        messages: string[];
      } | null = null;

      for (const candidate of targetsToScan) {
        if (!candidate.webSocketDebuggerUrl) continue;
        const chatRes = await withCdpSession(candidate.webSocketDebuggerUrl, wsFactory, (session) =>
          session.evaluate<{
            isBusy: boolean;
            actionButtons: Array<{ name: string; x: number; y: number }>;
            messagesCount: number;
            messages: string[];
          }>(buildReadChatScript(maxMessages))
        );
        if (
          !bestChat ||
          chatRes.messages.length > bestChat.messages.length ||
          (chatRes.messages.length === bestChat.messages.length &&
            chatRes.actionButtons.length > bestChat.actionButtons.length)
        ) {
          chosen = candidate;
          bestChat = chatRes;
        }
        if (chatRes.messages.length > 0) {
          break;
        }
      }

      return {
        backendUsed: 'cdp',
        target: { id: chosen.id, title: chosen.title, type: chosen.type, url: chosen.url },
        isBusy: bestChat?.isBusy ?? false,
        actionButtons: bestChat?.actionButtons ?? [],
        messagesCount: bestChat?.messagesCount ?? 0,
        messages: bestChat?.messages ?? [],
        durationMs: Date.now() - t0,
      };
    },

    async clickDom(opts): Promise<CdpClickResult> {
      const t0 = Date.now();
      const { targetsToScan } = await resolveTargetsToScan(
        opts,
        'No debuggable Antigravity CDP targets found.'
      );

      for (const candidate of targetsToScan) {
        if (!candidate.webSocketDebuggerUrl) continue;
        const hit = await withCdpSession(candidate.webSocketDebuggerUrl, wsFactory, async (session) => {
          const foundRes = await session.evaluate<{
            found: boolean;
            element?: CdpDomElement;
          }>(
            buildLocateAndClickDomScript({
              selector: opts.selector,
              name: opts.name,
              role: opts.role,
              exactMatch: opts.exactMatch ?? false,
              matchIndex: opts.matchIndex ?? 0,
              region: opts.region ?? 'all',
              isSubframe: candidate.type === 'webview' || candidate.type === 'iframe',
              prepareOnly: true,
            })
          );
          if (!foundRes.found || !foundRes.element) {
            return null;
          }

          await dispatchMouseClick(session, foundRes.element.x, foundRes.element.y, opts.doubleClick ?? false);

          let methodUsed = opts.doubleClick ? 'cdp_mouse_double_click' : 'cdp_mouse_click';
          if (opts.setText !== undefined) {
            await clearAndInsertText(session, opts.setText, opts.clearFirst ?? true);
            methodUsed = 'cdp_mouse_click_and_insertText';
          }

          return { element: foundRes.element, methodUsed };
        });

        if (hit) {
          return {
            backendUsed: 'cdp',
            target: { id: candidate.id, title: candidate.title, type: candidate.type, url: candidate.url },
            matchedElement: hit.element,
            methodUsed: hit.methodUsed,
            durationMs: Date.now() - t0,
          };
        }
      }

      throw new Error(
        `DOM element not found in Antigravity CDP targets (name="${opts.name ?? ''}", selector="${opts.selector ?? ''}").`
      );
    },

    async sendPrompt(opts): Promise<CdpSendPromptResult> {
      const t0 = Date.now();
      const { targetsToScan } = await resolveTargetsToScan(
        opts,
        'No debuggable Antigravity CDP targets found.'
      );

      for (const candidate of targetsToScan) {
        if (!candidate.webSocketDebuggerUrl) continue;
        const sent = await withCdpSession(candidate.webSocketDebuggerUrl, wsFactory, async (session) => {
          const box = await session.evaluate<{
            found: boolean;
            locatedVia?: string;
            x?: number;
            y?: number;
          }>(buildFocusChatInputScript());
          if (!box.found || box.x === undefined || box.y === undefined) {
            return null;
          }

          await dispatchMouseClick(session, box.x, box.y, false);
          await clearAndInsertText(session, opts.prompt, Boolean(opts.clearExisting));
          if (opts.submit ?? true) {
            await sendKey(session, 'Enter', 'Enter', 13, 0);
          }

          const waitMs = Math.max(0, Math.min(15000, opts.waitMs ?? 300));
          if (waitMs > 0) {
            await new Promise((r) => setTimeout(r, waitMs));
          }

          let chatSummary:
            | {
                isBusy: boolean;
                messages: string[];
                actionButtons: Array<{ name: string; x: number; y: number }>;
              }
            | undefined;
          if (opts.readResponse ?? true) {
            chatSummary = await session.evaluate<{
              isBusy: boolean;
              messages: string[];
              actionButtons: Array<{ name: string; x: number; y: number }>;
            }>(buildReadChatScript(4));
          }

          return {
            locatedVia: box.locatedVia || 'cdp_dom_input',
            chatSummary,
          };
        });

        if (sent) {
          return {
            backendUsed: 'cdp',
            target: { id: candidate.id, title: candidate.title, type: candidate.type, url: candidate.url },
            locatedVia: sent.locatedVia,
            submitted: opts.submit ?? true,
            promptLength: opts.prompt.length,
            ...(sent.chatSummary
              ? {
                  isBusy: sent.chatSummary.isBusy,
                  latestMessages: sent.chatSummary.messages,
                  actionButtons: sent.chatSummary.actionButtons,
                }
              : {}),
            durationMs: Date.now() - t0,
          };
        }
      }

      throw new Error('Chat input box was not found in any Antigravity CDP DOM target.');
    },

    async openAndPrompt(opts): Promise<CdpOpenAndPromptResult> {
      const t0 = Date.now();
      let openedVia: 'url' | 'dom_click' = 'dom_click';
      let openedTarget: CdpDomElement | undefined;
      let navigatedUrl: string | undefined;

      if (opts.url) {
        const nav = await this.navigate({
          url: opts.url,
          port: opts.port,
          targetId: opts.targetId,
          titleContains: opts.titleContains,
          urlContains: opts.urlContains,
          waitMs: opts.settleMs ?? 200,
        });
        openedVia = 'url';
        navigatedUrl = nav.navigatedUrl;
      } else if (opts.targetName || opts.selector) {
        const clicked = await this.clickDom({
          port: opts.port,
          targetId: opts.targetId,
          titleContains: opts.titleContains,
          urlContains: opts.urlContains,
          selector: opts.selector,
          name: opts.targetName,
          role: opts.targetRole,
          exactMatch: opts.exactMatch,
        });
        openedTarget = clicked.matchedElement;
        if ((opts.settleMs ?? 250) > 0) {
          await new Promise((r) => setTimeout(r, opts.settleMs ?? 250));
        }
      }

      const deadline = Date.now() + Math.max(0, Math.min(15000, opts.chatReadyTimeoutMs ?? 2000));
      let lastErr: Error | null = null;
      while (true) {
        try {
          const promptRes = await this.sendPrompt({
            prompt: opts.prompt,
            port: opts.port,
            targetId: opts.targetId,
            titleContains: opts.titleContains,
            urlContains: opts.urlContains,
            submit: opts.submit ?? true,
            clearExisting: opts.clearExisting ?? false,
            waitMs: opts.waitMs ?? 300,
            readResponse: opts.readResponse ?? true,
          });
          return {
            ...promptRes,
            openedVia,
            ...(openedTarget ? { openedTarget } : {}),
            ...(navigatedUrl ? { navigatedUrl } : {}),
            durationMs: Date.now() - t0,
          };
        } catch (err) {
          lastErr = err instanceof Error ? err : new Error(String(err));
          if (Date.now() >= deadline) {
            throw lastErr;
          }
          await new Promise((r) => setTimeout(r, 120));
        }
      }
    },
  };
}
