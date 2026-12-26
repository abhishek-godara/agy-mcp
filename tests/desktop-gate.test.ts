import fsPromises from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { loadConfig } from '../src/config.js';
import { readAuditTail, readExchangeTail } from '../src/security/audit-log.js';
import {
  buildErrorFromHelperRecord,
  NativeDesktopGateController,
  shouldGateDesktopTool,
  type DesktopGateAcquireOptions,
  type DesktopGateController,
} from '../src/security/desktop-gate.js';
import { setKillSwitchPaused } from '../src/security/guardrails.js';
import type { CdpClientApi } from '../src/tools/cdp-client.js';
import {
  registerGuiTools,
  resolveGuiHelperBin,
  type GuiHelperExecFn,
} from '../src/tools/gui-tools.js';
import { errorResult, StructuredToolError } from '../src/tools/tool-result.js';
import { registerWindowsTools } from '../src/tools/windows-tools.js';

describe('Desktop Control Gate Configuration, Policy Mapping & Enforcement', () => {
  const closers: Array<() => Promise<void>> = [];
  const tempRoots: string[] = [];

  afterEach(async () => {
    while (closers.length > 0) {
      await closers.pop()!().catch(() => {});
    }
    while (tempRoots.length > 0) {
      await fsPromises.rm(tempRoots.pop()!, { recursive: true, force: true }).catch(() => {});
    }
  });

  async function setupTools(opts: {
    policy?: 'relaxed' | 'balanced' | 'strict' | 'off';
    idleTimeoutMs?: number;
    consentCountdownMs?: number;
    takeoverDeltaUnits?: number;
    overlay?: boolean;
    desktopGate?: DesktopGateController;
    execGuiHelper?: GuiHelperExecFn;
    cdpClient?: CdpClientApi;
  }) {
    const rootDir = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'agy-gate-test-'));
    tempRoots.push(rootDir);
    const dataDir = path.join(rootDir, 'data');
    const auditLogDir = path.join(rootDir, 'logs');
    await fsPromises.mkdir(dataDir, { recursive: true });

    const config = loadConfig({
      ALLOWED_WORKSPACE_ROOT: rootDir,
      DATA_DIR: dataDir,
      AUDIT_LOG_DIR: auditLogDir,
      AGY_CDP_PORT: '0',
      AGY_ALLOW_LOCAL_UNAUTHENTICATED: 'true',
      AGY_DESKTOP_GATE_POLICY: opts.policy ?? 'balanced',
      ...(opts.idleTimeoutMs !== undefined
        ? { AGY_DESKTOP_IDLE_TIMEOUT_MS: String(opts.idleTimeoutMs) }
        : {}),
      ...(opts.consentCountdownMs !== undefined
        ? { AGY_DESKTOP_CONSENT_COUNTDOWN_MS: String(opts.consentCountdownMs) }
        : {}),
      ...(opts.takeoverDeltaUnits !== undefined
        ? { AGY_DESKTOP_TAKEOVER_DELTA_UNITS: String(opts.takeoverDeltaUnits) }
        : {}),
      ...(opts.overlay !== undefined ? { AGY_DESKTOP_GATE_OVERLAY: String(opts.overlay) } : {}),
      LOG_LEVEL: 'silent',
    });

    const mockExec: GuiHelperExecFn =
      opts.execGuiHelper ??
      (async (payload) => ({
        ok: true,
        action: payload.action,
        count: 1,
        windows: [],
        text: 'hello',
      }));

    const server = new McpServer({ name: 'gate-test', version: '1.0.0' });
    registerGuiTools(server, {
      config,
      execGuiHelper: mockExec,
      desktopGate: opts.desktopGate,
      ...(opts.cdpClient ? { cdpClient: opts.cdpClient } : {}),
    });
    registerWindowsTools(server, {
      config,
      execGuiHelper: mockExec,
      desktopGate: opts.desktopGate,
    });

    const client = new Client({ name: 'gate-test-client', version: '1.0.0' });
    const [ct, st] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(st), client.connect(ct)]);
    closers.push(async () => {
      await client.close();
      await server.close();
    });

    return { client, config, dataDir, auditLogDir };
  }

  it('loads desktop gate config defaults and policy-specific consent countdowns', () => {
    const balanced = loadConfig({});
    expect(balanced.desktopGatePolicy).toBe('balanced');
    expect(balanced.desktopIdleTimeoutMs).toBe(10_000);
    expect(balanced.desktopConsentCountdownMs).toBe(3_000);
    expect(balanced.desktopTakeoverDeltaUnits).toBe(500);
    expect(balanced.desktopGateOverlay).toBe(true);

    const strict = loadConfig({ AGY_DESKTOP_GATE_POLICY: 'STRICT' });
    expect(strict.desktopGatePolicy).toBe('strict');
    expect(strict.desktopConsentCountdownMs).toBe(10_000);

    const relaxed = loadConfig({ AGY_DESKTOP_GATE_POLICY: 'relaxed' });
    expect(relaxed.desktopGatePolicy).toBe('relaxed');
    expect(relaxed.desktopConsentCountdownMs).toBe(0);

    const off = loadConfig({ AGY_DESKTOP_GATE_POLICY: 'off' });
    expect(off.desktopGatePolicy).toBe('off');
    expect(off.desktopConsentCountdownMs).toBe(0);

    const custom = loadConfig({
      AGY_DESKTOP_GATE_POLICY: 'strict',
      AGY_DESKTOP_IDLE_TIMEOUT_MS: '15000',
      AGY_DESKTOP_CONSENT_COUNTDOWN_MS: '0',
      AGY_DESKTOP_TAKEOVER_DELTA_UNITS: '750',
      AGY_DESKTOP_GATE_OVERLAY: 'false',
    });
    expect(custom.desktopIdleTimeoutMs).toBe(15_000);
    expect(custom.desktopConsentCountdownMs).toBe(0);
    expect(custom.desktopTakeoverDeltaUnits).toBe(750);
    expect(custom.desktopGateOverlay).toBe(false);

    expect(() => loadConfig({ AGY_DESKTOP_GATE_POLICY: 'invalid' })).toThrow(
      /Invalid environment configuration/i
    );
  });

  it('maps tool categories across off, relaxed, balanced, and strict policies', () => {
    const directTools = [
      'agy_gui_mouse',
      'agy_gui_keyboard',
      'agy_gui_ui_action',
      'agy_gui_batch',
      'agy_gui_send_prompt',
      'agy_gui_find_and_act',
      'agy_gui_open_and_prompt',
    ];

    for (const tool of directTools) {
      expect(shouldGateDesktopTool('off', { tool, category: 'gui', mutating: true })).toBe(false);
      expect(shouldGateDesktopTool('relaxed', { tool, category: 'gui', mutating: true })).toBe(true);
      expect(shouldGateDesktopTool('balanced', { tool, category: 'gui', mutating: true })).toBe(true);
      expect(shouldGateDesktopTool('strict', { tool, category: 'gui', mutating: true })).toBe(true);
    }

    // Window focus & clipboard writes: unblocked in relaxed, gated in balanced & strict
    expect(shouldGateDesktopTool('relaxed', { tool: 'agy_gui_focus_window', category: 'gui', mutating: true })).toBe(false);
    expect(shouldGateDesktopTool('balanced', { tool: 'agy_gui_focus_window', category: 'gui', mutating: true })).toBe(true);
    expect(shouldGateDesktopTool('strict', { tool: 'agy_gui_focus_window', category: 'gui', mutating: true })).toBe(true);

    expect(shouldGateDesktopTool('relaxed', { tool: 'win_window_manage', category: 'lifecycle', mutating: true })).toBe(false);
    expect(shouldGateDesktopTool('balanced', { tool: 'win_window_manage', category: 'lifecycle', mutating: true })).toBe(true);

    expect(shouldGateDesktopTool('relaxed', { tool: 'win_clipboard', category: 'clipboard', action: 'set', mutating: true })).toBe(false);
    expect(shouldGateDesktopTool('balanced', { tool: 'win_clipboard', category: 'clipboard', action: 'set', mutating: true })).toBe(true);
    expect(shouldGateDesktopTool('balanced', { tool: 'win_clipboard', category: 'clipboard', action: 'get', mutating: false })).toBe(false);
    expect(shouldGateDesktopTool('strict', { tool: 'win_clipboard', category: 'clipboard', action: 'get', mutating: false })).toBe(false);

    // Background CDP mutating actions: unblocked in relaxed & balanced, gated in strict
    expect(shouldGateDesktopTool('relaxed', { tool: 'agy_gui_cdp', category: 'cdp', action: 'click_dom', mutating: true })).toBe(false);
    expect(shouldGateDesktopTool('balanced', { tool: 'agy_gui_cdp', category: 'cdp', action: 'click_dom', mutating: true })).toBe(false);
    expect(shouldGateDesktopTool('strict', { tool: 'agy_gui_cdp', category: 'cdp', action: 'click_dom', mutating: true })).toBe(true);
    expect(shouldGateDesktopTool('strict', { tool: 'agy_gui_cdp', category: 'cdp', action: 'inspect_dom', mutating: false })).toBe(false);

    // Read-only tools stay unblocked under all policies
    for (const policy of ['off', 'relaxed', 'balanced', 'strict'] as const) {
      expect(shouldGateDesktopTool(policy, { tool: 'agy_gui_list_windows', category: 'gui', mutating: false })).toBe(false);
      expect(shouldGateDesktopTool(policy, { tool: 'agy_gui_inspect_ui', category: 'gui', mutating: false })).toBe(false);
      expect(shouldGateDesktopTool(policy, { tool: 'agy_gui_screenshot', category: 'gui', mutating: false })).toBe(false);
    }

    // Non-desktop tools stay unblocked even under strict
    expect(shouldGateDesktopTool('strict', { tool: 'git_status', category: 'git', mutating: false })).toBe(false);
    expect(shouldGateDesktopTool('strict', { tool: 'win_fs_write', category: 'fs', mutating: true })).toBe(false);
  });

  it('blocks direct input with structured USER_CONTROL and records blocked audit entries when user is active', async () => {
    const helperCalls: Array<Record<string, unknown>> = [];
    const acquireMock = vi.fn(async (opts: DesktopGateAcquireOptions) => {
      throw new StructuredToolError(
        `Desktop is active for ${opts.tool}; user moved mouse 2500ms ago.`,
        { code: 'USER_CONTROL', retryAfterMs: 7500, idleMs: 2500 }
      );
    });
    const gate: DesktopGateController = {
      acquire: acquireMock,
      shutdown: async () => {},
    };

    const { client, auditLogDir } = await setupTools({
      policy: 'balanced',
      desktopGate: gate,
      execGuiHelper: async (payload) => {
        helperCalls.push(payload);
        return { ok: true };
      },
    });

    const mouseRes = (await client.callTool({
      name: 'agy_gui_mouse',
      arguments: { action: 'click', x: 100, y: 200 },
    })) as CallToolResult;

    expect(mouseRes.isError).toBe(true);
    expect(helperCalls).toHaveLength(0);
    expect(acquireMock).toHaveBeenCalledTimes(1);
    expect(mouseRes.structuredContent).toMatchObject({
      code: 'USER_CONTROL',
      retryAfterMs: 7500,
      idleMs: 2500,
    });

    const auditTail = await readAuditTail(auditLogDir, 10);
    expect(auditTail.entries).toHaveLength(1);
    expect(auditTail.entries[0]).toMatchObject({
      tool: 'agy_gui_mouse',
      status: 'blocked',
    });

    const exchangeTail = await readExchangeTail(auditLogDir, 10);
    expect(exchangeTail.entries).toHaveLength(1);
    expect(exchangeTail.entries[0]).toMatchObject({
      direction: 'tool_blocked',
      status: 'blocked',
      tool: 'agy_gui_mouse',
    });
  });

  it('returns CONTROL_DENIED and logs blocked audit entry when user cancels during consent countdown', async () => {
    const gate: DesktopGateController = {
      acquire: async () => {
        throw new StructuredToolError(
          'User cancelled desktop automation during consent countdown (physical_mouse_movement).',
          { code: 'CONTROL_DENIED', retryAfterMs: 10_000, idleMs: 0 }
        );
      },
      shutdown: async () => {},
    };

    const { client, auditLogDir } = await setupTools({
      policy: 'balanced',
      desktopGate: gate,
    });

    const kbRes = (await client.callTool({
      name: 'agy_gui_keyboard',
      arguments: { action: 'type_text', text: 'hello' },
    })) as CallToolResult;

    expect(kbRes.isError).toBe(true);
    expect(kbRes.structuredContent).toMatchObject({
      code: 'CONTROL_DENIED',
      retryAfterMs: 10_000,
      idleMs: 0,
    });

    const auditTail = await readAuditTail(auditLogDir, 10);
    expect(auditTail.entries[0]).toMatchObject({
      tool: 'agy_gui_keyboard',
      status: 'blocked',
    });
  });

  it('propagates mid-batch takeover USER_CONTROL with stepIndex/completedSteps and releases lease', async () => {
    const releaseMock = vi.fn(async () => {});
    const gate: DesktopGateController = {
      acquire: async () => ({
        leaseId: 'lease-batch-1',
        exec: async () => {
          throw new StructuredToolError(
            'User reclaimed desktop control (physical_mouse_movement); aborted remote input.',
            { code: 'USER_CONTROL', retryAfterMs: 10_000, idleMs: 0, stepIndex: 2, completedSteps: 2 }
          );
        },
        release: releaseMock,
      }),
      shutdown: async () => {},
    };

    const { client, auditLogDir } = await setupTools({
      policy: 'relaxed',
      desktopGate: gate,
    });

    const batchRes = (await client.callTool({
      name: 'agy_gui_batch',
      arguments: {
        steps: [
          { type: 'sleep', wait_ms: 10 },
          { type: 'sleep', wait_ms: 10 },
          { type: 'mouse', action: 'click', x: 10, y: 10 },
        ],
      },
    })) as CallToolResult;

    expect(batchRes.isError).toBe(true);
    expect(releaseMock).toHaveBeenCalledTimes(1);
    expect(batchRes.structuredContent).toMatchObject({
      code: 'USER_CONTROL',
      retryAfterMs: 10_000,
      idleMs: 0,
      stepIndex: 2,
      completedSteps: 2,
    });

    const auditTail = await readAuditTail(auditLogDir, 10);
    expect(auditTail.entries[0]?.status).toBe('blocked');
  });

  it('enforces relaxed vs balanced vs strict vs off across GUI, clipboard, and CDP tools', async () => {
    const mockCdp: CdpClientApi = {
      getStatus: vi.fn(async () => ({ available: true, targets: [] })),
      listTargets: vi.fn(async () => ({ targets: [] })),
      navigate: vi.fn(async () => ({ ok: true })),
      inspectDom: vi.fn(async () => ({ backendUsed: 'cdp', elements: [], matchedCount: 0 })),
      readChat: vi.fn(async () => ({ messages: [] })),
      clickDom: vi.fn(async () => ({ ok: true, clicked: true })),
      sendPrompt: vi.fn(async () => ({ ok: true })),
      openAndPrompt: vi.fn(async () => ({ ok: true })),
    } as unknown as CdpClientApi;

    const makeGate = () => {
      const acquiredTools: string[] = [];
      const gate: DesktopGateController = {
        acquire: async (opts) => {
          acquiredTools.push(opts.tool);
          return { leaseId: `lease-${acquiredTools.length}`, release: async () => {} };
        },
        shutdown: async () => {},
      };
      return { gate, acquiredTools };
    };

    // relaxed: only direct input tools gated
    const relaxedGate = makeGate();
    const relaxed = await setupTools({ policy: 'relaxed', desktopGate: relaxedGate.gate, cdpClient: mockCdp });
    await relaxed.client.callTool({ name: 'agy_gui_list_windows', arguments: {} });
    await relaxed.client.callTool({ name: 'agy_gui_focus_window', arguments: { title_contains: 'Code' } });
    await relaxed.client.callTool({ name: 'win_clipboard', arguments: { action: 'set', text: 'abc' } });
    await relaxed.client.callTool({ name: 'agy_gui_cdp', arguments: { action: 'click_dom', selector: '#go' } });
    await relaxed.client.callTool({ name: 'agy_gui_mouse', arguments: { action: 'click', x: 5, y: 5 } });
    expect(relaxedGate.acquiredTools).toEqual(['agy_gui_mouse']);

    // balanced: direct input + window focus + clipboard writes gated; CDP & clipboard read unblocked
    const balancedGate = makeGate();
    const balanced = await setupTools({ policy: 'balanced', desktopGate: balancedGate.gate, cdpClient: mockCdp });
    await balanced.client.callTool({ name: 'win_clipboard', arguments: { action: 'get' } });
    await balanced.client.callTool({ name: 'agy_gui_cdp', arguments: { action: 'click_dom', selector: '#go' } });
    await balanced.client.callTool({ name: 'agy_gui_focus_window', arguments: { title_contains: 'Code' } });
    await balanced.client.callTool({ name: 'win_clipboard', arguments: { action: 'set', text: 'abc' } });
    expect(balancedGate.acquiredTools).toEqual(['agy_gui_focus_window', 'win_clipboard']);

    // strict: mutating CDP also gated; read-only CDP still unblocked
    const strictGate = makeGate();
    const strict = await setupTools({ policy: 'strict', desktopGate: strictGate.gate, cdpClient: mockCdp });
    await strict.client.callTool({ name: 'agy_gui_cdp', arguments: { action: 'status' } });
    await strict.client.callTool({ name: 'agy_gui_cdp', arguments: { action: 'click_dom', selector: '#go' } });
    expect(strictGate.acquiredTools).toEqual(['agy_gui_cdp']);

    // off: nothing gated
    const offGate = makeGate();
    const off = await setupTools({ policy: 'off', desktopGate: offGate.gate, cdpClient: mockCdp });
    await off.client.callTool({ name: 'agy_gui_mouse', arguments: { action: 'click', x: 5, y: 5 } });
    expect(offGate.acquiredTools).toEqual([]);
  });

  it('preserves file-based kill switch as highest priority override before desktop gate', async () => {
    const acquireMock = vi.fn(async () => ({ leaseId: 'never', release: async () => {} }));
    const gate: DesktopGateController = {
      acquire: acquireMock,
      shutdown: async () => {},
    };

    const { client, config } = await setupTools({
      policy: 'strict',
      desktopGate: gate,
    });

    setKillSwitchPaused(config, true, 'Emergency stop', 'operator');

    const res = (await client.callTool({
      name: 'agy_gui_mouse',
      arguments: { action: 'click', x: 10, y: 10 },
    })) as CallToolResult;

    expect(res.isError).toBe(true);
    expect(res.content[0]?.type === 'text' ? res.content[0].text : '').toMatch(/kill switch is PAUSED/i);
    expect(acquireMock).not.toHaveBeenCalled();
  });

  it('fails closed with CONTROL_DENIED when native gate monitor cannot initialize under balanced or strict', async () => {
    const controller = new NativeDesktopGateController({
      resolveHelperBin: () => path.join(os.tmpdir(), 'definitely-missing-agy-gui-helper.exe'),
      platform: 'win32',
    });

    await expect(
      controller.acquire({
        tool: 'agy_gui_mouse',
        policy: 'balanced',
        idleTimeoutMs: 10_000,
        consentCountdownMs: 3_000,
        takeoverDeltaUnits: 500,
        overlay: true,
      })
    ).rejects.toMatchObject({
      name: 'StructuredToolError',
      code: 'CONTROL_DENIED',
    });

    await expect(
      controller.acquire({
        tool: 'agy_gui_mouse',
        policy: 'strict',
        idleTimeoutMs: 10_000,
        consentCountdownMs: 10_000,
        takeoverDeltaUnits: 500,
        overlay: true,
      })
    ).rejects.toMatchObject({
      name: 'StructuredToolError',
      code: 'CONTROL_DENIED',
    });

    // Under relaxed, degrades gracefully instead of blocking
    const relaxedLease = await controller.acquire({
      tool: 'agy_gui_mouse',
      policy: 'relaxed',
      idleTimeoutMs: 10_000,
      consentCountdownMs: 0,
      takeoverDeltaUnits: 500,
      overlay: false,
    });
    expect(relaxedLease.leaseId).toBe('unmonitored-relaxed');
    await relaxedLease.release();
  });

  it('propagates ELEMENT_NOT_FOUND and structured fields through buildErrorFromHelperRecord and errorResult', () => {
    const err = buildErrorFromHelperRecord(
      {
        ok: false,
        code: 'ELEMENT_NOT_FOUND',
        error: 'UI element not found after 3 scroll(s)',
        stepIndex: 1,
      },
      'fallback'
    );
    expect(err).toBeInstanceOf(StructuredToolError);

    const res = errorResult(err);
    expect(res.isError).toBe(true);
    expect(res.structuredContent).toEqual({
      code: 'ELEMENT_NOT_FOUND',
      error: 'UI element not found after 3 scroll(s)',
      stepIndex: 1,
    });
    expect(res.content[0]?.type).toBe('text');
    expect(JSON.parse(res.content[0]?.type === 'text' ? res.content[0].text : '{}')).toEqual(
      res.structuredContent
    );
  });
});

describe.skipIf(process.platform !== 'win32')('Windows Native Gate Monitor Integration', () => {
  it('starts --gate-monitor, acquires/releases a lease with idleTimeoutMs=0, and exits cleanly on shutdown', async () => {
    const controller = new NativeDesktopGateController({
      resolveHelperBin: () => resolveGuiHelperBin(),
    });

    try {
      const lease = await controller.acquire({
        tool: 'agy_gui_mouse',
        policy: 'balanced',
        idleTimeoutMs: 0,
        consentCountdownMs: 0,
        takeoverDeltaUnits: 500,
        overlay: false,
      });
      expect(lease.leaseId).toBeTruthy();
      expect(typeof lease.exec).toBe('function');

      const sysRes = await lease.exec!({ action: 'system_info' });
      expect(sysRes.ok).toBe(true);

      await lease.release();
    } finally {
      await controller.shutdown();
    }
  });
});
