import fsPromises from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { afterEach, describe, expect, it } from 'vitest';
import { loadConfig } from '../src/config.js';
import type { CdpClientApi } from '../src/tools/cdp-client.js';
import {
  execNativeGuiHelper,
  registerGuiTools,
  type GuiHelperExecFn,
} from '../src/tools/gui-tools.js';

describe('Antigravity Desktop GUI Control Tools', () => {
  const closers: Array<() => Promise<void>> = [];
  const tempRoots: string[] = [];

  afterEach(async () => {
    while (closers.length > 0) {
      const closeFn = closers.pop()!;
      await closeFn().catch(() => {});
    }
    while (tempRoots.length > 0) {
      await fsPromises.rm(tempRoots.pop()!, { recursive: true, force: true }).catch(() => {});
    }
  });

  async function setupGuiClient(mockExec: GuiHelperExecFn, mockCdp?: CdpClientApi) {
    const rootDir = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'agy-gui-test-'));
    tempRoots.push(rootDir);
    const dataDir = path.join(rootDir, 'data');
    await fsPromises.mkdir(dataDir, { recursive: true });
    const config = loadConfig({
      ALLOWED_WORKSPACE_ROOT: rootDir,
      DATA_DIR: dataDir,
      AUDIT_LOG_DIR: path.join(rootDir, 'logs'),
      AGY_CDP_PORT: '0',
      AGY_ALLOW_LOCAL_UNAUTHENTICATED: 'true',
      LOG_LEVEL: 'silent',
    });
    const server = new McpServer({ name: 'gui-test', version: '1.0.0' });
    registerGuiTools(server, {
      config,
      execGuiHelper: mockExec,
      ...(mockCdp ? { cdpClient: mockCdp } : {}),
    });
    const client = new Client({ name: 'gui-test-client', version: '1.0.0' });
    const [ct, st] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(st), client.connect(ct)]);
    closers.push(async () => {
      await client.close();
      await server.close();
    });
    return client;
  }

  it('registers all 13 agy_gui_* tools, uses compact UI inspection, and makes screenshots opt-in', async () => {
    const calls: Array<Record<string, unknown>> = [];
    const client = await setupGuiClient(async (payload) => {
      calls.push(payload);
      if (payload.action === 'screenshot') {
        return {
          ok: true,
          imageBase64: 'ZmFrZS1qcGVnLWJ5dGVz',
          mimeType: 'image/jpeg',
          byteLength: 15,
          capturedWidth: 1440,
          capturedHeight: 900,
          scaleX: 1.3333,
          scaleY: 1.3333,
          window: {
            hwnd: 12345,
            title: 'Antigravity',
            bounds: { left: -1920, top: 0, width: 1920, height: 1200 },
          },
        };
      }
      if (payload.action === 'send_prompt') {
        return {
          ok: true,
          backendUsed: 'uia',
          locatedVia: 'uia:Edit:Ask anything',
          submitted: true,
          promptLength: String(payload.prompt ?? '').length,
          ...(payload.includeScreenshot
            ? {
                screenshot: {
                  imageBase64: 'c2VudC1wcm9tcHQ=',
                  mimeType: 'image/jpeg',
                  capturedWidth: 1440,
                  capturedHeight: 900,
                },
              }
            : {}),
        };
      }
      if (payload.action === 'open_and_prompt') {
        return {
          ok: true,
          backendUsed: 'uia',
          findMethod: 'uia_scroll_wheel',
          openMethodUsed: 'click_bounds',
          scrollsPerformed: 2,
          locatedVia: 'uia:Edit:Ask anything',
          submitted: true,
          durationMs: 680,
        };
      }
      if (payload.action === 'find_and_act') {
        return {
          ok: true,
          backendUsed: 'uia',
          findMethod: 'uia_direct',
          methodUsed: 'click_bounds',
          scrollsPerformed: 0,
        };
      }
      if (payload.action === 'batch') {
        return {
          ok: true,
          backendUsed: 'uia',
          allSucceeded: true,
          executedCount: 2,
          totalSteps: 2,
          durationMs: 310,
        };
      }
      if (payload.action === 'inspect_ui') {
        return {
          ok: true,
          compact: payload.compact ?? true,
          region: payload.region ?? 'all',
          matchedCount: 1,
          elements: [{ controlType: 'Button', name: 'Accept', relX: 840, relY: 912, w: 64, h: 28 }],
        };
      }
      return { ok: true, count: 1, windows: [{ hwnd: 12345, title: 'Antigravity' }] };
    });

    const list = await client.listTools();
    expect(list.tools.map((t) => t.name)).toEqual([
      'agy_gui_list_windows',
      'agy_gui_focus_window',
      'agy_gui_screenshot',
      'agy_gui_inspect_ui',
      'agy_gui_ui_action',
      'agy_gui_mouse',
      'agy_gui_keyboard',
      'agy_gui_send_prompt',
      'agy_gui_wait_and_capture',
      'agy_gui_find_and_act',
      'agy_gui_open_and_prompt',
      'agy_gui_batch',
      'agy_gui_cdp',
    ]);

    const inspectRes = (await client.callTool({
      name: 'agy_gui_inspect_ui',
      arguments: { region: 'chat' },
    })) as CallToolResult;
    expect(inspectRes.isError).toBeFalsy();
    expect(calls.at(-1)).toMatchObject({
      action: 'inspect_ui',
      region: 'chat',
      compact: true,
      maxElements: 90,
    });
    expect(
      ((inspectRes.structuredContent as Record<string, unknown>)?.elements as Array<Record<string, unknown>>)?.[0]
        ?.className
    ).toBeUndefined();

    const focusRes = (await client.callTool({
      name: 'agy_gui_focus_window',
      arguments: {
        title_contains: 'Antigravity',
        window_state: 'maximize',
        move_bounds: { left: -1920, top: 0, width: 1920, height: 1200 },
      },
    })) as CallToolResult;
    expect(focusRes.isError).toBeFalsy();
    expect(calls.at(-1)).toEqual({
      action: 'focus_window',
      titleContains: 'Antigravity',
      windowState: 'maximize',
      bounds: { left: -1920, top: 0, width: 1920, height: 1200 },
    });

    const shotRes = (await client.callTool({
      name: 'agy_gui_screenshot',
      arguments: { focus_first: true, max_width: 1440 },
    })) as CallToolResult;
    expect(shotRes.isError).toBeFalsy();
    expect(shotRes.content[0]).toEqual({
      type: 'image',
      data: 'ZmFrZS1qcGVnLWJ5dGVz',
      mimeType: 'image/jpeg',
    });

    // Opt-in screenshots: default send_prompt returns lightweight text confirmation without image
    const promptDefaultRes = (await client.callTool({
      name: 'agy_gui_send_prompt',
      arguments: { prompt: 'Inspect project milestones', wait_ms: 400 },
    })) as CallToolResult;
    expect(promptDefaultRes.isError).toBeFalsy();
    expect(promptDefaultRes.content).toHaveLength(1);
    expect(promptDefaultRes.content[0]?.type).toBe('text');
    expect(calls.at(-1)).toMatchObject({ action: 'send_prompt', includeScreenshot: false });

    // Opt-in include_screenshot=true returns ImageContent
    const promptWithShotRes = (await client.callTool({
      name: 'agy_gui_send_prompt',
      arguments: { prompt: 'With shot', include_screenshot: true },
    })) as CallToolResult;
    expect(promptWithShotRes.content[0]).toEqual({
      type: 'image',
      data: 'c2VudC1wcm9tcHQ=',
      mimeType: 'image/jpeg',
    });

    // Compound open_and_prompt forwards scroll/settle options in 1 call
    const openRes = (await client.callTool({
      name: 'agy_gui_open_and_prompt',
      arguments: {
        target_name: 'Demo Workspace Project',
        region: 'sidebar',
        prompt: 'Plan Milestone 1',
      },
    })) as CallToolResult;
    expect(openRes.isError).toBeFalsy();
    expect(calls.at(-1)).toMatchObject({
      action: 'open_and_prompt',
      targetName: 'Demo Workspace Project',
      region: 'sidebar',
      prompt: 'Plan Milestone 1',
      includeScreenshot: false,
    });

    // Compound find_and_act
    const findActRes = (await client.callTool({
      name: 'agy_gui_find_and_act',
      arguments: {
        name: 'Accept',
        control_type: 'Button',
        action: 'click',
        max_scrolls: 4,
      },
    })) as CallToolResult;
    expect(findActRes.isError).toBeFalsy();
    expect(calls.at(-1)).toMatchObject({
      action: 'find_and_act',
      name: 'Accept',
      controlType: 'Button',
      uiAction: 'click',
      maxScrolls: 4,
      includeScreenshot: false,
    });

    // Multi-app targeting + deeper UIA depth + full desktop screenshot
    const multiAppInspect = (await client.callTool({
      name: 'agy_gui_inspect_ui',
      arguments: {
        process_name: 'SLDWORKS',
        region: 'ribbon',
        control_type: 'Button',
        max_depth: 35,
      },
    })) as CallToolResult;
    expect(multiAppInspect.isError).toBeFalsy();
    expect(calls.at(-1)).toMatchObject({
      action: 'inspect_ui',
      processName: 'SLDWORKS',
      region: 'ribbon',
      controlType: 'Button',
      maxDepth: 35,
    });

    const desktopShot = (await client.callTool({
      name: 'agy_gui_screenshot',
      arguments: { desktop: true, max_width: 1920 },
    })) as CallToolResult;
    expect(desktopShot.isError).toBeFalsy();
    expect(calls.at(-1)).toMatchObject({
      action: 'screenshot',
      desktop: true,
      maxWidth: 1920,
    });

    // Compound batch sequence
    const batchRes = (await client.callTool({
      name: 'agy_gui_batch',
      arguments: {
        process_name: 'Antigravity',
        steps: [
          { type: 'find_and_act', name: 'New Chat', action: 'click', x: 100, y: 200 },
          { type: 'send_prompt', text: 'Run checks', submit: true },
        ],
      },
    })) as CallToolResult;
    expect(batchRes.isError).toBeFalsy();
    expect(calls.at(-1)).toMatchObject({
      action: 'batch',
      processName: 'Antigravity',
      includeScreenshot: false,
      steps: [
        { type: 'find_and_act', name: 'New Chat', action: 'click', scrollX: 100, scrollY: 200 },
        { type: 'send_prompt', text: 'Run checks', submit: true },
      ],
    });
  });

  it('auto-routes open_and_prompt and read_chat through CDP when available without touching UIA helper', async () => {
    let uiaCalls = 0;
    const mockCdp: CdpClientApi = {
      async getStatus() {
        return {
          cdpAvailable: true,
          cdpEndpoint: 'http://127.0.0.1:9222',
          port: 9222,
          targetsCount: 1,
          targets: [],
          launchHint: '',
        };
      },
      async listTargets() {
        return { endpoint: 'http://127.0.0.1:9222', targets: [] };
      },
      async navigate({ url }) {
        return {
          backendUsed: 'cdp',
          target: { id: '1', title: 'Antigravity', type: 'page', url },
          navigatedUrl: url,
          durationMs: 4,
        };
      },
      async inspectDom() {
        return {
          backendUsed: 'cdp',
          target: { id: '1', title: 'Antigravity', type: 'page', url: 'vscode-file://wb' },
          compact: true,
          region: 'sidebar',
          scannedCount: 20,
          matchedCount: 1,
          truncated: false,
          elements: [{ tag: 'button', name: 'Accept', x: 10, y: 20, w: 50, h: 24 }],
          durationMs: 3,
        };
      },
      async readChat() {
        return {
          backendUsed: 'cdp',
          target: { id: '1', title: 'Antigravity', type: 'page', url: 'vscode-file://wb' },
          isBusy: false,
          actionButtons: [{ name: 'Run', x: 700, y: 800 }],
          messagesCount: 1,
          messages: ['Done reading milestones'],
          durationMs: 3,
        };
      },
      async clickDom() {
        return {
          backendUsed: 'cdp',
          target: { id: '1', title: 'Antigravity', type: 'page', url: 'vscode-file://wb' },
          matchedElement: { tag: 'button', name: 'Run', x: 700, y: 800, w: 60, h: 28 },
          methodUsed: 'cdp_mouse_click',
          durationMs: 5,
        };
      },
      async sendPrompt({ prompt }) {
        return {
          backendUsed: 'cdp',
          target: { id: '1', title: 'Antigravity', type: 'page', url: 'vscode-file://wb' },
          locatedVia: 'cdp_dom:textarea',
          submitted: true,
          promptLength: prompt.length,
          isBusy: true,
          latestMessages: [prompt],
          durationMs: 6,
        };
      },
      async openAndPrompt({ url, prompt }) {
        return {
          backendUsed: 'cdp',
          openedVia: url ? 'url' : 'dom_click',
          navigatedUrl: url,
          target: { id: '1', title: 'Antigravity', type: 'page', url: url ?? 'vscode-file://wb' },
          locatedVia: 'cdp_dom:textarea',
          submitted: true,
          promptLength: prompt.length,
          durationMs: 7,
        };
      },
    };

    const client = await setupGuiClient(async () => {
      uiaCalls++;
      return { ok: true };
    }, mockCdp);

    const cdpOpen = (await client.callTool({
      name: 'agy_gui_open_and_prompt',
      arguments: { url: 'vscode-file://workbench/chat/42', prompt: 'Go fast' },
    })) as CallToolResult;
    expect(cdpOpen.isError).toBeFalsy();
    expect((cdpOpen.structuredContent as Record<string, unknown>)?.backendUsed).toBe('cdp');
    expect((cdpOpen.structuredContent as Record<string, unknown>)?.openedVia).toBe('url');
    expect(uiaCalls).toBe(0);

    const chatRead = (await client.callTool({
      name: 'agy_gui_cdp',
      arguments: { action: 'read_chat', max_messages: 4 },
    })) as CallToolResult;
    expect(chatRead.isError).toBeFalsy();
    expect((chatRead.structuredContent as Record<string, unknown>)?.messages).toEqual([
      'Done reading milestones',
    ]);
  });

  it('validates invalid single and batch arguments cleanly without calling the native helper', async () => {
    let called = false;
    const client = await setupGuiClient(async () => {
      called = true;
      return { ok: true };
    });

    const missingUiSelector = (await client.callTool({
      name: 'agy_gui_ui_action',
      arguments: { action: 'invoke' },
    })) as CallToolResult;
    expect(missingUiSelector.isError).toBe(true);

    const missingFindSelector = (await client.callTool({
      name: 'agy_gui_find_and_act',
      arguments: { action: 'click' },
    })) as CallToolResult;
    expect(missingFindSelector.isError).toBe(true);

    const badBatchMouse = (await client.callTool({
      name: 'agy_gui_batch',
      arguments: {
        steps: [{ type: 'mouse', action: 'click' }],
      },
    })) as CallToolResult;
    expect(badBatchMouse.isError).toBe(true);

    const badOpenPrompt = (await client.callTool({
      name: 'agy_gui_open_and_prompt',
      arguments: { prompt: 'Missing target' },
    })) as CallToolResult;
    expect(badOpenPrompt.isError).toBe(true);

    const negativeDisplay = (await client.callTool({
      name: 'agy_gui_screenshot',
      arguments: { display: -1 },
    })) as CallToolResult;
    expect(negativeDisplay.isError).toBe(true);

    const invertedRegionX = (await client.callTool({
      name: 'agy_gui_screenshot',
      arguments: { region: { left: 500, top: 100, right: 500, bottom: 400 } },
    })) as CallToolResult;
    expect(invertedRegionX.isError).toBe(true);

    const invertedRegionY = (await client.callTool({
      name: 'agy_gui_screenshot',
      arguments: { region: { left: -1920, top: 600, right: -1000, bottom: 200 } },
    })) as CallToolResult;
    expect(invertedRegionY.isError).toBe(true);

    expect(called).toBe(false);
  });

  it('forwards display and region parameters and emits coordinateMapping metadata for negative-origin captures', async () => {
    const calls: Array<Record<string, unknown>> = [];
    const client = await setupGuiClient(async (payload) => {
      calls.push(payload);
      if (payload.display === 1) {
        return {
          ok: true,
          imageBase64: 'bW9uaXRvci0xLWpwZWc=',
          mimeType: 'image/jpeg',
          byteLength: 14,
          originX: -1920,
          originY: 0,
          sourceWidth: 1920,
          sourceHeight: 1080,
          capturedWidth: 1440,
          capturedHeight: 810,
          scaleX: 1920 / 1440,
          scaleY: 1080 / 810,
          window: {
            hwnd: 0,
            title: 'Display 1 (\\\\.\\DISPLAY2)',
            isDesktop: true,
            monitorDevice: '\\\\.\\DISPLAY2',
            bounds: { left: -1920, top: 0, width: 1920, height: 1080 },
          },
        };
      }
      return {
        ok: true,
        imageBase64: 'cmVnaW9uLWpwZWc=',
        mimeType: 'image/png',
        byteLength: 11,
        capturedWidth: 400,
        capturedHeight: 300,
        scaleX: 1,
        scaleY: 1,
        window: {
          hwnd: 0,
          title: 'Windows Virtual Desktop',
          isDesktop: true,
          bounds: { left: 100, top: 200, width: 400, height: 300 },
        },
      };
    });

    const displayRes = (await client.callTool({
      name: 'agy_gui_screenshot',
      arguments: { display: 1, max_width: 1440 },
    })) as CallToolResult;
    expect(displayRes.isError).toBeFalsy();
    expect(calls.at(-1)).toMatchObject({
      action: 'screenshot',
      display: 1,
      maxWidth: 1440,
    });
    const displayStructured = displayRes.structuredContent as Record<string, unknown>;
    expect(displayStructured.coordinateMapping).toEqual({
      originX: -1920,
      originY: 0,
      scaleX: 1920 / 1440,
      scaleY: 1080 / 810,
      hasNegativeOrigin: true,
      formula: 'screenX = originX + imageX * scaleX, screenY = originY + imageY * scaleY',
    });

    const regionRes = (await client.callTool({
      name: 'agy_gui_screenshot',
      arguments: {
        region: { left: 100, top: 200, right: 500, bottom: 500 },
        format: 'png',
      },
    })) as CallToolResult;
    expect(regionRes.isError).toBeFalsy();
    expect(calls.at(-1)).toMatchObject({
      action: 'screenshot',
      region: { left: 100, top: 200, right: 500, bottom: 500 },
      format: 'png',
    });
    const regionStructured = regionRes.structuredContent as Record<string, unknown>;
    expect(regionStructured.coordinateMapping).toEqual({
      originX: 100,
      originY: 200,
      scaleX: 1,
      scaleY: 1,
      hasNegativeOrigin: false,
      formula: 'screenX = originX + imageX * scaleX, screenY = originY + imageY * scaleY',
    });

    const displayAndRegionRes = (await client.callTool({
      name: 'agy_gui_screenshot',
      arguments: {
        display: 1,
        region: { left: -1920, top: 0, right: -960, bottom: 540 },
      },
    })) as CallToolResult;
    expect(displayAndRegionRes.isError).toBeFalsy();
    expect(calls.at(-1)).toMatchObject({
      action: 'screenshot',
      display: 1,
      region: { left: -1920, top: 0, right: -960, bottom: 540 },
    });
  });

  it('executes compiled native agy-gui-helper.exe list_windows on Windows', async () => {
    if (process.platform !== 'win32') {
      return;
    }
    const result = await execNativeGuiHelper({ action: 'list_windows' });
    expect(result.ok).toBe(true);
    expect(Array.isArray(result.windows)).toBe(true);
    expect(Array.isArray(result.screens)).toBe(true);
    expect(result.virtualScreen).toBeTruthy();
  });
});
