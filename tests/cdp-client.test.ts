import crypto from 'node:crypto';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import { createCdpClient } from '../src/tools/cdp-client.js';

function decodeWsFrames(buffer: Buffer): { frames: string[]; rest: Buffer } {
  const frames: string[] = [];
  let offset = 0;

  while (offset + 2 <= buffer.length) {
    const b1 = buffer[offset + 1]!;
    const masked = (b1 & 0x80) !== 0;
    let payloadLen = b1 & 0x7f;
    let cursor = offset + 2;

    if (payloadLen === 126) {
      if (cursor + 2 > buffer.length) break;
      payloadLen = buffer.readUInt16BE(cursor);
      cursor += 2;
    } else if (payloadLen === 127) {
      if (cursor + 8 > buffer.length) break;
      payloadLen = Number(buffer.readBigUInt64BE(cursor));
      cursor += 8;
    }

    const maskOffset = cursor;
    if (masked) {
      if (cursor + 4 > buffer.length) break;
      cursor += 4;
    }
    if (cursor + payloadLen > buffer.length) break;

    const payload = Buffer.alloc(payloadLen);
    for (let i = 0; i < payloadLen; i++) {
      const byte = buffer[cursor + i]!;
      payload[i] = masked ? byte ^ buffer[maskOffset + (i % 4)]! : byte;
    }

    const opcode = buffer[offset]! & 0x0f;
    if (opcode === 0x01) {
      frames.push(payload.toString('utf8'));
    }
    offset = cursor + payloadLen;
  }

  return { frames, rest: buffer.subarray(offset) };
}

function encodeWsTextFrame(text: string): Buffer {
  const data = Buffer.from(text, 'utf8');
  if (data.length < 126) {
    return Buffer.concat([Buffer.from([0x81, data.length]), data]);
  }
  const header = Buffer.alloc(4);
  header[0] = 0x81;
  header[1] = 126;
  header.writeUInt16BE(data.length, 2);
  return Buffer.concat([header, data]);
}

describe('Antigravity CDP Client (Node 24 Fetch + WebSocket)', () => {
  const servers: Array<{ srv: http.Server; closeAll: () => void }> = [];

  afterEach(async () => {
    while (servers.length > 0) {
      const entry = servers.pop()!;
      entry.closeAll();
      await new Promise<void>((resolve) => entry.srv.close(() => resolve()));
    }
  });

  async function startMockCdpServer() {
    const rpcCalls: Array<{ method: string; params: Record<string, unknown> }> = [];
    const openSockets = new Set<import('node:stream').Duplex>();
    let port = 0;

    const srv = http.createServer((req, res) => {
      if (req.url === '/json/version') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ Browser: 'Chrome/134.0.0.0 Electron/35.0.0' }));
        return;
      }
      if (req.url === '/json/list') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify([
            {
              id: 'devtools-skip',
              title: 'DevTools',
              type: 'page',
              url: 'devtools://devtools/bundled/inspector.html',
              webSocketDebuggerUrl: `ws://127.0.0.1:${port}/devtools/page/devtools-skip`,
            },
            {
              id: 'workbench-1',
              title: 'Demo Workspace Project - Antigravity',
              type: 'page',
              url: 'vscode-file://vscode-app/workbench.html',
              webSocketDebuggerUrl: `ws://127.0.0.1:${port}/devtools/page/workbench-1`,
            },
          ])
        );
        return;
      }
      res.writeHead(404);
      res.end();
    });

    srv.on('upgrade', (req, socket) => {
      openSockets.add(socket);
      socket.once('close', () => openSockets.delete(socket));
      const key = req.headers['sec-websocket-key'];
      if (!key || Array.isArray(key)) {
        socket.destroy();
        return;
      }
      const accept = crypto
        .createHash('sha1')
        .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
        .digest('base64');
      socket.write(
        [
          'HTTP/1.1 101 Switching Protocols',
          'Upgrade: websocket',
          'Connection: Upgrade',
          `Sec-WebSocket-Accept: ${accept}`,
          '\r\n',
        ].join('\r\n')
      );

      let pendingBuf = Buffer.alloc(0);
      socket.on('data', (chunk: Buffer) => {
        pendingBuf = Buffer.concat([pendingBuf, chunk]);
        const { frames, rest } = decodeWsFrames(pendingBuf);
        pendingBuf = rest;

        for (const frame of frames) {
          const msg = JSON.parse(frame) as {
            id: number;
            method: string;
            params?: Record<string, unknown>;
          };
          rpcCalls.push({ method: msg.method, params: msg.params ?? {} });

          let result: Record<string, unknown> = {};
          if (msg.method === 'Page.navigate') {
            result = { frameId: 'main-frame-1' };
          } else if (msg.method === 'Runtime.evaluate') {
            const expr = String(msg.params?.expression ?? '');
            if (expr.includes('actionButtons') && expr.includes('messagesCount')) {
              result = {
                result: {
                  value: {
                    isBusy: false,
                    actionButtons: [{ name: 'Accept', x: 820, y: 900 }],
                    messagesCount: 2,
                    messages: ['Milestone 1 is ready.', 'Should I scaffold the files?'],
                  },
                },
              };
            } else if (expr.includes('hasExistingValue')) {
              result = {
                result: {
                  value: {
                    found: true,
                    locatedVia: 'cdp_dom:textarea:ask anything',
                    x: 900,
                    y: 940,
                    hasExistingValue: false,
                  },
                },
              };
            } else if (expr.includes('prepareOnly')) {
              result = {
                result: {
                  value: {
                    found: true,
                    totalMatches: 1,
                    element: {
                      tag: 'div',
                      role: 'treeitem',
                      name: 'Demo Workspace Project',
                      x: 120,
                      y: 260,
                      w: 180,
                      h: 24,
                    },
                  },
                },
              };
            } else {
              result = {
                result: {
                  value: {
                    scannedCount: 48,
                    matchedCount: 1,
                    truncated: false,
                    elements: [
                      {
                        tag: 'button',
                        role: 'button',
                        name: 'Demo Workspace Project',
                        x: 120,
                        y: 260,
                        w: 180,
                        h: 24,
                      },
                    ],
                  },
                },
              };
            }
          }

          socket.write(encodeWsTextFrame(JSON.stringify({ id: msg.id, result })));
        }
      });
    });

    await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', () => resolve()));
    port = (srv.address() as AddressInfo).port;
    servers.push({
      srv,
      closeAll: () => {
        for (const s of openSockets) {
          try {
            s.destroy();
          } catch {
            // ignore
          }
        }
        openSockets.clear();
        srv.closeAllConnections?.();
      },
    });
    return { port, rpcCalls };
  }

  it('connects over real HTTP + WebSocket to inspect compact DOM, read chat, navigate, click, and submit prompt', async () => {
    const { port, rpcCalls } = await startMockCdpServer();
    const client = createCdpClient({ host: '127.0.0.1', port });

    const status = await client.getStatus();
    expect(status.cdpAvailable).toBe(true);
    expect(status.targetsCount).toBe(1);
    expect(status.targets[0]?.id).toBe('workbench-1');

    const inspected = await client.inspectDom({ region: 'sidebar', compact: true });
    expect(inspected.backendUsed).toBe('cdp');
    expect(inspected.region).toBe('sidebar');
    expect(inspected.compact).toBe(true);
    expect(inspected.elements[0]?.className).toBeUndefined();

    const chat = await client.readChat({ maxMessages: 5 });
    expect(chat.messages).toEqual(['Milestone 1 is ready.', 'Should I scaffold the files?']);
    expect(chat.actionButtons).toEqual([{ name: 'Accept', x: 820, y: 900 }]);

    const opened = await client.openAndPrompt({
      targetName: 'Demo Workspace Project',
      prompt: 'Start Milestone 1 checks',
      waitMs: 0,
      settleMs: 0,
    });
    expect(opened.backendUsed).toBe('cdp');
    expect(opened.openedVia).toBe('dom_click');
    expect(opened.submitted).toBe(true);
    expect(rpcCalls.some((c) => c.method === 'Input.insertText' && c.params.text === 'Start Milestone 1 checks')).toBe(
      true
    );
    expect(rpcCalls.some((c) => c.method === 'Input.dispatchKeyEvent' && c.params.key === 'Enter')).toBe(
      true
    );

    const nav = await client.navigate({ url: 'vscode-file://vscode-app/workbench.html' });
    expect(nav.frameId).toBe('main-frame-1');
  });

  it('blocks unsafe URL schemes and handles unavailable ports gracefully', async () => {
    const client = createCdpClient({ host: '127.0.0.1', port: 59991 });
    const status = await client.getStatus();
    expect(status.cdpAvailable).toBe(false);
    expect(status.launchHint).toContain('launch-antigravity-cdp.ps1');

    await expect(client.navigate({ url: 'javascript:alert(1)' })).rejects.toThrow(
      'Disallowed URL scheme'
    );
  });

  it('probes multiple Chromium CDP ports in parallel for Chrome, Edge, VS Code, and Antigravity', async () => {
    const s1 = await startMockCdpServer();
    const s2 = await startMockCdpServer();

    const multiClient = createCdpClient({
      host: '127.0.0.1',
      port: s1.port,
      ports: [s1.port, s2.port, 59992],
    });
    const status = await multiClient.getStatus();
    expect(status.cdpAvailable).toBe(true);
    expect(status.activePorts).toEqual([s1.port, s2.port]);
    expect(status.targetsCount).toBe(2);
    expect(status.targets.map((t) => t.port)).toEqual([s1.port, s2.port]);

    const onlySecond = await multiClient.listTargets(s2.port);
    expect(onlySecond.targets).toHaveLength(1);
    expect(onlySecond.targets[0]?.port).toBe(s2.port);
  });
});
