import fsPromises from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  appendAuditEntry,
  appendExchangeEntry,
  readAuditTail,
  readExchangeTail,
} from '../src/security/audit-log.js';

const tempDirs: string[] = [];

async function makeTempAuditDir(): Promise<string> {
  const dir = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'agy-audit-log-test-'));
  tempDirs.push(dir);
  return dir;
}

async function readSingleJsonlEntry(filePath: string): Promise<Record<string, unknown>> {
  const raw = await fsPromises.readFile(filePath, 'utf8');
  const lines = raw.trim().split(/\r?\n/);
  expect(lines).toHaveLength(1);
  return JSON.parse(lines[0]!) as Record<string, unknown>;
}

afterEach(async () => {
  vi.restoreAllMocks();
  vi.useRealTimers();
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    await fsPromises.rm(dir, { recursive: true, force: true });
  }
});

describe('audit-log helpers', () => {
  it('redacts all nine shared fields in appendAuditEntry while preserving scalar and falsy values', async () => {
    const dir = await makeTempAuditDir();
    const secretToken = 'ghp_1234567890abcdefghij123456';
    const bearer = 'Bearer super-secret-token-value';
    const timestamp = '2026-03-15T10:20:30.000Z';

    const filePath = await appendAuditEntry(dir, {
      timestamp,
      tool: 'win_fs_write',
      category: 'fs',
      action: `write token=${secretToken}`,
      target: `https://example.com?access_token=abc12345`,
      confirm: false,
      status: 'ok',
      durationMs: 12,
      clientId: `client-${bearer}`,
      clientLabel: `label-${secretToken}`,
      clientRole: 'restricted',
      account: `acct password=mysecretpass`,
      authEmail: `user@example.com?api_key=mysecretapikey`,
      sessionId: `sess-${secretToken}`,
      pid: 0,
      hwnd: 0,
      workingDir: `/work/dir?secret=topsecretvalue`,
      summary: { access_token: 'raw-secret', safe: 'ok' },
      requestDetails: { password: 'hidden' },
      responseSummary: { api_key: 'hidden-key' },
      error: `failed with ${bearer}`,
    });

    expect(path.basename(filePath)).toBe('audit-2026-03-15.jsonl');
    const parsed = await readSingleJsonlEntry(filePath);

    expect(parsed.timestamp).toBe(timestamp);
    expect(parsed.clientId).toBe('client-Bearer [REDACTED]');
    expect(parsed.clientLabel).toBe('label-[REDACTED_TOKEN]');
    expect(parsed.clientRole).toBe('restricted');
    expect(parsed.account).toBe('acct password=[REDACTED]');
    expect(parsed.authEmail).toBe('user@example.com?api_key=[REDACTED]');
    expect(parsed.sessionId).toBe('sess-[REDACTED_TOKEN]');
    expect(parsed.pid).toBe(0);
    expect(parsed.hwnd).toBe(0);
    expect(parsed.workingDir).toBe('/work/dir?secret=[REDACTED]');
    expect(parsed.confirm).toBe(false);
    expect(parsed.action).toBe('write token=[REDACTED_TOKEN]');
    expect(parsed.target).toBe('https://example.com?access_token=[REDACTED]');
    expect(parsed.summary).toEqual({ access_token: '[REDACTED]', safe: 'ok' });
    expect(parsed.requestDetails).toEqual({ password: '[REDACTED]' });
    expect(parsed.responseSummary).toEqual({ api_key: '[REDACTED]' });
    expect(parsed.error).toBe('failed with Bearer [REDACTED]');

    const tail = await readAuditTail(dir, 10);
    expect(tail.entries).toHaveLength(1);
    expect(tail.entries[0]?.pid).toBe(0);
    expect(tail.entries[0]?.hwnd).toBe(0);
  });

  it('redacts all nine shared fields and preserves childPids in appendExchangeEntry', async () => {
    const dir = await makeTempAuditDir();
    const secretToken = 'ghp_1234567890abcdefghij123456';
    const bearer = 'Bearer another-secret-token';
    const timestamp = '2026-04-20T23:59:59.000Z';

    const filePath = await appendExchangeEntry(dir, {
      timestamp,
      direction: 'gemini_to_cli',
      status: 'ok',
      clientId: `client-${secretToken}`,
      clientLabel: `label-${bearer}`,
      clientRole: 'admin',
      account: `acct?token=secret123`,
      authEmail: `admin@example.com ${bearer}`,
      sessionId: `sess password=topsecret`,
      pid: 0,
      childPids: [101, 202],
      hwnd: 0,
      workingDir: `/repo/${secretToken}`,
      tool: `cli-${bearer}`,
      action: `send-${secretToken}`,
      message: `hello ${bearer}`,
      keys: [`k1 ${secretToken}`, 'ENTER'],
      outcome: `done ${bearer}`,
      error: `err ${secretToken}`,
      metadata: { client_secret: 'shh', count: 2 },
    });

    expect(path.basename(filePath)).toBe('exchanges-2026-04-20.jsonl');
    const parsed = await readSingleJsonlEntry(filePath);

    expect(parsed.timestamp).toBe(timestamp);
    expect(parsed.clientId).toBe('client-[REDACTED_TOKEN]');
    expect(parsed.clientLabel).toBe('label-Bearer [REDACTED]');
    expect(parsed.clientRole).toBe('admin');
    expect(parsed.account).toBe('acct?token=[REDACTED]');
    expect(parsed.authEmail).toBe('admin@example.com Bearer [REDACTED]');
    expect(parsed.sessionId).toBe('sess password=[REDACTED]');
    expect(parsed.pid).toBe(0);
    expect(parsed.childPids).toEqual([101, 202]);
    expect(parsed.hwnd).toBe(0);
    expect(parsed.workingDir).toBe('/repo/[REDACTED_TOKEN]');
    expect(parsed.tool).toBe('cli-Bearer [REDACTED]');
    expect(parsed.action).toBe('send-[REDACTED_TOKEN]');
    expect(parsed.message).toBe('hello Bearer [REDACTED]');
    expect(parsed.keys).toEqual(['k1 [REDACTED_TOKEN]', 'ENTER']);
    expect(parsed.outcome).toBe('done Bearer [REDACTED]');
    expect(parsed.error).toBe('err [REDACTED_TOKEN]');
    expect(parsed.metadata).toEqual({ client_secret: '[REDACTED]', count: 2 });

    const tail = await readExchangeTail(dir, 10);
    expect(tail.entries).toHaveLength(1);
    expect(tail.entries[0]?.childPids).toEqual([101, 202]);
  });

  it('omits undefined optional keys while preserving empty strings in both entry types', async () => {
    const dir = await makeTempAuditDir();

    const auditFile = await appendAuditEntry(dir, {
      timestamp: '2026-05-01T00:00:00.000Z',
      tool: 'health_check',
      category: 'health',
      status: 'ok',
      durationMs: 1,
      clientId: '',
      clientLabel: undefined,
      clientRole: undefined,
      account: undefined,
      authEmail: undefined,
      sessionId: undefined,
      pid: undefined,
      hwnd: undefined,
      workingDir: '',
    });

    const auditParsed = await readSingleJsonlEntry(auditFile);
    expect(auditParsed.clientId).toBe('');
    expect(auditParsed.workingDir).toBe('');
    for (const omittedKey of [
      'clientLabel',
      'clientRole',
      'account',
      'authEmail',
      'sessionId',
      'pid',
      'hwnd',
      'action',
      'target',
      'confirm',
      'summary',
      'requestDetails',
      'responseSummary',
      'error',
    ]) {
      expect(Object.prototype.hasOwnProperty.call(auditParsed, omittedKey)).toBe(false);
    }

    const exchangeFile = await appendExchangeEntry(dir, {
      timestamp: '2026-05-01T00:00:00.000Z',
      direction: 'cli_lifecycle',
      status: 'ok',
      clientId: '',
      clientLabel: undefined,
      clientRole: undefined,
      account: undefined,
      authEmail: undefined,
      sessionId: undefined,
      pid: undefined,
      childPids: undefined,
      hwnd: undefined,
      workingDir: undefined,
    });

    const exchangeParsed = await readSingleJsonlEntry(exchangeFile);
    expect(exchangeParsed.clientId).toBe('');
    for (const omittedKey of [
      'clientLabel',
      'clientRole',
      'account',
      'authEmail',
      'sessionId',
      'pid',
      'childPids',
      'hwnd',
      'workingDir',
      'tool',
      'action',
      'message',
      'keys',
      'outcome',
      'error',
      'metadata',
    ]) {
      expect(Object.prototype.hasOwnProperty.call(exchangeParsed, omittedKey)).toBe(false);
    }
  });

  it('defaults timestamp when omitted and routes daily files by UTC date', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-06-07T08:09:10.000Z'));

    const baseDir = await makeTempAuditDir();
    const nestedDir = path.join(baseDir, 'nested', 'logs');

    const auditPath = await appendAuditEntry(nestedDir, {
      tool: 'win_safety_control',
      category: 'safety',
      status: 'ok',
      durationMs: 5,
    });
    const exchangePath = await appendExchangeEntry(nestedDir, {
      direction: 'access_control',
      status: 'blocked',
    });

    expect(auditPath).toBe(path.join(nestedDir, 'audit-2026-06-07.jsonl'));
    expect(exchangePath).toBe(path.join(nestedDir, 'exchanges-2026-06-07.jsonl'));

    const auditEntry = await readSingleJsonlEntry(auditPath);
    const exchangeEntry = await readSingleJsonlEntry(exchangePath);
    expect(auditEntry.timestamp).toBe('2026-06-07T08:09:10.000Z');
    expect(exchangeEntry.timestamp).toBe('2026-06-07T08:09:10.000Z');

    // Explicit timestamp routes to its own UTC date file instead of current system time
    const explicitAuditPath = await appendAuditEntry(nestedDir, {
      timestamp: '2025-12-31T23:30:00.000Z',
      tool: 'win_safety_control',
      category: 'safety',
      status: 'ok',
      durationMs: 3,
    });
    const explicitExchangePath = await appendExchangeEntry(nestedDir, {
      timestamp: '2025-12-31T23:30:00.000Z',
      direction: 'tool_blocked',
      status: 'blocked',
    });

    expect(explicitAuditPath).toBe(path.join(nestedDir, 'audit-2025-12-31.jsonl'));
    expect(explicitExchangePath).toBe(path.join(nestedDir, 'exchanges-2025-12-31.jsonl'));
  });

  it('propagates fsPromises.mkdir and fsPromises.appendFile errors unchanged', async () => {
    const dir = await makeTempAuditDir();

    const mkdirError = Object.assign(new Error('mkdir EACCES'), { code: 'EACCES' });
    const mkdirSpy = vi.spyOn(fsPromises, 'mkdir').mockRejectedValue(mkdirError);

    await expect(
      appendAuditEntry(dir, {
        tool: 'win_fs_write',
        category: 'fs',
        status: 'ok',
        durationMs: 1,
      })
    ).rejects.toBe(mkdirError);

    await expect(
      appendExchangeEntry(dir, {
        direction: 'gemini_to_cli',
        status: 'ok',
      })
    ).rejects.toBe(mkdirError);

    mkdirSpy.mockRestore();

    const appendError = Object.assign(new Error('append ENOSPC'), { code: 'ENOSPC' });
    vi.spyOn(fsPromises, 'appendFile').mockRejectedValue(appendError);

    await expect(
      appendAuditEntry(dir, {
        tool: 'win_fs_write',
        category: 'fs',
        status: 'ok',
        durationMs: 1,
      })
    ).rejects.toBe(appendError);

    await expect(
      appendExchangeEntry(dir, {
        direction: 'gemini_to_cli',
        status: 'ok',
      })
    ).rejects.toBe(appendError);
  });
});
