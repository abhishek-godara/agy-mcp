import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { ZodError } from 'zod';
import { maskSensitiveString } from '../utils/logger.js';

export function jsonResult(data: Record<string, unknown>): CallToolResult {
  return {
    content: [{ type: 'text', text: JSON.stringify(data, null, 2) }],
    structuredContent: data,
  };
}

export type DesktopControlErrorCode =
  | 'USER_CONTROL'
  | 'CONTROL_DENIED'
  | 'ELEMENT_NOT_FOUND'
  | (string & {});

export interface StructuredErrorDetails {
  code: DesktopControlErrorCode;
  retryAfterMs?: number;
  idleMs?: number;
  stepIndex?: number;
  completedSteps?: number;
}

export class StructuredToolError extends Error {
  readonly code: DesktopControlErrorCode;
  readonly retryAfterMs?: number;
  readonly idleMs?: number;
  readonly stepIndex?: number;
  readonly completedSteps?: number;

  constructor(message: string, details: StructuredErrorDetails) {
    super(message);
    this.name = 'StructuredToolError';
    this.code = details.code;
    if (details.retryAfterMs !== undefined) {
      this.retryAfterMs = details.retryAfterMs;
    }
    if (details.idleMs !== undefined) {
      this.idleMs = details.idleMs;
    }
    if (details.stepIndex !== undefined) {
      this.stepIndex = details.stepIndex;
    }
    if (details.completedSteps !== undefined) {
      this.completedSteps = details.completedSteps;
    }
  }
}

export function extractStructuredErrorDetails(err: unknown): StructuredErrorDetails | undefined {
  if (err instanceof StructuredToolError) {
    return {
      code: err.code,
      ...(err.retryAfterMs !== undefined ? { retryAfterMs: err.retryAfterMs } : {}),
      ...(err.idleMs !== undefined ? { idleMs: err.idleMs } : {}),
      ...(err.stepIndex !== undefined ? { stepIndex: err.stepIndex } : {}),
      ...(err.completedSteps !== undefined ? { completedSteps: err.completedSteps } : {}),
    };
  }
  if (!err || typeof err !== 'object') {
    return undefined;
  }
  const obj = err as Record<string, unknown>;
  if (typeof obj.code !== 'string' || obj.code.trim().length === 0) {
    return undefined;
  }
  const code = obj.code.trim();
  if (code !== 'USER_CONTROL' && code !== 'CONTROL_DENIED' && code !== 'ELEMENT_NOT_FOUND') {
    return undefined;
  }
  return {
    code,
    ...(typeof obj.retryAfterMs === 'number' && Number.isFinite(obj.retryAfterMs)
      ? { retryAfterMs: obj.retryAfterMs }
      : {}),
    ...(typeof obj.idleMs === 'number' && Number.isFinite(obj.idleMs)
      ? { idleMs: obj.idleMs }
      : {}),
    ...(typeof obj.stepIndex === 'number' && Number.isFinite(obj.stepIndex)
      ? { stepIndex: obj.stepIndex }
      : {}),
    ...(typeof obj.completedSteps === 'number' && Number.isFinite(obj.completedSteps)
      ? { completedSteps: obj.completedSteps }
      : {}),
  };
}

export function errorResult(err: unknown): CallToolResult {
  const rawMessage =
    err instanceof ZodError
      ? `Validation error: ${err.issues
          .map((issue) => `${issue.path.join('.') || 'input'}: ${issue.message}`)
          .join('; ')}`
      : err instanceof Error
        ? err.message
        : String(err);
  const safeMessage = maskSensitiveString(rawMessage);
  const details = extractStructuredErrorDetails(err);
  if (details) {
    const structured: Record<string, unknown> = {
      code: details.code,
      error: safeMessage,
      ...(details.retryAfterMs !== undefined ? { retryAfterMs: details.retryAfterMs } : {}),
      ...(details.idleMs !== undefined ? { idleMs: details.idleMs } : {}),
      ...(details.stepIndex !== undefined ? { stepIndex: details.stepIndex } : {}),
      ...(details.completedSteps !== undefined ? { completedSteps: details.completedSteps } : {}),
    };
    return {
      content: [{ type: 'text', text: JSON.stringify(structured, null, 2) }],
      structuredContent: structured,
      isError: true,
    };
  }
  return {
    content: [{ type: 'text', text: safeMessage }],
    isError: true,
  };
}

export function cleanHelperRecord(
  record: Record<string, unknown>,
  omitKeys: readonly string[] = ['ok']
): Record<string, unknown> {
  const omit = new Set(omitKeys);
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(record)) {
    if (!omit.has(key)) {
      out[key] = value;
    }
  }
  return out;
}

export function buildScreenshotToolResult(
  screenshotData: Record<string, unknown>,
  extraMetadata?: Record<string, unknown>
): CallToolResult {
  const imageBase64 =
    typeof screenshotData.imageBase64 === 'string' ? screenshotData.imageBase64 : '';
  const mimeType =
    typeof screenshotData.mimeType === 'string' ? screenshotData.mimeType : 'image/jpeg';

  const metadata: Record<string, unknown> = {
    ...(extraMetadata ?? {}),
  };
  for (const [key, value] of Object.entries(screenshotData)) {
    if (key !== 'imageBase64' && key !== 'ok') {
      metadata[key] = value;
    }
  }

  const content: CallToolResult['content'] = [];
  if (imageBase64.length > 0) {
    content.push({
      type: 'image',
      data: imageBase64,
      mimeType,
    });
  }
  content.push({
    type: 'text',
    text: JSON.stringify(metadata, null, 2),
  });

  return {
    content,
    structuredContent: metadata,
  };
}

export function formatActionOrScreenshotResult(
  record: Record<string, unknown>,
  extraMetadata?: Record<string, unknown>
): CallToolResult {
  const cleaned = cleanHelperRecord(record, ['ok', 'screenshot']);
  const rawScreenshot = record.screenshot;
  if (rawScreenshot && typeof rawScreenshot === 'object' && !Array.isArray(rawScreenshot)) {
    return buildScreenshotToolResult(rawScreenshot as Record<string, unknown>, {
      ...cleaned,
      ...(extraMetadata ?? {}),
    });
  }
  return jsonResult({
    ...cleaned,
    ...(extraMetadata ?? {}),
  });
}
