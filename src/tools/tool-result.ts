import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { ZodError } from 'zod';
import { maskSensitiveString } from '../utils/logger.js';

export function jsonResult(
  data: Record<string, unknown>,
  opts?: { isError?: boolean }
): CallToolResult {
  return {
    content: [{ type: 'text', text: JSON.stringify(data, null, 2) }],
    structuredContent: data,
    ...(opts?.isError ? { isError: true } : {}),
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
  extraMetadata?: Record<string, unknown>,
  opts?: { isError?: boolean }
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
    ...(opts?.isError ? { isError: true } : {}),
  };
}

export function formatActionOrScreenshotResult(
  record: Record<string, unknown>,
  extraMetadata?: Record<string, unknown>,
  opts?: { isError?: boolean }
): CallToolResult {
  const cleaned = cleanHelperRecord(record, ['ok', 'screenshot']);
  const rawScreenshot = record.screenshot;
  if (rawScreenshot && typeof rawScreenshot === 'object' && !Array.isArray(rawScreenshot)) {
    return buildScreenshotToolResult(
      rawScreenshot as Record<string, unknown>,
      {
        ...cleaned,
        ...(extraMetadata ?? {}),
      },
      opts
    );
  }
  return jsonResult(
    {
      ...cleaned,
      ...(extraMetadata ?? {}),
    },
    opts
  );
}
