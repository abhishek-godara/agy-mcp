import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { ZodError } from 'zod';
import { maskSensitiveString } from '../utils/logger.js';

export function jsonResult(data: Record<string, unknown>): CallToolResult {
  return {
    content: [{ type: 'text', text: JSON.stringify(data, null, 2) }],
    structuredContent: data,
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

function readFiniteNumber(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isFinite(value) ? value : undefined;
}

function buildCoordinateMapping(
  metadata: Record<string, unknown>
): Record<string, unknown> | undefined {
  const windowObj =
    metadata.window && typeof metadata.window === 'object' && !Array.isArray(metadata.window)
      ? (metadata.window as Record<string, unknown>)
      : undefined;
  const boundsObj =
    windowObj?.bounds && typeof windowObj.bounds === 'object' && !Array.isArray(windowObj.bounds)
      ? (windowObj.bounds as Record<string, unknown>)
      : undefined;

  const originX = readFiniteNumber(metadata.originX) ?? readFiniteNumber(boundsObj?.left);
  const originY = readFiniteNumber(metadata.originY) ?? readFiniteNumber(boundsObj?.top);
  if (originX === undefined || originY === undefined) {
    return undefined;
  }

  const sourceWidth = readFiniteNumber(metadata.sourceWidth) ?? readFiniteNumber(boundsObj?.width);
  const sourceHeight = readFiniteNumber(metadata.sourceHeight) ?? readFiniteNumber(boundsObj?.height);
  const capturedWidth = readFiniteNumber(metadata.capturedWidth);
  const capturedHeight = readFiniteNumber(metadata.capturedHeight);

  const scaleX =
    readFiniteNumber(metadata.scaleX) ??
    (sourceWidth !== undefined && capturedWidth !== undefined && capturedWidth > 0
      ? sourceWidth / capturedWidth
      : 1);
  const scaleY =
    readFiniteNumber(metadata.scaleY) ??
    (sourceHeight !== undefined && capturedHeight !== undefined && capturedHeight > 0
      ? sourceHeight / capturedHeight
      : 1);

  return {
    originX,
    originY,
    scaleX,
    scaleY,
    hasNegativeOrigin: originX < 0 || originY < 0,
    formula: 'screenX = originX + imageX * scaleX, screenY = originY + imageY * scaleY',
  };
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

  const coordinateMapping = buildCoordinateMapping(metadata);
  if (coordinateMapping !== undefined) {
    metadata.coordinateMapping = coordinateMapping;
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
