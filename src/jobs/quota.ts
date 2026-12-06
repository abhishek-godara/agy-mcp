export const QUOTA_EXCEEDED_MESSAGE =
  'Your active Antigravity account hit its quota limit—please switch accounts manually in `agy` on Windows and tell me when to retry.';

export interface QuotaDetectionResult {
  detected: boolean;
  reason?: string;
  source?: 'agy_error' | 'stream_json' | 'stderr' | 'stdout';
  message?: string;
}

const QUOTA_TEXT_PATTERNS: ReadonlyArray<{ label: string; pattern: RegExp }> = [
  { label: 'RESOURCE_EXHAUSTED', pattern: /\bresource[_\s-]*exhausted\b/i },
  { label: 'AI credits balance is too low', pattern: /ai\s+credits\s+balance\s+is\s+too\s+low/i },
  { label: 'spend-cap', pattern: /\bspend[\s_-]?cap\b/i },
  { label: 'prepaid-balance', pattern: /\bprepaid[\s_-]?balance\b/i },
  { label: 'weekly quota', pattern: /\bweekly[\s_-]?quota\b/i },
  { label: 'daily quota', pattern: /\bdaily[\s_-]?quota\b/i },
  { label: 'quota exceeded', pattern: /\bquota[\s_-]?exceeded\b/i },
  { label: 'rate limit', pattern: /\brate[\s_-]?limit(?:ed|ing)?\b/i },
  { label: 'QuotaFailure', pattern: /\bQuotaFailure\b/i },
  { label: '429 Too Many Requests', pattern: /\btoo\s+many\s+requests\b/i },
];

const CONTEXTUAL_429_PATTERN =
  /(?:http(?:\s+status)?|status(?:[_\s-]*code)?|error(?:\s*code)?|code)\s*[:=]?\s*429\b|\b429\s+too\s+many\s+requests\b/i;

const BARE_429_PATTERN = /\b429\b/;

const HTTP_CODE_KEYS = new Set([
  'code',
  'http_code',
  'httpcode',
  'status',
  'status_code',
  'statuscode',
]);

const GRPC_CODE_KEYS = new Set(['grpc_code', 'grpccode']);

/**
 * Parses an `AGY_ERROR: {...}` line emitted by `agy` on API/model failures.
 */
export function parseAgyErrorLine(line: string): Record<string, unknown> | null {
  const trimmed = line.trim();
  const prefix = 'AGY_ERROR:';
  if (!trimmed.startsWith(prefix)) {
    return null;
  }
  const rawJson = trimmed.slice(prefix.length).trim();
  if (!rawJson.startsWith('{')) {
    return null;
  }
  try {
    const parsed: unknown = JSON.parse(rawJson);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Checks a single text line or string for Antigravity quota/rate-limit signals.
 */
export function detectQuotaInText(
  text: string,
  options?: { allowBare429?: boolean }
): string | null {
  if (!text) {
    return null;
  }
  for (const { label, pattern } of QUOTA_TEXT_PATTERNS) {
    if (pattern.test(text)) {
      return label;
    }
  }
  if (CONTEXTUAL_429_PATTERN.test(text)) {
    return '429';
  }
  if ((options?.allowBare429 ?? true) && BARE_429_PATTERN.test(text)) {
    return '429';
  }
  return null;
}

/**
 * Recursively inspects structured JSON payloads (`AGY_ERROR` or `stream-json` error events)
 * for numeric status codes (HTTP 429, gRPC 8) or quota-related strings.
 */
export function detectQuotaInStructuredPayload(
  payload: unknown,
  depth = 0,
  seen = new WeakSet<object>()
): string | null {
  if (payload === null || payload === undefined || depth > 8) {
    return null;
  }
  if (typeof payload === 'string') {
    return detectQuotaInText(payload, { allowBare429: true });
  }
  if (typeof payload === 'number') {
    return payload === 429 ? '429' : null;
  }
  if (typeof payload !== 'object') {
    return null;
  }
  if (seen.has(payload)) {
    return null;
  }
  seen.add(payload);

  if (Array.isArray(payload)) {
    for (const item of payload) {
      const hit = detectQuotaInStructuredPayload(item, depth + 1, seen);
      if (hit) {
        return hit;
      }
    }
    return null;
  }

  for (const [key, value] of Object.entries(payload as Record<string, unknown>)) {
    const lowerKey = key.toLowerCase();
    if (HTTP_CODE_KEYS.has(lowerKey) && (value === 429 || value === '429')) {
      return '429';
    }
    // gRPC canonical status code 8 is RESOURCE_EXHAUSTED
    if (GRPC_CODE_KEYS.has(lowerKey) && (value === 8 || value === '8')) {
      return 'RESOURCE_EXHAUSTED';
    }
    const hit = detectQuotaInStructuredPayload(value, depth + 1, seen);
    if (hit) {
      return hit;
    }
  }
  return null;
}

/**
 * Aggregates quota/rate-limit detection across `AGY_ERROR` JSON objects,
 * `stream-json` error payloads, stderr lines, and stdout lines.
 */
export function detectQuotaFromOutput(input: {
  exitCode: number | null;
  stdoutLines?: readonly string[];
  stderrLines?: readonly string[];
  agyErrors?: readonly Record<string, unknown>[];
  streamErrorPayloads?: readonly unknown[];
}): QuotaDetectionResult {
  for (const agyErr of input.agyErrors ?? []) {
    const reason = detectQuotaInStructuredPayload(agyErr);
    if (reason) {
      return {
        detected: true,
        source: 'agy_error',
        reason,
        message: QUOTA_EXCEEDED_MESSAGE,
      };
    }
  }

  for (const payload of input.streamErrorPayloads ?? []) {
    const reason = detectQuotaInStructuredPayload(payload);
    if (reason) {
      return {
        detected: true,
        source: 'stream_json',
        reason,
        message: QUOTA_EXCEEDED_MESSAGE,
      };
    }
  }

  for (const line of input.stderrLines ?? []) {
    const reason = detectQuotaInText(line, { allowBare429: true });
    if (reason) {
      return {
        detected: true,
        source: 'stderr',
        reason,
        message: QUOTA_EXCEEDED_MESSAGE,
      };
    }
  }

  const failedExit = input.exitCode !== null && input.exitCode !== 0;
  for (const line of input.stdoutLines ?? []) {
    const reason = detectQuotaInText(line, { allowBare429: failedExit });
    if (reason) {
      return {
        detected: true,
        source: 'stdout',
        reason,
        message: QUOTA_EXCEEDED_MESSAGE,
      };
    }
  }

  return { detected: false };
}
