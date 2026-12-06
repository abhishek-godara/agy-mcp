export type LogLevel = 'debug' | 'info' | 'warn' | 'error' | 'silent';

const LOG_LEVEL_PRIORITY: Record<LogLevel, number> = {
  debug: 10,
  info: 20,
  warn: 30,
  error: 40,
  silent: 50,
};

const SENSITIVE_KEY_EXACT = new Set([
  'authorization',
  'token',
  'access_token',
  'refresh_token',
  'id_token',
  'secret',
  'client_secret',
  'approval_secret',
  'oauth_approval_secret',
  'csrf_token',
  'code_verifier',
  'code_challenge',
  'password',
  'passwd',
  'cookie',
  'set-cookie',
  'api_key',
  'apikey',
  'x-api-key',
  'private_key',
  'credential',
  'credentials',
]);

const SENSITIVE_KEY_PATTERN =
  /authorization|secret|code_?verifier|password|passwd|cookie|credential|private_?key|api_?key/i;

const SENSITIVE_TOKEN_SUFFIX_PATTERN =
  /(?:^|[_-])token$|Token$/;

const NON_SENSITIVE_TOKEN_KEYS = new Set([
  'token_type',
  'tokentype',
  'token_endpoint',
  'tokenendpoint',
  'token_endpoint_auth_method',
  'tokenendpointauthmethod',
  'token_endpoint_auth_signing_alg',
  'max_tokens',
  'maxtokens',
]);

function normalizeKey(key: string): string {
  return key.toLowerCase();
}

export function isSensitiveKey(key: string): boolean {
  const lower = normalizeKey(key);
  if (NON_SENSITIVE_TOKEN_KEYS.has(lower)) {
    return false;
  }
  if (SENSITIVE_KEY_EXACT.has(lower)) {
    return true;
  }
  if (SENSITIVE_KEY_PATTERN.test(key)) {
    return true;
  }
  if (SENSITIVE_TOKEN_SUFFIX_PATTERN.test(key)) {
    return true;
  }
  return false;
}

export function maskSensitiveString(input: string): string {
  return input
    .replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, '[REDACTED PRIVATE KEY]')
    .replace(/\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/]+=*/gi, '$1 [REDACTED]')
    .replace(
      /([?&](?:access_token|refresh_token|id_token|token|client_secret|secret|approval_secret|code_verifier|password|authorization|api_key|apikey)=)[^&\s#]+/gi,
      '$1[REDACTED]'
    )
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, '[REDACTED_JWT]')
    .replace(/\bAIza[0-9A-Za-z_-]{20,}\b/g, '[REDACTED_API_KEY]')
    .replace(/\bya29\.[0-9A-Za-z_.-]{20,}\b/g, '[REDACTED_TOKEN]')
    .replace(/\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g, '[REDACTED_TOKEN]')
    .replace(/\bgithub_pat_[A-Za-z0-9_]{20,}\b/g, '[REDACTED_TOKEN]')
    .replace(/\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}\b/g, '[REDACTED_API_KEY]')
    .replace(/\bAKIA[0-9A-Z]{16}\b/g, '[REDACTED_AWS_KEY]')
    .replace(
      /\b(?!(?:token_type|token_endpoint|token_endpoint_auth_method|max_tokens)\b)([A-Za-z0-9_.-]*(?:secret|password|passwd|api_?key|private_?key|auth_token|access_token|refresh_token|id_token|approval_secret|client_secret|dcr_access_token)[A-Za-z0-9_.-]*)\s*([:=])\s*(["']?)([^\s"'`;&|]{4,})\3/gi,
      '$1$2$3[REDACTED]$3'
    );
}

export function redactSensitive(value: unknown, seen = new WeakSet<object>()): unknown {
  if (value === null || value === undefined) {
    return value;
  }
  if (typeof value === 'string') {
    return maskSensitiveString(value);
  }
  if (typeof value === 'number' || typeof value === 'boolean') {
    return value;
  }
  if (typeof value === 'bigint') {
    return value.toString();
  }
  if (value instanceof Date) {
    return value.toISOString();
  }
  if (value instanceof Error) {
    const errorObj: Record<string, unknown> = {
      name: value.name,
      message: maskSensitiveString(value.message),
    };
    const errorWithCode = value as Error & { code?: unknown; cause?: unknown };
    if (errorWithCode.code !== undefined) {
      errorObj.code = errorWithCode.code;
    }
    if (value.stack) {
      errorObj.stack = maskSensitiveString(value.stack);
    }
    if (errorWithCode.cause !== undefined) {
      errorObj.cause = redactSensitive(errorWithCode.cause, seen);
    }
    return errorObj;
  }
  if (typeof value !== 'object') {
    return String(value);
  }

  if (seen.has(value)) {
    return '[Circular]';
  }
  seen.add(value);

  if (Array.isArray(value)) {
    return value.map((item) => redactSensitive(item, seen));
  }

  const out: Record<string, unknown> = {};
  for (const [key, val] of Object.entries(value as Record<string, unknown>)) {
    if (isSensitiveKey(key)) {
      out[key] = val === undefined ? undefined : '[REDACTED]';
    } else {
      out[key] = redactSensitive(val, seen);
    }
  }
  return out;
}

function parseLogLevel(raw: string | undefined): LogLevel {
  if (!raw) {
    return 'info';
  }
  const normalized = raw.trim().toLowerCase();
  if (
    normalized === 'debug' ||
    normalized === 'info' ||
    normalized === 'warn' ||
    normalized === 'error' ||
    normalized === 'silent'
  ) {
    return normalized;
  }
  return 'info';
}

export interface LogContext {
  component?: string;
  [key: string]: unknown;
}

export interface Logger {
  debug(msg: string, meta?: Record<string, unknown>): void;
  info(msg: string, meta?: Record<string, unknown>): void;
  warn(msg: string, meta?: Record<string, unknown>): void;
  error(msg: string, meta?: Record<string, unknown>): void;
  child(bindings: LogContext): Logger;
}

let currentLogLevel: LogLevel = parseLogLevel(process.env.LOG_LEVEL);

export function setLogLevel(level: LogLevel): void {
  currentLogLevel = level;
}

export function getLogLevel(): LogLevel {
  return currentLogLevel;
}

function writeLogEntry(
  level: Exclude<LogLevel, 'silent'>,
  msg: string,
  bindings: LogContext,
  meta?: Record<string, unknown>
): void {
  if (LOG_LEVEL_PRIORITY[level] < LOG_LEVEL_PRIORITY[currentLogLevel]) {
    return;
  }

  const mergedMeta = {
    ...bindings,
    ...(meta ?? {}),
  };

  const sanitizedMeta = redactSensitive(mergedMeta) as Record<string, unknown>;
  const entry: Record<string, unknown> = {
    timestamp: new Date().toISOString(),
    level,
    msg: maskSensitiveString(msg),
    ...sanitizedMeta,
  };

  process.stderr.write(`${JSON.stringify(entry)}\n`);
}

export function createLogger(componentOrBindings: string | LogContext = {}): Logger {
  const bindings: LogContext =
    typeof componentOrBindings === 'string'
      ? { component: componentOrBindings }
      : { ...componentOrBindings };

  return {
    debug(msg: string, meta?: Record<string, unknown>) {
      writeLogEntry('debug', msg, bindings, meta);
    },
    info(msg: string, meta?: Record<string, unknown>) {
      writeLogEntry('info', msg, bindings, meta);
    },
    warn(msg: string, meta?: Record<string, unknown>) {
      writeLogEntry('warn', msg, bindings, meta);
    },
    error(msg: string, meta?: Record<string, unknown>) {
      writeLogEntry('error', msg, bindings, meta);
    },
    child(extra: LogContext) {
      return createLogger({ ...bindings, ...extra });
    },
  };
}

export const logger = createLogger();
