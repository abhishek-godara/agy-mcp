import path from 'node:path';
import {
  ACCOUNT_NAME_PATTERN,
  WSL_DISTRO_PATTERN,
  WSL_USER_PATTERN,
} from '../../utils/patterns.js';

export function assertNotBatchShimBinary(binPath: string): void {
  if (/\.(?:cmd|bat)$/i.test(binPath.trim())) {
    throw new Error(
      `Disallowed .cmd/.bat shim binary "${binPath}": configure native agy.exe instead.`
    );
  }
}

export function sanitizeAccountName(raw: string | undefined): string | undefined {
  if (raw === undefined) {
    return undefined;
  }
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) {
    return undefined;
  }
  if (!ACCOUNT_NAME_PATTERN.test(trimmed)) {
    throw new Error(
      `Invalid account name "${raw}": expected 1-48 alphanumeric, dot, underscore, or dash characters.`
    );
  }
  return trimmed;
}

export function sanitizeWslUser(raw: string | undefined): string | undefined {
  if (raw === undefined) {
    return undefined;
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    return undefined;
  }
  if (!WSL_USER_PATTERN.test(trimmed)) {
    throw new Error(
      `Invalid WSL Linux username "${raw}": expected lowercase POSIX username (1-32 [a-z_][a-z0-9_-]*).`
    );
  }
  return trimmed;
}

export function sanitizeWslDistro(raw: string | undefined): string | undefined {
  if (raw === undefined) {
    return undefined;
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    return undefined;
  }
  if (!WSL_DISTRO_PATTERN.test(trimmed)) {
    throw new Error(`Invalid WSL distro name "${raw}".`);
  }
  return trimmed;
}

/**
 * Converts a Windows path (`D:\foo\bar` or `\\wsl.localhost\Ubuntu\home\agy2`) into a WSL POSIX path.
 */
export function windowsPathToWslPath(rawPath: string): string {
  if (rawPath.includes('\0')) {
    throw new Error('Path must not contain null bytes');
  }
  const trimmed = rawPath.trim();
  if (!trimmed) {
    throw new Error('Path must not be empty');
  }

  const wslUncMatch = /^\\\\(?:wsl\.localhost|wsl\$)\\[^\\]+(?:\\(.*))?$/i.exec(trimmed);
  if (wslUncMatch) {
    const rest = (wslUncMatch[1] ?? '').replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
    return rest ? `/${rest}` : '/';
  }

  const driveMatch = /^([a-zA-Z]):(?:[\\/](.*))?$/.exec(trimmed);
  if (driveMatch) {
    const driveLetter = driveMatch[1]!.toLowerCase();
    const rest = (driveMatch[2] ?? '').replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
    return rest ? `/mnt/${driveLetter}/${rest}` : `/mnt/${driveLetter}`;
  }

  if (trimmed.startsWith('/')) {
    return path.posix.normalize(trimmed);
  }

  throw new Error(`Cannot convert relative or non-drive path "${rawPath}" to a WSL path`);
}

/**
 * Translates Windows path arguments (`--add-dir`, `--log-file`, `--settings`) inside `agyArgs`
 * into WSL `/mnt/...` paths when launching Linux `agy` inside WSL2.
 */
export function translateArgsForWsl(agyArgs: readonly string[]): string[] {
  const translated: string[] = [];
  for (let i = 0; i < agyArgs.length; i++) {
    const token = agyArgs[i]!;
    translated.push(token);
    if (
      (token === '--add-dir' || token === '--log-file' || token === '--settings') &&
      i + 1 < agyArgs.length
    ) {
      const nextVal = agyArgs[++i]!;
      const looksLikeWinPath =
        token !== '--settings' ||
        /^[a-zA-Z]:[\\/]/.test(nextVal) ||
        /^\\\\(?:wsl\.localhost|wsl\$)\\/i.test(nextVal);
      translated.push(looksLikeWinPath ? windowsPathToWslPath(nextVal) : nextVal);
    }
  }
  return translated;
}
