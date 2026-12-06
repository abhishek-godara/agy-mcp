import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import fsPromises from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

export class PathContainmentError extends Error {
  readonly code = 'ERR_PATH_OUTSIDE_ROOT';
  readonly targetPath: string;
  readonly allowedRoot: string;

  constructor(message: string, targetPath: string, allowedRoot: string) {
    super(message);
    this.name = 'PathContainmentError';
    this.targetPath = targetPath;
    this.allowedRoot = allowedRoot;
  }
}

export interface AssertInsideRootOptions {
  allowRoot?: boolean;
}

export interface WriteWithBackupOptions {
  allowedRoot?: string;
  backup?: boolean;
  encoding?: BufferEncoding;
}

export interface ReadJsonOptions {
  allowedRoot?: string;
}

export interface WriteJsonOptions extends WriteWithBackupOptions {
  indent?: number;
}

function assertValidPathInput(rawPath: string, label: string): void {
  if (typeof rawPath !== 'string' || rawPath.trim().length === 0) {
    throw new Error(`${label} must be a non-empty string`);
  }
  if (rawPath.includes('\0')) {
    throw new Error(`${label} must not contain null bytes`);
  }
}

export function getErrnoCode(err: unknown): string | undefined {
  if (err && typeof err === 'object' && 'code' in err) {
    const code = (err as { code?: unknown }).code;
    return typeof code === 'string' ? code : undefined;
  }
  return undefined;
}

export async function pathExists(targetPath: string): Promise<boolean> {
  try {
    await fsPromises.access(targetPath);
    return true;
  } catch {
    return false;
  }
}

export function executableOrAliasExists(targetPath: string): boolean {
  if (fs.existsSync(targetPath)) {
    return true;
  }
  try {
    fs.lstatSync(targetPath);
    return true;
  } catch {
    return false;
  }
}

export function normalizeWinPathForCompare(rawPath: string): string {
  return path.win32.normalize(rawPath).replace(/\\+$/, '').toLowerCase();
}

export function isPathEqualOrUnder(candidateLower: string, prefixLower: string): boolean {
  if (!prefixLower) {
    return false;
  }
  if (candidateLower === prefixLower) {
    return true;
  }
  return candidateLower.startsWith(`${prefixLower}\\`);
}

export function isSameOrInsidePath(candidate: string, parent: string): boolean {
  const normCandidate = normalizeForPlatformComparison(path.resolve(candidate));
  const normParent = normalizeForPlatformComparison(path.resolve(parent));
  return (
    normCandidate === normParent ||
    normCandidate.startsWith(ensureTrailingSep(normParent))
  );
}

/**
 * Resolves a path to its canonical realpath. If the leaf does not exist yet,
 * walks up to the nearest existing ancestor, resolves its realpath, and
 * re-appends the non-existent trailing segments.
 *
 * Rejects dangling symlinks/junctions rather than bypassing them.
 */
export function resolveCanonicalPath(inputPath: string): string {
  assertValidPathInput(inputPath, 'Path');
  const resolved = path.resolve(inputPath);
  const missingSegments: string[] = [];
  let current = resolved;

  while (true) {
    let lstatSucceeded = false;
    try {
      fs.lstatSync(current);
      lstatSucceeded = true;
    } catch (err) {
      const code = getErrnoCode(err);
      if (code === 'ENOENT') {
        const parent = path.dirname(current);
        if (parent === current) {
          throw new Error(`Path root does not exist or is inaccessible: ${resolved}`);
        }
        missingSegments.unshift(path.basename(current));
        current = parent;
        continue;
      }
      throw err;
    }

    if (lstatSucceeded) {
      let realAncestor: string;
      try {
        realAncestor = fs.realpathSync.native(current);
      } catch (err) {
        const code = getErrnoCode(err);
        if (code === 'ENOENT') {
          throw new Error(`Path contains a dangling symlink or unresolvable link: ${current}`);
        }
        throw err;
      }

      return missingSegments.length === 0
        ? realAncestor
        : path.join(realAncestor, ...missingSegments);
    }
  }
}

function normalizeForPlatformComparison(canonicalPath: string): string {
  let normalized = path.normalize(canonicalPath);
  if (process.platform === 'win32') {
    normalized = normalized.replace(/\//g, '\\').toLowerCase();
  }
  const parsed = path.parse(normalized);
  if (normalized.length > parsed.root.length && normalized.endsWith(path.sep)) {
    normalized = normalized.slice(0, -1);
  }
  return normalized;
}

function ensureTrailingSep(normalizedPath: string): string {
  return normalizedPath.endsWith(path.sep) ? normalizedPath : `${normalizedPath}${path.sep}`;
}

/**
 * Verifies that `targetPath` resolves canonically inside `allowedRoot`.
 * Relative `targetPath` values are resolved against `allowedRoot`.
 * Blocks `..` escapes, cross-drive escapes, UNC escapes, and symlink/junction escapes.
 *
 * Returns the canonical resolved target path.
 */
export function assertInsideRoot(
  targetPath: string,
  allowedRoot: string,
  options?: AssertInsideRootOptions
): string {
  assertValidPathInput(targetPath, 'targetPath');
  assertValidPathInput(allowedRoot, 'allowedRoot');

  const resolvedRootInput = path.resolve(allowedRoot);
  const canonicalRoot = resolveCanonicalPath(resolvedRootInput);

  const resolvedTargetInput = path.isAbsolute(targetPath)
    ? path.resolve(targetPath)
    : path.resolve(canonicalRoot, targetPath);

  let canonicalTarget: string;
  try {
    canonicalTarget = resolveCanonicalPath(resolvedTargetInput);
  } catch (err) {
    throw new PathContainmentError(
      `Target path "${targetPath}" cannot be resolved safely inside "${allowedRoot}": ${
        err instanceof Error ? err.message : String(err)
      }`,
      targetPath,
      allowedRoot
    );
  }

  const normRoot = normalizeForPlatformComparison(canonicalRoot);
  const normTarget = normalizeForPlatformComparison(canonicalTarget);

  const allowRoot = options?.allowRoot ?? true;
  if (normTarget === normRoot) {
    if (!allowRoot) {
      throw new PathContainmentError(
        `Target path "${targetPath}" must be strictly inside "${allowedRoot}", not the root itself`,
        targetPath,
        allowedRoot
      );
    }
    return canonicalTarget;
  }

  const rootPrefix = ensureTrailingSep(normRoot);
  const rel = path.relative(normRoot, normTarget);
  const isOutside =
    !normTarget.startsWith(rootPrefix) ||
    rel === '..' ||
    rel.startsWith(`..${path.sep}`) ||
    path.isAbsolute(rel);

  if (isOutside) {
    throw new PathContainmentError(
      `Access denied: "${targetPath}" resolves to "${canonicalTarget}", which is outside allowed root "${canonicalRoot}"`,
      targetPath,
      allowedRoot
    );
  }

  // Block NTFS Alternate Data Streams (e.g. "file.txt:hidden") on Windows
  if (process.platform === 'win32' && rel.includes(':')) {
    throw new PathContainmentError(
      `Access denied: "${targetPath}" contains a disallowed colon (NTFS alternate data stream)`,
      targetPath,
      allowedRoot
    );
  }

  return canonicalTarget;
}

/**
 * Creates a `<filePath>.bak` backup if `filePath` already exists as a regular file.
 * Rejects symlinks on both the source and existing backup path, and writes atomically
 * to prevent symlink-following overwrites.
 */
export async function backupFile(filePath: string): Promise<string | null> {
  assertValidPathInput(filePath, 'filePath');
  const resolved = path.resolve(filePath);

  let stat: fs.Stats;
  try {
    stat = await fsPromises.lstat(resolved);
  } catch (err) {
    if (getErrnoCode(err) === 'ENOENT') {
      return null;
    }
    throw err;
  }

  if (stat.isSymbolicLink()) {
    throw new Error(`Refusing to backup symbolic link: ${resolved}`);
  }
  if (stat.isDirectory()) {
    throw new Error(`Cannot backup directory as a file: ${resolved}`);
  }

  const backupPath = `${resolved}.bak`;
  const backupStat = await fsPromises.lstat(backupPath).catch((err: unknown) => {
    if (getErrnoCode(err) === 'ENOENT') {
      return null;
    }
    throw err;
  });
  if (backupStat) {
    if (backupStat.isSymbolicLink()) {
      throw new Error(`Refusing to overwrite symbolic link backup target: ${backupPath}`);
    }
    if (backupStat.isDirectory()) {
      throw new Error(`Backup target is a directory: ${backupPath}`);
    }
  }

  const existingBytes = await fsPromises.readFile(resolved);
  await atomicWriteFile(backupPath, existingBytes);
  return backupPath;
}

/**
 * Best-effort restriction of a sensitive Windows file or directory to the current user only
 * (`icacls <path> /inheritance:r /grant:r <user>:(F)`). No-op on POSIX (relies on 0o600/0o700).
 */
export async function restrictPathToCurrentUser(
  targetPath: string,
  options?: { isDirectory?: boolean }
): Promise<void> {
  if (process.platform !== 'win32') {
    return;
  }
  const resolved = path.resolve(targetPath);
  const username = process.env.USERNAME?.trim();
  if (!username) {
    return;
  }
  const domain = process.env.USERDOMAIN?.trim();
  const principal = domain ? `${domain}\\${username}` : username;
  const grantSpec = options?.isDirectory ? `${principal}:(OI)(CI)F` : `${principal}:F`;
  try {
    await execFileAsync(
      'icacls.exe',
      [resolved, '/inheritance:r', '/grant:r', grantSpec],
      {
        shell: false,
        windowsHide: true,
        timeout: 5000,
      }
    );
  } catch {
    // Best-effort hardening; keep functional even if icacls is unavailable in restricted test sandboxes
  }
}

async function renameWithWindowsRetry(tempPath: string, targetPath: string): Promise<void> {
  const maxAttempts = process.platform === 'win32' ? 4 : 1;
  let lastError: unknown;

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      await fsPromises.rename(tempPath, targetPath);
      return;
    } catch (err) {
      lastError = err;
      const code = getErrnoCode(err);
      if (process.platform === 'win32' && (code === 'EPERM' || code === 'EBUSY') && attempt < maxAttempts) {
        await new Promise((resolve) => setTimeout(resolve, attempt * 25));
        continue;
      }
      throw err;
    }
  }

  throw lastError;
}

/**
 * Atomically writes `content` to `filePath` by writing to a sibling temp file,
 * syncing to disk, and renaming into place.
 */
export async function atomicWriteFile(
  filePath: string,
  content: string | Uint8Array,
  encoding: BufferEncoding = 'utf8'
): Promise<void> {
  assertValidPathInput(filePath, 'filePath');
  const resolved = path.resolve(filePath);
  const dir = path.dirname(resolved);
  const base = path.basename(resolved);

  await fsPromises.mkdir(dir, { recursive: true });

  const tempPath = path.join(dir, `.${base}.tmp-${process.pid}-${crypto.randomUUID()}`);
  let handle: fsPromises.FileHandle | undefined;

  try {
    handle = await fsPromises.open(tempPath, 'w', 0o600);
    if (typeof content === 'string') {
      await handle.writeFile(content, { encoding });
    } else {
      await handle.writeFile(content);
    }
    await handle.sync();
    await handle.close();
    handle = undefined;

    await renameWithWindowsRetry(tempPath, resolved);
  } catch (err) {
    if (handle) {
      await handle.close().catch(() => undefined);
    }
    await fsPromises.unlink(tempPath).catch(() => undefined);
    throw err;
  }
}

/**
 * Optionally validates root containment, backs up any existing file to `<filePath>.bak`,
 * and atomically writes the new content.
 */
export async function writeFileWithBackup(
  filePath: string,
  content: string | Uint8Array,
  options?: WriteWithBackupOptions
): Promise<{ path: string; backupPath: string | null }> {
  assertValidPathInput(filePath, 'filePath');
  const targetPath = options?.allowedRoot
    ? assertInsideRoot(filePath, options.allowedRoot, { allowRoot: false })
    : path.resolve(filePath);

  const shouldBackup = options?.backup ?? true;
  const backupPath = shouldBackup ? await backupFile(targetPath) : null;
  await atomicWriteFile(targetPath, content, options?.encoding ?? 'utf8');

  return { path: targetPath, backupPath };
}

function resolveJsonTarget(filePath: string, allowedRoot?: string): string {
  assertValidPathInput(filePath, 'filePath');
  return allowedRoot
    ? assertInsideRoot(filePath, allowedRoot, { allowRoot: false })
    : path.resolve(filePath);
}

/**
 * Safely reads and parses a JSON file, stripping a leading UTF-8 BOM if present
 * and throwing descriptive errors on missing files or malformed JSON.
 */
export async function readJsonFile<T = unknown>(
  filePath: string,
  options?: ReadJsonOptions
): Promise<T> {
  const targetPath = resolveJsonTarget(filePath, options?.allowedRoot);

  let raw: string;
  try {
    raw = await fsPromises.readFile(targetPath, 'utf8');
  } catch (err) {
    const code = getErrnoCode(err);
    if (code === 'ENOENT') {
      const notFound = new Error(`JSON file not found: ${targetPath}`);
      (notFound as Error & { code?: string }).code = 'ENOENT';
      throw notFound;
    }
    throw new Error(
      `Failed to read JSON file "${targetPath}": ${err instanceof Error ? err.message : String(err)}`
    );
  }

  const sanitized = raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw;
  try {
    return JSON.parse(sanitized) as T;
  } catch (err) {
    throw new Error(
      `Invalid JSON in "${targetPath}": ${err instanceof Error ? err.message : String(err)}`
    );
  }
}

/**
 * Safely reads and parses a JSON file, returning `defaultValue` when the file
 * does not exist (`ENOENT`). Still throws on malformed JSON or I/O errors.
 */
export async function readJsonFileOrDefault<T>(
  filePath: string,
  defaultValue: T,
  options?: ReadJsonOptions
): Promise<T> {
  try {
    return await readJsonFile<T>(filePath, options);
  } catch (err) {
    if (getErrnoCode(err) === 'ENOENT') {
      return defaultValue;
    }
    throw err;
  }
}

/**
 * Safely serializes `data` as formatted JSON and writes it atomically with
 * `.bak` backup of any existing file.
 */
export async function writeJsonFile(
  filePath: string,
  data: unknown,
  options?: WriteJsonOptions
): Promise<{ path: string; backupPath: string | null }> {
  if (data === undefined) {
    throw new Error(`Cannot write undefined as JSON to "${filePath}"`);
  }
  const indent = options?.indent ?? 2;
  const serialized = `${JSON.stringify(data, null, indent)}\n`;
  return writeFileWithBackup(filePath, serialized, options);
}
