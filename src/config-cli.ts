import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import { loadConfig, type AgyAccountProfile, type AppConfig } from './config.js';
import {
  DEFAULT_ACCESS_POLICY_MODE,
  type AccessPolicyDefaultMode,
} from './security/access-policy.js';

export interface ResolvedCliConfig {
  port: number;
  host: string;
  publicBaseUrl: string;
  allowedWorkspaceRoot: string;
  dataDir: string;
  auditLogDir: string;
  geminiHomeDir: string;
  defaultPolicy: AccessPolicyDefaultMode;
  accessPolicyPath: string;
  agyBin: string;
  desktopExe: string | null;
  cdpHost: string;
  cdpPort: number;
  cdpPorts: number[];
  agyWslDistro: string;
  agyProfileCount: number;
  agyProfiles: string[];
  agyAccountProfiles: Record<string, AgyAccountProfile>;
  warnings: string[];
}

export interface ResolveCliConfigOptions {
  cwd?: string;
  envFile?: string;
  env?: Record<string, string | undefined>;
}

/**
 * Builds a strictly non-secret operational configuration snapshot suitable for
 * operator scripts and CLI diagnostics. Never includes OAuth secrets or tokens.
 */
export function buildResolvedCliConfig(cfg: AppConfig): ResolvedCliConfig {
  return {
    port: cfg.port,
    host: cfg.host,
    publicBaseUrl: cfg.publicBaseUrl,
    allowedWorkspaceRoot: cfg.allowedWorkspaceRoot,
    dataDir: cfg.dataDir,
    auditLogDir: cfg.auditLogDir,
    geminiHomeDir: cfg.geminiHomeDir,
    defaultPolicy: DEFAULT_ACCESS_POLICY_MODE,
    accessPolicyPath: path.join(cfg.dataDir, 'access-policy.json'),
    agyBin: cfg.agyBin,
    desktopExe: cfg.desktopExe ?? null,
    cdpHost: cfg.cdpHost,
    cdpPort: cfg.cdpPort,
    cdpPorts: [...cfg.cdpPorts],
    agyWslDistro: cfg.agyWslDistro,
    agyProfileCount: cfg.agyProfileCount,
    agyProfiles: [...cfg.agyProfiles],
    agyAccountProfiles: cfg.agyAccountProfiles,
    warnings: [...cfg.configWarnings],
  };
}

export function resolveCliConfig(options: ResolveCliConfigOptions = {}): ResolvedCliConfig {
  const baseDir = path.resolve(options.cwd ?? process.cwd());
  let effectiveEnv: Record<string, string | undefined>;

  if (options.env !== undefined) {
    effectiveEnv = options.env;
  } else {
    const envPath = options.envFile
      ? path.resolve(baseDir, options.envFile)
      : path.join(baseDir, '.env');
    let parsedDotEnv: Record<string, string> = {};
    if (fs.existsSync(envPath)) {
      parsedDotEnv = dotenv.parse(fs.readFileSync(envPath, 'utf8'));
    }
    effectiveEnv = {
      ...parsedDotEnv,
      ...process.env,
    };
  }

  const cfg = loadConfig(effectiveEnv, { cwd: baseDir, logWarnings: false });
  return buildResolvedCliConfig(cfg);
}

function parseCliArgs(argv: readonly string[]): { cwd?: string; envFile?: string } {
  const opts: { cwd?: string; envFile?: string } = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--cwd' && argv[i + 1]) {
      opts.cwd = argv[++i];
    } else if (arg?.startsWith('--cwd=')) {
      opts.cwd = arg.slice('--cwd='.length);
    } else if (arg === '--env-file' && argv[i + 1]) {
      opts.envFile = argv[++i];
    } else if (arg?.startsWith('--env-file=')) {
      opts.envFile = arg.slice('--env-file='.length);
    }
  }
  return opts;
}

const isMainModule =
  typeof process.argv[1] === 'string' &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMainModule) {
  try {
    const cliOpts = parseCliArgs(process.argv.slice(2));
    const resolved = resolveCliConfig(cliOpts);
    process.stdout.write(`${JSON.stringify(resolved, null, 2)}\n`);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    process.stderr.write(`[config-cli] Failed to resolve configuration: ${message}\n`);
    process.exit(1);
  }
}
