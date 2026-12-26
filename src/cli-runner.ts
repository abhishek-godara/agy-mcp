import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadConfig } from './config.js';
import { startHttpServer } from './http-server.js';
import { startStdioServer } from './stdio-server.js';
import {
  normalizeClientAlias,
  runSetupCommand,
  SUPPORTED_CLIENT_IDS,
  type SupportedClientId,
} from './cli-setup.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export type CliTransport = 'stdio' | 'http';

export type ParsedCliCommand =
  | { command: 'serve'; transport: CliTransport }
  | {
      command: 'setup';
      dryRun: boolean;
      clients?: SupportedClientId[];
      workspace?: string;
      json: boolean;
    }
  | { command: 'help' }
  | { command: 'version' };

function readPackageVersion(): string {
  try {
    const pkgPath = path.resolve(__dirname, '..', 'package.json');
    const parsed = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as { version?: string };
    return parsed.version ?? '0.0.0';
  } catch {
    return '0.0.0';
  }
}

export function formatCliHelp(): string {
  return [
    'Usage:',
    '  agy-mcp [serve] [--transport stdio|http]',
    '  agy-mcp setup [--dry-run] [--client <name>] [--workspace <dir>] [--json]',
    '  agy-mcp --help | --version',
    '',
    'Commands:',
    '  serve   Start the MCP server (default command).',
    '          Defaults to stdio transport for local MCP clients with automatic local admin access.',
    '          Use `--transport http` for remote OAuth 2.1 + Streamable HTTP mode.',
    '  setup   Detect and configure local MCP clients (Claude Desktop, Cursor, VS Code, Gemini CLI, Codex).',
    '          Creates timestamped backups before modifying existing config files.',
    '',
    'Options:',
    '  -t, --transport <stdio|http>  Transport mode (default: stdio)',
    '  --dry-run, --print            Print client config snippets without writing files (setup)',
    '  --client <list>               Target specific clients: claude-desktop, cursor, vscode, gemini-cli, codex, all',
    '  --workspace <path>            Set ALLOWED_WORKSPACE_ROOT in generated client config (setup)',
    '  --json                        Output machine-readable JSON (setup)',
    '  -h, --help                    Show this help message',
    '  -v, --version                 Print package version',
    '',
    'Examples:',
    '  npx -y agy-mcp',
    '  npx -y agy-mcp setup --dry-run',
    '  npx -y agy-mcp serve --transport http',
  ].join('\n');
}

export function parseCliArgs(argv: readonly string[]): ParsedCliCommand {
  const args = [...argv];

  if (args.length === 0) {
    return { command: 'serve', transport: 'stdio' };
  }

  const first = args[0]!;
  if (first === '-h' || first === '--help' || first === 'help') {
    return { command: 'help' };
  }
  if (first === '-v' || first === '--version') {
    return { command: 'version' };
  }

  if (first === 'setup') {
    let dryRun = false;
    let json = false;
    let workspace: string | undefined;
    const selectedClients: SupportedClientId[] = [];

    for (let i = 1; i < args.length; i += 1) {
      const arg = args[i]!;
      if (arg === '-h' || arg === '--help') {
        return { command: 'help' };
      }
      if (arg === '--dry-run' || arg === '--print') {
        dryRun = true;
        continue;
      }
      if (arg === '--json') {
        json = true;
        continue;
      }
      if (arg === '--client' || arg.startsWith('--client=')) {
        const rawValue = arg.includes('=') ? arg.slice('--client='.length) : args[++i];
        if (!rawValue) {
          throw new Error('Missing value for --client');
        }
        for (const token of rawValue.split(',')) {
          if (!token.trim()) continue;
          const normalized = normalizeClientAlias(token);
          if (!normalized) {
            throw new Error(
              `Unknown client "${token}". Supported clients: ${SUPPORTED_CLIENT_IDS.join(', ')}, all`
            );
          }
          if (normalized === 'all') {
            for (const id of SUPPORTED_CLIENT_IDS) {
              if (!selectedClients.includes(id)) {
                selectedClients.push(id);
              }
            }
          } else if (!selectedClients.includes(normalized)) {
            selectedClients.push(normalized);
          }
        }
        continue;
      }
      if (arg === '--workspace' || arg.startsWith('--workspace=')) {
        const rawValue = arg.includes('=') ? arg.slice('--workspace='.length) : args[++i];
        if (!rawValue) {
          throw new Error('Missing value for --workspace');
        }
        workspace = rawValue;
        continue;
      }
      throw new Error(`Unknown option for setup: "${arg}". Run "agy-mcp --help" for usage.`);
    }

    return {
      command: 'setup',
      dryRun,
      json,
      ...(selectedClients.length > 0 ? { clients: selectedClients } : {}),
      ...(workspace ? { workspace } : {}),
    };
  }

  const startIndex = first === 'serve' ? 1 : 0;
  let transport: CliTransport = 'stdio';

  for (let i = startIndex; i < args.length; i += 1) {
    const arg = args[i]!;
    if (arg === '-h' || arg === '--help') {
      return { command: 'help' };
    }
    if (arg === '-v' || arg === '--version') {
      return { command: 'version' };
    }
    if (arg === '--transport' || arg === '-t' || arg.startsWith('--transport=')) {
      const rawValue = arg.includes('=') ? arg.slice('--transport='.length) : args[++i];
      if (!rawValue) {
        throw new Error('Missing value for --transport (expected "stdio" or "http")');
      }
      const normalized = rawValue.trim().toLowerCase();
      if (normalized !== 'stdio' && normalized !== 'http') {
        throw new Error(
          `Unsupported transport "${rawValue}". Expected "stdio" or "http".`
        );
      }
      transport = normalized;
      continue;
    }
    throw new Error(`Unknown argument "${arg}". Run "agy-mcp --help" for usage.`);
  }

  return { command: 'serve', transport };
}

export interface RunCliDeps {
  startStdio?: typeof startStdioServer;
  startHttp?: typeof startHttpServer;
  writeStdout?: (text: string) => void;
  writeStderr?: (text: string) => void;
  env?: Record<string, string | undefined>;
}

export async function runCli(
  argv: readonly string[],
  deps: RunCliDeps = {}
): Promise<number> {
  const writeStdout = deps.writeStdout ?? ((text: string) => process.stdout.write(text));
  const writeStderr = deps.writeStderr ?? ((text: string) => process.stderr.write(text));

  let parsed: ParsedCliCommand;
  try {
    parsed = parseCliArgs(argv);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    writeStderr(`Error: ${message}\n`);
    return 1;
  }

  if (parsed.command === 'help') {
    writeStdout(`${formatCliHelp()}\n`);
    return 0;
  }

  if (parsed.command === 'version') {
    writeStdout(`${readPackageVersion()}\n`);
    return 0;
  }

  if (parsed.command === 'setup') {
    const summary = runSetupCommand({
      dryRun: parsed.dryRun,
      clients: parsed.clients,
      workspace: parsed.workspace,
      json: parsed.json,
      env: deps.env,
      writeStdout,
      writeStderr,
    });
    return summary.hasErrors ? 1 : 0;
  }

  const cliConfig = loadConfig(deps.env ?? process.env, { useUserAppDir: true });

  if (parsed.transport === 'http') {
    const startHttp = deps.startHttp ?? startHttpServer;
    await startHttp({ config: cliConfig });
    return 0;
  }

  const startStdio = deps.startStdio ?? startStdioServer;
  await startStdio({ config: cliConfig });
  return 0;
}
