import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export type SupportedClientId =
  | 'claude-desktop'
  | 'cursor'
  | 'vscode'
  | 'gemini-cli'
  | 'codex';

export const SUPPORTED_CLIENT_IDS: readonly SupportedClientId[] = [
  'claude-desktop',
  'cursor',
  'vscode',
  'gemini-cli',
  'codex',
];

export interface ClientDefinition {
  id: SupportedClientId;
  displayName: string;
  format: 'json' | 'toml';
  rootKey?: 'mcpServers' | 'servers';
  configPath: string;
  detectDir: string;
}

export interface SetupClientResult {
  id: SupportedClientId;
  displayName: string;
  format: 'json' | 'toml';
  configPath: string;
  detected: boolean;
  action: 'updated' | 'created' | 'dry-run' | 'skipped' | 'error';
  backupPath?: string;
  snippet: string;
  error?: string;
}

export interface SetupCommandOptions {
  dryRun?: boolean;
  clients?: SupportedClientId[];
  workspace?: string;
  json?: boolean;
  env?: Record<string, string | undefined>;
  platform?: NodeJS.Platform;
  homeDir?: string;
  now?: () => Date;
  writeStdout?: (text: string) => void;
  writeStderr?: (text: string) => void;
}

export interface SetupCommandSummary {
  dryRun: boolean;
  results: SetupClientResult[];
  hasErrors: boolean;
}

const CLIENT_ALIASES: Record<string, SupportedClientId> = {
  claude: 'claude-desktop',
  'claude-desktop': 'claude-desktop',
  claudedesktop: 'claude-desktop',
  cursor: 'cursor',
  vscode: 'vscode',
  'vs-code': 'vscode',
  code: 'vscode',
  gemini: 'gemini-cli',
  'gemini-cli': 'gemini-cli',
  geminicli: 'gemini-cli',
  codex: 'codex',
};

export function normalizeClientAlias(raw: string): SupportedClientId | 'all' | undefined {
  const key = raw.trim().toLowerCase();
  if (key === 'all') {
    return 'all';
  }
  return CLIENT_ALIASES[key];
}

export function resolveClientDefinitions(options?: {
  env?: Record<string, string | undefined>;
  platform?: NodeJS.Platform;
  homeDir?: string;
}): ClientDefinition[] {
  const env = options?.env ?? process.env;
  const platform = options?.platform ?? process.platform;
  const homeDir = options?.homeDir ?? os.homedir();
  const joinPath = platform === 'win32' ? path.win32.join : path.posix.join;

  const appData =
    platform === 'win32'
      ? (env.APPDATA?.trim() || joinPath(homeDir, 'AppData', 'Roaming'))
      : platform === 'darwin'
        ? joinPath(homeDir, 'Library', 'Application Support')
        : (env.XDG_CONFIG_HOME?.trim() || joinPath(homeDir, '.config'));

  const claudeDir = joinPath(appData, 'Claude');
  const cursorDir = joinPath(homeDir, '.cursor');
  const vscodeDir = joinPath(appData, 'Code', 'User');
  const geminiDir = joinPath(homeDir, '.gemini');
  const codexDir = joinPath(homeDir, '.codex');

  return [
    {
      id: 'claude-desktop',
      displayName: 'Claude Desktop',
      format: 'json',
      rootKey: 'mcpServers',
      configPath: joinPath(claudeDir, 'claude_desktop_config.json'),
      detectDir: claudeDir,
    },
    {
      id: 'cursor',
      displayName: 'Cursor',
      format: 'json',
      rootKey: 'mcpServers',
      configPath: joinPath(cursorDir, 'mcp.json'),
      detectDir: cursorDir,
    },
    {
      id: 'vscode',
      displayName: 'VS Code',
      format: 'json',
      rootKey: 'servers',
      configPath: joinPath(vscodeDir, 'mcp.json'),
      detectDir: vscodeDir,
    },
    {
      id: 'gemini-cli',
      displayName: 'Gemini CLI',
      format: 'json',
      rootKey: 'mcpServers',
      configPath: joinPath(geminiDir, 'settings.json'),
      detectDir: geminiDir,
    },
    {
      id: 'codex',
      displayName: 'Codex',
      format: 'toml',
      configPath: joinPath(codexDir, 'config.toml'),
      detectDir: codexDir,
    },
  ];
}

function buildJsonServerEntry(
  client: ClientDefinition,
  workspace?: string
): Record<string, unknown> {
  const entry: Record<string, unknown> =
    client.id === 'vscode'
      ? {
          type: 'stdio',
          command: 'npx',
          args: ['-y', 'agy-mcp'],
        }
      : {
          command: 'npx',
          args: ['-y', 'agy-mcp'],
        };

  if (workspace && workspace.trim().length > 0) {
    entry.env = {
      ALLOWED_WORKSPACE_ROOT: workspace.trim(),
    };
  }

  return entry;
}

function escapeTomlString(value: string): string {
  return value.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

function buildCodexTomlBlock(workspace?: string): string {
  const lines = [
    '[mcp_servers.agy-mcp]',
    'command = "npx"',
    'args = ["-y", "agy-mcp"]',
  ];
  if (workspace && workspace.trim().length > 0) {
    lines.push(
      `env = { ALLOWED_WORKSPACE_ROOT = "${escapeTomlString(workspace.trim())}" }`
    );
  }
  return lines.join('\n');
}

export function buildClientSnippet(client: ClientDefinition, workspace?: string): string {
  if (client.format === 'toml') {
    return buildCodexTomlBlock(workspace);
  }
  const rootKey = client.rootKey ?? 'mcpServers';
  return JSON.stringify(
    {
      [rootKey]: {
        'agy-mcp': buildJsonServerEntry(client, workspace),
      },
    },
    null,
    2
  );
}

export function mergeJsonClientConfig(
  existingText: string | undefined,
  client: ClientDefinition,
  workspace?: string
): string {
  let root: Record<string, unknown> = {};
  if (existingText !== undefined && existingText.trim().length > 0) {
    const parsed: unknown = JSON.parse(existingText);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('Existing JSON config must be a JSON object');
    }
    root = parsed as Record<string, unknown>;
  }

  const rootKey = client.rootKey ?? 'mcpServers';
  const existingSection = root[rootKey];
  if (
    existingSection !== undefined &&
    (typeof existingSection !== 'object' || existingSection === null || Array.isArray(existingSection))
  ) {
    throw new Error(`Existing "${rootKey}" field is not a JSON object`);
  }

  const nextSection: Record<string, unknown> = {
    ...((existingSection as Record<string, unknown> | undefined) ?? {}),
    'agy-mcp': buildJsonServerEntry(client, workspace),
  };

  const nextRoot: Record<string, unknown> = {
    ...root,
    [rootKey]: nextSection,
  };

  return `${JSON.stringify(nextRoot, null, 2)}\n`;
}

export function mergeCodexTomlConfig(
  existingText: string | undefined,
  workspace?: string
): string {
  const block = buildCodexTomlBlock(workspace);
  if (!existingText || existingText.trim().length === 0) {
    return `${block}\n`;
  }

  const lines = existingText.split(/\r?\n/);
  const sectionHeaderRe = /^\s*\[mcp_servers\.(?:"agy-mcp"|'agy-mcp'|agy-mcp)\]\s*(?:#.*)?$/;
  const subSectionRe = /^\s*\[mcp_servers\.(?:"agy-mcp"|'agy-mcp'|agy-mcp)\..*\]\s*(?:#.*)?$/;
  const anyTableHeaderRe = /^\s*\[.*\]\s*(?:#.*)?$/;

  const out: string[] = [];
  let skipping = false;
  let replaced = false;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!;
    if (sectionHeaderRe.test(line)) {
      if (!replaced) {
        out.push(block);
        replaced = true;
      }
      skipping = true;
      continue;
    }
    if (skipping) {
      if (subSectionRe.test(line)) {
        continue;
      }
      if (anyTableHeaderRe.test(line)) {
        skipping = false;
        out.push(line);
      }
      continue;
    }
    out.push(line);
  }

  if (!replaced) {
    const trimmedEnd = existingText.replace(/\s+$/, '');
    return `${trimmedEnd}\n\n${block}\n`;
  }

  return `${out.join('\n').replace(/\s+$/, '')}\n`;
}

function createBackupFile(configPath: string, now: () => Date): string {
  const stamp = now().toISOString().replace(/[:.]/g, '-');
  const backupPath = `${configPath}.bak.${stamp}`;
  fs.copyFileSync(configPath, backupPath);
  return backupPath;
}

function isClientDetected(client: ClientDefinition): boolean {
  return fs.existsSync(client.configPath) || fs.existsSync(client.detectDir);
}

export function runSetupCommand(options: SetupCommandOptions = {}): SetupCommandSummary {
  const dryRun = Boolean(options.dryRun);
  const now = options.now ?? (() => new Date());
  const writeStdout = options.writeStdout ?? ((text: string) => process.stdout.write(text));
  const writeStderr = options.writeStderr ?? ((text: string) => process.stderr.write(text));

  const allClients = resolveClientDefinitions({
    env: options.env,
    platform: options.platform,
    homeDir: options.homeDir,
  });

  const explicitClients =
    options.clients && options.clients.length > 0 ? new Set(options.clients) : undefined;
  const targetClients = explicitClients
    ? allClients.filter((c) => explicitClients.has(c.id))
    : allClients;

  const results: SetupClientResult[] = [];

  for (const client of targetClients) {
    const detected = isClientDetected(client);
    const snippet = buildClientSnippet(client, options.workspace);

    if (dryRun) {
      results.push({
        id: client.id,
        displayName: client.displayName,
        format: client.format,
        configPath: client.configPath,
        detected,
        action: 'dry-run',
        snippet,
      });
      continue;
    }

    if (!explicitClients && !detected) {
      results.push({
        id: client.id,
        displayName: client.displayName,
        format: client.format,
        configPath: client.configPath,
        detected: false,
        action: 'skipped',
        snippet,
      });
      continue;
    }

    try {
      const fileExisted = fs.existsSync(client.configPath);
      const existingText = fileExisted ? fs.readFileSync(client.configPath, 'utf8') : undefined;
      const mergedContent =
        client.format === 'toml'
          ? mergeCodexTomlConfig(existingText, options.workspace)
          : mergeJsonClientConfig(existingText, client, options.workspace);

      let backupPath: string | undefined;
      if (fileExisted) {
        backupPath = createBackupFile(client.configPath, now);
      } else {
        fs.mkdirSync(path.dirname(client.configPath), { recursive: true });
      }

      fs.writeFileSync(client.configPath, mergedContent, 'utf8');
      results.push({
        id: client.id,
        displayName: client.displayName,
        format: client.format,
        configPath: client.configPath,
        detected,
        action: fileExisted ? 'updated' : 'created',
        ...(backupPath ? { backupPath } : {}),
        snippet,
      });
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      results.push({
        id: client.id,
        displayName: client.displayName,
        format: client.format,
        configPath: client.configPath,
        detected,
        action: 'error',
        snippet,
        error: message,
      });
    }
  }

  const hasErrors = results.some((r) => r.action === 'error');

  if (options.json) {
    writeStdout(`${JSON.stringify({ dryRun, results }, null, 2)}\n`);
    return { dryRun, results, hasErrors };
  }

  const lines: string[] = [];
  if (dryRun) {
    lines.push('agy-mcp setup (dry-run — no files were modified)');
    lines.push('');
    for (const r of results) {
      const status = r.detected ? 'detected' : 'not detected';
      lines.push(`## ${r.displayName} (${status})`);
      lines.push(`Config path: ${r.configPath}`);
      lines.push('```' + r.format);
      lines.push(r.snippet);
      lines.push('```');
      lines.push('');
    }
  } else {
    const modified = results.filter((r) => r.action === 'updated' || r.action === 'created');
    const failed = results.filter((r) => r.action === 'error');

    if (modified.length === 0 && failed.length === 0) {
      lines.push('No supported local MCP clients were detected on this machine.');
      lines.push('Use `--client <name>` to write a specific client config, or paste one of the snippets below:');
      lines.push('');
      for (const r of results) {
        lines.push(`## ${r.displayName}`);
        lines.push(`Config path: ${r.configPath}`);
        lines.push('```' + r.format);
        lines.push(r.snippet);
        lines.push('```');
        lines.push('');
      }
    } else {
      lines.push('agy-mcp setup summary:');
      lines.push('');
      for (const r of results) {
        if (r.action === 'updated') {
          lines.push(`[updated] ${r.displayName}: ${r.configPath}`);
          if (r.backupPath) {
            lines.push(`          backup: ${r.backupPath}`);
          }
        } else if (r.action === 'created') {
          lines.push(`[created] ${r.displayName}: ${r.configPath}`);
        } else if (r.action === 'skipped') {
          lines.push(`[skipped] ${r.displayName} (not detected)`);
        } else if (r.action === 'error') {
          lines.push(`[error]   ${r.displayName}: ${r.error}`);
        }
      }
      lines.push('');
      lines.push('Restart your MCP client(s) to load the `agy-mcp` server.');
    }
  }

  writeStdout(`${lines.join('\n')}\n`);
  if (hasErrors) {
    writeStderr('One or more client configurations could not be updated. Existing files were left intact.\n');
  }

  return { dryRun, results, hasErrors };
}
