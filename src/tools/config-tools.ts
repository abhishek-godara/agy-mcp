import fsPromises from 'node:fs/promises';
import path from 'node:path';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import type { AppConfig } from '../config.js';
import {
  assertCallerIsAdmin,
  resolveCallerAccess,
} from '../security/access-policy.js';
import { getCurrentToolExtra } from '../security/caller-context.js';
import {
  assertSafeWindowsPath,
  inspectShellCommand,
  runGuardedTool,
} from '../security/guardrails.js';
import {
  assertInsideRoot,
  backupFile,
  getErrnoCode,
  pathExists,
  readJsonFileOrDefault,
  resolveCanonicalPath,
  writeFileWithBackup,
  writeJsonFile,
} from '../utils/fs-safe.js';
import { redactSensitive } from '../utils/logger.js';
import { isPlainObject } from '../utils/patterns.js';
import {
  assertSafeSegmentName,
  resolveExistingProjectDir,
  type WorkspaceToolDeps,
} from './project-tools.js';
import { jsonResult } from './tool-result.js';

const ScopeSchema = z.enum(['global', 'project']);
type ConfigScope = z.infer<typeof ScopeSchema>;

const EffortSchema = z.enum(['low', 'medium', 'high', 'xhigh', 'max']);
const SettingsAgentModeSchema = z.enum(['default', 'accept-edits', 'auto', 'plan']);

const HookHandlerSchema = z
  .object({
    type: z.literal('command').optional(),
    command: z.string().trim().min(1, 'Hook handler command must not be empty'),
    timeout: z.number().int().positive().max(3600).optional(),
  })
  .strict();

const HookMatcherGroupSchema = z
  .object({
    matcher: z.string(),
    hooks: z.array(HookHandlerSchema).min(1, 'Matcher group must contain at least one hook'),
  })
  .strict();

const HookHandlerToolSchema = z.object({
  type: z.enum(['command']).optional(),
  command: z.string().trim().min(1, 'Hook handler command must not be empty'),
  timeout: z.number().int().positive().max(3600).optional(),
});

const HookMatcherGroupToolSchema = z.object({
  matcher: z.string(),
  hooks: z.array(HookHandlerToolSchema).min(1, 'Matcher group must contain at least one hook'),
});

const HookToolConfigInputSchema = z.object({
  id: z.string().optional().describe('Optional hook identifier if hook_id is omitted'),
  name: z.string().optional().describe('Optional hook identifier alias if hook_id is omitted'),
  enabled: z.boolean().optional(),
  SessionStart: z.array(HookHandlerToolSchema).optional(),
  PreInvocation: z.array(HookHandlerToolSchema).optional(),
  PostInvocation: z.array(HookHandlerToolSchema).optional(),
  Stop: z.array(HookHandlerToolSchema).optional(),
  PreToolUse: z.array(HookMatcherGroupToolSchema).optional(),
  PostToolUse: z.array(HookMatcherGroupToolSchema).optional(),
});

const HookSpecSchema = z
  .object({
    enabled: z.boolean().optional(),
    SessionStart: z.array(HookHandlerSchema).optional(),
    PreInvocation: z.array(HookHandlerSchema).optional(),
    PostInvocation: z.array(HookHandlerSchema).optional(),
    Stop: z.array(HookHandlerSchema).optional(),
    PreToolUse: z.array(HookMatcherGroupSchema).optional(),
    PostToolUse: z.array(HookMatcherGroupSchema).optional(),
  })
  .strict()
  .refine(
    (spec) =>
      spec.SessionStart !== undefined ||
      spec.PreInvocation !== undefined ||
      spec.PostInvocation !== undefined ||
      spec.Stop !== undefined ||
      spec.PreToolUse !== undefined ||
      spec.PostToolUse !== undefined,
    {
      message:
        'Hook configuration must define at least one event array (SessionStart, PreInvocation, PostInvocation, Stop, PreToolUse, or PostToolUse)',
    }
  );

const McpToolSettingsSchema = z
  .object({
    eager: z.boolean().optional(),
    background: z.enum(['off', 'always']).optional(),
  })
  .passthrough();

const McpOAuthSchema = z
  .object({
    clientId: z.string().min(1),
    clientSecret: z.string().optional(),
  })
  .passthrough();

function isHttpUrl(value: string): boolean {
  try {
    const parsed = new URL(value);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

const McpOAuthToolInputSchema = z.object({
  clientId: z.string().min(1),
  clientSecret: z.string().optional(),
});

const McpServerToolConfigInputSchema = z.object({
  command: z.string().trim().min(1).optional().describe('Stdio executable command'),
  args: z.array(z.string()).optional().describe('Stdio command arguments'),
  cwd: z.string().trim().min(1).optional().describe('Stdio working directory'),
  env_json: z
    .string()
    .optional()
    .describe('Optional JSON object string of environment variables (e.g. {"API_KEY":"..."})'),
  url: z.string().trim().optional().describe('Remote Streamable HTTP server URL'),
  serverUrl: z.string().trim().optional().describe('Alias for remote Streamable HTTP server URL'),
  headers_json: z
    .string()
    .optional()
    .describe('Optional JSON object string of HTTP headers'),
  authProviderType: z.string().trim().min(1).optional(),
  oauth: McpOAuthToolInputSchema.optional(),
  disabled: z.boolean().optional(),
  enabledTools: z.array(z.string()).optional(),
  disabledTools: z.array(z.string()).optional(),
  tools_json: z
    .string()
    .optional()
    .describe('Optional JSON object string mapping tool names to { eager?, background? }'),
  timeoutSeconds: z.number().int().optional(),
});

function parseJsonObjectField(raw: string | undefined, fieldName: string): Record<string, unknown> | undefined {
  if (raw === undefined) {
    return undefined;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(
      `${fieldName} must be valid JSON: ${err instanceof Error ? err.message : String(err)}`
    );
  }
  if (!isPlainObject(parsed)) {
    throw new Error(`${fieldName} must be a JSON object`);
  }
  return parsed;
}

const McpServerConfigSchema = z
  .object({
    command: z.string().trim().min(1).optional(),
    args: z.array(z.string()).optional(),
    env: z.record(z.string(), z.string()).optional(),
    cwd: z.string().trim().min(1).optional(),
    url: z.string().trim().refine(isHttpUrl, 'url must be a valid http or https URL').optional(),
    serverUrl: z
      .string()
      .trim()
      .refine(isHttpUrl, 'serverUrl must be a valid http or https URL')
      .optional(),
    headers: z.record(z.string(), z.string()).optional(),
    authProviderType: z.string().trim().min(1).optional(),
    oauth: McpOAuthSchema.optional(),
    disabled: z.boolean().optional(),
    enabledTools: z.array(z.string()).optional(),
    disabledTools: z.array(z.string()).optional(),
    tools: z.record(z.string(), McpToolSettingsSchema).optional(),
    timeoutSeconds: z.number().int().optional(),
  })
  .passthrough()
  .superRefine((cfg, ctx) => {
    const hasStdio = cfg.command !== undefined;
    const hasRemote = cfg.url !== undefined || cfg.serverUrl !== undefined;

    if (!hasStdio && !hasRemote) {
      ctx.addIssue({
        code: 'custom',
        message: 'MCP server config must specify either stdio "command" or remote "url"/"serverUrl"',
      });
    }
    if (hasStdio && hasRemote) {
      ctx.addIssue({
        code: 'custom',
        message: 'MCP server config cannot mix stdio "command" with remote "url"/"serverUrl"',
      });
    }
    if (cfg.command !== undefined && /[\x00\r\n]/.test(cfg.command)) {
      ctx.addIssue({
        code: 'custom',
        message: 'MCP server command must not contain null bytes or newlines',
      });
    }
    if (cfg.cwd !== undefined && cfg.cwd.includes('\0')) {
      ctx.addIssue({
        code: 'custom',
        message: 'MCP server cwd must not contain null bytes',
      });
    }
  });

interface ScopeContext {
  scope: ConfigScope;
  geminiHomeDir: string;
  configRoot: string;
  writeAllowedRoot: string;
  projectDir?: string;
}

const ALLOWLIST_FALLBACK_REASON = 'command outside strict unconfirmed read-only allowlist';

function assertSafeHookCommands(spec: z.infer<typeof HookSpecSchema>, confirm?: boolean): void {
  const handlers: Array<{ command: string }> = [
    ...(spec.SessionStart ?? []),
    ...(spec.PreInvocation ?? []),
    ...(spec.PostInvocation ?? []),
    ...(spec.Stop ?? []),
  ];
  for (const group of [...(spec.PreToolUse ?? []), ...(spec.PostToolUse ?? [])]) {
    handlers.push(...group.hooks);
  }
  for (const handler of handlers) {
    if (/[\x00\r\n]/.test(handler.command)) {
      throw new Error('Hook command must not contain null bytes or newlines');
    }
    const verdict = inspectShellCommand(handler.command);
    if (!verdict.allowed) {
      throw new Error(`Blocked unsafe hook command: ${verdict.blockedReason ?? 'disallowed command'}`);
    }
    const destructiveReasons = verdict.reasons.filter((r) => r !== ALLOWLIST_FALLBACK_REASON);
    if (destructiveReasons.length > 0 && confirm !== true) {
      throw new Error(
        `Refusing potentially destructive hook command without confirm=true (${destructiveReasons.join(', ')}). Re-run with confirm=true after verifying the command.`
      );
    }
  }
}

async function resolveScopeContext(
  config: AppConfig,
  scope: ConfigScope,
  projectPath?: string
): Promise<ScopeContext> {
  const geminiHomeDir = resolveCanonicalPath(config.geminiHomeDir);
  const caller = await resolveCallerAccess(config, getCurrentToolExtra());

  if (scope === 'global') {
    assertCallerIsAdmin(caller, 'reading or modifying global Antigravity configuration');
    if (projectPath !== undefined && projectPath.trim().length > 0) {
      assertInsideRoot(projectPath, config.allowedWorkspaceRoot, { allowRoot: true });
    }
    const configRoot = assertInsideRoot(path.join(geminiHomeDir, 'config'), geminiHomeDir, {
      allowRoot: false,
    });
    return {
      scope: 'global',
      geminiHomeDir,
      configRoot,
      writeAllowedRoot: geminiHomeDir,
    };
  }

  if (typeof projectPath !== 'string' || projectPath.trim().length === 0) {
    throw new Error('project_path is required when scope is "project"');
  }

  const projectDir = await resolveExistingProjectDir(
    projectPath,
    config.allowedWorkspaceRoot,
    caller,
    config
  );
  const configRoot = assertInsideRoot(path.join(projectDir, '.agents'), projectDir, {
    allowRoot: false,
  });
  return {
    scope: 'project',
    geminiHomeDir,
    configRoot,
    writeAllowedRoot: projectDir,
    projectDir,
  };
}

export async function readPlainJsonObject(
  filePath: string,
  allowedRoot: string
): Promise<Record<string, unknown>> {
  const data = await readJsonFileOrDefault<unknown>(filePath, {}, { allowedRoot });
  if (!isPlainObject(data)) {
    throw new Error(`Expected JSON object in "${filePath}"`);
  }
  return { ...data };
}

function assertValidMarkdownContent(content: string, label: string): void {
  if (typeof content !== 'string' || content.trim().length === 0) {
    throw new Error(`${label} content must be a non-empty string`);
  }
  if (content.includes('\0')) {
    throw new Error(`${label} content must not contain null bytes`);
  }
}

function stripYamlQuotes(value: string): string {
  const trimmed = value.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

export function parseMarkdownFrontmatter(markdown: string): {
  hasFrontmatter: boolean;
  fields: Record<string, string>;
} {
  const normalized = markdown.replace(/\r\n/g, '\n');
  if (!normalized.startsWith('---\n')) {
    return { hasFrontmatter: false, fields: {} };
  }
  const endIdx = normalized.indexOf('\n---', 4);
  if (endIdx === -1) {
    return { hasFrontmatter: false, fields: {} };
  }

  const block = normalized.slice(4, endIdx);
  const lines = block.split('\n');
  const fields: Record<string, string> = {};

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? '';
    const match = /^([A-Za-z_][A-Za-z0-9_-]*):\s*(.*)$/.exec(line);
    if (!match) {
      continue;
    }
    const key = match[1]!;
    const rest = match[2] ?? '';

    if (rest === '>' || rest === '>-' || rest === '|' || rest === '|-') {
      const collected: string[] = [];
      while (i + 1 < lines.length) {
        const nextLine = lines[i + 1] ?? '';
        if (nextLine.length > 0 && !/^\s+/.test(nextLine)) {
          break;
        }
        i++;
        collected.push(nextLine.trim());
      }
      fields[key] = collected.filter(Boolean).join(rest.startsWith('|') ? '\n' : ' ');
    } else {
      fields[key] = stripYamlQuotes(rest);
    }
  }

  return { hasFrontmatter: true, fields };
}

async function backupAndRemoveFile(
  filePath: string,
  allowedRoot: string
): Promise<{ path: string; backupPath: string | null }> {
  const canonicalTarget = assertInsideRoot(filePath, allowedRoot, { allowRoot: false });
  const stat = await fsPromises.lstat(canonicalTarget).catch((err: unknown) => {
    if (getErrnoCode(err) === 'ENOENT') {
      return null;
    }
    throw err;
  });

  if (!stat) {
    throw new Error(`File not found: ${canonicalTarget}`);
  }
  if (stat.isDirectory()) {
    throw new Error(`Expected file, found directory: ${canonicalTarget}`);
  }

  const backupPath = await backupFile(canonicalTarget);
  await fsPromises.unlink(canonicalTarget);
  return { path: canonicalTarget, backupPath };
}

interface MarkdownItemSummary {
  name: string;
  path: string;
  layout: 'file' | 'directory';
  frontmatter: Record<string, string>;
}

async function scanMarkdownDir(
  dirPath: string,
  allowedRoot: string,
  allowSubdirFileName?: string,
  options?: { directoryOnly?: boolean }
): Promise<MarkdownItemSummary[]> {
  let entries;
  try {
    entries = await fsPromises.readdir(dirPath, { withFileTypes: true });
  } catch (err) {
    if (getErrnoCode(err) === 'ENOENT') {
      return [];
    }
    throw err;
  }

  const results: MarkdownItemSummary[] = [];
  for (const entry of entries) {
    if (entry.name.startsWith('.')) {
      continue;
    }

    let entryPath: string;
    try {
      entryPath = assertInsideRoot(path.join(dirPath, entry.name), allowedRoot, {
        allowRoot: false,
      });
    } catch {
      continue;
    }

    const stat = await fsPromises.stat(entryPath).catch(() => null);
    if (!stat) {
      continue;
    }

    if (!options?.directoryOnly && stat.isFile() && entry.name.endsWith('.md')) {
      const raw = await fsPromises.readFile(entryPath, 'utf8');
      const parsed = parseMarkdownFrontmatter(raw);
      results.push({
        name: entry.name.slice(0, -3),
        path: entryPath,
        layout: 'file',
        frontmatter: parsed.fields,
      });
    } else if (stat.isDirectory() && allowSubdirFileName) {
      let nestedPath: string;
      try {
        nestedPath = assertInsideRoot(path.join(entryPath, allowSubdirFileName), allowedRoot, {
          allowRoot: false,
        });
      } catch {
        continue;
      }
      const nestedStat = await fsPromises.stat(nestedPath).catch(() => null);
      if (nestedStat && nestedStat.isFile()) {
        const raw = await fsPromises.readFile(nestedPath, 'utf8');
        const parsed = parseMarkdownFrontmatter(raw);
        results.push({
          name: entry.name,
          path: nestedPath,
          layout: 'directory',
          frontmatter: parsed.fields,
        });
      }
    }
  }

  results.sort((a, b) => a.name.localeCompare(b.name));
  return results;
}

async function removeJsonKeyEntry(opts: {
  config: AppConfig;
  scope: ConfigScope;
  projectPath?: string;
  fileName: string;
  fileNotFoundLabel: string;
  keyName: string;
  nestedMapKey?: string;
  notFoundMessage: (safeKey: string, filePath: string) => string;
}): Promise<{ scope: ConfigScope; path: string; backupPath: string | null }> {
  const ctx = await resolveScopeContext(opts.config, opts.scope, opts.projectPath);
  const filePath = assertInsideRoot(
    path.join(ctx.configRoot, opts.fileName),
    ctx.writeAllowedRoot,
    { allowRoot: false }
  );
  if (!(await pathExists(filePath))) {
    throw new Error(`${opts.fileNotFoundLabel}: ${filePath}`);
  }
  const doc = await readPlainJsonObject(filePath, ctx.writeAllowedRoot);
  const mapObj = opts.nestedMapKey
    ? isPlainObject(doc[opts.nestedMapKey])
      ? { ...(doc[opts.nestedMapKey] as Record<string, unknown>) }
      : {}
    : doc;
  if (!Object.hasOwn(mapObj, opts.keyName)) {
    throw new Error(opts.notFoundMessage(opts.keyName, filePath));
  }
  delete mapObj[opts.keyName];
  const nextDoc = opts.nestedMapKey ? { ...doc, [opts.nestedMapKey]: mapObj } : mapObj;
  const writeRes = await writeJsonFile(filePath, nextDoc, {
    allowedRoot: ctx.writeAllowedRoot,
  });
  return {
    scope: ctx.scope,
    path: writeRes.path,
    backupPath: writeRes.backupPath,
  };
}

function resolveAgentMarkdownPaths(
  ctx: ScopeContext,
  safeName: string
): { agentsDir: string; nestedAgentPath: string; flatAgentPath: string } {
  const agentsDir = assertInsideRoot(path.join(ctx.configRoot, 'agents'), ctx.writeAllowedRoot, {
    allowRoot: false,
  });
  return {
    agentsDir,
    nestedAgentPath: assertInsideRoot(
      path.join(agentsDir, safeName, 'agent.md'),
      ctx.writeAllowedRoot,
      { allowRoot: false }
    ),
    flatAgentPath: assertInsideRoot(path.join(agentsDir, `${safeName}.md`), ctx.writeAllowedRoot, {
      allowRoot: false,
    }),
  };
}

async function upsertMarkdownConfigEntity(
  config: AppConfig,
  opts: {
    scope: ConfigScope;
    name: string;
    content: string;
    project_path?: string;
    segmentLabel: string;
    contentLabel: string;
    resolveTargetPath: (ctx: ScopeContext, safeName: string) => Promise<string>;
    collectWarnings: (content: string) => string[];
  }
) {
  const safeName = assertSafeSegmentName(opts.name, opts.segmentLabel);
  assertValidMarkdownContent(opts.content, opts.contentLabel);

  const ctx = await resolveScopeContext(config, opts.scope, opts.project_path);
  const targetPath = await opts.resolveTargetPath(ctx, safeName);
  const writeRes = await writeFileWithBackup(targetPath, opts.content, {
    allowedRoot: ctx.writeAllowedRoot,
  });
  const warnings = opts.collectWarnings(opts.content);

  return jsonResult({
    scope: ctx.scope,
    name: safeName,
    path: writeRes.path,
    backupPath: writeRes.backupPath,
    updated: writeRes.backupPath !== null,
    ...(warnings.length > 0 ? { warnings } : {}),
  });
}

async function removeMarkdownConfigEntity(
  config: AppConfig,
  opts: {
    scope: ConfigScope;
    name: string;
    project_path?: string;
    segmentLabel: string;
    removeTargets: (
      ctx: ScopeContext,
      safeName: string
    ) => Promise<{
      primary: { path: string; backupPath: string | null };
      removedFiles?: Array<{ path: string; backupPath: string | null }>;
    }>;
  }
) {
  const safeName = assertSafeSegmentName(opts.name, opts.segmentLabel);
  const ctx = await resolveScopeContext(config, opts.scope, opts.project_path);
  const res = await opts.removeTargets(ctx, safeName);
  return jsonResult({
    removed: true,
    scope: ctx.scope,
    name: safeName,
    path: res.primary.path,
    backupPath: res.primary.backupPath,
    ...(res.removedFiles ? { removedFiles: res.removedFiles } : {}),
  });
}

export function registerConfigTools(
  server: McpServer,
  { config }: WorkspaceToolDeps
): void {
  // ---------------------------------------------------------------------------
  // Settings
  // ---------------------------------------------------------------------------
  server.registerTool(
    'get_settings',
    {
      title: 'Get Antigravity Settings',
      description:
        'Read Antigravity CLI settings (<geminiHomeDir>/antigravity-cli/settings.json), bridge preferences (<dataDir>/bridge-preferences.json), and app userSettings summary.',
    },
    async () =>
      runGuardedTool(
        config,
        { tool: 'get_settings', category: 'config', action: 'get_settings', mutating: false, requireAdmin: true },
        async () => {
        const geminiHomeDir = resolveCanonicalPath(config.geminiHomeDir);
        const dataDir = resolveCanonicalPath(config.dataDir);

        const cliSettingsPath = assertInsideRoot(
          path.join(geminiHomeDir, 'antigravity-cli', 'settings.json'),
          geminiHomeDir,
          { allowRoot: false }
        );
        const appConfigPath = assertInsideRoot(
          path.join(geminiHomeDir, 'config', 'config.json'),
          geminiHomeDir,
          { allowRoot: false }
        );
        const bridgePreferencesPath = assertInsideRoot(
          path.join(dataDir, 'bridge-preferences.json'),
          dataDir,
          { allowRoot: false }
        );

        const cliSettings = await readPlainJsonObject(cliSettingsPath, geminiHomeDir);
        const bridgePreferences = await readPlainJsonObject(bridgePreferencesPath, dataDir);
        const appConfig = await readJsonFileOrDefault<unknown>(appConfigPath, null, {
          allowedRoot: geminiHomeDir,
        });

        const appUserSettings =
          isPlainObject(appConfig) && isPlainObject(appConfig.userSettings)
            ? redactSensitive(appConfig.userSettings)
            : null;

        return jsonResult({
          paths: {
            cliSettingsPath,
            appConfigPath,
            bridgePreferencesPath,
          },
          cliSettings: redactSensitive(cliSettings),
          bridgePreferences: redactSensitive(bridgePreferences),
          appUserSettings,
        });
      })
  );

  server.registerTool(
    'update_model_or_mode',
    {
      title: 'Update Model, Mode, or Default Effort',
      description:
        'Update model and/or agentMode in <geminiHomeDir>/antigravity-cli/settings.json (with .bak backup), and persist defaultEffort in <dataDir>/bridge-preferences.json.',
      inputSchema: {
        model: z.string().trim().min(1).optional().describe('Model slug for agy CLI settings.json'),
        effort: EffortSchema.optional().describe(
          'Default effort level (low|medium|high|xhigh|max) persisted to bridge-preferences.json'
        ),
        mode: SettingsAgentModeSchema.optional().describe(
          'Agent mode for agy CLI settings.json ("default" | "accept-edits" | "auto" | "plan")'
        ),
      },
    },
    async ({ model, effort, mode }) =>
      runGuardedTool(
        config,
        {
          tool: 'update_model_or_mode',
          category: 'config',
          action: 'update_model_or_mode',
          requireAdmin: true,
          requestDetails: { model, effort, mode },
        },
        async () => {
        if (model === undefined && effort === undefined && mode === undefined) {
          throw new Error('Provide at least one of "model", "effort", or "mode" to update');
        }
        if (model !== undefined && /[\x00-\x1f\x7f]/.test(model)) {
          throw new Error('Invalid model slug: must not contain control characters or null bytes');
        }

        const geminiHomeDir = resolveCanonicalPath(config.geminiHomeDir);
        const dataDir = resolveCanonicalPath(config.dataDir);

        const cliSettingsPath = assertInsideRoot(
          path.join(geminiHomeDir, 'antigravity-cli', 'settings.json'),
          geminiHomeDir,
          { allowRoot: false }
        );
        const bridgePreferencesPath = assertInsideRoot(
          path.join(dataDir, 'bridge-preferences.json'),
          dataDir,
          { allowRoot: false }
        );

        let cliSettings = await readPlainJsonObject(cliSettingsPath, geminiHomeDir);
        let cliSettingsBackupPath: string | null = null;
        if (model !== undefined || mode !== undefined) {
          if (model !== undefined) {
            cliSettings.model = model;
          }
          if (mode !== undefined) {
            cliSettings.agentMode = mode === 'default' ? '' : mode;
          }
          const writeRes = await writeJsonFile(cliSettingsPath, cliSettings, {
            allowedRoot: geminiHomeDir,
          });
          cliSettingsBackupPath = writeRes.backupPath;
        }

        let bridgePreferences = await readPlainJsonObject(bridgePreferencesPath, dataDir);
        let bridgePreferencesBackupPath: string | null = null;
        if (effort !== undefined) {
          bridgePreferences = {
            ...bridgePreferences,
            defaultEffort: effort,
            updatedAt: new Date().toISOString(),
          };
          const writeRes = await writeJsonFile(bridgePreferencesPath, bridgePreferences, {
            allowedRoot: dataDir,
          });
          bridgePreferencesBackupPath = writeRes.backupPath;
        }

        const note =
          effort !== undefined
            ? "Note: agy CLI 1.5.11 has no 'effort' key in settings.json; defaultEffort was saved to bridge-preferences.json and is applied per run via '--effort'."
            : "Note: agy CLI 1.5.11 applies 'effort' per run via '--effort' rather than settings.json.";

        return jsonResult({
          updated: true,
          paths: {
            cliSettingsPath,
            bridgePreferencesPath,
          },
          cliSettings: redactSensitive(cliSettings),
          bridgePreferences: redactSensitive(bridgePreferences),
          backups: {
            cliSettingsBackupPath,
            bridgePreferencesBackupPath,
          },
          note,
        });
      })
  );

  // ---------------------------------------------------------------------------
  // MCP Servers
  // ---------------------------------------------------------------------------
  server.registerTool(
    'list_mcp_servers',
    {
      title: 'List MCP Servers',
      description:
        'List configured MCP servers from global (<geminiHomeDir>/config/mcp_config.json) or project (<project_path>/.agents/mcp_config.json) config.',
      inputSchema: {
        scope: ScopeSchema.describe('Configuration scope: "global" or "project"'),
        project_path: z
          .string()
          .optional()
          .describe('Project directory inside allowedWorkspaceRoot (required when scope="project")'),
      },
    },
    async ({ scope, project_path }, extra) =>
      runGuardedTool(
        config,
        {
          tool: 'list_mcp_servers',
          category: 'config',
          action: scope,
          workingDir: project_path,
          mutating: false,
          extra,
        },
        async () => {
        const ctx = await resolveScopeContext(config, scope, project_path);
        const filePath = assertInsideRoot(
          path.join(ctx.configRoot, 'mcp_config.json'),
          ctx.writeAllowedRoot,
          { allowRoot: false }
        );
        const doc = await readPlainJsonObject(filePath, ctx.writeAllowedRoot);
        const servers = isPlainObject(doc.mcpServers) ? doc.mcpServers : {};

        return jsonResult({
          scope: ctx.scope,
          path: filePath,
          count: Object.keys(servers).length,
          mcpServers: redactSensitive(servers),
        });
      })
  );

  server.registerTool(
    'add_mcp_server',
    {
      title: 'Add or Update MCP Server',
      description:
        'Add or update a stdio or Streamable HTTP MCP server entry in mcp_config.json (global or project scope) with automatic .bak backup.',
      inputSchema: {
        scope: ScopeSchema.describe('Configuration scope: "global" or "project"'),
        name: z.string().min(1).describe('MCP server identifier'),
        config: McpServerToolConfigInputSchema.describe(
          'MCP server configuration (stdio: { command, args?, env_json?, cwd? } or remote: { url|serverUrl, headers_json?, oauth?, ... })'
        ),
        project_path: z
          .string()
          .optional()
          .describe('Project directory inside allowedWorkspaceRoot (required when scope="project")'),
      },
    },
    async ({ scope, name, config: serverConfig, project_path }, extra) =>
      runGuardedTool(
        config,
        {
          tool: 'add_mcp_server',
          category: 'config',
          action: scope,
          target: name,
          workingDir: project_path,
          mutating: true,
          requireAdmin: true,
          extra,
        },
        async () => {
        const safeName = assertSafeSegmentName(name, 'MCP server name');
        const normalizedInput: Record<string, unknown> = { ...serverConfig };
        const parsedEnv = parseJsonObjectField(serverConfig.env_json, 'config.env_json');
        const parsedHeaders = parseJsonObjectField(serverConfig.headers_json, 'config.headers_json');
        const parsedTools = parseJsonObjectField(serverConfig.tools_json, 'config.tools_json');
        delete normalizedInput.env_json;
        delete normalizedInput.headers_json;
        delete normalizedInput.tools_json;
        if (parsedEnv !== undefined) {
          normalizedInput.env = parsedEnv;
        }
        if (parsedHeaders !== undefined) {
          normalizedInput.headers = parsedHeaders;
        }
        if (parsedTools !== undefined) {
          normalizedInput.tools = parsedTools;
        }

        const parsedServerConfig = McpServerConfigSchema.parse(normalizedInput);
        if (parsedServerConfig.cwd !== undefined) {
          const safeCwd = assertSafeWindowsPath(parsedServerConfig.cwd, config);
          assertInsideRoot(safeCwd, config.allowedWorkspaceRoot, { allowRoot: true });
        }
        const ctx = await resolveScopeContext(config, scope, project_path);
        const filePath = assertInsideRoot(
          path.join(ctx.configRoot, 'mcp_config.json'),
          ctx.writeAllowedRoot,
          { allowRoot: false }
        );

        const doc = await readPlainJsonObject(filePath, ctx.writeAllowedRoot);
        const existingServers = isPlainObject(doc.mcpServers) ? { ...doc.mcpServers } : {};
        existingServers[safeName] = parsedServerConfig;
        const nextDoc = {
          ...doc,
          mcpServers: existingServers,
        };

        const writeRes = await writeJsonFile(filePath, nextDoc, {
          allowedRoot: ctx.writeAllowedRoot,
        });

        return jsonResult({
          added: true,
          scope: ctx.scope,
          path: writeRes.path,
          backupPath: writeRes.backupPath,
          name: safeName,
          server: redactSensitive(parsedServerConfig),
        });
      })
  );

  server.registerTool(
    'remove_mcp_server',
    {
      title: 'Remove MCP Server',
      description:
        'Remove an MCP server from global or project mcp_config.json with automatic .bak backup.',
      inputSchema: {
        scope: ScopeSchema.describe('Configuration scope: "global" or "project"'),
        name: z.string().min(1).describe('MCP server identifier to remove'),
        project_path: z
          .string()
          .optional()
          .describe('Project directory inside allowedWorkspaceRoot (required when scope="project")'),
      },
    },
    async ({ scope, name, project_path }, extra) =>
      runGuardedTool(
        config,
        {
          tool: 'remove_mcp_server',
          category: 'config',
          action: scope,
          target: name,
          workingDir: project_path,
          mutating: true,
          requireAdmin: true,
          extra,
        },
        async () => {
        const safeName = assertSafeSegmentName(name, 'MCP server name');
        const removed = await removeJsonKeyEntry({
          config,
          scope,
          projectPath: project_path,
          fileName: 'mcp_config.json',
          fileNotFoundLabel: 'MCP config file not found',
          keyName: safeName,
          nestedMapKey: 'mcpServers',
          notFoundMessage: (k, p) => `MCP server "${k}" not found in ${p}`,
        });

        return jsonResult({
          removed: true,
          scope: removed.scope,
          path: removed.path,
          backupPath: removed.backupPath,
          name: safeName,
        });
      })
  );

  // ---------------------------------------------------------------------------
  // Hooks
  // ---------------------------------------------------------------------------
  server.registerTool(
    'list_hooks',
    {
      title: 'List Lifecycle Hooks',
      description:
        'List configured Antigravity hooks from global (<geminiHomeDir>/config/hooks.json) or project (<project_path>/.agents/hooks.json).',
      inputSchema: {
        scope: ScopeSchema.describe('Configuration scope: "global" or "project"'),
        project_path: z
          .string()
          .optional()
          .describe('Project directory inside allowedWorkspaceRoot (required when scope="project")'),
      },
    },
    async ({ scope, project_path }, extra) =>
      runGuardedTool(
        config,
        {
          tool: 'list_hooks',
          category: 'config',
          action: scope,
          workingDir: project_path,
          mutating: false,
          extra,
        },
        async () => {
        const ctx = await resolveScopeContext(config, scope, project_path);
        const filePath = assertInsideRoot(
          path.join(ctx.configRoot, 'hooks.json'),
          ctx.writeAllowedRoot,
          { allowRoot: false }
        );
        const hooks = await readPlainJsonObject(filePath, ctx.writeAllowedRoot);

        return jsonResult({
          scope: ctx.scope,
          path: filePath,
          count: Object.keys(hooks).length,
          hooks: redactSensitive(hooks),
        });
      })
  );

  server.registerTool(
    'add_hook',
    {
      title: 'Add or Update Lifecycle Hook',
      description:
        'Add or update a lifecycle hook in global or project hooks.json (accepts hook_id or hook_config.{id,name}) with schema validation and .bak backup.',
      inputSchema: {
        scope: ScopeSchema.describe('Configuration scope: "global" or "project"'),
        hook_config: HookToolConfigInputSchema.describe(
          'Hook specification matching Antigravity hooks.json schema (optionally carrying id or name)'
        ),
        hook_id: z.string().optional().describe('Explicit hook identifier (top-level key in hooks.json)'),
        project_path: z
          .string()
          .optional()
          .describe('Project directory inside allowedWorkspaceRoot (required when scope="project")'),
        confirm: z
          .boolean()
          .optional()
          .describe('Required=true if the hook command contains destructive or network/process commands'),
      },
    },
    async ({ scope, hook_config, hook_id, project_path, confirm }, extra) =>
      runGuardedTool(
        config,
        {
          tool: 'add_hook',
          category: 'config',
          action: scope,
          target: hook_id ?? hook_config.id ?? hook_config.name,
          workingDir: project_path,
          confirm,
          mutating: true,
          requireAdmin: true,
          extra,
        },
        async () => {
        const embeddedId =
          typeof hook_config.id === 'string'
            ? hook_config.id
            : typeof hook_config.name === 'string'
              ? hook_config.name
              : undefined;

        if (hook_id !== undefined && embeddedId !== undefined && hook_id !== embeddedId) {
          throw new Error(
            `Conflicting hook_id "${hook_id}" and hook_config id/name "${embeddedId}"`
          );
        }

        const resolvedHookId = assertSafeSegmentName(hook_id ?? embeddedId ?? '', 'hook_id');
        const specCandidate: Record<string, unknown> = { ...hook_config };
        delete specCandidate.id;
        delete specCandidate.name;

        const validatedSpec = HookSpecSchema.parse(specCandidate);
        assertSafeHookCommands(validatedSpec, confirm);

        const ctx = await resolveScopeContext(config, scope, project_path);
        const filePath = assertInsideRoot(
          path.join(ctx.configRoot, 'hooks.json'),
          ctx.writeAllowedRoot,
          { allowRoot: false }
        );

        const hooks = await readPlainJsonObject(filePath, ctx.writeAllowedRoot);
        hooks[resolvedHookId] = validatedSpec;

        const writeRes = await writeJsonFile(filePath, hooks, {
          allowedRoot: ctx.writeAllowedRoot,
        });

        return jsonResult({
          added: true,
          scope: ctx.scope,
          path: writeRes.path,
          backupPath: writeRes.backupPath,
          hook_id: resolvedHookId,
          hook: redactSensitive(validatedSpec),
        });
      })
  );

  server.registerTool(
    'remove_hook',
    {
      title: 'Remove Lifecycle Hook',
      description:
        'Remove a hook entry by hook_id from global or project hooks.json with automatic .bak backup.',
      inputSchema: {
        scope: ScopeSchema.describe('Configuration scope: "global" or "project"'),
        hook_id: z.string().min(1).describe('Hook identifier key to remove from hooks.json'),
        project_path: z
          .string()
          .optional()
          .describe('Project directory inside allowedWorkspaceRoot (required when scope="project")'),
      },
    },
    async ({ scope, hook_id, project_path }, extra) =>
      runGuardedTool(
        config,
        {
          tool: 'remove_hook',
          category: 'config',
          action: scope,
          target: hook_id,
          workingDir: project_path,
          mutating: true,
          requireAdmin: true,
          extra,
        },
        async () => {
        const safeHookId = assertSafeSegmentName(hook_id, 'hook_id');
        const removed = await removeJsonKeyEntry({
          config,
          scope,
          projectPath: project_path,
          fileName: 'hooks.json',
          fileNotFoundLabel: 'Hooks config file not found',
          keyName: safeHookId,
          notFoundMessage: (k, p) => `Hook "${k}" not found in ${p}`,
        });

        return jsonResult({
          removed: true,
          scope: removed.scope,
          path: removed.path,
          backupPath: removed.backupPath,
          hook_id: safeHookId,
        });
      })
  );

  // ---------------------------------------------------------------------------
  // Skills
  // ---------------------------------------------------------------------------
  server.registerTool(
    'list_skills',
    {
      title: 'List Skills',
      description:
        'List Antigravity skills for global scope (config/skills, antigravity-cli/skills, skills) or project scope (<project_path>/.agents/skills).',
      inputSchema: {
        scope: ScopeSchema.describe('Configuration scope: "global" or "project"'),
        project_path: z
          .string()
          .optional()
          .describe('Project directory inside allowedWorkspaceRoot (required when scope="project")'),
      },
    },
    async ({ scope, project_path }, extra) =>
      runGuardedTool(
        config,
        {
          tool: 'list_skills',
          category: 'config',
          action: scope,
          workingDir: project_path,
          mutating: false,
          extra,
        },
        async () => {
        const ctx = await resolveScopeContext(config, scope, project_path);
        const skillDirs =
          ctx.scope === 'global'
            ? [
                path.join(ctx.geminiHomeDir, 'config', 'skills'),
                path.join(ctx.geminiHomeDir, 'antigravity-cli', 'skills'),
                path.join(ctx.geminiHomeDir, 'skills'),
              ]
            : [path.join(ctx.configRoot, 'skills')];

        const validatedDirs = skillDirs.map((dir) =>
          assertInsideRoot(dir, ctx.writeAllowedRoot, { allowRoot: false })
        );

        const allSkills: Array<{
          name: string;
          folderName: string;
          description: string | null;
          path: string;
          sourceDir: string;
        }> = [];
        for (const dir of validatedDirs) {
          const items = await scanMarkdownDir(dir, ctx.writeAllowedRoot, 'SKILL.md', {
            directoryOnly: true,
          });
          allSkills.push(
            ...items.map((item) => ({
              name: item.frontmatter.name || item.name,
              folderName: item.name,
              description: item.frontmatter.description || null,
              path: item.path,
              sourceDir: dir,
            }))
          );
        }

        return jsonResult({
          scope: ctx.scope,
          directories: validatedDirs,
          count: allSkills.length,
          skills: allSkills,
        });
      })
  );

  server.registerTool(
    'add_or_update_skill',
    {
      title: 'Add or Update Skill',
      description:
        'Create or update <name>/SKILL.md in global (<geminiHomeDir>/config/skills) or project (<project_path>/.agents/skills) with .bak backup.',
      inputSchema: {
        scope: ScopeSchema.describe('Configuration scope: "global" or "project"'),
        name: z.string().min(1).describe('Skill folder name'),
        content: z.string().min(1).describe('Full SKILL.md markdown content'),
        project_path: z
          .string()
          .optional()
          .describe('Project directory inside allowedWorkspaceRoot (required when scope="project")'),
      },
    },
    async ({ scope, name, content, project_path }, extra) =>
      runGuardedTool(
        config,
        {
          tool: 'add_or_update_skill',
          category: 'config',
          action: scope,
          target: name,
          workingDir: project_path,
          mutating: true,
          extra,
        },
        async () =>
          upsertMarkdownConfigEntity(config, {
            scope,
            name,
            content,
            project_path,
            segmentLabel: 'skill name',
            contentLabel: 'Skill',
            resolveTargetPath: async (ctx, safeName) =>
              assertInsideRoot(
                path.join(ctx.configRoot, 'skills', safeName, 'SKILL.md'),
                ctx.writeAllowedRoot,
                { allowRoot: false }
              ),
            collectWarnings: (raw) => {
              const parsed = parseMarkdownFrontmatter(raw);
              if (!parsed.hasFrontmatter || !parsed.fields.name || !parsed.fields.description) {
                return [
                  'SKILL.md is recommended to include YAML frontmatter with "name" and "description" fields.',
                ];
              }
              return [];
            },
          })
      )
  );

  server.registerTool(
    'remove_skill',
    {
      title: 'Remove Skill',
      description:
        'Remove a skill SKILL.md from global (<geminiHomeDir>/config/skills) or project (<project_path>/.agents/skills) after creating a .bak backup.',
      inputSchema: {
        scope: ScopeSchema.describe('Configuration scope: "global" or "project"'),
        name: z.string().min(1).describe('Skill folder name to remove'),
        project_path: z
          .string()
          .optional()
          .describe('Project directory inside allowedWorkspaceRoot (required when scope="project")'),
      },
    },
    async ({ scope, name, project_path }, extra) =>
      runGuardedTool(
        config,
        {
          tool: 'remove_skill',
          category: 'config',
          action: scope,
          target: name,
          workingDir: project_path,
          mutating: true,
          extra,
        },
        async () =>
          removeMarkdownConfigEntity(config, {
            scope,
            name,
            project_path,
            segmentLabel: 'skill name',
            removeTargets: async (ctx, safeName) => {
              const skillMdPath = assertInsideRoot(
                path.join(ctx.configRoot, 'skills', safeName, 'SKILL.md'),
                ctx.writeAllowedRoot,
                { allowRoot: false }
              );
              const primary = await backupAndRemoveFile(skillMdPath, ctx.writeAllowedRoot);
              return { primary };
            },
          })
      )
  );

  // ---------------------------------------------------------------------------
  // Custom Agents
  // ---------------------------------------------------------------------------
  server.registerTool(
    'list_custom_agents',
    {
      title: 'List Custom Agents',
      description:
        'List custom agents (<name>.md or <name>/agent.md) in global (<geminiHomeDir>/config/agents) or project (<project_path>/.agents/agents).',
      inputSchema: {
        scope: ScopeSchema.describe('Configuration scope: "global" or "project"'),
        project_path: z
          .string()
          .optional()
          .describe('Project directory inside allowedWorkspaceRoot (required when scope="project")'),
      },
    },
    async ({ scope, project_path }, extra) =>
      runGuardedTool(
        config,
        {
          tool: 'list_custom_agents',
          category: 'config',
          action: scope,
          workingDir: project_path,
          mutating: false,
          extra,
        },
        async () => {
        const ctx = await resolveScopeContext(config, scope, project_path);
        const agentsDir = assertInsideRoot(
          path.join(ctx.configRoot, 'agents'),
          ctx.writeAllowedRoot,
          { allowRoot: false }
        );
        const agents = await scanMarkdownDir(agentsDir, ctx.writeAllowedRoot, 'agent.md');

        return jsonResult({
          scope: ctx.scope,
          path: agentsDir,
          count: agents.length,
          agents,
        });
      })
  );

  server.registerTool(
    'add_or_update_custom_agent',
    {
      title: 'Add or Update Custom Agent',
      description:
        'Create or update a custom agent markdown file (<name>.md or existing <name>/agent.md) in global or project scope with .bak backup.',
      inputSchema: {
        scope: ScopeSchema.describe('Configuration scope: "global" or "project"'),
        name: z.string().min(1).describe('Custom agent identifier'),
        content: z.string().min(1).describe('Custom agent markdown content (frontmatter + system prompt)'),
        project_path: z
          .string()
          .optional()
          .describe('Project directory inside allowedWorkspaceRoot (required when scope="project")'),
      },
    },
    async ({ scope, name, content, project_path }, extra) =>
      runGuardedTool(
        config,
        {
          tool: 'add_or_update_custom_agent',
          category: 'config',
          action: scope,
          target: name,
          workingDir: project_path,
          mutating: true,
          extra,
        },
        async () =>
          upsertMarkdownConfigEntity(config, {
            scope,
            name,
            content,
            project_path,
            segmentLabel: 'agent name',
            contentLabel: 'Custom agent',
            resolveTargetPath: async (ctx, safeName) => {
              const { nestedAgentPath, flatAgentPath } = resolveAgentMarkdownPaths(ctx, safeName);
              return (await pathExists(nestedAgentPath)) ? nestedAgentPath : flatAgentPath;
            },
            collectWarnings: (raw) => {
              const parsed = parseMarkdownFrontmatter(raw);
              if (!parsed.hasFrontmatter || !parsed.fields.name || !parsed.fields.description) {
                return [
                  'Custom agent markdown is recommended to include YAML frontmatter with "name" and "description" fields.',
                ];
              }
              return [];
            },
          })
      )
  );

  server.registerTool(
    'remove_custom_agent',
    {
      title: 'Remove Custom Agent',
      description:
        'Remove a custom agent (<name>.md or <name>/agent.md) in global or project scope after creating a .bak backup.',
      inputSchema: {
        scope: ScopeSchema.describe('Configuration scope: "global" or "project"'),
        name: z.string().min(1).describe('Custom agent identifier to remove'),
        project_path: z
          .string()
          .optional()
          .describe('Project directory inside allowedWorkspaceRoot (required when scope="project")'),
      },
    },
    async ({ scope, name, project_path }, extra) =>
      runGuardedTool(
        config,
        {
          tool: 'remove_custom_agent',
          category: 'config',
          action: scope,
          target: name,
          workingDir: project_path,
          mutating: true,
          extra,
        },
        async () =>
          removeMarkdownConfigEntity(config, {
            scope,
            name,
            project_path,
            segmentLabel: 'agent name',
            removeTargets: async (ctx, safeName) => {
              const { agentsDir, flatAgentPath, nestedAgentPath } = resolveAgentMarkdownPaths(
                ctx,
                safeName
              );
              const targets: string[] = [];
              if (await pathExists(flatAgentPath)) {
                targets.push(flatAgentPath);
              }
              if (await pathExists(nestedAgentPath)) {
                targets.push(nestedAgentPath);
              }
              if (targets.length === 0) {
                throw new Error(`Custom agent "${safeName}" not found in ${agentsDir}`);
              }
              const removedFiles: Array<{ path: string; backupPath: string | null }> = [];
              for (const target of targets) {
                removedFiles.push(await backupAndRemoveFile(target, ctx.writeAllowedRoot));
              }
              return { primary: removedFiles[0]!, removedFiles };
            },
          })
      )
  );

  // ---------------------------------------------------------------------------
  // Rules
  // ---------------------------------------------------------------------------
  server.registerTool(
    'list_rules',
    {
      title: 'List Rules',
      description:
        'List markdown rules in global (<geminiHomeDir>/config/rules/*.md) or project (<project_path>/.agents/rules/*.md).',
      inputSchema: {
        scope: ScopeSchema.describe('Configuration scope: "global" or "project"'),
        project_path: z
          .string()
          .optional()
          .describe('Project directory inside allowedWorkspaceRoot (required when scope="project")'),
      },
    },
    async ({ scope, project_path }, extra) =>
      runGuardedTool(
        config,
        {
          tool: 'list_rules',
          category: 'config',
          action: scope,
          workingDir: project_path,
          mutating: false,
          extra,
        },
        async () => {
        const ctx = await resolveScopeContext(config, scope, project_path);
        const rulesDir = assertInsideRoot(
          path.join(ctx.configRoot, 'rules'),
          ctx.writeAllowedRoot,
          { allowRoot: false }
        );
        const rules = await scanMarkdownDir(rulesDir, ctx.writeAllowedRoot);

        const rootCandidates =
          ctx.scope === 'global'
            ? [
                path.join(ctx.geminiHomeDir, 'AGENTS.md'),
                path.join(ctx.geminiHomeDir, 'GEMINI.md'),
                path.join(ctx.configRoot, 'AGENTS.md'),
                path.join(ctx.configRoot, 'GEMINI.md'),
              ]
            : [
                path.join(ctx.projectDir!, 'AGENTS.md'),
                path.join(ctx.projectDir!, 'GEMINI.md'),
                path.join(ctx.configRoot, 'AGENTS.md'),
                path.join(ctx.configRoot, 'GEMINI.md'),
              ];

        const rootRuleFiles: string[] = [];
        for (const candidate of rootCandidates) {
          const safeCandidate = assertInsideRoot(candidate, ctx.writeAllowedRoot, {
            allowRoot: false,
          });
          if (await pathExists(safeCandidate)) {
            rootRuleFiles.push(safeCandidate);
          }
        }

        return jsonResult({
          scope: ctx.scope,
          path: rulesDir,
          count: rules.length,
          rules,
          rootRuleFiles,
        });
      })
  );

  server.registerTool(
    'add_or_update_rule',
    {
      title: 'Add or Update Rule',
      description:
        'Create or update a rule markdown file (<name>.md) in global (<geminiHomeDir>/config/rules) or project (<project_path>/.agents/rules) with .bak backup.',
      inputSchema: {
        scope: ScopeSchema.describe('Configuration scope: "global" or "project"'),
        name: z.string().min(1).describe('Rule identifier (filename without .md)'),
        content: z.string().min(1).describe('Rule markdown content'),
        project_path: z
          .string()
          .optional()
          .describe('Project directory inside allowedWorkspaceRoot (required when scope="project")'),
      },
    },
    async ({ scope, name, content, project_path }, extra) =>
      runGuardedTool(
        config,
        {
          tool: 'add_or_update_rule',
          category: 'config',
          action: scope,
          target: name,
          workingDir: project_path,
          mutating: true,
          extra,
        },
        async () =>
          upsertMarkdownConfigEntity(config, {
            scope,
            name,
            content,
            project_path,
            segmentLabel: 'rule name',
            contentLabel: 'Rule',
            resolveTargetPath: async (ctx, safeName) =>
              assertInsideRoot(
                path.join(ctx.configRoot, 'rules', `${safeName}.md`),
                ctx.writeAllowedRoot,
                { allowRoot: false }
              ),
            collectWarnings: (raw) => {
              const parsed = parseMarkdownFrontmatter(raw);
              const warnings: string[] = [];
              if (!parsed.hasFrontmatter || !parsed.fields.trigger) {
                warnings.push(
                  'Rule files in rules/*.md should include YAML frontmatter with a "trigger" field (always_on | model_decision | glob | manual).'
                );
              }
              if (Buffer.byteLength(raw, 'utf8') > 24_000) {
                warnings.push('Rule file exceeds Antigravity 24,000-byte per-file truncation limit.');
              }
              return warnings;
            },
          })
      )
  );

  server.registerTool(
    'remove_rule',
    {
      title: 'Remove Rule',
      description:
        'Remove a rule file (<name>.md) from global or project rules directory after creating a .bak backup.',
      inputSchema: {
        scope: ScopeSchema.describe('Configuration scope: "global" or "project"'),
        name: z.string().min(1).describe('Rule identifier (filename without .md)'),
        project_path: z
          .string()
          .optional()
          .describe('Project directory inside allowedWorkspaceRoot (required when scope="project")'),
      },
    },
    async ({ scope, name, project_path }, extra) =>
      runGuardedTool(
        config,
        {
          tool: 'remove_rule',
          category: 'config',
          action: scope,
          target: name,
          workingDir: project_path,
          mutating: true,
          extra,
        },
        async () =>
          removeMarkdownConfigEntity(config, {
            scope,
            name,
            project_path,
            segmentLabel: 'rule name',
            removeTargets: async (ctx, safeName) => {
              const rulePath = assertInsideRoot(
                path.join(ctx.configRoot, 'rules', `${safeName}.md`),
                ctx.writeAllowedRoot,
                { allowRoot: false }
              );
              const primary = await backupAndRemoveFile(rulePath, ctx.writeAllowedRoot);
              return { primary };
            },
          })
      )
  );
}
