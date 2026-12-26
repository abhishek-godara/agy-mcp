import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import type { AppConfig } from './config.js';
import type { JobManager } from './jobs/manager.js';
import {
  extractCallerClientId,
  resolveCallerAccess,
  type CallerAccessContext,
} from './security/access-policy.js';
import { runWithToolExtra } from './security/caller-context.js';
import { registerAgentTools } from './tools/agent-tools.js';
import { registerAgyCliTools, type AgyCliToolsDeps } from './tools/agy-cli-tools.js';
import { registerConfigTools } from './tools/config-tools.js';
import { registerGitTools } from './tools/git-tools.js';
import { registerGuiTools, type GuiHelperExecFn } from './tools/gui-tools.js';
import type { CdpClientApi } from './tools/cdp-client.js';
import { registerHealthTools } from './tools/health-tools.js';
import { registerProjectTools } from './tools/project-tools.js';
import {
  buildServerInstructions,
  getToolVisibilityMetadata,
  isCallerRestricted,
  isToolVisible,
  resolveEffectiveToolProfile,
  resolveToolProfileGroups,
  type ToolVisibilityScope,
} from './tools/tool-visibility.js';
import { registerWindowsTools, type ShellExecFn } from './tools/windows-tools.js';

export interface CreateAgyMcpServerDeps {
  config: AppConfig;
  jobManager: JobManager;
  callerAccess?: CallerAccessContext;
  execAgyVersion?: () => Promise<string>;
  guiHelperBin?: string;
  execGuiHelper?: GuiHelperExecFn;
  execShell?: ShellExecFn;
  cdpClient?: CdpClientApi;
  agyCliDeps?: Partial<Omit<AgyCliToolsDeps, 'config'>>;
}

type RegisteredToolHandle = ReturnType<McpServer['registerTool']>;

const UNSUPPORTED_OPENAPI_SCHEMA_KEYS = new Set([
  '$schema',
  'propertyNames',
  'additionalProperties',
]);

function stripUnsupportedSchemaKeywords(node: unknown): unknown {
  if (Array.isArray(node)) {
    return node.map((item) => stripUnsupportedSchemaKeywords(item));
  }
  if (!node || typeof node !== 'object') {
    return node;
  }

  const record = node as Record<string, unknown>;
  const cleaned: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(record)) {
    if (UNSUPPORTED_OPENAPI_SCHEMA_KEYS.has(key)) {
      continue;
    }
    cleaned[key] = stripUnsupportedSchemaKeywords(value);
  }
  return cleaned;
}

function sanitizeListToolsResponse(result: unknown): unknown {
  if (!result || typeof result !== 'object') {
    return result;
  }
  const obj = result as { tools?: unknown[] };
  if (!Array.isArray(obj.tools)) {
    return result;
  }

  return {
    ...obj,
    tools: obj.tools.map((tool) => {
      if (!tool || typeof tool !== 'object') {
        return tool;
      }
      const typedTool = tool as Record<string, unknown>;
      const nextTool: Record<string, unknown> = { ...typedTool };
      if (typedTool.inputSchema !== undefined) {
        nextTool.inputSchema = stripUnsupportedSchemaKeywords(typedTool.inputSchema);
      }
      if (typedTool.outputSchema !== undefined) {
        nextTool.outputSchema = stripUnsupportedSchemaKeywords(typedTool.outputSchema);
      }
      return nextTool;
    }),
  };
}

function filterListToolsResponse(result: unknown, scope: ToolVisibilityScope): unknown {
  if (!result || typeof result !== 'object') {
    return result;
  }
  const obj = result as { tools?: unknown[] };
  if (!Array.isArray(obj.tools)) {
    return result;
  }

  return {
    ...obj,
    tools: obj.tools.filter((tool) => {
      if (!tool || typeof tool !== 'object') {
        return false;
      }
      const name = (tool as { name?: unknown }).name;
      if (typeof name !== 'string') {
        return false;
      }
      return isToolVisible(name, scope);
    }),
  };
}

/**
 * Constructs a configured McpServer instance with role-, mode-, and profile-scoped
 * Antigravity bridge tools and modular session instructions.
 */
export function createAgyMcpServer({
  config,
  jobManager,
  callerAccess,
  execAgyVersion,
  guiHelperBin,
  execGuiHelper,
  execShell,
  cdpClient,
  agyCliDeps,
}: CreateAgyMcpServerDeps): McpServer {
  const initialIsAdmin = !isCallerRestricted(callerAccess);
  const initialToolProfile = resolveEffectiveToolProfile(config, callerAccess);
  const initialScope: ToolVisibilityScope = {
    caller: callerAccess,
    strictVisibleMode: config.agyStrictVisibleMode,
    toolProfile: initialToolProfile,
  };
  const initialInstructions = buildServerInstructions({
    isAdmin: initialIsAdmin,
    strictVisibleMode: config.agyStrictVisibleMode,
    activeGroups: resolveToolProfileGroups(initialToolProfile),
  });

  const server = new McpServer(
    {
      name: 'agy-mcp-bridge',
      version: '3.0.0',
    },
    {
      instructions: initialInstructions,
    }
  );

  const registeredHandles = new Map<string, RegisteredToolHandle>();
  const deferredRegistrations = new Map<string, () => RegisteredToolHandle>();

  const resolveEffectiveCaller = async (
    extra: unknown
  ): Promise<CallerAccessContext | undefined> => {
    const extraClientId = extractCallerClientId(extra);
    if (extraClientId) {
      return resolveCallerAccess(config, extra);
    }
    if (callerAccess?.clientId) {
      return resolveCallerAccess(config, { authInfo: { clientId: callerAccess.clientId } });
    }
    return callerAccess;
  };

  const syncRegisteredTools = (scope: ToolVisibilityScope): void => {
    for (const [name, registerFn] of Array.from(deferredRegistrations.entries())) {
      if (isToolVisible(name, scope)) {
        const handle = registerFn();
        registeredHandles.set(name, handle);
        deferredRegistrations.delete(name);
      }
    }

    // Only toggle enabled state on session-scoped servers bound to a specific caller.
    if (callerAccess) {
      for (const [name, handle] of registeredHandles.entries()) {
        const shouldBeVisible = isToolVisible(name, scope);
        if (shouldBeVisible && !handle.enabled) {
          handle.enable();
        } else if (!shouldBeVisible && handle.enabled) {
          handle.disable();
        }
      }
    }
  };

  // Re-evaluate caller role and profile on every `tools/list` request so mid-session ACL
  // or profile changes take effect immediately, and strip JSON Schema keywords rejected
  // by Gemini Connected Apps' OpenAPI schema validator.
  const origSetRequestHandler = server.server.setRequestHandler.bind(server.server) as (
    schema: unknown,
    handler: (request: unknown, extra: unknown) => Promise<unknown> | unknown
  ) => void;
  server.server.setRequestHandler = ((
    schema: unknown,
    handler: (request: unknown, extra: unknown) => Promise<unknown> | unknown
  ) => {
    if (schema === (ListToolsRequestSchema as unknown)) {
      origSetRequestHandler(schema, async (request, extra) => {
        const effectiveCaller = await resolveEffectiveCaller(extra);
        const currentScope: ToolVisibilityScope = {
          caller: effectiveCaller,
          strictVisibleMode: config.agyStrictVisibleMode,
          toolProfile: resolveEffectiveToolProfile(config, effectiveCaller),
        };
        syncRegisteredTools(currentScope);
        const result = await handler(request, extra);
        const filtered = filterListToolsResponse(result, currentScope);
        return sanitizeListToolsResponse(filtered);
      });
      return;
    }
    origSetRequestHandler(schema, handler);
  }) as typeof server.server.setRequestHandler;

  // Bind every tool invocation's `extra` request metadata (including OAuth `authInfo.clientId`)
  // into AsyncLocalStorage so guardrails, ACL checks, and audit logs always identify the caller,
  // and defer registration of tools excluded by the initial session scope.
  const origRegisterTool = server.registerTool.bind(server) as (
    name: string,
    def: { inputSchema?: unknown },
    cb: (...args: unknown[]) => unknown
  ) => RegisteredToolHandle;
  server.registerTool = ((
    name: string,
    def: { inputSchema?: unknown },
    cb: (...args: unknown[]) => unknown
  ) => {
    const hasSchema = Boolean(
      def && typeof def === 'object' && 'inputSchema' in def && def.inputSchema !== undefined
    );
    const wrapped = (...callArgs: unknown[]) => {
      const extra = hasSchema ? callArgs[1] : callArgs[0];
      return runWithToolExtra(extra, async () => {
        const meta = getToolVisibilityMetadata(name);
        // For non-admin tools, enforce mid-session profile narrowing at call time too;
        // admin-only tools always flow into runGuardedTool/assertCallerIsAdmin for audit logging.
        if (!meta.requireAdmin) {
          const callCaller = await resolveEffectiveCaller(extra);
          const callProfile = resolveEffectiveToolProfile(config, callCaller);
          const allowedGroups = resolveToolProfileGroups(callProfile);
          if (!allowedGroups.has(meta.group)) {
            throw new Error(
              `Access denied: tool "${name}" (group "${meta.group}") is not enabled for active tool profile "${callProfile}".`
            );
          }
        }
        return cb(...callArgs);
      });
    };

    const doRegister = () => origRegisterTool(name, def, wrapped);
    if (!isToolVisible(name, initialScope)) {
      deferredRegistrations.set(name, doRegister);
      return undefined as unknown as RegisteredToolHandle;
    }

    const handle = doRegister();
    registeredHandles.set(name, handle);
    return handle;
  }) as typeof server.registerTool;

  registerHealthTools(server, {
    config,
    jobManager,
    ...(execAgyVersion ? { execAgyVersion } : {}),
  });
  registerAgentTools(server, { config, jobManager });
  registerAgyCliTools(server, {
    config,
    ...(guiHelperBin ? { helperBin: guiHelperBin } : {}),
    ...(execGuiHelper ? { execGuiHelper } : {}),
    ...(agyCliDeps ?? {}),
  });
  registerProjectTools(server, { config });
  registerGitTools(server, { config });
  registerConfigTools(server, { config });
  registerGuiTools(server, {
    config,
    ...(guiHelperBin ? { helperBin: guiHelperBin } : {}),
    ...(execGuiHelper ? { execGuiHelper } : {}),
    ...(cdpClient ? { cdpClient } : {}),
  });
  registerWindowsTools(server, {
    config,
    ...(guiHelperBin ? { helperBin: guiHelperBin } : {}),
    ...(execGuiHelper ? { execGuiHelper } : {}),
    ...(execShell ? { execShell } : {}),
  });

  // Ensure McpServer tool request handlers are always installed even if an initial
  // profile/role combination excludes every tool at session startup.
  if (registeredHandles.size === 0 && deferredRegistrations.size > 0) {
    const firstEntry = deferredRegistrations.entries().next().value as
      | [string, () => RegisteredToolHandle]
      | undefined;
    if (firstEntry) {
      const [firstName, registerFirst] = firstEntry;
      const handle = registerFirst();
      handle.disable();
      registeredHandles.set(firstName, handle);
      deferredRegistrations.delete(firstName);
    }
  }

  return server;
}
