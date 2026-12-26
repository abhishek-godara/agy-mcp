import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { loadConfig, type AppConfig } from './config.js';
import { JobManager } from './jobs/manager.js';
import { createAgyMcpServer } from './mcp-server.js';
import { createLogger, setLogLevel } from './utils/logger.js';

const log = createLogger('stdio-cli');

export interface StartStdioServerOptions {
  config?: AppConfig;
  execAgyVersion?: () => Promise<string>;
}

/**
 * Starts the AGY MCP server over stdio for local single-user MCP clients
 * (Claude Desktop, Cursor, VS Code, Gemini CLI, Codex).
 *
 * Automatically enables `allowLocalUnauthenticated: true` so local stdio callers
 * receive admin access without OAuth tokens, while keeping stdout exclusively
 * reserved for MCP JSON-RPC frames.
 */
export async function startStdioServer(options: StartStdioServerOptions = {}): Promise<void> {
  const baseConfig = options.config ?? loadConfig(process.env, { useUserAppDir: true });
  const stdioConfig: AppConfig = {
    ...baseConfig,
    allowLocalUnauthenticated: true,
  };

  setLogLevel(stdioConfig.logLevel);

  const jobManager = new JobManager({ config: stdioConfig });
  const server = createAgyMcpServer({
    config: stdioConfig,
    jobManager,
    ...(options.execAgyVersion ? { execAgyVersion: options.execAgyVersion } : {}),
  });

  const transport = new StdioServerTransport();

  let shuttingDown = false;
  const shutdown = async (reason: string): Promise<void> => {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;
    log.info('Shutting down AGY MCP stdio server', { reason });
    try {
      await server.close();
    } catch (err) {
      log.warn('Error closing MCP server', { err });
    }
    try {
      await jobManager.cancelAll();
    } catch (err) {
      log.warn('Error cancelling active jobs during shutdown', { err });
    }
  };

  process.once('SIGINT', () => {
    void shutdown('SIGINT').finally(() => process.exit(0));
  });
  process.once('SIGTERM', () => {
    void shutdown('SIGTERM').finally(() => process.exit(0));
  });

  transport.onclose = () => {
    void shutdown('transport-close');
  };

  transport.onerror = (err) => {
    log.warn('MCP stdio transport error', { error: err.message });
  };

  await server.connect(transport);

  log.info('AGY MCP stdio server ready', {
    transport: 'stdio',
    allowedWorkspaceRoot: stdioConfig.allowedWorkspaceRoot,
    dataDir: stdioConfig.dataDir,
    auditLogDir: stdioConfig.auditLogDir,
    agyBin: stdioConfig.agyBin,
  });
}
