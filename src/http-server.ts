import http from 'node:http';
import path from 'node:path';
import { createBridgeApp, type BridgeAppOptions } from './app.js';
import { setLogLevel } from './utils/logger.js';
import { createLogger } from './utils/logger.js';

const log = createLogger('bridge-cli');

function formatBindHost(host: string): string {
  if (host.includes(':') && !host.startsWith('[')) {
    return `[${host}]`;
  }
  return host;
}

export async function startHttpServer(options: BridgeAppOptions = {}): Promise<void> {
  if (options.config) {
    setLogLevel(options.config.logLevel);
  }

  const { app, config, oauthProvider, close } = createBridgeApp(options);

  await oauthProvider.initialize();

  const server = http.createServer(app);
  // Keep SSE streams alive beyond Node's default 5-minute requestTimeout while bounding headers.
  server.requestTimeout = 0;
  server.headersTimeout = 60_000;
  server.keepAliveTimeout = 65_000;

  let shuttingDown = false;
  const shutdown = async (signal: string): Promise<void> => {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;
    log.info('Shutting down AGY MCP bridge', { signal });

    const forceTimer = setTimeout(() => {
      log.warn('Forced shutdown after timeout');
      process.exit(1);
    }, 10_000);
    forceTimer.unref();

    try {
      await close();
      await new Promise<void>((resolve, reject) => {
        server.close((err) => {
          if (err) {
            reject(err);
          } else {
            resolve();
          }
        });
        server.closeIdleConnections?.();
      });
      clearTimeout(forceTimer);
      log.info('AGY MCP bridge stopped');
      process.exit(0);
    } catch (err) {
      clearTimeout(forceTimer);
      log.error('Error while shutting down AGY MCP bridge', { err });
      process.exit(1);
    }
  };

  process.once('SIGINT', () => {
    void shutdown('SIGINT');
  });
  process.once('SIGTERM', () => {
    void shutdown('SIGTERM');
  });

  server.on('error', (err) => {
    log.error('HTTP server failed', { err });
    void close().finally(() => {
      process.exit(1);
    });
  });

  await new Promise<void>((resolve) => {
    server.listen(config.port, config.host, resolve);
  });

  const addr = server.address();
  const actualPort = typeof addr === 'object' && addr ? addr.port : config.port;
  const boundHost = typeof addr === 'object' && addr ? addr.address : config.host;
  const localOrigin = `http://${formatBindHost(boundHost)}:${actualPort}`;
  const approvalPassphraseFile = config.isApprovalSecretEphemeral
    ? path.join(config.dataDir, 'oauth-approval-secret.txt')
    : undefined;

  log.info('AGY MCP bridge listening', {
    transport: 'http',
    boundAddress: `${formatBindHost(boundHost)}:${actualPort}`,
    localMcpUrl: `${localOrigin}/mcp`,
    publicBaseUrl: config.publicBaseUrl,
    publicMcpUrl: `${config.publicBaseUrl}/mcp`,
    allowedWorkspaceRoot: config.allowedWorkspaceRoot,
    agyBin: config.agyBin,
    ...(approvalPassphraseFile ? { approvalPassphraseFile } : {}),
  });
}
