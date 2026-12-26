import { startHttpServer } from './http-server.js';
import { createLogger } from './utils/logger.js';

const log = createLogger('bridge-cli');

startHttpServer().catch((err) => {
  log.error('Fatal startup error', { err });
  process.exit(1);
});
