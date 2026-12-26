#!/usr/bin/env node
import { runCli } from './cli-runner.js';

runCli(process.argv.slice(2))
  .then((exitCode) => {
    if (exitCode !== 0) {
      process.exit(exitCode);
    }
  })
  .catch((err) => {
    const message = err instanceof Error ? err.stack ?? err.message : String(err);
    process.stderr.write(`Fatal CLI error: ${message}\n`);
    process.exit(1);
  });
