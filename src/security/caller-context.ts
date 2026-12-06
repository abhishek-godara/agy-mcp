import { AsyncLocalStorage } from 'node:async_hooks';

const toolExtraStorage = new AsyncLocalStorage<unknown>();

/**
 * Runs an MCP tool handler while preserving the request's `extra` context
 * (including `authInfo.clientId`) across async boundaries.
 */
export function runWithToolExtra<T>(extra: unknown, fn: () => T): T {
  return toolExtraStorage.run(extra, fn);
}

/**
 * Returns the active request's `extra` context when inside a wrapped tool call.
 */
export function getCurrentToolExtra(): unknown {
  return toolExtraStorage.getStore();
}
