/**
 * Creates a lightweight single-process FIFO async mutex that serializes concurrent
 * promise callbacks even if an earlier callback rejects.
 */
export function createAsyncMutex(): <T>(fn: () => Promise<T>) => Promise<T> {
  let chain: Promise<void> = Promise.resolve();
  return <T>(fn: () => Promise<T>): Promise<T> => {
    const next = chain.then(fn, fn);
    chain = next.then(
      () => undefined,
      () => undefined
    );
    return next;
  };
}
