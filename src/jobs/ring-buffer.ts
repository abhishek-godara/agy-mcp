/**
 * Fixed-capacity circular buffer retaining the most recent `capacity` items
 * in O(1) push time without unbounded memory growth.
 */
export class RingBuffer<T> {
  private readonly buffer: Array<T | undefined>;
  private readonly maxSize: number;
  private writeIndex = 0;
  private count = 0;
  private totalCount = 0;

  constructor(capacity: number) {
    if (!Number.isInteger(capacity) || capacity < 1) {
      throw new Error(`RingBuffer capacity must be a positive integer, got ${capacity}`);
    }
    this.maxSize = capacity;
    this.buffer = new Array<T | undefined>(capacity);
  }

  get capacity(): number {
    return this.maxSize;
  }

  get size(): number {
    return this.count;
  }

  get totalPushed(): number {
    return this.totalCount;
  }

  get truncated(): boolean {
    return this.totalCount > this.maxSize;
  }

  push(item: T): void {
    this.buffer[this.writeIndex] = item;
    this.writeIndex = (this.writeIndex + 1) % this.maxSize;
    if (this.count < this.maxSize) {
      this.count += 1;
    }
    this.totalCount += 1;
  }

  getAll(): T[] {
    if (this.count === 0) {
      return [];
    }
    const start = this.count < this.maxSize ? 0 : this.writeIndex;
    const result: T[] = new Array<T>(this.count);
    for (let i = 0; i < this.count; i++) {
      const idx = (start + i) % this.maxSize;
      result[i] = this.buffer[idx] as T;
    }
    return result;
  }

  tail(limit?: number): T[] {
    if (limit === undefined) {
      return this.getAll();
    }
    if (!Number.isFinite(limit) || limit <= 0 || this.count === 0) {
      return [];
    }
    const take = Math.min(Math.floor(limit), this.count);
    const startOffset = this.count - take;
    const oldestIdx = this.count < this.maxSize ? 0 : this.writeIndex;
    const result: T[] = new Array<T>(take);
    for (let i = 0; i < take; i++) {
      const idx = (oldestIdx + startOffset + i) % this.maxSize;
      result[i] = this.buffer[idx] as T;
    }
    return result;
  }

  clear(): void {
    this.buffer.fill(undefined);
    this.writeIndex = 0;
    this.count = 0;
    this.totalCount = 0;
  }
}
