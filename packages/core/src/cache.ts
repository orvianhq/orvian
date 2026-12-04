import { readPersistentCache, writePersistentCache } from './storage';

export interface CachePersistence {
  read(key: string): Promise<{ value: unknown; expiresAt: number } | undefined>;
  write(entry: { key: string; value: unknown; expiresAt: number }): Promise<void>;
}

const defaultPersistence: CachePersistence = {
  read: readPersistentCache,
  write: writePersistentCache,
};

interface MemoryEntry {
  value: unknown;
  expiresAt: number;
}

export class RequestCache {
  private readonly memory = new Map<string, MemoryEntry>();
  private readonly inflight = new Map<string, Promise<unknown>>();
  private readonly persistence: CachePersistence | null;
  private readonly maxMemoryEntries: number;

  constructor(options?: { persistence?: CachePersistence | null; maxMemoryEntries?: number }) {
    this.persistence = options?.persistence === undefined ? defaultPersistence : options.persistence;
    this.maxMemoryEntries = options?.maxMemoryEntries ?? 4000;
  }

  async get<T>(key: string): Promise<T | undefined> {
    const now = Date.now();
    const mem = this.memory.get(key);
    if (mem) {
      if (mem.expiresAt > now) {
        return mem.value as T;
      }
      this.memory.delete(key);
    }

    if (this.persistence) {
      const persisted = await this.persistence.read(key);
      if (persisted && persisted.expiresAt > now) {
        this.setMemory(key, persisted.value, persisted.expiresAt);
        return persisted.value as T;
      }
    }

    return undefined;
  }

  async set<T>(key: string, value: T, ttlMs: number): Promise<void> {
    const expiresAt = Date.now() + ttlMs;
    this.setMemory(key, value, expiresAt);
    if (this.persistence) {
      await this.persistence.write({ key, value, expiresAt });
    }
  }

  private setMemory(key: string, value: unknown, expiresAt: number): void {
    if (this.memory.size >= this.maxMemoryEntries) {
      const oldestKey = this.memory.keys().next().value;
      if (oldestKey !== undefined) {
        this.memory.delete(oldestKey);
      }
    }
    this.memory.set(key, { value, expiresAt });
  }

  /**
   * Deduplicates concurrent requests for the same cache key and caches successful results.
   */
  async getOrFetch<T>(
    key: string,
    ttlMs: number,
    fetcher: () => Promise<T>,
    shouldCache: (val: T) => boolean = () => true,
  ): Promise<T> {
    const cached = await this.get<T>(key);
    if (cached !== undefined) {
      return cached;
    }

    const existingPromise = this.inflight.get(key);
    if (existingPromise) {
      return (await existingPromise) as T;
    }

    const promise = (async () => {
      try {
        const result = await fetcher();
        if (shouldCache(result)) {
          await this.set(key, result, ttlMs);
        }
        return result;
      } finally {
        this.inflight.delete(key);
      }
    })();

    this.inflight.set(key, promise);
    return await promise;
  }

  clearMemory(): void {
    this.memory.clear();
  }
}

export const sharedRequestCache = new RequestCache();
