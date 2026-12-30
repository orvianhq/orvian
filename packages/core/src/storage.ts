import { BRAND } from './brand';
import { computeRuntimeCoverage } from './coverage';
import { stripUrlCredentials } from './security';
import { computeScanStats } from './stats';
import type { DependencyRecord, LockfileEntry, LockfileIssue, ScanSnapshot } from './types';

const DB_VERSION = 1;
const SCANS_STORE = 'scans';
const CACHE_STORE = 'cache';
const MIGRATION_FLAG_KEY = 'orvian-migrated-from-axiom';

export interface StoredCacheEntry {
  key: string;
  value: unknown;
  expiresAt: number;
}

class MemoryFallbackStore {
  scans = new Map<string, ScanSnapshot>();
  cache = new Map<string, StoredCacheEntry>();
}

const memoryFallback = new MemoryFallbackStore();

function hasIndexedDb(): boolean {
  return typeof indexedDB !== 'undefined';
}

function openDatabase(dbName: string): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(dbName, DB_VERSION);

    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(SCANS_STORE)) {
        const scansStore = db.createObjectStore(SCANS_STORE, { keyPath: 'id' });
        scansStore.createIndex('createdAt', 'createdAt', { unique: false });
        scansStore.createIndex('projectName', 'projectName', { unique: false });
      }
      if (!db.objectStoreNames.contains(CACHE_STORE)) {
        const cacheStore = db.createObjectStore(CACHE_STORE, { keyPath: 'key' });
        cacheStore.createIndex('expiresAt', 'expiresAt', { unique: false });
      }
    };

    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error ?? new Error('Failed to open IndexedDB'));
  });
}

function runTx<T>(
  db: IDBDatabase,
  storeName: string,
  mode: IDBTransactionMode,
  action: (store: IDBObjectStore) => IDBRequest<T>,
): Promise<T> {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, mode);
    const store = tx.objectStore(storeName);
    const req = action(store);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('IndexedDB transaction failed'));
  });
}

/**
 * A stored entry with its resolved value stripped again. An entry that needs no change is
 * returned as the same object: a fresh scan keeps the raw value of a redacted entry in
 * memory, keyed by that object, so a same-run comparison still works.
 */
function restripEntry(entry: LockfileEntry): LockfileEntry {
  const resolvedUrl = stripUrlCredentials(entry.resolvedUrl);
  return resolvedUrl === entry.resolvedUrl ? entry : { ...entry, resolvedUrl };
}

function restripIssue(issue: LockfileIssue): LockfileIssue {
  if (issue.kind !== 'unrecognized_registry_tarball') return issue;
  const actual = stripUrlCredentials(issue.actual) ?? '';
  return actual === issue.actual ? issue : { ...issue, actual };
}

/**
 * Normalizes legacy snapshots (e.g. from pre-Orvian Axiom storage) so newer fields
 * like introducedBy, dependsOnKeys, dependencyEdges and prod/dev stats are always present.
 * Resolved values are stripped again: a snapshot saved by an older build may hold a
 * credential form that build did not recognise. (Browser history is read back through this
 * function only, not through validateSnapshot.)
 */
export function normalizeStoredSnapshot(raw: ScanSnapshot): ScanSnapshot {
  const deps: DependencyRecord[] = (raw.dependencies ?? []).map((d) => ({
    ...d,
    resolvedUrl: stripUrlCredentials(d.resolvedUrl),
    introducedBy: Array.isArray(d.introducedBy) ? d.introducedBy : [],
    dependsOnKeys: Array.isArray(d.dependsOnKeys) ? d.dependsOnKeys : [],
  }));

  const metadataByKey = raw.metadataByKey ?? {};
  const coverage = raw.localOnly
    ? undefined
    : raw.coverage?.dimensions
      ? raw.coverage
      : computeRuntimeCoverage(
          deps,
          raw.excludedNamespaces,
          {
            assumePublicUnresolved: raw.assumePublicUnresolved === true,
            assumedPublicKeys: raw.assumedPublicKeys,
            includeAssumedPublicMetadata: raw.assumedPublicMetadata,
          },
          {
            vulnerabilityQueryStatus: raw.vulnerabilityQueryStatus,
            failedOsvKeys: raw.failedOsvKeys,
            metadataByKey,
            localOnly: raw.localOnly,
          },
        );

  return {
    ...raw,
    dependencies: deps,
    ...(Array.isArray(raw.lockfileEntries) ? { lockfileEntries: raw.lockfileEntries.map(restripEntry) } : {}),
    dependencyEdges: Array.isArray(raw.dependencyEdges) ? raw.dependencyEdges : [],
    lockfileIssues: Array.isArray(raw.lockfileIssues) ? raw.lockfileIssues.map(restripIssue) : [],
    ...(coverage ? { coverage } : {}),
    stats: computeScanStats(
      deps,
      metadataByKey,
      raw.vulnerabilities ?? [],
      raw.withdrawnAdvisoriesFiltered ?? 0,
    ),
  };
}

async function migrateLegacyAxiomScans(targetDb: IDBDatabase): Promise<void> {
  try {
    if (typeof window !== 'undefined' && window.localStorage?.getItem(MIGRATION_FLAG_KEY) === '1') {
      return;
    }

    // Check if legacy DB exists without creating an empty one unnecessarily when databases() is supported
    if (typeof indexedDB.databases === 'function') {
      const dbs = await indexedDB.databases();
      const hasLegacy = dbs.some((d) => d.name === BRAND.legacyStorageDbName);
      if (!hasLegacy) {
        if (typeof window !== 'undefined') {
          window.localStorage?.setItem(MIGRATION_FLAG_KEY, '1');
        }
        return;
      }
    }

    const legacyDb = await openDatabase(BRAND.legacyStorageDbName);
    try {
      if (legacyDb.objectStoreNames.contains(SCANS_STORE)) {
        const legacyScans = await runTx<ScanSnapshot[]>(legacyDb, SCANS_STORE, 'readonly', (store) =>
          store.getAll(),
        );
        for (const scan of legacyScans) {
          const normalized = normalizeStoredSnapshot(scan);
          await runTx(targetDb, SCANS_STORE, 'readwrite', (store) => store.put(normalized));
        }
      }
    } finally {
      legacyDb.close();
    }

    if (typeof window !== 'undefined') {
      window.localStorage?.setItem(MIGRATION_FLAG_KEY, '1');
    }
  } catch {
    // Migration is best-effort; never block primary storage
  }
}

let dbPromise: Promise<IDBDatabase> | null = null;

async function getDb(): Promise<IDBDatabase | null> {
  if (!hasIndexedDb()) return null;
  if (!dbPromise) {
    dbPromise = openDatabase(BRAND.storageDbName)
      .then(async (db) => {
        await migrateLegacyAxiomScans(db);
        return db;
      })
      .catch(() => {
        dbPromise = null;
        return Promise.reject(new Error('IndexedDB unavailable'));
      });
  }
  try {
    return await dbPromise;
  } catch {
    return null;
  }
}

export async function saveScanSnapshot(snapshot: ScanSnapshot): Promise<void> {
  const db = await getDb();
  if (!db) {
    memoryFallback.scans.set(snapshot.id, snapshot);
    return;
  }
  await runTx(db, SCANS_STORE, 'readwrite', (store) => store.put(snapshot));
}

export async function listScanSnapshots(): Promise<ScanSnapshot[]> {
  const db = await getDb();
  let items: ScanSnapshot[];
  if (!db) {
    items = Array.from(memoryFallback.scans.values());
  } else {
    items = await runTx(db, SCANS_STORE, 'readonly', (store) => store.getAll());
  }
  return items
    .map(normalizeStoredSnapshot)
    .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
}

export async function getScanSnapshot(id: string): Promise<ScanSnapshot | undefined> {
  const db = await getDb();
  const raw = !db
    ? memoryFallback.scans.get(id)
    : await runTx(db, SCANS_STORE, 'readonly', (store) => store.get(id));
  return raw ? normalizeStoredSnapshot(raw) : undefined;
}

export async function deleteScanSnapshot(id: string): Promise<void> {
  const db = await getDb();
  if (!db) {
    memoryFallback.scans.delete(id);
    return;
  }
  await runTx(db, SCANS_STORE, 'readwrite', (store) => store.delete(id));
}

export async function readPersistentCache(key: string): Promise<StoredCacheEntry | undefined> {
  const db = await getDb();
  if (!db) {
    return memoryFallback.cache.get(key);
  }
  try {
    return await runTx(db, CACHE_STORE, 'readonly', (store) => store.get(key));
  } catch {
    return undefined;
  }
}

export async function writePersistentCache(entry: StoredCacheEntry): Promise<void> {
  const db = await getDb();
  if (!db) {
    memoryFallback.cache.set(entry.key, entry);
    return;
  }
  try {
    await runTx(db, CACHE_STORE, 'readwrite', (store) => store.put(entry));
  } catch {
    // Non-fatal: in-memory cache still operates
  }
}

export async function clearPersistentCache(): Promise<void> {
  const db = await getDb();
  if (!db) {
    memoryFallback.cache.clear();
    return;
  }
  try {
    await runTx(db, CACHE_STORE, 'readwrite', (store) => store.clear());
  } catch {
    // Ignore cleanup errors
  }
}
