import type { DependencyRecord, LockfileEntry, ScanSnapshot } from './types';

// The unstripped resolved value of entries whose stored value was redacted whole, kept in
// memory only (never on the entry object, so it cannot be serialised) so a single run can
// tell whether a redacted value changed. Entries read from a snapshot file have none.
const rawResolvedByEntry = new WeakMap<LockfileEntry, string>();

export function rememberRawResolved(entry: LockfileEntry, raw: string): void {
  rawResolvedByEntry.set(entry, raw);
}

export function rawResolvedOf(entry: LockfileEntry): string | undefined {
  return rawResolvedByEntry.get(entry);
}

/**
 * Records what a parser needs to compare a resolved value later without storing it: the raw
 * value in memory (for a value redacted whole, or an http(s) URL whose query or fragment the
 * sanitized value drops) and, on the entry, only whether such a query or fragment existed.
 */
export function recordResolved(entry: LockfileEntry, raw: string | undefined, redactedWhole: boolean): void {
  if (typeof raw !== 'string') return;
  const trimmed = raw.trim();
  // Policy compares the actual authority in memory when an @ in the path
  // could be mistaken for a credential boundary by conservative redaction.
  if (trimmed.includes('@')) rememberRawResolved(entry, trimmed);
  if (redactedWhole) {
    rememberRawResolved(entry, trimmed);
    return;
  }
  if (/^https?:\/\//i.test(trimmed) && /[?#]/.test(trimmed)) {
    entry.resolvedHasQuery = true;
    rememberRawResolved(entry, trimmed);
  }
}

/**
 * Per-path entries for a snapshot. Snapshots written before entries were recorded only
 * know one resolved URL and integrity per name@version, so every path of a record gets
 * that record's values.
 */
export function snapshotEntries(
  snapshot: Pick<ScanSnapshot, 'lockfileEntries' | 'dependencies'>,
): LockfileEntry[] {
  if (snapshot.lockfileEntries) return snapshot.lockfileEntries;
  return entriesFromRecords(snapshot.dependencies);
}

export function entriesFromRecords(dependencies: readonly DependencyRecord[]): LockfileEntry[] {
  const entries: LockfileEntry[] = [];
  for (const dep of dependencies) {
    for (const path of dep.paths) {
      entries.push({
        path,
        key: dep.key,
        name: dep.name,
        version: dep.resolvedVersion,
        sourceType: dep.sourceType,
        resolvedUrl: dep.resolvedUrl,
        integrity: dep.integrity,
      });
    }
  }
  return entries.sort((a, b) => a.path.localeCompare(b.path));
}

export function groupEntriesByName(entries: readonly LockfileEntry[]): Map<string, LockfileEntry[]> {
  const map = new Map<string, LockfileEntry[]>();
  for (const entry of entries) {
    const list = map.get(entry.name);
    if (list) list.push(entry);
    else map.set(entry.name, [entry]);
  }
  return map;
}
