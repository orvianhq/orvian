import {
  addedStrongerAlgorithm,
  effectiveInstallScripts,
  integrityChange,
  integrityHasAlgorithm,
  isRedactedResolvedValue,
  REDACTED_LABEL,
} from './security';
import { isOsvCheckable, uncheckedReason, UNCHECKED_REASON_LABELS } from './coverage';
import { groupEntriesByName, rawResolvedOf, snapshotEntries } from './lockfileEntries';
import { matchesExcludedNamespace } from './security';
import {
  INSTALL_LIFECYCLE_SCRIPTS,
  type DependencyRecord,
  type DiffChange,
  type LockfileEntry,
  type PackageMetadata,
  type ScanSnapshot,
  type SnapshotDiff,
  type UnverifiedIntegrityUpgrade,
} from './types';

function groupByPackageName(deps: readonly DependencyRecord[]): Map<string, DependencyRecord[]> {
  const map = new Map<string, DependencyRecord[]>();
  for (const dep of deps) {
    let list = map.get(dep.name);
    if (!list) {
      list = [];
      map.set(dep.name, list);
    }
    list.push(dep);
  }
  for (const list of map.values()) {
    list.sort((a, b) => a.resolvedVersion.localeCompare(b.resolvedVersion));
  }
  return map;
}

function formatVersions(deps: readonly DependencyRecord[]): string {
  const unique = Array.from(new Set(deps.map((d) => d.resolvedVersion))).sort();
  return unique.join(', ');
}

function selectRepresentativeMetadata(
  deps: readonly DependencyRecord[],
  metadataByKey: Readonly<Record<string, PackageMetadata>>,
): { dep: DependencyRecord; meta: PackageMetadata | undefined } | undefined {
  if (deps.length === 0) return undefined;
  const preferred =
    deps.find((d) => d.sourceType === 'registry' && d.direct) ??
    deps.find((d) => d.sourceType === 'registry') ??
    deps.find((d) => d.direct) ??
    deps[deps.length - 1]!;
  return { dep: preferred, meta: metadataByKey[preferred.key] };
}

/** Shown as the current value when a lockfile entry's integrity was removed. */
export const INTEGRITY_REMOVED_LABEL = '(removed)';

function formatScripts(scripts: PackageMetadata['installScripts']): string {
  const entries = INSTALL_LIFECYCLE_SCRIPTS.filter((k) => Boolean(scripts[k])).map(
    (k) => `${k}: ${scripts[k]}`,
  );
  return entries.length > 0 ? entries.join('; ') : 'None';
}

// "[user@]host:path" (scp-like git remote): the host is the only part shown.
const SCP_LIKE_RE = /^(?:[^@/\\\s]+@)?([A-Za-z0-9.-]+):(?![/\\])/;

/**
 * A label for a resolved value the URL parser rejects. The value is never shown, nor
 * anything computed from it: it may still hold a credential that could not be recognised.
 * Changes between such values are detected by sourceTokens instead.
 */
function unparseableSource(value: string): string {
  if (isRedactedResolvedValue(value)) return REDACTED_LABEL;
  if (value.startsWith('//')) {
    try {
      return `//${new URL(`https:${value}`).host}`;
    } catch {
      // Fall through to the generic label.
    }
  }
  const scp = SCP_LIKE_RE.exec(value);
  if (scp) return `${scp[1]!.toLowerCase()} (scp-style git)`;
  return REDACTED_LABEL;
}

/**
 * Where a dependency is fetched from: the host for https, "http://host" for plain http (so a
 * move to insecure transport is a source change), or a short label for non-URL sources.
 * Never the full value, which is not shown anywhere.
 */
export function dependencySource(dep: Pick<DependencyRecord, 'sourceType' | 'resolvedUrl'>): string {
  if (dep.sourceType === 'local') return 'local';
  if (!dep.resolvedUrl) return 'no resolved URL';
  try {
    const url = new URL(dep.resolvedUrl);
    if (url.protocol === 'https:') return url.host;
    if (url.protocol === 'http:') return `http://${url.host}`;
    return url.host ? `${url.protocol}//${url.host}` : url.protocol;
  } catch {
    return unparseableSource(dep.resolvedUrl);
  }
}

/**
 * Why a stronger hash added to a lockfile entry could not be checked against the npm
 * registry, or undefined when the registry publishes a hash of that algorithm. (If that
 * hash differs, the scan already reports a lockfile source finding.)
 */
function unverifiedReason(
  dep: LockfileEntry,
  algorithm: string,
  current: ScanSnapshot,
): string | undefined {
  if (dep.sourceType !== 'registry') return 'not resolved from the public npm registry';
  if (current.localOnly) return 'local-only scan: the npm registry was not asked';
  const meta = current.metadataByKey[dep.key];
  if (!meta || meta.status !== 'ok') return 'npm registry metadata was not available';
  if (!meta.registryIntegrity || !integrityHasAlgorithm(meta.registryIntegrity, algorithm)) {
    return `the npm registry publishes no ${algorithm} hash for this version`;
  }
  return undefined;
}

/**
 * The previous entry to compare a current entry's integrity with: the entry at the same
 * path and version, otherwise a previous copy of the same version, preferring one whose
 * integrity it matches.
 */
function previousCopy(prevEntries: readonly LockfileEntry[], curr: LockfileEntry): LockfileEntry | undefined {
  const samePath = prevEntries.find((e) => e.path === curr.path && e.version === curr.version);
  if (samePath) return samePath;
  const sameVersion = prevEntries.filter((e) => e.version === curr.version && e.integrity);
  return (
    sameVersion.find((e) => !integrityChange(e.integrity, curr.integrity) && !addedStrongerAlgorithm(e.integrity, curr.integrity)) ??
    sameVersion[0]
  );
}

/**
 * What the change check compares, kept in memory and never shown: the label, or for an
 * entry labelled [redacted] its stored (stripped) value, or for a value redacted whole the
 * raw value this run parsed. `unknown` when a redacted-whole value came from a snapshot
 * file, so it cannot be compared.
 */
function sourceTokens(deps: readonly LockfileEntry[]): { tokens: string; unknown: boolean } {
  let unknown = false;
  const tokens = new Set<string>();
  for (const dep of deps) {
    const label = dependencySource(dep);
    if (label !== REDACTED_LABEL) {
      tokens.add(`label\u0000${label}`);
    } else if (dep.resolvedUrl && isRedactedResolvedValue(dep.resolvedUrl)) {
      const raw = rawResolvedOf(dep);
      if (raw === undefined) unknown = true;
      else tokens.add(`raw\u0000${raw}`);
    } else {
      tokens.add(`stored\u0000${dep.resolvedUrl ?? ''}`);
    }
  }
  return { tokens: Array.from(tokens).sort().join('\u0001'), unknown };
}

const UNRESERVED_RE = /^[A-Za-z0-9\-._~]$/;

/** Percent-encoding normalised as RFC 3986 allows: hex digits upper-cased, unreserved characters decoded. */
function normalizePercentEncoding(value: string): string {
  return value.replace(/%([0-9A-Fa-f]{2})/g, (_m, hex: string) => {
    const ch = String.fromCharCode(parseInt(hex, 16));
    return UNRESERVED_RE.test(ch) ? ch : `%${hex.toUpperCase()}`;
  });
}

/**
 * The http(s) resolved URL of an entry in a form where only provably equivalent spellings
 * compare equal (host case and default port by the URL parser, percent-encoding by RFC 3986).
 * Undefined for other sources. Kept in memory and never shown: it may still name a private path.
 */
function comparableHttpUrl(
  dep: LockfileEntry,
): { host: string; url: string; raw?: string; hasQuery: boolean } | undefined {
  if (dep.sourceType === 'local' || !dep.resolvedUrl || isRedactedResolvedValue(dep.resolvedUrl)) return undefined;
  let parsed: URL;
  try {
    parsed = new URL(dep.resolvedUrl);
  } catch {
    return undefined;
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return undefined;
  const url = `${parsed.protocol}//${parsed.host}${normalizePercentEncoding(parsed.pathname)}`;
  // The query and fragment are not in the stored value. Compared only through the raw value
  // this run parsed, in memory, or else by whether one existed.
  let raw: string | undefined;
  const rawValue = rawResolvedOf(dep);
  if (rawValue) {
    try {
      const r = new URL(rawValue);
      raw = `${normalizePercentEncoding(r.search)}${normalizePercentEncoding(r.hash)}`;
    } catch {
      raw = undefined;
    }
  }
  return { host: dependencySource(dep), url, raw, hasQuery: dep.resolvedHasQuery === true };
}

function sameResolvedUrl(
  a: NonNullable<ReturnType<typeof comparableHttpUrl>>,
  b: NonNullable<ReturnType<typeof comparableHttpUrl>>,
): boolean {
  if (a.url !== b.url) return false;
  if (a.raw !== undefined && b.raw !== undefined) return a.raw === b.raw;
  if (a.hasQuery !== b.hasQuery) return false;
  return true;
}

function sourceSet(deps: readonly LockfileEntry[]): string {
  return Array.from(new Set(deps.map(dependencySource))).sort().join(', ');
}

function arraysEqual(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

/**
 * Why the current scan could not have matched an advisory on this package name, or
 * undefined if every current copy was looked up. A baseline advisory that disappears for
 * one of these reasons is not known to be fixed: the lookup that would find it was not made.
 */
function notLookedUpReason(name: string, current: ScanSnapshot, currDeps: readonly DependencyRecord[]): string | undefined {
  if (current.vulnerabilityQueryStatus === 'partial') {
    return 'the OSV lookup in the current scan was incomplete';
  }
  if (current.vulnerabilityQueryStatus === 'skipped') {
    return 'the current scan made no OSV lookups (local-only mode)';
  }
  if (current.vulnerabilityQueryStatus !== 'ok') {
    return 'the OSV lookup in the current scan failed';
  }
  const options = {
    assumePublicUnresolved: current.assumePublicUnresolved === true,
    assumedPublicKeys: current.assumedPublicKeys,
  };
  for (const dep of currDeps) {
    if (current.failedOsvKeys?.includes(dep.key)) {
      return `${dep.name}@${dep.resolvedVersion} could not be looked up (OSV lookup failed)`;
    }
    if (isOsvCheckable(dep, current.excludedNamespaces, options)) continue;
    const label = `${dep.name}@${dep.resolvedVersion}`;
    if (matchesExcludedNamespace(name, current.excludedNamespaces)) return `${label} is excluded by scope`;
    if (dep.sourceType === 'local') return `${label} is now a workspace or local package`;
    const reason = uncheckedReason(dep, options);
    return `${label} is not checked (${reason ? UNCHECKED_REASON_LABELS[reason] : 'not a valid npm name and version'})`;
  }
  return undefined;
}

function noLongerChecked(
  vuln: ScanSnapshot['vulnerabilities'][number],
  currVersions: string,
  reason: string,
  observedAt: string,
): DiffChange {
  return {
    id: `adv-unchecked:${vuln.packageName}::${vuln.id}:${vuln.packageVersion}`,
    kind: 'advisory_unchecked',
    classification: 'advisory',
    packageName: vuln.packageName,
    relevantVersion: currVersions,
    previousValue: `${vuln.id} on ${vuln.packageVersion}`,
    currentValue: 'No longer checked',
    observedAt,
    source: 'OSV',
    explanation: `Advisory ${vuln.id} (${vuln.severity.toUpperCase()}) matched ${vuln.packageName}@${vuln.packageVersion} in the baseline, but the current scan could not look it up: ${reason}. It is not known to be fixed.`,
  };
}

export function compareSnapshots(previous: ScanSnapshot, current: ScanSnapshot): SnapshotDiff {
  const advisoryChanges: DiffChange[] = [];
  const advisoriesNoLongerChecked: DiffChange[] = [];
  const dependencyChanges: DiffChange[] = [];
  const metadataChanges: DiffChange[] = [];

  const prevByName = groupByPackageName(previous.dependencies);
  const currByName = groupByPackageName(current.dependencies);
  // Sources and integrity are compared per lockfile path: copies that share a name@version
  // can still resolve from different sources or carry different integrity.
  const prevEntriesByName = groupEntriesByName(snapshotEntries(previous));
  const currEntriesByName = groupEntriesByName(snapshotEntries(current));
  const allNames = Array.from(new Set([...prevByName.keys(), ...currByName.keys()])).sort((a, b) =>
    a.localeCompare(b),
  );

  let addedDependencies = 0;
  let removedDependencies = 0;
  let versionChanges = 0;
  let sourceChanges = 0;
  let unavailableMetadataComparisons = 0;
  const unverifiedIntegrityUpgrades: UnverifiedIntegrityUpgrade[] = [];
  const unverifiableSourceComparisons: string[] = [];

  const observedAt = current.completedAt ?? current.createdAt;

  // 1. Dependency tree & metadata changes
  for (const name of allNames) {
    const prevDeps = prevByName.get(name);
    const currDeps = currByName.get(name);

    if (!prevDeps && currDeps) {
      addedDependencies++;
      const versions = formatVersions(currDeps);
      const isDirect = currDeps.some((d) => d.direct);
      dependencyChanges.push({
        id: `dep-add:${name}:${versions}`,
        kind: 'dependency_added',
        classification: 'informational',
        packageName: name,
        relevantVersion: versions,
        previousValue: 'Not present',
        currentValue: versions,
        observedAt,
        source: 'lockfile',
        explanation: `Added ${isDirect ? 'direct' : 'transitive'} dependency ${name}@${versions}.`,
      });
      continue;
    }

    if (prevDeps && !currDeps) {
      removedDependencies++;
      const versions = formatVersions(prevDeps);
      const isDirect = prevDeps.some((d) => d.direct);
      dependencyChanges.push({
        id: `dep-rem:${name}:${versions}`,
        kind: 'dependency_removed',
        classification: 'informational',
        packageName: name,
        relevantVersion: versions,
        previousValue: versions,
        currentValue: 'Removed',
        observedAt,
        source: 'lockfile',
        explanation: `Removed ${isDirect ? 'direct' : 'transitive'} dependency ${name}@${versions}.`,
      });
      continue;
    }

    if (!prevDeps || !currDeps) continue;

    const prevVersions = formatVersions(prevDeps);
    const currVersions = formatVersions(currDeps);
    if (prevVersions !== currVersions) {
      versionChanges++;
      dependencyChanges.push({
        id: `dep-ver:${name}:${prevVersions}->${currVersions}`,
        kind: 'version_changed',
        classification: 'informational',
        packageName: name,
        relevantVersion: currVersions,
        previousValue: prevVersions,
        currentValue: currVersions,
        observedAt,
        source: 'lockfile',
        explanation: `Resolved version changed from ${prevVersions} to ${currVersions}.`,
      });
    }

    const prevEntries = prevEntriesByName.get(name) ?? [];
    const currEntries = currEntriesByName.get(name) ?? [];

    // Source host changes: npm will fetch this package from somewhere else.
    const prevSources = sourceSet(prevEntries);
    const currSources = sourceSet(currEntries);
    let sourceChanged = prevSources !== currSources;
    let redactedChange = false;
    if (!sourceChanged && prevSources.includes(REDACTED_LABEL)) {
      // Same labels, but a value shown as [redacted] may still have changed.
      const prevTokens = sourceTokens(prevEntries);
      const currTokens = sourceTokens(currEntries);
      if (prevTokens.unknown || currTokens.unknown) {
        unverifiableSourceComparisons.push(name);
      } else if (prevTokens.tokens !== currTokens.tokens) {
        sourceChanged = true;
        redactedChange = true;
      }
    }
    if (sourceChanged) {
      sourceChanges++;
      dependencyChanges.push({
        id: `dep-src:${name}:${prevSources}->${currSources}`,
        kind: 'source_changed',
        classification: 'security',
        packageName: name,
        relevantVersion: currVersions,
        previousValue: prevSources,
        currentValue: currSources,
        observedAt,
        source: 'lockfile',
        explanation: `Resolved source of ${name} changed from ${prevSources} to ${currSources}.${
          redactedChange ? ' A resolved value that may hold a credential changed; it is not shown.' : ''
        }${
          currEntries.some((d) => dependencySource(d).startsWith('http://')) &&
          !prevEntries.some((d) => dependencySource(d).startsWith('http://'))
            ? ' The new source uses plain http, an insecure transport.'
            : ''
        } Check that the new source is expected.`,
      });
    }

    // Same version but integrity changed, was removed or was weakened. Checked whether or not
    // the source set also changed: a host move must not hide a different tarball. Each entry
    // is compared with the entry at the same path; a new path is compared with the previous
    // copies of that version, and passes if it matches one of them.
    const reportedIntegrity = new Set<string>();
    for (const currDep of currEntries) {
      const prevDep = previousCopy(prevEntries, currDep);
      if (!prevDep?.integrity) continue;
      const change = integrityChange(prevDep.integrity, currDep.integrity);
      if (!change) {
        // Not a change Orvian can judge from the two lockfiles alone: a stronger algorithm
        // replaces the old pin. Listed when the registry cannot vouch for the new hash.
        const algorithm = addedStrongerAlgorithm(prevDep.integrity, currDep.integrity);
        const reason = algorithm && unverifiedReason(currDep, algorithm, current);
        const seen = `${currDep.version}\u0000${algorithm}\u0000${reason}`;
        if (algorithm && reason && !reportedIntegrity.has(seen)) {
          reportedIntegrity.add(seen);
          unverifiedIntegrityUpgrades.push({
            packageName: name,
            version: currDep.version,
            algorithm,
            reason,
          });
        }
        continue;
      }
      const id = `${name}@${currDep.version}`;
      // One entry per name@version, even when several copies changed.
      if (reportedIntegrity.has(id)) continue;
      reportedIntegrity.add(id);
      sourceChanges++;
      dependencyChanges.push({
        id: `dep-int:${id}`,
        kind: 'integrity_changed',
        classification: 'security',
        packageName: name,
        relevantVersion: currDep.version,
        previousValue: prevDep.integrity.slice(0, 80),
        currentValue: currDep.integrity?.slice(0, 80) || INTEGRITY_REMOVED_LABEL,
        observedAt,
        source: 'lockfile',
        explanation:
          change === 'removed'
            ? `Integrity of ${id} was removed without a version change. npm can no longer verify the downloaded tarball against the lockfile.`
            : change === 'downgraded'
              ? `Integrity of ${id} now uses only a weaker hash algorithm, without a version change. The content is no longer pinned by the stronger hash.`
              : change === 'added-hash'
                ? `Integrity of ${id} gained another hash for an algorithm it already had, without a version change. npm accepts a tarball that matches any listed hash, so the lockfile no longer pins only the original content.`
                : `Integrity of ${id} changed without a version change. A published npm version cannot change, so the lockfile now points at different content.`,
      });
    }

    // Same host, same version, different resolved URL: npm downloads another tarball from the
    // same server (another path, an added query, a re-escaped name). Host changes are reported
    // above; here only changes the host label cannot show.
    const reportedUrl = new Set<string>();
    for (const currDep of currEntries) {
      const prevDep = previousCopy(prevEntries, currDep);
      if (!prevDep || prevDep.version !== currDep.version) continue;
      const before = comparableHttpUrl(prevDep);
      const after = comparableHttpUrl(currDep);
      if (!before || !after || before.host !== after.host || sameResolvedUrl(before, after)) continue;
      const id = `${name}@${currDep.version}`;
      if (reportedUrl.has(id)) continue;
      reportedUrl.add(id);
      sourceChanges++;
      dependencyChanges.push({
        id: `dep-url:${id}`,
        kind: 'resolved_url_changed',
        classification: 'security',
        packageName: name,
        relevantVersion: currDep.version,
        previousValue: `${before.host} (previous tarball URL)`,
        currentValue: `${after.host} (different tarball URL)`,
        observedAt,
        source: 'lockfile',
        explanation: `The resolved URL of ${id} changed on the same host without a version change (for example a different path, an added query string or a differently escaped name). npm would download a different URL. The URL is not shown. Check the lockfile diff.`,
      });
    }

    // Same version, and the lockfile now marks it as running install scripts. A published
    // version cannot gain scripts, so the lockfile changed, not the package. Platform-specific
    // optional entries are often stripped and restored by regeneration, so this is reported
    // without failing the check. Snapshots that did not record the flag are not compared.
    for (const currDep of currDeps) {
      if (currDep.hasInstallScriptInLockfile !== true) continue;
      const prevDep = prevDeps.find((d) => d.resolvedVersion === currDep.resolvedVersion);
      if (!prevDep || prevDep.hasInstallScriptInLockfile !== false) continue;
      const id = `${name}@${currDep.resolvedVersion}`;
      dependencyChanges.push({
        id: `dep-his:${id}`,
        kind: 'install_script_flag_added',
        classification: 'security',
        packageName: name,
        relevantVersion: currDep.resolvedVersion,
        previousValue: 'hasInstallScript not set',
        currentValue: 'hasInstallScript: true',
        observedAt,
        source: 'lockfile',
        explanation: `The lockfile now marks ${id} as running install scripts, without a version change. A published npm version cannot gain install scripts, so the lockfile entry changed. Regenerating a lockfile on another platform can restore this flag on optional, platform-specific packages; check that the change is expected.`,
      });
    }

    // Metadata comparison for registry packages present in both scans
    const prevRep = selectRepresentativeMetadata(prevDeps, previous.metadataByKey);
    const currRep = selectRepresentativeMetadata(currDeps, current.metadataByKey);
    if (!prevRep || !currRep) continue;

    const prevIsRegistry = prevRep.dep.sourceType === 'registry';
    const currIsRegistry = currRep.dep.sourceType === 'registry';
    if (!prevIsRegistry || !currIsRegistry) continue;

    const prevMeta = prevRep.meta;
    const currMeta = currRep.meta;

    if (!prevMeta || !currMeta || prevMeta.status !== 'ok' || currMeta.status !== 'ok') {
      unavailableMetadataComparisons++;
      continue;
    }

    const relevantVersion = currRep.dep.resolvedVersion;
    const metaObservedAt = currMeta.observedAt;

    // Deprecation change
    const prevDeprecated = prevMeta.deprecated ?? '';
    const currDeprecated = currMeta.deprecated ?? '';
    if (prevDeprecated !== currDeprecated) {
      const explanation =
        !prevDeprecated && currDeprecated
          ? `Package version ${relevantVersion} is marked deprecated in the npm registry.`
          : prevDeprecated && !currDeprecated
            ? `Resolved version ${relevantVersion} is no longer marked deprecated.`
            : `Deprecation notice changed on version ${relevantVersion}.`;

      metadataChanges.push({
        id: `meta-dep:${name}:${relevantVersion}`,
        kind: 'deprecated_changed',
        classification: 'informational',
        packageName: name,
        relevantVersion,
        previousValue: prevDeprecated || 'Not deprecated',
        currentValue: currDeprecated || 'Not deprecated',
        observedAt: metaObservedAt,
        source: 'npm registry',
        explanation,
      });
    }

    // Maintainer-list change (only when both scans actually reported maintainer lists)
    if (
      (prevMeta.maintainers.length > 0 || currMeta.maintainers.length > 0) &&
      !arraysEqual(prevMeta.maintainers, currMeta.maintainers)
    ) {
      const added = currMeta.maintainers.filter((m) => !prevMeta.maintainers.includes(m));
      const removed = prevMeta.maintainers.filter((m) => !currMeta.maintainers.includes(m));
      const parts: string[] = [];
      if (added.length > 0) parts.push(`added: ${added.join(', ')}`);
      if (removed.length > 0) parts.push(`removed: ${removed.join(', ')}`);

      metadataChanges.push({
        id: `meta-maint:${name}:${relevantVersion}`,
        kind: 'maintainers_changed',
        classification: 'informational',
        packageName: name,
        relevantVersion,
        previousValue: prevMeta.maintainers.length ? prevMeta.maintainers.join(', ') : 'None listed',
        currentValue: currMeta.maintainers.length ? currMeta.maintainers.join(', ') : 'None listed',
        observedAt: metaObservedAt,
        source: 'npm registry',
        explanation:
          prevRep.dep.resolvedVersion === currRep.dep.resolvedVersion
            ? `The maintainers listed in the npm manifest of ${name}@${relevantVersion} differ between the two scans (${parts.join('; ')}). This is informational and not proof of compromise.`
            : `Maintainers recorded when ${name}@${prevRep.dep.resolvedVersion} and ${name}@${currRep.dep.resolvedVersion} were published differ (${parts.join('; ')}). Each npm version manifest keeps the maintainers at publish time, so this compares two versions, not who maintains the package today. This is informational and not proof of compromise.`,
      });
    }

    // Installation lifecycle script changes
    const prevEffectiveScripts = effectiveInstallScripts(prevMeta.installScripts, prevRep.dep);
    const currEffectiveScripts = effectiveInstallScripts(currMeta.installScripts, currRep.dep);
    const prevScriptsStr = formatScripts(prevEffectiveScripts);
    const currScriptsStr = formatScripts(currEffectiveScripts);
    if (prevScriptsStr !== currScriptsStr) {
      const addedKeys = INSTALL_LIFECYCLE_SCRIPTS.filter(
        (k) => !prevEffectiveScripts[k] && Boolean(currEffectiveScripts[k]),
      );
      const removedKeys = INSTALL_LIFECYCLE_SCRIPTS.filter(
        (k) => Boolean(prevEffectiveScripts[k]) && !currEffectiveScripts[k],
      );
      const modifiedKeys = INSTALL_LIFECYCLE_SCRIPTS.filter(
        (k) =>
          Boolean(prevEffectiveScripts[k]) &&
          Boolean(currEffectiveScripts[k]) &&
          prevEffectiveScripts[k] !== currEffectiveScripts[k],
      );

      const parts: string[] = [];
      if (addedKeys.length > 0) parts.push(`added ${addedKeys.join(', ')}`);
      if (removedKeys.length > 0) parts.push(`removed ${removedKeys.join(', ')}`);
      if (modifiedKeys.length > 0) parts.push(`modified ${modifiedKeys.join(', ')}`);

      metadataChanges.push({
        id: `meta-scripts:${name}:${relevantVersion}`,
        kind: 'install_script_changed',
        classification: 'informational',
        packageName: name,
        relevantVersion,
        previousValue: prevScriptsStr,
        currentValue: currScriptsStr,
        observedAt: metaObservedAt,
        source: 'npm registry',
        explanation: `Declared install lifecycle scripts changed (${parts.join('; ')}). A new or modified install script is informational and is not proof of malicious behavior.`,
      });
    }
  }

  // 2. Security advisory changes (only compare when OSV query succeeded or partially succeeded in both)
  const prevOsvUsable =
    previous.vulnerabilityQueryStatus === 'ok' || previous.vulnerabilityQueryStatus === 'partial';
  const currOsvUsable =
    current.vulnerabilityQueryStatus === 'ok' || current.vulnerabilityQueryStatus === 'partial';

  if (prevOsvUsable && !currOsvUsable) {
    // Nothing was looked up: no baseline advisory can be called resolved.
    const seen = new Set<string>();
    for (const vuln of previous.vulnerabilities) {
      const currDeps = currByName.get(vuln.packageName);
      const key = `${vuln.packageName}::${vuln.id}`;
      if (!currDeps || seen.has(key)) continue;
      seen.add(key);
      const reason = notLookedUpReason(vuln.packageName, current, currDeps)!;
      advisoriesNoLongerChecked.push(noLongerChecked(vuln, formatVersions(currDeps), reason, observedAt));
    }
  }

  if (prevOsvUsable && currOsvUsable) {
    const prevVulns = new Map<string, (typeof previous.vulnerabilities)[number]>();
    for (const v of previous.vulnerabilities) {
      prevVulns.set(`${v.packageName}::${v.id}`, v);
    }

    const currVulns = new Map<string, (typeof current.vulnerabilities)[number]>();
    for (const v of current.vulnerabilities) {
      currVulns.set(`${v.packageName}::${v.id}`, v);
    }

    for (const [key, vuln] of currVulns) {
      if (!prevVulns.has(key)) {
        const hadSameVersion =
          prevByName.get(vuln.packageName)?.some((d) => d.resolvedVersion === vuln.packageVersion) ??
          false;
        advisoryChanges.push({
          id: `adv-add:${key}:${vuln.packageVersion}`,
          kind: 'advisory_added',
          classification: 'advisory',
          packageName: vuln.packageName,
          relevantVersion: vuln.packageVersion,
          previousValue: 'Not present in previous scan',
          currentValue: `${vuln.id} (${vuln.severity.toUpperCase()})`,
          observedAt: vuln.observedAt,
          source: vuln.source,
          explanation: hadSameVersion
            ? `Newly discovered advisory ${vuln.id} affecting existing version ${vuln.packageVersion}: ${vuln.summary}`
            : `Advisory ${vuln.id} affects ${vuln.packageName}@${vuln.packageVersion}: ${vuln.summary}`,
        });
      }
    }

    for (const [key, vuln] of prevVulns) {
      if (!currVulns.has(key)) {
        const currStillHasPackage = currByName.get(vuln.packageName);
        const currVersions = currStillHasPackage ? formatVersions(currStillHasPackage) : 'Removed';
        const notLookedUp =
          currStillHasPackage && notLookedUpReason(vuln.packageName, current, currStillHasPackage);
        if (notLookedUp) {
          advisoriesNoLongerChecked.push(noLongerChecked(vuln, currVersions, notLookedUp, observedAt));
          continue;
        }
        advisoryChanges.push({
          id: `adv-rem:${key}:${vuln.packageVersion}`,
          kind: 'advisory_resolved',
          classification: 'advisory',
          packageName: vuln.packageName,
          relevantVersion: currVersions,
          previousValue: `${vuln.id} on ${vuln.packageVersion}`,
          currentValue: currStillHasPackage
            ? `Not matched on ${currVersions}`
            : 'Package removed',
          observedAt,
          source: 'OSV',
          explanation: currStillHasPackage
            ? `Advisory ${vuln.id} is no longer matched against ${vuln.packageName} (${currVersions}).`
            : `Advisory ${vuln.id} no longer applies because ${vuln.packageName} was removed.`,
        });
      }
    }
  }

  advisoryChanges.sort((a, b) => a.id.localeCompare(b.id));
  advisoriesNoLongerChecked.sort((a, b) => a.id.localeCompare(b.id));
  dependencyChanges.sort((a, b) => a.packageName.localeCompare(b.packageName));
  metadataChanges.sort((a, b) => a.packageName.localeCompare(b.packageName));

  return {
    previousScanId: previous.id,
    previousScanCreatedAt: previous.createdAt,
    currentScanId: current.id,
    currentScanCreatedAt: current.createdAt,
    advisoryChanges,
    advisoriesNoLongerChecked,
    dependencyChanges,
    metadataChanges,
    unavailableMetadataComparisons,
    unverifiedIntegrityUpgrades,
    unverifiableSourceComparisons,
    summary: {
      addedDependencies,
      removedDependencies,
      versionChanges,
      newAdvisories: advisoryChanges.filter((c) => c.kind === 'advisory_added').length,
      resolvedAdvisories: advisoryChanges.filter((c) => c.kind === 'advisory_resolved').length,
      advisoriesNoLongerChecked: advisoriesNoLongerChecked.length,
      metadataChanges: metadataChanges.length,
      sourceChanges,
    },
  };
}
