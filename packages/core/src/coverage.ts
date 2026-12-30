import { isValidNpmPackageName, isValidPackageVersion, matchesExcludedNamespace } from './security';
import { computeScanStats } from './stats';
import type {
  CheckBasis,
  CoverageDimensions,
  CoverageSummary,
  DependencyRecord,
  IncompleteReason,
  PackageMetadata,
  ScanSnapshot,
  UncheckedReason,
  VulnerabilityQueryStatus,
} from './types';

export const UNCHECKED_REASON_LABELS: Record<UncheckedReason, string> = {
  'private-registry': 'private registry, mirror or other host',
  git: 'git',
  file: 'file or tarball path',
  'no-resolved-url': 'no resolved URL, registry not recorded',
  alias: 'npm alias without resolved URL',
  bundled: 'bundled, origin not proven',
  'unrecognized-source': 'unrecognised source',
  'lookup-failed': 'OSV lookup failed or incomplete',
};

export interface CheckOptions {
  /** --assume-public-unresolved: check all eligible entries with no recorded source as public registry packages */
  assumePublicUnresolved?: boolean;
  /** Explicitly authorized dependency keys (allowlist) to check as assumed-public */
  assumedPublicKeys?: ReadonlySet<string> | readonly string[];
  /** Whether npm registry metadata should also be queried for assumed-public entries (default true) */
  includeAssumedPublicMetadata?: boolean;
}

function isKeyAuthorizedAssumedPublic(key: string, options: CheckOptions): boolean {
  const keys = options.assumedPublicKeys;
  if (!keys) return false;
  return Array.isArray(keys) ? keys.includes(key) : (keys as ReadonlySet<string>).has(key);
}

/**
 * Why a dependency's name and version may be looked up in OSV, or undefined if it may not.
 * Only a provable public npm origin qualifies on its own: a public registry tarball, or a
 * copy bundled inside one. An entry with no recorded source is checked only when the user
 * opts in (either globally or for specific authorized keys), and is then labelled
 * assumed-public. A copy bundled inside a package from a private registry, git, a file or
 * another host is never checked: its name may be private.
 */
export function checkBasis(dep: DependencyRecord, options: CheckOptions = {}): CheckBasis | undefined {
  if (dep.sourceType === 'registry') return 'registry';
  if (dep.sourceType !== 'unknown' || dep.resolvedUrl) return undefined;
  const kind = dep.unresolvedKind ?? 'no-resolved';
  if (kind === 'bundled-public') return 'bundled';
  if (kind === 'bundled-nonpublic') return undefined;
  if (options.assumePublicUnresolved || isKeyAuthorizedAssumedPublic(dep.key, options)) {
    return 'assumed-public';
  }
  return undefined;
}

/** Whether OSV is asked about this dependency: a check basis, a valid name and version, not excluded. */
export function isOsvCheckable(
  dep: DependencyRecord,
  excludedNamespaces: readonly string[] | undefined,
  options: CheckOptions = {},
): boolean {
  return (
    checkBasis(dep, options) !== undefined &&
    !matchesExcludedNamespace(dep.name, excludedNamespaces) &&
    isValidNpmPackageName(dep.name) &&
    isValidPackageVersion(dep.resolvedVersion)
  );
}

/**
 * Whether npm registry metadata is fetched. Not for bundled copies: they come from inside
 * another package's tarball, so the registry's record of that name@version (its integrity,
 * install scripts, maintainers) describes a different download.
 */
export function isNpmMetadataCheckable(
  dep: DependencyRecord,
  excludedNamespaces: readonly string[] | undefined,
  options: CheckOptions = {},
): boolean {
  const basis = checkBasis(dep, options);
  if (basis === 'registry') return isOsvCheckable(dep, excludedNamespaces, options);
  if (basis === 'assumed-public') {
    if (options.includeAssumedPublicMetadata === false) return false;
    return isOsvCheckable(dep, excludedNamespaces, options);
  }
  return false;
}

/** Why a dependency cannot be checked against OSV and npm, or undefined if it can be. */
export function uncheckedReason(dep: DependencyRecord, options: CheckOptions = {}): UncheckedReason | undefined {
  if (dep.sourceType === 'local' || checkBasis(dep, options)) return undefined;
  switch (dep.sourceType) {
    case 'private-registry':
      return 'private-registry';
    case 'git':
      return 'git';
    case 'file':
      return 'file';
    default:
      break;
  }
  if (dep.resolvedUrl) return 'unrecognized-source';
  switch (dep.unresolvedKind) {
    case 'alias':
      return 'alias';
    case 'bundled-unknown':
    case 'bundled-nonpublic':
      return 'bundled';
    default:
      return 'no-resolved-url';
  }
}

/**
 * Splits dependencies into checked, explicitly excluded, local/workspace and not checked.
 * Packages excluded by scope are an explicit user choice and are not a coverage gap.
 */
export function computeCoverage(
  dependencies: readonly DependencyRecord[],
  excludedNamespaces: readonly string[] | undefined,
  options: CheckOptions = {},
): CoverageSummary {
  const summary: CoverageSummary = {
    checked: 0,
    checkedBundled: 0,
    assumedPublic: 0,
    notChecked: 0,
    notCheckedByReason: {},
    excludedByScope: 0,
    local: 0,
  };
  if (!options.assumePublicUnresolved) {
    const assumable = assumableUnresolved(dependencies, excludedNamespaces, options);
    if (assumable > 0) summary.assumableUnresolved = assumable;
  }
  for (const dep of dependencies) {
    if (matchesExcludedNamespace(dep.name, excludedNamespaces)) {
      summary.excludedByScope++;
      continue;
    }
    if (dep.sourceType === 'local') {
      summary.local++;
      continue;
    }
    const basis = checkBasis(dep, options);
    // A basis is not enough: OSV is only asked about valid npm names and versions.
    const reason: UncheckedReason | undefined = basis
      ? isOsvCheckable(dep, undefined, options)
        ? undefined
        : 'unrecognized-source'
      : uncheckedReason(dep, options);
    if (reason) {
      summary.notChecked++;
      summary.notCheckedByReason[reason] = (summary.notCheckedByReason[reason] ?? 0) + 1;
    } else {
      summary.checked++;
      if (basis === 'bundled') summary.checkedBundled!++;
      if (basis === 'assumed-public') summary.assumedPublic!++;
    }
  }
  return summary;
}

/** e.g. "3 packages (private registry or mirror: 1, git: 1, no resolved URL: 1)" */
export function describeNotChecked(coverage: CoverageSummary): string {
  const noun = coverage.notChecked === 1 ? 'package' : 'packages';
  return `${coverage.notChecked} ${noun} (${notCheckedReasons(coverage)})`;
}

/** e.g. "git: 1, no resolved URL, registry not recorded: 2" */
function notCheckedReasons(coverage: CoverageSummary): string {
  return (Object.keys(UNCHECKED_REASON_LABELS) as UncheckedReason[])
    .filter((r) => (coverage.notCheckedByReason[r] ?? 0) > 0)
    .map((r) => `${UNCHECKED_REASON_LABELS[r]}: ${coverage.notCheckedByReason[r]}`)
    .join(', ');
}

/**
 * One line for every output format: what was checked, why, and what was not. For example
 * "Coverage: 462 of 993 third-party packages checked (122 bundled in public registry
 * packages); 531 not checked (no resolved URL, registry not recorded: 531); 22 workspace or
 * link entries (project code)".
 */
export function coverageLine(snapshot: Pick<ScanSnapshot, 'coverage' | 'localOnly'>): string {
  const c = snapshot.coverage;
  if (!c) {
    return snapshot.localOnly
      ? 'Coverage: local-only mode, no package was checked against OSV or npm'
      : 'Coverage: not recorded';
  }
  const total = c.checked + c.notChecked;
  const checkedParts: string[] = [];
  if (c.checkedBundled) checkedParts.push(`${c.checkedBundled} bundled in public registry packages`);
  if (c.assumedPublic) checkedParts.push(`${c.assumedPublic} assumed public (no resolved URL)`);
  const parts = [
    `${c.checked} of ${total} third-party ${total === 1 ? 'package' : 'packages'} checked${
      checkedParts.length ? ` (${checkedParts.join('; ')})` : ''
    }`,
  ];
  if (c.notChecked > 0) parts.push(`${c.notChecked} not checked (${notCheckedReasons(c)})`);
  if (c.excludedByScope > 0) parts.push(`${c.excludedByScope} excluded by scope`);
  if (c.local > 0) parts.push(`${c.local} workspace or link ${c.local === 1 ? 'entry' : 'entries'} (project code)`);
  return `Coverage: ${parts.join('; ')}`;
}

/**
 * Accurate coverage percentage (0..100). Never rounds up to 100% when any package remains
 * unchecked, so incomplete coverage is never masked.
 */
export function coveragePercentage(checked: number, total: number): number {
  if (total <= 0) return 100;
  if (checked <= 0) return 0;
  if (checked >= total) return 100;
  return Math.min(99, Math.floor((checked / total) * 100));
}

export interface RuntimeCoverageInput {
  vulnerabilityQueryStatus?: VulnerabilityQueryStatus;
  failedOsvKeys?: ReadonlySet<string> | readonly string[];
  metadataByKey?: Readonly<Record<string, PackageMetadata>>;
  localOnly?: boolean;
}

function toKeySet(keys: ReadonlySet<string> | readonly string[] | undefined): ReadonlySet<string> {
  if (!keys) return new Set();
  return Array.isArray(keys) ? new Set(keys) : (keys as ReadonlySet<string>);
}

/**
 * Computes multi-dimensional coverage distinguishing static analysis, OSV advisory lookup
 * (counting only succeeded lookups), npm registry metadata, and source verification
 * provenance (never inflated by assumed-public opt-in).
 */
export function computeCoverageDimensions(
  dependencies: readonly DependencyRecord[],
  excludedNamespaces: readonly string[] | undefined,
  options: CheckOptions = {},
  runtime: RuntimeCoverageInput = {},
): CoverageDimensions {
  const failedOsv = toKeySet(runtime.failedOsvKeys);
  const localOnly = runtime.localOnly === true;
  const osvAllFailed = !localOnly && runtime.vulnerabilityQueryStatus === 'unavailable';
  const metadataByKey = runtime.metadataByKey ?? {};

  let total = 0;
  let verifiedPublic = 0;
  let bundledPublic = 0;
  let assumedPublic = 0;
  let advisoryFailed = 0;
  let advisoryUnchecked = 0;

  let metaOk = 0;
  let metaUnavailable = 0;
  let metaSkipped = 0;

  let verifiedRegistry = 0;
  let verifiedBundled = 0;
  let unresolvedOrigin = 0;
  let nonPublicOrigin = 0;

  for (const dep of dependencies) {
    if (dep.sourceType === 'local') continue;
    if (matchesExcludedNamespace(dep.name, excludedNamespaces)) continue;
    total++;

    // Source verification (strictly lockfile provenance, never inflated by assumed-public)
    const strictBasis = checkBasis(dep);
    if (strictBasis === 'registry') {
      verifiedRegistry++;
    } else if (strictBasis === 'bundled') {
      verifiedBundled++;
    } else if (
      dep.sourceType === 'unknown' &&
      !dep.resolvedUrl &&
      dep.unresolvedKind !== 'bundled-nonpublic'
    ) {
      unresolvedOrigin++;
    } else {
      nonPublicOrigin++;
    }

    // Advisory lookup (OSV)
    if (localOnly) {
      advisoryUnchecked++;
    } else {
      const basis = checkBasis(dep, options);
      const queryable = basis !== undefined && isOsvCheckable(dep, undefined, options);
      if (!queryable) {
        advisoryUnchecked++;
      } else if (osvAllFailed || failedOsv.has(dep.key)) {
        advisoryFailed++;
      } else if (basis === 'registry') {
        verifiedPublic++;
      } else if (basis === 'bundled') {
        bundledPublic++;
      } else {
        assumedPublic++;
      }
    }

    // Registry metadata (npm)
    const meta = metadataByKey[dep.key];
    if (localOnly) {
      metaSkipped++;
    } else if (meta?.status === 'ok') {
      metaOk++;
    } else if (meta?.status === 'unavailable') {
      metaUnavailable++;
    } else {
      metaSkipped++;
    }
  }

  return {
    staticAnalysis: { covered: total, total },
    advisoryLookup: {
      covered: verifiedPublic + bundledPublic + assumedPublic,
      total,
      verifiedPublic,
      bundledPublic,
      assumedPublic,
      failed: advisoryFailed,
      unchecked: advisoryUnchecked,
    },
    registryMetadata: {
      covered: metaOk,
      total,
      ok: metaOk,
      unavailable: metaUnavailable,
      skipped: metaSkipped,
    },
    sourceVerification: {
      covered: verifiedRegistry + verifiedBundled,
      total,
      verifiedRegistry,
      verifiedBundled,
      unresolvedOrigin,
      nonPublicOrigin,
    },
  };
}

/**
 * Runtime coverage summary for completed scans. Never counts unsuccessful OSV lookups as
 * checked: failed packages move to `notChecked` with reason `'lookup-failed'`.
 */
export function computeRuntimeCoverage(
  dependencies: readonly DependencyRecord[],
  excludedNamespaces: readonly string[] | undefined,
  options: CheckOptions = {},
  runtime: RuntimeCoverageInput = {},
): CoverageSummary {
  const failedOsv = toKeySet(runtime.failedOsvKeys);
  const osvAllFailed = runtime.vulnerabilityQueryStatus === 'unavailable';
  const summary: CoverageSummary = {
    checked: 0,
    checkedBundled: 0,
    assumedPublic: 0,
    notChecked: 0,
    notCheckedByReason: {},
    excludedByScope: 0,
    local: 0,
  };
  if (!options.assumePublicUnresolved) {
    const assumable = assumableUnresolved(dependencies, excludedNamespaces, options);
    if (assumable > 0) summary.assumableUnresolved = assumable;
  }

  for (const dep of dependencies) {
    if (matchesExcludedNamespace(dep.name, excludedNamespaces)) {
      summary.excludedByScope++;
      continue;
    }
    if (dep.sourceType === 'local') {
      summary.local++;
      continue;
    }
    const basis = checkBasis(dep, options);
    const queryable = basis !== undefined && isOsvCheckable(dep, undefined, options);
    if (!queryable) {
      const reason: UncheckedReason = basis
        ? 'unrecognized-source'
        : (uncheckedReason(dep, options) ?? 'unrecognized-source');
      summary.notChecked++;
      summary.notCheckedByReason[reason] = (summary.notCheckedByReason[reason] ?? 0) + 1;
      continue;
    }
    if (osvAllFailed || failedOsv.has(dep.key)) {
      summary.notChecked++;
      summary.notCheckedByReason['lookup-failed'] =
        (summary.notCheckedByReason['lookup-failed'] ?? 0) + 1;
      continue;
    }
    summary.checked++;
    if (basis === 'bundled') summary.checkedBundled!++;
    if (basis === 'assumed-public') summary.assumedPublic!++;
  }

  summary.dimensions = computeCoverageDimensions(dependencies, excludedNamespaces, options, runtime);
  return summary;
}

export type DependencyCheckStatus =
  | { checked: true; basis: CheckBasis }
  | { checked: false; reason: UncheckedReason | 'excluded-by-scope' | 'workspace-or-link' | 'local-only' };

/** Per-package answer to "was this looked up, and if not, why", as reported in JSON output and UI. */
export function dependencyCheckStatus(
  dep: DependencyRecord,
  snapshot: Partial<
    Pick<
      ScanSnapshot,
      | 'localOnly'
      | 'excludedNamespaces'
      | 'assumePublicUnresolved'
      | 'assumedPublicKeys'
      | 'failedOsvKeys'
      | 'vulnerabilityQueryStatus'
    >
  >,
): DependencyCheckStatus {
  if (dep.sourceType === 'local') return { checked: false, reason: 'workspace-or-link' };
  if (snapshot.localOnly) return { checked: false, reason: 'local-only' };
  if (matchesExcludedNamespace(dep.name, snapshot.excludedNamespaces)) {
    return { checked: false, reason: 'excluded-by-scope' };
  }
  const options: CheckOptions = {
    assumePublicUnresolved: snapshot.assumePublicUnresolved === true,
    assumedPublicKeys: snapshot.assumedPublicKeys,
  };
  const basis = checkBasis(dep, options);
  if (basis && isOsvCheckable(dep, undefined, options)) {
    if (
      snapshot.vulnerabilityQueryStatus === 'unavailable' ||
      snapshot.failedOsvKeys?.includes(dep.key)
    ) {
      return { checked: false, reason: 'lookup-failed' };
    }
    return { checked: true, basis };
  }
  return {
    checked: false,
    reason: basis ? 'unrecognized-source' : (uncheckedReason(dep, options) ?? 'unrecognized-source'),
  };
}

/**
 * Returns third-party dependencies with no recorded source that are eligible for explicit
 * user-authorized assumed-public lookup (not already checked under `currentOptions` and
 * never private-registry, git, file, bundled-nonpublic, or namespace-excluded).
 */
export function getEligibleUnresolvedDependencies(
  dependencies: readonly DependencyRecord[],
  excludedNamespaces: readonly string[] | undefined,
  currentOptions: CheckOptions = {},
): DependencyRecord[] {
  const out: DependencyRecord[] = [];
  for (const dep of dependencies) {
    if (dep.sourceType === 'local') continue;
    if (matchesExcludedNamespace(dep.name, excludedNamespaces)) continue;
    if (checkBasis(dep, currentOptions) !== undefined) continue;
    if (
      checkBasis(dep, { assumePublicUnresolved: true }) === 'assumed-public' &&
      isOsvCheckable(dep, undefined, { assumePublicUnresolved: true })
    ) {
      out.push(dep);
    }
  }
  return out;
}

/**
 * How many not-checked packages --assume-public-unresolved would check: entries with no
 * recorded source (no resolved URL, npm aliases, bundled copies of unknown origin). Copies
 * bundled inside a private, git or file package are never checked, so they are not counted.
 */
export function assumableUnresolved(
  dependencies: readonly DependencyRecord[],
  excludedNamespaces: readonly string[] | undefined,
  currentOptions: CheckOptions = {},
): number {
  return getEligibleUnresolvedDependencies(dependencies, excludedNamespaces, currentOptions).length;
}

/** Whether --assume-public-unresolved would check more packages in this scan. */
export function hasUnresolvedNotChecked(coverage: CoverageSummary | undefined): boolean {
  return (coverage?.assumableUnresolved ?? 0) > 0;
}

/** How a fix is spelled on each surface. */
export interface GuidanceSyntax {
  assumePublic: string;
  allowUnchecked: string;
}

export const CLI_GUIDANCE: GuidanceSyntax = {
  assumePublic: 're-run with --assume-public-unresolved',
  allowUnchecked: 're-run with --allow-unchecked-sources',
};

export const ACTION_GUIDANCE: GuidanceSyntax = {
  assumePublic: 'set the input assume-public-unresolved: true',
  allowUnchecked: 'set the input allow-unchecked-sources: true',
};

/** For reports that both the CLI and the Action write (table, Markdown, SARIF, JSON). */
export const REPORT_GUIDANCE: GuidanceSyntax = {
  assumePublic: 're-run with --assume-public-unresolved (Action input assume-public-unresolved: true)',
  allowUnchecked: 'use --allow-unchecked-sources (Action input allow-unchecked-sources: true)',
};

/**
 * What to do about packages that were not checked, one sentence per kind of fix:
 * entries with no recorded source can be checked if the user knows they are public;
 * mirror, git, file and other sources can only be reviewed where they live, then accepted.
 */
export function uncheckedGuidance(
  coverage: CoverageSummary | undefined,
  state: { allowUncheckedSources?: boolean; assumePublicUnresolved?: boolean },
  syntax: GuidanceSyntax,
): string[] {
  if (!coverage || coverage.notChecked === 0) return [];
  const out: string[] = [];
  const assumable = state.assumePublicUnresolved ? 0 : Math.min(coverage.assumableUnresolved ?? 0, coverage.notChecked);
  const r = coverage.notCheckedByReason;
  const hosted = r['private-registry'] ?? 0;
  const failed = r['lookup-failed'] ?? 0;
  const other = Math.max(0, coverage.notChecked - assumable - hosted - failed);
  if (failed > 0) {
    out.push(
      `${failed} ${failed === 1 ? 'package could' : 'packages could'} not be verified because the OSV lookup failed or returned incomplete data. Retry the lookup.`,
    );
  }
  if (assumable > 0) {
    out.push(
      `${assumable} of them ${assumable === 1 ? 'records' : 'record'} no source. If they come from the public npm registry (registry.npmjs.org), ${syntax.assumePublic} to check them; their names and versions are then sent to OSV and npm, and results are labelled assumed public.`,
    );
  }
  if (hosted > 0) {
    out.push(
      `${hosted} ${hosted === 1 ? 'resolves' : 'resolve'} from a private registry, mirror or other host, which Orvian does not query. Review them where they are hosted.`,
    );
  }
  if (other > 0) {
    out.push(
      `${other} ${other === 1 ? 'comes' : 'come'} from git, a file path, a bundle inside a non-public package or an unrecognised source, which cannot be looked up. Review them by hand.`,
    );
  }
  if (!state.allowUncheckedSources && coverage.notChecked - failed > 0) {
    const accept =
      assumable === 0
        ? `When that is expected, ${syntax.allowUnchecked} to accept them`
        : hosted + other === 0
          ? `Otherwise, ${syntax.allowUnchecked} to accept them unchecked`
          : `Once the rest is expected, ${syntax.allowUnchecked} to accept it`;
    out.push(`${accept}; the packages stay listed as not checked.`);
  }
  return out;
}

/** "Not checked: N packages (reasons). Explanation. What to do." */
export function notCheckedMessage(
  coverage: CoverageSummary,
  state: { allowUncheckedSources?: boolean; assumePublicUnresolved?: boolean },
  syntax: GuidanceSyntax,
): string {
  return [
    `${NOT_CHECKED_PREFIX} ${describeNotChecked(coverage)}.`,
    `${NOT_CHECKED_EXPLANATION}.`,
    ...uncheckedGuidance(coverage, state, syntax),
  ].join(' ');
}

export const NOT_CHECKED_PREFIX = 'Not checked:';

/** Plain-language reason, shared by every surface (CLI, Action, reports, web). */
export const NOT_CHECKED_EXPLANATION =
  'Orvian could not confirm these come from the public npm registry, so it did not check them for known vulnerabilities';


/** Shown when entries with no recorded source were left unchecked. */
export const ASSUME_PUBLIC_HINT =
  'If every package without a resolved URL comes from registry.npmjs.org, --assume-public-unresolved checks them; results are labelled assumed public.';

/** Shown on every result of a scan that assumed unresolved entries are public. */
export const ASSUMED_PUBLIC_NOTE =
  'Entries without a resolved URL were assumed to come from registry.npmjs.org (--assume-public-unresolved). Their names and versions were sent to OSV and npm, and their results are only as reliable as that assumption.';

const INCOMPLETE_REASON_LABELS: Record<IncompleteReason, string> = {
  upstream: 'some lookups failed',
  'unchecked-sources': 'some packages not checked',
};

/** e.g. "partial (some packages not checked)" */
export function describeStatus(snapshot: ScanSnapshot): string {
  const reasons = snapshot.incompleteReasons ?? [];
  if (reasons.length === 0) return snapshot.status;
  return `${snapshot.status} (${reasons.map((r) => INCOMPLETE_REASON_LABELS[r]).join('; ')})`;
}

/**
 * Filters a snapshot down to production + optional dependencies (`!dep.dev`, matching
 * `npm ci --omit=dev`), recomputing stats and runtime coverage so headers, tables, JSON,
 * Markdown, and SARIF exports accurately reflect the `--prod-only` scope.
 */
export function applyProdOnlyScope(snapshot: ScanSnapshot): {
  snapshot: ScanSnapshot;
  excludedDevCount: number;
} {
  let excludedDevCount = 0;
  const keptDeps: DependencyRecord[] = [];
  const keptKeys = new Set<string>();
  for (const dep of snapshot.dependencies) {
    if (dep.dev && dep.sourceType !== 'local') {
      excludedDevCount++;
      continue;
    }
    keptDeps.push(dep);
    keptKeys.add(dep.key);
  }

  const keptMetadata: Record<string, PackageMetadata> = {};
  for (const key of keptKeys) {
    const meta = snapshot.metadataByKey[key];
    if (meta) keptMetadata[key] = meta;
  }

  const keptVulns = snapshot.vulnerabilities.filter((v) => keptKeys.has(v.packageKey));
  const keptFailedOsv = snapshot.failedOsvKeys?.filter((k) => keptKeys.has(k));
  const keptAssumedKeys = snapshot.assumedPublicKeys?.filter((k) => keptKeys.has(k));
  const keptEntries = snapshot.lockfileEntries?.filter((e) => keptKeys.has(e.key));

  const coverage = snapshot.localOnly
    ? undefined
    : computeRuntimeCoverage(
        keptDeps,
        snapshot.excludedNamespaces,
        {
          assumePublicUnresolved: snapshot.assumePublicUnresolved === true,
          assumedPublicKeys: keptAssumedKeys,
          includeAssumedPublicMetadata: snapshot.assumedPublicMetadata,
        },
        {
          vulnerabilityQueryStatus: snapshot.vulnerabilityQueryStatus,
          failedOsvKeys: keptFailedOsv,
          metadataByKey: keptMetadata,
          localOnly: snapshot.localOnly,
        },
      );

  const stats = computeScanStats(
    keptDeps,
    keptMetadata,
    keptVulns,
    snapshot.withdrawnAdvisoriesFiltered,
  );

  return {
    excludedDevCount,
    snapshot: {
      ...snapshot,
      dependencies: keptDeps,
      ...(keptEntries ? { lockfileEntries: keptEntries } : {}),
      metadataByKey: keptMetadata,
      vulnerabilities: keptVulns,
      ...(keptAssumedKeys?.length ? { assumedPublicKeys: keptAssumedKeys } : { assumedPublicKeys: undefined }),
      ...(keptFailedOsv?.length ? { failedOsvKeys: keptFailedOsv } : { failedOsvKeys: undefined }),
      coverage,
      stats,
    },
  };
}

export function notCheckedLine(snapshot: ScanSnapshot): string | undefined {
  const coverage = snapshot.coverage;
  if (!coverage || coverage.notChecked === 0) return undefined;
  if (snapshot.allowUncheckedSources) {
    return `${NOT_CHECKED_PREFIX} ${describeNotChecked(coverage)}; accepted with --allow-unchecked-sources`;
  }
  return notCheckedMessage(coverage, snapshot, REPORT_GUIDANCE);
}
