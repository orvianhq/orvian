import { isValidNpmPackageName, isValidPackageVersion, matchesExcludedNamespace } from './security';
import type {
  CheckBasis,
  CoverageSummary,
  DependencyRecord,
  IncompleteReason,
  ScanSnapshot,
  UncheckedReason,
} from './types';

export const UNCHECKED_REASON_LABELS: Record<UncheckedReason, string> = {
  'private-registry': 'private registry, mirror or other host',
  git: 'git',
  file: 'file or tarball path',
  'no-resolved-url': 'no resolved URL, registry not recorded',
  alias: 'npm alias without resolved URL',
  bundled: 'bundled, origin not proven',
  'unrecognized-source': 'unrecognised source',
};

export interface CheckOptions {
  /** --assume-public-unresolved: check entries with no recorded source as public registry packages */
  assumePublicUnresolved?: boolean;
}

/**
 * Why a dependency's name and version may be looked up in OSV, or undefined if it may not.
 * Only a provable public npm origin qualifies on its own: a public registry tarball, or a
 * copy bundled inside one. An entry with no recorded source is checked only when the user
 * opts in, and is then labelled assumed-public. A copy bundled inside a package from a
 * private registry, git, a file or another host is never checked: its name may be private.
 */
export function checkBasis(dep: DependencyRecord, options: CheckOptions = {}): CheckBasis | undefined {
  if (dep.sourceType === 'registry') return 'registry';
  if (dep.sourceType !== 'unknown' || dep.resolvedUrl) return undefined;
  const kind = dep.unresolvedKind ?? 'no-resolved';
  if (kind === 'bundled-public') return 'bundled';
  if (kind === 'bundled-nonpublic') return undefined;
  return options.assumePublicUnresolved ? 'assumed-public' : undefined;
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
  return (basis === 'registry' || basis === 'assumed-public') && isOsvCheckable(dep, excludedNamespaces, options);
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
    const assumable = assumableUnresolved(dependencies, excludedNamespaces);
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

export type DependencyCheckStatus =
  | { checked: true; basis: CheckBasis }
  | { checked: false; reason: UncheckedReason | 'excluded-by-scope' | 'workspace-or-link' | 'local-only' };

/** Per-package answer to "was this looked up, and if not, why", as reported in JSON output. */
export function dependencyCheckStatus(
  dep: DependencyRecord,
  snapshot: Pick<ScanSnapshot, 'localOnly' | 'excludedNamespaces' | 'assumePublicUnresolved'>,
): DependencyCheckStatus {
  if (dep.sourceType === 'local') return { checked: false, reason: 'workspace-or-link' };
  if (snapshot.localOnly) return { checked: false, reason: 'local-only' };
  if (matchesExcludedNamespace(dep.name, snapshot.excludedNamespaces)) {
    return { checked: false, reason: 'excluded-by-scope' };
  }
  const options = { assumePublicUnresolved: snapshot.assumePublicUnresolved === true };
  const basis = checkBasis(dep, options);
  if (basis && isOsvCheckable(dep, undefined, options)) return { checked: true, basis };
  return { checked: false, reason: basis ? 'unrecognized-source' : (uncheckedReason(dep, options) ?? 'unrecognized-source') };
}

/**
 * How many not-checked packages --assume-public-unresolved would check: entries with no
 * recorded source (no resolved URL, npm aliases, bundled copies of unknown origin). Copies
 * bundled inside a private, git or file package are never checked, so they are not counted.
 */
export function assumableUnresolved(
  dependencies: readonly DependencyRecord[],
  excludedNamespaces: readonly string[] | undefined,
): number {
  let n = 0;
  for (const dep of dependencies) {
    if (matchesExcludedNamespace(dep.name, excludedNamespaces)) continue;
    if (checkBasis(dep) !== undefined) continue;
    if (checkBasis(dep, { assumePublicUnresolved: true }) === 'assumed-public' &&
        isOsvCheckable(dep, undefined, { assumePublicUnresolved: true })) n++;
  }
  return n;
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
  const other = coverage.notChecked - assumable - hosted;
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
  if (!state.allowUncheckedSources) {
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

export function notCheckedLine(snapshot: ScanSnapshot): string | undefined {
  const coverage = snapshot.coverage;
  if (!coverage || coverage.notChecked === 0) return undefined;
  if (snapshot.allowUncheckedSources) {
    return `${NOT_CHECKED_PREFIX} ${describeNotChecked(coverage)}; accepted with --allow-unchecked-sources`;
  }
  return notCheckedMessage(coverage, snapshot, REPORT_GUIDANCE);
}
