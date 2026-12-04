import { matchesExcludedNamespace } from './security';
import type { CoverageSummary, DependencyRecord, ScanSnapshot, UncheckedReason } from './types';

export const UNCHECKED_REASON_LABELS: Record<UncheckedReason, string> = {
  'private-registry': 'private registry or mirror',
  git: 'git',
  file: 'file or tarball path',
  'no-resolved-url': 'no resolved URL',
  'unrecognized-source': 'unrecognised source',
};

/** Why a dependency cannot be checked against OSV and npm, or undefined if it can be. */
export function uncheckedReason(dep: DependencyRecord): UncheckedReason | undefined {
  switch (dep.sourceType) {
    case 'registry':
    case 'local':
      return undefined;
    case 'private-registry':
      return 'private-registry';
    case 'git':
      return 'git';
    case 'file':
      return 'file';
    default:
      return dep.resolvedUrl ? 'unrecognized-source' : 'no-resolved-url';
  }
}

/**
 * Splits dependencies into checked, explicitly excluded, local/workspace and not checked.
 * Packages excluded by scope are an explicit user choice and are not a coverage gap.
 */
export function computeCoverage(
  dependencies: readonly DependencyRecord[],
  excludedNamespaces: readonly string[] | undefined,
): CoverageSummary {
  const summary: CoverageSummary = {
    checked: 0,
    notChecked: 0,
    notCheckedByReason: {},
    excludedByScope: 0,
    local: 0,
  };
  for (const dep of dependencies) {
    if (matchesExcludedNamespace(dep.name, excludedNamespaces)) {
      summary.excludedByScope++;
      continue;
    }
    if (dep.sourceType === 'local') {
      summary.local++;
      continue;
    }
    const reason = uncheckedReason(dep);
    if (reason) {
      summary.notChecked++;
      summary.notCheckedByReason[reason] = (summary.notCheckedByReason[reason] ?? 0) + 1;
    } else {
      summary.checked++;
    }
  }
  return summary;
}

/** e.g. "3 packages (private registry or mirror: 1, git: 1, no resolved URL: 1)" */
export function describeNotChecked(coverage: CoverageSummary): string {
  const parts = (Object.keys(UNCHECKED_REASON_LABELS) as UncheckedReason[])
    .filter((r) => (coverage.notCheckedByReason[r] ?? 0) > 0)
    .map((r) => `${UNCHECKED_REASON_LABELS[r]}: ${coverage.notCheckedByReason[r]}`);
  const noun = coverage.notChecked === 1 ? 'package' : 'packages';
  return `${coverage.notChecked} ${noun} (${parts.join(', ')})`;
}

export const NOT_CHECKED_PREFIX = 'Not checked:';

export function notCheckedLine(snapshot: ScanSnapshot): string | undefined {
  const coverage = snapshot.coverage;
  if (!coverage || coverage.notChecked === 0) return undefined;
  const accepted = snapshot.allowUncheckedSources
    ? '; accepted with --allow-unchecked-sources'
    : '; not sent to OSV or npm, so their advisories are unknown';
  return `${NOT_CHECKED_PREFIX} ${describeNotChecked(coverage)}${accepted}`;
}
