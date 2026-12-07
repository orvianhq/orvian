import { BRAND } from './brand';
import { ASSUMED_PUBLIC_NOTE, coverageLine, describeStatus, NOT_CHECKED_PREFIX, notCheckedLine } from './coverage';
import { advisoryCountText } from './exporter';
import { SEVERITY_RANK } from './cvss';
import { sanitizeText } from './security';
import { dependencyScope } from './stats';

const SCOPE_LABEL = { production: 'prod', optional: 'opt', development: 'dev' } as const;
import type {
  DependencyRecord,
  ScanSnapshot,
  SeverityLevel,
  SnapshotDiff,
} from './types';

export type FailThreshold = 'critical' | 'high' | 'medium' | 'low' | 'none';

export function isValidFailThreshold(val: string): val is FailThreshold {
  return val === 'critical' || val === 'high' || val === 'medium' || val === 'low' || val === 'none';
}

export function severityMeetsThreshold(
  severity: SeverityLevel,
  threshold: FailThreshold,
): boolean {
  if (threshold === 'none') return false;
  return SEVERITY_RANK[severity] >= SEVERITY_RANK[threshold];
}

export function countThresholdBreaches(
  snapshot: ScanSnapshot,
  threshold: FailThreshold,
  prodOnly: boolean,
): number {
  if (threshold === 'none') return 0;
  const depByKey = new Map(snapshot.dependencies.map((d) => [d.key, d]));
  let count = 0;
  for (const vuln of snapshot.vulnerabilities) {
    if (!severityMeetsThreshold(vuln.severity, threshold)) continue;
    if (prodOnly) {
      const dep = depByKey.get(vuln.packageKey);
      if (dep?.dev) continue;
    }
    count++;
  }
  return count;
}

export function countNewAdvisoryThresholdBreaches(
  diff: SnapshotDiff,
  current: ScanSnapshot,
  threshold: FailThreshold,
  prodOnly: boolean,
): number {
  if (threshold === 'none') return 0;
  const depByKey = new Map(current.dependencies.map((d) => [d.key, d]));
  const newIds = new Set(
    diff.advisoryChanges
      .filter((c) => c.kind === 'advisory_added')
      .map((c) => `${c.packageName}::${c.currentValue.split(' ')[0]}`),
  );

  let count = 0;
  for (const vuln of current.vulnerabilities) {
    if (!newIds.has(`${vuln.packageName}::${vuln.id}`)) continue;
    if (!severityMeetsThreshold(vuln.severity, threshold)) continue;
    if (prodOnly) {
      const dep = depByKey.get(vuln.packageKey);
      if (dep?.dev) continue;
    }
    count++;
  }
  return count;
}

function pad(text: string, width: number): string {
  if (text.length >= width) return text.slice(0, width - 1) + '…';
  return text + ' '.repeat(width - text.length);
}

function formatIntroPath(dep: DependencyRecord | undefined): string {
  if (!dep) return 'unknown';
  if (dep.direct) return 'direct';
  const chain = dep.introducedBy?.[0];
  return chain && chain.length > 0 ? chain.join(' -> ') : 'transitive';
}

export function formatScanTable(snapshot: ScanSnapshot, prodOnly: boolean): string {
  const lines: string[] = [];
  const { stats } = snapshot;
  const depByKey = new Map(snapshot.dependencies.map((d) => [d.key, d]));

  lines.push(`${BRAND.name} Scan — ${snapshot.projectName}${snapshot.projectVersion ? `@${snapshot.projectVersion}` : ''}`);
  lines.push(`File: ${snapshot.fileName} (lockfileVersion ${snapshot.lockfileVersion}) | Status: ${describeStatus(snapshot)}`);
  lines.push(`Scanned: ${snapshot.createdAt} | OSV: ${snapshot.vulnerabilityQueryStatus}`);
  if (snapshot.localOnly) {
    lines.push('Mode: local-only inventory (no external API queries performed)');
  }
  if (snapshot.excludedNamespaces?.length) {
    lines.push(`Excluded scopes: ${snapshot.excludedNamespaces.join(', ')}`);
  }
  lines.push('');
  lines.push(
    `Dependencies: ${stats.totalDependencies} total (${stats.productionDependencies} prod, ${stats.optionalDependencies ?? 0} optional, ${stats.devDependencies} dev | ${stats.directDependencies} direct, ${stats.transitiveDependencies} transitive)`,
  );
  if (stats.localPackages) {
    lines.push(`Workspaces:   ${stats.localPackages} workspace or local packages (project code, not counted above)`);
  }
  lines.push(
    `Advisories:   ${advisoryCountText(stats)}`,
  );
  lines.push(coverageLine(snapshot).replace('Coverage: ', 'Coverage:     '));
  if (snapshot.coverage?.assumedPublic) lines.push(`Assumed:      ${ASSUMED_PUBLIC_NOTE}`);
  const notChecked = notCheckedLine(snapshot);
  if (notChecked) {
    lines.push(notChecked.replace(NOT_CHECKED_PREFIX, `${NOT_CHECKED_PREFIX} `));
  }
  lines.push(
    `Metadata:     ${stats.deprecatedCount} deprecated, ${stats.installScriptCount} install scripts (checked: ${stats.metadataChecked}, unavailable: ${stats.metadataUnavailable}, skipped: ${stats.metadataSkipped})`,
  );

  const lockfileIssues = snapshot.lockfileIssues ?? [];
  if (lockfileIssues.length > 0) {
    lines.push('');
    lines.push(`Lockfile source findings (${lockfileIssues.length}):`);
    for (const issue of lockfileIssues) {
      lines.push(`  - [${issue.kind}] ${issue.message}`);
    }
  }

  const otherWarnings = snapshot.warnings.filter(
    (w) =>
      !lockfileIssues.some((i) => i.message === w) &&
      !w.startsWith(NOT_CHECKED_PREFIX) &&
      w !== ASSUMED_PUBLIC_NOTE,
  );
  if (otherWarnings.length > 0) {
    lines.push('');
    lines.push('Warnings:');
    for (const w of otherWarnings) {
      lines.push(`  - ${w}`);
    }
  }

  const visibleVulns = prodOnly
    ? snapshot.vulnerabilities.filter((v) => !depByKey.get(v.packageKey)?.dev)
    : snapshot.vulnerabilities;

  lines.push('');
  if (snapshot.vulnerabilityQueryStatus === 'skipped') {
    lines.push('Vulnerabilities: skipped (local-only mode).');
  } else if (snapshot.vulnerabilityQueryStatus === 'unavailable') {
    lines.push('Vulnerabilities: UNAVAILABLE (OSV API failed; not a clean result).');
  } else if (visibleVulns.length === 0) {
    const checkedNote = snapshot.coverage
      ? ` (${snapshot.coverage.checked} checked${snapshot.coverage.notChecked ? `, ${snapshot.coverage.notChecked} not checked` : ''})`
      : '';
    lines.push(
      prodOnly
        ? `No known vulnerabilities found in checked production dependencies${checkedNote}.`
        : `No known vulnerabilities found for checked public registry packages${checkedNote}.`,
    );
    lines.push('Note: An absence of findings does not prove software is safe.');
  } else {
    lines.push(
      `Known Vulnerabilities (${visibleVulns.length}${prodOnly ? ', production and optional (installed by npm ci --omit=dev)' : ''}):`,
    );
    lines.push(
      `${pad('SEVERITY', 10)} ${pad('SCOPE', 6)} ${pad('ADVISORY', 21)} ${pad('PACKAGE', 28)} ${pad('FIXED', 12)} PATH`,
    );
    lines.push('-'.repeat(98));
    for (const v of visibleVulns) {
      const dep = depByKey.get(v.packageKey);
      lines.push(
        `${pad(v.severity.toUpperCase(), 10)} ${pad(dep ? SCOPE_LABEL[dependencyScope(dep)] : '?', 6)} ${pad(v.id, 21)} ${pad(`${v.packageName}@${v.packageVersion}`, 28)} ${pad(v.fixedVersions[0] ?? '-', 12)} ${formatIntroPath(dep)}`,
      );
    }
    lines.push('');
    lines.push(
      'Note: Published advisory severity does not confirm exploitability in your project.',
    );
  }

  // Every line may contain lockfile or registry text: neutralise control sequences.
  return lines.map(sanitizeText).join('\n');
}

export function formatDiffTable(diff: SnapshotDiff): string {
  const lines: string[] = [];
  lines.push(`${BRAND.name} Snapshot Comparison`);
  lines.push(`Baseline: ${diff.previousScanCreatedAt}`);
  lines.push(`Current:  ${diff.currentScanCreatedAt}`);
  lines.push(
    `Summary:  +${diff.summary.addedDependencies} added, -${diff.summary.removedDependencies} removed, ${diff.summary.versionChanges} updated, +${diff.summary.newAdvisories} new advisories, -${diff.summary.resolvedAdvisories} resolved advisories, ${diff.summary.advisoriesNoLongerChecked ?? 0} advisories no longer checked, ${diff.summary.metadataChanges} metadata changes, ${diff.summary.sourceChanges ?? 0} source or integrity changes`,
  );

  if (diff.unavailableMetadataComparisons > 0) {
    lines.push(
      `Notice:   Metadata diff skipped for ${diff.unavailableMetadataComparisons} packages due to unavailable data.`,
    );
  }

  const sections: Array<{ title: string; items: typeof diff.advisoryChanges }> = [
    { title: 'Confirmed Security Advisory Changes', items: diff.advisoryChanges },
    {
      title: 'Advisories No Longer Checked (not known to be fixed)',
      items: diff.advisoriesNoLongerChecked ?? [],
    },
    { title: 'Dependency Tree Changes', items: diff.dependencyChanges },
    { title: 'Informational Metadata Changes', items: diff.metadataChanges },
  ];

  let totalPrinted = 0;
  for (const section of sections) {
    if (section.items.length === 0) continue;
    totalPrinted += section.items.length;
    lines.push('');
    lines.push(`${section.title} (${section.items.length}):`);
    for (const c of section.items) {
      lines.push(
        `  [${c.kind}] ${c.packageName} (${c.relevantVersion}): ${c.previousValue} -> ${c.currentValue}`,
      );
      lines.push(`    ${c.explanation}`);
    }
  }

  const unverified = diff.unverifiedIntegrityUpgrades ?? [];
  if (unverified.length > 0) {
    totalPrinted += unverified.length;
    lines.push('');
    lines.push(`Unverified integrity hashes (${unverified.length}):`);
    for (const u of unverified) {
      lines.push(`  ${u.packageName}@${u.version}: new ${u.algorithm} hash not verified (${u.reason})`);
    }
    lines.push(
      '    npm verifies the tarball against the strongest algorithm only, so the new hash alone decides which content is accepted.',
    );
  }

  const uncompared = diff.unverifiableSourceComparisons ?? [];
  if (uncompared.length > 0) {
    totalPrinted += uncompared.length;
    lines.push('');
    lines.push(`Sources that could not be compared (${uncompared.length}):`);
    for (const name of uncompared) lines.push(`  ${name}: resolved value redacted on both sides`);
  }

  if (totalPrinted === 0) {
    lines.push('');
    lines.push('No differences detected between snapshots.');
  }

  // Every line may contain lockfile or registry text: neutralise control sequences.
  return lines.map(sanitizeText).join('\n');
}
