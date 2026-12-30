import { BRAND } from './brand';
import {
  applyProdOnlyScope,
  ASSUMED_PUBLIC_NOTE,
  coverageLine,
  describeStatus,
  NOT_CHECKED_PREFIX,
  notCheckedLine,
} from './coverage';
import { advisoryCountText } from './exporter';
import { SEVERITY_RANK } from './cvss';
import { effectiveInstallScripts, sanitizeText } from './security';
import { dependencyScope } from './stats';

const SCOPE_LABEL = { production: 'prod', optional: 'opt', development: 'dev' } as const;
const MAX_LISTED_METADATA_NOTICES = 15;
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

function padCell(text: string, width: number): string {
  if (text.length >= width) return text;
  return text + ' '.repeat(width - text.length);
}

function formatIntroPath(dep: DependencyRecord | undefined): string {
  if (!dep) return 'unknown';
  const chain = dep.introducedBy?.[0];
  if (chain && chain.length > 1) return chain.join(' -> ');
  if (dep.direct) return 'direct';
  return chain && chain.length > 0 ? chain.join(' -> ') : 'transitive';
}

export function formatScanTable(snapshot: ScanSnapshot, prodOnly: boolean): string {
  const lines: string[] = [];
  const scoped = prodOnly ? applyProdOnlyScope(snapshot) : { snapshot, excludedDevCount: 0 };
  const effective = scoped.snapshot;
  const { stats } = effective;
  const depByKey = new Map(effective.dependencies.map((d) => [d.key, d]));

  lines.push(`${BRAND.name} Scan — ${effective.projectName}${effective.projectVersion ? `@${effective.projectVersion}` : ''}`);
  lines.push(`File: ${effective.fileName} (lockfileVersion ${effective.lockfileVersion}) | Status: ${describeStatus(effective)}`);
  lines.push(`Scanned: ${effective.createdAt} | OSV: ${effective.vulnerabilityQueryStatus}`);
  if (prodOnly) {
    lines.push(
      `Scope: production and optional (--prod-only; excludes ${scoped.excludedDevCount} dev ${scoped.excludedDevCount === 1 ? 'package' : 'packages'})`,
    );
  }
  if (effective.localOnly) {
    lines.push('Mode: local-only inventory (no external API queries performed)');
  }
  if (effective.excludedNamespaces?.length) {
    lines.push(`Excluded scopes: ${effective.excludedNamespaces.join(', ')}`);
  }
  lines.push('');
  if (prodOnly) {
    lines.push(
      `Dependencies: ${stats.totalDependencies} in scope (${stats.productionDependencies} prod, ${stats.optionalDependencies ?? 0} optional | ${stats.directDependencies} direct, ${stats.transitiveDependencies} transitive; ${scoped.excludedDevCount} dev excluded)`,
    );
  } else {
    lines.push(
      `Dependencies: ${stats.totalDependencies} total (${stats.productionDependencies} prod, ${stats.optionalDependencies ?? 0} optional, ${stats.devDependencies} dev | ${stats.directDependencies} direct, ${stats.transitiveDependencies} transitive)`,
    );
  }
  if (stats.localPackages) {
    lines.push(`Workspaces:   ${stats.localPackages} workspace or local packages (project code, not counted above)`);
  }
  lines.push(
    `Advisories:   ${advisoryCountText(stats)}`,
  );
  lines.push(coverageLine(effective).replace('Coverage: ', 'Coverage:     '));
  if (effective.coverage?.assumedPublic) lines.push(`Assumed:      ${ASSUMED_PUBLIC_NOTE}`);
  const notChecked = notCheckedLine(effective);
  if (notChecked) {
    lines.push(notChecked.replace(NOT_CHECKED_PREFIX, `${NOT_CHECKED_PREFIX} `));
  }
  lines.push(
    `Metadata:     ${stats.deprecatedCount} deprecated, ${stats.installScriptCount} install scripts (checked: ${stats.metadataChecked}, unavailable: ${stats.metadataUnavailable}, skipped: ${stats.metadataSkipped})`,
  );

  // Identify affected packages for metadata notices (deprecated & declared install scripts).
  const deprecatedDeps = effective.dependencies.filter(
    (d) => d.sourceType !== 'local' && Boolean(effective.metadataByKey[d.key]?.deprecated),
  );
  if (deprecatedDeps.length > 0) {
    lines.push('');
    lines.push(`Deprecated packages (${deprecatedDeps.length}, informational):`);
    for (const d of deprecatedDeps.slice(0, MAX_LISTED_METADATA_NOTICES)) {
      const msg = effective.metadataByKey[d.key]?.deprecated ?? '';
      lines.push(`  - ${d.name}@${d.resolvedVersion} (${SCOPE_LABEL[dependencyScope(d)]}): ${msg}`);
    }
    if (deprecatedDeps.length > MAX_LISTED_METADATA_NOTICES) {
      lines.push(`  ... and ${deprecatedDeps.length - MAX_LISTED_METADATA_NOTICES} more (use --format json or markdown for the full list)`);
    }
  }

  const scriptDeps = effective.dependencies.filter((d) => {
    if (d.sourceType === 'local') return false;
    const meta = effective.metadataByKey[d.key];
    if (meta?.status === 'ok') {
      return Object.keys(effectiveInstallScripts(meta.installScripts, d)).length > 0;
    }
    return d.hasInstallScriptInLockfile === true;
  });
  if (scriptDeps.length > 0) {
    lines.push('');
    lines.push(`Declared install scripts (${scriptDeps.length}, informational):`);
    for (const d of scriptDeps.slice(0, MAX_LISTED_METADATA_NOTICES)) {
      const meta = effective.metadataByKey[d.key];
      const scripts = meta?.status === 'ok' ? effectiveInstallScripts(meta.installScripts, d) : {};
      const entries = Object.entries(scripts).map(([k, val]) => `${k}: ${val}`);
      const detail = entries.length > 0 ? entries.join('; ') : 'hasInstallScript declared in lockfile';
      lines.push(`  - ${d.name}@${d.resolvedVersion} (${SCOPE_LABEL[dependencyScope(d)]}): ${detail}`);
    }
    if (scriptDeps.length > MAX_LISTED_METADATA_NOTICES) {
      lines.push(`  ... and ${scriptDeps.length - MAX_LISTED_METADATA_NOTICES} more (use --format json or markdown for the full list)`);
    }
  }

  const lockfileIssues = effective.lockfileIssues ?? [];
  if (lockfileIssues.length > 0) {
    lines.push('');
    lines.push(`Lockfile source findings (${lockfileIssues.length}):`);
    for (const issue of lockfileIssues) {
      lines.push(`  - [${issue.kind}] ${issue.message}`);
    }
  }

  const otherWarnings = effective.warnings.filter(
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

  const visibleVulns = effective.vulnerabilities;

  lines.push('');
  if (effective.vulnerabilityQueryStatus === 'skipped') {
    lines.push('Vulnerabilities: skipped (local-only mode).');
  } else if (effective.vulnerabilityQueryStatus === 'unavailable') {
    lines.push('Vulnerabilities: UNAVAILABLE (OSV API failed; not a clean result).');
  } else if (visibleVulns.length === 0) {
    const checkedNote = effective.coverage
      ? ` (${effective.coverage.checked} checked${effective.coverage.notChecked ? `, ${effective.coverage.notChecked} not checked` : ''})`
      : '';
    lines.push(
      prodOnly
        ? `No known vulnerabilities found in checked production dependencies${checkedNote}.`
        : `No known vulnerabilities found for checked public registry packages${checkedNote}.`,
    );
    lines.push('Note: An absence of findings does not prove software is safe.');
  } else {
    const rows = visibleVulns.map((v) => {
      const dep = depByKey.get(v.packageKey);
      return {
        sev: v.severity.toUpperCase(),
        scope: dep ? SCOPE_LABEL[dependencyScope(dep)] : '?',
        id: v.id,
        pkg: `${v.packageName}@${v.packageVersion}`,
        fixed: v.fixedVersions[0] ?? '-',
        path: formatIntroPath(dep),
      };
    });
    const sevW = Math.max(10, ...rows.map((r) => r.sev.length));
    const scopeW = Math.max(6, ...rows.map((r) => r.scope.length));
    const idW = Math.max(21, ...rows.map((r) => r.id.length));
    const pkgW = Math.max(28, ...rows.map((r) => r.pkg.length));
    const fixedW = Math.max(12, ...rows.map((r) => r.fixed.length));

    lines.push(
      `Known Vulnerabilities (${visibleVulns.length}${prodOnly ? ', production and optional (installed by npm ci --omit=dev)' : ''}):`,
    );
    const header = `${padCell('SEVERITY', sevW)} ${padCell('SCOPE', scopeW)} ${padCell('ADVISORY', idW)} ${padCell('PACKAGE', pkgW)} ${padCell('FIXED', fixedW)} PATH`;
    lines.push(header);
    lines.push('-'.repeat(Math.max(98, header.length)));
    for (const r of rows) {
      lines.push(
        `${padCell(r.sev, sevW)} ${padCell(r.scope, scopeW)} ${padCell(r.id, idW)} ${padCell(r.pkg, pkgW)} ${padCell(r.fixed, fixedW)} ${r.path}`,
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
