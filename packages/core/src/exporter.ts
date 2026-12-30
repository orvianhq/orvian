import { BRAND } from './brand';
import {
  applyProdOnlyScope,
  ASSUMED_PUBLIC_NOTE,
  coverageLine,
  dependencyCheckStatus,
  describeStatus,
  NOT_CHECKED_PREFIX,
  notCheckedLine,
  type DependencyCheckStatus,
} from './coverage';
import { effectiveInstallScripts, sanitizeText } from './security';
import { dependencyScope } from './stats';
import type { DependencyRecord, ScanSnapshot, SeverityLevel, SnapshotDiff } from './types';

export interface ExportOptions {
  /** Exclude dev dependencies from exported inventory, findings, stats and coverage */
  prodOnly?: boolean;
}

export interface ExportedJsonReport {
  tool: string;
  toolVersion: string;
  exportedAt: string;
  disclaimer: string;
  scan: {
    id: string;
    projectName: string;
    projectVersion?: string;
    fileName: string;
    sourceLabel?: string;
    localOnly?: boolean;
    scopeFilter?: 'prod-only';
    excludedDevDependencies?: number;
    excludedNamespaces?: string[];
    lockfileFormat?: ScanSnapshot['lockfileFormat'];
    lockfileVersion: number | string;
    createdAt: string;
    completedAt?: string;
    status: ScanSnapshot['status'];
    vulnerabilityQueryStatus: ScanSnapshot['vulnerabilityQueryStatus'];
    withdrawnAdvisoriesFiltered: number;
    lockfileIssues: NonNullable<ScanSnapshot['lockfileIssues']>;
    coverage?: ScanSnapshot['coverage'];
    /** Human-readable coverage line, the same as in the table and Markdown output */
    coverageSummary: string;
    assumePublicUnresolved?: boolean;
    assumedPublicKeys?: string[];
    assumedPublicMetadata?: boolean;
    failedOsvKeys?: string[];
    incompleteReasons?: ScanSnapshot['incompleteReasons'];
    allowUncheckedSources?: boolean;
    warnings: string[];
    stats: ScanSnapshot['stats'];
  };
  vulnerabilities: ScanSnapshot['vulnerabilities'];
  dependencies: Array<{
    name: string;
    resolvedVersion: string;
    direct: boolean;
    dev: boolean;
    sourceType: string;
    /** Why no source is recorded, when none is */
    unresolvedKind?: DependencyRecord['unresolvedKind'];
    /** Whether OSV was asked about this package, and on what basis or why not */
    check: DependencyCheckStatus;
    aliasNames: string[];
    paths: string[];
    introducedBy: string[][];
    metadata: ScanSnapshot['metadataByKey'][string] | null;
  }>;
  comparison?: SnapshotDiff;
}

const REPORT_DISCLAIMER =
  'Results reflect OSV advisories and npm registry metadata observed at scan time. Advisory severity reflects the published vulnerability record and does not confirm exploitability in your project. An absence of findings does not prove software is safe. Informational metadata changes are not proof of compromise or malicious behavior.';

export function exportSnapshotToJson(
  snapshot: ScanSnapshot,
  diff?: SnapshotDiff | null,
  exportedAt = new Date().toISOString(),
  options: ExportOptions = {},
): string {
  const scoped = options.prodOnly
    ? applyProdOnlyScope(snapshot)
    : { snapshot, excludedDevCount: 0 };
  const effective = scoped.snapshot;

  const payload: ExportedJsonReport = {
    tool: BRAND.name,
    toolVersion: BRAND.version,
    exportedAt,
    disclaimer: REPORT_DISCLAIMER,
    scan: {
      id: effective.id,
      projectName: effective.projectName,
      projectVersion: effective.projectVersion,
      fileName: effective.fileName,
      sourceLabel: effective.sourceLabel,
      localOnly: effective.localOnly,
      ...(options.prodOnly
        ? { scopeFilter: 'prod-only' as const, excludedDevDependencies: scoped.excludedDevCount }
        : {}),
      excludedNamespaces: effective.excludedNamespaces,
      ...(effective.lockfileFormat ? { lockfileFormat: effective.lockfileFormat } : {}),
      lockfileVersion: effective.lockfileVersion,
      createdAt: effective.createdAt,
      completedAt: effective.completedAt,
      status: effective.status,
      vulnerabilityQueryStatus: effective.vulnerabilityQueryStatus,
      withdrawnAdvisoriesFiltered: effective.withdrawnAdvisoriesFiltered,
      lockfileIssues: effective.lockfileIssues ?? [],
      coverage: effective.coverage,
      coverageSummary: coverageLine(effective),
      assumePublicUnresolved: effective.assumePublicUnresolved,
      ...(effective.assumedPublicKeys?.length ? { assumedPublicKeys: effective.assumedPublicKeys } : {}),
      ...(effective.assumedPublicMetadata !== undefined ? { assumedPublicMetadata: effective.assumedPublicMetadata } : {}),
      ...(effective.failedOsvKeys?.length ? { failedOsvKeys: effective.failedOsvKeys } : {}),
      incompleteReasons: effective.incompleteReasons,
      allowUncheckedSources: effective.allowUncheckedSources,
      warnings: effective.warnings,
      stats: effective.stats,
    },
    vulnerabilities: effective.vulnerabilities,
    dependencies: effective.dependencies.map((dep) => ({
      name: dep.name,
      resolvedVersion: dep.resolvedVersion,
      direct: dep.direct,
      dev: dep.dev,
      sourceType: dep.sourceType,
      ...(dep.unresolvedKind ? { unresolvedKind: dep.unresolvedKind } : {}),
      check: dependencyCheckStatus(dep, effective),
      aliasNames: dep.aliasNames,
      paths: dep.paths,
      introducedBy: dep.introducedBy,
      metadata: effective.metadataByKey[dep.key] ?? null,
    })),
  };

  if (diff) {
    payload.comparison = diff;
  }

  return JSON.stringify(payload, null, 2);
}

/**
 * Untrusted text as inert Markdown: no control characters or line breaks, HTML
 * metacharacters as entities, Markdown syntax backslash-escaped (safe inside table cells).
 */
export function mdText(value: unknown): string {
  return sanitizeText(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/[\\`*_{}[\]()#+!|~]/g, (ch) => `\\${ch}`);
}

const PLAIN_IDENTIFIER_RE = /^[A-Za-z0-9@/._~+:=^ -]*$/;

/** Package names, versions and paths: code formatting when plain, escaped text otherwise. */
export function mdName(value: unknown): string {
  const text = sanitizeText(value);
  return PLAIN_IDENTIFIER_RE.test(text) && text.length > 0 ? `\`${text}\`` : mdText(text);
}

function formatIntroPath(dep: DependencyRecord | undefined): string {
  if (!dep) return 'Unknown';
  const chain = dep.introducedBy?.[0];
  if (chain && chain.length > 1) return chain.join(' -> ');
  if (dep.direct) return 'Direct';
  return chain && chain.length > 0 ? chain.join(' -> ') : 'Transitive';
}

export function exportSnapshotToMarkdown(
  snapshot: ScanSnapshot,
  diff?: SnapshotDiff | null,
  exportedAt = new Date().toISOString(),
  options: ExportOptions = {},
): string {
  const scoped = options.prodOnly
    ? applyProdOnlyScope(snapshot)
    : { snapshot, excludedDevCount: 0 };
  const effective = scoped.snapshot;
  const lines: string[] = [];
  const { stats } = effective;
  const depByKey = new Map(effective.dependencies.map((d) => [d.key, d]));

  lines.push(`# ${BRAND.name} Dependency Report: ${mdText(effective.projectName)}`);
  lines.push('');
  lines.push(`- File: ${mdName(effective.fileName)} (lockfileVersion ${effective.lockfileVersion})`);
  if (effective.sourceLabel) {
    lines.push(`- Origin: ${mdText(effective.sourceLabel)}`);
  }
  if (options.prodOnly) {
    lines.push(
      `- Scope: production and optional (--prod-only; excludes ${scoped.excludedDevCount} dev ${scoped.excludedDevCount === 1 ? 'package' : 'packages'})`,
    );
  }
  if (effective.localOnly) {
    lines.push('- Mode: Local-only inventory (no external API queries performed)');
  }
  lines.push(`- Scanned: ${effective.createdAt}`);
  lines.push(`- Exported: ${exportedAt}`);
  lines.push(
    `- Status: ${describeStatus(effective)}`,
  );
  lines.push(`- ${coverageLine(effective)}`);
  if (effective.coverage?.dimensions) {
    const d = effective.coverage.dimensions;
    lines.push(
      `- Coverage breakdown: Static analysis ${d.staticAnalysis.covered}/${d.staticAnalysis.total}, Advisory lookup ${d.advisoryLookup.covered}/${d.advisoryLookup.total} (${d.advisoryLookup.verifiedPublic + d.advisoryLookup.bundledPublic} verified public, ${d.advisoryLookup.assumedPublic} assumed public, ${d.advisoryLookup.failed} failed, ${d.advisoryLookup.unchecked} unchecked), Registry metadata ${d.registryMetadata.ok}/${d.registryMetadata.total} (${d.registryMetadata.unavailable} unavailable, ${d.registryMetadata.skipped} skipped), Source verification ${d.sourceVerification.covered}/${d.sourceVerification.total}`,
    );
  }
  const notChecked = notCheckedLine(effective);
  if (notChecked) lines.push(`- ${notChecked}`);
  if (effective.coverage?.assumedPublic) lines.push(`- ${ASSUMED_PUBLIC_NOTE}`);
  lines.push(`- OSV query status: ${effective.vulnerabilityQueryStatus}`);
  lines.push('');
  lines.push(`> ${REPORT_DISCLAIMER}`);
  lines.push('');

  const lockfileIssues = effective.lockfileIssues ?? [];
  if (lockfileIssues.length > 0) {
    lines.push('## Lockfile Source Findings');
    lines.push('');
    lines.push(
      'These signals warrant review. Verify the package identity and digest against trusted registry metadata before merging.',
    );
    lines.push('');
    lines.push('| Finding | Lockfile path | Lockfile says | Resolved / registry |');
    lines.push('| --- | --- | --- | --- |');
    for (const issue of lockfileIssues) {
      lines.push(
        `| ${issue.kind} | ${mdName(issue.path)} | ${mdName(issue.claimed)} | ${mdName(issue.actual)} |`,
      );
    }
    lines.push('');
  }

  lines.push('## Summary');
  lines.push('');
  lines.push(
    options.prodOnly
      ? `- Dependencies: ${stats.totalDependencies} in scope (${stats.directDependencies} direct, ${stats.transitiveDependencies} transitive; ${stats.productionDependencies} production, ${stats.optionalDependencies ?? 0} optional; ${scoped.excludedDevCount} development excluded)`
      : `- Dependencies: ${stats.totalDependencies} (${stats.directDependencies} direct, ${stats.transitiveDependencies} transitive; ${stats.productionDependencies} production, ${stats.optionalDependencies ?? 0} optional, ${stats.devDependencies} development)`,
  );
  if (stats.localPackages) {
    lines.push(`- Workspace or local packages (not counted above): ${stats.localPackages}`);
  }
  lines.push(
    `- Known vulnerabilities: ${advisoryCountText(stats)}`,
  );
  lines.push(`- Deprecated packages: ${stats.deprecatedCount}`);
  lines.push(`- Packages with install scripts: ${stats.installScriptCount}`);
  lines.push(
    `- Registry metadata checked: ${stats.metadataChecked} (Unavailable: ${stats.metadataUnavailable}, Skipped: ${stats.metadataSkipped})`,
  );
  lines.push('');

  const mdWarnings = effective.warnings.filter(
    (w) => !w.startsWith(NOT_CHECKED_PREFIX) && w !== ASSUMED_PUBLIC_NOTE,
  );
  if (mdWarnings.length > 0) {
    lines.push('## Warnings');
    lines.push('');
    for (const w of mdWarnings) {
      lines.push(`- ${mdText(w)}`);
    }
    lines.push('');
  }

  lines.push('## Known Vulnerabilities');
  lines.push('');
  if (effective.vulnerabilityQueryStatus === 'skipped') {
    lines.push('Vulnerability queries were skipped (local-only inventory mode).');
  } else if (effective.vulnerabilityQueryStatus === 'unavailable') {
    lines.push('Vulnerability data was unavailable due to an upstream OSV API failure.');
  } else if (effective.vulnerabilities.length === 0) {
    lines.push(
      options.prodOnly
        ? 'No known vulnerabilities found for checked production and optional packages.'
        : 'No known vulnerabilities found for checked public registry packages.',
    );
  } else {
    lines.push(
      '| Severity | Scope | Advisory | Package | Version | Path | Fixed In | Summary |',
    );
    lines.push('| --- | --- | --- | --- | --- | --- | --- | --- |');
    for (const v of effective.vulnerabilities) {
      const dep = depByKey.get(v.packageKey);
      const scope = dep
        ? { production: 'Prod', optional: 'Optional', development: 'Dev' }[dependencyScope(dep)]
        : 'Unknown';
      const fixed = v.fixedVersions.length > 0 ? v.fixedVersions.join(', ') : 'None listed';
      lines.push(
        `| ${v.severity.toUpperCase()} | ${scope} | ${mdText(v.id)} | ${mdName(v.packageName)} | ${mdName(v.packageVersion)} | ${mdText(formatIntroPath(dep))} | ${mdText(fixed)} | ${mdText(v.summary)} |`,
      );
    }
  }
  lines.push('');

  const deprecatedDeps = effective.dependencies.filter(
    (d) => effective.metadataByKey[d.key]?.deprecated,
  );
  if (deprecatedDeps.length > 0) {
    lines.push('## Deprecated Packages');
    lines.push('');
    for (const d of deprecatedDeps) {
      const msg = effective.metadataByKey[d.key]?.deprecated ?? '';
      lines.push(`- ${mdName(`${d.name}@${d.resolvedVersion}`)} (${dependencyScope(d)}): ${mdText(msg)}`);
    }
    lines.push('');
  }

  const scriptDeps = effective.dependencies.filter((d) => {
    const meta = effective.metadataByKey[d.key];
    return meta && Object.keys(effectiveInstallScripts(meta.installScripts, d)).length > 0;
  });
  if (scriptDeps.length > 0) {
    lines.push('## Declared Installation Lifecycle Scripts');
    lines.push('');
    lines.push('Declared install scripts are informational and are not proof of malicious behavior.');
    lines.push('');
    for (const d of scriptDeps) {
      const scripts = effectiveInstallScripts(effective.metadataByKey[d.key]?.installScripts, d);
      const entries = Object.entries(scripts)
        .map(([k, val]) => `${k}: ${mdText(val)}`)
        .join(', ');
      lines.push(`- ${mdName(`${d.name}@${d.resolvedVersion}`)} (${dependencyScope(d)}): ${entries}`);
    }
    lines.push('');
  }

  if (diff) {
    lines.push('## Comparison Against Previous Scan');
    lines.push('');
    lines.push(`- Previous scan: ${diff.previousScanCreatedAt}`);
    lines.push(`- Current scan: ${diff.currentScanCreatedAt}`);
    lines.push(
      `- Added: ${diff.summary.addedDependencies}, Removed: ${diff.summary.removedDependencies}, Version changes: ${diff.summary.versionChanges}, New advisories: ${diff.summary.newAdvisories}, Resolved advisories: ${diff.summary.resolvedAdvisories}, Advisories no longer checked: ${diff.summary.advisoriesNoLongerChecked ?? 0}, Metadata changes: ${diff.summary.metadataChanges}, Source or integrity changes: ${diff.summary.sourceChanges ?? 0}`,
    );
    lines.push('');

    const allChanges = [
      ...diff.advisoryChanges,
      ...(diff.advisoriesNoLongerChecked ?? []),
      ...diff.dependencyChanges,
      ...diff.metadataChanges,
    ];
    const unverified = diff.unverifiedIntegrityUpgrades ?? [];
    const uncompared = diff.unverifiableSourceComparisons ?? [];
    if (allChanges.length === 0 && unverified.length === 0 && uncompared.length === 0) {
      lines.push('No differences detected between the two scans.');
    } else if (allChanges.length > 0) {
      lines.push('| Type | Package | Version | Previous | Current | Source | Explanation |');
      lines.push('| --- | --- | --- | --- | --- | --- | --- |');
      for (const c of allChanges) {
        lines.push(
          `| ${c.kind} | ${mdName(c.packageName)} | ${mdName(c.relevantVersion)} | ${mdText(c.previousValue)} | ${mdText(c.currentValue)} | ${mdText(c.source)} | ${mdText(c.explanation)} |`,
        );
      }
    }
    lines.push('');
    if (unverified.length > 0) {
      lines.push('### Unverified integrity hashes');
      lines.push('');
      lines.push(
        'These packages keep their version, but their integrity now includes a stronger hash algorithm that could not be checked against the npm registry. npm verifies the tarball against the strongest algorithm only, so the new hash alone decides which content is accepted.',
      );
      lines.push('');
      for (const u of unverified) {
        lines.push(
          `- ${mdName(`${u.packageName}@${u.version}`)}: new ${mdText(u.algorithm)} hash not verified (${mdText(u.reason)})`,
        );
      }
      lines.push('');
    }
    if (uncompared.length > 0) {
      lines.push('### Sources that could not be compared');
      lines.push('');
      lines.push(
        'The resolved values of these packages are shown only as [redacted] because they may hold a credential. A value read from a snapshot file keeps nothing that could be compared, so a change cannot be ruled out.',
      );
      lines.push('');
      for (const name of uncompared) lines.push(`- ${mdName(name)}`);
      lines.push('');
    }
  }

  return lines.join('\n');
}

/** e.g. "58 advisories, matched 60 times across package versions (critical: 1, ...)" */
export function advisoryCountText(stats: ScanSnapshot['stats']): string {
  const unique = stats.uniqueAdvisories ?? stats.totalVulnerabilities;
  const counts = stats.uniqueAdvisorySeverityCounts ?? stats.severityCounts;
  const matches =
    unique !== stats.totalVulnerabilities
      ? `, matched ${stats.totalVulnerabilities} times across package versions`
      : '';
  return `${unique} ${unique === 1 ? 'advisory' : 'advisories'}${matches} (critical: ${counts.critical}, high: ${counts.high}, medium: ${counts.medium}, low: ${counts.low})`;
}

function sarifLevel(severity: SeverityLevel): 'error' | 'warning' | 'note' {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

/**
 * Exports vulnerability findings in SARIF 2.1.0 format for CI and code scanning workflows.
 */
export function exportSnapshotToSarif(
  snapshot: ScanSnapshot,
  options: ExportOptions = {},
): string {
  const effective = options.prodOnly ? applyProdOnlyScope(snapshot).snapshot : snapshot;
  const depByKey = new Map(effective.dependencies.map((d) => [d.key, d]));
  const rulesById = new Map<string, Record<string, unknown>>();
  const results: Array<Record<string, unknown>> = [];

  for (const vuln of effective.vulnerabilities) {
    if (!rulesById.has(vuln.id)) {
      rulesById.set(vuln.id, {
        id: vuln.id,
        name: vuln.id,
        shortDescription: { text: vuln.summary },
        fullDescription: { text: vuln.details },
        helpUri: vuln.references[0]?.url ?? `https://osv.dev/vulnerability/${encodeURIComponent(vuln.id)}`,
        properties: {
          tags: ['security', 'dependency', 'osv'],
          'security-severity':
            vuln.cvssScore !== undefined ? vuln.cvssScore.toFixed(1) : undefined,
        },
      });
    }

    const dep = depByKey.get(vuln.packageKey);
    const pathNote = formatIntroPath(dep);
    const scopeNote = dep ? dependencyScope(dep) : 'unknown';
    const fixedNote =
      vuln.fixedVersions.length > 0
        ? ` Fixed in: ${vuln.fixedVersions.join(', ')}.`
        : ' No fixed version listed in OSV.';

    results.push({
      ruleId: vuln.id,
      level: sarifLevel(vuln.severity),
      message: {
        text: `${vuln.packageName}@${vuln.packageVersion} (${scopeNote}, path: ${pathNote}): ${vuln.summary}.${fixedNote} Advisory severity (${vuln.severity.toUpperCase()}) does not confirm exploitability in this project.`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: effective.fileName,
            },
          },
        },
      ],
      properties: {
        packageName: vuln.packageName,
        packageVersion: vuln.packageVersion,
        dependencyScope: scopeNote,
        dependencyPath: pathNote,
        aliases: vuln.aliases,
        observedAt: vuln.observedAt,
      },
    });
  }

  for (const issue of effective.lockfileIssues ?? []) {
    const ruleId = `orvian/${issue.kind}`;
    if (!rulesById.has(ruleId)) {
      rulesById.set(ruleId, {
        id: ruleId,
        name: issue.kind,
        shortDescription: { text: 'Review package identity and integrity against trusted registry metadata' },
        properties: { tags: ['security', 'dependency', 'lockfile'] },
      });
    }
    results.push({
      ruleId,
      level: 'error',
      message: { text: issue.message },
      locations: [{ physicalLocation: { artifactLocation: { uri: effective.fileName } } }],
      properties: { packageKey: issue.packageKey, lockfilePath: issue.path, claimed: issue.claimed, actual: issue.actual },
    });
  }

  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: BRAND.name,
            version: BRAND.version,
            rules: Array.from(rulesById.values()),
          },
        },
        results,
        // Which packages were looked up: an empty result list is only as complete as this.
        invocations: [
          {
            executionSuccessful: true,
            toolExecutionNotifications: [
              { level: 'note', message: { text: coverageLine(effective) } },
              ...(notCheckedLine(effective)
                ? [{ level: 'warning', message: { text: notCheckedLine(effective)! } }]
                : []),
              ...(effective.coverage?.assumedPublic
                ? [{ level: 'warning', message: { text: ASSUMED_PUBLIC_NOTE } }]
                : []),
            ],
          },
        ],
        properties: {
          coverage: effective.coverage ?? null,
          assumePublicUnresolved: effective.assumePublicUnresolved === true,
          ...(options.prodOnly ? { prodOnly: true } : {}),
        },
      },
    ],
  };

  // SARIF viewers display these strings; neutralise control sequences from untrusted data.
  return JSON.stringify(sarif, (_key, value: unknown) =>
    typeof value === 'string' ? sanitizeText(value) : value, 2);
}

export interface MultiLockfileReportItem {
  /** Workspace-relative POSIX path of the lockfile, e.g. `apps/web/pnpm-lock.yaml` */
  path: string;
  snapshot: ScanSnapshot;
  diff?: SnapshotDiff | null;
}

export interface ExportedMultiJsonReport {
  kind: 'orvian-multi-scan';
  tool: string;
  toolVersion: string;
  exportedAt: string;
  disclaimer: string;
  scopeFilter?: 'prod-only';
  summary: {
    lockfileCount: number;
    totalDependencies: number;
    totalVulnerabilities: number;
    newAdvisories: number;
    sourceChanges: number;
    lockfileIssues: number;
    status: 'complete' | 'partial';
  };
  lockfiles: Array<{ path: string } & ExportedJsonReport>;
}

export function exportMultiLockfileToJson(
  items: readonly MultiLockfileReportItem[],
  exportedAt = new Date().toISOString(),
  options: ExportOptions = {},
): string {
  const lockfiles = items.map((item) => ({
    path: item.path,
    ...(JSON.parse(exportSnapshotToJson(item.snapshot, item.diff, exportedAt, options)) as ExportedJsonReport),
  }));

  const payload: ExportedMultiJsonReport = {
    kind: 'orvian-multi-scan',
    tool: BRAND.name,
    toolVersion: BRAND.version,
    exportedAt,
    disclaimer: REPORT_DISCLAIMER,
    ...(options.prodOnly ? { scopeFilter: 'prod-only' as const } : {}),
    summary: {
      lockfileCount: items.length,
      totalDependencies: lockfiles.reduce((sum, l) => sum + l.scan.stats.totalDependencies, 0),
      totalVulnerabilities: lockfiles.reduce((sum, l) => sum + l.scan.stats.totalVulnerabilities, 0),
      newAdvisories: items.reduce((sum, i) => sum + (i.diff?.summary.newAdvisories ?? 0), 0),
      sourceChanges: items.reduce((sum, i) => sum + (i.diff?.summary.sourceChanges ?? 0), 0),
      lockfileIssues: items.reduce((sum, i) => sum + (i.snapshot.lockfileIssues?.length ?? 0), 0),
      status: items.some((i) => i.snapshot.status === 'partial') ? 'partial' : 'complete',
    },
    lockfiles,
  };

  return JSON.stringify(payload, null, 2);
}

export function exportMultiLockfileToMarkdown(
  items: readonly MultiLockfileReportItem[],
  options: ExportOptions = {},
): string {
  const scopedItems = options.prodOnly
    ? items.map((i) => ({ ...i, snapshot: applyProdOnlyScope(i.snapshot).snapshot }))
    : items;
  const lines: string[] = [];
  const totalDeps = scopedItems.reduce((sum, i) => sum + i.snapshot.stats.totalDependencies, 0);
  const totalVulns = scopedItems.reduce((sum, i) => sum + i.snapshot.stats.totalVulnerabilities, 0);
  const totalNew = scopedItems.reduce((sum, i) => sum + (i.diff?.summary.newAdvisories ?? 0), 0);
  const totalSourceChanges = scopedItems.reduce((sum, i) => sum + (i.diff?.summary.sourceChanges ?? 0), 0);
  const hasDiff = scopedItems.some((i) => Boolean(i.diff));

  lines.push(`# ${BRAND.name} Dependency Report (${scopedItems.length} lockfiles)`);
  lines.push('');
  lines.push(
    `- Lockfiles reviewed: **${scopedItems.length}** | Total dependencies: **${totalDeps}**${
      options.prodOnly ? ' (production and optional, `--prod-only`)' : ''
    } | Total OSV advisories: **${totalVulns}**${
      hasDiff ? ` | New advisories: **${totalNew}** | Source/integrity changes: **${totalSourceChanges}**` : ''
    }`,
  );
  lines.push('');
  lines.push(
    hasDiff
      ? '| Lockfile | Format | Dependencies | Advisories | New Advisories | Source/Integrity Changes | Status |'
      : '| Lockfile | Format | Dependencies | Advisories | Lockfile Findings | Status |',
  );
  lines.push(
    hasDiff
      ? '| --- | --- | ---: | ---: | ---: | ---: | --- |'
      : '| --- | --- | ---: | ---: | ---: | --- |',
  );

  for (const item of scopedItems) {
    const safePath = sanitizeText(item.path).replace(/\|/g, '\\|');
    const format = item.snapshot.lockfileFormat ?? 'npm';
    const deps = item.snapshot.stats.totalDependencies;
    const vulns = item.snapshot.stats.totalVulnerabilities;
    const status = describeStatus(item.snapshot);
    if (hasDiff) {
      const newAdv = item.diff?.summary.newAdvisories ?? 0;
      const srcChg = item.diff?.summary.sourceChanges ?? 0;
      lines.push(`| \`${safePath}\` | ${format} | ${deps} | ${vulns} | ${newAdv} | ${srcChg} | ${status} |`);
    } else {
      const issues = item.snapshot.lockfileIssues?.length ?? 0;
      lines.push(`| \`${safePath}\` | ${format} | ${deps} | ${vulns} | ${issues} | ${status} |`);
    }
  }

  for (const item of items) {
    const safePath = sanitizeText(item.path);
    lines.push('');
    lines.push('---');
    lines.push('');
    lines.push(`## \`${safePath}\``);
    lines.push('');
    // Demote top-level headings inside each per-lockfile section so the document hierarchy stays clean.
    const body = exportSnapshotToMarkdown(item.snapshot, item.diff, undefined, options)
      .split('\n')
      .map((line) => (line.startsWith('#') ? `##${line}` : line))
      .join('\n');
    lines.push(body);
  }

  return lines.join('\n');
}

export function exportMultiLockfileToSarif(
  items: readonly MultiLockfileReportItem[],
  options: ExportOptions = {},
): string {
  const runs = items.map((item) => {
    const single = JSON.parse(exportSnapshotToSarif(item.snapshot, options)) as {
      runs: Array<Record<string, unknown>>;
    };
    const run = single.runs[0]!;
    return {
      ...run,
      automationDetails: { id: sanitizeText(item.path) },
      properties: {
        ...(run.properties as Record<string, unknown>),
        lockfilePath: sanitizeText(item.path),
      },
    };
  });

  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs,
  };

  return JSON.stringify(sarif, (_key, value: unknown) =>
    typeof value === 'string' ? sanitizeText(value) : value, 2);
}
