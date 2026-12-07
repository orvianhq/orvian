import { describe, expect, it } from 'vitest';
import { compareSnapshots } from '../src/diffEngine';
import {
  exportSnapshotToJson,
  exportSnapshotToMarkdown,
  exportSnapshotToSarif,
} from '../src/exporter';
import { computeScanStats } from '../src/stats';
import type { DependencyRecord, PackageMetadata, ScanSnapshot, VulnerabilityFinding } from '../src/types';

function makeDep(name: string, version: string, direct = true, dev = false): DependencyRecord {
  return {
    key: `${name}@${version}`,
    name,
    resolvedVersion: version,
    direct,
    dev,
    optional: false,
    peer: false,
    bundled: false,
    extraneous: false,
    aliasNames: [],
    sourceType: 'registry',
    paths: [`node_modules/${name}`],
    introducedBy: direct ? [[`${name}@${version}`]] : [['alpha@1.0.0', `${name}@${version}`]],
    dependsOnKeys: [],
    versionCountForPackage: 1,
  };
}

function makeSnapshot(params: {
  id: string;
  createdAt: string;
  dependencies: DependencyRecord[];
  metadataByKey: Record<string, PackageMetadata>;
  vulnerabilities?: VulnerabilityFinding[];
  vulnerabilityQueryStatus?: ScanSnapshot['vulnerabilityQueryStatus'];
}): ScanSnapshot {
  const vulns = params.vulnerabilities ?? [];
  return {
    id: params.id,
    projectName: 'acme-api',
    lockfileVersion: 3,
    fileName: 'package-lock.json',
    createdAt: params.createdAt,
    completedAt: params.createdAt,
    status: 'complete',
    dependencies: params.dependencies,
    dependencyEdges: [],
    metadataByKey: params.metadataByKey,
    vulnerabilities: vulns,
    vulnerabilityQueryStatus: params.vulnerabilityQueryStatus ?? 'ok',
    withdrawnAdvisoriesFiltered: 0,
    warnings: [],
    stats: computeScanStats(params.dependencies, params.metadataByKey, vulns, 0),
  };
}

describe('diffEngine and exporter', () => {
  it('deterministically detects added, removed, version, advisory, deprecation, maintainer and install script changes and exports JSON, Markdown and SARIF', () => {
    const depA1 = makeDep('alpha', '1.0.0');
    const depB1 = makeDep('beta', '2.0.0');
    const depC1 = makeDep('gamma', '3.0.0', false, true);

    const prev = makeSnapshot({
      id: 'scan-1',
      createdAt: '2026-01-01T10:00:00.000Z',
      dependencies: [depA1, depB1, depC1],
      metadataByKey: {
        [depA1.key]: {
          key: depA1.key,
          name: 'alpha',
          version: '1.0.0',
          status: 'ok',
          maintainers: ['alice'],
          installScripts: {},
          observedAt: '2026-01-01T10:00:00.000Z',
          source: 'npm registry',
        },
        [depB1.key]: {
          key: depB1.key,
          name: 'beta',
          version: '2.0.0',
          status: 'ok',
          maintainers: ['bob'],
          installScripts: {},
          observedAt: '2026-01-01T10:00:00.000Z',
          source: 'npm registry',
        },
        [depC1.key]: {
          key: depC1.key,
          name: 'gamma',
          version: '3.0.0',
          status: 'ok',
          maintainers: ['carol'],
          installScripts: {},
          observedAt: '2026-01-01T10:00:00.000Z',
          source: 'npm registry',
        },
      },
      vulnerabilities: [
        {
          id: 'GHSA-old-vuln',
          aliases: [],
          packageKey: depB1.key,
          packageName: 'beta',
          packageVersion: '2.0.0',
          summary: 'Old issue fixed in 2.1.0',
          details: 'Details',
          severity: 'medium',
          fixedVersions: ['2.1.0'],
          references: [],
          observedAt: '2026-01-01T10:00:00.000Z',
          source: 'OSV',
          evidence: 'Matched beta@2.0.0',
        },
      ],
    });

    const depA2 = makeDep('alpha', '1.0.0');
    const depB2 = makeDep('beta', '2.1.0');
    const depD2 = makeDep('delta', '0.5.0', false, false);

    const curr = makeSnapshot({
      id: 'scan-2',
      createdAt: '2026-01-10T10:00:00.000Z',
      dependencies: [depA2, depB2, depD2],
      metadataByKey: {
        [depA2.key]: {
          key: depA2.key,
          name: 'alpha',
          version: '1.0.0',
          status: 'ok',
          deprecated: 'Unmaintained',
          maintainers: ['alice', 'newmaintainer'],
          installScripts: { postinstall: 'node setup.js' },
          observedAt: '2026-01-10T10:00:00.000Z',
          source: 'npm registry',
        },
        [depB2.key]: {
          key: depB2.key,
          name: 'beta',
          version: '2.1.0',
          status: 'ok',
          maintainers: ['bob'],
          installScripts: {},
          observedAt: '2026-01-10T10:00:00.000Z',
          source: 'npm registry',
        },
        [depD2.key]: {
          key: depD2.key,
          name: 'delta',
          version: '0.5.0',
          status: 'ok',
          maintainers: ['dave'],
          installScripts: {},
          observedAt: '2026-01-10T10:00:00.000Z',
          source: 'npm registry',
        },
      },
      vulnerabilities: [
        {
          id: 'GHSA-new-vuln',
          aliases: ['CVE-2026-0001'],
          packageKey: depA2.key,
          packageName: 'alpha',
          packageVersion: '1.0.0',
          summary: 'Newly published advisory on alpha',
          details: 'Details',
          severity: 'critical',
          cvssScore: 9.8,
          fixedVersions: ['1.0.1'],
          references: [],
          observedAt: '2026-01-10T10:00:00.000Z',
          source: 'OSV',
          evidence: 'Matched alpha@1.0.0',
        },
      ],
    });

    const diff = compareSnapshots(prev, curr);

    expect(diff.summary).toEqual({
      addedDependencies: 1,
      removedDependencies: 1,
      versionChanges: 1,
      newAdvisories: 1,
      resolvedAdvisories: 1,
      advisoriesNoLongerChecked: 0,
      metadataChanges: 3,
      sourceChanges: 0,
    });

    const maintChange = diff.metadataChanges.find((c) => c.kind === 'maintainers_changed');
    expect(maintChange?.classification).toBe('informational');
    expect(maintChange?.explanation).toContain('not proof of compromise');

    const scriptChange = diff.metadataChanges.find((c) => c.kind === 'install_script_changed');
    expect(scriptChange?.classification).toBe('informational');
    expect(scriptChange?.explanation).toContain('not proof of malicious behavior');

    const jsonText = exportSnapshotToJson(curr, diff, '2026-01-10T12:00:00.000Z');
    const parsedJson = JSON.parse(jsonText);
    expect(parsedJson.tool).toBe('Orvian');
    expect(parsedJson.comparison.summary.newAdvisories).toBe(1);
    expect(parsedJson.disclaimer).toContain('does not prove software is safe');
    expect(parsedJson.disclaimer).toContain('does not confirm exploitability');

    const mdText = exportSnapshotToMarkdown(curr, diff, '2026-01-10T12:00:00.000Z');
    expect(mdText).toContain('# Orvian Dependency Report: acme-api');
    expect(mdText).toContain('GHSA-new-vuln');
    expect(mdText).toContain('## Comparison Against Previous Scan');

    const sarifText = exportSnapshotToSarif(curr);
    const sarif = JSON.parse(sarifText);
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0].tool.driver.name).toBe('Orvian');
    expect(sarif.runs[0].results).toHaveLength(1);
    expect(sarif.runs[0].results[0].ruleId).toBe('GHSA-new-vuln');
    expect(sarif.runs[0].results[0].level).toBe('error');
  });

  it('skips metadata diff when one snapshot had unavailable npm metadata', () => {
    const dep = makeDep('alpha', '1.0.0');
    const prev = makeSnapshot({
      id: 's1',
      createdAt: '2026-01-01T00:00:00.000Z',
      dependencies: [dep],
      metadataByKey: {
        [dep.key]: {
          key: dep.key,
          name: 'alpha',
          version: '1.0.0',
          status: 'ok',
          maintainers: ['alice'],
          installScripts: {},
          observedAt: '2026-01-01T00:00:00.000Z',
          source: 'npm registry',
        },
      },
    });
    const curr = makeSnapshot({
      id: 's2',
      createdAt: '2026-01-02T00:00:00.000Z',
      dependencies: [dep],
      metadataByKey: {
        [dep.key]: {
          key: dep.key,
          name: 'alpha',
          version: '1.0.0',
          status: 'unavailable',
          error: 'Timeout',
          maintainers: [],
          installScripts: {},
          observedAt: '2026-01-02T00:00:00.000Z',
          source: 'npm registry',
        },
      },
    });

    const diff = compareSnapshots(prev, curr);
    expect(diff.metadataChanges).toHaveLength(0);
    expect(diff.unavailableMetadataComparisons).toBe(1);
  });
});
