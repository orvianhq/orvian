import { describe, expect, it } from 'vitest';
import { RequestCache } from '../src/cache';
import { compareSnapshots } from '../src/diffEngine';
import { exportSnapshotToMarkdown, exportSnapshotToSarif } from '../src/exporter';
import { formatScanTable } from '../src/formatters';
import { parseLockfile } from '../src/lockfileParser';
import { runLockfileScan } from '../src/scanner';
import { extractInstallScripts } from '../src/security';
import { computeScanStats } from '../src/stats';
import type { DependencyRecord, PackageMetadata, ScanSnapshot } from '../src/types';

const tgz = (name: string, version: string) =>
  `https://registry.npmjs.org/${name}/-/${name.split('/').pop()}-${version}.tgz`;

describe('Bug 1: prepare-only scripts on registry tarballs vs git/local sources', () => {
  it('excludes prepare on registry tarballs while keeping prepare for git and local directory sources', () => {
    const extract = extractInstallScripts as (
      rawScripts: unknown,
      sourceType?: DependencyRecord['sourceType'],
      resolvedUrl?: string,
    ) => Partial<Record<string, string>>;

    expect(extract({ prepare: 'husky install', build: 'tsc' }, 'registry')).toEqual({});
    expect(
      extract({ prepare: 'husky install', postinstall: 'node setup.js' }, 'registry'),
    ).toEqual({ postinstall: 'node setup.js' });
    expect(extract({ prepare: 'npm run build' }, 'private-registry')).toEqual({});
    expect(extract({ prepare: 'npm run build' }, 'git')).toEqual({ prepare: 'npm run build' });
    expect(extract({ prepare: 'npm run build' }, 'local')).toEqual({ prepare: 'npm run build' });
    expect(extract({ prepare: 'npm run build' }, 'file', 'file:../local-pkg')).toEqual({
      prepare: 'npm run build',
    });
    expect(extract({ prepare: 'npm run build' }, 'file', 'file:../archive.tgz')).toEqual({});
  });

  it('does not report prepare-only registry tarballs in scan stats, markdown exports, or diffs', async () => {
    const lock = JSON.stringify({
      name: 'prepare-fixture',
      version: '1.0.0',
      lockfileVersion: 3,
      packages: {
        '': {
          name: 'prepare-fixture',
          version: '1.0.0',
          dependencies: {
            'prepare-only': '^1.0.0',
            'real-install': '^1.0.0',
          },
        },
        'node_modules/prepare-only': {
          version: '1.0.0',
          resolved: tgz('prepare-only', '1.0.0'),
          integrity: 'sha512-prep',
        },
        'node_modules/real-install': {
          version: '1.0.0',
          resolved: tgz('real-install', '1.0.0'),
          integrity: 'sha512-real',
        },
      },
    });

    const mockFetch = (prepareScript: string): typeof fetch =>
      (async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url === 'https://api.osv.dev/v1/querybatch') {
          const body = JSON.parse(String(init?.body)) as { queries: unknown[] };
          return new Response(JSON.stringify({ results: body.queries.map(() => ({})) }), {
            status: 200,
          });
        }
        if (url.includes('/prepare-only/')) {
          return new Response(
            JSON.stringify({
              name: 'prepare-only',
              version: '1.0.0',
              scripts: { prepare: prepareScript },
              maintainers: [{ name: 'alice' }],
              dist: {},
            }),
            { status: 200 },
          );
        }
        return new Response(
          JSON.stringify({
            name: 'real-install',
            version: '1.0.0',
            scripts: { prepare: 'husky', postinstall: 'node install.js' },
            maintainers: [{ name: 'bob' }],
            dist: {},
          }),
          { status: 200 },
        );
      }) as typeof fetch;

    const first = await runLockfileScan(lock, 'package-lock.json', {
      cache: new RequestCache({ persistence: null }),
      fetchImpl: mockFetch('husky install'),
    });

    expect(first.metadataByKey['prepare-only@1.0.0']?.installScripts).toEqual({});
    expect(first.metadataByKey['real-install@1.0.0']?.installScripts).toEqual({
      postinstall: 'node install.js',
    });
    expect(first.stats.installScriptCount).toBe(1);

    const md = exportSnapshotToMarkdown(first);
    expect(md).not.toContain('`prepare-only@1.0.0`');
    expect(md).toContain('`real-install@1.0.0`');
    expect(md).not.toContain('husky');

    // A registry package changing only its `prepare` script must not emit install_script_changed.
    const second = await runLockfileScan(lock, 'package-lock.json', {
      cache: new RequestCache({ persistence: null }),
      fetchImpl: mockFetch('npm run build'),
    });
    const diff = compareSnapshots(first, second);
    expect(diff.metadataChanges.filter((c) => c.kind === 'install_script_changed')).toEqual([]);
  });

  it('keeps prepare scripts for git dependencies in stats and exports, but ignores legacy prepare on registry snapshots', () => {
    const deps: DependencyRecord[] = [
      {
        key: 'git-dep@1.0.0',
        name: 'git-dep',
        resolvedVersion: '1.0.0',
        direct: true,
        dev: false,
        optional: false,
        peer: false,
        bundled: false,
        extraneous: false,
        aliasNames: [],
        sourceType: 'git',
        resolvedUrl: 'git+https://github.com/org/git-dep.git',
        paths: ['node_modules/git-dep'],
        introducedBy: [['git-dep@1.0.0']],
        dependsOnKeys: [],
        versionCountForPackage: 1,
      },
      {
        key: 'reg-dep@1.0.0',
        name: 'reg-dep',
        resolvedVersion: '1.0.0',
        direct: true,
        dev: false,
        optional: false,
        peer: false,
        bundled: false,
        extraneous: false,
        aliasNames: [],
        sourceType: 'registry',
        resolvedUrl: tgz('reg-dep', '1.0.0'),
        paths: ['node_modules/reg-dep'],
        introducedBy: [['reg-dep@1.0.0']],
        dependsOnKeys: [],
        versionCountForPackage: 1,
      },
    ];
    const metadataByKey: Record<string, PackageMetadata> = {
      'git-dep@1.0.0': {
        key: 'git-dep@1.0.0',
        name: 'git-dep',
        version: '1.0.0',
        status: 'ok',
        maintainers: [],
        installScripts: { prepare: 'npm run compile' },
        observedAt: '2026-12-30T00:00:00.000Z',
        source: 'git',
      },
      'reg-dep@1.0.0': {
        key: 'reg-dep@1.0.0',
        name: 'reg-dep',
        version: '1.0.0',
        status: 'ok',
        maintainers: [],
        installScripts: { prepare: 'husky' },
        observedAt: '2026-12-30T00:00:00.000Z',
        source: 'npm registry',
      },
    };

    const stats = computeScanStats(deps, metadataByKey, [], 0);
    expect(stats.installScriptCount).toBe(1);

    const snapshot: ScanSnapshot = {
      id: 'snap-1',
      projectName: 'mixed',
      lockfileVersion: 3,
      fileName: 'package-lock.json',
      createdAt: '2026-12-30T00:00:00.000Z',
      status: 'complete',
      dependencies: deps,
      dependencyEdges: [],
      metadataByKey,
      vulnerabilities: [],
      vulnerabilityQueryStatus: 'ok',
      withdrawnAdvisoriesFiltered: 0,
      warnings: [],
      stats,
    };
    const md = exportSnapshotToMarkdown(snapshot);
    expect(md).toContain('`git-dep@1.0.0`');
    expect(md).toContain('prepare: npm run compile');
    expect(md).not.toContain('`reg-dep@1.0.0`');
  });
});

describe('Bug 2: production dependency paths follow production edges, not shorter dev paths', () => {
  const npmProdVsShorterDevLock = JSON.stringify({
    name: 'path-fixture',
    version: '1.0.0',
    lockfileVersion: 3,
    packages: {
      '': {
        name: 'path-fixture',
        version: '1.0.0',
        dependencies: {
          'prod-a': '^1.0.0',
        },
        devDependencies: {
          'dev-short': '^1.0.0',
        },
      },
      'node_modules/prod-a': {
        version: '1.0.0',
        resolved: tgz('prod-a', '1.0.0'),
        integrity: 'sha512-a',
        dependencies: { 'prod-b': '^1.0.0' },
      },
      'node_modules/prod-b': {
        version: '1.0.0',
        resolved: tgz('prod-b', '1.0.0'),
        integrity: 'sha512-b',
        dependencies: { 'prod-c': '^1.0.0' },
      },
      'node_modules/prod-c': {
        version: '1.0.0',
        resolved: tgz('prod-c', '1.0.0'),
        integrity: 'sha512-c',
        dependencies: { 'shared-vuln': '^1.0.0' },
      },
      'node_modules/dev-short': {
        version: '1.0.0',
        resolved: tgz('dev-short', '1.0.0'),
        integrity: 'sha512-dev',
        dev: true,
        dependencies: { 'shared-vuln': '^1.0.0' },
      },
      'node_modules/shared-vuln': {
        version: '1.0.0',
        resolved: tgz('shared-vuln', '1.0.0'),
        integrity: 'sha512-vuln',
      },
    },
  });

  it('uses the production path in npm lockfiles even when a shorter dev path exists', async () => {
    const parsed = parseLockfile(npmProdVsShorterDevLock, 'package-lock.json');
    const shared = parsed.dependencies.find((d) => d.name === 'shared-vuln')!;
    expect(shared.dev).toBe(false);
    expect(shared.introducedBy).toEqual([
      ['prod-a@1.0.0', 'prod-b@1.0.0', 'prod-c@1.0.0', 'shared-vuln@1.0.0'],
    ]);

    const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url === 'https://api.osv.dev/v1/querybatch') {
        const body = JSON.parse(String(init?.body)) as {
          queries: Array<{ package: { name: string } }>;
        };
        return new Response(
          JSON.stringify({
            results: body.queries.map((q) =>
              q.package.name === 'shared-vuln' ? { vulns: [{ id: 'GHSA-prod-path-0001' }] } : {},
            ),
          }),
          { status: 200 },
        );
      }
      if (url.includes('/v1/vulns/')) {
        return new Response(
          JSON.stringify({
            id: 'GHSA-prod-path-0001',
            summary: 'Shared vuln',
            database_specific: { severity: 'HIGH' },
            affected: [],
          }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({ maintainers: [], dist: {} }), { status: 200 });
    }) as typeof fetch;

    const scan = await runLockfileScan(npmProdVsShorterDevLock, 'package-lock.json', {
      cache: new RequestCache({ persistence: null }),
      fetchImpl,
    });
    const expectedChain = 'prod-a@1.0.0 -> prod-b@1.0.0 -> prod-c@1.0.0 -> shared-vuln@1.0.0';
    expect(formatScanTable(scan, true)).toContain(expectedChain);
    expect(formatScanTable(scan, true)).not.toContain('dev-short@1.0.0');
    const md = exportSnapshotToMarkdown(scan);
    expect(md).toContain(expectedChain.replaceAll('>', '&gt;'));
    expect(md).not.toContain('dev-short@1.0.0');
    const sarif = JSON.parse(exportSnapshotToSarif(scan));
    expect(sarif.runs[0].results[0].properties.dependencyPath).toBe(expectedChain);
  });

  it('uses the production path when a package is direct in devDependencies and transitive in production', () => {
    const lock = JSON.stringify({
      name: 'direct-dev-transitive-prod',
      version: '1.0.0',
      lockfileVersion: 3,
      packages: {
        '': {
          name: 'direct-dev-transitive-prod',
          version: '1.0.0',
          dependencies: { 'prod-a': '^1.0.0' },
          devDependencies: { 'shared-vuln': '^1.0.0' },
        },
        'node_modules/prod-a': {
          version: '1.0.0',
          resolved: tgz('prod-a', '1.0.0'),
          integrity: 'sha512-a',
          dependencies: { 'prod-b': '^1.0.0' },
        },
        'node_modules/prod-b': {
          version: '1.0.0',
          resolved: tgz('prod-b', '1.0.0'),
          integrity: 'sha512-b',
          dependencies: { 'shared-vuln': '^1.0.0' },
        },
        'node_modules/shared-vuln': {
          version: '1.0.0',
          resolved: tgz('shared-vuln', '1.0.0'),
          integrity: 'sha512-vuln',
        },
      },
    });
    const parsed = parseLockfile(lock, 'package-lock.json');
    const shared = parsed.dependencies.find((d) => d.name === 'shared-vuln')!;
    expect(shared.dev).toBe(false);
    expect(shared.introducedBy).toEqual([
      ['prod-a@1.0.0', 'prod-b@1.0.0', 'shared-vuln@1.0.0'],
    ]);
  });

  it('prefers pure-production edges over shorter optionalDependencies edges for production packages', () => {
    const lock = JSON.stringify({
      name: 'prod-vs-opt-edge',
      version: '1.0.0',
      lockfileVersion: 3,
      packages: {
        '': {
          name: 'prod-vs-opt-edge',
          version: '1.0.0',
          dependencies: { 'prod-root': '^1.0.0' },
        },
        'node_modules/prod-root': {
          version: '1.0.0',
          resolved: tgz('prod-root', '1.0.0'),
          integrity: 'sha512-r',
          dependencies: { 'prod-mid': '^1.0.0' },
          optionalDependencies: { 'shared-vuln': '^1.0.0' },
        },
        'node_modules/prod-mid': {
          version: '1.0.0',
          resolved: tgz('prod-mid', '1.0.0'),
          integrity: 'sha512-m',
          dependencies: { 'shared-vuln': '^1.0.0' },
        },
        'node_modules/shared-vuln': {
          version: '1.0.0',
          resolved: tgz('shared-vuln', '1.0.0'),
          integrity: 'sha512-v',
        },
      },
    });
    const parsed = parseLockfile(lock, 'package-lock.json');
    const shared = parsed.dependencies.find((d) => d.name === 'shared-vuln')!;
    expect(shared.introducedBy).toEqual([
      ['prod-root@1.0.0', 'prod-mid@1.0.0', 'shared-vuln@1.0.0'],
    ]);
  });

  it('uses the production path in pnpm v9 lockfiles even when a shorter dev path exists', () => {
    const pnpmLock = [
      "lockfileVersion: '9.0'",
      'importers:',
      '  .:',
      '    dependencies:',
      '      prod-a:',
      '        specifier: ^1.0.0',
      '        version: 1.0.0',
      '    devDependencies:',
      '      dev-short:',
      '        specifier: ^1.0.0',
      '        version: 1.0.0',
      'packages:',
      '  prod-a@1.0.0:',
      '    resolution: {integrity: sha512-a}',
      '  prod-b@1.0.0:',
      '    resolution: {integrity: sha512-b}',
      '  dev-short@1.0.0:',
      '    resolution: {integrity: sha512-d}',
      '  shared-vuln@1.0.0:',
      '    resolution: {integrity: sha512-v}',
      'snapshots:',
      '  prod-a@1.0.0:',
      '    dependencies:',
      '      prod-b: 1.0.0',
      '  prod-b@1.0.0:',
      '    dependencies:',
      '      shared-vuln: 1.0.0',
      '  dev-short@1.0.0:',
      '    dependencies:',
      '      shared-vuln: 1.0.0',
      '  shared-vuln@1.0.0: {}',
    ].join('\n');

    const parsed = parseLockfile(pnpmLock, 'pnpm-lock.yaml');
    const shared = parsed.dependencies.find((d) => d.name === 'shared-vuln')!;
    expect(shared.dev).toBe(false);
    expect(shared.introducedBy).toEqual([
      ['prod-a@1.0.0', 'prod-b@1.0.0', 'shared-vuln@1.0.0'],
    ]);
  });
});
