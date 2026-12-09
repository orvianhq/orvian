import { describe, expect, it } from 'vitest';
import {
  exportMultiLockfileToJson,
  exportMultiLockfileToMarkdown,
  exportMultiLockfileToSarif,
} from '../src/exporter';
import {
  filterAndSortLockfilePaths,
  isSupportedLockfileName,
  shouldSkipDiscoveryDir,
} from '../src/lockfileParser';
import { runLockfileScan } from '../src/scanner';

const NPM_LOCK = JSON.stringify({
  name: 'web-app',
  version: '1.0.0',
  lockfileVersion: 3,
  packages: {
    '': { name: 'web-app', dependencies: { chalk: '5.3.0' } },
    'node_modules/chalk': {
      version: '5.3.0',
      resolved: 'https://registry.npmjs.org/chalk/-/chalk-5.3.0.tgz',
      integrity: `sha512-${'A'.repeat(86)}==`,
    },
  },
});

const PNPM_LOCK = `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      lodash:
        specifier: ^4.17.21
        version: 4.17.21
packages:
  lodash@4.17.21:
    resolution: {integrity: sha512-${'B'.repeat(86)}==}
snapshots:
  lodash@4.17.21: {}
`;

describe('multi-lockfile discovery helpers', () => {
  it('recognizes supported lockfile basenames and skipped discovery directories', () => {
    expect(isSupportedLockfileName('package-lock.json')).toBe(true);
    expect(isSupportedLockfileName('pnpm-lock.yaml')).toBe(true);
    expect(isSupportedLockfileName('yarn.lock')).toBe(true);
    expect(isSupportedLockfileName('package.json')).toBe(false);
    expect(isSupportedLockfileName('bun.lock')).toBe(false);

    expect(shouldSkipDiscoveryDir('node_modules')).toBe(true);
    expect(shouldSkipDiscoveryDir('.git')).toBe(true);
    expect(shouldSkipDiscoveryDir('dist')).toBe(true);
    expect(shouldSkipDiscoveryDir('vendor')).toBe(true);
    expect(shouldSkipDiscoveryDir('packages')).toBe(false);
    expect(shouldSkipDiscoveryDir('apps')).toBe(false);
  });

  it('filters unsupported/ignored/traversal paths, deduplicates, and sorts deterministically root-first', () => {
    const raw = [
      'packages/z/yarn.lock',
      'apps/web/package-lock.json',
      './package-lock.json',
      'package-lock.json',
      'apps\\web\\package-lock.json',
      'packages/api/pnpm-lock.yaml',
      'node_modules/pkg/package-lock.json',
      'apps/web/node_modules/dep/yarn.lock',
      '.git/package-lock.json',
      'dist/package-lock.json',
      'apps/web/dist/pnpm-lock.yaml',
      'vendor/lib/yarn.lock',
      '../outside/package-lock.json',
      'apps/web/package.json',
      'a/b/c/package-lock.json',
      '',
    ];

    expect(filterAndSortLockfilePaths(raw)).toEqual([
      'package-lock.json',
      'apps/web/package-lock.json',
      'packages/api/pnpm-lock.yaml',
      'packages/z/yarn.lock',
      'a/b/c/package-lock.json',
    ]);
  });
});

describe('multi-lockfile exporters', () => {
  it('exports grouped JSON, Markdown, and SARIF reports across multiple lockfiles', async () => {
    const npmSnap = await runLockfileScan(NPM_LOCK, 'package-lock.json', { localOnly: true });
    const pnpmSnap = await runLockfileScan(PNPM_LOCK, 'pnpm-lock.yaml', { localOnly: true });
    const items = [
      { path: 'apps/web/package-lock.json', snapshot: npmSnap, diff: null },
      { path: 'packages/api/pnpm-lock.yaml', snapshot: pnpmSnap, diff: null },
    ];

    const json = JSON.parse(exportMultiLockfileToJson(items));
    expect(json.kind).toBe('orvian-multi-scan');
    expect(json.summary).toMatchObject({
      lockfileCount: 2,
      totalDependencies: 2,
      totalVulnerabilities: 0,
      status: 'complete',
    });
    expect(json.lockfiles).toHaveLength(2);
    expect(json.lockfiles[0].path).toBe('apps/web/package-lock.json');
    expect(json.lockfiles[0].scan.lockfileFormat).toBe('npm');
    expect(json.lockfiles[1].path).toBe('packages/api/pnpm-lock.yaml');
    expect(json.lockfiles[1].scan.lockfileFormat).toBe('pnpm');

    const md = exportMultiLockfileToMarkdown(items);
    expect(md).toContain('# Orvian Dependency Report (2 lockfiles)');
    expect(md).toContain('| `apps/web/package-lock.json` | npm | 1 |');
    expect(md).toContain('| `packages/api/pnpm-lock.yaml` | pnpm | 1 |');
    expect(md).toContain('## `apps/web/package-lock.json`');
    expect(md).toContain('## `packages/api/pnpm-lock.yaml`');
    expect(md).toContain('### Orvian Dependency Report: web-app');

    const sarif = JSON.parse(exportMultiLockfileToSarif(items));
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs).toHaveLength(2);
    expect(sarif.runs[0].automationDetails.id).toBe('apps/web/package-lock.json');
    expect(sarif.runs[0].properties.lockfilePath).toBe('apps/web/package-lock.json');
    expect(sarif.runs[1].automationDetails.id).toBe('packages/api/pnpm-lock.yaml');
    expect(sarif.runs[1].properties.lockfilePath).toBe('packages/api/pnpm-lock.yaml');
  });
});
