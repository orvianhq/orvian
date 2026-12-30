import { describe, expect, it, vi } from 'vitest';
import { RequestCache } from '../src/cache';
import {
  coveragePercentage,
  dependencyCheckStatus,
  getEligibleUnresolvedDependencies,
} from '../src/coverage';
import { exportSnapshotToJson, exportSnapshotToMarkdown, exportSnapshotToSarif } from '../src/exporter';
import { parseLockfile } from '../src/lockfileParser';
import {
  expandSnapshotCoverage,
  rescanSnapshotDependencies,
  retryFailedSnapshotLookups,
  runLockfileScan,
} from '../src/scanner';
import { validateSnapshot } from '../src/snapshotSchema';
import { normalizeStoredSnapshot } from '../src/storage';

const tgz = (name: string, version: string, host = 'registry.npmjs.org') =>
  `https://${host}/${name}/-/${name.split('/').pop()}-${version}.tgz`;

const MIXED_LOCK = JSON.stringify({
  name: 'mixed-synthetic',
  version: '1.0.0',
  lockfileVersion: 3,
  packages: {
    '': {
      name: 'mixed-synthetic',
      version: '1.0.0',
      bundleDependencies: ['root-bundled'],
      dependencies: {
        'pub-pkg': '^1.0.0',
        'missing-url-a': '^1.0.0',
        'missing-url-b': '^1.0.0',
        '@internal/missing': '^1.0.0',
        'my-alias': 'npm:real-alias@^2.0.0',
        'root-bundled': '^1.0.0',
        'priv-pkg': '^1.0.0',
        'git-pkg': 'git+https://github.com/org/git-pkg.git',
        'file-pkg': 'file:../local-tarball.tgz',
        'ws-pkg': '*',
      },
    },
    'packages/ws-pkg': {
      name: 'ws-pkg',
      version: '0.1.0',
      dependencies: { 'ws-child': '^1.0.0' },
    },
    'node_modules/ws-pkg': {
      resolved: 'packages/ws-pkg',
      link: true,
    },
    'node_modules/ws-child': {
      version: '1.0.0',
      resolved: tgz('ws-child', '1.0.0'),
      integrity: 'sha512-wschild',
    },
    'node_modules/pub-pkg': {
      version: '1.0.0',
      resolved: tgz('pub-pkg', '1.0.0'),
      integrity: 'sha512-pubpkg',
      bundleDependencies: ['pub-bundled'],
    },
    'node_modules/pub-pkg/node_modules/pub-bundled': {
      version: '1.2.3',
      inBundle: true,
    },
    // Bundled inside root, but itself declares bundleDependencies AND has a public resolved URL.
    'node_modules/root-bundled': {
      version: '1.0.0',
      inBundle: true,
      bundleDependencies: ['nested-in-resolved-bundle'],
      resolved: tgz('root-bundled', '1.0.0'),
      integrity: 'sha512-rootbundled',
    },
    'node_modules/root-bundled/node_modules/nested-in-resolved-bundle': {
      version: '2.0.0',
      inBundle: true,
    },
    // Root-bundled with NO resolved URL -> bundled-unknown (eligible for opt-in)
    'node_modules/unproven-bundle': {
      version: '1.0.0',
      inBundle: true,
    },
    // Missing resolved URL (eligible for opt-in)
    'node_modules/missing-url-a': {
      version: '1.0.0',
    },
    'node_modules/missing-url-b': {
      version: '1.0.0',
    },
    // Internal namespace without resolved URL (excluded by namespace filter)
    'node_modules/@internal/missing': {
      version: '1.0.0',
    },
    // Alias without resolved URL (eligible for opt-in)
    'node_modules/my-alias': {
      name: 'real-alias',
      version: '2.0.0',
    },
    // Private registry + bundled inside private registry (NEVER eligible)
    'node_modules/priv-pkg': {
      version: '1.0.0',
      resolved: tgz('priv-pkg', '1.0.0', 'npm.corp.example'),
      integrity: 'sha512-priv',
      bundleDependencies: ['@corp/hidden-bundle'],
    },
    'node_modules/priv-pkg/node_modules/@corp/hidden-bundle': {
      version: '0.5.0',
      inBundle: true,
    },
    // Git & file (NEVER eligible)
    'node_modules/git-pkg': {
      version: '1.0.0',
      resolved: 'git+https://github.com/org/git-pkg.git#deadbeef',
    },
    'node_modules/file-pkg': {
      version: '1.0.0',
      resolved: 'file:../local-tarball.tgz',
    },
  },
});

function createMockFetch(opts: {
  failOsvFor?: Set<string>;
  failAllOsv?: boolean;
  failNpmFor?: Set<string>;
  advisoriesByPkg?: Record<string, string[]>;
} = {}) {
  const osvSent: string[] = [];
  const npmSent: string[] = [];

  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (url === 'https://api.osv.dev/v1/querybatch') {
      const body = JSON.parse(String(init?.body)) as {
        queries: Array<{ package: { name: string }; version: string }>;
      };
      osvSent.push(...body.queries.map((q) => `${q.package.name}@${q.version}`));
      if (opts.failAllOsv) {
        return new Response('upstream error', { status: 500 });
      }
      if (opts.failOsvFor && body.queries.some((q) => opts.failOsvFor!.has(q.package.name))) {
        return new Response('batch error', { status: 503 });
      }
      return new Response(
        JSON.stringify({
          results: body.queries.map((q) => {
            const ids = opts.advisoriesByPkg?.[q.package.name] ?? [];
            return ids.length ? { vulns: ids.map((id) => ({ id })) } : {};
          }),
        }),
        { status: 200 },
      );
    }
    if (url.startsWith('https://api.osv.dev/v1/vulns/')) {
      const id = decodeURIComponent(url.split('/').pop() ?? '');
      return new Response(
        JSON.stringify({
          id,
          summary: `Advisory ${id}`,
          database_specific: { severity: 'HIGH' },
          affected: [],
        }),
        { status: 200 },
      );
    }
    if (url.startsWith('https://registry.npmjs.org/')) {
      npmSent.push(url);
      const matchedFail = Array.from(opts.failNpmFor ?? []).some((name) =>
        url.includes(`/${encodeURIComponent(name)}/`),
      );
      if (matchedFail) {
        return new Response('rate limited', { status: 429 });
      }
      return new Response(
        JSON.stringify({
          maintainers: [{ name: 'maintainer1' }],
          dist: { integrity: 'sha512-pubpkg' },
        }),
        { status: 200 },
      );
    }
    throw new Error(`Unexpected upstream URL: ${url}`);
  }) as typeof fetch;

  return { fetchImpl, osvSent, npmSent };
}

describe('legitimate source classification refinements', () => {
  it('classifies a package bundled inside a resolved bundling ancestor accurately', () => {
    const parsed = parseLockfile(MIXED_LOCK, 'package-lock.json');
    const nested = parsed.dependencies.find((d) => d.name === 'nested-in-resolved-bundle');
    expect(nested?.unresolvedKind).toBe('bundled-public');

    const hidden = parsed.dependencies.find((d) => d.name === '@corp/hidden-bundle');
    expect(hidden?.unresolvedKind).toBe('bundled-nonpublic');

    const unproven = parsed.dependencies.find((d) => d.name === 'unproven-bundle');
    expect(unproven?.unresolvedKind).toBe('bundled-unknown');
  });

  it('recognizes canonical registry.yarnpkg.com as a public default registry in pnpm', () => {
    const raw = [
      "lockfileVersion: '9.0'",
      'packages:',
      '  lodash@4.17.21:',
      '    resolution: { integrity: sha512-AAAA, registry: "https://registry.yarnpkg.com/" }',
      '  private-pkg@1.0.0:',
      '    resolution: { integrity: sha512-BBBB, registry: "https://npm.corp.example/" }',
    ].join('\n');
    const parsed = parseLockfile(raw, 'pnpm-lock.yaml');
    expect(parsed.dependencies.find((d) => d.name === 'lodash')?.sourceType).toBe('registry');
    expect(parsed.dependencies.find((d) => d.name === 'private-pkg')?.sourceType).toBe('private-registry');
  });
});

describe('multi-dimensional coverage and failed-lookup honesty', () => {
  it('never rounds coverage up to 100% when any package remains unchecked', () => {
    expect(coveragePercentage(992, 993)).toBe(99);
    expect(coveragePercentage(993, 993)).toBe(100);
    expect(coveragePercentage(0, 10)).toBe(0);
    expect(coveragePercentage(0, 0)).toBe(100);
  });

  it('never counts failed OSV lookups as checked and separates all 4 coverage dimensions', async () => {
    const mock = createMockFetch({ failAllOsv: true, failNpmFor: new Set(['ws-child']) });
    const snapshot = await runLockfileScan(MIXED_LOCK, 'package-lock.json', {
      cache: new RequestCache({ persistence: null }),
      fetchImpl: mock.fetchImpl,
      excludeNamespaces: ['@internal'],
    });

    // 5 provably public packages (pub-pkg, root-bundled, ws-child, pub-bundled, nested-in-resolved-bundle)
    // failed OSV -> MUST NOT be counted as checked!
    expect(snapshot.vulnerabilityQueryStatus).toBe('unavailable');
    expect(snapshot.coverage?.checked).toBe(0);
    expect(snapshot.coverage?.notCheckedByReason['lookup-failed']).toBe(5);
    expect(snapshot.failedOsvKeys).toHaveLength(5);

    const dims = snapshot.coverage?.dimensions;
    expect(dims).toBeDefined();
    expect(dims!.staticAnalysis).toEqual({ covered: 13, total: 13 });
    expect(dims!.advisoryLookup).toMatchObject({
      covered: 0,
      total: 13,
      failed: 5,
      unchecked: 8,
    });
    expect(dims!.sourceVerification).toMatchObject({
      covered: 5,
      total: 13,
      verifiedRegistry: 3,
      verifiedBundled: 2,
      unresolvedOrigin: 4,
      nonPublicOrigin: 4,
    });
    expect(dims!.registryMetadata).toMatchObject({
      ok: 2,
      unavailable: 1,
    });

    // Per-dependency status must report lookup-failed, never checked: true.
    const pubDep = snapshot.dependencies.find((d) => d.name === 'pub-pkg')!;
    expect(dependencyCheckStatus(pubDep, snapshot)).toEqual({
      checked: false,
      reason: 'lookup-failed',
    });
  });

  it('retries only failed OSV and npm lookups without widening privacy scope', async () => {
    const initialMock = createMockFetch({
      failAllOsv: true,
      failNpmFor: new Set(['ws-child']),
    });
    const failedSnapshot = await runLockfileScan(MIXED_LOCK, 'package-lock.json', {
      cache: new RequestCache({ persistence: null }),
      fetchImpl: initialMock.fetchImpl,
      excludeNamespaces: ['@internal'],
    });
    expect(failedSnapshot.coverage?.checked).toBe(0);
    expect(failedSnapshot.stats.metadataUnavailable).toBe(1);

    const recoveryMock = createMockFetch({
      advisoriesByPkg: { 'pub-pkg': ['GHSA-xxxx-yyyy-zzzz'] },
    });
    const retried = await retryFailedSnapshotLookups(failedSnapshot, {
      fetchImpl: recoveryMock.fetchImpl,
    });

    // Only previously failed OSV packages and ws-child npm metadata should be queried.
    expect(recoveryMock.osvSent.sort()).toEqual([
      'nested-in-resolved-bundle@2.0.0',
      'pub-bundled@1.2.3',
      'pub-pkg@1.0.0',
      'root-bundled@1.0.0',
      'ws-child@1.0.0',
    ]);
    expect(recoveryMock.npmSent).toEqual(['https://registry.npmjs.org/ws-child/1.0.0']);
    // Private / unresolved / excluded packages MUST NEVER leave the browser.
    for (const forbidden of ['priv-pkg', '@corp/hidden-bundle', '@internal/missing', 'missing-url-a', 'git-pkg', 'file-pkg']) {
      expect(recoveryMock.osvSent.some((s) => s.includes(forbidden))).toBe(false);
    }

    expect(retried.vulnerabilityQueryStatus).toBe('ok');
    expect(retried.coverage?.checked).toBe(5);
    expect(retried.coverage?.notCheckedByReason['lookup-failed']).toBeUndefined();
    expect(retried.stats.metadataUnavailable).toBe(0);
    expect(retried.vulnerabilities.map((v) => v.id)).toEqual(['GHSA-xxxx-yyyy-zzzz']);
  });

  it('never makes network requests when retrying a local-only snapshot', async () => {
    const localSnap = await runLockfileScan(MIXED_LOCK, 'package-lock.json', { localOnly: true });
    const fetchImpl = vi.fn().mockRejectedValue(new Error('unexpected network call'));
    const result = await retryFailedSnapshotLookups(localSnap, { fetchImpl });
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(result).toBe(localSnap);
  });
});

describe('selective user-authorized browser coverage expansion', () => {
  it('transmits ONLY explicitly authorized eligible packages and keeps assumed-public distinct from verified-public', async () => {
    const initialMock = createMockFetch();
    const baseline = await runLockfileScan(MIXED_LOCK, 'package-lock.json', {
      cache: new RequestCache({ persistence: null }),
      fetchImpl: initialMock.fetchImpl,
      excludeNamespaces: ['@internal'],
    });

    // Verify no unresolved or private package was sent during initial scan.
    expect(initialMock.osvSent.sort()).toEqual([
      'nested-in-resolved-bundle@2.0.0',
      'pub-bundled@1.2.3',
      'pub-pkg@1.0.0',
      'root-bundled@1.0.0',
      'ws-child@1.0.0',
    ]);

    const eligible = getEligibleUnresolvedDependencies(
      baseline.dependencies,
      baseline.excludedNamespaces,
    );
    expect(eligible.map((d) => d.name).sort()).toEqual([
      'missing-url-a',
      'missing-url-b',
      'real-alias',
      'unproven-bundle',
    ]);

    // User selects missing-url-a and real-alias, excludes missing-url-b and unproven-bundle.
    // Even if private/excluded/git keys are passed in authorizedKeys, engine MUST reject them!
    const expandMock = createMockFetch({
      advisoriesByPkg: { 'missing-url-a': ['GHSA-1111-2222-3333'] },
    });
    const expanded = await expandSnapshotCoverage(baseline, {
      authorizedKeys: [
        'missing-url-a@1.0.0',
        'real-alias@2.0.0',
        'priv-pkg@1.0.0',
        '@corp/hidden-bundle@0.5.0',
        '@internal/missing@1.0.0',
        'git-pkg@1.0.0',
      ],
      includeRegistryMetadata: false,
      cache: new RequestCache({ persistence: null }),
      fetchImpl: expandMock.fetchImpl,
    });

    // ONLY the 2 genuinely eligible authorized packages went to OSV; ZERO requests to npm!
    expect(expandMock.osvSent.sort()).toEqual(['missing-url-a@1.0.0', 'real-alias@2.0.0']);
    expect(expandMock.npmSent).toEqual([]);

    // Coverage distinguishes verified public (5) from assumed public (2) and source verification stays 5!
    expect(expanded.coverage?.checked).toBe(7);
    expect(expanded.coverage?.assumedPublic).toBe(2);
    expect(expanded.coverage?.assumableUnresolved).toBe(2);
    expect(expanded.coverage?.dimensions?.advisoryLookup).toMatchObject({
      covered: 7,
      verifiedPublic: 3,
      bundledPublic: 2,
      assumedPublic: 2,
      unchecked: 6,
    });
    expect(expanded.coverage?.dimensions?.sourceVerification).toMatchObject({
      covered: 5,
      verifiedRegistry: 3,
      verifiedBundled: 2,
    });

    // Per-package check status reflects exact basis
    const depA = expanded.dependencies.find((d) => d.name === 'missing-url-a')!;
    const depB = expanded.dependencies.find((d) => d.name === 'missing-url-b')!;
    expect(dependencyCheckStatus(depA, expanded)).toEqual({ checked: true, basis: 'assumed-public' });
    expect(dependencyCheckStatus(depB, expanded)).toEqual({ checked: false, reason: 'no-resolved-url' });

    // Exports & storage stay 100% consistent
    const json = JSON.parse(exportSnapshotToJson(expanded));
    expect(json.scan.coverage.checked).toBe(7);
    expect(json.scan.coverage.assumedPublic).toBe(2);
    expect(json.scan.assumedPublicKeys).toEqual(['missing-url-a@1.0.0', 'real-alias@2.0.0']);
    expect(json.dependencies.find((d: { name: string }) => d.name === 'missing-url-a').check).toEqual({
      checked: true,
      basis: 'assumed-public',
    });

    const md = exportSnapshotToMarkdown(expanded);
    expect(md).toContain('7 of 13 third-party packages checked');
    expect(md).toContain('2 assumed public');
    expect(md).toContain('Source verification 5/13');

    const sarif = JSON.parse(exportSnapshotToSarif(expanded));
    expect(sarif.runs[0].properties.coverage.checked).toBe(7);

    // Round-trip through storage & schema validation preserves assumedPublicKeys & coverage
    const normalized = normalizeStoredSnapshot(validateSnapshot(expanded));
    expect(normalized.assumedPublicKeys).toEqual(['missing-url-a@1.0.0', 'real-alias@2.0.0']);
    expect(normalized.coverage?.checked).toBe(7);
    expect(normalized.coverage?.assumedPublic).toBe(2);

    // Rescan preserves selective assumedPublicKeys without expanding to excluded unresolved packages
    const rescanMock = createMockFetch();
    const rescanned = await rescanSnapshotDependencies(expanded, { fetchImpl: rescanMock.fetchImpl });
    expect(rescanMock.osvSent.sort()).toEqual([
      'missing-url-a@1.0.0',
      'nested-in-resolved-bundle@2.0.0',
      'pub-bundled@1.2.3',
      'pub-pkg@1.0.0',
      'real-alias@2.0.0',
      'root-bundled@1.0.0',
      'ws-child@1.0.0',
    ]);
    expect(rescanMock.osvSent).not.toContain('missing-url-b@1.0.0');
    expect(rescanned.coverage?.assumedPublic).toBe(2);
  });
});
