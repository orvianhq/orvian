import { describe, expect, it } from 'vitest';
import { RequestCache } from '../src/cache';
import { computeCoverage } from '../src/coverage';
import { compareSnapshots } from '../src/diffEngine';
import { DEFAULT_ALLOWED_SOURCES, parseAllowedSources, runSourceGate } from '../src/gate';
import { detectLockfileFormat, LockfileParseError, parseLockfile, parsePnpmLock } from '../src/lockfileParser';
import { runLockfileScan } from '../src/scanner';

const sha = (ch: string) => `sha512-${ch.repeat(86)}==`;

const PNPM_V9_WORKSPACE = `lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      express:
        specifier: ^4.19.2
        version: 4.19.2
      shared:
        specifier: workspace:*
        version: link:packages/shared
      aliased-ansi:
        specifier: npm:wrap-ansi@^7.0.0
        version: wrap-ansi@7.0.0
    devDependencies:
      vitest:
        specifier: ^2.0.0
        version: 2.0.0(@types/node@22.0.0)
    optionalDependencies:
      fsevents:
        specifier: ^2.3.3
        version: 2.3.3
  packages/shared:
    dependencies:
      '@scope/private-pkg':
        specifier: ^1.0.0
        version: 1.0.0
      git-lib:
        specifier: github:org/git-lib
        version: https://codeload.github.com/org/git-lib/tar.gz/deadbeef
      local-tar:
        specifier: file:./vendor/local-tar-1.0.0.tgz
        version: file:./vendor/local-tar-1.0.0.tgz

packages:
  '@scope/private-pkg@1.0.0':
    resolution: {integrity: ${sha('P')}, tarball: https://user:TOPSECRET99@npm.internal.example/@scope/private-pkg/-/private-pkg-1.0.0.tgz?token=QUERYSECRET}
  '@types/node@22.0.0':
    resolution: {integrity: ${sha('T')}}
  accepts@1.3.8:
    resolution: {integrity: ${sha('A')}}
  express@4.19.2:
    resolution: {integrity: ${sha('E')}}
    requiresBuild: true
  fsevents@2.3.3:
    resolution: {integrity: ${sha('F')}}
    os: [darwin]
  'git-lib@https://codeload.github.com/org/git-lib/tar.gz/deadbeef':
    resolution: {type: git, repo: https://ghp_GITSECRET88@github.com/org/git-lib.git, commit: deadbeef}
    name: git-lib
    version: 1.2.3
  'local-tar@file:./vendor/local-tar-1.0.0.tgz':
    resolution: {integrity: ${sha('L')}, tarball: file:./vendor/local-tar-1.0.0.tgz}
    name: local-tar
    version: 1.0.0
  vitest@2.0.0:
    resolution: {integrity: ${sha('V')}}
  wrap-ansi@7.0.0:
    resolution: {integrity: ${sha('W')}}

snapshots:
  '@scope/private-pkg@1.0.0': {}
  '@types/node@22.0.0': {}
  accepts@1.3.8: {}
  express@4.19.2:
    dependencies:
      accepts: 1.3.8
  fsevents@2.3.3:
    optional: true
  'git-lib@https://codeload.github.com/org/git-lib/tar.gz/deadbeef': {}
  'local-tar@file:./vendor/local-tar-1.0.0.tgz': {}
  vitest@2.0.0(@types/node@22.0.0):
    dependencies:
      '@types/node': 22.0.0
  wrap-ansi@7.0.0: {}
`;

const PNPM_V6_LOCK = `lockfileVersion: '6.0'

dependencies:
  lodash:
    specifier: ^4.17.21
    version: 4.17.21

devDependencies:
  esbuild:
    specifier: ^0.25.0
    version: 0.25.0

packages:
  /esbuild@0.25.0:
    resolution: {integrity: ${sha('B')}}
    requiresBuild: true
    dev: true
  /lodash@4.17.21:
    resolution: {integrity: ${sha('D')}}
    dev: false
`;

describe('pnpm-lock.yaml parser (v6 & v9)', () => {
  it('auto-detects pnpm-lock.yaml from filename and content', () => {
    expect(detectLockfileFormat(PNPM_V9_WORKSPACE, 'pnpm-lock.yaml')).toBe('pnpm');
    expect(detectLockfileFormat(PNPM_V9_WORKSPACE, 'custom.txt')).toBe('pnpm');
    expect(parseLockfile(PNPM_V9_WORKSPACE, 'pnpm-lock.yaml').lockfileFormat).toBe('pnpm');
  });

  it('parses pnpm v9 workspaces, scopes, aliases, git/file/private-registry, requiresBuild, and paths', () => {
    const parsed = parsePnpmLock(PNPM_V9_WORKSPACE, 'pnpm-lock.yaml');
    expect(parsed.lockfileFormat).toBe('pnpm');
    expect(parsed.lockfileVersion).toBe('9.0');
    expect(parsed.issues).toEqual([]);

    const byName = (name: string) => parsed.dependencies.find((d) => d.name === name)!;

    // Production direct & transitive
    const express = byName('express');
    expect(express.direct).toBe(true);
    expect(express.dev).toBe(false);
    expect(express.sourceType).toBe('registry');
    expect(express.hasInstallScriptInLockfile).toBe(true);
    expect(express.introducedBy).toEqual([['express@4.19.2']]);

    const accepts = byName('accepts');
    expect(accepts.direct).toBe(false);
    expect(accepts.dev).toBe(false);
    expect(accepts.introducedBy).toEqual([['express@4.19.2', 'accepts@1.3.8']]);

    // Dev direct & transitive via peer-dep snapshot suffix
    const vitest = byName('vitest');
    expect(vitest.direct).toBe(true);
    expect(vitest.dev).toBe(true);
    const typesNode = byName('@types/node');
    expect(typesNode.dev).toBe(true);
    expect(typesNode.introducedBy).toEqual([['vitest@2.0.0', '@types/node@22.0.0']]);

    // Optional
    expect(byName('fsevents').optional).toBe(true);
    expect(byName('fsevents').dev).toBe(false);

    // Alias
    const wrapAnsi = byName('wrap-ansi');
    expect(wrapAnsi.aliasNames).toEqual(['aliased-ansi']);
    expect(wrapAnsi.direct).toBe(true);

    // Workspace & link
    expect(byName('packages/shared').sourceType).toBe('local');
    expect(byName('shared').sourceType).toBe('local');

    // Private registry, git, file with credentials stripped
    const priv = byName('@scope/private-pkg');
    expect(priv.sourceType).toBe('private-registry');
    expect(priv.resolvedUrl).toBe('https://npm.internal.example/@scope/private-pkg/-/private-pkg-1.0.0.tgz');
    expect(JSON.stringify(parsed)).not.toMatch(/TOPSECRET99|QUERYSECRET|ghp_GITSECRET88/);

    const gitLib = byName('git-lib');
    expect(gitLib.sourceType).toBe('git');
    expect(gitLib.resolvedUrl).toBe('https://github.com/org/git-lib.git');

    const localTar = byName('local-tar');
    expect(localTar.sourceType).toBe('file');

    const cov = computeCoverage(parsed.dependencies, []);
    expect(cov.checked).toBe(6);
    expect(cov.notChecked).toBe(3);
    expect(cov.notCheckedByReason).toEqual({ 'private-registry': 1, git: 1, file: 1 });
    expect(cov.local).toBe(2);
  });

  it('parses pnpm v6 lockfiles with leading-slash package keys and dev/requiresBuild flags', () => {
    const parsed = parsePnpmLock(PNPM_V6_LOCK, 'pnpm-lock.yaml');
    expect(parsed.lockfileVersion).toBe('6.0');
    const lodash = parsed.dependencies.find((d) => d.name === 'lodash')!;
    expect(lodash.direct).toBe(true);
    expect(lodash.dev).toBe(false);
    expect(lodash.sourceType).toBe('registry');
    const esbuild = parsed.dependencies.find((d) => d.name === 'esbuild')!;
    expect(esbuild.direct).toBe(true);
    expect(esbuild.dev).toBe(true);
    expect(esbuild.hasInstallScriptInLockfile).toBe(true);
  });

  it('rejects unsupported pnpm lockfile versions', () => {
    expect(() => parsePnpmLock("lockfileVersion: '5.4'\npackages: {}\n")).toThrow(LockfileParseError);
    try {
      parsePnpmLock("lockfileVersion: '5.4'\npackages: {}\n");
    } catch (e) {
      expect((e as LockfileParseError).code).toBe('UNSUPPORTED_VERSION');
    }
  });

  it('detects tarball mismatches, unsupported integrity algorithms, source swaps, and integrity tampering', async () => {
    const mismatchYaml = `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      lodash: {specifier: ^4.17.21, version: 4.17.21}
      badhash: {specifier: ^1.0.0, version: 1.0.0}
packages:
  lodash@4.17.21:
    resolution: {integrity: ${sha('A')}, tarball: https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz}
  badhash@1.0.0:
    resolution: {integrity: sha3-512-AAAA}
snapshots:
  lodash@4.17.21: {}
  badhash@1.0.0: {}
`;
    const parsed = parsePnpmLock(mismatchYaml);
    expect(parsed.issues.map((i) => i.kind).sort()).toEqual([
      'tarball_version_mismatch',
      'unsupported_integrity_algorithm',
    ]);

    // Compare baseline vs tampered integrity & HTTP downgrade
    const base = await runLockfileScan(PNPM_V6_LOCK, 'pnpm-lock.yaml', {
      localOnly: true,
      cache: new RequestCache({ persistence: null }),
    });
    const tampered = PNPM_V6_LOCK.replace(sha('D'), sha('Z')).replace(
      `resolution: {integrity: ${sha('B')}}`,
      `resolution: {integrity: ${sha('B')}, tarball: http://registry.npmjs.org/esbuild/-/esbuild-0.25.0.tgz}`,
    );
    const head = await runLockfileScan(tampered, 'pnpm-lock.yaml', {
      localOnly: true,
      cache: new RequestCache({ persistence: null }),
    });
    const diff = compareSnapshots(base, head);
    const gate = runSourceGate(
      diff,
      head,
      {
        allowedSources: parseAllowedSources(DEFAULT_ALLOWED_SOURCES),
        failOnIntegrityChange: true,
        failOnSourceChange: true,
      },
      { allowedSources: '--allowed-sources', baseline: 'base', integrityOff: 'off', sourceOff: 'off' },
    );
    expect(gate.failed).toBe(true);
    expect(diff.dependencyChanges.map((c) => c.kind).sort()).toEqual(['integrity_changed', 'source_changed']);
  });

  it('enforces least-provable source precedence, key-order independence, and depth > 10 intro paths', () => {
    // Multi-path source collision via two snapshots of the same name@version with different resolutions
    const multi = `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      foo: {specifier: ^1.0.0, version: 1.0.0}
      foo-priv: {specifier: 'https://evil.example/foo-1.0.0.tgz', version: 'https://evil.example/foo-1.0.0.tgz'}
packages:
  foo@1.0.0:
    resolution: {integrity: ${sha('A')}}
  'foo@https://evil.example/foo-1.0.0.tgz':
    name: foo
    version: 1.0.0
    resolution: {integrity: ${sha('B')}, tarball: https://evil.example/foo-1.0.0.tgz}
snapshots:
  foo@1.0.0: {}
  'foo@https://evil.example/foo-1.0.0.tgz': {}
`;
    const multiReversed = `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      foo-priv: {specifier: 'https://evil.example/foo-1.0.0.tgz', version: 'https://evil.example/foo-1.0.0.tgz'}
      foo: {specifier: ^1.0.0, version: 1.0.0}
packages:
  'foo@https://evil.example/foo-1.0.0.tgz':
    name: foo
    version: 1.0.0
    resolution: {integrity: ${sha('B')}, tarball: https://evil.example/foo-1.0.0.tgz}
  foo@1.0.0:
    resolution: {integrity: ${sha('A')}}
snapshots:
  'foo@https://evil.example/foo-1.0.0.tgz': {}
  foo@1.0.0: {}
`;
    const a = parsePnpmLock(multi);
    const b = parsePnpmLock(multiReversed);
    expect(b).toEqual(a);
    const foo = a.dependencies.find((d) => d.name === 'foo')!;
    expect(foo.sourceType).toBe('private-registry');

    // Deep chain (12 hops)
    const lines = [
      "lockfileVersion: '9.0'",
      'importers:',
      '  .:',
      '    dependencies:',
      '      pkg-1: {specifier: 1.0.0, version: 1.0.0}',
      'packages:',
    ];
    for (let i = 1; i <= 12; i++) {
      lines.push(`  pkg-${i}@1.0.0:`);
      lines.push(`    resolution: {integrity: ${sha('A')}}`);
    }
    lines.push('snapshots:');
    for (let i = 1; i <= 12; i++) {
      if (i < 12) {
        lines.push(`  pkg-${i}@1.0.0:`);
        lines.push('    dependencies:');
        lines.push(`      pkg-${i + 1}: 1.0.0`);
      } else {
        lines.push(`  pkg-${i}@1.0.0: {}`);
      }
    }
    const deep = parsePnpmLock(lines.join('\n'));
    const leaf = deep.dependencies.find((d) => d.name === 'pkg-12')!;
    expect(leaf.introducedBy).toHaveLength(1);
    expect(leaf.introducedBy[0]).toHaveLength(12);
  });

  it('attributes OSV advisories with dependency introduction paths on pnpm lockfiles', async () => {
    const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url === 'https://api.osv.dev/v1/querybatch') {
        const body = JSON.parse(String(init?.body)) as { queries: Array<{ package: { name: string } }> };
        return new Response(
          JSON.stringify({
            results: body.queries.map((q) =>
              q.package.name === 'accepts' ? { vulns: [{ id: 'GHSA-test-pnpm-0001' }] } : {},
            ),
          }),
          { status: 200 },
        );
      }
      if (url === 'https://api.osv.dev/v1/vulns/GHSA-test-pnpm-0001') {
        return new Response(
          JSON.stringify({
            id: 'GHSA-test-pnpm-0001',
            summary: 'Test pnpm advisory',
            database_specific: { severity: 'HIGH' },
            affected: [{ package: { ecosystem: 'npm', name: 'accepts' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.3.9' }] }] }],
          }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({ maintainers: [], dist: {} }), { status: 200 });
    }) as typeof fetch;

    const snap = await runLockfileScan(PNPM_V9_WORKSPACE, 'pnpm-lock.yaml', {
      cache: new RequestCache({ persistence: null }),
      fetchImpl,
      allowUncheckedSources: true,
    });
    expect(snap.vulnerabilities).toHaveLength(1);
    expect(snap.vulnerabilities[0]!.packageName).toBe('accepts');
    const accepts = snap.dependencies.find((d) => d.name === 'accepts')!;
    expect(accepts.introducedBy).toEqual([['express@4.19.2', 'accepts@1.3.8']]);
  });

  it('handles multi-document pnpm v9 lockfiles, YAML explicit ? keys, and direct registry tarball aliases', () => {
    const longPeerKey = `demo-pkg@1.0.0(${'peer@1.0.0,'.repeat(120)}end@1.0.0)`;
    const multiDoc = `---
lockfileVersion: '9.0'
importers:
  .:
    packageManagerDependencies:
      pnpm:
        specifier: 10.0.0
        version: 10.0.0
packages:
  '@pnpm/exe.linux-x64@10.0.0':
    resolution: {integrity: ${sha('X')}}
---
lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      zod443:
        specifier: https://registry.npmjs.org/zod/-/zod-4.4.3.tgz
        version: https://registry.npmjs.org/zod/-/zod-4.4.3.tgz
      demo-pkg:
        specifier: ^1.0.0
        version: 1.0.0
packages:
  zod443@https://registry.npmjs.org/zod/-/zod-4.4.3.tgz:
    resolution: {integrity: ${sha('Z')}, tarball: https://registry.npmjs.org/zod/-/zod-4.4.3.tgz}
    version: 4.4.3
  demo-pkg@1.0.0:
    resolution: {integrity: ${sha('M')}}
  leaf@2.0.0:
    resolution: {integrity: ${sha('N')}}
snapshots:
  zod443@https://registry.npmjs.org/zod/-/zod-4.4.3.tgz: {}
  ? '${longPeerKey}'
  : dependencies:
      leaf: 2.0.0
  leaf@2.0.0: {}
`;
    const parsed = parsePnpmLock(multiDoc, 'pnpm-lock.yaml');
    expect(parsed.issues).toEqual([]);
    // Selected main project document (not the @pnpm/exe prelude)
    expect(parsed.dependencies.some((d) => d.name === '@pnpm/exe.linux-x64')).toBe(false);
    // Direct registry tarball alias resolved to actual package name `zod` with alias `zod443`
    const zod = parsed.dependencies.find((d) => d.name === 'zod')!;
    expect(zod.resolvedVersion).toBe('4.4.3');
    expect(zod.aliasNames).toContain('zod443');
    expect(zod.sourceType).toBe('registry');
    // Explicit YAML `?` key parsed with its child dependency edge
    const demo = parsed.dependencies.find((d) => d.name === 'demo-pkg')!;
    expect(demo.dependsOnKeys).toContain('leaf@2.0.0');
  });
});
