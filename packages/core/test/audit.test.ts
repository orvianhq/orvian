// Regression tests for findings in the internal security audit (2026-12-04).
import { describe, expect, it, vi } from 'vitest';
import { RequestCache } from '../src/cache';
import { parsePackageLock } from '../src/lockfileParser';
import { fetchJsonWithRetry } from '../src/http';
import { queryOsvVulnerabilities } from '../src/osvClient';
import { runLockfileScan } from '../src/scanner';
import { countThresholdBreaches, formatDiffTable, formatScanTable } from '../src/formatters';
import { dependencyScope } from '../src/stats';
import { compareSnapshots, dependencySource } from '../src/diffEngine';
import { validateSnapshot } from '../src/snapshotSchema';
import { normalizeStoredSnapshot } from '../src/storage';
import { exportSnapshotToMarkdown, exportSnapshotToSarif } from '../src/exporter';

export function lockfile(
  packages: Record<string, unknown>,
  extra: Record<string, unknown> = {},
): string {
  return JSON.stringify({ name: 'fixture', version: '1.0.0', lockfileVersion: 3, packages, ...extra });
}

export function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('audit #5: packages without a resolved URL are not sent to OSV or npm', () => {
  const text = lockfile({
    '': { dependencies: { '@acme/secret-sdk': '^3.0.0', lodash: '^4.17.0' } },
    // As written by npm with omit-lockfile-registry-resolved=true: no "resolved" field.
    'node_modules/@acme/secret-sdk': { version: '3.1.0', integrity: 'sha512-AAAA' },
    'node_modules/lodash': {
      version: '4.17.21',
      resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz',
    },
  });

  it('does not classify an entry without resolved as a public registry package', () => {
    const dep = parsePackageLock(text).dependencies.find((d) => d.name === '@acme/secret-sdk');
    expect(dep?.sourceType).not.toBe('registry');
  });

  it('never transmits the package name and reports it as not checked', async () => {
    const requests: string[] = [];
    const fetchImpl = vi.fn<typeof fetch>(async (input, init) => {
      requests.push(`${String(input)} ${typeof init?.body === 'string' ? init.body : ''}`);
      if (String(input).includes('querybatch')) {
        const body = JSON.parse(String(init?.body)) as { queries: unknown[] };
        return jsonResponse({ results: body.queries.map(() => ({})) });
      }
      return jsonResponse({ name: 'lodash', version: '4.17.21' });
    });

    const snapshot = await runLockfileScan(text, 'package-lock.json', {
      fetchImpl,
      cache: new RequestCache({ persistence: null }),
    });

    expect(requests.length).toBeGreaterThan(0);
    for (const r of requests) expect(r).not.toContain('secret-sdk');

    const meta = snapshot.metadataByKey['@acme/secret-sdk@3.1.0'];
    expect(meta?.status).toBe('skipped');
    expect(meta?.error).toMatch(/no resolved url/i);
    expect(meta?.error).toMatch(/not checked/i);
    expect(formatScanTable(snapshot, false)).toMatch(/not checked/i);
  });
});

describe('audit #1: lockfile version must agree with the resolved tarball and integrity', () => {
  const tampered = lockfile({
    '': { dependencies: { lodash: '^4.17.0', bar: '^4.0.0' } },
    // Claims a clean version, but npm would install the 4.17.20 tarball named in "resolved".
    'node_modules/lodash': {
      version: '4.17.21',
      resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz',
      integrity: 'sha512-of-4.17.20',
    },
    // No "name" field, but the tarball is a different package.
    'node_modules/bar': {
      version: '4.17.20',
      resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz',
    },
    // Public registry host, but not a recognisable tarball path.
    'node_modules/qux': {
      version: '1.0.0',
      resolved: 'https://registry.npmjs.org/qux/-/something-else.tgz',
    },
  });

  it('never reports the unverified claimed version as installed', () => {
    const parsed = parsePackageLock(tampered);
    const keys = parsed.dependencies.map((d) => d.key);
    expect(keys).not.toContain('lodash@4.17.21');
    expect(keys).not.toContain('bar@4.17.20');
    expect(keys).toContain('lodash@4.17.20');
  });

  it('reports each disagreement as a lockfile finding', () => {
    const issues = parsePackageLock(tampered).issues;
    expect(issues.map((i) => `${i.kind}:${i.path}`).sort()).toEqual([
      'tarball_name_mismatch:node_modules/bar',
      'tarball_version_mismatch:node_modules/lodash',
      'unrecognized_registry_tarball:node_modules/qux',
    ]);
    const qux = parsePackageLock(tampered).dependencies.find((d) => d.paths.includes('node_modules/qux'));
    expect(qux?.sourceType).not.toBe('registry');
  });

  it('queries OSV for the version in the tarball, not the claimed version', async () => {
    const bodies: string[] = [];
    const fetchImpl = vi.fn<typeof fetch>(async (input, init) => {
      if (String(input).includes('querybatch')) {
        bodies.push(String(init?.body));
        const body = JSON.parse(String(init?.body)) as { queries: unknown[] };
        return jsonResponse({ results: body.queries.map(() => ({})) });
      }
      return jsonResponse({ name: 'lodash', version: '4.17.20' });
    });
    const snapshot = await runLockfileScan(tampered, 'package-lock.json', {
      fetchImpl,
      cache: new RequestCache({ persistence: null }),
    });
    expect(bodies.join('')).toContain('"version":"4.17.20"');
    expect(bodies.join('')).not.toContain('4.17.21');
    expect(snapshot.lockfileIssues?.length).toBe(3);
    expect(formatScanTable(snapshot, false)).toMatch(/lockfile source findings \(3\)/i);
  });

  it('reports integrity that differs from the registry for the same tarball', async () => {
    const text = lockfile({
      '': { dependencies: { lodash: '^4.17.0' } },
      'node_modules/lodash': {
        version: '4.17.21',
        resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz',
        integrity: 'sha512-TAMPERED',
      },
    });
    const fetchImpl = vi.fn<typeof fetch>(async (input, init) => {
      if (String(input).includes('querybatch')) {
        const body = JSON.parse(String(init?.body)) as { queries: unknown[] };
        return jsonResponse({ results: body.queries.map(() => ({})) });
      }
      return jsonResponse({
        name: 'lodash',
        version: '4.17.21',
        dist: { integrity: 'sha512-REAL sha1-ignored', shasum: 'x' },
      });
    });
    const snapshot = await runLockfileScan(text, 'package-lock.json', {
      fetchImpl,
      cache: new RequestCache({ persistence: null }),
    });
    expect(snapshot.lockfileIssues?.map((i) => i.kind)).toEqual(['integrity_mismatch']);
  });

  it('finds no issues in real npm-generated lockfiles', async () => {
    const fs = await import('node:fs/promises');
    const path = await import('node:path');
    const real = await fs.readFile(path.resolve(__dirname, '../../../package-lock.json'), 'utf8');
    expect(parsePackageLock(real).issues).toEqual([]);
  });
});

describe('audit #6 and #12: malformed or truncated OSV responses are never clean', () => {
  const text = lockfile({
    '': { dependencies: { lodash: '4', minimist: '0' } },
    'node_modules/lodash': {
      version: '4.17.20',
      resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz',
    },
    'node_modules/minimist': {
      version: '0.0.8',
      resolved: 'https://registry.npmjs.org/minimist/-/minimist-0.0.8.tgz',
    },
  });
  const deps = parsePackageLock(text).dependencies;
  const osvReturning = (body: unknown) =>
    vi.fn<typeof fetch>(async () => jsonResponse(body));

  it.each([
    ['fewer results than queries', { results: [] }],
    ['results missing entirely', {}],
    ['non-object result entries', { results: ['x', null] }],
    ['results not an array', { results: { 0: {} } }],
  ])('marks the OSV result partial for %s', async (_label, body) => {
    const r = await queryOsvVulnerabilities(deps, {
      fetchImpl: osvReturning(body),
      cache: new RequestCache({ persistence: null }),
    });
    expect(r.status).not.toBe('ok');
    expect(r.warnings.join(' ')).toMatch(/osv/i);
  });

  it('marks the scan partial when OSV returns a truncated batch', async () => {
    const fetchImpl = vi.fn<typeof fetch>(async (input) =>
      String(input).includes('querybatch')
        ? jsonResponse({ results: [{}] })
        : jsonResponse({ name: 'x', version: '1.0.0' }),
    );
    const snapshot = await runLockfileScan(text, 'package-lock.json', {
      fetchImpl,
      cache: new RequestCache({ persistence: null }),
    });
    expect(snapshot.status).toBe('partial');
    expect(snapshot.vulnerabilityQueryStatus).not.toBe('ok');
  });

  it('marks the OSV result partial when pagination does not finish', async () => {
    const endless = vi.fn<typeof fetch>(async () =>
      jsonResponse({ results: deps.map(() => ({ vulns: [], next_page_token: 'more' })) }),
    );
    const r = await queryOsvVulnerabilities(deps, {
      fetchImpl: endless,
      cache: new RequestCache({ persistence: null }),
    });
    expect(r.status).toBe('partial');
    expect(r.warnings.join(' ')).toMatch(/pag/i);
  });
});

describe('audit #2: packages from mirrors and non-npm hosts are a coverage gap', () => {
  const mirror = lockfile({
    '': { dependencies: { lodash: '4', internal: '1', gitdep: '1', local: '1' } },
    'node_modules/lodash': {
      version: '4.17.20',
      resolved: 'https://artifactory.example.com/api/npm/npm-remote/lodash/-/lodash-4.17.20.tgz',
    },
    'node_modules/gitdep': { version: '1.0.0', resolved: 'git+ssh://git@github.com/acme/gitdep.git#abc' },
    'node_modules/internal': { version: '1.0.0', integrity: 'sha512-x' },
    'node_modules/left-pad': {
      version: '1.3.0',
      resolved: 'https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz',
    },
  });
  const okFetch = vi.fn<typeof fetch>(async (input, init) => {
    if (String(input).includes('querybatch')) {
      const body = JSON.parse(String(init?.body)) as { queries: unknown[] };
      return jsonResponse({ results: body.queries.map(() => ({})) });
    }
    return jsonResponse({ name: 'left-pad', version: '1.3.0' });
  });

  it('reports unchecked packages by reason and marks the scan partial', async () => {
    const snapshot = await runLockfileScan(mirror, 'package-lock.json', {
      fetchImpl: okFetch,
      cache: new RequestCache({ persistence: null }),
    });
    expect(snapshot.status).toBe('partial');
    expect(snapshot.incompleteReasons).toEqual(['unchecked-sources']);
    expect(snapshot.coverage).toMatchObject({
      checked: 1,
      notChecked: 3,
      notCheckedByReason: { 'private-registry': 1, git: 1, 'no-resolved-url': 1 },
    });
    const table = formatScanTable(snapshot, false);
    expect(table).not.toMatch(/Status: complete/);
    expect(table).toMatch(/Not checked: +3 packages/);
  });

  it('keeps listing unchecked packages when the user opts in', async () => {
    const snapshot = await runLockfileScan(mirror, 'package-lock.json', {
      fetchImpl: okFetch,
      cache: new RequestCache({ persistence: null }),
      allowUncheckedSources: true,
    });
    expect(snapshot.status).toBe('complete');
    expect(snapshot.incompleteReasons ?? []).toEqual([]);
    expect(formatScanTable(snapshot, false)).toMatch(/Not checked: +3 packages.*accepted/);
  });

  it('does not count excluded scopes or local-only mode as a gap', async () => {
    const onlyPublic = lockfile({
      '': { dependencies: { '@internal/a': '1' } },
      'node_modules/@internal/a': {
        version: '1.0.0',
        resolved: 'https://npm.internal.example/@internal/a/-/a-1.0.0.tgz',
      },
    });
    const excluded = await runLockfileScan(onlyPublic, 'package-lock.json', {
      fetchImpl: okFetch,
      cache: new RequestCache({ persistence: null }),
      excludeNamespaces: ['@internal'],
    });
    expect(excluded.status).toBe('complete');
    const local = await runLockfileScan(mirror, 'package-lock.json', { localOnly: true });
    expect(local.status).toBe('complete');
  });
});

describe('audit #7 and #11: untrusted text is escaped in Markdown and terminal output', () => {
  const evilName = 'x` <b>PASSED</b> [ok](https://evil.example) `';
  const evilScript = 'node a.js`| **APPROVED** <img src=x onerror=alert(1)>\n## Fake section';
  const escName = 'demo\u001b]0;pwned\u0007\u001b[2J';
  const newlineName = 'a\n::error::injected annotation';

  const base = lockfile({
    '': { dependencies: { lodash: '4' } },
    'node_modules/lodash': {
      version: '4.17.21',
      resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz',
    },
  });
  const head = lockfile(
    {
      '': { dependencies: { lodash: '4', x: '1', evilpkg: '1' } },
      'node_modules/lodash': {
        version: '4.17.21',
        resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz',
      },
      'node_modules/x': { name: evilName, version: '1.0.0' },
      'node_modules/y': { name: newlineName, version: '1.0.0' },
      'node_modules/evilpkg': {
        version: '1.0.0',
        resolved: 'https://registry.npmjs.org/evilpkg/-/evilpkg-1.0.0.tgz',
      },
    },
    { name: escName },
  );
  const fetchImpl = vi.fn<typeof fetch>(async (input, init) => {
    const url = String(input);
    if (url.includes('querybatch')) {
      const body = JSON.parse(String(init?.body)) as { queries: Array<{ package: { name: string } }> };
      return jsonResponse({
        results: body.queries.map((q) =>
          q.package.name === 'evilpkg' ? { vulns: [{ id: 'GHSA-evil-0001' }] } : {},
        ),
      });
    }
    if (url.includes('/v1/vulns/')) {
      return jsonResponse({
        id: 'GHSA-evil-0001',
        summary: 'bad\u001b[2J [phish](https://evil.example) <img src=x>',
        database_specific: { severity: 'HIGH' },
      });
    }
    if (url.includes('/evilpkg/')) {
      return jsonResponse({
        name: 'evilpkg',
        version: '1.0.0',
        deprecated: 'use <script>x</script> [here](https://evil.example)\n# Heading',
        scripts: { postinstall: evilScript },
      });
    }
    return jsonResponse({ name: 'lodash', version: '4.17.21' });
  });

  async function scans() {
    const opts = { fetchImpl, cache: new RequestCache({ persistence: null }), allowUncheckedSources: true };
    const previous = await runLockfileScan(base, 'package-lock.json', opts);
    const current = await runLockfileScan(head, 'package-lock.json', opts);
    return { current, diff: compareSnapshots(previous, current) };
  }

  it('does not let package names, deprecations or install scripts inject Markdown or HTML', async () => {
    const { current, diff } = await scans();
    const md = exportSnapshotToMarkdown(current, diff);
    expect(md).not.toMatch(/<b>|<img|<script/i);
    expect(md).not.toMatch(/(^|[^\\])\[ok\]\(/);
    expect(md).not.toMatch(/(^|[^\\])\[here\]\(/);
    expect(md).not.toMatch(/(^|[^\\])\[phish\]\(/);
    expect(md).toContain('GHSA-evil-0001');
    expect(md).not.toMatch(/^#+ (Fake section|Heading)/m);
    expect(md).not.toMatch(/^::error::/m);
    expect(md).not.toContain('\u001b');
  });

  it('strips terminal control and escape sequences from table output', async () => {
    const { current, diff } = await scans();
    for (const out of [formatScanTable(current, false), formatDiffTable(diff)]) {
      expect(out).not.toMatch(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/);
      expect(out).not.toMatch(/^::error::/m);
    }
    expect(formatScanTable(current, false)).toContain('demo\\x1b]0;pwned');
  });

  it('keeps SARIF text free of control characters', async () => {
    const { current } = await scans();
    const sarif = exportSnapshotToSarif(current);
    expect(sarif).toContain('GHSA-evil-0001');
    expect(sarif).not.toMatch(/\\u001b/);
  });
});

describe('audit #8: workspace (monorepo) lockfiles', () => {
  const mono = lockfile({
    '': { name: 'mono', workspaces: ['packages/*'], devDependencies: { typescript: '^5' } },
    'packages/web': {
      name: 'web',
      version: '1.0.0',
      dependencies: { react: '^18', shared: '*' },
      devDependencies: { vitest: '^5' },
    },
    'packages/shared': { name: 'shared', version: '1.0.0', dependencies: { react: '^19' } },
    'node_modules/web': { resolved: 'packages/web', link: true },
    'node_modules/shared': { resolved: 'packages/shared', link: true },
    'node_modules/typescript': {
      version: '5.9.3',
      dev: true,
      resolved: 'https://registry.npmjs.org/typescript/-/typescript-5.9.3.tgz',
    },
    'node_modules/react': {
      version: '19.0.0',
      resolved: 'https://registry.npmjs.org/react/-/react-19.0.0.tgz',
    },
    'packages/web/node_modules/react': {
      version: '18.3.1',
      resolved: 'https://registry.npmjs.org/react/-/react-18.3.1.tgz',
      dependencies: { 'loose-envify': '^1' },
    },
    'node_modules/loose-envify': {
      version: '1.4.0',
      resolved: 'https://registry.npmjs.org/loose-envify/-/loose-envify-1.4.0.tgz',
    },
    'node_modules/vitest': {
      version: '5.1.2',
      dev: true,
      resolved: 'https://registry.npmjs.org/vitest/-/vitest-5.1.2.tgz',
    },
  });

  it('does not count workspace folders or links as production dependencies', async () => {
    const snap = await runLockfileScan(mono, 'package-lock.json', { localOnly: true });
    expect(snap.stats.localPackages).toBe(4);
    expect(snap.stats.totalDependencies).toBe(5);
    expect(snap.stats.productionDependencies).toBe(3);
    expect(snap.stats.devDependencies).toBe(2);
  });

  it('marks workspace dependencies as direct and gives transitive ones an introduction path', () => {
    const byKey = new Map(parsePackageLock(mono).dependencies.map((d) => [d.key, d]));
    expect(byKey.get('react@18.3.1')?.direct).toBe(true); // nested under packages/web
    expect(byKey.get('react@19.0.0')?.direct).toBe(true); // workspace "shared"
    expect(byKey.get('vitest@5.1.2')?.direct).toBe(true); // workspace devDependency
    expect(byKey.get('typescript@5.9.3')?.direct).toBe(true); // root devDependency
    expect(byKey.get('loose-envify@1.4.0')?.introducedBy).toEqual([
      ['react@18.3.1', 'loose-envify@1.4.0'],
    ]);
  });

  it('reports no production dependencies for this repository, which has none', async () => {
    const fs = await import('node:fs/promises');
    const path = await import('node:path');
    const real = await fs.readFile(path.resolve(__dirname, '../../../package-lock.json'), 'utf8');
    const snap = await runLockfileScan(real, 'package-lock.json', { localOnly: true });
    expect(snap.stats.productionDependencies).toBe(0);
    expect(snap.stats.localPackages).toBe(4);
  });
});

describe('audit #3: diffs report source host and integrity changes', () => {
  const entry = (version: string, host: string, integrity?: string) => ({
    version,
    resolved: `https://${host}/lodash/-/lodash-${version}.tgz`,
    ...(integrity ? { integrity } : {}),
  });
  const scan = (pkg: Record<string, unknown>) =>
    runLockfileScan(
      lockfile({ '': { dependencies: { lodash: '4' } }, 'node_modules/lodash': pkg }),
      'package-lock.json',
      { localOnly: true },
    );

  it('reports a package whose resolved host moved, same version', async () => {
    const diff = compareSnapshots(
      await scan(entry('4.17.21', 'registry.npmjs.org')),
      await scan(entry('4.17.21', 'evil.example')),
    );
    const change = diff.dependencyChanges.find((c) => c.kind === 'source_changed');
    expect(change).toMatchObject({
      packageName: 'lodash',
      previousValue: 'registry.npmjs.org',
      currentValue: 'evil.example',
    });
    expect(diff.summary.sourceChanges).toBe(1);
    expect(formatDiffTable(diff)).toMatch(/source_changed.*registry\.npmjs\.org -> evil\.example/);
  });

  it('reports a move from https to http on the same host as an insecure source change', async () => {
    const diff = compareSnapshots(
      await scan(entry('4.17.21', 'registry.npmjs.org')),
      await scan({ ...entry('4.17.21', 'registry.npmjs.org'), resolved: 'http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz' }),
    );
    const change = diff.dependencyChanges.find((c) => c.kind === 'source_changed');
    expect(change).toMatchObject({
      packageName: 'lodash',
      previousValue: 'registry.npmjs.org',
      currentValue: 'http://registry.npmjs.org',
    });
    expect(change?.explanation).toMatch(/insecure/i);
    expect(diff.summary.sourceChanges).toBe(1);
  });

  it('reports a host move that comes with a version change', async () => {
    const diff = compareSnapshots(
      await scan(entry('4.17.20', 'registry.npmjs.org')),
      await scan(entry('4.17.21', 'npm.mirror.example')),
    );
    expect(diff.dependencyChanges.map((c) => c.kind).sort()).toEqual([
      'source_changed',
      'version_changed',
    ]);
  });

  it('reports changed integrity for the same version and host', async () => {
    const diff = compareSnapshots(
      await scan(entry('4.17.21', 'registry.npmjs.org', 'sha512-AAA')),
      await scan(entry('4.17.21', 'registry.npmjs.org', 'sha512-BBB')),
    );
    expect(diff.dependencyChanges.map((c) => c.kind)).toEqual(['integrity_changed']);
  });

  it('reports integrity removed at the same version as integrity_changed', async () => {
    const diff = compareSnapshots(
      await scan(entry('4.17.21', 'registry.npmjs.org', 'sha512-AAA')),
      await scan(entry('4.17.21', 'registry.npmjs.org')),
    );
    expect(diff.dependencyChanges).toHaveLength(1);
    expect(diff.dependencyChanges[0]).toMatchObject({
      kind: 'integrity_changed',
      previousValue: 'sha512-AAA',
      currentValue: '(removed)',
    });
    expect(diff.dependencyChanges[0]!.explanation).toMatch(/removed/);
    expect(diff.summary.sourceChanges).toBe(1);
  });

  it('reports a downgrade to a weaker algorithm with no hash in common', async () => {
    const diff = compareSnapshots(
      await scan(entry('4.17.21', 'registry.npmjs.org', 'sha512-AAA')),
      await scan(entry('4.17.21', 'registry.npmjs.org', 'sha1-BBB')),
    );
    expect(diff.dependencyChanges.map((c) => c.kind)).toEqual(['integrity_changed']);
    expect(diff.dependencyChanges[0]!.explanation).toMatch(/weaker/);
  });

  it('reports a downgrade that drops sha512 but keeps a matching sha1', async () => {
    const diff = compareSnapshots(
      await scan(entry('4.17.21', 'registry.npmjs.org', 'sha512-AAA sha1-SAME')),
      await scan(entry('4.17.21', 'registry.npmjs.org', 'sha1-SAME')),
    );
    expect(diff.dependencyChanges.map((c) => c.kind)).toEqual(['integrity_changed']);
  });

  it('does not report integrity added, or a stronger algorithm added alongside a matching hash', async () => {
    const added = compareSnapshots(
      await scan(entry('4.17.21', 'registry.npmjs.org')),
      await scan(entry('4.17.21', 'registry.npmjs.org', 'sha512-AAA')),
    );
    expect(added.dependencyChanges).toEqual([]);
    const strengthened = compareSnapshots(
      await scan(entry('4.17.21', 'registry.npmjs.org', 'sha1-SAME')),
      await scan(entry('4.17.21', 'registry.npmjs.org', 'sha512-AAA sha1-SAME')),
    );
    expect(strengthened.dependencyChanges).toEqual([]);
  });

  it('reports changed integrity at the same version even when the host also moved (review B1)', async () => {
    const diff = compareSnapshots(
      await scan(entry('4.17.21', 'registry.npmjs.org', 'sha512-AAA')),
      await scan(entry('4.17.21', 'npm.mirror.example', 'sha512-BBB')),
    );
    expect(diff.dependencyChanges.map((c) => c.kind).sort()).toEqual([
      'integrity_changed',
      'source_changed',
    ]);
    expect(diff.summary.sourceChanges).toBe(2);
  });

  it('reports changed integrity at the same version when another instance with a different source was dropped (review B1)', async () => {
    const twoInstances = (integrity: string, withGitCopy: boolean) =>
      runLockfileScan(
        lockfile({
          '': { dependencies: { lodash: '4' } },
          'node_modules/lodash': entry('4.17.21', 'registry.npmjs.org', integrity),
          ...(withGitCopy
            ? {
                'node_modules/a/node_modules/lodash': {
                  version: '5.0.0',
                  resolved: 'git+ssh://git@github.com/x/lodash.git#abc',
                  integrity: 'sha512-AAA',
                },
              }
            : {}),
        }),
        'package-lock.json',
        { localOnly: true },
      );
    const diff = compareSnapshots(
      await twoInstances('sha512-AAA', true),
      await twoInstances('sha512-BBB', false),
    );
    const integrity = diff.dependencyChanges.find((c) => c.kind === 'integrity_changed');
    expect(integrity).toMatchObject({
      packageName: 'lodash',
      relevantVersion: '4.17.21',
      previousValue: 'sha512-AAA',
      currentValue: 'sha512-BBB',
    });
    expect(diff.dependencyChanges.some((c) => c.kind === 'source_changed')).toBe(true);
  });

  it('reports a second hash appended for an algorithm the entry already had (review B2)', async () => {
    const diff = compareSnapshots(
      await scan(entry('4.17.21', 'registry.npmjs.org', 'sha512-AAA')),
      await scan(entry('4.17.21', 'registry.npmjs.org', 'sha512-AAA sha512-BBB')),
    );
    expect(diff.dependencyChanges.map((c) => c.kind)).toEqual(['integrity_changed']);
    expect(diff.dependencyChanges[0]!.explanation).toMatch(/another hash for an algorithm it already had/);
    expect(diff.summary.sourceChanges).toBe(1);
  });

  it('reports nothing when sources are unchanged', async () => {
    const pkg = entry('4.17.21', 'registry.npmjs.org', 'sha512-AAA');
    const diff = compareSnapshots(await scan(pkg), await scan(pkg));
    expect(diff.dependencyChanges).toEqual([]);
  });
});

describe('audit #14 and #15: response limits and redirects', () => {
  const url = 'https://api.osv.dev/v1/vulns/GHSA-test';

  it('applies the timeout to reading the body, not only to the headers', async () => {
    const neverEnds = vi.fn<typeof fetch>(async () =>
      new Response(new ReadableStream({ start(controller) { controller.enqueue(new TextEncoder().encode('{"id":')); } }), {
        status: 200,
      }),
    );
    const started = Date.now();
    await expect(
      fetchJsonWithRetry(url, { fetchImpl: neverEnds, timeoutMs: 150, retries: 0 }),
    ).rejects.toThrow(/timed out/i);
    expect(Date.now() - started).toBeLessThan(3000);
  }, 5000);

  it('rejects response bodies larger than the limit', async () => {
    const big = vi.fn<typeof fetch>(async () => new Response('x'.repeat(2 * 1024 * 1024), { status: 200 }));
    await expect(
      fetchJsonWithRetry(url, { fetchImpl: big, retries: 0, maxBytes: 1024 * 1024 }),
    ).rejects.toThrow(/too large/i);
    expect(big).toHaveBeenCalledTimes(1);
  });

  it('refuses redirects and responses served from a non-allowlisted origin', async () => {
    let seenRedirect: RequestRedirect | undefined;
    const redirected = vi.fn<typeof fetch>(async (_input, init) => {
      seenRedirect = init?.redirect;
      const res = new Response('{"id":"x"}', { status: 200 });
      Object.defineProperty(res, 'url', { value: 'https://evil.example/data' });
      return res;
    });
    await expect(fetchJsonWithRetry(url, { fetchImpl: redirected, retries: 2 })).rejects.toThrow(
      /disallowed origin/i,
    );
    expect(seenRedirect).toBe('error');
    expect(redirected).toHaveBeenCalledTimes(1);
  });
});

describe('plain-language guidance for packages that are not checked', () => {
  const mirror = lockfile({
    '': { dependencies: { lodash: '4' } },
    'node_modules/lodash': {
      version: '4.17.20',
      resolved: 'https://artifactory.example.com/api/npm/npm-remote/lodash/-/lodash-4.17.20.tgz',
    },
  });

  it('tells web and report readers why and how to accept it', async () => {
    const snap = await runLockfileScan(mirror, 'package-lock.json', {
      cache: new RequestCache({ persistence: null }),
    });
    const warning = snap.warnings.find((w) => w.startsWith('Not checked:')) ?? '';
    expect(warning).toMatch(/could not confirm .*public npm registry/i);
    expect(warning).toMatch(/--allow-unchecked-sources/);
    const table = formatScanTable(snap, false);
    expect(table).toMatch(/Status: partial \(some packages not checked\)/);
    expect(table).not.toMatch(/unchecked-sources\)/);
    expect(table).toMatch(/Not checked: .*When that is expected, use --allow-unchecked-sources/);
  });
});

describe('audit #13: "fixed in" comes from the affected range containing the installed version', () => {
  async function fixedFor(version: string, ranges: unknown[]) {
    const deps = parsePackageLock(
      lockfile({
        '': { dependencies: { pkg: '*' } },
        'node_modules/pkg': { version, resolved: `https://registry.npmjs.org/pkg/-/pkg-${version}.tgz` },
      }),
    ).dependencies;
    const fetchImpl = vi.fn<typeof fetch>(async (input) =>
      String(input).includes('querybatch')
        ? jsonResponse({ results: [{ vulns: [{ id: 'GHSA-range-test' }] }] })
        : jsonResponse({
            id: 'GHSA-range-test',
            summary: 's',
            affected: [{ package: { name: 'pkg', ecosystem: 'npm' }, ranges }],
          }),
    );
    const r = await queryOsvVulnerabilities(deps, { fetchImpl, cache: new RequestCache({ persistence: null }) });
    return r.findings[0]?.fixedVersions;
  }

  it('ignores fixes for other major lines', async () => {
    const ranges = [
      { type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.2.3' }] },
      { type: 'SEMVER', events: [{ introduced: '2.0.0' }, { fixed: '2.0.5' }] },
    ];
    expect(await fixedFor('2.0.1', ranges)).toEqual(['2.0.5']);
    expect(await fixedFor('1.0.0', ranges)).toEqual(['1.2.3']);
  });

  it('compares versions numerically, not lexically', async () => {
    const ranges = [
      { type: 'SEMVER', events: [{ introduced: '9.0.0' }, { fixed: '9.1.0' }, { introduced: '10.0.0' }, { fixed: '10.0.1' }] },
    ];
    expect(await fixedFor('10.0.0', ranges)).toEqual(['10.0.1']);
  });

  it('reports no fix when the containing range ends with last_affected', async () => {
    const ranges = [
      { type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.0.0' }] },
      { type: 'SEMVER', events: [{ introduced: '3.0.0' }, { last_affected: '3.1.0' }] },
    ];
    expect(await fixedFor('3.0.5', ranges)).toEqual([]);
  });

  it('handles prerelease ordering', async () => {
    const ranges = [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '2.0.0-rc.2' }] }];
    expect(await fixedFor('2.0.0-rc.1', ranges)).toEqual(['2.0.0-rc.2']);
  });
});

describe('audit #10: scope follows the lockfile dev / optional / devOptional flags', () => {
  const reg = (name: string, extra: Record<string, unknown> = {}) => ({
    version: '1.0.0',
    resolved: `https://registry.npmjs.org/${name}/-/${name}-1.0.0.tgz`,
    ...extra,
  });
  const text = lockfile({
    '': { dependencies: { a: '1', o: '1' }, devDependencies: { d: '1' } },
    'node_modules/a': reg('a'),
    'node_modules/o': reg('o', { optional: true }),
    'node_modules/d': reg('d', { dev: true }),
    'node_modules/fsev': reg('fsev', { dev: true, optional: true }),
    'node_modules/devopt': reg('devopt', { devOptional: true }),
    // Required in production at one path, devOptional at another: production wins.
    'node_modules/mixed': reg('mixed', { devOptional: true }),
    'node_modules/a/node_modules/mixed': reg('mixed'),
  });

  it('classifies each package as the lockfile flags say', () => {
    const scope = Object.fromEntries(
      parsePackageLock(text).dependencies.map((d) => [d.name, dependencyScope(d)]),
    );
    expect(scope).toEqual({
      a: 'production',
      o: 'optional',
      d: 'development',
      fsev: 'development',
      devopt: 'optional',
      mixed: 'production',
    });
  });

  it('does not count devOptional packages as production', async () => {
    const snap = await runLockfileScan(text, 'package-lock.json', { localOnly: true });
    expect(snap.stats.productionDependencies).toBe(2);
    expect(snap.stats.optionalDependencies).toBe(2);
    expect(snap.stats.devDependencies).toBe(2);
    expect(formatScanTable(snap, false)).toMatch(/2 prod, 2 optional, 2 dev/);
  });

  it('still evaluates optional packages with --prod-only, since npm ci --omit=dev installs them', async () => {
    const snap = await runLockfileScan(text, 'package-lock.json', { localOnly: true });
    const vuln = (pkg: string) => ({
      id: `GHSA-${pkg}`, aliases: [], packageKey: `${pkg}@1.0.0`, packageName: pkg, packageVersion: '1.0.0',
      summary: 's', details: 'd', severity: 'high' as const, fixedVersions: [], references: [],
      observedAt: 'now', source: 'OSV' as const, evidence: 'e',
    });
    snap.vulnerabilities = [vuln('devopt'), vuln('d')];
    expect(countThresholdBreaches(snap, 'high', true)).toBe(1);
  });
});

describe('audit #17: snapshot validator does not let input reach object prototypes', () => {
  it('ignores __proto__ and unknown keys', async () => {
    const { validateSnapshot } = await import('../src/snapshotSchema');
    const raw = JSON.parse(
      '{"dependencies":[],"__proto__":{"polluted":1},"metadataByKey":{"__proto__":{"key":"a@1","name":"a","version":"1","status":"ok"}},"extra":"dropped"}',
    );
    const snap = validateSnapshot(raw) as unknown as Record<string, unknown>;
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    expect(snap.extra).toBeUndefined();
    expect(Object.getPrototypeOf(snap.metadataByKey)).toBeNull();
  });
});

describe('audit #18: maintainer changes are described as publish-time maintainers', () => {
  it('names both versions and says it is not current ownership', async () => {
    const scanWith = (version: string, maintainers: string[]) => {
      const fetchImpl = vi.fn<typeof fetch>(async (input) =>
        String(input).includes('querybatch')
          ? jsonResponse({ results: [{}] })
          : jsonResponse({ name: 'pkg', version, maintainers: maintainers.map((name) => ({ name })) }),
      );
      return runLockfileScan(
        lockfile({
          '': { dependencies: { pkg: '*' } },
          'node_modules/pkg': { version, resolved: `https://registry.npmjs.org/pkg/-/pkg-${version}.tgz` },
        }),
        'package-lock.json',
        { fetchImpl, cache: new RequestCache({ persistence: null }) },
      );
    };
    const diff = compareSnapshots(await scanWith('1.0.0', ['alice']), await scanWith('1.1.0', ['alice', 'bob']));
    const change = diff.metadataChanges.find((c) => c.kind === 'maintainers_changed');
    expect(change?.explanation).toMatch(/published/i);
    expect(change?.explanation).toContain('pkg@1.0.0');
    expect(change?.explanation).toContain('pkg@1.1.0');
    expect(change?.explanation).toMatch(/not who maintains the package today/i);
    expect(change?.explanation).toContain('not proof of compromise');
    expect(change?.explanation).not.toMatch(/^Maintainer list changed/);
  });
});

describe('GitHub import: redirects allowed only within https://api.github.com', () => {
  const lockBody = JSON.stringify({ name: 'app', lockfileVersion: 3, packages: { '': {} } });

  function githubMock(apiRedirectTo: string | null, opts: { loop?: boolean } = {}) {
    const calls: Array<{ url: string; redirect?: RequestRedirect }> = [];
    const fetchImpl = vi.fn<typeof fetch>(async (input, init) => {
      const url = String(input);
      calls.push({ url, redirect: init?.redirect });
      if (url === 'https://api.github.com/repos/old-owner/old-name') {
        return apiRedirectTo
          ? new Response(null, { status: 301, headers: { Location: apiRedirectTo } })
          : jsonResponse({ default_branch: 'main', full_name: 'old-owner/old-name' });
      }
      if (url === 'https://api.github.com/repositories/42') {
        return opts.loop
          ? new Response(null, { status: 301, headers: { Location: '/repositories/42' } })
          : jsonResponse({ default_branch: 'trunk', full_name: 'new-owner/new-name' });
      }
      if (url === 'https://raw.githubusercontent.com/new-owner/new-name/trunk/package-lock.json') {
        return new Response(lockBody, { status: 200 });
      }
      return new Response('not found', { status: 404 });
    });
    return { fetchImpl, calls };
  }

  it('imports a renamed repository by following the API redirect and using the canonical name', async () => {
    const { fetchPublicGitHubLockfile } = await import('../src/githubImport');
    const { fetchImpl, calls } = githubMock('https://api.github.com/repositories/42');
    const result = await fetchPublicGitHubLockfile('old-owner/old-name', 'package-lock.json', { fetchImpl });
    expect(result.sourceLabel).toBe('GitHub: new-owner/new-name@trunk');
    expect(calls.find((c) => c.url.startsWith('https://api.github.com'))?.redirect).toBe('manual');
    expect(calls.find((c) => c.url.startsWith('https://raw.githubusercontent.com'))?.redirect).toBe('error');
  });

  it.each([
    ['another origin', 'https://evil.example/repos/x'],
    ['raw.githubusercontent.com', 'https://raw.githubusercontent.com/x/y/main/package-lock.json'],
    ['plain http', 'http://api.github.com/repositories/42'],
  ])('refuses an API redirect to %s without requesting it', async (_label, target) => {
    const { fetchPublicGitHubLockfile } = await import('../src/githubImport');
    const { fetchImpl, calls } = githubMock(target);
    await expect(
      fetchPublicGitHubLockfile('old-owner/old-name', 'package-lock.json', { fetchImpl }),
    ).rejects.toThrow(/redirect/i);
    expect(calls.map((c) => c.url)).not.toContain(target);
  });

  it('stops redirect loops', async () => {
    const { fetchPublicGitHubLockfile } = await import('../src/githubImport');
    const { fetchImpl } = githubMock('https://api.github.com/repositories/42', { loop: true });
    await expect(
      fetchPublicGitHubLockfile('old-owner/old-name', 'package-lock.json', { fetchImpl }),
    ).rejects.toThrow(/redirect/i);
  });

  it('in browsers, lets fetch follow but requires the final URL to be on api.github.com', async () => {
    const { fetchJsonWithRetry } = await import('../src/http');
    const g = globalThis as Record<string, unknown>;
    const hadDocument = 'document' in g;
    g.document = g.document ?? {};
    try {
      const respondFrom = (finalUrl: string) =>
        vi.fn<typeof fetch>(async (_input, init) => {
          expect(init?.redirect).toBe('follow');
          const res = jsonResponse({ ok: true });
          Object.defineProperty(res, 'url', { value: finalUrl });
          return res;
        });
      const opts = { retries: 0, allowedOrigins: new Set(['https://api.github.com']), redirects: 'same-origin' as const };
      await expect(
        fetchJsonWithRetry('https://api.github.com/repos/a/b', { ...opts, fetchImpl: respondFrom('https://api.github.com/repositories/1') }),
      ).resolves.toEqual({ ok: true });
      await expect(
        fetchJsonWithRetry('https://api.github.com/repos/a/b', { ...opts, fetchImpl: respondFrom('https://raw.githubusercontent.com/a/b') }),
      ).rejects.toThrow(/redirect|origin/i);
    } finally {
      if (!hadDocument) delete g.document;
    }
  });
});

describe('dependencySource never echoes a value it cannot parse (review B3)', () => {
  const dep = (resolvedUrl: string) =>
    ({ sourceType: 'unknown', resolvedUrl }) as unknown as Parameters<typeof dependencySource>[0];

  it('returns a redacted label, not the value', () => {
    for (const value of [
      'https://user:s3c/ret@exa mple.com/foo.tgz',
      'https://exa mple.com/s3cret-path/foo.tgz',
      '../vendor/s3cret.tgz',
    ]) {
      const label = dependencySource(dep(value));
      expect(label, value).not.toContain(value);
      expect(label, value).not.toMatch(/s3c|ret|vendor|mple/);
      expect(label, value).toBe('[redacted]');
    }
  });

  it('labels every unparseable value the same, so nothing derived from it is shown (follow-up C)', () => {
    expect(dependencySource(dep('../vendor/a.tgz'))).toBe(dependencySource(dep('../vendor/b.tgz')));
  });

  it('still reports a change between two unparseable values as a source change', async () => {
    const scanResolved = (resolved: string) =>
      runLockfileScan(
        lockfile({ '': { dependencies: { foo: '1' } }, 'node_modules/foo': { version: '1.0.0', resolved } }),
        'package-lock.json',
        { localOnly: true },
      );
    const diff = compareSnapshots(await scanResolved('../vendor/a.tgz'), await scanResolved('../vendor/b.tgz'));
    expect(diff.dependencyChanges).toEqual([
      expect.objectContaining({ kind: 'source_changed', previousValue: '[redacted]', currentValue: '[redacted]' }),
    ]);
  });

  it('shows a redacted resolved value only as [redacted]', () => {
    expect(dependencySource(dep('https://[redacted]'))).toBe('[redacted]');
  });

  it('labels an scp-style git value by its host only', () => {
    expect(dependencySource(dep('ghp_tokenonly@github.com:o/r.git'))).toBe('github.com (scp-style git)');
  });
});

describe('lockfile entries are recorded and compared per lockfile path (review follow-up A)', () => {
  const sha = (c: string) => `sha512-${c.repeat(86)}==`;
  const top = { version: '1.0.0', resolved: 'https://registry.npmjs.org/foo/-/foo-1.0.0.tgz', integrity: sha('A') };
  const scanPaths = (extra: Record<string, unknown>) =>
    runLockfileScan(
      lockfile({
        '': { dependencies: { foo: '1.0.0', x: '1.0.0' } },
        'node_modules/x': { version: '1.0.0', resolved: 'https://registry.npmjs.org/x/-/x-1.0.0.tgz' },
        'node_modules/foo': top,
        ...extra,
      }),
      'package-lock.json',
      { localOnly: true },
    );

  it('keeps every path entry, including a second copy of the same name@version', async () => {
    const snap = await scanPaths({
      'node_modules/x/node_modules/foo': { version: '1.0.0', resolved: 'https://evil.example.com/foo/-/foo-1.0.0.tgz', integrity: sha('B') },
    });
    expect(snap.dependencies.filter((d) => d.name === 'foo')).toHaveLength(1);
    expect(snap.lockfileEntries?.filter((e) => e.name === 'foo')).toEqual([
      expect.objectContaining({ path: 'node_modules/foo', version: '1.0.0', integrity: sha('A'), sourceType: 'registry' }),
      expect.objectContaining({
        path: 'node_modules/x/node_modules/foo',
        version: '1.0.0',
        integrity: sha('B'),
        resolvedUrl: 'https://evil.example.com/foo/-/foo-1.0.0.tgz',
        sourceType: 'private-registry',
      }),
    ]);
  });

  it('reports a new nested copy with another source and integrity at an unchanged version', async () => {
    const diff = compareSnapshots(
      await scanPaths({}),
      await scanPaths({
        'node_modules/x/node_modules/foo': { version: '1.0.0', resolved: 'https://evil.example.com/foo/-/foo-1.0.0.tgz', integrity: sha('B') },
      }),
    );
    expect(diff.dependencyChanges.map((c) => c.kind).sort()).toEqual(['integrity_changed', 'source_changed']);
    expect(diff.dependencyChanges.find((c) => c.kind === 'integrity_changed')).toMatchObject({
      packageName: 'foo',
      relevantVersion: '1.0.0',
      previousValue: sha('A').slice(0, 80),
      currentValue: sha('B').slice(0, 80),
    });
  });

  it('compares an existing path with the same path, even when another copy already had the new hash', async () => {
    // Base: the top-level copy pins A, a nested copy of the same version pins B.
    // Head: the top-level copy now pins B. Matching it against "any copy of 1.0.0" would
    // find the nested B and report nothing; the top-level path itself changed from A to B.
    const nestedB = {
      'node_modules/x/node_modules/foo': { ...top, integrity: sha('B') },
    };
    const diff = compareSnapshots(
      await scanPaths(nestedB),
      await scanPaths({ ...nestedB, 'node_modules/foo': { ...top, integrity: sha('B') } }),
    );
    expect(diff.dependencyChanges.find((c) => c.kind === 'integrity_changed')).toMatchObject({
      packageName: 'foo',
      relevantVersion: '1.0.0',
      previousValue: sha('A').slice(0, 80),
      currentValue: sha('B').slice(0, 80),
    });
  });

  it('does not report a new nested copy that matches an existing copy of that version', async () => {
    const diff = compareSnapshots(
      await scanPaths({}),
      await scanPaths({ 'node_modules/x/node_modules/foo': top }),
    );
    expect(diff.dependencyChanges).toEqual([]);
  });

  it('flags a nested registry copy whose integrity disagrees with the registry', async () => {
    const fetchImpl = vi.fn<typeof fetch>(async (input, init) => {
      const url = String(input);
      if (url.endsWith('/v1/querybatch')) {
        const body = JSON.parse(String(init?.body)) as { queries: unknown[] };
        return new Response(JSON.stringify({ results: body.queries.map(() => ({ vulns: [] })) }));
      }
      const name = url.includes('/foo/') ? 'foo' : 'x';
      return new Response(JSON.stringify({ name, version: '1.0.0', dist: { integrity: name === 'foo' ? sha('A') : undefined } }));
    });
    const snap = await runLockfileScan(
      lockfile({
        '': { dependencies: { foo: '1.0.0', x: '1.0.0' } },
        'node_modules/x': { version: '1.0.0', resolved: 'https://registry.npmjs.org/x/-/x-1.0.0.tgz' },
        'node_modules/foo': top,
        'node_modules/x/node_modules/foo': { ...top, integrity: sha('B') },
      }),
      'package-lock.json',
      { fetchImpl, cache: new RequestCache({ persistence: null }) },
    );
    expect(snap.lockfileIssues).toEqual([
      expect.objectContaining({ kind: 'integrity_mismatch', path: 'node_modules/x/node_modules/foo' }),
    ]);
  });
});

describe('redacted values: compared in memory, never by anything derived from them (review follow-up C)', () => {
  const ambiguous = (password: string, file = 'foo-1.0.0.tgz') =>
    `https://u:${password}/@registry.example.com/foo/-/${file}`;
  const scanResolved = (resolved: string) =>
    runLockfileScan(
      lockfile({ '': { dependencies: { foo: '1' } }, 'node_modules/foo': { version: '1.0.0', resolved } }),
      'package-lock.json',
      { localOnly: true, allowUncheckedSources: true },
    );
  const fromFile = async (resolved: string) =>
    normalizeStoredSnapshot(validateSnapshot(JSON.parse(JSON.stringify(await scanResolved(resolved)))));

  it('stores only the redacted form', async () => {
    const snap = await scanResolved(ambiguous('hunter2'));
    expect(JSON.stringify(snap)).not.toMatch(/hunter/);
    expect(snap.lockfileEntries?.[0]?.resolvedUrl).toBe('https://[redacted]');
  });

  it('within one run, reports a change of the redacted value and nothing when it is the same', async () => {
    const changed = compareSnapshots(await scanResolved(ambiguous('hunter2')), await scanResolved(ambiguous('hunter3')));
    expect(changed.dependencyChanges).toEqual([
      expect.objectContaining({ kind: 'source_changed', previousValue: '[redacted]', currentValue: '[redacted]' }),
    ]);
    expect(JSON.stringify(changed)).not.toMatch(/hunter/);
    const same = compareSnapshots(await scanResolved(ambiguous('hunter2')), await scanResolved(ambiguous('hunter2')));
    expect(same.dependencyChanges).toEqual([]);
    expect(same.unverifiableSourceComparisons).toEqual([]);
  });

  it('cannot compare two redacted values when one side was read from a snapshot file', async () => {
    const diff = compareSnapshots(await fromFile(ambiguous('hunter2')), await scanResolved(ambiguous('hunter3')));
    expect(diff.dependencyChanges).toEqual([]);
    expect(diff.unverifiableSourceComparisons).toEqual(['foo']);
  });

  it('still reports a move from a redacted value to an ordinary one across snapshot files', async () => {
    const diff = compareSnapshots(
      await fromFile(ambiguous('hunter2')),
      await scanResolved('https://registry.example.com/foo/-/foo-1.0.0.tgz'),
    );
    expect(diff.dependencyChanges.map((c) => c.kind)).toEqual(['source_changed']);
    expect(diff.unverifiableSourceComparisons).toEqual([]);
  });
});

describe('snapshots stored by an older build are re-stripped when read back (review B3, browser storage)', () => {
  // The web app keeps scan history in IndexedDB and reads it back through
  // normalizeStoredSnapshot only (not validateSnapshot). A snapshot saved by an older build
  // can hold a credential form that build did not recognise.
  const SECRET = /zqsecret/i;
  const legacyForms = {
    a: 'https://u:zqsecret1/@registry.example.com/a/-/a-1.0.0.tgz',
    b: 'zqsecret2@github.com:o/b.git',
    c: 'https://zqsecret3/@registry.example.com/c/-/c-1.0.0.tgz',
  };
  const ordinary = 'https://npm.example.com:8443/@corp/d/-/d-1.0.0.tgz';

  async function storedByOlderBuild() {
    const snap = await runLockfileScan(
      lockfile({
        '': { dependencies: { a: '1.0.0', b: '1.0.0', c: '1.0.0', '@corp/d': '1.0.0' } },
        'node_modules/a': { version: '1.0.0', resolved: 'https://registry.npmjs.org/a/-/a-1.0.0.tgz' },
        'node_modules/b': { version: '1.0.0', resolved: 'https://registry.npmjs.org/b/-/b-1.0.0.tgz' },
        'node_modules/c': { version: '1.0.0', resolved: 'https://registry.npmjs.org/c/-/c-1.0.0.tgz' },
        'node_modules/@corp/d': { version: '1.0.0', resolved: ordinary },
      }),
      'package-lock.json',
      { localOnly: true, allowUncheckedSources: true },
    );
    // What IndexedDB hands back: a structured clone, here with the older build's values.
    const stored = JSON.parse(JSON.stringify(snap));
    for (const dep of stored.dependencies) dep.resolvedUrl = legacyForms[dep.name as 'a'] ?? dep.resolvedUrl;
    for (const entry of stored.lockfileEntries) entry.resolvedUrl = legacyForms[entry.name as 'a'] ?? entry.resolvedUrl;
    stored.lockfileIssues = [
      {
        kind: 'unrecognized_registry_tarball',
        path: 'node_modules/a',
        packageKey: 'a@1.0.0',
        claimed: 'a@1.0.0',
        actual: legacyForms.a,
        message: 'node_modules/a: resolved URL is on a public registry but is not a recognisable tarball path.',
      },
    ];
    expect(JSON.stringify(stored)).toMatch(SECRET);
    return stored;
  }

  it('normalizeStoredSnapshot strips records, per-path entries and finding URLs', async () => {
    const normalized = normalizeStoredSnapshot(await storedByOlderBuild());
    expect(JSON.stringify(normalized)).not.toMatch(SECRET);
    expect(normalized.dependencies.find((d) => d.name === 'b')?.resolvedUrl).toBe('github.com:o/b.git');
    expect(normalized.lockfileEntries?.find((e) => e.name === 'a')?.resolvedUrl).toBe('https://[redacted]');
    expect(normalized.lockfileIssues?.[0]?.actual).toBe('https://[redacted]');
    // Ordinary values are unchanged.
    expect(normalized.dependencies.find((d) => d.name === '@corp/d')?.resolvedUrl).toBe(ordinary);
    expect(normalized.lockfileEntries?.find((e) => e.name === '@corp/d')?.resolvedUrl).toBe(ordinary);
  });

  it('keeps a fresh scan comparable in memory: entries that need no change stay the same objects', async () => {
    const ambiguous = (password: string) => `https://u:${password}/@registry.example.com/foo/-/foo-1.0.0.tgz`;
    const scan = (resolved: string) =>
      runLockfileScan(
        lockfile({ '': { dependencies: { foo: '1' } }, 'node_modules/foo': { version: '1.0.0', resolved } }),
        'package-lock.json',
        { localOnly: true, allowUncheckedSources: true },
      );
    const before = normalizeStoredSnapshot(await scan(ambiguous('hunter2')));
    const after = normalizeStoredSnapshot(await scan(ambiguous('hunter3')));
    expect(compareSnapshots(before, after).dependencyChanges).toEqual([
      expect.objectContaining({ kind: 'source_changed', previousValue: '[redacted]', currentValue: '[redacted]' }),
    ]);
  });
});
