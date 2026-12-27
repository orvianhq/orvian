import { describe, expect, it, vi } from 'vitest';
import { RequestCache } from '../src/cache';
import { computeCvssV3BaseScore } from '../src/cvss';
import { assertAllowedUpstreamUrl } from '../src/http';
import { fetchNpmPackageMetadata } from '../src/npmClient';
import { queryOsvVulnerabilities } from '../src/osvClient';
import { runLockfileScan } from '../src/scanner';
import type { DependencyRecord } from '../src/types';

function makeResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function makeDep(overrides: Partial<DependencyRecord> = {}): DependencyRecord {
  const name = overrides.name ?? 'lodash';
  const resolvedVersion = overrides.resolvedVersion ?? '4.17.20';
  return {
    key: `${name}@${resolvedVersion}`,
    name,
    resolvedVersion,
    direct: true,
    dev: false,
    optional: false,
    peer: false,
    bundled: false,
    extraneous: false,
    aliasNames: [],
    sourceType: 'registry',
    paths: [`node_modules/${name}`],
    introducedBy: [[`${name}@${resolvedVersion}`]],
    dependsOnKeys: [],
    versionCountForPackage: 1,
    ...overrides,
  };
}

describe('OSV vulnerability matching', () => {
  it('computes accurate CVSS v3.1 base scores', () => {
    expect(
      computeCvssV3BaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'),
    ).toBe(9.8);
    expect(
      computeCvssV3BaseScore('CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H'),
    ).toBe(7.2);
  });

  it('blocks requests to disallowed origins and non-HTTPS schemes', () => {
    expect(() => assertAllowedUpstreamUrl('https://evil.example.com/data')).toThrow(
      /disallowed origin/i,
    );
    expect(() => assertAllowedUpstreamUrl('http://api.osv.dev/v1/querybatch')).toThrow(
      /non-HTTPS/i,
    );
    expect(() => assertAllowedUpstreamUrl('https://api.osv.dev/v1/querybatch')).not.toThrow();
  });

  it('matches advisories, excludes withdrawn advisories and skips private-registry / excluded namespaces', async () => {
    const queriedNames: string[] = [];
    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = String(input);
      if (url === 'https://api.osv.dev/v1/querybatch') {
        const body = JSON.parse(String(init?.body)) as { queries: Array<{ package: { name: string } }> };
        for (const q of body.queries) queriedNames.push(q.package.name);
        return makeResponse({
          results: [
            {
              vulns: [{ id: 'GHSA-active-1' }, { id: 'GHSA-withdrawn-2' }],
            },
          ],
        });
      }
      if (url === 'https://api.osv.dev/v1/vulns/GHSA-active-1') {
        return makeResponse({
          id: 'GHSA-active-1',
          aliases: ['CVE-2021-23337'],
          summary: 'Command Injection in lodash',
          details: 'Detailed explanation.',
          severity: [
            { type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H' },
          ],
          affected: [
            {
              package: { name: 'lodash', ecosystem: 'npm' },
              ranges: [{ events: [{ introduced: '0' }, { fixed: '4.17.21' }] }],
            },
          ],
          references: [
            { type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-active-1' },
            { type: 'WEB', url: 'javascript:alert(1)' },
          ],
        });
      }
      if (url === 'https://api.osv.dev/v1/vulns/GHSA-withdrawn-2') {
        return makeResponse({
          id: 'GHSA-withdrawn-2',
          withdrawn: '2025-01-01T00:00:00Z',
          summary: 'Withdrawn advisory',
        });
      }
      return makeResponse({}, 404);
    });

    const cache = new RequestCache({ persistence: null });
    const result = await queryOsvVulnerabilities(
      [
        makeDep({ name: 'lodash', resolvedVersion: '4.17.20' }),
        makeDep({ name: '@internal/secret', resolvedVersion: '1.0.0' }),
        makeDep({ name: '@corp/sdk', resolvedVersion: '2.0.0', sourceType: 'private-registry' }),
      ],
      {
        fetchImpl: fetchMock,
        cache,
        excludeNamespaces: ['@internal'],
        now: () => '2026-01-01T00:00:00.000Z',
      },
    );

    expect(queriedNames).toEqual(['lodash']);
    expect(result.status).toBe('ok');
    expect(result.withdrawnFiltered).toBe(1);
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]?.id).toBe('GHSA-active-1');
    expect(result.findings[0]?.severity).toBe('high');
    expect(result.findings[0]?.cvssScore).toBe(7.2);
    expect(result.findings[0]?.fixedVersions).toEqual(['4.17.21']);
    expect(result.findings[0]?.references.some((r) => r.url.startsWith('javascript:'))).toBe(false);
  });

  it('marks vulnerability status unavailable when OSV batch fails', async () => {
    const fetchMock = vi.fn<typeof fetch>(async () => makeResponse({ error: 'down' }, 500));
    const cache = new RequestCache({ persistence: null });

    const result = await queryOsvVulnerabilities([makeDep()], {
      fetchImpl: fetchMock,
      cache,
    });

    expect(result.status).toBe('unavailable');
    expect(result.findings).toEqual([]);
    expect(result.warnings.length).toBeGreaterThan(0);
  });
});

describe('npm metadata, caching, local-only mode, partial failures and cancellation', () => {
  it('fetches metadata, handles 404 gracefully and caches valid responses', async () => {
    let lodashCalls = 0;
    const fetchMock = vi.fn<typeof fetch>(async (input) => {
      const url = String(input);
      if (url.includes('/lodash/4.17.20')) {
        lodashCalls++;
        return makeResponse({
          name: 'lodash',
          version: '4.17.20',
          deprecated: 'Please upgrade',
          maintainers: [{ name: 'jdalton' }, { name: 'mathias' }],
          scripts: { postinstall: 'node setup.js', test: 'mocha' },
          license: 'MIT',
        });
      }
      return makeResponse({ error: 'not found' }, 404);
    });

    const cache = new RequestCache({ persistence: null });
    const deps = [
      makeDep({ name: 'lodash', resolvedVersion: '4.17.20' }),
      makeDep({ name: 'private-pkg', resolvedVersion: '1.0.0' }),
      makeDep({ name: 'local-pkg', resolvedVersion: 'local', sourceType: 'local' }),
      makeDep({ name: '@corp/priv', resolvedVersion: '1.0.0', sourceType: 'private-registry' }),
    ];

    const first = await fetchNpmPackageMetadata(deps, {
      fetchImpl: fetchMock,
      cache,
      now: () => '2026-01-01T00:00:00.000Z',
    });

    expect(first['lodash@4.17.20']?.status).toBe('ok');
    expect(first['lodash@4.17.20']?.deprecated).toBe('Please upgrade');
    expect(first['lodash@4.17.20']?.maintainers).toEqual(['jdalton', 'mathias']);
    expect(first['lodash@4.17.20']?.installScripts).toEqual({ postinstall: 'node setup.js' });
    expect(first['private-pkg@1.0.0']?.status).toBe('unavailable');
    expect(first['local-pkg@local']?.status).toBe('skipped');
    expect(first['@corp/priv@1.0.0']?.status).toBe('skipped');

    await fetchNpmPackageMetadata([deps[0]!], { fetchImpl: fetchMock, cache });
    expect(lodashCalls).toBe(1);
  });

  it('performs zero external network requests in local-only inventory mode', async () => {
    const fetchMock = vi.fn<typeof fetch>(() => {
      throw new Error('fetch should not be called in local-only mode');
    });

    const lockfile = JSON.stringify({
      name: 'offline-app',
      lockfileVersion: 3,
      packages: {
        '': { name: 'offline-app', dependencies: { lodash: '4.17.21' } },
        'node_modules/lodash': { version: '4.17.21', license: 'MIT' },
      },
    });

    const snap = await runLockfileScan(lockfile, 'package-lock.json', {
      localOnly: true,
      fetchImpl: fetchMock,
    });

    expect(fetchMock).not.toHaveBeenCalled();
    expect(snap.localOnly).toBe(true);
    expect(snap.status).toBe('complete');
    expect(snap.vulnerabilityQueryStatus).toBe('skipped');
    expect(snap.stats.totalDependencies).toBe(1);
    expect(snap.stats.metadataSkipped).toBe(1);
  });

  it('deduplicates concurrent cache fetches', async () => {
    const cache = new RequestCache({ persistence: null });
    let executions = 0;
    const fetcher = async () => {
      executions++;
      await new Promise((r) => setTimeout(r, 20));
      return { ok: true };
    };

    const [a, b, c] = await Promise.all([
      cache.getOrFetch('shared-key', 60_000, fetcher),
      cache.getOrFetch('shared-key', 60_000, fetcher),
      cache.getOrFetch('shared-key', 60_000, fetcher),
    ]);

    expect(executions).toBe(1);
    expect(a).toEqual({ ok: true });
    expect(b).toEqual({ ok: true });
    expect(c).toEqual({ ok: true });
  });

  it('supports request cancellation during an active scan', async () => {
    const controller = new AbortController();
    const lockfile = JSON.stringify({
      name: 'cancel-test',
      lockfileVersion: 3,
      packages: {
        '': { name: 'cancel-test', dependencies: { lodash: '4.17.20' } },
        'node_modules/lodash': {
          version: '4.17.20',
          resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz',
        },
      },
    });

    const slowFetch = vi.fn<typeof fetch>((_input, init) => {
      return new Promise((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => {
          reject(new DOMException('Aborted', 'AbortError'));
        });
      });
    });

    const scanPromise = runLockfileScan(lockfile, 'package-lock.json', {
      signal: controller.signal,
      cache: new RequestCache({ persistence: null }),
      fetchImpl: slowFetch,
    });

    setTimeout(() => controller.abort(), 15);
    const result = await scanPromise;
    expect(result.status).toBe('cancelled');
    expect(result.dependencies).toHaveLength(1);
  });

  it('reports partial status when npm metadata fails for a package instead of claiming complete', async () => {
    const lockfile = JSON.stringify({
      name: 'partial-test',
      lockfileVersion: 3,
      packages: {
        '': { name: 'partial-test', dependencies: { okpkg: '1.0.0', failpkg: '1.0.0' } },
        'node_modules/okpkg': {
          version: '1.0.0',
          resolved: 'https://registry.npmjs.org/okpkg/-/okpkg-1.0.0.tgz',
        },
        'node_modules/failpkg': {
          version: '1.0.0',
          resolved: 'https://registry.npmjs.org/failpkg/-/failpkg-1.0.0.tgz',
        },
      },
    });

    const fetchMock = vi.fn<typeof fetch>(async (input) => {
      const url = String(input);
      if (url === 'https://api.osv.dev/v1/querybatch') {
        return makeResponse({ results: [{}, {}] });
      }
      if (url.includes('/okpkg/1.0.0')) {
        return makeResponse({ name: 'okpkg', version: '1.0.0', maintainers: [{ name: 'alice' }] });
      }
      return makeResponse({ error: 'not found' }, 404);
    });

    const snap = await runLockfileScan(lockfile, 'package-lock.json', {
      cache: new RequestCache({ persistence: null }),
      fetchImpl: fetchMock,
    });

    expect(snap.status).toBe('partial');
    expect(snap.stats.metadataChecked).toBe(1);
    expect(snap.stats.metadataUnavailable).toBe(1);
    expect(snap.warnings.some((w) => w.includes('Metadata unavailable'))).toBe(true);
  });
});

describe('OSV identity and nested response validation', () => {
  it.each([{ vulns: {} }, { vulns: [null] }, { vulns: [{ id: '../bad' }] }, { next_page_token: 42 }])(
    'does not report malformed nested results as clean %#', async (entry) => {
      const result = await queryOsvVulnerabilities([makeDep()], {
        fetchImpl: async () => makeResponse({ results: [entry] }),
      });
      expect(result.status).not.toBe('ok');
      expect(result.warnings.length).toBeGreaterThan(0);
    },
  );

  it('keeps valid batch hits when the detail ID disagrees and rejects unrelated withdrawals', async () => {
    const result = await queryOsvVulnerabilities([makeDep()], {
      cache: new RequestCache({ persistence: null }),
      fetchImpl: async (url) => makeResponse(String(url).endsWith('/querybatch')
        ? { results: [{ vulns: [{ id: 'GHSA-one' }, {}] }] }
        : { id: 'GHSA-other', withdrawn: '2025-01-01T00:00:00Z' }),
    });
    expect(result.status).toBe('partial');
    expect(result.findings).toMatchObject([{ id: 'GHSA-one', severity: 'unknown' }]);
    expect(result.withdrawnFiltered).toBe(0);
  });
});

it('rejects a cached OSV withdrawal for a different identity without dropping the batch hit', async () => {
  const cache = new RequestCache({ persistence: null });
  await cache.set('osv:vuln:GHSA-one', { id: 'GHSA-other', withdrawn: '2025-01-01T00:00:00Z' }, 60000);
  const fetchImpl = vi.fn(async () => makeResponse({ results: [{ vulns: [{ id: 'GHSA-one' }] }] }));
  const result = await queryOsvVulnerabilities([makeDep()], { cache, fetchImpl });
  expect(fetchImpl).toHaveBeenCalledTimes(1);
  expect(result.status).toBe('partial');
  expect(result.withdrawnFiltered).toBe(0);
  expect(result.findings).toMatchObject([{ id: 'GHSA-one', severity: 'unknown' }]);
});

it('reports partial coverage on a malformed OSV batch even with zero findings and full metadata', async () => {
  const scan = await runLockfileScan(JSON.stringify({
    lockfileVersion: 3, packages: { '': {}, 'node_modules/widget': {
      version: '1.0.0', resolved: 'https://registry.npmjs.org/widget/-/widget-1.0.0.tgz',
    } },
  }), 'package-lock.json', {
    cache: new RequestCache({ persistence: null }),
    fetchImpl: async url => makeResponse(String(url).endsWith('/querybatch')
      ? { results: [{ vulns: [null] }] } : { name: 'widget', version: '1.0.0' }),
  });
  expect(scan.stats).toMatchObject({ metadataChecked: 1, totalVulnerabilities: 0 });
  expect(scan.status).toBe('partial');
  expect(scan.incompleteReasons).toContain('upstream');
});
