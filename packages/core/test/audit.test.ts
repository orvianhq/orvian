// Regression tests for findings in the internal security audit (2026-12-04).
import { describe, expect, it, vi } from 'vitest';
import { RequestCache } from '../src/cache';
import { parsePackageLock } from '../src/lockfileParser';
import { runLockfileScan } from '../src/scanner';
import { formatScanTable } from '../src/formatters';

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
