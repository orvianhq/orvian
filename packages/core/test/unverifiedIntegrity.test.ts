import { describe, expect, it, vi } from 'vitest';
import { RequestCache } from '../src/cache';
import { compareSnapshots } from '../src/diffEngine';
import { exportSnapshotToMarkdown } from '../src/exporter';
import { formatDiffTable } from '../src/formatters';
import { parseAllowedSources, runSourceGate } from '../src/gate';
import { runLockfileScan } from '../src/scanner';

const SHA1 = `sha1-${'C'.repeat(27)}=`;
const SHA512_X = `sha512-${'X'.repeat(86)}==`;
const SHA512_Y = `sha512-${'Y'.repeat(86)}==`;
const SHA256 = `sha256-${'Z'.repeat(43)}=`;

function lock(host: string, integrity?: string): string {
  return JSON.stringify({
    name: 'u',
    lockfileVersion: 3,
    packages: {
      '': { dependencies: { lodash: '4.17.21' } },
      'node_modules/lodash': {
        version: '4.17.21',
        resolved: `https://${host}/lodash/-/lodash-4.17.21.tgz`,
        ...(integrity ? { integrity } : {}),
      },
    },
  });
}

/** OSV without advisories; the npm registry publishes `registryIntegrity` (or nothing). */
function registry(registryIntegrity?: string) {
  return vi.fn<typeof fetch>(async (input, init) => {
    const url = String(input);
    const json = (b: unknown) => new Response(JSON.stringify(b), { status: 200 });
    if (url.endsWith('/v1/querybatch')) {
      const body = JSON.parse(String(init?.body)) as { queries: unknown[] };
      return json({ results: body.queries.map(() => ({ vulns: [] })) });
    }
    return json({
      name: 'lodash',
      version: '4.17.21',
      ...(registryIntegrity ? { dist: { integrity: registryIntegrity } } : {}),
    });
  });
}

async function diffOf(
  host: string,
  before: string | undefined,
  after: string | undefined,
  mode: { localOnly: true } | { localOnly: false; registryIntegrity?: string },
) {
  const options = (fetchImpl?: typeof fetch) => ({
    localOnly: mode.localOnly,
    allowUncheckedSources: true,
    cache: new RequestCache({ persistence: null }),
    fetchImpl,
  });
  const fetchImpl = mode.localOnly ? undefined : registry(mode.registryIntegrity);
  const previous = await runLockfileScan(lock(host, before), 'package-lock.json', options(fetchImpl));
  const current = await runLockfileScan(lock(host, after), 'package-lock.json', options(fetchImpl));
  return { diff: compareSnapshots(previous, current), current };
}

describe('a stronger-algorithm hash that cannot be verified against the npm registry', () => {
  it('is listed for a local-only scan, without becoming an integrity change', async () => {
    for (const after of [SHA512_X, `${SHA1} ${SHA512_X}`, SHA256]) {
      const { diff } = await diffOf('registry.npmjs.org', SHA1, after, { localOnly: true });
      expect(diff.dependencyChanges, after).toEqual([]);
      expect(diff.unverifiedIntegrityUpgrades, after).toEqual([
        {
          packageName: 'lodash',
          version: '4.17.21',
          algorithm: after === SHA256 ? 'sha256' : 'sha512',
          reason: 'local-only scan: the npm registry was not asked',
        },
      ]);
    }
  });

  it('is listed for a package on a mirror, in every mode', async () => {
    for (const mode of [{ localOnly: true } as const, { localOnly: false, registryIntegrity: SHA512_X } as const]) {
      const { diff } = await diffOf('npm.example.com', SHA1, SHA512_X, mode);
      expect(diff.unverifiedIntegrityUpgrades).toEqual([
        {
          packageName: 'lodash',
          version: '4.17.21',
          algorithm: 'sha512',
          reason: 'not resolved from the public npm registry',
        },
      ]);
    }
  });

  it('is listed when the registry publishes no hash of that algorithm', async () => {
    const { diff } = await diffOf('registry.npmjs.org', SHA1, SHA512_X, { localOnly: false, registryIntegrity: SHA1 });
    expect(diff.unverifiedIntegrityUpgrades).toEqual([
      expect.objectContaining({ packageName: 'lodash', reason: 'the npm registry publishes no sha512 hash for this version' }),
    ]);
  });

  it('is not listed when the npm registry publishes the same hash', async () => {
    const { diff, current } = await diffOf('registry.npmjs.org', SHA1, SHA512_X, { localOnly: false, registryIntegrity: `${SHA1} ${SHA512_X}` });
    expect(current.lockfileIssues).toEqual([]);
    expect(diff.unverifiedIntegrityUpgrades).toEqual([]);
  });

  it('is not listed for unchanged integrity, added integrity, or a same-algorithm change', async () => {
    const cases: Array<[string | undefined, string | undefined]> = [
      [SHA512_X, SHA512_X],
      [undefined, SHA512_X],
      [SHA1, SHA1],
      [`${SHA1} ${SHA512_X}`, SHA512_X],
    ];
    for (const [before, after] of cases) {
      const { diff } = await diffOf('registry.npmjs.org', before, after, { localOnly: true });
      expect(diff.unverifiedIntegrityUpgrades, `${before} -> ${after}`).toEqual([]);
    }
    // Reported as integrity_changed instead (a conflict on sha512), not as unverified.
    const conflict = await diffOf('registry.npmjs.org', SHA512_X, SHA512_Y, { localOnly: true });
    expect(conflict.diff.unverifiedIntegrityUpgrades).toEqual([]);
    expect(conflict.diff.dependencyChanges.map((c) => c.kind)).toEqual(['integrity_changed']);
  });

  it('is shown in the Markdown summary and the comparison table', async () => {
    const { diff, current } = await diffOf('registry.npmjs.org', SHA1, SHA512_X, { localOnly: true });
    expect(exportSnapshotToMarkdown(current, diff)).toMatch(/Unverified integrity hashes[\s\S]*lodash@4\.17\.21.*sha512.*local-only/);
    expect(formatDiffTable(diff)).toMatch(/Unverified integrity hashes \(1\):\n.*lodash@4\.17\.21: new sha512 hash not verified \(local-only/);
  });

  it('gives a warning that names the package, and fails only when asked to', async () => {
    const { diff, current } = await diffOf('npm.example.com', SHA1, SHA512_X, { localOnly: true });
    const wording = {
      allowedSources: 'allowed-sources',
      baseline: 'the base branch',
      integrityOff: 'Set fail-on-integrity-change: false to only warn.',
      sourceOff: 'Set fail-on-source-change: false to only warn.',
      unverifiedOn: 'Set fail-on-unverified-integrity: true to fail on this.',
      unverifiedOff: 'Set fail-on-unverified-integrity: false to only warn.',
    };
    const options = {
      allowedSources: parseAllowedSources('registry.npmjs.org,npm.example.com'),
      failOnIntegrityChange: true,
      failOnSourceChange: true,
    };
    const byDefault = runSourceGate(diff, current, options, wording);
    expect(byDefault.failed).toBe(false);
    expect(byDefault.messages).toEqual([
      {
        level: 'warning',
        text: expect.stringMatching(
          /^Unverified integrity hash, compared with the base branch: lodash@4\.17\.21 \(new sha512 hash; not resolved from the public npm registry\)\. .*npm verifies the tarball against the strongest algorithm only.* Set fail-on-unverified-integrity: true to fail on this\.$/,
        ),
      },
    ]);
    const strict = runSourceGate(diff, current, { ...options, failOnUnverifiedIntegrity: true }, wording);
    expect(strict.failed).toBe(true);
    expect(strict.messages[0]).toMatchObject({ level: 'error', text: expect.stringMatching(/Set fail-on-unverified-integrity: false to only warn\.$/) });
  });
});
