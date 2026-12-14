// Same-version lockfile changes the host label cannot show: a different resolved URL on the
// same host, and an entry newly marked as running install scripts.
import { describe, expect, it } from 'vitest';
import { RequestCache } from '../src/cache';
import { compareSnapshots } from '../src/diffEngine';
import { parseAllowedSources, runSourceGate } from '../src/gate';
import { runLockfileScan } from '../src/scanner';
import { validateSnapshot } from '../src/snapshotSchema';
import type { ScanSnapshot } from '../src/types';

const SHA512 = `sha512-${'A'.repeat(86)}==`;
const REG = 'https://registry.npmjs.org';

interface Entry {
  name?: string;
  version?: string;
  resolved?: string;
  hasInstallScript?: boolean;
  optional?: boolean;
}

function lock(entry: Entry): string {
  const name = entry.name ?? 'alpha';
  const version = entry.version ?? '1.0.0';
  const tarballName = name.includes('/') ? name.split('/')[1] : name;
  return JSON.stringify({
    name: 'fixture',
    lockfileVersion: 3,
    packages: {
      '': { dependencies: { [name]: version } },
      [`node_modules/${name}`]: {
        version,
        resolved: entry.resolved ?? `${REG}/${name}/-/${tarballName}-${version}.tgz`,
        integrity: SHA512,
        ...(entry.hasInstallScript === undefined ? {} : { hasInstallScript: entry.hasInstallScript }),
        ...(entry.optional ? { optional: true } : {}),
      },
    },
  });
}

async function scan(entry: Entry): Promise<ScanSnapshot> {
  return runLockfileScan(lock(entry), 'package-lock.json', {
    localOnly: true,
    allowUncheckedSources: true,
    cache: new RequestCache({ persistence: null }),
  });
}

async function diffOf(before: Entry, after: Entry) {
  const previous = await scan(before);
  const current = await scan(after);
  return { diff: compareSnapshots(previous, current), previous, current };
}

const wording = {
  allowedSources: '--allowed-sources',
  baseline: 'the baseline snapshot',
  integrityOff: 'Use --no-fail-on-integrity-change to only warn.',
  sourceOff: 'Use --no-fail-on-source-change to only warn.',
};
const gateOptions = {
  allowedSources: parseAllowedSources('registry.npmjs.org'),
  failOnIntegrityChange: true,
  failOnSourceChange: true,
};

function kinds(diff: ReturnType<typeof compareSnapshots>): string[] {
  return diff.dependencyChanges.map((c) => c.kind);
}

describe('a resolved URL that changes on the same host at the same version', () => {
  it('is reported when a query string is added, and fails the source check', async () => {
    const { diff, current } = await diffOf({}, { resolved: `${REG}/alpha/-/alpha-1.0.0.tgz?x=1` });
    expect(kinds(diff)).toEqual(['resolved_url_changed']);
    const change = diff.dependencyChanges[0]!;
    expect(change).toMatchObject({
      classification: 'security',
      packageName: 'alpha',
      relevantVersion: '1.0.0',
      previousValue: 'registry.npmjs.org (previous tarball URL)',
      currentValue: 'registry.npmjs.org (different tarball URL)',
    });
    // The URL itself is never shown.
    expect(JSON.stringify(change)).not.toContain('x=1');
    expect(diff.summary.sourceChanges).toBe(1);

    const outcome = runSourceGate(diff, current, gateOptions, wording);
    expect(outcome.failed).toBe(true);
    expect(outcome.messages).toEqual([
      {
        level: 'error',
        text: expect.stringMatching(
          /^Resolved URL changed on the same host without a version change, compared with the baseline snapshot: alpha@1\.0\.0\..* Use --no-fail-on-source-change to only warn\.$/,
        ),
      },
    ]);
    const warnOnly = runSourceGate(diff, current, { ...gateOptions, failOnSourceChange: false }, wording);
    expect(warnOnly.failed).toBe(false);
    expect(warnOnly.messages[0]?.level).toBe('warning');
  });

  it('is reported when an escaped slash in a scoped tarball path becomes a real slash', async () => {
    const { diff } = await diffOf(
      { name: '@scope/alpha', resolved: `${REG}/@scope%2Falpha/-/alpha-1.0.0.tgz` },
      { name: '@scope/alpha', resolved: `${REG}/@scope/alpha/-/alpha-1.0.0.tgz` },
    );
    expect(kinds(diff)).toContain('resolved_url_changed');
  });

  it('is reported when the query string changes, comparing the raw values in memory only', async () => {
    const { diff } = await diffOf(
      { resolved: `${REG}/alpha/-/alpha-1.0.0.tgz?token=one` },
      { resolved: `${REG}/alpha/-/alpha-1.0.0.tgz?token=two` },
    );
    expect(kinds(diff)).toEqual(['resolved_url_changed']);
    expect(JSON.stringify(diff)).not.toMatch(/token=|one|two/);
  });

  it('against a snapshot file, sees an added query string but keeps no query content', async () => {
    const { previous, current } = await diffOf({}, { resolved: `${REG}/alpha/-/alpha-1.0.0.tgz?token=secret` });
    const savedCurrent = JSON.stringify(current);
    expect(savedCurrent).not.toContain('secret');
    expect(savedCurrent).toContain('"resolvedHasQuery":true');
    const baselineFromFile = validateSnapshot(JSON.parse(JSON.stringify(previous)));
    expect(kinds(compareSnapshots(baselineFromFile, current))).toEqual(['resolved_url_changed']);

    // Both sides with a query and the baseline read from a file: the content cannot be
    // compared, because it was never stored. A known limit, not a pass.
    const { previous: p2, current: c2 } = await diffOf(
      { resolved: `${REG}/alpha/-/alpha-1.0.0.tgz?a=1` },
      { resolved: `${REG}/alpha/-/alpha-1.0.0.tgz?a=2` },
    );
    expect(kinds(compareSnapshots(validateSnapshot(JSON.parse(JSON.stringify(p2))), c2))).toEqual([]);
  });

  it('is not reported for provably equivalent spellings', async () => {
    for (const resolved of [
      'https://REGISTRY.npmjs.org/alpha/-/alpha-1.0.0.tgz',
      'https://registry.npmjs.org:443/alpha/-/alpha-1.0.0.tgz',
      'https://registry.npmjs.org/%61lpha/-/alpha-1.0.0.tgz',
    ]) {
      const { diff } = await diffOf({}, { resolved });
      expect(kinds(diff), resolved).not.toContain('resolved_url_changed');
    }
    const { diff } = await diffOf(
      { name: '@scope/alpha', resolved: `${REG}/@scope%2falpha/-/alpha-1.0.0.tgz` },
      { name: '@scope/alpha', resolved: `${REG}/@scope%2Falpha/-/alpha-1.0.0.tgz` },
    );
    expect(kinds(diff)).not.toContain('resolved_url_changed');
  });

  it('is not reported for a version bump, which moves the URL legitimately', async () => {
    const { diff } = await diffOf({}, { version: '1.0.1' });
    expect(kinds(diff)).toEqual(['version_changed']);
  });

  it('leaves a host change to the source check, without a second finding', async () => {
    const { diff } = await diffOf({}, { resolved: 'https://registry.npmjs.com/alpha/-/alpha-1.0.0.tgz' });
    expect(kinds(diff)).toEqual(['source_changed']);
  });
});

describe('an entry newly marked as running install scripts at the same version', () => {
  it('is reported as a security change and a warning that never fails the check', async () => {
    const { diff, current } = await diffOf({}, { hasInstallScript: true });
    expect(kinds(diff)).toEqual(['install_script_flag_added']);
    expect(diff.dependencyChanges[0]).toMatchObject({
      classification: 'security',
      packageName: 'alpha',
      relevantVersion: '1.0.0',
      previousValue: 'hasInstallScript not set',
      currentValue: 'hasInstallScript: true',
    });
    const outcome = runSourceGate(diff, current, gateOptions, wording);
    expect(outcome.failed).toBe(false);
    expect(outcome.messages).toEqual([
      {
        level: 'warning',
        text: expect.stringMatching(
          /^Newly marked as running install scripts without a version change, compared with the baseline snapshot: alpha@1\.0\.0\..*does not fail the check\.$/,
        ),
      },
    ]);
  });

  it('is reported for a platform-specific optional entry too', async () => {
    const { diff } = await diffOf({ optional: true }, { optional: true, hasInstallScript: true });
    expect(kinds(diff)).toEqual(['install_script_flag_added']);
  });

  it('is not reported when the flag was already set, is cleared, or comes with a new version', async () => {
    expect(kinds((await diffOf({ hasInstallScript: true }, { hasInstallScript: true })).diff)).toEqual([]);
    expect(kinds((await diffOf({ hasInstallScript: true }, {})).diff)).toEqual([]);
    expect(kinds((await diffOf({}, { version: '1.0.1', hasInstallScript: true })).diff)).toEqual(['version_changed']);
  });

  it('is not reported against a snapshot file that never recorded the flag', async () => {
    const { previous, current } = await diffOf({}, { hasInstallScript: true });
    const raw = JSON.parse(JSON.stringify(previous)) as { dependencies: Record<string, unknown>[] };
    for (const dep of raw.dependencies) delete dep.hasInstallScriptInLockfile;
    const oldBaseline = validateSnapshot(raw);
    expect(oldBaseline.dependencies.every((d) => d.hasInstallScriptInLockfile === undefined)).toBe(true);
    expect(kinds(compareSnapshots(oldBaseline, current))).toEqual([]);

    // A snapshot that did record it keeps the value through a round trip.
    const recorded = validateSnapshot(JSON.parse(JSON.stringify(previous)));
    expect(recorded.dependencies.find((d) => d.name === 'alpha')?.hasInstallScriptInLockfile).toBe(false);
    expect(kinds(compareSnapshots(recorded, current))).toEqual(['install_script_flag_added']);
  });
});
