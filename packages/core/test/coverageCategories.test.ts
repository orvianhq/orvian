// Coverage categories (which packages may be looked up, and why not) and the
// "no longer checked" rule for baseline advisories the current scan could not look up.
import { describe, expect, it } from 'vitest';
import { RequestCache } from '../src/cache';
import { checkBasis, CLI_GUIDANCE, computeCoverage, coverageLine, dependencyCheckStatus, uncheckedGuidance, uncheckedReason } from '../src/coverage';
import { compareSnapshots } from '../src/diffEngine';
import { exportSnapshotToJson, exportSnapshotToMarkdown, exportSnapshotToSarif } from '../src/exporter';
import { formatDiffTable, formatScanTable } from '../src/formatters';
import { runSourceGate, type SourceGateWording } from '../src/gate';
import { parsePackageLock } from '../src/lockfileParser';
import { runLockfileScan, type RunScanOptions } from '../src/scanner';
import type { DependencyRecord } from '../src/types';

const tgz = (name: string, version: string, host = 'registry.npmjs.org') =>
  `https://${host}/${name}/-/${name.split('/').pop()}-${version}.tgz`;

function lock(packages: Record<string, Record<string, unknown>>, rootDeps: string[] = []): string {
  return JSON.stringify({
    name: 'fixture',
    version: '1.0.0',
    lockfileVersion: 3,
    packages: {
      '': { name: 'fixture', version: '1.0.0', dependencies: Object.fromEntries(rootDeps.map((d) => [d, '*'])) },
      ...packages,
    },
  });
}

function dep(deps: readonly DependencyRecord[], name: string, version?: string): DependencyRecord {
  const found = deps.find((d) => d.name === name && (!version || d.resolvedVersion === version));
  if (!found) throw new Error(`no ${name}`);
  return found;
}

describe('classifying entries without a resolved URL', () => {
  const parsed = parsePackageLock(
    lock(
      {
        // A public registry package and what its tarball bundles (two levels deep).
        'node_modules/parent': { version: '1.0.0', resolved: tgz('parent', '1.0.0'), integrity: 'sha512-AAAA' },
        'node_modules/parent/node_modules/inner': { version: '2.0.0', inBundle: true },
        'node_modules/parent/node_modules/inner/node_modules/deep': { version: '3.0.0', inBundle: true },
        // A package from a private registry and what it bundles.
        'node_modules/corp': { version: '1.0.0', resolved: tgz('corp', '1.0.0', 'npm.example.com'), integrity: 'sha512-BBBB' },
        'node_modules/corp/node_modules/@corp/secret': { version: '1.0.0', inBundle: true },
        // Bundled by the project itself (root bundleDependencies).
        'node_modules/selfbundled': { version: '1.0.0', inBundle: true },
        // npm alias (npm:real@1.0.0) and a plain entry, neither with a resolved URL.
        'node_modules/my-alias': { name: 'real', version: '1.0.0' },
        'node_modules/plain': { version: '1.0.0' },
        // Other sources.
        'node_modules/gitdep': { version: '1.0.0', resolved: 'git+ssh://git@github.com/o/r.git#abc' },
        'node_modules/filedep': { version: '1.0.0', resolved: 'file:../filedep' },
        'node_modules/odd': { version: '1.0.0', resolved: 'https://registry.npmjs.org/odd/not-a-tarball' },
        // Workspace and its link.
        'packages/ws': { version: '0.0.0', dependencies: { plain: '*' } },
        'node_modules/ws': { resolved: 'packages/ws', link: true },
      },
      ['parent', 'corp', 'selfbundled', 'my-alias', 'gitdep', 'filedep', 'odd'],
    ),
  );
  const deps = parsed.dependencies;

  it('records why each entry has no source', () => {
    expect(dep(deps, 'inner').unresolvedKind).toBe('bundled-public');
    expect(dep(deps, 'deep').unresolvedKind).toBe('bundled-public');
    expect(dep(deps, '@corp/secret').unresolvedKind).toBe('bundled-nonpublic');
    expect(dep(deps, 'selfbundled').unresolvedKind).toBe('bundled-unknown');
    expect(dep(deps, 'real').unresolvedKind).toBe('alias');
    expect(dep(deps, 'plain').unresolvedKind).toBe('no-resolved');
    expect(dep(deps, 'parent').unresolvedKind).toBeUndefined();
  });

  it('checks bundled copies of a public registry package without any flag', () => {
    expect(checkBasis(dep(deps, 'inner'))).toBe('bundled');
    expect(checkBasis(dep(deps, 'deep'))).toBe('bundled');
  });

  it('never checks a copy bundled in a non-public package, even when assuming public', () => {
    const secret = dep(deps, '@corp/secret');
    expect(checkBasis(secret, { assumePublicUnresolved: true })).toBeUndefined();
    expect(uncheckedReason(secret, { assumePublicUnresolved: true })).toBe('bundled');
  });

  it('gives each unchecked category its own reason', () => {
    expect(uncheckedReason(dep(deps, 'selfbundled'))).toBe('bundled');
    expect(uncheckedReason(dep(deps, 'real'))).toBe('alias');
    expect(uncheckedReason(dep(deps, 'plain'))).toBe('no-resolved-url');
    expect(uncheckedReason(dep(deps, 'gitdep'))).toBe('git');
    expect(uncheckedReason(dep(deps, 'filedep'))).toBe('file');
    expect(uncheckedReason(dep(deps, 'corp'))).toBe('private-registry');
    expect(uncheckedReason(dep(deps, 'odd'))).toBe('unrecognized-source');
  });

  it('assumes public only for entries with no recorded source, and only on request', () => {
    const on = { assumePublicUnresolved: true };
    for (const name of ['selfbundled', 'real', 'plain']) {
      expect(checkBasis(dep(deps, name))).toBeUndefined();
      expect(checkBasis(dep(deps, name), on)).toBe('assumed-public');
    }
    for (const name of ['gitdep', 'filedep', 'corp', 'odd']) expect(checkBasis(dep(deps, name), on)).toBeUndefined();
  });

  it('says what to do for each kind of unchecked package', () => {
    const c = computeCoverage(deps, []);
    expect(uncheckedGuidance(c, {}, CLI_GUIDANCE)).toEqual([
      '3 of them record no source. If they come from the public npm registry (registry.npmjs.org), re-run with --assume-public-unresolved to check them; their names and versions are then sent to OSV and npm, and results are labelled assumed public.',
      '1 resolves from a private registry, mirror or other host, which Orvian does not query. Review them where they are hosted.',
      '4 come from git, a file path, a bundle inside a non-public package or an unrecognised source, which cannot be looked up. Review them by hand.',
      'Once the rest is expected, re-run with --allow-unchecked-sources to accept it; the packages stay listed as not checked.',
    ]);
    const assumed = computeCoverage(deps, [], { assumePublicUnresolved: true });
    expect(uncheckedGuidance(assumed, { assumePublicUnresolved: true }, CLI_GUIDANCE)[0]).toMatch(/^1 resolves from a private registry/);
  });

  it('counts every category in the coverage summary', () => {
    expect(computeCoverage(deps, [])).toEqual({
      checked: 3,
      checkedBundled: 2,
      assumedPublic: 0,
      notChecked: 8,
      notCheckedByReason: {
        bundled: 2,
        alias: 1,
        'no-resolved-url': 1,
        git: 1,
        file: 1,
        'private-registry': 1,
        'unrecognized-source': 1,
      },
      assumableUnresolved: 3,
      excludedByScope: 0,
      local: 2,
    });
    const assumed = computeCoverage(deps, [], { assumePublicUnresolved: true });
    expect(assumed).toMatchObject({ checked: 6, assumedPublic: 3, notChecked: 5 });
    expect(coverageLine({ coverage: assumed })).toBe(
      'Coverage: 6 of 11 third-party packages checked (2 bundled in public registry packages; 3 assumed public (no resolved URL)); 5 not checked (private registry, mirror or other host: 1, git: 1, file or tarball path: 1, bundled, origin not proven: 1, unrecognised source: 1); 2 workspace or link entries (project code)',
    );
  });

  it('keeps a name@version unproven when any of its copies is unproven', () => {
    const mixed = parsePackageLock(
      lock({
        'node_modules/parent': { version: '1.0.0', resolved: tgz('parent', '1.0.0') },
        'node_modules/parent/node_modules/shared': { version: '1.0.0', inBundle: true },
        'node_modules/shared': { version: '1.0.0' },
      }, ['parent', 'shared']),
    ).dependencies;
    expect(dep(mixed, 'shared').unresolvedKind).toBe('no-resolved');
    expect(checkBasis(dep(mixed, 'shared'))).toBeUndefined();
  });

  it('reports each package check in JSON output', () => {
    const snap = { localOnly: false, excludedNamespaces: ['@corp'], assumePublicUnresolved: false };
    expect(dependencyCheckStatus(dep(deps, 'inner'), snap)).toEqual({ checked: true, basis: 'bundled' });
    expect(dependencyCheckStatus(dep(deps, '@corp/secret'), snap)).toEqual({ checked: false, reason: 'excluded-by-scope' });
    expect(dependencyCheckStatus(dep(deps, 'plain'), snap)).toEqual({ checked: false, reason: 'no-resolved-url' });
    expect(dependencyCheckStatus(dep(deps, 'plain'), { ...snap, localOnly: true })).toEqual({
      checked: false,
      reason: 'local-only',
    });
  });
});

// --- Advisories that can no longer be checked (item 1) ---

const ADVISORY = 'GHSA-aaaa-bbbb-cccc';

/** OSV reports ADVISORY for vuln@1.0.0 and nothing else; npm returns an empty manifest. */
function osvFetch(options: { failBatch?: boolean } = {}) {
  const sent: string[] = [];
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (url === 'https://api.osv.dev/v1/querybatch') {
      if (options.failBatch) return new Response('{}', { status: 500 });
      const body = JSON.parse(String(init?.body)) as { queries: Array<{ package: { name: string }; version: string }> };
      sent.push(...body.queries.map((q) => `${q.package.name}@${q.version}`));
      return new Response(
        JSON.stringify({
          results: body.queries.map((q) =>
            q.package.name === 'vuln' && q.version === '1.0.0' ? { vulns: [{ id: ADVISORY }] } : {},
          ),
        }),
      );
    }
    if (url === `https://api.osv.dev/v1/vulns/${ADVISORY}`) {
      return new Response(
        JSON.stringify({
          id: ADVISORY,
          summary: 'test advisory',
          database_specific: { severity: 'HIGH' },
          affected: [{ package: { name: 'vuln', ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.0.1' }] }] }],
        }),
      );
    }
    return new Response(JSON.stringify({ maintainers: [], dist: {} }));
  }) as typeof fetch;
  return { fetchImpl, sent };
}

const scanOf = (text: string, fetchImpl: typeof fetch, options: RunScanOptions = {}) =>
  runLockfileScan(text, 'package-lock.json', {
    cache: new RequestCache({ persistence: null }),
    fetchImpl,
    allowUncheckedSources: true,
    ...options,
  });

const vulnAt = (entry: Record<string, unknown>) => lock({ 'node_modules/vuln': { version: '1.0.0', ...entry } }, ['vuln']);
const FROM_REGISTRY = vulnAt({ resolved: tgz('vuln', '1.0.0'), integrity: 'sha512-AAAA' });

const WORDING: SourceGateWording = {
  allowedSources: '--allowed-sources',
  baseline: 'the baseline',
  integrityOff: 'integrity off',
  sourceOff: 'source off',
  uncheckedAdvisoryOff: 'Pass --no-fail-on-unchecked-advisory to only warn.',
};

describe('baseline advisories the current scan cannot look up', () => {
  const cases: Array<[string, string, RunScanOptions?]> = [
    ['moved to a private registry or mirror', vulnAt({ resolved: tgz('vuln', '1.0.0', 'npm.example.com'), integrity: 'sha512-AAAA' }), undefined],
    ['moved to git', vulnAt({ resolved: 'git+https://github.com/o/vuln.git#abc' }), undefined],
    ['lost its resolved URL', vulnAt({}), undefined],
    ['excluded by scope', FROM_REGISTRY, { excludeNamespaces: ['vuln'] }],
    ['scanned in local-only mode', FROM_REGISTRY, { localOnly: true }],
  ];

  for (const [label, current, options] of cases) {
    it(`reports "no longer checked", never "resolved", when the package ${label}`, async () => {
      const { fetchImpl } = osvFetch();
      const before = await scanOf(FROM_REGISTRY, fetchImpl);
      expect(before.vulnerabilities.map((v) => v.id)).toEqual([ADVISORY]);
      const after = await scanOf(current, fetchImpl, options);
      const diff = compareSnapshots(before, after);

      expect(diff.advisoryChanges.filter((c) => c.kind === 'advisory_resolved')).toEqual([]);
      expect(diff.summary.resolvedAdvisories).toBe(0);
      expect(diff.advisoriesNoLongerChecked).toHaveLength(1);
      expect(diff.advisoriesNoLongerChecked![0]).toMatchObject({
        kind: 'advisory_unchecked',
        packageName: 'vuln',
        previousValue: `${ADVISORY} on 1.0.0`,
        currentValue: 'No longer checked',
      });
      expect(diff.advisoriesNoLongerChecked![0]!.explanation).toMatch(/not known to be fixed/);
      expect(diff.summary.advisoriesNoLongerChecked).toBe(1);
      expect(formatDiffTable(diff)).toMatch(/Advisories No Longer Checked \(not known to be fixed\) \(1\)/);
      expect(exportSnapshotToMarkdown(after, diff)).toMatch(/\| advisory_unchecked \| `vuln` \|/);
      expect(JSON.parse(exportSnapshotToJson(after, diff)).comparison.advisoriesNoLongerChecked).toHaveLength(1);
    });
  }

  it('reports "no longer checked" when the current OSV lookup was incomplete', async () => {
    const before = await scanOf(FROM_REGISTRY, osvFetch().fetchImpl);
    const twoPackages = lock(
      {
        'node_modules/vuln': { version: '1.0.0', resolved: tgz('vuln', '1.0.0') },
        'node_modules/other': { version: '1.0.0', resolved: tgz('other', '1.0.0') },
      },
      ['vuln', 'other'],
    );
    const after = await scanOf(twoPackages, osvFetch().fetchImpl);
    after.vulnerabilityQueryStatus = 'partial';
    after.vulnerabilities = [];
    const diff = compareSnapshots(before, after);
    expect(diff.summary.resolvedAdvisories).toBe(0);
    expect(diff.advisoriesNoLongerChecked![0]!.explanation).toMatch(/OSV lookup in the current scan was incomplete/);
  });

  it('still reports a real fix as resolved', async () => {
    const { fetchImpl } = osvFetch();
    const before = await scanOf(FROM_REGISTRY, fetchImpl);
    const after = await scanOf(
      lock({ 'node_modules/vuln': { version: '1.0.1', resolved: tgz('vuln', '1.0.1'), integrity: 'sha512-CCCC' } }, ['vuln']),
      fetchImpl,
    );
    const diff = compareSnapshots(before, after);
    expect(diff.advisoryChanges.map((c) => c.kind)).toEqual(['advisory_resolved']);
    expect(diff.advisoriesNoLongerChecked).toEqual([]);
  });

  it('fails the gate by default, even with the mirror allowed and unchecked sources accepted', async () => {
    const { fetchImpl } = osvFetch();
    const before = await scanOf(FROM_REGISTRY, fetchImpl);
    const after = await scanOf(vulnAt({ resolved: tgz('vuln', '1.0.0', 'npm.example.com'), integrity: 'sha512-AAAA' }), fetchImpl);
    const diff = compareSnapshots(before, after);
    const options = {
      allowedSources: new Set(['registry.npmjs.org', 'npm.example.com']),
      failOnIntegrityChange: true,
      failOnSourceChange: true,
      allowUncheckedSources: true,
    };
    const outcome = runSourceGate(diff, after, options, WORDING);
    expect(outcome.failed).toBe(true);
    expect(outcome.messages).toEqual([
      expect.objectContaining({ level: 'error', text: expect.stringMatching(/Advisories no longer checked.*GHSA-aaaa-bbbb-cccc on 1\.0\.0.*--no-fail-on-unchecked-advisory/) }),
    ]);

    const warnOnly = runSourceGate(diff, after, { ...options, failOnUncheckedAdvisory: false }, WORDING);
    expect(warnOnly.failed).toBe(false);
    expect(warnOnly.messages[0]!.level).toBe('warning');
  });
});

describe('what is sent for each category', () => {
  const text = lock(
    {
      'node_modules/parent': { version: '1.0.0', resolved: tgz('parent', '1.0.0') },
      'node_modules/parent/node_modules/inner': { version: '2.0.0', inBundle: true },
      'node_modules/corp': { version: '1.0.0', resolved: tgz('corp', '1.0.0', 'npm.example.com') },
      'node_modules/corp/node_modules/@corp/secret': { version: '1.0.0', inBundle: true },
      'node_modules/my-alias': { name: 'real', version: '1.0.0' },
      'node_modules/plain': { version: '1.0.0' },
      'node_modules/@internal/thing': { version: '1.0.0' },
    },
    ['parent', 'corp', 'my-alias', 'plain', '@internal/thing'],
  );

  it('sends only provably public names by default', async () => {
    const { fetchImpl, sent } = osvFetch();
    const snapshot = await scanOf(text, fetchImpl);
    expect(sent.sort()).toEqual(['inner@2.0.0', 'parent@1.0.0']);
    expect(snapshot.coverage).toMatchObject({ checked: 2, checkedBundled: 1, notChecked: 5 });
  });

  it('adds unresolved names with --assume-public-unresolved, minus excluded scopes and non-public bundles', async () => {
    const { fetchImpl, sent } = osvFetch();
    const snapshot = await scanOf(text, fetchImpl, { assumePublicUnresolved: true, excludeNamespaces: ['@internal'] });
    expect(sent.sort()).toEqual(['inner@2.0.0', 'parent@1.0.0', 'plain@1.0.0', 'real@1.0.0']);
    expect(snapshot.coverage).toMatchObject({ checked: 4, assumedPublic: 2, notChecked: 2, excludedByScope: 1 });
  });

  it('shows coverage and the assumption in every output format', async () => {
    const { fetchImpl } = osvFetch();
    const snapshot = await scanOf(text, fetchImpl, { assumePublicUnresolved: true });
    const line = coverageLine(snapshot);
    expect(line).toMatch(/^Coverage: 5 of 7 third-party packages checked \(1 bundled in public registry packages; 3 assumed public/);
    expect(formatScanTable(snapshot, false)).toContain(line.replace('Coverage: ', 'Coverage:     '));
    expect(formatScanTable(snapshot, false)).toMatch(/Assumed: +Entries without a resolved URL were assumed/);
    expect(exportSnapshotToMarkdown(snapshot)).toContain(`- ${line}`);
    const json = JSON.parse(exportSnapshotToJson(snapshot));
    expect(json.scan.coverageSummary).toBe(line);
    expect(json.scan.assumePublicUnresolved).toBe(true);
    expect(json.dependencies.find((d: { name: string }) => d.name === 'plain').check).toEqual({ checked: true, basis: 'assumed-public' });
    const sarif = JSON.parse(exportSnapshotToSarif(snapshot));
    const notes = sarif.runs[0].invocations[0].toolExecutionNotifications.map((n: { message: { text: string } }) => n.message.text);
    expect(notes).toContain(line);
    expect(notes.join('\n')).toMatch(/assumed to come from registry\.npmjs\.org/);
    expect(sarif.runs[0].properties.coverage).toMatchObject({ assumedPublic: 3 });
  });
});
