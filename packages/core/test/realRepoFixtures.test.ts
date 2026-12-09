// Regression fixtures: unmodified package-lock.json files from public repositories, pinned
// by commit (see fixtures/real-repos/manifest.json and README.md). They are read as data
// only; nothing from them is installed or executed, and no test here reaches the network.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { RequestCache } from '../src/cache';
import { ACTION_GUIDANCE, CLI_GUIDANCE, computeCoverage, coverageLine, notCheckedMessage } from '../src/coverage';
import { parsePackageLock } from '../src/lockfileParser';
import { runLockfileScan } from '../src/scanner';
import type { CoverageSummary, DependencyRecord, UnresolvedKind } from '../src/types';

const DIR = path.join(__dirname, 'fixtures', 'real-repos');

interface FixtureInfo {
  repo: string;
  commit: string;
  file: string;
  sha256: string;
}

const manifest = JSON.parse(readFileSync(path.join(DIR, 'manifest.json'), 'utf8')) as {
  fixtures: FixtureInfo[];
};

function read(repo: string): string {
  const info = manifest.fixtures.find((f) => f.repo === repo)!;
  return readFileSync(path.join(DIR, info.file), 'utf8');
}

function parse(repo: string) {
  return parsePackageLock(read(repo), 'package-lock.json');
}

function kinds(deps: readonly DependencyRecord[]): Partial<Record<UnresolvedKind, number>> {
  const out: Partial<Record<UnresolvedKind, number>> = {};
  for (const d of deps) if (d.unresolvedKind) out[d.unresolvedKind] = (out[d.unresolvedKind] ?? 0) + 1;
  return out;
}

function coverage(checked: number, extra: Partial<CoverageSummary> = {}): CoverageSummary {
  return {
    checked,
    checkedBundled: 0,
    assumedPublic: 0,
    notChecked: 0,
    notCheckedByReason: {},
    excludedByScope: 0,
    local: 0,
    ...extra,
  };
}

// Expected classification per fixture. Before this change the unchecked counts were:
// npm/cli 653, microsoft/vscode-test 159, docker/docs 6, the others 0.
const EXPECTED: Array<{
  repo: string;
  kinds: Partial<Record<UnresolvedKind, number>>;
  byDefault: CoverageSummary;
  assumingPublic: CoverageSummary;
}> = [
  {
    // Root project "npm" bundles 179 packages (including 9 that also have a public registry
    // copy at another path, kept unproven so one unproven copy is never masked); 483 other
    // entries record no resolved URL.
    repo: 'npm/cli',
    kinds: { 'bundled-unknown': 179, 'no-resolved': 483 },
    byDefault: coverage(331, {
      notChecked: 662,
      notCheckedByReason: { 'no-resolved-url': 483, bundled: 179 },
      assumableUnresolved: 662,
      local: 32,
    }),
    assumingPublic: coverage(993, { assumedPublic: 662, local: 32 }),
  },
  {
    repo: 'microsoft/vscode-test',
    kinds: { 'no-resolved': 159 },
    byDefault: coverage(106, { notChecked: 159, notCheckedByReason: { 'no-resolved-url': 159 }, assumableUnresolved: 159 }),
    assumingPublic: coverage(265, { assumedPublic: 159 }),
  },
  {
    // @tailwindcss/oxide-wasm32-wasi (public registry) bundles @emnapi/* and @napi-rs/*.
    repo: 'docker/docs',
    kinds: { 'bundled-public': 6 },
    byDefault: coverage(257, { checkedBundled: 6 }),
    assumingPublic: coverage(257, { checkedBundled: 6 }),
  },
  { repo: 'microsoft/vscode-vsce', kinds: {}, byDefault: coverage(273), assumingPublic: coverage(273) },
  { repo: 'axios/axios', kinds: {}, byDefault: coverage(679), assumingPublic: coverage(679) },
  { repo: 'expressjs/expressjs.com', kinds: {}, byDefault: coverage(924), assumingPublic: coverage(924) },
];

describe('real-repository lockfile fixtures', () => {
  it('are the unmodified files named in the manifest', () => {
    expect(manifest.fixtures.map((f) => f.repo).sort()).toEqual(EXPECTED.map((e) => e.repo).sort());
    for (const f of manifest.fixtures) {
      expect(f.commit).toMatch(/^[0-9a-f]{40}$/);
      const hash = createHash('sha256').update(readFileSync(path.join(DIR, f.file))).digest('hex');
      expect(hash, f.file).toBe(f.sha256);
    }
  });

  for (const expected of EXPECTED) {
    describe(expected.repo, () => {
      const parsed = parse(expected.repo);

      it('classifies every entry without a resolved URL', () => {
        expect(kinds(parsed.dependencies)).toEqual(expected.kinds);
      });

      it('checks only provably public packages by default', () => {
        expect(computeCoverage(parsed.dependencies, [])).toEqual(expected.byDefault);
      });

      it('checks unresolved entries only with --assume-public-unresolved, and labels them', () => {
        const c = computeCoverage(parsed.dependencies, [], { assumePublicUnresolved: true });
        expect(c).toEqual(expected.assumingPublic);
        if (c.assumedPublic) expect(coverageLine({ coverage: c })).toMatch(/assumed public/);
      });

      it('derives valid introduction paths for every third-party package', () => {
        const byKey = new Map(parsed.dependencies.map((d) => [d.key, d]));
        for (const dep of parsed.dependencies) {
          if (dep.sourceType === 'local') continue;
          expect(dep.introducedBy.length, dep.key).toBeGreaterThan(0);
          for (const chain of dep.introducedBy) {
            expect(byKey.get(chain[0]!)?.direct, `${dep.key}: ${chain.join(' > ')}`).toBe(true);
            expect(chain[chain.length - 1]).toBe(dep.key);
            for (let i = 1; i < chain.length; i++) {
              expect(byKey.get(chain[i - 1]!)?.dependsOnKeys, chain.join(' > ')).toContain(chain[i]);
            }
          }
        }
      });
    });
  }

  it('tells npm/cli users how many were not checked, why, and what to do', () => {
    const c = computeCoverage(parse('npm/cli').dependencies, []);
    expect(notCheckedMessage(c, {}, CLI_GUIDANCE)).toBe(
      'Not checked: 662 packages (no resolved URL, registry not recorded: 483, bundled, origin not proven: 179). ' +
        'Orvian could not confirm these come from the public npm registry, so it did not check them for known vulnerabilities. ' +
        '662 of them record no source. If they come from the public npm registry (registry.npmjs.org), re-run with --assume-public-unresolved to check them; ' +
        'their names and versions are then sent to OSV and npm, and results are labelled assumed public. ' +
        'Otherwise, re-run with --allow-unchecked-sources to accept them unchecked; the packages stay listed as not checked.',
    );
    const action = notCheckedMessage(c, {}, ACTION_GUIDANCE);
    expect(action).toMatch(/set the input assume-public-unresolved: true/);
    expect(action).not.toMatch(/--/);
    // Nothing left to suggest once the user has assumed public and accepted the rest.
    expect(notCheckedMessage(c, { assumePublicUnresolved: true, allowUncheckedSources: true }, CLI_GUIDANCE)).not.toMatch(/re-run/);
  });

  it('marks dependencies of nameless workspace folders as direct (npm/cli workspaces/libnpmorg -> aproba)', () => {
    const aproba = parse('npm/cli').dependencies.find((d) => d.name === 'aproba')!;
    expect(aproba.direct).toBe(true);
    expect(aproba.introducedBy).toEqual([[aproba.key]]);
  });
});

/** Records every request; answers OSV with no advisories and npm with a minimal manifest. */
function recordingFetch() {
  const osvNames = new Set<string>();
  const npmUrls: string[] = [];
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (url === 'https://api.osv.dev/v1/querybatch') {
      const body = JSON.parse(String(init?.body)) as { queries: Array<{ package: { name: string } }> };
      for (const q of body.queries) osvNames.add(q.package.name);
      return new Response(JSON.stringify({ results: body.queries.map(() => ({})) }), { status: 200 });
    }
    npmUrls.push(url);
    return new Response(JSON.stringify({ maintainers: [], dist: {} }), { status: 200 });
  }) as typeof fetch;
  return { fetchImpl, osvNames, npmUrls };
}

function scan(repo: string, options: { assumePublicUnresolved?: boolean; localOnly?: boolean }, fetchImpl: typeof fetch) {
  return runLockfileScan(read(repo), 'package-lock.json', {
    cache: new RequestCache({ persistence: null }),
    fetchImpl,
    ...options,
  });
}

describe('what leaves the machine for the fixtures', () => {
  it('sends nothing in local-only mode', async () => {
    const rec = recordingFetch();
    const snapshot = await scan('npm/cli', { localOnly: true }, rec.fetchImpl);
    expect(rec.osvNames.size + rec.npmUrls.length).toBe(0);
    expect(coverageLine(snapshot)).toMatch(/local-only mode/);
  });

  it('never sends unresolved names unless the user opts in', async () => {
    const parsed = parse('microsoft/vscode-test');
    const unresolved = parsed.dependencies.filter((d) => d.unresolvedKind === 'no-resolved').map((d) => d.name);
    expect(unresolved).toHaveLength(159);

    const off = recordingFetch();
    const snapshot = await scan('microsoft/vscode-test', {}, off.fetchImpl);
    const onlyUnresolved = unresolved.filter(
      (n) => !parsed.dependencies.some((d) => d.name === n && d.sourceType === 'registry'),
    );
    for (const name of onlyUnresolved) {
      expect(off.osvNames.has(name), name).toBe(false);
      expect(off.npmUrls.some((u) => u.includes(`/${encodeURIComponent(name).replace('%40', '@')}/`))).toBe(false);
    }
    expect(snapshot.status).toBe('partial');
    expect(snapshot.incompleteReasons).toEqual(['unchecked-sources']);
    expect(snapshot.warnings.join('\n')).toMatch(/--assume-public-unresolved/);

    const on = recordingFetch();
    const assumed = await scan('microsoft/vscode-test', { assumePublicUnresolved: true }, on.fetchImpl);
    for (const name of unresolved) expect(on.osvNames.has(name), name).toBe(true);
    expect(assumed.assumePublicUnresolved).toBe(true);
    expect(assumed.status).toBe('complete');
    expect(assumed.warnings.join('\n')).toMatch(/assumed to come from registry\.npmjs\.org/);
  });

  it('checks bundled copies of a public registry package in OSV only, not npm metadata', async () => {
    const rec = recordingFetch();
    const snapshot = await scan('docker/docs', {}, rec.fetchImpl);
    const bundled = snapshot.dependencies.filter((d) => d.unresolvedKind === 'bundled-public');
    expect(bundled.map((d) => d.name).sort()).toEqual([
      '@emnapi/core',
      '@emnapi/runtime',
      '@emnapi/wasi-threads',
      '@napi-rs/wasm-runtime',
      '@tybys/wasm-util',
      'tslib',
    ]);
    for (const dep of bundled) {
      expect(rec.osvNames.has(dep.name)).toBe(true);
      expect(snapshot.metadataByKey[dep.key]?.status).toBe('skipped');
    }
    expect(snapshot.status).toBe('complete');
  });
});
