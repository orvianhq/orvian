// Regression suite from Orvian Research: the ORV-001 synthetic lockfile fixtures.
// Every anomaly fixture must be reported by a local-only comparison, and no plain benign
// fixture may be. Context-dependent fixtures are listed, not asserted.
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { RequestCache } from '../src/cache';
import { compareSnapshots } from '../src/diffEngine';
import { parseAllowedSources, runSourceGate } from '../src/gate';
import { runLockfileScan } from '../src/scanner';

const DIR = join(__dirname, 'fixtures', 'orv001-synthetic');

interface Label {
  fixture_id: string;
  category: string;
  expected_alert: boolean;
  context_dependent: boolean;
}

const labels = (JSON.parse(readFileSync(join(DIR, 'labels.json'), 'utf8')) as { fixtures: Label[] }).fixtures;

async function scan(text: string) {
  return runLockfileScan(text, 'package-lock.json', {
    localOnly: true,
    allowUncheckedSources: true,
    cache: new RequestCache({ persistence: null }),
  });
}

/** What `orvian compare --local-only` with default settings reports for one fixture. */
async function review(id: string) {
  const before = readFileSync(join(DIR, id, 'before', 'package-lock.json'), 'utf8');
  const after = readFileSync(join(DIR, id, 'after', 'package-lock.json'), 'utf8');
  const previous = await scan(before);
  const current = await scan(after);
  const diff = compareSnapshots(previous, current);
  const gate = runSourceGate(
    diff,
    current,
    { allowedSources: parseAllowedSources('registry.npmjs.org'), failOnIntegrityChange: true, failOnSourceChange: true },
    { allowedSources: '--allowed-sources', baseline: 'the baseline', integrityOff: '', sourceOff: '' },
  );
  const securityChanges = diff.dependencyChanges.filter((c) => c.classification === 'security');
  const lockfileIssues = current.lockfileIssues?.length ?? 0;
  const reported = gate.failed || securityChanges.length > 0 || lockfileIssues > 0;
  return { reported, failed: gate.failed || lockfileIssues > 0, kinds: securityChanges.map((c) => c.kind), lockfileIssues };
}

describe('ORV-001 synthetic lockfile fixtures', () => {
  it('has the 18 labelled fixtures on disk', () => {
    const dirs = readdirSync(DIR, { withFileTypes: true }).filter((d) => d.isDirectory()).map((d) => d.name).sort();
    expect(dirs).toEqual(labels.map((l) => l.fixture_id).sort());
    expect(labels.filter((l) => l.expected_alert)).toHaveLength(11);
  });

  for (const label of labels.filter((l) => l.expected_alert)) {
    it(`reports anomaly ${label.fixture_id} (${label.category})`, async () => {
      const result = await review(label.fixture_id);
      expect(result.reported, JSON.stringify(result)).toBe(true);
    });
  }

  for (const label of labels.filter((l) => !l.expected_alert && !l.context_dependent)) {
    it(`stays quiet on benign ${label.fixture_id} (${label.category})`, async () => {
      const result = await review(label.fixture_id);
      expect(result.reported, JSON.stringify(result)).toBe(false);
    });
  }

  it('fails the check on every anomaly except the install-script flag, which only warns', async () => {
    const warnOnly: string[] = [];
    for (const label of labels.filter((l) => l.expected_alert)) {
      const result = await review(label.fixture_id);
      if (!result.failed) warnOnly.push(label.fixture_id);
    }
    expect(warnOnly).toEqual(['SYN-ANOM-05']);
  });
});
