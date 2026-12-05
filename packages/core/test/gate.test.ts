import { describe, expect, it } from 'vitest';
import { compareSnapshots } from '../src/diffEngine';
import { evaluateSourceGate, parseAllowedSources, runSourceGate } from '../src/gate';
import { runLockfileScan } from '../src/scanner';

const sha = (c: string) => `sha512-${c.repeat(86)}==`;
const scan = (resolved: Record<string, { resolved: string; integrity: string }>) =>
  runLockfileScan(
    JSON.stringify({
      name: 'g',
      lockfileVersion: 3,
      packages: {
        '': { dependencies: Object.fromEntries(Object.keys(resolved).map((n) => [n, '*'])) },
        ...Object.fromEntries(
          Object.entries(resolved).map(([n, e]) => [`node_modules/${n}`, { version: '1.0.0', ...e }]),
        ),
      },
    }),
    'package-lock.json',
    { localOnly: true, allowUncheckedSources: true },
  );
const reg = (n: string, integrity = sha('A')) => ({
  resolved: `https://registry.npmjs.org/${n}/-/${n}-1.0.0.tgz`,
  integrity,
});
const host = (h: string, n: string, integrity = sha('A')) => ({
  resolved: `https://${h}/${n}/-/${n}-1.0.0.tgz`,
  integrity,
});

const names = {
  allowedSources: 'allowed-sources',
  baseline: 'the base branch',
  integrityOff: 'Set fail-on-integrity-change: false to only warn.',
  sourceOff: 'Set fail-on-source-change: false to only warn.',
};

describe('shared source and integrity gate (review N2)', () => {
  it('parses allowed sources case-insensitively and rejects schemes, paths and empty lists', () => {
    expect([...parseAllowedSources(' registry.npmjs.org, NPM.example.com:8443 ,')]).toEqual([
      'registry.npmjs.org',
      'npm.example.com:8443',
    ]);
    expect(() => parseAllowedSources('')).toThrow(/at least one host/);
    expect(() => parseAllowedSources('https://evil.example.com')).toThrow(/Invalid/);
    expect(() => parseAllowedSources('evil.example.com/path')).toThrow(/Invalid/);
    expect(() => parseAllowedSources('http://registry.npmjs.org')).toThrow(/Invalid/);
  });

  it('lists integrity changes and disallowed sources', async () => {
    const before = await scan({ a: reg('a'), b: reg('b') });
    const after = await scan({ a: reg('a', sha('B')), b: host('evil.example.com', 'b'), c: host('evil.example.com', 'c') });
    const gate = evaluateSourceGate(compareSnapshots(before, after), after, parseAllowedSources('registry.npmjs.org'));
    expect(gate.integrityChanges).toEqual(['a@1.0.0']);
    expect(gate.disallowedSources).toEqual([
      'b (registry.npmjs.org -> evil.example.com)',
      'c (new: evil.example.com)',
    ]);
  });

  it('fails or only warns according to the options, naming the settings it was given', async () => {
    const before = await scan({ a: reg('a') });
    const after = await scan({ a: host('npm.example.com', 'a', sha('B')) });
    const diff = compareSnapshots(before, after);
    const allowed = parseAllowedSources('registry.npmjs.org');

    const strict = runSourceGate(diff, after, { allowedSources: allowed, failOnIntegrityChange: true, failOnSourceChange: true }, names);
    expect(strict.failed).toBe(true);
    expect(strict.messages.map((m) => m.level)).toEqual(['error', 'error']);
    expect(strict.messages[0]!.text).toMatch(/^Integrity changed.*compared with the base branch: a@1\.0\.0\..* Set fail-on-integrity-change: false to only warn\.$/);
    expect(strict.messages[1]!.text).toMatch(/not in allowed-sources \(registry\.npmjs\.org\): a \(registry\.npmjs\.org -> npm\.example\.com\).* Set fail-on-source-change: false to only warn\.$/);

    const warnOnly = runSourceGate(diff, after, { allowedSources: allowed, failOnIntegrityChange: false, failOnSourceChange: false }, names);
    expect(warnOnly.failed).toBe(false);
    expect(warnOnly.messages.map((m) => m.level)).toEqual(['warning', 'warning']);
    expect(warnOnly.messages.every((m) => !/to only warn/.test(m.text))).toBe(true);

    const clean = runSourceGate(compareSnapshots(before, before), before, { allowedSources: allowed, failOnIntegrityChange: true, failOnSourceChange: true }, names);
    expect(clean).toEqual({ failed: false, messages: [] });
  });
});
