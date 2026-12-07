import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runCli } from '../src/orvian';

const sha = (c: string) => `sha512-${c.repeat(86)}==`;

interface Entry {
  resolved: string;
  integrity?: string;
  version?: string;
}

function lockfile(entries: Record<string, Entry>): string {
  const packages: Record<string, unknown> = { '': { dependencies: {} } };
  for (const [pkgPath, e] of Object.entries(entries)) {
    const name = pkgPath.split('node_modules/').pop()!;
    if (!pkgPath.includes('/node_modules/')) {
      (packages[''] as { dependencies: Record<string, string> }).dependencies[name] = '*';
    }
    packages[pkgPath.startsWith('node_modules/') ? pkgPath : `node_modules/${pkgPath}`] = {
      version: e.version ?? '1.0.0',
      resolved: e.resolved,
      ...(e.integrity ? { integrity: e.integrity } : {}),
    };
  }
  return JSON.stringify({ name: 'gate', version: '1.0.0', lockfileVersion: 3, packages });
}

const registry = (name: string, integrity = sha('A'), version = '1.0.0'): Entry => ({
  resolved: `https://registry.npmjs.org/${name}/-/${name}-${version}.tgz`,
  integrity,
  version,
});
const mirror = (host: string, tarballPath: string, integrity = sha('A')): Entry => ({
  resolved: `https://${host}/${tarballPath}`,
  integrity,
});

/** Snapshots the base lockfile, then compares the head lockfile against it. */
async function compare(base: string, head: string, flags: string[] = []) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'orvian-cli-gate-'));
  try {
    await fs.writeFile(path.join(dir, 'base.json'), base);
    await fs.writeFile(path.join(dir, 'head.json'), head);
    const quiet = { stdout: () => {}, stderr: () => {}, cwd: dir };
    const snap = await runCli(
      ['snapshot', '--lockfile', 'base.json', '--output', 'base.snap.json', '--local-only', '--allow-unchecked-sources'],
      quiet,
    );
    expect(snap).toBe(0);
    let out = '';
    let err = '';
    const code = await runCli(
      ['compare', 'base.snap.json', '--lockfile', 'head.json', '--local-only', ...flags],
      { stdout: (t) => (out += t), stderr: (t) => (err += t), cwd: dir },
    );
    return { code, out, err };
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
}

const mirrors = ['--allowed-sources', 'registry.npmjs.org,npm.example.com', '--allow-unchecked-sources'];

describe('orvian compare: source and integrity gate (review N2)', () => {
  it('exits 1 by default when integrity changes at the same version', async () => {
    const { code, err } = await compare(
      lockfile({ foo: registry('foo', sha('A')) }),
      lockfile({ foo: registry('foo', sha('B')) }),
    );
    expect(err).toMatch(/Error: Integrity changed.*foo@1\.0\.0/);
    expect(err).toMatch(/--no-fail-on-integrity-change/);
    expect(code).toBe(1);
  });

  it('exits 1 when a package moves to an allowed mirror with a different hash (B1)', async () => {
    const { code, err } = await compare(
      lockfile({ foo: registry('foo', sha('A')) }),
      lockfile({ foo: mirror('npm.example.com', 'foo/-/foo-1.0.0.tgz', sha('B')) }),
      mirrors,
    );
    expect(err).toMatch(/Integrity changed.*foo@1\.0\.0/);
    expect(code).toBe(1);
  });

  it('exits 1 when a git copy is dropped and the registry copy changes integrity (B1)', async () => {
    const { code } = await compare(
      lockfile({
        foo: registry('foo', sha('A')),
        'node_modules/a/node_modules/foo': {
          resolved: 'git+ssh://git@github.com/x/foo.git#abc',
          integrity: sha('A'),
          version: '2.0.0',
        },
      }),
      lockfile({ foo: registry('foo', sha('B')) }),
      ['--allow-unchecked-sources'],
    );
    expect(code).toBe(1);
  });

  it('exits 1 when a mirror entry points at another tarball and appends a second sha512 (B2)', async () => {
    const { code, err } = await compare(
      lockfile({ foo: mirror('npm.example.com', 'foo/-/foo-1.0.0.tgz', sha('A')) }),
      lockfile({ foo: mirror('npm.example.com', 'evil/-/evil-9.9.9.tgz', `${sha('A')} ${sha('B')}`) }),
      mirrors,
    );
    expect(err).toMatch(/Integrity changed.*foo@1\.0\.0/);
    expect(code).toBe(1);
  });

  it('only warns about an integrity change with --no-fail-on-integrity-change', async () => {
    const { code, err } = await compare(
      lockfile({ foo: registry('foo', sha('A')) }),
      lockfile({ foo: registry('foo', sha('B')) }),
      ['--no-fail-on-integrity-change'],
    );
    expect(err).toMatch(/Warning: Integrity changed.*foo@1\.0\.0/);
    expect(code).toBe(0);
  });

  it('exits 1 by default when a source moves to a host not in --allowed-sources', async () => {
    const { code, err } = await compare(
      lockfile({ foo: registry('foo') }),
      lockfile({ foo: mirror('evil.example.com', 'foo/-/foo-1.0.0.tgz') }),
      ['--allow-unchecked-sources'],
    );
    expect(err).toMatch(/Error: Changed or newly added dependencies resolve from a source not in --allowed-sources \(registry\.npmjs\.org\): foo \(registry\.npmjs\.org -> evil\.example\.com\)/);
    expect(err).toMatch(/--no-fail-on-source-change/);
    expect(code).toBe(1);
  });

  it('exits 1 by default when a newly added dependency resolves from a host not in --allowed-sources', async () => {
    const { code, err } = await compare(
      lockfile({ foo: registry('foo') }),
      lockfile({ foo: registry('foo'), bar: mirror('evil.example.com', 'bar/-/bar-1.0.0.tgz') }),
      ['--allow-unchecked-sources'],
    );
    expect(err).toMatch(/bar \(new: evil\.example\.com\)/);
    expect(code).toBe(1);
  });

  it('exits 1 when a package moves from https to http on the same host', async () => {
    const { code } = await compare(
      lockfile({ foo: registry('foo') }),
      lockfile({ foo: { ...registry('foo'), resolved: 'http://registry.npmjs.org/foo/-/foo-1.0.0.tgz' } }),
    );
    expect(code).toBe(1);
  });

  it('only warns about a disallowed source with --no-fail-on-source-change', async () => {
    const { code, err } = await compare(
      lockfile({ foo: registry('foo') }),
      lockfile({ foo: mirror('evil.example.com', 'foo/-/foo-1.0.0.tgz') }),
      ['--allow-unchecked-sources', '--no-fail-on-source-change'],
    );
    expect(err).toMatch(/Warning: Changed or newly added dependencies.*evil\.example\.com/);
    expect(code).toBe(0);
  });

  it('accepts hosts listed in --allowed-sources, case-insensitively', async () => {
    const { code, err } = await compare(
      lockfile({ foo: registry('foo') }),
      lockfile({ foo: mirror('npm.example.com', 'foo/-/foo-1.0.0.tgz'), bar: mirror('npm.example.com', 'bar/-/bar-1.0.0.tgz') }),
      ['--allowed-sources', 'registry.npmjs.org, NPM.example.com', '--allow-unchecked-sources'],
    );
    expect(err).not.toMatch(/Error:/);
    expect(code).toBe(0);
  });

  it('passes when nothing changed, and when a version changes on registry.npmjs.org', async () => {
    const same = await compare(lockfile({ foo: registry('foo') }), lockfile({ foo: registry('foo') }));
    expect(same.code).toBe(0);
    const upgraded = await compare(
      lockfile({ foo: registry('foo', sha('A'), '1.0.0') }),
      lockfile({ foo: registry('foo', sha('B'), '1.0.1') }),
    );
    expect(upgraded.code).toBe(0);
  });

  it('reports the gate before unchecked sources, as the Action does (exit 1, not 2)', async () => {
    const { code } = await compare(
      lockfile({ foo: registry('foo') }),
      lockfile({ foo: mirror('evil.example.com', 'foo/-/foo-1.0.0.tgz') }),
    );
    expect(code).toBe(1);
  });

  it('accepts --fail-on-integrity-change=false and --fail-on-source-change=true', async () => {
    const { code } = await compare(
      lockfile({ foo: registry('foo', sha('A')) }),
      lockfile({ foo: registry('foo', sha('B')) }),
      ['--fail-on-integrity-change=false', '--fail-on-source-change=true'],
    );
    expect(code).toBe(0);
  });

  it('exits 2 for an invalid --allowed-sources value', async () => {
    const { code, err } = await compare(
      lockfile({ foo: registry('foo') }),
      lockfile({ foo: registry('foo') }),
      ['--allowed-sources', 'https://evil.example.com/path'],
    );
    expect(err).toMatch(/Invalid --allowed-sources entry/);
    expect(code).toBe(2);
  });

  it('exits 2 for conflicting or invalid gate flags', async () => {
    const base = lockfile({ foo: registry('foo') });
    expect((await compare(base, base, ['--fail-on-source-change', '--no-fail-on-source-change'])).code).toBe(2);
    expect((await compare(base, base, ['--fail-on-integrity-change=maybe'])).code).toBe(2);
    expect((await compare(base, base, ['--allowed-sources='])).code).toBe(2);
  });

  it('warns, without failing, about a stronger hash it could not verify', async () => {
    const sha1 = `sha1-${'C'.repeat(27)}=`;
    const { code, err } = await compare(
      lockfile({ foo: registry('foo', sha1) }),
      lockfile({ foo: registry('foo', sha('B')) }),
    );
    expect(err).toMatch(/Warning: Unverified integrity hash, compared with the baseline snapshot: foo@1\.0\.0 \(new sha512 hash; local-only scan/);
    expect(err).toMatch(/--fail-on-unverified-integrity to fail on this/);
    expect(code).toBe(0);
    const strict = await compare(
      lockfile({ foo: registry('foo', sha1) }),
      lockfile({ foo: registry('foo', sha('B')) }),
      ['--fail-on-unverified-integrity'],
    );
    expect(strict.err).toMatch(/Error: Unverified integrity hash/);
    expect(strict.code).toBe(1);
  });

  it('exits 1 for a sha3-512 hash appended to a valid sha512 (review follow-up B)', async () => {
    const { code, err } = await compare(
      lockfile({ foo: registry('foo', sha('A')) }),
      lockfile({ foo: registry('foo', `${sha('A')} sha3-512-${'X'.repeat(86)}==`) }),
    );
    expect(err).toMatch(/Lockfile source findings: 1/);
    expect(code).toBe(1);
  });

  it('exits 2 when two redacted values must be compared across a snapshot file (follow-up C)', async () => {
    const redacted = (password: string): Entry => ({
      resolved: `https://u:${password}/@registry.example.com/foo/-/foo-1.0.0.tgz`,
      integrity: sha('A'),
    });
    const strict = await compare(lockfile({ foo: redacted('hunter2') }), lockfile({ foo: redacted('hunter3') }));
    expect(strict.err).toMatch(/Warning: Cannot tell whether the source of these dependencies changed.*\bfoo\b/);
    expect(strict.err).toMatch(/--allow-unchecked-sources/);
    expect(strict.err + strict.out).not.toMatch(/hunter/);
    expect(strict.code).toBe(2);
    const allowed = await compare(lockfile({ foo: redacted('hunter2') }), lockfile({ foo: redacted('hunter3') }), [
      '--allow-unchecked-sources',
    ]);
    expect(allowed.err).toMatch(/Warning: Cannot tell whether the source/);
    expect(allowed.code).toBe(0);
  });

  it('documents the new flags in --help', async () => {
    let out = '';
    await runCli(['--help'], { stdout: (t) => (out += t), stderr: () => {} });
    for (const flag of [
      '--allowed-sources',
      '--fail-on-integrity-change',
      '--no-fail-on-integrity-change',
      '--fail-on-source-change',
      '--no-fail-on-source-change',
      '--allow-unchecked-sources',
      '--fail-on-unverified-integrity',
    ]) {
      expect(out).toContain(flag);
    }
  });
});

describe('orvian compare: advisories that are no longer checked', () => {
  const advisory = 'GHSA-aaaa-bbbb-cccc';
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (url === 'https://api.osv.dev/v1/querybatch') {
      const body = JSON.parse(String(init?.body)) as { queries: Array<{ package: { name: string } }> };
      return new Response(
        JSON.stringify({ results: body.queries.map((q) => (q.package.name === 'foo' ? { vulns: [{ id: advisory }] } : {})) }),
      );
    }
    if (url.startsWith('https://api.osv.dev/v1/vulns/')) {
      return new Response(JSON.stringify({ id: advisory, summary: 'test', database_specific: { severity: 'HIGH' }, affected: [] }));
    }
    return new Response(JSON.stringify({ maintainers: [], dist: {} }));
  }) as typeof fetch;

  async function compareOnline(flags: string[]) {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'orvian-cli-unchecked-'));
    try {
      await fs.writeFile(path.join(dir, 'base.json'), lockfile({ foo: registry('foo') }));
      await fs.writeFile(path.join(dir, 'head.json'), lockfile({ foo: mirror('npm.example.com', 'foo/-/foo-1.0.0.tgz') }));
      const io = { stdout: () => {}, stderr: () => {}, cwd: dir, fetchImpl };
      expect(await runCli(['snapshot', '--lockfile', 'base.json', '--output', 'base.snap.json'], io)).toBe(0);
      let out = '';
      let err = '';
      const code = await runCli(['compare', 'base.snap.json', '--lockfile', 'head.json', ...mirrors, ...flags], {
        ...io,
        stdout: (t) => (out += t),
        stderr: (t) => (err += t),
      });
      return { code, out, err };
    } finally {
      await fs.rm(dir, { recursive: true, force: true });
    }
  }

  it('exits 1 when an advisory disappears because its package moved to a mirror, never calling it resolved', async () => {
    const { code, out, err } = await compareOnline([]);
    expect(out).toMatch(/-0 resolved advisories, 1 advisories no longer checked/);
    expect(out).toMatch(/\[advisory_unchecked\] foo \(1\.0\.0\): GHSA-aaaa-bbbb-cccc on 1\.0\.0 -> No longer checked/);
    expect(out).not.toMatch(/advisory_resolved/);
    expect(err).toMatch(/Error: Advisories no longer checked.*--no-fail-on-unchecked-advisory/);
    expect(code).toBe(1);
  });

  it('only warns with --no-fail-on-unchecked-advisory', async () => {
    const { code, err } = await compareOnline(['--no-fail-on-unchecked-advisory']);
    expect(err).toMatch(/Warning: Advisories no longer checked/);
    expect(code).toBe(0);
  });
});
