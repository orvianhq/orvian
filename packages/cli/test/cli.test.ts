import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { runCli } from '../src/orvian';

function makeResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('Orvian CLI', () => {
  describe('baseline snapshot validation (audit #17)', () => {
    const lock = JSON.stringify({
      name: 'v',
      lockfileVersion: 3,
      packages: {
        '': { dependencies: { lodash: '4' } },
        'node_modules/lodash': {
          version: '4.17.21',
          resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz',
        },
      },
    });

    async function compareWith(baseline: unknown) {
      const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'orvian-cli-snap-'));
      try {
        await fs.writeFile(path.join(dir, 'package-lock.json'), lock);
        await fs.writeFile(path.join(dir, 'baseline.json'), typeof baseline === 'string' ? baseline : JSON.stringify(baseline));
        let err = '';
        const code = await runCli(['compare', 'baseline.json', '--local-only'], {
          stdout: () => {},
          stderr: (t) => (err += t),
          cwd: dir,
        });
        return { code, err };
      } finally {
        await fs.rm(dir, { recursive: true, force: true });
      }
    }

    it.each([
      ['dependencies is not an array', { kind: 'orvian-snapshot', snapshot: { dependencies: { length: 1e9 } } }, /dependencies must be an array/],
      ['a dependency name is not a string', { dependencies: [{ key: 'a@1', name: 5, resolvedVersion: '1', direct: true, dev: false, sourceType: 'registry' }] }, /dependencies\[0\]\.name must be a string/],
      ['an unknown severity', { dependencies: [], vulnerabilities: [{ id: 'X', packageKey: 'a@1', packageName: 'a', packageVersion: '1', severity: 'evil', summary: 's', fixedVersions: [] }] }, /vulnerabilities\[0\]\.severity/],
      ['metadataByKey is an array', { dependencies: [], metadataByKey: [] }, /metadataByKey must be an object/],
    ])('rejects a snapshot where %s with a clear message', async (_label, baseline, message) => {
      const { code, err } = await compareWith(baseline);
      expect(code).toBe(2);
      expect(err).toMatch(/Invalid snapshot/);
      expect(err).toMatch(message);
    });

    it('accepts snapshots written by orvian snapshot', async () => {
      const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'orvian-cli-snap-ok-'));
      try {
        await fs.writeFile(path.join(dir, 'package-lock.json'), lock);
        const io = { stdout: () => {}, stderr: () => {}, cwd: dir };
        expect(await runCli(['snapshot', '--local-only', '--output', 'baseline.json'], io)).toBe(0);
        expect(await runCli(['compare', 'baseline.json', '--local-only'], io)).toBe(0);
      } finally {
        await fs.rm(dir, { recursive: true, force: true });
      }
    });
  });

  it('rejects oversized lockfiles and snapshots before reading them (audit #15)', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'orvian-cli-big-'));
    try {
      // Sparse files: no disk or memory is used unless something reads them.
      const big = path.join(tmpDir, 'package-lock.json');
      await fs.writeFile(big, '');
      await fs.truncate(big, 600 * 1024 * 1024);
      const snap = path.join(tmpDir, 'baseline.json');
      await fs.writeFile(snap, '');
      await fs.truncate(snap, 600 * 1024 * 1024);

      let err = '';
      const started = Date.now();
      const code = await runCli(['scan', '--local-only'], {
        stdout: () => {},
        stderr: (t) => (err += t),
        cwd: tmpDir,
      });
      expect(code).toBe(2);
      expect(err).toMatch(/FILE_TOO_LARGE.*15 MB/);

      let err2 = '';
      const code2 = await runCli(['compare', 'baseline.json', '--local-only'], {
        stdout: () => {},
        stderr: (t) => (err2 += t),
        cwd: tmpDir,
      });
      expect(code2).toBe(2);
      expect(err2).toMatch(/too large/i);
      expect(Date.now() - started).toBeLessThan(2000);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('does not echo control sequences from an invalid lockfile to the terminal (audit #11)', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'orvian-cli-esc-'));
    try {
      await fs.writeFile(
        path.join(tmpDir, 'package-lock.json'),
        JSON.stringify({ lockfileVersion: '3\u001b[2J\n::error::pwned', packages: {} }),
      );
      let err = '';
      const code = await runCli(['scan', '--local-only'], {
        stdout: () => {},
        stderr: (t) => (err += t),
        cwd: tmpDir,
      });
      expect(code).toBe(2);
      expect(err).not.toContain('\u001b');
      expect(err).not.toMatch(/^::error::/m);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('exits 2 for packages from a registry mirror unless --allow-unchecked-sources is given (audit #2)', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'orvian-cli-mirror-'));
    try {
      await fs.writeFile(
        path.join(tmpDir, 'package-lock.json'),
        JSON.stringify({
          name: 'app',
          lockfileVersion: 3,
          packages: {
            '': { dependencies: { lodash: '4' } },
            'node_modules/lodash': {
              version: '4.17.20',
              resolved: 'https://artifactory.example.com/api/npm/npm-remote/lodash/-/lodash-4.17.20.tgz',
            },
          },
        }),
      );
      const neverFetch = vi.fn<typeof fetch>(async () => {
        throw new Error('nothing should be queried');
      });
      const run = async (args: string[]) => {
        let out = '';
        let err = '';
        const code = await runCli(args, {
          stdout: (t) => (out += t),
          stderr: (t) => (err += t),
          cwd: tmpDir,
          fetchImpl: neverFetch,
        });
        return { code, out, err };
      };

      const strict = await run(['scan', '--fail-on', 'low']);
      expect(strict.code).toBe(2);
      expect(strict.out).not.toMatch(/Status: complete/);
      expect(strict.err).toMatch(/not checked/i);
      expect(strict.err).toMatch(/1 resolves from a private registry, mirror or other host/);
      expect(strict.err).toMatch(/When that is expected, re-run with --allow-unchecked-sources to accept them/);
      expect(strict.err).not.toMatch(/--assume-public-unresolved/);

      const allowPartialOnly = await run(['scan', '--allow-partial']);
      expect(allowPartialOnly.code).toBe(2);

      const optedIn = await run(['scan', '--allow-unchecked-sources']);
      expect(optedIn.code).toBe(0);
      expect(optedIn.out).toMatch(/Not checked: +1 package/);
      expect(neverFetch).not.toHaveBeenCalled();
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('exits 1 and lists lockfile source findings when a version disagrees with its tarball (audit #1)', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'orvian-cli-mismatch-'));
    try {
      await fs.writeFile(
        path.join(tmpDir, 'package-lock.json'),
        JSON.stringify({
          name: 'mismatch',
          lockfileVersion: 3,
          packages: {
            '': { dependencies: { lodash: '^4.17.0' } },
            'node_modules/lodash': {
              version: '4.17.21',
              resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz',
            },
          },
        }),
      );
      let out = '';
      let err = '';
      const code = await runCli(['scan', '--local-only'], {
        stdout: (t) => (out += t),
        stderr: (t) => (err += t),
        cwd: tmpDir,
      });
      expect(code).toBe(1);
      expect(out).toMatch(/lockfile source findings \(1\)/i);
      expect(out).toMatch(/says lodash@4\.17\.21 but its resolved tarball is lodash@4\.17\.20/);
      expect(err).toMatch(/lockfile source finding/i);

      let json = '';
      await runCli(['scan', '--local-only', '--format', 'json'], {
        stdout: (t) => (json += t),
        stderr: () => {},
        cwd: tmpDir,
      });
      const report = JSON.parse(json) as { dependencies: Array<{ name: string; resolvedVersion: string }> };
      expect(report.dependencies.map((d) => `${d.name}@${d.resolvedVersion}`)).toEqual(['lodash@4.17.20']);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('prints help and version cleanly', async () => {
    let out = '';
    const codeHelp = await runCli(['--help'], {
      stdout: (t) => (out += t),
      stderr: () => {},
    });
    expect(codeHelp).toBe(0);
    expect(out).toContain('Orvian CLI');
    expect(out).toContain('orvian scan');

    let ver = '';
    const codeVer = await runCli(['--version'], {
      stdout: (t) => (ver += t),
      stderr: () => {},
    });
    expect(codeVer).toBe(0);
    expect(ver.trim()).toMatch(/^orvian \d+\.\d+\.\d+/);
  });

  it('runs scan, threshold enforcement, SARIF output, snapshot and compare end-to-end', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'orvian-cli-test-'));
    try {
      const lock1Path = path.join(tmpDir, 'lock1.json');
      const lock2Path = path.join(tmpDir, 'lock2.json');
      const snap1Path = path.join(tmpDir, 'baseline.json');

      await fs.writeFile(
        lock1Path,
        JSON.stringify({
          name: 'cli-fixture',
          version: '1.0.0',
          lockfileVersion: 3,
          packages: {
            '': { name: 'cli-fixture', dependencies: { lodash: '4.17.21' } },
            'node_modules/lodash': {
              version: '4.17.21',
              resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz',
            },
          },
        }),
      );

      await fs.writeFile(
        lock2Path,
        JSON.stringify({
          name: 'cli-fixture',
          version: '1.1.0',
          lockfileVersion: 3,
          packages: {
            '': { name: 'cli-fixture', dependencies: { lodash: '4.17.20' } },
            'node_modules/lodash': {
              version: '4.17.20',
              resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz',
            },
          },
        }),
      );

      const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
        const url = String(input);
        if (url === 'https://api.osv.dev/v1/querybatch') {
          const body = JSON.parse(String(init?.body)) as {
            queries: Array<{ version: string }>;
          };
          return makeResponse({
            results: body.queries.map((q) =>
              q.version === '4.17.20' ? { vulns: [{ id: 'GHSA-35jh-r3h4-6jhm' }] } : {},
            ),
          });
        }
        if (url === 'https://api.osv.dev/v1/vulns/GHSA-35jh-r3h4-6jhm') {
          return makeResponse({
            id: 'GHSA-35jh-r3h4-6jhm',
            summary: 'Command Injection in lodash',
            severity: [
              { type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H' },
            ],
            affected: [
              {
                package: { name: 'lodash', ecosystem: 'npm' },
                ranges: [{ events: [{ introduced: '0' }, { fixed: '4.17.21' }] }],
              },
            ],
          });
        }
        if (url.includes('/lodash/')) {
          return makeResponse({
            name: 'lodash',
            version: '4.17.20',
            maintainers: [{ name: 'jdalton' }],
            license: 'MIT',
          });
        }
        return makeResponse({}, 404);
      });

      // 1. Capture baseline snapshot on clean lock1
      const snapCode = await runCli(
        ['snapshot', '--lockfile', lock1Path, '--output', snap1Path],
        {
          stdout: () => {},
          stderr: () => {},
          fetchImpl: fetchMock,
          cwd: tmpDir,
        },
      );
      expect(snapCode).toBe(0);

      // 2. Scan vulnerable lock2 with --fail-on high -> exits 1
      let scanOut = '';
      let scanErr = '';
      const scanCode = await runCli(
        ['scan', '--lockfile', lock2Path, '--format', 'sarif', '--fail-on', 'high'],
        {
          stdout: (t) => (scanOut += t),
          stderr: (t) => (scanErr += t),
          fetchImpl: fetchMock,
          cwd: tmpDir,
        },
      );
      expect(scanCode).toBe(1);
      expect(scanErr).toContain('Threshold exceeded');
      const sarif = JSON.parse(scanOut);
      expect(sarif.version).toBe('2.1.0');
      expect(sarif.runs[0].results[0].ruleId).toBe('GHSA-35jh-r3h4-6jhm');

      // 3. Compare baseline against lock2 with --fail-on-new high -> exits 1 and reports new advisory
      let diffOut = '';
      const diffCode = await runCli(
        [
          'compare',
          snap1Path,
          '--lockfile',
          lock2Path,
          '--format',
          'markdown',
          '--fail-on-new',
          'high',
        ],
        {
          stdout: (t) => (diffOut += t),
          stderr: () => {},
          fetchImpl: fetchMock,
          cwd: tmpDir,
        },
      );
      expect(diffCode).toBe(1);
      expect(diffOut).toContain('## Comparison Against Previous Scan');
      expect(diffOut).toContain('advisory_added');

      // 4. Local-only mode exits 0 with zero network calls
      const neverFetch = vi.fn<typeof fetch>(() => {
        throw new Error('Should not fetch');
      });
      let localOut = '';
      const localCode = await runCli(['scan', '--lockfile', lock1Path, '--local-only'], {
        stdout: (t) => (localOut += t),
        stderr: () => {},
        fetchImpl: neverFetch,
        cwd: tmpDir,
      });
      expect(localCode).toBe(0);
      expect(neverFetch).not.toHaveBeenCalled();
      expect(localOut).toContain('local-only inventory');
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('auto-detects pnpm-lock.yaml and yarn.lock in scan, snapshot, and diff/compare', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'orvian-cli-multi-'));
    try {
      // 1. pnpm-lock.yaml auto-detection + diff alias
      const pnpmDir = path.join(tmpDir, 'pnpm-app');
      await fs.mkdir(pnpmDir);
      const pnpmLock = `lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      lodash:\n        specifier: ^4.17.21\n        version: 4.17.21\npackages:\n  lodash@4.17.21:\n    resolution: {integrity: sha512-${'A'.repeat(86)}==}\nsnapshots:\n  lodash@4.17.21: {}\n`;
      await fs.writeFile(path.join(pnpmDir, 'pnpm-lock.yaml'), pnpmLock);

      let pnpmOut = '';
      expect(
        await runCli(['scan', '--local-only', '--format', 'json'], {
          stdout: (t) => (pnpmOut += t),
          stderr: () => {},
          cwd: pnpmDir,
        }),
      ).toBe(0);
      const pnpmJson = JSON.parse(pnpmOut);
      expect(pnpmJson.scan.lockfileFormat).toBe('pnpm');
      expect(pnpmJson.dependencies).toHaveLength(1);
      expect(pnpmJson.dependencies[0].name).toBe('lodash');

      const snapPath = path.join(pnpmDir, 'base.json');
      expect(
        await runCli(['snapshot', '--local-only', '--output', snapPath], {
          stdout: () => {},
          stderr: () => {},
          cwd: pnpmDir,
        }),
      ).toBe(0);

      // Tamper integrity -> `orvian diff` exits 1
      await fs.writeFile(path.join(pnpmDir, 'pnpm-lock.yaml'), pnpmLock.replace('A'.repeat(86), 'B'.repeat(86)));
      let diffErr = '';
      expect(
        await runCli(['diff', snapPath, '--local-only'], {
          stdout: () => {},
          stderr: (t) => (diffErr += t),
          cwd: pnpmDir,
        }),
      ).toBe(1);
      expect(diffErr).toMatch(/Integrity changed/i);

      // 2. yarn.lock auto-detection + registry.yarnpkg.com default allowed source
      const yarnDir = path.join(tmpDir, 'yarn-app');
      await fs.mkdir(yarnDir);
      const yarnBase = `# yarn lockfile v1\n\nlodash@^4.17.21:\n  version "4.17.21"\n  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz"\n  integrity sha512-${'A'.repeat(86)}==\n`;
      await fs.writeFile(path.join(yarnDir, 'yarn.lock'), yarnBase);

      const yarnSnap = path.join(yarnDir, 'base.json');
      expect(
        await runCli(['snapshot', '--local-only', '--output', yarnSnap], {
          stdout: () => {},
          stderr: () => {},
          cwd: yarnDir,
        }),
      ).toBe(0);

      // Adding a package from registry.yarnpkg.com exits 0 under Yarn Classic default allowed sources
      const yarnHead = `${yarnBase}\nms@^2.1.3:\n  version "2.1.3"\n  resolved "https://registry.yarnpkg.com/ms/-/ms-2.1.3.tgz"\n  integrity sha512-${'C'.repeat(86)}==\n`;
      await fs.writeFile(path.join(yarnDir, 'yarn.lock'), yarnHead);
      expect(
        await runCli(['compare', yarnSnap, '--local-only'], {
          stdout: () => {},
          stderr: () => {},
          cwd: yarnDir,
        }),
      ).toBe(0);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('discovers nested monorepo lockfiles across npm, pnpm, and yarn while skipping ignored dirs and symlinks', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'orvian-cli-monorepo-'));
    try {
      const npmLock = JSON.stringify({
        name: 'web',
        lockfileVersion: 3,
        packages: {
          '': { name: 'web', dependencies: { chalk: '5.3.0' } },
          'node_modules/chalk': {
            version: '5.3.0',
            resolved: 'https://registry.npmjs.org/chalk/-/chalk-5.3.0.tgz',
            integrity: `sha512-${'A'.repeat(86)}==`,
          },
        },
      });
      const pnpmLock = `lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      lodash:\n        specifier: ^4.17.21\n        version: 4.17.21\npackages:\n  lodash@4.17.21:\n    resolution: {integrity: sha512-${'B'.repeat(86)}==}\nsnapshots:\n  lodash@4.17.21: {}\n`;
      const yarnLock = `# yarn lockfile v1\n\nms@^2.1.3:\n  version "2.1.3"\n  resolved "https://registry.yarnpkg.com/ms/-/ms-2.1.3.tgz"\n  integrity sha512-${'C'.repeat(86)}==\n`;

      const writeRel = async (rel: string, content: string) => {
        const full = path.join(tmpDir, rel);
        await fs.mkdir(path.dirname(full), { recursive: true });
        await fs.writeFile(full, content);
      };

      // Real nested workspace lockfiles
      await writeRel('apps/web/package-lock.json', npmLock);
      await writeRel('packages/api/pnpm-lock.yaml', pnpmLock);
      await writeRel('tools/cli/yarn.lock', yarnLock);

      // Decoy lockfiles inside ignored directories (must be skipped)
      await writeRel('node_modules/decoy/package-lock.json', '{invalid json');
      await writeRel('.git/package-lock.json', '{invalid json');
      await writeRel('dist/package-lock.json', '{invalid json');
      await writeRel('vendor/lib/yarn.lock', 'not a lockfile');

      // Symlinked lockfile (must be skipped during auto-discovery)
      await fs.mkdir(path.join(tmpDir, 'linked'), { recursive: true });
      await fs.symlink(path.join(tmpDir, 'apps/web/package-lock.json'), path.join(tmpDir, 'linked/package-lock.json'));

      // 1. JSON scan discovers all 3 lockfiles grouped by path
      let jsonOut = '';
      expect(
        await runCli(['scan', '--local-only', '--format', 'json'], {
          stdout: (t) => (jsonOut += t),
          stderr: () => {},
          cwd: tmpDir,
        }),
      ).toBe(0);
      const parsed = JSON.parse(jsonOut);
      expect(parsed.kind).toBe('orvian-multi-scan');
      expect(parsed.summary.lockfileCount).toBe(3);
      expect(parsed.summary.totalDependencies).toBe(3);
      expect(parsed.lockfiles.map((l: { path: string }) => l.path)).toEqual([
        'apps/web/package-lock.json',
        'packages/api/pnpm-lock.yaml',
        'tools/cli/yarn.lock',
      ]);

      // 2. Table, Markdown, and SARIF grouped output
      let tableOut = '';
      expect(
        await runCli(['scan', '--local-only', '--format', 'table'], {
          stdout: (t) => (tableOut += t),
          stderr: () => {},
          cwd: tmpDir,
        }),
      ).toBe(0);
      expect(tableOut).toContain('=== apps/web/package-lock.json ===');
      expect(tableOut).toContain('=== packages/api/pnpm-lock.yaml ===');
      expect(tableOut).toContain('=== tools/cli/yarn.lock ===');

      let mdOut = '';
      expect(
        await runCli(['scan', '--local-only', '--format', 'markdown'], {
          stdout: (t) => (mdOut += t),
          stderr: () => {},
          cwd: tmpDir,
        }),
      ).toBe(0);
      expect(mdOut).toContain('# Orvian Dependency Report (3 lockfiles)');
      expect(mdOut).toContain('## `packages/api/pnpm-lock.yaml`');

      let sarifOut = '';
      expect(
        await runCli(['scan', '--local-only', '--format', 'sarif'], {
          stdout: (t) => (sarifOut += t),
          stderr: () => {},
          cwd: tmpDir,
        }),
      ).toBe(0);
      const sarif = JSON.parse(sarifOut);
      expect(sarif.runs).toHaveLength(3);

      // 3. Explicit --lockfile filters to a single file and preserves single-lockfile format
      let singleOut = '';
      expect(
        await runCli(['scan', '--local-only', '--format', 'json', '--lockfile', 'apps/web/package-lock.json'], {
          stdout: (t) => (singleOut += t),
          stderr: () => {},
          cwd: tmpDir,
        }),
      ).toBe(0);
      const single = JSON.parse(singleOut);
      expect(single.kind).toBeUndefined();
      expect(single.scan.lockfileFormat).toBe('npm');
      expect(single.dependencies).toHaveLength(1);

      // 4. Multi-lockfile snapshot + diff catches integrity tampering in one nested lockfile
      const snapPath = path.join(tmpDir, 'baseline.json');
      expect(
        await runCli(['snapshot', '--local-only', '--output', snapPath], {
          stdout: () => {},
          stderr: () => {},
          cwd: tmpDir,
        }),
      ).toBe(0);
      const snapJson = JSON.parse(await fs.readFile(snapPath, 'utf8'));
      expect(snapJson.kind).toBe('orvian-multi-snapshot');
      expect(Object.keys(snapJson.snapshots).sort()).toEqual([
        'apps/web/package-lock.json',
        'packages/api/pnpm-lock.yaml',
        'tools/cli/yarn.lock',
      ]);

      // Unchanged -> exit 0
      expect(
        await runCli(['diff', snapPath, '--local-only'], {
          stdout: () => {},
          stderr: () => {},
          cwd: tmpDir,
        }),
      ).toBe(0);

      // Tamper integrity in packages/api/pnpm-lock.yaml -> exit 1 with lockfile path prefix
      await writeRel('packages/api/pnpm-lock.yaml', pnpmLock.replace('B'.repeat(86), 'D'.repeat(86)));
      let diffOut = '';
      let diffErr = '';
      expect(
        await runCli(['diff', snapPath, '--local-only', '--format', 'json'], {
          stdout: (t) => (diffOut += t),
          stderr: (t) => (diffErr += t),
          cwd: tmpDir,
        }),
      ).toBe(1);
      expect(diffErr).toContain('[packages/api/pnpm-lock.yaml]');
      expect(diffErr).toMatch(/Integrity changed/i);
      const diffParsed = JSON.parse(diffOut);
      expect(diffParsed.kind).toBe('orvian-multi-scan');
      expect(diffParsed.lockfiles).toHaveLength(3);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });
});
