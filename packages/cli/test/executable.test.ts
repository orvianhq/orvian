import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { BRAND } from '@orvianlabs/core/brand';
import cliPackageJson from '../package.json';

const expectedVersion = cliPackageJson.version;

const testDir = path.dirname(fileURLToPath(import.meta.url));
const cliPkgDir = path.resolve(testDir, '..');
const repoRoot = path.resolve(cliPkgDir, '..', '..');
const buildCliScript = path.join(repoRoot, 'scripts', 'build-cli.mjs');

function runNpm(args: readonly string[], cwd: string): string {
  const npmExecPath = process.env.npm_execpath;
  if (npmExecPath && npmExecPath.endsWith('.js')) {
    return execFileSync(process.execPath, [npmExecPath, ...args], {
      cwd,
      encoding: 'utf8',
    });
  }
  const npmBin = process.platform === 'win32' ? 'npm.cmd' : 'npm';
  return execFileSync(npmBin, [...args], {
    cwd,
    encoding: 'utf8',
  });
}

function runInstalledBin(binPath: string, args: readonly string[], cwd: string) {
  if (process.platform === 'win32') {
    const comspec = process.env.ComSpec || 'cmd.exe';
    return spawnSync(comspec, ['/d', '/s', '/c', binPath, ...args], {
      cwd,
      encoding: 'utf8',
    });
  }
  return spawnSync(binPath, [...args], {
    cwd,
    encoding: 'utf8',
  });
}

describe('Orvian CLI installed executable', () => {
  let tmpDir = '';
  let installDir = '';
  let fixtureDir = '';
  let binPath = '';

  beforeAll(async () => {
    tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'orvian-cli-bin-'));
    installDir = path.join(tmpDir, 'install');
    fixtureDir = path.join(tmpDir, 'fixtures');
    await fs.mkdir(fixtureDir, { recursive: true });

    // Build the CLI bundle from current source so the test works on a fresh checkout.
    execFileSync(process.execPath, [buildCliScript], {
      cwd: repoRoot,
      encoding: 'utf8',
    });

    const packOutput = runNpm(['pack', '--pack-destination', tmpDir, '--silent'], cliPkgDir);
    const tarballName = packOutput.trim().split(/\r?\n/).pop();
    if (!tarballName) {
      throw new Error(`npm pack did not output a tarball filename: ${packOutput}`);
    }

    runNpm(
      [
        'install',
        '--ignore-scripts',
        '--offline',
        '--no-audit',
        '--no-fund',
        '--prefix',
        installDir,
        path.join(tmpDir, tarballName),
      ],
      tmpDir,
    );

    binPath = path.join(
      installDir,
      'node_modules',
      '.bin',
      process.platform === 'win32' ? 'orvian.cmd' : 'orvian',
    );
  }, 30_000);

  afterAll(async () => {
    if (tmpDir) {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('installs the npm bin entry as a symlink on POSIX', async () => {
    const stat = await fs.lstat(binPath);
    if (process.platform !== 'win32') {
      expect(stat.isSymbolicLink()).toBe(true);
    } else {
      expect(stat.isFile()).toBe(true);
    }
  });

  it('prints version when executed via the npm-installed bin symlink', () => {
    const result = runInstalledBin(binPath, ['--version'], fixtureDir);
    expect(result.error).toBeUndefined();
    expect(result.status).toBe(0);
    expect(result.stdout.trim()).toBe(`${BRAND.wordmark} ${expectedVersion}`);
    expect(result.stderr).toBe('');
  });

  it('prints help text when executed via the npm-installed bin symlink', () => {
    const result = runInstalledBin(binPath, ['--help'], fixtureDir);
    expect(result.error).toBeUndefined();
    expect(result.status).toBe(0);
    expect(result.stdout).toContain(`${BRAND.name} CLI (${expectedVersion})`);
    expect(result.stdout).toContain('Usage:');
    expect(result.stdout).toContain('orvian scan');
    expect(result.stderr).toBe('');
  });

  it('scans a valid lockfile in local-only mode and exits 0', async () => {
    const validLockfile = path.join(fixtureDir, 'valid-package-lock.json');
    await fs.writeFile(
      validLockfile,
      JSON.stringify({
        name: 'valid-fixture',
        version: '1.0.0',
        lockfileVersion: 3,
        packages: {
          '': { name: 'valid-fixture', dependencies: { lodash: '4.17.21' } },
          'node_modules/lodash': {
            version: '4.17.21',
            resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz',
          },
        },
      }),
    );

    const result = runInstalledBin(
      binPath,
      ['scan', '--lockfile', validLockfile, '--local-only'],
      fixtureDir,
    );
    expect(result.error).toBeUndefined();
    expect(result.status).toBe(0);
    expect(result.stdout).toContain('Orvian Scan — valid-fixture@1.0.0');
    expect(result.stdout).toContain('local-only inventory');
    expect(result.stdout).toContain('Dependencies: 1 total');
    expect(result.stderr).toBe('');

    const jsonResult = runInstalledBin(
      binPath,
      ['scan', '--lockfile', validLockfile, '--local-only', '--format', 'json'],
      fixtureDir,
    );
    expect(jsonResult.error).toBeUndefined();
    expect(jsonResult.status).toBe(0);
    const parsed = JSON.parse(jsonResult.stdout) as {
      dependencies: Array<{ name: string; resolvedVersion: string }>;
    };
    expect(parsed.dependencies.map((d) => `${d.name}@${d.resolvedVersion}`)).toEqual([
      'lodash@4.17.21',
    ]);
    expect(jsonResult.stderr).toBe('');
  });

  it('exits 2 with an error message for an invalid command', () => {
    const result = runInstalledBin(binPath, ['not-a-command'], fixtureDir);
    expect(result.error).toBeUndefined();
    expect(result.status).toBe(2);
    expect(result.stderr).toContain('Unknown command "not-a-command"');
  });

  it('exits 2 with an error message for a missing lockfile', () => {
    const missingLockfile = path.join(fixtureDir, 'does-not-exist.json');
    const result = runInstalledBin(
      binPath,
      ['scan', '--lockfile', missingLockfile, '--local-only'],
      fixtureDir,
    );
    expect(result.error).toBeUndefined();
    expect(result.status).toBe(2);
    expect(result.stderr).toContain('Could not read lockfile');
  });

  it('exits 1 on lockfile source findings in local-only mode', async () => {
    const mismatchLockfile = path.join(fixtureDir, 'mismatch-package-lock.json');
    await fs.writeFile(
      mismatchLockfile,
      JSON.stringify({
        name: 'mismatch-fixture',
        version: '1.0.0',
        lockfileVersion: 3,
        packages: {
          '': { name: 'mismatch-fixture', dependencies: { lodash: '^4.17.0' } },
          'node_modules/lodash': {
            version: '4.17.21',
            resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz',
          },
        },
      }),
    );

    const result = runInstalledBin(
      binPath,
      ['scan', '--lockfile', mismatchLockfile, '--local-only'],
      fixtureDir,
    );
    expect(result.error).toBeUndefined();
    expect(result.status).toBe(1);
    expect(result.stdout).toMatch(/lockfile source findings \(1\)/i);
    expect(result.stderr).toMatch(/lockfile source findings: 1/i);
  });

  it('exits 1 when a deterministic snapshot comparison exceeds --fail-on-new threshold', async () => {
    const baselinePath = path.join(fixtureDir, 'baseline-snapshot.json');
    const currentPath = path.join(fixtureDir, 'current-snapshot.json');

    const baseSnapshot = {
      kind: 'orvian-snapshot',
      schemaVersion: 1,
      snapshot: {
        id: 'snap-baseline',
        createdAt: '2026-01-01T00:00:00.000Z',
        source: { kind: 'file', label: 'package-lock.json' },
        status: 'complete',
        warnings: [],
        dependencies: [
          {
            key: 'lodash@4.17.21',
            name: 'lodash',
            resolvedVersion: '4.17.21',
            direct: true,
            dev: false,
            sourceType: 'registry',
          },
        ],
        vulnerabilities: [],
        metadataByKey: {},
      },
    };

    const vulnerableSnapshot = {
      kind: 'orvian-snapshot',
      schemaVersion: 1,
      snapshot: {
        id: 'snap-current',
        createdAt: '2026-01-02T00:00:00.000Z',
        source: { kind: 'file', label: 'package-lock.json' },
        status: 'complete',
        warnings: [],
        dependencies: [
          {
            key: 'lodash@4.17.20',
            name: 'lodash',
            resolvedVersion: '4.17.20',
            direct: true,
            dev: false,
            sourceType: 'registry',
          },
        ],
        vulnerabilities: [
          {
            id: 'GHSA-35jh-r3h4-6jhm',
            packageKey: 'lodash@4.17.20',
            packageName: 'lodash',
            packageVersion: '4.17.20',
            severity: 'high',
            summary: 'Command Injection in lodash',
            fixedVersions: ['4.17.21'],
          },
        ],
        metadataByKey: {},
      },
    };

    await fs.writeFile(baselinePath, JSON.stringify(baseSnapshot));
    await fs.writeFile(currentPath, JSON.stringify(vulnerableSnapshot));

    const result = runInstalledBin(
      binPath,
      ['compare', baselinePath, currentPath, '--fail-on-new', 'high'],
      fixtureDir,
    );
    expect(result.error).toBeUndefined();
    expect(result.status).toBe(1);
    expect(result.stdout).toContain('GHSA-35jh-r3h4-6jhm');
    expect(result.stderr).toContain('Threshold exceeded: 1 newly introduced advisory at or above "high".');
  });

  it('allows importing the CLI implementation without executing it', async () => {
    const stdoutSpy = vi.spyOn(process.stdout, 'write').mockImplementation(() => true);
    const stderrSpy = vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
    const prevExitCode = process.exitCode;
    try {
      vi.resetModules();
      const mod = await import('../src/orvian');
      expect(typeof mod.runCli).toBe('function');
      expect(stdoutSpy).not.toHaveBeenCalled();
      expect(stderrSpy).not.toHaveBeenCalled();
      expect(process.exitCode).toBe(prevExitCode);
    } finally {
      stdoutSpy.mockRestore();
      stderrSpy.mockRestore();
    }
  });
});
