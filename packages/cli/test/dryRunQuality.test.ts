import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { runCli, type CliIo } from '../src/orvian';

const tempDirs: string[] = [];

async function makeWorkspace(): Promise<string> {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'orvian-quality-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    await rm(dir, { recursive: true, force: true });
  }
});

interface MockPkgConfig {
  version: string;
  deprecated?: string;
  scripts?: Record<string, string>;
  vuln?: {
    id: string;
    summary: string;
    severityScore: string;
    fixedVersions?: string[];
  };
}

function createMockFetch(packages: Record<string, MockPkgConfig>): typeof fetch {
  return async (input, init) => {
    const url = typeof input === 'string' ? input : input.toString();
    if (url.startsWith('https://api.osv.dev/v1/querybatch')) {
      const body = JSON.parse(String(init?.body ?? '{}')) as {
        queries: Array<{ package: { name: string }; version: string }>;
      };
      return new Response(
        JSON.stringify({
          results: body.queries.map((q) => {
            const cfg = packages[q.package.name];
            if (cfg?.vuln && cfg.version === q.version) {
              return { vulns: [{ id: cfg.vuln.id }] };
            }
            return {};
          }),
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }

    if (url.startsWith('https://api.osv.dev/v1/vulns/')) {
      const vulnId = decodeURIComponent(url.slice('https://api.osv.dev/v1/vulns/'.length));
      const match = Object.entries(packages).find(([, cfg]) => cfg.vuln?.id === vulnId);
      if (match) {
        const [pkgName, cfg] = match;
        return new Response(
          JSON.stringify({
            id: cfg.vuln!.id,
            summary: cfg.vuln!.summary,
            severity: [{ type: 'CVSS_V3', score: cfg.vuln!.severityScore }],
            affected: [
              {
                package: { name: pkgName, ecosystem: 'npm' },
                ranges: [
                  {
                    type: 'SEMVER',
                    events: [
                      { introduced: '0' },
                      ...(cfg.vuln!.fixedVersions ?? []).map((fixed) => ({ fixed })),
                    ],
                  },
                ],
              },
            ],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response('{}', { status: 404 });
    }

    if (url.startsWith('https://registry.npmjs.org/')) {
      const rest = url.slice('https://registry.npmjs.org/'.length);
      const lastSlash = rest.lastIndexOf('/');
      const name = decodeURIComponent(rest.slice(0, lastSlash));
      const version = decodeURIComponent(rest.slice(lastSlash + 1));
      const cfg = packages[name];
      if (cfg && cfg.version === version) {
        return new Response(
          JSON.stringify({
            name,
            version,
            deprecated: cfg.deprecated,
            scripts: cfg.scripts,
            maintainers: [{ name: 'maint' }],
            license: 'MIT',
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response('{}', { status: 404 });
    }

    return new Response('{}', { status: 404 });
  };
}

function makeIo(
  cwd: string,
  extra: Partial<CliIo> = {},
): { io: CliIo; out: () => string; err: () => string } {
  let stdout = '';
  let stderr = '';
  return {
    io: {
      cwd,
      stdout: (t) => {
        stdout += t;
      },
      stderr: (t) => {
        stderr += t;
      },
      ...extra,
    },
    out: () => stdout,
    err: () => stderr,
  };
}

const MIXED_SCOPE_LOCKFILE = JSON.stringify({
  name: 'scope-app',
  version: '1.0.0',
  lockfileVersion: 3,
  packages: {
    '': {
      name: 'scope-app',
      version: '1.0.0',
      dependencies: { 'prod-pkg': '^1.0.0' },
      optionalDependencies: { 'opt-pkg': '^1.0.0' },
      devDependencies: { 'dev-vuln': '^2.0.0', 'dev-unresolved': '^1.0.0' },
    },
    'node_modules/prod-pkg': {
      version: '1.0.0',
      resolved: 'https://registry.npmjs.org/prod-pkg/-/prod-pkg-1.0.0.tgz',
      integrity: 'sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==',
    },
    'node_modules/opt-pkg': {
      version: '1.0.0',
      optional: true,
      resolved: 'https://registry.npmjs.org/opt-pkg/-/opt-pkg-1.0.0.tgz',
      integrity: 'sha512-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB==',
    },
    'node_modules/dev-vuln': {
      version: '2.0.0',
      dev: true,
      resolved: 'https://registry.npmjs.org/dev-vuln/-/dev-vuln-2.0.0.tgz',
      integrity: 'sha512-CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC==',
    },
    'node_modules/dev-unresolved': {
      version: '1.0.0',
      dev: true,
    },
  },
});

const MIXED_MOCK_FETCH = createMockFetch({
  'prod-pkg': {
    version: '1.0.0',
    deprecated: 'Use prod-pkg-v2 instead',
    scripts: { postinstall: 'node setup.js' },
    vuln: {
      id: 'GHSA-prod-1111-2222',
      summary: 'Production medium vulnerability',
      severityScore: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N',
      fixedVersions: ['1.0.1'],
    },
  },
  'opt-pkg': {
    version: '1.0.0',
  },
  'dev-vuln': {
    version: '2.0.0',
    deprecated: 'Old dev tool',
    scripts: { preinstall: 'echo dev' },
    vuln: {
      id: 'GHSA-devv-9999-8888',
      summary: 'Development critical vulnerability',
      severityScore: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
      fixedVersions: ['2.0.1'],
    },
  },
});

describe('CLI dry-run quality improvements', () => {
  it('accurately scopes --prod-only counts across table, json, markdown, sarif, and multi-lockfile reports', async () => {
    const dir = await makeWorkspace();
    await writeFile(path.join(dir, 'package-lock.json'), MIXED_SCOPE_LOCKFILE, 'utf8');

    // Table format
    const tableRun = makeIo(dir, { fetchImpl: MIXED_MOCK_FETCH });
    const tableCode = await runCli(
      ['scan', '--prod-only', '--allow-unchecked-sources'],
      tableRun.io,
    );
    expect(tableCode).toBe(0);
    expect(tableRun.out()).toContain('Scope: production and optional (--prod-only; excludes 2 dev packages)');
    expect(tableRun.out()).toContain('Dependencies: 2 in scope (1 prod, 1 optional | 2 direct, 0 transitive; 2 dev excluded)');
    expect(tableRun.out()).toContain('Advisories:   1 advisory (critical: 0, high: 0, medium: 1, low: 0)');
    expect(tableRun.out()).toContain('Metadata:     1 deprecated, 1 install scripts');
    expect(tableRun.out()).toContain('Deprecated packages (1, informational):');
    expect(tableRun.out()).toContain('prod-pkg@1.0.0');
    expect(tableRun.out()).toContain('Declared install scripts (1, informational):');
    expect(tableRun.out()).toContain('GHSA-prod-1111-2222');
    expect(tableRun.out()).not.toContain('dev-vuln');
    expect(tableRun.out()).not.toContain('GHSA-devv-9999-8888');

    // JSON format
    const jsonRun = makeIo(dir, { fetchImpl: MIXED_MOCK_FETCH });
    const jsonCode = await runCli(
      ['scan', '--prod-only', '--format', 'json', '--allow-unchecked-sources'],
      jsonRun.io,
    );
    expect(jsonCode).toBe(0);
    const jsonReport = JSON.parse(jsonRun.out());
    expect(jsonReport.scan.scopeFilter).toBe('prod-only');
    expect(jsonReport.scan.excludedDevDependencies).toBe(2);
    expect(jsonReport.scan.stats.totalDependencies).toBe(2);
    expect(jsonReport.scan.stats.productionDependencies).toBe(1);
    expect(jsonReport.scan.stats.optionalDependencies).toBe(1);
    expect(jsonReport.scan.stats.devDependencies).toBe(0);
    expect(jsonReport.scan.stats.totalVulnerabilities).toBe(1);
    expect(jsonReport.scan.stats.deprecatedCount).toBe(1);
    expect(jsonReport.scan.stats.installScriptCount).toBe(1);
    expect(jsonReport.scan.coverage.checked).toBe(2);
    expect(jsonReport.scan.coverage.notChecked).toBe(0);
    expect(jsonReport.dependencies.map((d: { name: string }) => d.name).sort()).toEqual([
      'opt-pkg',
      'prod-pkg',
    ]);
    expect(jsonReport.vulnerabilities.map((v: { id: string }) => v.id)).toEqual([
      'GHSA-prod-1111-2222',
    ]);

    // Markdown format
    const mdRun = makeIo(dir, { fetchImpl: MIXED_MOCK_FETCH });
    expect(
      await runCli(['scan', '--prod-only', '--format', 'markdown', '--allow-unchecked-sources'], mdRun.io),
    ).toBe(0);
    expect(mdRun.out()).toContain('production and optional (--prod-only; excludes 2 dev packages)');
    expect(mdRun.out()).toContain('Dependencies: 2 in scope');
    expect(mdRun.out()).toContain('GHSA-prod-1111-2222');
    expect(mdRun.out()).not.toContain('GHSA-devv-9999-8888');

    // SARIF format
    const sarifRun = makeIo(dir, { fetchImpl: MIXED_MOCK_FETCH });
    expect(
      await runCli(['scan', '--prod-only', '--format', 'sarif', '--allow-unchecked-sources'], sarifRun.io),
    ).toBe(0);
    const sarif = JSON.parse(sarifRun.out());
    expect(sarif.runs[0].properties.prodOnly).toBe(true);
    expect(sarif.runs[0].results.map((r: { ruleId: string }) => r.ruleId)).toEqual([
      'GHSA-prod-1111-2222',
    ]);

    // Multi-lockfile --prod-only JSON summary
    const multiDir = await makeWorkspace();
    await mkdir(path.join(multiDir, 'apps/api'), { recursive: true });
    await mkdir(path.join(multiDir, 'apps/web'), { recursive: true });
    await writeFile(path.join(multiDir, 'apps/api/package-lock.json'), MIXED_SCOPE_LOCKFILE, 'utf8');
    await writeFile(path.join(multiDir, 'apps/web/package-lock.json'), MIXED_SCOPE_LOCKFILE, 'utf8');

    const multiJsonRun = makeIo(multiDir, { fetchImpl: MIXED_MOCK_FETCH });
    expect(
      await runCli(['scan', '--prod-only', '--format', 'json', '--allow-unchecked-sources'], multiJsonRun.io),
    ).toBe(0);
    const multiJson = JSON.parse(multiJsonRun.out());
    expect(multiJson.scopeFilter).toBe('prod-only');
    expect(multiJson.summary.totalDependencies).toBe(4);
    expect(multiJson.summary.totalVulnerabilities).toBe(2);
    expect(multiJson.lockfiles.map((l: { path: string }) => l.path)).toEqual([
      'apps/api/package-lock.json',
      'apps/web/package-lock.json',
    ]);
  });

  it('preserves relative lockfile paths in nested scan results and error messages', async () => {
    const dir = await makeWorkspace();
    await mkdir(path.join(dir, 'apps/web'), { recursive: true });
    await writeFile(path.join(dir, 'apps/web/package-lock.json'), MIXED_SCOPE_LOCKFILE, 'utf8');

    // Table, JSON, SARIF single nested scan
    const tableRun = makeIo(dir, { fetchImpl: MIXED_MOCK_FETCH });
    expect(
      await runCli(
        ['scan', '--lockfile', 'apps/web/package-lock.json', '--allow-unchecked-sources'],
        tableRun.io,
      ),
    ).toBe(0);
    expect(tableRun.out()).toContain('File: apps/web/package-lock.json');

    const jsonRun = makeIo(dir, { fetchImpl: MIXED_MOCK_FETCH });
    expect(
      await runCli(
        ['scan', '--lockfile', 'apps/web/package-lock.json', '--format', 'json', '--allow-unchecked-sources'],
        jsonRun.io,
      ),
    ).toBe(0);
    expect(JSON.parse(jsonRun.out()).scan.fileName).toBe('apps/web/package-lock.json');

    const sarifRun = makeIo(dir, { fetchImpl: MIXED_MOCK_FETCH });
    expect(
      await runCli(
        ['scan', '--lockfile', 'apps/web/package-lock.json', '--format', 'sarif', '--allow-unchecked-sources'],
        sarifRun.io,
      ),
    ).toBe(0);
    const sarif = JSON.parse(sarifRun.out());
    expect(sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri).toBe(
      'apps/web/package-lock.json',
    );

    // Nested malformed lockfile error identifies the relative path
    await mkdir(path.join(dir, 'services/broken'), { recursive: true });
    await writeFile(path.join(dir, 'services/broken/package-lock.json'), '{not-json', 'utf8');
    const brokenRun = makeIo(dir);
    expect(
      await runCli(['scan', '--lockfile', 'services/broken/package-lock.json', '--local-only'], brokenRun.io),
    ).toBe(2);
    expect(brokenRun.err()).toContain('services/broken/package-lock.json');
    expect(brokenRun.out()).toBe('');
  });

  it('gives actionable diagnostics for lockfile v1 and never silently skips it in multi-lockfile scans', async () => {
    const dir = await makeWorkspace();
    const v1Lockfile = JSON.stringify({
      name: 'legacy-app',
      version: '1.0.0',
      lockfileVersion: 1,
      dependencies: {
        lodash: { version: '4.17.20' },
      },
    });
    await mkdir(path.join(dir, 'legacy'), { recursive: true });
    await writeFile(path.join(dir, 'legacy/package-lock.json'), v1Lockfile, 'utf8');

    // Single v1 scan
    const singleRun = makeIo(dir);
    const singleCode = await runCli(
      ['scan', '--lockfile', 'legacy/package-lock.json', '--local-only'],
      singleRun.io,
    );
    expect(singleCode).toBe(2);
    expect(singleRun.out()).toBe('');
    expect(singleRun.err()).toContain('UNSUPPORTED_VERSION');
    expect(singleRun.err()).toContain('legacy/package-lock.json');
    expect(singleRun.err()).toContain('npm install --package-lock-only');

    // Multi-lockfile discovery with 1 valid v3 lockfile + 1 nested v1 lockfile
    await writeFile(path.join(dir, 'package-lock.json'), MIXED_SCOPE_LOCKFILE, 'utf8');
    const multiRun = makeIo(dir);
    const multiCode = await runCli(['scan', '--local-only'], multiRun.io);
    expect(multiCode).toBe(2);
    expect(multiRun.out()).toBe('');
    expect(multiRun.err()).toContain('legacy/package-lock.json');
    expect(multiRun.err()).toContain('npm install --package-lock-only');
    expect(multiRun.err()).toContain('--lockfile <path>');
    expect(multiRun.err()).toContain('No report was emitted');
  });

  it('emits stderr-only progress feedback for longer scans without corrupting stdout or CI logs', async () => {
    const dir = await makeWorkspace();
    await writeFile(path.join(dir, 'package-lock.json'), MIXED_SCOPE_LOCKFILE, 'utf8');

    // TTY progress with --format json: stdout stays valid JSON, stderr gets \r updates and clears line
    const ttyRun = makeIo(dir, {
      fetchImpl: MIXED_MOCK_FETCH,
      isStderrTTY: true,
      progressDelayMs: 0,
    });
    expect(
      await runCli(['scan', '--format', 'json', '--allow-unchecked-sources'], ttyRun.io),
    ).toBe(0);
    expect(() => JSON.parse(ttyRun.out())).not.toThrow();
    expect(ttyRun.err()).toContain('Scanning package-lock.json:');
    expect(ttyRun.err()).toContain('\r\x1b[K');

    // Non-TTY / CI progress with --format json: plain newline lines, zero \r or ANSI escapes
    const ciRun = makeIo(dir, {
      fetchImpl: MIXED_MOCK_FETCH,
      isStderrTTY: false,
      progressDelayMs: 0,
    });
    expect(
      await runCli(['scan', '--format', 'json', '--allow-unchecked-sources'], ciRun.io),
    ).toBe(0);
    expect(() => JSON.parse(ciRun.out())).not.toThrow();
    expect(ciRun.err()).toContain('Scanning package-lock.json:');
    expect(ciRun.err()).not.toContain('\r');
    expect(ciRun.err()).not.toContain('\x1b');

    // --local-only emits zero progress even when delay is 0
    const localRun = makeIo(dir, {
      isStderrTTY: true,
      progressDelayMs: 0,
    });
    expect(await runCli(['scan', '--local-only', '--format', 'json'], localRun.io)).toBe(0);
    expect(() => JSON.parse(localRun.out())).not.toThrow();
    expect(localRun.err()).toBe('');
  });

  it('lists affected metadata-notice packages and avoids truncating long scoped versions or fix versions', async () => {
    const dir = await makeWorkspace();
    const longPkg = '@organization-security/very-long-package-name';
    const longVer = '12.34.56-beta.20261230.1';
    const deprecatedPkg = '@corp/legacy-helper';
    const deprecatedVer = '2.14.9-alpha.3';
    const lockfile = JSON.stringify({
      name: 'metadata-app',
      version: '1.0.0',
      lockfileVersion: 3,
      packages: {
        '': {
          name: 'metadata-app',
          version: '1.0.0',
          dependencies: {
            [longPkg]: `^${longVer}`,
            [deprecatedPkg]: `^${deprecatedVer}`,
            'native-addon': '^3.4.5',
            'prepare-only-lib': '^1.2.3',
          },
        },
        [`node_modules/${longPkg}`]: {
          version: longVer,
          resolved: `https://registry.npmjs.org/${longPkg}/-/very-long-package-name-${longVer}.tgz`,
          integrity: 'sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==',
        },
        [`node_modules/${deprecatedPkg}`]: {
          version: deprecatedVer,
          resolved: `https://registry.npmjs.org/${deprecatedPkg}/-/legacy-helper-${deprecatedVer}.tgz`,
          integrity: 'sha512-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB==',
        },
        'node_modules/native-addon': {
          version: '3.4.5',
          resolved: 'https://registry.npmjs.org/native-addon/-/native-addon-3.4.5.tgz',
          integrity: 'sha512-CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC==',
        },
        'node_modules/prepare-only-lib': {
          version: '1.2.3',
          resolved: 'https://registry.npmjs.org/prepare-only-lib/-/prepare-only-lib-1.2.3.tgz',
          integrity: 'sha512-DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD==',
        },
      },
    });
    await writeFile(path.join(dir, 'package-lock.json'), lockfile, 'utf8');

    const mockFetch = createMockFetch({
      [longPkg]: {
        version: longVer,
        vuln: {
          id: 'GHSA-long-1234-5678',
          summary: 'Issue in long scoped package',
          severityScore: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
          fixedVersions: ['12.34.57-security.1', '13.0.0-rc.1'],
        },
      },
      [deprecatedPkg]: {
        version: deprecatedVer,
        deprecated: 'Migrated to @corp/modern-helper',
      },
      'native-addon': {
        version: '3.4.5',
        scripts: { postinstall: 'node-gyp rebuild' },
      },
      'prepare-only-lib': {
        version: '1.2.3',
        scripts: { prepare: 'tsc' },
      },
    });

    const run = makeIo(dir, { fetchImpl: mockFetch });
    expect(await runCli(['scan'], run.io)).toBe(0);
    const out = run.out();

    // Full scoped package@version and full fixed version without truncation
    expect(out).toContain(`${longPkg}@${longVer}`);
    expect(out).toContain('12.34.57-security.1');
    expect(out).not.toContain('…');

    // Metadata notices list affected packages and exclude prepare-only registry tarballs
    expect(out).toContain('Metadata:     1 deprecated, 1 install scripts');
    expect(out).toContain('Deprecated packages (1, informational):');
    expect(out).toContain(`- ${deprecatedPkg}@${deprecatedVer} (prod): Migrated to @corp/modern-helper`);
    expect(out).toContain('Declared install scripts (1, informational):');
    expect(out).toContain('- native-addon@3.4.5 (prod): postinstall: node-gyp rebuild');
    expect(out).not.toContain('prepare-only-lib@1.2.3');
  });
});
