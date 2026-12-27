import { execFileSync } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { escapeCommandData, runGitHubAction } from '../src/index';

describe('Orvian Node 24 GitHub Action', () => {
  it('rejects an oversized lockfile before reading it (audit #15)', async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'orvian-action-big-'));
    try {
      const big = path.join(dir, 'package-lock.json');
      await fs.writeFile(big, '');
      await fs.truncate(big, 600 * 1024 * 1024);
      const logs: string[] = [];
      const code = await runGitHubAction({
        cwd: dir,
        log: (m) => logs.push(m),
        env: { RUNNER_TEMP: dir, INPUT_LOCKFILE: 'package-lock.json', 'INPUT_LOCAL-ONLY': 'true', 'INPUT_COMPARE-BASE': 'false' },
      });
      expect(code).toBe(2);
      expect(logs.join('\n')).toMatch(/::error::.*FILE_TOO_LARGE/);
    } finally {
      await fs.rm(dir, { recursive: true, force: true });
    }
  });

  describe('audit #9 and #16: invalid input and lockfile location', () => {
    async function runIn(dir: string, extra: Record<string, string> = {}) {
      const logs: string[] = [];
      const code = await runGitHubAction({
        cwd: dir,
        log: (m) => logs.push(m),
        env: {
          RUNNER_TEMP: dir,
          INPUT_LOCKFILE: 'package-lock.json',
          'INPUT_LOCAL-ONLY': 'true',
          'INPUT_COMPARE-BASE': 'false',
          ...extra,
        },
      });
      return { code, logs: logs.join('\n') };
    }

    it('exits 2 with an annotation, not a crash, for an invalid lockfile', async () => {
      const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'orvian-action-invalid-'));
      try {
        await fs.writeFile(path.join(dir, 'package-lock.json'), 'not json');
        const { code, logs } = await runIn(dir);
        expect(code).toBe(2);
        expect(logs).toMatch(/::error::.*INVALID_JSON/);
      } finally {
        await fs.rm(dir, { recursive: true, force: true });
      }
    });

    it('escapes untrusted text in workflow commands', async () => {
      const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'orvian-action-cmd-'));
      try {
        await fs.writeFile(
          path.join(dir, 'package-lock.json'),
          JSON.stringify({ lockfileVersion: '3\n::error::pwned%0A', packages: {} }),
        );
        const { code, logs } = await runIn(dir);
        expect(code).toBe(2);
        expect(logs).not.toMatch(/^::error::pwned/m);
        expect(logs.split('\n').filter((l) => l.startsWith('::'))).toHaveLength(1);
      } finally {
        await fs.rm(dir, { recursive: true, force: true });
      }
    });

    it('escapes %, CR and LF in workflow command data', () => {
      expect(escapeCommandData('a%b\r\nc')).toBe('a%25b%0D%0Ac');
      expect(escapeCommandData('%0A::error::x')).toBe('%250A::error::x');
    });

    it('keeps an unsanitized input value on one workflow command line', async () => {
      const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'orvian-action-cmd-raw-'));
      try {
        await fs.writeFile(
          path.join(dir, 'package-lock.json'),
          JSON.stringify({ lockfileVersion: 3, packages: { '': {} } }),
        );
        // fail-on reaches the annotation without sanitizeText, so only escaping protects it.
        const { code, logs } = await runIn(dir, {
          'INPUT_FAIL-ON': 'high\r\n::error::injected %0A',
        });
        expect(code).toBe(2);
        const commandLines = logs.split('\n').filter((l) => l.startsWith('::'));
        expect(commandLines).toHaveLength(1);
        expect(logs).not.toMatch(/^::error::injected/m);
        expect(commandLines[0]).toContain('high%0D%0A::error::injected %250a');
      } finally {
        await fs.rm(dir, { recursive: true, force: true });
      }
    });

    it('refuses a lockfile that is a symlink', async () => {
      const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'orvian-action-symlink-'));
      const outside = await fs.mkdtemp(path.join(os.tmpdir(), 'orvian-action-outside-'));
      try {
        await fs.writeFile(
          path.join(outside, 'secret-lock.json'),
          JSON.stringify({ lockfileVersion: 3, packages: { '': {} } }),
        );
        await fs.symlink(path.join(outside, 'secret-lock.json'), path.join(dir, 'package-lock.json'));
        const { code, logs } = await runIn(dir);
        expect(code).toBe(2);
        expect(logs).toMatch(/::error::.*symlink/i);
      } finally {
        await fs.rm(dir, { recursive: true, force: true });
        await fs.rm(outside, { recursive: true, force: true });
      }
    });

    it('refuses a lockfile that resolves outside GITHUB_WORKSPACE through a linked directory', async () => {
      const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'orvian-action-ws-'));
      const outside = await fs.mkdtemp(path.join(os.tmpdir(), 'orvian-action-outside-'));
      try {
        await fs.writeFile(
          path.join(outside, 'package-lock.json'),
          JSON.stringify({ lockfileVersion: 3, packages: { '': {} } }),
        );
        await fs.symlink(outside, path.join(dir, 'linked'));
        const { code, logs } = await runIn(dir, {
          GITHUB_WORKSPACE: dir,
          INPUT_LOCKFILE: 'linked/package-lock.json',
        });
        expect(code).toBe(2);
        expect(logs).toMatch(/::error::.*outside the workspace/i);
      } finally {
        await fs.rm(dir, { recursive: true, force: true });
        await fs.rm(outside, { recursive: true, force: true });
      }
    });
  });

  it('exits 2 for unchecked sources unless allow-unchecked-sources is set (audit #2)', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'orvian-action-mirror-'));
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
              resolved: 'https://nexus.example.com/repository/npm/lodash/-/lodash-4.17.20.tgz',
            },
          },
        }),
      );
      const neverFetch = vi.fn<typeof fetch>(async () => {
        throw new Error('nothing should be queried');
      });
      const run = (extra: Record<string, string>) => {
        const logs: string[] = [];
        return runGitHubAction({
          cwd: tmpDir,
          fetchImpl: neverFetch,
          log: (m) => logs.push(m),
          env: {
            RUNNER_TEMP: tmpDir,
            INPUT_LOCKFILE: 'package-lock.json',
            'INPUT_COMPARE-BASE': 'false',
            'INPUT_ALLOW-UNCHECKED-SOURCES': '',
            ...extra,
          },
        }).then((code) => ({ code, logs: logs.join('\n') }));
      };
      const strict = await run({});
      expect(strict.code).toBe(2);
      expect(strict.logs).toMatch(/::error::.*not checked/i);
      expect(strict.logs).toMatch(/::error::.*set the input allow-unchecked-sources: true to accept them/);
      expect((await run({ 'INPUT_ALLOW-PARTIAL': 'true' })).code).toBe(2);
      expect((await run({ 'INPUT_ALLOW-UNCHECKED-SOURCES': 'true' })).code).toBe(0);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  async function gitRepo(files: Record<string, string>): Promise<string> {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'orvian-action-git-'));
    const git = (...args: string[]) =>
      execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], { cwd: dir, stdio: 'ignore' });
    git('init', '-q', '-b', 'feature');
    for (const [name, content] of Object.entries(files)) await fs.writeFile(path.join(dir, name), content);
    git('add', '-A');
    git('commit', '-q', '-m', 'head');
    return dir;
  }

  const vulnerableLock = JSON.stringify({
    name: 'pr',
    lockfileVersion: 3,
    packages: {
      '': { dependencies: { lodash: '4.17.20' } },
      'node_modules/lodash': {
        version: '4.17.20',
        resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz',
      },
    },
  });

  const osvWithHighAdvisory = vi.fn<typeof fetch>(async (input, init) => {
    const url = String(input);
    const json = (b: unknown) => new Response(JSON.stringify(b), { status: 200 });
    if (url.endsWith('/v1/querybatch')) {
      const body = JSON.parse(String(init?.body)) as { queries: unknown[] };
      return json({ results: body.queries.map(() => ({ vulns: [{ id: 'GHSA-test-high-0001' }] })) });
    }
    if (url.includes('/v1/vulns/')) {
      return json({ id: 'GHSA-test-high-0001', summary: 'test', database_specific: { severity: 'HIGH' } });
    }
    return json({ name: 'lodash', version: '4.17.20' });
  });

  it('marks a failed base lookup partial even when the current lockfile is empty', async () => {
    const dir = await gitRepo({ 'package-lock.json': vulnerableLock });
    try {
      execFileSync('git', ['branch', 'main'], { cwd: dir });
      await fs.writeFile(path.join(dir, 'package-lock.json'), '{"lockfileVersion":3,"packages":{"":{}}}');
      const env = {
        RUNNER_TEMP: dir, GITHUB_EVENT_NAME: 'pull_request', GITHUB_BASE_REF: 'main',
        GITHUB_OUTPUT: path.join(dir, 'outputs'), INPUT_LOCKFILE: 'package-lock.json',
        INPUT_FAIL_ON_NEW: 'high',
      };
      const opts = {
        env, cwd: dir, log: vi.fn(),
        fetchImpl: async () => Response.json({ results: [] }),
      };
      expect(await runGitHubAction(opts)).toBe(2);
      expect(await fs.readFile(env.GITHUB_OUTPUT, 'utf8')).toContain('scan-status=partial');
      expect(await runGitHubAction({ ...opts, env: { ...env, INPUT_ALLOW_PARTIAL: 'true' } })).toBe(0);
    } finally {
      await fs.rm(dir, { recursive: true, force: true });
    }
  });

  it('fails closed (exit 2) when fail-on-new is set and the base ref cannot be read (audit #4)', async () => {
    const dir = await gitRepo({ 'package-lock.json': vulnerableLock });
    try {
      const logs: string[] = [];
      const code = await runGitHubAction({
        cwd: dir,
        log: (m) => logs.push(m),
        env: {
          RUNNER_TEMP: dir,
          GITHUB_EVENT_NAME: 'pull_request',
          GITHUB_BASE_REF: 'main',
          GITHUB_STEP_SUMMARY: path.join(dir, 'summary.md'),
          INPUT_LOCKFILE: 'package-lock.json',
          'INPUT_LOCAL-ONLY': 'true',
          'INPUT_COMPARE-BASE': 'true',
          'INPUT_FAIL-ON-NEW': 'critical',
        },
      });
      expect(code).toBe(2);
      const text = logs.join('\n');
      expect(text).toMatch(/::error::/);
      expect(text).toMatch(/fetch-depth: 0/);
      const lead = (await fs.readFile(path.join(dir, 'summary.md'), 'utf8')).split('<details>')[0]!;
      expect(lead).toMatch(/^## Orvian — Review incomplete \(exit 2\)/);
      expect(lead).toContain('Base comparison unavailable');
      expect(lead).toContain('OSV and npm lookups were skipped');
      expect(lead).not.toContain('New OSV matches: 0');
    } finally {
      await fs.rm(dir, { recursive: true, force: true });
    }
  });

  async function runWithoutBase(extra: Record<string, string>, files?: Record<string, string>) {
    const dir = await gitRepo(files ?? { 'package-lock.json': vulnerableLock });
    try {
      const logs: string[] = [];
      const code = await runGitHubAction({
        cwd: dir,
        log: (m) => logs.push(m),
        env: {
          RUNNER_TEMP: dir,
          GITHUB_EVENT_NAME: 'pull_request',
          GITHUB_BASE_REF: 'main',
          INPUT_LOCKFILE: 'package-lock.json',
          'INPUT_LOCAL-ONLY': 'true',
          'INPUT_COMPARE-BASE': 'true',
          ...extra,
        },
      });
      return { code, logs: logs.join('\n'), dir };
    } finally {
      await fs.rm(dir, { recursive: true, force: true });
    }
  }

  it('fails closed (exit 2) by default when the base cannot be read, for the source and integrity gate', async () => {
    const { code, logs } = await runWithoutBase({});
    expect(code).toBe(2);
    expect(logs).toMatch(/::error::.*source and integrity.*fetch-depth: 0/);
  });

  it('fails closed (exit 2) on fail-on-new alone, with both gate checks off (audit #4)', async () => {
    // The source and integrity checks are on by default and also need the base, so this
    // switches them off to prove that fail-on-new by itself still fails closed.
    const { code, logs } = await runWithoutBase({
      'INPUT_FAIL-ON-NEW': 'critical',
      'INPUT_FAIL-ON-INTEGRITY-CHANGE': 'false',
      'INPUT_FAIL-ON-SOURCE-CHANGE': 'false',
    });
    expect(code).toBe(2);
    expect(logs).toMatch(/::error::fail-on-new is set but the base branch lockfile could not be read/);
    expect(logs).not.toMatch(/source and integrity checks/);
  });

  it('fails closed when only one of the source and integrity checks is enabled', async () => {
    expect((await runWithoutBase({ 'INPUT_FAIL-ON-INTEGRITY-CHANGE': 'false' })).code).toBe(2);
    expect((await runWithoutBase({ 'INPUT_FAIL-ON-SOURCE-CHANGE': 'false' })).code).toBe(2);
  });

  it('fails closed (exit 2) by default when the base lockfile cannot be parsed', async () => {
    const dir = await gitRepo({ 'package-lock.json': 'not json' });
    try {
      execFileSync('git', ['branch', '-q', 'main'], { cwd: dir });
      await fs.writeFile(path.join(dir, 'package-lock.json'), vulnerableLock);
      const logs: string[] = [];
      const code = await runGitHubAction({
        cwd: dir,
        log: (m) => logs.push(m),
        env: {
          RUNNER_TEMP: dir,
          GITHUB_EVENT_NAME: 'pull_request',
          GITHUB_BASE_REF: 'main',
          INPUT_LOCKFILE: 'package-lock.json',
          'INPUT_LOCAL-ONLY': 'true',
          'INPUT_COMPARE-BASE': 'true',
        },
      });
      expect(code).toBe(2);
      expect(logs.join('\n')).toMatch(/::error::.*source and integrity/);
    } finally {
      await fs.rm(dir, { recursive: true, force: true });
    }
  });

  it('only warns when the base cannot be read and fail-on-new and every gate check is off', async () => {
    const dir = await gitRepo({ 'package-lock.json': vulnerableLock });
    try {
      const logs: string[] = [];
      const outputFile = path.join(dir, 'out.txt');
      const code = await runGitHubAction({
        cwd: dir,
        log: (m) => logs.push(m),
        env: {
          RUNNER_TEMP: dir,
          GITHUB_OUTPUT: outputFile,
          GITHUB_EVENT_NAME: 'pull_request',
          GITHUB_BASE_REF: 'main',
          INPUT_LOCKFILE: 'package-lock.json',
          'INPUT_LOCAL-ONLY': 'true',
          'INPUT_COMPARE-BASE': 'true',
          'INPUT_FAIL-ON-INTEGRITY-CHANGE': 'false',
          'INPUT_FAIL-ON-SOURCE-CHANGE': 'false',
          'INPUT_FAIL-ON-UNCHECKED-ADVISORY': 'false',
        },
      });
      expect(code).toBe(0);
      expect(logs.join('\n')).toMatch(/::warning::.*fetch-depth: 0/);
      expect(await fs.readFile(outputFile, 'utf8')).toContain('base-compared=false');
    } finally {
      await fs.rm(dir, { recursive: true, force: true });
    }
  });

  it('treats a lockfile missing on an existing base branch as entirely new', async () => {
    const dir = await gitRepo({ 'README.md': 'base' });
    try {
      execFileSync('git', ['branch', '-q', 'main'], { cwd: dir });
      await fs.writeFile(path.join(dir, 'package-lock.json'), vulnerableLock);
      const outputFile = path.join(dir, 'out.txt');
      const code = await runGitHubAction({
        cwd: dir,
        log: () => {},
        fetchImpl: osvWithHighAdvisory,
        env: {
          RUNNER_TEMP: dir,
          GITHUB_OUTPUT: outputFile,
          GITHUB_EVENT_NAME: 'pull_request',
          GITHUB_BASE_REF: 'main',
          INPUT_LOCKFILE: 'package-lock.json',
          'INPUT_COMPARE-BASE': 'true',
          'INPUT_FAIL-ON-NEW': 'high',
        },
      });
      expect(code).toBe(1);
      const outputs = await fs.readFile(outputFile, 'utf8');
      expect(outputs).toContain('base-compared=true');
      expect(outputs).toContain('new-advisory-count=1');
    } finally {
      await fs.rm(dir, { recursive: true, force: true });
    }
  });

  describe('pull request source and integrity gate', () => {
    const sha = (c: string) => `sha512-${c.repeat(86)}==`;
    function lock(resolvedHost: string, integrity: string): string {
      return JSON.stringify({
        name: 'pr',
        lockfileVersion: 3,
        packages: {
          '': { dependencies: { lodash: '4.17.21' } },
          'node_modules/lodash': {
            version: '4.17.21',
            resolved: `https://${resolvedHost}/lodash/-/lodash-4.17.21.tgz`,
            integrity,
          },
        },
      });
    }

    async function runPr(
      baseLock: string,
      headLock: string,
      extra: Record<string, string> = {},
      fetchImpl?: typeof fetch,
    ) {
      const dir = await gitRepo({ 'package-lock.json': baseLock });
      try {
        execFileSync('git', ['branch', '-q', 'main'], { cwd: dir });
        await fs.writeFile(path.join(dir, 'package-lock.json'), headLock);
        const logs: string[] = [];
        const code = await runGitHubAction({
          cwd: dir,
          fetchImpl,
          log: (m) => logs.push(m),
          env: {
            RUNNER_TEMP: dir,
            GITHUB_EVENT_NAME: 'pull_request',
            GITHUB_BASE_REF: 'main',
            INPUT_LOCKFILE: 'package-lock.json',
            'INPUT_LOCAL-ONLY': 'true',
            'INPUT_COMPARE-BASE': 'true',
            ...extra,
          },
        });
        return { code, logs: logs.join('\n') };
      } finally {
        await fs.rm(dir, { recursive: true, force: true });
      }
    }

    it('warns, without failing, when a version bump adds an install script', async () => {
      const at = (v: string) =>
        JSON.stringify({
          name: 'pr',
          lockfileVersion: 3,
          packages: {
            '': { dependencies: { lodash: v } },
            'node_modules/lodash': {
              version: v,
              resolved: `https://registry.npmjs.org/lodash/-/lodash-${v}.tgz`,
              integrity: sha(v === '4.17.20' ? 'A' : 'B'),
            },
          },
        });
      const fetchImpl = vi.fn<typeof fetch>(async (input, init) => {
        const url = String(input);
        const json = (b: unknown) => new Response(JSON.stringify(b), { status: 200 });
        if (url.endsWith('/v1/querybatch')) {
          const body = JSON.parse(String(init?.body)) as { queries: unknown[] };
          return json({ results: body.queries.map(() => ({ vulns: [] })) });
        }
        const v = url.includes('4.17.21') ? '4.17.21' : '4.17.20';
        return json({
          name: 'lodash',
          version: v,
          dist: { integrity: sha(v === '4.17.20' ? 'A' : 'B') },
          ...(v === '4.17.21' ? { scripts: { postinstall: 'node x.js' } } : {}),
        });
      });
      const { code, logs } = await runPr(at('4.17.20'), at('4.17.21'), { 'INPUT_LOCAL-ONLY': 'false' }, fetchImpl);
      expect(logs).toMatch(/::warning::Install scripts added or changed compared with the base branch: lodash@4\.17\.21/);
      expect(code).toBe(0);
    });

    it('fails (exit 1) by default when integrity changes at the same version', async () => {
      const { code, logs } = await runPr(
        lock('registry.npmjs.org', sha('A')),
        lock('registry.npmjs.org', sha('B')),
      );
      expect(code).toBe(1);
      expect(logs).toMatch(/::error::.*integrity.*lodash@4\.17\.21/i);
    });

    it('fails (exit 1) by default when integrity is removed at the same version', async () => {
      const withoutIntegrity = JSON.stringify({
        name: 'pr',
        lockfileVersion: 3,
        packages: {
          '': { dependencies: { lodash: '4.17.21' } },
          'node_modules/lodash': {
            version: '4.17.21',
            resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz',
          },
        },
      });
      const { code, logs } = await runPr(lock('registry.npmjs.org', sha('A')), withoutIntegrity);
      expect(code).toBe(1);
      expect(logs).toMatch(/::error::.*lodash@4\.17\.21/);
    });

    it('fails (exit 1) by default when integrity is downgraded from sha512 to sha1 only', async () => {
      const { code } = await runPr(
        lock('registry.npmjs.org', sha('A')),
        lock('registry.npmjs.org', `sha1-${'B'.repeat(27)}=`),
      );
      expect(code).toBe(1);
    });

    it('only warns about removed integrity when fail-on-integrity-change is false', async () => {
      const { code, logs } = await runPr(
        lock('registry.npmjs.org', sha('A')),
        lock('registry.npmjs.org', `sha1-${'B'.repeat(27)}=`),
        { 'INPUT_FAIL-ON-INTEGRITY-CHANGE': 'false' },
      );
      expect(code).toBe(0);
      expect(logs).toMatch(/::warning::.*lodash@4\.17\.21/);
    });

    it('only warns about an integrity change when fail-on-integrity-change is false', async () => {
      const { code, logs } = await runPr(
        lock('registry.npmjs.org', sha('A')),
        lock('registry.npmjs.org', sha('B')),
        { 'INPUT_FAIL-ON-INTEGRITY-CHANGE': 'false' },
      );
      expect(code).toBe(0);
      expect(logs).toMatch(/::warning::.*integrity/i);
    });

    it('fails (exit 1) by default when a source moves to a host not in allowed-sources', async () => {
      const { code, logs } = await runPr(
        lock('registry.npmjs.org', sha('A')),
        lock('evil.example.com', sha('A')),
        { 'INPUT_ALLOW-UNCHECKED-SOURCES': 'true' },
      );
      expect(code).toBe(1);
      expect(logs).toMatch(/::error::.*lodash.*evil\.example\.com.*allowed-sources/);
    });

    it('fails for a new host even when allow-unchecked-sources is set', async () => {
      const { code } = await runPr(
        lock('registry.npmjs.org', sha('A')),
        lock('evil.example.com', sha('A')),
        { 'INPUT_ALLOW-UNCHECKED-SOURCES': 'true', 'INPUT_ALLOW-PARTIAL': 'true' },
      );
      expect(code).toBe(1);
    });

    const httpLock = (integrity: string) =>
      lock('registry.npmjs.org', integrity).replace(
        'https://registry.npmjs.org/',
        'http://registry.npmjs.org/',
      );

    it('fails (exit 1) by default when a source moves from https to http on the same host', async () => {
      const { code, logs } = await runPr(lock('registry.npmjs.org', sha('A')), httpLock(sha('A')));
      expect(code).toBe(1);
      expect(logs).toMatch(/::error::.*lodash \(registry\.npmjs\.org -> http:\/\/registry\.npmjs\.org\)/);
    });

    it('fails (exit 1) by default when a newly added dependency resolves over http', async () => {
      const { code } = await runPr(
        JSON.stringify({ name: 'pr', lockfileVersion: 3, packages: { '': {} } }),
        httpLock(sha('A')),
      );
      expect(code).toBe(1);
    });

    it('only warns about an https to http move when fail-on-source-change is false', async () => {
      const { code, logs } = await runPr(lock('registry.npmjs.org', sha('A')), httpLock(sha('A')), {
        'INPUT_FAIL-ON-SOURCE-CHANGE': 'false',
      });
      expect(code).toBe(0);
      expect(logs).toMatch(/::warning::.*http:\/\/registry\.npmjs\.org/);
    });

    it('accepts a move from http back to https on an allowed host', async () => {
      const { code } = await runPr(httpLock(sha('A')), lock('registry.npmjs.org', sha('A')), {
        'INPUT_FAIL-ON-SOURCE-CHANGE': 'true',
      });
      expect(code).toBe(0);
    });

    it('accepts a source change to a host listed in allowed-sources', async () => {
      const { code, logs } = await runPr(
        lock('registry.npmjs.org', sha('A')),
        lock('npm.corp.example', sha('A')),
        {
          'INPUT_ALLOWED-SOURCES': 'registry.npmjs.org, NPM.corp.example',
          'INPUT_ALLOW-UNCHECKED-SOURCES': 'true',
        },
      );
      expect(code).toBe(0);
      expect(logs).not.toMatch(/::error::/);
    });

    it('accepts a source change back to registry.npmjs.org with the default allowed-sources', async () => {
      const { code } = await runPr(
        lock('npm.corp.example', sha('A')),
        lock('registry.npmjs.org', sha('A')),
        { 'INPUT_ALLOW-UNCHECKED-SOURCES': 'true' },
      );
      expect(code).toBe(0);
    });

    it('only warns about a source change when fail-on-source-change is false', async () => {
      const { code, logs } = await runPr(
        lock('registry.npmjs.org', sha('A')),
        lock('evil.example.com', sha('A')),
        { 'INPUT_FAIL-ON-SOURCE-CHANGE': 'false', 'INPUT_ALLOW-UNCHECKED-SOURCES': 'true' },
      );
      expect(code).toBe(0);
      expect(logs).toMatch(/::warning::.*evil\.example\.com/);
    });

    const emptyLock = JSON.stringify({ name: 'pr', lockfileVersion: 3, packages: { '': {} } });

    it('fails (exit 1) by default when a newly added dependency resolves from a host not in allowed-sources', async () => {
      const { code, logs } = await runPr(emptyLock, lock('evil.example.com', sha('A')), {
        'INPUT_ALLOW-UNCHECKED-SOURCES': 'true',
        'INPUT_ALLOW-PARTIAL': 'true',
      });
      expect(code).toBe(1);
      expect(logs).toMatch(/::error::.*lodash \(new: evil\.example\.com\).*allowed-sources/);
    });

    it('accepts a newly added dependency from registry.npmjs.org with the default allowed-sources', async () => {
      const { code, logs } = await runPr(emptyLock, lock('registry.npmjs.org', sha('A')));
      expect(code).toBe(0);
      expect(logs).not.toMatch(/::error::/);
    });

    it('accepts a newly added dependency from a host listed in allowed-sources', async () => {
      const { code } = await runPr(emptyLock, lock('npm.corp.example', sha('A')), {
        'INPUT_ALLOWED-SOURCES': 'registry.npmjs.org,npm.corp.example',
        'INPUT_ALLOW-UNCHECKED-SOURCES': 'true',
      });
      expect(code).toBe(0);
    });

    it('only warns about a newly added disallowed host when fail-on-source-change is false', async () => {
      const { code, logs } = await runPr(emptyLock, lock('evil.example.com', sha('A')), {
        'INPUT_FAIL-ON-SOURCE-CHANGE': 'false',
        'INPUT_ALLOW-UNCHECKED-SOURCES': 'true',
      });
      expect(code).toBe(0);
      expect(logs).toMatch(/::warning::.*lodash \(new: evil\.example\.com\)/);
    });

    it('does not fail on a newly added workspace link', async () => {
      const workspaceLock = JSON.stringify({
        name: 'pr',
        lockfileVersion: 3,
        packages: {
          '': { workspaces: ['packages/app'] },
          'node_modules/app': { resolved: 'packages/app', link: true },
          'packages/app': { name: 'app', version: '1.0.0' },
        },
      });
      const { code, logs } = await runPr(emptyLock, workspaceLock);
      expect(logs).not.toMatch(/allowed-sources/);
      expect(code).toBe(0);
    });

    /** OSV with no advisories; the public registry publishes `integrity` for every version. */
    const registryPublishes = (integrity: string) =>
      vi.fn<typeof fetch>(async (input, init) => {
        const url = String(input);
        const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status });
        if (url.endsWith('/v1/querybatch')) {
          const body = JSON.parse(String(init?.body)) as { queries: unknown[] };
          return json({ results: body.queries.map(() => ({ vulns: [] })) });
        }
        if (url.startsWith('https://registry.npmjs.org/')) {
          return json({ name: 'lodash', version: '4.17.21', dist: { integrity } });
        }
        return json({}, 404);
      });

    const modes = [
      { mode: 'local-only', extra: { 'INPUT_LOCAL-ONLY': 'true' }, fetch: () => undefined },
      {
        mode: 'non-local',
        extra: { 'INPUT_LOCAL-ONLY': 'false' },
        fetch: () => registryPublishes(sha('A')),
      },
    ] as const;

    for (const { mode, extra, fetch: fetchFor } of modes) {
      it(`fails (exit 1) when a package moves between allowed hosts and its integrity changes, ${mode} (review B1)`, async () => {
        const { code, logs } = await runPr(
          lock('registry.npmjs.org', sha('A')),
          lock('npm.corp.example', sha('B')),
          {
            'INPUT_ALLOWED-SOURCES': 'registry.npmjs.org,npm.corp.example',
            'INPUT_ALLOW-UNCHECKED-SOURCES': 'true',
            ...extra,
          },
          fetchFor(),
        );
        expect(logs).toMatch(/::error::.*integrity.*lodash@4\.17\.21/i);
        expect(code).toBe(1);
      });

      it(`fails (exit 1) when a package moves between two allowed mirrors and its integrity changes, ${mode} (review B1)`, async () => {
        const { code, logs } = await runPr(
          lock('npm-a.corp.example', sha('A')),
          lock('npm-b.corp.example', sha('B')),
          {
            'INPUT_ALLOWED-SOURCES': 'npm-a.corp.example,npm-b.corp.example',
            'INPUT_ALLOW-UNCHECKED-SOURCES': 'true',
            ...extra,
          },
          fetchFor(),
        );
        expect(logs).toMatch(/::error::.*integrity.*lodash@4\.17\.21/i);
        expect(code).toBe(1);
      });
    }

    it('fails (exit 1) local-only when a git copy is dropped and the registry copy changes integrity (review B1)', async () => {
      const withCopies = (integrity: string, gitCopy: boolean) =>
        JSON.stringify({
          name: 'pr',
          lockfileVersion: 3,
          packages: {
            '': { dependencies: { lodash: '4.17.21' } },
            'node_modules/lodash': {
              version: '4.17.21',
              resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz',
              integrity,
            },
            ...(gitCopy
              ? {
                  'node_modules/a/node_modules/lodash': {
                    version: '5.0.0',
                    resolved: 'git+ssh://git@github.com/x/lodash.git#abc',
                    integrity: sha('A'),
                  },
                }
              : {}),
          },
        });
      const { code, logs } = await runPr(withCopies(sha('A'), true), withCopies(sha('B'), false), {
        'INPUT_ALLOW-UNCHECKED-SOURCES': 'true',
      });
      expect(logs).toMatch(/::error::.*integrity.*lodash@4\.17\.21/i);
      expect(code).toBe(1);
    });

    const mirrorEntry = (resolvedPath: string, integrity: string) =>
      JSON.stringify({
        name: 'pr',
        lockfileVersion: 3,
        packages: {
          '': { dependencies: { foo: '1.0.0' } },
          'node_modules/foo': {
            version: '1.0.0',
            resolved: `https://npm.example.com/${resolvedPath}`,
            integrity,
          },
        },
      });
    const mirrorInputs = {
      'INPUT_ALLOWED-SOURCES': 'registry.npmjs.org,npm.example.com',
      'INPUT_ALLOW-UNCHECKED-SOURCES': 'true',
    };

    for (const { mode, extra, fetch: fetchFor } of modes) {
      it(`fails (exit 1) when a mirror entry points at another tarball and appends a second sha512, ${mode} (review B2)`, async () => {
        const { code, logs } = await runPr(
          mirrorEntry('foo/-/foo-1.0.0.tgz', sha('A')),
          mirrorEntry('evil/-/evil-9.9.9.tgz', `${sha('A')} ${sha('B')}`),
          { ...mirrorInputs, ...extra },
          fetchFor(),
        );
        expect(logs).toMatch(/::error::.*integrity.*foo@1\.0\.0/i);
        expect(code).toBe(1);
      });
    }

    it('fails (exit 1) when a second sha512 is appended on the public registry (review B2)', async () => {
      const { code } = await runPr(
        lock('registry.npmjs.org', sha('A')),
        lock('registry.npmjs.org', `${sha('A')} ${sha('B')}`),
      );
      expect(code).toBe(1);
    });

    it('only warns about an appended hash when fail-on-integrity-change is false (review B2)', async () => {
      const { code, logs } = await runPr(
        mirrorEntry('foo/-/foo-1.0.0.tgz', sha('A')),
        mirrorEntry('foo/-/foo-1.0.0.tgz', `${sha('A')} ${sha('B')}`),
        { ...mirrorInputs, 'INPUT_FAIL-ON-INTEGRITY-CHANGE': 'false' },
      );
      expect(logs).toMatch(/::warning::.*integrity.*foo@1\.0\.0/i);
      expect(code).toBe(0);
    });

    it('still accepts a stronger algorithm added alongside the matching hash', async () => {
      const { code, logs } = await runPr(
        lock('registry.npmjs.org', `sha1-${'C'.repeat(27)}=`),
        lock('registry.npmjs.org', `sha1-${'C'.repeat(27)}= ${sha('A')}`),
      );
      expect(logs).not.toMatch(/::error::/);
      expect(code).toBe(0);
    });

    // Review case X4 in non-local mode. Regression tests only: B1 (#36) is already merged, so
    // these cannot fail first. Reverting #36 makes the second one fail (the registry check
    // cannot catch it, because the registry agrees with the head lockfile).
    const x4 = (integrity: string, gitCopy: boolean) =>
      JSON.stringify({
        name: 'pr',
        lockfileVersion: 3,
        packages: {
          '': { dependencies: { lodash: '4.17.21' } },
          'node_modules/lodash': {
            version: '4.17.21',
            resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz',
            integrity,
          },
          ...(gitCopy
            ? {
                'node_modules/a/node_modules/lodash': {
                  version: '5.0.0',
                  resolved: 'git+ssh://git@github.com/x/lodash.git#abc',
                  integrity: sha('A'),
                },
              }
            : {}),
        },
      });
    const nonLocal = { 'INPUT_LOCAL-ONLY': 'false', 'INPUT_ALLOW-UNCHECKED-SOURCES': 'true' };

    it('X4 non-local: git copy dropped and integrity changed, registry publishes the base hash: exit 1', async () => {
      const { code, logs } = await runPr(x4(sha('A'), true), x4(sha('B'), false), nonLocal, registryPublishes(sha('A')));
      expect(logs).toMatch(/::error::.*lockfile source finding/);
      expect(code).toBe(1);
    });

    it('X4 non-local: git copy dropped and integrity changed, registry publishes the head hash: exit 1', async () => {
      const { code, logs } = await runPr(x4(sha('A'), true), x4(sha('B'), false), nonLocal, registryPublishes(sha('B')));
      expect(logs).not.toMatch(/lockfile source finding/);
      expect(logs).toMatch(/::error::Integrity changed.*lodash@4\.17\.21/);
      expect(code).toBe(1);
    });

    const sha1 = `sha1-${'C'.repeat(27)}=`;

    it('warns, without failing, about a stronger hash it could not verify (local-only)', async () => {
      const { code, logs } = await runPr(lock('registry.npmjs.org', sha1), lock('registry.npmjs.org', sha('B')));
      expect(logs).toMatch(/::warning::Unverified integrity hash.*lodash@4\.17\.21 \(new sha512 hash; local-only scan/);
      expect(logs).not.toMatch(/::error::/);
      expect(code).toBe(0);
    });

    it('warns about a stronger hash on a mirror in non-local mode too', async () => {
      const { code, logs } = await runPr(
        lock('npm.corp.example', sha1),
        lock('npm.corp.example', `${sha1} ${sha('B')}`),
        { 'INPUT_ALLOWED-SOURCES': 'npm.corp.example', 'INPUT_ALLOW-UNCHECKED-SOURCES': 'true', 'INPUT_LOCAL-ONLY': 'false' },
        registryPublishes(sha('A')),
      );
      expect(logs).toMatch(/::warning::Unverified integrity hash.*lodash@4\.17\.21 \(new sha512 hash; not resolved from the public npm registry\)/);
      expect(code).toBe(0);
    });

    it('does not warn when the npm registry publishes the new hash (non-local)', async () => {
      const { code, logs } = await runPr(
        lock('registry.npmjs.org', sha1),
        lock('registry.npmjs.org', sha('B')),
        { 'INPUT_LOCAL-ONLY': 'false' },
        registryPublishes(`${sha1} ${sha('B')}`),
      );
      expect(logs).not.toMatch(/Unverified/);
      expect(code).toBe(0);
    });

    it('fails on an unverified stronger hash with fail-on-unverified-integrity: true', async () => {
      const { code, logs } = await runPr(lock('registry.npmjs.org', sha1), lock('registry.npmjs.org', sha('B')), {
        'INPUT_FAIL-ON-UNVERIFIED-INTEGRITY': 'true',
      });
      expect(logs).toMatch(/::error::Unverified integrity hash.*lodash@4\.17\.21/);
      expect(code).toBe(1);
    });

    // Review follow-up A: entries are compared per lockfile path, not per name@version.
    const pathLock = (entries: Record<string, { resolved: string; integrity: string }>) =>
      JSON.stringify({
        name: 'pr',
        lockfileVersion: 3,
        packages: {
          '': { dependencies: { foo: '1.0.0', x: '1.0.0' } },
          'node_modules/x': {
            version: '1.0.0',
            resolved: 'https://registry.npmjs.org/x/-/x-1.0.0.tgz',
            integrity: sha('X'),
          },
          ...Object.fromEntries(
            Object.entries(entries).map(([p, e]) => [p, { version: '1.0.0', ...e }]),
          ),
        },
      });
    const topFoo = { resolved: 'https://registry.npmjs.org/foo/-/foo-1.0.0.tgz', integrity: sha('A') };

    it('fails (exit 1) when a nested copy at the same version adds a disallowed source and a different integrity', async () => {
      const { code, logs } = await runPr(
        pathLock({ 'node_modules/foo': topFoo }),
        pathLock({
          'node_modules/foo': topFoo,
          'node_modules/x/node_modules/foo': {
            resolved: 'https://evil.example.com/foo/-/foo-1.0.0.tgz',
            integrity: sha('B'),
          },
        }),
        { 'INPUT_ALLOW-UNCHECKED-SOURCES': 'true' },
      );
      expect(logs).toMatch(/::error::Integrity changed.*foo@1\.0\.0/);
      expect(logs).toMatch(/::error::Changed or newly added dependencies.*foo \(registry\.npmjs\.org -> evil\.example\.com\)/);
      expect(code).toBe(1);
    });

    it('fails (exit 1) when a nested git copy at the same version is added, on integrity alone when source checks are off', async () => {
      const gitCopy = {
        'node_modules/foo': topFoo,
        'node_modules/x/node_modules/foo': {
          resolved: 'git+ssh://git@github.com/x/foo.git#abc',
          integrity: sha('B'),
        },
      };
      const byDefault = await runPr(pathLock({ 'node_modules/foo': topFoo }), pathLock(gitCopy), {
        'INPUT_ALLOW-UNCHECKED-SOURCES': 'true',
      });
      expect(byDefault.logs).toMatch(/::error::.*foo.*git\+ssh:\/\/github\.com/);
      expect(byDefault.code).toBe(1);
      const integrityOnly = await runPr(pathLock({ 'node_modules/foo': topFoo }), pathLock(gitCopy), {
        'INPUT_ALLOW-UNCHECKED-SOURCES': 'true',
        'INPUT_FAIL-ON-SOURCE-CHANGE': 'false',
      });
      expect(integrityOnly.logs).toMatch(/::error::Integrity changed.*foo@1\.0\.0/);
      expect(integrityOnly.code).toBe(1);
    });

    it('compares each copy with the copy at the same path, not the first one at that version', async () => {
      const mirrorFoo = { resolved: 'https://npm.corp.example/foo/-/foo-1.0.0.tgz', integrity: sha('B') };
      const { code, logs } = await runPr(
        pathLock({ 'node_modules/foo': topFoo, 'node_modules/x/node_modules/foo': mirrorFoo }),
        pathLock({ 'node_modules/x/node_modules/foo': mirrorFoo }),
        { 'INPUT_ALLOWED-SOURCES': 'registry.npmjs.org,npm.corp.example', 'INPUT_ALLOW-UNCHECKED-SOURCES': 'true' },
      );
      expect(logs).not.toMatch(/Integrity changed/);
      expect(code).toBe(0);
    });

    for (const [label, extra] of [
      ['sha3-512', `sha3-512-${'X'.repeat(86)}==`],
      ['an unknown algorithm', `zz9-${'X'.repeat(20)}`],
    ] as const) {
      it(`fails (exit 1) when ${label} is appended to a valid sha512 (review follow-up B)`, async () => {
        const { code, logs } = await runPr(
          lock('registry.npmjs.org', sha('A')),
          lock('registry.npmjs.org', `${sha('A')} ${extra}`),
        );
        expect(logs).toMatch(/::error::Orvian found 1 lockfile source finding/);
        expect(code).toBe(1);
      });
    }

    it('still accepts a move between allowed hosts when the integrity is the same', async () => {
      const { code, logs } = await runPr(
        lock('npm-a.corp.example', sha('A')),
        lock('npm-b.corp.example', sha('A')),
        {
          'INPUT_ALLOWED-SOURCES': 'npm-a.corp.example,npm-b.corp.example',
          'INPUT_ALLOW-UNCHECKED-SOURCES': 'true',
        },
      );
      expect(logs).not.toMatch(/::error::/);
      expect(code).toBe(0);
    });

    it('rejects an invalid allowed-sources value with exit 2', async () => {
      const { code, logs } = await runPr(
        lock('registry.npmjs.org', sha('A')),
        lock('registry.npmjs.org', sha('A')),
        { 'INPUT_ALLOWED-SOURCES': 'https://evil.example.com/path' },
      );
      expect(code).toBe(2);
      expect(logs).toMatch(/::error::.*allowed-sources/);
    });
  });

  it('exits 1 on lockfile source findings and reports them in the summary (audit #1)', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'orvian-action-mismatch-'));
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
      const summaryFile = path.join(tmpDir, 'summary.md');
      await fs.writeFile(summaryFile, '');
      const logs: string[] = [];
      const code = await runGitHubAction({
        cwd: tmpDir,
        log: (m) => logs.push(m),
        env: {
          RUNNER_TEMP: tmpDir,
          GITHUB_STEP_SUMMARY: summaryFile,
          INPUT_LOCKFILE: 'package-lock.json',
          'INPUT_LOCAL-ONLY': 'true',
          'INPUT_COMPARE-BASE': 'false',
        },
      });
      expect(code).toBe(1);
      expect(logs.join('\n')).toMatch(/::error::.*lockfile source finding/i);
      expect(await fs.readFile(summaryFile, 'utf8')).toMatch(/## Lockfile Source Findings/);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('treats empty optional inputs as unset, as the Actions runner passes them', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'orvian-action-empty-'));
    try {
      await fs.writeFile(
        path.join(tmpDir, 'package-lock.json'),
        JSON.stringify({
          name: 'empty-inputs',
          version: '1.0.0',
          lockfileVersion: 3,
          packages: { '': { name: 'empty-inputs' } },
        }),
      );
      const outputFile = path.join(tmpDir, 'gh-output.txt');
      await fs.writeFile(outputFile, '');

      // The runner sets every declared input, using '' for empty defaults.
      const code = await runGitHubAction({
        cwd: tmpDir,
        log: () => {},
        env: {
          RUNNER_TEMP: tmpDir,
          GITHUB_OUTPUT: outputFile,
          INPUT_LOCKFILE: 'package-lock.json',
          'INPUT_FAIL-ON': 'none',
          'INPUT_FAIL-ON-NEW': 'none',
          'INPUT_LOCAL-ONLY': 'true',
          'INPUT_EXCLUDE-SCOPES': '',
          'INPUT_COMPARE-BASE': 'false',
          'INPUT_WRITE-SUMMARY': 'false',
          'INPUT_GENERATE-SARIF': 'false',
          'INPUT_JSON-OUTPUT': '',
          'INPUT_MARKDOWN-OUTPUT': '',
          'INPUT_SARIF-OUTPUT': '',
        },
      });

      expect(code).toBe(0);
      const outputs = await fs.readFile(outputFile, 'utf8');
      const jsonReport = /^json-report=(.+)$/m.exec(outputs)?.[1];
      expect(jsonReport).toBe(path.join(tmpDir, 'orvian-action-reports', 'orvian-report.json'));
      await expect(fs.stat(jsonReport ?? '')).resolves.toBeTruthy();
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('writes Markdown summary, JSON report, SARIF report and outputs in local-only mode', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'orvian-action-test-'));
    try {
      const lockPath = path.join(tmpDir, 'package-lock.json');
      const summaryFile = path.join(tmpDir, 'summary.md');
      const outputFile = path.join(tmpDir, 'gh-output.txt');

      await fs.writeFile(
        lockPath,
        JSON.stringify({
          name: 'action-fixture',
          version: '1.0.0',
          lockfileVersion: 3,
          packages: {
            '': { name: 'action-fixture', dependencies: { chalk: '5.3.0' } },
            'node_modules/chalk': {
              version: '5.3.0',
              resolved: 'https://registry.npmjs.org/chalk/-/chalk-5.3.0.tgz',
            },
          },
        }),
      );
      await fs.writeFile(summaryFile, '');
      await fs.writeFile(outputFile, '');

      const neverFetch = vi.fn<typeof fetch>(() => {
        throw new Error('Should not fetch in local-only mode');
      });

      const code = await runGitHubAction({
        cwd: tmpDir,
        fetchImpl: neverFetch,
        log: () => {},
        env: {
          RUNNER_TEMP: tmpDir,
          GITHUB_STEP_SUMMARY: summaryFile,
          GITHUB_OUTPUT: outputFile,
          INPUT_LOCKFILE: 'package-lock.json',
          'INPUT_LOCAL-ONLY': 'true',
          'INPUT_COMPARE-BASE': 'false',
          'INPUT_GENERATE-SARIF': 'true',
        },
      });

      expect(code).toBe(0);
      expect(neverFetch).not.toHaveBeenCalled();

      const summary = await fs.readFile(summaryFile, 'utf8');
      expect(summary).toContain('# Orvian Dependency Report: action-fixture');
      expect(summary).toContain('Local-only inventory');

      const outputs = await fs.readFile(outputFile, 'utf8');
      expect(outputs).toContain('scan-status=complete');
      expect(outputs).toContain('vulnerability-count=0');
      expect(outputs).toContain('sarif-report=');
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('rejects lockfile path traversal attempts', async () => {
    const logs: string[] = [];
    const code = await runGitHubAction({
      cwd: process.cwd(),
      log: (m) => logs.push(m),
      env: {
        INPUT_LOCKFILE: '../../etc/passwd',
      },
    });
    expect(code).toBe(2);
    expect(logs.some((l) => l.includes('Unsafe or invalid lockfile path'))).toBe(true);
  });

  it('auto-detects pnpm-lock.yaml and yarn.lock in pull_request diffs and catches integrity tampering', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'orvian-action-multi-'));
    try {
      const git = (...args: string[]) =>
        execFileSync('git', ['-c', 'user.email=t@example.com', '-c', 'user.name=t', '-c', 'commit.gpgsign=false', ...args], {
          cwd: tmpDir,
          stdio: 'ignore',
        });

      const pnpmBase = `lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      lodash:\n        specifier: ^4.17.21\n        version: 4.17.21\npackages:\n  lodash@4.17.21:\n    resolution: {integrity: sha512-${'A'.repeat(86)}==}\nsnapshots:\n  lodash@4.17.21: {}\n`;
      const pnpmHead = pnpmBase.replace('A'.repeat(86), 'B'.repeat(86));

      git('init', '-q', '-b', 'main');
      await fs.writeFile(path.join(tmpDir, 'pnpm-lock.yaml'), pnpmBase);
      git('add', 'pnpm-lock.yaml');
      git('commit', '-qm', 'base');
      git('checkout', '-qb', 'pr-branch');
      await fs.writeFile(path.join(tmpDir, 'pnpm-lock.yaml'), pnpmHead);
      git('add', 'pnpm-lock.yaml');
      git('commit', '-qm', 'tamper pnpm');

      const logs: string[] = [];
      const code = await runGitHubAction({
        cwd: tmpDir,
        log: (m) => logs.push(m),
        env: {
          GITHUB_WORKSPACE: tmpDir,
          GITHUB_EVENT_NAME: 'pull_request',
          GITHUB_BASE_REF: 'main',
          'INPUT_LOCAL-ONLY': 'true',
          'INPUT_COMPARE-BASE': 'true',
          'INPUT_WRITE-SUMMARY': 'false',
        },
      });
      expect(code).toBe(1);
      expect(logs.some((l) => /::error::.*integrity.*lodash@4\.17\.21/i.test(l))).toBe(true);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('reviews all changed nested monorepo lockfiles in a PR diff and aggregates them into one report', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'orvian-action-monorepo-'));
    try {
      const git = (...args: string[]) =>
        execFileSync('git', ['-c', 'user.email=t@example.com', '-c', 'user.name=t', '-c', 'commit.gpgsign=false', ...args], {
          cwd: tmpDir,
          stdio: 'ignore',
        });

      const writeRel = async (rel: string, content: string) => {
        const full = path.join(tmpDir, rel);
        await fs.mkdir(path.dirname(full), { recursive: true });
        await fs.writeFile(full, content);
      };

      const npmBase = JSON.stringify({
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
      const npmHead = JSON.stringify({
        name: 'web',
        lockfileVersion: 3,
        packages: {
          '': { name: 'web', dependencies: { chalk: '5.3.0', ms: '2.1.3' } },
          'node_modules/chalk': {
            version: '5.3.0',
            resolved: 'https://registry.npmjs.org/chalk/-/chalk-5.3.0.tgz',
            integrity: `sha512-${'A'.repeat(86)}==`,
          },
          'node_modules/ms': {
            version: '2.1.3',
            resolved: 'https://registry.npmjs.org/ms/-/ms-2.1.3.tgz',
            integrity: `sha512-${'E'.repeat(86)}==`,
          },
        },
      });
      const pnpmBase = `lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      lodash:\n        specifier: ^4.17.21\n        version: 4.17.21\npackages:\n  lodash@4.17.21:\n    resolution: {integrity: sha512-${'B'.repeat(86)}==}\nsnapshots:\n  lodash@4.17.21: {}\n`;
      const pnpmHead = pnpmBase.replace('B'.repeat(86), 'D'.repeat(86));
      const yarnUntouched = `# yarn lockfile v1\n\nms@^2.1.3:\n  version "2.1.3"\n  resolved "https://registry.yarnpkg.com/ms/-/ms-2.1.3.tgz"\n  integrity sha512-${'C'.repeat(86)}==\n`;

      git('init', '-q', '-b', 'main');
      await writeRel('apps/web/package-lock.json', npmBase);
      await writeRel('packages/api/pnpm-lock.yaml', pnpmBase);
      await writeRel('tools/cli/yarn.lock', yarnUntouched);
      git('add', '.');
      git('commit', '-qm', 'base monorepo');

      git('checkout', '-qb', 'pr-monorepo');
      await writeRel('apps/web/package-lock.json', npmHead);
      await writeRel('packages/api/pnpm-lock.yaml', pnpmHead);
      // Ignored dir lockfile changed in PR must not be scanned
      await writeRel('dist/package-lock.json', '{not valid json');
      git('add', '.');
      git('commit', '-qm', 'update web and tamper api');

      const summaryFile = path.join(tmpDir, 'summary.md');
      const outputFile = path.join(tmpDir, 'outputs.txt');
      const jsonOut = path.join(tmpDir, 'report.json');
      const mdOut = path.join(tmpDir, 'report.md');
      const sarifOut = path.join(tmpDir, 'report.sarif.json');
      await fs.writeFile(summaryFile, '');
      await fs.writeFile(outputFile, '');

      const logs: string[] = [];
      const code = await runGitHubAction({
        cwd: tmpDir,
        log: (m) => logs.push(m),
        env: {
          GITHUB_WORKSPACE: tmpDir,
          GITHUB_EVENT_NAME: 'pull_request',
          GITHUB_BASE_REF: 'main',
          GITHUB_STEP_SUMMARY: summaryFile,
          GITHUB_OUTPUT: outputFile,
          'INPUT_LOCAL-ONLY': 'true',
          'INPUT_COMPARE-BASE': 'true',
          'INPUT_GENERATE-SARIF': 'true',
          'INPUT_JSON-OUTPUT': jsonOut,
          'INPUT_MARKDOWN-OUTPUT': mdOut,
          'INPUT_SARIF-OUTPUT': sarifOut,
        },
      });

      expect(code).toBe(1);
      expect(logs.some((l) => l.includes('Orvian scanned 2 lockfiles'))).toBe(true);
      expect(logs.some((l) => /::error::\[packages\/api\/pnpm-lock\.yaml\].*integrity.*lodash@4\.17\.21/i.test(l))).toBe(true);

      const reportJson = JSON.parse(await fs.readFile(jsonOut, 'utf8'));
      expect(reportJson.kind).toBe('orvian-multi-scan');
      expect(reportJson.lockfiles.map((l: { path: string }) => l.path)).toEqual([
        'apps/web/package-lock.json',
        'packages/api/pnpm-lock.yaml',
      ]);

      const reportMd = await fs.readFile(mdOut, 'utf8');
      expect(reportMd).toContain('# Orvian Dependency Report (2 lockfiles)');
      expect(reportMd).toContain('`apps/web/package-lock.json`');
      expect(reportMd).toContain('`packages/api/pnpm-lock.yaml`');
      expect(reportMd).not.toContain('tools/cli/yarn.lock');
      expect(await fs.readFile(summaryFile, 'utf8')).toContain(reportMd);

      const reportSarif = JSON.parse(await fs.readFile(sarifOut, 'utf8'));
      expect(reportSarif.runs).toHaveLength(2);

      const outputs = await fs.readFile(outputFile, 'utf8');
      expect(outputs).toContain('base-compared=true');
      expect(outputs).toContain('scan-status=complete');

      // Explicit lockfile input filters strictly to the clean npm lockfile -> exit 0
      const singleLogs: string[] = [];
      const singleCode = await runGitHubAction({
        cwd: tmpDir,
        log: (m) => singleLogs.push(m),
        env: {
          GITHUB_WORKSPACE: tmpDir,
          GITHUB_EVENT_NAME: 'pull_request',
          GITHUB_BASE_REF: 'main',
          INPUT_LOCKFILE: 'apps/web/package-lock.json',
          'INPUT_LOCAL-ONLY': 'true',
          'INPUT_COMPARE-BASE': 'true',
          'INPUT_WRITE-SUMMARY': 'false',
        },
      });
      expect(singleCode).toBe(0);
      expect(singleLogs.some((l) => l.includes('Orvian scanned 2 dependencies'))).toBe(true);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('discovers all workspace lockfiles outside pull_request events when lockfile input is omitted', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'orvian-action-ws-discover-'));
    try {
      const writeRel = async (rel: string, content: string) => {
        const full = path.join(tmpDir, rel);
        await fs.mkdir(path.dirname(full), { recursive: true });
        await fs.writeFile(full, content);
      };

      await writeRel(
        'apps/web/package-lock.json',
        JSON.stringify({
          name: 'web',
          lockfileVersion: 3,
          packages: {
            '': { name: 'web', dependencies: { chalk: '5.3.0' } },
            'node_modules/chalk': { version: '5.3.0', resolved: 'https://registry.npmjs.org/chalk/-/chalk-5.3.0.tgz' },
          },
        }),
      );
      await writeRel(
        'packages/api/yarn.lock',
        `# yarn lockfile v1\n\nms@^2.1.3:\n  version "2.1.3"\n  resolved "https://registry.yarnpkg.com/ms/-/ms-2.1.3.tgz"\n  integrity sha512-${'C'.repeat(86)}==\n`,
      );
      await writeRel('node_modules/ignored/package-lock.json', '{invalid');
      await writeRel('vendor/ignored/yarn.lock', 'invalid');

      const jsonOut = path.join(tmpDir, 'report.json');
      const logs: string[] = [];
      const code = await runGitHubAction({
        cwd: tmpDir,
        log: (m) => logs.push(m),
        env: {
          GITHUB_WORKSPACE: tmpDir,
          GITHUB_EVENT_NAME: 'workflow_dispatch',
          'INPUT_LOCAL-ONLY': 'true',
          'INPUT_COMPARE-BASE': 'false',
          'INPUT_WRITE-SUMMARY': 'false',
          'INPUT_JSON-OUTPUT': jsonOut,
        },
      });
      expect(code).toBe(0);
      expect(logs.some((l) => l.includes('Orvian scanned 2 lockfiles'))).toBe(true);
      const reportJson = JSON.parse(await fs.readFile(jsonOut, 'utf8'));
      expect(reportJson.kind).toBe('orvian-multi-scan');
      expect(reportJson.lockfiles.map((l: { path: string }) => l.path)).toEqual([
        'apps/web/package-lock.json',
        'packages/api/yarn.lock',
      ]);
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });
});

it.each(['directory', 'file'])('refuses a symlink in a custom report %s', async kind => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'report-link-'));
  try {
    await fs.writeFile(path.join(dir, 'package-lock.json'), '{"lockfileVersion":3,"packages":{"":{}}}');
    const target = path.join(dir, 'existing.json');
    await fs.writeFile(target, 'unchanged');
    await fs.symlink(kind === 'directory' ? dir : target, path.join(dir, 'link'));
    const code = await runGitHubAction({
      cwd: dir, log: vi.fn(), env: {
        INPUT_LOCAL_ONLY: 'true', RUNNER_TEMP: dir,
        INPUT_JSON_OUTPUT: kind === 'directory' ? 'link/existing.json' : 'link',
      },
    });
    expect(code).toBe(2);
    expect(await fs.readFile(target, 'utf8')).toBe('unchanged');
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});
