import { describe, expect, it, vi } from 'vitest';
import {
  LockfileParseError,
  MAX_LOCKFILE_BYTES,
  parsePackageLock,
} from '../src/lockfileParser';
import {
  extractInstallScripts,
  integrityChange,
  isPublicNpmRegistryUrl,
  isValidNpmPackageName,
  isValidPackageVersion,
  matchesExcludedNamespace,
  parseGitHubRepoInput,
  sanitizeExternalUrl,
  stripUrlCredentials,
} from '../src/security';
import { fetchPublicGitHubLockfile } from '../src/githubImport';

const SAMPLE_V3_LOCKFILE = JSON.stringify({
  name: 'demo-service',
  version: '1.2.0',
  lockfileVersion: 3,
  packages: {
    '': {
      name: 'demo-service',
      version: '1.2.0',
      dependencies: {
        lodash: '^4.17.20',
        '@babel/core': '^7.24.0',
        'lodash-alias': 'npm:lodash@4.17.21',
        'local-utils': 'file:packages/local-utils',
        'git-lib': 'git+https://github.com/example/git-lib.git',
        '@corp/private-sdk': '^1.0.0',
      },
      devDependencies: {
        vitest: '^5.0.0',
      },
    },
    'node_modules/lodash': {
      version: '4.17.20',
      resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz',
      integrity: 'sha512-demo1',
      license: 'MIT',
    },
    'node_modules/@babel/core': {
      version: '7.24.0',
      resolved: 'https://registry.npmjs.org/@babel/core/-/core-7.24.0.tgz',
      license: 'MIT',
      dependencies: {
        semver: '^6.3.1',
      },
    },
    'node_modules/@babel/core/node_modules/semver': {
      version: '6.3.1',
      resolved: 'https://registry.npmjs.org/semver/-/semver-6.3.1.tgz',
    },
    'node_modules/semver': {
      version: '7.6.0',
      resolved: 'https://registry.npmjs.org/semver/-/semver-7.6.0.tgz',
    },
    'node_modules/lodash-alias': {
      name: 'lodash',
      version: '4.17.21',
      resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz',
    },
    'node_modules/local-utils': {
      resolved: 'packages/local-utils',
      link: true,
    },
    'packages/local-utils': {
      version: '0.1.0',
    },
    'node_modules/git-lib': {
      version: '1.0.0',
      resolved: 'git+https://github.com/example/git-lib.git#abcdef',
    },
    'node_modules/@corp/private-sdk': {
      version: '1.0.0',
      resolved: 'https://user:secret@npm.corp.internal/@corp/private-sdk/-/private-sdk-1.0.0.tgz?token=abc',
    },
    'node_modules/vitest': {
      version: '5.1.2',
      dev: true,
      hasInstallScript: true,
      resolved: 'https://registry.npmjs.org/vitest/-/vitest-5.1.2.tgz',
      dependencies: {
        semver: '^7.6.0',
      },
    },
  },
});

describe('lockfileParser', () => {
  it('parses lockfileVersion 3 with paths, scoped, aliased, duplicate, local, git and private-registry deps', () => {
    const parsed = parsePackageLock(SAMPLE_V3_LOCKFILE, 'package-lock.json');

    expect(parsed.projectName).toBe('demo-service');
    expect(parsed.projectVersion).toBe('1.2.0');
    expect(parsed.lockfileVersion).toBe(3);

    const lodash20 = parsed.dependencies.find(
      (d) => d.name === 'lodash' && d.resolvedVersion === '4.17.20',
    );
    expect(lodash20?.direct).toBe(true);
    expect(lodash20?.dev).toBe(false);
    expect(lodash20?.specifier).toBe('^4.17.20');
    expect(lodash20?.versionCountForPackage).toBe(2);

    const lodashAlias = parsed.dependencies.find(
      (d) => d.name === 'lodash' && d.resolvedVersion === '4.17.21',
    );
    expect(lodashAlias?.direct).toBe(true);
    expect(lodashAlias?.aliasNames).toEqual(['lodash-alias']);
    expect(lodashAlias?.sourceType).toBe('registry');

    const semver6 = parsed.dependencies.find(
      (d) => d.name === 'semver' && d.resolvedVersion === '6.3.1',
    );
    expect(semver6?.direct).toBe(false);
    expect(semver6?.introducedBy).toEqual([['@babel/core@7.24.0', 'semver@6.3.1']]);

    const semver7 = parsed.dependencies.find(
      (d) => d.name === 'semver' && d.resolvedVersion === '7.6.0',
    );
    expect(semver7?.introducedBy).toEqual([['vitest@5.1.2', 'semver@7.6.0']]);

    const privateSdk = parsed.dependencies.find((d) => d.name === '@corp/private-sdk');
    expect(privateSdk?.sourceType).toBe('private-registry');
    // Credentials and query tokens must be stripped
    expect(privateSdk?.resolvedUrl).toBe(
      'https://npm.corp.internal/@corp/private-sdk/-/private-sdk-1.0.0.tgz',
    );

    const localUtils = parsed.dependencies.find((d) => d.name === 'local-utils');
    expect(localUtils?.sourceType).toBe('local');

    const gitLib = parsed.dependencies.find((d) => d.name === 'git-lib');
    expect(gitLib?.sourceType).toBe('git');

    const vitest = parsed.dependencies.find((d) => d.name === 'vitest');
    expect(vitest?.dev).toBe(true);
    expect(vitest?.hasInstallScriptInLockfile).toBe(true);

    expect(parsed.dependencyEdges).toContainEqual({
      from: '@babel/core@7.24.0',
      to: 'semver@6.3.1',
    });
  });

  it('parses lockfileVersion 2 and deduplicates identical name@version across paths', () => {
    const v2 = JSON.stringify({
      name: 'v2-app',
      lockfileVersion: 2,
      packages: {
        '': { name: 'v2-app', dependencies: { ms: '^2.1.3' } },
        'node_modules/ms': { version: '2.1.3' },
        'node_modules/debug/node_modules/ms': { version: '2.1.3' },
      },
    });

    const parsed = parsePackageLock(v2);
    expect(parsed.lockfileVersion).toBe(2);
    expect(parsed.dependencies).toHaveLength(1);
    expect(parsed.dependencies[0]?.paths).toEqual([
      'node_modules/debug/node_modules/ms',
      'node_modules/ms',
    ]);
    expect(parsed.dependencies[0]?.direct).toBe(true);
  });

  it('rejects unsupported lockfileVersion 1 with Orvian error text', () => {
    const v1 = JSON.stringify({ name: 'old', lockfileVersion: 1, dependencies: {} });
    expect(() => parsePackageLock(v1)).toThrow(LockfileParseError);
    try {
      parsePackageLock(v1);
    } catch (e) {
      expect((e as LockfileParseError).code).toBe('UNSUPPORTED_VERSION');
      expect((e as LockfileParseError).message).toContain('Orvian');
    }
  });

  it('rejects invalid JSON', () => {
    expect(() => parsePackageLock('{ broken json')).toThrow(LockfileParseError);
    try {
      parsePackageLock('{ broken json');
    } catch (e) {
      expect((e as LockfileParseError).code).toBe('INVALID_JSON');
    }
  });

  it('rejects files exceeding size limit', () => {
    const oversized = 'a'.repeat(MAX_LOCKFILE_BYTES + 10);
    expect(() => parsePackageLock(oversized)).toThrow(LockfileParseError);
    try {
      parsePackageLock(oversized);
    } catch (e) {
      expect((e as LockfileParseError).code).toBe('FILE_TOO_LARGE');
    }
  });

  it('warns on malformed package entries without crashing', () => {
    const raw = JSON.stringify({
      name: 'partial-bad',
      lockfileVersion: 3,
      packages: {
        '': { name: 'partial-bad' },
        'node_modules/bad': null,
        'node_modules/good': { version: '1.0.0' },
      },
    });
    const parsed = parsePackageLock(raw);
    expect(parsed.dependencies).toHaveLength(1);
    expect(parsed.warnings).toHaveLength(1);
  });
});

describe('security and GitHub import helpers', () => {
  it('validates npm package names and blocks traversal or URL injection', () => {
    expect(isValidNpmPackageName('lodash')).toBe(true);
    expect(isValidNpmPackageName('@types/node')).toBe(true);
    expect(isValidNpmPackageName('../evil')).toBe(false);
    expect(isValidNpmPackageName('https://evil.com/pkg')).toBe(false);
    expect(isValidNpmPackageName('pkg?foo=bar')).toBe(false);
    expect(isValidPackageVersion('1.2.3-beta.1')).toBe(true);
    expect(isValidPackageVersion('1.0.0/../../etc')).toBe(false);
  });

  it('distinguishes public vs private registry URLs and strips credentials', () => {
    expect(isPublicNpmRegistryUrl('https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz')).toBe(true);
    expect(isPublicNpmRegistryUrl('https://npm.internal.company.com/pkg/-/pkg-1.0.0.tgz')).toBe(false);
    expect(stripUrlCredentials('https://alice:tok@npm.corp/a?auth=1#frag')).toBe(
      'https://npm.corp/a',
    );
  });

  it('strips query, fragment and userinfo credentials from relative and non-standard resolved values', () => {
    const cases: Array<[string, string]> = [
      ['packages/foo?token=abc', 'packages/foo'],
      ['../vendor/pkg.tgz?token=abc#frag', '../vendor/pkg.tgz'],
      ['vendor/pkg-1.0.0.tgz#_authToken=abc', 'vendor/pkg-1.0.0.tgz'],
      ['file:../vendor/pkg.tgz?token=abc', 'file:../vendor/pkg.tgz'],
      ['//npm.corp/pkg.tgz?_authToken=abc', '//npm.corp/pkg.tgz'],
      ['//alice:secret@npm.corp/pkg.tgz', '//npm.corp/pkg.tgz'],
      ['alice:secret@npm.corp/pkg.tgz?token=x', 'npm.corp/pkg.tgz'],
      ['x-access-token:ghs_abc@github.com:org/repo.git', 'github.com:org/repo.git'],
      ['git@github.com:org/repo.git?token=abc', 'git@github.com:org/repo.git'],
      ['github:org/repo?token=abc', 'github:org/repo'],
    ];
    for (const [input, expected] of cases) {
      const out = stripUrlCredentials(input);
      expect(out, input).toBe(expected);
      expect(out, input).not.toMatch(/token|secret|ghs_/);
    }
    // Values that only look unusual keep their meaning.
    expect(stripUrlCredentials('npm:@scope/pkg')).toBe('npm:@scope/pkg');
    expect(stripUrlCredentials('vendor/foo@1.0.0/pkg.tgz')).toBe('vendor/foo@1.0.0/pkg.tgz');
  });

  it('strips credentials whose password contains an unencoded /, # or ? (review B3)', () => {
    const cases: Array<[string, string]> = [
      ['https://user:s3c/ret@npm.example.com/foo/-/foo-1.0.0.tgz', 'https://npm.example.com/foo/-/foo-1.0.0.tgz'],
      ['https://user:s3c#ret@npm.example.com/foo.tgz', 'https://npm.example.com/foo.tgz'],
      ['https://user:s3c?ret@npm.example.com/foo.tgz', 'https://npm.example.com/foo.tgz'],
      ['https://user:a/b?c#d@npm.example.com/foo.tgz?token=x#y', 'https://npm.example.com/foo.tgz'],
      ['https://s3c/retTokenOnly@npm.example.com/foo.tgz', 'https://npm.example.com/foo.tgz'],
      ['//user:s3c/ret@npm.example.com/foo.tgz', '//npm.example.com/foo.tgz'],
      ['https:user:s3c/ret@npm.example.com/x', 'https://npm.example.com/x'],
      ['git+https://x-access-token:ghs_s3c/ret@github.com/o/r.git#abc', 'git+https://github.com/o/r.git'],
    ];
    for (const [input, expected] of cases) {
      const out = stripUrlCredentials(input);
      expect(out, input).toBe(expected);
      expect(out, input).not.toMatch(/user|s3c|ret|token|ghs_/);
    }
  });

  it('strips credentials after a single slash or backslashes, which URL parsers accept (review B3)', () => {
    const cases: Array<[string, string]> = [
      ['https:/user:s3cret@npm.example.com/x', 'https://npm.example.com/x'],
      ['https:///user:s3cret@npm.example.com/x', 'https://npm.example.com/x'],
      ['https:\\\\user:s3cret@npm.example.com/x', 'https://npm.example.com/x'],
      ['HTTPS:/USER:S3CRET@NPM.EXAMPLE.COM/x', 'https://npm.example.com/x'],
    ];
    for (const [input, expected] of cases) {
      // WHATWG URL treats each of these as an https URL with credentials.
      expect(new URL(input).password, input).not.toBe('');
      const out = stripUrlCredentials(input);
      expect(out, input).toBe(expected);
      expect(out, input).not.toMatch(/user|s3c/i);
    }
  });

  it('keeps @ in scoped package paths while stripping credentials before the host', () => {
    expect(stripUrlCredentials('https://registry.npmjs.org/@babel/core/-/core-7.24.0.tgz')).toBe(
      'https://registry.npmjs.org/@babel/core/-/core-7.24.0.tgz',
    );
    expect(stripUrlCredentials('https://npm.example.com/npm/@corp/sdk/-/sdk-1.0.0.tgz')).toBe(
      'https://npm.example.com/npm/@corp/sdk/-/sdk-1.0.0.tgz',
    );
    expect(
      stripUrlCredentials('https://user:s3c/ret@npm.example.com/@corp/sdk/-/sdk-1.0.0.tgz'),
    ).toBe('https://npm.example.com/@corp/sdk/-/sdk-1.0.0.tgz');
    expect(stripUrlCredentials('git+ssh://git@github.com/o/r.git#abc')).toBe(
      'git+ssh://github.com/o/r.git',
    );
    // file: paths keep "@"; a file: URL with a host loses its userinfo.
    expect(stripUrlCredentials('file:../vendor/foo@1.0.0/pkg.tgz')).toBe('file:../vendor/foo@1.0.0/pkg.tgz');
    expect(stripUrlCredentials('file:///abs/foo@1.0.0/pkg.tgz')).toBe('file:///abs/foo@1.0.0/pkg.tgz');
    expect(stripUrlCredentials('file://alice:s3c/ret@host/pkg.tgz')).toBe('file://host/pkg.tgz');
  });

  it('reads a scope with percent-encoded unreserved letters as a path, not as userinfo (OLTB B05)', () => {
    // "@%6Aridgewell/" names the same scope as "@jridgewell/". 0.2.2 and earlier read the "@"
    // as the end of a password and reported the host as "%6Aridgewell".
    expect(
      stripUrlCredentials('https://registry.npmjs.org/@%6Aridgewell/gen-mapping/-/gen-mapping-0.3.5.tgz'),
    ).toBe('https://registry.npmjs.org/@%6Aridgewell/gen-mapping/-/gen-mapping-0.3.5.tgz');
    // Credentials in front of such a scope are still removed.
    expect(
      stripUrlCredentials('https://user:s3c/ret@npm.example.com/@%63orp/sdk/-/sdk-1.0.0.tgz'),
    ).toBe('https://npm.example.com/@%63orp/sdk/-/sdk-1.0.0.tgz');
    // An escape that is not an unreserved character does not start a scope segment.
    expect(stripUrlCredentials('https://u:abc/@%40corp/sdk/-/sdk-1.0.0.tgz')).not.toMatch(/abc/);
    // The ambiguous form stays redacted whole.
    expect(stripUrlCredentials('https://u:abc/@%6Aridgewell/x/-/x-1.0.0.tgz')).toMatch(/^https:\/\/\[redacted\]$/);
  });

  it('redacts the whole value when a credential could end at a scope-style @ (ambiguous authority)', () => {
    const redacted = /^https:\/\/\[redacted\]$/;
    const ambiguous = [
      // Password ending in "/": "@registry.example.com/" looks like a scoped path segment.
      'https://u:abc/@registry.example.com/pkg/-/pkg-1.0.0.tgz',
      'https://u:abc/def/@corp/sdk/-/sdk-1.0.0.tgz',
      'https://u:abc\\@registry.example.com/pkg/-/pkg-1.0.0.tgz',
      // A ":" before the scope segment that is not a numeric port right before "/".
      'https://npm.example.com/p:abc/@corp/sdk/-/sdk-1.0.0.tgz',
      'https://npm.example.com:abc/@corp/sdk/-/sdk-1.0.0.tgz',
      // The authority before the scope segment is not a plain host.
      'https://ab+c=/@corp/sdk/-/sdk-1.0.0.tgz',
      'https://user:pw@ab?c/@corp/sdk/-/sdk-1.0.0.tgz',
    ];
    for (const input of ambiguous) {
      const out = stripUrlCredentials(input);
      expect(out, input).toMatch(redacted);
      expect(out, input).not.toMatch(/abc|def|ab\+c|user|pw/);
    }
    expect(stripUrlCredentials('//u:abc/@registry.example.com/pkg/-/pkg-1.0.0.tgz')).toMatch(
      /^\/\/\[redacted\]$/,
    );
    // Nothing derived from the value is kept (review follow-up C): different secrets give
    // the same result.
    expect(stripUrlCredentials('https://u:hunter2/@registry.example.com/pkg/-/pkg-1.0.0.tgz')).toBe(
      stripUrlCredentials('https://u:hunter3/@registry.example.com/pkg/-/pkg-1.0.0.tgz'),
    );
    // The fingerprinted form written by an earlier build is normalised.
    expect(stripUrlCredentials('https://[redacted:0123abcd]')).toBe('https://[redacted]');
  });

  it('still shows scoped registry URLs and host:port registry URLs normally', () => {
    const unchanged = [
      'https://registry.npmjs.org/@babel/core/-/core-7.24.0.tgz',
      'https://npm.example.com/npm/@corp/sdk/-/sdk-1.0.0.tgz',
      'https://npm.example.com:8443/@corp/sdk/-/sdk-1.0.0.tgz',
      'https://npm.example.com:8443/repository/npm/@corp/sdk/-/sdk-1.0.0.tgz',
      'https://npm.example.com/@corp%2fsdk/-/sdk-1.0.0.tgz',
      'https://127.0.0.1:4873/@corp/sdk/-/sdk-1.0.0.tgz',
    ];
    for (const input of unchanged) expect(stripUrlCredentials(input), input).toBe(input);
    expect(stripUrlCredentials('https://u:p@npm.example.com:8443/@corp/sdk/-/sdk-1.0.0.tgz?t=1')).toBe(
      'https://npm.example.com:8443/@corp/sdk/-/sdk-1.0.0.tgz',
    );
    expect(stripUrlCredentials('https://u:p/q@npm.example.com/@corp/sdk/-/sdk-1.0.0.tgz')).toBe(
      'https://npm.example.com/@corp/sdk/-/sdk-1.0.0.tgz',
    );
  });

  it('strips scheme://user:pass@ credentials from values the URL parser rejects', () => {
    const unparseable = [
      'https://alice:secret@exa mple.com/pkg.tgz?token=abc',
      'git+ssh://alice:secret@github.com:notaport/org/repo.git#tok',
      'https://ghp_tokenvalue@bad host/pkg.tgz',
    ];
    for (const input of unparseable) {
      expect(() => new URL(input), input).toThrow();
    }
    expect(stripUrlCredentials(unparseable[0])).toBe('https://exa mple.com/pkg.tgz');
    expect(stripUrlCredentials(unparseable[1])).toBe('git+ssh://github.com:notaport/org/repo.git');
    expect(stripUrlCredentials(unparseable[2])).toBe('https://bad host/pkg.tgz');
    for (const input of unparseable) {
      expect(stripUrlCredentials(input), input).not.toMatch(/alice|secret|ghp_|token|tok$/);
    }
  });

  it('does not keep a query token from a relative resolved value in parsed dependencies', () => {
    const parsed = parsePackageLock(
      JSON.stringify({
        name: 'app',
        lockfileVersion: 3,
        packages: {
          '': { dependencies: { local: 'file:vendor/local.tgz' } },
          'node_modules/local': { version: '1.0.0', resolved: 'vendor/local.tgz?token=s3cr3t' },
        },
      }),
    );
    const dep = parsed.dependencies.find((d) => d.name === 'local');
    expect(dep?.resolvedUrl).toBe('vendor/local.tgz');
    expect(JSON.stringify(parsed)).not.toContain('s3cr3t');
  });

  it('matches excluded namespaces accurately', () => {
    expect(matchesExcludedNamespace('@internal/auth', ['@internal'])).toBe(true);
    expect(matchesExcludedNamespace('@internal-other/auth', ['@internal'])).toBe(false);
    expect(matchesExcludedNamespace('company-sdk', ['company'])).toBe(true);
    expect(matchesExcludedNamespace('lodash', ['@internal'])).toBe(false);
  });

  it('validates GitHub owner/repo inputs and blocks arbitrary URLs', () => {
    expect(parseGitHubRepoInput('expressjs/express')).toEqual({
      owner: 'expressjs',
      repo: 'express',
      ref: undefined,
      lockfilePath: 'package-lock.json',
    });
    expect(parseGitHubRepoInput('https://github.com/expressjs/express/tree/4.x')).toEqual({
      owner: 'expressjs',
      repo: 'express',
      ref: '4.x',
      lockfilePath: 'package-lock.json',
    });
    expect(() => parseGitHubRepoInput('https://evil.example.com/owner/repo')).toThrow();
    expect(() => parseGitHubRepoInput('owner/repo', '../../etc/passwd')).toThrow();
  });

  it('fetches public GitHub lockfile from fixed GitHub endpoints only', async () => {
    const fetchMock = vi.fn<typeof fetch>(async (input) => {
      const url = String(input);
      if (url === 'https://api.github.com/repos/example/app') {
        return new Response(JSON.stringify({ default_branch: 'main' }), { status: 200 });
      }
      if (url === 'https://raw.githubusercontent.com/example/app/main/package-lock.json') {
        return new Response(JSON.stringify({ name: 'app', lockfileVersion: 3, packages: { '': {} } }), {
          status: 200,
        });
      }
      return new Response('not found', { status: 404 });
    });

    const imported = await fetchPublicGitHubLockfile('example/app', 'package-lock.json', {
      fetchImpl: fetchMock,
    });
    expect(imported.ref).toBe('main');
    expect(imported.sourceLabel).toBe('GitHub: example/app@main');
    expect(imported.rawText).toContain('"lockfileVersion":3');
  });

  it('sanitizes external URLs against javascript: and data: XSS schemes', () => {
    expect(sanitizeExternalUrl('https://github.com/example/repo')).toBe(
      'https://github.com/example/repo',
    );
    expect(sanitizeExternalUrl('javascript:alert(1)')).toBeUndefined();
    expect(sanitizeExternalUrl('data:text/html,<script>alert(1)</script>')).toBeUndefined();
  });

  it('extracts only installation lifecycle scripts', () => {
    const scripts = extractInstallScripts({
      test: 'vitest',
      build: 'vite build',
      postinstall: 'node install.js',
      preinstall: 'echo checking',
    });
    expect(scripts).toEqual({
      preinstall: 'echo checking',
      postinstall: 'node install.js',
    });
  });
});

describe('integrityChange', () => {
  it('reports a second hash appended for an algorithm the entry already had (review B2)', () => {
    expect(integrityChange('sha512-A', 'sha512-A sha512-B')).toBe('added-hash');
    expect(integrityChange('sha512-A sha1-C', 'sha512-A sha1-C sha1-D')).toBe('added-hash');
    expect(integrityChange('SHA512-A', 'sha512-B sha512-A')).toBe('added-hash');
  });

  it('keeps the documented behaviour for a hash of a new algorithm', () => {
    // Integrity added, or a stronger algorithm added alongside the matching hash: not a change.
    expect(integrityChange(undefined, 'sha512-A')).toBeUndefined();
    expect(integrityChange('sha1-C', 'sha1-C sha512-A')).toBeUndefined();
    // Dropping one of several same-algorithm hashes narrows what npm accepts: not a change.
    expect(integrityChange('sha512-A sha512-B', 'sha512-A')).toBeUndefined();
    expect(integrityChange('sha512-A', 'sha512-A')).toBeUndefined();
  });

  it('still reports removed, conflicting and downgraded integrity', () => {
    expect(integrityChange('sha512-A', undefined)).toBe('removed');
    expect(integrityChange('sha512-A', 'sha512-B')).toBe('conflict');
    expect(integrityChange('sha512-A sha1-C', 'sha1-C')).toBe('downgraded');
  });
});

describe('integrity algorithms other than sha1, sha256, sha384 and sha512 (review follow-up B)', () => {
  const sha512 = `sha512-${'A'.repeat(86)}==`;
  const parse = (integrity: string) =>
    parsePackageLock(
      JSON.stringify({
        name: 'b',
        lockfileVersion: 3,
        packages: {
          '': { dependencies: { foo: '1.0.0' } },
          'node_modules/foo': {
            version: '1.0.0',
            resolved: 'https://registry.npmjs.org/foo/-/foo-1.0.0.tgz',
            integrity,
          },
        },
      }),
    );

  it('are a lockfile finding, also when appended to a valid sha512', () => {
    for (const [integrity, algorithm] of [
      [`${sha512} sha3-512-${'X'.repeat(86)}==`, 'sha3'],
      [`${sha512} zz9-${'X'.repeat(20)}`, 'zz9'],
      [`md5-${'X'.repeat(22)}==`, 'md5'],
    ] as const) {
      const issues = parse(integrity).issues;
      expect(issues, integrity).toEqual([
        expect.objectContaining({
          kind: 'unsupported_integrity_algorithm',
          path: 'node_modules/foo',
          packageKey: 'foo@1.0.0',
          actual: algorithm,
        }),
      ]);
      expect(issues[0]!.message).toMatch(/node_modules\/foo: integrity of foo@1\.0\.0 uses a hash algorithm other than sha1, sha256, sha384 or sha512/);
    }
  });

  it('are not reported for sha1, sha256, sha384 and sha512, in any case and combination', () => {
    for (const integrity of [
      sha512,
      `sha1-${'C'.repeat(27)}= ${sha512}`,
      `SHA256-${'Z'.repeat(43)}= sha384-${'Y'.repeat(64)}`,
    ]) {
      expect(parse(integrity).issues, integrity).toEqual([]);
    }
  });
});

describe('credential gaps in scp-style and dotless-host values (review follow-up D)', () => {
  it('keeps the user part of an scp-style git value only when it is exactly "git"', () => {
    expect(stripUrlCredentials('git@github.com:o/r.git')).toBe('git@github.com:o/r.git');
    for (const input of [
      'ghp_tokenonly@github.com:o/r.git',
      'deploy@github.com:o/r.git',
      'GIT@github.com:o/r.git',
      'git2@github.com:o/r.git',
      'x-access-token:ghs_abc@github.com:o/r.git',
    ]) {
      expect(stripUrlCredentials(input), input).toBe('github.com:o/r.git');
    }
  });

  it('removes everything up to the last @ before the host of an scp-style value', () => {
    for (const input of [
      'user:se/cret@github.com:o/r.git',
      'user:se#cret@github.com:o/r.git',
      'user:se?cret@github.com:o/r.git',
      'user:se@cret@github.com:o/r.git',
      'se/cret@github.com:o/r.git',
    ]) {
      const out = stripUrlCredentials(input);
      expect(out, input).toBe('github.com:o/r.git');
      expect(out, input).not.toMatch(/se|cret|user/);
    }
    expect(stripUrlCredentials('git@github.com:o/r.git#v1.0.0')).toBe('git@github.com:o/r.git');
  });

  it('redacts the whole value when a /@ split leaves a host without a dot', () => {
    for (const input of [
      'https://abc/@registry.example.com/pkg/-/pkg-1.0.0.tgz',
      'https://abc:8443/@registry.example.com/pkg/-/pkg-1.0.0.tgz',
      'https://verdaccio/@corp/sdk/-/sdk-1.0.0.tgz',
      '//abc/@registry.example.com/pkg/-/pkg-1.0.0.tgz',
    ]) {
      const out = stripUrlCredentials(input);
      expect(out, input).toMatch(/^(?:https:)?\/\/\[redacted\]$/);
      expect(out, input).not.toMatch(/abc|verdaccio/);
    }
  });

  it('still shows localhost, IP literals and dotted hosts before a scoped path normally', () => {
    for (const url of [
      'https://localhost:4873/@corp/sdk/-/sdk-1.0.0.tgz',
      'https://localhost/@corp/sdk/-/sdk-1.0.0.tgz',
      'https://127.0.0.1:4873/@corp/sdk/-/sdk-1.0.0.tgz',
      'https://[::1]:4873/@corp/sdk/-/sdk-1.0.0.tgz',
      'https://[2001:db8::1]/@corp/sdk/-/sdk-1.0.0.tgz',
      'https://npm.example.com:8443/@corp/u/-/u-1.0.0.tgz',
      'https://registry.npmjs.org/@babel/core/-/core-7.0.0.tgz',
      'https://registry.npmjs.org/foo/-/foo-1.0.0.tgz',
    ]) {
      expect(stripUrlCredentials(url), url).toBe(url);
    }
    expect(stripUrlCredentials('https://u:p@npm.example.com/@corp/x/-/x-1.0.0.tgz')).toBe(
      'https://npm.example.com/@corp/x/-/x-1.0.0.tgz',
    );
    expect(stripUrlCredentials('https://u:p@localhost:4873/@corp/x/-/x-1.0.0.tgz')).toBe(
      'https://localhost:4873/@corp/x/-/x-1.0.0.tgz',
    );
  });
});

describe('multi-path source precedence, deep paths and key-order determinism', () => {
  it('never lets a public registry copy mask a private-registry, git or unresolved copy of the same version', () => {
    const packages = {
      '': {
        name: 'mixed-sources',
        version: '1.0.0',
        dependencies: {
          marked: '18.2.0',
          'marked-repo': 'https://github.com/markedjs/marked/tarball/v18.2.0',
          gitpkg: '1.0.0',
          'gitpkg-alt': '1.0.0',
          unresolved: '1.0.0',
          'public-parent': '1.0.0',
        },
      },
      // Registry path sorts before private-registry path (as in markedjs/marked).
      'node_modules/@scope/helper/node_modules/marked': {
        version: '18.2.0',
        resolved: 'https://registry.npmjs.org/marked/-/marked-18.2.0.tgz',
        integrity: 'sha512-REG',
      },
      'node_modules/marked-repo': {
        name: 'marked',
        version: '18.2.0',
        resolved: 'https://github.com/markedjs/marked/tarball/v18.2.0',
        integrity: 'sha512-GH',
      },
      // Registry path sorts before git path.
      'node_modules/gitpkg': {
        version: '1.0.0',
        resolved: 'https://registry.npmjs.org/gitpkg/-/gitpkg-1.0.0.tgz',
      },
      'node_modules/z/node_modules/gitpkg': {
        version: '1.0.0',
        resolved: 'git+ssh://git@github.com/org/gitpkg.git#deadbeef',
      },
      // Registry path sorts before missing-resolved path.
      'node_modules/unresolved': {
        version: '1.0.0',
        resolved: 'https://registry.npmjs.org/unresolved/-/unresolved-1.0.0.tgz',
      },
      'node_modules/z/node_modules/unresolved': {
        version: '1.0.0',
      },
      // Public registry copy + copy bundled inside a public registry package: both are provably public.
      'node_modules/public-parent': {
        version: '1.0.0',
        resolved: 'https://registry.npmjs.org/public-parent/-/public-parent-1.0.0.tgz',
      },
      'node_modules/public-parent/node_modules/shared-pub': {
        version: '2.0.0',
        inBundle: true,
      },
      'node_modules/shared-pub': {
        version: '2.0.0',
        resolved: 'https://registry.npmjs.org/shared-pub/-/shared-pub-2.0.0.tgz',
      },
    };

    const forward = parsePackageLock(JSON.stringify({ name: 'mixed-sources', lockfileVersion: 3, packages }));
    const reversed = parsePackageLock(
      JSON.stringify({
        name: 'mixed-sources',
        lockfileVersion: 3,
        packages: Object.fromEntries(Object.entries(packages).reverse()),
      }),
    );

    expect(reversed).toEqual(forward);

    const byName = (name: string) => forward.dependencies.find((d) => d.name === name)!;
    expect(byName('marked').sourceType).toBe('private-registry');
    expect(byName('marked').resolvedUrl).toBe('https://github.com/markedjs/marked/tarball/v18.2.0');
    expect(byName('gitpkg').sourceType).toBe('git');
    expect(byName('unresolved').sourceType).toBe('unknown');
    expect(byName('unresolved').unresolvedKind).toBe('no-resolved');
    expect(byName('shared-pub').sourceType).toBe('registry');
    expect(byName('shared-pub').unresolvedKind).toBeUndefined();
  });

  it('merges peer, bundled, extraneous and license flags deterministically regardless of key order', () => {
    const packages = {
      '': { name: 'flags', version: '1.0.0', dependencies: { a: '1.0.0', b: '1.0.0' } },
      'node_modules/a': {
        version: '1.0.0',
        resolved: 'https://registry.npmjs.org/a/-/a-1.0.0.tgz',
        peer: true,
        inBundle: true,
        extraneous: true,
      },
      'node_modules/b/node_modules/a': {
        version: '1.0.0',
        resolved: 'https://registry.npmjs.org/a/-/a-1.0.0.tgz',
        license: 'MIT',
      },
      'node_modules/b': {
        version: '1.0.0',
        resolved: 'https://registry.npmjs.org/b/-/b-1.0.0.tgz',
        dependencies: { a: '1.0.0' },
      },
    };

    const forward = parsePackageLock(JSON.stringify({ name: 'flags', lockfileVersion: 3, packages }));
    const reversed = parsePackageLock(
      JSON.stringify({
        name: 'flags',
        lockfileVersion: 3,
        packages: Object.fromEntries(Object.entries(packages).reverse()),
      }),
    );

    expect(reversed).toEqual(forward);
    const a = forward.dependencies.find((d) => d.name === 'a')!;
    expect(a.peer).toBe(false);
    expect(a.bundled).toBe(false);
    expect(a.extraneous).toBe(false);
    expect(a.licenseFromLockfile).toBe('MIT');
  });

  it('computes introduction paths for transitive chains deeper than 10 hops', () => {
    const depth = 12;
    const packages: Record<string, unknown> = {
      '': { name: 'deep-chain', version: '1.0.0', dependencies: { 'pkg-1': '1.0.0' } },
    };
    for (let i = 1; i <= depth; i++) {
      packages[`node_modules/pkg-${i}`] = {
        version: '1.0.0',
        resolved: `https://registry.npmjs.org/pkg-${i}/-/pkg-${i}-1.0.0.tgz`,
        ...(i < depth ? { dependencies: { [`pkg-${i + 1}`]: '1.0.0' } } : {}),
      };
    }

    const parsed = parsePackageLock(JSON.stringify({ name: 'deep-chain', lockfileVersion: 3, packages }));
    const leaf = parsed.dependencies.find((d) => d.name === `pkg-${depth}`)!;
    expect(leaf.introducedBy).toHaveLength(1);
    expect(leaf.introducedBy[0]).toHaveLength(depth);
    expect(leaf.introducedBy[0]![0]).toBe('pkg-1@1.0.0');
    expect(leaf.introducedBy[0]![depth - 1]).toBe(`pkg-${depth}@1.0.0`);
  });
});
