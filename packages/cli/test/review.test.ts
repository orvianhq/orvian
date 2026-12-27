import { expect, it, vi, afterEach } from 'vitest';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync, mkdirSync, rmSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parsePolicy, evaluatePolicy } from '@orvianlabs/core/policy';
import { runLockfileScan } from '@orvianlabs/core/scanner';
import { runGitHubAction } from '../../../action/src/index';
import { review, markdown, sarif } from '../src/review';
import { runCli } from '../src/orvian';
const root = () => mkdtempSync(join(tmpdir(), 'review-'));
let dir = '';
afterEach(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
  vi.restoreAllMocks();
});
const defaults = { version: 1, minimumIntegrity: 'present', blockAt: 'high' };
const policy = (o = {}) => parsePolicy(JSON.stringify({ ...defaults, ...o }));
const file = 'package-lock.json';
const hash = 'sha512-' + 'A'.repeat(86) + '==';
const entry = {
  version: '1.0.0',
  integrity: hash,
  resolved: 'https://registry.npmjs.org/widget/-/widget-1.0.0.tgz',
};
const lock = (o = {}) =>
  JSON.stringify({ lockfileVersion: 3, packages: { '': {}, 'node_modules/widget': { ...entry, ...o } } });
const scan = (o = {}) => runLockfileScan(lock(o), file, { localOnly: true });
const exception = { rule: 'script', file, package: 'widget', version: '1.0.0', reason: 'Reviewed by team' };
it.each([
  { version: 2 },
  { blockAt: 'off' },
  { minimumIntegrity: null },
  { allowedSources: ['*'] },
  { deniedSources: ['user:secret@host'] },
  { allowedSources: [] },
  { other: true },
  { exceptions: [{ ...exception, reason: '' }] },
  { exceptions: [{ ...exception, package: '*' }] },
  { exceptions: [{ ...exception, rule: 'source' }] },
  { exceptions: [{ ...exception, file: '../' + file }] },
])('rejects malformed settings %#', (o) => expect(() => policy(o)).toThrow(/Invalid .orvian/));
it('rejects duplicate keys', () =>
  expect(() =>
    parsePolicy('{"version":1,"version":1,"minimumIntegrity":"present","blockAt":"none"}'),
  ).toThrow(/duplicate/));
it('enforces host precedence and integrity strength', async () => {
  const s = await scan({ resolved: 'https://mirror.example/x', integrity: 'sha1-' + 'A'.repeat(27) + '=' });
  const allowedSources = ['mirror.example'];
  expect(evaluatePolicy(policy({ allowedSources }), file, s)).toEqual([]);
  expect(
    evaluatePolicy(
      policy({ allowedSources, deniedSources: allowedSources, minimumIntegrity: 'sha512' }),
      file,
      s,
    ).map((f) => f.rule),
  ).toEqual(['orvian/integrity', 'orvian/source']);
  expect(evaluatePolicy(policy({ blockAt: 'none' }), file, s)[0]?.disposition).toBe('advisory');
});
it('matches reviewed script exceptions only on the exact file and version', async () => {
  const s = await scan({ hasInstallScript: true });
  const strict = policy({ blockAt: 'medium', exceptions: [exception] });
  expect(evaluatePolicy(policy(), file, s)[0]?.disposition).toBe('advisory');
  expect(evaluatePolicy(strict, file, s)[0]?.disposition).toBe('excepted');
  expect(evaluatePolicy(strict, 'app/' + file, s)[0]?.disposition).toBe('violation');
  expect(
    evaluatePolicy(
      policy({ exceptions: [{ ...exception, rule: 'integrity' }] }),
      file,
      await scan({ integrity: '' }),
    )[0]?.disposition,
  ).toBe('excepted');
});
function git(cwd: string, ...args: string[]) {
  return execFileSync(
    'git',
    [
      '-c',
      'user.email=test@example.invalid',
      '-c',
      'user.name=Fixture',
      '-c',
      'commit.gpgsign=false',
      '-c',
      'core.hooksPath=/dev/null',
      ...args,
    ],
    { cwd, encoding: 'utf8' },
  ).trim();
}
function commit(cwd: string) {
  git(cwd, 'add', '.');
  git(cwd, 'commit', '-qm', 'fixture');
  return git(cwd, 'rev-parse', 'HEAD');
}
function repo(name: string, raw = lock()) {
  const cwd = join(dir, name);
  mkdirSync(cwd);
  git(cwd, 'init', '-q');
  writeFileSync(join(cwd, '.orvian.json'), JSON.stringify(defaults));
  writeFileSync(join(cwd, file), raw);
  return commit(cwd);
}
it('pluralizes the Markdown lockfile count per repository', () => {
  const counts = { high: 0, medium: 0 };
  const clean = {
    commit: 'a'.repeat(40), status: 'complete', compliance: 'pass',
    counts, findings: [], history: null, osv: null,
  };
  const report = markdown({
    version: 1, mode: 'inventory', advisories: 'skipped', complete: 2, counts, code: 0,
    repositories: [
      { ...clean, name: 'api', files: [file] },
      { ...clean, name: 'web', files: [file, 'app/' + file] },
    ],
  });
  expect(report).toContain('1 lockfile · 0 high · 0 medium');
  expect(report).toContain('2 lockfiles · 0 high · 0 medium');
});
it('aggregates clean, malformed, missing and changed checkouts without network or leaked evidence', async () => {
  dir = root();
  const fetch = vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('network'));
  repo('good');
  repo('bad', '{}');
  const old = repo('api', lock({ hasInstallScript: true }));
  writeFileSync(
    join(dir, 'api', file),
    lock({ resolved: 'https://u:SECRET@mirror.example/x?token=PRIVATE' }),
  );
  commit(join(dir, 'api'));
  const aliases = ['good', 'absent', 'api@' + old, 'bad'];
  const result = await review(dir, aliases);
  expect(result).toEqual(await review(dir, aliases.reverse()));
  expect(result).toMatchObject({
    code: 2,
    complete: 2,
    counts: { high: 1, medium: 0 },
    repositories: [
      { status: 'not-scanned' },
      { history: { new: [{ rule: 'orvian/source' }], resolved: [{ rule: 'orvian/script' }] } },
      { status: 'failed' },
      { compliance: 'pass' },
    ],
  });
  expect(JSON.stringify([result, markdown(result), sarif(result)])).not.toMatch(/SECRET|PRIVATE/);
  expect((await review(dir, ['api@' + '0'.repeat(40)])).repositories[0]?.history).toBeNull();
  let out = '';
  expect(
    await runCli(['review', 'json', 'api'], { cwd: dir, stdout: (t) => (out += t), stderr: () => {} }),
  ).toBe(1);
  expect(JSON.parse(out).counts.high).toBe(1);
  expect(fetch).not.toHaveBeenCalled();
});
it('checks real npm, pnpm and Yarn blobs with trusted base policy, annotations, summary and SARIF', async () => {
  dir = root();
  const base = repo('client');
  const cwd = join(dir, 'client');
  mkdirSync(join(cwd, 'app'));
  writeFileSync(
    join(cwd, 'app', 'yarn.lock'),
    '# yarn lockfile v1\n\nwidget@^1.0.0:\n  version "1.0.0"\n  resolved "https://registry.yarnpkg.com/widget/-/widget-1.0.0.tgz"\n  integrity ' +
      hash +
      '\n',
  );
  writeFileSync(
    join(cwd, 'pnpm-lock.yaml'),
    "lockfileVersion: '9.0'\npackages:\n  widget@1.0.0:\n    resolution: {integrity: " + hash + '}\n',
  );
  writeFileSync(join(cwd, file), lock({ integrity: hash.replaceAll('A', 'B') }));
  writeFileSync(join(cwd, '.orvian.json'), JSON.stringify({ ...defaults, blockAt: 'none' }));
  commit(cwd);
  const env = {
    GITHUB_EVENT_NAME: 'pull_request',
    INPUT_POLICY_REVIEW: '.',
    INPUT_POLICY_BASE: base,
    INPUT_LOCAL_ONLY: 'true',
    GITHUB_OUTPUT: join(dir, 'output'),
    GITHUB_STEP_SUMMARY: join(dir, 'summary'),
    RUNNER_TEMP: dir,
  };
  const log = vi.fn();
  expect(await runGitHubAction({ env, cwd, log })).toBe(1);
  expect(readFileSync(env.GITHUB_STEP_SUMMARY, 'utf8')).toContain('3 lockfiles · 1 high');
  expect(log.mock.calls.flat().join(' ')).toContain('::error file=package-lock.json::');
  const dest = readFileSync(env.GITHUB_OUTPUT, 'utf8').match(/sarif-report=(.*)/)![1]!;
  expect(JSON.parse(readFileSync(dest, 'utf8')).runs[0].results[0].ruleId).toBe('orvian/changed');
  expect(await runGitHubAction({ env: { ...env, INPUT_POLICY_BASE: '' }, cwd, log })).toBe(2);
  expect(await runGitHubAction({ env: { ...env, GITHUB_EVENT_NAME: 'pull_request_target' }, cwd, log })).toBe(
    2,
  );
});
it('refuses directory escapes, tracked symlinks and malformed entries', async () => {
  dir = root();
  repo('client');
  symlinkSync('/dev/null', join(dir, 'client', 'yarn.lock'));
  commit(join(dir, 'client'));
  repo('invalid', '{"lockfileVersion":3,"packages":{"node_modules/a":null}}');
  await expect(review(dir, ['..'])).rejects.toThrow();
  expect((await review(dir, ['client', 'invalid'])).complete).toBe(0);
});
it('fails closed on ambiguous credentials, insecure transport and local links with remote targets', async () => {
  for (const resolved of [
    'https://evil.invalid/a@registry.npmjs.org/widget/-/widget-1.0.0.tgz',
    'http://registry.npmjs.org/widget/-/widget-1.0.0.tgz',
    'https://[invalid',
  ]) {
    const findings = evaluatePolicy(policy(), file, await scan({ resolved }));
    expect(findings.some((f) => f.rule === 'orvian/source')).toBe(true);
  }
  expect(
    evaluatePolicy(policy(), file, await scan({ link: true })).some((f) => f.rule === 'orvian/source'),
  ).toBe(true);
});
it('handles legitimate version updates, same-host URL changes, removal and mismatched tarballs', async () => {
  const old = await scan();
  const update = await scan({
    version: '1.0.1',
    resolved: entry.resolved.replace('1.0.0', '1.0.1'),
    integrity: hash.replaceAll('A', 'B'),
  });
  expect(evaluatePolicy(policy(), file, update, old)).toEqual([]);
  expect(
    evaluatePolicy(policy(), file, await scan({ resolved: entry.resolved + '?secret=PRIVATE' }), old),
  ).toMatchObject([{ rule: 'orvian/path', disposition: 'advisory' }]);
  expect(evaluatePolicy(policy(), file, undefined, old)[0]?.rule).toBe('orvian/removed');
  expect(evaluatePolicy(policy(), file, await scan({ version: '2.0.0' }))[0]?.rule).toBe('orvian/mismatch');
});
it('reports inaccessible repositories and refuses oversized blobs', async () => {
  dir = root();
  mkdirSync(join(dir, 'empty'));
  repo('large', ' '.repeat(15 * 1024 * 1024 + 1));
  const r = await review(dir, ['empty', 'large']);
  expect(r.repositories.map((x) => x.status)).toEqual(['failed', 'failed']);
  expect(markdown(r)).toMatch(/credentials/);
  expect(markdown(r)).toMatch(/input size/);
});
it('requires opt-in for OSV, never calls npm and separates advisory outages from local compliance', async () => {
  dir = root();
  repo('client');
  const network = vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('{}', { status: 403 }));
  let out = '';
  const io = { cwd: dir, stdout: (s: string) => (out = s), stderr: () => {} };
  expect(await runCli(['review', 'json', '--osv', 'client', '--local-only'], io)).toBe(2);
  expect(await runCli(['review', 'json', '--osv', '--exclude-scope', 'widget', 'client'], io)).toBe(2);
  expect(network).not.toHaveBeenCalled();
  expect(JSON.parse(out).repositories[0].osv.excluded).toBe(1);
  expect(await runCli(['review', 'json', '--osv', 'client'], io)).toBe(2);
  expect(network).toHaveBeenCalled();
  expect(network.mock.calls.every(([url]) => String(url).startsWith('https://api.osv.dev/'))).toBe(true);
  expect(JSON.parse(out)).toMatchObject({
    advisories: 'partial',
    repositories: [{ compliance: 'pass', osv: { status: 'partial' } }],
  });
  network.mockImplementation(async (url) =>
    Response.json(
      String(url).endsWith('querybatch')
        ? { results: [{ vulns: [{ id: 'GHSA-demo-test' }] }] }
        : { id: 'GHSA-demo-test', summary: 'Example' },
    ),
  );
  expect(await runCli(['review', 'json', '--osv', 'client'], io)).toBe(0);
  expect(JSON.parse(out).repositories[0].osv.matches).toMatchObject([
    { id: 'GHSA-demo-test', package: 'widget' },
  ]);
});
it('ships valid recommended and strict examples and reports the effect of a deleted file', async () => {
  for (const preset of ['recommended', 'strict'])
    expect(parsePolicy(readFileSync('docs/pilot/' + preset + '.json', 'utf8')).version).toBe(1);
  dir = root();
  repo('client');
  const cwd = join(dir, 'client');
  mkdirSync(join(cwd, 'app'));
  writeFileSync(join(cwd, 'app', file), lock({ hasInstallScript: true }));
  const old = commit(cwd);
  rmSync(join(cwd, 'app', file));
  commit(cwd);
  expect((await review(dir, ['client@' + old])).repositories[0]?.history).toMatchObject({
    resolved: [],
    removedFiles: ['app/' + file],
  });
  expect((await review(dir, ['client'], old)).code).toBe(1);
});

it.each([
  ['pnpm-lock.yaml', "lockfileVersion: '9.0'\npackages:\n  widget@1.0.0: broken\n"],
  ['pnpm-lock.yaml', "lockfileVersion: '9.0'\nsnapshots: invalid\n"],
  ['yarn.lock', '__metadata:\n  version: 8\n"widget@npm:1": not-a-mapping\n'],
  ['yarn.lock', '# missing lockfile data\n'],
])('never passes malformed %s as an empty inventory', async (name, raw) => {
  dir = root();
  repo('app');
  writeFileSync(join(dir, 'app', name), raw);
  commit(join(dir, 'app'));
  const report = await review(dir, ['app']);
  expect(report.code).toBe(2);
  expect(report.repositories[0]).toMatchObject({ status: 'failed', counts: null, compliance: 'unknown' });
});

it('distinguishes reviewed workspace links from a substituted or external npm target', async () => {
  const workspace = await scan({ link: true, resolved: 'packages/widget', integrity: undefined });
  expect(evaluatePolicy(policy(), file, workspace)).toEqual([]);
  expect(evaluatePolicy(policy(), file, workspace, await scan())).toMatchObject([
    { rule: 'orvian/changed', disposition: 'violation', evidence: 'integrity_changed' },
    { rule: 'orvian/source', disposition: 'violation' },
  ]);
  const external = await scan({ link: true, resolved: '../../outside' });
  expect(evaluatePolicy(policy(), file, external)[0]?.rule).toBe('orvian/source');
});

it('does not transmit anything when the last alias or exclusion is malformed', async () => {
  dir = root();
  repo('app');
  const network = vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('unexpected'));
  for (const args of [
    ['app', '../bad'],
    ['--exclude-scope', '@secret/*', 'app'],
    ['--exclude-scope', '', 'app'],
  ]) {
    expect(
      await runCli(['review', 'json', '--osv', ...args], { cwd: dir, stdout: () => {}, stderr: () => {} }),
    ).toBe(2);
  }
  expect(network).not.toHaveBeenCalled();
});

it('excludes failed checkouts even with a complete Git directory on disk', async () => {
  dir = root();
  repo('api');
  repo('web');
  const env = {
    GITHUB_EVENT_NAME: 'schedule',
    INPUT_POLICY_REVIEW: 'api,web',
    INPUT_LOCAL_ONLY: 'true',
    RUNNER_TEMP: dir,
    GITHUB_OUTPUT: join(dir, 'outputs'),
    ORVIAN_FAILED_CHECKOUTS: ' web ',
  };
  expect(await runGitHubAction({ cwd: dir, env, log: () => {} })).toBe(2);
  const report = readFileSync(env.GITHUB_OUTPUT, 'utf8').match(/json-report=(.*)/)![1]!;
  const data = JSON.parse(readFileSync(report, 'utf8'));
  expect(data.complete).toBe(1);
  expect(data.repositories[1]).toMatchObject({ status: 'failed', counts: null, compliance: 'unknown' });
  await expect(review(dir, ['api'], undefined, undefined, ['other'])).rejects.toThrow(/aliases/);
});
it('detects unversioned workspace replacement even without a comparable digest', async () => {
  const link = await scan({
    link: true,
    resolved: 'packages/widget',
    version: undefined,
    integrity: undefined,
  });
  expect(evaluatePolicy(policy(), file, link, await scan())).toMatchObject([
    { rule: 'orvian/source', disposition: 'violation' },
  ]);
});

it('keeps current violations but fails scheduled reporting when requested history is missing', async () => {
  dir = root();
  repo('api', lock({ integrity: '' }));
  repo('web');
  const env = {
    GITHUB_EVENT_NAME: 'schedule',
    INPUT_POLICY_REVIEW: 'web,api@' + '0'.repeat(40),
    INPUT_LOCAL_ONLY: 'true',
    RUNNER_TEMP: dir,
    GITHUB_OUTPUT: join(dir, 'outputs'),
    GITHUB_STEP_SUMMARY: join(dir, 'summary'),
  };
  const log = vi.fn();
  expect(await runGitHubAction({ cwd: dir, env, log })).toBe(2);
  const outputs = readFileSync(env.GITHUB_OUTPUT, 'utf8');
  expect(outputs).toContain('scan-status=partial');
  const data = JSON.parse(readFileSync(outputs.match(/json-report=(.*)/)![1]!, 'utf8'));
  expect(data).toMatchObject({
    complete: 2, code: 2, counts: { high: 1 },
    repositories: [
      { compliance: 'fail', history: null, historyUnavailable: true },
      { compliance: 'pass', history: null },
    ],
  });
  expect(readFileSync(env.GITHUB_STEP_SUMMARY, 'utf8')).toContain('Requested history unavailable');
  expect(log.mock.calls.flat().join(' ')).toContain('::error::api Requested history unavailable');
  expect(sarif(data).runs.map(r => r.invocations[0]?.executionSuccessful)).toEqual([false, true]);
});

it('refuses silent truncation at the shared workspace discovery limit', async () => {
  dir = root();
  for (let i = 0; i < 51; i++) {
    const folder = join(dir, String(i));
    mkdirSync(folder);
    writeFileSync(join(folder, file), lock());
  }
  const log = vi.fn();
  const env = { RUNNER_TEMP: dir, INPUT_LOCAL_ONLY: 'true' };
  expect(await runGitHubAction({ cwd: dir, env, log })).toBe(2);
  expect(log.mock.calls.flat().join(' ')).toContain('50 lockfiles');
  expect(await runCli(['scan', '--local-only'], { cwd: dir, stdout: log, stderr: log })).toBe(2);
});
