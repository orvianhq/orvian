import { expect, it, vi } from 'vitest';
import { evaluatePolicy, type Policy } from '../src/policy';
import { runLockfileScan } from '../src/scanner';

const hash = 'sha512-' + 'A'.repeat(86) + '==';
const policy: Policy = { version: 1, blockAt: 'high', minimumIntegrity: 'sha512' };
const secret = 'https://user:SECRET@mirror.invalid/widget/-/widget-1.0.0.tgz?token=PRIVATE';
const url = 'https://registry.npmjs.org/widget/-/widget-1.0.0.tgz';
const npm = (resolved: string, integrity = hash) => JSON.stringify({
  lockfileVersion: 3, packages: {
    '': {}, 'packages/app': { dependencies: { widget: secret } },
    'node_modules/widget': { version: '1.0.0', resolved, integrity },
  },
});
const pnpm = (tarball: string, integrity = hash) =>
  "lockfileVersion: '9.0'\npackages:\n  widget@1.0.0:\n    resolution: {integrity: " +
  integrity + ', tarball: "' + tarball + '"}\n';
const yarn = (resolved: string, integrity = hash) =>
  '# yarn lockfile v1\nwidget@^1:\n  version "1.0.0"\n  resolved "' + resolved +
  '"\n  integrity ' + integrity + '\n';
const formats = [
  ['package-lock.json', npm], ['pnpm-lock.yaml', pnpm], ['yarn.lock', yarn],
] as const;

it.each(formats)('%s isolates private sources and compares pins despite an exact integrity exception',
  async (file, lock) => {
    const fetchImpl = vi.fn().mockRejectedValue(new Error('unexpected lookup'));
    const before = await runLockfileScan(lock(url), file, { localOnly: true });
    const after = await runLockfileScan(lock(secret, hash.replaceAll('A', 'B')), file, {
      assumePublicUnresolved: true, fetchImpl,
    });
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(JSON.stringify(after)).not.toMatch(/SECRET|PRIVATE/);
    const findings = evaluatePolicy({ ...policy, exceptions: [{
      rule: 'integrity', file, package: 'widget', version: '1.0.0', reason: 'Reviewed upstream',
    }] }, file, after, before);
    expect(findings.map(f => f.rule)).toEqual(['orvian/changed', 'orvian/source']);
    expect(findings.every(f => f.disposition === 'violation')).toBe(true);
  });

it.each(formats)('%s never sends packages on nonstandard registry ports upstream', async (file, lock) => {
  const fetchImpl = vi.fn().mockResolvedValue(Response.json({}));
  const scan = await runLockfileScan(lock(url.replace('.org/', '.org:8443/')), file, { fetchImpl });
  expect(fetchImpl).not.toHaveBeenCalled();
  expect(scan.dependencies.find(d => d.name === 'widget')?.sourceType).toBe('private-registry');
});

it('respects explicit pnpm registry metadata without a tarball', async () => {
  const raw = pnpm(secret).replace('tarball:', 'registry:');
  const fetchImpl = vi.fn().mockResolvedValue(Response.json({}));
  const scan = await runLockfileScan(raw, 'pnpm-lock.yaml', { fetchImpl, assumePublicUnresolved: true });
  expect(fetchImpl).not.toHaveBeenCalled();
  expect(JSON.stringify(scan)).not.toMatch(/SECRET|PRIVATE/);
  expect(evaluatePolicy(policy, 'pnpm-lock.yaml', scan)).toMatchObject([{ rule: 'orvian/source' }]);
});

it('redacts nested Yarn Berry archive URLs from paths and uses the actual source', async () => {
  const locator = 'widget@npm:1.0.0::__archiveUrl=' + encodeURIComponent(secret);
  const raw = '__metadata:\n  version: 8\n"widget@npm:^1":\n  version: 1.0.0\n  resolution: "' + locator + '"\n';
  const fetchImpl = vi.fn().mockResolvedValue(Response.json({}));
  const scan = await runLockfileScan(raw, 'yarn.lock', { fetchImpl, assumePublicUnresolved: true });
  expect(fetchImpl).not.toHaveBeenCalled();
  expect(JSON.stringify(scan)).not.toMatch(/SECRET|PRIVATE/);
  expect(scan.dependencies[0]?.sourceType).toBe('private-registry');
});

it.each([
  ['package-lock.json', '{"lockfileVersion":3,"packages":{"":false}}'],
  ['pnpm-lock.yaml', pnpm(url).replace('tarball: "' + url + '"', 'tarball: {}')],
  ['yarn.lock', yarn(url) + '  resolved "' + secret + '"\n'],
])('rejects malformed %s fields before lookup', async (file, raw) => {
  const fetchImpl = vi.fn().mockResolvedValue(Response.json({}));
  await expect(runLockfileScan(raw, file, { fetchImpl })).rejects.toThrow();
  expect(fetchImpl).not.toHaveBeenCalled();
});

it('never uses a bare pnpm tarball URL as the package name', async () => {
  const raw = "lockfileVersion: '9.0'\npackages:\n  '" + secret + "':\n    resolution: {integrity: " + hash + "}\n";
  expect(JSON.stringify(await runLockfileScan(raw, 'pnpm-lock.yaml', { localOnly: true })))
    .not.toMatch(/SECRET|PRIVATE/);
});

const berry = (ref: string) =>
  '__metadata:\n  version: 8\n"widget@npm:^1":\n  version: 1.0.0\n  resolution: "widget@' + ref + '"\n';
const archive = 'npm:1.0.0::__archiveUrl=' + encodeURIComponent(secret);
const nested = encodeURIComponent('widget@' + archive);
const builtin = 'patch:' + nested + '#~builtin<compat/typescript>';
const remote = 'user:SECRET@mirror.invalid/repo.git?token=PRIVATE';

it.each([
  [builtin, 'private-registry'],
  ['virtual:abc#' + builtin, 'private-registry'],
  ['patch:widget@npm%3A1.0.0#' + secret, 'file'],
  ['patch:widget@' + encodeURIComponent(archive) + '#./local.patch', 'file'],
  ['virtual:abc#git+ssh://' + remote, 'git'],
  ['patch:widget@git+https://' + remote + '#./a.patch', 'file'],
  [archive.replace('npm:', 'NPM:'), 'private-registry'],
  ['virtual:abc#SSH://' + remote, 'git'],
] as const)('isolates Berry source and removes nested credentials %#', async (ref, source) => {
  const fetchImpl = vi.fn().mockResolvedValue(Response.json({}));
  const scan = await runLockfileScan(berry(ref), 'yarn.lock', { fetchImpl, assumePublicUnresolved: true });
  expect.soft(fetchImpl).not.toHaveBeenCalled();
  expect.soft(JSON.stringify(scan)).not.toMatch(/SECRET|PRIVATE/);
  expect.soft(scan.dependencies[0]?.sourceType).toBe(source);
  if (source === 'private-registry') {
    expect(evaluatePolicy(policy, 'yarn.lock', scan)).toContainEqual(
      expect.objectContaining({ rule: 'orvian/source', disposition: 'violation' }));
  }
});

it.each([
  'patch:' + encodeURIComponent('widget@npm:1.0.0::unknown=x') + '#~builtin<compat/widget>',
  archive + '&__archiveUrl=' + encodeURIComponent(url),
  archive + '&unknown=x',
  'virtual:abc#'.repeat(20) + archive,
])('rejects ambiguous or excessively nested Berry references %#', async ref => {
  const fetchImpl = vi.fn();
  await expect(runLockfileScan(berry(ref), 'yarn.lock', { fetchImpl })).rejects.toThrow(/Yarn/);
  expect(fetchImpl).not.toHaveBeenCalled();
});

it.each(['"widget@^1"', '"widget@^2", "widget@^1"'])('rejects repeated Classic descriptors %s', async header => {
  const fetchImpl = vi.fn();
  const raw = yarn(url) + yarn(secret).replace('widget@^1', header);
  await expect(runLockfileScan(raw, 'yarn.lock', { fetchImpl })).rejects.toThrow(/descriptor/i);
  expect(fetchImpl).not.toHaveBeenCalled();
});

it.each(['https://registry.npmjs.org:443/', 'https://registry.npmjs.org/ '])(
  'normalizes pnpm registry %s', async registry => {
    const raw = pnpm(registry).replace('tarball:', 'registry:');
    const scan = await runLockfileScan(raw, 'pnpm-lock.yaml', { localOnly: true });
    expect(scan.dependencies[0]?.sourceType).toBe('registry');
  });
