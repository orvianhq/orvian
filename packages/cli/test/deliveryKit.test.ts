import { readFileSync } from 'node:fs';
import { expect, it } from 'vitest';
import { evaluatePolicy, parsePolicy } from '@orvianlabs/core/policy';
import { runLockfileScan } from '@orvianlabs/core/scanner';

const pin = 'sha512-' + 'A'.repeat(86) + '==';
const files = {
  'package-lock.json': JSON.stringify({
    lockfileVersion: 3,
    packages: {
      '': {},
      'node_modules/widget': {
        version: '1.0.0',
        resolved: 'https://registry.npmjs.org/widget/-/widget-1.0.0.tgz',
        integrity: pin,
        hasInstallScript: true,
      },
    },
  }),
  'pnpm-lock.yaml': "lockfileVersion: '9.0'\npackages:\n  widget@1.0.0:\n    resolution: {integrity: " + pin + '}\n',
  'yarn.lock': '# yarn lockfile v1\n\nwidget@^1.0.0:\n  version "1.0.0"\n  resolved "https://registry.yarnpkg.com/widget/-/widget-1.0.0.tgz"\n  integrity ' + pin + '\n',
};

it.each([
  ['rollout', 'advisory', 'advisory'],
  ['monorepo', 'violation', 'advisory'],
  ['strict', 'violation', 'violation'],
])('checks agency-%s across npm, pnpm and Yarn', async (name, high, medium) => {
  const url = new URL('../../../docs/delivery-kit/presets/agency-' + name + '.json', import.meta.url);
  const policy = parsePolicy(readFileSync(url, 'utf8'));
  for (const [file, raw] of Object.entries(files)) {
    const scan = (input: string) => runLockfileScan(input, file, { localOnly: true });
    const findings = async (input: string) => evaluatePolicy(policy, file, await scan(input));
    const scripts = file === 'package-lock.json'
      ? [expect.objectContaining({ rule: 'orvian/script', disposition: medium })]
      : [];
    expect(await findings(raw)).toEqual(scripts);
    expect(await findings(raw.replace(pin, 'sha512-invalid'))).toContainEqual(
      expect.objectContaining({ rule: 'orvian/integrity', disposition: high }),
    );
    const weak = raw.replace(pin, 'sha1-' + 'A'.repeat(27) + '=');
    expect((await findings(weak)).some(f => f.rule === 'orvian/integrity')).toBe(name === 'strict');
  }
});
