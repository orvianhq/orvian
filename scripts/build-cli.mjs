import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const pkgDir = path.join(rootDir, 'packages', 'cli');
const outFile = path.join(pkgDir, 'dist', 'orvian.mjs');

await fs.mkdir(path.dirname(outFile), { recursive: true });

// `orvian init github` pins the Action to a release commit. The release workflow sets
// ORVIAN_ACTION_SHA to the commit it publishes from, which is then tagged as that
// release. Other builds keep the last tagged release (RELEASED_ACTION_PIN in
// packages/cli/src/initProject.ts).
const pkg = JSON.parse(await fs.readFile(path.join(pkgDir, 'package.json'), 'utf8'));
const pinSha = process.env.ORVIAN_ACTION_SHA ?? '';
if (pinSha !== '' && !/^[0-9a-f]{40}$/.test(pinSha)) {
  throw new Error(`ORVIAN_ACTION_SHA must be a full 40-character commit SHA, got "${pinSha}"`);
}
const actionPin = pinSha ? { sha: pinSha, tag: `v${pkg.version}` } : null;

await build({
  entryPoints: [path.join(pkgDir, 'src', 'bin.ts')],
  outfile: outFile,
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node22',
  banner: { js: '#!/usr/bin/env node' },
  minify: false,
  sourcemap: false,
  legalComments: 'none',
  define: { __ORVIAN_ACTION_PIN__: JSON.stringify(actionPin) },
});

await fs.chmod(outFile, 0o755);
// The npm tarball ships its own copy of the license.
await fs.copyFile(path.join(rootDir, 'LICENSE'), path.join(pkgDir, 'LICENSE'));

console.log(
  `Built Orvian CLI -> ${path.relative(rootDir, outFile)} (init github pins ${actionPin ? `${actionPin.sha} # ${actionPin.tag}` : 'the last tagged release'})`,
);
