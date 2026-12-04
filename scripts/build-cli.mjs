import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const pkgDir = path.join(rootDir, 'packages', 'cli');
const outFile = path.join(pkgDir, 'dist', 'orvian.mjs');

await fs.mkdir(path.dirname(outFile), { recursive: true });

await build({
  entryPoints: [path.join(pkgDir, 'src', 'orvian.ts')],
  outfile: outFile,
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node22',
  banner: { js: '#!/usr/bin/env node' },
  minify: false,
  sourcemap: false,
  legalComments: 'none',
});

await fs.chmod(outFile, 0o755);
// The npm tarball ships its own copy of the license.
await fs.copyFile(path.join(rootDir, 'LICENSE'), path.join(pkgDir, 'LICENSE'));

console.log(`Built Orvian CLI -> ${path.relative(rootDir, outFile)}`);
