import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const outFile = path.join(rootDir, 'action', 'dist', 'index.mjs');

await fs.mkdir(path.dirname(outFile), { recursive: true });

await build({
  entryPoints: [path.join(rootDir, 'action', 'src', 'index.ts')],
  outfile: outFile,
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node24',
  minify: false,
  sourcemap: false,
  legalComments: 'none',
});

console.log(`Built Orvian GitHub Action -> ${path.relative(rootDir, outFile)}`);
