import fs from 'node:fs/promises';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

const root = path.resolve(__dirname, '../../..');
const readJson = async (rel: string) =>
  JSON.parse(await fs.readFile(path.join(root, rel), 'utf8')) as Record<string, unknown>;

const DEPENDENCY_FIELDS = [
  'dependencies',
  'devDependencies',
  'peerDependencies',
  'optionalDependencies',
  'bundleDependencies',
  'bundledDependencies',
];

async function sourceFiles(dir: string): Promise<string[]> {
  const out: string[] = [];
  for (const entry of await fs.readdir(path.join(root, dir), { withFileTypes: true, recursive: true })) {
    if (entry.isFile() && entry.name.endsWith('.ts')) out.push(path.join(entry.parentPath, entry.name));
  }
  return out;
}

describe('package names and the published CLI manifest (review N4)', () => {
  it('names the private core package in the scope of the published CLI, not the unrelated @orvian scope', async () => {
    const core = await readJson('packages/core/package.json');
    expect(core.name).toBe('@orvianlabs/core');
    expect(core.private).toBe(true);
  });

  it('does not list the core package, or any other package, in the published CLI manifest', async () => {
    // The CLI bundle has no runtime dependencies; core is bundled into dist/orvian.mjs.
    const cli = await readJson('packages/cli/package.json');
    for (const field of DEPENDENCY_FIELDS) {
      expect(cli[field], field).toBeUndefined();
    }
    expect(JSON.stringify(cli)).not.toMatch(/@orvian\/|@orvianlabs\/core/);
  });

  it('imports core only as @orvianlabs/core', async () => {
    const files = [
      ...(await sourceFiles('packages/cli')),
      ...(await sourceFiles('action/src')),
      ...(await sourceFiles('action/test')),
    ].filter((f) => !f.includes(`${path.sep}node_modules${path.sep}`));
    expect(files.length).toBeGreaterThan(3);
    for (const file of files) {
      expect(await fs.readFile(file, 'utf8'), file).not.toMatch(/['"]@orvian\//);
    }
  });
});
