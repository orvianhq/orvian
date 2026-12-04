import { spawnSync } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

const testDir = path.dirname(fileURLToPath(import.meta.url));
// The committed bundle is what GitHub runs; CI checks that it matches the source.
const bundle = path.resolve(testDir, '..', 'dist', 'index.mjs');

describe('Action bundle run through a symlinked path', () => {
  let dir = '';
  let linkedEntry = '';

  beforeEach(async () => {
    dir = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'orvian-action-entry-')));
    await fs.mkdir(path.join(dir, 'link'));
    linkedEntry = path.join(dir, 'link', 'index.mjs');
    await fs.symlink(bundle, linkedEntry);
  });

  afterEach(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });

  function runLinked(workspace: string) {
    return spawnSync(process.execPath, [linkedEntry], {
      cwd: workspace,
      encoding: 'utf8',
      env: {
        PATH: process.env.PATH,
        RUNNER_TEMP: dir,
        GITHUB_WORKSPACE: workspace,
        INPUT_LOCKFILE: 'package-lock.json',
        'INPUT_LOCAL-ONLY': 'true',
        'INPUT_COMPARE-BASE': 'false',
        'INPUT_WRITE-SUMMARY': 'false',
      },
    });
  }

  it('exits non-zero with an error annotation for an invalid lockfile', async () => {
    const workspace = path.join(dir, 'ws');
    await fs.mkdir(workspace);
    await fs.writeFile(path.join(workspace, 'package-lock.json'), 'not json');
    const result = runLinked(workspace);
    expect(result.stdout).toMatch(/::error::.*INVALID_JSON/);
    expect(result.status).toBe(2);
  });

  it('scans a valid lockfile and prints a result', async () => {
    const workspace = path.join(dir, 'ws');
    await fs.mkdir(workspace);
    await fs.writeFile(
      path.join(workspace, 'package-lock.json'),
      JSON.stringify({ name: 'ok', lockfileVersion: 3, packages: { '': {} } }),
    );
    const result = runLinked(workspace);
    expect(result.stdout).toMatch(/Orvian scanned 0 dependencies/);
    expect(result.status).toBe(0);
  });
});
