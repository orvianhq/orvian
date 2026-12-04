import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { runGitHubAction } from '../src/index';

describe('Orvian Node 24 GitHub Action', () => {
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
});
