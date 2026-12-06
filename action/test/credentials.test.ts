import { execFileSync } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runCli } from '../../packages/cli/src/orvian';
import { runGitHubAction } from '../src/index';

// Every credential fragment below is built from these markers, so one regex finds any leak.
const SECRET_RE = /qusr|xsec|ysec|zsec/i;

const integrity = `sha512-${'A'.repeat(86)}==`;

/** Credential-bearing resolved values, including the forms from review B3. */
const CREDENTIAL_RESOLVED: Record<string, string> = {
  a: 'https://QUSRA:XSEC1/YSEC1@npm.example.com/a/-/a-1.0.0.tgz',
  b: 'https://QUSRB:XSEC2#YSEC2@npm.example.com/b/-/b-1.0.0.tgz',
  c: 'https://QUSRC:XSEC3?YSEC3@npm.example.com/c/-/c-1.0.0.tgz',
  d: 'https:/QUSRD:XSEC4@npm.example.com/d/-/d-1.0.0.tgz',
  e: 'https://XSEC5/YSEC5@npm.example.com/e/-/e-1.0.0.tgz',
  f: '//QUSRF:XSEC6/YSEC6@npm.example.com/f/-/f-1.0.0.tgz',
  g: 'https://QUSRG:XSEC7/YSEC7@exa mple.com/g/-/g-1.0.0.tgz',
  h: 'https://QUSRH:XSEC8@npm.example.com/h/-/h-1.0.0.tgz?token=YSEC8#ZSEC8',
  r: 'https://QUSRR:XSEC10/YSEC10@registry.npmjs.org/r/-/r-1.0.0.tgz',
  s: 'git+https://QUSRS:XSEC11/YSEC11@github.com/o/s.git#abc',
  // Password ending in "/": the "@" looks like a scoped path segment, so the value is ambiguous.
  t: 'https://QUSRT:XSEC12/@registry.example.com/t/-/t-1.0.0.tgz',
  // Review follow-up D: scp-style user parts other than "git", and a dotless "host".
  u: 'QUSRU:XSEC13/YSEC13@github.com:o/u.git',
  v: 'XSEC14@github.com:o/v.git',
  w: 'https://XSEC15/@registry.example.com/w/-/w-1.0.0.tgz',
};

/** Ordinary values that must keep displaying normally next to the redacted ones. */
const ORDINARY_RESOLVED: Record<string, string> = {
  '@corp/u': 'https://npm.example.com:8443/@corp/u/-/u-1.0.0.tgz',
  '@babel/v': 'https://registry.npmjs.org/@babel/v/-/v-1.0.0.tgz',
};

function lockfile(resolvedByName: Record<string, string>): string {
  const packages: Record<string, unknown> = {
    '': { dependencies: Object.fromEntries(Object.keys(resolvedByName).map((n) => [n, '1.0.0'])) },
  };
  for (const [name, resolved] of Object.entries(resolvedByName)) {
    packages[`node_modules/${name}`] = { version: '1.0.0', resolved, integrity };
  }
  return JSON.stringify({ name: 'creds', version: '1.0.0', lockfileVersion: 3, packages });
}

// Base: "m" and "t" on the public registry. Head: both move to credential-bearing URLs and
// every other package is new, so both source-change and new-dependency annotations list them.
const baseLock = lockfile({
  m: 'https://registry.npmjs.org/m/-/m-1.0.0.tgz',
  t: 'https://registry.npmjs.org/t/-/t-1.0.0.tgz',
});
const headLock = lockfile({
  m: 'https://QUSRM:XSEC9/YSEC9@npm.example.com/m/-/m-1.0.0.tgz',
  ...CREDENTIAL_RESOLVED,
  ...ORDINARY_RESOLVED,
});

async function readAllFiles(dir: string): Promise<string> {
  let text = '';
  for (const entry of await fs.readdir(dir, { withFileTypes: true, recursive: true })) {
    if (entry.isFile()) {
      text += `\n--- ${entry.name}\n${await fs.readFile(path.join(entry.parentPath, entry.name), 'utf8')}`;
    }
  }
  return text;
}

describe('credentials never reach any output (review B3)', () => {
  it('the test lockfile really contains every credential form', () => {
    expect(headLock).toMatch(/XSEC1\/YSEC1@/);
    expect(headLock).toMatch(/https:\/QUSRD/);
  });

  it('Action: annotations, job summary, step outputs and JSON, Markdown and SARIF reports', async () => {
    const repo = await fs.mkdtemp(path.join(os.tmpdir(), 'orvian-creds-repo-'));
    const runnerTemp = await fs.mkdtemp(path.join(os.tmpdir(), 'orvian-creds-tmp-'));
    try {
      const git = (...args: string[]) =>
        execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
          cwd: repo,
          stdio: 'ignore',
        });
      git('init', '-q', '-b', 'main');
      await fs.writeFile(path.join(repo, 'package-lock.json'), baseLock);
      git('add', '-A');
      git('commit', '-q', '-m', 'base');
      git('checkout', '-q', '-b', 'pr');
      await fs.writeFile(path.join(repo, 'package-lock.json'), headLock);
      const summary = path.join(runnerTemp, 'step-summary.md');
      const outputs = path.join(runnerTemp, 'github-output.txt');

      for (const failOnSourceChange of ['true', 'false']) {
        const logs: string[] = [];
        const code = await runGitHubAction({
          cwd: repo,
          log: (m) => logs.push(m),
          env: {
            RUNNER_TEMP: runnerTemp,
            GITHUB_WORKSPACE: repo,
            GITHUB_EVENT_NAME: 'pull_request',
            GITHUB_BASE_REF: 'main',
            GITHUB_STEP_SUMMARY: summary,
            GITHUB_OUTPUT: outputs,
            INPUT_LOCKFILE: 'package-lock.json',
            'INPUT_LOCAL-ONLY': 'true',
            'INPUT_ALLOW-UNCHECKED-SOURCES': 'true',
            'INPUT_GENERATE-SARIF': 'true',
            'INPUT_FAIL-ON-SOURCE-CHANGE': failOnSourceChange,
          },
        });
        const log = logs.join('\n');
        // The run must actually list the changed sources, as an error or as a warning.
        expect(log).toMatch(/::(error|warning)::Changed or newly added dependencies.*\bm \(/);
        expect(log).toMatch(/\ba \(new: npm\.example\.com\)/);
        expect(log).toMatch(/@corp\/u \(new: npm\.example\.com:8443\)/);
        expect(code).toBe(failOnSourceChange === 'true' ? 1 : 0);
        expect(log, 'annotations').not.toMatch(SECRET_RE);
      }

      const written = await readAllFiles(runnerTemp);
      expect(written).toMatch(/orvian-report\.json/);
      expect(written).toMatch(/orvian-report\.sarif\.json/);
      expect(written).toMatch(/step-summary\.md/);
      // The ambiguous value is shown only as [redacted], with nothing derived from it.
      expect(written).toMatch(/\[redacted\]/);
      expect(written).not.toMatch(/redacted:/);
      expect(written, 'reports, job summary and step outputs').not.toMatch(SECRET_RE);
    } finally {
      await fs.rm(repo, { recursive: true, force: true });
      await fs.rm(runnerTemp, { recursive: true, force: true });
    }
  });

  it('CLI: scan in every format, snapshot, and compare in every format', async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'orvian-creds-cli-'));
    try {
      await fs.writeFile(path.join(dir, 'base.json'), baseLock);
      await fs.writeFile(path.join(dir, 'head.json'), headLock);
      let printed = '';
      const io = {
        stdout: (t: string) => (printed += t),
        stderr: (t: string) => (printed += t),
        cwd: dir,
      };
      const common = ['--local-only', '--allow-unchecked-sources'];
      const run = async (args: string[]) => {
        const code = await runCli([...args, ...common], io);
        expect(code, args.join(' ')).toBeLessThan(2);
      };

      for (const format of ['table', 'json', 'markdown', 'sarif']) {
        await run(['scan', '--lockfile', 'head.json', '--format', format]);
      }
      await run(['snapshot', '--lockfile', 'base.json', '--output', 'base.snap.json']);
      await run(['snapshot', '--lockfile', 'head.json', '--output', 'head.snap.json']);
      for (const format of ['table', 'json', 'markdown']) {
        await run(['compare', 'base.snap.json', '--lockfile', 'head.json', '--format', format]);
        await run(['compare', 'base.snap.json', 'head.snap.json', '--format', format]);
      }

      // A snapshot written before this fix can still hold a credential: it must not be echoed.
      // The credential goes into every stored field that holds a resolved value: the
      // per-name records, the per-path entries (which compare reads first) and the URL of an
      // unrecognized-tarball finding.
      const legacy = JSON.parse(await fs.readFile(path.join(dir, 'head.snap.json'), 'utf8'));
      for (const dep of legacy.snapshot.dependencies) {
        dep.resolvedUrl = CREDENTIAL_RESOLVED[dep.name] ?? dep.resolvedUrl;
      }
      expect(legacy.snapshot.lockfileEntries.length).toBeGreaterThan(0);
      for (const entry of legacy.snapshot.lockfileEntries) {
        entry.resolvedUrl = CREDENTIAL_RESOLVED[entry.name] ?? entry.resolvedUrl;
      }
      legacy.snapshot.lockfileIssues = [
        ...(legacy.snapshot.lockfileIssues ?? []),
        {
          kind: 'unrecognized_registry_tarball',
          path: 'node_modules/r',
          packageKey: 'r@1.0.0',
          claimed: 'r@1.0.0',
          actual: CREDENTIAL_RESOLVED.r,
          message: 'node_modules/r: resolved URL is on a public registry but is not a recognisable tarball path.',
        },
      ];
      expect(JSON.stringify(legacy)).toMatch(SECRET_RE);
      await fs.writeFile(path.join(dir, 'legacy.snap.json'), JSON.stringify(legacy));
      for (const format of ['table', 'json', 'markdown']) {
        // As the baseline, and as the current side, whose records, entries and findings the
        // JSON report prints in full.
        await run(['compare', 'legacy.snap.json', '--lockfile', 'head.json', '--format', format]);
        await run(['compare', 'base.snap.json', 'legacy.snap.json', '--format', format]);
      }

      expect(printed).toMatch(/source_changed|Source/i);
      expect(printed, 'stdout and stderr').not.toMatch(SECRET_RE);
      const snapshots = [
        await fs.readFile(path.join(dir, 'base.snap.json'), 'utf8'),
        await fs.readFile(path.join(dir, 'head.snap.json'), 'utf8'),
      ].join('\n');
      expect(snapshots).toMatch(/"resolvedUrl": "https:\/\/npm\.example\.com\/a\/-\/a-1\.0\.0\.tgz"/);
      expect(snapshots).toMatch(/"resolvedUrl": "https:\/\/\[redacted\]"/);
      expect(snapshots).not.toMatch(/redacted:/);
      for (const url of Object.values(ORDINARY_RESOLVED)) {
        expect(snapshots).toContain(`"resolvedUrl": "${url}"`);
      }
      expect(snapshots, 'snapshot resolvedUrl').not.toMatch(SECRET_RE);
    } finally {
      await fs.rm(dir, { recursive: true, force: true });
    }
  });
});

describe('nothing derived from an unstripped value reaches any output (review follow-up C)', () => {
  // A low-entropy password: a short hash or fingerprint of it would be easy to brute-force.
  const ambiguous = (password: string) => `https://u:${password}/@registry.example.com/t/-/t-1.0.0.tgz`;
  const lockWith = (password: string) =>
    lockfile({ t: ambiguous(password), '@corp/u': ORDINARY_RESOLVED['@corp/u']! });

  /** Every output of the Action and the CLI for a lockfile whose only secret is `password`. */
  async function outputsFor(basePassword: string, headPassword: string) {
    const repo = await fs.mkdtemp(path.join(os.tmpdir(), 'orvian-c-repo-'));
    const runnerTemp = await fs.mkdtemp(path.join(os.tmpdir(), 'orvian-c-tmp-'));
    try {
      const git = (...args: string[]) =>
        execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], { cwd: repo, stdio: 'ignore' });
      git('init', '-q', '-b', 'main');
      await fs.writeFile(path.join(repo, 'package-lock.json'), lockWith(basePassword));
      git('add', '-A');
      git('commit', '-q', '-m', 'base');
      git('checkout', '-q', '-b', 'pr');
      await fs.writeFile(path.join(repo, 'package-lock.json'), lockWith(headPassword));
      const logs: string[] = [];
      const actionCode = await runGitHubAction({
        cwd: repo,
        log: (m) => logs.push(m),
        env: {
          RUNNER_TEMP: runnerTemp,
          GITHUB_WORKSPACE: repo,
          GITHUB_EVENT_NAME: 'pull_request',
          GITHUB_BASE_REF: 'main',
          GITHUB_STEP_SUMMARY: path.join(runnerTemp, 'step-summary.md'),
          GITHUB_OUTPUT: path.join(runnerTemp, 'github-output.txt'),
          INPUT_LOCKFILE: 'package-lock.json',
          'INPUT_LOCAL-ONLY': 'true',
          'INPUT_ALLOW-UNCHECKED-SOURCES': 'true',
          'INPUT_ALLOWED-SOURCES': 'registry.npmjs.org,npm.example.com:8443',
          'INPUT_GENERATE-SARIF': 'true',
        },
      });

      // The CLI reads its input lockfiles from the repository folder and writes into the
      // runner folder, so every file read back below is an output.
      await fs.writeFile(path.join(repo, 'base.json'), lockWith(basePassword));
      await fs.writeFile(path.join(repo, 'head.json'), lockWith(headPassword));
      let printed = '';
      const io = { stdout: (t: string) => (printed += t), stderr: (t: string) => (printed += t), cwd: repo };
      const cli = (args: string[]) => runCli([...args, '--local-only', '--allow-unchecked-sources'], io);
      for (const format of ['table', 'json', 'markdown', 'sarif']) {
        await cli(['scan', '--lockfile', 'head.json', '--format', format]);
      }
      await cli(['snapshot', '--lockfile', 'base.json', '--output', path.join(runnerTemp, 'base.snap.json')]);
      await cli(['snapshot', '--lockfile', 'head.json', '--output', path.join(runnerTemp, 'head.snap.json')]);
      for (const format of ['table', 'json', 'markdown']) {
        await cli(['compare', path.join(runnerTemp, 'base.snap.json'), '--lockfile', 'head.json', '--format', format]);
      }
      const text = [logs.join('\n'), printed, await readAllFiles(runnerTemp)]
        .join('\n')
        .replaceAll(repo, '<repo>')
        .replaceAll(runnerTemp, '<tmp>')
        .replace(/\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z/g, '<time>')
        .replace(/"(?:durationMs|elapsedMs)": \d+/g, '"<duration>"')
        .replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/g, '<uuid>');
      return { actionCode, logs: logs.join('\n'), text };
    } finally {
      await fs.rm(repo, { recursive: true, force: true });
      await fs.rm(runnerTemp, { recursive: true, force: true });
    }
  }

  it('a known low-entropy password appears nowhere, and outputs do not depend on it', async () => {
    const one = await outputsFor('hunter1', 'hunter2');
    const two = await outputsFor('hunter3', 'hunter4');
    // The run sees the change (raw values compared in memory) and shows only [redacted].
    expect(one.logs).toMatch(/::error::Changed or newly added dependencies.*\bt \(\[redacted\] -> \[redacted\]\)/);
    expect(one.actionCode).toBe(1);
    expect(one.text).toMatch(/"resolvedUrl": "https:\/\/\[redacted\]"/);
    expect(one.text).toMatch(/--- head\.snap\.json/);
    expect(one.text).toContain('npm.example.com:8443');
    for (const { text } of [one, two]) {
      expect(text).not.toMatch(/hunter/i);
      expect(text).not.toMatch(/redacted:/);
    }
    // Anything derived from the password would make the outputs differ.
    expect(one.text).toBe(two.text);
  });

  it('the Action reports nothing when the redacted value is unchanged', async () => {
    const same = await outputsFor('hunter2', 'hunter2');
    expect(same.logs).not.toMatch(/Changed or newly added|source or integrity change/);
    expect(same.actionCode).toBe(0);
  });
});
