import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { runCli, type CliIo } from '../src/orvian';
import { AGENT_INSTRUCTIONS, BLOCK_END, BLOCK_START } from '../src/initAgents';
import { RELEASED_ACTION_PIN, hookCommand, hookHandler, workflowYaml } from '../src/initProject';
import { BRAND } from '@orvianlabs/core/brand';

const LOCKFILE = JSON.stringify({ name: 'demo', lockfileVersion: 3, requires: true, packages: { '': { name: 'demo' } } }, null, 2);
const WORKFLOW = '.github/workflows/orvian.yml';
const SETTINGS = '.claude/settings.json';
const AGENT_FILES = ['CLAUDE.md', 'AGENTS.md', '.agents/rules/orvian.md'];

let dir: string;
beforeEach(async () => {
  dir = await fs.mkdtemp(path.join(os.tmpdir(), 'orvian-init-'));
  await fs.mkdir(path.join(dir, '.git'));
  await fs.writeFile(path.join(dir, 'package-lock.json'), LOCKFILE);
});
afterEach(async () => {
  await fs.rm(dir, { recursive: true, force: true });
});

async function run(args: string[], opts: { cwd?: string; confirm?: CliIo['confirm'] } = {}) {
  let out = '';
  let err = '';
  const code = await runCli(['init', ...args], {
    stdout: (t) => (out += t),
    stderr: (t) => (err += t),
    cwd: opts.cwd ?? dir,
    confirm: opts.confirm,
  });
  return { code, out, err };
}
const p = (rel: string) => path.join(dir, rel);
const read = (rel: string) => fs.readFile(p(rel), 'utf8');
const write = async (rel: string, text: string) => {
  await fs.mkdir(path.dirname(p(rel)), { recursive: true });
  await fs.writeFile(p(rel), text);
};
async function snapshotTree(): Promise<Record<string, string>> {
  const out: Record<string, string> = {};
  async function walk(rel: string) {
    for (const entry of await fs.readdir(p(rel), { withFileTypes: true })) {
      const child = rel ? `${rel}/${entry.name}` : entry.name;
      if (entry.isDirectory()) await walk(child);
      else if (entry.isFile()) out[child] = await read(child);
    }
  }
  await walk('');
  return out;
}

describe('orvian init', () => {
  it('sets up workflow and agent files in one confirmation, then changes nothing on a second run', async () => {
    const questions: string[] = [];
    const first = await run([], { confirm: async (q) => (questions.push(q), true) });
    expect(first.code).toBe(0);
    expect(questions).toEqual(['\nWrite these 4 changes? [y/N] ']);
    expect(first.out).toMatch(/^Found: package-lock.json, git repository\nNot found: \.github\//);
    expect(first.out).not.toContain('Claude Code hook');
    expect(await read(WORKFLOW)).toBe(workflowYaml(RELEASED_ACTION_PIN, 'package-lock.json'));
    for (const f of AGENT_FILES) expect(await read(f)).toContain(AGENT_INSTRUCTIONS);
    await expect(read(SETTINGS)).rejects.toThrow();

    const before = await snapshotTree();
    const second = await run(['--yes']);
    expect(second.code).toBe(0);
    expect(second.out).toContain('Nothing to change. Nothing written.');
    expect(await snapshotTree()).toEqual(before);
  });

  it('writes a workflow pinned to a full release SHA with read-only permissions', async () => {
    await run(['github', '--yes']);
    const yml = await read(WORKFLOW);
    expect(yml).toContain(`uses: orvianhq/orvian@${RELEASED_ACTION_PIN.sha} # ${RELEASED_ACTION_PIN.tag}`);
    expect(RELEASED_ACTION_PIN.sha).toMatch(/^[0-9a-f]{40}$/);
    expect(yml).toMatch(/\npermissions:\n  contents: read\n\n/);
    expect(yml).not.toMatch(/: write/);
    expect(yml).toContain('fetch-depth: 0');
    expect(yml).toContain('persist-credentials: false');
    // Every action is pinned to a commit, none to a tag or branch.
    for (const uses of yml.match(/uses: \S+/g) ?? []) expect(uses).toMatch(/@[0-9a-f]{40}$/);
  });

  it('--dry-run shows the changes and writes nothing', async () => {
    const before = await snapshotTree();
    const { code, out } = await run(['--dry-run', '--yes']);
    expect(code).toBe(0);
    expect(out).toContain(`+ ${WORKFLOW} (GitHub Action): new file`);
    expect(out).toContain('Dry run: 4 changes shown, nothing written.');
    expect(await snapshotTree()).toEqual(before);
  });

  it('writes nothing when the user declines, and needs --yes without a terminal', async () => {
    expect((await run([], { confirm: async () => false })).out).toContain('Nothing written.');
    const noTty = await run([]);
    expect(noTty.code).toBe(2);
    expect(noTty.err).toMatch(/--yes/);
    await expect(read(WORKFLOW)).rejects.toThrow();
    await expect(read('CLAUDE.md')).rejects.toThrow();
  });

  it('needs a supported lockfile (package-lock.json, pnpm-lock.yaml, or yarn.lock)', async () => {
    await fs.rm(p('package-lock.json'));
    for (const args of [[], ['github']]) {
      const { code, err } = await run([...args, '--yes']);
      expect(code).toBe(2);
      expect(err).toMatch(/No supported lockfile/);
    }
    await expect(read(WORKFLOW)).rejects.toThrow();
  });

  it.each([
    ['pnpm-lock.yaml', "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies: {}\npackages: {}\nsnapshots: {}\n"],
    ['yarn.lock', '# yarn lockfile v1\n'],
  ])('auto-detects %s in orvian init and sets workflow lockfile and paths triggers', async (lockfileName, content) => {
    await fs.rm(p('package-lock.json'));
    await write(lockfileName, content);
    const { code, out } = await run(['github', '--yes']);
    expect(code).toBe(0);
    expect(out).toContain(WORKFLOW);
    const yml = await read(WORKFLOW);
    expect(yml).toContain(`lockfile: ${lockfileName}`);
    expect(yml).toContain("**/package-lock.json");
    expect(yml).toContain("**/pnpm-lock.yaml");
    expect(yml).toContain("**/yarn.lock");
  });

  it('only updates agent files that already exist', async () => {
    await write('AGENTS.md', '# Codex rules\n');
    await run(['--yes']);
    expect(await read('AGENTS.md')).toMatch(/^# Codex rules\n\n<!-- orvian/);
    await expect(read('CLAUDE.md')).rejects.toThrow();
    await expect(read('.agents/rules/orvian.md')).rejects.toThrow();
  });

  it('puts the workflow at the repository root for a lockfile in a subfolder', async () => {
    const app = p('apps/web');
    await fs.mkdir(app, { recursive: true });
    await fs.rename(p('package-lock.json'), path.join(app, 'package-lock.json'));
    const { code, out } = await run(['github', '--yes'], { cwd: app });
    expect(code).toBe(0);
    expect(out).toContain('../../.github/workflows/orvian.yml');
    expect(await read(WORKFLOW)).toContain('lockfile: apps/web/package-lock.json');
  });

  it('omits workflow lockfile input in a multi-lockfile monorepo so the Action auto-discovers PR changes', async () => {
    await fs.rm(p('package-lock.json'));
    await write('apps/web/package-lock.json', LOCKFILE);
    await write(
      'packages/api/pnpm-lock.yaml',
      "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies: {}\npackages: {}\nsnapshots: {}\n",
    );
    const { code, out } = await run(['--dry-run', '--yes']);
    expect(code).toBe(0);
    expect(out).toContain('2 lockfiles (apps/web/package-lock.json, packages/api/pnpm-lock.yaml)');
    const writeRes = await run(['github', '--yes']);
    expect(writeRes.code).toBe(0);
    const yml = await read(WORKFLOW);
    expect(yml).not.toContain('lockfile:');
    expect(yml).toContain('**/package-lock.json');
    expect(yml).toContain('**/pnpm-lock.yaml');
    expect(yml).toContain('**/yarn.lock');
    expect(yml).toBe(workflowYaml(RELEASED_ACTION_PIN));
  });

  describe('existing workflows', () => {
    it('leaves a hand-edited orvian.yml alone and says how to update the pin', async () => {
      const mine = workflowYaml(RELEASED_ACTION_PIN, 'package-lock.json').replace('fail-on-new: high', 'fail-on-new: critical');
      await write(WORKFLOW, mine);
      const { code, out } = await run(['github', '--yes']);
      expect(code).toBe(0);
      expect(out).toMatch(/exists and was changed by hand; not changed/);
      expect(out).toContain('Nothing to change. Nothing written.');
      expect(await read(WORKFLOW)).toBe(mine);
    });

    it('moves only the pin of an orvian.yml written for an older release', async () => {
      const old = workflowYaml({ sha: 'a'.repeat(40), tag: 'v0.1.0' }, 'package-lock.json');
      await write(WORKFLOW, old);
      const { code, out } = await run(['github', '--yes']);
      expect(code).toBe(0);
      expect(out).toContain(`- orvianhq/orvian@${'a'.repeat(40)} # v0.1.0`);
      expect(await read(WORKFLOW)).toBe(workflowYaml(RELEASED_ACTION_PIN, 'package-lock.json'));
    });

    it('does not add a second check when another workflow already runs the Action', async () => {
      const ci = 'jobs:\n  x:\n    steps:\n      - uses: orvianhq/orvian@0123456789abcdef0123456789abcdef01234567\n';
      await write('.github/workflows/ci.yml', ci);
      const { code, out } = await run(['github', '--yes']);
      expect(code).toBe(0);
      expect(out).toContain('.github/workflows/ci.yml already uses orvianhq/orvian');
      await expect(read(WORKFLOW)).rejects.toThrow();
      expect(await read('.github/workflows/ci.yml')).toBe(ci);
    });

    it('refuses to write through a symbolically linked .github folder', async () => {
      const outside = await fs.mkdtemp(path.join(os.tmpdir(), 'orvian-outside-'));
      try {
        await fs.symlink(outside, p('.github'));
        const { code, err } = await run(['--yes']);
        expect(code).toBe(2);
        expect(err).toMatch(/\.github is a symbolic link/);
        expect(await fs.readdir(outside)).toEqual([]);
        await expect(read('CLAUDE.md')).rejects.toThrow();
      } finally {
        await fs.rm(outside, { recursive: true, force: true });
      }
    });
  });

  describe('Claude Code hook', () => {
    it('is never added by --yes alone, even in a Claude Code project', async () => {
      await write('CLAUDE.md', '# Mine\n');
      await write('.claude/settings.local.json', '{}\n');
      for (const args of [['--yes'], []]) {
        const { code, out } = await run(args, { confirm: async () => true });
        expect(code).toBe(0);
        expect(out).toContain('Claude Code hook: not added');
        expect(out).toContain('--hook');
        expect(out).not.toContain(SETTINGS);
      }
      await expect(read(SETTINGS)).rejects.toThrow();
    });

    it('is added with --hook, and is idempotent', async () => {
      const { code } = await run(['--yes', '--hook']);
      expect(code).toBe(0);
      const settings = JSON.parse(await read(SETTINGS));
      expect(settings).toEqual({ hooks: { Stop: [{ hooks: [hookHandler(BRAND.version)] }] } });
      const before = await snapshotTree();
      expect((await run(['--yes', '--hook'])).out).toContain('Nothing to change.');
      // Without --hook a later run leaves the existing hook as it is.
      expect((await run(['--yes'])).out).toContain('Nothing to change.');
      expect(await snapshotTree()).toEqual(before);
    });

    it.each([
      ['2 spaces', 2],
      ['4 spaces', 4],
      ['tabs', '\t'],
    ])('adds to existing settings (%s) without changing anything else', async (_label, indent) => {
      const mine = {
        permissions: { allow: ['Bash(npm test)'] },
        hooks: {
          PostToolUse: [{ matcher: 'Edit|Write', hooks: [{ type: 'command', command: 'npx prettier --write .' }] }],
          Stop: [{ hooks: [{ type: 'command', command: 'echo done' }] }],
        },
      };
      await write(SETTINGS, `${JSON.stringify(mine, null, indent as number)}\n`);
      expect((await run(['--yes', '--hook'])).code).toBe(0);
      const text = await read(SETTINGS);
      const expected = structuredClone(mine) as typeof mine & { hooks: { Stop: unknown[] } };
      expected.hooks.Stop.push({ hooks: [hookHandler(BRAND.version)] });
      expect(text).toBe(`${JSON.stringify(expected, null, indent as number)}\n`);
      await run(['--yes', '--hook']);
      expect(await read(SETTINGS)).toBe(text);
    });

    it('replaces an older Orvian hook in place', async () => {
      const old = { ...hookHandler('0.1.1'), command: hookCommand('0.0.9') };
      await write(SETTINGS, `${JSON.stringify({ hooks: { Stop: [{ hooks: [{ type: 'command', command: 'echo a' }, old] }] } }, null, 2)}\n`);
      const { out } = await run(['--yes', '--hook']);
      expect(out).toContain("replace Orvian's hook");
      expect(JSON.parse(await read(SETTINGS))).toEqual({
        hooks: { Stop: [{ hooks: [{ type: 'command', command: 'echo a' }, hookHandler(BRAND.version)] }] },
      });
    });

    it.each([
      ['not valid JSON', '{ "hooks": { // comment\n} }\n'],
      ['formatted by hand', '{"permissions": {"allow": []},\n  "hooks": {}}\n'],
      ['an unexpected Stop value', '{\n  "hooks": {\n    "Stop": {}\n  }\n}\n'],
    ])('leaves settings that are %s alone and prints the hook to add by hand', async (_label, text) => {
      await write(SETTINGS, text);
      const { code, out } = await run(['--yes', '--hook']);
      expect(code).toBe(0);
      expect(out).toMatch(/\.claude\/settings\.json \(Claude Code hook\): .*not changed\. Add this to "hooks"\."Stop"/);
      expect(await read(SETTINGS)).toBe(text);
    });

    it('refuses a symbolically linked settings file', async () => {
      const outside = path.join(dir, 'outside.json');
      await fs.writeFile(outside, '{}\n');
      await fs.mkdir(p('.claude'));
      await fs.symlink(outside, p(SETTINGS));
      const { code, err } = await run(['--yes', '--hook']);
      expect(code).toBe(2);
      expect(err).toMatch(/symbolic link/);
      expect(await fs.readFile(outside, 'utf8')).toBe('{}\n');
      await expect(read(WORKFLOW)).rejects.toThrow();
    });
  });

  it.each([
    [['github', '--agent', 'claude'], /Unknown option --agent for "orvian init github"/],
    [['agents', '--hook'], /Unknown option --hook for "orvian init agents"/],
    [['github', '--hook'], /Unknown option --hook for "orvian init github"/],
    [['--dry-run=no'], /--dry-run takes no value/],
    [['--hook=yes'], /--hook takes no value/],
  ])('rejects bad usage %j', async (args, message) => {
    const { code, err } = await run(args);
    expect(code).toBe(2);
    expect(err).toMatch(message);
  });
});

// Runs the hook's shell command the way Claude Code does (stdin = event JSON), with a
// fake `npx` on PATH so no package is downloaded.
describe('Claude Code hook command', () => {
  const hasGit = spawnSync('git', ['--version']).status === 0;

  async function setupRepo(npxExit: number) {
    const bin = path.join(dir, 'fakebin');
    await fs.mkdir(bin);
    await fs.writeFile(
      path.join(bin, 'npx'),
      `#!/bin/sh\necho "npx $*" > "${path.join(bin, 'called')}"\necho "scan output"\nexit ${npxExit}\n`,
      { mode: 0o755 },
    );
    await fs.rm(p('.git'), { recursive: true });
    const git = (...args: string[]) => execFileSync('git', args, { cwd: dir, stdio: 'ignore' });
    git('init', '-q');
    git('-c', 'user.email=t@example.com', '-c', 'user.name=t', 'add', 'package-lock.json');
    git('-c', 'user.email=t@example.com', '-c', 'user.name=t', '-c', 'commit.gpgsign=false', 'commit', '-qm', 'lockfile');
    return bin;
  }

  function runHook(bin: string, stdin: string) {
    const r = spawnSync('sh', ['-c', hookCommand('9.9.9')], {
      input: stdin,
      env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, CLAUDE_PROJECT_DIR: dir },
      encoding: 'utf8',
    });
    return { status: r.status, stderr: r.stderr };
  }
  const called = (bin: string) => fs.readFile(path.join(bin, 'called'), 'utf8').catch(() => null);

  it.skipIf(!hasGit)('does nothing while package-lock.json is unchanged', async () => {
    const bin = await setupRepo(1);
    expect(runHook(bin, '{"hook_event_name":"Stop","stop_hook_active":false}').status).toBe(0);
    expect(await called(bin)).toBeNull();
  });

  it.skipIf(!hasGit)('scans a changed lockfile and exits 2 with the output on stderr when the scan fails', async () => {
    const bin = await setupRepo(1);
    await fs.writeFile(p('package-lock.json'), `${LOCKFILE}\n`);
    const r = runHook(bin, '{"hook_event_name":"Stop","stop_hook_active":false}');
    expect(r.status).toBe(2);
    expect(r.stderr).toContain('scan output');
    expect(await called(bin)).toBe('npx --yes @orvianlabs/cli@9.9.9 scan --fail-on high\n');
  });

  it.skipIf(!hasGit)('lets Claude stop when the scan passes', async () => {
    const bin = await setupRepo(0);
    await fs.writeFile(p('package-lock.json'), `${LOCKFILE}\n`);
    expect(runHook(bin, '{"stop_hook_active": false}').status).toBe(0);
    expect(await called(bin)).not.toBeNull();
  });

  it.skipIf(!hasGit)('lets Claude stop without scanning when it is already continuing because of a stop hook', async () => {
    const bin = await setupRepo(1);
    await fs.writeFile(p('package-lock.json'), `${LOCKFILE}\n`);
    expect(runHook(bin, '{"hook_event_name":"Stop","stop_hook_active": true}').status).toBe(0);
    expect(await called(bin)).toBeNull();
  });

  it.skipIf(!hasGit)('triggers on nested monorepo lockfile edits too', async () => {
    const bin = await setupRepo(1);
    await write('apps/web/pnpm-lock.yaml', "lockfileVersion: '9.0'\n");
    const r = runHook(bin, '{"hook_event_name":"Stop","stop_hook_active":false}');
    expect(r.status).toBe(2);
    expect(await called(bin)).toBe('npx --yes @orvianlabs/cli@9.9.9 scan --fail-on high\n');
  });
});

// An existing project that already uses Claude Code and GitHub Actions, committed to git, so
// the result can be checked as `git diff` against what the user had.
describe('orvian init --yes on an existing Claude Code project', () => {
  const hasGit = spawnSync('git', ['--version']).status === 0;
  const fixture = path.join(__dirname, 'fixtures/existing-claude-project');
  const FILES = ['package.json', 'package-lock.json', 'CLAUDE.md', '.claude/settings.json', '.github/workflows/ci.yml'];

  async function setup() {
    await fs.rm(p('.git'), { recursive: true });
    for (const f of FILES) await write(f, await fs.readFile(path.join(fixture, f), 'utf8'));
    const git = (...args: string[]) => execFileSync('git', args, { cwd: dir, encoding: 'utf8' });
    git('init', '-q');
    git('add', '-A');
    git('-c', 'user.email=t@example.com', '-c', 'user.name=t', '-c', 'commit.gpgsign=false', 'commit', '-qm', 'existing project');
    return git;
  }
  const original = (f: string) => fs.readFile(path.join(fixture, f), 'utf8');

  it.skipIf(!hasGit)('adds the workflow and the CLAUDE.md section, touches nothing else, and is idempotent', async () => {
    const git = await setup();
    const first = await run(['--yes']);
    expect(first.code).toBe(0);
    expect(first.out).toContain('Found: package-lock.json, git repository, .github/, CLAUDE.md');
    expect(first.out).toContain('Claude Code hook: not added');

    // Exactly two changes: CLAUDE.md gains Orvian's section, and a new workflow.
    expect(git('status', '--porcelain', '--untracked-files=all').split('\n').filter(Boolean).sort()).toEqual([
      ' M CLAUDE.md',
      '?? .github/workflows/orvian.yml',
    ]);
    // CLAUDE.md: only added lines, after the user's text, which is unchanged.
    const claudeDiff = git('diff', '--unified=0', '--', 'CLAUDE.md');
    expect(claudeDiff.split('\n').filter((l) => l.startsWith('-') && !l.startsWith('---'))).toEqual([]);
    expect(await read('CLAUDE.md')).toBe(`${await original('CLAUDE.md')}\n${BLOCK_START}\n${AGENT_INSTRUCTIONS}${BLOCK_END}\n`);
    // The existing workflow and Claude Code settings are byte for byte as they were.
    expect(await read('.github/workflows/ci.yml')).toBe(await original('.github/workflows/ci.yml'));
    expect(await read('.claude/settings.json')).toBe(await original('.claude/settings.json'));
    await expect(read('AGENTS.md')).rejects.toThrow();

    const afterFirst = await snapshotTree();
    const second = await run(['--yes']);
    expect(second.code).toBe(0);
    expect(second.out).toContain('Nothing to change. Nothing written.');
    expect(await snapshotTree()).toEqual(afterFirst);
  });

  it.skipIf(!hasGit)('with --hook, appends one Stop hook and keeps permissions and the other hooks', async () => {
    const git = await setup();
    expect((await run(['--yes', '--hook'])).code).toBe(0);
    const settings = JSON.parse(await read('.claude/settings.json'));
    const before = JSON.parse(await original('.claude/settings.json'));
    expect(settings.permissions).toEqual(before.permissions);
    expect(settings.hooks.PostToolUse).toEqual(before.hooks.PostToolUse);
    expect(settings.hooks.Stop).toEqual([...before.hooks.Stop, { hooks: [hookHandler(BRAND.version)] }]);
    // git sees only added lines.
    const removed = git('diff', '--unified=0', '--', '.claude/settings.json')
      .split('\n')
      .filter((l) => l.startsWith('-') && !l.startsWith('---'));
    expect(removed).toEqual([]);

    const afterFirst = await snapshotTree();
    expect((await run(['--yes', '--hook'])).out).toContain('Nothing to change. Nothing written.');
    expect((await run(['--yes'])).out).toContain('Nothing to change. Nothing written.');
    expect(await snapshotTree()).toEqual(afterFirst);
  });
});

it('rejects paths that cannot be passed literally to the pinned Action', async () => {
  await fs.unlink(p('package-lock.json'));
  await write('app # note/package-lock.json', LOCKFILE);
  const result = await run(['github', '--yes']);
  expect(result.code).toBe(2);
  await expect(read(WORKFLOW)).rejects.toMatchObject({ code: 'ENOENT' });
});
