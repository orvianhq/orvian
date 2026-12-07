import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { runCli, type CliIo } from '../src/orvian';
import { AGENT_INSTRUCTIONS, BLOCK_END, BLOCK_START } from '../src/initAgents';

let dir: string;
beforeEach(async () => {
  dir = await fs.mkdtemp(path.join(os.tmpdir(), 'orvian-init-agents-'));
});
afterEach(async () => {
  await fs.rm(dir, { recursive: true, force: true });
});

async function run(args: string[], confirm?: CliIo['confirm']) {
  let out = '';
  let err = '';
  const code = await runCli(['init', 'agents', ...args], {
    stdout: (t) => (out += t),
    stderr: (t) => (err += t),
    cwd: dir,
    confirm,
  });
  return { code, out, err };
}
const read = (rel: string) => fs.readFile(path.join(dir, rel), 'utf8');

describe('orvian init agents', () => {
  it.each([
    ['claude', 'CLAUDE.md'],
    ['codex', 'AGENTS.md'],
    ['antigravity', '.agents/rules/orvian.md'],
  ])('creates the %s file (%s) with the instructions', async (agent, file) => {
    const { code } = await run(['--agent', agent, '--yes']);
    expect(code).toBe(0);
    const text = await read(file);
    expect(text).toContain(BLOCK_START);
    expect(text).toContain(AGENT_INSTRUCTIONS);
    expect(text).toContain(BLOCK_END);
    expect(text).toContain('npx @orvianlabs/cli scan');
    expect(text).toMatch(/never add `--assume-public-unresolved` or `--allow-unchecked-sources`/);
    // Only the requested agent's file is written.
    const others = ['CLAUDE.md', 'AGENTS.md', '.agents/rules/orvian.md'].filter((f) => f !== file);
    for (const other of others) await expect(read(other)).rejects.toThrow();
  });

  it('starts the Antigravity rule with always_on frontmatter, which Antigravity needs to load it', async () => {
    await run(['--agent', 'antigravity', '--yes']);
    expect(await read('.agents/rules/orvian.md')).toMatch(/^---\ntrigger: always_on\ndescription: "[^"]+"\n---\n\n<!-- orvian/);
  });

  it('writes all three files by default and is idempotent', async () => {
    expect((await run(['--yes'])).code).toBe(0);
    const first = await Promise.all(['CLAUDE.md', 'AGENTS.md', '.agents/rules/orvian.md'].map(read));
    const again = await run(['--yes']);
    expect(again.code).toBe(0);
    expect(again.out).toMatch(/Nothing to change\. Nothing written/);
    const second = await Promise.all(['CLAUDE.md', 'AGENTS.md', '.agents/rules/orvian.md'].map(read));
    expect(second).toEqual(first);
  });

  it('appends to an existing file without touching its content, once', async () => {
    const mine = '# My project\n\nUse pnpm? No, npm.\n';
    await fs.writeFile(path.join(dir, 'AGENTS.md'), mine);
    await run(['--agent', 'codex', '--yes']);
    const once = await read('AGENTS.md');
    expect(once.startsWith(`${mine}\n${BLOCK_START}\n`)).toBe(true);
    await run(['--agent', 'codex', '--yes']);
    expect(await read('AGENTS.md')).toBe(once);
  });

  it('replaces only an outdated Orvian section and keeps text before and after it', async () => {
    const before = '# Top\n\n';
    const after = '\n## Other rules\nKeep me.\n';
    await fs.writeFile(path.join(dir, 'CLAUDE.md'), `${before}${BLOCK_START}\nold advice\n${BLOCK_END}\n${after}`);
    const { code, out } = await run(['--agent', 'claude', '--yes']);
    expect(code).toBe(0);
    expect(out).toContain('- old advice');
    expect(out).toContain('+ ## Dependency checks (Orvian)');
    expect(await read('CLAUDE.md')).toBe(`${before}${BLOCK_START}\n${AGENT_INSTRUCTIONS}${BLOCK_END}\n${after}`);
  });

  it('keeps Windows line endings in a CRLF file', async () => {
    await fs.writeFile(path.join(dir, 'AGENTS.md'), '# Rules\r\nBe nice.\r\n');
    await run(['--agent', 'codex', '--yes']);
    const text = await read('AGENTS.md');
    expect(text.startsWith('# Rules\r\nBe nice.\r\n\r\n<!--')).toBe(true);
    expect(text.replace(/\r\n/g, '')).not.toContain('\n');
  });

  it('shows the diff and writes nothing when the user declines', async () => {
    const asked: string[] = [];
    const { code, out } = await run(['--agent', 'claude'], async (q) => {
      asked.push(q);
      return false;
    });
    expect(code).toBe(0);
    expect(asked).toHaveLength(1);
    expect(out).toContain('+ CLAUDE.md (Claude Code): new file');
    expect(out).toContain('Nothing written.');
    await expect(read('CLAUDE.md')).rejects.toThrow();
  });

  it('writes after the user confirms', async () => {
    const { code } = await run(['--agent', 'claude'], async () => true);
    expect(code).toBe(0);
    expect(await read('CLAUDE.md')).toContain(AGENT_INSTRUCTIONS);
  });

  it('refuses to write without --yes when there is no terminal to ask in', async () => {
    const { code, err } = await run(['--agent', 'claude']);
    expect(code).toBe(2);
    expect(err).toMatch(/--yes/);
    await expect(read('CLAUDE.md')).rejects.toThrow();
  });

  it.each([
    ['two start markers', `${BLOCK_START}\n${BLOCK_START}\n${BLOCK_END}\n`],
    ['a start marker with no end', `${BLOCK_START}\nhalf\n`],
    ['markers in the wrong order', `${BLOCK_END}\n${BLOCK_START}\n`],
  ])('leaves a file with %s alone (exit 2)', async (_label, content) => {
    await fs.writeFile(path.join(dir, 'CLAUDE.md'), content);
    const { code, err } = await run(['--agent', 'claude', '--yes']);
    expect(code).toBe(2);
    expect(err).toMatch(/damaged Orvian markers/);
    expect(await read('CLAUDE.md')).toBe(content);
  });

  it('does not take over an Antigravity rule file someone else wrote', async () => {
    await fs.mkdir(path.join(dir, '.agents/rules'), { recursive: true });
    const theirs = '---\ntrigger: manual\n---\nTheirs.\n';
    await fs.writeFile(path.join(dir, '.agents/rules/orvian.md'), theirs);
    const { code, err } = await run(['--agent', 'antigravity', '--yes']);
    expect(code).toBe(2);
    expect(err).toMatch(/not written by Orvian/);
    expect(await read('.agents/rules/orvian.md')).toBe(theirs);
  });

  it('does not write through a symbolic link', async () => {
    const outside = path.join(dir, 'elsewhere.md');
    await fs.writeFile(outside, 'x\n');
    await fs.symlink(outside, path.join(dir, 'CLAUDE.md'));
    const { code, err } = await run(['--agent', 'claude', '--yes']);
    expect(code).toBe(2);
    expect(err).toMatch(/symbolic link/);
    expect(await fs.readFile(outside, 'utf8')).toBe('x\n');
  });

  it('checks every file before writing any', async () => {
    await fs.writeFile(path.join(dir, 'AGENTS.md'), `${BLOCK_START}\n`);
    const { code } = await run(['--yes']);
    expect(code).toBe(2);
    await expect(read('CLAUDE.md')).rejects.toThrow();
  });

  it.each([
    [['--agent', 'cursor'], /Unknown agent "cursor"/],
    [['--agent'], /requires a value/],
    [['--format', 'json'], /requires a value|Unknown option --format/],
    [['--fail-on=high'], /Unknown option --fail-on/],
    [['extra'], /Usage: orvian init/],
  ])('rejects bad usage %j', async (args, message) => {
    const { code, err } = await run(args);
    expect(code).toBe(2);
    expect(err).toMatch(message);
  });

  it('rejects an unknown "orvian init" part', async () => {
    let err = '';
    const code = await runCli(['init', 'cursor'], { stdout: () => {}, stderr: (t) => (err += t), cwd: dir });
    expect(code).toBe(2);
    expect(err).toMatch(/Usage: orvian init \[github \| agents\]/);
  });

  it('tells agents not to pipe the scan and to check versions with npm view', () => {
    expect(AGENT_INSTRUCTIONS).toMatch(/Never pipe it through\n`head`, `tail`/);
    expect(AGENT_INSTRUCTIONS).toContain('`npm view <package> versions`');
  });
});
