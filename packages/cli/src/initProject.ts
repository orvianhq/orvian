import fs from 'node:fs/promises';
import path from 'node:path';
import { BRAND } from '@orvianlabs/core/brand';
import { SUPPORTED_LOCKFILE_NAMES, type SupportedLockfileName } from '@orvianlabs/core/lockfileParser';
import { discoverLockfiles } from './discoverLockfiles';
import {
  AGENT_TARGETS,
  BLOCK_END,
  BLOCK_START,
  InitAgentsError,
  formatPlanDiff,
  planAgentFiles,
  type AgentTarget,
} from './initAgents';

/**
 * `orvian init` (and `orvian init github`): sets a project up in one step.
 *
 * Every part works the same way: read what is there, work out the new content,
 * show it as a diff, and write only after one confirmation. A file Orvian did
 * not write, or cannot change without touching someone else's text, is skipped
 * with a note instead of being rewritten. Running it again changes nothing.
 */

// ---------------------------------------------------------------------------
// The Action release the generated workflow pins.

export interface ActionPin {
  /** Full 40-character commit SHA of the orvianhq/orvian release */
  sha: string;
  /** Release tag, shown as a comment next to the SHA */
  tag: string;
}

/**
 * The newest Action release that is already tagged. Used by tests and by local
 * builds. The release workflow builds the published CLI with the commit it
 * publishes from (see scripts/build-cli.mjs), and that commit is tagged as the
 * release, so a published CLI pins its own release.
 */
export const RELEASED_ACTION_PIN: ActionPin = {
  sha: '6ae379f71f24889f744d4936c2083a6c965facf7',
  tag: 'v0.3.1',
};

declare const __ORVIAN_ACTION_PIN__: ActionPin | null | undefined;

export const ACTION_PIN: ActionPin =
  typeof __ORVIAN_ACTION_PIN__ !== 'undefined' && __ORVIAN_ACTION_PIN__
    ? __ORVIAN_ACTION_PIN__
    : RELEASED_ACTION_PIN;

/** actions/checkout, pinned like every other action in this repository */
const CHECKOUT_PIN = 'actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1';

const ACTION_USES = /orvianhq\/orvian@[0-9a-f]{40} # v[0-9A-Za-z.-]+/;

export function workflowYaml(pin: ActionPin, lockfile?: string): string {
  // This value is written as a plain YAML scalar and interpreted by Actions.
  if (lockfile && (!/^[a-zA-Z0-9._/][a-zA-Z0-9._/-]{0,219}$/.test(lockfile) ||
      lockfile.includes('..') || lockfile.startsWith('/'))) {
    throw new Error('Unsupported lockfile path. Use simple repository-relative paths for GitHub Actions.');
  }
  const lockfileLine = lockfile ? `\n          lockfile: ${lockfile}` : '';
  return `# Written by \`npx @orvianlabs/cli init\`. Running it again only moves the
# orvianhq/orvian pin below to a newer release, and only while the rest of
# this file is unchanged. Docs: https://orvianlabs.dev/docs
name: Orvian

on:
  pull_request:
    paths:
      - '**/package-lock.json'
      - '**/pnpm-lock.yaml'
      - '**/yarn.lock'
  workflow_dispatch:

# Read-only: the check needs no write access and posts no comments.
permissions:
  contents: read

jobs:
  dependency-check:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: ${CHECKOUT_PIN}
        with:
          fetch-depth: 0 # required: the base branch must be in the checkout
          persist-credentials: false
      - uses: orvianhq/orvian@${pin.sha} # ${pin.tag}
        with:${lockfileLine}
          fail-on-new: high
`;
}

// ---------------------------------------------------------------------------
// The Claude Code hook.

/** Marks the hook as Orvian's, so a later run finds and updates it. */
export const HOOK_ID = 'orvian:lockfile-check';

/**
 * A Claude Code "Stop" hook: runs when Claude is about to finish. If
 * package-lock.json has uncommitted changes, it runs the scan. A failing scan
 * exits 2, which tells Claude Code to keep working and shows Claude the output.
 * When Claude is already continuing because of a stop hook
 * (stop_hook_active), it lets Claude stop, so a problem Claude cannot fix does
 * not keep it looping; the agent instructions tell it to report that instead.
 */
export function hookCommand(version: string): string {
  return [
    'cd "$CLAUDE_PROJECT_DIR" || exit 0',
    `grep -Eq '"stop_hook_active"[[:space:]]*:[[:space:]]*true' && exit 0`,
    `[ -n "$(git status --porcelain -- package-lock.json pnpm-lock.yaml yarn.lock '**/package-lock.json' '**/pnpm-lock.yaml' '**/yarn.lock' 2>/dev/null)" ] || exit 0`,
    `npx --yes @orvianlabs/cli@${version} scan --fail-on high >&2 || exit 2 # ${HOOK_ID}`,
  ].join('; ');
}

interface HookHandler {
  type: 'command';
  command: string;
  timeout: number;
}

export function hookHandler(version: string): HookHandler {
  return { type: 'command', command: hookCommand(version), timeout: 180 };
}

const SETTINGS_FILE = '.claude/settings.json';

// ---------------------------------------------------------------------------
// Planned changes.

export type ChangeAction = 'create' | 'append' | 'update' | 'unchanged' | 'skip';

export interface PlannedChange {
  /** Path shown to the user, relative to the folder init runs in */
  file: string;
  label: string;
  /** Folder the file is checked and written in (links are refused below it) */
  root: string;
  /** Path below root */
  rel: string;
  absPath: string;
  action: ChangeAction;
  before: string | null;
  after: string;
  /** Diff or note shown before confirming */
  diff: string;
}

export class InitError extends InitAgentsError {}

const MAX_BYTES = 1024 * 1024;

/** Refuses a path whose existing folders or file are symbolic links. */
async function checkNoLinks(baseDir: string, rel: string): Promise<void> {
  const parts = rel.split('/');
  let current = baseDir;
  for (let i = 0; i < parts.length; i++) {
    current = path.join(current, parts[i]!);
    let stat;
    try {
      stat = await fs.lstat(current);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') return;
      throw err;
    }
    const shown = parts.slice(0, i + 1).join('/');
    if (stat.isSymbolicLink()) throw new InitError(`${shown} is a symbolic link; nothing written.`);
    if (i < parts.length - 1 && !stat.isDirectory()) {
      throw new InitError(`${shown} is not a folder; nothing written.`);
    }
  }
}

async function readFileIfExists(baseDir: string, rel: string): Promise<string | null> {
  await checkNoLinks(baseDir, rel);
  const absPath = path.join(baseDir, rel);
  let stat;
  try {
    stat = await fs.lstat(absPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null;
    throw err;
  }
  if (!stat.isFile()) throw new InitError(`${rel} is not a regular file; nothing written.`);
  if (stat.size > MAX_BYTES) throw new InitError(`${rel} is larger than 1 MiB; nothing written.`);
  return fs.readFile(absPath, 'utf8');
}

async function exists(absPath: string): Promise<boolean> {
  try {
    await fs.lstat(absPath);
    return true;
  } catch {
    return false;
  }
}

const plus = (text: string) =>
  text
    .replace(/\n$/, '')
    .split('\n')
    .map((l) => `+ ${l}`)
    .join('\n');

// ---------------------------------------------------------------------------
// Detection.

export interface ProjectInfo {
  /** The folder init runs in */
  dir: string;
  hasLockfile: boolean;
  /** Detected lockfile filename in dir, or null if none at dir root */
  lockfileName: SupportedLockfileName | null;
  /** All discovered lockfiles under dir (relative POSIX paths) */
  lockfiles: string[];
  /** Repository root (the nearest folder with .git), or null outside git */
  gitRoot: string | null;
  hasGithubDir: boolean;
  /** Agent files that already exist in dir */
  agentFiles: AgentTarget[];
  /** .claude/ exists, or CLAUDE.md has text of its own: the project uses Claude Code */
  usesClaudeCode: boolean;
}

async function findGitRoot(dir: string): Promise<string | null> {
  let current = path.resolve(dir);
  for (;;) {
    if (await exists(path.join(current, '.git'))) return current;
    const parent = path.dirname(current);
    if (parent === current) return null;
    current = parent;
  }
}

/**
 * CLAUDE.md with text besides Orvian's section. A CLAUDE.md that only holds
 * what a previous `orvian init` wrote does not count, so a second run offers
 * the same changes as the first.
 */
async function hasOwnClaudeMd(dir: string): Promise<boolean> {
  let text: string;
  try {
    const stat = await fs.lstat(path.join(dir, 'CLAUDE.md'));
    if (!stat.isFile() || stat.size > MAX_BYTES) return true;
    text = await fs.readFile(path.join(dir, 'CLAUDE.md'), 'utf8');
  } catch (err) {
    return (err as NodeJS.ErrnoException).code !== 'ENOENT';
  }
  const start = text.indexOf(BLOCK_START);
  const end = text.indexOf(BLOCK_END);
  if (start !== -1 && end > start) text = text.slice(0, start) + text.slice(end + BLOCK_END.length);
  return text.trim().length > 0;
}

export async function detectProject(dir: string): Promise<ProjectInfo> {
  const gitRoot = await findGitRoot(dir);
  const agentFiles: AgentTarget[] = [];
  for (const target of AGENT_TARGETS) {
    if (await exists(path.join(dir, target.file))) agentFiles.push(target);
  }
  let lockfileName: SupportedLockfileName | null = null;
  for (const candidate of SUPPORTED_LOCKFILE_NAMES) {
    if (await exists(path.join(dir, candidate))) {
      lockfileName = candidate;
      break;
    }
  }
  const lockfiles = await discoverLockfiles(dir);
  return {
    dir,
    hasLockfile: lockfileName !== null || lockfiles.length > 0,
    lockfileName,
    lockfiles,
    gitRoot,
    hasGithubDir: await exists(path.join(gitRoot ?? dir, '.github')),
    agentFiles,
    usesClaudeCode: (await exists(path.join(dir, '.claude'))) || (await hasOwnClaudeMd(dir)),
  };
}

export function describeProject(info: ProjectInfo): string {
  const found: string[] = [];
  const missing: string[] = [];
  if (info.lockfiles.length > 1) found.push(`${info.lockfiles.length} lockfiles (${info.lockfiles.join(', ')})`);
  else if (info.lockfileName) found.push(info.lockfileName);
  else if (info.lockfiles.length === 1) found.push(info.lockfiles[0]!);
  else missing.push('lockfile (package-lock.json, pnpm-lock.yaml, or yarn.lock)');
  if (info.gitRoot === null) missing.push('git repository');
  else found.push(info.gitRoot === path.resolve(info.dir) ? 'git repository' : 'git repository (in a parent folder)');
  (info.hasGithubDir ? found : missing).push('.github/');
  for (const t of info.agentFiles) found.push(t.file);
  let text = `Found: ${found.join(', ')}\n`;
  if (missing.length > 0) text += `Not found: ${missing.join(', ')}\n`;
  return text;
}

// ---------------------------------------------------------------------------
// Planning each part.

const toPosix = (p: string) => p.split(path.sep).join('/');

export async function planWorkflow(info: ProjectInfo, pin: ActionPin = ACTION_PIN): Promise<PlannedChange> {
  const repoRoot = info.gitRoot ?? path.resolve(info.dir);
  // In a multi-lockfile monorepo, omit `lockfile:` so the Action auto-discovers all changed
  // lockfiles per PR. For a single lockfile, pin its path explicitly.
  const singleTarget =
    info.lockfiles.length > 1
      ? undefined
      : toPosix(
          path.relative(
            repoRoot,
            path.join(path.resolve(info.dir), info.lockfiles[0] ?? info.lockfileName ?? 'package-lock.json'),
          ),
        );
  const relFromRoot = '.github/workflows/orvian.yml';
  const file = toPosix(path.relative(path.resolve(info.dir), path.join(repoRoot, relFromRoot)));
  const absPath = path.join(repoRoot, relFromRoot);
  const label = 'GitHub Action';
  const after = workflowYaml(pin, singleTarget);
  const before = await readFileIfExists(repoRoot, relFromRoot);
  const base = { file, label, root: repoRoot, rel: relFromRoot, absPath, before, after };

  if (before === null) {
    // Another workflow already running the Action: do not add a second check.
    const workflowsDir = path.join(repoRoot, '.github/workflows');
    let names: string[] = [];
    try {
      names = (await fs.readdir(workflowsDir)).filter((n) => /\.ya?ml$/.test(n)).sort();
    } catch {
      names = [];
    }
    for (const name of names) {
      const text = await readFileIfExists(repoRoot, `.github/workflows/${name}`).catch(() => null);
      if (text !== null && text.includes('orvianhq/orvian@')) {
        return {
          ...base,
          action: 'skip',
          after: '',
          diff: `! ${file} (${label}): not added; .github/workflows/${name} already uses orvianhq/orvian\n`,
        };
      }
    }
    return { ...base, action: 'create', diff: `+ ${file} (${label}): new file\n${plus(after)}\n` };
  }

  if (before === after) return { ...base, action: 'unchanged', diff: `= ${file} (${label}): up to date\n` };

  // Written by Orvian for an older release and otherwise unchanged: move the pin.
  const oldPin = before.match(ACTION_USES)?.[0];
  const newPin = `orvianhq/orvian@${pin.sha} # ${pin.tag}`;
  if (oldPin && before.replace(ACTION_USES, newPin) === after) {
    return {
      ...base,
      action: 'update',
      diff: `~ ${file} (${label}): move the pin to ${pin.tag}; the rest of the file is unchanged\n- ${oldPin}\n+ ${newPin}\n`,
    };
  }
  return {
    ...base,
    action: 'skip',
    after: '',
    diff: `! ${file} (${label}): exists and was changed by hand; not changed. To use ${pin.tag}, set its uses: line to ${newPin}\n`,
  };
}

function settingsHasOrvianHook(value: unknown): boolean {
  return JSON.stringify(value ?? null).includes(HOOK_ID);
}

/** Serialises like the original file, or returns null if no style matches. */
function matchStyle(before: string, parsed: unknown): ((v: unknown) => string) | null {
  for (const indent of [2, 4, '\t']) {
    for (const eol of ['\n', '']) {
      const fmt = (v: unknown) => JSON.stringify(v, null, indent) + eol;
      if (fmt(parsed) === before) return fmt;
    }
  }
  return null;
}

export async function planClaudeHook(info: ProjectInfo, version: string = BRAND.version): Promise<PlannedChange> {
  const dir = path.resolve(info.dir);
  const file = SETTINGS_FILE;
  const label = 'Claude Code hook';
  const absPath = path.join(dir, file);
  const handler = hookHandler(version);
  const group = { hooks: [handler] };
  const before = await readFileIfExists(dir, file);
  const manual = `Add this to "hooks"."Stop" in ${file} by hand:\n${plus(JSON.stringify(group, null, 2))}\n`;

  if (before === null) {
    const after = `${JSON.stringify({ hooks: { Stop: [group] } }, null, 2)}\n`;
    return { file, label, root: dir, rel: file, absPath, action: 'create', before, after, diff: `+ ${file} (${label}): new file\n${plus(after)}\n` };
  }

  const skip = (why: string): PlannedChange => ({
    file,
    label,
    root: dir,
    rel: file,
    absPath,
    action: 'skip',
    before,
    after: '',
    diff: `! ${file} (${label}): ${why}; not changed. ${manual}`,
  });

  let parsed: unknown;
  try {
    parsed = JSON.parse(before);
  } catch {
    return skip('is not plain JSON');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return skip('is not a JSON object');
  const settings = parsed as Record<string, unknown>;
  const fmt = matchStyle(before, settings);
  if (!fmt) return skip('is formatted in a way Orvian cannot rewrite without changing other lines');

  const hooks = settings.hooks ?? {};
  if (typeof hooks !== 'object' || hooks === null || Array.isArray(hooks)) return skip('has an unexpected "hooks" value');
  const hookMap = hooks as Record<string, unknown>;
  const stop = hookMap.Stop ?? [];
  if (!Array.isArray(stop)) return skip('has an unexpected "hooks"."Stop" value');

  // Find Orvian's handler, wherever it is in the Stop groups.
  let found: { group: Record<string, unknown>; index: number } | null = null;
  let count = 0;
  for (const g of stop) {
    if (!g || typeof g !== 'object' || !Array.isArray((g as Record<string, unknown>).hooks)) continue;
    const handlers = (g as Record<string, unknown>).hooks as unknown[];
    handlers.forEach((h, index) => {
      if (settingsHasOrvianHook(h)) {
        count++;
        found = { group: g as Record<string, unknown>, index };
      }
    });
  }
  if (count === 0 && settingsHasOrvianHook(settings)) return skip(`mentions ${HOOK_ID} outside "hooks"."Stop"`);
  if (count > 1) return skip(`has more than one ${HOOK_ID} hook`);

  if (found) {
    const { group: g, index } = found as { group: Record<string, unknown>; index: number };
    const handlers = g.hooks as unknown[];
    const current = handlers[index];
    if (JSON.stringify(current) === JSON.stringify(handler)) {
      return { file, label, root: dir, rel: file, absPath, action: 'unchanged', before, after: before, diff: `= ${file} (${label}): up to date\n` };
    }
    handlers[index] = handler;
    const after = fmt(settings);
    return {
      file,
      label,
      root: dir,
      rel: file,
      absPath,
      action: 'update',
      before,
      after,
      diff: `~ ${file} (${label}): replace Orvian's hook; other settings are unchanged\n${JSON.stringify(current, null, 2)
        .split('\n')
        .map((l) => `- ${l}`)
        .join('\n')}\n${plus(JSON.stringify(handler, null, 2))}\n`,
    };
  }

  hookMap.Stop = [...stop, group];
  settings.hooks = hookMap;
  const after = fmt(settings);
  return {
    file,
    label,
    root: dir,
    rel: file,
    absPath,
    action: 'append',
    before,
    after,
    diff: `~ ${file} (${label}): add a "Stop" hook; other settings are unchanged\n${plus(JSON.stringify(group, null, 2))}\n`,
  };
}

export async function planAgents(info: ProjectInfo, targets: readonly AgentTarget[]): Promise<PlannedChange[]> {
  const dir = path.resolve(info.dir);
  for (const t of targets) await checkNoLinks(dir, t.file);
  const plans = await planAgentFiles(dir, targets);
  return plans.map((p) => ({
    file: p.target.file,
    label: p.target.label,
    root: dir,
    rel: p.target.file,
    absPath: p.absPath,
    action: p.action,
    before: p.before,
    after: p.after,
    diff: formatPlanDiff(p),
  }));
}

// ---------------------------------------------------------------------------
// Writing.

/**
 * Writes every change that is not unchanged or skipped. All files are checked
 * again first, so nothing is written if one changed (or became a link) since
 * the diff was shown.
 */
export async function writeChanges(changes: readonly PlannedChange[]): Promise<string[]> {
  const toWrite = changes.filter((c) => c.action !== 'unchanged' && c.action !== 'skip');
  for (const c of toWrite) {
    const current = await readFileIfExists(c.root, c.rel);
    if (current !== c.before) {
      throw new InitError(`${c.file} changed while waiting for confirmation; nothing written. Run again.`);
    }
  }
  for (const c of toWrite) {
    await fs.mkdir(path.dirname(c.absPath), { recursive: true });
    await fs.writeFile(c.absPath, c.after, { encoding: 'utf8', flag: c.before === null ? 'wx' : 'w' });
  }
  return toWrite.map((c) => c.file);
}
