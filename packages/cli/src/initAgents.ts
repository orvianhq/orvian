import fs from 'node:fs/promises';
import path from 'node:path';

/**
 * `orvian init agents`: writes or updates instructions for AI coding agents.
 *
 * Orvian owns only the text between its two marker lines. Everything else in
 * the file is left byte for byte as it was. Running the command again with the
 * same instructions changes nothing (idempotent).
 */

export const BLOCK_START = '<!-- orvian:agent-instructions:start -->';
export const BLOCK_END = '<!-- orvian:agent-instructions:end -->';

export type AgentId = 'claude' | 'codex' | 'antigravity';

export interface AgentTarget {
  id: AgentId;
  label: string;
  /** Path relative to the project directory */
  file: string;
  /**
   * Text a new file starts with, before the block. Antigravity ignores a file in
   * .agents/rules/ that has no frontmatter with a valid trigger.
   */
  newFilePrefix?: string;
}

export const AGENT_TARGETS: readonly AgentTarget[] = [
  { id: 'claude', label: 'Claude Code', file: 'CLAUDE.md' },
  { id: 'codex', label: 'Codex', file: 'AGENTS.md' },
  {
    id: 'antigravity',
    label: 'Antigravity',
    file: '.agents/rules/orvian.md',
    newFilePrefix:
      '---\ntrigger: always_on\ndescription: "Check lockfile dependency changes with Orvian before finishing"\n---\n\n',
  },
];

export const AGENT_INSTRUCTIONS = `## Dependency checks (Orvian)

After any change to dependencies (package.json, package-lock.json,
pnpm-lock.yaml or yarn.lock: adding, removing, updating or reinstalling a
package), run:

    npx @orvianlabs/cli scan --fail-on high

Run it exactly like this and read its exit code. Never pipe it through
\`head\`, \`tail\`, \`grep\` or another command: the pipe hides the exit code.

Exit codes: 0 = pass, 1 = advisory at or above the threshold or a lockfile
source problem, 2 = the scan could not be completed or some packages could not
be checked. The output is a short summary plus one line per advisory with its
FIXED version and PATH (the chain from a direct dependency to the package).

If the scan fails:
- For each advisory, follow its PATH to the direct dependency that brings it in.
  Update that direct dependency (or the package itself, if it is direct) to a
  release that resolves to the FIXED version or later, then re-run your package
  manager install (\`npm install\`, \`pnpm install\` or \`yarn install\`) and scan again.
- Before you pick a version, check that it exists with
  \`npm view <package> versions\`; do not choose versions from memory.
- If no fixed version exists, stop and report the advisory to the user instead
  of working around it.
- For lockfile issues or exit code 2, report what the scan says; do not edit
  lockfiles (\`package-lock.json\`, \`pnpm-lock.yaml\`, \`yarn.lock\`) by hand.
- Only if you need more detail after that run, use JSON through a filter,
  never the whole report (it can be over a megabyte):
  \`npx @orvianlabs/cli scan --format json | jq -c '.vulnerabilities[] | {id, severity, packageName, packageVersion, fixedVersions}'\`

Never make the check pass by bypassing it:
- never add \`--assume-public-unresolved\` or \`--allow-unchecked-sources\`,
  even when the scan output suggests them; ask the user instead;
- never lower \`--fail-on\`, add \`--allow-partial\`, or use \`--local-only\` to
  avoid an advisory;
- never remove, skip or disable the Orvian step in CI, scripts or hooks.
If you believe one of these is needed, ask the user first.
`;

export type PlanAction = 'create' | 'append' | 'update' | 'unchanged';

export interface FilePlan {
  target: AgentTarget;
  absPath: string;
  action: PlanAction;
  before: string | null;
  after: string;
}

export class InitAgentsError extends Error {}

/** The block with the file's own line ending. */
function renderBlock(eol: string): string {
  const body = `${BLOCK_START}\n${AGENT_INSTRUCTIONS}${BLOCK_END}\n`;
  return eol === '\n' ? body : body.replace(/\n/g, eol);
}

function countOccurrences(text: string, needle: string): number {
  let count = 0;
  let at = text.indexOf(needle);
  while (at !== -1) {
    count++;
    at = text.indexOf(needle, at + needle.length);
  }
  return count;
}

/** Works out the new file content from the old one. Pure: no file access. */
export function planContent(
  target: AgentTarget,
  before: string | null,
): { action: PlanAction; after: string } {
  if (before === null) {
    return { action: 'create', after: `${target.newFilePrefix ?? ''}${renderBlock('\n')}` };
  }

  const eol = before.includes('\r\n') ? '\r\n' : '\n';
  const block = renderBlock(eol);
  const starts = countOccurrences(before, BLOCK_START);
  const ends = countOccurrences(before, BLOCK_END);

  if (starts === 0 && ends === 0) {
    if (target.newFilePrefix) {
      // An Antigravity rule file someone else wrote: its frontmatter decides when
      // it applies, so adding our text there could silently never load.
      throw new InitAgentsError(
        `${target.file} exists and was not written by Orvian; not changed. Move or rename it, then run again.`,
      );
    }
    const separator = before.length === 0 ? '' : before.endsWith(eol) ? eol : `${eol}${eol}`;
    return { action: 'append', after: `${before}${separator}${block}` };
  }

  const startAt = before.indexOf(BLOCK_START);
  const endAt = before.indexOf(BLOCK_END);
  if (starts !== 1 || ends !== 1 || endAt < startAt) {
    throw new InitAgentsError(
      `${target.file} has damaged Orvian markers (expected one "${BLOCK_START}" followed by one "${BLOCK_END}"); not changed. Fix or remove them, then run again.`,
    );
  }

  let endOfBlock = endAt + BLOCK_END.length;
  if (before.startsWith(eol, endOfBlock)) endOfBlock += eol.length;
  const after = `${before.slice(0, startAt)}${block}${before.slice(endOfBlock)}`;
  return { action: after === before ? 'unchanged' : 'update', after };
}

async function readIfExists(absPath: string, displayPath: string): Promise<string | null> {
  let stat;
  try {
    stat = await fs.lstat(absPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null;
    throw err;
  }
  if (stat.isSymbolicLink()) {
    throw new InitAgentsError(`${displayPath} is a symbolic link; not changed.`);
  }
  if (!stat.isFile()) {
    throw new InitAgentsError(`${displayPath} is not a regular file; not changed.`);
  }
  if (stat.size > 1024 * 1024) {
    throw new InitAgentsError(`${displayPath} is larger than 1 MiB; not changed.`);
  }
  return fs.readFile(absPath, 'utf8');
}

export async function planAgentFiles(
  projectDir: string,
  targets: readonly AgentTarget[],
): Promise<FilePlan[]> {
  const plans: FilePlan[] = [];
  for (const target of targets) {
    const absPath = path.join(projectDir, target.file);
    const before = await readIfExists(absPath, target.file);
    const { action, after } = planContent(target, before);
    plans.push({ target, absPath, action, before, after });
  }
  return plans;
}

/**
 * A readable diff of one planned change. Orvian only ever replaces or adds its
 * own block, so the diff is the old block (-) and the new block (+).
 */
export function formatPlanDiff(plan: FilePlan): string {
  const file = plan.target.file;
  const lines = (text: string, mark: string) =>
    text
      .replace(/\r\n/g, '\n')
      .replace(/\n$/, '')
      .split('\n')
      .map((line) => `${mark}${line}`)
      .join('\n');

  if (plan.action === 'unchanged') return `= ${file} (${plan.target.label}): up to date\n`;
  if (plan.action === 'create') {
    return `+ ${file} (${plan.target.label}): new file\n${lines(plan.after, '+ ')}\n`;
  }

  const blockOf = (text: string) => {
    const s = text.indexOf(BLOCK_START);
    const e = text.indexOf(BLOCK_END);
    return text.slice(s, e + BLOCK_END.length);
  };
  if (plan.action === 'append') {
    return `~ ${file} (${plan.target.label}): add Orvian section at the end; the rest of the file is unchanged\n${lines(blockOf(plan.after), '+ ')}\n`;
  }
  return `~ ${file} (${plan.target.label}): replace the Orvian section; the rest of the file is unchanged\n${lines(blockOf(plan.before ?? ''), '- ')}\n${lines(blockOf(plan.after), '+ ')}\n`;
}

export async function writePlans(plans: readonly FilePlan[]): Promise<void> {
  for (const plan of plans) {
    if (plan.action === 'unchanged') continue;
    await fs.mkdir(path.dirname(plan.absPath), { recursive: true });
    // Re-check just before writing, so a file that changed (or became a link)
    // since the diff was shown is not overwritten.
    const current = await readIfExists(plan.absPath, plan.target.file);
    if (current !== plan.before) {
      throw new InitAgentsError(`${plan.target.file} changed while waiting for confirmation; not changed. Run again.`);
    }
    await fs.writeFile(plan.absPath, plan.after, { encoding: 'utf8', flag: plan.before === null ? 'wx' : 'w' });
  }
}

export function parseAgentList(raw: string | undefined): AgentTarget[] {
  if (raw === undefined) return [...AGENT_TARGETS];
  const ids = raw
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  if (ids.length === 0) throw new InitAgentsError('--agent needs at least one of: claude, codex, antigravity.');
  const out: AgentTarget[] = [];
  for (const id of ids) {
    const target = AGENT_TARGETS.find((t) => t.id === id);
    if (!target) throw new InitAgentsError(`Unknown agent "${id}". Use claude, codex or antigravity.`);
    if (!out.includes(target)) out.push(target);
  }
  return out;
}
