import { execFileSync } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {
  countNewAdvisoryThresholdBreaches,
  countThresholdBreaches,
  isValidFailThreshold,
} from '@orvianlabs/core/formatters';
import { RequestCache } from '@orvianlabs/core/cache';
import { compareSnapshots, dependencySource } from '@orvianlabs/core/diffEngine';
import {
  exportSnapshotToJson,
  exportSnapshotToMarkdown,
  exportSnapshotToSarif,
} from '@orvianlabs/core/exporter';
import { describeNotChecked, NOT_CHECKED_EXPLANATION } from '@orvianlabs/core/coverage';
import { LockfileParseError, MAX_LOCKFILE_BYTES } from '@orvianlabs/core/lockfileParser';
import { runLockfileScan } from '@orvianlabs/core/scanner';
import { normalizeExcludedNamespaces, sanitizeText } from '@orvianlabs/core/security';
import type { ScanSnapshot, SnapshotDiff } from '@orvianlabs/core/types';

export interface ActionEnv {
  [key: string]: string | undefined;
}

const SAFE_REL_PATH_RE = /^[A-Za-z0-9._/-]{1,220}$/;
const SAFE_GIT_REF_RE = /^[A-Za-z0-9._/-]{1,120}$/;

function getInput(env: ActionEnv, name: string, fallback = ''): string {
  const key = `INPUT_${name.toUpperCase()}`;
  const underscoreKey = `INPUT_${name.replace(/-/g, '_').toUpperCase()}`;
  const raw = (env[key] ?? env[underscoreKey])?.trim();
  // The Actions runner passes every declared input, using '' for empty defaults.
  return raw ? raw : fallback;
}

function getBoolInput(env: ActionEnv, name: string, fallback = false): boolean {
  const val = getInput(env, name, fallback ? 'true' : 'false').toLowerCase();
  return val === 'true' || val === '1' || val === 'yes';
}

function validateSafeRelativePath(relPath: string): string {
  const cleaned = relPath.replace(/\\/g, '/').replace(/^\/+/, '');
  if (
    !cleaned ||
    cleaned.startsWith('-') ||
    cleaned.includes('..') ||
    !SAFE_REL_PATH_RE.test(cleaned)
  ) {
    throw new Error(`Unsafe or invalid lockfile path: "${relPath}"`);
  }
  return cleaned;
}

type BaseLockfileResult =
  | { kind: 'ok'; text: string; ref: string }
  | { kind: 'absent'; ref: string }
  | { kind: 'unreadable'; reason: string };

function gitSucceeds(args: string[], cwd: string): boolean {
  try {
    execFileSync('git', args, { cwd, stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

/**
 * Reads the base branch lockfile. Distinguishes a base ref that cannot be resolved (for
 * example a shallow checkout) from a base branch that simply has no lockfile yet.
 */
function readGitBaseLockfile(
  baseRef: string | undefined,
  lockfileRelPath: string,
  cwd: string,
): BaseLockfileResult {
  if (!baseRef) {
    return { kind: 'unreadable', reason: 'GITHUB_BASE_REF is not set' };
  }
  if (!SAFE_GIT_REF_RE.test(baseRef) || baseRef.startsWith('-') || baseRef.includes('..')) {
    return { kind: 'unreadable', reason: `base ref "${baseRef}" is not a valid branch name` };
  }
  const ref = [`origin/${baseRef}`, baseRef].find((candidate) =>
    gitSucceeds(['rev-parse', '--verify', '--quiet', `${candidate}^{commit}`], cwd),
  );
  if (!ref) {
    return { kind: 'unreadable', reason: `base ref "${baseRef}" was not found in the checkout` };
  }
  if (!gitSucceeds(['cat-file', '-e', `${ref}:${lockfileRelPath}`], cwd)) {
    return { kind: 'absent', ref };
  }
  try {
    const text = execFileSync('git', ['show', `${ref}:${lockfileRelPath}`], {
      cwd,
      encoding: 'utf8',
      maxBuffer: 20 * 1024 * 1024,
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    return { kind: 'ok', text, ref };
  } catch (err) {
    return {
      kind: 'unreadable',
      reason: `could not read ${ref}:${lockfileRelPath} (${err instanceof Error ? err.message.split('\n')[0] : 'git error'})`,
    };
  }
}

const EMPTY_LOCKFILE = JSON.stringify({ lockfileVersion: 3, packages: { '': {} } });

async function appendOutput(filePath: string | undefined, key: string, value: string): Promise<void> {
  if (!filePath) return;
  await fs.appendFile(filePath, `${key}=${value}\n`, 'utf8');
}

/** Workflow command data escaping, as in @actions/core: keeps a message on one line. */
export function escapeCommandData(value: string): string {
  return value.replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}

const ALLOWED_SOURCE_RE = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?(?::\d{1,5})?$/;
const MAX_LISTED_CHANGES = 10;

/** Parses allowed-sources: comma-separated hosts (host or host:port), compared case-insensitively. */
function parseAllowedSources(raw: string): Set<string> {
  const hosts = raw
    .split(',')
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean);
  if (hosts.length === 0) {
    throw new Error('allowed-sources must list at least one host, for example registry.npmjs.org.');
  }
  for (const host of hosts) {
    if (!ALLOWED_SOURCE_RE.test(host)) {
      throw new Error(
        `Invalid allowed-sources entry "${host}". Use host names such as registry.npmjs.org or npm.example.com:8443, without a scheme or path.`,
      );
    }
  }
  return new Set(hosts);
}

function listChanges(items: string[]): string {
  const shown = items.slice(0, MAX_LISTED_CHANGES).join('; ');
  const rest = items.length - MAX_LISTED_CHANGES;
  return rest > 0 ? `${shown}; and ${rest} more` : shown;
}

interface SourceGateResult {
  integrityChanges: string[];
  disallowedSources: string[];
}

/**
 * Integrity changes at the same version, and changed or newly added dependencies that
 * resolve from a source not in allowed-sources.
 */
function evaluateSourceGate(
  diff: SnapshotDiff,
  current: ScanSnapshot,
  allowedSources: ReadonlySet<string>,
): SourceGateResult {
  const integrityChanges: string[] = [];
  const disallowedSources: string[] = [];
  for (const change of diff.dependencyChanges) {
    if (change.kind === 'integrity_changed') {
      integrityChanges.push(`${change.packageName}@${change.relevantVersion}`);
    } else if (change.kind === 'source_changed' || change.kind === 'dependency_added') {
      const added = change.kind === 'dependency_added';
      // Workspace links point at code in the repository itself, not at a download source.
      const sources = new Set(
        current.dependencies
          .filter((d) => d.name === change.packageName && !(added && d.sourceType === 'local'))
          .map(dependencySource),
      );
      const disallowed = [...sources].filter((s) => !allowedSources.has(s.toLowerCase())).sort();
      if (disallowed.length > 0) {
        disallowedSources.push(
          added
            ? `${change.packageName} (new: ${disallowed.join(', ')})`
            : `${change.packageName} (${change.previousValue} -> ${disallowed.join(', ')})`,
        );
      }
    }
  }
  return { integrityChanges, disallowedSources };
}

type CommandKind = 'error' | 'warning' | 'notice';

interface ActionOptions {
  env?: ActionEnv;
  cwd?: string;
  fetchImpl?: typeof fetch;
  log?: (msg: string) => void;
}

export async function runGitHubAction(options?: ActionOptions): Promise<number> {
  const log = options?.log ?? ((m) => process.stdout.write(`${m}\n`));
  try {
    return await runGitHubActionUnchecked(options, log);
  } catch (err) {
    // Any failure to process input is exit 2 (invalid input), never 1 (threshold exceeded).
    const message =
      err instanceof LockfileParseError
        ? `Lockfile error (${err.code}): ${err.message}`
        : `Orvian could not complete: ${err instanceof Error ? err.message : String(err)}`;
    log(`::error::${escapeCommandData(sanitizeText(message))}`);
    return 2;
  }
}

async function runGitHubActionUnchecked(
  options: ActionOptions | undefined,
  log: (msg: string) => void,
): Promise<number> {
  const env = options?.env ?? process.env;
  const cwd = options?.cwd ?? process.cwd();
  const command = (kind: CommandKind, message: string) =>
    log(`::${kind}::${escapeCommandData(message)}`);

  const lockfileInput = getInput(env, 'lockfile', 'package-lock.json');
  const failOnRaw = getInput(env, 'fail-on', 'none').toLowerCase();
  const failOnNewRaw = getInput(env, 'fail-on-new', 'none').toLowerCase();
  const prodOnly = getBoolInput(env, 'prod-only', false);
  const localOnly = getBoolInput(env, 'local-only', false);
  const allowPartial = getBoolInput(env, 'allow-partial', false);
  const allowUncheckedSources = getBoolInput(env, 'allow-unchecked-sources', false);
  const compareBase = getBoolInput(env, 'compare-base', true);
  const writeSummary = getBoolInput(env, 'write-summary', true);
  const generateSarif = getBoolInput(env, 'generate-sarif', false);
  const excludeScopes = normalizeExcludedNamespaces(getInput(env, 'exclude-scopes', ''));
  const failOnIntegrityChange = getBoolInput(env, 'fail-on-integrity-change', true);
  const failOnSourceChange = getBoolInput(env, 'fail-on-source-change', true);
  let allowedSources: Set<string>;
  try {
    allowedSources = parseAllowedSources(getInput(env, 'allowed-sources', 'registry.npmjs.org'));
  } catch (err) {
    command('error', err instanceof Error ? err.message : String(err));
    return 2;
  }

  if (!isValidFailThreshold(failOnRaw)) {
    command('error', `Invalid fail-on threshold "${failOnRaw}". Use critical, high, medium, low or none.`);
    return 2;
  }
  if (!isValidFailThreshold(failOnNewRaw)) {
    command('error', `Invalid fail-on-new threshold "${failOnNewRaw}". Use critical, high, medium, low or none.`);
    return 2;
  }

  let relLockfile: string;
  try {
    relLockfile = validateSafeRelativePath(lockfileInput);
  } catch (err) {
    command('error', `${err instanceof Error ? err.message : String(err)}`);
    return 2;
  }

  const resolvedLockfile = path.resolve(cwd, relLockfile);
  const workspaceRoot = path.resolve(cwd);
  if (!resolvedLockfile.startsWith(workspaceRoot + path.sep) && resolvedLockfile !== workspaceRoot) {
    command('error', 'Lockfile path escapes repository workspace.');
    return 2;
  }

  // The path check above is textual. Also refuse symlinks and anything whose real path
  // leaves the workspace, since pull requests control repository contents.
  const realWorkspace = await fs.realpath(path.resolve(env.GITHUB_WORKSPACE?.trim() || cwd));
  let lockfileStat;
  try {
    lockfileStat = await fs.lstat(resolvedLockfile);
  } catch {
    command('error', `Could not read lockfile at "${relLockfile}".`);
    return 2;
  }
  if (lockfileStat.size > MAX_LOCKFILE_BYTES) {
    command(
      'error',
      `Lockfile error (FILE_TOO_LARGE): "${relLockfile}" exceeds the 15 MB size limit (${(lockfileStat.size / (1024 * 1024)).toFixed(1)} MB).`,
    );
    return 2;
  }
  if (lockfileStat.isSymbolicLink()) {
    command('error', `Lockfile "${relLockfile}" is a symlink; refusing to follow it.`);
    return 2;
  }
  const realLockfile = await fs.realpath(resolvedLockfile);
  if (!realLockfile.startsWith(realWorkspace + path.sep)) {
    command('error', `Lockfile "${relLockfile}" resolves outside the workspace; refusing to read it.`);
    return 2;
  }

  let rawLockfile: string;
  try {
    rawLockfile = await fs.readFile(realLockfile, 'utf8');
  } catch {
    command('error', `Could not read lockfile at "${relLockfile}".`);
    return 2;
  }

  const outDir = path.join(env.RUNNER_TEMP || os.tmpdir(), 'orvian-action-reports');
  await fs.mkdir(outDir, { recursive: true });

  const jsonPath = getInput(env, 'json-output', path.join(outDir, 'orvian-report.json'));
  const mdPath = getInput(env, 'markdown-output', path.join(outDir, 'orvian-summary.md'));
  const sarifPath = getInput(env, 'sarif-output', path.join(outDir, 'orvian-report.sarif.json'));

  const cache = new RequestCache({ persistence: null });
  const current = await runLockfileScan(rawLockfile, path.basename(relLockfile), {
    cache,
    fetchImpl: options?.fetchImpl,
    localOnly,
    excludeNamespaces: excludeScopes,
    allowUncheckedSources,
  });

  let diff: SnapshotDiff | null = null;
  let baseUnreadableReason: string | undefined;
  const baseRef = env.GITHUB_BASE_REF?.trim();
  const eventName = env.GITHUB_EVENT_NAME?.trim();

  // Without a readable base lockfile these checks cannot run, so they fail closed.
  const needsBase = failOnNewRaw !== 'none' || failOnIntegrityChange || failOnSourceChange;

  if (compareBase && (eventName === 'pull_request' || eventName === 'pull_request_target')) {
    const base = readGitBaseLockfile(baseRef, relLockfile, cwd);
    if (base.kind === 'unreadable') {
      baseUnreadableReason = base.reason;
      const message = `Could not compare against the base branch: ${base.reason}. The base lockfile must be readable for pull request comparisons; use actions/checkout with fetch-depth: 0.`;
      command(needsBase ? 'error' : 'warning', message);
    } else {
      if (base.kind === 'absent') {
        command('notice', `${relLockfile} does not exist on ${base.ref}; every dependency counts as new.`);
      }
      try {
        const baseline = await runLockfileScan(
          base.kind === 'ok' ? base.text : EMPTY_LOCKFILE,
          path.basename(relLockfile),
          {
            cache,
            fetchImpl: options?.fetchImpl,
            localOnly,
            excludeNamespaces: excludeScopes,
            allowUncheckedSources,
          },
        );
        diff = compareSnapshots(baseline, current);
      } catch (err) {
        baseUnreadableReason = `the base lockfile could not be parsed (${sanitizeText(err instanceof Error ? err.message : String(err))})`;
        command(
          needsBase ? 'error' : 'warning',
          `Could not compare against the base branch: ${baseUnreadableReason}.`,
        );
      }
    }
  }

  const jsonContent = exportSnapshotToJson(current, diff);
  const mdContent = exportSnapshotToMarkdown(current, diff);
  await fs.mkdir(path.dirname(path.resolve(cwd, jsonPath)), { recursive: true });
  await fs.mkdir(path.dirname(path.resolve(cwd, mdPath)), { recursive: true });
  await fs.writeFile(path.resolve(cwd, jsonPath), jsonContent, 'utf8');
  await fs.writeFile(path.resolve(cwd, mdPath), mdContent, 'utf8');

  let writtenSarif = '';
  if (generateSarif) {
    const sarifContent = exportSnapshotToSarif(current);
    const resolvedSarif = path.resolve(cwd, sarifPath);
    await fs.mkdir(path.dirname(resolvedSarif), { recursive: true });
    await fs.writeFile(resolvedSarif, sarifContent, 'utf8');
    writtenSarif = resolvedSarif;
  }

  if (writeSummary && env.GITHUB_STEP_SUMMARY) {
    await fs.appendFile(env.GITHUB_STEP_SUMMARY, `${mdContent}\n`, 'utf8');
  }

  const ghOutput = env.GITHUB_OUTPUT;
  await appendOutput(ghOutput, 'json-report', path.resolve(cwd, jsonPath));
  await appendOutput(ghOutput, 'markdown-report', path.resolve(cwd, mdPath));
  await appendOutput(ghOutput, 'sarif-report', writtenSarif);
  await appendOutput(ghOutput, 'vulnerability-count', String(current.stats.totalVulnerabilities));
  await appendOutput(ghOutput, 'new-advisory-count', String(diff?.summary.newAdvisories ?? 0));
  await appendOutput(ghOutput, 'scan-status', current.status);
  await appendOutput(ghOutput, 'base-compared', diff ? 'true' : 'false');

  log(
    `Orvian scanned ${current.stats.totalDependencies} dependencies (${current.stats.totalVulnerabilities} advisories, status: ${current.status}).`,
  );

  if (diff && diff.summary.sourceChanges > 0) {
    command(
      'warning', `${diff.summary.sourceChanges} dependency source or integrity change${diff.summary.sourceChanges === 1 ? '' : 's'} compared with the base branch. See the job summary.`,
    );
  }

  const lockfileIssueCount = current.lockfileIssues?.length ?? 0;
  if (lockfileIssueCount > 0) {
    command(
      'error', `Orvian found ${lockfileIssueCount} lockfile source finding${lockfileIssueCount === 1 ? '' : 's'}: the lockfile does not match what npm would install. See the job summary.`,
    );
    return 1;
  }

  if (diff) {
    const gate = evaluateSourceGate(diff, current, allowedSources);
    let gateFailed = false;
    if (gate.integrityChanges.length > 0) {
      gateFailed ||= failOnIntegrityChange;
      command(
        failOnIntegrityChange ? 'error' : 'warning',
        sanitizeText(
          `Integrity changed, gained another hash for an algorithm it already had, was removed or was downgraded to a weaker hash algorithm without a version change, compared with the base branch: ${listChanges(gate.integrityChanges)}. A published npm version cannot change, so the lockfile no longer pins the same content.${failOnIntegrityChange ? ' Set fail-on-integrity-change: false to only warn.' : ''}`,
        ),
      );
    }
    if (gate.disallowedSources.length > 0) {
      gateFailed ||= failOnSourceChange;
      command(
        failOnSourceChange ? 'error' : 'warning',
        sanitizeText(
          `Changed or newly added dependencies resolve from a source not in allowed-sources (${[...allowedSources].join(', ')}): ${listChanges(gate.disallowedSources)}. If the new host is your registry mirror, add it to allowed-sources.${failOnSourceChange ? ' Set fail-on-source-change: false to only warn.' : ''}`,
        ),
      );
    }
    if (gateFailed) return 1;
  }

  if (baseUnreadableReason && needsBase) {
    if (failOnNewRaw !== 'none') {
      command(
        'error', 'fail-on-new is set but the base branch lockfile could not be read, so new advisories cannot be determined. Failing closed.',
      );
    }
    if (failOnIntegrityChange || failOnSourceChange) {
      command(
        'error', 'The source and integrity checks (fail-on-integrity-change, fail-on-source-change) need the base branch lockfile, which could not be read. Failing closed. Use actions/checkout with fetch-depth: 0, or set compare-base: false to skip pull request comparison.',
      );
    }
    return 2;
  }

  const reasons = current.incompleteReasons ?? (current.status === 'partial' ? ['upstream'] : []);
  if (reasons.includes('unchecked-sources') && current.coverage) {
    command(
      'error', `Not checked: ${describeNotChecked(current.coverage)}. ${NOT_CHECKED_EXPLANATION}. If that is expected (for example, a company npm mirror or git dependencies), set allow-unchecked-sources: true; the packages will still be listed as not checked.`,
    );
    return 2;
  }
  if (reasons.includes('upstream') && !allowPartial) {
    command(
      'error', 'Orvian scan completed with partial or unavailable upstream data. Set allow-partial: true to accept incomplete scans.',
    );
    return 2;
  }

  const totalBreaches = countThresholdBreaches(current, failOnRaw, prodOnly);
  if (totalBreaches > 0) {
    command(
      'error', `Orvian threshold exceeded: ${totalBreaches} advisories at or above "${failOnRaw}".`,
    );
    return 1;
  }

  if (diff) {
    const newBreaches = countNewAdvisoryThresholdBreaches(diff, current, failOnNewRaw, prodOnly);
    if (newBreaches > 0) {
      command(
        'error', `Orvian PR threshold exceeded: ${newBreaches} newly introduced advisories at or above "${failOnNewRaw}".`,
      );
      return 1;
    }
  }

  return 0;
}
