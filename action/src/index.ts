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
import { compareSnapshots } from '@orvianlabs/core/diffEngine';
import {
  exportSnapshotToJson,
  exportSnapshotToMarkdown,
  exportSnapshotToSarif,
} from '@orvianlabs/core/exporter';
import { ACTION_GUIDANCE, notCheckedMessage } from '@orvianlabs/core/coverage';
import {
  defaultAllowedSourcesFor,
  parseAllowedSources,
  runSourceGate,
  type SourceGateWording,
} from '@orvianlabs/core/gate';
import {
  LockfileParseError,
  MAX_LOCKFILE_BYTES,
  SUPPORTED_LOCKFILE_NAMES,
} from '@orvianlabs/core/lockfileParser';
import { runLockfileScan } from '@orvianlabs/core/scanner';
import { normalizeExcludedNamespaces, sanitizeText } from '@orvianlabs/core/security';
import type { SnapshotDiff } from '@orvianlabs/core/types';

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

const SUPPORTED_LOCKFILE_BASENAMES = new Set<string>(SUPPORTED_LOCKFILE_NAMES);

/**
 * Auto-detects a lockfile when the `lockfile` input is omitted:
 * 1. On PR events with a readable base ref, checks `git diff --name-only <ref>...HEAD` for
 *    changed supported lockfiles that exist in the workspace (preferring root-level ones).
 * 2. Otherwise checks root `package-lock.json`, `pnpm-lock.yaml`, and `yarn.lock` in order.
 */
async function autoDetectActionLockfile(
  cwd: string,
  baseRef: string | undefined,
  eventName: string | undefined,
): Promise<string> {
  if (
    (eventName === 'pull_request' || eventName === 'pull_request_target') &&
    baseRef &&
    SAFE_GIT_REF_RE.test(baseRef) &&
    !baseRef.startsWith('-') &&
    !baseRef.includes('..')
  ) {
    const ref = [`origin/${baseRef}`, baseRef].find((candidate) =>
      gitSucceeds(['rev-parse', '--verify', '--quiet', `${candidate}^{commit}`], cwd),
    );
    if (ref) {
      try {
        const diffOut = execFileSync('git', ['diff', '--name-only', `${ref}...HEAD`], {
          cwd,
          encoding: 'utf8',
          maxBuffer: 4 * 1024 * 1024,
          stdio: ['ignore', 'pipe', 'ignore'],
        });
        const changed = diffOut
          .split(/\r?\n/)
          .map((line) => line.trim())
          .filter((line) => line && SUPPORTED_LOCKFILE_BASENAMES.has(path.posix.basename(line)))
          .sort((a, b) => {
            const depthDiff = a.split('/').length - b.split('/').length;
            if (depthDiff !== 0) return depthDiff;
            return a.localeCompare(b);
          });
        for (const rel of changed) {
          try {
            const cleaned = validateSafeRelativePath(rel);
            const stat = await fs.lstat(path.resolve(cwd, cleaned));
            if (stat.isFile() && !stat.isSymbolicLink()) return cleaned;
          } catch {
            // deleted or unsafe; skip
          }
        }
      } catch {
        // Fall through to workspace detection.
      }
    }
  }

  for (const name of SUPPORTED_LOCKFILE_NAMES) {
    try {
      const stat = await fs.lstat(path.resolve(cwd, name));
      if (stat.isFile() || stat.isSymbolicLink()) return name;
    } catch {
      // try next supported lockfile
    }
  }

  return 'package-lock.json';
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

const ACTION_GATE_WORDING: SourceGateWording = {
  allowedSources: 'allowed-sources',
  baseline: 'the base branch',
  integrityOff: 'Set fail-on-integrity-change: false to only warn.',
  sourceOff: 'Set fail-on-source-change: false to only warn.',
  unverifiedOn: 'Set fail-on-unverified-integrity: true to fail on this.',
  unverifiedOff: 'Set fail-on-unverified-integrity: false to only warn.',
  uncheckedOff: 'Set allow-unchecked-sources: true to accept this.',
  uncheckedAdvisoryOff: 'Set fail-on-unchecked-advisory: false to only warn.',
};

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

  const explicitLockfileInput = getInput(env, 'lockfile', '');
  const baseRef = env.GITHUB_BASE_REF?.trim();
  const eventName = env.GITHUB_EVENT_NAME?.trim();
  const lockfileInput = explicitLockfileInput || (await autoDetectActionLockfile(cwd, baseRef, eventName));
  const failOnRaw = getInput(env, 'fail-on', 'none').toLowerCase();
  const failOnNewRaw = getInput(env, 'fail-on-new', 'none').toLowerCase();
  const prodOnly = getBoolInput(env, 'prod-only', false);
  const localOnly = getBoolInput(env, 'local-only', false);
  const allowPartial = getBoolInput(env, 'allow-partial', false);
  const allowUncheckedSources = getBoolInput(env, 'allow-unchecked-sources', false);
  const assumePublicUnresolved = getBoolInput(env, 'assume-public-unresolved', false);
  const compareBase = getBoolInput(env, 'compare-base', true);
  const writeSummary = getBoolInput(env, 'write-summary', true);
  const generateSarif = getBoolInput(env, 'generate-sarif', false);
  const excludeScopes = normalizeExcludedNamespaces(getInput(env, 'exclude-scopes', ''));
  const failOnIntegrityChange = getBoolInput(env, 'fail-on-integrity-change', true);
  const failOnSourceChange = getBoolInput(env, 'fail-on-source-change', true);
  const failOnUnverifiedIntegrity = getBoolInput(env, 'fail-on-unverified-integrity', false);
  const failOnUncheckedAdvisory = getBoolInput(env, 'fail-on-unchecked-advisory', true);
  const explicitAllowedSourcesRaw = getInput(env, 'allowed-sources', '');
  let explicitAllowedSources: Set<string> | undefined;
  if (explicitAllowedSourcesRaw) {
    try {
      explicitAllowedSources = parseAllowedSources(explicitAllowedSourcesRaw);
    } catch (err) {
      command('error', err instanceof Error ? err.message : String(err));
      return 2;
    }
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
    assumePublicUnresolved,
  });

  const allowedSources =
    explicitAllowedSources ?? parseAllowedSources(defaultAllowedSourcesFor(current.lockfileFormat));

  let diff: SnapshotDiff | null = null;
  let baseUnreadableReason: string | undefined;

  // Without a readable base lockfile these checks cannot run, so they fail closed.
  const needsBase =
    failOnNewRaw !== 'none' ||
    failOnIntegrityChange ||
    failOnSourceChange ||
    failOnUnverifiedIntegrity ||
    failOnUncheckedAdvisory;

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
          base.kind === 'ok' ? path.basename(relLockfile) : 'package-lock.json',
          {
            cache,
            fetchImpl: options?.fetchImpl,
            localOnly,
            excludeNamespaces: excludeScopes,
            allowUncheckedSources,
            assumePublicUnresolved,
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

  // Install scripts run on npm install, so a pull request that adds or changes one is worth
  // a visible annotation, not only a line in the job summary. It is a warning, not a failure.
  const scriptChanges = diff?.metadataChanges.filter((c) => c.kind === 'install_script_changed') ?? [];
  if (scriptChanges.length > 0) {
    command(
      'warning', `Install scripts added or changed compared with the base branch: ${scriptChanges
        .map((c) => `${c.packageName}@${c.relevantVersion}`)
        .join(', ')}. They run on npm install; review them before merging. See the job summary.`,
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
    const gate = runSourceGate(
      diff,
      current,
      {
        allowedSources,
        failOnIntegrityChange,
        failOnSourceChange,
        failOnUnverifiedIntegrity,
        allowUncheckedSources,
        failOnUncheckedAdvisory,
      },
      ACTION_GATE_WORDING,
    );
    for (const message of gate.messages) command(message.level, message.text);
    if (gate.failed) return 1;
    if (gate.unchecked) return 2;
  }

  if (baseUnreadableReason && needsBase) {
    if (failOnNewRaw !== 'none') {
      command(
        'error', 'fail-on-new is set but the base branch lockfile could not be read, so new advisories cannot be determined. Failing closed.',
      );
    }
    if (failOnIntegrityChange || failOnSourceChange || failOnUnverifiedIntegrity) {
      command(
        'error', 'The source and integrity checks (fail-on-integrity-change, fail-on-source-change, fail-on-unverified-integrity) need the base branch lockfile, which could not be read. Failing closed. Use actions/checkout with fetch-depth: 0, or set compare-base: false to skip pull request comparison.',
      );
    }
    return 2;
  }

  const reasons = current.incompleteReasons ?? (current.status === 'partial' ? ['upstream'] : []);
  if (reasons.includes('unchecked-sources') && current.coverage) {
    command(
      'error', notCheckedMessage(current.coverage, current, ACTION_GUIDANCE),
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
