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
  exportMultiLockfileToJson,
  exportMultiLockfileToMarkdown,
  exportMultiLockfileToSarif,
  exportSnapshotToJson,
  exportSnapshotToMarkdown,
  exportSnapshotToSarif,
  mdName,
  mdText,
  type MultiLockfileReportItem,
} from '@orvianlabs/core/exporter';
import {
  ACTION_GUIDANCE,
  applyProdOnlyScope,
  describeNotChecked,
  notCheckedMessage,
} from '@orvianlabs/core/coverage';
import {
  defaultAllowedSourcesFor,
  parseAllowedSources,
  runSourceGate,
  type SourceGateWording,
} from '@orvianlabs/core/gate';
import {
  filterAndSortLockfilePaths,
  LockfileParseError,
  MAX_LOCKFILE_BYTES,
} from '@orvianlabs/core/lockfileParser';
import { runLockfileScan } from '@orvianlabs/core/scanner';
import { normalizeExcludedNamespaces, sanitizeText } from '@orvianlabs/core/security';
import type { ScanSnapshot, SnapshotDiff } from '@orvianlabs/core/types';

import { discoverLockfiles } from '../../packages/cli/src/discoverLockfiles';
import { review, markdown, sarif, historyError } from '../../packages/cli/src/review';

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

// Reports can be configured inside a PR-controlled checkout. Inspect each
// component before creating directories. Rename a private file so an existing
// hard link cannot redirect a write to another file.
async function writeReport(destination: string, content: string) {
  const parent = path.dirname(destination);
  let current = path.parse(destination).root;
  for (const part of destination.slice(current.length).split(path.sep)) {
    current = path.join(current, part);
    const stat = await fs.lstat(current).catch((err: NodeJS.ErrnoException) => {
      if (err.code !== 'ENOENT') throw err;
      return undefined;
    });
    if (!stat) break;
    if (stat.isSymbolicLink() || (current === destination && !stat.isFile())) {
      throw new Error('Refusing symlink or non-file report destination.');
    }
  }
  await fs.mkdir(parent, { recursive: true });
  const dir = await fs.mkdtemp(path.join(parent, '.orvian-'));
  try {
    const temp = path.join(dir, 'report');
    await fs.writeFile(temp, content, { flag: 'wx', mode: 0o600 });
    await fs.rename(temp, destination);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
}

type BaseLockfileResult =
  | { kind: 'ok'; text: string; ref: string }
  | { kind: 'absent'; ref: string }
  | { kind: 'unreadable'; reason: string };

function offlineGitEnv() {
  return { ...process.env, GIT_ALLOW_PROTOCOL: '', GIT_NO_LAZY_FETCH: '1', GIT_TERMINAL_PROMPT: '0' };
}

function gitSucceeds(args: string[], cwd: string): boolean {
  try {
    execFileSync('git', args, { cwd, env: offlineGitEnv(), timeout: 15000, stdio: 'ignore' });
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
  try {
    // Only a successful empty listing proves absence. Missing blobs or
    // unreadable trees must never count as a new file with an empty base.
    const entry = execFileSync('git', ['ls-tree', '-z', ref, '--', lockfileRelPath], {
      cwd, env: offlineGitEnv(), timeout: 15000, encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    if (!entry) return { kind: 'absent', ref };
    if (!/^100(?:644|755) blob /.test(entry)) return { kind: 'unreadable', reason: 'Expected regular base file' };
    const text = execFileSync('git', ['cat-file', 'blob', `${ref}:${lockfileRelPath}`], {
      cwd, env: offlineGitEnv(), timeout: 15000,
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

const MAX_DISCOVERED_LOCKFILES = 50;
/**
 * Auto-detects all target lockfiles when the `lockfile` input is omitted:
 * 1. On PR events with a readable base ref, checks `git diff --name-only <ref>...HEAD` for
 *    all changed supported lockfiles (including nested workspace lockfiles) that still exist
 *    in the workspace (skipping ignored dirs and symlinks).
 * 2. Otherwise discovers all supported lockfiles in the workspace (root + subdirectories).
 */
async function autoDetectActionLockfiles(
  cwd: string,
  baseRef: string | undefined,
  eventName: string | undefined,
): Promise<string[]> {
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
      let diffOut: string;
      try {
        diffOut = execFileSync('git', ['diff', '--name-only', '-z', '--diff-filter=d', `${ref}...HEAD`], {
          cwd, env: offlineGitEnv(), timeout: 15000,
          encoding: 'utf8',
          maxBuffer: 4 * 1024 * 1024,
          stdio: ['ignore', 'pipe', 'ignore'],
        });
      } catch {
        throw new Error('Could not enumerate changed lockfiles. Check checkout history and diff size.');
      }
      const candidates = filterAndSortLockfilePaths(diffOut.split('\0'));
      if (candidates.length > MAX_DISCOVERED_LOCKFILES) {
        throw new Error('More than 50 lockfiles changed. Split the review.');
      }
      // Validate every changed file with the same checks as an explicit input.
      if (candidates.length) return candidates;
    }
  }

  const discovered = await discoverLockfiles(cwd, { maxFiles: MAX_DISCOVERED_LOCKFILES });
  return discovered.length > 0 ? discovered : ['package-lock.json'];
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

  const targets = getInput(env, 'policy-review');
  if (!targets && getInput(env, 'policy-base')) {
    command('error', 'policy-base requires policy-review.');
    return 2;
  }
  if (targets) {
    const pr = env.GITHUB_EVENT_NAME === 'pull_request';
    if (
      !['pull_request', 'schedule', 'workflow_dispatch', 'push'].includes(env.GITHUB_EVENT_NAME ?? '') ||
      (pr && targets !== '.') ||
      !getBoolInput(env, 'local-only')
    ) {
      command(
        'error',
        'Policy review requires local-only: true and a supported event. For pull_request use ".".',
      );
      return 2;
    }
    const failed = (env.ORVIAN_FAILED_CHECKOUTS ?? '').split(/\s+/).filter(Boolean);
    const report = await review(cwd, targets.split(','), pr ? getInput(env, 'policy-base') : undefined, undefined, failed);
    const dir = await fs.mkdtemp(path.join(env.RUNNER_TEMP || os.tmpdir(), 'orvian-'));
    const md = markdown(report);
    for (const [key, file, content] of [
      ['json-report', 'report.json', JSON.stringify(report)],
      ['markdown-report', 'report.md', md],
      ['sarif-report', 'report.sarif', JSON.stringify(sarif(report))],
    ] as const) {
      const dest = path.join(dir, file);
      await fs.writeFile(dest, content, { flag: 'wx', mode: 0o600 });
      await appendOutput(env.GITHUB_OUTPUT, key, dest);
    }
    await appendOutput(env.GITHUB_OUTPUT, 'scan-status', report.code === 2 ? 'partial' : 'complete');
    if (env.GITHUB_STEP_SUMMARY) {
      const notice = '\n\nTruncated. See full report.';
      const summary = Buffer.byteLength(md) > 950000 ? md.slice(0, 450000) + notice : md;
      await fs.appendFile(env.GITHUB_STEP_SUMMARY, summary);
    }
    for (const repo of report.repositories) {
      if (repo.historyUnavailable) command('error', repo.name + ' ' + historyError);
      if ('reason' in repo) command('error', repo.name + ' ' + repo.reason);
      for (const f of repo.findings.slice(0, 10)) {
        log(
          '::' +
            (f.disposition === 'violation' ? 'error' : 'warning') +
            (repo.name === '.' ? ' file=' + f.file : '') +
            '::' +
            escapeCommandData(
              repo.name +
                ' ' +
                f.file +
                ' ' +
                f.rule +
                ' ' +
                f.severity +
                ' ' +
                f.disposition +
                ' ' +
                f.package +
                '@' +
                f.version +
                ' ' +
                f.evidence +
                ' ' +
                f.guidance,
            ),
        );
      }
    }
    log(
      'Local policy review: ' +
        report.complete +
        '/' +
        report.repositories.length +
        ' complete. Advisory lookups skipped.',
    );
    return report.code;
  }
  const explicitLockfileInput = getInput(env, 'lockfile', '');
  const baseRef = env.GITHUB_BASE_REF?.trim();
  const eventName = env.GITHUB_EVENT_NAME?.trim();
  const lockfileTargets = explicitLockfileInput
    ? [explicitLockfileInput]
    : await autoDetectActionLockfiles(cwd, baseRef, eventName);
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

  const workspaceRoot = path.resolve(cwd);
  // The path check below is textual. Also refuse symlinks and anything whose real path
  // leaves the workspace, since pull requests control repository contents.
  const realWorkspace = await fs.realpath(path.resolve(env.GITHUB_WORKSPACE?.trim() || cwd));

  const readValidatedLockfile = async (
    rawInput: string,
  ): Promise<{ ok: true; relLockfile: string; rawLockfile: string } | { ok: false; code: 2 }> => {
    let relLockfile: string;
    try {
      relLockfile = validateSafeRelativePath(rawInput);
    } catch (err) {
      command('error', `${err instanceof Error ? err.message : String(err)}`);
      return { ok: false, code: 2 };
    }

    const resolvedLockfile = path.resolve(cwd, relLockfile);
    if (!resolvedLockfile.startsWith(workspaceRoot + path.sep) && resolvedLockfile !== workspaceRoot) {
      command('error', 'Lockfile path escapes repository workspace.');
      return { ok: false, code: 2 };
    }

    let lockfileStat;
    try {
      lockfileStat = await fs.lstat(resolvedLockfile);
    } catch {
      command('error', `Could not read lockfile at "${relLockfile}".`);
      return { ok: false, code: 2 };
    }
    if (lockfileStat.size > MAX_LOCKFILE_BYTES) {
      command(
        'error',
        `Lockfile error (FILE_TOO_LARGE): "${relLockfile}" exceeds the 15 MB size limit (${(lockfileStat.size / (1024 * 1024)).toFixed(1)} MB).`,
      );
      return { ok: false, code: 2 };
    }
    if (lockfileStat.isSymbolicLink()) {
      command('error', `Lockfile "${relLockfile}" is a symlink; refusing to follow it.`);
      return { ok: false, code: 2 };
    }
    const realLockfile = await fs.realpath(resolvedLockfile);
    if (!realLockfile.startsWith(realWorkspace + path.sep)) {
      command('error', `Lockfile "${relLockfile}" resolves outside the workspace; refusing to read it.`);
      return { ok: false, code: 2 };
    }

    try {
      const rawLockfile = await fs.readFile(realLockfile, 'utf8');
      return { ok: true, relLockfile, rawLockfile };
    } catch {
      command('error', `Could not read lockfile at "${relLockfile}".`);
      return { ok: false, code: 2 };
    }
  };

  const outDir = path.join(env.RUNNER_TEMP || os.tmpdir(), 'orvian-action-reports');


  const jsonPath = getInput(env, 'json-output', path.join(outDir, 'orvian-report.json'));
  const mdPath = getInput(env, 'markdown-output', path.join(outDir, 'orvian-summary.md'));
  const sarifPath = getInput(env, 'sarif-output', path.join(outDir, 'orvian-report.sarif.json'));

  const cache = new RequestCache({ persistence: null });
  // Without a readable base lockfile these checks cannot run, so they fail closed.
  const needsBase =
    failOnNewRaw !== 'none' ||
    failOnIntegrityChange ||
    failOnSourceChange ||
    failOnUnverifiedIntegrity ||
    failOnUncheckedAdvisory;

  const scannedTargets: ScannedLockfileTarget[] = [];
  const multiMode = lockfileTargets.length > 1;
  const tag = (rel: string, msg: string) => (multiMode ? `[${rel}] ${msg}` : msg);

  for (const targetInput of lockfileTargets) {
    const readRes = await readValidatedLockfile(targetInput);
    if (!readRes.ok) return readRes.code;
    const { relLockfile, rawLockfile } = readRes;

    let current: ScanSnapshot;
    try {
      current = await runLockfileScan(rawLockfile, relLockfile, {
        cache,
        fetchImpl: options?.fetchImpl,
        localOnly,
        excludeNamespaces: excludeScopes,
        allowUncheckedSources,
        assumePublicUnresolved,
      });
    } catch (err) {
      if (err instanceof LockfileParseError) {
        command('error', `Lockfile error (${err.code}) in "${relLockfile}": ${sanitizeText(err.message)}`);
        return 2;
      }
      throw err;
    }
    const allowedSources =
      explicitAllowedSources ?? parseAllowedSources(defaultAllowedSourcesFor(current.lockfileFormat));

    let basePartial = false;
    let baseUnchecked = false;
    let diff: SnapshotDiff | null = null;
    let baseUnreadableReason: string | undefined;

    if (compareBase && (eventName === 'pull_request' || eventName === 'pull_request_target')) {
      const base = readGitBaseLockfile(baseRef, relLockfile, cwd);
      if (base.kind === 'unreadable') {
        baseUnreadableReason = base.reason;
        const message = tag(
          relLockfile,
          `Could not compare against the base branch: ${base.reason}. The base lockfile must be readable for pull request comparisons; use actions/checkout with fetch-depth: 0.`,
        );
        command(needsBase ? 'error' : 'warning', message);
      } else {
        if (base.kind === 'absent') {
          command('notice', tag(relLockfile, `${relLockfile} does not exist on ${base.ref}; every dependency counts as new.`));
        }
        try {
          const baseline = await runLockfileScan(
            base.kind === 'ok' ? base.text : EMPTY_LOCKFILE,
            base.kind === 'ok' ? relLockfile : 'package-lock.json',
            {
              cache,
              fetchImpl: options?.fetchImpl,
              localOnly,
              excludeNamespaces: excludeScopes,
              allowUncheckedSources,
              assumePublicUnresolved,
            },
          );
          basePartial = baseline.status === 'partial';
          baseUnchecked = baseline.incompleteReasons?.includes('unchecked-sources') ?? false;
          diff = compareSnapshots(baseline, current);
        } catch (err) {
          baseUnreadableReason = `the base lockfile could not be parsed (${sanitizeText(err instanceof Error ? err.message : String(err))})`;
          command(
            needsBase ? 'error' : 'warning',
            tag(relLockfile, `Could not compare against the base branch: ${baseUnreadableReason}.`),
          );
        }
      }
    }

    scannedTargets.push({ relLockfile, current, diff, baseUnreadableReason, allowedSources, basePartial, baseUnchecked, messages: [] });
  }

  const reportItems: MultiLockfileReportItem[] = scannedTargets.map((t) => ({
    path: t.relLockfile,
    snapshot: t.current,
    diff: t.diff,
  }));

  const jsonContent = multiMode
    ? exportMultiLockfileToJson(reportItems, undefined, { prodOnly })
    : exportSnapshotToJson(scannedTargets[0]!.current, scannedTargets[0]!.diff, undefined, { prodOnly });
  const mdContent = multiMode
    ? exportMultiLockfileToMarkdown(reportItems, { prodOnly })
    : exportSnapshotToMarkdown(scannedTargets[0]!.current, scannedTargets[0]!.diff, undefined, { prodOnly });
  await writeReport(path.resolve(cwd, jsonPath), jsonContent);
  await writeReport(path.resolve(cwd, mdPath), mdContent);

  let writtenSarif = '';
  if (generateSarif) {
    const sarifContent = multiMode
      ? exportMultiLockfileToSarif(reportItems, { prodOnly })
      : exportSnapshotToSarif(scannedTargets[0]!.current, { prodOnly });
    const resolvedSarif = path.resolve(cwd, sarifPath);
    await writeReport(resolvedSarif, sarifContent);
    writtenSarif = resolvedSarif;
  }

  const scopedSnapshots = scannedTargets.map((t) =>
    prodOnly ? applyProdOnlyScope(t.current).snapshot : t.current,
  );
  const totalDeps = scopedSnapshots.reduce((sum, s) => sum + s.stats.totalDependencies, 0);
  const totalVulns = scopedSnapshots.reduce((sum, s) => sum + s.stats.totalVulnerabilities, 0);
  const totalNewAdv = scannedTargets.reduce((sum, t) => sum + (t.diff?.summary.newAdvisories ?? 0), 0);
  const combinedStatus = scannedTargets.some((t) => t.current.status === 'partial' || t.basePartial || t.baseUnreadableReason) ? 'partial' : 'complete';
  const anyBaseCompared = scannedTargets.some((t) => Boolean(t.diff));

  const ghOutput = env.GITHUB_OUTPUT;
  await appendOutput(ghOutput, 'json-report', path.resolve(cwd, jsonPath));
  await appendOutput(ghOutput, 'markdown-report', path.resolve(cwd, mdPath));
  await appendOutput(ghOutput, 'sarif-report', writtenSarif);
  await appendOutput(ghOutput, 'vulnerability-count', String(totalVulns));
  await appendOutput(ghOutput, 'new-advisory-count', String(totalNewAdv));
  await appendOutput(ghOutput, 'scan-status', combinedStatus);
  await appendOutput(ghOutput, 'base-compared', anyBaseCompared ? 'true' : 'false');

  if (multiMode) {
    log(
      `Orvian scanned ${scannedTargets.length} lockfiles (${totalDeps} dependencies, ${totalVulns} advisories, status: ${combinedStatus}).`,
    );
  } else {
    const single = scopedSnapshots[0]!;
    log(
      `Orvian scanned ${single.stats.totalDependencies} ${single.stats.totalDependencies === 1 ? 'dependency' : 'dependencies'} (${single.stats.totalVulnerabilities} advisories, status: ${single.status}).`,
    );
  }

  // Evaluate annotations and exit codes across all scanned lockfiles.
  let hasFailExit1 = false;
  let hasIncompleteExit2 = false;

  for (const { relLockfile, current, diff, baseUnreadableReason, basePartial, baseUnchecked, allowedSources, messages } of scannedTargets) {
    if (diff && diff.summary.sourceChanges > 0) {
      command(
        'warning',
        tag(
          relLockfile,
          `${diff.summary.sourceChanges} dependency source or integrity change${diff.summary.sourceChanges === 1 ? '' : 's'} compared with the base branch. See the job summary.`,
        ),
      );
    }

    const scriptChanges = diff?.metadataChanges.filter((c) => c.kind === 'install_script_changed') ?? [];
    if (scriptChanges.length > 0) {
      command(
        'warning',
        tag(
          relLockfile,
          `Install scripts added or changed compared with the base branch: ${scriptChanges
            .map((c) => `${c.packageName}@${c.relevantVersion}`)
            .join(', ')}. They run on install; review them before merging. See the job summary.`,
        ),
      );
    }

    const lockfileIssueCount = current.lockfileIssues?.length ?? 0;
    if (lockfileIssueCount > 0) {
      command(
        'error',
        tag(
          relLockfile,
          `Orvian found ${lockfileIssueCount} lockfile source finding${lockfileIssueCount === 1 ? '' : 's'}: the lockfile does not match what the package manager would install. See the job summary.`,
        ),
      );
      hasFailExit1 = true;
      continue;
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
      for (const message of gate.messages) {
        command(message.level, tag(relLockfile, message.text));
        messages.push(message.text);
      }
      if (gate.failed) {
        hasFailExit1 = true;
        continue;
      }
      if (gate.unchecked) {
        hasIncompleteExit2 = true;
        continue;
      }
    }

    if (basePartial && (baseUnchecked || !allowPartial)) {
      command('error', tag(relLockfile, 'Base scan incomplete. Check source coverage and upstream availability.'));
      hasIncompleteExit2 = true;
    }

    if (baseUnreadableReason && needsBase) {
      if (failOnNewRaw !== 'none') {
        command(
          'error',
          tag(
            relLockfile,
            'fail-on-new is set but the base branch lockfile could not be read, so new advisories cannot be determined. Failing closed.',
          ),
        );
      }
      if (failOnIntegrityChange || failOnSourceChange || failOnUnverifiedIntegrity) {
        command(
          'error',
          tag(
            relLockfile,
            'The source and integrity checks (fail-on-integrity-change, fail-on-source-change, fail-on-unverified-integrity) need the base branch lockfile, which could not be read. Failing closed. Use actions/checkout with fetch-depth: 0, or set compare-base: false to skip pull request comparison.',
          ),
        );
      }
      hasIncompleteExit2 = true;
      continue;
    }

    const reasons = current.incompleteReasons ?? (current.status === 'partial' ? ['upstream'] : []);
    if (reasons.includes('unchecked-sources') && current.coverage) {
      command('error', tag(relLockfile, notCheckedMessage(current.coverage, current, ACTION_GUIDANCE)));
      hasIncompleteExit2 = true;
      continue;
    }
    if (reasons.includes('upstream') && !allowPartial) {
      command(
        'error',
        tag(
          relLockfile,
          'Orvian scan completed with partial or unavailable upstream data. Set allow-partial: true to accept incomplete scans.',
        ),
      );
      hasIncompleteExit2 = true;
      continue;
    }

    const totalBreaches = countThresholdBreaches(current, failOnRaw, prodOnly);
    if (totalBreaches > 0) {
      messages.push(`OSV matches at or above ${failOnRaw}: ${totalBreaches}`);
      command(
        'error',
        tag(relLockfile, `Orvian threshold exceeded: ${totalBreaches} advisories at or above "${failOnRaw}".`),
      );
      hasFailExit1 = true;
      continue;
    }

    if (diff) {
      const newBreaches = countNewAdvisoryThresholdBreaches(diff, current, failOnNewRaw, prodOnly);
      if (newBreaches > 0) {
        messages.push(`New OSV matches at or above ${failOnNewRaw}: ${newBreaches}`);
        command(
          'error',
          tag(relLockfile, `Orvian PR threshold exceeded: ${newBreaches} newly introduced advisories at or above "${failOnNewRaw}".`),
        );
        hasFailExit1 = true;
        continue;
      }
    }
  }

  const code = hasFailExit1 ? 1 : hasIncompleteExit2 ? 2 : 0;
  if (writeSummary && env.GITHUB_STEP_SUMMARY) {
    await fs.appendFile(env.GITHUB_STEP_SUMMARY, jobSummary(scannedTargets, code, mdContent), 'utf8');
  }
  return code;
}

interface ScannedLockfileTarget {
  relLockfile: string;
  current: ScanSnapshot;
  diff: SnapshotDiff | null;
  baseUnreadableReason?: string;
  allowedSources: Set<string>;
  basePartial: boolean;
  baseUnchecked: boolean;
  messages: string[];
}

function jobSummary(scannedTargets: ScannedLockfileTarget[], code: 0 | 1 | 2, mdContent: string): string {
  const findings: string[] = [];
  const gaps = new Set<string>();
  const localOnly = scannedTargets[0]?.current.localOnly;
  if (localOnly) gaps.add('Local-only run. OSV and npm lookups were skipped.');
  for (const { relLockfile, current, diff, baseUnreadableReason, messages, basePartial } of scannedTargets) {
    const prefix = scannedTargets.length > 1 ? `${mdName(relLockfile)} — ` : '';
    const gap = (message: string) => gaps.add(prefix + message);
    if (baseUnreadableReason) gap('Base comparison unavailable. Check the base ref and fetch-depth: 0.');
    if (basePartial) gap('Base scan was partial. Advisory changes may be incomplete.');
    if (current.incompleteReasons?.includes('upstream')) gap('Some OSV or npm lookups failed.');
    if (current.coverage?.notChecked) gap(`Not checked: ${describeNotChecked(current.coverage)}`);
    if (current.coverage?.assumedPublic) gap(`Assumed public: ${current.coverage.assumedPublic}`);
    if (current.coverage?.excludedByScope) gap(`Excluded by scope: ${current.coverage.excludedByScope}`);
    if (diff?.advisoriesNoLongerChecked?.length) gap(`Advisories no longer checked: ${diff.advisoriesNoLongerChecked.length}`);
    if (!localOnly && diff?.unavailableMetadataComparisons) gap(`npm metadata comparisons unavailable: ${diff.unavailableMetadataComparisons}`);
    if (diff?.unverifiedIntegrityUpgrades.length) gap('Stronger integrity hashes could not be verified.');
    const highlights: string[] = [];
    if (current.lockfileIssues?.length) highlights.push(`Lockfile source findings: ${current.lockfileIssues.length}`);
    if (current.vulnerabilities.length) highlights.push(`OSV matches: ${current.vulnerabilities.length}`);
    if (diff) {
      const { newAdvisories, sourceChanges, metadataChanges } = diff.summary;
      if (newAdvisories) highlights.push(`New OSV matches: ${newAdvisories}`);
      if (sourceChanges) highlights.push(`Source or integrity changes: ${sourceChanges}`);
      if (metadataChanges) highlights.push(`Informational npm changes: ${metadataChanges}`);
      if (diff.summary.addedDependencies) highlights.push(`Added: ${diff.summary.addedDependencies}`);
      if (diff.summary.removedDependencies) highlights.push(`Removed: ${diff.summary.removedDependencies}`);
      if (diff.summary.versionChanges > 3) highlights.push(`Version changes: ${diff.summary.versionChanges}`);
      for (const change of diff.dependencyChanges) {
        if (change.kind === 'version_changed' && diff.summary.versionChanges <= 3) {
          highlights.push(`${mdName(change.packageName)} ${mdName(change.previousValue)} → ${mdName(change.currentValue)}`);
        }
      }
    }
    if (highlights.length) findings.push(prefix + highlights.join(' · '));
    for (const message of messages) findings.push(prefix + mdText(message));
  }

  const result = ['Passed configured checks', 'Failed configured checks', 'Review incomplete'][code];
  const compared = scannedTargets.filter((t) => t.diff).length;
  const scope = compared ? `Lockfiles compared with base: ${compared} of ${scannedTargets.length}.` : 'Inventory only. No base comparison.';
  const lines = [`## Orvian — ${result} (exit ${code})`, '', scope, ''];
  for (const finding of findings) lines.push(`- ${finding}`);
  if (gaps.size) lines.push('', '**Coverage limits**', '', ...Array.from(gaps, (gap) => `- ${gap}`));
  lines.push('', '<details><summary>Full dependency report</summary>', '', mdContent, '', '</details>', '');
  return lines.join('\n');
}
