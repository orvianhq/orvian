import { execFileSync } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  countNewAdvisoryThresholdBreaches,
  countThresholdBreaches,
  isValidFailThreshold,
} from '@orvian/core/formatters';
import { RequestCache } from '@orvian/core/cache';
import { compareSnapshots } from '@orvian/core/diffEngine';
import {
  exportSnapshotToJson,
  exportSnapshotToMarkdown,
  exportSnapshotToSarif,
} from '@orvian/core/exporter';
import { runLockfileScan } from '@orvian/core/scanner';
import { normalizeExcludedNamespaces } from '@orvian/core/security';
import type { SnapshotDiff } from '@orvian/core/types';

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

function readGitBaseLockfile(baseRef: string, lockfileRelPath: string, cwd: string): string | null {
  if (!SAFE_GIT_REF_RE.test(baseRef) || baseRef.startsWith('-') || baseRef.includes('..')) {
    return null;
  }
  const candidates = [`origin/${baseRef}:${lockfileRelPath}`, `${baseRef}:${lockfileRelPath}`];
  for (const spec of candidates) {
    try {
      return execFileSync('git', ['show', spec], {
        cwd,
        encoding: 'utf8',
        maxBuffer: 20 * 1024 * 1024,
        stdio: ['ignore', 'pipe', 'ignore'],
      });
    } catch {
      // Try next candidate
    }
  }
  return null;
}

async function appendOutput(filePath: string | undefined, key: string, value: string): Promise<void> {
  if (!filePath) return;
  await fs.appendFile(filePath, `${key}=${value}\n`, 'utf8');
}

export async function runGitHubAction(options?: {
  env?: ActionEnv;
  cwd?: string;
  fetchImpl?: typeof fetch;
  log?: (msg: string) => void;
}): Promise<number> {
  const env = options?.env ?? process.env;
  const cwd = options?.cwd ?? process.cwd();
  const log = options?.log ?? ((m) => process.stdout.write(`${m}\n`));

  const lockfileInput = getInput(env, 'lockfile', 'package-lock.json');
  const failOnRaw = getInput(env, 'fail-on', 'none').toLowerCase();
  const failOnNewRaw = getInput(env, 'fail-on-new', 'none').toLowerCase();
  const prodOnly = getBoolInput(env, 'prod-only', false);
  const localOnly = getBoolInput(env, 'local-only', false);
  const allowPartial = getBoolInput(env, 'allow-partial', false);
  const compareBase = getBoolInput(env, 'compare-base', true);
  const writeSummary = getBoolInput(env, 'write-summary', true);
  const generateSarif = getBoolInput(env, 'generate-sarif', false);
  const excludeScopes = normalizeExcludedNamespaces(getInput(env, 'exclude-scopes', ''));

  if (!isValidFailThreshold(failOnRaw)) {
    log(`::error::Invalid fail-on threshold "${failOnRaw}". Use critical, high, medium, low or none.`);
    return 2;
  }
  if (!isValidFailThreshold(failOnNewRaw)) {
    log(`::error::Invalid fail-on-new threshold "${failOnNewRaw}". Use critical, high, medium, low or none.`);
    return 2;
  }

  let relLockfile: string;
  try {
    relLockfile = validateSafeRelativePath(lockfileInput);
  } catch (err) {
    log(`::error::${err instanceof Error ? err.message : String(err)}`);
    return 2;
  }

  const resolvedLockfile = path.resolve(cwd, relLockfile);
  const workspaceRoot = path.resolve(cwd);
  if (!resolvedLockfile.startsWith(workspaceRoot + path.sep) && resolvedLockfile !== workspaceRoot) {
    log('::error::Lockfile path escapes repository workspace.');
    return 2;
  }

  let rawLockfile: string;
  try {
    rawLockfile = await fs.readFile(resolvedLockfile, 'utf8');
  } catch {
    log(`::error::Could not read lockfile at "${relLockfile}".`);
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
  });

  let diff: SnapshotDiff | null = null;
  const baseRef = env.GITHUB_BASE_REF?.trim();
  const eventName = env.GITHUB_EVENT_NAME?.trim();

  if (compareBase && eventName === 'pull_request' && baseRef) {
    const baseRaw = readGitBaseLockfile(baseRef, relLockfile, cwd);
    if (baseRaw) {
      const baseline = await runLockfileScan(baseRaw, path.basename(relLockfile), {
        cache,
        fetchImpl: options?.fetchImpl,
        localOnly,
        excludeNamespaces: excludeScopes,
      });
      diff = compareSnapshots(baseline, current);
    } else {
      log(
        `::notice::Base lockfile "${relLockfile}" could not be read from "${baseRef}". Running standalone scan (ensure actions/checkout uses fetch-depth: 0 for PR diffs).`,
      );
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

  log(
    `Orvian scanned ${current.stats.totalDependencies} dependencies (${current.stats.totalVulnerabilities} advisories, status: ${current.status}).`,
  );

  const lockfileIssueCount = current.lockfileIssues?.length ?? 0;
  if (lockfileIssueCount > 0) {
    log(
      `::error::Orvian found ${lockfileIssueCount} lockfile source finding${lockfileIssueCount === 1 ? '' : 's'}: the lockfile does not match what npm would install. See the job summary.`,
    );
    return 1;
  }

  if (current.status === 'partial' && !allowPartial) {
    log(
      '::error::Orvian scan completed with partial or unavailable upstream data. Set allow-partial: true to accept incomplete scans.',
    );
    return 2;
  }

  const totalBreaches = countThresholdBreaches(current, failOnRaw, prodOnly);
  if (totalBreaches > 0) {
    log(
      `::error::Orvian threshold exceeded: ${totalBreaches} advisories at or above "${failOnRaw}".`,
    );
    return 1;
  }

  if (diff) {
    const newBreaches = countNewAdvisoryThresholdBreaches(diff, current, failOnNewRaw, prodOnly);
    if (newBreaches > 0) {
      log(
        `::error::Orvian PR threshold exceeded: ${newBreaches} newly introduced advisories at or above "${failOnNewRaw}".`,
      );
      return 1;
    }
  }

  return 0;
}

const isMain =
  typeof process !== 'undefined' &&
  process.argv[1] &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isMain) {
  runGitHubAction().then((code) => {
    process.exitCode = code;
  });
}
