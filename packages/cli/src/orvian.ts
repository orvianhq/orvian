import { review, markdown, sarif } from './review';
import fs from 'node:fs/promises';
import path from 'node:path';
import { BRAND } from '@orvianlabs/core/brand';
import { RequestCache } from '@orvianlabs/core/cache';
import { compareSnapshots } from '@orvianlabs/core/diffEngine';
import {
  exportMultiLockfileToJson,
  exportMultiLockfileToMarkdown,
  exportMultiLockfileToSarif,
  exportSnapshotToJson,
  exportSnapshotToMarkdown,
  exportSnapshotToSarif,
  type MultiLockfileReportItem,
} from '@orvianlabs/core/exporter';
import { discoverLockfiles } from './discoverLockfiles';
import { InitAgentsError, parseAgentList } from './initAgents';
import {
  describeProject,
  detectProject,
  planAgents,
  planClaudeHook,
  planWorkflow,
  writeChanges,
  type PlannedChange,
} from './initProject';
import {
  LockfileParseError,
  MAX_LOCKFILE_BYTES,
  SUPPORTED_LOCKFILE_NAMES,
} from '@orvianlabs/core/lockfileParser';

const MAX_SNAPSHOT_BYTES = 64 * 1024 * 1024;
import { runLockfileScan } from '@orvianlabs/core/scanner';
import { normalizeExcludedNamespaces, sanitizeText } from '@orvianlabs/core/security';
import { normalizeStoredSnapshot } from '@orvianlabs/core/storage';
import { validateSnapshot } from '@orvianlabs/core/snapshotSchema';
import { CLI_GUIDANCE, notCheckedMessage } from '@orvianlabs/core/coverage';
import {
  defaultAllowedSourcesFor,
  parseAllowedSources,
  runSourceGate,
  type SourceGateWording,
} from '@orvianlabs/core/gate';
import type { ScanProgress, ScanSnapshot } from '@orvianlabs/core/types';
import {
  countNewAdvisoryThresholdBreaches,
  countThresholdBreaches,
  formatDiffTable,
  formatScanTable,
  isValidFailThreshold,
  type FailThreshold,
} from '@orvianlabs/core/formatters';

export interface CliIo {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  fetchImpl?: typeof fetch;
  cwd?: string;
  /**
   * Whether stderr is attached to an interactive terminal. When true, long-running
   * scans render a transient single-line progress status cleared on completion.
   * When false (CI / piped stderr), plain newline progress lines are emitted only
   * for longer scans without carriage returns or ANSI escape codes.
   */
  isStderrTTY?: boolean;
  /**
   * Delay in milliseconds before emitting CLI scan progress to stderr.
   * Defaults to 2000ms so fast scans remain quiet.
   */
  progressDelayMs?: number;
  /**
   * Asks a yes/no question. Undefined when no one can answer (stdin is not a
   * terminal): commands that need confirmation then require --yes.
   */
  confirm?: (question: string) => Promise<boolean>;
}

interface SnapshotEnvelope {
  kind: 'orvian-snapshot';
  schemaVersion: 1;
  snapshot: ScanSnapshot;
}

interface MultiSnapshotEnvelope {
  kind: 'orvian-multi-snapshot';
  schemaVersion: 1;
  snapshots: Record<string, ScanSnapshot>;
}

type LoadedBaseline =
  | { kind: 'single'; snapshot: ScanSnapshot }
  | { kind: 'multi'; snapshots: Record<string, ScanSnapshot> };

const EMPTY_LOCKFILE_TEXT = JSON.stringify({ lockfileVersion: 3, packages: { '': {} } });

const HELP_TEXT = `${BRAND.name} CLI (${BRAND.version})
Static dependency inventory, vulnerability analysis and snapshot comparison.

Usage:
  orvian scan [options]
  orvian review json|markdown --osv [--exclude-scope LIST] DIR ...  (queries OSV)
  orvian review json|markdown|sarif [--base SHA] DIR[@previousSHA] ...  (offline, committed HEAD and .orvian.json)
  orvian snapshot [options]
  orvian compare <baseline.json> [current.json | --lockfile <path>] [options]
  orvian diff <baseline.json> [current.json | --lockfile <path>] [options]
  orvian init [--dry-run] [--yes]
  orvian init github | agents [--dry-run] [--yes]
  orvian --help | --version

Commands:
  scan       Parse a lockfile (package-lock.json, pnpm-lock.yaml, yarn.lock),
             match OSV advisories and inspect npm metadata
  snapshot   Capture a full JSON snapshot file for deterministic comparison
  compare    Compare a baseline snapshot against a newer snapshot or lockfile
             (alias: diff)
  init       Set up a project in one step: a GitHub workflow running the Orvian
             Action and instructions for AI coding agents; with --hook, also a
             Claude Code hook that scans when lockfiles change. Shows
             one combined diff and asks once; changes nothing already set up
  init github
             Only the workflow: .github/workflows/orvian.yml, pinned to a release
             commit, with read-only permissions
  init agents
             Only the agent instructions (CLAUDE.md for Claude Code, AGENTS.md for
             Codex, .agents/rules/orvian.md for Antigravity). Only the Orvian
             section is changed

Options:
  --lockfile <path>          Path to a single lockfile (package-lock.json, pnpm-lock.yaml or
                             yarn.lock). When omitted, discovers all lockfiles in the current
                             directory and workspace subdirectories (skipping node_modules,
                             .git, dist and vendor)
  --format <fmt>             Output format: table | json | markdown | sarif (scan)
                             or table | json | markdown (compare)
  --output <file>            Write output to file instead of stdout
  --fail-on <level>          Exit 1 on advisory >= critical|high|medium|low|none (default: none)
  --fail-on-new <level>      Exit 1 on newly introduced advisory >= level (compare)
  --prod-only                Scope summary counts, tables, JSON/Markdown/SARIF exports and
                             thresholds to what npm ci --omit=dev installs (production and
                             optional; excludes dev)
  --local-only               Parse lockfile locally with zero external API requests
  --exclude-scope <scopes>   Comma-separated scopes/prefixes to skip externally (e.g. @internal)
  --allow-partial            Exit 0 instead of 2 if upstream APIs return partial/unavailable data
  --allow-unchecked-sources  Accept packages that cannot be checked (registry mirrors, git,
                             file, no resolved URL); they are still listed as not checked
  --assume-public-unresolved Check lockfile entries that record no source (no resolved URL)
                             as registry.npmjs.org packages: their names and versions are
                             sent to OSV and npm, and results are labelled assumed public.
                             Only use it if every such package is public.
  -h, --help                 Show this help text
  -v, --version              Show CLI version

Init options:
  --dry-run                  Show the changes and write nothing
  --yes                      Write without asking (required when not run in a terminal)
  --agent <list>             Comma-separated: claude, codex, antigravity (init agents
                             default: all; init default: the agent files that exist,
                             or all if none do)
  --hook                     Also add the Claude Code hook to .claude/settings.json (init
                             only; never added without this flag, also not with --yes)

Compare options (source and integrity checks, as in the GitHub Action):
  --allowed-sources <hosts>  Comma-separated hosts that changed or newly added dependencies
                             may resolve from (default: registry.npmjs.org). Add your
                             registry mirror here. Plain http sources are never allowed.
  --fail-on-integrity-change Exit 1 if a package keeps its version but its integrity changes,
                             gains another hash for an algorithm it already had, is removed
                             or is downgraded to a weaker algorithm only (default: on)
  --no-fail-on-integrity-change
                             Only warn about those integrity changes
  --fail-on-source-change    Exit 1 if a changed or newly added dependency resolves from a
                             source not in --allowed-sources (default: on)
  --no-fail-on-source-change Only warn about those sources
  --fail-on-unverified-integrity
                             Exit 1, instead of warning, if a package keeps its version but
                             its integrity gains a stronger hash algorithm that could not be
                             checked against the npm registry (--local-only, or not resolved
                             from registry.npmjs.org). Default: warn only
  --fail-on-unchecked-advisory
                             Exit 1 if an advisory of the baseline could not be looked up
                             again, for example because its package moved to a source that
                             is not checked (default: on; not waived by
                             --allow-unchecked-sources)
  --no-fail-on-unchecked-advisory
                             Only warn about those advisories

Exit codes:
  0  Completed without exceeding failure thresholds
  1  Failure threshold exceeded (--fail-on or --fail-on-new), the lockfile does not
     match what npm would install (lockfile source findings), or compare found an
     integrity change, a source not in --allowed-sources, or a baseline advisory that
     is no longer checked
  2  Invalid usage, unreadable lockfile, or incomplete scan (upstream failures unless
     --allow-partial; unchecked packages unless --allow-unchecked-sources)
`;

function reportLockfileIssues(snapshot: ScanSnapshot, io: CliIo): boolean {
  const count = snapshot.lockfileIssues?.length ?? 0;
  if (count === 0) return false;
  io.stderr(
    `Lockfile source findings: ${count}. Review the reported entries against trusted registry metadata before merging.\n`,
  );
  return true;
}

/**
 * Returns an exit message when the scan is incomplete in a way the user has not accepted.
 * --allow-partial only waives upstream API failures; unchecked sources need
 * --allow-unchecked-sources (which is applied during the scan itself).
 */
function incompleteMessage(snapshot: ScanSnapshot, allowPartial: boolean): string | undefined {
  if (snapshot.status !== 'partial') return undefined;
  const reasons = snapshot.incompleteReasons ?? ['upstream'];
  if (reasons.includes('unchecked-sources') && snapshot.coverage) {
    return `${notCheckedMessage(snapshot.coverage, snapshot, CLI_GUIDANCE)}
`;
  }
  if (reasons.includes('upstream') && !allowPartial) {
    return 'Scan completed with partial or unavailable upstream data. Re-run with --allow-partial to ignore.\n';
  }
  return undefined;
}

interface ParsedArgs {
  command: string | undefined;
  positionals: string[];
  flags: Record<string, string | boolean>;
}

function parseArgv(argv: readonly string[]): ParsedArgs {
  const positionals: string[] = [];
  const flags: Record<string, string | boolean> = {};
  const valueFlags = new Set([
    'lockfile',
    'format',
    'output',
    'fail-on',
    'fail-on-new',
    'exclude-scope',
    'allowed-sources',
    'agent',
  ]);

  let i = 0;
  while (i < argv.length) {
    const token = argv[i]!;
    if (token === '-h' || token === '--help') {
      flags.help = true;
      i++;
    } else if (token === '-v' || token === '--version') {
      flags.version = true;
      i++;
    } else if (token.startsWith('--')) {
      const eqIdx = token.indexOf('=');
      if (eqIdx !== -1) {
        const key = token.slice(2, eqIdx);
        flags[key] = token.slice(eqIdx + 1);
        i++;
      } else {
        const key = token.slice(2);
        if (valueFlags.has(key)) {
          const next = argv[i + 1];
          if (next === undefined || next.startsWith('--')) {
            throw new Error(`Option --${key} requires a value.`);
          }
          flags[key] = next;
          i += 2;
        } else {
          flags[key] = true;
          i++;
        }
      }
    } else {
      positionals.push(token);
      i++;
    }
  }

  const command = positionals[0];
  return {
    command,
    positionals: positionals.slice(1),
    flags,
  };
}

const CLI_GATE_WORDING: SourceGateWording = {
  allowedSources: '--allowed-sources',
  baseline: 'the baseline snapshot',
  integrityOff: 'Pass --no-fail-on-integrity-change to only warn.',
  sourceOff: 'Pass --no-fail-on-source-change to only warn.',
  unverifiedOn: 'Pass --fail-on-unverified-integrity to fail on this.',
  unverifiedOff: 'Omit --fail-on-unverified-integrity to only warn.',
  uncheckedOff: 'Re-run with --allow-unchecked-sources to accept this.',
  uncheckedAdvisoryOff: 'Pass --no-fail-on-unchecked-advisory to only warn.',
};

/**
 * Reads a switch: --name, --name=true|false, or --no-name; `fallback` when absent.
 * Throws on a conflicting pair or an invalid value (exit 2).
 */
function readSwitch(flags: ParsedArgs['flags'], name: string, fallback = true): boolean {
  const on = flags[name];
  const off = flags[`no-${name}`];
  if (on !== undefined && off !== undefined) {
    throw new Error(`--${name} and --no-${name} cannot be used together.`);
  }
  if (off !== undefined) {
    if (off !== true) throw new Error(`--no-${name} does not take a value.`);
    return false;
  }
  if (on === undefined) return fallback;
  if (on === true || on === 'true') return true;
  if (on === 'false') return false;
  throw new Error(`Invalid value for --${name}: "${on}". Use true or false.`);
}

interface LockfileInput {
  rawText: string;
  fileName: string;
  relPath: string;
  resolvedPath: string;
}

class LockfileTargetError extends Error {
  readonly failures: Array<{ relPath: string; code?: string; message: string }>;
  readonly totalTargets: number;

  constructor(
    failures: Array<{ relPath: string; code?: string; message: string }>,
    totalTargets: number,
  ) {
    super(failures[0]?.message ?? 'Lockfile scan failed.');
    this.name = 'LockfileTargetError';
    this.failures = failures;
    this.totalTargets = totalTargets;
  }
}

const DEFAULT_PROGRESS_DELAY_MS = 2000;
const TTY_PROGRESS_THROTTLE_MS = 100;
const CI_PROGRESS_INTERVAL_MS = 5000;

interface ScanProgressReporter {
  onUpdate: (_snapshot: ScanSnapshot, progress: ScanProgress) => void;
  finish: () => void;
}

function createScanProgressReporter(
  relPath: string,
  targetIndex: number,
  totalTargets: number,
  localOnly: boolean,
  io: CliIo,
): ScanProgressReporter {
  if (localOnly) {
    return {
      onUpdate: () => {},
      finish: () => {},
    };
  }

  const isTTY = io.isStderrTTY ?? false;
  const delayMs = io.progressDelayMs ?? DEFAULT_PROGRESS_DELAY_MS;
  const startedAt = Date.now();
  const label =
    totalTargets > 1
      ? `${sanitizeText(relPath)} (${targetIndex + 1}/${totalTargets})`
      : sanitizeText(relPath);

  let hasEmitted = false;
  let lastEmitAt = 0;
  let lastLine = '';
  let lastOsvDone = false;
  let lastMilestone = -1;
  let finished = false;

  const formatLine = (progress: ScanProgress): string => {
    const osvPart = progress.osvDone ? 'OSV done' : 'OSV querying';
    const metaPart =
      progress.metadataTotal > 0
        ? `metadata ${progress.metadataCompleted}/${progress.metadataTotal}`
        : 'no registry lookups';
    return `Scanning ${label}: ${osvPart}, ${metaPart}`;
  };

  const finish = () => {
    if (finished) return;
    finished = true;
    if (isTTY && hasEmitted) {
      io.stderr('\r\x1b[K');
    }
  };

  const onUpdate = (_snapshot: ScanSnapshot, progress: ScanProgress) => {
    if (finished) return;
    if (progress.phase === 'complete' || progress.phase === 'cancelled') {
      if (!isTTY && hasEmitted && progress.phase === 'complete') {
        const doneLine = `Scanning ${label}: complete (${progress.metadataTotal}/${progress.metadataTotal} metadata)`;
        if (doneLine !== lastLine) {
          io.stderr(`${doneLine}\n`);
          lastLine = doneLine;
        }
      }
      finish();
      return;
    }

    const now = Date.now();
    const elapsed = now - startedAt;
    if (elapsed < delayMs) return;

    const line = formatLine(progress);
    if (isTTY) {
      const osvFlipped = progress.osvDone !== lastOsvDone;
      const metaComplete =
        progress.metadataTotal > 0 && progress.metadataCompleted >= progress.metadataTotal;
      if (
        hasEmitted &&
        !osvFlipped &&
        !metaComplete &&
        (line === lastLine || now - lastEmitAt < TTY_PROGRESS_THROTTLE_MS)
      ) {
        return;
      }
      io.stderr(`\r\x1b[K${line}`);
      hasEmitted = true;
      lastEmitAt = now;
      lastLine = line;
      lastOsvDone = progress.osvDone;
      return;
    }

    // Non-TTY / CI mode: plain newline-terminated lines at coarse milestones,
    // never emitting carriage returns or ANSI escape sequences.
    const milestone =
      progress.metadataTotal > 0
        ? Math.floor((progress.metadataCompleted / progress.metadataTotal) * 4)
        : 0;
    const osvFlipped = progress.osvDone !== lastOsvDone;
    const shouldEmit =
      !hasEmitted ||
      osvFlipped ||
      milestone > lastMilestone ||
      now - lastEmitAt >= CI_PROGRESS_INTERVAL_MS;
    if (!shouldEmit || line === lastLine) return;

    io.stderr(`${line}\n`);
    hasEmitted = true;
    lastEmitAt = now;
    lastLine = line;
    lastOsvDone = progress.osvDone;
    lastMilestone = Math.max(lastMilestone, milestone);
  };

  return { onUpdate, finish };
}

async function scanTargets(
  targets: readonly LockfileInput[],
  options: {
    cache: RequestCache;
    io: CliIo;
    localOnly: boolean;
    excludeScopes: readonly string[];
    allowUncheckedSources: boolean;
    assumePublicUnresolved: boolean;
  },
): Promise<MultiLockfileReportItem[]> {
  const results: MultiLockfileReportItem[] = [];
  const failures: Array<{ relPath: string; code?: string; message: string }> = [];

  for (let i = 0; i < targets.length; i++) {
    const target = targets[i]!;
    const reporter = createScanProgressReporter(
      target.relPath,
      i,
      targets.length,
      options.localOnly,
      options.io,
    );
    try {
      const snapshot = await runLockfileScan(target.rawText, target.relPath, {
        cache: options.cache,
        fetchImpl: options.io.fetchImpl,
        localOnly: options.localOnly,
        excludeNamespaces: options.excludeScopes,
        allowUncheckedSources: options.allowUncheckedSources,
        assumePublicUnresolved: options.assumePublicUnresolved,
        onUpdate: reporter.onUpdate,
      });
      results.push({ path: target.relPath, snapshot });
    } catch (err) {
      if (err instanceof LockfileParseError) {
        failures.push({ relPath: target.relPath, code: err.code, message: err.message });
      } else {
        failures.push({
          relPath: target.relPath,
          message: err instanceof Error ? err.message : String(err),
        });
      }
    } finally {
      reporter.finish();
    }
  }

  if (failures.length > 0) {
    throw new LockfileTargetError(failures, targets.length);
  }
  return results;
}

async function readSingleLockfile(target: string, relPath: string): Promise<LockfileInput> {
  // Check the size before reading so an oversized file is never loaded into memory.
  const size = await fs.stat(target).then((st) => st.size).catch(() => undefined);
  if (size !== undefined && size > MAX_LOCKFILE_BYTES) {
    throw new LockfileTargetError(
      [
        {
          relPath,
          code: 'FILE_TOO_LARGE',
          message: `File exceeds the 15 MB size limit (${(size / (1024 * 1024)).toFixed(1)} MB).`,
        },
      ],
      1,
    );
  }
  let rawText: string;
  try {
    rawText = await fs.readFile(target, 'utf8');
  } catch {
    throw new Error(
      `Could not read lockfile at "${relPath}" ("${target}"). Specify one with --lockfile <path>.`,
    );
  }
  return {
    rawText,
    fileName: path.basename(target),
    relPath,
    resolvedPath: target,
  };
}

async function resolveTargetLockfiles(
  lockfileFlag: string | undefined,
  cwd: string,
): Promise<LockfileInput[]> {
  if (lockfileFlag) {
    const target = path.resolve(cwd, lockfileFlag);
    const rel = path.relative(cwd, target).split(path.sep).join('/') || path.basename(target);
    return [await readSingleLockfile(target, rel)];
  }
  const discovered = await discoverLockfiles(cwd);
  if (discovered.length === 0) {
    throw new Error(
      `Could not read lockfile: no supported lockfile (${SUPPORTED_LOCKFILE_NAMES.join(', ')}) found in "${cwd}". Specify one with --lockfile <path>.`,
    );
  }
  const results: LockfileInput[] = [];
  for (const rel of discovered) {
    results.push(await readSingleLockfile(path.resolve(cwd, rel), rel));
  }
  return results;
}

async function readBaselineFile(filePath: string, cwd: string): Promise<LoadedBaseline> {
  const resolved = path.resolve(cwd, filePath);
  const size = await fs.stat(resolved).then((st) => st.size).catch(() => undefined);
  if (size !== undefined && size > MAX_SNAPSHOT_BYTES) {
    throw new Error(
      `Snapshot file "${resolved}" is too large (${(size / (1024 * 1024)).toFixed(1)} MB; limit ${MAX_SNAPSHOT_BYTES / (1024 * 1024)} MB).`,
    );
  }
  let raw: string;
  try {
    raw = await fs.readFile(resolved, 'utf8');
  } catch {
    throw new Error(`Could not read snapshot file at "${resolved}".`);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error(`Snapshot file "${resolved}" is not valid JSON.`);
  }

  if (parsed && typeof parsed === 'object') {
    const obj = parsed as Record<string, unknown>;
    if (obj.kind === 'orvian-multi-snapshot' && obj.snapshots && typeof obj.snapshots === 'object' && !Array.isArray(obj.snapshots)) {
      const snapshots: Record<string, ScanSnapshot> = Object.create(null);
      for (const [relPath, snapVal] of Object.entries(obj.snapshots as Record<string, unknown>)) {
        snapshots[relPath] = normalizeStoredSnapshot(validateSnapshot(snapVal));
      }
      return { kind: 'multi', snapshots };
    }
    // Envelopes written by `orvian snapshot`, or bare snapshot objects; both are validated.
    if (obj.kind === 'orvian-snapshot') {
      return { kind: 'single', snapshot: normalizeStoredSnapshot(validateSnapshot(obj.snapshot)) };
    }
    if ('dependencies' in obj) {
      return { kind: 'single', snapshot: normalizeStoredSnapshot(validateSnapshot(parsed)) };
    }
  }

  throw new Error(
    `File "${resolved}" is not a valid Orvian snapshot. Create one with "orvian snapshot --output baseline.json".`,
  );
}

async function readSnapshotFile(filePath: string, cwd: string): Promise<ScanSnapshot> {
  const loaded = await readBaselineFile(filePath, cwd);
  if (loaded.kind === 'single') return loaded.snapshot;
  throw new Error(
    `File "${path.resolve(cwd, filePath)}" is a multi-lockfile snapshot; omit the second snapshot file or compare against the workspace.`,
  );
}

async function emitOutput(content: string, outputPath: string | undefined, cwd: string, io: CliIo) {
  if (outputPath) {
    const resolved = path.resolve(cwd, outputPath);
    await fs.mkdir(path.dirname(resolved), { recursive: true });
    await fs.writeFile(resolved, content, 'utf8');
    io.stderr(`Wrote output to ${resolved}\n`);
  } else {
    io.stdout(content.endsWith('\n') ? content : `${content}\n`);
  }
}

async function askInTerminal(question: string): Promise<boolean> {
  const { createInterface } = await import('node:readline/promises');
  const rl = createInterface({ input: process.stdin, output: process.stderr });
  try {
    const answer = await rl.question(question);
    return /^y(es)?$/i.test(answer.trim());
  } finally {
    rl.close();
  }
}

export async function runCli(
  argv: readonly string[],
  io: CliIo = {
    stdout: (t) => process.stdout.write(t),
    stderr: (t) => process.stderr.write(t),
    cwd: process.cwd(),
    isStderrTTY: Boolean(process.stderr.isTTY),
    confirm: process.stdin.isTTY ? askInTerminal : undefined,
  },
): Promise<number> {
  const cwd = io.cwd ?? process.cwd();

  if (argv[0] === 'review') {
    try {
      const [, format, ...dirs] = argv;
      if (!format || !['json', 'markdown', 'sarif'].includes(format))
        throw new Error('Expected review json|markdown|sarif DIR ...');
      const online = dirs[0] === '--osv';
      if (online) dirs.shift();
      if (online && format === 'sarif') throw new Error('Use json or markdown for OSV inventory.');
      const hasExclusions = online && dirs[0] === '--exclude-scope';
      const excluded = hasExclusions ? dirs.splice(0, 2)[1] : '';
      if (hasExclusions && (!excluded || !excluded.split(',').every(
        (s) => /^@?[a-z0-9_~][a-z0-9._~-]*$/i.test(s.trim()),
      ))) throw new Error('Expected comma-separated scopes or package prefixes. No lookup performed.');
      const compare = !online && dirs[0] === '--base';
      const report = compare
        ? await review(cwd, dirs.slice(2), dirs[1] ?? '')
        : await review(cwd, dirs, undefined, online ? normalizeExcludedNamespaces(excluded) : undefined);
      io.stdout(
        format === 'markdown'
          ? markdown(report)
          : JSON.stringify(format === 'json' ? report : sarif(report)) + '\n',
      );
      return report.code;
    } catch (err) {
      io.stderr(err instanceof Error ? err.message + '\n' : 'Review failed.\n');
      return 2;
    }
  }
  let parsed: ParsedArgs;
  try {
    parsed = parseArgv(argv);
  } catch (err) {
    io.stderr(`Error: ${sanitizeText(err instanceof Error ? err.message : String(err))}\n`);
    return 2;
  }

  if (parsed.flags.version) {
    io.stdout(`${BRAND.wordmark} ${BRAND.version}\n`);
    return 0;
  }

  if (parsed.flags.help || !parsed.command) {
    io.stdout(HELP_TEXT);
    return 0;
  }

  const localOnly = parsed.flags['local-only'] === true;
  const prodOnly = parsed.flags['prod-only'] === true;
  const allowPartial = parsed.flags['allow-partial'] === true;
  const allowUncheckedSources = parsed.flags['allow-unchecked-sources'] === true;
  const assumePublicUnresolved = parsed.flags['assume-public-unresolved'] === true;
  const excludeScopes = normalizeExcludedNamespaces(
    typeof parsed.flags['exclude-scope'] === 'string' ? parsed.flags['exclude-scope'] : undefined,
  );
  const outputPath = typeof parsed.flags.output === 'string' ? parsed.flags.output : undefined;
  const lockfileFlag =
    typeof parsed.flags.lockfile === 'string' ? parsed.flags.lockfile : undefined;

  if (parsed.command === 'init') {
    return runInit(parsed, cwd, io);
  }

  try {
    if (parsed.command === 'scan') {
      const format = typeof parsed.flags.format === 'string' ? parsed.flags.format : 'table';
      if (!['table', 'json', 'markdown', 'sarif'].includes(format)) {
        io.stderr(`Error: Unsupported format "${format}". Use table, json, markdown or sarif.\n`);
        return 2;
      }

      const failOnRaw = typeof parsed.flags['fail-on'] === 'string' ? parsed.flags['fail-on'] : 'none';
      if (!isValidFailThreshold(failOnRaw)) {
        io.stderr(
          `Error: Invalid --fail-on threshold "${failOnRaw}". Use critical, high, medium, low or none.\n`,
        );
        return 2;
      }

      const targets = await resolveTargetLockfiles(lockfileFlag, cwd);
      const cache = new RequestCache({ persistence: null });
      const results = await scanTargets(targets, {
        cache,
        io,
        localOnly,
        excludeScopes,
        allowUncheckedSources,
        assumePublicUnresolved,
      });

      if (results.length === 1) {
        const snapshot = results[0]!.snapshot;
        let rendered: string;
        if (format === 'json') {
          rendered = exportSnapshotToJson(snapshot, null, undefined, { prodOnly });
        } else if (format === 'markdown') {
          rendered = exportSnapshotToMarkdown(snapshot, null, undefined, { prodOnly });
        } else if (format === 'sarif') {
          rendered = exportSnapshotToSarif(snapshot, { prodOnly });
        } else {
          rendered = formatScanTable(snapshot, prodOnly);
        }

        await emitOutput(rendered, outputPath, cwd, io);

        if (reportLockfileIssues(snapshot, io)) return 1;

        const scanIncomplete = incompleteMessage(snapshot, allowPartial);
        if (scanIncomplete) {
          io.stderr(scanIncomplete);
          return 2;
        }

        const breaches = countThresholdBreaches(snapshot, failOnRaw, prodOnly);
        if (breaches > 0) {
          io.stderr(
            `Threshold exceeded: ${breaches} ${breaches === 1 ? 'advisory' : 'advisories'} at or above "${failOnRaw}".\n`,
          );
          return 1;
        }

        return 0;
      }

      let rendered: string;
      if (format === 'json') {
        rendered = exportMultiLockfileToJson(results, undefined, { prodOnly });
      } else if (format === 'markdown') {
        rendered = exportMultiLockfileToMarkdown(results, { prodOnly });
      } else if (format === 'sarif') {
        rendered = exportMultiLockfileToSarif(results, { prodOnly });
      } else {
        rendered = results
          .map((item) => `=== ${sanitizeText(item.path)} ===\n${formatScanTable(item.snapshot, prodOnly)}`)
          .join('\n\n');
      }

      await emitOutput(rendered, outputPath, cwd, io);

      let hasIssues = false;
      let hasIncomplete = false;
      let totalBreaches = 0;
      for (const item of results) {
        const prefix = `[${sanitizeText(item.path)}] `;
        const count = item.snapshot.lockfileIssues?.length ?? 0;
        if (count > 0) {
          hasIssues = true;
          io.stderr(
            `${prefix}Lockfile source findings: ${count}. The lockfile does not match what the package manager would install; see the report.\n`,
          );
        }
        const inc = incompleteMessage(item.snapshot, allowPartial);
        if (inc) {
          hasIncomplete = true;
          io.stderr(`${prefix}${inc}`);
        }
        const breaches = countThresholdBreaches(item.snapshot, failOnRaw, prodOnly);
        if (breaches > 0) {
          totalBreaches += breaches;
          io.stderr(
            `${prefix}Threshold exceeded: ${breaches} ${breaches === 1 ? 'advisory' : 'advisories'} at or above "${failOnRaw}".\n`,
          );
        }
      }
      if (hasIssues) return 1;
      if (hasIncomplete) return 2;
      if (totalBreaches > 0) return 1;
      return 0;
    }

    if (parsed.command === 'snapshot') {
      const targets = await resolveTargetLockfiles(lockfileFlag, cwd);
      const cache = new RequestCache({ persistence: null });
      const results = await scanTargets(targets, {
        cache,
        io,
        localOnly,
        excludeScopes,
        allowUncheckedSources,
        assumePublicUnresolved,
      });

      if (results.length === 1) {
        const snapshot = results[0]!.snapshot;
        const envelope: SnapshotEnvelope = {
          kind: 'orvian-snapshot',
          schemaVersion: 1,
          snapshot,
        };
        await emitOutput(JSON.stringify(envelope, null, 2), outputPath, cwd, io);

        if (reportLockfileIssues(snapshot, io)) return 1;

        const snapshotIncomplete = incompleteMessage(snapshot, allowPartial);
        if (snapshotIncomplete) {
          io.stderr(snapshotIncomplete);
          return 2;
        }
        return 0;
      }

      const snapshots: Record<string, ScanSnapshot> = {};
      for (const item of results) snapshots[item.path] = item.snapshot;
      const envelope: MultiSnapshotEnvelope = {
        kind: 'orvian-multi-snapshot',
        schemaVersion: 1,
        snapshots,
      };
      await emitOutput(JSON.stringify(envelope, null, 2), outputPath, cwd, io);

      let hasIssues = false;
      let hasIncomplete = false;
      for (const item of results) {
        const prefix = `[${sanitizeText(item.path)}] `;
        const count = item.snapshot.lockfileIssues?.length ?? 0;
        if (count > 0) {
          hasIssues = true;
          io.stderr(`${prefix}Lockfile source findings: ${count}.\n`);
        }
        const inc = incompleteMessage(item.snapshot, allowPartial);
        if (inc) {
          hasIncomplete = true;
          io.stderr(`${prefix}${inc}`);
        }
      }
      if (hasIssues) return 1;
      if (hasIncomplete) return 2;
      return 0;
    }

    if (parsed.command === 'compare' || parsed.command === 'diff') {
      const baselineArg = parsed.positionals[0];
      if (!baselineArg) {
        io.stderr(
          'Error: "orvian compare" requires a baseline snapshot file path (e.g., orvian compare baseline.json --lockfile ./package-lock.json).\n',
        );
        return 2;
      }

      const format = typeof parsed.flags.format === 'string' ? parsed.flags.format : 'table';
      if (!['table', 'json', 'markdown'].includes(format)) {
        io.stderr(`Error: Unsupported compare format "${format}". Use table, json or markdown.\n`);
        return 2;
      }

      const failOnNewRaw =
        typeof parsed.flags['fail-on-new'] === 'string'
          ? parsed.flags['fail-on-new']
          : typeof parsed.flags['fail-on'] === 'string'
            ? parsed.flags['fail-on']
            : 'none';

      if (!isValidFailThreshold(failOnNewRaw)) {
        io.stderr(
          `Error: Invalid threshold "${failOnNewRaw}". Use critical, high, medium, low or none.\n`,
        );
        return 2;
      }

      const allowedSourcesFlag = parsed.flags['allowed-sources'];
      const explicitAllowedSources =
        typeof allowedSourcesFlag === 'string'
          ? parseAllowedSources(allowedSourcesFlag, '--allowed-sources')
          : undefined;
      const failOnIntegrityChange = readSwitch(parsed.flags, 'fail-on-integrity-change');
      const failOnSourceChange = readSwitch(parsed.flags, 'fail-on-source-change');
      const failOnUnverifiedIntegrity = readSwitch(parsed.flags, 'fail-on-unverified-integrity', false);
      const failOnUncheckedAdvisory = readSwitch(parsed.flags, 'fail-on-unchecked-advisory');

      const loadedBaseline = await readBaselineFile(baselineArg, cwd);
      const currentSnapshotArg = parsed.positionals[1];

      // Multi-lockfile compare: triggered when baseline is a multi-snapshot or when multiple
      // lockfiles are discovered in the workspace without `--lockfile`.
      const isMultiCompare =
        loadedBaseline.kind === 'multi' ||
        (!currentSnapshotArg && !lockfileFlag && (await discoverLockfiles(cwd)).length > 1);

      if (isMultiCompare && !currentSnapshotArg) {
        const targets = await resolveTargetLockfiles(lockfileFlag, cwd);
        const cache = new RequestCache({ persistence: null });
        const baselineMap: Record<string, ScanSnapshot> =
          loadedBaseline.kind === 'multi'
            ? loadedBaseline.snapshots
            : { [loadedBaseline.snapshot.fileName]: loadedBaseline.snapshot };
        const emptyBaseline = await runLockfileScan(EMPTY_LOCKFILE_TEXT, 'package-lock.json', {
          cache,
          localOnly: true,
        });

        const scanned = await scanTargets(targets, {
          cache,
          io,
          localOnly,
          excludeScopes,
          allowUncheckedSources,
          assumePublicUnresolved,
        });
        const results: MultiLockfileReportItem[] = scanned.map((item) => {
          const base = baselineMap[item.path] ?? emptyBaseline;
          const diff = compareSnapshots(base, item.snapshot);
          return { path: item.path, snapshot: item.snapshot, diff };
        });

        let rendered: string;
        if (format === 'json') {
          rendered = exportMultiLockfileToJson(results, undefined, { prodOnly });
        } else if (format === 'markdown') {
          rendered = exportMultiLockfileToMarkdown(results, { prodOnly });
        } else {
          rendered = results
            .map((item) => `=== ${sanitizeText(item.path)} ===\n${formatDiffTable(item.diff!)}`)
            .join('\n\n');
        }
        await emitOutput(rendered, outputPath, cwd, io);

        let hasFailure = false;
        let hasIncomplete = false;
        for (const item of results) {
          const prefix = `[${sanitizeText(item.path)}] `;
          const diff = item.diff!;
          const current = item.snapshot;
          if (diff.summary.sourceChanges > 0) {
            io.stderr(
              `${prefix}Note: ${diff.summary.sourceChanges} dependency source or integrity change${diff.summary.sourceChanges === 1 ? '' : 's'}; review them in the comparison.\n`,
            );
          }
          if ((current.lockfileIssues?.length ?? 0) > 0) {
            hasFailure = true;
            io.stderr(`${prefix}Lockfile source findings: ${current.lockfileIssues!.length}.\n`);
          }
          const gate = runSourceGate(
            diff,
            current,
            {
              allowedSources:
                explicitAllowedSources ??
                parseAllowedSources(defaultAllowedSourcesFor(current.lockfileFormat), '--allowed-sources'),
              failOnIntegrityChange,
              failOnSourceChange,
              failOnUnverifiedIntegrity,
              failOnUncheckedAdvisory,
              allowUncheckedSources,
            },
            CLI_GATE_WORDING,
          );
          for (const message of gate.messages) {
            io.stderr(`${prefix}${message.level === 'error' ? 'Error' : 'Warning'}: ${message.text}\n`);
          }
          if (gate.failed) hasFailure = true;
          if (gate.unchecked) hasIncomplete = true;
          const inc = incompleteMessage(current, allowPartial);
          if (inc) {
            hasIncomplete = true;
            io.stderr(`${prefix}${inc}`);
          }
          const newBreaches = countNewAdvisoryThresholdBreaches(
            diff,
            current,
            failOnNewRaw as FailThreshold,
            prodOnly,
          );
          if (newBreaches > 0) {
            hasFailure = true;
            io.stderr(
              `${prefix}Threshold exceeded: ${newBreaches} newly introduced ${newBreaches === 1 ? 'advisory' : 'advisories'} at or above "${failOnNewRaw}".\n`,
            );
          }
        }
        if (hasFailure) return 1;
        if (hasIncomplete) return 2;
        return 0;
      }

      const baseline =
        loadedBaseline.kind === 'single'
          ? loadedBaseline.snapshot
          : (() => {
              throw new Error(
                'Multi-lockfile baseline cannot be compared against a single snapshot file argument.',
              );
            })();

      let current: ScanSnapshot;
      if (currentSnapshotArg) {
        current = await readSnapshotFile(currentSnapshotArg, cwd);
      } else {
        const targets = await resolveTargetLockfiles(lockfileFlag, cwd);
        const scanned = await scanTargets(targets, {
          cache: new RequestCache({ persistence: null }),
          io,
          localOnly,
          excludeScopes,
          allowUncheckedSources,
          assumePublicUnresolved,
        });
        current = scanned[0]!.snapshot;
      }

      const gateOptions = {
        allowedSources:
          explicitAllowedSources ??
          parseAllowedSources(defaultAllowedSourcesFor(current.lockfileFormat), '--allowed-sources'),
        failOnIntegrityChange,
        failOnSourceChange,
        failOnUnverifiedIntegrity,
        failOnUncheckedAdvisory,
        allowUncheckedSources,
      };

      const diff = compareSnapshots(baseline, current);

      let rendered: string;
      if (format === 'json') {
        rendered = exportSnapshotToJson(current, diff, undefined, { prodOnly });
      } else if (format === 'markdown') {
        rendered = exportSnapshotToMarkdown(current, diff, undefined, { prodOnly });
      } else {
        rendered = formatDiffTable(diff);
      }

      await emitOutput(rendered, outputPath, cwd, io);

      if (diff.summary.sourceChanges > 0) {
        io.stderr(
          `Note: ${diff.summary.sourceChanges} dependency source or integrity change${diff.summary.sourceChanges === 1 ? '' : 's'}; review them in the comparison.\n`,
        );
      }

      if (reportLockfileIssues(current, io)) return 1;

      // Same checks, messages and order as the Action: before incomplete-scan exits.
      const gate = runSourceGate(diff, current, gateOptions, CLI_GATE_WORDING);
      for (const message of gate.messages) {
        io.stderr(`${message.level === 'error' ? 'Error' : 'Warning'}: ${message.text}\n`);
      }
      if (gate.failed) return 1;
      if (gate.unchecked) return 2;

      const compareIncomplete = incompleteMessage(current, allowPartial);
      if (compareIncomplete) {
        io.stderr(compareIncomplete);
        return 2;
      }

      const newBreaches = countNewAdvisoryThresholdBreaches(
        diff,
        current,
        failOnNewRaw as FailThreshold,
        prodOnly,
      );
      if (newBreaches > 0) {
        io.stderr(
          `Threshold exceeded: ${newBreaches} newly introduced ${newBreaches === 1 ? 'advisory' : 'advisories'} at or above "${failOnNewRaw}".\n`,
        );
        return 1;
      }

      return 0;
    }

    io.stderr(`Error: Unknown command "${parsed.command}". Run "orvian --help" for usage.\n`);
    return 2;
  } catch (err) {
    if (err instanceof LockfileTargetError) {
      for (const failure of err.failures) {
        const loc = sanitizeText(failure.relPath);
        if (failure.code) {
          io.stderr(`Lockfile error (${failure.code}) in ${loc}: ${sanitizeText(failure.message)}\n`);
        } else {
          io.stderr(`Error in ${loc}: ${sanitizeText(failure.message)}\n`);
        }
      }
      if (err.totalTargets > 1) {
        const noun = err.failures.length === 1 ? 'lockfile' : 'lockfiles';
        io.stderr(
          `Scan aborted: ${err.failures.length} of ${err.totalTargets} discovered ${noun} could not be parsed. No report was emitted to avoid claiming partial coverage as complete. Upgrade or fix the failing file(s), or target a supported lockfile explicitly with --lockfile <path>.\n`,
        );
      }
    } else if (err instanceof LockfileParseError) {
      io.stderr(`Lockfile error (${err.code}): ${sanitizeText(err.message)}\n`);
    } else {
      io.stderr(`Error: ${sanitizeText(err instanceof Error ? err.message : String(err))}\n`);
    }
    return 2;
  }
}

const INIT_USAGE =
  'Usage: orvian init [github | agents] [--agent claude,codex,antigravity] [--hook] [--dry-run] [--yes]';

async function runInit(parsed: ParsedArgs, cwd: string, io: CliIo): Promise<number> {
  const part = parsed.positionals[0];
  if (parsed.positionals.length > 1 || (part !== undefined && part !== 'agents' && part !== 'github')) {
    io.stderr(`Error: ${INIT_USAGE}\n`);
    return 2;
  }
  const commandName = part ? `orvian init ${part}` : 'orvian init';
  const known = new Set(['yes', 'dry-run']);
  if (part !== 'github') known.add('agent');
  if (part === undefined) {
    known.add('hook');
  }
  const unknown = Object.keys(parsed.flags).filter((k) => !known.has(k));
  if (unknown.length > 0) {
    io.stderr(`Error: Unknown option --${unknown[0]} for "${commandName}".\n`);
    return 2;
  }
  const agentFlag = parsed.flags.agent;
  if (agentFlag === true) {
    io.stderr('Error: Option --agent requires a value.\n');
    return 2;
  }
  for (const name of ['yes', 'dry-run', 'hook']) {
    if (parsed.flags[name] !== undefined && parsed.flags[name] !== true) {
      io.stderr(`Error: --${name} takes no value.\n`);
      return 2;
    }
  }
  const yes = parsed.flags.yes === true;
  const dryRun = parsed.flags['dry-run'] === true;

  try {
    const info = await detectProject(cwd);
    const changes: PlannedChange[] = [];

    if (part === 'agents') {
      changes.push(...(await planAgents(info, parseAgentList(typeof agentFlag === 'string' ? agentFlag : undefined))));
    } else {
      if (!info.hasLockfile) {
        io.stderr(
          'Error: No supported lockfile (package-lock.json, pnpm-lock.yaml, or yarn.lock) in this folder. Run this in the folder that has one.\n',
        );
        return 2;
      }
      if (part === undefined) io.stdout(describeProject(info));
      changes.push(await planWorkflow(info));
      if (part === undefined) {
        const agents =
          typeof agentFlag === 'string'
            ? parseAgentList(agentFlag)
            : info.agentFiles.length > 0
              ? info.agentFiles
              : parseAgentList(undefined);
        changes.push(...(await planAgents(info, agents)));
        // The hook keeps Claude from finishing while the scan fails, so it is only ever
        // added on request: never by default, and never because of --yes alone.
        if (parsed.flags.hook === true) {
          if (info.gitRoot === null) {
            io.stdout('Claude Code hook: not added, because it needs git to see lockfile changes.\n');
          } else {
            changes.push(await planClaudeHook(info));
          }
        } else if (info.usesClaudeCode) {
          io.stdout(
            'Claude Code hook: not added. It keeps Claude from finishing while the scan fails, so add it only on purpose, with --hook.\n',
          );
        }
      }
    }

    io.stdout(`\n${changes.map((c) => c.diff).join('\n')}`);
    const toWrite = changes.filter((c) => c.action !== 'unchanged' && c.action !== 'skip');
    if (toWrite.length === 0) {
      io.stdout('\nNothing to change. Nothing written.\n');
      return 0;
    }
    if (dryRun) {
      io.stdout(`\nDry run: ${toWrite.length === 1 ? '1 change' : `${toWrite.length} changes`} shown, nothing written.\n`);
      return 0;
    }
    if (!yes) {
      if (!io.confirm) {
        io.stderr('\nNot written: no terminal to confirm in. Re-run with --yes to write these changes, or --dry-run to only show them.\n');
        return 2;
      }
      const ok = await io.confirm(`\nWrite ${toWrite.length === 1 ? 'this change' : `these ${toWrite.length} changes`}? [y/N] `);
      if (!ok) {
        io.stdout('Nothing written.\n');
        return 0;
      }
    }
    const written = await writeChanges(changes);
    io.stdout(`\nWrote ${written.join(', ')}.\n`);
    return 0;
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    io.stderr(`Error: ${sanitizeText(message)}${err instanceof InitAgentsError ? '' : ' (no further files written)'}\n`);
    return 2;
  }
}
