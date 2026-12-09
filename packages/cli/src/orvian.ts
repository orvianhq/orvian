import fs from 'node:fs/promises';
import path from 'node:path';
import { BRAND } from '@orvianlabs/core/brand';
import { RequestCache } from '@orvianlabs/core/cache';
import { compareSnapshots } from '@orvianlabs/core/diffEngine';
import {
  exportSnapshotToJson,
  exportSnapshotToMarkdown,
  exportSnapshotToSarif,
} from '@orvianlabs/core/exporter';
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
import type { ScanSnapshot } from '@orvianlabs/core/types';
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

const HELP_TEXT = `${BRAND.name} CLI (${BRAND.version})
Static dependency inventory, vulnerability analysis and snapshot comparison.

Usage:
  orvian scan [options]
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
  --lockfile <path>          Path to package-lock.json, pnpm-lock.yaml or yarn.lock
                             (default: auto-detected in current directory)
  --format <fmt>             Output format: table | json | markdown | sarif (scan)
                             or table | json | markdown (compare)
  --output <file>            Write output to file instead of stdout
  --fail-on <level>          Exit 1 on advisory >= critical|high|medium|low|none (default: none)
  --fail-on-new <level>      Exit 1 on newly introduced advisory >= level (compare)
  --prod-only                Evaluate thresholds and table findings on what npm ci --omit=dev
                             installs (production and optional; excludes dev)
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
    `Lockfile source findings: ${count}. The lockfile does not match what npm would install; see the report.\n`,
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

async function detectDefaultLockfile(cwd: string): Promise<string | undefined> {
  for (const name of SUPPORTED_LOCKFILE_NAMES) {
    const candidate = path.resolve(cwd, name);
    try {
      await fs.access(candidate);
      return candidate;
    } catch {
      // try next supported lockfile
    }
  }
  return undefined;
}

async function readLockfileText(lockfileFlag: string | undefined, cwd: string): Promise<{
  rawText: string;
  fileName: string;
  resolvedPath: string;
}> {
  let target: string;
  if (lockfileFlag) {
    target = path.resolve(cwd, lockfileFlag);
  } else {
    const detected = await detectDefaultLockfile(cwd);
    if (!detected) {
      throw new Error(
        `Could not read lockfile: no supported lockfile (${SUPPORTED_LOCKFILE_NAMES.join(', ')}) found in "${cwd}". Specify one with --lockfile <path>.`,
      );
    }
    target = detected;
  }
  // Check the size before reading so an oversized file is never loaded into memory.
  const size = await fs.stat(target).then((st) => st.size).catch(() => undefined);
  if (size !== undefined && size > MAX_LOCKFILE_BYTES) {
    throw new LockfileParseError(
      'FILE_TOO_LARGE',
      `File exceeds the 15 MB size limit (${(size / (1024 * 1024)).toFixed(1)} MB).`,
    );
  }
  let rawText: string;
  try {
    rawText = await fs.readFile(target, 'utf8');
  } catch {
    throw new Error(
      `Could not read lockfile at "${target}". Specify one with --lockfile <path>.`,
    );
  }
  return {
    rawText,
    fileName: path.basename(target),
    resolvedPath: target,
  };
}

async function readSnapshotFile(filePath: string, cwd: string): Promise<ScanSnapshot> {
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
    // Envelopes written by `orvian snapshot`, or bare snapshot objects; both are validated.
    if (obj.kind === 'orvian-snapshot') {
      return normalizeStoredSnapshot(validateSnapshot(obj.snapshot));
    }
    if ('dependencies' in obj) {
      return normalizeStoredSnapshot(validateSnapshot(parsed));
    }
  }

  throw new Error(
    `File "${resolved}" is not a valid Orvian snapshot. Create one with "orvian snapshot --output baseline.json".`,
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
    confirm: process.stdin.isTTY ? askInTerminal : undefined,
  },
): Promise<number> {
  const cwd = io.cwd ?? process.cwd();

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

      const { rawText, fileName } = await readLockfileText(lockfileFlag, cwd);
      const snapshot = await runLockfileScan(rawText, fileName, {
        cache: new RequestCache({ persistence: null }),
        fetchImpl: io.fetchImpl,
        localOnly,
        excludeNamespaces: excludeScopes,
        allowUncheckedSources,
        assumePublicUnresolved,
      });

      let rendered: string;
      if (format === 'json') {
        rendered = exportSnapshotToJson(snapshot);
      } else if (format === 'markdown') {
        rendered = exportSnapshotToMarkdown(snapshot);
      } else if (format === 'sarif') {
        rendered = exportSnapshotToSarif(snapshot);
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

    if (parsed.command === 'snapshot') {
      const { rawText, fileName } = await readLockfileText(lockfileFlag, cwd);
      const snapshot = await runLockfileScan(rawText, fileName, {
        cache: new RequestCache({ persistence: null }),
        fetchImpl: io.fetchImpl,
        localOnly,
        excludeNamespaces: excludeScopes,
        allowUncheckedSources,
        assumePublicUnresolved,
      });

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

      const baseline = await readSnapshotFile(baselineArg, cwd);
      const currentSnapshotArg = parsed.positionals[1];

      let current: ScanSnapshot;
      if (currentSnapshotArg) {
        current = await readSnapshotFile(currentSnapshotArg, cwd);
      } else {
        const { rawText, fileName } = await readLockfileText(lockfileFlag, cwd);
        current = await runLockfileScan(rawText, fileName, {
          cache: new RequestCache({ persistence: null }),
          fetchImpl: io.fetchImpl,
          localOnly,
          excludeNamespaces: excludeScopes,
          allowUncheckedSources,
          assumePublicUnresolved,
        });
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
        rendered = exportSnapshotToJson(current, diff);
      } else if (format === 'markdown') {
        rendered = exportSnapshotToMarkdown(current, diff);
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
    if (err instanceof LockfileParseError) {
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
