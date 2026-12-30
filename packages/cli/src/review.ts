import { RequestCache } from '@orvianlabs/core/cache';
import { computeCoverage } from '@orvianlabs/core/coverage';
import { queryOsvVulnerabilities } from '@orvianlabs/core/osvClient';
import type { ScanSnapshot, SeverityLevel } from '@orvianlabs/core/types';
import { execFileSync } from 'node:child_process';
import { lstatSync } from 'node:fs';
import path from 'node:path';
import { evaluatePolicy, parsePolicy, safeFile, type Finding } from '@orvianlabs/core/policy';
import { runLockfileScan } from '@orvianlabs/core/scanner';
import { isSupportedLockfileName, LockfileParseError, MAX_LOCKFILE_BYTES } from '@orvianlabs/core/lockfileParser';

class CoverageError extends Error {}
function fail(reason: string): never {
  throw new CoverageError(reason);
}
function tree(cwd: string, ref: string) {
  function git(limit: number, ...args: string[]) {
    try {
      return execFileSync('git', args, {
        cwd,
        encoding: 'utf8',
        maxBuffer: limit,
        timeout: 15000,
        stdio: ['ignore', 'pipe', 'ignore'],
        env: {
          PATH: process.env.PATH,
          SystemRoot: process.env.SystemRoot,
          GIT_TERMINAL_PROMPT: '0',
          GIT_NO_LAZY_FETCH: '1',
          GIT_NO_REPLACE_OBJECTS: '1',
          GIT_ALLOW_PROTOCOL: '',
        },
      });
    } catch {
      return fail('Git read failed. Check checkout access, full history and input size.');
    }
  }
  if (!lstatSync(path.join(cwd, '.git'), { throwIfNoEntry: false })?.isDirectory())
    fail('Expected a standalone Git checkout. Check repository access and credentials.');
  const commit = git(128, 'rev-parse', '--verify', ref + '^{commit}').trim();
  if (!sha.test(commit)) fail('Invalid commit.');
  const entries = new Map<string, string>();
  for (const line of git(8 * 1024 * 1024, 'ls-tree', '-rz', commit).split('\0')) {
    if (!line) continue;
    const tab = line.indexOf('\t');
    const file = line.slice(tab + 1);
    if (file !== '.orvian.json' && !isSupportedLockfileName(path.posix.basename(file))) continue;
    const [mode, , oid] = line.slice(0, tab).split(' ');
    if (
      !oid ||
      !['100644', '100755'].includes(mode!) ||
      (file !== '.orvian.json' && (!safeFile.test(file) || file.length > 220))
    )
      fail('Unsupported lockfile path or symbolic link. Use ordinary files and simple relative paths.');
    entries.set(file, oid);
    if (entries.size - (entries.has('.orvian.json') ? 1 : 0) > 50)
      fail('More than 50 lockfiles. Split the review.');
  }
  function read(file: string, limit: number) {
    const oid = entries.get(file);
    if (!oid) return fail('Missing .orvian.json. Commit policy to the trusted branch first.');
    return git(limit, 'cat-file', 'blob', oid);
  }
  return {
    commit,
    files: [...entries.keys()].filter((f) => f !== '.orvian.json'),
    policy: () => parsePolicy(read('.orvian.json', 65536)),
    read,
  };
}
type Tree = ReturnType<typeof tree>;
function advisoryCoverage(excludeNamespaces: string[]) {
  const cache = new RequestCache({ persistence: null });
  const summary = {
    status: 'complete',
    eligible: 0,
    unchecked: 0,
    excluded: 0,
    counts: { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 },
    matches: [] as { file: string; id: string; package: string; version: string; severity: SeverityLevel }[],
  };
  async function check(file: string, snapshot: ScanSnapshot) {
    const coverage = computeCoverage(snapshot.dependencies, excludeNamespaces);
    summary.eligible += coverage.checked;
    summary.unchecked += coverage.notChecked;
    summary.excluded += coverage.excludedByScope;
    const result = await queryOsvVulnerabilities(snapshot.dependencies, { cache, excludeNamespaces });
    if (result.status !== 'ok' || coverage.notChecked || coverage.excludedByScope) summary.status = 'partial';
    for (const v of result.findings) {
      if (summary.matches.length >= 5000) fail('Over 5000 OSV matches. Split the review.');
      summary.counts[v.severity]++;
      summary.matches.push({
        file,
        id: /^[A-Za-z0-9._-]{3,128}$/.test(v.id) ? v.id : '[unknown]',
        package: v.packageName,
        version: /^[a-zA-Z0-9.+_-]+$/.test(v.packageVersion) ? v.packageVersion : '[unknown]',
        severity: v.severity,
      });
    }
  }
  return { check, summary };
}
async function inventory(
  head: Tree,
  policy: ReturnType<typeof parsePolicy>,
  base?: Tree,
  osv?: ReturnType<typeof advisoryCoverage>,
) {
  let remaining = 48 * 1024 * 1024;
  const findings: Finding[] = [];
  for (const file of [...new Set([...head.files, ...(base?.files ?? [])])].sort()) {
    async function scan(t: Tree | undefined) {
      if (!t?.files.includes(file)) return;
      if (remaining <= 0) fail('Review exceeds 48 MiB.');
      const raw = t.read(file, Math.min(remaining, MAX_LOCKFILE_BYTES));
      remaining -= Buffer.byteLength(raw);
      if (remaining < 0) fail('Review exceeds 48 MiB.');
      try {
        const result = await runLockfileScan(raw, file, { localOnly: true });
        if (file.endsWith('package-lock.json') && result.lockfileFormat !== 'npm')
          fail('Unexpected file format');
        if (result.warnings.some((w) => w.startsWith('Skipped '))) fail('Skipped entries');
        return result;
      } catch (err) {
        if (err instanceof LockfileParseError && err.code === 'UNSUPPORTED_VERSION') {
          return fail(`Malformed or unsupported lockfile: ${file} (${err.message})`);
        }
        return fail('Malformed or unsupported lockfile: ' + file);
      }
    }
    const current = await scan(head);
    if (current && osv) await osv.check(file, current);
    const items = evaluatePolicy(policy, file, current, await scan(base));
    if (items.length + findings.length > 5000) fail('Over 5000 findings. Split the review.');
    findings.push(...items);
  }
  return findings;
}
function counts(items: Finding[]) {
  return {
    high: items.filter((f) => f.severity === 'high').length,
    medium: items.filter((f) => f.severity === 'medium').length,
  };
}
function difference(items: Finding[], other: Finding[]) {
  // Copy edits to remediation text must not create new or resolved findings.
  const identity = (f: Finding) =>
    JSON.stringify([f.file, f.rule, f.package, f.version, f.evidence, f.disposition]);
  const seen = new Set(other.map(identity));
  return items.filter((f) => !seen.has(identity(f)));
}
const sha = /^[a-f0-9]{40}$/;
export async function review(
  cwd: string,
  aliases: string[],
  prBase?: string,
  excludeNamespaces?: string[],
  failedCheckouts: readonly string[] = [],
) {
  if (prBase && excludeNamespaces) fail('OSV inventory cannot run on PRs.');
  if (prBase !== undefined && !sha.test(prBase)) fail('Expected the full PR base commit SHA.');
  if (
    !aliases.length ||
    aliases.length > 25 ||
    new Set(aliases.map((a) => a.split('@')[0])).size !== aliases.length
  )
    fail('List 1–25 distinct checkout directories.');
  const repositories = [];
  // Validate the entire allowlist before any optional external lookup.
  for (const spec of aliases) {
    if (
      !/^(?:[.]|[A-Za-z0-9_][A-Za-z0-9._-]{0,99})(?:@[0-9a-f]{40})?$/.test(spec) ||
      (prBase && spec.includes('@'))
    )
      fail('Expected a simple checkout directory with optional @previousCommitSHA.');
  }
  const names = new Set(aliases.map((a) => a.split('@')[0]));
  if (failedCheckouts.some((name) => !names.has(name)))
    fail('Checkout failure list must match configured aliases.');
  for (const spec of [...aliases].sort()) {
    const [name, previous] = spec.split('@');
    if (!name) fail('Missing checkout directory.');
    const dir = path.resolve(cwd, name);
    const empty = { historyUnavailable: undefined, name, files: [], findings: [], counts: null, compliance: 'unknown', history: null };
    try {
      if (failedCheckouts.includes(name)) {
        fail('Checkout failed. Verify token expiry, repository selection and Contents read permission.');
      }
      const stat = lstatSync(dir, { throwIfNoEntry: false });
      if (!stat) {
        repositories.push({
          ...empty,
          status: 'not-scanned',
          reason: 'Checkout missing. Check selected repository permissions and token expiry.',
        });
        continue;
      }
      if (!stat.isDirectory()) fail('Checkout must be a real directory.');
      const head = tree(dir, 'HEAD');
      const base = prBase ? tree(dir, prBase) : undefined;
      const policy = (base ?? head).policy();
      if (base) head.policy();
      if (!head.files.length) fail('No supported tracked lockfiles. Check deletions and ecosystem.');
      const osv = excludeNamespaces ? advisoryCoverage(excludeNamespaces) : undefined;
      const findings = await inventory(head, policy, base, osv);
      osv?.summary.matches.sort((a, b) => {
        const x = JSON.stringify(a),
          y = JSON.stringify(b);
        return x < y ? -1 : x > y ? 1 : 0;
      });
      let history = null;
      if (previous) {
        try {
          const past = tree(dir, previous);
          if (!past.files.length) fail('No baseline coverage.');
          const old = await inventory(past, policy);
          const retained = new Set(head.files);
          history = {
            previous,
            new: difference(findings, old),
            resolved: difference(
              old.filter((f) => retained.has(f.file)),
              findings,
            ),
            removedFiles: past.files.filter((f) => !retained.has(f)),
          };
        } catch {
          /* Missing history never implies resolution. */
        }
      }
      repositories.push({
        name,
        commit: head.commit,
        osv: osv?.summary ?? null,
        files: head.files,
        findings,
        counts: counts(findings),
        status: 'complete',
        compliance: findings.some((f) => f.disposition === 'violation') ? 'fail' : 'pass',
        history,
        ...(previous && !history ? { historyUnavailable: true } : {}),
      });
    } catch (err) {
      const reason =
        err instanceof CoverageError ||
        (err instanceof Error && err.message.startsWith('Invalid .orvian.json:'))
          ? err.message
          : 'Checkout inaccessible. Check read access.';
      repositories.push({ ...empty, status: 'failed', reason });
    }
  }
  const all = repositories.flatMap((r) => r.findings);
  const complete = repositories.filter((r) => r.status === 'complete').length;
  const partial = repositories.some((r) => 'osv' in r && r.osv?.status === 'partial');
  const missingHistory = repositories.some((r) => r.historyUnavailable);
  const code =
    missingHistory || partial || complete !== repositories.length
      ? 2
      : repositories.some((r) => r.compliance === 'fail')
        ? 1
        : 0;
  return {
    version: 1,
    mode: prBase ? 'pull-request' : 'inventory',
    advisories: !excludeNamespaces
      ? 'skipped'
      : partial || complete !== repositories.length
        ? 'partial'
        : 'complete',
    complete,
    counts: counts(all),
    repositories,
    code,
  };
}
type Report = Awaited<ReturnType<typeof review>>;
export const historyError = 'Requested history unavailable. Check the previous commit and checkout depth.';
export function markdown(report: Report) {
  const lines = [
    '# Lockfile policy review',
    '',
    report.complete +
      ' / ' +
      report.repositories.length +
      ' complete · ' +
      report.counts.high +
      ' high · ' +
      report.counts.medium +
      ' medium',
    '',
    report.mode +
      ' · OSV ' +
      report.advisories +
      '. Registry metadata skipped. Review high violations first. Local counts include advisory and excepted signals.',
  ];
  for (const r of report.repositories) {
    lines.push('', '## `' + r.name + '` · ' + r.status + ' · policy ' + r.compliance, '');
    if ('reason' in r) {
      lines.push(r.reason);
      continue;
    }
    lines.push(
      '`' + r.commit + '`',
      `${r.files.length} ${r.files.length === 1 ? 'lockfile' : 'lockfiles'} · ${r.counts.high} high · ${r.counts.medium} medium`,
      r.history
        ? 'New ' +
            r.history.new.length +
            ' · resolved ' +
            r.history.resolved.length +
            ' · removed files ' +
            r.history.removedFiles.length
        : r.historyUnavailable ? historyError : 'History not requested',
    );
    lines.push('Files: ' + r.files.map((file) => '`' + file + '`').join(', '));
    if (r.osv) {
      lines.push(
        'OSV ' +
          r.osv.status +
          ' · ' +
          r.osv.eligible +
          ' eligible · ' +
          r.osv.unchecked +
          ' unchecked · ' +
          r.osv.excluded +
          ' excluded · ' +
          r.osv.matches.length +
          ' matches. Check affected versions and review available fixes. Retry incomplete lookups.',
      );
      for (const m of r.osv.matches)
        lines.push(
          '- OSV ' + m.severity + ' `' + m.id + ' ' + m.file + ' ' + m.package + '@' + m.version + '`',
        );
    }
    for (const f of r.findings)
      lines.push(
        '- **' +
          f.severity +
          ' / ' +
          f.disposition +
          '** ' +
          f.signal +
          ' `' +
          f.rule +
          ' ' +
          f.file +
          ' ' +
          f.package +
          '@' +
          f.version +
          '` · `' +
          f.evidence +
          '` ' +
          f.guidance,
      );
    if (!r.findings.length) lines.push('No local policy findings.');
    if (r.history)
      for (const [label, items] of Object.entries({ New: r.history.new, Resolved: r.history.resolved }))
        for (const f of items)
          lines.push(
            '- ' +
              label +
              ' `' +
              f.rule +
              ' ' +
              f.file +
              ' ' +
              f.package +
              '@' +
              f.version +
              ' ' +
              f.evidence +
              '`',
          );
  }
  return lines.join('\n') + '\n';
}
export function sarif(report: Report) {
  return {
    version: '2.1.0',
    runs: report.repositories.map((r) => ({
      tool: { driver: { name: 'Orvian' } },
      automationDetails: { id: r.name + '/' },
      invocations: [
        {
          executionSuccessful: r.status === 'complete' && !r.historyUnavailable,
          ...('reason' in r || r.historyUnavailable
            ? { toolExecutionNotifications: [{ level: 'error', message: { text: 'reason' in r ? r.reason : historyError } }] }
            : {}),
        },
      ],
      results: r.findings.map((f) => ({
        ruleId: f.rule,
        level: f.disposition === 'violation' ? 'error' : f.disposition === 'excepted' ? 'note' : 'warning',
        message: { text: f.package + '@' + f.version + ' ' + f.evidence + '. ' + f.guidance },
        locations: [{ physicalLocation: { artifactLocation: { uri: f.file } } }],
        properties: f,
      })),
    })),
  };
}
