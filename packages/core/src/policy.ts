import { rawResolvedOf, snapshotEntries } from './lockfileEntries';
import { compareSnapshots } from './diffEngine';
import { defaultAllowedSourcesFor, parseAllowedSources } from './gate';
import { isValidNpmPackageName } from './security';
import type { ScanSnapshot } from './types';

const rules = {
  source: [
    'high',
    'Source is outside approved HTTPS registries. Verify the mirror or restore the registry URL.',
  ],
  integrity: [
    'high',
    'Missing or weak integrity pin. Regenerate from a trusted registry and inspect the digest.',
  ],
  script: ['medium', 'Install or build flag recorded. Review lifecycle code in isolation before approval.'],
  mismatch: [
    'high',
    'Lockfile inconsistency. Compare the tarball identity and digest with a trusted publication.',
  ],
  changed: [
    'high',
    'Same-version integrity changed or cannot be verified. Restore the original pin and investigate.',
  ],
  path: ['medium', 'Same-version URL changed on the same host. Verify the tarball path and redirects.'],
  removed: ['high', 'Lockfile removed. Confirm the migration and restore coverage before merging.'],
} as const;
type Rule = keyof typeof rules;
type Exception = {
  rule: 'script' | 'integrity';
  package: string;
  version: string;
  file: string;
  reason: string;
};
export type Policy = {
  version: 1;
  allowedSources?: string[];
  deniedSources?: string[];
  minimumIntegrity: 'present' | 'sha512';
  blockAt: 'high' | 'medium' | 'none';
  exceptions?: Exception[];
};
export const safeFile =
  /^(?:[a-zA-Z0-9_-][a-zA-Z0-9._-]*\/)*(?:package-lock\.json|pnpm-lock\.yaml|yarn\.lock)$/;
const versionPattern = /^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.+-]+)?$/;
function check(ok: unknown, field: string): asserts ok {
  if (!ok) throw new Error('Invalid .orvian.json: ' + field);
}
export function parsePolicy(raw: string): Policy {
  check(raw.length <= 65536, 'maximum 64 KiB');
  let p;
  try {
    p = JSON.parse(raw);
  } catch {
    throw new Error('Invalid .orvian.json: expected JSON');
  }
  check(p && typeof p === 'object' && p.version === 1, 'version must be 1');
  check(
    Object.keys(p).every((k) =>
      ['version', 'allowedSources', 'deniedSources', 'minimumIntegrity', 'blockAt', 'exceptions'].includes(k),
    ),
    'unknown setting',
  );
  check(['present', 'sha512'].includes(p.minimumIntegrity), 'minimumIntegrity expected present or sha512');
  check(['high', 'medium', 'none'].includes(p.blockAt), 'blockAt expected high, medium or none');
  for (const field of ['allowedSources', 'deniedSources']) {
    const hosts = p[field];
    if (hosts === undefined) continue;
    check(
      Array.isArray(hosts) &&
        hosts.length &&
        hosts.every((h) => {
          if (
            typeof h !== 'string' ||
            !/^[a-z0-9.-]+(:[0-9]+)?$/.test(h) ||
            h.includes('..') ||
            h
              .split(':')[0]!
              .split('.')
              .some((label) => label.length > 63 || label.startsWith('-') || label.endsWith('-'))
          )
            return false;
          try {
            return parseAllowedSources(h).has(h) && new URL('https://' + h).host === h;
          } catch {
            return false;
          }
        }),
      field + ' requires canonical lowercase hosts',
    );
  }
  check(
    p.exceptions === undefined || (Array.isArray(p.exceptions) && p.exceptions.length <= 100),
    'exceptions expected array of up to 100 entries',
  );
  let keys = Object.keys(p).length;
  for (const e of p.exceptions ?? []) {
    check(
      e &&
        Object.keys(e).length === 5 &&
        ['script', 'integrity'].includes(e.rule) &&
        typeof e.package === 'string' &&
        isValidNpmPackageName(e.package) &&
        typeof e.version === 'string' &&
        versionPattern.test(e.version) &&
        typeof e.file === 'string' &&
        safeFile.test(e.file) &&
        typeof e.reason === 'string' &&
        e.reason.trim().length >= 10,
      'exception needs script/integrity, exact package, version, file and reason (10+ characters)',
    );
    keys += 5;
  }
  check((raw.match(/"(?:[^"\\]|\\.)*"\s*:/g) ?? []).length === keys, 'duplicate keys');
  return p;
}
export function evaluatePolicy(policy: Policy, file: string, current?: ScanSnapshot, base?: ScanSnapshot) {
  const findings = new Map<string, Finding>();
  function add(rule: Rule, name: string, version: string, evidence: string) {
    const [severity, guidance] = rules[rule];
    const exempt = policy.exceptions?.some(
      (e) => e.rule === rule && e.file === file && e.package === name && e.version === version,
    );
    const disposition = exempt
      ? 'excepted'
      : policy.blockAt === 'none' || (severity === 'medium' && policy.blockAt === 'high')
        ? 'advisory'
        : 'violation';
    const signal =
      rule === 'script' || rule === 'mismatch' || rule === 'path' ? 'review signal' : 'policy condition';
    const item = {
      file,
      signal,
      rule: 'orvian/' + rule,
      package: isValidNpmPackageName(name) ? name : '[unknown]',
      version: versionPattern.test(version) ? version : '[unknown]',
      severity,
      disposition,
      evidence,
      guidance,
    };
    findings.set(JSON.stringify(item), item);
  }
  if (!current) add('removed', '', '', 'Absent from HEAD');
  else {
    const allow = new Set(
      policy.allowedSources ?? defaultAllowedSourcesFor(current.lockfileFormat).split(','),
    );
    const deny = new Set(policy.deniedSources);
    const prior = new Map(base ? snapshotEntries(base).map((e) => [e.path, e]) : []);
    for (const e of snapshotEntries(current)) {
      if (e.sourceType === 'local') {
        const old = prior.get(e.path);
        if (old && old.sourceType !== 'local')
          add('source', e.name, e.version, 'Registry or external entry replaced by workspace link');
        else if (
          e.resolvedUrl &&
          (/^(?:https?:|git(?:\+[^:]+)?:|file:|[/\\]|[a-z]:)/i.test(e.resolvedUrl) ||
            (current.lockfileFormat === 'npm' && e.resolvedUrl.split(/[/\\]/).includes('..')))
        )
          add('source', e.name, e.version, 'Unexpected external target on workspace link');
        continue;
      }
      let host = '';
      try {
        const url = new URL(e.resolvedUrl ?? '');
        const original = rawResolvedOf(e);
        if (
          (!original || new URL(original).origin === url.origin) &&
          url.protocol === 'https:' &&
          ['registry', 'private-registry'].includes(e.sourceType)
        )
          host = url.host;
      } catch {
        /* missing or redacted */
      }
      if (!host || !allow.has(host) || deny.has(host))
        add(
          'source',
          e.name,
          e.version,
          host && /^[a-z0-9.:-]{1,255}$/.test(host)
            ? 'Unapproved host ' + host
            : 'Missing, insecure or non-registry source',
        );
      const hashes = e.integrity?.trim().split(/\s+/) ?? [];
      const strong = hashes.some((h) => /^sha512-[A-Za-z0-9+/]{86}==$/.test(h));
      if (
        !strong &&
        (policy.minimumIntegrity === 'sha512' ||
          !hashes.some((h) =>
            /^(sha1-[A-Za-z0-9+/]{27}=|sha256-[A-Za-z0-9+/]{43}=|sha384-[A-Za-z0-9+/]{64})$/.test(h),
          ))
      )
        add('integrity', e.name, e.version, 'Required pin: ' + policy.minimumIntegrity);
    }
    const deps = new Map(current.dependencies.map((d) => [d.key, d]));
    for (const d of current.dependencies)
      if (d.hasInstallScriptInLockfile)
        add(
          'script',
          d.name,
          d.resolvedVersion,
          current.lockfileFormat === 'pnpm' ? 'requiresBuild' : 'hasInstallScript',
        );
    for (const issue of current.lockfileIssues ?? []) {
      const dep = deps.get(issue.packageKey);
      add('mismatch', dep?.name ?? '', dep?.resolvedVersion ?? '', issue.kind);
    }
    if (base) {
      const diff = compareSnapshots(base, current);
      for (const change of diff.dependencyChanges) {
        if (change.kind === 'integrity_changed' || change.kind === 'resolved_url_changed')
          add(
            change.kind === 'integrity_changed' ? 'changed' : 'path',
            change.packageName,
            change.relevantVersion,
            change.kind,
          );
      }
      for (const d of diff.unverifiedIntegrityUpgrades)
        add('changed', d.packageName, d.version, 'Unverified upgrade');
    }
  }
  return [...findings.keys()].sort().map((k) => findings.get(k)!);
}
export interface Finding {
  file: string;
  signal: string;
  rule: string;
  package: string;
  version: string;
  severity: 'high' | 'medium';
  disposition: string;
  evidence: string;
  guidance: string;
}
