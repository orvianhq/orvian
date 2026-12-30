import { RequestCache, sharedRequestCache } from './cache';
import {
  computeCvssV3BaseScore,
  normalizeSeverityLabel,
  SEVERITY_RANK,
  severityFromCvssScore,
} from './cvss';
import { isOsvCheckable } from './coverage';
import { fetchJsonWithRetry, runWithConcurrency } from './http';
import { compareSemver, parseSemver, type ParsedSemver } from './semver';
import { sanitizeExternalUrl } from './security';
import type { DependencyRecord, SeverityLevel, VulnerabilityFinding, VulnerabilityReference } from './types';

const OSV_ALLOWED_ORIGINS = new Set(['https://api.osv.dev']);
const OSV_QUERYBATCH_URL = 'https://api.osv.dev/v1/querybatch';
const OSV_VULN_URL_PREFIX = 'https://api.osv.dev/v1/vulns/';
const OSV_BATCH_SIZE = 500;
const OSV_DETAIL_CONCURRENCY = 6;
const OSV_VULN_CACHE_TTL_MS = 60 * 60 * 1000; // 1 hour

interface OsvBatchQuery {
  package: { name: string; ecosystem: 'npm' };
  version: string;
  page_token?: string;
}

interface OsvBatchResultEntry {
  vulns?: Array<{ id?: unknown; modified?: unknown }>;
  next_page_token?: unknown;
}

interface OsvBatchResponse {
  results?: OsvBatchResultEntry[];
}

interface RawOsvVulnerability {
  id?: unknown;
  aliases?: unknown;
  summary?: unknown;
  details?: unknown;
  withdrawn?: unknown;
  published?: unknown;
  modified?: unknown;
  severity?: Array<{ type?: unknown; score?: unknown }>;
  database_specific?: { severity?: unknown };
  references?: Array<{ type?: unknown; url?: unknown }>;
  affected?: Array<{
    package?: { name?: unknown; ecosystem?: unknown };
    ranges?: Array<{
      events?: Array<{ introduced?: unknown; fixed?: unknown }>;
    }>;
  }>;
}

export interface OsvQueryResult {
  findings: VulnerabilityFinding[];
  status: 'ok' | 'partial' | 'unavailable';
  withdrawnFiltered: number;
  warnings: string[];
  /** Dependency keys whose OSV querybatch lookup completed cleanly */
  checkedKeys: string[];
  /** Dependency keys whose OSV querybatch lookup failed, returned malformed data, or hit pagination limit */
  failedKeys: string[];
}

export interface QueryOsvOptions {
  signal?: AbortSignal;
  cache?: RequestCache;
  fetchImpl?: typeof fetch;
  excludeNamespaces?: readonly string[];
  /** Also check all eligible entries with no recorded source (--assume-public-unresolved) */
  assumePublicUnresolved?: boolean;
  /** Explicitly authorized unresolved dependency keys to check as assumed-public */
  assumedPublicKeys?: ReadonlySet<string> | readonly string[];
  now?: () => string;
}

function isValidOsvId(id: string): boolean {
  return /^[A-Za-z0-9._-]{3,128}$/.test(id);
}

function extractSeverity(raw: RawOsvVulnerability): {
  severity: SeverityLevel;
  cvssScore?: number;
  cvssVector?: string;
} {
  let cvssScore: number | undefined;
  let cvssVector: string | undefined;

  if (Array.isArray(raw.severity)) {
    for (const item of raw.severity) {
      if (item && typeof item.score === 'string') {
        const computed = computeCvssV3BaseScore(item.score);
        if (computed !== undefined && (cvssScore === undefined || computed > cvssScore)) {
          cvssScore = computed;
          cvssVector = item.score;
        }
      }
    }
  }

  const dbSeverity = normalizeSeverityLabel(raw.database_specific?.severity);
  if (cvssScore !== undefined) {
    return {
      severity: severityFromCvssScore(cvssScore),
      cvssScore,
      cvssVector,
    };
  }

  if (dbSeverity) {
    return { severity: dbSeverity, cvssScore, cvssVector };
  }

  return { severity: 'unknown', cvssScore, cvssVector };
}

type RangeEvent = { introduced?: unknown; fixed?: unknown; last_affected?: unknown; limit?: unknown };

/**
 * Returns the fixed version(s) of the affected interval(s) that contain the installed
 * version, following OSV range semantics (introduced / fixed / last_affected events).
 * Fixes for other release lines are not returned.
 */
function extractFixedVersions(
  raw: RawOsvVulnerability,
  packageName: string,
  installedVersion: string,
): string[] {
  const installed = parseSemver(installedVersion);
  if (!installed || !Array.isArray(raw.affected)) return [];
  const fixes = new Map<string, ParsedSemver>();

  for (const aff of raw.affected) {
    if (!aff || typeof aff !== 'object') continue;
    const pkg = aff.package;
    if (pkg && typeof pkg.name === 'string' && pkg.name !== packageName) continue;
    if (pkg && typeof pkg.ecosystem === 'string' && pkg.ecosystem.toLowerCase() !== 'npm') continue;
    if (!Array.isArray(aff.ranges)) continue;

    for (const range of aff.ranges as Array<{ type?: unknown; events?: unknown }>) {
      if (!range || !Array.isArray(range.events)) continue;
      if (typeof range.type === 'string' && range.type.toUpperCase() === 'GIT') continue;

      const events: Array<{ kind: 'introduced' | 'fixed' | 'last_affected'; raw: string; v: ParsedSemver }> = [];
      for (const evt of range.events as RangeEvent[]) {
        if (!evt || typeof evt !== 'object') continue;
        for (const kind of ['introduced', 'fixed', 'last_affected'] as const) {
          const value = evt[kind];
          if (typeof value !== 'string') continue;
          const v = parseSemver(value);
          if (v) events.push({ kind, raw: value.trim(), v });
        }
      }
      events.sort((a, b) => compareSemver(a.v, b.v));

      let open: ParsedSemver | undefined;
      for (const evt of events) {
        if (evt.kind === 'introduced') {
          open ??= evt.v;
          continue;
        }
        if (!open) continue;
        const inside =
          compareSemver(installed, open) >= 0 &&
          (evt.kind === 'fixed'
            ? compareSemver(installed, evt.v) < 0
            : compareSemver(installed, evt.v) <= 0);
        if (inside && evt.kind === 'fixed') fixes.set(evt.raw, evt.v);
        open = undefined;
      }
    }
  }

  return Array.from(fixes.entries())
    .sort((a, b) => compareSemver(a[1], b[1]))
    .map(([rawVersion]) => rawVersion);
}

function extractReferences(raw: RawOsvVulnerability): VulnerabilityReference[] {
  if (!Array.isArray(raw.references)) return [];
  const refs: VulnerabilityReference[] = [];
  const seen = new Set<string>();

  for (const ref of raw.references) {
    if (!ref || typeof ref !== 'object') continue;
    const url = sanitizeExternalUrl(ref.url);
    if (!url || seen.has(url)) continue;
    seen.add(url);
    refs.push({
      type: typeof ref.type === 'string' ? ref.type : undefined,
      url,
    });
    if (refs.length >= 8) break;
  }

  return refs;
}

export async function queryOsvVulnerabilities(
  dependencies: readonly DependencyRecord[],
  options: QueryOsvOptions = {},
): Promise<OsvQueryResult> {
  const {
    signal,
    cache = sharedRequestCache,
    fetchImpl,
    excludeNamespaces,
    assumePublicUnresolved,
    assumedPublicKeys,
    now = () => new Date().toISOString(),
  } = options;

  const queryable = dependencies.filter((d) =>
    isOsvCheckable(d, excludeNamespaces, { assumePublicUnresolved, assumedPublicKeys }),
  );

  if (queryable.length === 0) {
    return {
      findings: [],
      status: 'ok',
      withdrawnFiltered: 0,
      warnings: [],
      checkedKeys: [],
      failedKeys: [],
    };
  }

  const warnings: string[] = [];
  const hitsByPackageKey = new Map<string, { dep: DependencyRecord; vulnIds: Set<string> }>();
  const allVulnIds = new Set<string>();
  const checkedSet = new Set<string>();
  const failedSet = new Set<string>();

  let failedBatches = 0;
  let totalBatches = 0;
  let unfinishedPagination = 0;
  let malformedResults = 0;

  for (let i = 0; i < queryable.length; i += OSV_BATCH_SIZE) {
    if (signal?.aborted) {
      throw new DOMException('Aborted', 'AbortError');
    }

    const slice = queryable.slice(i, i + OSV_BATCH_SIZE);
    let pending: Array<{ dep: DependencyRecord; pageToken?: string }> = slice.map((dep) => ({
      dep,
    }));

    const failedBeforeSlice = failedBatches;
    let pageGuard = 0;
    while (pending.length > 0 && pageGuard < 5) {
      pageGuard++;
      totalBatches++;
      const queries: OsvBatchQuery[] = pending.map(({ dep, pageToken }) => {
        const q: OsvBatchQuery = {
          package: { name: dep.name, ecosystem: 'npm' },
          version: dep.resolvedVersion,
        };
        if (pageToken) q.page_token = pageToken;
        return q;
      });

      try {
        const response = await fetchJsonWithRetry<OsvBatchResponse>(OSV_QUERYBATCH_URL, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ queries }),
          timeoutMs: 15_000,
          retries: 2,
          signal,
          fetchImpl,
          allowedOrigins: OSV_ALLOWED_ORIGINS,
        });

        // OSV returns exactly one result object per query, in order. Anything else is a
        // truncated or malformed response and must not be read as "no advisories".
        const rawResults: unknown = response?.results;
        if (
          !Array.isArray(rawResults) ||
          rawResults.length !== pending.length ||
          rawResults.some((r) => !r || typeof r !== 'object' || Array.isArray(r))
        ) {
          throw new Error(
            `malformed response: expected ${pending.length} results, received ${Array.isArray(rawResults) ? rawResults.length : 'none'}`,
          );
        }
        const results = rawResults as OsvBatchResultEntry[];
        const nextPending: Array<{ dep: DependencyRecord; pageToken?: string }> = [];

        for (let idx = 0; idx < pending.length; idx++) {
          const item = pending[idx];
          const res = results[idx];
          if (!item || !res) continue;

          let itemMalformed = false;
          // Keep valid hits even if another item or page token is malformed.
          if (
            (res.vulns !== undefined && !Array.isArray(res.vulns)) ||
            (res.next_page_token !== undefined && typeof res.next_page_token !== 'string')
          ) {
            malformedResults++;
            itemMalformed = true;
          }
          if (Array.isArray(res.vulns)) {
            for (const v of res.vulns) {
              if (v && typeof v.id === 'string' && isValidOsvId(v.id)) {
                allVulnIds.add(v.id);
                let bucket = hitsByPackageKey.get(item.dep.key);
                if (!bucket) {
                  bucket = { dep: item.dep, vulnIds: new Set() };
                  hitsByPackageKey.set(item.dep.key, bucket);
                }
                bucket.vulnIds.add(v.id);
              } else {
                malformedResults++;
                itemMalformed = true;
              }
            }
          }

          if (itemMalformed) {
            failedSet.add(item.dep.key);
            checkedSet.delete(item.dep.key);
          }

          if (typeof res.next_page_token === 'string' && res.next_page_token.trim()) {
            nextPending.push({ dep: item.dep, pageToken: res.next_page_token });
          } else if (!itemMalformed && !failedSet.has(item.dep.key)) {
            checkedSet.add(item.dep.key);
          }
        }

        pending = nextPending;
      } catch (err) {
        if (signal?.aborted || (err instanceof Error && err.name === 'AbortError')) {
          throw err;
        }
        failedBatches++;
        for (const item of pending) {
          failedSet.add(item.dep.key);
          checkedSet.delete(item.dep.key);
        }
        warnings.push(
          `OSV vulnerability batch query failed (${err instanceof Error ? err.message : 'network error'}).`,
        );
        break;
      }
    }

    // A failed batch is already counted; only flag slices that stopped at the page limit.
    if (pending.length > 0 && failedBatches === failedBeforeSlice) {
      unfinishedPagination += pending.length;
      for (const item of pending) {
        failedSet.add(item.dep.key);
        checkedSet.delete(item.dep.key);
      }
    }
  }

  if (malformedResults) warnings.push('Malformed OSV results. Advisory coverage is incomplete.');

  if (unfinishedPagination > 0) {
    warnings.push(
      `OSV pagination did not finish for ${unfinishedPagination} ${unfinishedPagination === 1 ? 'package' : 'packages'}; results for them may be incomplete.`,
    );
  }

  if (failedBatches > 0 && failedBatches === totalBatches) {
    return {
      findings: [],
      status: 'unavailable',
      withdrawnFiltered: 0,
      warnings,
      checkedKeys: [],
      failedKeys: Array.from(failedSet).sort(),
    };
  }

  const detailById = new Map<string, RawOsvVulnerability>();
  let failedDetailCount = 0;

  await runWithConcurrency(
    Array.from(allVulnIds),
    OSV_DETAIL_CONCURRENCY,
    async (vulnId) => {
      try {
        const detail = await cache.getOrFetch<RawOsvVulnerability>(
          `osv:vuln:${vulnId}`,
          OSV_VULN_CACHE_TTL_MS,
          () =>
            fetchJsonWithRetry<RawOsvVulnerability>(
              `${OSV_VULN_URL_PREFIX}${encodeURIComponent(vulnId)}`,
              {
                method: 'GET',
                timeoutMs: 12_000,
                retries: 2,
                signal,
                fetchImpl,
                allowedOrigins: OSV_ALLOWED_ORIGINS,
              },
            ),
          (val) => val?.id === vulnId,
        );
        // Validate cache hits too, before applying withdrawal or severity.
        if (detail?.id !== vulnId) throw new Error('OSV advisory identity mismatch');
        detailById.set(vulnId, detail);
      } catch (err) {
        if (signal?.aborted || (err instanceof Error && err.name === 'AbortError')) {
          throw err;
        }
        failedDetailCount++;
      }
    },
    signal,
  );

  if (failedDetailCount > 0) {
    warnings.push(
      `Could not fetch full details for ${failedDetailCount} OSV ${failedDetailCount === 1 ? 'advisory' : 'advisories'}.`,
    );
  }

  const observedAt = now();
  const findings: VulnerabilityFinding[] = [];
  const withdrawnSeen = new Set<string>();

  for (const { dep, vulnIds } of hitsByPackageKey.values()) {
    for (const id of vulnIds) {
      const raw = detailById.get(id);
      if (raw && typeof raw.withdrawn === 'string' && raw.withdrawn.trim().length > 0) {
        withdrawnSeen.add(id);
        continue;
      }

      if (!raw) {
        findings.push({
          id,
          aliases: [],
          packageKey: dep.key,
          packageName: dep.name,
          packageVersion: dep.resolvedVersion,
          summary: `Advisory ${id} matched ${dep.name}@${dep.resolvedVersion} (details unavailable)`,
          details: 'OSV matched this package version, but full advisory details could not be retrieved.',
          severity: 'unknown',
          fixedVersions: [],
          references: [
            { type: 'ADVISORY', url: `https://osv.dev/vulnerability/${encodeURIComponent(id)}` },
          ],
          observedAt,
          source: 'OSV',
          evidence: `OSV querybatch matched npm package ${dep.name} at resolved version ${dep.resolvedVersion}.`,
        });
        continue;
      }

      const { severity, cvssScore, cvssVector } = extractSeverity(raw);
      const aliases = Array.isArray(raw.aliases)
        ? raw.aliases.filter((a): a is string => typeof a === 'string' && a.trim().length > 0)
        : [];
      const fixedVersions = extractFixedVersions(raw, dep.name, dep.resolvedVersion);
      const references = extractReferences(raw);
      if (!references.some((r) => r.url.includes('osv.dev'))) {
        references.unshift({
          type: 'ADVISORY',
          url: `https://osv.dev/vulnerability/${encodeURIComponent(id)}`,
        });
      }

      const summary =
        typeof raw.summary === 'string' && raw.summary.trim()
          ? raw.summary.trim()
          : `Security advisory ${id}`;
      const details =
        typeof raw.details === 'string' && raw.details.trim()
          ? raw.details.trim().slice(0, 4000)
          : summary;

      const evidenceParts = [
        `Matched exact resolved version ${dep.name}@${dep.resolvedVersion} in OSV (${id}${aliases.length ? `, ${aliases.join(', ')}` : ''}).`,
      ];
      if (fixedVersions.length > 0) {
        evidenceParts.push(`Fixed in: ${fixedVersions.join(', ')}.`);
      }

      findings.push({
        id,
        aliases,
        packageKey: dep.key,
        packageName: dep.name,
        packageVersion: dep.resolvedVersion,
        summary,
        details,
        severity,
        cvssScore,
        cvssVector,
        fixedVersions,
        references,
        published: typeof raw.published === 'string' ? raw.published : undefined,
        modified: typeof raw.modified === 'string' ? raw.modified : undefined,
        observedAt,
        source: 'OSV',
        evidence: evidenceParts.join(' '),
      });
    }
  }

  findings.sort((a, b) => {
    const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (sevDiff !== 0) return sevDiff;
    const pkgCmp = a.packageName.localeCompare(b.packageName);
    if (pkgCmp !== 0) return pkgCmp;
    return a.id.localeCompare(b.id);
  });

  const status =
    failedBatches > 0 || failedDetailCount > 0 || malformedResults > 0 || unfinishedPagination > 0 ? 'partial' : 'ok';

  return {
    findings,
    status,
    withdrawnFiltered: withdrawnSeen.size,
    warnings,
    checkedKeys: Array.from(checkedSet).sort(),
    failedKeys: Array.from(failedSet).sort(),
  };
}
