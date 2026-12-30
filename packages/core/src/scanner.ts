import { RequestCache, sharedRequestCache } from './cache';
import { LockfileParseError, parsePackageLock, type ParsedLockfile } from './lockfileParser';
import { fetchNpmPackageMetadata } from './npmClient';
import { queryOsvVulnerabilities } from './osvClient';
import {
  integrityConflicts,
  normalizeExcludedNamespaces,
} from './security';
import {
  ASSUMED_PUBLIC_NOTE,
  computeRuntimeCoverage,
  getEligibleUnresolvedDependencies,
  isNpmMetadataCheckable,
  isOsvCheckable,
  NOT_CHECKED_PREFIX,
  notCheckedMessage,
  REPORT_GUIDANCE,
} from './coverage';
import { SEVERITY_RANK } from './cvss';
import { snapshotEntries } from './lockfileEntries';
import { computeScanStats } from './stats';
import type {
  LockfileEntry,
  CoverageSummary,
  IncompleteReason,
  LockfileIssue,
  PackageMetadata,
  ScanProgress,
  ScanSnapshot,
  VulnerabilityFinding,
} from './types';

function createScanId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  return `scan-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
}

async function parseLockfileOffThread(
  rawText: string,
  fileName: string,
): Promise<ParsedLockfile> {
  if (typeof Worker !== 'undefined' && rawText.length > 131_072) {
    try {
      return await new Promise<ParsedLockfile>((resolve, reject) => {
        const worker = new Worker(new URL('./lockfileWorker.ts', import.meta.url), {
          type: 'module',
        });

        worker.onmessage = (event: MessageEvent) => {
          worker.terminate();
          const data = event.data as
            | { ok: true; result: ParsedLockfile }
            | { ok: false; code?: string; message: string };
          if (data.ok) {
            resolve(data.result);
          } else if (data.code) {
            reject(
              new LockfileParseError(
                data.code as LockfileParseError['code'],
                data.message,
              ),
            );
          } else {
            reject(new Error(data.message));
          }
        };

        worker.onerror = () => {
          worker.terminate();
          try {
            resolve(parsePackageLock(rawText, fileName));
          } catch (err) {
            reject(err);
          }
        };

        worker.postMessage({ rawText, fileName });
      });
    } catch (err) {
      if (err instanceof LockfileParseError) throw err;
    }
  }

  return parsePackageLock(rawText, fileName);
}

export interface RunScanOptions {
  signal?: AbortSignal;
  cache?: RequestCache;
  fetchImpl?: typeof fetch;
  localOnly?: boolean;
  excludeNamespaces?: readonly string[];
  sourceLabel?: string;
  /** Accept packages that cannot be checked (mirrors, git, ...) without marking the scan partial */
  allowUncheckedSources?: boolean;
  /**
   * Check all eligible entries with no recorded source (no "resolved" value) as public npm
   * registry packages. Off by default: their names may be private. Results are labelled
   * assumed-public.
   */
  assumePublicUnresolved?: boolean;
  /**
   * Explicit allowlist of unresolved dependency keys authorized by the user to be checked as
   * assumed-public. Non-public or excluded dependencies are still rejected automatically.
   */
  assumedPublicKeys?: readonly string[];
  /**
   * Whether npm registry metadata is also fetched for assumed-public packages (default true).
   * Set false for advisory-only (OSV) expansion.
   */
  includeAssumedPublicMetadata?: boolean;
  onUpdate?: (snapshot: ScanSnapshot, progress: ScanProgress) => void;
  now?: () => string;
}

function normalizeAssumedKeys(
  dependencies: readonly { key: string }[],
  keys: readonly string[] | undefined,
): string[] | undefined {
  if (!keys || keys.length === 0) return undefined;
  const known = new Set(dependencies.map((d) => d.key));
  const unique = Array.from(new Set(keys.filter((k) => known.has(k)))).sort();
  return unique.length > 0 ? unique : undefined;
}

function mergeFindings(
  existing: readonly VulnerabilityFinding[],
  incoming: readonly VulnerabilityFinding[],
): VulnerabilityFinding[] {
  const byId = new Map<string, VulnerabilityFinding>();
  for (const f of existing) byId.set(`${f.packageKey}::${f.id}`, f);
  for (const f of incoming) byId.set(`${f.packageKey}::${f.id}`, f);
  return Array.from(byId.values()).sort((a, b) => {
    const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (sevDiff !== 0) return sevDiff;
    const pkgCmp = a.packageName.localeCompare(b.packageName);
    if (pkgCmp !== 0) return pkgCmp;
    return a.id.localeCompare(b.id);
  });
}

function replaceCoverageWarnings(
  warnings: readonly string[],
  coverage: CoverageSummary | undefined,
  assumePublicUnresolved: boolean,
): string[] {
  const kept = warnings.filter(
    (w) => !w.startsWith(NOT_CHECKED_PREFIX) && w !== ASSUMED_PUBLIC_NOTE,
  );
  return Array.from(new Set([...kept, ...coverageWarning(coverage, assumePublicUnresolved)]));
}

/**
 * Compares the integrity of every public-registry lockfile entry (each path, including
 * copies that share a name@version) with the registry's dist.integrity for that version.
 * A disagreement means the lockfile does not describe the published tarball.
 */
function appendIntegrityIssues(
  issues: LockfileIssue[],
  warnings: string[],
  entries: readonly LockfileEntry[],
  metadataByKey: Readonly<Record<string, PackageMetadata>>,
  lockfileFormat?: ScanSnapshot['lockfileFormat'],
): void {
  // Yarn Berry checksums hash Yarn's .zip cache archive rather than npm's .tgz tarball,
  // so comparing them against npm dist.integrity would always disagree. PR diffs still
  // compare Yarn Berry checksums between baseline and head lockfiles.
  if (lockfileFormat === 'yarn-berry') return;
  for (const dep of entries) {
    if (dep.sourceType !== 'registry') continue;
    const registryIntegrity = metadataByKey[dep.key]?.registryIntegrity;
    if (!dep.integrity || !registryIntegrity) continue;
    if (!integrityConflicts(dep.integrity, registryIntegrity)) continue;
    const message = `${dep.path}: lockfile integrity for ${dep.name}@${dep.version} does not match the integrity published by the npm registry.`;
    issues.push({
      kind: 'integrity_mismatch',
      path: dep.path,
      packageKey: dep.key,
      claimed: dep.integrity.slice(0, 120),
      actual: registryIntegrity.slice(0, 120),
      message,
    });
    warnings.push(message);
  }
}

function finalizeStatus(
  vulnerabilityQueryStatus: ScanSnapshot['vulnerabilityQueryStatus'],
  metadataUnavailable: number,
  coverage: CoverageSummary | undefined,
  allowUncheckedSources: boolean,
): { status: ScanSnapshot['status']; reasons: IncompleteReason[] } {
  const reasons: IncompleteReason[] = [];
  const failedLookups = coverage?.notCheckedByReason['lookup-failed'] ?? 0;
  if (vulnerabilityQueryStatus !== 'ok' || metadataUnavailable > 0 || failedLookups > 0) {
    reasons.push('upstream');
  }
  const uncheckedBySource = Math.max(0, (coverage?.notChecked ?? 0) - failedLookups);
  if (uncheckedBySource > 0 && !allowUncheckedSources) {
    reasons.push('unchecked-sources');
  }
  return { status: reasons.length > 0 ? 'partial' : 'complete', reasons };
}

function coverageWarning(coverage: CoverageSummary | undefined, assumePublicUnresolved: boolean): string[] {
  const warnings: string[] = [];
  if (coverage?.assumedPublic) warnings.push(ASSUMED_PUBLIC_NOTE);
  if (!coverage || coverage.notChecked === 0) return warnings;
  warnings.push(notCheckedMessage(coverage, { assumePublicUnresolved }, REPORT_GUIDANCE));
  return warnings;
}

export async function runLockfileScan(
  rawText: string,
  fileName: string,
  options: RunScanOptions = {},
): Promise<ScanSnapshot> {
  const {
    signal,
    cache = sharedRequestCache,
    fetchImpl,
    localOnly = false,
    sourceLabel,
    onUpdate,
    now = () => new Date().toISOString(),
  } = options;
  const excludedNamespaces = normalizeExcludedNamespaces(options.excludeNamespaces);

  const parsed = await parseLockfileOffThread(rawText, fileName);
  const allowUncheckedSources = options.allowUncheckedSources ?? false;
  const assumePublicUnresolved = options.assumePublicUnresolved ?? false;
  const assumedPublicKeys = assumePublicUnresolved
    ? undefined
    : normalizeAssumedKeys(parsed.dependencies, options.assumedPublicKeys);
  const includeAssumedPublicMetadata = options.includeAssumedPublicMetadata;
  const checkOptions = {
    assumePublicUnresolved,
    assumedPublicKeys,
    includeAssumedPublicMetadata,
  };
  let coverage = localOnly
    ? undefined
    : computeRuntimeCoverage(parsed.dependencies, excludedNamespaces, checkOptions, {
        vulnerabilityQueryStatus: 'pending',
        metadataByKey: {},
      });
  const createdAt = now();
  const id = createScanId();

  const state: {
    metadataByKey: Record<string, PackageMetadata>;
    vulnerabilities: VulnerabilityFinding[];
    vulnerabilityQueryStatus: ScanSnapshot['vulnerabilityQueryStatus'];
    withdrawnAdvisoriesFiltered: number;
    lockfileIssues: LockfileIssue[];
    failedOsvKeys: string[];
  } = {
    metadataByKey: {},
    vulnerabilities: [],
    vulnerabilityQueryStatus: localOnly ? 'skipped' : 'pending',
    withdrawnAdvisoriesFiltered: 0,
    lockfileIssues: [...parsed.issues],
    failedOsvKeys: [],
  };
  let warnings = [
    ...parsed.warnings,
    ...parsed.issues.map((i) => i.message),
    ...coverageWarning(coverage, assumePublicUnresolved),
  ];

  const queryableOsvKeys = localOnly
    ? []
    : parsed.dependencies
        .filter((d) => isOsvCheckable(d, excludedNamespaces, checkOptions))
        .map((d) => d.key);

  const queryableCount = localOnly
    ? 0
    : parsed.dependencies.filter((d) =>
        isNpmMetadataCheckable(d, excludedNamespaces, checkOptions),
      ).length;

  let osvDone = localOnly;
  let metadataCompleted = 0;

  const buildSnapshot = (
    status: ScanSnapshot['status'],
    completedAt?: string,
    incompleteReasons?: IncompleteReason[],
  ): ScanSnapshot => ({
    id,
    projectName: parsed.projectName,
    projectVersion: parsed.projectVersion,
    lockfileFormat: parsed.lockfileFormat,
    lockfileVersion: parsed.lockfileVersion,
    fileName: parsed.fileName,
    sourceLabel,
    localOnly,
    excludedNamespaces: excludedNamespaces.length > 0 ? excludedNamespaces : undefined,
    createdAt,
    completedAt,
    status,
    dependencies: parsed.dependencies,
    lockfileEntries: parsed.entries,
    dependencyEdges: parsed.dependencyEdges,
    metadataByKey: state.metadataByKey,
    vulnerabilities: state.vulnerabilities,
    vulnerabilityQueryStatus: state.vulnerabilityQueryStatus,
    withdrawnAdvisoriesFiltered: state.withdrawnAdvisoriesFiltered,
    lockfileIssues: state.lockfileIssues,
    coverage,
    incompleteReasons: incompleteReasons && incompleteReasons.length > 0 ? incompleteReasons : undefined,
    allowUncheckedSources: allowUncheckedSources || undefined,
    assumePublicUnresolved: assumePublicUnresolved || undefined,
    assumedPublicKeys,
    assumedPublicMetadata: includeAssumedPublicMetadata,
    failedOsvKeys: state.failedOsvKeys.length > 0 ? state.failedOsvKeys : undefined,
    warnings: Array.from(new Set(warnings)),
    stats: computeScanStats(
      parsed.dependencies,
      state.metadataByKey,
      state.vulnerabilities,
      state.withdrawnAdvisoriesFiltered,
    ),
  });

  if (localOnly) {
    const observedAt = now();
    for (const dep of parsed.dependencies) {
      state.metadataByKey[dep.key] = {
        key: dep.key,
        name: dep.name,
        version: dep.resolvedVersion,
        status: 'skipped',
        error: 'Local-only inventory mode enabled. No external requests were made.',
        maintainers: [],
        installScripts: {},
        license: dep.licenseFromLockfile,
        observedAt,
        source: 'lockfile',
      };
    }
    const localSnapshot = buildSnapshot('complete', observedAt);
    onUpdate?.(localSnapshot, {
      phase: 'complete',
      osvDone: true,
      metadataCompleted: 0,
      metadataTotal: 0,
    });
    return localSnapshot;
  }

  onUpdate?.(buildSnapshot('scanning'), {
    phase: 'scanning',
    osvDone: false,
    metadataCompleted: 0,
    metadataTotal: queryableCount,
  });

  if (signal?.aborted) {
    const cancelled = buildSnapshot('cancelled', now());
    onUpdate?.(cancelled, {
      phase: 'cancelled',
      osvDone,
      metadataCompleted,
      metadataTotal: queryableCount,
    });
    return cancelled;
  }

  const osvPromise = queryOsvVulnerabilities(parsed.dependencies, {
    signal,
    cache,
    fetchImpl,
    excludeNamespaces: excludedNamespaces,
    assumePublicUnresolved,
    assumedPublicKeys,
    now,
  })
    .then((res) => {
      state.vulnerabilities = res.findings;
      state.vulnerabilityQueryStatus = res.status;
      state.withdrawnAdvisoriesFiltered = res.withdrawnFiltered;
      state.failedOsvKeys = res.failedKeys;
      warnings.push(...res.warnings);
      osvDone = true;
      onUpdate?.(buildSnapshot('scanning'), {
        phase: 'scanning',
        osvDone,
        metadataCompleted,
        metadataTotal: queryableCount,
      });
    })
    .catch((err) => {
      if (signal?.aborted || (err instanceof Error && err.name === 'AbortError')) {
        return;
      }
      state.vulnerabilityQueryStatus = 'unavailable';
      state.failedOsvKeys = [...queryableOsvKeys].sort();
      warnings.push(
        `OSV vulnerability lookup failed (${err instanceof Error ? err.message : 'network error'}).`,
      );
      osvDone = true;
      onUpdate?.(buildSnapshot('scanning'), {
        phase: 'scanning',
        osvDone,
        metadataCompleted,
        metadataTotal: queryableCount,
      });
    });

  const npmPromise = fetchNpmPackageMetadata(parsed.dependencies, {
    signal,
    cache,
    fetchImpl,
    excludeNamespaces: excludedNamespaces,
    assumePublicUnresolved,
    assumedPublicKeys,
    includeAssumedPublicMetadata,
    now,
    onProgress: (completed, total, batch) => {
      if (batch.length > 0) {
        const next = { ...state.metadataByKey };
        for (const item of batch) {
          next[item.key] = item;
        }
        state.metadataByKey = next;
      }
      metadataCompleted = completed;
      onUpdate?.(buildSnapshot('scanning'), {
        phase: 'scanning',
        osvDone,
        metadataCompleted,
        metadataTotal: total,
      });
    },
  }).catch((err) => {
    if (signal?.aborted || (err instanceof Error && err.name === 'AbortError')) {
      return;
    }
    warnings.push(
      `npm registry metadata lookup interrupted (${err instanceof Error ? err.message : 'network error'}).`,
    );
  });

  await Promise.all([osvPromise, npmPromise]);

  if (signal?.aborted) {
    const cancelledSnapshot = buildSnapshot('cancelled', now());
    onUpdate?.(cancelledSnapshot, {
      phase: 'cancelled',
      osvDone,
      metadataCompleted,
      metadataTotal: queryableCount,
    });
    return cancelledSnapshot;
  }

  appendIntegrityIssues(
    state.lockfileIssues,
    warnings,
    parsed.entries,
    state.metadataByKey,
    parsed.lockfileFormat,
  );

  coverage = computeRuntimeCoverage(parsed.dependencies, excludedNamespaces, checkOptions, {
    vulnerabilityQueryStatus: state.vulnerabilityQueryStatus,
    failedOsvKeys: state.failedOsvKeys,
    metadataByKey: state.metadataByKey,
  });
  warnings = replaceCoverageWarnings(warnings, coverage, assumePublicUnresolved);

  const finalStats = computeScanStats(
    parsed.dependencies,
    state.metadataByKey,
    state.vulnerabilities,
    state.withdrawnAdvisoriesFiltered,
  );

  if (finalStats.metadataUnavailable > 0) {
    warnings.push(
      `Metadata unavailable for ${finalStats.metadataUnavailable} registry ${finalStats.metadataUnavailable === 1 ? 'package' : 'packages'}.`,
    );
  }

  const final = finalizeStatus(
    state.vulnerabilityQueryStatus,
    finalStats.metadataUnavailable,
    coverage,
    allowUncheckedSources,
  );
  const finalSnapshot = buildSnapshot(final.status, now(), final.reasons);
  onUpdate?.(finalSnapshot, {
    phase: 'complete',
    osvDone: true,
    metadataCompleted: queryableCount,
    metadataTotal: queryableCount,
  });

  return finalSnapshot;
}

export async function rescanSnapshotDependencies(
  sourceSnapshot: ScanSnapshot,
  options: Omit<RunScanOptions, 'cache'> = {},
): Promise<ScanSnapshot> {
  const {
    signal,
    fetchImpl,
    localOnly = sourceSnapshot.localOnly ?? false,
    onUpdate,
    now = () => new Date().toISOString(),
  } = options;
  const excludedNamespaces = normalizeExcludedNamespaces(
    options.excludeNamespaces ?? sourceSnapshot.excludedNamespaces,
  );
  const freshCache = new RequestCache({ persistence: null });
  const allowUncheckedSources =
    options.allowUncheckedSources ?? sourceSnapshot.allowUncheckedSources ?? false;
  const assumePublicUnresolved =
    options.assumePublicUnresolved ?? sourceSnapshot.assumePublicUnresolved ?? false;
  const assumedPublicKeys = assumePublicUnresolved
    ? undefined
    : normalizeAssumedKeys(
        sourceSnapshot.dependencies,
        options.assumedPublicKeys ?? sourceSnapshot.assumedPublicKeys,
      );
  const includeAssumedPublicMetadata =
    options.includeAssumedPublicMetadata ?? sourceSnapshot.assumedPublicMetadata;
  const checkOptions = {
    assumePublicUnresolved,
    assumedPublicKeys,
    includeAssumedPublicMetadata,
  };
  let coverage = localOnly
    ? undefined
    : computeRuntimeCoverage(sourceSnapshot.dependencies, excludedNamespaces, checkOptions, {
        vulnerabilityQueryStatus: 'pending',
        metadataByKey: {},
      });
  const createdAt = now();
  const id = createScanId();

  const state: {
    metadataByKey: Record<string, PackageMetadata>;
    vulnerabilities: VulnerabilityFinding[];
    vulnerabilityQueryStatus: ScanSnapshot['vulnerabilityQueryStatus'];
    withdrawnAdvisoriesFiltered: number;
    lockfileIssues: LockfileIssue[];
    failedOsvKeys: string[];
  } = {
    metadataByKey: {},
    vulnerabilities: [],
    vulnerabilityQueryStatus: localOnly ? 'skipped' : 'pending',
    withdrawnAdvisoriesFiltered: 0,
    lockfileIssues: (sourceSnapshot.lockfileIssues ?? []).filter(
      (i) => i.kind !== 'integrity_mismatch',
    ),
    failedOsvKeys: [],
  };
  let warnings: string[] = [
    ...state.lockfileIssues.map((i) => i.message),
    ...coverageWarning(coverage, assumePublicUnresolved),
  ];

  const queryableOsvKeys = localOnly
    ? []
    : sourceSnapshot.dependencies
        .filter((d) => isOsvCheckable(d, excludedNamespaces, checkOptions))
        .map((d) => d.key);

  const queryableCount = localOnly
    ? 0
    : sourceSnapshot.dependencies.filter((d) =>
        isNpmMetadataCheckable(d, excludedNamespaces, checkOptions),
      ).length;

  let osvDone = localOnly;
  let metadataCompleted = 0;

  const buildSnapshot = (
    status: ScanSnapshot['status'],
    completedAt?: string,
    incompleteReasons?: IncompleteReason[],
  ): ScanSnapshot => ({
    id,
    projectName: sourceSnapshot.projectName,
    projectVersion: sourceSnapshot.projectVersion,
    ...(sourceSnapshot.lockfileFormat ? { lockfileFormat: sourceSnapshot.lockfileFormat } : {}),
    lockfileVersion: sourceSnapshot.lockfileVersion,
    fileName: sourceSnapshot.fileName,
    sourceLabel: options.sourceLabel ?? sourceSnapshot.sourceLabel,
    localOnly,
    excludedNamespaces: excludedNamespaces.length > 0 ? excludedNamespaces : undefined,
    createdAt,
    completedAt,
    status,
    dependencies: sourceSnapshot.dependencies,
    ...(sourceSnapshot.lockfileEntries ? { lockfileEntries: sourceSnapshot.lockfileEntries } : {}),
    dependencyEdges: sourceSnapshot.dependencyEdges ?? [],
    metadataByKey: state.metadataByKey,
    vulnerabilities: state.vulnerabilities,
    vulnerabilityQueryStatus: state.vulnerabilityQueryStatus,
    withdrawnAdvisoriesFiltered: state.withdrawnAdvisoriesFiltered,
    lockfileIssues: state.lockfileIssues,
    coverage,
    incompleteReasons: incompleteReasons && incompleteReasons.length > 0 ? incompleteReasons : undefined,
    allowUncheckedSources: allowUncheckedSources || undefined,
    assumePublicUnresolved: assumePublicUnresolved || undefined,
    assumedPublicKeys,
    assumedPublicMetadata: includeAssumedPublicMetadata,
    failedOsvKeys: state.failedOsvKeys.length > 0 ? state.failedOsvKeys : undefined,
    warnings: Array.from(new Set(warnings)),
    stats: computeScanStats(
      sourceSnapshot.dependencies,
      state.metadataByKey,
      state.vulnerabilities,
      state.withdrawnAdvisoriesFiltered,
    ),
  });

  if (localOnly) {
    const observedAt = now();
    for (const dep of sourceSnapshot.dependencies) {
      state.metadataByKey[dep.key] = {
        key: dep.key,
        name: dep.name,
        version: dep.resolvedVersion,
        status: 'skipped',
        error: 'Local-only inventory mode enabled. No external requests were made.',
        maintainers: [],
        installScripts: {},
        license: dep.licenseFromLockfile,
        observedAt,
        source: 'lockfile',
      };
    }
    const localSnapshot = buildSnapshot('complete', observedAt);
    onUpdate?.(localSnapshot, {
      phase: 'complete',
      osvDone: true,
      metadataCompleted: 0,
      metadataTotal: 0,
    });
    return localSnapshot;
  }

  onUpdate?.(buildSnapshot('scanning'), {
    phase: 'scanning',
    osvDone: false,
    metadataCompleted: 0,
    metadataTotal: queryableCount,
  });

  const osvPromise = queryOsvVulnerabilities(sourceSnapshot.dependencies, {
    signal,
    cache: freshCache,
    fetchImpl,
    excludeNamespaces: excludedNamespaces,
    assumePublicUnresolved,
    assumedPublicKeys,
    now,
  })
    .then((res) => {
      state.vulnerabilities = res.findings;
      state.vulnerabilityQueryStatus = res.status;
      state.withdrawnAdvisoriesFiltered = res.withdrawnFiltered;
      state.failedOsvKeys = res.failedKeys;
      warnings.push(...res.warnings);
      osvDone = true;
      onUpdate?.(buildSnapshot('scanning'), {
        phase: 'scanning',
        osvDone,
        metadataCompleted,
        metadataTotal: queryableCount,
      });
    })
    .catch((err) => {
      if (signal?.aborted || (err instanceof Error && err.name === 'AbortError')) return;
      state.vulnerabilityQueryStatus = 'unavailable';
      state.failedOsvKeys = [...queryableOsvKeys].sort();
      warnings.push(
        `OSV vulnerability lookup failed (${err instanceof Error ? err.message : 'network error'}).`,
      );
      osvDone = true;
    });

  const npmPromise = fetchNpmPackageMetadata(sourceSnapshot.dependencies, {
    signal,
    cache: freshCache,
    fetchImpl,
    excludeNamespaces: excludedNamespaces,
    assumePublicUnresolved,
    assumedPublicKeys,
    includeAssumedPublicMetadata,
    now,
    onProgress: (completed, total, batch) => {
      if (batch.length > 0) {
        const next = { ...state.metadataByKey };
        for (const item of batch) next[item.key] = item;
        state.metadataByKey = next;
      }
      metadataCompleted = completed;
      onUpdate?.(buildSnapshot('scanning'), {
        phase: 'scanning',
        osvDone,
        metadataCompleted,
        metadataTotal: total,
      });
    },
  }).catch((err) => {
    if (signal?.aborted || (err instanceof Error && err.name === 'AbortError')) return;
    warnings.push(
      `npm registry metadata lookup interrupted (${err instanceof Error ? err.message : 'network error'}).`,
    );
  });

  await Promise.all([osvPromise, npmPromise]);

  if (signal?.aborted) {
    const cancelled = buildSnapshot('cancelled', now());
    onUpdate?.(cancelled, {
      phase: 'cancelled',
      osvDone,
      metadataCompleted,
      metadataTotal: queryableCount,
    });
    return cancelled;
  }

  appendIntegrityIssues(
    state.lockfileIssues,
    warnings,
    snapshotEntries(sourceSnapshot),
    state.metadataByKey,
    sourceSnapshot.lockfileFormat,
  );

  coverage = computeRuntimeCoverage(sourceSnapshot.dependencies, excludedNamespaces, checkOptions, {
    vulnerabilityQueryStatus: state.vulnerabilityQueryStatus,
    failedOsvKeys: state.failedOsvKeys,
    metadataByKey: state.metadataByKey,
  });
  warnings = replaceCoverageWarnings(warnings, coverage, assumePublicUnresolved);

  const finalStats = computeScanStats(
    sourceSnapshot.dependencies,
    state.metadataByKey,
    state.vulnerabilities,
    state.withdrawnAdvisoriesFiltered,
  );
  if (finalStats.metadataUnavailable > 0) {
    warnings.push(
      `Metadata unavailable for ${finalStats.metadataUnavailable} registry ${finalStats.metadataUnavailable === 1 ? 'package' : 'packages'}.`,
    );
  }
  const final = finalizeStatus(
    state.vulnerabilityQueryStatus,
    finalStats.metadataUnavailable,
    coverage,
    allowUncheckedSources,
  );
  const finalSnapshot = buildSnapshot(final.status, now(), final.reasons);
  onUpdate?.(finalSnapshot, {
    phase: 'complete',
    osvDone: true,
    metadataCompleted: queryableCount,
    metadataTotal: queryableCount,
  });
  return finalSnapshot;
}

export interface ExpandCoverageOptions {
  /** Explicitly authorized unresolved dependency keys selected by the user */
  authorizedKeys: readonly string[];
  /** Whether to also query npm registry metadata for the newly authorized dependencies (default false) */
  includeRegistryMetadata?: boolean;
  excludeNamespaces?: readonly string[];
  signal?: AbortSignal;
  cache?: RequestCache;
  fetchImpl?: typeof fetch;
  onUpdate?: (snapshot: ScanSnapshot, progress: ScanProgress) => void;
  now?: () => string;
}

/**
 * Incrementally expands advisory (and optionally npm metadata) coverage for an existing
 * snapshot by querying ONLY the user-authorized eligible unresolved dependencies.
 * Never transmits private-registry, git, file, bundled-nonpublic, local, or excluded packages.
 */
export async function expandSnapshotCoverage(
  sourceSnapshot: ScanSnapshot,
  options: ExpandCoverageOptions,
): Promise<ScanSnapshot> {
  const {
    signal,
    cache = sharedRequestCache,
    fetchImpl,
    includeRegistryMetadata = false,
    onUpdate,
    now = () => new Date().toISOString(),
  } = options;
  const excludedNamespaces = normalizeExcludedNamespaces(
    options.excludeNamespaces ?? sourceSnapshot.excludedNamespaces,
  );
  const priorAssumedKeys = sourceSnapshot.assumedPublicKeys ?? [];
  const priorCheckOptions = {
    assumePublicUnresolved: sourceSnapshot.assumePublicUnresolved === true,
    assumedPublicKeys: priorAssumedKeys,
  };

  // Strictly intersect user selection with genuinely eligible unresolved dependencies.
  const eligible = getEligibleUnresolvedDependencies(
    sourceSnapshot.dependencies,
    excludedNamespaces,
    priorCheckOptions,
  );
  const requestedSet = new Set(options.authorizedKeys);
  const newlyAuthorized = eligible.filter((d) => requestedSet.has(d.key));

  if (newlyAuthorized.length === 0) {
    return sourceSnapshot;
  }

  const nextAssumedKeys = Array.from(
    new Set([...priorAssumedKeys, ...newlyAuthorized.map((d) => d.key)]),
  ).sort();
  const nextIncludeMeta =
    includeRegistryMetadata || sourceSnapshot.assumedPublicMetadata === true;
  const nextCheckOptions = {
    assumePublicUnresolved: sourceSnapshot.assumePublicUnresolved === true,
    assumedPublicKeys: nextAssumedKeys,
    includeAssumedPublicMetadata: nextIncludeMeta,
  };

  const createdAt = now();
  const id = createScanId();
  const allowUncheckedSources = sourceSnapshot.allowUncheckedSources === true;

  const state: {
    metadataByKey: Record<string, PackageMetadata>;
    vulnerabilities: VulnerabilityFinding[];
    vulnerabilityQueryStatus: ScanSnapshot['vulnerabilityQueryStatus'];
    withdrawnAdvisoriesFiltered: number;
    lockfileIssues: LockfileIssue[];
    failedOsvKeys: string[];
  } = {
    metadataByKey: { ...sourceSnapshot.metadataByKey },
    vulnerabilities: [...sourceSnapshot.vulnerabilities],
    vulnerabilityQueryStatus:
      sourceSnapshot.vulnerabilityQueryStatus === 'skipped'
        ? 'pending'
        : sourceSnapshot.vulnerabilityQueryStatus,
    withdrawnAdvisoriesFiltered: sourceSnapshot.withdrawnAdvisoriesFiltered,
    lockfileIssues: [...(sourceSnapshot.lockfileIssues ?? [])],
    failedOsvKeys: [...(sourceSnapshot.failedOsvKeys ?? [])],
  };

  let warnings = [...sourceSnapshot.warnings];
  const npmTargets = includeRegistryMetadata
    ? newlyAuthorized.filter((d) => d.unresolvedKind !== 'bundled-unknown')
    : [];
  const metadataTotal = npmTargets.length;
  let osvDone = false;
  let metadataCompleted = 0;

  let coverage = computeRuntimeCoverage(
    sourceSnapshot.dependencies,
    excludedNamespaces,
    nextCheckOptions,
    {
      vulnerabilityQueryStatus: state.vulnerabilityQueryStatus,
      failedOsvKeys: state.failedOsvKeys,
      metadataByKey: state.metadataByKey,
    },
  );

  const buildSnapshot = (
    status: ScanSnapshot['status'],
    completedAt?: string,
    incompleteReasons?: IncompleteReason[],
  ): ScanSnapshot => ({
    id,
    projectName: sourceSnapshot.projectName,
    projectVersion: sourceSnapshot.projectVersion,
    ...(sourceSnapshot.lockfileFormat ? { lockfileFormat: sourceSnapshot.lockfileFormat } : {}),
    lockfileVersion: sourceSnapshot.lockfileVersion,
    fileName: sourceSnapshot.fileName,
    sourceLabel: sourceSnapshot.sourceLabel,
    localOnly: false,
    excludedNamespaces: excludedNamespaces.length > 0 ? excludedNamespaces : undefined,
    createdAt,
    completedAt,
    status,
    dependencies: sourceSnapshot.dependencies,
    ...(sourceSnapshot.lockfileEntries ? { lockfileEntries: sourceSnapshot.lockfileEntries } : {}),
    dependencyEdges: sourceSnapshot.dependencyEdges ?? [],
    metadataByKey: state.metadataByKey,
    vulnerabilities: state.vulnerabilities,
    vulnerabilityQueryStatus: state.vulnerabilityQueryStatus,
    withdrawnAdvisoriesFiltered: state.withdrawnAdvisoriesFiltered,
    lockfileIssues: state.lockfileIssues,
    coverage,
    incompleteReasons: incompleteReasons && incompleteReasons.length > 0 ? incompleteReasons : undefined,
    allowUncheckedSources: allowUncheckedSources || undefined,
    assumePublicUnresolved: sourceSnapshot.assumePublicUnresolved,
    assumedPublicKeys: nextAssumedKeys,
    assumedPublicMetadata: nextIncludeMeta,
    failedOsvKeys: state.failedOsvKeys.length > 0 ? state.failedOsvKeys : undefined,
    warnings: Array.from(new Set(warnings)),
    stats: computeScanStats(
      sourceSnapshot.dependencies,
      state.metadataByKey,
      state.vulnerabilities,
      state.withdrawnAdvisoriesFiltered,
    ),
  });

  onUpdate?.(buildSnapshot('scanning'), {
    phase: 'scanning',
    osvDone: false,
    metadataCompleted: 0,
    metadataTotal,
  });

  const targetKeySet = new Set(newlyAuthorized.map((d) => d.key));

  const osvPromise = queryOsvVulnerabilities(newlyAuthorized, {
    signal,
    cache,
    fetchImpl,
    excludeNamespaces: excludedNamespaces,
    assumedPublicKeys: targetKeySet,
    now,
  })
    .then((res) => {
      state.vulnerabilities = mergeFindings(state.vulnerabilities, res.findings);
      state.withdrawnAdvisoriesFiltered += res.withdrawnFiltered;
      const failedSet = new Set(state.failedOsvKeys);
      for (const k of res.checkedKeys) failedSet.delete(k);
      for (const k of res.failedKeys) failedSet.add(k);
      state.failedOsvKeys = Array.from(failedSet).sort();
      if (state.failedOsvKeys.length > 0 || res.status === 'partial') {
        state.vulnerabilityQueryStatus =
          res.checkedKeys.length === 0 && sourceSnapshot.vulnerabilityQueryStatus === 'unavailable'
            ? 'unavailable'
            : 'partial';
      } else if (res.status === 'unavailable') {
        state.vulnerabilityQueryStatus =
          sourceSnapshot.vulnerabilityQueryStatus === 'ok' ? 'partial' : 'unavailable';
      } else if (
        sourceSnapshot.vulnerabilityQueryStatus === 'ok' ||
        sourceSnapshot.vulnerabilityQueryStatus === 'skipped' ||
        sourceSnapshot.vulnerabilityQueryStatus === 'pending'
      ) {
        state.vulnerabilityQueryStatus = 'ok';
      }
      warnings.push(...res.warnings);
      osvDone = true;
      onUpdate?.(buildSnapshot('scanning'), {
        phase: 'scanning',
        osvDone,
        metadataCompleted,
        metadataTotal,
      });
    })
    .catch((err) => {
      if (signal?.aborted || (err instanceof Error && err.name === 'AbortError')) return;
      const failedSet = new Set(state.failedOsvKeys);
      for (const d of newlyAuthorized) failedSet.add(d.key);
      state.failedOsvKeys = Array.from(failedSet).sort();
      state.vulnerabilityQueryStatus =
        sourceSnapshot.vulnerabilityQueryStatus === 'ok' ? 'partial' : 'unavailable';
      warnings.push(
        `OSV vulnerability lookup failed (${err instanceof Error ? err.message : 'network error'}).`,
      );
      osvDone = true;
    });

  // Update skipped metadata note for newly authorized advisory-only entries so UI/drawer reflects truth.
  const observedAt = now();
  for (const dep of newlyAuthorized) {
    if (!includeRegistryMetadata || dep.unresolvedKind === 'bundled-unknown') {
      const existingMeta = state.metadataByKey[dep.key];
      if (!existingMeta || existingMeta.status === 'skipped') {
        state.metadataByKey[dep.key] = {
          key: dep.key,
          name: dep.name,
          version: dep.resolvedVersion,
          status: 'skipped',
          error:
            dep.unresolvedKind === 'bundled-unknown'
              ? 'Bundled package checked against OSV as assumed public; npm registry metadata describes a separate download, so it is not used.'
              : 'Checked against OSV as assumed public; npm registry metadata was not requested.',
          maintainers: [],
          installScripts: {},
          license: dep.licenseFromLockfile,
          observedAt,
          source: 'lockfile',
        };
      }
    }
  }

  const npmPromise =
    npmTargets.length > 0
      ? fetchNpmPackageMetadata(npmTargets, {
          signal,
          cache,
          fetchImpl,
          excludeNamespaces: excludedNamespaces,
          assumedPublicKeys: new Set(npmTargets.map((d) => d.key)),
          includeAssumedPublicMetadata: true,
          now,
          onProgress: (completed, total, batch) => {
            if (batch.length > 0) {
              const next = { ...state.metadataByKey };
              for (const item of batch) next[item.key] = item;
              state.metadataByKey = next;
            }
            metadataCompleted = completed;
            onUpdate?.(buildSnapshot('scanning'), {
              phase: 'scanning',
              osvDone,
              metadataCompleted,
              metadataTotal: total,
            });
          },
        }).catch((err) => {
          if (signal?.aborted || (err instanceof Error && err.name === 'AbortError')) return;
          warnings.push(
            `npm registry metadata lookup interrupted (${err instanceof Error ? err.message : 'network error'}).`,
          );
        })
      : Promise.resolve();

  await Promise.all([osvPromise, npmPromise]);

  if (signal?.aborted) {
    const cancelled = buildSnapshot('cancelled', now());
    onUpdate?.(cancelled, {
      phase: 'cancelled',
      osvDone,
      metadataCompleted,
      metadataTotal,
    });
    return cancelled;
  }

  coverage = computeRuntimeCoverage(
    sourceSnapshot.dependencies,
    excludedNamespaces,
    nextCheckOptions,
    {
      vulnerabilityQueryStatus: state.vulnerabilityQueryStatus,
      failedOsvKeys: state.failedOsvKeys,
      metadataByKey: state.metadataByKey,
    },
  );
  warnings = replaceCoverageWarnings(
    warnings,
    coverage,
    sourceSnapshot.assumePublicUnresolved === true,
  );

  const finalStats = computeScanStats(
    sourceSnapshot.dependencies,
    state.metadataByKey,
    state.vulnerabilities,
    state.withdrawnAdvisoriesFiltered,
  );
  const final = finalizeStatus(
    state.vulnerabilityQueryStatus,
    finalStats.metadataUnavailable,
    coverage,
    allowUncheckedSources,
  );
  const finalSnapshot = buildSnapshot(final.status, now(), final.reasons);
  onUpdate?.(finalSnapshot, {
    phase: 'complete',
    osvDone: true,
    metadataCompleted: metadataTotal,
    metadataTotal,
  });
  return finalSnapshot;
}

export interface RetryFailedOptions {
  signal?: AbortSignal;
  fetchImpl?: typeof fetch;
  onUpdate?: (snapshot: ScanSnapshot, progress: ScanProgress) => void;
  now?: () => string;
}

/**
 * Retries ONLY failed OSV lookups and unavailable npm registry metadata lookups on an
 * existing snapshot without broadening privacy scope or re-fetching succeeded items.
 */
export async function retryFailedSnapshotLookups(
  sourceSnapshot: ScanSnapshot,
  options: RetryFailedOptions = {},
): Promise<ScanSnapshot> {
  if (sourceSnapshot.localOnly) {
    return sourceSnapshot;
  }
  const { signal, fetchImpl, onUpdate, now = () => new Date().toISOString() } = options;
  const excludedNamespaces = normalizeExcludedNamespaces(sourceSnapshot.excludedNamespaces);
  const checkOptions = {
    assumePublicUnresolved: sourceSnapshot.assumePublicUnresolved === true,
    assumedPublicKeys: sourceSnapshot.assumedPublicKeys,
    includeAssumedPublicMetadata: sourceSnapshot.assumedPublicMetadata,
  };

  const failedOsvSet = new Set(sourceSnapshot.failedOsvKeys ?? []);
  const osvTargets =
    sourceSnapshot.vulnerabilityQueryStatus === 'unavailable'
      ? sourceSnapshot.dependencies.filter((d) =>
          isOsvCheckable(d, excludedNamespaces, checkOptions),
        )
      : sourceSnapshot.dependencies.filter(
          (d) => failedOsvSet.has(d.key) && isOsvCheckable(d, excludedNamespaces, checkOptions),
        );

  const npmTargets = sourceSnapshot.dependencies.filter(
    (d) =>
      sourceSnapshot.metadataByKey[d.key]?.status === 'unavailable' &&
      isNpmMetadataCheckable(d, excludedNamespaces, checkOptions),
  );

  if (osvTargets.length === 0 && npmTargets.length === 0) {
    return sourceSnapshot;
  }

  const freshCache = new RequestCache({ persistence: null });
  const createdAt = now();
  const id = createScanId();
  const allowUncheckedSources = sourceSnapshot.allowUncheckedSources === true;

  const state: {
    metadataByKey: Record<string, PackageMetadata>;
    vulnerabilities: VulnerabilityFinding[];
    vulnerabilityQueryStatus: ScanSnapshot['vulnerabilityQueryStatus'];
    withdrawnAdvisoriesFiltered: number;
    lockfileIssues: LockfileIssue[];
    failedOsvKeys: string[];
  } = {
    metadataByKey: { ...sourceSnapshot.metadataByKey },
    vulnerabilities: [...sourceSnapshot.vulnerabilities],
    vulnerabilityQueryStatus: sourceSnapshot.vulnerabilityQueryStatus,
    withdrawnAdvisoriesFiltered: sourceSnapshot.withdrawnAdvisoriesFiltered,
    lockfileIssues: (sourceSnapshot.lockfileIssues ?? []).filter(
      (i) => i.kind !== 'integrity_mismatch',
    ),
    failedOsvKeys: [...(sourceSnapshot.failedOsvKeys ?? [])],
  };

  let warnings = sourceSnapshot.warnings.filter(
    (w) =>
      !w.startsWith('OSV ') &&
      !w.startsWith('Metadata unavailable for ') &&
      !w.startsWith('npm registry metadata lookup interrupted'),
  );
  let osvDone = osvTargets.length === 0;
  let metadataCompleted = 0;
  const metadataTotal = npmTargets.length;

  let coverage = sourceSnapshot.coverage;

  const buildSnapshot = (
    status: ScanSnapshot['status'],
    completedAt?: string,
    incompleteReasons?: IncompleteReason[],
  ): ScanSnapshot => ({
    id,
    projectName: sourceSnapshot.projectName,
    projectVersion: sourceSnapshot.projectVersion,
    ...(sourceSnapshot.lockfileFormat ? { lockfileFormat: sourceSnapshot.lockfileFormat } : {}),
    lockfileVersion: sourceSnapshot.lockfileVersion,
    fileName: sourceSnapshot.fileName,
    sourceLabel: sourceSnapshot.sourceLabel,
    localOnly: false,
    excludedNamespaces: excludedNamespaces.length > 0 ? excludedNamespaces : undefined,
    createdAt,
    completedAt,
    status,
    dependencies: sourceSnapshot.dependencies,
    ...(sourceSnapshot.lockfileEntries ? { lockfileEntries: sourceSnapshot.lockfileEntries } : {}),
    dependencyEdges: sourceSnapshot.dependencyEdges ?? [],
    metadataByKey: state.metadataByKey,
    vulnerabilities: state.vulnerabilities,
    vulnerabilityQueryStatus: state.vulnerabilityQueryStatus,
    withdrawnAdvisoriesFiltered: state.withdrawnAdvisoriesFiltered,
    lockfileIssues: state.lockfileIssues,
    coverage,
    incompleteReasons: incompleteReasons && incompleteReasons.length > 0 ? incompleteReasons : undefined,
    allowUncheckedSources: allowUncheckedSources || undefined,
    assumePublicUnresolved: sourceSnapshot.assumePublicUnresolved,
    assumedPublicKeys: sourceSnapshot.assumedPublicKeys,
    assumedPublicMetadata: sourceSnapshot.assumedPublicMetadata,
    failedOsvKeys: state.failedOsvKeys.length > 0 ? state.failedOsvKeys : undefined,
    warnings: Array.from(new Set(warnings)),
    stats: computeScanStats(
      sourceSnapshot.dependencies,
      state.metadataByKey,
      state.vulnerabilities,
      state.withdrawnAdvisoriesFiltered,
    ),
  });

  onUpdate?.(buildSnapshot('scanning'), {
    phase: 'scanning',
    osvDone,
    metadataCompleted: 0,
    metadataTotal,
  });

  const osvPromise =
    osvTargets.length > 0
      ? queryOsvVulnerabilities(osvTargets, {
          signal,
          cache: freshCache,
          fetchImpl,
          excludeNamespaces: excludedNamespaces,
          assumePublicUnresolved: checkOptions.assumePublicUnresolved,
          assumedPublicKeys: checkOptions.assumedPublicKeys,
          now,
        })
          .then((res) => {
            state.vulnerabilities = mergeFindings(state.vulnerabilities, res.findings);
            state.withdrawnAdvisoriesFiltered += res.withdrawnFiltered;
            const remainingFailed = new Set(
              sourceSnapshot.vulnerabilityQueryStatus === 'unavailable'
                ? osvTargets.map((d) => d.key)
                : state.failedOsvKeys,
            );
            for (const k of res.checkedKeys) remainingFailed.delete(k);
            for (const k of res.failedKeys) remainingFailed.add(k);
            state.failedOsvKeys = Array.from(remainingFailed).sort();
            if (state.failedOsvKeys.length === 0 && res.status === 'ok') {
              state.vulnerabilityQueryStatus = 'ok';
            } else if (res.status === 'unavailable' && res.checkedKeys.length === 0) {
              state.vulnerabilityQueryStatus =
                sourceSnapshot.vulnerabilityQueryStatus === 'unavailable'
                  ? 'unavailable'
                  : 'partial';
            } else {
              state.vulnerabilityQueryStatus = 'partial';
            }
            warnings.push(...res.warnings);
            osvDone = true;
            onUpdate?.(buildSnapshot('scanning'), {
              phase: 'scanning',
              osvDone,
              metadataCompleted,
              metadataTotal,
            });
          })
          .catch((err) => {
            if (signal?.aborted || (err instanceof Error && err.name === 'AbortError')) return;
            state.failedOsvKeys = Array.from(
              new Set([...state.failedOsvKeys, ...osvTargets.map((d) => d.key)]),
            ).sort();
            state.vulnerabilityQueryStatus =
              sourceSnapshot.vulnerabilityQueryStatus === 'unavailable' ? 'unavailable' : 'partial';
            warnings.push(
              `OSV vulnerability lookup failed (${err instanceof Error ? err.message : 'network error'}).`,
            );
            osvDone = true;
          })
      : Promise.resolve();

  const npmPromise =
    npmTargets.length > 0
      ? fetchNpmPackageMetadata(npmTargets, {
          signal,
          cache: freshCache,
          fetchImpl,
          excludeNamespaces: excludedNamespaces,
          assumePublicUnresolved: checkOptions.assumePublicUnresolved,
          assumedPublicKeys: checkOptions.assumedPublicKeys,
          includeAssumedPublicMetadata: checkOptions.includeAssumedPublicMetadata,
          now,
          onProgress: (completed, total, batch) => {
            if (batch.length > 0) {
              const next = { ...state.metadataByKey };
              for (const item of batch) next[item.key] = item;
              state.metadataByKey = next;
            }
            metadataCompleted = completed;
            onUpdate?.(buildSnapshot('scanning'), {
              phase: 'scanning',
              osvDone,
              metadataCompleted,
              metadataTotal: total,
            });
          },
        }).catch((err) => {
          if (signal?.aborted || (err instanceof Error && err.name === 'AbortError')) return;
          warnings.push(
            `npm registry metadata lookup interrupted (${err instanceof Error ? err.message : 'network error'}).`,
          );
        })
      : Promise.resolve();

  await Promise.all([osvPromise, npmPromise]);

  if (signal?.aborted) {
    const cancelled = buildSnapshot('cancelled', now());
    onUpdate?.(cancelled, {
      phase: 'cancelled',
      osvDone,
      metadataCompleted,
      metadataTotal,
    });
    return cancelled;
  }

  appendIntegrityIssues(
    state.lockfileIssues,
    warnings,
    snapshotEntries(sourceSnapshot),
    state.metadataByKey,
    sourceSnapshot.lockfileFormat,
  );

  coverage = computeRuntimeCoverage(sourceSnapshot.dependencies, excludedNamespaces, checkOptions, {
    vulnerabilityQueryStatus: state.vulnerabilityQueryStatus,
    failedOsvKeys: state.failedOsvKeys,
    metadataByKey: state.metadataByKey,
  });
  warnings = replaceCoverageWarnings(
    warnings,
    coverage,
    checkOptions.assumePublicUnresolved,
  );

  const finalStats = computeScanStats(
    sourceSnapshot.dependencies,
    state.metadataByKey,
    state.vulnerabilities,
    state.withdrawnAdvisoriesFiltered,
  );
  if (finalStats.metadataUnavailable > 0) {
    warnings.push(
      `Metadata unavailable for ${finalStats.metadataUnavailable} registry ${finalStats.metadataUnavailable === 1 ? 'package' : 'packages'}.`,
    );
  }

  const final = finalizeStatus(
    state.vulnerabilityQueryStatus,
    finalStats.metadataUnavailable,
    coverage,
    allowUncheckedSources,
  );
  const finalSnapshot = buildSnapshot(final.status, now(), final.reasons);
  onUpdate?.(finalSnapshot, {
    phase: 'complete',
    osvDone: true,
    metadataCompleted: metadataTotal,
    metadataTotal,
  });
  return finalSnapshot;
}
