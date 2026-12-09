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
  computeCoverage,
  isNpmMetadataCheckable,
  notCheckedMessage,
  REPORT_GUIDANCE,
} from './coverage';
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
   * Check entries with no recorded source (no "resolved" value) as public npm registry
   * packages. Off by default: their names may be private. Results are labelled assumed-public.
   */
  assumePublicUnresolved?: boolean;
  onUpdate?: (snapshot: ScanSnapshot, progress: ScanProgress) => void;
  now?: () => string;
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
  if (vulnerabilityQueryStatus !== 'ok' || metadataUnavailable > 0) reasons.push('upstream');
  if (coverage && coverage.notChecked > 0 && !allowUncheckedSources) {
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
  const coverage = localOnly
    ? undefined
    : computeCoverage(parsed.dependencies, excludedNamespaces, { assumePublicUnresolved });
  const createdAt = now();
  const id = createScanId();

  const state: {
    metadataByKey: Record<string, PackageMetadata>;
    vulnerabilities: VulnerabilityFinding[];
    vulnerabilityQueryStatus: ScanSnapshot['vulnerabilityQueryStatus'];
    withdrawnAdvisoriesFiltered: number;
    lockfileIssues: LockfileIssue[];
  } = {
    metadataByKey: {},
    vulnerabilities: [],
    vulnerabilityQueryStatus: localOnly ? 'skipped' : 'pending',
    withdrawnAdvisoriesFiltered: 0,
    lockfileIssues: [...parsed.issues],
  };
  const warnings = [
    ...parsed.warnings,
    ...parsed.issues.map((i) => i.message),
    ...coverageWarning(coverage, assumePublicUnresolved),
  ];

  const queryableCount = localOnly
    ? 0
    : parsed.dependencies.filter((d) =>
        isNpmMetadataCheckable(d, excludedNamespaces, { assumePublicUnresolved }),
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
    now,
  })
    .then((res) => {
      state.vulnerabilities = res.findings;
      state.vulnerabilityQueryStatus = res.status;
      state.withdrawnAdvisoriesFiltered = res.withdrawnFiltered;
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
  const coverage = localOnly
    ? undefined
    : computeCoverage(sourceSnapshot.dependencies, excludedNamespaces, { assumePublicUnresolved });
  const createdAt = now();
  const id = createScanId();

  const state: {
    metadataByKey: Record<string, PackageMetadata>;
    vulnerabilities: VulnerabilityFinding[];
    vulnerabilityQueryStatus: ScanSnapshot['vulnerabilityQueryStatus'];
    withdrawnAdvisoriesFiltered: number;
    lockfileIssues: LockfileIssue[];
  } = {
    metadataByKey: {},
    vulnerabilities: [],
    vulnerabilityQueryStatus: localOnly ? 'skipped' : 'pending',
    withdrawnAdvisoriesFiltered: 0,
    lockfileIssues: (sourceSnapshot.lockfileIssues ?? []).filter(
      (i) => i.kind !== 'integrity_mismatch',
    ),
  };
  const warnings: string[] = [
    ...state.lockfileIssues.map((i) => i.message),
    ...coverageWarning(coverage, assumePublicUnresolved),
  ];

  const queryableCount = localOnly
    ? 0
    : sourceSnapshot.dependencies.filter((d) =>
        isNpmMetadataCheckable(d, excludedNamespaces, { assumePublicUnresolved }),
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
    now,
  })
    .then((res) => {
      state.vulnerabilities = res.findings;
      state.vulnerabilityQueryStatus = res.status;
      state.withdrawnAdvisoriesFiltered = res.withdrawnFiltered;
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
