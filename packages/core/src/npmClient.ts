import { RequestCache, sharedRequestCache } from './cache';
import { checkBasis, isNpmMetadataCheckable } from './coverage';
import { fetchJsonWithRetry, HttpError, runWithConcurrency } from './http';
import {
  encodeNpmPackageForRegistry,
  extractInstallScripts,
  extractLicenseString,
  matchesExcludedNamespace,
  sanitizeExternalUrl,
} from './security';
import type { DependencyRecord, PackageMetadata } from './types';

const NPM_ALLOWED_ORIGINS = new Set(['https://registry.npmjs.org']);
const NPM_REGISTRY_BASE = 'https://registry.npmjs.org/';
const NPM_CONCURRENCY = 8;

export const NO_RESOLVED_URL_REASON =
  'No resolved URL in the lockfile, so the source registry cannot be verified. Not sent to OSV or npm (not checked).';
const NPM_CACHE_TTL_MS = 6 * 60 * 60 * 1000; // 6 hours

interface RawNpmVersionManifest {
  name?: unknown;
  version?: unknown;
  deprecated?: unknown;
  description?: unknown;
  license?: unknown;
  homepage?: unknown;
  repository?: unknown;
  scripts?: unknown;
  maintainers?: unknown;
  _npmUser?: unknown;
  dist?: unknown;
}

function extractDistIntegrity(raw: unknown): string | undefined {
  if (!raw || typeof raw !== 'object') return undefined;
  const integrity = (raw as Record<string, unknown>).integrity;
  return typeof integrity === 'string' && integrity.trim() ? integrity.trim().slice(0, 1024) : undefined;
}

export interface FetchNpmMetadataOptions {
  signal?: AbortSignal;
  cache?: RequestCache;
  fetchImpl?: typeof fetch;
  excludeNamespaces?: readonly string[];
  /** Also fetch entries with no recorded source (--assume-public-unresolved) */
  assumePublicUnresolved?: boolean;
  /** Explicitly authorized unresolved dependency keys to check as assumed-public */
  assumedPublicKeys?: ReadonlySet<string> | readonly string[];
  /** Whether to query npm registry metadata for assumed-public entries (default true) */
  includeAssumedPublicMetadata?: boolean;
  now?: () => string;
  onProgress?: (completed: number, total: number, batch: PackageMetadata[]) => void;
}

function extractMaintainers(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const names = new Set<string>();
  for (const item of raw) {
    if (typeof item === 'string' && item.trim()) {
      names.add(item.trim());
    } else if (item && typeof item === 'object') {
      const name = (item as Record<string, unknown>).name;
      if (typeof name === 'string' && name.trim()) {
        names.add(name.trim());
      }
    }
  }
  return Array.from(names).sort((a, b) => a.localeCompare(b));
}

function extractPublisher(raw: unknown): string | undefined {
  if (raw && typeof raw === 'object') {
    const name = (raw as Record<string, unknown>).name;
    if (typeof name === 'string' && name.trim()) {
      return name.trim();
    }
  }
  return undefined;
}

function extractRepositoryUrl(raw: unknown): string | undefined {
  if (typeof raw === 'string') {
    return sanitizeExternalUrl(raw);
  }
  if (raw && typeof raw === 'object') {
    return sanitizeExternalUrl((raw as Record<string, unknown>).url);
  }
  return undefined;
}

function skipReasonFor(
  dep: DependencyRecord,
  excludedByNamespace: boolean,
  options: {
    assumePublicUnresolved?: boolean;
    assumedPublicKeys?: ReadonlySet<string> | readonly string[];
    includeAssumedPublicMetadata?: boolean;
  },
): string {
  if (excludedByNamespace) {
    return 'Excluded by namespace privacy filter (not transmitted externally).';
  }
  if (dep.sourceType === 'private-registry') {
    return 'Non-public registry package excluded from public npm queries by default.';
  }
  if (dep.sourceType === 'local' || dep.sourceType === 'file') {
    return 'Local or workspace package (not queried against public npm registry).';
  }
  if (dep.sourceType === 'git') {
    return 'Git dependency (not queried against public npm registry).';
  }
  const basis = checkBasis(dep, options);
  if (basis === 'bundled') {
    return 'Bundled inside a public npm registry package: checked against OSV by name and version, but registry metadata describes a separate download, so it is not used.';
  }
  if (basis === 'assumed-public' && options.includeAssumedPublicMetadata === false) {
    return 'Checked against OSV as assumed public; npm registry metadata was not requested.';
  }
  if (dep.sourceType === 'unknown' && !dep.resolvedUrl) {
    return NO_RESOLVED_URL_REASON;
  }
  return 'Package name or version is not a queryable public npm release.';
}

export async function fetchNpmPackageMetadata(
  dependencies: readonly DependencyRecord[],
  options: FetchNpmMetadataOptions = {},
): Promise<Record<string, PackageMetadata>> {
  const {
    signal,
    cache = sharedRequestCache,
    fetchImpl,
    excludeNamespaces,
    assumePublicUnresolved,
    assumedPublicKeys,
    includeAssumedPublicMetadata,
    now = () => new Date().toISOString(),
    onProgress,
  } = options;
  const checkOpts = {
    assumePublicUnresolved,
    assumedPublicKeys,
    includeAssumedPublicMetadata,
  };

  const results: Record<string, PackageMetadata> = {};
  const toFetch: DependencyRecord[] = [];
  const initialSkipped: PackageMetadata[] = [];

  for (const dep of dependencies) {
    const excludedByNamespace = matchesExcludedNamespace(dep.name, excludeNamespaces);
    if (
      excludedByNamespace ||
      !isNpmMetadataCheckable(dep, excludeNamespaces, checkOpts)
    ) {
      const meta: PackageMetadata = {
        key: dep.key,
        name: dep.name,
        version: dep.resolvedVersion,
        status: 'skipped',
        error: skipReasonFor(dep, excludedByNamespace, checkOpts),
        maintainers: [],
        installScripts: {},
        license: dep.licenseFromLockfile,
        observedAt: now(),
        source: 'lockfile',
      };
      results[dep.key] = meta;
      initialSkipped.push(meta);
    } else {
      toFetch.push(dep);
    }
  }

  toFetch.sort((a, b) => {
    if (a.direct !== b.direct) return a.direct ? -1 : 1;
    if (a.dev !== b.dev) return a.dev ? 1 : -1;
    return a.name.localeCompare(b.name);
  });

  const total = toFetch.length;
  let completed = 0;
  let pendingBatch: PackageMetadata[] = [...initialSkipped];
  let lastEmit = Date.now();

  const flushProgress = (force = false) => {
    if (!onProgress) return;
    const elapsed = Date.now() - lastEmit;
    if (force || pendingBatch.length >= 12 || elapsed >= 120) {
      const toSend = pendingBatch;
      pendingBatch = [];
      lastEmit = Date.now();
      onProgress(completed, total, toSend);
    }
  };

  if (initialSkipped.length > 0) {
    flushProgress(true);
  }

  await runWithConcurrency(
    toFetch,
    NPM_CONCURRENCY,
    async (dep) => {
      const encodedName = encodeNpmPackageForRegistry(dep.name);
      const encodedVersion = encodeURIComponent(dep.resolvedVersion);
      const url = `${NPM_REGISTRY_BASE}${encodedName}/${encodedVersion}`;
      const cacheKey = `npm:meta:${dep.name}@${dep.resolvedVersion}`;

      let meta: PackageMetadata;
      try {
        const fetched = await cache.getOrFetch<PackageMetadata>(
          cacheKey,
          NPM_CACHE_TTL_MS,
          async () => {
            const raw = await fetchJsonWithRetry<RawNpmVersionManifest>(url, {
              method: 'GET',
              timeoutMs: 10_000,
              retries: 2,
              signal,
              fetchImpl,
              allowedOrigins: NPM_ALLOWED_ORIGINS,
            });

            if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
              throw new Error('Malformed npm registry response');
            }

            const deprecated =
              typeof raw.deprecated === 'string' && raw.deprecated.trim()
                ? raw.deprecated.trim().slice(0, 1000)
                : undefined;

            return {
              key: dep.key,
              name: dep.name,
              version: dep.resolvedVersion,
              status: 'ok',
              deprecated,
              maintainers: extractMaintainers(raw.maintainers),
              publisher: extractPublisher(raw._npmUser),
              installScripts: extractInstallScripts(raw.scripts, dep.sourceType, dep.resolvedUrl),
              license: extractLicenseString(raw.license) ?? dep.licenseFromLockfile,
              registryIntegrity: extractDistIntegrity(raw.dist),
              description:
                typeof raw.description === 'string'
                  ? raw.description.trim().slice(0, 500)
                  : undefined,
              homepage: sanitizeExternalUrl(raw.homepage),
              repository: extractRepositoryUrl(raw.repository),
              observedAt: now(),
              source: 'npm registry',
            };
          },
          (val) => val.status === 'ok',
        );

        meta = { ...fetched, key: dep.key };
      } catch (err) {
        if (signal?.aborted || (err instanceof Error && err.name === 'AbortError')) {
          throw err;
        }
        let errorMessage = 'Metadata request failed.';
        if (err instanceof HttpError) {
          if (err.status === 404) {
            errorMessage =
              'Package version not found in public npm registry (may be private or unpublished).';
          } else if (err.status === 429) {
            errorMessage = 'npm registry rate limit reached.';
          } else {
            errorMessage = `npm registry returned HTTP ${err.status}.`;
          }
        } else if (err instanceof Error) {
          errorMessage = err.message;
        }

        meta = {
          key: dep.key,
          name: dep.name,
          version: dep.resolvedVersion,
          status: 'unavailable',
          error: errorMessage,
          maintainers: [],
          installScripts: {},
          license: dep.licenseFromLockfile,
          observedAt: now(),
          source: 'npm registry',
        };
      }

      results[dep.key] = meta;
      completed++;
      pendingBatch.push(meta);
      flushProgress(false);
    },
    signal,
  );

  flushProgress(true);
  return results;
}
