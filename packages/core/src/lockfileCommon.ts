// Shared lockfile parsing utilities and hardening invariants used by npm, pnpm and Yarn parsers.
import { recordResolved } from './lockfileEntries';
import {
  isPublicNpmRegistryUrl,
  isRedactedResolvedValue,
  parseRegistryTarballUrl,
  stripUrlCredentials,
  unsupportedIntegrityAlgorithms,
} from './security';
import { dependencyScope } from './stats';
import type {
  DependencyEdge,
  DependencyRecord,
  DependencySourceType,
  LockfileEntry,
  LockfileFormat,
  LockfileIssue,
  UnresolvedKind,
} from './types';

export const MAX_LOCKFILE_BYTES = 15 * 1024 * 1024; // 15 MB
export const MAX_PACKAGE_ENTRIES = 15_000;

export const SUPPORTED_LOCKFILE_NAMES = [
  'package-lock.json',
  'pnpm-lock.yaml',
  'yarn.lock',
] as const;

export type SupportedLockfileName = (typeof SUPPORTED_LOCKFILE_NAMES)[number];

const SUPPORTED_LOCKFILE_SET = new Set<string>(SUPPORTED_LOCKFILE_NAMES);

/** Directories skipped during automatic workspace/monorepo lockfile discovery. */
export const IGNORED_DISCOVERY_DIRS: ReadonlySet<string> = new Set([
  'node_modules',
  '.git',
  'dist',
  'vendor',
]);

export function isSupportedLockfileName(fileName: string): fileName is SupportedLockfileName {
  return SUPPORTED_LOCKFILE_SET.has(fileName);
}

export function shouldSkipDiscoveryDir(dirName: string): boolean {
  return IGNORED_DISCOVERY_DIRS.has(dirName);
}

/**
 * Filters and deterministically sorts candidate relative POSIX lockfile paths:
 * - keeps only supported lockfile basenames (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`)
 * - excludes paths traversing `..` or any ignored directory (`node_modules`, `.git`, `dist`, `vendor`)
 * - deduplicates and sorts root-level files first, then by directory depth, then lexicographically
 */
export function filterAndSortLockfilePaths(relPaths: readonly string[]): string[] {
  const seen = new Set<string>();
  const kept: string[] = [];
  for (const raw of relPaths) {
    const normalized = raw.replace(/\\/g, '/').replace(/^\.\//, '').replace(/^\/+/, '');
    if (!normalized) continue;
    const segments = normalized.split('/');
    if (segments.some((s) => !s || s === '.' || s === '..')) continue;
    const base = segments[segments.length - 1]!;
    if (!isSupportedLockfileName(base)) continue;
    const dirs = segments.slice(0, -1);
    if (dirs.some((d) => shouldSkipDiscoveryDir(d))) continue;
    if (seen.has(normalized)) continue;
    seen.add(normalized);
    kept.push(normalized);
  }
  return kept.sort((a, b) => {
    const depthDiff = a.split('/').length - b.split('/').length;
    if (depthDiff !== 0) return depthDiff;
    return a.localeCompare(b);
  });
}

export type LockfileErrorCode =
  | 'FILE_TOO_LARGE'
  | 'INVALID_JSON'
  | 'INVALID_YAML'
  | 'UNSUPPORTED_VERSION'
  | 'INVALID_STRUCTURE'
  | 'TOO_MANY_DEPENDENCIES';

export class LockfileParseError extends Error {
  readonly code: LockfileErrorCode;

  constructor(code: LockfileErrorCode, message: string) {
    super(message);
    this.name = 'LockfileParseError';
    this.code = code;
  }
}

export interface ParsedLockfile {
  projectName: string;
  projectVersion?: string;
  lockfileFormat: LockfileFormat;
  lockfileVersion: number | string;
  fileName: string;
  dependencies: DependencyRecord[];
  /** Every entry by lockfile path, including copies that share a name@version */
  entries: LockfileEntry[];
  dependencyEdges: DependencyEdge[];
  /** Entries whose name or version disagree with their resolved registry tarball */
  issues: LockfileIssue[];
  warnings: string[];
}

export function assertLockfileByteSize(rawText: string): void {
  const byteSize =
    rawText.length > MAX_LOCKFILE_BYTES || rawText.length * 3 <= MAX_LOCKFILE_BYTES
      ? rawText.length
      : new TextEncoder().encode(rawText).byteLength;
  if (byteSize > MAX_LOCKFILE_BYTES) {
    throw new LockfileParseError(
      'FILE_TOO_LARGE',
      `File exceeds the 15 MB size limit (${(byteSize / (1024 * 1024)).toFixed(1)} MB).`,
    );
  }
}

const BASE64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

function hexToBase64(hex: string): string {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i]!;
    const b1 = i + 1 < bytes.length ? bytes[i + 1]! : 0;
    const b2 = i + 2 < bytes.length ? bytes[i + 2]! : 0;
    out += BASE64_CHARS[b0 >> 2]!;
    out += BASE64_CHARS[((b0 & 3) << 4) | (b1 >> 4)]!;
    out += i + 1 < bytes.length ? BASE64_CHARS[((b1 & 15) << 2) | (b2 >> 6)]! : '=';
    out += i + 2 < bytes.length ? BASE64_CHARS[b2 & 63]! : '=';
  }
  return out;
}

/** Converts a 40-char hex SHA-1 digest (e.g. from Yarn v1 resolved URL fragment) to SRI. */
export function hexSha1ToSri(hex: string): string | undefined {
  const trimmed = hex.trim();
  if (!/^[0-9a-f]{40}$/i.test(trimmed)) return undefined;
  return `sha1-${hexToBase64(trimmed)}`;
}

/** Converts a 128-char hex SHA-512 digest (e.g. from Yarn Berry checksum) to SRI. */
export function hexSha512ToSri(hex: string): string | undefined {
  const trimmed = hex.trim();
  if (!/^[0-9a-f]{128}$/i.test(trimmed)) return undefined;
  return `sha512-${hexToBase64(trimmed)}`;
}

/** Canonical public npm registry tarball URL for a package name and version. */
export function canonicalRegistryTarballUrl(name: string, version: string): string {
  const base = name.startsWith('@') ? name.slice(name.indexOf('/') + 1) : name;
  return `https://registry.npmjs.org/${name}/-/${base}-${version}.tgz`;
}

/** Classifies a non-empty resolved specifier string into a DependencySourceType. */
export function classifyResolvedUrl(resolved: string): DependencySourceType {
  const trimmed = resolved.trim();
  if (!trimmed) return 'unknown';
  if (trimmed.startsWith('file:') || trimmed.startsWith('portal:')) return 'file';
  if (trimmed.startsWith('link:') || trimmed.startsWith('workspace:')) return 'local';
  if (
    trimmed.startsWith('git+') ||
    trimmed.startsWith('git://') ||
    trimmed.startsWith('github:') ||
    trimmed.startsWith('ssh://') ||
    trimmed.endsWith('.git') ||
    /\.git(?:#|$)/i.test(trimmed)
  ) {
    return 'git';
  }
  if (trimmed.startsWith('https://') || trimmed.startsWith('http://')) {
    return isPublicNpmRegistryUrl(trimmed) ? 'registry' : 'private-registry';
  }
  return 'unknown';
}

export const UNRESOLVED_RANK: Record<UnresolvedKind, number> = {
  'bundled-public': 0,
  alias: 1,
  'no-resolved': 2,
  'bundled-unknown': 3,
  'bundled-nonpublic': 4,
};

export function sourceEntryRank(
  entry: LockfileEntry,
  unresolvedKind?: UnresolvedKind,
): { rank: number; unresolvedKind?: UnresolvedKind } {
  if (entry.sourceType === 'local') return { rank: -1 };
  if (entry.sourceType === 'registry') return { rank: 0 };
  if (entry.sourceType === 'unknown' && !entry.resolvedUrl) {
    const kind = unresolvedKind ?? 'no-resolved';
    if (kind === 'bundled-public') return { rank: 0, unresolvedKind: kind };
    return { rank: 1 + UNRESOLVED_RANK[kind], unresolvedKind: kind };
  }
  if (entry.sourceType === 'unknown') return { rank: 6 };
  if (entry.sourceType === 'private-registry') return { rank: 7 };
  if (entry.sourceType === 'git') return { rank: 8 };
  return { rank: 9 };
}

export interface DependencyPathScopeContext {
  /** Keys directly declared in root/workspace `dependencies` or `peerDependencies` */
  prodDirectKeys?: ReadonlySet<string>;
  /** Keys directly declared in root/workspace `dependencies`, `peerDependencies`, or `optionalDependencies` */
  nonDevDirectKeys?: ReadonlySet<string>;
  /** Production-only directed edges (`dependencies` / `peerDependencies`) */
  prodAdjacency?: ReadonlyMap<string, Set<string>>;
  /** Non-dev directed edges (`dependencies` / `peerDependencies` / `optionalDependencies`) */
  nonDevAdjacency?: ReadonlyMap<string, Set<string>>;
}

function runPathBfs(
  seedKeys: readonly string[],
  adjacency: ReadonlyMap<string, Set<string>>,
  isAllowedNode: (key: string) => boolean,
): Map<string, string[][]> {
  const maxDepth = 50;
  const maxPathsPerNode = 3;
  const pathsByKey = new Map<string, string[][]>();
  const queue: Array<{ key: string; chain: string[] }> = [];

  for (const key of seedKeys) {
    if (!isAllowedNode(key)) continue;
    pathsByKey.set(key, [[key]]);
    queue.push({ key, chain: [key] });
  }

  let head = 0;
  while (head < queue.length) {
    const current = queue[head++]!;
    if (current.chain.length >= maxDepth) continue;

    const children = adjacency.get(current.key);
    if (!children) continue;

    const sortedChildren = Array.from(children).sort();
    for (const childKey of sortedChildren) {
      if (!isAllowedNode(childKey) || current.chain.includes(childKey)) continue; // Avoid cycles & wrong-scope edges
      const nextChain = [...current.chain, childKey];
      const existing = pathsByKey.get(childKey);

      if (!existing) {
        pathsByKey.set(childKey, [nextChain]);
        queue.push({ key: childKey, chain: nextChain });
      } else {
        const minLen = existing[0]!.length;
        if (existing.length < maxPathsPerNode && nextChain.length <= minLen + 1) {
          const serialized = nextChain.join('>');
          if (!existing.some((c) => c.join('>') === serialized)) {
            existing.push(nextChain);
          }
        }
      }
    }
  }

  return pathsByKey;
}

/**
 * Computes shortest deterministic dependency chains from direct dependencies to each
 * transitive dependency using breadth-first traversal (up to depth 50).
 * For production dependencies, prefers pure-production edges over shorter dev/optional paths.
 */
export function computeDependencyPaths(
  dependencies: DependencyRecord[],
  adjacency: ReadonlyMap<string, Set<string>>,
  scopeContext?: DependencyPathScopeContext,
): void {
  const byKey = new Map(dependencies.map((d) => [d.key, d]));
  const isProdNode = (key: string) => {
    const dep = byKey.get(key);
    return dep !== undefined && dep.sourceType !== 'local' && dependencyScope(dep) === 'production';
  };
  const isNonDevNode = (key: string) => {
    const dep = byKey.get(key);
    return dep !== undefined && dep.sourceType !== 'local' && dependencyScope(dep) !== 'development';
  };

  const allDirectKeys = dependencies.filter((d) => d.direct).map((d) => d.key);
  const prodDirectKeys = scopeContext?.prodDirectKeys
    ? dependencies
        .filter((d) => d.direct && scopeContext.prodDirectKeys!.has(d.key) && isProdNode(d.key))
        .map((d) => d.key)
    : dependencies.filter((d) => d.direct && isProdNode(d.key)).map((d) => d.key);
  const nonDevDirectKeys = scopeContext?.nonDevDirectKeys
    ? dependencies
        .filter((d) => d.direct && scopeContext.nonDevDirectKeys!.has(d.key) && isNonDevNode(d.key))
        .map((d) => d.key)
    : dependencies.filter((d) => d.direct && isNonDevNode(d.key)).map((d) => d.key);

  const prodDirectSet = new Set(prodDirectKeys);
  const nonDevDirectSet = new Set(nonDevDirectKeys);

  const prodPathsByKey = runPathBfs(
    prodDirectKeys,
    scopeContext?.prodAdjacency ?? adjacency,
    isProdNode,
  );
  const nonDevPathsByKey = runPathBfs(
    nonDevDirectKeys,
    scopeContext?.nonDevAdjacency ?? adjacency,
    isNonDevNode,
  );
  const allPathsByKey = runPathBfs(allDirectKeys, adjacency, () => true);

  for (const dep of dependencies) {
    const scope = dependencyScope(dep);
    if (dep.sourceType !== 'local' && scope === 'production') {
      if (prodDirectSet.has(dep.key)) {
        dep.introducedBy = [[dep.key]];
      } else {
        const prodChains = prodPathsByKey.get(dep.key);
        const nonDevChains = nonDevPathsByKey.get(dep.key);
        const fallbackChains = allPathsByKey.get(dep.key);
        if (prodChains && prodChains.length > 0) {
          dep.introducedBy = prodChains;
        } else if (nonDevChains && nonDevChains.length > 0) {
          dep.introducedBy = nonDevChains;
        } else if (dep.direct) {
          dep.introducedBy = [[dep.key]];
        } else if (fallbackChains && fallbackChains.length > 0) {
          dep.introducedBy = fallbackChains;
        }
      }
      continue;
    }

    if (dep.sourceType !== 'local' && scope === 'optional') {
      if (nonDevDirectSet.has(dep.key)) {
        dep.introducedBy = [[dep.key]];
      } else {
        const nonDevChains = nonDevPathsByKey.get(dep.key);
        const fallbackChains = allPathsByKey.get(dep.key);
        if (nonDevChains && nonDevChains.length > 0) {
          dep.introducedBy = nonDevChains;
        } else if (dep.direct) {
          dep.introducedBy = [[dep.key]];
        } else if (fallbackChains && fallbackChains.length > 0) {
          dep.introducedBy = fallbackChains;
        }
      }
      continue;
    }

    const chains = allPathsByKey.get(dep.key);
    if (dep.direct) {
      dep.introducedBy = [[dep.key]];
    } else if (chains && chains.length > 0) {
      dep.introducedBy = chains;
    }
  }
}

export interface NormalizedEntryInput {
  /** Deterministic unique path/locator in the lockfile (sorted for key-order independence) */
  path: string;
  claimedName: string;
  claimedVersion: string;
  sourceType: DependencySourceType;
  /** Raw unstripped resolved URL/specifier, if any */
  rawResolved?: string;
  /** Raw SRI integrity string, if any */
  integrity?: string;
  /** Whether to validate rawResolved against parseRegistryTarballUrl when sourceType === 'registry' */
  verifyTarballUrl?: boolean;
  direct?: boolean;
  specifier?: string;
  dev?: boolean;
  optional?: boolean;
  devOptional?: boolean;
  peer?: boolean;
  bundled?: boolean;
  extraneous?: boolean;
  aliasNames?: string[];
  hasInstallScriptInLockfile?: boolean;
  licenseFromLockfile?: string;
  unresolvedKind?: UnresolvedKind;
}

export interface FinalizeLockfileInput {
  projectName: string;
  projectVersion?: string;
  lockfileFormat: LockfileFormat;
  lockfileVersion: number | string;
  fileName: string;
  rawEntries: NormalizedEntryInput[];
  /** Directed edges as [fromPath, toPath] */
  pathEdges: Array<[string, string]>;
  /** Optional direct production paths (`dependencies` / `peerDependencies`) */
  prodDirectPaths?: ReadonlySet<string>;
  /** Optional direct optional paths (`optionalDependencies`) */
  optDirectPaths?: ReadonlySet<string>;
  /** Optional production-only edges (`dependencies` / `peerDependencies`) */
  prodPathEdges?: Array<[string, string]>;
  /** Optional optional-dependency edges (`optionalDependencies`) */
  optPathEdges?: Array<[string, string]>;
  warnings?: string[];
}

// SCP-style git remote with a dotted host (e.g. `user@github.com:org/repo.git`).
// Requiring a dot avoids misclassifying Yarn Berry protocols like `pkg@npm:1.0.0` or `pkg@patch:...`.
const SCP_DOTTED_HOST_RE = /^[^/@\s]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+:(?![/\\])/;

/**
 * Strips credentials from any URL or scp-style git remote embedded inside a lockfile
 * key/path or specifier (e.g. `pkg@https://user:pass@host/pkg.tgz` or `https://user:pass@...`),
 * so secrets in Yarn Berry or pnpm lockfile keys can never reach stored or printed output.
 */
export function sanitizeLocatorText(value: string): string {
  const trimmed = value.trim();
  if (!trimmed) return trimmed;
  // Nested Berry references can encode another complete locator, including
  // credentials, multiple times. Retain only simple, non-URL wrapper syntax.
  if (/(?:^|@)(?:virtual|patch):/i.test(trimmed)) {
    if (/(?:%(?!3a)|[?]|:\/\/|__archiveUrl|::locator=)/i.test(trimmed)) return '[redacted]';
  }
  if (/^(?:(?:@[^/]+\/)?[^@:/]+@)?npm:/i.test(trimmed) && trimmed.includes('::')) {
    const prefix = trimmed.split('::', 1)[0]!;
    return /[?%]|:\/\//.test(prefix) ? '[redacted]' : prefix;
  }
  // Bare URL with authority (`https://`, `git+https://`, `ssh://`, `https:/`, `//host`)
  if (/^(?:[a-z][a-z0-9+.-]+:[/\\]|\/\/)/i.test(trimmed)) {
    return stripUrlCredentials(trimmed) ?? trimmed;
  }
  // Bare scp-style git remote (`user@github.com:org/repo.git`)
  if (SCP_DOTTED_HOST_RE.test(trimmed)) {
    return stripUrlCredentials(trimmed) ?? '[redacted]';
  }
  // A descriptor may be nested inside a disambiguated Yarn path, virtual
  // locator or patch. Never retain a second URL in the identifying prefix.
  if (/(?:#|@|:)https?(?:%3a|:)/i.test(trimmed) && /(?:^yarn:|@virtual:|@patch:)/i.test(trimmed)) {
    return '[redacted]';
  }
  // Named locator: `@scope/name@<ref>` or `name@<ref>`
  let atIdx: number;
  if (trimmed.startsWith('@')) {
    const slashIdx = trimmed.indexOf('/');
    atIdx = slashIdx !== -1 ? trimmed.indexOf('@', slashIdx + 1) : -1;
  } else {
    atIdx = trimmed.indexOf('@');
  }
  if (atIdx > 0) {
    const prefix = trimmed.slice(0, atIdx + 1);
    const ref = trimmed.slice(atIdx + 1);
    if (/^(?:[a-z][a-z0-9+.-]+:[/\\]|\/\/)/i.test(ref) || SCP_DOTTED_HOST_RE.test(ref)) {
      return `${prefix}${stripUrlCredentials(ref) ?? '[redacted]'}`;
    }
  }
  return trimmed;
}

/**
 * Shared normalization & v0.1.3 hardening pipeline for non-npm lockfile parsers (pnpm, Yarn).
 * Enforces tarball verification, unsupported integrity algorithm checks, credential stripping,
 * key-order independence, least-provable multi-path source precedence, and depth-50 BFS paths.
 */
export function finalizeNormalizedLockfile(input: FinalizeLockfileInput): ParsedLockfile {
  const sortedInputs = [...input.rawEntries].sort((a, b) => a.path.localeCompare(b.path));
  const byKey = new Map<string, DependencyRecord>();
  const pathToKey = new Map<string, string>();
  const entries: LockfileEntry[] = [];
  const unresolvedKindByPath = new Map<string, UnresolvedKind>();
  const issues: LockfileIssue[] = [];
  const warnings = [...(input.warnings ?? [])];

  for (const item of sortedInputs) {
    const safePath = sanitizeLocatorText(item.path);
    const safeSpecifier = item.specifier ? sanitizeLocatorText(item.specifier) : undefined;
    let actualName = item.claimedName;
    let version = item.claimedVersion;
    let sourceType = item.sourceType;
    let pendingIssue: Omit<LockfileIssue, 'packageKey'> | undefined;

    if (sourceType === 'registry' && item.verifyTarballUrl !== false && item.rawResolved) {
      const tarball = parseRegistryTarballUrl(item.rawResolved.trim());
      const claimed = `${item.claimedName}@${item.claimedVersion || '(no version)'}`;
      if (!tarball) {
        sourceType = 'unknown';
        pendingIssue = {
          kind: 'unrecognized_registry_tarball',
          path: safePath,
          claimed,
          actual: stripUrlCredentials(item.rawResolved) ?? '',
          message: `${safePath}: resolved URL is on a public registry but is not a recognisable tarball path, so the installed package cannot be identified. Not checked.`,
        };
      } else if (tarball.name !== item.claimedName || tarball.version !== item.claimedVersion) {
        const kind =
          tarball.name !== item.claimedName ? 'tarball_name_mismatch' : 'tarball_version_mismatch';
        actualName = tarball.name;
        version = tarball.version;
        pendingIssue = {
          kind,
          path: safePath,
          claimed,
          actual: `${tarball.name}@${tarball.version}`,
          message: `${safePath}: lockfile entry says ${claimed} but its resolved tarball is ${tarball.name}@${tarball.version}. Package managers install the tarball; reporting ${tarball.name}@${tarball.version}.`,
        };
      }
    }

    const resolvedVersion = version || 'unknown';
    const sanitizedResolved = stripUrlCredentials(item.rawResolved);
    const key =
      sourceType === 'local' || sourceType === 'file' || resolvedVersion === 'unknown'
        ? `${actualName}@${resolvedVersion}#${safePath}`
        : `${actualName}@${resolvedVersion}`;

    pathToKey.set(item.path, key);
    if (pendingIssue) issues.push({ ...pendingIssue, packageKey: key });

    const rawIntegrity = item.integrity ?? '';
    const unsupported = unsupportedIntegrityAlgorithms(rawIntegrity);
    if (unsupported.length > 0) {
      issues.push({
        kind: 'unsupported_integrity_algorithm',
        path: safePath,
        packageKey: key,
        claimed: rawIntegrity.slice(0, 120),
        actual: unsupported.join(', ').slice(0, 120),
        message: `${safePath}: integrity of ${actualName}@${resolvedVersion} uses a hash algorithm other than sha1, sha256, sha384 or sha512 (${unsupported.join(', ').slice(0, 120)}). Orvian cannot compare or verify such a hash, and a client that prefers that algorithm would check the tarball against it.`,
      });
    }

    const lockfileEntry: LockfileEntry = {
      path: safePath,
      key,
      name: actualName,
      version: resolvedVersion,
      sourceType,
      resolvedUrl: sanitizedResolved,
      integrity: item.integrity,
    };
    recordResolved(lockfileEntry, item.rawResolved, Boolean(sanitizedResolved && isRedactedResolvedValue(sanitizedResolved)));
    entries.push(lockfileEntry);
    if (item.unresolvedKind) unresolvedKindByPath.set(safePath, item.unresolvedKind);

    const lockfileClaim =
      pendingIssue && pendingIssue.kind !== 'unrecognized_registry_tarball'
        ? { name: item.claimedName, version: item.claimedVersion }
        : undefined;

    const existing = byKey.get(key);
    if (existing) {
      if (!existing.paths.includes(safePath)) existing.paths.push(safePath);
      for (const alias of item.aliasNames ?? []) {
        if (alias && alias !== actualName && !existing.aliasNames.includes(alias)) {
          existing.aliasNames.push(alias);
        }
      }
      if (item.direct) {
        existing.direct = true;
        if (safeSpecifier && !existing.specifier) existing.specifier = safeSpecifier;
      }
      if (item.dev !== true) existing.dev = false;
      if (item.optional !== true) existing.optional = false;
      if (item.devOptional !== true) existing.devOptional = false;
      if (item.peer !== true) existing.peer = false;
      if (item.bundled !== true) existing.bundled = false;
      if (item.extraneous !== true) existing.extraneous = false;
      if (item.hasInstallScriptInLockfile === true) existing.hasInstallScriptInLockfile = true;
      if (!existing.licenseFromLockfile && item.licenseFromLockfile) {
        existing.licenseFromLockfile = item.licenseFromLockfile;
      }
    } else {
      const aliases = (item.aliasNames ?? []).filter((a) => a && a !== actualName);
      byKey.set(key, {
        key,
        name: actualName,
        resolvedVersion,
        specifier: item.direct ? safeSpecifier : undefined,
        direct: item.direct === true,
        dev: item.dev === true,
        optional: item.optional === true,
        devOptional: item.devOptional === true,
        peer: item.peer === true,
        bundled: item.bundled === true,
        extraneous: item.extraneous === true,
        aliasNames: Array.from(new Set(aliases)),
        sourceType,
        resolvedUrl: sanitizedResolved,
        integrity: item.integrity,
        paths: [safePath],
        introducedBy: [],
        dependsOnKeys: [],
        versionCountForPackage: 1,
        hasInstallScriptInLockfile: item.hasInstallScriptInLockfile === true,
        licenseFromLockfile: item.licenseFromLockfile,
        ...(lockfileClaim ? { lockfileClaim } : {}),
      });
    }
  }

  // Least-provable source precedence across all paths of each DependencyRecord.
  entries.sort((a, b) => a.path.localeCompare(b.path));
  const entriesByKey = new Map<string, LockfileEntry[]>();
  for (const entry of entries) {
    let list = entriesByKey.get(entry.key);
    if (!list) {
      list = [];
      entriesByKey.set(entry.key, list);
    }
    list.push(entry);
  }

  for (const [recordKey, record] of byKey) {
    const keyEntries = entriesByKey.get(recordKey);
    if (!keyEntries || keyEntries.length === 0) continue;
    let chosenEntry = keyEntries[0]!;
    let chosen = sourceEntryRank(chosenEntry, unresolvedKindByPath.get(chosenEntry.path));
    for (let i = 1; i < keyEntries.length; i++) {
      const candidate = keyEntries[i]!;
      const ranked = sourceEntryRank(candidate, unresolvedKindByPath.get(candidate.path));
      if (
        ranked.rank > chosen.rank ||
        (ranked.rank === chosen.rank &&
          chosenEntry.sourceType !== 'registry' &&
          candidate.sourceType === 'registry')
      ) {
        chosenEntry = candidate;
        chosen = ranked;
      }
    }
    record.sourceType = chosenEntry.sourceType;
    record.resolvedUrl = chosenEntry.resolvedUrl;
    record.integrity = chosenEntry.integrity;
    record.unresolvedKind = chosen.unresolvedKind;
  }

  // Build directed dependency graph
  const adjacency = new Map<string, Set<string>>();
  const edgeSeen = new Set<string>();
  const dependencyEdges: DependencyEdge[] = [];
  const addAdjacencyEdge = (map: Map<string, Set<string>>, fromKey: string, toKey: string) => {
    if (fromKey === toKey) return;
    let set = map.get(fromKey);
    if (!set) {
      set = new Set();
      map.set(fromKey, set);
    }
    set.add(toKey);
  };
  for (const [fromPath, toPath] of input.pathEdges) {
    const fromKey = pathToKey.get(fromPath);
    const toKey = pathToKey.get(toPath);
    if (!fromKey || !toKey || fromKey === toKey) continue;
    addAdjacencyEdge(adjacency, fromKey, toKey);
    const edgeId = `${fromKey}=>${toKey}`;
    if (!edgeSeen.has(edgeId)) {
      edgeSeen.add(edgeId);
      dependencyEdges.push({ from: fromKey, to: toKey });
    }
  }

  let scopeContext: DependencyPathScopeContext | undefined;
  if (input.prodDirectPaths || input.optDirectPaths || input.prodPathEdges || input.optPathEdges) {
    const prodDirectKeys = new Set<string>();
    const nonDevDirectKeys = new Set<string>();
    for (const p of input.prodDirectPaths ?? []) {
      const k = pathToKey.get(p);
      if (k) {
        prodDirectKeys.add(k);
        nonDevDirectKeys.add(k);
      }
    }
    for (const p of input.optDirectPaths ?? []) {
      const k = pathToKey.get(p);
      if (k) nonDevDirectKeys.add(k);
    }

    const prodAdjacency = new Map<string, Set<string>>();
    const nonDevAdjacency = new Map<string, Set<string>>();
    for (const [fromPath, toPath] of input.prodPathEdges ?? []) {
      const fromKey = pathToKey.get(fromPath);
      const toKey = pathToKey.get(toPath);
      if (fromKey && toKey) {
        addAdjacencyEdge(prodAdjacency, fromKey, toKey);
        addAdjacencyEdge(nonDevAdjacency, fromKey, toKey);
      }
    }
    for (const [fromPath, toPath] of input.optPathEdges ?? []) {
      const fromKey = pathToKey.get(fromPath);
      const toKey = pathToKey.get(toPath);
      if (fromKey && toKey) {
        addAdjacencyEdge(nonDevAdjacency, fromKey, toKey);
      }
    }

    scopeContext = {
      ...(input.prodDirectPaths ? { prodDirectKeys } : {}),
      ...(input.prodDirectPaths || input.optDirectPaths ? { nonDevDirectKeys } : {}),
      ...(input.prodPathEdges ? { prodAdjacency } : {}),
      ...(input.prodPathEdges || input.optPathEdges ? { nonDevAdjacency } : {}),
    };
  }

  const versionsByName = new Map<string, Set<string>>();
  for (const dep of byKey.values()) {
    let set = versionsByName.get(dep.name);
    if (!set) {
      set = new Set();
      versionsByName.set(dep.name, set);
    }
    set.add(dep.resolvedVersion);
  }

  const dependencies = Array.from(byKey.values()).map((dep) => ({
    ...dep,
    paths: dep.paths.sort(),
    aliasNames: dep.aliasNames.sort(),
    dependsOnKeys: Array.from(adjacency.get(dep.key) ?? []).sort(),
    versionCountForPackage: versionsByName.get(dep.name)?.size ?? 1,
  }));

  dependencies.sort((a, b) => {
    if (a.direct !== b.direct) return a.direct ? -1 : 1;
    const nameCmp = a.name.localeCompare(b.name);
    if (nameCmp !== 0) return nameCmp;
    return a.resolvedVersion.localeCompare(b.resolvedVersion);
  });

  computeDependencyPaths(dependencies, adjacency, scopeContext);
  dependencyEdges.sort((a, b) => a.from.localeCompare(b.from) || a.to.localeCompare(b.to));

  return {
    projectName: input.projectName,
    projectVersion: input.projectVersion,
    lockfileFormat: input.lockfileFormat,
    lockfileVersion: input.lockfileVersion,
    fileName: input.fileName,
    dependencies,
    entries,
    dependencyEdges,
    issues: issues.sort((a, b) => a.path.localeCompare(b.path)),
    warnings,
  };
}
