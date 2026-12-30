import { BRAND } from './brand';
import {
  assertLockfileByteSize,
  computeDependencyPaths,
  sanitizeLocatorText,
  filterAndSortLockfilePaths,
  IGNORED_DISCOVERY_DIRS,
  isSupportedLockfileName,
  LockfileParseError,
  MAX_LOCKFILE_BYTES,
  MAX_PACKAGE_ENTRIES,
  shouldSkipDiscoveryDir,
  SUPPORTED_LOCKFILE_NAMES,
  type LockfileErrorCode,
  type ParsedLockfile,
  type SupportedLockfileName,
} from './lockfileCommon';
import { recordResolved } from './lockfileEntries';
import { parsePnpmLock } from './pnpmLockfileParser';
import {
  extractLicenseString,
  isPublicNpmRegistryUrl,
  sanitizeText,
  parseRegistryTarballUrl,
  isRedactedResolvedValue,
  stripUrlCredentials,
  unsupportedIntegrityAlgorithms,
} from './security';
import type {
  DependencyEdge,
  DependencyRecord,
  DependencySourceType,
  LockfileEntry,
  LockfileFormat,
  LockfileIssue,
  UnresolvedKind,
} from './types';
import { isYarnBerryContent, parseYarnLock } from './yarnLockfileParser';

export {
  filterAndSortLockfilePaths,
  IGNORED_DISCOVERY_DIRS,
  isSupportedLockfileName,
  LockfileParseError,
  MAX_LOCKFILE_BYTES,
  MAX_PACKAGE_ENTRIES,
  shouldSkipDiscoveryDir,
  SUPPORTED_LOCKFILE_NAMES,
  parsePnpmLock,
  parseYarnLock,
  type LockfileErrorCode,
  type ParsedLockfile,
  type SupportedLockfileName,
};

interface RawLockfilePackage {
  name?: unknown;
  version?: unknown;
  resolved?: unknown;
  integrity?: unknown;
  dev?: unknown;
  optional?: unknown;
  devOptional?: unknown;
  peer?: unknown;
  bundled?: unknown;
  inBundle?: unknown;
  bundleDependencies?: unknown;
  bundledDependencies?: unknown;
  extraneous?: unknown;
  link?: unknown;
  hasInstallScript?: unknown;
  license?: unknown;
  dependencies?: unknown;
  devDependencies?: unknown;
  optionalDependencies?: unknown;
  peerDependencies?: unknown;
}

function extractNameFromPath(pkgPath: string): string | undefined {
  const marker = 'node_modules/';
  const idx = pkgPath.lastIndexOf(marker);
  if (idx === -1) return undefined;
  const tail = pkgPath.slice(idx + marker.length);
  if (!tail) return undefined;
  return tail;
}

function isDirectPath(pkgPath: string): boolean {
  if (!pkgPath.startsWith('node_modules/')) return false;
  const rest = pkgPath.slice('node_modules/'.length);
  if (rest.startsWith('@')) {
    const parts = rest.split('/');
    return parts.length === 2 && Boolean(parts[0]) && Boolean(parts[1]);
  }
  return !rest.includes('/');
}

function classifySourceType(pkgPath: string, entry: RawLockfilePackage): DependencySourceType {
  if (entry.link === true) return 'local';
  if (!pkgPath.includes('node_modules/')) return 'local';

  const resolved = typeof entry.resolved === 'string' ? entry.resolved.trim() : '';
  if (resolved) {
    if (resolved.startsWith('file:')) return 'file';
    if (
      resolved.startsWith('git+') ||
      resolved.startsWith('git://') ||
      resolved.startsWith('github:') ||
      resolved.startsWith('ssh://') ||
      resolved.endsWith('.git')
    ) {
      return 'git';
    }
    if (resolved.startsWith('https://') || resolved.startsWith('http://')) {
      return isPublicNpmRegistryUrl(resolved) ? 'registry' : 'private-registry';
    }
  }

  // No resolved URL (for example npm's omit-lockfile-registry-resolved option): the source
  // registry cannot be verified, so the package may be private. Never treat it as public.
  return 'unknown';
}

/** The folder whose node_modules holds this path: "" for the root, or a package or workspace path. */
function parentPath(pkgPath: string): string {
  const idx = pkgPath.lastIndexOf('/node_modules/');
  return idx === -1 ? '' : pkgPath.slice(0, idx);
}

function isBundledEntry(entry: RawLockfilePackage | undefined): boolean {
  return entry?.inBundle === true || entry?.bundled === true;
}

function declaresBundleDependencies(entry: RawLockfilePackage | undefined): boolean {
  const list = entry?.bundleDependencies ?? entry?.bundledDependencies;
  return list === true || (Array.isArray(list) && list.length > 0);
}

const UNRESOLVED_RANK: Record<UnresolvedKind, number> = {
  'bundled-public': 0,
  alias: 1,
  'no-resolved': 2,
  'bundled-unknown': 3,
  'bundled-nonpublic': 4,
};

/**
 * Why an entry with no "resolved" value has none. A bundled entry ships inside the tarball
 * of the nearest ancestor that is not itself bundled (or that explicitly declares
 * bundleDependencies and records its own resolved source). Only when that ancestor resolves
 * from the public npm registry is the bundled copy's origin known: everything else stays unproven.
 */
function unresolvedKindAt(
  entry: LockfileEntry,
  rawEntryByPath: ReadonlyMap<string, RawLockfilePackage>,
  entryByPath: ReadonlyMap<string, LockfileEntry>,
): UnresolvedKind {
  if (isBundledEntry(rawEntryByPath.get(entry.path))) {
    let bundler = parentPath(entry.path);
    while (bundler.includes('node_modules/') && isBundledEntry(rawEntryByPath.get(bundler))) {
      const bundlerRaw = rawEntryByPath.get(bundler);
      const bundlerEntry = entryByPath.get(bundler);
      if (declaresBundleDependencies(bundlerRaw) && bundlerEntry?.resolvedUrl) {
        break;
      }
      bundler = parentPath(bundler);
    }
    // Bundled by the project itself or one of its workspaces: its source is not recorded.
    if (!bundler.includes('node_modules/')) return 'bundled-unknown';
    const parent = entryByPath.get(bundler);
    if (!parent) return 'bundled-unknown';
    if (parent.sourceType === 'registry') return 'bundled-public';
    if (parent.sourceType === 'local' || (parent.sourceType === 'unknown' && !parent.resolvedUrl)) {
      return 'bundled-unknown';
    }
    return 'bundled-nonpublic';
  }
  const pathName = extractNameFromPath(entry.path);
  if (pathName && pathName !== entry.name) return 'alias';
  return 'no-resolved';
}

function collectScopedDirectSpecifiers(rootEntry: RawLockfilePackage | undefined): {
  prod: Map<string, string>;
  optional: Map<string, string>;
  dev: Map<string, string>;
} {
  const prod = new Map<string, string>();
  const optional = new Map<string, string>();
  const dev = new Map<string, string>();
  if (!rootEntry) return { prod, optional, dev };

  const add = (section: unknown, target: Map<string, string>) => {
    if (!section || typeof section !== 'object' || Array.isArray(section)) return;
    for (const [depName, spec] of Object.entries(section as Record<string, unknown>)) {
      if (typeof spec === 'string' && !target.has(depName)) {
        target.set(depName, sanitizeLocatorText(spec));
      }
    }
  };

  add(rootEntry.dependencies, prod);
  add(rootEntry.peerDependencies, prod);
  add(rootEntry.optionalDependencies, optional);
  add(rootEntry.devDependencies, dev);
  return { prod, optional, dev };
}

function collectDirectSpecifiers(rootEntry: RawLockfilePackage | undefined): Map<string, string> {
  const { prod, optional, dev } = collectScopedDirectSpecifiers(rootEntry);
  const map = new Map<string, string>();
  for (const source of [prod, dev, optional]) {
    for (const [depName, spec] of source) {
      if (!map.has(depName)) map.set(depName, spec);
    }
  }
  return map;
}

function collectScopedDeclaredChildNames(
  entry: RawLockfilePackage,
  includeDev = false,
): { prod: string[]; optional: string[]; dev: string[] } {
  const prod = new Set<string>();
  const optional = new Set<string>();
  const dev = new Set<string>();
  const add = (section: unknown, target: Set<string>) => {
    if (!section || typeof section !== 'object' || Array.isArray(section)) return;
    for (const key of Object.keys(section as Record<string, unknown>)) {
      if (key) target.add(key);
    }
  };
  add(entry.dependencies, prod);
  add(entry.peerDependencies, prod);
  add(entry.optionalDependencies, optional);
  // devDependencies are installed only for the root and for workspace / local folders.
  if (includeDev) add(entry.devDependencies, dev);
  return {
    prod: Array.from(prod),
    optional: Array.from(optional),
    dev: Array.from(dev),
  };
}

/**
 * Resolves a child package name from an ancestor lockfile path using npm's node_modules
 * upward resolution rules (nested node_modules first, walking up to top-level node_modules).
 */
function resolveChildPath(
  parentPath: string,
  childName: string,
  pathToKey: ReadonlyMap<string, string>,
): string | undefined {
  let cursor = parentPath;
  while (true) {
    const candidate = cursor ? `${cursor}/node_modules/${childName}` : `node_modules/${childName}`;
    const resolvedKey = pathToKey.get(candidate);
    if (resolvedKey) return resolvedKey;

    if (!cursor) return undefined;
    const idx = cursor.lastIndexOf('/node_modules/');
    if (idx === -1) {
      cursor = '';
    } else {
      cursor = cursor.slice(0, idx);
    }
  }
}

/**
 * Detects whether a lockfile is npm (`package-lock.json`), pnpm (`pnpm-lock.yaml`),
 * Yarn Classic v1, or Yarn Berry YAML from its filename and content.
 */
export function detectLockfileFormat(rawText: string, fileName = 'package-lock.json'): LockfileFormat {
  const base = fileName.split(/[\\/]/).pop()?.toLowerCase() ?? '';
  const cleaned = rawText.startsWith('\uFEFF') ? rawText.slice(1) : rawText;
  const trimmed = cleaned.trimStart();

  if (base === 'pnpm-lock.yaml' || base.endsWith('.yaml') || base.endsWith('.yml')) {
    return 'pnpm';
  }
  if (base === 'yarn.lock' || base.endsWith('.lock')) {
    return isYarnBerryContent(cleaned) ? 'yarn-berry' : 'yarn-classic';
  }

  // Content-based detection when filename is generic or omitted
  if (trimmed.startsWith('{')) return 'npm';
  if (isYarnBerryContent(cleaned)) return 'yarn-berry';
  if (/(?:^|\r?\n)#\s*yarn lockfile v1\b/i.test(cleaned.slice(0, 1024))) return 'yarn-classic';
  if (/^(?:#[^\n]*\n|\s*\n)*lockfileVersion\s*:/m.test(cleaned.slice(0, 2048))) return 'pnpm';

  return 'npm';
}

/**
 * Parses an npm (`package-lock.json` v2/v3), pnpm (`pnpm-lock.yaml` v6/v9), or
 * Yarn (`yarn.lock` Classic v1 or Berry YAML) lockfile into a normalized ParsedLockfile.
 */
export function parseLockfile(rawText: string, fileName = 'package-lock.json'): ParsedLockfile {
  const format = detectLockfileFormat(rawText, fileName);
  if (format === 'pnpm') return parsePnpmLock(rawText, fileName);
  if (format === 'yarn-classic' || format === 'yarn-berry') return parseYarnLock(rawText, fileName);
  return parseNpmPackageLock(rawText, fileName);
}

/** Alias kept for backwards compatibility; auto-detects npm, pnpm and Yarn lockfiles. */
export function parsePackageLock(rawText: string, fileName = 'package-lock.json'): ParsedLockfile {
  return parseLockfile(rawText, fileName);
}

function parseNpmPackageLock(rawText: string, fileName = 'package-lock.json'): ParsedLockfile {
  assertLockfileByteSize(rawText);

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    throw new LockfileParseError(
      'INVALID_JSON',
      'Could not parse file as valid JSON. Upload an unmodified package-lock.json file.',
    );
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new LockfileParseError('INVALID_STRUCTURE', 'Lockfile root must be a JSON object.');
  }

  const root = parsed as Record<string, unknown>;
  const lockfileVersion = root.lockfileVersion;

  if (lockfileVersion !== 2 && lockfileVersion !== 3) {
    if (lockfileVersion === 1 || lockfileVersion === '1') {
      throw new LockfileParseError(
        'UNSUPPORTED_VERSION',
        `Unsupported npm lockfileVersion 1 (npm v6 format). ${BRAND.name} requires lockfileVersion 2 or 3 (npm 7+) because v1 omits the normalized packages map needed for accurate path and source verification. Upgrade with npm 7+ (for example: npm install --package-lock-only) and re-scan.`,
      );
    }
    const found =
      typeof lockfileVersion === 'number' || typeof lockfileVersion === 'string'
        ? `version ${sanitizeText(String(lockfileVersion)).slice(0, 40)}`
        : 'an unrecognized format';
    throw new LockfileParseError(
      'UNSUPPORTED_VERSION',
      `Unsupported lockfile format (${found}). ${BRAND.name} supports npm package-lock.json versions 2 and 3.`,
    );
  }

  const rawPackages = root.packages;
  if (!rawPackages || typeof rawPackages !== 'object' || Array.isArray(rawPackages)) {
    throw new LockfileParseError(
      'INVALID_STRUCTURE',
      'Lockfile is missing the "packages" object required by lockfileVersion 2 and 3.',
    );
  }

  const packageEntries = Object.entries(rawPackages as Record<string, unknown>);
  if (packageEntries.length > MAX_PACKAGE_ENTRIES) {
    throw new LockfileParseError(
      'TOO_MANY_DEPENDENCIES',
      `Lockfile contains ${packageEntries.length.toLocaleString()} entries, which exceeds the ${MAX_PACKAGE_ENTRIES.toLocaleString()} entry limit.`,
    );
  }
  packageEntries.sort(([a], [b]) => a.localeCompare(b));

  const rootPkg = (rawPackages as Record<string, unknown>)[''] as RawLockfilePackage | undefined;
  if (rootPkg !== undefined && (!rootPkg || typeof rootPkg !== 'object' || Array.isArray(rootPkg))) {
    throw new LockfileParseError('INVALID_STRUCTURE', 'Invalid npm root package entry.');
  }
  const fileBase = fileName.split(/[\\/]/).pop() || fileName;
  const projectName =
    (typeof root.name === 'string' && root.name.trim()) ||
    (typeof rootPkg?.name === 'string' && rootPkg.name.trim()) ||
    fileBase.replace(/\.json$/i, '') ||
    'unnamed-project';
  const projectVersion =
    (typeof root.version === 'string' && root.version.trim()) ||
    (typeof rootPkg?.version === 'string' && rootPkg.version.trim()) ||
    undefined;

  const directSpecifiers = collectDirectSpecifiers(rootPkg);
  const warnings: string[] = [];

  const byKey = new Map<string, DependencyRecord>();
  const pathToKey = new Map<string, string>();
  const rawEntryByPath = new Map<string, RawLockfilePackage>();
  const issues: LockfileIssue[] = [];
  const entries: LockfileEntry[] = [];
  let skippedInvalidEntries = 0;

  for (const [pkgPath, rawEntry] of packageEntries) {
    if (pkgPath === '') continue;

    if (!rawEntry || typeof rawEntry !== 'object' || Array.isArray(rawEntry)) {
      skippedInvalidEntries++;
      continue;
    }

    const entry = rawEntry as RawLockfilePackage;
    const pathName = extractNameFromPath(pkgPath);
    const explicitName =
      typeof entry.name === 'string' && entry.name.trim() ? entry.name.trim() : undefined;

    // A workspace folder entry ("packages/a") often has no "name": npm omits it when it
    // matches the folder. Keep it (named by its path) so its dependencies count as direct.
    const isFolderEntry = !pkgPath.includes('node_modules/');
    if (!pathName && !explicitName && entry.link !== true && !isFolderEntry) {
      skippedInvalidEntries++;
      continue;
    }

    const claimedName = explicitName ?? pathName ?? pkgPath;
    const claimedVersion =
      typeof entry.version === 'string' && entry.version.trim()
        ? entry.version.trim()
        : entry.link === true
          ? 'local'
          : '';
    let actualName = claimedName;
    let version = claimedVersion;

    if (!actualName) {
      skippedInvalidEntries++;
      continue;
    }

    let sourceType = classifySourceType(pkgPath, entry);

    // npm installs the tarball named by "resolved" (verified against "integrity"), not the
    // "version" field. Report what would actually be installed and flag any disagreement.
    let pendingIssue: Omit<LockfileIssue, 'packageKey'> | undefined;
    if (sourceType === 'registry' && typeof entry.resolved === 'string') {
      const tarball = parseRegistryTarballUrl(entry.resolved.trim());
      const claimed = `${claimedName}@${claimedVersion || '(no version)'}`;
      if (!tarball) {
        sourceType = 'unknown';
        pendingIssue = {
          kind: 'unrecognized_registry_tarball',
          path: pkgPath,
          claimed,
          actual: stripUrlCredentials(entry.resolved) ?? '',
          message: `${pkgPath}: resolved URL is on a public registry but is not a recognisable tarball path, so the installed package cannot be identified. Not checked.`,
        };
      } else if (tarball.name !== claimedName || tarball.version !== claimedVersion) {
        const kind =
          tarball.name !== claimedName ? 'tarball_name_mismatch' : 'tarball_version_mismatch';
        actualName = tarball.name;
        version = tarball.version;
        pendingIssue = {
          kind,
          path: pkgPath,
          claimed,
          actual: `${tarball.name}@${tarball.version}`,
          message: `${pkgPath}: lockfile entry says ${claimed} but its resolved tarball is ${tarball.name}@${tarball.version}. npm installs the tarball; reporting ${tarball.name}@${tarball.version}.`,
        };
      }
    }

    const aliasName = pathName && pathName !== actualName ? pathName : undefined;

    const directKey = aliasName ?? actualName;
    const direct =
      isDirectPath(pkgPath) &&
      (directSpecifiers.has(directKey) || directSpecifiers.has(actualName));
    const specifier = direct
      ? (directSpecifiers.get(directKey) ?? directSpecifiers.get(actualName))
      : undefined;

    const resolvedVersion = version || 'unknown';
    const sanitizedResolved = stripUrlCredentials(entry.resolved);
    const key =
      sourceType === 'local' || sourceType === 'file' || resolvedVersion === 'unknown'
        ? `${actualName}@${resolvedVersion}#${pkgPath}`
        : `${actualName}@${resolvedVersion}`;

    pathToKey.set(pkgPath, key);
    rawEntryByPath.set(pkgPath, entry);
    if (pendingIssue) issues.push({ ...pendingIssue, packageKey: key });
    const rawIntegrity = typeof entry.integrity === 'string' ? entry.integrity : '';
    const unsupported = unsupportedIntegrityAlgorithms(rawIntegrity);
    if (unsupported.length > 0) {
      issues.push({
        kind: 'unsupported_integrity_algorithm',
        path: pkgPath,
        packageKey: key,
        claimed: rawIntegrity.slice(0, 120),
        actual: unsupported.join(', ').slice(0, 120),
        message: `${pkgPath}: integrity of ${actualName}@${resolvedVersion} uses a hash algorithm other than sha1, sha256, sha384 or sha512 (${unsupported.join(', ').slice(0, 120)}). Orvian cannot compare or verify such a hash, and a client that prefers that algorithm would check the tarball against it.`,
      });
    }
    const lockfileClaim =
      pendingIssue && pendingIssue.kind !== 'unrecognized_registry_tarball'
        ? { name: claimedName, version: claimedVersion }
        : undefined;

    const lockfileEntry: LockfileEntry = {
      path: pkgPath,
      key,
      name: actualName,
      version: resolvedVersion,
      sourceType,
      resolvedUrl: sanitizedResolved,
      integrity: typeof entry.integrity === 'string' ? entry.integrity : undefined,
    };
    recordResolved(
      lockfileEntry,
      typeof entry.resolved === 'string' ? entry.resolved : undefined,
      Boolean(sanitizedResolved && isRedactedResolvedValue(sanitizedResolved)),
    );
    entries.push(lockfileEntry);

    const existing = byKey.get(key);
    if (existing) {
      if (!existing.paths.includes(pkgPath)) {
        existing.paths.push(pkgPath);
      }
      if (aliasName && !existing.aliasNames.includes(aliasName)) {
        existing.aliasNames.push(aliasName);
      }
      if (direct) {
        existing.direct = true;
        if (specifier && !existing.specifier) {
          existing.specifier = specifier;
        }
      }
      // A package is only dev / optional / peer / bundled / extraneous if every path to it is.
      if (entry.dev !== true) existing.dev = false;
      if (entry.optional !== true) existing.optional = false;
      if (entry.devOptional !== true) existing.devOptional = false;
      if (entry.peer !== true) existing.peer = false;
      if (entry.bundled !== true && entry.inBundle !== true) existing.bundled = false;
      if (entry.extraneous !== true) existing.extraneous = false;
      if (entry.hasInstallScript === true) existing.hasInstallScriptInLockfile = true;
      if (!existing.licenseFromLockfile) {
        existing.licenseFromLockfile = extractLicenseString(entry.license);
      }
    } else {
      byKey.set(key, {
        key,
        name: actualName,
        resolvedVersion,
        specifier,
        direct,
        dev: entry.dev === true,
        optional: entry.optional === true,
        devOptional: entry.devOptional === true,
        peer: entry.peer === true,
        bundled: entry.bundled === true || entry.inBundle === true,
        extraneous: entry.extraneous === true,
        aliasNames: aliasName ? [aliasName] : [],
        sourceType,
        resolvedUrl: sanitizedResolved,
        integrity: typeof entry.integrity === 'string' ? entry.integrity : undefined,
        paths: [pkgPath],
        introducedBy: [],
        dependsOnKeys: [],
        versionCountForPackage: 1,
        hasInstallScriptInLockfile: entry.hasInstallScript === true,
        licenseFromLockfile: extractLicenseString(entry.license),
        ...(lockfileClaim ? { lockfileClaim } : {}),
      });
    }
  }

  if (skippedInvalidEntries > 0) {
    warnings.push(
      `Skipped ${skippedInvalidEntries} malformed package ${skippedInvalidEntries === 1 ? 'entry' : 'entries'} in lockfile.`,
    );
  }

  // Resolve per-record sourceType, resolvedUrl, integrity, and unresolvedKind across all
  // paths of each DependencyRecord in sorted-path order so output never depends on
  // lockfile key order and a provably public copy can never mask an unproven or non-public
  // copy (private-registry, git, no resolved URL, etc.) of the same name@version.
  entries.sort((a, b) => a.path.localeCompare(b.path));
  const entryByPath = new Map(entries.map((e) => [e.path, e]));

  function entrySourceRank(
    entry: LockfileEntry,
  ): { rank: number; unresolvedKind?: UnresolvedKind } {
    if (entry.sourceType === 'local') return { rank: -1 };
    if (entry.sourceType === 'registry') return { rank: 0 };
    if (entry.sourceType === 'unknown' && !entry.resolvedUrl) {
      const kind = unresolvedKindAt(entry, rawEntryByPath, entryByPath);
      // bundled-public is provably from a public registry tarball; keep a sibling
      // registry copy at rank 0 so npm metadata and registry integrity still run.
      if (kind === 'bundled-public') return { rank: 0, unresolvedKind: kind };
      return { rank: 1 + UNRESOLVED_RANK[kind], unresolvedKind: kind };
    }
    if (entry.sourceType === 'unknown') return { rank: 6 };
    if (entry.sourceType === 'private-registry') return { rank: 7 };
    if (entry.sourceType === 'git') return { rank: 8 };
    return { rank: 9 };
  }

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
    let chosen = entrySourceRank(chosenEntry);
    for (let i = 1; i < keyEntries.length; i++) {
      const candidate = keyEntries[i]!;
      const ranked = entrySourceRank(candidate);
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

  // Direct dependencies of the root and of every workspace / local folder, resolved with
  // npm's lookup rules (nested node_modules first, then hoisted).
  const prodDirectKeys = new Set<string>();
  const nonDevDirectKeys = new Set<string>();
  const folderPaths = [
    '',
    ...Array.from(rawEntryByPath.keys()).filter((p) => !p.includes('node_modules/')),
  ];
  for (const folder of folderPaths) {
    const folderEntry = folder === '' ? rootPkg : rawEntryByPath.get(folder);
    const scoped = collectScopedDirectSpecifiers(folderEntry);
    const registerDirect = (
      specs: ReadonlyMap<string, string>,
      tier: 'prod' | 'optional' | 'dev',
    ) => {
      for (const [depName, spec] of specs) {
        const depKey = resolveChildPath(folder, depName, pathToKey);
        const record = depKey ? byKey.get(depKey) : undefined;
        if (!record || record.sourceType === 'local') continue;
        record.direct = true;
        record.specifier ??= spec;
        if (tier === 'prod') {
          prodDirectKeys.add(record.key);
          nonDevDirectKeys.add(record.key);
        } else if (tier === 'optional') {
          nonDevDirectKeys.add(record.key);
        }
      }
    };
    registerDirect(scoped.prod, 'prod');
    registerDirect(scoped.optional, 'optional');
    registerDirect(scoped.dev, 'dev');
  }

  // Derive directed dependency edges from each package's declared dependencies
  const adjacency = new Map<string, Set<string>>();
  const prodAdjacency = new Map<string, Set<string>>();
  const nonDevAdjacency = new Map<string, Set<string>>();
  const edgeSeen = new Set<string>();
  const dependencyEdges: DependencyEdge[] = [];
  const addAdjacencyEdge = (map: Map<string, Set<string>>, parentKey: string, childKey: string) => {
    if (childKey === parentKey) return;
    let set = map.get(parentKey);
    if (!set) {
      set = new Set();
      map.set(parentKey, set);
    }
    set.add(childKey);
  };
  const addEdge = (
    parentKey: string,
    childKey: string,
    tier: 'prod' | 'optional' | 'dev' = 'prod',
  ) => {
    if (childKey === parentKey) return;
    addAdjacencyEdge(adjacency, parentKey, childKey);
    if (tier === 'prod') {
      addAdjacencyEdge(prodAdjacency, parentKey, childKey);
      addAdjacencyEdge(nonDevAdjacency, parentKey, childKey);
    } else if (tier === 'optional') {
      addAdjacencyEdge(nonDevAdjacency, parentKey, childKey);
    }
    const edgeId = `${parentKey}=>${childKey}`;
    if (!edgeSeen.has(edgeId)) {
      edgeSeen.add(edgeId);
      dependencyEdges.push({ from: parentKey, to: childKey });
    }
  };

  for (const [pkgPath, entry] of rawEntryByPath) {
    const parentKey = pathToKey.get(pkgPath);
    if (!parentKey) continue;

    // A workspace link points at its folder entry.
    if (entry.link === true && typeof entry.resolved === 'string') {
      const targetKey = pathToKey.get(entry.resolved.trim());
      if (targetKey) addEdge(parentKey, targetKey, 'prod');
    }

    const isFolder = !pkgPath.includes('node_modules/');
    const childNames = collectScopedDeclaredChildNames(entry, isFolder);
    for (const childName of childNames.prod) {
      const childKey = resolveChildPath(pkgPath, childName, pathToKey);
      if (childKey) addEdge(parentKey, childKey, 'prod');
    }
    for (const childName of childNames.optional) {
      const childKey = resolveChildPath(pkgPath, childName, pathToKey);
      if (childKey) addEdge(parentKey, childKey, 'optional');
    }
    for (const childName of childNames.dev) {
      const childKey = resolveChildPath(pkgPath, childName, pathToKey);
      if (childKey) addEdge(parentKey, childKey, 'dev');
    }
  }

  // Compute duplicate version counts per package name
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

  computeDependencyPaths(dependencies, adjacency, {
    prodDirectKeys,
    nonDevDirectKeys,
    prodAdjacency,
    nonDevAdjacency,
  });

  dependencyEdges.sort((a, b) => a.from.localeCompare(b.from) || a.to.localeCompare(b.to));

  return {
    projectName,
    projectVersion,
    lockfileFormat: 'npm',
    lockfileVersion,
    fileName,
    dependencies,
    entries,
    dependencyEdges,
    issues: issues.sort((a, b) => a.path.localeCompare(b.path)),
    warnings,
  };
}
