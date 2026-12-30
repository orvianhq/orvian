// Static parser for pnpm-lock.yaml (versions 6 and 9).
// Browser-safe (zero Node-only imports). Read-only: never installs or executes packages.
import { BRAND } from './brand';
import {
  assertLockfileByteSize,
  canonicalRegistryTarballUrl,
  classifyResolvedUrl,
  finalizeNormalizedLockfile,
  LockfileParseError,
  MAX_PACKAGE_ENTRIES,
  type NormalizedEntryInput,
  type ParsedLockfile,
} from './lockfileCommon';
import {
  isValidNpmPackageName,
  isValidPackageVersion,
  parseRegistryTarballUrl,
  sanitizeText,
} from './security';
import type { DependencySourceType } from './types';
import { parseYamlDocuments, YamlParseError } from './yamlParser';

function isDefaultRegistry(value: string): boolean {
  try {
    const url = new URL(value.trim());
    return (
      url.href === 'https://registry.npmjs.org/' ||
      url.href === 'https://registry.yarnpkg.com/'
    );
  } catch {
    return false;
  }
}

type Obj = Record<string, unknown>;

function isObj(v: unknown): v is Obj {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function asStr(v: unknown): string | undefined {
  if (typeof v === 'string') {
    const t = v.trim();
    return t || undefined;
  }
  if (typeof v === 'number' && Number.isFinite(v)) return String(v);
  return undefined;
}

/**
 * Strips peer-dependency suffixes from a pnpm package/snapshot key:
 * - v9 / v6 paren syntax: `@babel/core@7.24.0(eslint@8.57.0)` -> `@babel/core@7.24.0`
 * - v6 underscore syntax: `/foo@1.0.0_bar@2.0.0` -> `/foo@1.0.0`
 */
function stripPeerSuffix(key: string): string {
  const parenIdx = key.indexOf('(');
  const withoutParens = parenIdx !== -1 ? key.slice(0, parenIdx) : key;
  // In v6, `_peer@ver` can follow the version part (after the `@` separating name and version).
  const noSlash = withoutParens.startsWith('/') ? withoutParens.slice(1) : withoutParens;
  const searchFrom = noSlash.startsWith('@') ? noSlash.indexOf('/') + 1 : 0;
  const atIdx = searchFrom >= 0 ? noSlash.indexOf('@', searchFrom) : -1;
  if (atIdx === -1) return withoutParens;
  const verPart = noSlash.slice(atIdx + 1);
  // Only strip `_` peer suffix if it is not inside a URL/path specifier
  if (
    !verPart.startsWith('http://') &&
    !verPart.startsWith('https://') &&
    !verPart.startsWith('file:') &&
    !verPart.startsWith('git')
  ) {
    const underIdx = verPart.indexOf('_');
    if (underIdx !== -1) {
      const prefix = withoutParens.startsWith('/') ? '/' : '';
      return `${prefix}${noSlash.slice(0, atIdx + 1)}${verPart.slice(0, underIdx)}`;
    }
  }
  return withoutParens;
}

interface ParsedPnpmKey {
  name?: string;
  versionOrRef?: string;
  /** True when the key itself is a bare URL/git/file ref without a name@ prefix */
  bareRef?: string;
}

function parsePnpmKey(rawKey: string): ParsedPnpmKey {
  const stripped = stripPeerSuffix(rawKey.trim());
  const noSlash = stripped.startsWith('/') ? stripped.slice(1) : stripped;
  if (
    noSlash.startsWith('https://') ||
    noSlash.startsWith('http://') ||
    noSlash.startsWith('git+') ||
    noSlash.startsWith('git://') ||
    noSlash.startsWith('github:') ||
    noSlash.startsWith('ssh://') ||
    noSlash.startsWith('file:') ||
    noSlash.startsWith('github.com/')
  ) {
    return { bareRef: noSlash };
  }

  let atIdx: number;
  if (noSlash.startsWith('@')) {
    const slashIdx = noSlash.indexOf('/');
    if (slashIdx === -1) return { name: noSlash };
    atIdx = noSlash.indexOf('@', slashIdx + 1);
  } else {
    atIdx = noSlash.indexOf('@');
  }
  if (atIdx === -1) return { name: noSlash };
  return {
    name: noSlash.slice(0, atIdx),
    versionOrRef: noSlash.slice(atIdx + 1),
  };
}

function looksLikeNonRegistryRef(ref: string | undefined): boolean {
  if (!ref) return false;
  return (
    ref.startsWith('https://') ||
    ref.startsWith('http://') ||
    ref.startsWith('git+') ||
    ref.startsWith('git://') ||
    ref.startsWith('github:') ||
    ref.startsWith('ssh://') ||
    ref.startsWith('file:') ||
    ref.startsWith('link:') ||
    ref.startsWith('workspace:') ||
    ref.startsWith('patch:') ||
    ref.startsWith('github.com/')
  );
}

function classifyPnpmResolution(
  pkgKey: string,
  pkgObj: Obj,
  claimedName: string,
  claimedVersion: string,
  parsedKey: ParsedPnpmKey,
): {
  sourceType: DependencySourceType;
  rawResolved?: string;
  integrity?: string;
  verifyTarballUrl?: boolean;
} {
  const res = isObj(pkgObj.resolution) ? pkgObj.resolution : undefined;
  if (res && ['registry', 'tarball', 'repo', 'directory'].some(
    key => key in res && (typeof res[key] !== 'string' || !res[key].trim()),
  )) throw new LockfileParseError('INVALID_STRUCTURE', 'Invalid pnpm resolution source.');
  const integrity = res ? asStr(res.integrity) : undefined;
  const resType = res ? asStr(res.type) : undefined;
  const tarball = res ? asStr(res.tarball) : undefined;
  const repo = res ? asStr(res.repo) : undefined;
  const commit = res ? asStr(res.commit) : undefined;
  const directory = res ? asStr(res.directory) : undefined;

  if (resType === 'git' || repo) {
    const rawResolved = repo ? (commit ? `${repo}#${commit}` : repo) : parsedKey.bareRef ?? pkgKey;
    return { sourceType: 'git', rawResolved, integrity };
  }

  if (resType === 'directory' || directory) {
    const rawResolved = directory ? (directory.startsWith('file:') ? directory : `file:${directory}`) : undefined;
    return { sourceType: 'file', rawResolved, integrity };
  }

  if (tarball) {
    const sourceType = classifyResolvedUrl(tarball);
    return {
      sourceType,
      rawResolved: tarball,
      integrity,
      verifyTarballUrl: sourceType === 'registry',
    };
  }

  const keyRef = parsedKey.bareRef ?? (looksLikeNonRegistryRef(parsedKey.versionOrRef) ? parsedKey.versionOrRef : undefined);
  if (keyRef) {
    const normalizedRef = keyRef.startsWith('github.com/') ? `https://${keyRef}` : keyRef;
    const sourceType = classifyResolvedUrl(normalizedRef);
    return {
      sourceType,
      rawResolved: normalizedRef,
      integrity,
      verifyTarballUrl: sourceType === 'registry',
    };
  }

  // An explicit registry overrides the implicit npm default. A registry base
  // alone does not prove the tarball identity on another host.
  if (typeof res?.registry === 'string' && !isDefaultRegistry(res.registry)) {
    return { sourceType: 'private-registry', rawResolved: res.registry, integrity };
  }

  // Standard pnpm public npm registry entry: resolution records `{ integrity: sha512-... }`
  // and omits `tarball` when resolved from the default registry.
  if (
    integrity &&
    isValidNpmPackageName(claimedName) &&
    isValidPackageVersion(claimedVersion)
  ) {
    return {
      sourceType: 'registry',
      rawResolved: canonicalRegistryTarballUrl(claimedName, claimedVersion),
      integrity,
      verifyTarballUrl: false,
    };
  }

  return { sourceType: 'unknown', integrity };
}

function collectImporterSections(
  importer: Obj,
): Array<{ section: 'prod' | 'dev' | 'optional'; deps: Obj }> {
  const out: Array<{ section: 'prod' | 'dev' | 'optional'; deps: Obj }> = [];
  if (isObj(importer.dependencies)) out.push({ section: 'prod', deps: importer.dependencies });
  if (isObj(importer.optionalDependencies)) out.push({ section: 'optional', deps: importer.optionalDependencies });
  if (isObj(importer.devDependencies)) out.push({ section: 'dev', deps: importer.devDependencies });
  return out;
}

function parseImporterDepValue(rawVal: unknown): { specifier?: string; version?: string } {
  if (isObj(rawVal)) {
    return {
      specifier: asStr(rawVal.specifier),
      version: asStr(rawVal.version),
    };
  }
  const strVal = asStr(rawVal);
  return { version: strVal };
}

/**
 * Resolves a child dependency `(childName, childVersionOrKey)` to a key present in
 * `knownKeys` (which holds `snapshots` keys in v9 or `packages` keys in v6).
 */
function resolvePnpmChildKey(
  childName: string,
  childVal: string,
  knownKeys: ReadonlySet<string>,
  major: 6 | 9,
): string | undefined {
  if (knownKeys.has(childVal)) return childVal;
  if (major === 6) {
    const withSlash = `/${childName}@${childVal}`;
    if (knownKeys.has(withSlash)) return withSlash;
    if (childVal.startsWith('/') && knownKeys.has(childVal)) return childVal;
    const stripped = stripPeerSuffix(withSlash);
    if (knownKeys.has(stripped)) return stripped;
  } else {
    const combined = `${childName}@${childVal}`;
    if (knownKeys.has(combined)) return combined;
    const stripped = stripPeerSuffix(combined);
    if (knownKeys.has(stripped)) return stripped;
  }
  const strippedDirect = stripPeerSuffix(childVal);
  if (knownKeys.has(strippedDirect)) return strippedDirect;
  return undefined;
}

export function parsePnpmLock(rawText: string, fileName = 'pnpm-lock.yaml'): ParsedLockfile {
  assertLockfileByteSize(rawText);

  let docs: unknown[];
  try {
    docs = parseYamlDocuments(rawText);
  } catch (err) {
    throw new LockfileParseError(
      'INVALID_YAML',
      `Could not parse pnpm lockfile as valid YAML (${err instanceof YamlParseError ? err.message : 'syntax error'}).`,
    );
  }

  // pnpm v10+ with `manage-package-manager-versions` writes a two-document YAML stream:
  // document 1 pins the pnpm executable (`packageManagerDependencies`), and document 2 is
  // the actual project lockfile. Select the main project document when multiple exist.
  const objDocs = docs.filter(isObj);
  if (objDocs.length === 0) {
    throw new LockfileParseError('INVALID_STRUCTURE', 'pnpm lockfile root must be a YAML mapping.');
  }
  const parsed = objDocs[objDocs.length - 1]!;

  const rawVersion = parsed.lockfileVersion;
  const versionStr =
    typeof rawVersion === 'string'
      ? rawVersion.trim()
      : typeof rawVersion === 'number' && Number.isFinite(rawVersion)
        ? String(rawVersion)
        : '';

  let major: 6 | 9;
  if (/^6(?:\.\d+)*$/.test(versionStr)) {
    major = 6;
  } else if (/^9(?:\.\d+)*$/.test(versionStr)) {
    major = 9;
  } else {
    const found = versionStr
      ? `version ${sanitizeText(versionStr).slice(0, 40)}`
      : 'an unrecognized format';
    throw new LockfileParseError(
      'UNSUPPORTED_VERSION',
      `Unsupported pnpm lockfile format (${found}). ${BRAND.name} supports pnpm-lock.yaml versions 6 and 9.`,
    );
  }

  // A malformed section must never become an empty, apparently clean inventory.
  for (const section of ['packages', 'snapshots', 'importers']) {
    const records = parsed[section];
    if (records !== undefined && (!isObj(records) || Object.values(records).some((v) => !isObj(v)))) {
      throw new LockfileParseError('INVALID_STRUCTURE', `Invalid pnpm ${section} mapping.`);
    }
  }
  const rawPackages = isObj(parsed.packages) ? parsed.packages : Object.create(null);
  const rawSnapshots = major === 9 && isObj(parsed.snapshots) ? parsed.snapshots : undefined;

  const packageKeys = Object.keys(rawPackages).sort();
  const snapshotKeys = rawSnapshots ? Object.keys(rawSnapshots).sort() : [];
  const totalCount = Math.max(packageKeys.length, snapshotKeys.length);
  if (totalCount > MAX_PACKAGE_ENTRIES) {
    throw new LockfileParseError(
      'TOO_MANY_DEPENDENCIES',
      `Lockfile contains ${totalCount.toLocaleString()} entries, which exceeds the ${MAX_PACKAGE_ENTRIES.toLocaleString()} entry limit.`,
    );
  }

  // Build importers map (v9 always uses `importers`; v6 may use `importers` or top-level dep maps)
  const importers: Record<string, Obj> = Object.create(null);
  if (isObj(parsed.importers)) {
    for (const impKey of Object.keys(parsed.importers).sort()) {
      const imp = parsed.importers[impKey];
      if (isObj(imp)) importers[impKey] = imp;
    }
  } else if (
    isObj(parsed.dependencies) ||
    isObj(parsed.devDependencies) ||
    isObj(parsed.optionalDependencies)
  ) {
    importers['.'] = parsed;
  }

  // Determine the graph node keys: in v9 use snapshots (plus any package missing from snapshots),
  // in v6 use packages.
  const nodeMap = new Map<string, { pkgKey: string; pkgObj: Obj; snapObj?: Obj }>();
  if (major === 9 && rawSnapshots) {
    const matchedPkgKeys = new Set<string>();
    for (const snapKey of snapshotKeys) {
      const snapVal = rawSnapshots[snapKey];
      const snapObj = isObj(snapVal) ? snapVal : Object.create(null);
      const basePkgKey = rawPackages[snapKey] !== undefined ? snapKey : stripPeerSuffix(snapKey);
      const pkgVal = rawPackages[basePkgKey];
      const pkgObj = isObj(pkgVal) ? pkgVal : Object.create(null);
      if (pkgVal !== undefined) matchedPkgKeys.add(basePkgKey);
      nodeMap.set(snapKey, { pkgKey: basePkgKey, pkgObj, snapObj });
    }
    for (const pkgKey of packageKeys) {
      if (matchedPkgKeys.has(pkgKey)) continue;
      const pkgVal = rawPackages[pkgKey];
      if (!isObj(pkgVal)) continue;
      nodeMap.set(pkgKey, { pkgKey, pkgObj: pkgVal });
    }
  } else {
    for (const pkgKey of packageKeys) {
      const pkgVal = rawPackages[pkgKey];
      if (!isObj(pkgVal)) continue;
      nodeMap.set(pkgKey, { pkgKey, pkgObj: pkgVal, snapObj: pkgVal });
    }
  }

  const knownNodeKeys = new Set(nodeMap.keys());
  const rawEntries: NormalizedEntryInput[] = [];
  const pathEdges: Array<[string, string]> = [];
  const prodPathEdges: Array<[string, string]> = [];
  const optPathEdges: Array<[string, string]> = [];
  const warnings: string[] = [];

  // Map from nodeKey -> direct/alias/specifier metadata from importers
  const directByNode = new Map<string, { specifier?: string; aliases: Set<string> }>();
  const prodRoots = new Set<string>();
  const optRoots = new Set<string>();
  const devRoots = new Set<string>();

  // Record workspace importers (other than root '.') as local entries
  const workspacePaths = new Set<string>();
  for (const impPath of Object.keys(importers).sort()) {
    if (impPath !== '.') {
      workspacePaths.add(impPath);
      rawEntries.push({
        path: impPath,
        claimedName: impPath,
        claimedVersion: 'local',
        sourceType: 'local',
      });
    }
  }

  // Walk importers to collect direct deps, aliases, local workspace links, and scope roots
  for (const impPath of Object.keys(importers).sort()) {
    const importer = importers[impPath]!;
    for (const { section, deps } of collectImporterSections(importer)) {
      for (const depName of Object.keys(deps).sort()) {
        const { specifier, version } = parseImporterDepValue(deps[depName]);
        if (!version) continue;

        if (version.startsWith('link:')) {
          const linkTarget = version.slice('link:'.length);
          const linkPath = impPath === '.' ? `link:${depName}` : `${impPath}/link:${depName}`;
          rawEntries.push({
            path: linkPath,
            claimedName: depName,
            claimedVersion: 'local',
            sourceType: 'local',
            rawResolved: version,
            direct: true,
            specifier,
            dev: section === 'dev',
            optional: section === 'optional',
          });
          if (impPath !== '.') pathEdges.push([impPath, linkPath]);
          // Normalize relative target to see if it matches a workspace path
          const normalizedTarget = linkTarget.replace(/^\.\//, '');
          if (workspacePaths.has(normalizedTarget)) {
            pathEdges.push([linkPath, normalizedTarget]);
          }
          continue;
        }

        const targetNode = resolvePnpmChildKey(depName, version, knownNodeKeys, major);
        if (!targetNode) continue;

        let info = directByNode.get(targetNode);
        if (!info) {
          info = { specifier, aliases: new Set() };
          directByNode.set(targetNode, info);
        } else if (!info.specifier && specifier) {
          info.specifier = specifier;
        }
        info.aliases.add(depName);

        if (section === 'prod') prodRoots.add(targetNode);
        else if (section === 'optional') optRoots.add(targetNode);
        else devRoots.add(targetNode);

        if (impPath !== '.') pathEdges.push([impPath, targetNode]);
      }
    }
  }

  // Build snapshot/package edges and collect aliases from transitive dependencies
  const nodeProdChildren = new Map<string, string[]>();
  const nodeOptChildren = new Map<string, string[]>();
  const aliasesByNode = new Map<string, Set<string>>();

  for (const [nodeKey, { snapObj }] of nodeMap) {
    const prodKids: string[] = [];
    const optKids: string[] = [];
    const depsObj = snapObj && isObj(snapObj.dependencies) ? snapObj.dependencies : undefined;
    const optObj = snapObj && isObj(snapObj.optionalDependencies) ? snapObj.optionalDependencies : undefined;

    if (depsObj) {
      for (const childName of Object.keys(depsObj).sort()) {
        const childVal = asStr(depsObj[childName]);
        if (!childVal || childVal.startsWith('link:')) continue;
        const target = resolvePnpmChildKey(childName, childVal, knownNodeKeys, major);
        if (!target) continue;
        prodKids.push(target);
        pathEdges.push([nodeKey, target]);
        prodPathEdges.push([nodeKey, target]);
        let al = aliasesByNode.get(target);
        if (!al) {
          al = new Set();
          aliasesByNode.set(target, al);
        }
        al.add(childName);
      }
    }

    if (optObj) {
      for (const childName of Object.keys(optObj).sort()) {
        const childVal = asStr(optObj[childName]);
        if (!childVal || childVal.startsWith('link:')) continue;
        const target = resolvePnpmChildKey(childName, childVal, knownNodeKeys, major);
        if (!target) continue;
        optKids.push(target);
        pathEdges.push([nodeKey, target]);
        optPathEdges.push([nodeKey, target]);
        let al = aliasesByNode.get(target);
        if (!al) {
          al = new Set();
          aliasesByNode.set(target, al);
        }
        al.add(childName);
      }
    }

    if (prodKids.length > 0) nodeProdChildren.set(nodeKey, prodKids);
    if (optKids.length > 0) nodeOptChildren.set(nodeKey, optKids);
  }

  // For pnpm v9 (which omits per-package `dev: true`), compute prod/optional/dev reachability.
  const reachableProd = new Set<string>();
  const reachableOpt = new Set<string>();
  const reachableDev = new Set<string>();

  if (major === 9) {
    const walk = (seeds: Iterable<string>, visited: Set<string>, followOptInto?: Set<string>) => {
      const queue = Array.from(seeds);
      for (const s of queue) visited.add(s);
      let head = 0;
      while (head < queue.length) {
        const cur = queue[head++]!;
        for (const next of nodeProdChildren.get(cur) ?? []) {
          if (!visited.has(next)) {
            visited.add(next);
            queue.push(next);
          }
        }
        const optTarget = followOptInto ?? visited;
        for (const next of nodeOptChildren.get(cur) ?? []) {
          if (!optTarget.has(next)) {
            optTarget.add(next);
            if (!followOptInto) queue.push(next);
          }
        }
      }
    };
    walk(prodRoots, reachableProd, reachableOpt);
    // Continue walking optional subtrees
    walk(new Set([...optRoots, ...reachableOpt]), reachableOpt);
    walk(devRoots, reachableDev);
  }

  // Convert every pnpm node into a NormalizedEntryInput
  for (const [nodeKey, { pkgKey, pkgObj, snapObj }] of nodeMap) {
    const parsedKey = parsePnpmKey(pkgKey);
    const explicitName = asStr(pkgObj.name);
    const explicitVersion = asStr(pkgObj.version);
    // Bare URL keys are locators, never safe package names.
    let claimedName = explicitName ?? parsedKey.name ?? '[unknown]';
    const claimedVersion =
      explicitVersion ??
      (parsedKey.versionOrRef && !looksLikeNonRegistryRef(parsedKey.versionOrRef)
        ? parsedKey.versionOrRef
        : '');

    const { sourceType, rawResolved, integrity, verifyTarballUrl } = classifyPnpmResolution(
      pkgKey,
      pkgObj,
      claimedName,
      claimedVersion,
      parsedKey,
    );

    // When pnpm installs a direct public registry tarball URL under a local alias key
    // (e.g. `zod443@https://registry.npmjs.org/zod/-/zod-4.4.3.tgz` with no explicit `name:`),
    // the key prefix is the alias and the tarball names the actual package.
    const extraAliases: string[] = [];
    if (
      !explicitName &&
      sourceType === 'registry' &&
      rawResolved &&
      looksLikeNonRegistryRef(parsedKey.versionOrRef)
    ) {
      const tarball = parseRegistryTarballUrl(rawResolved);
      if (tarball && tarball.name !== claimedName) {
        extraAliases.push(claimedName);
        claimedName = tarball.name;
      }
    }

    const directInfo = directByNode.get(nodeKey);
    const allReferencedNames = new Set<string>([
      ...(directInfo?.aliases ?? []),
      ...(aliasesByNode.get(nodeKey) ?? []),
      ...extraAliases,
    ]);
    const aliasNames = Array.from(allReferencedNames).filter((n) => n !== claimedName);

    let dev = false;
    let optional = false;
    let devOptional = false;
    if (major === 6) {
      dev = pkgObj.dev === true;
      optional = pkgObj.optional === true;
      devOptional = dev && optional;
    } else {
      const inProd = reachableProd.has(nodeKey);
      const inOpt = reachableOpt.has(nodeKey) || snapObj?.optional === true || pkgObj.optional === true;
      const inDev = reachableDev.has(nodeKey);
      if (!inProd && !inOpt && inDev) {
        dev = true;
      } else if (!inProd && inOpt) {
        optional = true;
        if (inDev && !reachableOpt.has(nodeKey)) devOptional = true;
      }
    }

    const hasInstallScript = pkgObj.requiresBuild === true || snapObj?.requiresBuild === true;

    rawEntries.push({
      path: nodeKey,
      claimedName,
      claimedVersion,
      sourceType,
      rawResolved,
      integrity,
      verifyTarballUrl,
      direct: directInfo !== undefined,
      specifier: directInfo?.specifier,
      dev,
      optional,
      devOptional,
      aliasNames,
      hasInstallScriptInLockfile: hasInstallScript,
      unresolvedKind:
        sourceType === 'unknown' && !rawResolved
          ? aliasNames.length > 0
            ? 'alias'
            : 'no-resolved'
          : undefined,
    });
  }

  const baseFileName = fileName.split(/[\\/]/).pop() ?? fileName;
  const projectName = baseFileName.replace(/\.(?:ya?ml|json)$/i, '') || 'pnpm-project';

  return finalizeNormalizedLockfile({
    projectName,
    lockfileFormat: 'pnpm',
    lockfileVersion: versionStr,
    fileName,
    rawEntries,
    pathEdges,
    prodDirectPaths: prodRoots,
    optDirectPaths: optRoots,
    prodPathEdges,
    optPathEdges,
    warnings,
  });
}
