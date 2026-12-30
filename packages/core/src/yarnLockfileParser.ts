// Static parser for yarn.lock (Yarn Classic v1 text format and Yarn Berry v2+ YAML format).
// Browser-safe (zero Node-only imports). Read-only: never installs or executes packages.
import {
  assertLockfileByteSize,
  canonicalRegistryTarballUrl,
  classifyResolvedUrl,
  finalizeNormalizedLockfile,
  hexSha1ToSri,
  hexSha512ToSri,
  LockfileParseError,
  MAX_PACKAGE_ENTRIES,
  type NormalizedEntryInput,
  type ParsedLockfile,
} from './lockfileCommon';
import { isValidNpmPackageName, isValidPackageVersion, sanitizeText } from './security';
import type { DependencySourceType } from './types';
import { parseYaml, YamlParseError } from './yamlParser';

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

/** Splits a comma-separated list of Yarn descriptors outside single/double quotes. */
function splitYarnDescriptors(raw: string): string[] {
  const out: string[] = [];
  let start = 0;
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i]!;
    if (quote) {
      if (ch === '\\') i++;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === ',') {
      const part = unquoteYarnToken(raw.slice(start, i).trim());
      if (part) out.push(part);
      start = i + 1;
    }
  }
  const tail = unquoteYarnToken(raw.slice(start).trim());
  if (tail) out.push(tail);
  return out;
}

function unquoteYarnToken(token: string): string {
  const t = token.trim();
  if (t.length >= 2 && t[0] === '"' && t[t.length - 1] === '"') {
    try {
      return JSON.parse(t) as string;
    } catch {
      return t.slice(1, -1);
    }
  }
  if (t.length >= 2 && t[0] === "'" && t[t.length - 1] === "'") {
    return t.slice(1, -1).replace(/''/g, "'");
  }
  return t;
}

/**
 * Splits a Yarn descriptor (`@scope/pkg@range` or `pkg@range`) into `{ name, range }`.
 * Handles npm aliases (`my-alias@npm:real-pkg@^1.0.0`).
 */
function parseYarnDescriptor(descriptor: string): {
  depName: string;
  actualName: string;
  range: string;
  aliasName?: string;
} {
  const trimmed = descriptor.trim();
  let atIdx: number;
  if (trimmed.startsWith('@')) {
    const slashIdx = trimmed.indexOf('/');
    atIdx = slashIdx !== -1 ? trimmed.indexOf('@', slashIdx + 1) : -1;
  } else {
    atIdx = trimmed.indexOf('@');
  }
  if (atIdx === -1) {
    return { depName: trimmed, actualName: trimmed, range: '' };
  }
  const depName = trimmed.slice(0, atIdx);
  const range = trimmed.slice(atIdx + 1);

  if (range.startsWith('npm:')) {
    const inner = range.slice('npm:'.length);
    let innerAt: number;
    if (inner.startsWith('@')) {
      const slash = inner.indexOf('/');
      innerAt = slash !== -1 ? inner.indexOf('@', slash + 1) : -1;
    } else {
      innerAt = inner.indexOf('@');
    }
    if (innerAt > 0) {
      const targetName = inner.slice(0, innerAt);
      if (targetName && targetName !== depName) {
        return { depName, actualName: targetName, range, aliasName: depName };
      }
    }
  }

  return { depName, actualName: depName, range };
}

/**
 * Marks direct dependencies for lockfiles that don't include a root package manifest
 * (Yarn Classic v1, or Berry lockfiles without workspace entries):
 * - Entries with in-degree 0 or with at least one unreferenced descriptor are direct.
 * - Any remaining strongly connected cycle component without a direct ancestor gets its
 *   lexicographically smallest node marked direct so every package has a deterministic path.
 */
function inferDirectEntries(
  entries: NormalizedEntryInput[],
  pathEdges: ReadonlyArray<[string, string]>,
  rootCandidatePaths: ReadonlySet<string>,
): void {
  const nonLocalPaths = entries.filter((e) => e.sourceType !== 'local').map((e) => e.path).sort();
  const inDegree = new Map<string, number>();
  const adj = new Map<string, string[]>();
  for (const p of nonLocalPaths) {
    inDegree.set(p, 0);
    adj.set(p, []);
  }
  for (const [from, to] of pathEdges) {
    if (from === to || !inDegree.has(to)) continue;
    inDegree.set(to, (inDegree.get(to) ?? 0) + 1);
    adj.get(from)?.push(to);
  }

  const entryByPath = new Map(entries.map((e) => [e.path, e]));
  const directPaths = new Set<string>();
  for (const p of nonLocalPaths) {
    if ((inDegree.get(p) ?? 0) === 0 || rootCandidatePaths.has(p)) {
      directPaths.add(p);
      entryByPath.get(p)!.direct = true;
    }
  }

  // BFS to detect any unreached pure-cycle components and pick deterministic roots for them.
  const reachable = new Set<string>();
  const bfs = (seeds: Iterable<string>) => {
    const q = Array.from(seeds);
    for (const s of q) reachable.add(s);
    let head = 0;
    while (head < q.length) {
      const cur = q[head++]!;
      for (const next of adj.get(cur) ?? []) {
        if (!reachable.has(next)) {
          reachable.add(next);
          q.push(next);
        }
      }
    }
  };
  bfs(directPaths);

  for (const p of nonLocalPaths) {
    if (!reachable.has(p)) {
      entryByPath.get(p)!.direct = true;
      bfs([p]);
    }
  }
}

// ---------------------------------------------------------------------------
// Yarn Classic v1 parser
// ---------------------------------------------------------------------------

interface YarnV1Block {
  descriptors: string[];
  version?: string;
  resolved?: string;
  integrity?: string;
  dependencies: Record<string, string>;
  optionalDependencies: Record<string, string>;
}

function parseYarnV1KeyVal(line: string): [string, string] | undefined {
  const trimmed = line.trim();
  if (!trimmed) return undefined;
  if (trimmed[0] === '"') {
    let i = 1;
    while (i < trimmed.length) {
      if (trimmed[i] === '\\') i += 2;
      else if (trimmed[i] === '"') break;
      else i++;
    }
    if (i >= trimmed.length) return undefined;
    const key = unquoteYarnToken(trimmed.slice(0, i + 1));
    const rest = trimmed.slice(i + 1).trim();
    if (!rest) return undefined;
    return [key, unquoteYarnToken(rest)];
  }
  const spaceIdx = trimmed.search(/\s/);
  if (spaceIdx === -1) return undefined;
  const key = trimmed.slice(0, spaceIdx);
  const val = unquoteYarnToken(trimmed.slice(spaceIdx + 1).trim());
  return [key, val];
}

function parseYarnV1Blocks(rawText: string): YarnV1Block[] {
  const cleaned = rawText.startsWith('\uFEFF') ? rawText.slice(1) : rawText;
  const lines = cleaned.split(/\r?\n/);
  const blocks: YarnV1Block[] = [];
  const seen = new Set<string>();
  let current: YarnV1Block | null = null;
  let subSection: 'dependencies' | 'optionalDependencies' | null = null;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) {
      if (!trimmed) {
        current = null;
        subSection = null;
      }
      continue;
    }

    let indent = 0;
    while (indent < line.length && line[indent] === ' ') indent++;

    if (indent === 0) {
      if (!trimmed.endsWith(':')) {
        throw new LockfileParseError(
          'INVALID_STRUCTURE',
          `Invalid Yarn v1 lockfile header at line ${i + 1}.`,
        );
      }
      const header = trimmed.slice(0, -1).trim();
      const descriptors = splitYarnDescriptors(header);
      if (descriptors.length === 0) {
        throw new LockfileParseError(
          'INVALID_STRUCTURE',
          `Empty Yarn v1 lockfile descriptor header at line ${i + 1}.`,
        );
      }
      for (const descriptor of descriptors) {
        if (seen.has(descriptor)) {
          throw new LockfileParseError('INVALID_STRUCTURE', 'Duplicate Yarn Classic descriptor.');
        }
        seen.add(descriptor);
      }
      current = {
        descriptors,
        dependencies: Object.create(null),
        optionalDependencies: Object.create(null),
      };
      subSection = null;
      blocks.push(current);
      if (blocks.length > MAX_PACKAGE_ENTRIES) {
        throw new LockfileParseError(
          'TOO_MANY_DEPENDENCIES',
          `Lockfile exceeds the ${MAX_PACKAGE_ENTRIES.toLocaleString()} entry limit.`,
        );
      }
      continue;
    }

    if (!current) {
      throw new LockfileParseError(
        'INVALID_STRUCTURE',
        `Unexpected indented line ${i + 1} outside Yarn v1 entry.`,
      );
    }

    if (indent <= 2) {
      subSection = null;
      if (trimmed === 'dependencies:') {
        subSection = 'dependencies';
        continue;
      }
      if (trimmed === 'optionalDependencies:') {
        subSection = 'optionalDependencies';
        continue;
      }
      const kv = parseYarnV1KeyVal(trimmed);
      if (!kv) continue;
      const [k, v] = kv;
      if ((k === 'version' || k === 'resolved' || k === 'integrity') && current[k] !== undefined) {
        throw new LockfileParseError('INVALID_STRUCTURE', 'Duplicate Yarn Classic package field.');
      }
      if (k === 'version') current.version = v;
      else if (k === 'resolved') current.resolved = v;
      else if (k === 'integrity') current.integrity = v;
    } else if (subSection) {
      const kv = parseYarnV1KeyVal(trimmed);
      if (kv) current[subSection][kv[0]] = kv[1];
    }
  }

  return blocks;
}

function parseYarnClassic(rawText: string, fileName: string): ParsedLockfile {
  const blocks = parseYarnV1Blocks(rawText);
  if (!blocks.length && !/^# yarn lockfile v1\s*$/m.test(rawText)) {
    throw new LockfileParseError('INVALID_STRUCTURE', 'Expected Yarn Classic lockfile entries.');
  }
  const rawEntries: NormalizedEntryInput[] = [];
  const pathEdges: Array<[string, string]> = [];
  const descriptorToPath = new Map<string, string>();
  const referencedDescriptors = new Set<string>();
  const blockPathList: Array<{ block: YarnV1Block; path: string }> = [];

  // Deterministic paths: group by name@version, disambiguating multiple blocks of the same
  // name@version by their lexicographically first descriptor.
  const versionCounts = new Map<string, number>();
  const parsedBlocks = blocks.map((block) => {
    const sortedDescriptors = [...block.descriptors].sort();
    const parsedDescs = sortedDescriptors.map(parseYarnDescriptor);
    const primary = parsedDescs[0]!;
    const claimedName = primary.actualName;
    const claimedVersion = block.version?.trim() || 'unknown';
    const baseId = `${claimedName}@${claimedVersion}`;
    versionCounts.set(baseId, (versionCounts.get(baseId) ?? 0) + 1);
    return { block, sortedDescriptors, parsedDescs, claimedName, claimedVersion, baseId };
  });

  for (const item of parsedBlocks) {
    const { block, sortedDescriptors, parsedDescs, claimedName, claimedVersion, baseId } = item;
    const needsDisambig = (versionCounts.get(baseId) ?? 0) > 1;
    const entryPath = needsDisambig
      ? `yarn:${baseId}#${sortedDescriptors[0]!}`
      : `yarn:${baseId}`;

    for (const d of sortedDescriptors) descriptorToPath.set(d, entryPath);
    blockPathList.push({ block, path: entryPath });

    // Extract integrity; fall back to #40-hex-sha1 fragment in Yarn v1 `resolved` URL if absent.
    let integrity = block.integrity?.trim() || undefined;
    const rawResolved = block.resolved?.trim() || undefined;
    if (!integrity && rawResolved) {
      const hashIdx = rawResolved.lastIndexOf('#');
      if (hashIdx !== -1) {
        const sri = hexSha1ToSri(rawResolved.slice(hashIdx + 1));
        if (sri) integrity = sri;
      }
    }

    let sourceType: DependencySourceType;
    if (rawResolved) {
      sourceType = classifyResolvedUrl(rawResolved);
    } else {
      const range = parsedDescs[0]?.range ?? '';
      if (range.startsWith('workspace:') || range.startsWith('link:')) sourceType = 'local';
      else if (range.startsWith('file:')) sourceType = 'file';
      else if (
        range.startsWith('git+') ||
        range.startsWith('git://') ||
        range.startsWith('github:') ||
        range.startsWith('ssh://')
      ) {
        sourceType = 'git';
      } else {
        sourceType = 'unknown';
      }
    }

    const aliasNames = Array.from(
      new Set(parsedDescs.map((d) => d.aliasName).filter((a): a is string => Boolean(a))),
    );

    rawEntries.push({
      path: entryPath,
      claimedName,
      claimedVersion,
      sourceType,
      rawResolved,
      integrity,
      verifyTarballUrl: sourceType === 'registry',
      aliasNames,
      specifier: parsedDescs[0]?.range || undefined,
      unresolvedKind:
        sourceType === 'unknown' && !rawResolved
          ? aliasNames.length > 0
            ? 'alias'
            : 'no-resolved'
          : undefined,
    });
  }

  for (const { block, path: fromPath } of blockPathList) {
    for (const depMap of [block.dependencies, block.optionalDependencies]) {
      for (const childName of Object.keys(depMap).sort()) {
        const range = depMap[childName]!;
        const desc = `${childName}@${range}`;
        referencedDescriptors.add(desc);
        const toPath = descriptorToPath.get(desc);
        if (toPath) pathEdges.push([fromPath, toPath]);
      }
    }
  }

  // Blocks that have at least one descriptor not referenced by any other package are root candidates.
  const rootCandidates = new Set<string>();
  for (const { block, path: entryPath } of blockPathList) {
    if (block.descriptors.some((d) => !referencedDescriptors.has(d))) {
      rootCandidates.add(entryPath);
    }
  }

  inferDirectEntries(rawEntries, pathEdges, rootCandidates);

  const baseFileName = fileName.split(/[\\/]/).pop() ?? fileName;
  return finalizeNormalizedLockfile({
    projectName: baseFileName.replace(/\.lock$/i, '') || 'yarn-project',
    lockfileFormat: 'yarn-classic',
    lockfileVersion: 1,
    fileName,
    rawEntries,
    pathEdges,
  });
}

// ---------------------------------------------------------------------------
// Yarn Berry (v2+ YAML) parser
// ---------------------------------------------------------------------------

function splitBerryLocator(resolution: string): { name: string; locator: string } {
  const trimmed = resolution.trim();
  let atIdx: number;
  if (trimmed.startsWith('@')) {
    const slashIdx = trimmed.indexOf('/');
    atIdx = slashIdx !== -1 ? trimmed.indexOf('@', slashIdx + 1) : -1;
  } else {
    atIdx = trimmed.indexOf('@');
  }
  if (atIdx === -1) return { name: trimmed, locator: '' };
  return { name: trimmed.slice(0, atIdx), locator: trimmed.slice(atIdx + 1) };
}

function classifyBerryResolution(
  resolution: string,
  claimedName: string,
  claimedVersion: string,
  linkType: string | undefined,
  depth = 0,
): {
  sourceType: DependencySourceType;
  rawResolved?: string;
  verifyTarballUrl?: boolean;
} {
  if (depth >= 8) throw new LockfileParseError('INVALID_STRUCTURE', 'Too many nested Yarn locators.');
  const normalize = (value: string) => value.replace(/^[a-z+.-]+:/i, scheme => scheme.toLowerCase());
  const locator = normalize(splitBerryLocator(resolution).locator);
  if (locator.startsWith('virtual:')) {
    const hash = locator.indexOf('#');
    if (hash < 0 || hash === locator.length - 1) {
      throw new LockfileParseError('INVALID_STRUCTURE', 'Invalid Yarn virtual locator.');
    }
    return classifyBerryResolution(claimedName + '@' + locator.slice(hash + 1),
      claimedName, claimedVersion, linkType, depth + 1);
  }

  if (locator.startsWith('npm:') && locator.includes('::')) {
    const params = new URLSearchParams(locator.slice(locator.indexOf('::') + 2));
    const urls = params.getAll('__archiveUrl');
    if (params.size !== 1 || urls.length !== 1 || !/^https?:\/\//i.test(urls[0]!)) {
      throw new LockfileParseError('INVALID_STRUCTURE', 'Unsupported Yarn npm archive parameters.');
    }
    const rawResolved = normalize(urls[0]!);
    const sourceType = classifyResolvedUrl(rawResolved);
    return { sourceType, rawResolved, verifyTarballUrl: sourceType === 'registry' };
  }

  if (locator.startsWith('workspace:') || locator.startsWith('link:') || linkType === 'soft') {
    return { sourceType: 'local', rawResolved: locator || undefined };
  }

  if (locator.startsWith('patch:')) {
    const hashIdx = locator.indexOf('#');
    const encodedInner = hashIdx !== -1 ? locator.slice('patch:'.length, hashIdx) : locator.slice('patch:'.length);
    const patchTarget = hashIdx !== -1 ? locator.slice(hashIdx + 1) : '';
    // Yarn's own built-in compat shims (#~builtin<...>, #optional!builtin<...>, #builtin<...>)
    // still download the upstream npm tarball.
    if (/^(?:~|optional!)?builtin<[^>]+>(?:::.*)?$/.test(patchTarget)) {
      let decodedInner: string;
      try {
        decodedInner = decodeURIComponent(encodedInner);
      } catch {
        throw new LockfileParseError('INVALID_STRUCTURE', 'Invalid Yarn patch locator.');
      }
      const inner = splitBerryLocator(decodedInner);
      if (inner.name !== claimedName || !inner.locator) {
        throw new LockfileParseError('INVALID_STRUCTURE', 'Ambiguous Yarn patch identity.');
      }
      return classifyBerryResolution(decodedInner, claimedName, claimedVersion, linkType, depth + 1);
    }
    // A patch target can itself contain a URL. Only display ordinary local paths.
    const file = patchTarget.split('::', 1)[0]!;
    return { sourceType: 'file', rawResolved: /^[a-z0-9._/-]+$/i.test(file) ? 'file:' + file : 'file:[redacted]' };
  }

  if (locator.startsWith('file:') || locator.startsWith('portal:')) {
    return { sourceType: 'file', rawResolved: locator };
  }

  if (
    locator.startsWith('git+') ||
    locator.startsWith('git://') ||
    locator.startsWith('github:') ||
    locator.startsWith('ssh://') ||
    locator.includes('#commit=') ||
    /\.git(?:#|$)/i.test(locator)
  ) {
    return { sourceType: 'git', rawResolved: locator };
  }

  if (locator.startsWith('https://') || locator.startsWith('http://')) {
    const sourceType = classifyResolvedUrl(locator);
    return {
      sourceType,
      rawResolved: locator,
      verifyTarballUrl: sourceType === 'registry',
    };
  }

  if (locator.startsWith('npm:')) {
    const npmVer = locator.slice('npm:'.length);
    const ver = npmVer || claimedVersion;
    if (isValidNpmPackageName(claimedName) && isValidPackageVersion(ver)) {
      return {
        sourceType: 'registry',
        rawResolved: canonicalRegistryTarballUrl(claimedName, ver),
        verifyTarballUrl: false,
      };
    }
    return { sourceType: 'unknown' };
  }

  if (!locator) return { sourceType: 'unknown' };
  return { sourceType: classifyResolvedUrl(locator), rawResolved: locator };
}

function parseBerryChecksum(raw: string | undefined): string | undefined {
  if (!raw) return undefined;
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  // Yarn Berry checksums look like `<cacheKey>/<128-hex-sha512>` or `<128-hex-sha512>`.
  const slashIdx = trimmed.indexOf('/');
  const hexPart = slashIdx !== -1 ? trimmed.slice(slashIdx + 1) : trimmed;
  const sri = hexSha512ToSri(hexPart);
  if (sri) return sri;
  // Preserve SRI-like strings (e.g. sha3-512-...) so unsupported algorithm checks still fire.
  if (trimmed.includes('-')) return trimmed;
  return undefined;
}

function parseYarnBerry(rawText: string, fileName: string): ParsedLockfile {
  let parsed: unknown;
  try {
    parsed = parseYaml(rawText);
  } catch (err) {
    throw new LockfileParseError(
      'INVALID_YAML',
      `Could not parse Yarn Berry lockfile as valid YAML (${err instanceof YamlParseError ? err.message : 'syntax error'}).`,
    );
  }

  if (!isObj(parsed) || !isObj(parsed.__metadata)) {
    throw new LockfileParseError(
      'INVALID_STRUCTURE',
      'Yarn Berry lockfile is missing the "__metadata" object.',
    );
  }

  const metaVersion = asStr(parsed.__metadata.version);
  if (!metaVersion) {
    throw new LockfileParseError(
      'UNSUPPORTED_VERSION',
      'Yarn Berry lockfile is missing "__metadata.version".',
    );
  }

  const topKeys = Object.keys(parsed)
    .filter((k) => k !== '__metadata')
    .sort();
  if (topKeys.length > MAX_PACKAGE_ENTRIES) {
    throw new LockfileParseError(
      'TOO_MANY_DEPENDENCIES',
      `Lockfile contains ${topKeys.length.toLocaleString()} entries, which exceeds the ${MAX_PACKAGE_ENTRIES.toLocaleString()} entry limit.`,
    );
  }

  const rawEntries: NormalizedEntryInput[] = [];
  const pathEdges: Array<[string, string]> = [];
  const descriptorToPath = new Map<string, string>();
  const referencedDescriptors = new Set<string>();
  const berryItems: Array<{
    descriptors: string[];
    obj: Obj;
    path: string;
    isWorkspace: boolean;
  }> = [];

  const baseFileName = fileName.split(/[\\/]/).pop() ?? fileName;
  let projectName = baseFileName.replace(/\.lock$/i, '') || 'yarn-project';
  let projectVersion: string | undefined;

  for (const rawKey of topKeys) {
    const val = parsed[rawKey];
    const descriptors = splitYarnDescriptors(rawKey).sort();
    if (!isObj(val) || !descriptors.length) {
      throw new LockfileParseError('INVALID_STRUCTURE', 'Malformed Yarn Berry package entry.');
    }

    const resolution = asStr(val.resolution) ?? descriptors[0]!;
    const { name: resName, locator } = splitBerryLocator(resolution);
    const parsedDescs = descriptors.map(parseYarnDescriptor);
    const claimedName = resName || parsedDescs[0]!.actualName;
    const claimedVersion = asStr(val.version) ?? 'unknown';
    const linkType = asStr(val.linkType);
    const { sourceType, rawResolved, verifyTarballUrl } = classifyBerryResolution(
      resolution,
      claimedName,
      claimedVersion,
      linkType,
    );

    const isRootWorkspace = locator === 'workspace:.';
    if (isRootWorkspace && claimedName) {
      projectName = claimedName;
      if (claimedVersion !== '0.0.0-use.local' && claimedVersion !== 'unknown') {
        projectVersion = claimedVersion;
      }
    }

    const entryPath = resolution;
    for (const d of descriptors) descriptorToPath.set(d, entryPath);
    berryItems.push({ descriptors, obj: val, path: entryPath, isWorkspace: sourceType === 'local' });

    const integrity = parseBerryChecksum(asStr(val.checksum));
    const aliasNames = Array.from(
      new Set(
        parsedDescs
          .map((d) => (d.aliasName ?? (d.depName !== claimedName ? d.depName : undefined)))
          .filter((a): a is string => Boolean(a)),
      ),
    );

    rawEntries.push({
      path: entryPath,
      claimedName,
      claimedVersion: sourceType === 'local' && claimedVersion === '0.0.0-use.local' ? 'local' : claimedVersion,
      sourceType,
      rawResolved,
      integrity,
      verifyTarballUrl,
      aliasNames,
      unresolvedKind:
        sourceType === 'unknown' && !rawResolved
          ? aliasNames.length > 0
            ? 'alias'
            : 'no-resolved'
          : undefined,
    });
  }

  const entryByPath = new Map(rawEntries.map((e) => [e.path, e]));
  let hasWorkspaceEntries = false;

  const resolveBerryChild = (childName: string, childRange: string): string | undefined => {
    const candidates = [
      `${childName}@${childRange}`,
      childRange.includes(':') ? '' : `${childName}@npm:${childRange}`,
    ].filter(Boolean);
    for (const cand of candidates) {
      const hit = descriptorToPath.get(cand);
      if (hit) {
        referencedDescriptors.add(cand);
        return hit;
      }
    }
    return undefined;
  };

  for (const item of berryItems) {
    if (item.isWorkspace) hasWorkspaceEntries = true;
    const sections = [item.obj.dependencies, item.obj.optionalDependencies, item.obj.peerDependencies];
    for (const sec of sections) {
      if (!isObj(sec)) continue;
      for (const childName of Object.keys(sec).sort()) {
        const range = asStr(sec[childName]);
        if (!range) continue;
        const toPath = resolveBerryChild(childName, range);
        if (!toPath) continue;
        if (item.isWorkspace) {
          const targetEntry = entryByPath.get(toPath);
          if (targetEntry && targetEntry.sourceType !== 'local') {
            targetEntry.direct = true;
            targetEntry.specifier ??= range;
          }
        }
        pathEdges.push([item.path, toPath]);
      }
    }
  }

  if (!hasWorkspaceEntries) {
    const rootCandidates = new Set<string>();
    for (const item of berryItems) {
      if (item.descriptors.some((d) => !referencedDescriptors.has(d))) {
        rootCandidates.add(item.path);
      }
    }
    inferDirectEntries(rawEntries, pathEdges, rootCandidates);
  }

  return finalizeNormalizedLockfile({
    projectName,
    projectVersion,
    lockfileFormat: 'yarn-berry',
    lockfileVersion: /^\d+$/.test(metaVersion) ? Number(metaVersion) : sanitizeText(metaVersion).slice(0, 40),
    fileName,
    rawEntries,
    pathEdges,
  });
}

export function isYarnBerryContent(rawText: string): boolean {
  const cleaned = rawText.startsWith('\uFEFF') ? rawText.slice(1) : rawText;
  return /(?:^|\r?\n)__metadata:\s*(?:\r?\n|$)/.test(cleaned);
}

export function parseYarnLock(rawText: string, fileName = 'yarn.lock'): ParsedLockfile {
  assertLockfileByteSize(rawText);
  if (isYarnBerryContent(rawText)) {
    return parseYarnBerry(rawText, fileName);
  }
  return parseYarnClassic(rawText, fileName);
}
