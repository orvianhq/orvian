import {
  INSTALL_LIFECYCLE_SCRIPTS,
  type DependencyRecord,
  type DependencySourceType,
  type LifecycleScriptKey,
} from './types';

// Strict npm package name validation (unscoped and @scope/name).
// Disallows path traversal, whitespace, query/fragment characters, and control characters.
const NPM_PACKAGE_NAME_RE =
  /^(?:@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*$/i;

const FORBIDDEN_SEGMENT_CHARS_RE = /[\s/\\?#%<>'"`\x00-\x1f\x7f]/;

const PUBLIC_NPM_HOSTS = new Set([
  'registry.npmjs.org',
  'registry.yarnpkg.com',
]);

const GITHUB_OWNER_REPO_SEGMENT_RE = /^[A-Za-z0-9_.-]{1,100}$/;
const GITHUB_REF_RE = /^[A-Za-z0-9._/-]{1,120}$/;
const LOCKFILE_PATH_RE = /^[A-Za-z0-9._/-]{1,200}$/;

export function isValidNpmPackageName(name: string): boolean {
  if (!name || name.length > 214) return false;
  if (name.includes('..') || name.startsWith('.') || name.startsWith('_')) return false;
  return NPM_PACKAGE_NAME_RE.test(name);
}

export function isValidPackageVersion(version: string): boolean {
  if (!version || version.length > 128) return false;
  if (version.includes('..')) return false;
  if (FORBIDDEN_SEGMENT_CHARS_RE.test(version)) return false;
  return true;
}

export function encodeNpmPackageForRegistry(name: string): string {
  if (!isValidNpmPackageName(name)) {
    throw new Error(`Invalid npm package name: ${name}`);
  }
  return encodeURIComponent(name);
}

export function isPublicNpmRegistryUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return false;
    return !parsed.port && PUBLIC_NPM_HOSTS.has(parsed.hostname.toLowerCase());
  } catch {
    return false;
  }
}

// A scheme of two or more characters (so "C:\\" is not one) followed by slashes or
// backslashes: "https://", and also "https:/" and "https:\\", which URL parsers accept.
const SCHEME_WITH_SLASHES_RE = /^[a-z][a-z0-9+.-]+:[/\\]+/i;
// Special schemes are parsed as having an authority even with no slash ("https:user:pass@host").
const SPECIAL_SCHEME_NO_SLASH_RE = /^(?:https?|wss?|ftp):(?![/\\])/i;
// Protocol-relative "//host" (or "\\\\host").
const PROTOCOL_RELATIVE_RE = /^[/\\]{2,}/;
// Schemes the URL parser normalizes; others keep their text form unless written with "://".
const NORMALIZED_SCHEME_RE = /^(?:https?|wss?|ftp):/i;
// "@" that starts a path segment and names an npm scope ("/@babel/core", "/@corp%2fsdk").
// Scope characters may be percent-encoded unreserved characters (RFC 3986 2.3), which
// name the same scope: "@%6Aridgewell/" is "@jridgewell/". Other escapes are not accepted.
const SCOPE_SEGMENT_RE =
  /^@(?:[a-z0-9-~]|%(?:3[0-9]|[46][1-9a-f]|[57][0-9a]|2[de]|5f|7e))(?:[a-z0-9-._~]|%(?:3[0-9]|[46][1-9a-f]|[57][0-9a]|2[de]|5f|7e))*(?:\/|%2f)/i;
// A plain authority: host name, IPv4 or bracketed IPv6, with an optional numeric port.
const PLAIN_AUTHORITY_RE =
  /^(?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?)*\.?|\[[0-9a-f:.]+\])(?::\d{1,5})?$/i;
// An scp-style git value ("user@host:path"): what follows an "@" when it is the host.
const SCP_HOST_RE = /^[A-Za-z0-9.-]+:(?![/\\])/;
// A ":" that is not a numeric port right before a "/" (or "\\").
const NON_PORT_COLON_RE = /:(?!\d+[/\\])/;
// The form stripUrlCredentials gives a value it cannot split safely ("https://[redacted]").
// Earlier builds appended a fingerprint of the raw value ("[redacted:1a2b3c4d]"); that form
// is still recognised, and normalised so the fingerprint is dropped.
const REDACTED_VALUE_RE = /^((?:[a-z][a-z0-9+.-]+:)?)\/\/\[redacted(?::[0-9a-f]{8})?\]$/i;

/** What Orvian shows in place of a value it does not print. */
export const REDACTED_LABEL = '[redacted]';

/** True for a value stripUrlCredentials redacted whole ("https://[redacted]"). */
export function isRedactedResolvedValue(value: string): boolean {
  return REDACTED_VALUE_RE.test(value);
}

// "user:secret@" before the first slash (scp-like git remotes, bare host paths).
// Requires a non-empty secret so values such as "npm:@scope/pkg" or "dir@1.0.0/x" are kept.
const LEADING_USERINFO_RE = /^[^/@:]+:[^/@]+@/;

/**
 * Splits a value with an authority into its prefix (scheme and slashes, or "//") and the
 * rest. file: values without a host ("file:../x", "file:///x") are paths, where "@" is
 * common, and are left out; "file://host/..." is treated like any other authority.
 */
function splitAuthority(value: string): { prefix: string; rest: string } | undefined {
  if (/^file:(?![/\\]{2}(?![/\\]))/i.test(value)) return undefined;
  const match =
    SCHEME_WITH_SLASHES_RE.exec(value) ??
    SPECIAL_SCHEME_NO_SLASH_RE.exec(value) ??
    PROTOCOL_RELATIVE_RE.exec(value);
  if (!match) return undefined;
  return { prefix: match[0], rest: value.slice(match[0].length) };
}

/**
 * Removes userinfo from what follows "scheme://": everything up to the last "@" before the
 * host. This works on the raw text, so a secret containing an unencoded "/", "?", "#" or "@"
 * is removed whole. An "@" that starts a scoped package path segment is part of the path.
 * The cost of failing safe: a path with "@" inside a segment loses the text before it.
 *
 * Returns undefined when the split is ambiguous: a scope-style "@" was kept as part of the
 * path, but what comes before it is not a plain "host[:port]/..." (for example a password
 * ending in "/", as in "u:abc/@host/pkg"). The caller then redacts the whole value.
 */
function removeUserinfo(rest: string): string | undefined {
  let userinfoEnd = -1;
  let firstScopeAt = -1;
  for (let at = rest.lastIndexOf('@'); at >= 0; at = at > 0 ? rest.lastIndexOf('@', at - 1) : -1) {
    const prev = rest[at - 1];
    const startsSegment = prev === '/' || prev === '\\';
    if (startsSegment && SCOPE_SEGMENT_RE.test(rest.slice(at))) {
      firstScopeAt = at;
      continue;
    }
    userinfoEnd = at;
    break;
  }
  if (firstScopeAt >= 0) {
    const beforeScope = rest.slice(userinfoEnd + 1, firstScopeAt);
    const authority = beforeScope.split(/[/\\]/, 1)[0]!;
    // The colons of a bracketed IPv6 literal are not port separators.
    const withoutIpv6 = beforeScope.replace(/^\[[0-9a-f:.]+\]/i, '[]');
    if (NON_PORT_COLON_RE.test(withoutIpv6) || !PLAIN_AUTHORITY_RE.test(authority)) return undefined;
    // A password with no user ("abc/@host") also leaves a plain name: accept only hosts
    // that look like one (a dot, localhost, or an IP literal).
    const host = authority.replace(/:\d+$/, '').toLowerCase();
    if (!host.startsWith('[') && !host.includes('.') && host !== 'localhost') return undefined;
  }
  return rest.slice(userinfoEnd + 1);
}

/**
 * Userinfo of a value without "scheme://". For an scp-style git value ("user@host:path")
 * everything up to the last "@" before the host goes, unless the user part is exactly
 * "git" (the usual ssh user, not a secret). Otherwise a leading "user:password@" goes.
 */
function removeTextUserinfo(value: string): string {
  for (let at = value.lastIndexOf('@'); at > 0; at = value.lastIndexOf('@', at - 1)) {
    if (SCP_HOST_RE.test(value.slice(at + 1))) {
      return value.slice(0, at) === 'git' ? value : value.slice(at + 1);
    }
  }
  return value.replace(LEADING_USERINFO_RE, '');
}

/**
 * Strips username, password, query strings and fragments from a resolved value
 * so private registry tokens or credentials are never stored or displayed.
 * Credentials are removed from the raw text first, so this does not depend on the value
 * being a URL the parser accepts. Absolute http(s) URLs, and other values written with
 * "scheme://", are then parsed; everything else (relative paths, file:, github: and
 * scp-like git values) is cleaned as text, keeping its form.
 */
export function stripUrlCredentials(rawUrl: unknown): string | undefined {
  if (typeof rawUrl !== 'string') return undefined;
  const trimmed = rawUrl.trim();
  if (!trimmed) return undefined;
  const alreadyRedacted = REDACTED_VALUE_RE.exec(trimmed);
  if (alreadyRedacted) return `${alreadyRedacted[1]!.toLowerCase()}//${REDACTED_LABEL}`;
  const authority = splitAuthority(trimmed);
  let withoutUserinfo = trimmed;
  if (authority) {
    const rest = removeUserinfo(authority.rest);
    if (rest === undefined) {
      // Do not guess where a credential ends: keep only the scheme. Nothing computed from
      // the value is kept either, since a hash of a weak password can be brute-forced.
      const scheme = /^[a-z][a-z0-9+.-]+:/i.exec(authority.prefix)?.[0].toLowerCase() ?? '';
      return `${scheme}//${REDACTED_LABEL}`;
    }
    withoutUserinfo = authority.prefix + rest;
  }
  if (NORMALIZED_SCHEME_RE.test(withoutUserinfo) || /^[a-z][a-z0-9+.-]+:\/\//i.test(withoutUserinfo)) {
    try {
      const parsed = new URL(withoutUserinfo);
      parsed.username = '';
      parsed.password = '';
      parsed.search = '';
      parsed.hash = '';
      return parsed.toString().slice(0, 300);
    } catch {
      // Not parseable: clean it as text below.
    }
  }
  // Userinfo is removed before the query and fragment, which a password can contain.
  if (!authority) withoutUserinfo = removeTextUserinfo(withoutUserinfo);
  const cleaned = withoutUserinfo.split(/[?#]/, 1)[0]!;
  return cleaned.slice(0, 300) || undefined;
}

/**
 * Parses a public npm registry tarball URL (`/<name>/-/<basename>-<version>.tgz`).
 * Returns undefined when the path does not follow that layout.
 */
export function parseRegistryTarballUrl(
  rawUrl: string,
): { name: string; version: string } | undefined {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    return undefined;
  }
  const segments: string[] = [];
  for (const raw of url.pathname.split('/')) {
    if (!raw) continue;
    try {
      segments.push(decodeURIComponent(raw));
    } catch {
      return undefined;
    }
  }
  const dash = segments.indexOf('-');
  if (dash < 1 || dash !== segments.length - 2) return undefined;
  const nameSegments = segments.slice(0, dash);
  let name: string;
  if (nameSegments.length === 1) {
    name = nameSegments[0]!;
  } else if (nameSegments.length === 2 && nameSegments[0]!.startsWith('@')) {
    name = `${nameSegments[0]}/${nameSegments[1]}`;
  } else {
    return undefined;
  }
  const base = name.startsWith('@') ? name.slice(name.indexOf('/') + 1) : name;
  const file = segments[dash + 1]!;
  if (!base || !file.startsWith(`${base}-`) || !file.endsWith('.tgz')) return undefined;
  const version = file.slice(base.length + 1, -'.tgz'.length);
  if (!version || !isValidNpmPackageName(name) || !isValidPackageVersion(version)) return undefined;
  return { name, version };
}

function parseIntegrity(value: string): Map<string, Set<string>> {
  const byAlgo = new Map<string, Set<string>>();
  for (const part of value.trim().split(/\s+/)) {
    const idx = part.indexOf('-');
    if (idx <= 0) continue;
    const algo = part.slice(0, idx).toLowerCase();
    const hash = part.slice(idx + 1).split('?')[0]!;
    if (!hash) continue;
    let set = byAlgo.get(algo);
    if (!set) {
      set = new Set();
      byAlgo.set(algo, set);
    }
    set.add(hash);
  }
  return byAlgo;
}

/**
 * True when two SRI integrity strings share a hash algorithm but no hash value for it.
 * Strings with no algorithm in common cannot be compared and are not a conflict; this is
 * what the registry check needs (npm may store a sha512 the registry never published).
 * To compare two lockfile versions of one entry, use integrityChange.
 */
export function integrityConflicts(a: string, b: string): boolean {
  const left = parseIntegrity(a);
  const right = parseIntegrity(b);
  let compared = false;
  for (const [algo, hashes] of left) {
    const other = right.get(algo);
    if (!other) continue;
    compared = true;
    for (const h of hashes) if (other.has(h)) return false;
  }
  return compared;
}

const INTEGRITY_ALGORITHM_STRENGTH: Readonly<Record<string, number>> = {
  sha1: 1,
  sha256: 2,
  sha384: 3,
  sha512: 4,
};

function strongestAlgorithm(parsed: Map<string, Set<string>>): number {
  let strongest = 0;
  for (const algo of parsed.keys()) {
    strongest = Math.max(strongest, INTEGRITY_ALGORITHM_STRENGTH[algo] ?? 0);
  }
  return strongest;
}

/** How a lockfile entry's integrity changed between two lockfiles, at the same version. */
export type IntegrityChange = 'removed' | 'downgraded' | 'conflict' | 'added-hash';

/**
 * Compares the integrity of one lockfile entry before and after a change.
 * - removed: the previous entry had integrity, the current one has none
 * - conflict: an algorithm in common, but no hash value in common
 * - downgraded: the strongest algorithm is weaker than before (for example sha512 to
 *   sha1 only), even if a weaker hash still matches
 * - added-hash: a new hash value for an algorithm the previous entry already had
 *   ("sha512-A" to "sha512-A sha512-B"). npm accepts a tarball that matches any hash of
 *   the algorithm it checks, so the extra hash lets different content pass.
 * Adding integrity, or adding a hash for an algorithm the previous entry did not have,
 * is not a change.
 */
export function integrityChange(
  previous: string | undefined,
  current: string | undefined,
): IntegrityChange | undefined {
  const before = parseIntegrity(previous ?? '');
  if (before.size === 0) return undefined;
  const after = parseIntegrity(current ?? '');
  if (after.size === 0) return 'removed';
  if (integrityConflicts(previous!, current!)) return 'conflict';
  if (strongestAlgorithm(after) < strongestAlgorithm(before)) return 'downgraded';
  for (const [algo, hashes] of after) {
    const known = before.get(algo);
    if (!known) continue;
    for (const h of hashes) if (!known.has(h)) return 'added-hash';
  }
  return undefined;
}

/**
 * Algorithms in an SRI integrity string other than sha1, sha256, sha384 and sha512
 * (lower-cased, in order of appearance). Orvian cannot compare or verify such hashes.
 */
export function unsupportedIntegrityAlgorithms(value: string): string[] {
  return [...parseIntegrity(value).keys()].filter((algo) => !(algo in INTEGRITY_ALGORITHM_STRENGTH));
}

/**
 * The algorithm of a hash added at a strength above everything the previous entry listed
 * ("sha1-X" to "sha512-Y" or "sha1-X sha512-Y"), or undefined. npm verifies the tarball
 * against the strongest algorithm only, so this hash alone decides which content passes.
 */
export function addedStrongerAlgorithm(
  previous: string | undefined,
  current: string | undefined,
): string | undefined {
  const before = parseIntegrity(previous ?? '');
  if (before.size === 0) return undefined;
  const after = parseIntegrity(current ?? '');
  const strongest = strongestAlgorithm(after);
  if (strongest <= strongestAlgorithm(before)) return undefined;
  return [...after.keys()].find((algo) => INTEGRITY_ALGORITHM_STRENGTH[algo] === strongest);
}

/** True when an SRI integrity string lists at least one hash of the given algorithm. */
export function integrityHasAlgorithm(value: string, algorithm: string): boolean {
  return parseIntegrity(value).has(algorithm);
}

// C0/C1 control characters (including ESC, CR, LF, BEL), DEL, and bidirectional overrides.
const UNSAFE_TEXT_RE = /[\u0000-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g;

/**
 * Makes untrusted text safe to print: control characters, terminal escape sequences and
 * bidi overrides are replaced with a visible escape (for example ESC becomes "\x1b").
 * The result never contains a line break.
 */
export function sanitizeText(value: unknown): string {
  return String(value ?? '').replace(UNSAFE_TEXT_RE, (ch) => {
    const code = ch.charCodeAt(0);
    return code <= 0xff
      ? `\\x${code.toString(16).padStart(2, '0')}`
      : `\\u${code.toString(16).padStart(4, '0')}`;
  });
}

export function normalizeExcludedNamespaces(raw: readonly string[] | string | undefined): string[] {
  if (!raw) return [];
  const items = typeof raw === 'string' ? raw.split(/[\s,]+/) : raw;
  const result = new Set<string>();
  for (const item of items) {
    const cleaned = item.trim().toLowerCase();
    if (cleaned) {
      result.add(cleaned);
    }
  }
  return Array.from(result).sort();
}

export function matchesExcludedNamespace(
  pkgName: string,
  excludedNamespaces: readonly string[] | undefined,
): boolean {
  if (!excludedNamespaces || excludedNamespaces.length === 0) return false;
  const lower = pkgName.toLowerCase();
  for (const ns of excludedNamespaces) {
    if (!ns) continue;
    if (ns.startsWith('@')) {
      const prefix = ns.endsWith('/') ? ns : `${ns}/`;
      if (lower.startsWith(prefix) || lower === ns) return true;
    } else if (lower === ns || lower.startsWith(`${ns}/`) || lower.startsWith(`${ns}-`)) {
      return true;
    }
  }
  return false;
}

export interface ParsedGitHubTarget {
  owner: string;
  repo: string;
  ref?: string;
  lockfilePath: string;
}

/**
 * Parses and strictly validates a public GitHub repository specifier such as:
 * - "owner/repo"
 * - "owner/repo@main"
 * - "https://github.com/owner/repo"
 * Rejects arbitrary URLs, traversal segments and invalid characters.
 */
export function parseGitHubRepoInput(
  rawInput: string,
  rawLockfilePath = 'package-lock.json',
): ParsedGitHubTarget {
  let trimmed = rawInput.trim();
  if (!trimmed) {
    throw new Error('Enter a public GitHub repository in owner/repo format.');
  }

  let ref: string | undefined;

  if (trimmed.startsWith('https://github.com/') || trimmed.startsWith('http://github.com/')) {
    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      throw new Error('Invalid GitHub repository URL.');
    }
    if (parsed.hostname.toLowerCase() !== 'github.com') {
      throw new Error('Only public github.com repositories are supported.');
    }
    const segments = parsed.pathname.split('/').filter(Boolean);
    if (segments.length < 2) {
      throw new Error('GitHub URL must include owner and repository name.');
    }
    const owner = segments[0]!;
    const repo = segments[1]!.replace(/\.git$/i, '');
    if (segments[2] === 'tree' && segments[3]) {
      ref = segments.slice(3).join('/');
    }
    trimmed = `${owner}/${repo}`;
  } else if (trimmed.includes('://')) {
    throw new Error('Arbitrary URLs are not supported. Use owner/repo or a github.com URL.');
  } else {
    const atIdx = trimmed.indexOf('@');
    if (atIdx > 0) {
      ref = trimmed.slice(atIdx + 1).trim();
      trimmed = trimmed.slice(0, atIdx).trim();
    }
  }

  const parts = trimmed.split('/').filter(Boolean);
  if (parts.length !== 2) {
    throw new Error('Repository must be in owner/repo format (for example: expressjs/express).');
  }

  const owner = parts[0]!;
  const repo = parts[1]!.replace(/\.git$/i, '');

  if (
    !GITHUB_OWNER_REPO_SEGMENT_RE.test(owner) ||
    !GITHUB_OWNER_REPO_SEGMENT_RE.test(repo) ||
    owner.includes('..') ||
    repo.includes('..')
  ) {
    throw new Error('Invalid GitHub owner or repository name.');
  }

  if (ref !== undefined && (!GITHUB_REF_RE.test(ref) || ref.includes('..'))) {
    throw new Error('Invalid Git branch, tag or commit reference.');
  }

  const cleanedPath = rawLockfilePath.trim().replace(/^\/+/, '') || 'package-lock.json';
  if (!LOCKFILE_PATH_RE.test(cleanedPath) || cleanedPath.includes('..')) {
    throw new Error('Invalid lockfile path. Use a relative path such as package-lock.json.');
  }

  return {
    owner,
    repo,
    ref,
    lockfilePath: cleanedPath,
  };
}

export function sanitizeExternalUrl(raw: unknown): string | undefined {
  if (typeof raw !== 'string') return undefined;
  let candidate = raw.trim();
  if (!candidate) return undefined;

  if (candidate.startsWith('git+https://')) {
    candidate = candidate.slice(4);
  } else if (candidate.startsWith('git://github.com/')) {
    candidate = 'https://github.com/' + candidate.slice('git://github.com/'.length);
  }

  if (candidate.endsWith('.git')) {
    candidate = candidate.slice(0, -4);
  }

  try {
    const parsed = new URL(candidate);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return undefined;
    }
    return parsed.toString();
  } catch {
    return undefined;
  }
}

const TARBALL_ARCHIVE_RE = /\.(?:tgz|tar\.gz|tar)$/i;

/**
 * Whether npm executes a package's `prepare` lifecycle script when installing this source.
 * npm runs `prepare` on git dependencies and local/directory installs, but NOT when
 * installing published registry tarballs or tarball archives.
 */
export function runsPrepareOnInstall(
  sourceType: DependencySourceType,
  resolvedUrl?: string,
): boolean {
  if (sourceType === 'git' || sourceType === 'local') return true;
  if (sourceType === 'file') {
    return !(resolvedUrl && TARBALL_ARCHIVE_RE.test(resolvedUrl.trim()));
  }
  return false;
}

export function extractInstallScripts(
  rawScripts: unknown,
  sourceType?: DependencySourceType,
  resolvedUrl?: string,
): Partial<Record<LifecycleScriptKey, string>> {
  const result: Partial<Record<LifecycleScriptKey, string>> = {};
  if (!rawScripts || typeof rawScripts !== 'object' || Array.isArray(rawScripts)) {
    return result;
  }

  const includePrepare =
    sourceType === undefined || runsPrepareOnInstall(sourceType, resolvedUrl);
  const record = rawScripts as Record<string, unknown>;
  for (const key of INSTALL_LIFECYCLE_SCRIPTS) {
    if (key === 'prepare' && !includePrepare) continue;
    const val = record[key];
    if (typeof val === 'string' && val.trim().length > 0) {
      result[key] = val.trim().slice(0, 1000);
    }
  }
  return result;
}

/**
 * Filters a metadata record's declared lifecycle scripts down to those npm actually runs
 * for the dependency's source type (dropping `prepare` on registry/tarball installs).
 */
export function effectiveInstallScripts(
  scripts: Partial<Record<LifecycleScriptKey, string>> | undefined,
  dep: Pick<DependencyRecord, 'sourceType' | 'resolvedUrl'>,
): Partial<Record<LifecycleScriptKey, string>> {
  if (!scripts) return {};
  const includePrepare = runsPrepareOnInstall(dep.sourceType, dep.resolvedUrl);
  const result: Partial<Record<LifecycleScriptKey, string>> = {};
  for (const key of INSTALL_LIFECYCLE_SCRIPTS) {
    if (key === 'prepare' && !includePrepare) continue;
    const val = scripts[key];
    if (val) result[key] = val;
  }
  return result;
}

export function extractLicenseString(rawLicense: unknown): string | undefined {
  if (typeof rawLicense === 'string') {
    const trimmed = rawLicense.trim();
    return trimmed ? trimmed.slice(0, 120) : undefined;
  }
  if (rawLicense && typeof rawLicense === 'object' && !Array.isArray(rawLicense)) {
    const type = (rawLicense as Record<string, unknown>).type;
    if (typeof type === 'string' && type.trim()) {
      return type.trim().slice(0, 120);
    }
  }
  return undefined;
}
