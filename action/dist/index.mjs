// action/src/index.ts
import { execFileSync as execFileSync2 } from "node:child_process";
import fs2 from "node:fs/promises";
import os from "node:os";
import path3 from "node:path";

// packages/core/src/brand.ts
var BRAND = {
  name: "Orvian",
  wordmark: "orvian",
  version: "0.3.1",
  storageDbName: "orvian-local-db",
  legacyStorageDbName: "axiom-local-db"
};

// packages/core/src/types.ts
var INSTALL_LIFECYCLE_SCRIPTS = [
  "preinstall",
  "install",
  "postinstall",
  "prepare",
  "preuninstall",
  "uninstall",
  "postuninstall"
];

// packages/core/src/security.ts
var NPM_PACKAGE_NAME_RE = /^(?:@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*$/i;
var FORBIDDEN_SEGMENT_CHARS_RE = /[\s/\\?#%<>'"`\x00-\x1f\x7f]/;
var PUBLIC_NPM_HOSTS = /* @__PURE__ */ new Set([
  "registry.npmjs.org",
  "registry.yarnpkg.com"
]);
function isValidNpmPackageName(name) {
  if (!name || name.length > 214) return false;
  if (name.includes("..") || name.startsWith(".") || name.startsWith("_")) return false;
  return NPM_PACKAGE_NAME_RE.test(name);
}
function isValidPackageVersion(version) {
  if (!version || version.length > 128) return false;
  if (version.includes("..")) return false;
  if (FORBIDDEN_SEGMENT_CHARS_RE.test(version)) return false;
  return true;
}
function encodeNpmPackageForRegistry(name) {
  if (!isValidNpmPackageName(name)) {
    throw new Error(`Invalid npm package name: ${name}`);
  }
  return encodeURIComponent(name);
}
function isPublicNpmRegistryUrl(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return false;
    return !parsed.port && PUBLIC_NPM_HOSTS.has(parsed.hostname.toLowerCase());
  } catch {
    return false;
  }
}
var SCHEME_WITH_SLASHES_RE = /^[a-z][a-z0-9+.-]+:[/\\]+/i;
var SPECIAL_SCHEME_NO_SLASH_RE = /^(?:https?|wss?|ftp):(?![/\\])/i;
var PROTOCOL_RELATIVE_RE = /^[/\\]{2,}/;
var NORMALIZED_SCHEME_RE = /^(?:https?|wss?|ftp):/i;
var SCOPE_SEGMENT_RE = /^@(?:[a-z0-9-~]|%(?:3[0-9]|[46][1-9a-f]|[57][0-9a]|2[de]|5f|7e))(?:[a-z0-9-._~]|%(?:3[0-9]|[46][1-9a-f]|[57][0-9a]|2[de]|5f|7e))*(?:\/|%2f)/i;
var PLAIN_AUTHORITY_RE = /^(?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?)*\.?|\[[0-9a-f:.]+\])(?::\d{1,5})?$/i;
var SCP_HOST_RE = /^[A-Za-z0-9.-]+:(?![/\\])/;
var NON_PORT_COLON_RE = /:(?!\d+[/\\])/;
var REDACTED_VALUE_RE = /^((?:[a-z][a-z0-9+.-]+:)?)\/\/\[redacted(?::[0-9a-f]{8})?\]$/i;
var REDACTED_LABEL = "[redacted]";
function isRedactedResolvedValue(value) {
  return REDACTED_VALUE_RE.test(value);
}
var LEADING_USERINFO_RE = /^[^/@:]+:[^/@]+@/;
function splitAuthority(value) {
  if (/^file:(?![/\\]{2}(?![/\\]))/i.test(value)) return void 0;
  const match = SCHEME_WITH_SLASHES_RE.exec(value) ?? SPECIAL_SCHEME_NO_SLASH_RE.exec(value) ?? PROTOCOL_RELATIVE_RE.exec(value);
  if (!match) return void 0;
  return { prefix: match[0], rest: value.slice(match[0].length) };
}
function removeUserinfo(rest) {
  let userinfoEnd = -1;
  let firstScopeAt = -1;
  for (let at = rest.lastIndexOf("@"); at >= 0; at = at > 0 ? rest.lastIndexOf("@", at - 1) : -1) {
    const prev = rest[at - 1];
    const startsSegment = prev === "/" || prev === "\\";
    if (startsSegment && SCOPE_SEGMENT_RE.test(rest.slice(at))) {
      firstScopeAt = at;
      continue;
    }
    userinfoEnd = at;
    break;
  }
  if (firstScopeAt >= 0) {
    const beforeScope = rest.slice(userinfoEnd + 1, firstScopeAt);
    const authority = beforeScope.split(/[/\\]/, 1)[0];
    const withoutIpv6 = beforeScope.replace(/^\[[0-9a-f:.]+\]/i, "[]");
    if (NON_PORT_COLON_RE.test(withoutIpv6) || !PLAIN_AUTHORITY_RE.test(authority)) return void 0;
    const host = authority.replace(/:\d+$/, "").toLowerCase();
    if (!host.startsWith("[") && !host.includes(".") && host !== "localhost") return void 0;
  }
  return rest.slice(userinfoEnd + 1);
}
function removeTextUserinfo(value) {
  for (let at = value.lastIndexOf("@"); at > 0; at = value.lastIndexOf("@", at - 1)) {
    if (SCP_HOST_RE.test(value.slice(at + 1))) {
      return value.slice(0, at) === "git" ? value : value.slice(at + 1);
    }
  }
  return value.replace(LEADING_USERINFO_RE, "");
}
function stripUrlCredentials(rawUrl) {
  if (typeof rawUrl !== "string") return void 0;
  const trimmed = rawUrl.trim();
  if (!trimmed) return void 0;
  const alreadyRedacted = REDACTED_VALUE_RE.exec(trimmed);
  if (alreadyRedacted) return `${alreadyRedacted[1].toLowerCase()}//${REDACTED_LABEL}`;
  const authority = splitAuthority(trimmed);
  let withoutUserinfo = trimmed;
  if (authority) {
    const rest = removeUserinfo(authority.rest);
    if (rest === void 0) {
      const scheme = /^[a-z][a-z0-9+.-]+:/i.exec(authority.prefix)?.[0].toLowerCase() ?? "";
      return `${scheme}//${REDACTED_LABEL}`;
    }
    withoutUserinfo = authority.prefix + rest;
  }
  if (NORMALIZED_SCHEME_RE.test(withoutUserinfo) || /^[a-z][a-z0-9+.-]+:\/\//i.test(withoutUserinfo)) {
    try {
      const parsed = new URL(withoutUserinfo);
      parsed.username = "";
      parsed.password = "";
      parsed.search = "";
      parsed.hash = "";
      return parsed.toString().slice(0, 300);
    } catch {
    }
  }
  if (!authority) withoutUserinfo = removeTextUserinfo(withoutUserinfo);
  const cleaned = withoutUserinfo.split(/[?#]/, 1)[0];
  return cleaned.slice(0, 300) || void 0;
}
function parseRegistryTarballUrl(rawUrl) {
  let url;
  try {
    url = new URL(rawUrl);
  } catch {
    return void 0;
  }
  const segments = [];
  for (const raw of url.pathname.split("/")) {
    if (!raw) continue;
    try {
      segments.push(decodeURIComponent(raw));
    } catch {
      return void 0;
    }
  }
  const dash = segments.indexOf("-");
  if (dash < 1 || dash !== segments.length - 2) return void 0;
  const nameSegments = segments.slice(0, dash);
  let name;
  if (nameSegments.length === 1) {
    name = nameSegments[0];
  } else if (nameSegments.length === 2 && nameSegments[0].startsWith("@")) {
    name = `${nameSegments[0]}/${nameSegments[1]}`;
  } else {
    return void 0;
  }
  const base = name.startsWith("@") ? name.slice(name.indexOf("/") + 1) : name;
  const file = segments[dash + 1];
  if (!base || !file.startsWith(`${base}-`) || !file.endsWith(".tgz")) return void 0;
  const version = file.slice(base.length + 1, -".tgz".length);
  if (!version || !isValidNpmPackageName(name) || !isValidPackageVersion(version)) return void 0;
  return { name, version };
}
function parseIntegrity(value) {
  const byAlgo = /* @__PURE__ */ new Map();
  for (const part of value.trim().split(/\s+/)) {
    const idx = part.indexOf("-");
    if (idx <= 0) continue;
    const algo = part.slice(0, idx).toLowerCase();
    const hash = part.slice(idx + 1).split("?")[0];
    if (!hash) continue;
    let set = byAlgo.get(algo);
    if (!set) {
      set = /* @__PURE__ */ new Set();
      byAlgo.set(algo, set);
    }
    set.add(hash);
  }
  return byAlgo;
}
function integrityConflicts(a, b) {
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
var INTEGRITY_ALGORITHM_STRENGTH = {
  sha1: 1,
  sha256: 2,
  sha384: 3,
  sha512: 4
};
function strongestAlgorithm(parsed) {
  let strongest = 0;
  for (const algo of parsed.keys()) {
    strongest = Math.max(strongest, INTEGRITY_ALGORITHM_STRENGTH[algo] ?? 0);
  }
  return strongest;
}
function integrityChange(previous, current) {
  const before = parseIntegrity(previous ?? "");
  if (before.size === 0) return void 0;
  const after = parseIntegrity(current ?? "");
  if (after.size === 0) return "removed";
  if (integrityConflicts(previous, current)) return "conflict";
  if (strongestAlgorithm(after) < strongestAlgorithm(before)) return "downgraded";
  for (const [algo, hashes] of after) {
    const known = before.get(algo);
    if (!known) continue;
    for (const h of hashes) if (!known.has(h)) return "added-hash";
  }
  return void 0;
}
function unsupportedIntegrityAlgorithms(value) {
  return [...parseIntegrity(value).keys()].filter((algo) => !(algo in INTEGRITY_ALGORITHM_STRENGTH));
}
function addedStrongerAlgorithm(previous, current) {
  const before = parseIntegrity(previous ?? "");
  if (before.size === 0) return void 0;
  const after = parseIntegrity(current ?? "");
  const strongest = strongestAlgorithm(after);
  if (strongest <= strongestAlgorithm(before)) return void 0;
  return [...after.keys()].find((algo) => INTEGRITY_ALGORITHM_STRENGTH[algo] === strongest);
}
function integrityHasAlgorithm(value, algorithm) {
  return parseIntegrity(value).has(algorithm);
}
var UNSAFE_TEXT_RE = /[\u0000-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g;
function sanitizeText(value) {
  return String(value ?? "").replace(UNSAFE_TEXT_RE, (ch) => {
    const code = ch.charCodeAt(0);
    return code <= 255 ? `\\x${code.toString(16).padStart(2, "0")}` : `\\u${code.toString(16).padStart(4, "0")}`;
  });
}
function normalizeExcludedNamespaces(raw) {
  if (!raw) return [];
  const items = typeof raw === "string" ? raw.split(/[\s,]+/) : raw;
  const result = /* @__PURE__ */ new Set();
  for (const item of items) {
    const cleaned = item.trim().toLowerCase();
    if (cleaned) {
      result.add(cleaned);
    }
  }
  return Array.from(result).sort();
}
function matchesExcludedNamespace(pkgName, excludedNamespaces) {
  if (!excludedNamespaces || excludedNamespaces.length === 0) return false;
  const lower = pkgName.toLowerCase();
  for (const ns of excludedNamespaces) {
    if (!ns) continue;
    if (ns.startsWith("@")) {
      const prefix = ns.endsWith("/") ? ns : `${ns}/`;
      if (lower.startsWith(prefix) || lower === ns) return true;
    } else if (lower === ns || lower.startsWith(`${ns}/`) || lower.startsWith(`${ns}-`)) {
      return true;
    }
  }
  return false;
}
function sanitizeExternalUrl(raw) {
  if (typeof raw !== "string") return void 0;
  let candidate = raw.trim();
  if (!candidate) return void 0;
  if (candidate.startsWith("git+https://")) {
    candidate = candidate.slice(4);
  } else if (candidate.startsWith("git://github.com/")) {
    candidate = "https://github.com/" + candidate.slice("git://github.com/".length);
  }
  if (candidate.endsWith(".git")) {
    candidate = candidate.slice(0, -4);
  }
  try {
    const parsed = new URL(candidate);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return void 0;
    }
    return parsed.toString();
  } catch {
    return void 0;
  }
}
var TARBALL_ARCHIVE_RE = /\.(?:tgz|tar\.gz|tar)$/i;
function runsPrepareOnInstall(sourceType, resolvedUrl) {
  if (sourceType === "git" || sourceType === "local") return true;
  if (sourceType === "file") {
    return !(resolvedUrl && TARBALL_ARCHIVE_RE.test(resolvedUrl.trim()));
  }
  return false;
}
function extractInstallScripts(rawScripts, sourceType, resolvedUrl) {
  const result = {};
  if (!rawScripts || typeof rawScripts !== "object" || Array.isArray(rawScripts)) {
    return result;
  }
  const includePrepare = sourceType === void 0 || runsPrepareOnInstall(sourceType, resolvedUrl);
  const record = rawScripts;
  for (const key of INSTALL_LIFECYCLE_SCRIPTS) {
    if (key === "prepare" && !includePrepare) continue;
    const val = record[key];
    if (typeof val === "string" && val.trim().length > 0) {
      result[key] = val.trim().slice(0, 1e3);
    }
  }
  return result;
}
function effectiveInstallScripts(scripts, dep) {
  if (!scripts) return {};
  const includePrepare = runsPrepareOnInstall(dep.sourceType, dep.resolvedUrl);
  const result = {};
  for (const key of INSTALL_LIFECYCLE_SCRIPTS) {
    if (key === "prepare" && !includePrepare) continue;
    const val = scripts[key];
    if (val) result[key] = val;
  }
  return result;
}
function extractLicenseString(rawLicense) {
  if (typeof rawLicense === "string") {
    const trimmed = rawLicense.trim();
    return trimmed ? trimmed.slice(0, 120) : void 0;
  }
  if (rawLicense && typeof rawLicense === "object" && !Array.isArray(rawLicense)) {
    const type = rawLicense.type;
    if (typeof type === "string" && type.trim()) {
      return type.trim().slice(0, 120);
    }
  }
  return void 0;
}

// packages/core/src/stats.ts
function dependencyScope(dep) {
  if (dep.dev) return "development";
  if (dep.optional || dep.devOptional) return "optional";
  return "production";
}
function computeScanStats(dependencies, metadataByKey, vulnerabilities, withdrawnAdvisoriesFiltered) {
  let directDependencies = 0;
  let transitiveDependencies = 0;
  let productionDependencies = 0;
  let devDependencies = 0;
  let optionalDependencies = 0;
  let registryDependencies = 0;
  let privateRegistryDependencies = 0;
  let nonRegistryDependencies = 0;
  const duplicateNames = /* @__PURE__ */ new Set();
  let deprecatedCount = 0;
  let installScriptCount = 0;
  let metadataChecked = 0;
  let metadataUnavailable = 0;
  let metadataSkipped = 0;
  let localPackages = 0;
  for (const dep of dependencies) {
    if (dep.sourceType === "local") {
      localPackages++;
      continue;
    }
    if (dep.direct) directDependencies++;
    else transitiveDependencies++;
    const scope = dependencyScope(dep);
    if (scope === "development") devDependencies++;
    else if (scope === "optional") optionalDependencies++;
    else productionDependencies++;
    if (dep.sourceType === "registry") registryDependencies++;
    else if (dep.sourceType === "private-registry") {
      privateRegistryDependencies++;
      nonRegistryDependencies++;
    } else {
      nonRegistryDependencies++;
    }
    if (dep.versionCountForPackage > 1) {
      duplicateNames.add(dep.name);
    }
    const meta = metadataByKey[dep.key];
    if (meta) {
      if (meta.status === "ok") {
        metadataChecked++;
        if (meta.deprecated) deprecatedCount++;
        if (Object.keys(effectiveInstallScripts(meta.installScripts, dep)).length > 0) {
          installScriptCount++;
        }
      } else if (meta.status === "unavailable") {
        metadataUnavailable++;
        if (dep.hasInstallScriptInLockfile) {
          installScriptCount++;
        }
      } else if (meta.status === "skipped") {
        metadataSkipped++;
        if (dep.hasInstallScriptInLockfile) {
          installScriptCount++;
        }
      }
    } else if (dep.hasInstallScriptInLockfile) {
      installScriptCount++;
    }
  }
  const severityCounts = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    unknown: 0
  };
  const uniqueAdvisorySeverityCounts = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    unknown: 0
  };
  const advisoryIds = /* @__PURE__ */ new Set();
  const vulnerableKeys = /* @__PURE__ */ new Set();
  for (const vuln of vulnerabilities) {
    severityCounts[vuln.severity]++;
    vulnerableKeys.add(vuln.packageKey);
    if (!advisoryIds.has(vuln.id)) {
      advisoryIds.add(vuln.id);
      uniqueAdvisorySeverityCounts[vuln.severity]++;
    }
  }
  return {
    totalDependencies: dependencies.length - localPackages,
    localPackages,
    directDependencies,
    transitiveDependencies,
    productionDependencies,
    optionalDependencies,
    devDependencies,
    registryDependencies,
    privateRegistryDependencies,
    nonRegistryDependencies,
    duplicateVersionPackages: duplicateNames.size,
    totalVulnerabilities: vulnerabilities.length,
    uniqueAdvisories: advisoryIds.size,
    vulnerablePackages: vulnerableKeys.size,
    severityCounts,
    uniqueAdvisorySeverityCounts,
    deprecatedCount,
    installScriptCount,
    metadataChecked,
    metadataUnavailable,
    metadataSkipped,
    withdrawnAdvisoriesFiltered
  };
}

// packages/core/src/coverage.ts
var UNCHECKED_REASON_LABELS = {
  "private-registry": "private registry, mirror or other host",
  git: "git",
  file: "file or tarball path",
  "no-resolved-url": "no resolved URL, registry not recorded",
  alias: "npm alias without resolved URL",
  bundled: "bundled, origin not proven",
  "unrecognized-source": "unrecognised source",
  "lookup-failed": "OSV lookup failed or incomplete"
};
function isKeyAuthorizedAssumedPublic(key, options) {
  const keys = options.assumedPublicKeys;
  if (!keys) return false;
  return Array.isArray(keys) ? keys.includes(key) : keys.has(key);
}
function checkBasis(dep, options = {}) {
  if (dep.sourceType === "registry") return "registry";
  if (dep.sourceType !== "unknown" || dep.resolvedUrl) return void 0;
  const kind = dep.unresolvedKind ?? "no-resolved";
  if (kind === "bundled-public") return "bundled";
  if (kind === "bundled-nonpublic") return void 0;
  if (options.assumePublicUnresolved || isKeyAuthorizedAssumedPublic(dep.key, options)) {
    return "assumed-public";
  }
  return void 0;
}
function isOsvCheckable(dep, excludedNamespaces, options = {}) {
  return checkBasis(dep, options) !== void 0 && !matchesExcludedNamespace(dep.name, excludedNamespaces) && isValidNpmPackageName(dep.name) && isValidPackageVersion(dep.resolvedVersion);
}
function isNpmMetadataCheckable(dep, excludedNamespaces, options = {}) {
  const basis = checkBasis(dep, options);
  if (basis === "registry") return isOsvCheckable(dep, excludedNamespaces, options);
  if (basis === "assumed-public") {
    if (options.includeAssumedPublicMetadata === false) return false;
    return isOsvCheckable(dep, excludedNamespaces, options);
  }
  return false;
}
function uncheckedReason(dep, options = {}) {
  if (dep.sourceType === "local" || checkBasis(dep, options)) return void 0;
  switch (dep.sourceType) {
    case "private-registry":
      return "private-registry";
    case "git":
      return "git";
    case "file":
      return "file";
    default:
      break;
  }
  if (dep.resolvedUrl) return "unrecognized-source";
  switch (dep.unresolvedKind) {
    case "alias":
      return "alias";
    case "bundled-unknown":
    case "bundled-nonpublic":
      return "bundled";
    default:
      return "no-resolved-url";
  }
}
function computeCoverage(dependencies, excludedNamespaces, options = {}) {
  const summary = {
    checked: 0,
    checkedBundled: 0,
    assumedPublic: 0,
    notChecked: 0,
    notCheckedByReason: {},
    excludedByScope: 0,
    local: 0
  };
  if (!options.assumePublicUnresolved) {
    const assumable = assumableUnresolved(dependencies, excludedNamespaces, options);
    if (assumable > 0) summary.assumableUnresolved = assumable;
  }
  for (const dep of dependencies) {
    if (matchesExcludedNamespace(dep.name, excludedNamespaces)) {
      summary.excludedByScope++;
      continue;
    }
    if (dep.sourceType === "local") {
      summary.local++;
      continue;
    }
    const basis = checkBasis(dep, options);
    const reason = basis ? isOsvCheckable(dep, void 0, options) ? void 0 : "unrecognized-source" : uncheckedReason(dep, options);
    if (reason) {
      summary.notChecked++;
      summary.notCheckedByReason[reason] = (summary.notCheckedByReason[reason] ?? 0) + 1;
    } else {
      summary.checked++;
      if (basis === "bundled") summary.checkedBundled++;
      if (basis === "assumed-public") summary.assumedPublic++;
    }
  }
  return summary;
}
function describeNotChecked(coverage) {
  const noun = coverage.notChecked === 1 ? "package" : "packages";
  return `${coverage.notChecked} ${noun} (${notCheckedReasons(coverage)})`;
}
function notCheckedReasons(coverage) {
  return Object.keys(UNCHECKED_REASON_LABELS).filter((r) => (coverage.notCheckedByReason[r] ?? 0) > 0).map((r) => `${UNCHECKED_REASON_LABELS[r]}: ${coverage.notCheckedByReason[r]}`).join(", ");
}
function coverageLine(snapshot) {
  const c = snapshot.coverage;
  if (!c) {
    return snapshot.localOnly ? "Coverage: local-only mode, no package was checked against OSV or npm" : "Coverage: not recorded";
  }
  const total = c.checked + c.notChecked;
  const checkedParts = [];
  if (c.checkedBundled) checkedParts.push(`${c.checkedBundled} bundled in public registry packages`);
  if (c.assumedPublic) checkedParts.push(`${c.assumedPublic} assumed public (no resolved URL)`);
  const parts = [
    `${c.checked} of ${total} third-party ${total === 1 ? "package" : "packages"} checked${checkedParts.length ? ` (${checkedParts.join("; ")})` : ""}`
  ];
  if (c.notChecked > 0) parts.push(`${c.notChecked} not checked (${notCheckedReasons(c)})`);
  if (c.excludedByScope > 0) parts.push(`${c.excludedByScope} excluded by scope`);
  if (c.local > 0) parts.push(`${c.local} workspace or link ${c.local === 1 ? "entry" : "entries"} (project code)`);
  return `Coverage: ${parts.join("; ")}`;
}
function toKeySet(keys) {
  if (!keys) return /* @__PURE__ */ new Set();
  return Array.isArray(keys) ? new Set(keys) : keys;
}
function computeCoverageDimensions(dependencies, excludedNamespaces, options = {}, runtime = {}) {
  const failedOsv = toKeySet(runtime.failedOsvKeys);
  const localOnly = runtime.localOnly === true;
  const osvAllFailed = !localOnly && runtime.vulnerabilityQueryStatus === "unavailable";
  const metadataByKey = runtime.metadataByKey ?? {};
  let total = 0;
  let verifiedPublic = 0;
  let bundledPublic = 0;
  let assumedPublic = 0;
  let advisoryFailed = 0;
  let advisoryUnchecked = 0;
  let metaOk = 0;
  let metaUnavailable = 0;
  let metaSkipped = 0;
  let verifiedRegistry = 0;
  let verifiedBundled = 0;
  let unresolvedOrigin = 0;
  let nonPublicOrigin = 0;
  for (const dep of dependencies) {
    if (dep.sourceType === "local") continue;
    if (matchesExcludedNamespace(dep.name, excludedNamespaces)) continue;
    total++;
    const strictBasis = checkBasis(dep);
    if (strictBasis === "registry") {
      verifiedRegistry++;
    } else if (strictBasis === "bundled") {
      verifiedBundled++;
    } else if (dep.sourceType === "unknown" && !dep.resolvedUrl && dep.unresolvedKind !== "bundled-nonpublic") {
      unresolvedOrigin++;
    } else {
      nonPublicOrigin++;
    }
    if (localOnly) {
      advisoryUnchecked++;
    } else {
      const basis = checkBasis(dep, options);
      const queryable = basis !== void 0 && isOsvCheckable(dep, void 0, options);
      if (!queryable) {
        advisoryUnchecked++;
      } else if (osvAllFailed || failedOsv.has(dep.key)) {
        advisoryFailed++;
      } else if (basis === "registry") {
        verifiedPublic++;
      } else if (basis === "bundled") {
        bundledPublic++;
      } else {
        assumedPublic++;
      }
    }
    const meta = metadataByKey[dep.key];
    if (localOnly) {
      metaSkipped++;
    } else if (meta?.status === "ok") {
      metaOk++;
    } else if (meta?.status === "unavailable") {
      metaUnavailable++;
    } else {
      metaSkipped++;
    }
  }
  return {
    staticAnalysis: { covered: total, total },
    advisoryLookup: {
      covered: verifiedPublic + bundledPublic + assumedPublic,
      total,
      verifiedPublic,
      bundledPublic,
      assumedPublic,
      failed: advisoryFailed,
      unchecked: advisoryUnchecked
    },
    registryMetadata: {
      covered: metaOk,
      total,
      ok: metaOk,
      unavailable: metaUnavailable,
      skipped: metaSkipped
    },
    sourceVerification: {
      covered: verifiedRegistry + verifiedBundled,
      total,
      verifiedRegistry,
      verifiedBundled,
      unresolvedOrigin,
      nonPublicOrigin
    }
  };
}
function computeRuntimeCoverage(dependencies, excludedNamespaces, options = {}, runtime = {}) {
  const failedOsv = toKeySet(runtime.failedOsvKeys);
  const osvAllFailed = runtime.vulnerabilityQueryStatus === "unavailable";
  const summary = {
    checked: 0,
    checkedBundled: 0,
    assumedPublic: 0,
    notChecked: 0,
    notCheckedByReason: {},
    excludedByScope: 0,
    local: 0
  };
  if (!options.assumePublicUnresolved) {
    const assumable = assumableUnresolved(dependencies, excludedNamespaces, options);
    if (assumable > 0) summary.assumableUnresolved = assumable;
  }
  for (const dep of dependencies) {
    if (matchesExcludedNamespace(dep.name, excludedNamespaces)) {
      summary.excludedByScope++;
      continue;
    }
    if (dep.sourceType === "local") {
      summary.local++;
      continue;
    }
    const basis = checkBasis(dep, options);
    const queryable = basis !== void 0 && isOsvCheckable(dep, void 0, options);
    if (!queryable) {
      const reason = basis ? "unrecognized-source" : uncheckedReason(dep, options) ?? "unrecognized-source";
      summary.notChecked++;
      summary.notCheckedByReason[reason] = (summary.notCheckedByReason[reason] ?? 0) + 1;
      continue;
    }
    if (osvAllFailed || failedOsv.has(dep.key)) {
      summary.notChecked++;
      summary.notCheckedByReason["lookup-failed"] = (summary.notCheckedByReason["lookup-failed"] ?? 0) + 1;
      continue;
    }
    summary.checked++;
    if (basis === "bundled") summary.checkedBundled++;
    if (basis === "assumed-public") summary.assumedPublic++;
  }
  summary.dimensions = computeCoverageDimensions(dependencies, excludedNamespaces, options, runtime);
  return summary;
}
function dependencyCheckStatus(dep, snapshot) {
  if (dep.sourceType === "local") return { checked: false, reason: "workspace-or-link" };
  if (snapshot.localOnly) return { checked: false, reason: "local-only" };
  if (matchesExcludedNamespace(dep.name, snapshot.excludedNamespaces)) {
    return { checked: false, reason: "excluded-by-scope" };
  }
  const options = {
    assumePublicUnresolved: snapshot.assumePublicUnresolved === true,
    assumedPublicKeys: snapshot.assumedPublicKeys
  };
  const basis = checkBasis(dep, options);
  if (basis && isOsvCheckable(dep, void 0, options)) {
    if (snapshot.vulnerabilityQueryStatus === "unavailable" || snapshot.failedOsvKeys?.includes(dep.key)) {
      return { checked: false, reason: "lookup-failed" };
    }
    return { checked: true, basis };
  }
  return {
    checked: false,
    reason: basis ? "unrecognized-source" : uncheckedReason(dep, options) ?? "unrecognized-source"
  };
}
function getEligibleUnresolvedDependencies(dependencies, excludedNamespaces, currentOptions = {}) {
  const out = [];
  for (const dep of dependencies) {
    if (dep.sourceType === "local") continue;
    if (matchesExcludedNamespace(dep.name, excludedNamespaces)) continue;
    if (checkBasis(dep, currentOptions) !== void 0) continue;
    if (checkBasis(dep, { assumePublicUnresolved: true }) === "assumed-public" && isOsvCheckable(dep, void 0, { assumePublicUnresolved: true })) {
      out.push(dep);
    }
  }
  return out;
}
function assumableUnresolved(dependencies, excludedNamespaces, currentOptions = {}) {
  return getEligibleUnresolvedDependencies(dependencies, excludedNamespaces, currentOptions).length;
}
var ACTION_GUIDANCE = {
  assumePublic: "set the input assume-public-unresolved: true",
  allowUnchecked: "set the input allow-unchecked-sources: true"
};
var REPORT_GUIDANCE = {
  assumePublic: "re-run with --assume-public-unresolved (Action input assume-public-unresolved: true)",
  allowUnchecked: "use --allow-unchecked-sources (Action input allow-unchecked-sources: true)"
};
function uncheckedGuidance(coverage, state, syntax) {
  if (!coverage || coverage.notChecked === 0) return [];
  const out = [];
  const assumable = state.assumePublicUnresolved ? 0 : Math.min(coverage.assumableUnresolved ?? 0, coverage.notChecked);
  const r = coverage.notCheckedByReason;
  const hosted = r["private-registry"] ?? 0;
  const failed = r["lookup-failed"] ?? 0;
  const other = Math.max(0, coverage.notChecked - assumable - hosted - failed);
  if (failed > 0) {
    out.push(
      `${failed} ${failed === 1 ? "package could" : "packages could"} not be verified because the OSV lookup failed or returned incomplete data. Retry the lookup.`
    );
  }
  if (assumable > 0) {
    out.push(
      `${assumable} of them ${assumable === 1 ? "records" : "record"} no source. If they come from the public npm registry (registry.npmjs.org), ${syntax.assumePublic} to check them; their names and versions are then sent to OSV and npm, and results are labelled assumed public.`
    );
  }
  if (hosted > 0) {
    out.push(
      `${hosted} ${hosted === 1 ? "resolves" : "resolve"} from a private registry, mirror or other host, which Orvian does not query. Review them where they are hosted.`
    );
  }
  if (other > 0) {
    out.push(
      `${other} ${other === 1 ? "comes" : "come"} from git, a file path, a bundle inside a non-public package or an unrecognised source, which cannot be looked up. Review them by hand.`
    );
  }
  if (!state.allowUncheckedSources && coverage.notChecked - failed > 0) {
    const accept = assumable === 0 ? `When that is expected, ${syntax.allowUnchecked} to accept them` : hosted + other === 0 ? `Otherwise, ${syntax.allowUnchecked} to accept them unchecked` : `Once the rest is expected, ${syntax.allowUnchecked} to accept it`;
    out.push(`${accept}; the packages stay listed as not checked.`);
  }
  return out;
}
function notCheckedMessage(coverage, state, syntax) {
  return [
    `${NOT_CHECKED_PREFIX} ${describeNotChecked(coverage)}.`,
    `${NOT_CHECKED_EXPLANATION}.`,
    ...uncheckedGuidance(coverage, state, syntax)
  ].join(" ");
}
var NOT_CHECKED_PREFIX = "Not checked:";
var NOT_CHECKED_EXPLANATION = "Orvian could not confirm these come from the public npm registry, so it did not check them for known vulnerabilities";
var ASSUMED_PUBLIC_NOTE = "Entries without a resolved URL were assumed to come from registry.npmjs.org (--assume-public-unresolved). Their names and versions were sent to OSV and npm, and their results are only as reliable as that assumption.";
var INCOMPLETE_REASON_LABELS = {
  upstream: "some lookups failed",
  "unchecked-sources": "some packages not checked"
};
function describeStatus(snapshot) {
  const reasons = snapshot.incompleteReasons ?? [];
  if (reasons.length === 0) return snapshot.status;
  return `${snapshot.status} (${reasons.map((r) => INCOMPLETE_REASON_LABELS[r]).join("; ")})`;
}
function applyProdOnlyScope(snapshot) {
  let excludedDevCount = 0;
  const keptDeps = [];
  const keptKeys = /* @__PURE__ */ new Set();
  for (const dep of snapshot.dependencies) {
    if (dep.dev && dep.sourceType !== "local") {
      excludedDevCount++;
      continue;
    }
    keptDeps.push(dep);
    keptKeys.add(dep.key);
  }
  const keptMetadata = {};
  for (const key of keptKeys) {
    const meta = snapshot.metadataByKey[key];
    if (meta) keptMetadata[key] = meta;
  }
  const keptVulns = snapshot.vulnerabilities.filter((v) => keptKeys.has(v.packageKey));
  const keptFailedOsv = snapshot.failedOsvKeys?.filter((k) => keptKeys.has(k));
  const keptAssumedKeys = snapshot.assumedPublicKeys?.filter((k) => keptKeys.has(k));
  const keptEntries = snapshot.lockfileEntries?.filter((e) => keptKeys.has(e.key));
  const coverage = snapshot.localOnly ? void 0 : computeRuntimeCoverage(
    keptDeps,
    snapshot.excludedNamespaces,
    {
      assumePublicUnresolved: snapshot.assumePublicUnresolved === true,
      assumedPublicKeys: keptAssumedKeys,
      includeAssumedPublicMetadata: snapshot.assumedPublicMetadata
    },
    {
      vulnerabilityQueryStatus: snapshot.vulnerabilityQueryStatus,
      failedOsvKeys: keptFailedOsv,
      metadataByKey: keptMetadata,
      localOnly: snapshot.localOnly
    }
  );
  const stats = computeScanStats(
    keptDeps,
    keptMetadata,
    keptVulns,
    snapshot.withdrawnAdvisoriesFiltered
  );
  return {
    excludedDevCount,
    snapshot: {
      ...snapshot,
      dependencies: keptDeps,
      ...keptEntries ? { lockfileEntries: keptEntries } : {},
      metadataByKey: keptMetadata,
      vulnerabilities: keptVulns,
      ...keptAssumedKeys?.length ? { assumedPublicKeys: keptAssumedKeys } : { assumedPublicKeys: void 0 },
      ...keptFailedOsv?.length ? { failedOsvKeys: keptFailedOsv } : { failedOsvKeys: void 0 },
      coverage,
      stats
    }
  };
}
function notCheckedLine(snapshot) {
  const coverage = snapshot.coverage;
  if (!coverage || coverage.notChecked === 0) return void 0;
  if (snapshot.allowUncheckedSources) {
    return `${NOT_CHECKED_PREFIX} ${describeNotChecked(coverage)}; accepted with --allow-unchecked-sources`;
  }
  return notCheckedMessage(coverage, snapshot, REPORT_GUIDANCE);
}

// packages/core/src/exporter.ts
var REPORT_DISCLAIMER = "Results reflect OSV advisories and npm registry metadata observed at scan time. Advisory severity reflects the published vulnerability record and does not confirm exploitability in your project. An absence of findings does not prove software is safe. Informational metadata changes are not proof of compromise or malicious behavior.";
function exportSnapshotToJson(snapshot, diff, exportedAt = (/* @__PURE__ */ new Date()).toISOString(), options = {}) {
  const scoped = options.prodOnly ? applyProdOnlyScope(snapshot) : { snapshot, excludedDevCount: 0 };
  const effective = scoped.snapshot;
  const payload = {
    tool: BRAND.name,
    toolVersion: BRAND.version,
    exportedAt,
    disclaimer: REPORT_DISCLAIMER,
    scan: {
      id: effective.id,
      projectName: effective.projectName,
      projectVersion: effective.projectVersion,
      fileName: effective.fileName,
      sourceLabel: effective.sourceLabel,
      localOnly: effective.localOnly,
      ...options.prodOnly ? { scopeFilter: "prod-only", excludedDevDependencies: scoped.excludedDevCount } : {},
      excludedNamespaces: effective.excludedNamespaces,
      ...effective.lockfileFormat ? { lockfileFormat: effective.lockfileFormat } : {},
      lockfileVersion: effective.lockfileVersion,
      createdAt: effective.createdAt,
      completedAt: effective.completedAt,
      status: effective.status,
      vulnerabilityQueryStatus: effective.vulnerabilityQueryStatus,
      withdrawnAdvisoriesFiltered: effective.withdrawnAdvisoriesFiltered,
      lockfileIssues: effective.lockfileIssues ?? [],
      coverage: effective.coverage,
      coverageSummary: coverageLine(effective),
      assumePublicUnresolved: effective.assumePublicUnresolved,
      ...effective.assumedPublicKeys?.length ? { assumedPublicKeys: effective.assumedPublicKeys } : {},
      ...effective.assumedPublicMetadata !== void 0 ? { assumedPublicMetadata: effective.assumedPublicMetadata } : {},
      ...effective.failedOsvKeys?.length ? { failedOsvKeys: effective.failedOsvKeys } : {},
      incompleteReasons: effective.incompleteReasons,
      allowUncheckedSources: effective.allowUncheckedSources,
      warnings: effective.warnings,
      stats: effective.stats
    },
    vulnerabilities: effective.vulnerabilities,
    dependencies: effective.dependencies.map((dep) => ({
      name: dep.name,
      resolvedVersion: dep.resolvedVersion,
      direct: dep.direct,
      dev: dep.dev,
      sourceType: dep.sourceType,
      ...dep.unresolvedKind ? { unresolvedKind: dep.unresolvedKind } : {},
      check: dependencyCheckStatus(dep, effective),
      aliasNames: dep.aliasNames,
      paths: dep.paths,
      introducedBy: dep.introducedBy,
      metadata: effective.metadataByKey[dep.key] ?? null
    }))
  };
  if (diff) {
    payload.comparison = diff;
  }
  return JSON.stringify(payload, null, 2);
}
function mdText(value) {
  return sanitizeText(value).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/[\\`*_{}[\]()#+!|~]/g, (ch) => `\\${ch}`);
}
var PLAIN_IDENTIFIER_RE = /^[A-Za-z0-9@/._~+:=^ -]*$/;
function mdName(value) {
  const text = sanitizeText(value);
  return PLAIN_IDENTIFIER_RE.test(text) && text.length > 0 ? `\`${text}\`` : mdText(text);
}
function formatIntroPath(dep) {
  if (!dep) return "Unknown";
  const chain = dep.introducedBy?.[0];
  if (chain && chain.length > 1) return chain.join(" -> ");
  if (dep.direct) return "Direct";
  return chain && chain.length > 0 ? chain.join(" -> ") : "Transitive";
}
function exportSnapshotToMarkdown(snapshot, diff, exportedAt = (/* @__PURE__ */ new Date()).toISOString(), options = {}) {
  const scoped = options.prodOnly ? applyProdOnlyScope(snapshot) : { snapshot, excludedDevCount: 0 };
  const effective = scoped.snapshot;
  const lines = [];
  const { stats } = effective;
  const depByKey = new Map(effective.dependencies.map((d) => [d.key, d]));
  lines.push(`# ${BRAND.name} Dependency Report: ${mdText(effective.projectName)}`);
  lines.push("");
  lines.push(`- File: ${mdName(effective.fileName)} (lockfileVersion ${effective.lockfileVersion})`);
  if (effective.sourceLabel) {
    lines.push(`- Origin: ${mdText(effective.sourceLabel)}`);
  }
  if (options.prodOnly) {
    lines.push(
      `- Scope: production and optional (--prod-only; excludes ${scoped.excludedDevCount} dev ${scoped.excludedDevCount === 1 ? "package" : "packages"})`
    );
  }
  if (effective.localOnly) {
    lines.push("- Mode: Local-only inventory (no external API queries performed)");
  }
  lines.push(`- Scanned: ${effective.createdAt}`);
  lines.push(`- Exported: ${exportedAt}`);
  lines.push(
    `- Status: ${describeStatus(effective)}`
  );
  lines.push(`- ${coverageLine(effective)}`);
  if (effective.coverage?.dimensions) {
    const d = effective.coverage.dimensions;
    lines.push(
      `- Coverage breakdown: Static analysis ${d.staticAnalysis.covered}/${d.staticAnalysis.total}, Advisory lookup ${d.advisoryLookup.covered}/${d.advisoryLookup.total} (${d.advisoryLookup.verifiedPublic + d.advisoryLookup.bundledPublic} verified public, ${d.advisoryLookup.assumedPublic} assumed public, ${d.advisoryLookup.failed} failed, ${d.advisoryLookup.unchecked} unchecked), Registry metadata ${d.registryMetadata.ok}/${d.registryMetadata.total} (${d.registryMetadata.unavailable} unavailable, ${d.registryMetadata.skipped} skipped), Source verification ${d.sourceVerification.covered}/${d.sourceVerification.total}`
    );
  }
  const notChecked = notCheckedLine(effective);
  if (notChecked) lines.push(`- ${notChecked}`);
  if (effective.coverage?.assumedPublic) lines.push(`- ${ASSUMED_PUBLIC_NOTE}`);
  lines.push(`- OSV query status: ${effective.vulnerabilityQueryStatus}`);
  lines.push("");
  lines.push(`> ${REPORT_DISCLAIMER}`);
  lines.push("");
  const lockfileIssues = effective.lockfileIssues ?? [];
  if (lockfileIssues.length > 0) {
    lines.push("## Lockfile Source Findings");
    lines.push("");
    lines.push(
      "These signals warrant review. Verify the package identity and digest against trusted registry metadata before merging."
    );
    lines.push("");
    lines.push("| Finding | Lockfile path | Lockfile says | Resolved / registry |");
    lines.push("| --- | --- | --- | --- |");
    for (const issue of lockfileIssues) {
      lines.push(
        `| ${issue.kind} | ${mdName(issue.path)} | ${mdName(issue.claimed)} | ${mdName(issue.actual)} |`
      );
    }
    lines.push("");
  }
  lines.push("## Summary");
  lines.push("");
  lines.push(
    options.prodOnly ? `- Dependencies: ${stats.totalDependencies} in scope (${stats.directDependencies} direct, ${stats.transitiveDependencies} transitive; ${stats.productionDependencies} production, ${stats.optionalDependencies ?? 0} optional; ${scoped.excludedDevCount} development excluded)` : `- Dependencies: ${stats.totalDependencies} (${stats.directDependencies} direct, ${stats.transitiveDependencies} transitive; ${stats.productionDependencies} production, ${stats.optionalDependencies ?? 0} optional, ${stats.devDependencies} development)`
  );
  if (stats.localPackages) {
    lines.push(`- Workspace or local packages (not counted above): ${stats.localPackages}`);
  }
  lines.push(
    `- Known vulnerabilities: ${advisoryCountText(stats)}`
  );
  lines.push(`- Deprecated packages: ${stats.deprecatedCount}`);
  lines.push(`- Packages with install scripts: ${stats.installScriptCount}`);
  lines.push(
    `- Registry metadata checked: ${stats.metadataChecked} (Unavailable: ${stats.metadataUnavailable}, Skipped: ${stats.metadataSkipped})`
  );
  lines.push("");
  const mdWarnings = effective.warnings.filter(
    (w) => !w.startsWith(NOT_CHECKED_PREFIX) && w !== ASSUMED_PUBLIC_NOTE
  );
  if (mdWarnings.length > 0) {
    lines.push("## Warnings");
    lines.push("");
    for (const w of mdWarnings) {
      lines.push(`- ${mdText(w)}`);
    }
    lines.push("");
  }
  lines.push("## Known Vulnerabilities");
  lines.push("");
  if (effective.vulnerabilityQueryStatus === "skipped") {
    lines.push("Vulnerability queries were skipped (local-only inventory mode).");
  } else if (effective.vulnerabilityQueryStatus === "unavailable") {
    lines.push("Vulnerability data was unavailable due to an upstream OSV API failure.");
  } else if (effective.vulnerabilities.length === 0) {
    lines.push(
      options.prodOnly ? "No known vulnerabilities found for checked production and optional packages." : "No known vulnerabilities found for checked public registry packages."
    );
  } else {
    lines.push(
      "| Severity | Scope | Advisory | Package | Version | Path | Fixed In | Summary |"
    );
    lines.push("| --- | --- | --- | --- | --- | --- | --- | --- |");
    for (const v of effective.vulnerabilities) {
      const dep = depByKey.get(v.packageKey);
      const scope = dep ? { production: "Prod", optional: "Optional", development: "Dev" }[dependencyScope(dep)] : "Unknown";
      const fixed = v.fixedVersions.length > 0 ? v.fixedVersions.join(", ") : "None listed";
      lines.push(
        `| ${v.severity.toUpperCase()} | ${scope} | ${mdText(v.id)} | ${mdName(v.packageName)} | ${mdName(v.packageVersion)} | ${mdText(formatIntroPath(dep))} | ${mdText(fixed)} | ${mdText(v.summary)} |`
      );
    }
  }
  lines.push("");
  const deprecatedDeps = effective.dependencies.filter(
    (d) => effective.metadataByKey[d.key]?.deprecated
  );
  if (deprecatedDeps.length > 0) {
    lines.push("## Deprecated Packages");
    lines.push("");
    for (const d of deprecatedDeps) {
      const msg = effective.metadataByKey[d.key]?.deprecated ?? "";
      lines.push(`- ${mdName(`${d.name}@${d.resolvedVersion}`)} (${dependencyScope(d)}): ${mdText(msg)}`);
    }
    lines.push("");
  }
  const scriptDeps = effective.dependencies.filter((d) => {
    const meta = effective.metadataByKey[d.key];
    return meta && Object.keys(effectiveInstallScripts(meta.installScripts, d)).length > 0;
  });
  if (scriptDeps.length > 0) {
    lines.push("## Declared Installation Lifecycle Scripts");
    lines.push("");
    lines.push("Declared install scripts are informational and are not proof of malicious behavior.");
    lines.push("");
    for (const d of scriptDeps) {
      const scripts = effectiveInstallScripts(effective.metadataByKey[d.key]?.installScripts, d);
      const entries = Object.entries(scripts).map(([k, val]) => `${k}: ${mdText(val)}`).join(", ");
      lines.push(`- ${mdName(`${d.name}@${d.resolvedVersion}`)} (${dependencyScope(d)}): ${entries}`);
    }
    lines.push("");
  }
  if (diff) {
    lines.push("## Comparison Against Previous Scan");
    lines.push("");
    lines.push(`- Previous scan: ${diff.previousScanCreatedAt}`);
    lines.push(`- Current scan: ${diff.currentScanCreatedAt}`);
    lines.push(
      `- Added: ${diff.summary.addedDependencies}, Removed: ${diff.summary.removedDependencies}, Version changes: ${diff.summary.versionChanges}, New advisories: ${diff.summary.newAdvisories}, Resolved advisories: ${diff.summary.resolvedAdvisories}, Advisories no longer checked: ${diff.summary.advisoriesNoLongerChecked ?? 0}, Metadata changes: ${diff.summary.metadataChanges}, Source or integrity changes: ${diff.summary.sourceChanges ?? 0}`
    );
    lines.push("");
    const allChanges = [
      ...diff.advisoryChanges,
      ...diff.advisoriesNoLongerChecked ?? [],
      ...diff.dependencyChanges,
      ...diff.metadataChanges
    ];
    const unverified = diff.unverifiedIntegrityUpgrades ?? [];
    const uncompared = diff.unverifiableSourceComparisons ?? [];
    if (allChanges.length === 0 && unverified.length === 0 && uncompared.length === 0) {
      lines.push("No differences detected between the two scans.");
    } else if (allChanges.length > 0) {
      lines.push("| Type | Package | Version | Previous | Current | Source | Explanation |");
      lines.push("| --- | --- | --- | --- | --- | --- | --- |");
      for (const c of allChanges) {
        lines.push(
          `| ${c.kind} | ${mdName(c.packageName)} | ${mdName(c.relevantVersion)} | ${mdText(c.previousValue)} | ${mdText(c.currentValue)} | ${mdText(c.source)} | ${mdText(c.explanation)} |`
        );
      }
    }
    lines.push("");
    if (unverified.length > 0) {
      lines.push("### Unverified integrity hashes");
      lines.push("");
      lines.push(
        "These packages keep their version, but their integrity now includes a stronger hash algorithm that could not be checked against the npm registry. npm verifies the tarball against the strongest algorithm only, so the new hash alone decides which content is accepted."
      );
      lines.push("");
      for (const u of unverified) {
        lines.push(
          `- ${mdName(`${u.packageName}@${u.version}`)}: new ${mdText(u.algorithm)} hash not verified (${mdText(u.reason)})`
        );
      }
      lines.push("");
    }
    if (uncompared.length > 0) {
      lines.push("### Sources that could not be compared");
      lines.push("");
      lines.push(
        "The resolved values of these packages are shown only as [redacted] because they may hold a credential. A value read from a snapshot file keeps nothing that could be compared, so a change cannot be ruled out."
      );
      lines.push("");
      for (const name of uncompared) lines.push(`- ${mdName(name)}`);
      lines.push("");
    }
  }
  return lines.join("\n");
}
function advisoryCountText(stats) {
  const unique = stats.uniqueAdvisories ?? stats.totalVulnerabilities;
  const counts2 = stats.uniqueAdvisorySeverityCounts ?? stats.severityCounts;
  const matches = unique !== stats.totalVulnerabilities ? `, matched ${stats.totalVulnerabilities} times across package versions` : "";
  return `${unique} ${unique === 1 ? "advisory" : "advisories"}${matches} (critical: ${counts2.critical}, high: ${counts2.high}, medium: ${counts2.medium}, low: ${counts2.low})`;
}
function sarifLevel(severity) {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}
function exportSnapshotToSarif(snapshot, options = {}) {
  const effective = options.prodOnly ? applyProdOnlyScope(snapshot).snapshot : snapshot;
  const depByKey = new Map(effective.dependencies.map((d) => [d.key, d]));
  const rulesById = /* @__PURE__ */ new Map();
  const results = [];
  for (const vuln of effective.vulnerabilities) {
    if (!rulesById.has(vuln.id)) {
      rulesById.set(vuln.id, {
        id: vuln.id,
        name: vuln.id,
        shortDescription: { text: vuln.summary },
        fullDescription: { text: vuln.details },
        helpUri: vuln.references[0]?.url ?? `https://osv.dev/vulnerability/${encodeURIComponent(vuln.id)}`,
        properties: {
          tags: ["security", "dependency", "osv"],
          "security-severity": vuln.cvssScore !== void 0 ? vuln.cvssScore.toFixed(1) : void 0
        }
      });
    }
    const dep = depByKey.get(vuln.packageKey);
    const pathNote = formatIntroPath(dep);
    const scopeNote = dep ? dependencyScope(dep) : "unknown";
    const fixedNote = vuln.fixedVersions.length > 0 ? ` Fixed in: ${vuln.fixedVersions.join(", ")}.` : " No fixed version listed in OSV.";
    results.push({
      ruleId: vuln.id,
      level: sarifLevel(vuln.severity),
      message: {
        text: `${vuln.packageName}@${vuln.packageVersion} (${scopeNote}, path: ${pathNote}): ${vuln.summary}.${fixedNote} Advisory severity (${vuln.severity.toUpperCase()}) does not confirm exploitability in this project.`
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: effective.fileName
            }
          }
        }
      ],
      properties: {
        packageName: vuln.packageName,
        packageVersion: vuln.packageVersion,
        dependencyScope: scopeNote,
        dependencyPath: pathNote,
        aliases: vuln.aliases,
        observedAt: vuln.observedAt
      }
    });
  }
  for (const issue of effective.lockfileIssues ?? []) {
    const ruleId = `orvian/${issue.kind}`;
    if (!rulesById.has(ruleId)) {
      rulesById.set(ruleId, {
        id: ruleId,
        name: issue.kind,
        shortDescription: { text: "Review package identity and integrity against trusted registry metadata" },
        properties: { tags: ["security", "dependency", "lockfile"] }
      });
    }
    results.push({
      ruleId,
      level: "error",
      message: { text: issue.message },
      locations: [{ physicalLocation: { artifactLocation: { uri: effective.fileName } } }],
      properties: { packageKey: issue.packageKey, lockfilePath: issue.path, claimed: issue.claimed, actual: issue.actual }
    });
  }
  const sarif2 = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: BRAND.name,
            version: BRAND.version,
            rules: Array.from(rulesById.values())
          }
        },
        results,
        // Which packages were looked up: an empty result list is only as complete as this.
        invocations: [
          {
            executionSuccessful: true,
            toolExecutionNotifications: [
              { level: "note", message: { text: coverageLine(effective) } },
              ...notCheckedLine(effective) ? [{ level: "warning", message: { text: notCheckedLine(effective) } }] : [],
              ...effective.coverage?.assumedPublic ? [{ level: "warning", message: { text: ASSUMED_PUBLIC_NOTE } }] : []
            ]
          }
        ],
        properties: {
          coverage: effective.coverage ?? null,
          assumePublicUnresolved: effective.assumePublicUnresolved === true,
          ...options.prodOnly ? { prodOnly: true } : {}
        }
      }
    ]
  };
  return JSON.stringify(sarif2, (_key, value) => typeof value === "string" ? sanitizeText(value) : value, 2);
}
function exportMultiLockfileToJson(items, exportedAt = (/* @__PURE__ */ new Date()).toISOString(), options = {}) {
  const lockfiles = items.map((item) => ({
    path: item.path,
    ...JSON.parse(exportSnapshotToJson(item.snapshot, item.diff, exportedAt, options))
  }));
  const payload = {
    kind: "orvian-multi-scan",
    tool: BRAND.name,
    toolVersion: BRAND.version,
    exportedAt,
    disclaimer: REPORT_DISCLAIMER,
    ...options.prodOnly ? { scopeFilter: "prod-only" } : {},
    summary: {
      lockfileCount: items.length,
      totalDependencies: lockfiles.reduce((sum, l) => sum + l.scan.stats.totalDependencies, 0),
      totalVulnerabilities: lockfiles.reduce((sum, l) => sum + l.scan.stats.totalVulnerabilities, 0),
      newAdvisories: items.reduce((sum, i) => sum + (i.diff?.summary.newAdvisories ?? 0), 0),
      sourceChanges: items.reduce((sum, i) => sum + (i.diff?.summary.sourceChanges ?? 0), 0),
      lockfileIssues: items.reduce((sum, i) => sum + (i.snapshot.lockfileIssues?.length ?? 0), 0),
      status: items.some((i) => i.snapshot.status === "partial") ? "partial" : "complete"
    },
    lockfiles
  };
  return JSON.stringify(payload, null, 2);
}
function exportMultiLockfileToMarkdown(items, options = {}) {
  const scopedItems = options.prodOnly ? items.map((i) => ({ ...i, snapshot: applyProdOnlyScope(i.snapshot).snapshot })) : items;
  const lines = [];
  const totalDeps = scopedItems.reduce((sum, i) => sum + i.snapshot.stats.totalDependencies, 0);
  const totalVulns = scopedItems.reduce((sum, i) => sum + i.snapshot.stats.totalVulnerabilities, 0);
  const totalNew = scopedItems.reduce((sum, i) => sum + (i.diff?.summary.newAdvisories ?? 0), 0);
  const totalSourceChanges = scopedItems.reduce((sum, i) => sum + (i.diff?.summary.sourceChanges ?? 0), 0);
  const hasDiff = scopedItems.some((i) => Boolean(i.diff));
  lines.push(`# ${BRAND.name} Dependency Report (${scopedItems.length} lockfiles)`);
  lines.push("");
  lines.push(
    `- Lockfiles reviewed: **${scopedItems.length}** | Total dependencies: **${totalDeps}**${options.prodOnly ? " (production and optional, `--prod-only`)" : ""} | Total OSV advisories: **${totalVulns}**${hasDiff ? ` | New advisories: **${totalNew}** | Source/integrity changes: **${totalSourceChanges}**` : ""}`
  );
  lines.push("");
  lines.push(
    hasDiff ? "| Lockfile | Format | Dependencies | Advisories | New Advisories | Source/Integrity Changes | Status |" : "| Lockfile | Format | Dependencies | Advisories | Lockfile Findings | Status |"
  );
  lines.push(
    hasDiff ? "| --- | --- | ---: | ---: | ---: | ---: | --- |" : "| --- | --- | ---: | ---: | ---: | --- |"
  );
  for (const item of scopedItems) {
    const safePath = sanitizeText(item.path).replace(/\|/g, "\\|");
    const format = item.snapshot.lockfileFormat ?? "npm";
    const deps = item.snapshot.stats.totalDependencies;
    const vulns = item.snapshot.stats.totalVulnerabilities;
    const status = describeStatus(item.snapshot);
    if (hasDiff) {
      const newAdv = item.diff?.summary.newAdvisories ?? 0;
      const srcChg = item.diff?.summary.sourceChanges ?? 0;
      lines.push(`| \`${safePath}\` | ${format} | ${deps} | ${vulns} | ${newAdv} | ${srcChg} | ${status} |`);
    } else {
      const issues = item.snapshot.lockfileIssues?.length ?? 0;
      lines.push(`| \`${safePath}\` | ${format} | ${deps} | ${vulns} | ${issues} | ${status} |`);
    }
  }
  for (const item of items) {
    const safePath = sanitizeText(item.path);
    lines.push("");
    lines.push("---");
    lines.push("");
    lines.push(`## \`${safePath}\``);
    lines.push("");
    const body = exportSnapshotToMarkdown(item.snapshot, item.diff, void 0, options).split("\n").map((line) => line.startsWith("#") ? `##${line}` : line).join("\n");
    lines.push(body);
  }
  return lines.join("\n");
}
function exportMultiLockfileToSarif(items, options = {}) {
  const runs = items.map((item) => {
    const single = JSON.parse(exportSnapshotToSarif(item.snapshot, options));
    const run = single.runs[0];
    return {
      ...run,
      automationDetails: { id: sanitizeText(item.path) },
      properties: {
        ...run.properties,
        lockfilePath: sanitizeText(item.path)
      }
    };
  });
  const sarif2 = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs
  };
  return JSON.stringify(sarif2, (_key, value) => typeof value === "string" ? sanitizeText(value) : value, 2);
}

// packages/core/src/cvss.ts
var AV = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
var AC = { L: 0.77, H: 0.44 };
var PR_UNCHANGED = { N: 0.85, L: 0.62, H: 0.27 };
var PR_CHANGED = { N: 0.85, L: 0.68, H: 0.5 };
var UI = { N: 0.85, R: 0.62 };
var CIA = { N: 0, L: 0.22, H: 0.56 };
function roundUp1Decimal(value) {
  const intInput = Math.round(value * 1e5);
  if (intInput % 1e4 === 0) {
    return intInput / 1e5;
  }
  return (Math.floor(intInput / 1e4) + 1) / 10;
}
function computeCvssV3BaseScore(vector) {
  if (!vector || !vector.startsWith("CVSS:3.1/") && !vector.startsWith("CVSS:3.0/")) {
    return void 0;
  }
  const metrics = {};
  for (const part of vector.split("/").slice(1)) {
    const [k, v] = part.split(":");
    if (k && v) {
      metrics[k] = v;
    }
  }
  const av = AV[metrics.AV ?? ""];
  const ac = AC[metrics.AC ?? ""];
  const scope = metrics.S;
  const prMap = scope === "C" ? PR_CHANGED : scope === "U" ? PR_UNCHANGED : void 0;
  const pr = prMap?.[metrics.PR ?? ""];
  const ui = UI[metrics.UI ?? ""];
  const c = CIA[metrics.C ?? ""];
  const i = CIA[metrics.I ?? ""];
  const a = CIA[metrics.A ?? ""];
  if (av === void 0 || ac === void 0 || pr === void 0 || ui === void 0 || c === void 0 || i === void 0 || a === void 0 || scope !== "U" && scope !== "C") {
    return void 0;
  }
  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = scope === "U" ? 6.42 * iss : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  if (impact <= 0) {
    return 0;
  }
  const exploitability = 8.22 * av * ac * pr * ui;
  const rawScore = scope === "U" ? Math.min(impact + exploitability, 10) : Math.min(1.08 * (impact + exploitability), 10);
  return roundUp1Decimal(rawScore);
}
function severityFromCvssScore(score) {
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  if (score > 0) return "low";
  return "unknown";
}
function normalizeSeverityLabel(raw) {
  if (typeof raw !== "string") return void 0;
  const lower = raw.trim().toLowerCase();
  if (lower === "critical") return "critical";
  if (lower === "high") return "high";
  if (lower === "moderate" || lower === "medium") return "medium";
  if (lower === "low") return "low";
  return void 0;
}
var SEVERITY_RANK = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  unknown: 0
};

// packages/core/src/formatters.ts
function isValidFailThreshold(val) {
  return val === "critical" || val === "high" || val === "medium" || val === "low" || val === "none";
}
function severityMeetsThreshold(severity, threshold) {
  if (threshold === "none") return false;
  return SEVERITY_RANK[severity] >= SEVERITY_RANK[threshold];
}
function countThresholdBreaches(snapshot, threshold, prodOnly) {
  if (threshold === "none") return 0;
  const depByKey = new Map(snapshot.dependencies.map((d) => [d.key, d]));
  let count = 0;
  for (const vuln of snapshot.vulnerabilities) {
    if (!severityMeetsThreshold(vuln.severity, threshold)) continue;
    if (prodOnly) {
      const dep = depByKey.get(vuln.packageKey);
      if (dep?.dev) continue;
    }
    count++;
  }
  return count;
}
function countNewAdvisoryThresholdBreaches(diff, current, threshold, prodOnly) {
  if (threshold === "none") return 0;
  const depByKey = new Map(current.dependencies.map((d) => [d.key, d]));
  const newIds = new Set(
    diff.advisoryChanges.filter((c) => c.kind === "advisory_added").map((c) => `${c.packageName}::${c.currentValue.split(" ")[0]}`)
  );
  let count = 0;
  for (const vuln of current.vulnerabilities) {
    if (!newIds.has(`${vuln.packageName}::${vuln.id}`)) continue;
    if (!severityMeetsThreshold(vuln.severity, threshold)) continue;
    if (prodOnly) {
      const dep = depByKey.get(vuln.packageKey);
      if (dep?.dev) continue;
    }
    count++;
  }
  return count;
}

// packages/core/src/storage.ts
var DB_VERSION = 1;
var SCANS_STORE = "scans";
var CACHE_STORE = "cache";
var MIGRATION_FLAG_KEY = "orvian-migrated-from-axiom";
var MemoryFallbackStore = class {
  scans = /* @__PURE__ */ new Map();
  cache = /* @__PURE__ */ new Map();
};
var memoryFallback = new MemoryFallbackStore();
function hasIndexedDb() {
  return typeof indexedDB !== "undefined";
}
function openDatabase(dbName) {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(dbName, DB_VERSION);
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(SCANS_STORE)) {
        const scansStore = db.createObjectStore(SCANS_STORE, { keyPath: "id" });
        scansStore.createIndex("createdAt", "createdAt", { unique: false });
        scansStore.createIndex("projectName", "projectName", { unique: false });
      }
      if (!db.objectStoreNames.contains(CACHE_STORE)) {
        const cacheStore = db.createObjectStore(CACHE_STORE, { keyPath: "key" });
        cacheStore.createIndex("expiresAt", "expiresAt", { unique: false });
      }
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error ?? new Error("Failed to open IndexedDB"));
  });
}
function runTx(db, storeName, mode, action) {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, mode);
    const store = tx.objectStore(storeName);
    const req = action(store);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error("IndexedDB transaction failed"));
  });
}
function restripEntry(entry) {
  const resolvedUrl = stripUrlCredentials(entry.resolvedUrl);
  return resolvedUrl === entry.resolvedUrl ? entry : { ...entry, resolvedUrl };
}
function restripIssue(issue) {
  if (issue.kind !== "unrecognized_registry_tarball") return issue;
  const actual = stripUrlCredentials(issue.actual) ?? "";
  return actual === issue.actual ? issue : { ...issue, actual };
}
function normalizeStoredSnapshot(raw) {
  const deps = (raw.dependencies ?? []).map((d) => ({
    ...d,
    resolvedUrl: stripUrlCredentials(d.resolvedUrl),
    introducedBy: Array.isArray(d.introducedBy) ? d.introducedBy : [],
    dependsOnKeys: Array.isArray(d.dependsOnKeys) ? d.dependsOnKeys : []
  }));
  const metadataByKey = raw.metadataByKey ?? {};
  const coverage = raw.localOnly ? void 0 : raw.coverage?.dimensions ? raw.coverage : computeRuntimeCoverage(
    deps,
    raw.excludedNamespaces,
    {
      assumePublicUnresolved: raw.assumePublicUnresolved === true,
      assumedPublicKeys: raw.assumedPublicKeys,
      includeAssumedPublicMetadata: raw.assumedPublicMetadata
    },
    {
      vulnerabilityQueryStatus: raw.vulnerabilityQueryStatus,
      failedOsvKeys: raw.failedOsvKeys,
      metadataByKey,
      localOnly: raw.localOnly
    }
  );
  return {
    ...raw,
    dependencies: deps,
    ...Array.isArray(raw.lockfileEntries) ? { lockfileEntries: raw.lockfileEntries.map(restripEntry) } : {},
    dependencyEdges: Array.isArray(raw.dependencyEdges) ? raw.dependencyEdges : [],
    lockfileIssues: Array.isArray(raw.lockfileIssues) ? raw.lockfileIssues.map(restripIssue) : [],
    ...coverage ? { coverage } : {},
    stats: computeScanStats(
      deps,
      metadataByKey,
      raw.vulnerabilities ?? [],
      raw.withdrawnAdvisoriesFiltered ?? 0
    )
  };
}
async function migrateLegacyAxiomScans(targetDb) {
  try {
    if (typeof window !== "undefined" && window.localStorage?.getItem(MIGRATION_FLAG_KEY) === "1") {
      return;
    }
    if (typeof indexedDB.databases === "function") {
      const dbs = await indexedDB.databases();
      const hasLegacy = dbs.some((d) => d.name === BRAND.legacyStorageDbName);
      if (!hasLegacy) {
        if (typeof window !== "undefined") {
          window.localStorage?.setItem(MIGRATION_FLAG_KEY, "1");
        }
        return;
      }
    }
    const legacyDb = await openDatabase(BRAND.legacyStorageDbName);
    try {
      if (legacyDb.objectStoreNames.contains(SCANS_STORE)) {
        const legacyScans = await runTx(
          legacyDb,
          SCANS_STORE,
          "readonly",
          (store) => store.getAll()
        );
        for (const scan of legacyScans) {
          const normalized = normalizeStoredSnapshot(scan);
          await runTx(targetDb, SCANS_STORE, "readwrite", (store) => store.put(normalized));
        }
      }
    } finally {
      legacyDb.close();
    }
    if (typeof window !== "undefined") {
      window.localStorage?.setItem(MIGRATION_FLAG_KEY, "1");
    }
  } catch {
  }
}
var dbPromise = null;
async function getDb() {
  if (!hasIndexedDb()) return null;
  if (!dbPromise) {
    dbPromise = openDatabase(BRAND.storageDbName).then(async (db) => {
      await migrateLegacyAxiomScans(db);
      return db;
    }).catch(() => {
      dbPromise = null;
      return Promise.reject(new Error("IndexedDB unavailable"));
    });
  }
  try {
    return await dbPromise;
  } catch {
    return null;
  }
}
async function readPersistentCache(key) {
  const db = await getDb();
  if (!db) {
    return memoryFallback.cache.get(key);
  }
  try {
    return await runTx(db, CACHE_STORE, "readonly", (store) => store.get(key));
  } catch {
    return void 0;
  }
}
async function writePersistentCache(entry) {
  const db = await getDb();
  if (!db) {
    memoryFallback.cache.set(entry.key, entry);
    return;
  }
  try {
    await runTx(db, CACHE_STORE, "readwrite", (store) => store.put(entry));
  } catch {
  }
}

// packages/core/src/cache.ts
var defaultPersistence = {
  read: readPersistentCache,
  write: writePersistentCache
};
var RequestCache = class {
  memory = /* @__PURE__ */ new Map();
  inflight = /* @__PURE__ */ new Map();
  persistence;
  maxMemoryEntries;
  constructor(options) {
    this.persistence = options?.persistence === void 0 ? defaultPersistence : options.persistence;
    this.maxMemoryEntries = options?.maxMemoryEntries ?? 4e3;
  }
  async get(key) {
    const now = Date.now();
    const mem = this.memory.get(key);
    if (mem) {
      if (mem.expiresAt > now) {
        return mem.value;
      }
      this.memory.delete(key);
    }
    if (this.persistence) {
      const persisted = await this.persistence.read(key);
      if (persisted && persisted.expiresAt > now) {
        this.setMemory(key, persisted.value, persisted.expiresAt);
        return persisted.value;
      }
    }
    return void 0;
  }
  async set(key, value, ttlMs) {
    const expiresAt = Date.now() + ttlMs;
    this.setMemory(key, value, expiresAt);
    if (this.persistence) {
      await this.persistence.write({ key, value, expiresAt });
    }
  }
  setMemory(key, value, expiresAt) {
    if (this.memory.size >= this.maxMemoryEntries) {
      const oldestKey = this.memory.keys().next().value;
      if (oldestKey !== void 0) {
        this.memory.delete(oldestKey);
      }
    }
    this.memory.set(key, { value, expiresAt });
  }
  /**
   * Deduplicates concurrent requests for the same cache key and caches successful results.
   */
  async getOrFetch(key, ttlMs, fetcher, shouldCache = () => true) {
    const cached = await this.get(key);
    if (cached !== void 0) {
      return cached;
    }
    const existingPromise = this.inflight.get(key);
    if (existingPromise) {
      return await existingPromise;
    }
    const promise = (async () => {
      try {
        const result = await fetcher();
        if (shouldCache(result)) {
          await this.set(key, result, ttlMs);
        }
        return result;
      } finally {
        this.inflight.delete(key);
      }
    })();
    this.inflight.set(key, promise);
    return await promise;
  }
  clearMemory() {
    this.memory.clear();
  }
};
var sharedRequestCache = new RequestCache();

// packages/core/src/lockfileEntries.ts
var rawResolvedByEntry = /* @__PURE__ */ new WeakMap();
function rememberRawResolved(entry, raw) {
  rawResolvedByEntry.set(entry, raw);
}
function rawResolvedOf(entry) {
  return rawResolvedByEntry.get(entry);
}
function recordResolved(entry, raw, redactedWhole) {
  if (typeof raw !== "string") return;
  const trimmed = raw.trim();
  if (trimmed.includes("@")) rememberRawResolved(entry, trimmed);
  if (redactedWhole) {
    rememberRawResolved(entry, trimmed);
    return;
  }
  if (/^https?:\/\//i.test(trimmed) && /[?#]/.test(trimmed)) {
    entry.resolvedHasQuery = true;
    rememberRawResolved(entry, trimmed);
  }
}
function snapshotEntries(snapshot) {
  if (snapshot.lockfileEntries) return snapshot.lockfileEntries;
  return entriesFromRecords(snapshot.dependencies);
}
function entriesFromRecords(dependencies) {
  const entries = [];
  for (const dep of dependencies) {
    for (const path4 of dep.paths) {
      entries.push({
        path: path4,
        key: dep.key,
        name: dep.name,
        version: dep.resolvedVersion,
        sourceType: dep.sourceType,
        resolvedUrl: dep.resolvedUrl,
        integrity: dep.integrity
      });
    }
  }
  return entries.sort((a, b) => a.path.localeCompare(b.path));
}
function groupEntriesByName(entries) {
  const map = /* @__PURE__ */ new Map();
  for (const entry of entries) {
    const list = map.get(entry.name);
    if (list) list.push(entry);
    else map.set(entry.name, [entry]);
  }
  return map;
}

// packages/core/src/diffEngine.ts
function groupByPackageName(deps) {
  const map = /* @__PURE__ */ new Map();
  for (const dep of deps) {
    let list = map.get(dep.name);
    if (!list) {
      list = [];
      map.set(dep.name, list);
    }
    list.push(dep);
  }
  for (const list of map.values()) {
    list.sort((a, b) => a.resolvedVersion.localeCompare(b.resolvedVersion));
  }
  return map;
}
function formatVersions(deps) {
  const unique = Array.from(new Set(deps.map((d) => d.resolvedVersion))).sort();
  return unique.join(", ");
}
function selectRepresentativeMetadata(deps, metadataByKey) {
  if (deps.length === 0) return void 0;
  const preferred = deps.find((d) => d.sourceType === "registry" && d.direct) ?? deps.find((d) => d.sourceType === "registry") ?? deps.find((d) => d.direct) ?? deps[deps.length - 1];
  return { dep: preferred, meta: metadataByKey[preferred.key] };
}
var INTEGRITY_REMOVED_LABEL = "(removed)";
function formatScripts(scripts) {
  const entries = INSTALL_LIFECYCLE_SCRIPTS.filter((k) => Boolean(scripts[k])).map(
    (k) => `${k}: ${scripts[k]}`
  );
  return entries.length > 0 ? entries.join("; ") : "None";
}
var SCP_LIKE_RE = /^(?:[^@/\\\s]+@)?([A-Za-z0-9.-]+):(?![/\\])/;
function unparseableSource(value) {
  if (isRedactedResolvedValue(value)) return REDACTED_LABEL;
  if (value.startsWith("//")) {
    try {
      return `//${new URL(`https:${value}`).host}`;
    } catch {
    }
  }
  const scp = SCP_LIKE_RE.exec(value);
  if (scp) return `${scp[1].toLowerCase()} (scp-style git)`;
  return REDACTED_LABEL;
}
function dependencySource(dep) {
  if (dep.sourceType === "local") return "local";
  if (!dep.resolvedUrl) return "no resolved URL";
  try {
    const url = new URL(dep.resolvedUrl);
    if (url.protocol === "https:") return url.host;
    if (url.protocol === "http:") return `http://${url.host}`;
    return url.host ? `${url.protocol}//${url.host}` : url.protocol;
  } catch {
    return unparseableSource(dep.resolvedUrl);
  }
}
function unverifiedReason(dep, algorithm, current) {
  if (dep.sourceType !== "registry") return "not resolved from the public npm registry";
  if (current.localOnly) return "local-only scan: the npm registry was not asked";
  const meta = current.metadataByKey[dep.key];
  if (!meta || meta.status !== "ok") return "npm registry metadata was not available";
  if (!meta.registryIntegrity || !integrityHasAlgorithm(meta.registryIntegrity, algorithm)) {
    return `the npm registry publishes no ${algorithm} hash for this version`;
  }
  return void 0;
}
function previousCopy(prevEntries, curr) {
  const samePath = prevEntries.find((e) => e.path === curr.path && e.version === curr.version);
  if (samePath) return samePath;
  const sameVersion = prevEntries.filter((e) => e.version === curr.version && e.integrity);
  return sameVersion.find((e) => !integrityChange(e.integrity, curr.integrity) && !addedStrongerAlgorithm(e.integrity, curr.integrity)) ?? sameVersion[0];
}
function sourceTokens(deps) {
  let unknown = false;
  const tokens = /* @__PURE__ */ new Set();
  for (const dep of deps) {
    const label = dependencySource(dep);
    if (label !== REDACTED_LABEL) {
      tokens.add(`label\0${label}`);
    } else if (dep.resolvedUrl && isRedactedResolvedValue(dep.resolvedUrl)) {
      const raw = rawResolvedOf(dep);
      if (raw === void 0) unknown = true;
      else tokens.add(`raw\0${raw}`);
    } else {
      tokens.add(`stored\0${dep.resolvedUrl ?? ""}`);
    }
  }
  return { tokens: Array.from(tokens).sort().join(""), unknown };
}
var UNRESERVED_RE = /^[A-Za-z0-9\-._~]$/;
function normalizePercentEncoding(value) {
  return value.replace(/%([0-9A-Fa-f]{2})/g, (_m, hex) => {
    const ch = String.fromCharCode(parseInt(hex, 16));
    return UNRESERVED_RE.test(ch) ? ch : `%${hex.toUpperCase()}`;
  });
}
function comparableHttpUrl(dep) {
  if (dep.sourceType === "local" || !dep.resolvedUrl || isRedactedResolvedValue(dep.resolvedUrl)) return void 0;
  let parsed;
  try {
    parsed = new URL(dep.resolvedUrl);
  } catch {
    return void 0;
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return void 0;
  const url = `${parsed.protocol}//${parsed.host}${normalizePercentEncoding(parsed.pathname)}`;
  let raw;
  const rawValue = rawResolvedOf(dep);
  if (rawValue) {
    try {
      const r = new URL(rawValue);
      raw = `${normalizePercentEncoding(r.search)}${normalizePercentEncoding(r.hash)}`;
    } catch {
      raw = void 0;
    }
  }
  return { host: dependencySource(dep), url, raw, hasQuery: dep.resolvedHasQuery === true };
}
function sameResolvedUrl(a, b) {
  if (a.url !== b.url) return false;
  if (a.raw !== void 0 && b.raw !== void 0) return a.raw === b.raw;
  if (a.hasQuery !== b.hasQuery) return false;
  return true;
}
function sourceSet(deps) {
  return Array.from(new Set(deps.map(dependencySource))).sort().join(", ");
}
function arraysEqual(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}
function notLookedUpReason(name, current, currDeps) {
  if (current.vulnerabilityQueryStatus === "partial") {
    return "the OSV lookup in the current scan was incomplete";
  }
  if (current.vulnerabilityQueryStatus === "skipped") {
    return "the current scan made no OSV lookups (local-only mode)";
  }
  if (current.vulnerabilityQueryStatus !== "ok") {
    return "the OSV lookup in the current scan failed";
  }
  const options = {
    assumePublicUnresolved: current.assumePublicUnresolved === true,
    assumedPublicKeys: current.assumedPublicKeys
  };
  for (const dep of currDeps) {
    if (current.failedOsvKeys?.includes(dep.key)) {
      return `${dep.name}@${dep.resolvedVersion} could not be looked up (OSV lookup failed)`;
    }
    if (isOsvCheckable(dep, current.excludedNamespaces, options)) continue;
    const label = `${dep.name}@${dep.resolvedVersion}`;
    if (matchesExcludedNamespace(name, current.excludedNamespaces)) return `${label} is excluded by scope`;
    if (dep.sourceType === "local") return `${label} is now a workspace or local package`;
    const reason = uncheckedReason(dep, options);
    return `${label} is not checked (${reason ? UNCHECKED_REASON_LABELS[reason] : "not a valid npm name and version"})`;
  }
  return void 0;
}
function noLongerChecked(vuln, currVersions, reason, observedAt) {
  return {
    id: `adv-unchecked:${vuln.packageName}::${vuln.id}:${vuln.packageVersion}`,
    kind: "advisory_unchecked",
    classification: "advisory",
    packageName: vuln.packageName,
    relevantVersion: currVersions,
    previousValue: `${vuln.id} on ${vuln.packageVersion}`,
    currentValue: "No longer checked",
    observedAt,
    source: "OSV",
    explanation: `Advisory ${vuln.id} (${vuln.severity.toUpperCase()}) matched ${vuln.packageName}@${vuln.packageVersion} in the baseline, but the current scan could not look it up: ${reason}. It is not known to be fixed.`
  };
}
function compareSnapshots(previous, current) {
  const advisoryChanges = [];
  const advisoriesNoLongerChecked = [];
  const dependencyChanges = [];
  const metadataChanges = [];
  const prevByName = groupByPackageName(previous.dependencies);
  const currByName = groupByPackageName(current.dependencies);
  const prevEntriesByName = groupEntriesByName(snapshotEntries(previous));
  const currEntriesByName = groupEntriesByName(snapshotEntries(current));
  const allNames = Array.from(/* @__PURE__ */ new Set([...prevByName.keys(), ...currByName.keys()])).sort(
    (a, b) => a.localeCompare(b)
  );
  let addedDependencies = 0;
  let removedDependencies = 0;
  let versionChanges = 0;
  let sourceChanges = 0;
  let unavailableMetadataComparisons = 0;
  const unverifiedIntegrityUpgrades = [];
  const unverifiableSourceComparisons = [];
  const observedAt = current.completedAt ?? current.createdAt;
  for (const name of allNames) {
    const prevDeps = prevByName.get(name);
    const currDeps = currByName.get(name);
    if (!prevDeps && currDeps) {
      addedDependencies++;
      const versions = formatVersions(currDeps);
      const isDirect = currDeps.some((d) => d.direct);
      dependencyChanges.push({
        id: `dep-add:${name}:${versions}`,
        kind: "dependency_added",
        classification: "informational",
        packageName: name,
        relevantVersion: versions,
        previousValue: "Not present",
        currentValue: versions,
        observedAt,
        source: "lockfile",
        explanation: `Added ${isDirect ? "direct" : "transitive"} dependency ${name}@${versions}.`
      });
      continue;
    }
    if (prevDeps && !currDeps) {
      removedDependencies++;
      const versions = formatVersions(prevDeps);
      const isDirect = prevDeps.some((d) => d.direct);
      dependencyChanges.push({
        id: `dep-rem:${name}:${versions}`,
        kind: "dependency_removed",
        classification: "informational",
        packageName: name,
        relevantVersion: versions,
        previousValue: versions,
        currentValue: "Removed",
        observedAt,
        source: "lockfile",
        explanation: `Removed ${isDirect ? "direct" : "transitive"} dependency ${name}@${versions}.`
      });
      continue;
    }
    if (!prevDeps || !currDeps) continue;
    const prevVersions = formatVersions(prevDeps);
    const currVersions = formatVersions(currDeps);
    if (prevVersions !== currVersions) {
      versionChanges++;
      dependencyChanges.push({
        id: `dep-ver:${name}:${prevVersions}->${currVersions}`,
        kind: "version_changed",
        classification: "informational",
        packageName: name,
        relevantVersion: currVersions,
        previousValue: prevVersions,
        currentValue: currVersions,
        observedAt,
        source: "lockfile",
        explanation: `Resolved version changed from ${prevVersions} to ${currVersions}.`
      });
    }
    const prevEntries = prevEntriesByName.get(name) ?? [];
    const currEntries = currEntriesByName.get(name) ?? [];
    const prevSources = sourceSet(prevEntries);
    const currSources = sourceSet(currEntries);
    let sourceChanged = prevSources !== currSources;
    let redactedChange = false;
    if (!sourceChanged && prevSources.includes(REDACTED_LABEL)) {
      const prevTokens = sourceTokens(prevEntries);
      const currTokens = sourceTokens(currEntries);
      if (prevTokens.unknown || currTokens.unknown) {
        unverifiableSourceComparisons.push(name);
      } else if (prevTokens.tokens !== currTokens.tokens) {
        sourceChanged = true;
        redactedChange = true;
      }
    }
    if (sourceChanged) {
      sourceChanges++;
      dependencyChanges.push({
        id: `dep-src:${name}:${prevSources}->${currSources}`,
        kind: "source_changed",
        classification: "security",
        packageName: name,
        relevantVersion: currVersions,
        previousValue: prevSources,
        currentValue: currSources,
        observedAt,
        source: "lockfile",
        explanation: `Resolved source of ${name} changed from ${prevSources} to ${currSources}.${redactedChange ? " A resolved value that may hold a credential changed; it is not shown." : ""}${currEntries.some((d) => dependencySource(d).startsWith("http://")) && !prevEntries.some((d) => dependencySource(d).startsWith("http://")) ? " The new source uses plain http, an insecure transport." : ""} Check that the new source is expected.`
      });
    }
    const reportedIntegrity = /* @__PURE__ */ new Set();
    for (const currDep of currEntries) {
      const prevDep = previousCopy(prevEntries, currDep);
      if (!prevDep?.integrity) continue;
      const change = integrityChange(prevDep.integrity, currDep.integrity);
      if (!change) {
        const algorithm = addedStrongerAlgorithm(prevDep.integrity, currDep.integrity);
        const reason = algorithm && unverifiedReason(currDep, algorithm, current);
        const seen = `${currDep.version}\0${algorithm}\0${reason}`;
        if (algorithm && reason && !reportedIntegrity.has(seen)) {
          reportedIntegrity.add(seen);
          unverifiedIntegrityUpgrades.push({
            packageName: name,
            version: currDep.version,
            algorithm,
            reason
          });
        }
        continue;
      }
      const id = `${name}@${currDep.version}`;
      if (reportedIntegrity.has(id)) continue;
      reportedIntegrity.add(id);
      sourceChanges++;
      dependencyChanges.push({
        id: `dep-int:${id}`,
        kind: "integrity_changed",
        classification: "security",
        packageName: name,
        relevantVersion: currDep.version,
        previousValue: prevDep.integrity.slice(0, 80),
        currentValue: currDep.integrity?.slice(0, 80) || INTEGRITY_REMOVED_LABEL,
        observedAt,
        source: "lockfile",
        explanation: change === "removed" ? `Integrity of ${id} was removed without a version change. npm can no longer verify the downloaded tarball against the lockfile.` : change === "downgraded" ? `Integrity of ${id} now uses only a weaker hash algorithm, without a version change. The content is no longer pinned by the stronger hash.` : change === "added-hash" ? `Integrity of ${id} gained another hash for an algorithm it already had, without a version change. npm accepts a tarball that matches any listed hash, so the lockfile no longer pins only the original content.` : `Integrity of ${id} changed without a version change. A published npm version cannot change, so the lockfile now points at different content.`
      });
    }
    const reportedUrl = /* @__PURE__ */ new Set();
    for (const currDep of currEntries) {
      const prevDep = previousCopy(prevEntries, currDep);
      if (!prevDep || prevDep.version !== currDep.version) continue;
      const before = comparableHttpUrl(prevDep);
      const after = comparableHttpUrl(currDep);
      if (!before || !after || before.host !== after.host || sameResolvedUrl(before, after)) continue;
      const id = `${name}@${currDep.version}`;
      if (reportedUrl.has(id)) continue;
      reportedUrl.add(id);
      sourceChanges++;
      dependencyChanges.push({
        id: `dep-url:${id}`,
        kind: "resolved_url_changed",
        classification: "security",
        packageName: name,
        relevantVersion: currDep.version,
        previousValue: `${before.host} (previous tarball URL)`,
        currentValue: `${after.host} (different tarball URL)`,
        observedAt,
        source: "lockfile",
        explanation: `The resolved URL of ${id} changed on the same host without a version change (for example a different path, an added query string or a differently escaped name). npm would download a different URL. The URL is not shown. Check the lockfile diff.`
      });
    }
    for (const currDep of currDeps) {
      if (currDep.hasInstallScriptInLockfile !== true) continue;
      const prevDep = prevDeps.find((d) => d.resolvedVersion === currDep.resolvedVersion);
      if (!prevDep || prevDep.hasInstallScriptInLockfile !== false) continue;
      const id = `${name}@${currDep.resolvedVersion}`;
      dependencyChanges.push({
        id: `dep-his:${id}`,
        kind: "install_script_flag_added",
        classification: "security",
        packageName: name,
        relevantVersion: currDep.resolvedVersion,
        previousValue: "hasInstallScript not set",
        currentValue: "hasInstallScript: true",
        observedAt,
        source: "lockfile",
        explanation: `The lockfile now marks ${id} as running install scripts, without a version change. A published npm version cannot gain install scripts, so the lockfile entry changed. Regenerating a lockfile on another platform can restore this flag on optional, platform-specific packages; check that the change is expected.`
      });
    }
    const prevRep = selectRepresentativeMetadata(prevDeps, previous.metadataByKey);
    const currRep = selectRepresentativeMetadata(currDeps, current.metadataByKey);
    if (!prevRep || !currRep) continue;
    const prevIsRegistry = prevRep.dep.sourceType === "registry";
    const currIsRegistry = currRep.dep.sourceType === "registry";
    if (!prevIsRegistry || !currIsRegistry) continue;
    const prevMeta = prevRep.meta;
    const currMeta = currRep.meta;
    if (!prevMeta || !currMeta || prevMeta.status !== "ok" || currMeta.status !== "ok") {
      unavailableMetadataComparisons++;
      continue;
    }
    const relevantVersion = currRep.dep.resolvedVersion;
    const metaObservedAt = currMeta.observedAt;
    const prevDeprecated = prevMeta.deprecated ?? "";
    const currDeprecated = currMeta.deprecated ?? "";
    if (prevDeprecated !== currDeprecated) {
      const explanation = !prevDeprecated && currDeprecated ? `Package version ${relevantVersion} is marked deprecated in the npm registry.` : prevDeprecated && !currDeprecated ? `Resolved version ${relevantVersion} is no longer marked deprecated.` : `Deprecation notice changed on version ${relevantVersion}.`;
      metadataChanges.push({
        id: `meta-dep:${name}:${relevantVersion}`,
        kind: "deprecated_changed",
        classification: "informational",
        packageName: name,
        relevantVersion,
        previousValue: prevDeprecated || "Not deprecated",
        currentValue: currDeprecated || "Not deprecated",
        observedAt: metaObservedAt,
        source: "npm registry",
        explanation
      });
    }
    if ((prevMeta.maintainers.length > 0 || currMeta.maintainers.length > 0) && !arraysEqual(prevMeta.maintainers, currMeta.maintainers)) {
      const added = currMeta.maintainers.filter((m) => !prevMeta.maintainers.includes(m));
      const removed = prevMeta.maintainers.filter((m) => !currMeta.maintainers.includes(m));
      const parts = [];
      if (added.length > 0) parts.push(`added: ${added.join(", ")}`);
      if (removed.length > 0) parts.push(`removed: ${removed.join(", ")}`);
      metadataChanges.push({
        id: `meta-maint:${name}:${relevantVersion}`,
        kind: "maintainers_changed",
        classification: "informational",
        packageName: name,
        relevantVersion,
        previousValue: prevMeta.maintainers.length ? prevMeta.maintainers.join(", ") : "None listed",
        currentValue: currMeta.maintainers.length ? currMeta.maintainers.join(", ") : "None listed",
        observedAt: metaObservedAt,
        source: "npm registry",
        explanation: prevRep.dep.resolvedVersion === currRep.dep.resolvedVersion ? `The maintainers listed in the npm manifest of ${name}@${relevantVersion} differ between the two scans (${parts.join("; ")}). This is informational and not proof of compromise.` : `Maintainers recorded when ${name}@${prevRep.dep.resolvedVersion} and ${name}@${currRep.dep.resolvedVersion} were published differ (${parts.join("; ")}). Each npm version manifest keeps the maintainers at publish time, so this compares two versions, not who maintains the package today. This is informational and not proof of compromise.`
      });
    }
    const prevEffectiveScripts = effectiveInstallScripts(prevMeta.installScripts, prevRep.dep);
    const currEffectiveScripts = effectiveInstallScripts(currMeta.installScripts, currRep.dep);
    const prevScriptsStr = formatScripts(prevEffectiveScripts);
    const currScriptsStr = formatScripts(currEffectiveScripts);
    if (prevScriptsStr !== currScriptsStr) {
      const addedKeys = INSTALL_LIFECYCLE_SCRIPTS.filter(
        (k) => !prevEffectiveScripts[k] && Boolean(currEffectiveScripts[k])
      );
      const removedKeys = INSTALL_LIFECYCLE_SCRIPTS.filter(
        (k) => Boolean(prevEffectiveScripts[k]) && !currEffectiveScripts[k]
      );
      const modifiedKeys = INSTALL_LIFECYCLE_SCRIPTS.filter(
        (k) => Boolean(prevEffectiveScripts[k]) && Boolean(currEffectiveScripts[k]) && prevEffectiveScripts[k] !== currEffectiveScripts[k]
      );
      const parts = [];
      if (addedKeys.length > 0) parts.push(`added ${addedKeys.join(", ")}`);
      if (removedKeys.length > 0) parts.push(`removed ${removedKeys.join(", ")}`);
      if (modifiedKeys.length > 0) parts.push(`modified ${modifiedKeys.join(", ")}`);
      metadataChanges.push({
        id: `meta-scripts:${name}:${relevantVersion}`,
        kind: "install_script_changed",
        classification: "informational",
        packageName: name,
        relevantVersion,
        previousValue: prevScriptsStr,
        currentValue: currScriptsStr,
        observedAt: metaObservedAt,
        source: "npm registry",
        explanation: `Declared install lifecycle scripts changed (${parts.join("; ")}). A new or modified install script is informational and is not proof of malicious behavior.`
      });
    }
  }
  const prevOsvUsable = previous.vulnerabilityQueryStatus === "ok" || previous.vulnerabilityQueryStatus === "partial";
  const currOsvUsable = current.vulnerabilityQueryStatus === "ok" || current.vulnerabilityQueryStatus === "partial";
  if (prevOsvUsable && !currOsvUsable) {
    const seen = /* @__PURE__ */ new Set();
    for (const vuln of previous.vulnerabilities) {
      const currDeps = currByName.get(vuln.packageName);
      const key = `${vuln.packageName}::${vuln.id}`;
      if (!currDeps || seen.has(key)) continue;
      seen.add(key);
      const reason = notLookedUpReason(vuln.packageName, current, currDeps);
      advisoriesNoLongerChecked.push(noLongerChecked(vuln, formatVersions(currDeps), reason, observedAt));
    }
  }
  if (prevOsvUsable && currOsvUsable) {
    const prevVulns = /* @__PURE__ */ new Map();
    for (const v of previous.vulnerabilities) {
      prevVulns.set(`${v.packageName}::${v.id}`, v);
    }
    const currVulns = /* @__PURE__ */ new Map();
    for (const v of current.vulnerabilities) {
      currVulns.set(`${v.packageName}::${v.id}`, v);
    }
    for (const [key, vuln] of currVulns) {
      if (!prevVulns.has(key)) {
        const hadSameVersion = prevByName.get(vuln.packageName)?.some((d) => d.resolvedVersion === vuln.packageVersion) ?? false;
        advisoryChanges.push({
          id: `adv-add:${key}:${vuln.packageVersion}`,
          kind: "advisory_added",
          classification: "advisory",
          packageName: vuln.packageName,
          relevantVersion: vuln.packageVersion,
          previousValue: "Not present in previous scan",
          currentValue: `${vuln.id} (${vuln.severity.toUpperCase()})`,
          observedAt: vuln.observedAt,
          source: vuln.source,
          explanation: hadSameVersion ? `Newly discovered advisory ${vuln.id} affecting existing version ${vuln.packageVersion}: ${vuln.summary}` : `Advisory ${vuln.id} affects ${vuln.packageName}@${vuln.packageVersion}: ${vuln.summary}`
        });
      }
    }
    for (const [key, vuln] of prevVulns) {
      if (!currVulns.has(key)) {
        const currStillHasPackage = currByName.get(vuln.packageName);
        const currVersions = currStillHasPackage ? formatVersions(currStillHasPackage) : "Removed";
        const notLookedUp = currStillHasPackage && notLookedUpReason(vuln.packageName, current, currStillHasPackage);
        if (notLookedUp) {
          advisoriesNoLongerChecked.push(noLongerChecked(vuln, currVersions, notLookedUp, observedAt));
          continue;
        }
        advisoryChanges.push({
          id: `adv-rem:${key}:${vuln.packageVersion}`,
          kind: "advisory_resolved",
          classification: "advisory",
          packageName: vuln.packageName,
          relevantVersion: currVersions,
          previousValue: `${vuln.id} on ${vuln.packageVersion}`,
          currentValue: currStillHasPackage ? `Not matched on ${currVersions}` : "Package removed",
          observedAt,
          source: "OSV",
          explanation: currStillHasPackage ? `Advisory ${vuln.id} is no longer matched against ${vuln.packageName} (${currVersions}).` : `Advisory ${vuln.id} no longer applies because ${vuln.packageName} was removed.`
        });
      }
    }
  }
  advisoryChanges.sort((a, b) => a.id.localeCompare(b.id));
  advisoriesNoLongerChecked.sort((a, b) => a.id.localeCompare(b.id));
  dependencyChanges.sort((a, b) => a.packageName.localeCompare(b.packageName));
  metadataChanges.sort((a, b) => a.packageName.localeCompare(b.packageName));
  return {
    previousScanId: previous.id,
    previousScanCreatedAt: previous.createdAt,
    currentScanId: current.id,
    currentScanCreatedAt: current.createdAt,
    advisoryChanges,
    advisoriesNoLongerChecked,
    dependencyChanges,
    metadataChanges,
    unavailableMetadataComparisons,
    unverifiedIntegrityUpgrades,
    unverifiableSourceComparisons,
    summary: {
      addedDependencies,
      removedDependencies,
      versionChanges,
      newAdvisories: advisoryChanges.filter((c) => c.kind === "advisory_added").length,
      resolvedAdvisories: advisoryChanges.filter((c) => c.kind === "advisory_resolved").length,
      advisoriesNoLongerChecked: advisoriesNoLongerChecked.length,
      metadataChanges: metadataChanges.length,
      sourceChanges
    }
  };
}

// packages/core/src/gate.ts
var DEFAULT_ALLOWED_SOURCES = "registry.npmjs.org";
function defaultAllowedSourcesFor(lockfileFormat) {
  if (lockfileFormat === "yarn-classic") {
    return "registry.npmjs.org,registry.yarnpkg.com";
  }
  return DEFAULT_ALLOWED_SOURCES;
}
var ALLOWED_SOURCE_RE = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?(?::\d{1,5})?$/;
var MAX_LISTED_CHANGES = 10;
function parseAllowedSources(raw, settingName = "allowed-sources") {
  const hosts = raw.split(",").map((h) => h.trim().toLowerCase()).filter(Boolean);
  if (hosts.length === 0) {
    throw new Error(`${settingName} must list at least one host, for example registry.npmjs.org.`);
  }
  for (const host of hosts) {
    if (!ALLOWED_SOURCE_RE.test(host)) {
      throw new Error(
        `Invalid ${settingName} entry "${sanitizeText(host)}". Use host names such as registry.npmjs.org or npm.example.com:8443, without a scheme or path.`
      );
    }
  }
  return new Set(hosts);
}
function evaluateSourceGate(diff, current, allowedSources) {
  const integrityChanges = [];
  const disallowedSources = [];
  const sameHostUrlChanges = [];
  const installScriptFlags = [];
  for (const change of diff.dependencyChanges) {
    if (change.kind === "integrity_changed") {
      integrityChanges.push(`${change.packageName}@${change.relevantVersion}`);
    } else if (change.kind === "resolved_url_changed") {
      sameHostUrlChanges.push(`${change.packageName}@${change.relevantVersion}`);
    } else if (change.kind === "install_script_flag_added") {
      installScriptFlags.push(`${change.packageName}@${change.relevantVersion}`);
    } else if (change.kind === "source_changed" || change.kind === "dependency_added") {
      const added = change.kind === "dependency_added";
      const sources = new Set(
        snapshotEntries(current).filter((d) => d.name === change.packageName && !(added && d.sourceType === "local")).map(dependencySource)
      );
      const disallowed = [...sources].filter((s) => !allowedSources.has(s.toLowerCase())).sort();
      if (disallowed.length > 0) {
        disallowedSources.push(
          added ? `${change.packageName} (new: ${disallowed.join(", ")})` : `${change.packageName} (${change.previousValue} -> ${disallowed.join(", ")})`
        );
      }
    }
  }
  return { integrityChanges, disallowedSources, sameHostUrlChanges, installScriptFlags };
}
function listChanges(items) {
  const shown = items.slice(0, MAX_LISTED_CHANGES).join("; ");
  const rest = items.length - MAX_LISTED_CHANGES;
  return rest > 0 ? `${shown}; and ${rest} more` : shown;
}
function runSourceGate(diff, current, options, wording) {
  const gate = evaluateSourceGate(diff, current, options.allowedSources);
  const messages = [];
  let failed = false;
  if (gate.integrityChanges.length > 0) {
    failed ||= options.failOnIntegrityChange;
    messages.push({
      level: options.failOnIntegrityChange ? "error" : "warning",
      text: sanitizeText(
        `Integrity changed, gained another hash for an algorithm it already had, was removed or was downgraded to a weaker hash algorithm without a version change, compared with ${wording.baseline}: ${listChanges(gate.integrityChanges)}. A published npm version cannot change, so the lockfile no longer pins the same content.${options.failOnIntegrityChange ? ` ${wording.integrityOff}` : ""}`
      )
    });
  }
  if (gate.disallowedSources.length > 0) {
    failed ||= options.failOnSourceChange;
    messages.push({
      level: options.failOnSourceChange ? "error" : "warning",
      text: sanitizeText(
        `Changed or newly added dependencies resolve from a source not in ${wording.allowedSources} (${[...options.allowedSources].join(", ")}): ${listChanges(gate.disallowedSources)}. If the new host is your registry mirror, add it to ${wording.allowedSources}.${options.failOnSourceChange ? ` ${wording.sourceOff}` : ""}`
      )
    });
  }
  if (gate.sameHostUrlChanges.length > 0) {
    failed ||= options.failOnSourceChange;
    messages.push({
      level: options.failOnSourceChange ? "error" : "warning",
      text: sanitizeText(
        `Resolved URL changed on the same host without a version change, compared with ${wording.baseline}: ${listChanges(gate.sameHostUrlChanges)}. npm would download a different URL for the same version (for example another path or an added query string).${options.failOnSourceChange ? ` ${wording.sourceOff}` : ""}`
      )
    });
  }
  if (gate.installScriptFlags.length > 0) {
    messages.push({
      level: "warning",
      text: sanitizeText(
        `Newly marked as running install scripts without a version change, compared with ${wording.baseline}: ${listChanges(gate.installScriptFlags)}. A published npm version cannot gain install scripts, so the lockfile entry changed. Regeneration on another platform can restore this flag on optional packages; check that it is expected. This is reported and does not fail the check.`
      )
    });
  }
  const unverified = diff.unverifiedIntegrityUpgrades ?? [];
  if (unverified.length > 0) {
    const failOn = options.failOnUnverifiedIntegrity === true;
    const hint = failOn ? wording.unverifiedOff : wording.unverifiedOn;
    failed ||= failOn;
    messages.push({
      level: failOn ? "error" : "warning",
      text: sanitizeText(
        `Unverified integrity hash, compared with ${wording.baseline}: ${listChanges(
          unverified.map((u) => `${u.packageName}@${u.version} (new ${u.algorithm} hash; ${u.reason})`)
        )}. The package keeps its version, but its integrity now includes a stronger hash algorithm that could not be checked against the npm registry. npm verifies the tarball against the strongest algorithm only, so the new hash alone decides which content is accepted.${hint ? ` ${hint}` : ""}`
      )
    });
  }
  const noLongerChecked2 = diff.advisoriesNoLongerChecked ?? [];
  if (noLongerChecked2.length > 0) {
    const failOn = options.failOnUncheckedAdvisory !== false;
    failed ||= failOn;
    messages.push({
      level: failOn ? "error" : "warning",
      text: sanitizeText(
        `Advisories no longer checked, compared with ${wording.baseline}: ${listChanges(
          noLongerChecked2.map((c) => `${c.previousValue} (${c.packageName} now ${c.relevantVersion})`)
        )}. The current scan could not look these packages up (see the report for why), so these advisories are not known to be fixed. Confirm each package is safe before merging.${failOn && wording.uncheckedAdvisoryOff ? ` ${wording.uncheckedAdvisoryOff}` : ""}`
      )
    });
  }
  const unverifiable = diff.unverifiableSourceComparisons ?? [];
  const unchecked = unverifiable.length > 0 && options.allowUncheckedSources !== true;
  if (unverifiable.length > 0) {
    messages.push({
      level: "warning",
      text: sanitizeText(
        `Cannot tell whether the source of these dependencies changed, compared with ${wording.baseline}: ${listChanges(unverifiable)}. Their resolved values are shown only as [redacted] because they may hold a credential, and a value read from a snapshot file keeps nothing that could be compared.${unchecked ? wording.uncheckedOff ? ` ${wording.uncheckedOff}` : "" : " Accepted because unchecked sources are allowed."}`
      )
    });
  }
  return { failed, messages, ...unchecked ? { unchecked: true } : {} };
}

// packages/core/src/lockfileCommon.ts
var MAX_LOCKFILE_BYTES = 15 * 1024 * 1024;
var MAX_PACKAGE_ENTRIES = 15e3;
var SUPPORTED_LOCKFILE_NAMES = [
  "package-lock.json",
  "pnpm-lock.yaml",
  "yarn.lock"
];
var SUPPORTED_LOCKFILE_SET = new Set(SUPPORTED_LOCKFILE_NAMES);
var IGNORED_DISCOVERY_DIRS = /* @__PURE__ */ new Set([
  "node_modules",
  ".git",
  "dist",
  "vendor"
]);
function isSupportedLockfileName(fileName) {
  return SUPPORTED_LOCKFILE_SET.has(fileName);
}
function shouldSkipDiscoveryDir(dirName) {
  return IGNORED_DISCOVERY_DIRS.has(dirName);
}
function filterAndSortLockfilePaths(relPaths) {
  const seen = /* @__PURE__ */ new Set();
  const kept = [];
  for (const raw of relPaths) {
    const normalized = raw.replace(/\\/g, "/").replace(/^\.\//, "").replace(/^\/+/, "");
    if (!normalized) continue;
    const segments = normalized.split("/");
    if (segments.some((s) => !s || s === "." || s === "..")) continue;
    const base = segments[segments.length - 1];
    if (!isSupportedLockfileName(base)) continue;
    const dirs = segments.slice(0, -1);
    if (dirs.some((d) => shouldSkipDiscoveryDir(d))) continue;
    if (seen.has(normalized)) continue;
    seen.add(normalized);
    kept.push(normalized);
  }
  return kept.sort((a, b) => {
    const depthDiff = a.split("/").length - b.split("/").length;
    if (depthDiff !== 0) return depthDiff;
    return a.localeCompare(b);
  });
}
var LockfileParseError = class extends Error {
  code;
  constructor(code, message) {
    super(message);
    this.name = "LockfileParseError";
    this.code = code;
  }
};
function assertLockfileByteSize(rawText) {
  const byteSize = rawText.length > MAX_LOCKFILE_BYTES || rawText.length * 3 <= MAX_LOCKFILE_BYTES ? rawText.length : new TextEncoder().encode(rawText).byteLength;
  if (byteSize > MAX_LOCKFILE_BYTES) {
    throw new LockfileParseError(
      "FILE_TOO_LARGE",
      `File exceeds the 15 MB size limit (${(byteSize / (1024 * 1024)).toFixed(1)} MB).`
    );
  }
}
var BASE64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
function hexToBase64(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const b1 = i + 1 < bytes.length ? bytes[i + 1] : 0;
    const b2 = i + 2 < bytes.length ? bytes[i + 2] : 0;
    out += BASE64_CHARS[b0 >> 2];
    out += BASE64_CHARS[(b0 & 3) << 4 | b1 >> 4];
    out += i + 1 < bytes.length ? BASE64_CHARS[(b1 & 15) << 2 | b2 >> 6] : "=";
    out += i + 2 < bytes.length ? BASE64_CHARS[b2 & 63] : "=";
  }
  return out;
}
function hexSha1ToSri(hex) {
  const trimmed = hex.trim();
  if (!/^[0-9a-f]{40}$/i.test(trimmed)) return void 0;
  return `sha1-${hexToBase64(trimmed)}`;
}
function hexSha512ToSri(hex) {
  const trimmed = hex.trim();
  if (!/^[0-9a-f]{128}$/i.test(trimmed)) return void 0;
  return `sha512-${hexToBase64(trimmed)}`;
}
function canonicalRegistryTarballUrl(name, version) {
  const base = name.startsWith("@") ? name.slice(name.indexOf("/") + 1) : name;
  return `https://registry.npmjs.org/${name}/-/${base}-${version}.tgz`;
}
function classifyResolvedUrl(resolved) {
  const trimmed = resolved.trim();
  if (!trimmed) return "unknown";
  if (trimmed.startsWith("file:") || trimmed.startsWith("portal:")) return "file";
  if (trimmed.startsWith("link:") || trimmed.startsWith("workspace:")) return "local";
  if (trimmed.startsWith("git+") || trimmed.startsWith("git://") || trimmed.startsWith("github:") || trimmed.startsWith("ssh://") || trimmed.endsWith(".git") || /\.git(?:#|$)/i.test(trimmed)) {
    return "git";
  }
  if (trimmed.startsWith("https://") || trimmed.startsWith("http://")) {
    return isPublicNpmRegistryUrl(trimmed) ? "registry" : "private-registry";
  }
  return "unknown";
}
var UNRESOLVED_RANK = {
  "bundled-public": 0,
  alias: 1,
  "no-resolved": 2,
  "bundled-unknown": 3,
  "bundled-nonpublic": 4
};
function sourceEntryRank(entry, unresolvedKind) {
  if (entry.sourceType === "local") return { rank: -1 };
  if (entry.sourceType === "registry") return { rank: 0 };
  if (entry.sourceType === "unknown" && !entry.resolvedUrl) {
    const kind = unresolvedKind ?? "no-resolved";
    if (kind === "bundled-public") return { rank: 0, unresolvedKind: kind };
    return { rank: 1 + UNRESOLVED_RANK[kind], unresolvedKind: kind };
  }
  if (entry.sourceType === "unknown") return { rank: 6 };
  if (entry.sourceType === "private-registry") return { rank: 7 };
  if (entry.sourceType === "git") return { rank: 8 };
  return { rank: 9 };
}
function runPathBfs(seedKeys, adjacency, isAllowedNode) {
  const maxDepth = 50;
  const maxPathsPerNode = 3;
  const pathsByKey = /* @__PURE__ */ new Map();
  const queue = [];
  for (const key of seedKeys) {
    if (!isAllowedNode(key)) continue;
    pathsByKey.set(key, [[key]]);
    queue.push({ key, chain: [key] });
  }
  let head = 0;
  while (head < queue.length) {
    const current = queue[head++];
    if (current.chain.length >= maxDepth) continue;
    const children = adjacency.get(current.key);
    if (!children) continue;
    const sortedChildren = Array.from(children).sort();
    for (const childKey of sortedChildren) {
      if (!isAllowedNode(childKey) || current.chain.includes(childKey)) continue;
      const nextChain = [...current.chain, childKey];
      const existing = pathsByKey.get(childKey);
      if (!existing) {
        pathsByKey.set(childKey, [nextChain]);
        queue.push({ key: childKey, chain: nextChain });
      } else {
        const minLen = existing[0].length;
        if (existing.length < maxPathsPerNode && nextChain.length <= minLen + 1) {
          const serialized = nextChain.join(">");
          if (!existing.some((c) => c.join(">") === serialized)) {
            existing.push(nextChain);
          }
        }
      }
    }
  }
  return pathsByKey;
}
function computeDependencyPaths(dependencies, adjacency, scopeContext) {
  const byKey = new Map(dependencies.map((d) => [d.key, d]));
  const isProdNode = (key) => {
    const dep = byKey.get(key);
    return dep !== void 0 && dep.sourceType !== "local" && dependencyScope(dep) === "production";
  };
  const isNonDevNode = (key) => {
    const dep = byKey.get(key);
    return dep !== void 0 && dep.sourceType !== "local" && dependencyScope(dep) !== "development";
  };
  const allDirectKeys = dependencies.filter((d) => d.direct).map((d) => d.key);
  const prodDirectKeys = scopeContext?.prodDirectKeys ? dependencies.filter((d) => d.direct && scopeContext.prodDirectKeys.has(d.key) && isProdNode(d.key)).map((d) => d.key) : dependencies.filter((d) => d.direct && isProdNode(d.key)).map((d) => d.key);
  const nonDevDirectKeys = scopeContext?.nonDevDirectKeys ? dependencies.filter((d) => d.direct && scopeContext.nonDevDirectKeys.has(d.key) && isNonDevNode(d.key)).map((d) => d.key) : dependencies.filter((d) => d.direct && isNonDevNode(d.key)).map((d) => d.key);
  const prodDirectSet = new Set(prodDirectKeys);
  const nonDevDirectSet = new Set(nonDevDirectKeys);
  const prodPathsByKey = runPathBfs(
    prodDirectKeys,
    scopeContext?.prodAdjacency ?? adjacency,
    isProdNode
  );
  const nonDevPathsByKey = runPathBfs(
    nonDevDirectKeys,
    scopeContext?.nonDevAdjacency ?? adjacency,
    isNonDevNode
  );
  const allPathsByKey = runPathBfs(allDirectKeys, adjacency, () => true);
  for (const dep of dependencies) {
    const scope = dependencyScope(dep);
    if (dep.sourceType !== "local" && scope === "production") {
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
    if (dep.sourceType !== "local" && scope === "optional") {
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
var SCP_DOTTED_HOST_RE = /^[^/@\s]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+:(?![/\\])/;
function sanitizeLocatorText(value) {
  const trimmed = value.trim();
  if (!trimmed) return trimmed;
  if (/(?:^|@)(?:virtual|patch):/i.test(trimmed)) {
    if (/(?:%(?!3a)|[?]|:\/\/|__archiveUrl|::locator=)/i.test(trimmed)) return "[redacted]";
  }
  if (/^(?:(?:@[^/]+\/)?[^@:/]+@)?npm:/i.test(trimmed) && trimmed.includes("::")) {
    const prefix = trimmed.split("::", 1)[0];
    return /[?%]|:\/\//.test(prefix) ? "[redacted]" : prefix;
  }
  if (/^(?:[a-z][a-z0-9+.-]+:[/\\]|\/\/)/i.test(trimmed)) {
    return stripUrlCredentials(trimmed) ?? trimmed;
  }
  if (SCP_DOTTED_HOST_RE.test(trimmed)) {
    return stripUrlCredentials(trimmed) ?? "[redacted]";
  }
  if (/(?:#|@|:)https?(?:%3a|:)/i.test(trimmed) && /(?:^yarn:|@virtual:|@patch:)/i.test(trimmed)) {
    return "[redacted]";
  }
  let atIdx;
  if (trimmed.startsWith("@")) {
    const slashIdx = trimmed.indexOf("/");
    atIdx = slashIdx !== -1 ? trimmed.indexOf("@", slashIdx + 1) : -1;
  } else {
    atIdx = trimmed.indexOf("@");
  }
  if (atIdx > 0) {
    const prefix = trimmed.slice(0, atIdx + 1);
    const ref = trimmed.slice(atIdx + 1);
    if (/^(?:[a-z][a-z0-9+.-]+:[/\\]|\/\/)/i.test(ref) || SCP_DOTTED_HOST_RE.test(ref)) {
      return `${prefix}${stripUrlCredentials(ref) ?? "[redacted]"}`;
    }
  }
  return trimmed;
}
function finalizeNormalizedLockfile(input) {
  const sortedInputs = [...input.rawEntries].sort((a, b) => a.path.localeCompare(b.path));
  const byKey = /* @__PURE__ */ new Map();
  const pathToKey = /* @__PURE__ */ new Map();
  const entries = [];
  const unresolvedKindByPath = /* @__PURE__ */ new Map();
  const issues = [];
  const warnings = [...input.warnings ?? []];
  for (const item of sortedInputs) {
    const safePath = sanitizeLocatorText(item.path);
    const safeSpecifier = item.specifier ? sanitizeLocatorText(item.specifier) : void 0;
    let actualName = item.claimedName;
    let version = item.claimedVersion;
    let sourceType = item.sourceType;
    let pendingIssue;
    if (sourceType === "registry" && item.verifyTarballUrl !== false && item.rawResolved) {
      const tarball = parseRegistryTarballUrl(item.rawResolved.trim());
      const claimed = `${item.claimedName}@${item.claimedVersion || "(no version)"}`;
      if (!tarball) {
        sourceType = "unknown";
        pendingIssue = {
          kind: "unrecognized_registry_tarball",
          path: safePath,
          claimed,
          actual: stripUrlCredentials(item.rawResolved) ?? "",
          message: `${safePath}: resolved URL is on a public registry but is not a recognisable tarball path, so the installed package cannot be identified. Not checked.`
        };
      } else if (tarball.name !== item.claimedName || tarball.version !== item.claimedVersion) {
        const kind = tarball.name !== item.claimedName ? "tarball_name_mismatch" : "tarball_version_mismatch";
        actualName = tarball.name;
        version = tarball.version;
        pendingIssue = {
          kind,
          path: safePath,
          claimed,
          actual: `${tarball.name}@${tarball.version}`,
          message: `${safePath}: lockfile entry says ${claimed} but its resolved tarball is ${tarball.name}@${tarball.version}. Package managers install the tarball; reporting ${tarball.name}@${tarball.version}.`
        };
      }
    }
    const resolvedVersion = version || "unknown";
    const sanitizedResolved = stripUrlCredentials(item.rawResolved);
    const key = sourceType === "local" || sourceType === "file" || resolvedVersion === "unknown" ? `${actualName}@${resolvedVersion}#${safePath}` : `${actualName}@${resolvedVersion}`;
    pathToKey.set(item.path, key);
    if (pendingIssue) issues.push({ ...pendingIssue, packageKey: key });
    const rawIntegrity = item.integrity ?? "";
    const unsupported = unsupportedIntegrityAlgorithms(rawIntegrity);
    if (unsupported.length > 0) {
      issues.push({
        kind: "unsupported_integrity_algorithm",
        path: safePath,
        packageKey: key,
        claimed: rawIntegrity.slice(0, 120),
        actual: unsupported.join(", ").slice(0, 120),
        message: `${safePath}: integrity of ${actualName}@${resolvedVersion} uses a hash algorithm other than sha1, sha256, sha384 or sha512 (${unsupported.join(", ").slice(0, 120)}). Orvian cannot compare or verify such a hash, and a client that prefers that algorithm would check the tarball against it.`
      });
    }
    const lockfileEntry = {
      path: safePath,
      key,
      name: actualName,
      version: resolvedVersion,
      sourceType,
      resolvedUrl: sanitizedResolved,
      integrity: item.integrity
    };
    recordResolved(lockfileEntry, item.rawResolved, Boolean(sanitizedResolved && isRedactedResolvedValue(sanitizedResolved)));
    entries.push(lockfileEntry);
    if (item.unresolvedKind) unresolvedKindByPath.set(safePath, item.unresolvedKind);
    const lockfileClaim = pendingIssue && pendingIssue.kind !== "unrecognized_registry_tarball" ? { name: item.claimedName, version: item.claimedVersion } : void 0;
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
        specifier: item.direct ? safeSpecifier : void 0,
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
        ...lockfileClaim ? { lockfileClaim } : {}
      });
    }
  }
  entries.sort((a, b) => a.path.localeCompare(b.path));
  const entriesByKey = /* @__PURE__ */ new Map();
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
    let chosenEntry = keyEntries[0];
    let chosen = sourceEntryRank(chosenEntry, unresolvedKindByPath.get(chosenEntry.path));
    for (let i = 1; i < keyEntries.length; i++) {
      const candidate = keyEntries[i];
      const ranked = sourceEntryRank(candidate, unresolvedKindByPath.get(candidate.path));
      if (ranked.rank > chosen.rank || ranked.rank === chosen.rank && chosenEntry.sourceType !== "registry" && candidate.sourceType === "registry") {
        chosenEntry = candidate;
        chosen = ranked;
      }
    }
    record.sourceType = chosenEntry.sourceType;
    record.resolvedUrl = chosenEntry.resolvedUrl;
    record.integrity = chosenEntry.integrity;
    record.unresolvedKind = chosen.unresolvedKind;
  }
  const adjacency = /* @__PURE__ */ new Map();
  const edgeSeen = /* @__PURE__ */ new Set();
  const dependencyEdges = [];
  const addAdjacencyEdge = (map, fromKey, toKey) => {
    if (fromKey === toKey) return;
    let set = map.get(fromKey);
    if (!set) {
      set = /* @__PURE__ */ new Set();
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
  let scopeContext;
  if (input.prodDirectPaths || input.optDirectPaths || input.prodPathEdges || input.optPathEdges) {
    const prodDirectKeys = /* @__PURE__ */ new Set();
    const nonDevDirectKeys = /* @__PURE__ */ new Set();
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
    const prodAdjacency = /* @__PURE__ */ new Map();
    const nonDevAdjacency = /* @__PURE__ */ new Map();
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
      ...input.prodDirectPaths ? { prodDirectKeys } : {},
      ...input.prodDirectPaths || input.optDirectPaths ? { nonDevDirectKeys } : {},
      ...input.prodPathEdges ? { prodAdjacency } : {},
      ...input.prodPathEdges || input.optPathEdges ? { nonDevAdjacency } : {}
    };
  }
  const versionsByName = /* @__PURE__ */ new Map();
  for (const dep of byKey.values()) {
    let set = versionsByName.get(dep.name);
    if (!set) {
      set = /* @__PURE__ */ new Set();
      versionsByName.set(dep.name, set);
    }
    set.add(dep.resolvedVersion);
  }
  const dependencies = Array.from(byKey.values()).map((dep) => ({
    ...dep,
    paths: dep.paths.sort(),
    aliasNames: dep.aliasNames.sort(),
    dependsOnKeys: Array.from(adjacency.get(dep.key) ?? []).sort(),
    versionCountForPackage: versionsByName.get(dep.name)?.size ?? 1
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
    warnings
  };
}

// packages/core/src/yamlParser.ts
var MAX_YAML_LINES = 5e5;
var MAX_YAML_DEPTH = 64;
var YamlParseError = class extends Error {
  constructor(message) {
    super(message);
    this.name = "YamlParseError";
  }
};
function stripInlineComment(line) {
  let quote = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quote === "'") {
      if (ch === "'") {
        if (line[i + 1] === "'") {
          i++;
        } else {
          quote = null;
        }
      }
      continue;
    }
    if (quote === '"') {
      if (ch === "\\") {
        i++;
      } else if (ch === '"') {
        quote = null;
      }
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
    } else if (ch === "#" && (i === 0 || /\s/.test(line[i - 1]))) {
      return line.slice(0, i).trimEnd();
    }
  }
  return line.trimEnd();
}
function unescapeDoubleQuoted(raw) {
  let out = "";
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (ch !== "\\" || i + 1 >= raw.length) {
      out += ch;
      continue;
    }
    const next = raw[++i];
    switch (next) {
      case "n":
        out += "\n";
        break;
      case "r":
        out += "\r";
        break;
      case "t":
        out += "	";
        break;
      case "\\":
        out += "\\";
        break;
      case '"':
        out += '"';
        break;
      case "/":
        out += "/";
        break;
      case "0":
        out += "\0";
        break;
      case "x": {
        const hex = raw.slice(i + 1, i + 3);
        if (/^[0-9a-fA-F]{2}$/.test(hex)) {
          out += String.fromCharCode(parseInt(hex, 16));
          i += 2;
        } else {
          out += `\\x`;
        }
        break;
      }
      case "u": {
        const hex = raw.slice(i + 1, i + 5);
        if (/^[0-9a-fA-F]{4}$/.test(hex)) {
          out += String.fromCharCode(parseInt(hex, 16));
          i += 4;
        } else {
          out += `\\u`;
        }
        break;
      }
      default:
        out += next;
        break;
    }
  }
  return out;
}
function parseQuotedKeyOrScalar(text) {
  const quote = text[0];
  if (quote !== '"' && quote !== "'") return void 0;
  let i = 1;
  while (i < text.length) {
    const ch = text[i];
    if (quote === "'") {
      if (ch === "'") {
        if (text[i + 1] === "'") {
          i += 2;
          continue;
        }
        const value = text.slice(1, i).replace(/''/g, "'");
        return { value, rest: text.slice(i + 1) };
      }
      i++;
    } else {
      if (ch === "\\") {
        i += 2;
        continue;
      }
      if (ch === '"') {
        const value = unescapeDoubleQuoted(text.slice(1, i));
        return { value, rest: text.slice(i + 1) };
      }
      i++;
    }
  }
  throw new YamlParseError("Unterminated quoted string in YAML.");
}
function splitMappingLine(content) {
  if (!content) return void 0;
  if (content[0] === '"' || content[0] === "'") {
    const parsed = parseQuotedKeyOrScalar(content);
    if (!parsed) return void 0;
    const trimmedRest = parsed.rest.trimStart();
    if (!trimmedRest.startsWith(":")) return void 0;
    const afterColon = trimmedRest.slice(1);
    if (afterColon.length > 0 && !/^\s/.test(afterColon)) return void 0;
    return { key: parsed.value, valueRaw: afterColon.trim() };
  }
  let depth = 0;
  let quote = null;
  for (let i = 0; i < content.length; i++) {
    const ch = content[i];
    if (quote === "'") {
      if (ch === "'") {
        if (content[i + 1] === "'") i++;
        else quote = null;
      }
      continue;
    }
    if (quote === '"') {
      if (ch === "\\") i++;
      else if (ch === '"') quote = null;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
    } else if (ch === "{" || ch === "[") {
      depth++;
    } else if (ch === "}" || ch === "]") {
      depth = Math.max(0, depth - 1);
    } else if (ch === ":" && depth === 0) {
      const next = content[i + 1];
      if (next === void 0 || next === " " || next === "	") {
        const key = content.slice(0, i).trim();
        if (!key) return void 0;
        return { key, valueRaw: content.slice(i + 1).trim() };
      }
    }
  }
  return void 0;
}
function splitFlowItems(inner) {
  const items = [];
  let start = 0;
  let depth = 0;
  let quote = null;
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (quote === "'") {
      if (ch === "'") {
        if (inner[i + 1] === "'") i++;
        else quote = null;
      }
      continue;
    }
    if (quote === '"') {
      if (ch === "\\") i++;
      else if (ch === '"') quote = null;
      continue;
    }
    if (ch === "'" || ch === '"') quote = ch;
    else if (ch === "{" || ch === "[") depth++;
    else if (ch === "}" || ch === "]") depth--;
    else if (ch === "," && depth === 0) {
      const part = inner.slice(start, i).trim();
      if (part) items.push(part);
      start = i + 1;
    }
  }
  const tail = inner.slice(start).trim();
  if (tail) items.push(tail);
  return items;
}
function parseScalar(raw, depth) {
  if (depth > MAX_YAML_DEPTH) throw new YamlParseError("YAML nesting depth exceeded.");
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (trimmed === "{}") return /* @__PURE__ */ Object.create(null);
  if (trimmed === "[]") return [];
  if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
    const obj = /* @__PURE__ */ Object.create(null);
    const inner = trimmed.slice(1, -1).trim();
    if (!inner) return obj;
    for (const part of splitFlowItems(inner)) {
      const split = splitMappingLine(part);
      if (!split) throw new YamlParseError(`Invalid flow mapping entry: ${part.slice(0, 60)}`);
      obj[split.key] = parseScalar(split.valueRaw, depth + 1);
    }
    return obj;
  }
  if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
    const inner = trimmed.slice(1, -1).trim();
    if (!inner) return [];
    return splitFlowItems(inner).map((item) => parseScalar(item, depth + 1));
  }
  if (trimmed[0] === '"' || trimmed[0] === "'") {
    const parsed = parseQuotedKeyOrScalar(trimmed);
    if (parsed && parsed.rest.trim() === "") return parsed.value;
  }
  if (trimmed === "true") return true;
  if (trimmed === "false") return false;
  if (trimmed === "null" || trimmed === "~") return null;
  if (/^-?(?:0|[1-9][0-9]*)$/.test(trimmed)) {
    const n = Number(trimmed);
    if (Number.isSafeInteger(n)) return n;
  }
  return trimmed;
}
function tokenize(text) {
  const cleaned = text.startsWith("\uFEFF") ? text.slice(1) : text;
  const rawLines = cleaned.split(/\r?\n/);
  if (rawLines.length > MAX_YAML_LINES) {
    throw new YamlParseError(`YAML exceeds ${MAX_YAML_LINES} lines.`);
  }
  const lines = [];
  for (let i = 0; i < rawLines.length; i++) {
    const raw = rawLines[i];
    if (!raw.trim()) continue;
    let indent = 0;
    while (indent < raw.length && raw[indent] === " ") indent++;
    if (raw[indent] === "	") {
      throw new YamlParseError(`Tab indentation is not allowed in YAML (line ${i + 1}).`);
    }
    const stripped = stripInlineComment(raw.slice(indent));
    if (!stripped) continue;
    if (indent === 0 && (stripped === "---" || stripped === "...")) continue;
    lines.push({ indent, content: stripped, raw, lineNo: i + 1 });
  }
  return lines;
}
function stripTrailingCommasJson(text) {
  let out = "";
  let inString = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inString) {
      out += ch;
      if (ch === "\\" && i + 1 < text.length) {
        out += text[++i];
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }
    if (ch === ",") {
      let j = i + 1;
      while (j < text.length && /\s/.test(text[j])) j++;
      if (text[j] === "}" || text[j] === "]") continue;
    }
    out += ch;
  }
  return out;
}
function toNullProtoDeep(val, depth = 0) {
  if (depth > MAX_YAML_DEPTH) throw new YamlParseError("YAML nesting depth exceeded.");
  if (Array.isArray(val)) return val.map((item) => toNullProtoDeep(item, depth + 1));
  if (val && typeof val === "object") {
    const out = /* @__PURE__ */ Object.create(null);
    for (const [k, v] of Object.entries(val)) {
      out[k] = toNullProtoDeep(v, depth + 1);
    }
    return out;
  }
  return val;
}
function splitYamlDocuments(text) {
  const cleaned = text.startsWith("\uFEFF") ? text.slice(1) : text;
  const rawLines = cleaned.split(/\r?\n/);
  if (rawLines.length > MAX_YAML_LINES) {
    throw new YamlParseError(`YAML exceeds ${MAX_YAML_LINES} lines.`);
  }
  const docs = [];
  let current = [];
  for (const line of rawLines) {
    if (line === "---" || /^---\s*(?:#.*)?$/.test(line)) {
      if (current.some((l) => l.trim() && !l.trim().startsWith("#"))) {
        docs.push(current.join("\n"));
      }
      current = [];
      continue;
    }
    if (line === "..." || /^\.\.\.\s*(?:#.*)?$/.test(line)) {
      if (current.some((l) => l.trim() && !l.trim().startsWith("#"))) {
        docs.push(current.join("\n"));
      }
      current = [];
      continue;
    }
    current.push(line);
  }
  if (current.some((l) => l.trim() && !l.trim().startsWith("#"))) {
    docs.push(current.join("\n"));
  }
  return docs;
}
function parseSingleYamlDocument(text) {
  const trimmed = text.trim();
  if (!trimmed) return /* @__PURE__ */ Object.create(null);
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      return toNullProtoDeep(JSON.parse(stripTrailingCommasJson(trimmed)));
    } catch (err) {
      throw new YamlParseError(
        `Invalid JSON-style YAML document (${err instanceof Error ? err.message : "syntax error"}).`
      );
    }
  }
  const lines = tokenize(text);
  if (lines.length === 0) return /* @__PURE__ */ Object.create(null);
  let pos = 0;
  function readBlockScalar(parentIndent, indicator) {
    const folded = indicator.startsWith(">");
    const stripTrailing = indicator.endsWith("-");
    const chunks = [];
    let blockIndent = -1;
    while (pos < lines.length) {
      const line = lines[pos];
      if (line.indent <= parentIndent) break;
      if (blockIndent === -1) blockIndent = line.indent;
      chunks.push(line.raw.slice(Math.min(blockIndent, line.raw.length)));
      pos++;
    }
    const joined = folded ? chunks.join(" ") : chunks.join("\n");
    return stripTrailing ? joined : `${joined}
`;
  }
  function parseBlock(minIndent, depth) {
    if (depth > MAX_YAML_DEPTH) throw new YamlParseError("YAML nesting depth exceeded.");
    if (pos >= lines.length) return null;
    const first = lines[pos];
    if (first.indent < minIndent) return null;
    const blockIndent = first.indent;
    if (first.content === "-" || first.content.startsWith("- ")) {
      return parseSequence(blockIndent, depth);
    }
    if (first.content === "?" || first.content.startsWith("? ") || splitMappingLine(first.content)) {
      return parseMapping(blockIndent, depth);
    }
    pos++;
    return parseScalar(first.content, depth);
  }
  function parseSequence(seqIndent, depth) {
    const result = [];
    while (pos < lines.length) {
      const line = lines[pos];
      if (line.indent < seqIndent) break;
      if (line.indent > seqIndent) {
        throw new YamlParseError(`Unexpected indentation at line ${line.lineNo}.`);
      }
      if (line.content !== "-" && !line.content.startsWith("- ")) break;
      const rest = line.content.slice(1).trim();
      pos++;
      if (!rest) {
        if (pos < lines.length && lines[pos].indent > seqIndent) {
          result.push(parseBlock(seqIndent + 1, depth + 1));
        } else {
          result.push(null);
        }
        continue;
      }
      const inlineMap = splitMappingLine(rest);
      if (inlineMap) {
        const obj = /* @__PURE__ */ Object.create(null);
        const itemIndent = seqIndent + 2;
        if (inlineMap.valueRaw === "|" || inlineMap.valueRaw === "|-" || inlineMap.valueRaw === ">" || inlineMap.valueRaw === ">-") {
          obj[inlineMap.key] = readBlockScalar(itemIndent, inlineMap.valueRaw);
        } else if (inlineMap.valueRaw) {
          obj[inlineMap.key] = parseScalar(inlineMap.valueRaw, depth + 1);
        } else if (pos < lines.length && lines[pos].indent > itemIndent) {
          obj[inlineMap.key] = parseBlock(itemIndent + 1, depth + 1);
        } else {
          obj[inlineMap.key] = null;
        }
        if (pos < lines.length && lines[pos].indent >= itemIndent) {
          const extra = parseMapping(lines[pos].indent, depth + 1);
          Object.assign(obj, extra);
        }
        result.push(obj);
      } else {
        result.push(parseScalar(rest, depth + 1));
      }
    }
    return result;
  }
  function parseMapping(mapIndent, depth) {
    const result = /* @__PURE__ */ Object.create(null);
    while (pos < lines.length) {
      const line = lines[pos];
      if (line.indent < mapIndent) break;
      if (line.indent > mapIndent) {
        throw new YamlParseError(`Unexpected indentation at line ${line.lineNo}.`);
      }
      if (line.content === "-" || line.content.startsWith("- ")) break;
      if (line.content === "?" || line.content.startsWith("? ")) {
        let keyRaw = line.content.slice(1).trim();
        pos++;
        while (pos < lines.length && lines[pos].indent > mapIndent) {
          keyRaw = keyRaw ? `${keyRaw} ${lines[pos].content}` : lines[pos].content;
          pos++;
        }
        const keyScalar = parseScalar(keyRaw, depth + 1);
        const key2 = typeof keyScalar === "string" ? keyScalar : String(keyScalar ?? "");
        if (pos < lines.length && lines[pos].indent === mapIndent && (lines[pos].content === ":" || lines[pos].content.startsWith(": "))) {
          const valLine = lines[pos];
          const afterColon = valLine.content.slice(1).trim();
          pos++;
          if (!afterColon) {
            if (pos < lines.length && lines[pos].indent > mapIndent) {
              result[key2] = parseBlock(mapIndent + 1, depth + 1);
            } else {
              result[key2] = null;
            }
          } else {
            const inlineMap = splitMappingLine(afterColon);
            if (inlineMap) {
              const obj = /* @__PURE__ */ Object.create(null);
              const subIndent = mapIndent + 2;
              if (inlineMap.valueRaw) {
                obj[inlineMap.key] = parseScalar(inlineMap.valueRaw, depth + 1);
              } else if (pos < lines.length && lines[pos].indent > subIndent) {
                obj[inlineMap.key] = parseBlock(subIndent + 1, depth + 1);
              } else {
                obj[inlineMap.key] = null;
              }
              if (pos < lines.length && lines[pos].indent >= subIndent) {
                const extra = parseMapping(lines[pos].indent, depth + 1);
                Object.assign(obj, extra);
              }
              result[key2] = obj;
            } else {
              result[key2] = parseScalar(afterColon, depth + 1);
            }
          }
        } else {
          result[key2] = null;
        }
        continue;
      }
      const split = splitMappingLine(line.content);
      if (!split) {
        throw new YamlParseError(`Expected YAML mapping entry at line ${line.lineNo}.`);
      }
      pos++;
      const { key, valueRaw } = split;
      if (valueRaw === "|" || valueRaw === "|-" || valueRaw === ">" || valueRaw === ">-") {
        result[key] = readBlockScalar(mapIndent, valueRaw);
      } else if (valueRaw) {
        let combined = valueRaw;
        if (combined.startsWith("{") && !combined.endsWith("}") || combined.startsWith("[") && !combined.endsWith("]")) {
          const closer = combined.startsWith("{") ? "}" : "]";
          while (pos < lines.length && !combined.endsWith(closer)) {
            combined = `${combined} ${lines[pos].content}`;
            pos++;
          }
        }
        result[key] = parseScalar(combined, depth + 1);
      } else if (pos < lines.length && lines[pos].indent > mapIndent) {
        result[key] = parseBlock(mapIndent + 1, depth + 1);
      } else if (pos < lines.length && lines[pos].indent === mapIndent && (lines[pos].content === "-" || lines[pos].content.startsWith("- "))) {
        result[key] = parseSequence(mapIndent, depth + 1);
      } else {
        result[key] = null;
      }
    }
    return result;
  }
  return parseBlock(0, 0);
}
function parseYamlDocuments(text) {
  const docTexts = splitYamlDocuments(text);
  if (docTexts.length === 0) return [/* @__PURE__ */ Object.create(null)];
  return docTexts.map(parseSingleYamlDocument);
}
function parseYaml(text) {
  return parseYamlDocuments(text)[0] ?? /* @__PURE__ */ Object.create(null);
}

// packages/core/src/pnpmLockfileParser.ts
function isDefaultRegistry(value) {
  try {
    const url = new URL(value.trim());
    return url.href === "https://registry.npmjs.org/" || url.href === "https://registry.yarnpkg.com/";
  } catch {
    return false;
  }
}
function isObj(v) {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}
function asStr(v) {
  if (typeof v === "string") {
    const t = v.trim();
    return t || void 0;
  }
  if (typeof v === "number" && Number.isFinite(v)) return String(v);
  return void 0;
}
function stripPeerSuffix(key) {
  const parenIdx = key.indexOf("(");
  const withoutParens = parenIdx !== -1 ? key.slice(0, parenIdx) : key;
  const noSlash = withoutParens.startsWith("/") ? withoutParens.slice(1) : withoutParens;
  const searchFrom = noSlash.startsWith("@") ? noSlash.indexOf("/") + 1 : 0;
  const atIdx = searchFrom >= 0 ? noSlash.indexOf("@", searchFrom) : -1;
  if (atIdx === -1) return withoutParens;
  const verPart = noSlash.slice(atIdx + 1);
  if (!verPart.startsWith("http://") && !verPart.startsWith("https://") && !verPart.startsWith("file:") && !verPart.startsWith("git")) {
    const underIdx = verPart.indexOf("_");
    if (underIdx !== -1) {
      const prefix = withoutParens.startsWith("/") ? "/" : "";
      return `${prefix}${noSlash.slice(0, atIdx + 1)}${verPart.slice(0, underIdx)}`;
    }
  }
  return withoutParens;
}
function parsePnpmKey(rawKey) {
  const stripped = stripPeerSuffix(rawKey.trim());
  const noSlash = stripped.startsWith("/") ? stripped.slice(1) : stripped;
  if (noSlash.startsWith("https://") || noSlash.startsWith("http://") || noSlash.startsWith("git+") || noSlash.startsWith("git://") || noSlash.startsWith("github:") || noSlash.startsWith("ssh://") || noSlash.startsWith("file:") || noSlash.startsWith("github.com/")) {
    return { bareRef: noSlash };
  }
  let atIdx;
  if (noSlash.startsWith("@")) {
    const slashIdx = noSlash.indexOf("/");
    if (slashIdx === -1) return { name: noSlash };
    atIdx = noSlash.indexOf("@", slashIdx + 1);
  } else {
    atIdx = noSlash.indexOf("@");
  }
  if (atIdx === -1) return { name: noSlash };
  return {
    name: noSlash.slice(0, atIdx),
    versionOrRef: noSlash.slice(atIdx + 1)
  };
}
function looksLikeNonRegistryRef(ref) {
  if (!ref) return false;
  return ref.startsWith("https://") || ref.startsWith("http://") || ref.startsWith("git+") || ref.startsWith("git://") || ref.startsWith("github:") || ref.startsWith("ssh://") || ref.startsWith("file:") || ref.startsWith("link:") || ref.startsWith("workspace:") || ref.startsWith("patch:") || ref.startsWith("github.com/");
}
function classifyPnpmResolution(pkgKey, pkgObj, claimedName, claimedVersion, parsedKey) {
  const res = isObj(pkgObj.resolution) ? pkgObj.resolution : void 0;
  if (res && ["registry", "tarball", "repo", "directory"].some(
    (key) => key in res && (typeof res[key] !== "string" || !res[key].trim())
  )) throw new LockfileParseError("INVALID_STRUCTURE", "Invalid pnpm resolution source.");
  const integrity = res ? asStr(res.integrity) : void 0;
  const resType = res ? asStr(res.type) : void 0;
  const tarball = res ? asStr(res.tarball) : void 0;
  const repo = res ? asStr(res.repo) : void 0;
  const commit = res ? asStr(res.commit) : void 0;
  const directory = res ? asStr(res.directory) : void 0;
  if (resType === "git" || repo) {
    const rawResolved = repo ? commit ? `${repo}#${commit}` : repo : parsedKey.bareRef ?? pkgKey;
    return { sourceType: "git", rawResolved, integrity };
  }
  if (resType === "directory" || directory) {
    const rawResolved = directory ? directory.startsWith("file:") ? directory : `file:${directory}` : void 0;
    return { sourceType: "file", rawResolved, integrity };
  }
  if (tarball) {
    const sourceType = classifyResolvedUrl(tarball);
    return {
      sourceType,
      rawResolved: tarball,
      integrity,
      verifyTarballUrl: sourceType === "registry"
    };
  }
  const keyRef = parsedKey.bareRef ?? (looksLikeNonRegistryRef(parsedKey.versionOrRef) ? parsedKey.versionOrRef : void 0);
  if (keyRef) {
    const normalizedRef = keyRef.startsWith("github.com/") ? `https://${keyRef}` : keyRef;
    const sourceType = classifyResolvedUrl(normalizedRef);
    return {
      sourceType,
      rawResolved: normalizedRef,
      integrity,
      verifyTarballUrl: sourceType === "registry"
    };
  }
  if (typeof res?.registry === "string" && !isDefaultRegistry(res.registry)) {
    return { sourceType: "private-registry", rawResolved: res.registry, integrity };
  }
  if (integrity && isValidNpmPackageName(claimedName) && isValidPackageVersion(claimedVersion)) {
    return {
      sourceType: "registry",
      rawResolved: canonicalRegistryTarballUrl(claimedName, claimedVersion),
      integrity,
      verifyTarballUrl: false
    };
  }
  return { sourceType: "unknown", integrity };
}
function collectImporterSections(importer) {
  const out = [];
  if (isObj(importer.dependencies)) out.push({ section: "prod", deps: importer.dependencies });
  if (isObj(importer.optionalDependencies)) out.push({ section: "optional", deps: importer.optionalDependencies });
  if (isObj(importer.devDependencies)) out.push({ section: "dev", deps: importer.devDependencies });
  return out;
}
function parseImporterDepValue(rawVal) {
  if (isObj(rawVal)) {
    return {
      specifier: asStr(rawVal.specifier),
      version: asStr(rawVal.version)
    };
  }
  const strVal = asStr(rawVal);
  return { version: strVal };
}
function resolvePnpmChildKey(childName, childVal, knownKeys, major) {
  if (knownKeys.has(childVal)) return childVal;
  if (major === 6) {
    const withSlash = `/${childName}@${childVal}`;
    if (knownKeys.has(withSlash)) return withSlash;
    if (childVal.startsWith("/") && knownKeys.has(childVal)) return childVal;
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
  return void 0;
}
function parsePnpmLock(rawText, fileName = "pnpm-lock.yaml") {
  assertLockfileByteSize(rawText);
  let docs;
  try {
    docs = parseYamlDocuments(rawText);
  } catch (err) {
    throw new LockfileParseError(
      "INVALID_YAML",
      `Could not parse pnpm lockfile as valid YAML (${err instanceof YamlParseError ? err.message : "syntax error"}).`
    );
  }
  const objDocs = docs.filter(isObj);
  if (objDocs.length === 0) {
    throw new LockfileParseError("INVALID_STRUCTURE", "pnpm lockfile root must be a YAML mapping.");
  }
  const parsed = objDocs[objDocs.length - 1];
  const rawVersion = parsed.lockfileVersion;
  const versionStr = typeof rawVersion === "string" ? rawVersion.trim() : typeof rawVersion === "number" && Number.isFinite(rawVersion) ? String(rawVersion) : "";
  let major;
  if (/^6(?:\.\d+)*$/.test(versionStr)) {
    major = 6;
  } else if (/^9(?:\.\d+)*$/.test(versionStr)) {
    major = 9;
  } else {
    const found = versionStr ? `version ${sanitizeText(versionStr).slice(0, 40)}` : "an unrecognized format";
    throw new LockfileParseError(
      "UNSUPPORTED_VERSION",
      `Unsupported pnpm lockfile format (${found}). ${BRAND.name} supports pnpm-lock.yaml versions 6 and 9.`
    );
  }
  for (const section of ["packages", "snapshots", "importers"]) {
    const records = parsed[section];
    if (records !== void 0 && (!isObj(records) || Object.values(records).some((v) => !isObj(v)))) {
      throw new LockfileParseError("INVALID_STRUCTURE", `Invalid pnpm ${section} mapping.`);
    }
  }
  const rawPackages = isObj(parsed.packages) ? parsed.packages : /* @__PURE__ */ Object.create(null);
  const rawSnapshots = major === 9 && isObj(parsed.snapshots) ? parsed.snapshots : void 0;
  const packageKeys = Object.keys(rawPackages).sort();
  const snapshotKeys = rawSnapshots ? Object.keys(rawSnapshots).sort() : [];
  const totalCount = Math.max(packageKeys.length, snapshotKeys.length);
  if (totalCount > MAX_PACKAGE_ENTRIES) {
    throw new LockfileParseError(
      "TOO_MANY_DEPENDENCIES",
      `Lockfile contains ${totalCount.toLocaleString()} entries, which exceeds the ${MAX_PACKAGE_ENTRIES.toLocaleString()} entry limit.`
    );
  }
  const importers = /* @__PURE__ */ Object.create(null);
  if (isObj(parsed.importers)) {
    for (const impKey of Object.keys(parsed.importers).sort()) {
      const imp = parsed.importers[impKey];
      if (isObj(imp)) importers[impKey] = imp;
    }
  } else if (isObj(parsed.dependencies) || isObj(parsed.devDependencies) || isObj(parsed.optionalDependencies)) {
    importers["."] = parsed;
  }
  const nodeMap = /* @__PURE__ */ new Map();
  if (major === 9 && rawSnapshots) {
    const matchedPkgKeys = /* @__PURE__ */ new Set();
    for (const snapKey of snapshotKeys) {
      const snapVal = rawSnapshots[snapKey];
      const snapObj = isObj(snapVal) ? snapVal : /* @__PURE__ */ Object.create(null);
      const basePkgKey = rawPackages[snapKey] !== void 0 ? snapKey : stripPeerSuffix(snapKey);
      const pkgVal = rawPackages[basePkgKey];
      const pkgObj = isObj(pkgVal) ? pkgVal : /* @__PURE__ */ Object.create(null);
      if (pkgVal !== void 0) matchedPkgKeys.add(basePkgKey);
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
  const rawEntries = [];
  const pathEdges = [];
  const prodPathEdges = [];
  const optPathEdges = [];
  const warnings = [];
  const directByNode = /* @__PURE__ */ new Map();
  const prodRoots = /* @__PURE__ */ new Set();
  const optRoots = /* @__PURE__ */ new Set();
  const devRoots = /* @__PURE__ */ new Set();
  const workspacePaths = /* @__PURE__ */ new Set();
  for (const impPath of Object.keys(importers).sort()) {
    if (impPath !== ".") {
      workspacePaths.add(impPath);
      rawEntries.push({
        path: impPath,
        claimedName: impPath,
        claimedVersion: "local",
        sourceType: "local"
      });
    }
  }
  for (const impPath of Object.keys(importers).sort()) {
    const importer = importers[impPath];
    for (const { section, deps } of collectImporterSections(importer)) {
      for (const depName of Object.keys(deps).sort()) {
        const { specifier, version } = parseImporterDepValue(deps[depName]);
        if (!version) continue;
        if (version.startsWith("link:")) {
          const linkTarget = version.slice("link:".length);
          const linkPath = impPath === "." ? `link:${depName}` : `${impPath}/link:${depName}`;
          rawEntries.push({
            path: linkPath,
            claimedName: depName,
            claimedVersion: "local",
            sourceType: "local",
            rawResolved: version,
            direct: true,
            specifier,
            dev: section === "dev",
            optional: section === "optional"
          });
          if (impPath !== ".") pathEdges.push([impPath, linkPath]);
          const normalizedTarget = linkTarget.replace(/^\.\//, "");
          if (workspacePaths.has(normalizedTarget)) {
            pathEdges.push([linkPath, normalizedTarget]);
          }
          continue;
        }
        const targetNode = resolvePnpmChildKey(depName, version, knownNodeKeys, major);
        if (!targetNode) continue;
        let info = directByNode.get(targetNode);
        if (!info) {
          info = { specifier, aliases: /* @__PURE__ */ new Set() };
          directByNode.set(targetNode, info);
        } else if (!info.specifier && specifier) {
          info.specifier = specifier;
        }
        info.aliases.add(depName);
        if (section === "prod") prodRoots.add(targetNode);
        else if (section === "optional") optRoots.add(targetNode);
        else devRoots.add(targetNode);
        if (impPath !== ".") pathEdges.push([impPath, targetNode]);
      }
    }
  }
  const nodeProdChildren = /* @__PURE__ */ new Map();
  const nodeOptChildren = /* @__PURE__ */ new Map();
  const aliasesByNode = /* @__PURE__ */ new Map();
  for (const [nodeKey, { snapObj }] of nodeMap) {
    const prodKids = [];
    const optKids = [];
    const depsObj = snapObj && isObj(snapObj.dependencies) ? snapObj.dependencies : void 0;
    const optObj = snapObj && isObj(snapObj.optionalDependencies) ? snapObj.optionalDependencies : void 0;
    if (depsObj) {
      for (const childName of Object.keys(depsObj).sort()) {
        const childVal = asStr(depsObj[childName]);
        if (!childVal || childVal.startsWith("link:")) continue;
        const target = resolvePnpmChildKey(childName, childVal, knownNodeKeys, major);
        if (!target) continue;
        prodKids.push(target);
        pathEdges.push([nodeKey, target]);
        prodPathEdges.push([nodeKey, target]);
        let al = aliasesByNode.get(target);
        if (!al) {
          al = /* @__PURE__ */ new Set();
          aliasesByNode.set(target, al);
        }
        al.add(childName);
      }
    }
    if (optObj) {
      for (const childName of Object.keys(optObj).sort()) {
        const childVal = asStr(optObj[childName]);
        if (!childVal || childVal.startsWith("link:")) continue;
        const target = resolvePnpmChildKey(childName, childVal, knownNodeKeys, major);
        if (!target) continue;
        optKids.push(target);
        pathEdges.push([nodeKey, target]);
        optPathEdges.push([nodeKey, target]);
        let al = aliasesByNode.get(target);
        if (!al) {
          al = /* @__PURE__ */ new Set();
          aliasesByNode.set(target, al);
        }
        al.add(childName);
      }
    }
    if (prodKids.length > 0) nodeProdChildren.set(nodeKey, prodKids);
    if (optKids.length > 0) nodeOptChildren.set(nodeKey, optKids);
  }
  const reachableProd = /* @__PURE__ */ new Set();
  const reachableOpt = /* @__PURE__ */ new Set();
  const reachableDev = /* @__PURE__ */ new Set();
  if (major === 9) {
    const walk = (seeds, visited, followOptInto) => {
      const queue = Array.from(seeds);
      for (const s of queue) visited.add(s);
      let head = 0;
      while (head < queue.length) {
        const cur = queue[head++];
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
    walk(/* @__PURE__ */ new Set([...optRoots, ...reachableOpt]), reachableOpt);
    walk(devRoots, reachableDev);
  }
  for (const [nodeKey, { pkgKey, pkgObj, snapObj }] of nodeMap) {
    const parsedKey = parsePnpmKey(pkgKey);
    const explicitName = asStr(pkgObj.name);
    const explicitVersion = asStr(pkgObj.version);
    let claimedName = explicitName ?? parsedKey.name ?? "[unknown]";
    const claimedVersion = explicitVersion ?? (parsedKey.versionOrRef && !looksLikeNonRegistryRef(parsedKey.versionOrRef) ? parsedKey.versionOrRef : "");
    const { sourceType, rawResolved, integrity, verifyTarballUrl } = classifyPnpmResolution(
      pkgKey,
      pkgObj,
      claimedName,
      claimedVersion,
      parsedKey
    );
    const extraAliases = [];
    if (!explicitName && sourceType === "registry" && rawResolved && looksLikeNonRegistryRef(parsedKey.versionOrRef)) {
      const tarball = parseRegistryTarballUrl(rawResolved);
      if (tarball && tarball.name !== claimedName) {
        extraAliases.push(claimedName);
        claimedName = tarball.name;
      }
    }
    const directInfo = directByNode.get(nodeKey);
    const allReferencedNames = /* @__PURE__ */ new Set([
      ...directInfo?.aliases ?? [],
      ...aliasesByNode.get(nodeKey) ?? [],
      ...extraAliases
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
      direct: directInfo !== void 0,
      specifier: directInfo?.specifier,
      dev,
      optional,
      devOptional,
      aliasNames,
      hasInstallScriptInLockfile: hasInstallScript,
      unresolvedKind: sourceType === "unknown" && !rawResolved ? aliasNames.length > 0 ? "alias" : "no-resolved" : void 0
    });
  }
  const baseFileName = fileName.split(/[\\/]/).pop() ?? fileName;
  const projectName = baseFileName.replace(/\.(?:ya?ml|json)$/i, "") || "pnpm-project";
  return finalizeNormalizedLockfile({
    projectName,
    lockfileFormat: "pnpm",
    lockfileVersion: versionStr,
    fileName,
    rawEntries,
    pathEdges,
    prodDirectPaths: prodRoots,
    optDirectPaths: optRoots,
    prodPathEdges,
    optPathEdges,
    warnings
  });
}

// packages/core/src/yarnLockfileParser.ts
function isObj2(v) {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}
function asStr2(v) {
  if (typeof v === "string") {
    const t = v.trim();
    return t || void 0;
  }
  if (typeof v === "number" && Number.isFinite(v)) return String(v);
  return void 0;
}
function splitYarnDescriptors(raw) {
  const out = [];
  let start = 0;
  let quote = null;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (quote) {
      if (ch === "\\") i++;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === ",") {
      const part = unquoteYarnToken(raw.slice(start, i).trim());
      if (part) out.push(part);
      start = i + 1;
    }
  }
  const tail = unquoteYarnToken(raw.slice(start).trim());
  if (tail) out.push(tail);
  return out;
}
function unquoteYarnToken(token) {
  const t = token.trim();
  if (t.length >= 2 && t[0] === '"' && t[t.length - 1] === '"') {
    try {
      return JSON.parse(t);
    } catch {
      return t.slice(1, -1);
    }
  }
  if (t.length >= 2 && t[0] === "'" && t[t.length - 1] === "'") {
    return t.slice(1, -1).replace(/''/g, "'");
  }
  return t;
}
function parseYarnDescriptor(descriptor) {
  const trimmed = descriptor.trim();
  let atIdx;
  if (trimmed.startsWith("@")) {
    const slashIdx = trimmed.indexOf("/");
    atIdx = slashIdx !== -1 ? trimmed.indexOf("@", slashIdx + 1) : -1;
  } else {
    atIdx = trimmed.indexOf("@");
  }
  if (atIdx === -1) {
    return { depName: trimmed, actualName: trimmed, range: "" };
  }
  const depName = trimmed.slice(0, atIdx);
  const range = trimmed.slice(atIdx + 1);
  if (range.startsWith("npm:")) {
    const inner = range.slice("npm:".length);
    let innerAt;
    if (inner.startsWith("@")) {
      const slash = inner.indexOf("/");
      innerAt = slash !== -1 ? inner.indexOf("@", slash + 1) : -1;
    } else {
      innerAt = inner.indexOf("@");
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
function inferDirectEntries(entries, pathEdges, rootCandidatePaths) {
  const nonLocalPaths = entries.filter((e) => e.sourceType !== "local").map((e) => e.path).sort();
  const inDegree = /* @__PURE__ */ new Map();
  const adj = /* @__PURE__ */ new Map();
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
  const directPaths = /* @__PURE__ */ new Set();
  for (const p of nonLocalPaths) {
    if ((inDegree.get(p) ?? 0) === 0 || rootCandidatePaths.has(p)) {
      directPaths.add(p);
      entryByPath.get(p).direct = true;
    }
  }
  const reachable = /* @__PURE__ */ new Set();
  const bfs = (seeds) => {
    const q = Array.from(seeds);
    for (const s of q) reachable.add(s);
    let head = 0;
    while (head < q.length) {
      const cur = q[head++];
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
      entryByPath.get(p).direct = true;
      bfs([p]);
    }
  }
}
function parseYarnV1KeyVal(line) {
  const trimmed = line.trim();
  if (!trimmed) return void 0;
  if (trimmed[0] === '"') {
    let i = 1;
    while (i < trimmed.length) {
      if (trimmed[i] === "\\") i += 2;
      else if (trimmed[i] === '"') break;
      else i++;
    }
    if (i >= trimmed.length) return void 0;
    const key2 = unquoteYarnToken(trimmed.slice(0, i + 1));
    const rest = trimmed.slice(i + 1).trim();
    if (!rest) return void 0;
    return [key2, unquoteYarnToken(rest)];
  }
  const spaceIdx = trimmed.search(/\s/);
  if (spaceIdx === -1) return void 0;
  const key = trimmed.slice(0, spaceIdx);
  const val = unquoteYarnToken(trimmed.slice(spaceIdx + 1).trim());
  return [key, val];
}
function parseYarnV1Blocks(rawText) {
  const cleaned = rawText.startsWith("\uFEFF") ? rawText.slice(1) : rawText;
  const lines = cleaned.split(/\r?\n/);
  const blocks = [];
  const seen = /* @__PURE__ */ new Set();
  let current = null;
  let subSection = null;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) {
      if (!trimmed) {
        current = null;
        subSection = null;
      }
      continue;
    }
    let indent = 0;
    while (indent < line.length && line[indent] === " ") indent++;
    if (indent === 0) {
      if (!trimmed.endsWith(":")) {
        throw new LockfileParseError(
          "INVALID_STRUCTURE",
          `Invalid Yarn v1 lockfile header at line ${i + 1}.`
        );
      }
      const header = trimmed.slice(0, -1).trim();
      const descriptors = splitYarnDescriptors(header);
      if (descriptors.length === 0) {
        throw new LockfileParseError(
          "INVALID_STRUCTURE",
          `Empty Yarn v1 lockfile descriptor header at line ${i + 1}.`
        );
      }
      for (const descriptor of descriptors) {
        if (seen.has(descriptor)) {
          throw new LockfileParseError("INVALID_STRUCTURE", "Duplicate Yarn Classic descriptor.");
        }
        seen.add(descriptor);
      }
      current = {
        descriptors,
        dependencies: /* @__PURE__ */ Object.create(null),
        optionalDependencies: /* @__PURE__ */ Object.create(null)
      };
      subSection = null;
      blocks.push(current);
      if (blocks.length > MAX_PACKAGE_ENTRIES) {
        throw new LockfileParseError(
          "TOO_MANY_DEPENDENCIES",
          `Lockfile exceeds the ${MAX_PACKAGE_ENTRIES.toLocaleString()} entry limit.`
        );
      }
      continue;
    }
    if (!current) {
      throw new LockfileParseError(
        "INVALID_STRUCTURE",
        `Unexpected indented line ${i + 1} outside Yarn v1 entry.`
      );
    }
    if (indent <= 2) {
      subSection = null;
      if (trimmed === "dependencies:") {
        subSection = "dependencies";
        continue;
      }
      if (trimmed === "optionalDependencies:") {
        subSection = "optionalDependencies";
        continue;
      }
      const kv = parseYarnV1KeyVal(trimmed);
      if (!kv) continue;
      const [k, v] = kv;
      if ((k === "version" || k === "resolved" || k === "integrity") && current[k] !== void 0) {
        throw new LockfileParseError("INVALID_STRUCTURE", "Duplicate Yarn Classic package field.");
      }
      if (k === "version") current.version = v;
      else if (k === "resolved") current.resolved = v;
      else if (k === "integrity") current.integrity = v;
    } else if (subSection) {
      const kv = parseYarnV1KeyVal(trimmed);
      if (kv) current[subSection][kv[0]] = kv[1];
    }
  }
  return blocks;
}
function parseYarnClassic(rawText, fileName) {
  const blocks = parseYarnV1Blocks(rawText);
  if (!blocks.length && !/^# yarn lockfile v1\s*$/m.test(rawText)) {
    throw new LockfileParseError("INVALID_STRUCTURE", "Expected Yarn Classic lockfile entries.");
  }
  const rawEntries = [];
  const pathEdges = [];
  const descriptorToPath = /* @__PURE__ */ new Map();
  const referencedDescriptors = /* @__PURE__ */ new Set();
  const blockPathList = [];
  const versionCounts = /* @__PURE__ */ new Map();
  const parsedBlocks = blocks.map((block) => {
    const sortedDescriptors = [...block.descriptors].sort();
    const parsedDescs = sortedDescriptors.map(parseYarnDescriptor);
    const primary = parsedDescs[0];
    const claimedName = primary.actualName;
    const claimedVersion = block.version?.trim() || "unknown";
    const baseId = `${claimedName}@${claimedVersion}`;
    versionCounts.set(baseId, (versionCounts.get(baseId) ?? 0) + 1);
    return { block, sortedDescriptors, parsedDescs, claimedName, claimedVersion, baseId };
  });
  for (const item of parsedBlocks) {
    const { block, sortedDescriptors, parsedDescs, claimedName, claimedVersion, baseId } = item;
    const needsDisambig = (versionCounts.get(baseId) ?? 0) > 1;
    const entryPath = needsDisambig ? `yarn:${baseId}#${sortedDescriptors[0]}` : `yarn:${baseId}`;
    for (const d of sortedDescriptors) descriptorToPath.set(d, entryPath);
    blockPathList.push({ block, path: entryPath });
    let integrity = block.integrity?.trim() || void 0;
    const rawResolved = block.resolved?.trim() || void 0;
    if (!integrity && rawResolved) {
      const hashIdx = rawResolved.lastIndexOf("#");
      if (hashIdx !== -1) {
        const sri = hexSha1ToSri(rawResolved.slice(hashIdx + 1));
        if (sri) integrity = sri;
      }
    }
    let sourceType;
    if (rawResolved) {
      sourceType = classifyResolvedUrl(rawResolved);
    } else {
      const range = parsedDescs[0]?.range ?? "";
      if (range.startsWith("workspace:") || range.startsWith("link:")) sourceType = "local";
      else if (range.startsWith("file:")) sourceType = "file";
      else if (range.startsWith("git+") || range.startsWith("git://") || range.startsWith("github:") || range.startsWith("ssh://")) {
        sourceType = "git";
      } else {
        sourceType = "unknown";
      }
    }
    const aliasNames = Array.from(
      new Set(parsedDescs.map((d) => d.aliasName).filter((a) => Boolean(a)))
    );
    rawEntries.push({
      path: entryPath,
      claimedName,
      claimedVersion,
      sourceType,
      rawResolved,
      integrity,
      verifyTarballUrl: sourceType === "registry",
      aliasNames,
      specifier: parsedDescs[0]?.range || void 0,
      unresolvedKind: sourceType === "unknown" && !rawResolved ? aliasNames.length > 0 ? "alias" : "no-resolved" : void 0
    });
  }
  for (const { block, path: fromPath } of blockPathList) {
    for (const depMap of [block.dependencies, block.optionalDependencies]) {
      for (const childName of Object.keys(depMap).sort()) {
        const range = depMap[childName];
        const desc = `${childName}@${range}`;
        referencedDescriptors.add(desc);
        const toPath = descriptorToPath.get(desc);
        if (toPath) pathEdges.push([fromPath, toPath]);
      }
    }
  }
  const rootCandidates = /* @__PURE__ */ new Set();
  for (const { block, path: entryPath } of blockPathList) {
    if (block.descriptors.some((d) => !referencedDescriptors.has(d))) {
      rootCandidates.add(entryPath);
    }
  }
  inferDirectEntries(rawEntries, pathEdges, rootCandidates);
  const baseFileName = fileName.split(/[\\/]/).pop() ?? fileName;
  return finalizeNormalizedLockfile({
    projectName: baseFileName.replace(/\.lock$/i, "") || "yarn-project",
    lockfileFormat: "yarn-classic",
    lockfileVersion: 1,
    fileName,
    rawEntries,
    pathEdges
  });
}
function splitBerryLocator(resolution) {
  const trimmed = resolution.trim();
  let atIdx;
  if (trimmed.startsWith("@")) {
    const slashIdx = trimmed.indexOf("/");
    atIdx = slashIdx !== -1 ? trimmed.indexOf("@", slashIdx + 1) : -1;
  } else {
    atIdx = trimmed.indexOf("@");
  }
  if (atIdx === -1) return { name: trimmed, locator: "" };
  return { name: trimmed.slice(0, atIdx), locator: trimmed.slice(atIdx + 1) };
}
function classifyBerryResolution(resolution, claimedName, claimedVersion, linkType, depth = 0) {
  if (depth >= 8) throw new LockfileParseError("INVALID_STRUCTURE", "Too many nested Yarn locators.");
  const normalize = (value) => value.replace(/^[a-z+.-]+:/i, (scheme) => scheme.toLowerCase());
  const locator = normalize(splitBerryLocator(resolution).locator);
  if (locator.startsWith("virtual:")) {
    const hash = locator.indexOf("#");
    if (hash < 0 || hash === locator.length - 1) {
      throw new LockfileParseError("INVALID_STRUCTURE", "Invalid Yarn virtual locator.");
    }
    return classifyBerryResolution(
      claimedName + "@" + locator.slice(hash + 1),
      claimedName,
      claimedVersion,
      linkType,
      depth + 1
    );
  }
  if (locator.startsWith("npm:") && locator.includes("::")) {
    const params = new URLSearchParams(locator.slice(locator.indexOf("::") + 2));
    const urls = params.getAll("__archiveUrl");
    if (params.size !== 1 || urls.length !== 1 || !/^https?:\/\//i.test(urls[0])) {
      throw new LockfileParseError("INVALID_STRUCTURE", "Unsupported Yarn npm archive parameters.");
    }
    const rawResolved = normalize(urls[0]);
    const sourceType = classifyResolvedUrl(rawResolved);
    return { sourceType, rawResolved, verifyTarballUrl: sourceType === "registry" };
  }
  if (locator.startsWith("workspace:") || locator.startsWith("link:") || linkType === "soft") {
    return { sourceType: "local", rawResolved: locator || void 0 };
  }
  if (locator.startsWith("patch:")) {
    const hashIdx = locator.indexOf("#");
    const encodedInner = hashIdx !== -1 ? locator.slice("patch:".length, hashIdx) : locator.slice("patch:".length);
    const patchTarget = hashIdx !== -1 ? locator.slice(hashIdx + 1) : "";
    if (/^(?:~|optional!)?builtin<[^>]+>(?:::.*)?$/.test(patchTarget)) {
      let decodedInner;
      try {
        decodedInner = decodeURIComponent(encodedInner);
      } catch {
        throw new LockfileParseError("INVALID_STRUCTURE", "Invalid Yarn patch locator.");
      }
      const inner = splitBerryLocator(decodedInner);
      if (inner.name !== claimedName || !inner.locator) {
        throw new LockfileParseError("INVALID_STRUCTURE", "Ambiguous Yarn patch identity.");
      }
      return classifyBerryResolution(decodedInner, claimedName, claimedVersion, linkType, depth + 1);
    }
    const file = patchTarget.split("::", 1)[0];
    return { sourceType: "file", rawResolved: /^[a-z0-9._/-]+$/i.test(file) ? "file:" + file : "file:[redacted]" };
  }
  if (locator.startsWith("file:") || locator.startsWith("portal:")) {
    return { sourceType: "file", rawResolved: locator };
  }
  if (locator.startsWith("git+") || locator.startsWith("git://") || locator.startsWith("github:") || locator.startsWith("ssh://") || locator.includes("#commit=") || /\.git(?:#|$)/i.test(locator)) {
    return { sourceType: "git", rawResolved: locator };
  }
  if (locator.startsWith("https://") || locator.startsWith("http://")) {
    const sourceType = classifyResolvedUrl(locator);
    return {
      sourceType,
      rawResolved: locator,
      verifyTarballUrl: sourceType === "registry"
    };
  }
  if (locator.startsWith("npm:")) {
    const npmVer = locator.slice("npm:".length);
    const ver = npmVer || claimedVersion;
    if (isValidNpmPackageName(claimedName) && isValidPackageVersion(ver)) {
      return {
        sourceType: "registry",
        rawResolved: canonicalRegistryTarballUrl(claimedName, ver),
        verifyTarballUrl: false
      };
    }
    return { sourceType: "unknown" };
  }
  if (!locator) return { sourceType: "unknown" };
  return { sourceType: classifyResolvedUrl(locator), rawResolved: locator };
}
function parseBerryChecksum(raw) {
  if (!raw) return void 0;
  const trimmed = raw.trim();
  if (!trimmed) return void 0;
  const slashIdx = trimmed.indexOf("/");
  const hexPart = slashIdx !== -1 ? trimmed.slice(slashIdx + 1) : trimmed;
  const sri = hexSha512ToSri(hexPart);
  if (sri) return sri;
  if (trimmed.includes("-")) return trimmed;
  return void 0;
}
function parseYarnBerry(rawText, fileName) {
  let parsed;
  try {
    parsed = parseYaml(rawText);
  } catch (err) {
    throw new LockfileParseError(
      "INVALID_YAML",
      `Could not parse Yarn Berry lockfile as valid YAML (${err instanceof YamlParseError ? err.message : "syntax error"}).`
    );
  }
  if (!isObj2(parsed) || !isObj2(parsed.__metadata)) {
    throw new LockfileParseError(
      "INVALID_STRUCTURE",
      'Yarn Berry lockfile is missing the "__metadata" object.'
    );
  }
  const metaVersion = asStr2(parsed.__metadata.version);
  if (!metaVersion) {
    throw new LockfileParseError(
      "UNSUPPORTED_VERSION",
      'Yarn Berry lockfile is missing "__metadata.version".'
    );
  }
  const topKeys = Object.keys(parsed).filter((k) => k !== "__metadata").sort();
  if (topKeys.length > MAX_PACKAGE_ENTRIES) {
    throw new LockfileParseError(
      "TOO_MANY_DEPENDENCIES",
      `Lockfile contains ${topKeys.length.toLocaleString()} entries, which exceeds the ${MAX_PACKAGE_ENTRIES.toLocaleString()} entry limit.`
    );
  }
  const rawEntries = [];
  const pathEdges = [];
  const descriptorToPath = /* @__PURE__ */ new Map();
  const referencedDescriptors = /* @__PURE__ */ new Set();
  const berryItems = [];
  const baseFileName = fileName.split(/[\\/]/).pop() ?? fileName;
  let projectName = baseFileName.replace(/\.lock$/i, "") || "yarn-project";
  let projectVersion;
  for (const rawKey of topKeys) {
    const val = parsed[rawKey];
    const descriptors = splitYarnDescriptors(rawKey).sort();
    if (!isObj2(val) || !descriptors.length) {
      throw new LockfileParseError("INVALID_STRUCTURE", "Malformed Yarn Berry package entry.");
    }
    const resolution = asStr2(val.resolution) ?? descriptors[0];
    const { name: resName, locator } = splitBerryLocator(resolution);
    const parsedDescs = descriptors.map(parseYarnDescriptor);
    const claimedName = resName || parsedDescs[0].actualName;
    const claimedVersion = asStr2(val.version) ?? "unknown";
    const linkType = asStr2(val.linkType);
    const { sourceType, rawResolved, verifyTarballUrl } = classifyBerryResolution(
      resolution,
      claimedName,
      claimedVersion,
      linkType
    );
    const isRootWorkspace = locator === "workspace:.";
    if (isRootWorkspace && claimedName) {
      projectName = claimedName;
      if (claimedVersion !== "0.0.0-use.local" && claimedVersion !== "unknown") {
        projectVersion = claimedVersion;
      }
    }
    const entryPath = resolution;
    for (const d of descriptors) descriptorToPath.set(d, entryPath);
    berryItems.push({ descriptors, obj: val, path: entryPath, isWorkspace: sourceType === "local" });
    const integrity = parseBerryChecksum(asStr2(val.checksum));
    const aliasNames = Array.from(
      new Set(
        parsedDescs.map((d) => d.aliasName ?? (d.depName !== claimedName ? d.depName : void 0)).filter((a) => Boolean(a))
      )
    );
    rawEntries.push({
      path: entryPath,
      claimedName,
      claimedVersion: sourceType === "local" && claimedVersion === "0.0.0-use.local" ? "local" : claimedVersion,
      sourceType,
      rawResolved,
      integrity,
      verifyTarballUrl,
      aliasNames,
      unresolvedKind: sourceType === "unknown" && !rawResolved ? aliasNames.length > 0 ? "alias" : "no-resolved" : void 0
    });
  }
  const entryByPath = new Map(rawEntries.map((e) => [e.path, e]));
  let hasWorkspaceEntries = false;
  const resolveBerryChild = (childName, childRange) => {
    const candidates = [
      `${childName}@${childRange}`,
      childRange.includes(":") ? "" : `${childName}@npm:${childRange}`
    ].filter(Boolean);
    for (const cand of candidates) {
      const hit = descriptorToPath.get(cand);
      if (hit) {
        referencedDescriptors.add(cand);
        return hit;
      }
    }
    return void 0;
  };
  for (const item of berryItems) {
    if (item.isWorkspace) hasWorkspaceEntries = true;
    const sections = [item.obj.dependencies, item.obj.optionalDependencies, item.obj.peerDependencies];
    for (const sec of sections) {
      if (!isObj2(sec)) continue;
      for (const childName of Object.keys(sec).sort()) {
        const range = asStr2(sec[childName]);
        if (!range) continue;
        const toPath = resolveBerryChild(childName, range);
        if (!toPath) continue;
        if (item.isWorkspace) {
          const targetEntry = entryByPath.get(toPath);
          if (targetEntry && targetEntry.sourceType !== "local") {
            targetEntry.direct = true;
            targetEntry.specifier ??= range;
          }
        }
        pathEdges.push([item.path, toPath]);
      }
    }
  }
  if (!hasWorkspaceEntries) {
    const rootCandidates = /* @__PURE__ */ new Set();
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
    lockfileFormat: "yarn-berry",
    lockfileVersion: /^\d+$/.test(metaVersion) ? Number(metaVersion) : sanitizeText(metaVersion).slice(0, 40),
    fileName,
    rawEntries,
    pathEdges
  });
}
function isYarnBerryContent(rawText) {
  const cleaned = rawText.startsWith("\uFEFF") ? rawText.slice(1) : rawText;
  return /(?:^|\r?\n)__metadata:\s*(?:\r?\n|$)/.test(cleaned);
}
function parseYarnLock(rawText, fileName = "yarn.lock") {
  assertLockfileByteSize(rawText);
  if (isYarnBerryContent(rawText)) {
    return parseYarnBerry(rawText, fileName);
  }
  return parseYarnClassic(rawText, fileName);
}

// packages/core/src/lockfileParser.ts
function extractNameFromPath(pkgPath) {
  const marker = "node_modules/";
  const idx = pkgPath.lastIndexOf(marker);
  if (idx === -1) return void 0;
  const tail = pkgPath.slice(idx + marker.length);
  if (!tail) return void 0;
  return tail;
}
function isDirectPath(pkgPath) {
  if (!pkgPath.startsWith("node_modules/")) return false;
  const rest = pkgPath.slice("node_modules/".length);
  if (rest.startsWith("@")) {
    const parts = rest.split("/");
    return parts.length === 2 && Boolean(parts[0]) && Boolean(parts[1]);
  }
  return !rest.includes("/");
}
function classifySourceType(pkgPath, entry) {
  if (entry.link === true) return "local";
  if (!pkgPath.includes("node_modules/")) return "local";
  const resolved = typeof entry.resolved === "string" ? entry.resolved.trim() : "";
  if (resolved) {
    if (resolved.startsWith("file:")) return "file";
    if (resolved.startsWith("git+") || resolved.startsWith("git://") || resolved.startsWith("github:") || resolved.startsWith("ssh://") || resolved.endsWith(".git")) {
      return "git";
    }
    if (resolved.startsWith("https://") || resolved.startsWith("http://")) {
      return isPublicNpmRegistryUrl(resolved) ? "registry" : "private-registry";
    }
  }
  return "unknown";
}
function parentPath(pkgPath) {
  const idx = pkgPath.lastIndexOf("/node_modules/");
  return idx === -1 ? "" : pkgPath.slice(0, idx);
}
function isBundledEntry(entry) {
  return entry?.inBundle === true || entry?.bundled === true;
}
function declaresBundleDependencies(entry) {
  const list = entry?.bundleDependencies ?? entry?.bundledDependencies;
  return list === true || Array.isArray(list) && list.length > 0;
}
var UNRESOLVED_RANK2 = {
  "bundled-public": 0,
  alias: 1,
  "no-resolved": 2,
  "bundled-unknown": 3,
  "bundled-nonpublic": 4
};
function unresolvedKindAt(entry, rawEntryByPath, entryByPath) {
  if (isBundledEntry(rawEntryByPath.get(entry.path))) {
    let bundler = parentPath(entry.path);
    while (bundler.includes("node_modules/") && isBundledEntry(rawEntryByPath.get(bundler))) {
      const bundlerRaw = rawEntryByPath.get(bundler);
      const bundlerEntry = entryByPath.get(bundler);
      if (declaresBundleDependencies(bundlerRaw) && bundlerEntry?.resolvedUrl) {
        break;
      }
      bundler = parentPath(bundler);
    }
    if (!bundler.includes("node_modules/")) return "bundled-unknown";
    const parent = entryByPath.get(bundler);
    if (!parent) return "bundled-unknown";
    if (parent.sourceType === "registry") return "bundled-public";
    if (parent.sourceType === "local" || parent.sourceType === "unknown" && !parent.resolvedUrl) {
      return "bundled-unknown";
    }
    return "bundled-nonpublic";
  }
  const pathName = extractNameFromPath(entry.path);
  if (pathName && pathName !== entry.name) return "alias";
  return "no-resolved";
}
function collectScopedDirectSpecifiers(rootEntry) {
  const prod = /* @__PURE__ */ new Map();
  const optional = /* @__PURE__ */ new Map();
  const dev = /* @__PURE__ */ new Map();
  if (!rootEntry) return { prod, optional, dev };
  const add = (section, target) => {
    if (!section || typeof section !== "object" || Array.isArray(section)) return;
    for (const [depName, spec] of Object.entries(section)) {
      if (typeof spec === "string" && !target.has(depName)) {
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
function collectDirectSpecifiers(rootEntry) {
  const { prod, optional, dev } = collectScopedDirectSpecifiers(rootEntry);
  const map = /* @__PURE__ */ new Map();
  for (const source of [prod, dev, optional]) {
    for (const [depName, spec] of source) {
      if (!map.has(depName)) map.set(depName, spec);
    }
  }
  return map;
}
function collectScopedDeclaredChildNames(entry, includeDev = false) {
  const prod = /* @__PURE__ */ new Set();
  const optional = /* @__PURE__ */ new Set();
  const dev = /* @__PURE__ */ new Set();
  const add = (section, target) => {
    if (!section || typeof section !== "object" || Array.isArray(section)) return;
    for (const key of Object.keys(section)) {
      if (key) target.add(key);
    }
  };
  add(entry.dependencies, prod);
  add(entry.peerDependencies, prod);
  add(entry.optionalDependencies, optional);
  if (includeDev) add(entry.devDependencies, dev);
  return {
    prod: Array.from(prod),
    optional: Array.from(optional),
    dev: Array.from(dev)
  };
}
function resolveChildPath(parentPath2, childName, pathToKey) {
  let cursor = parentPath2;
  while (true) {
    const candidate = cursor ? `${cursor}/node_modules/${childName}` : `node_modules/${childName}`;
    const resolvedKey = pathToKey.get(candidate);
    if (resolvedKey) return resolvedKey;
    if (!cursor) return void 0;
    const idx = cursor.lastIndexOf("/node_modules/");
    if (idx === -1) {
      cursor = "";
    } else {
      cursor = cursor.slice(0, idx);
    }
  }
}
function detectLockfileFormat(rawText, fileName = "package-lock.json") {
  const base = fileName.split(/[\\/]/).pop()?.toLowerCase() ?? "";
  const cleaned = rawText.startsWith("\uFEFF") ? rawText.slice(1) : rawText;
  const trimmed = cleaned.trimStart();
  if (base === "pnpm-lock.yaml" || base.endsWith(".yaml") || base.endsWith(".yml")) {
    return "pnpm";
  }
  if (base === "yarn.lock" || base.endsWith(".lock")) {
    return isYarnBerryContent(cleaned) ? "yarn-berry" : "yarn-classic";
  }
  if (trimmed.startsWith("{")) return "npm";
  if (isYarnBerryContent(cleaned)) return "yarn-berry";
  if (/(?:^|\r?\n)#\s*yarn lockfile v1\b/i.test(cleaned.slice(0, 1024))) return "yarn-classic";
  if (/^(?:#[^\n]*\n|\s*\n)*lockfileVersion\s*:/m.test(cleaned.slice(0, 2048))) return "pnpm";
  return "npm";
}
function parseLockfile(rawText, fileName = "package-lock.json") {
  const format = detectLockfileFormat(rawText, fileName);
  if (format === "pnpm") return parsePnpmLock(rawText, fileName);
  if (format === "yarn-classic" || format === "yarn-berry") return parseYarnLock(rawText, fileName);
  return parseNpmPackageLock(rawText, fileName);
}
function parsePackageLock(rawText, fileName = "package-lock.json") {
  return parseLockfile(rawText, fileName);
}
function parseNpmPackageLock(rawText, fileName = "package-lock.json") {
  assertLockfileByteSize(rawText);
  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    throw new LockfileParseError(
      "INVALID_JSON",
      "Could not parse file as valid JSON. Upload an unmodified package-lock.json file."
    );
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new LockfileParseError("INVALID_STRUCTURE", "Lockfile root must be a JSON object.");
  }
  const root = parsed;
  const lockfileVersion = root.lockfileVersion;
  if (lockfileVersion !== 2 && lockfileVersion !== 3) {
    if (lockfileVersion === 1 || lockfileVersion === "1") {
      throw new LockfileParseError(
        "UNSUPPORTED_VERSION",
        `Unsupported npm lockfileVersion 1 (npm v6 format). ${BRAND.name} requires lockfileVersion 2 or 3 (npm 7+) because v1 omits the normalized packages map needed for accurate path and source verification. Upgrade with npm 7+ (for example: npm install --package-lock-only) and re-scan.`
      );
    }
    const found = typeof lockfileVersion === "number" || typeof lockfileVersion === "string" ? `version ${sanitizeText(String(lockfileVersion)).slice(0, 40)}` : "an unrecognized format";
    throw new LockfileParseError(
      "UNSUPPORTED_VERSION",
      `Unsupported lockfile format (${found}). ${BRAND.name} supports npm package-lock.json versions 2 and 3.`
    );
  }
  const rawPackages = root.packages;
  if (!rawPackages || typeof rawPackages !== "object" || Array.isArray(rawPackages)) {
    throw new LockfileParseError(
      "INVALID_STRUCTURE",
      'Lockfile is missing the "packages" object required by lockfileVersion 2 and 3.'
    );
  }
  const packageEntries = Object.entries(rawPackages);
  if (packageEntries.length > MAX_PACKAGE_ENTRIES) {
    throw new LockfileParseError(
      "TOO_MANY_DEPENDENCIES",
      `Lockfile contains ${packageEntries.length.toLocaleString()} entries, which exceeds the ${MAX_PACKAGE_ENTRIES.toLocaleString()} entry limit.`
    );
  }
  packageEntries.sort(([a], [b]) => a.localeCompare(b));
  const rootPkg = rawPackages[""];
  if (rootPkg !== void 0 && (!rootPkg || typeof rootPkg !== "object" || Array.isArray(rootPkg))) {
    throw new LockfileParseError("INVALID_STRUCTURE", "Invalid npm root package entry.");
  }
  const fileBase = fileName.split(/[\\/]/).pop() || fileName;
  const projectName = typeof root.name === "string" && root.name.trim() || typeof rootPkg?.name === "string" && rootPkg.name.trim() || fileBase.replace(/\.json$/i, "") || "unnamed-project";
  const projectVersion = typeof root.version === "string" && root.version.trim() || typeof rootPkg?.version === "string" && rootPkg.version.trim() || void 0;
  const directSpecifiers = collectDirectSpecifiers(rootPkg);
  const warnings = [];
  const byKey = /* @__PURE__ */ new Map();
  const pathToKey = /* @__PURE__ */ new Map();
  const rawEntryByPath = /* @__PURE__ */ new Map();
  const issues = [];
  const entries = [];
  let skippedInvalidEntries = 0;
  for (const [pkgPath, rawEntry] of packageEntries) {
    if (pkgPath === "") continue;
    if (!rawEntry || typeof rawEntry !== "object" || Array.isArray(rawEntry)) {
      skippedInvalidEntries++;
      continue;
    }
    const entry = rawEntry;
    const pathName = extractNameFromPath(pkgPath);
    const explicitName = typeof entry.name === "string" && entry.name.trim() ? entry.name.trim() : void 0;
    const isFolderEntry = !pkgPath.includes("node_modules/");
    if (!pathName && !explicitName && entry.link !== true && !isFolderEntry) {
      skippedInvalidEntries++;
      continue;
    }
    const claimedName = explicitName ?? pathName ?? pkgPath;
    const claimedVersion = typeof entry.version === "string" && entry.version.trim() ? entry.version.trim() : entry.link === true ? "local" : "";
    let actualName = claimedName;
    let version = claimedVersion;
    if (!actualName) {
      skippedInvalidEntries++;
      continue;
    }
    let sourceType = classifySourceType(pkgPath, entry);
    let pendingIssue;
    if (sourceType === "registry" && typeof entry.resolved === "string") {
      const tarball = parseRegistryTarballUrl(entry.resolved.trim());
      const claimed = `${claimedName}@${claimedVersion || "(no version)"}`;
      if (!tarball) {
        sourceType = "unknown";
        pendingIssue = {
          kind: "unrecognized_registry_tarball",
          path: pkgPath,
          claimed,
          actual: stripUrlCredentials(entry.resolved) ?? "",
          message: `${pkgPath}: resolved URL is on a public registry but is not a recognisable tarball path, so the installed package cannot be identified. Not checked.`
        };
      } else if (tarball.name !== claimedName || tarball.version !== claimedVersion) {
        const kind = tarball.name !== claimedName ? "tarball_name_mismatch" : "tarball_version_mismatch";
        actualName = tarball.name;
        version = tarball.version;
        pendingIssue = {
          kind,
          path: pkgPath,
          claimed,
          actual: `${tarball.name}@${tarball.version}`,
          message: `${pkgPath}: lockfile entry says ${claimed} but its resolved tarball is ${tarball.name}@${tarball.version}. npm installs the tarball; reporting ${tarball.name}@${tarball.version}.`
        };
      }
    }
    const aliasName = pathName && pathName !== actualName ? pathName : void 0;
    const directKey = aliasName ?? actualName;
    const direct = isDirectPath(pkgPath) && (directSpecifiers.has(directKey) || directSpecifiers.has(actualName));
    const specifier = direct ? directSpecifiers.get(directKey) ?? directSpecifiers.get(actualName) : void 0;
    const resolvedVersion = version || "unknown";
    const sanitizedResolved = stripUrlCredentials(entry.resolved);
    const key = sourceType === "local" || sourceType === "file" || resolvedVersion === "unknown" ? `${actualName}@${resolvedVersion}#${pkgPath}` : `${actualName}@${resolvedVersion}`;
    pathToKey.set(pkgPath, key);
    rawEntryByPath.set(pkgPath, entry);
    if (pendingIssue) issues.push({ ...pendingIssue, packageKey: key });
    const rawIntegrity = typeof entry.integrity === "string" ? entry.integrity : "";
    const unsupported = unsupportedIntegrityAlgorithms(rawIntegrity);
    if (unsupported.length > 0) {
      issues.push({
        kind: "unsupported_integrity_algorithm",
        path: pkgPath,
        packageKey: key,
        claimed: rawIntegrity.slice(0, 120),
        actual: unsupported.join(", ").slice(0, 120),
        message: `${pkgPath}: integrity of ${actualName}@${resolvedVersion} uses a hash algorithm other than sha1, sha256, sha384 or sha512 (${unsupported.join(", ").slice(0, 120)}). Orvian cannot compare or verify such a hash, and a client that prefers that algorithm would check the tarball against it.`
      });
    }
    const lockfileClaim = pendingIssue && pendingIssue.kind !== "unrecognized_registry_tarball" ? { name: claimedName, version: claimedVersion } : void 0;
    const lockfileEntry = {
      path: pkgPath,
      key,
      name: actualName,
      version: resolvedVersion,
      sourceType,
      resolvedUrl: sanitizedResolved,
      integrity: typeof entry.integrity === "string" ? entry.integrity : void 0
    };
    recordResolved(
      lockfileEntry,
      typeof entry.resolved === "string" ? entry.resolved : void 0,
      Boolean(sanitizedResolved && isRedactedResolvedValue(sanitizedResolved))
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
        integrity: typeof entry.integrity === "string" ? entry.integrity : void 0,
        paths: [pkgPath],
        introducedBy: [],
        dependsOnKeys: [],
        versionCountForPackage: 1,
        hasInstallScriptInLockfile: entry.hasInstallScript === true,
        licenseFromLockfile: extractLicenseString(entry.license),
        ...lockfileClaim ? { lockfileClaim } : {}
      });
    }
  }
  if (skippedInvalidEntries > 0) {
    warnings.push(
      `Skipped ${skippedInvalidEntries} malformed package ${skippedInvalidEntries === 1 ? "entry" : "entries"} in lockfile.`
    );
  }
  entries.sort((a, b) => a.path.localeCompare(b.path));
  const entryByPath = new Map(entries.map((e) => [e.path, e]));
  function entrySourceRank(entry) {
    if (entry.sourceType === "local") return { rank: -1 };
    if (entry.sourceType === "registry") return { rank: 0 };
    if (entry.sourceType === "unknown" && !entry.resolvedUrl) {
      const kind = unresolvedKindAt(entry, rawEntryByPath, entryByPath);
      if (kind === "bundled-public") return { rank: 0, unresolvedKind: kind };
      return { rank: 1 + UNRESOLVED_RANK2[kind], unresolvedKind: kind };
    }
    if (entry.sourceType === "unknown") return { rank: 6 };
    if (entry.sourceType === "private-registry") return { rank: 7 };
    if (entry.sourceType === "git") return { rank: 8 };
    return { rank: 9 };
  }
  const entriesByKey = /* @__PURE__ */ new Map();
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
    let chosenEntry = keyEntries[0];
    let chosen = entrySourceRank(chosenEntry);
    for (let i = 1; i < keyEntries.length; i++) {
      const candidate = keyEntries[i];
      const ranked = entrySourceRank(candidate);
      if (ranked.rank > chosen.rank || ranked.rank === chosen.rank && chosenEntry.sourceType !== "registry" && candidate.sourceType === "registry") {
        chosenEntry = candidate;
        chosen = ranked;
      }
    }
    record.sourceType = chosenEntry.sourceType;
    record.resolvedUrl = chosenEntry.resolvedUrl;
    record.integrity = chosenEntry.integrity;
    record.unresolvedKind = chosen.unresolvedKind;
  }
  const prodDirectKeys = /* @__PURE__ */ new Set();
  const nonDevDirectKeys = /* @__PURE__ */ new Set();
  const folderPaths = [
    "",
    ...Array.from(rawEntryByPath.keys()).filter((p) => !p.includes("node_modules/"))
  ];
  for (const folder of folderPaths) {
    const folderEntry = folder === "" ? rootPkg : rawEntryByPath.get(folder);
    const scoped = collectScopedDirectSpecifiers(folderEntry);
    const registerDirect = (specs, tier) => {
      for (const [depName, spec] of specs) {
        const depKey = resolveChildPath(folder, depName, pathToKey);
        const record = depKey ? byKey.get(depKey) : void 0;
        if (!record || record.sourceType === "local") continue;
        record.direct = true;
        record.specifier ??= spec;
        if (tier === "prod") {
          prodDirectKeys.add(record.key);
          nonDevDirectKeys.add(record.key);
        } else if (tier === "optional") {
          nonDevDirectKeys.add(record.key);
        }
      }
    };
    registerDirect(scoped.prod, "prod");
    registerDirect(scoped.optional, "optional");
    registerDirect(scoped.dev, "dev");
  }
  const adjacency = /* @__PURE__ */ new Map();
  const prodAdjacency = /* @__PURE__ */ new Map();
  const nonDevAdjacency = /* @__PURE__ */ new Map();
  const edgeSeen = /* @__PURE__ */ new Set();
  const dependencyEdges = [];
  const addAdjacencyEdge = (map, parentKey, childKey) => {
    if (childKey === parentKey) return;
    let set = map.get(parentKey);
    if (!set) {
      set = /* @__PURE__ */ new Set();
      map.set(parentKey, set);
    }
    set.add(childKey);
  };
  const addEdge = (parentKey, childKey, tier = "prod") => {
    if (childKey === parentKey) return;
    addAdjacencyEdge(adjacency, parentKey, childKey);
    if (tier === "prod") {
      addAdjacencyEdge(prodAdjacency, parentKey, childKey);
      addAdjacencyEdge(nonDevAdjacency, parentKey, childKey);
    } else if (tier === "optional") {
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
    if (entry.link === true && typeof entry.resolved === "string") {
      const targetKey = pathToKey.get(entry.resolved.trim());
      if (targetKey) addEdge(parentKey, targetKey, "prod");
    }
    const isFolder = !pkgPath.includes("node_modules/");
    const childNames = collectScopedDeclaredChildNames(entry, isFolder);
    for (const childName of childNames.prod) {
      const childKey = resolveChildPath(pkgPath, childName, pathToKey);
      if (childKey) addEdge(parentKey, childKey, "prod");
    }
    for (const childName of childNames.optional) {
      const childKey = resolveChildPath(pkgPath, childName, pathToKey);
      if (childKey) addEdge(parentKey, childKey, "optional");
    }
    for (const childName of childNames.dev) {
      const childKey = resolveChildPath(pkgPath, childName, pathToKey);
      if (childKey) addEdge(parentKey, childKey, "dev");
    }
  }
  const versionsByName = /* @__PURE__ */ new Map();
  for (const dep of byKey.values()) {
    let set = versionsByName.get(dep.name);
    if (!set) {
      set = /* @__PURE__ */ new Set();
      versionsByName.set(dep.name, set);
    }
    set.add(dep.resolvedVersion);
  }
  const dependencies = Array.from(byKey.values()).map((dep) => ({
    ...dep,
    paths: dep.paths.sort(),
    aliasNames: dep.aliasNames.sort(),
    dependsOnKeys: Array.from(adjacency.get(dep.key) ?? []).sort(),
    versionCountForPackage: versionsByName.get(dep.name)?.size ?? 1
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
    nonDevAdjacency
  });
  dependencyEdges.sort((a, b) => a.from.localeCompare(b.from) || a.to.localeCompare(b.to));
  return {
    projectName,
    projectVersion,
    lockfileFormat: "npm",
    lockfileVersion,
    fileName,
    dependencies,
    entries,
    dependencyEdges,
    issues: issues.sort((a, b) => a.path.localeCompare(b.path)),
    warnings
  };
}

// packages/core/src/http.ts
var GLOBAL_ALLOWED_ORIGINS = /* @__PURE__ */ new Set([
  "https://api.osv.dev",
  "https://registry.npmjs.org",
  "https://api.github.com",
  "https://raw.githubusercontent.com"
]);
var HttpError = class extends Error {
  status;
  retryAfterMs;
  constructor(status, message, retryAfterMs) {
    super(message);
    this.name = "HttpError";
    this.status = status;
    this.retryAfterMs = retryAfterMs;
  }
};
var MAX_REDIRECTS = 3;
var REDIRECT_STATUSES = /* @__PURE__ */ new Set([301, 302, 303, 307, 308]);
function inBrowser() {
  return typeof document !== "undefined";
}
var DEFAULT_MAX_RESPONSE_BYTES = 16 * 1024 * 1024;
var UpstreamPolicyError = class extends Error {
  constructor(message) {
    super(message);
    this.name = "UpstreamPolicyError";
  }
};
function isAllowedOrigin(origin, allowedOrigins) {
  return GLOBAL_ALLOWED_ORIGINS.has(origin) && (!allowedOrigins || allowedOrigins.has(origin));
}
function assertAllowedUpstreamUrl(rawUrl, allowedOrigins = GLOBAL_ALLOWED_ORIGINS) {
  const url = new URL(rawUrl);
  if (url.protocol !== "https:") {
    throw new Error(`Blocked non-HTTPS upstream request: ${url.protocol}`);
  }
  if (!isAllowedOrigin(url.origin, allowedOrigins)) {
    throw new Error(`Blocked request to disallowed origin: ${url.origin}`);
  }
  return url;
}
function parseRetryAfter(header) {
  if (!header) return void 0;
  const seconds = Number(header);
  if (Number.isFinite(seconds) && seconds >= 0) {
    return Math.min(seconds * 1e3, 1e4);
  }
  const dateMs = Date.parse(header);
  if (Number.isFinite(dateMs)) {
    const delta = dateMs - Date.now();
    if (delta > 0) return Math.min(delta, 1e4);
  }
  return void 0;
}
function sleep(ms, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new DOMException("Aborted", "AbortError"));
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(new DOMException("Aborted", "AbortError"));
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}
function isRetryableStatus(status) {
  return status === 429 || status === 502 || status === 503 || status === 504;
}
function tooLarge(maxBytes) {
  return new UpstreamPolicyError(
    `Upstream response too large (limit ${Math.round(maxBytes / (1024 * 1024))} MB).`
  );
}
async function readBodyLimited(response, maxBytes, signal) {
  const declared = Number(response.headers?.get?.("content-length"));
  if (Number.isFinite(declared) && declared > maxBytes) throw tooLarge(maxBytes);
  if (!response.body) {
    const text = await response.text();
    if (new TextEncoder().encode(text).byteLength > maxBytes) throw tooLarge(maxBytes);
    return text;
  }
  const reader = response.body.getReader();
  const onAbort = () => {
    reader.cancel().catch(() => {
    });
  };
  signal.addEventListener("abort", onAbort, { once: true });
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (signal.aborted) throw new DOMException("Aborted", "AbortError");
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {
        });
        throw tooLarge(maxBytes);
      }
      chunks.push(value);
    }
  } finally {
    signal.removeEventListener("abort", onAbort);
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(merged);
}
async function requestWithRetry(rawUrl, options, consume) {
  const url = assertAllowedUpstreamUrl(rawUrl, options.allowedOrigins);
  const {
    method = "GET",
    body,
    headers,
    timeoutMs = 12e3,
    retries = 2,
    signal,
    fetchImpl = fetch
  } = options;
  const sameOrigin = options.redirects === "same-origin";
  const redirectMode = !sameOrigin ? "error" : inBrowser() ? "follow" : "manual";
  let currentUrl = url;
  let redirectCount = 0;
  let attempt = 0;
  while (true) {
    if (signal?.aborted) {
      throw new DOMException("Aborted", "AbortError");
    }
    const controller = new AbortController();
    const onParentAbort = () => controller.abort();
    signal?.addEventListener("abort", onParentAbort, { once: true });
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await fetchImpl(currentUrl.toString(), {
        method,
        body,
        headers,
        // By default never follow redirects: the allowlist applies to every hop.
        redirect: redirectMode,
        signal: controller.signal
      });
      if (response.url) {
        const finalOrigin = new URL(response.url).origin;
        if (sameOrigin && finalOrigin !== url.origin) {
          throw new UpstreamPolicyError(`Blocked redirect to ${finalOrigin}`);
        }
        if (!isAllowedOrigin(finalOrigin, options.allowedOrigins)) {
          throw new UpstreamPolicyError(`Blocked response from disallowed origin: ${finalOrigin}`);
        }
      }
      if (REDIRECT_STATUSES.has(response.status)) {
        if (!sameOrigin || redirectMode !== "manual") {
          throw new UpstreamPolicyError(`Blocked redirect (HTTP ${response.status})`);
        }
        const location = response.headers?.get?.("location");
        const next = location ? new URL(location, currentUrl) : void 0;
        if (!next || next.protocol !== "https:" || next.origin !== url.origin) {
          throw new UpstreamPolicyError(`Blocked redirect to ${next ? next.origin : "an unknown location"}`);
        }
        if (++redirectCount > MAX_REDIRECTS) {
          throw new UpstreamPolicyError("Too many redirects");
        }
        clearTimeout(timer);
        signal?.removeEventListener("abort", onParentAbort);
        currentUrl = next;
        continue;
      }
      if (!response.ok) {
        const retryAfterMs = parseRetryAfter(response.headers?.get?.("Retry-After") ?? null);
        const err = new HttpError(
          response.status,
          `Upstream returned HTTP ${response.status}`,
          retryAfterMs
        );
        if (attempt < retries && isRetryableStatus(response.status)) {
          clearTimeout(timer);
          signal?.removeEventListener("abort", onParentAbort);
          attempt++;
          const backoff = retryAfterMs ?? Math.min(400 * Math.pow(2, attempt - 1), 3e3);
          await sleep(backoff, signal);
          continue;
        }
        throw err;
      }
      const result = await consume(response, controller.signal);
      clearTimeout(timer);
      signal?.removeEventListener("abort", onParentAbort);
      return result;
    } catch (error) {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onParentAbort);
      if (signal?.aborted) {
        throw new DOMException("Aborted", "AbortError");
      }
      if (error instanceof HttpError || error instanceof UpstreamPolicyError) {
        throw error;
      }
      if (attempt < retries) {
        attempt++;
        const backoff = Math.min(400 * Math.pow(2, attempt - 1), 3e3);
        await sleep(backoff, signal);
        continue;
      }
      if (error instanceof Error && error.name === "AbortError") {
        throw new Error(`Request timed out after ${Math.round(timeoutMs / 1e3)}s`);
      }
      throw error;
    }
  }
}
async function fetchTextWithRetry(rawUrl, options = {}) {
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
  return requestWithRetry(
    rawUrl,
    options,
    (response, signal) => readBodyLimited(response, maxBytes, signal)
  );
}
async function fetchJsonWithRetry(rawUrl, options = {}) {
  return JSON.parse(await fetchTextWithRetry(rawUrl, options));
}
async function runWithConcurrency(items, concurrency, worker, signal) {
  if (items.length === 0) return;
  const limit = Math.max(1, Math.min(concurrency, items.length));
  let cursor = 0;
  const workers = Array.from({ length: limit }, async () => {
    while (cursor < items.length) {
      if (signal?.aborted) return;
      const idx = cursor++;
      const item = items[idx];
      if (item === void 0) return;
      await worker(item, idx);
    }
  });
  await Promise.all(workers);
}

// packages/core/src/npmClient.ts
var NPM_ALLOWED_ORIGINS = /* @__PURE__ */ new Set(["https://registry.npmjs.org"]);
var NPM_REGISTRY_BASE = "https://registry.npmjs.org/";
var NPM_CONCURRENCY = 8;
var NO_RESOLVED_URL_REASON = "No resolved URL in the lockfile, so the source registry cannot be verified. Not sent to OSV or npm (not checked).";
var NPM_CACHE_TTL_MS = 6 * 60 * 60 * 1e3;
function extractDistIntegrity(raw) {
  if (!raw || typeof raw !== "object") return void 0;
  const integrity = raw.integrity;
  return typeof integrity === "string" && integrity.trim() ? integrity.trim().slice(0, 1024) : void 0;
}
function extractMaintainers(raw) {
  if (!Array.isArray(raw)) return [];
  const names = /* @__PURE__ */ new Set();
  for (const item of raw) {
    if (typeof item === "string" && item.trim()) {
      names.add(item.trim());
    } else if (item && typeof item === "object") {
      const name = item.name;
      if (typeof name === "string" && name.trim()) {
        names.add(name.trim());
      }
    }
  }
  return Array.from(names).sort((a, b) => a.localeCompare(b));
}
function extractPublisher(raw) {
  if (raw && typeof raw === "object") {
    const name = raw.name;
    if (typeof name === "string" && name.trim()) {
      return name.trim();
    }
  }
  return void 0;
}
function extractRepositoryUrl(raw) {
  if (typeof raw === "string") {
    return sanitizeExternalUrl(raw);
  }
  if (raw && typeof raw === "object") {
    return sanitizeExternalUrl(raw.url);
  }
  return void 0;
}
function skipReasonFor(dep, excludedByNamespace, options) {
  if (excludedByNamespace) {
    return "Excluded by namespace privacy filter (not transmitted externally).";
  }
  if (dep.sourceType === "private-registry") {
    return "Non-public registry package excluded from public npm queries by default.";
  }
  if (dep.sourceType === "local" || dep.sourceType === "file") {
    return "Local or workspace package (not queried against public npm registry).";
  }
  if (dep.sourceType === "git") {
    return "Git dependency (not queried against public npm registry).";
  }
  const basis = checkBasis(dep, options);
  if (basis === "bundled") {
    return "Bundled inside a public npm registry package: checked against OSV by name and version, but registry metadata describes a separate download, so it is not used.";
  }
  if (basis === "assumed-public" && options.includeAssumedPublicMetadata === false) {
    return "Checked against OSV as assumed public; npm registry metadata was not requested.";
  }
  if (dep.sourceType === "unknown" && !dep.resolvedUrl) {
    return NO_RESOLVED_URL_REASON;
  }
  return "Package name or version is not a queryable public npm release.";
}
async function fetchNpmPackageMetadata(dependencies, options = {}) {
  const {
    signal,
    cache = sharedRequestCache,
    fetchImpl,
    excludeNamespaces,
    assumePublicUnresolved,
    assumedPublicKeys,
    includeAssumedPublicMetadata,
    now = () => (/* @__PURE__ */ new Date()).toISOString(),
    onProgress
  } = options;
  const checkOpts = {
    assumePublicUnresolved,
    assumedPublicKeys,
    includeAssumedPublicMetadata
  };
  const results = {};
  const toFetch = [];
  const initialSkipped = [];
  for (const dep of dependencies) {
    const excludedByNamespace = matchesExcludedNamespace(dep.name, excludeNamespaces);
    if (excludedByNamespace || !isNpmMetadataCheckable(dep, excludeNamespaces, checkOpts)) {
      const meta = {
        key: dep.key,
        name: dep.name,
        version: dep.resolvedVersion,
        status: "skipped",
        error: skipReasonFor(dep, excludedByNamespace, checkOpts),
        maintainers: [],
        installScripts: {},
        license: dep.licenseFromLockfile,
        observedAt: now(),
        source: "lockfile"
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
  let pendingBatch = [...initialSkipped];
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
      let meta;
      try {
        const fetched = await cache.getOrFetch(
          cacheKey,
          NPM_CACHE_TTL_MS,
          async () => {
            const raw = await fetchJsonWithRetry(url, {
              method: "GET",
              timeoutMs: 1e4,
              retries: 2,
              signal,
              fetchImpl,
              allowedOrigins: NPM_ALLOWED_ORIGINS
            });
            if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
              throw new Error("Malformed npm registry response");
            }
            const deprecated = typeof raw.deprecated === "string" && raw.deprecated.trim() ? raw.deprecated.trim().slice(0, 1e3) : void 0;
            return {
              key: dep.key,
              name: dep.name,
              version: dep.resolvedVersion,
              status: "ok",
              deprecated,
              maintainers: extractMaintainers(raw.maintainers),
              publisher: extractPublisher(raw._npmUser),
              installScripts: extractInstallScripts(raw.scripts, dep.sourceType, dep.resolvedUrl),
              license: extractLicenseString(raw.license) ?? dep.licenseFromLockfile,
              registryIntegrity: extractDistIntegrity(raw.dist),
              description: typeof raw.description === "string" ? raw.description.trim().slice(0, 500) : void 0,
              homepage: sanitizeExternalUrl(raw.homepage),
              repository: extractRepositoryUrl(raw.repository),
              observedAt: now(),
              source: "npm registry"
            };
          },
          (val) => val.status === "ok"
        );
        meta = { ...fetched, key: dep.key };
      } catch (err) {
        if (signal?.aborted || err instanceof Error && err.name === "AbortError") {
          throw err;
        }
        let errorMessage = "Metadata request failed.";
        if (err instanceof HttpError) {
          if (err.status === 404) {
            errorMessage = "Package version not found in public npm registry (may be private or unpublished).";
          } else if (err.status === 429) {
            errorMessage = "npm registry rate limit reached.";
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
          status: "unavailable",
          error: errorMessage,
          maintainers: [],
          installScripts: {},
          license: dep.licenseFromLockfile,
          observedAt: now(),
          source: "npm registry"
        };
      }
      results[dep.key] = meta;
      completed++;
      pendingBatch.push(meta);
      flushProgress(false);
    },
    signal
  );
  flushProgress(true);
  return results;
}

// packages/core/src/semver.ts
var SEMVER_RE = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/;
function parseSemver(version) {
  const trimmed = version.trim();
  if (trimmed === "0") return { major: 0, minor: 0, patch: 0, prerelease: [] };
  const m = SEMVER_RE.exec(trimmed);
  if (!m) return void 0;
  return {
    major: Number(m[1]),
    minor: Number(m[2]),
    patch: Number(m[3]),
    prerelease: m[4] ? m[4].split(".") : []
  };
}
function compareIdentifiers(a, b) {
  const aNum = /^\d+$/.test(a);
  const bNum = /^\d+$/.test(b);
  if (aNum && bNum) return Number(a) - Number(b);
  if (aNum) return -1;
  if (bNum) return 1;
  return a < b ? -1 : a > b ? 1 : 0;
}
function compareSemver(a, b) {
  if (a.major !== b.major) return a.major - b.major;
  if (a.minor !== b.minor) return a.minor - b.minor;
  if (a.patch !== b.patch) return a.patch - b.patch;
  if (a.prerelease.length === 0 || b.prerelease.length === 0) {
    return b.prerelease.length - a.prerelease.length;
  }
  const len = Math.max(a.prerelease.length, b.prerelease.length);
  for (let i = 0; i < len; i++) {
    const x = a.prerelease[i];
    const y = b.prerelease[i];
    if (x === void 0) return -1;
    if (y === void 0) return 1;
    const c = compareIdentifiers(x, y);
    if (c !== 0) return c;
  }
  return 0;
}

// packages/core/src/osvClient.ts
var OSV_ALLOWED_ORIGINS = /* @__PURE__ */ new Set(["https://api.osv.dev"]);
var OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch";
var OSV_VULN_URL_PREFIX = "https://api.osv.dev/v1/vulns/";
var OSV_BATCH_SIZE = 500;
var OSV_DETAIL_CONCURRENCY = 6;
var OSV_VULN_CACHE_TTL_MS = 60 * 60 * 1e3;
function isValidOsvId(id) {
  return /^[A-Za-z0-9._-]{3,128}$/.test(id);
}
function extractSeverity(raw) {
  let cvssScore;
  let cvssVector;
  if (Array.isArray(raw.severity)) {
    for (const item of raw.severity) {
      if (item && typeof item.score === "string") {
        const computed = computeCvssV3BaseScore(item.score);
        if (computed !== void 0 && (cvssScore === void 0 || computed > cvssScore)) {
          cvssScore = computed;
          cvssVector = item.score;
        }
      }
    }
  }
  const dbSeverity = normalizeSeverityLabel(raw.database_specific?.severity);
  if (cvssScore !== void 0) {
    return {
      severity: severityFromCvssScore(cvssScore),
      cvssScore,
      cvssVector
    };
  }
  if (dbSeverity) {
    return { severity: dbSeverity, cvssScore, cvssVector };
  }
  return { severity: "unknown", cvssScore, cvssVector };
}
function extractFixedVersions(raw, packageName, installedVersion) {
  const installed = parseSemver(installedVersion);
  if (!installed || !Array.isArray(raw.affected)) return [];
  const fixes = /* @__PURE__ */ new Map();
  for (const aff of raw.affected) {
    if (!aff || typeof aff !== "object") continue;
    const pkg = aff.package;
    if (pkg && typeof pkg.name === "string" && pkg.name !== packageName) continue;
    if (pkg && typeof pkg.ecosystem === "string" && pkg.ecosystem.toLowerCase() !== "npm") continue;
    if (!Array.isArray(aff.ranges)) continue;
    for (const range of aff.ranges) {
      if (!range || !Array.isArray(range.events)) continue;
      if (typeof range.type === "string" && range.type.toUpperCase() === "GIT") continue;
      const events = [];
      for (const evt of range.events) {
        if (!evt || typeof evt !== "object") continue;
        for (const kind of ["introduced", "fixed", "last_affected"]) {
          const value = evt[kind];
          if (typeof value !== "string") continue;
          const v = parseSemver(value);
          if (v) events.push({ kind, raw: value.trim(), v });
        }
      }
      events.sort((a, b) => compareSemver(a.v, b.v));
      let open;
      for (const evt of events) {
        if (evt.kind === "introduced") {
          open ??= evt.v;
          continue;
        }
        if (!open) continue;
        const inside = compareSemver(installed, open) >= 0 && (evt.kind === "fixed" ? compareSemver(installed, evt.v) < 0 : compareSemver(installed, evt.v) <= 0);
        if (inside && evt.kind === "fixed") fixes.set(evt.raw, evt.v);
        open = void 0;
      }
    }
  }
  return Array.from(fixes.entries()).sort((a, b) => compareSemver(a[1], b[1])).map(([rawVersion]) => rawVersion);
}
function extractReferences(raw) {
  if (!Array.isArray(raw.references)) return [];
  const refs = [];
  const seen = /* @__PURE__ */ new Set();
  for (const ref of raw.references) {
    if (!ref || typeof ref !== "object") continue;
    const url = sanitizeExternalUrl(ref.url);
    if (!url || seen.has(url)) continue;
    seen.add(url);
    refs.push({
      type: typeof ref.type === "string" ? ref.type : void 0,
      url
    });
    if (refs.length >= 8) break;
  }
  return refs;
}
async function queryOsvVulnerabilities(dependencies, options = {}) {
  const {
    signal,
    cache = sharedRequestCache,
    fetchImpl,
    excludeNamespaces,
    assumePublicUnresolved,
    assumedPublicKeys,
    now = () => (/* @__PURE__ */ new Date()).toISOString()
  } = options;
  const queryable = dependencies.filter(
    (d) => isOsvCheckable(d, excludeNamespaces, { assumePublicUnresolved, assumedPublicKeys })
  );
  if (queryable.length === 0) {
    return {
      findings: [],
      status: "ok",
      withdrawnFiltered: 0,
      warnings: [],
      checkedKeys: [],
      failedKeys: []
    };
  }
  const warnings = [];
  const hitsByPackageKey = /* @__PURE__ */ new Map();
  const allVulnIds = /* @__PURE__ */ new Set();
  const checkedSet = /* @__PURE__ */ new Set();
  const failedSet = /* @__PURE__ */ new Set();
  let failedBatches = 0;
  let totalBatches = 0;
  let unfinishedPagination = 0;
  let malformedResults = 0;
  for (let i = 0; i < queryable.length; i += OSV_BATCH_SIZE) {
    if (signal?.aborted) {
      throw new DOMException("Aborted", "AbortError");
    }
    const slice = queryable.slice(i, i + OSV_BATCH_SIZE);
    let pending = slice.map((dep) => ({
      dep
    }));
    const failedBeforeSlice = failedBatches;
    let pageGuard = 0;
    while (pending.length > 0 && pageGuard < 5) {
      pageGuard++;
      totalBatches++;
      const queries = pending.map(({ dep, pageToken }) => {
        const q = {
          package: { name: dep.name, ecosystem: "npm" },
          version: dep.resolvedVersion
        };
        if (pageToken) q.page_token = pageToken;
        return q;
      });
      try {
        const response = await fetchJsonWithRetry(OSV_QUERYBATCH_URL, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ queries }),
          timeoutMs: 15e3,
          retries: 2,
          signal,
          fetchImpl,
          allowedOrigins: OSV_ALLOWED_ORIGINS
        });
        const rawResults = response?.results;
        if (!Array.isArray(rawResults) || rawResults.length !== pending.length || rawResults.some((r) => !r || typeof r !== "object" || Array.isArray(r))) {
          throw new Error(
            `malformed response: expected ${pending.length} results, received ${Array.isArray(rawResults) ? rawResults.length : "none"}`
          );
        }
        const results = rawResults;
        const nextPending = [];
        for (let idx = 0; idx < pending.length; idx++) {
          const item = pending[idx];
          const res = results[idx];
          if (!item || !res) continue;
          let itemMalformed = false;
          if (res.vulns !== void 0 && !Array.isArray(res.vulns) || res.next_page_token !== void 0 && typeof res.next_page_token !== "string") {
            malformedResults++;
            itemMalformed = true;
          }
          if (Array.isArray(res.vulns)) {
            for (const v of res.vulns) {
              if (v && typeof v.id === "string" && isValidOsvId(v.id)) {
                allVulnIds.add(v.id);
                let bucket = hitsByPackageKey.get(item.dep.key);
                if (!bucket) {
                  bucket = { dep: item.dep, vulnIds: /* @__PURE__ */ new Set() };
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
          if (typeof res.next_page_token === "string" && res.next_page_token.trim()) {
            nextPending.push({ dep: item.dep, pageToken: res.next_page_token });
          } else if (!itemMalformed && !failedSet.has(item.dep.key)) {
            checkedSet.add(item.dep.key);
          }
        }
        pending = nextPending;
      } catch (err) {
        if (signal?.aborted || err instanceof Error && err.name === "AbortError") {
          throw err;
        }
        failedBatches++;
        for (const item of pending) {
          failedSet.add(item.dep.key);
          checkedSet.delete(item.dep.key);
        }
        warnings.push(
          `OSV vulnerability batch query failed (${err instanceof Error ? err.message : "network error"}).`
        );
        break;
      }
    }
    if (pending.length > 0 && failedBatches === failedBeforeSlice) {
      unfinishedPagination += pending.length;
      for (const item of pending) {
        failedSet.add(item.dep.key);
        checkedSet.delete(item.dep.key);
      }
    }
  }
  if (malformedResults) warnings.push("Malformed OSV results. Advisory coverage is incomplete.");
  if (unfinishedPagination > 0) {
    warnings.push(
      `OSV pagination did not finish for ${unfinishedPagination} ${unfinishedPagination === 1 ? "package" : "packages"}; results for them may be incomplete.`
    );
  }
  if (failedBatches > 0 && failedBatches === totalBatches) {
    return {
      findings: [],
      status: "unavailable",
      withdrawnFiltered: 0,
      warnings,
      checkedKeys: [],
      failedKeys: Array.from(failedSet).sort()
    };
  }
  const detailById = /* @__PURE__ */ new Map();
  let failedDetailCount = 0;
  await runWithConcurrency(
    Array.from(allVulnIds),
    OSV_DETAIL_CONCURRENCY,
    async (vulnId) => {
      try {
        const detail = await cache.getOrFetch(
          `osv:vuln:${vulnId}`,
          OSV_VULN_CACHE_TTL_MS,
          () => fetchJsonWithRetry(
            `${OSV_VULN_URL_PREFIX}${encodeURIComponent(vulnId)}`,
            {
              method: "GET",
              timeoutMs: 12e3,
              retries: 2,
              signal,
              fetchImpl,
              allowedOrigins: OSV_ALLOWED_ORIGINS
            }
          ),
          (val) => val?.id === vulnId
        );
        if (detail?.id !== vulnId) throw new Error("OSV advisory identity mismatch");
        detailById.set(vulnId, detail);
      } catch (err) {
        if (signal?.aborted || err instanceof Error && err.name === "AbortError") {
          throw err;
        }
        failedDetailCount++;
      }
    },
    signal
  );
  if (failedDetailCount > 0) {
    warnings.push(
      `Could not fetch full details for ${failedDetailCount} OSV ${failedDetailCount === 1 ? "advisory" : "advisories"}.`
    );
  }
  const observedAt = now();
  const findings = [];
  const withdrawnSeen = /* @__PURE__ */ new Set();
  for (const { dep, vulnIds } of hitsByPackageKey.values()) {
    for (const id of vulnIds) {
      const raw = detailById.get(id);
      if (raw && typeof raw.withdrawn === "string" && raw.withdrawn.trim().length > 0) {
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
          details: "OSV matched this package version, but full advisory details could not be retrieved.",
          severity: "unknown",
          fixedVersions: [],
          references: [
            { type: "ADVISORY", url: `https://osv.dev/vulnerability/${encodeURIComponent(id)}` }
          ],
          observedAt,
          source: "OSV",
          evidence: `OSV querybatch matched npm package ${dep.name} at resolved version ${dep.resolvedVersion}.`
        });
        continue;
      }
      const { severity, cvssScore, cvssVector } = extractSeverity(raw);
      const aliases = Array.isArray(raw.aliases) ? raw.aliases.filter((a) => typeof a === "string" && a.trim().length > 0) : [];
      const fixedVersions = extractFixedVersions(raw, dep.name, dep.resolvedVersion);
      const references = extractReferences(raw);
      if (!references.some((r) => r.url.includes("osv.dev"))) {
        references.unshift({
          type: "ADVISORY",
          url: `https://osv.dev/vulnerability/${encodeURIComponent(id)}`
        });
      }
      const summary = typeof raw.summary === "string" && raw.summary.trim() ? raw.summary.trim() : `Security advisory ${id}`;
      const details = typeof raw.details === "string" && raw.details.trim() ? raw.details.trim().slice(0, 4e3) : summary;
      const evidenceParts = [
        `Matched exact resolved version ${dep.name}@${dep.resolvedVersion} in OSV (${id}${aliases.length ? `, ${aliases.join(", ")}` : ""}).`
      ];
      if (fixedVersions.length > 0) {
        evidenceParts.push(`Fixed in: ${fixedVersions.join(", ")}.`);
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
        published: typeof raw.published === "string" ? raw.published : void 0,
        modified: typeof raw.modified === "string" ? raw.modified : void 0,
        observedAt,
        source: "OSV",
        evidence: evidenceParts.join(" ")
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
  const status = failedBatches > 0 || failedDetailCount > 0 || malformedResults > 0 || unfinishedPagination > 0 ? "partial" : "ok";
  return {
    findings,
    status,
    withdrawnFiltered: withdrawnSeen.size,
    warnings,
    checkedKeys: Array.from(checkedSet).sort(),
    failedKeys: Array.from(failedSet).sort()
  };
}

// packages/core/src/scanner.ts
function createScanId() {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  return `scan-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
}
async function parseLockfileOffThread(rawText, fileName) {
  if (typeof Worker !== "undefined" && rawText.length > 131072) {
    try {
      return await new Promise((resolve, reject) => {
        const worker = new Worker(new URL("./lockfileWorker.ts", import.meta.url), {
          type: "module"
        });
        worker.onmessage = (event) => {
          worker.terminate();
          const data = event.data;
          if (data.ok) {
            resolve(data.result);
          } else if (data.code) {
            reject(
              new LockfileParseError(
                data.code,
                data.message
              )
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
function normalizeAssumedKeys(dependencies, keys) {
  if (!keys || keys.length === 0) return void 0;
  const known = new Set(dependencies.map((d) => d.key));
  const unique = Array.from(new Set(keys.filter((k) => known.has(k)))).sort();
  return unique.length > 0 ? unique : void 0;
}
function replaceCoverageWarnings(warnings, coverage, assumePublicUnresolved) {
  const kept = warnings.filter(
    (w) => !w.startsWith(NOT_CHECKED_PREFIX) && w !== ASSUMED_PUBLIC_NOTE
  );
  return Array.from(/* @__PURE__ */ new Set([...kept, ...coverageWarning(coverage, assumePublicUnresolved)]));
}
function appendIntegrityIssues(issues, warnings, entries, metadataByKey, lockfileFormat) {
  if (lockfileFormat === "yarn-berry") return;
  for (const dep of entries) {
    if (dep.sourceType !== "registry") continue;
    const registryIntegrity = metadataByKey[dep.key]?.registryIntegrity;
    if (!dep.integrity || !registryIntegrity) continue;
    if (!integrityConflicts(dep.integrity, registryIntegrity)) continue;
    const message = `${dep.path}: lockfile integrity for ${dep.name}@${dep.version} does not match the integrity published by the npm registry.`;
    issues.push({
      kind: "integrity_mismatch",
      path: dep.path,
      packageKey: dep.key,
      claimed: dep.integrity.slice(0, 120),
      actual: registryIntegrity.slice(0, 120),
      message
    });
    warnings.push(message);
  }
}
function finalizeStatus(vulnerabilityQueryStatus, metadataUnavailable, coverage, allowUncheckedSources) {
  const reasons = [];
  const failedLookups = coverage?.notCheckedByReason["lookup-failed"] ?? 0;
  if (vulnerabilityQueryStatus !== "ok" || metadataUnavailable > 0 || failedLookups > 0) {
    reasons.push("upstream");
  }
  const uncheckedBySource = Math.max(0, (coverage?.notChecked ?? 0) - failedLookups);
  if (uncheckedBySource > 0 && !allowUncheckedSources) {
    reasons.push("unchecked-sources");
  }
  return { status: reasons.length > 0 ? "partial" : "complete", reasons };
}
function coverageWarning(coverage, assumePublicUnresolved) {
  const warnings = [];
  if (coverage?.assumedPublic) warnings.push(ASSUMED_PUBLIC_NOTE);
  if (!coverage || coverage.notChecked === 0) return warnings;
  warnings.push(notCheckedMessage(coverage, { assumePublicUnresolved }, REPORT_GUIDANCE));
  return warnings;
}
async function runLockfileScan(rawText, fileName, options = {}) {
  const {
    signal,
    cache = sharedRequestCache,
    fetchImpl,
    localOnly = false,
    sourceLabel,
    onUpdate,
    now = () => (/* @__PURE__ */ new Date()).toISOString()
  } = options;
  const excludedNamespaces = normalizeExcludedNamespaces(options.excludeNamespaces);
  const parsed = await parseLockfileOffThread(rawText, fileName);
  const allowUncheckedSources = options.allowUncheckedSources ?? false;
  const assumePublicUnresolved = options.assumePublicUnresolved ?? false;
  const assumedPublicKeys = assumePublicUnresolved ? void 0 : normalizeAssumedKeys(parsed.dependencies, options.assumedPublicKeys);
  const includeAssumedPublicMetadata = options.includeAssumedPublicMetadata;
  const checkOptions = {
    assumePublicUnresolved,
    assumedPublicKeys,
    includeAssumedPublicMetadata
  };
  let coverage = localOnly ? void 0 : computeRuntimeCoverage(parsed.dependencies, excludedNamespaces, checkOptions, {
    vulnerabilityQueryStatus: "pending",
    metadataByKey: {}
  });
  const createdAt = now();
  const id = createScanId();
  const state = {
    metadataByKey: {},
    vulnerabilities: [],
    vulnerabilityQueryStatus: localOnly ? "skipped" : "pending",
    withdrawnAdvisoriesFiltered: 0,
    lockfileIssues: [...parsed.issues],
    failedOsvKeys: []
  };
  let warnings = [
    ...parsed.warnings,
    ...parsed.issues.map((i) => i.message),
    ...coverageWarning(coverage, assumePublicUnresolved)
  ];
  const queryableOsvKeys = localOnly ? [] : parsed.dependencies.filter((d) => isOsvCheckable(d, excludedNamespaces, checkOptions)).map((d) => d.key);
  const queryableCount = localOnly ? 0 : parsed.dependencies.filter(
    (d) => isNpmMetadataCheckable(d, excludedNamespaces, checkOptions)
  ).length;
  let osvDone = localOnly;
  let metadataCompleted = 0;
  const buildSnapshot = (status, completedAt, incompleteReasons) => ({
    id,
    projectName: parsed.projectName,
    projectVersion: parsed.projectVersion,
    lockfileFormat: parsed.lockfileFormat,
    lockfileVersion: parsed.lockfileVersion,
    fileName: parsed.fileName,
    sourceLabel,
    localOnly,
    excludedNamespaces: excludedNamespaces.length > 0 ? excludedNamespaces : void 0,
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
    incompleteReasons: incompleteReasons && incompleteReasons.length > 0 ? incompleteReasons : void 0,
    allowUncheckedSources: allowUncheckedSources || void 0,
    assumePublicUnresolved: assumePublicUnresolved || void 0,
    assumedPublicKeys,
    assumedPublicMetadata: includeAssumedPublicMetadata,
    failedOsvKeys: state.failedOsvKeys.length > 0 ? state.failedOsvKeys : void 0,
    warnings: Array.from(new Set(warnings)),
    stats: computeScanStats(
      parsed.dependencies,
      state.metadataByKey,
      state.vulnerabilities,
      state.withdrawnAdvisoriesFiltered
    )
  });
  if (localOnly) {
    const observedAt = now();
    for (const dep of parsed.dependencies) {
      state.metadataByKey[dep.key] = {
        key: dep.key,
        name: dep.name,
        version: dep.resolvedVersion,
        status: "skipped",
        error: "Local-only inventory mode enabled. No external requests were made.",
        maintainers: [],
        installScripts: {},
        license: dep.licenseFromLockfile,
        observedAt,
        source: "lockfile"
      };
    }
    const localSnapshot = buildSnapshot("complete", observedAt);
    onUpdate?.(localSnapshot, {
      phase: "complete",
      osvDone: true,
      metadataCompleted: 0,
      metadataTotal: 0
    });
    return localSnapshot;
  }
  onUpdate?.(buildSnapshot("scanning"), {
    phase: "scanning",
    osvDone: false,
    metadataCompleted: 0,
    metadataTotal: queryableCount
  });
  if (signal?.aborted) {
    const cancelled = buildSnapshot("cancelled", now());
    onUpdate?.(cancelled, {
      phase: "cancelled",
      osvDone,
      metadataCompleted,
      metadataTotal: queryableCount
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
    now
  }).then((res) => {
    state.vulnerabilities = res.findings;
    state.vulnerabilityQueryStatus = res.status;
    state.withdrawnAdvisoriesFiltered = res.withdrawnFiltered;
    state.failedOsvKeys = res.failedKeys;
    warnings.push(...res.warnings);
    osvDone = true;
    onUpdate?.(buildSnapshot("scanning"), {
      phase: "scanning",
      osvDone,
      metadataCompleted,
      metadataTotal: queryableCount
    });
  }).catch((err) => {
    if (signal?.aborted || err instanceof Error && err.name === "AbortError") {
      return;
    }
    state.vulnerabilityQueryStatus = "unavailable";
    state.failedOsvKeys = [...queryableOsvKeys].sort();
    warnings.push(
      `OSV vulnerability lookup failed (${err instanceof Error ? err.message : "network error"}).`
    );
    osvDone = true;
    onUpdate?.(buildSnapshot("scanning"), {
      phase: "scanning",
      osvDone,
      metadataCompleted,
      metadataTotal: queryableCount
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
      onUpdate?.(buildSnapshot("scanning"), {
        phase: "scanning",
        osvDone,
        metadataCompleted,
        metadataTotal: total
      });
    }
  }).catch((err) => {
    if (signal?.aborted || err instanceof Error && err.name === "AbortError") {
      return;
    }
    warnings.push(
      `npm registry metadata lookup interrupted (${err instanceof Error ? err.message : "network error"}).`
    );
  });
  await Promise.all([osvPromise, npmPromise]);
  if (signal?.aborted) {
    const cancelledSnapshot = buildSnapshot("cancelled", now());
    onUpdate?.(cancelledSnapshot, {
      phase: "cancelled",
      osvDone,
      metadataCompleted,
      metadataTotal: queryableCount
    });
    return cancelledSnapshot;
  }
  appendIntegrityIssues(
    state.lockfileIssues,
    warnings,
    parsed.entries,
    state.metadataByKey,
    parsed.lockfileFormat
  );
  coverage = computeRuntimeCoverage(parsed.dependencies, excludedNamespaces, checkOptions, {
    vulnerabilityQueryStatus: state.vulnerabilityQueryStatus,
    failedOsvKeys: state.failedOsvKeys,
    metadataByKey: state.metadataByKey
  });
  warnings = replaceCoverageWarnings(warnings, coverage, assumePublicUnresolved);
  const finalStats = computeScanStats(
    parsed.dependencies,
    state.metadataByKey,
    state.vulnerabilities,
    state.withdrawnAdvisoriesFiltered
  );
  if (finalStats.metadataUnavailable > 0) {
    warnings.push(
      `Metadata unavailable for ${finalStats.metadataUnavailable} registry ${finalStats.metadataUnavailable === 1 ? "package" : "packages"}.`
    );
  }
  const final = finalizeStatus(
    state.vulnerabilityQueryStatus,
    finalStats.metadataUnavailable,
    coverage,
    allowUncheckedSources
  );
  const finalSnapshot = buildSnapshot(final.status, now(), final.reasons);
  onUpdate?.(finalSnapshot, {
    phase: "complete",
    osvDone: true,
    metadataCompleted: queryableCount,
    metadataTotal: queryableCount
  });
  return finalSnapshot;
}

// packages/cli/src/discoverLockfiles.ts
import fs from "node:fs/promises";
import path from "node:path";
async function discoverLockfiles(rootDir, options = {}) {
  const maxDepth = options.maxDepth ?? 6;
  const maxFiles = options.maxFiles ?? 50;
  const found = [];
  async function walk(absDir, relDir, depth) {
    let entries;
    try {
      entries = await fs.readdir(absDir, { withFileTypes: true });
    } catch {
      throw new Error("Cannot read workspace directory. Check access or select an explicit lockfile.");
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    const subdirs = [];
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const relPath = relDir ? `${relDir}/${entry.name}` : entry.name;
      if (entry.isFile()) {
        if (isSupportedLockfileName(entry.name)) {
          if (found.length >= maxFiles) {
            throw new Error(`More than ${maxFiles} lockfiles. Select individual files or split the review.`);
          }
          found.push(relPath);
        }
      } else if (entry.isDirectory() && depth < maxDepth) {
        if (!shouldSkipDiscoveryDir(entry.name)) {
          subdirs.push({ abs: path.join(absDir, entry.name), rel: relPath });
        }
      }
    }
    for (const sub of subdirs) {
      await walk(sub.abs, sub.rel, depth + 1);
    }
  }
  await walk(path.resolve(rootDir), "", 0);
  return filterAndSortLockfilePaths(found);
}

// packages/cli/src/review.ts
import { execFileSync } from "node:child_process";
import { lstatSync } from "node:fs";
import path2 from "node:path";

// packages/core/src/policy.ts
var rules = {
  source: [
    "high",
    "Source is outside approved HTTPS registries. Verify the mirror or restore the registry URL."
  ],
  integrity: [
    "high",
    "Missing or weak integrity pin. Regenerate from a trusted registry and inspect the digest."
  ],
  script: ["medium", "Install or build flag recorded. Review lifecycle code in isolation before approval."],
  mismatch: [
    "high",
    "Lockfile inconsistency. Compare the tarball identity and digest with a trusted publication."
  ],
  changed: [
    "high",
    "Same-version integrity changed or cannot be verified. Restore the original pin and investigate."
  ],
  path: ["medium", "Same-version URL changed on the same host. Verify the tarball path and redirects."],
  removed: ["high", "Lockfile removed. Confirm the migration and restore coverage before merging."]
};
var safeFile = /^(?:[a-zA-Z0-9_-][a-zA-Z0-9._-]*\/)*(?:package-lock\.json|pnpm-lock\.yaml|yarn\.lock)$/;
var versionPattern = /^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.+-]+)?$/;
function check(ok, field) {
  if (!ok) throw new Error("Invalid .orvian.json: " + field);
}
function parsePolicy(raw) {
  check(raw.length <= 65536, "maximum 64 KiB");
  let p;
  try {
    p = JSON.parse(raw);
  } catch {
    throw new Error("Invalid .orvian.json: expected JSON");
  }
  check(p && typeof p === "object" && p.version === 1, "version must be 1");
  check(
    Object.keys(p).every(
      (k) => ["version", "allowedSources", "deniedSources", "minimumIntegrity", "blockAt", "exceptions"].includes(k)
    ),
    "unknown setting"
  );
  check(["present", "sha512"].includes(p.minimumIntegrity), "minimumIntegrity expected present or sha512");
  check(["high", "medium", "none"].includes(p.blockAt), "blockAt expected high, medium or none");
  for (const field of ["allowedSources", "deniedSources"]) {
    const hosts = p[field];
    if (hosts === void 0) continue;
    check(
      Array.isArray(hosts) && hosts.length && hosts.every((h) => {
        if (typeof h !== "string" || !/^[a-z0-9.-]+(:[0-9]+)?$/.test(h) || h.includes("..") || h.split(":")[0].split(".").some((label) => label.length > 63 || label.startsWith("-") || label.endsWith("-")))
          return false;
        try {
          return parseAllowedSources(h).has(h) && new URL("https://" + h).host === h;
        } catch {
          return false;
        }
      }),
      field + " requires canonical lowercase hosts"
    );
  }
  check(
    p.exceptions === void 0 || Array.isArray(p.exceptions) && p.exceptions.length <= 100,
    "exceptions expected array of up to 100 entries"
  );
  let keys = Object.keys(p).length;
  for (const e of p.exceptions ?? []) {
    check(
      e && Object.keys(e).length === 5 && ["script", "integrity"].includes(e.rule) && typeof e.package === "string" && isValidNpmPackageName(e.package) && typeof e.version === "string" && versionPattern.test(e.version) && typeof e.file === "string" && safeFile.test(e.file) && typeof e.reason === "string" && e.reason.trim().length >= 10,
      "exception needs script/integrity, exact package, version, file and reason (10+ characters)"
    );
    keys += 5;
  }
  check((raw.match(/"(?:[^"\\]|\\.)*"\s*:/g) ?? []).length === keys, "duplicate keys");
  return p;
}
function evaluatePolicy(policy, file, current, base) {
  const findings = /* @__PURE__ */ new Map();
  function add(rule, name, version, evidence) {
    const [severity, guidance] = rules[rule];
    const exempt = policy.exceptions?.some(
      (e) => e.rule === rule && e.file === file && e.package === name && e.version === version
    );
    const disposition = exempt ? "excepted" : policy.blockAt === "none" || severity === "medium" && policy.blockAt === "high" ? "advisory" : "violation";
    const signal = rule === "script" || rule === "mismatch" || rule === "path" ? "review signal" : "policy condition";
    const item = {
      file,
      signal,
      rule: "orvian/" + rule,
      package: isValidNpmPackageName(name) ? name : "[unknown]",
      version: versionPattern.test(version) ? version : "[unknown]",
      severity,
      disposition,
      evidence,
      guidance
    };
    findings.set(JSON.stringify(item), item);
  }
  if (!current) add("removed", "", "", "Absent from HEAD");
  else {
    const allow = new Set(
      policy.allowedSources ?? defaultAllowedSourcesFor(current.lockfileFormat).split(",")
    );
    const deny = new Set(policy.deniedSources);
    const prior = new Map(base ? snapshotEntries(base).map((e) => [e.path, e]) : []);
    for (const e of snapshotEntries(current)) {
      if (e.sourceType === "local") {
        const old = prior.get(e.path);
        if (old && old.sourceType !== "local")
          add("source", e.name, e.version, "Registry or external entry replaced by workspace link");
        else if (e.resolvedUrl && (/^(?:https?:|git(?:\+[^:]+)?:|file:|[/\\]|[a-z]:)/i.test(e.resolvedUrl) || current.lockfileFormat === "npm" && e.resolvedUrl.split(/[/\\]/).includes("..")))
          add("source", e.name, e.version, "Unexpected external target on workspace link");
        continue;
      }
      let host = "";
      try {
        const url = new URL(e.resolvedUrl ?? "");
        const original = rawResolvedOf(e);
        if ((!original || new URL(original).origin === url.origin) && url.protocol === "https:" && ["registry", "private-registry"].includes(e.sourceType))
          host = url.host;
      } catch {
      }
      if (!host || !allow.has(host) || deny.has(host))
        add(
          "source",
          e.name,
          e.version,
          host && /^[a-z0-9.:-]{1,255}$/.test(host) ? "Unapproved host " + host : "Missing, insecure or non-registry source"
        );
      const hashes = e.integrity?.trim().split(/\s+/) ?? [];
      const strong = hashes.some((h) => /^sha512-[A-Za-z0-9+/]{86}==$/.test(h));
      if (!strong && (policy.minimumIntegrity === "sha512" || !hashes.some(
        (h) => /^(sha1-[A-Za-z0-9+/]{27}=|sha256-[A-Za-z0-9+/]{43}=|sha384-[A-Za-z0-9+/]{64})$/.test(h)
      )))
        add("integrity", e.name, e.version, "Required pin: " + policy.minimumIntegrity);
    }
    const deps = new Map(current.dependencies.map((d) => [d.key, d]));
    for (const d of current.dependencies)
      if (d.hasInstallScriptInLockfile)
        add(
          "script",
          d.name,
          d.resolvedVersion,
          current.lockfileFormat === "pnpm" ? "requiresBuild" : "hasInstallScript"
        );
    for (const issue of current.lockfileIssues ?? []) {
      const dep = deps.get(issue.packageKey);
      add("mismatch", dep?.name ?? "", dep?.resolvedVersion ?? "", issue.kind);
    }
    if (base) {
      const diff = compareSnapshots(base, current);
      for (const change of diff.dependencyChanges) {
        if (change.kind === "integrity_changed" || change.kind === "resolved_url_changed")
          add(
            change.kind === "integrity_changed" ? "changed" : "path",
            change.packageName,
            change.relevantVersion,
            change.kind
          );
      }
      for (const d of diff.unverifiedIntegrityUpgrades)
        add("changed", d.packageName, d.version, "Unverified upgrade");
    }
  }
  return [...findings.keys()].sort().map((k) => findings.get(k));
}

// packages/cli/src/review.ts
var CoverageError = class extends Error {
};
function fail(reason) {
  throw new CoverageError(reason);
}
function tree(cwd, ref) {
  function git(limit, ...args) {
    try {
      return execFileSync("git", args, {
        cwd,
        encoding: "utf8",
        maxBuffer: limit,
        timeout: 15e3,
        stdio: ["ignore", "pipe", "ignore"],
        env: {
          PATH: process.env.PATH,
          SystemRoot: process.env.SystemRoot,
          GIT_TERMINAL_PROMPT: "0",
          GIT_NO_LAZY_FETCH: "1",
          GIT_NO_REPLACE_OBJECTS: "1",
          GIT_ALLOW_PROTOCOL: ""
        }
      });
    } catch {
      return fail("Git read failed. Check checkout access, full history and input size.");
    }
  }
  if (!lstatSync(path2.join(cwd, ".git"), { throwIfNoEntry: false })?.isDirectory())
    fail("Expected a standalone Git checkout. Check repository access and credentials.");
  const commit = git(128, "rev-parse", "--verify", ref + "^{commit}").trim();
  if (!sha.test(commit)) fail("Invalid commit.");
  const entries = /* @__PURE__ */ new Map();
  for (const line of git(8 * 1024 * 1024, "ls-tree", "-rz", commit).split("\0")) {
    if (!line) continue;
    const tab = line.indexOf("	");
    const file = line.slice(tab + 1);
    if (file !== ".orvian.json" && !isSupportedLockfileName(path2.posix.basename(file))) continue;
    const [mode, , oid] = line.slice(0, tab).split(" ");
    if (!oid || !["100644", "100755"].includes(mode) || file !== ".orvian.json" && (!safeFile.test(file) || file.length > 220))
      fail("Unsupported lockfile path or symbolic link. Use ordinary files and simple relative paths.");
    entries.set(file, oid);
    if (entries.size - (entries.has(".orvian.json") ? 1 : 0) > 50)
      fail("More than 50 lockfiles. Split the review.");
  }
  function read(file, limit) {
    const oid = entries.get(file);
    if (!oid) return fail("Missing .orvian.json. Commit policy to the trusted branch first.");
    return git(limit, "cat-file", "blob", oid);
  }
  return {
    commit,
    files: [...entries.keys()].filter((f) => f !== ".orvian.json"),
    policy: () => parsePolicy(read(".orvian.json", 65536)),
    read
  };
}
function advisoryCoverage(excludeNamespaces) {
  const cache = new RequestCache({ persistence: null });
  const summary = {
    status: "complete",
    eligible: 0,
    unchecked: 0,
    excluded: 0,
    counts: { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 },
    matches: []
  };
  async function check2(file, snapshot) {
    const coverage = computeCoverage(snapshot.dependencies, excludeNamespaces);
    summary.eligible += coverage.checked;
    summary.unchecked += coverage.notChecked;
    summary.excluded += coverage.excludedByScope;
    const result = await queryOsvVulnerabilities(snapshot.dependencies, { cache, excludeNamespaces });
    if (result.status !== "ok" || coverage.notChecked || coverage.excludedByScope) summary.status = "partial";
    for (const v of result.findings) {
      if (summary.matches.length >= 5e3) fail("Over 5000 OSV matches. Split the review.");
      summary.counts[v.severity]++;
      summary.matches.push({
        file,
        id: /^[A-Za-z0-9._-]{3,128}$/.test(v.id) ? v.id : "[unknown]",
        package: v.packageName,
        version: /^[a-zA-Z0-9.+_-]+$/.test(v.packageVersion) ? v.packageVersion : "[unknown]",
        severity: v.severity
      });
    }
  }
  return { check: check2, summary };
}
async function inventory(head, policy, base, osv) {
  let remaining = 48 * 1024 * 1024;
  const findings = [];
  for (const file of [.../* @__PURE__ */ new Set([...head.files, ...base?.files ?? []])].sort()) {
    async function scan(t) {
      if (!t?.files.includes(file)) return;
      if (remaining <= 0) fail("Review exceeds 48 MiB.");
      const raw = t.read(file, Math.min(remaining, MAX_LOCKFILE_BYTES));
      remaining -= Buffer.byteLength(raw);
      if (remaining < 0) fail("Review exceeds 48 MiB.");
      try {
        const result = await runLockfileScan(raw, file, { localOnly: true });
        if (file.endsWith("package-lock.json") && result.lockfileFormat !== "npm")
          fail("Unexpected file format");
        if (result.warnings.some((w) => w.startsWith("Skipped "))) fail("Skipped entries");
        return result;
      } catch (err) {
        if (err instanceof LockfileParseError && err.code === "UNSUPPORTED_VERSION") {
          return fail(`Malformed or unsupported lockfile: ${file} (${err.message})`);
        }
        return fail("Malformed or unsupported lockfile: " + file);
      }
    }
    const current = await scan(head);
    if (current && osv) await osv.check(file, current);
    const items = evaluatePolicy(policy, file, current, await scan(base));
    if (items.length + findings.length > 5e3) fail("Over 5000 findings. Split the review.");
    findings.push(...items);
  }
  return findings;
}
function counts(items) {
  return {
    high: items.filter((f) => f.severity === "high").length,
    medium: items.filter((f) => f.severity === "medium").length
  };
}
function difference(items, other) {
  const identity = (f) => JSON.stringify([f.file, f.rule, f.package, f.version, f.evidence, f.disposition]);
  const seen = new Set(other.map(identity));
  return items.filter((f) => !seen.has(identity(f)));
}
var sha = /^[a-f0-9]{40}$/;
async function review(cwd, aliases, prBase, excludeNamespaces, failedCheckouts = []) {
  if (prBase && excludeNamespaces) fail("OSV inventory cannot run on PRs.");
  if (prBase !== void 0 && !sha.test(prBase)) fail("Expected the full PR base commit SHA.");
  if (!aliases.length || aliases.length > 25 || new Set(aliases.map((a) => a.split("@")[0])).size !== aliases.length)
    fail("List 1\u201325 distinct checkout directories.");
  const repositories = [];
  for (const spec of aliases) {
    if (!/^(?:[.]|[A-Za-z0-9_][A-Za-z0-9._-]{0,99})(?:@[0-9a-f]{40})?$/.test(spec) || prBase && spec.includes("@"))
      fail("Expected a simple checkout directory with optional @previousCommitSHA.");
  }
  const names = new Set(aliases.map((a) => a.split("@")[0]));
  if (failedCheckouts.some((name) => !names.has(name)))
    fail("Checkout failure list must match configured aliases.");
  for (const spec of [...aliases].sort()) {
    const [name, previous] = spec.split("@");
    if (!name) fail("Missing checkout directory.");
    const dir = path2.resolve(cwd, name);
    const empty = { historyUnavailable: void 0, name, files: [], findings: [], counts: null, compliance: "unknown", history: null };
    try {
      if (failedCheckouts.includes(name)) {
        fail("Checkout failed. Verify token expiry, repository selection and Contents read permission.");
      }
      const stat = lstatSync(dir, { throwIfNoEntry: false });
      if (!stat) {
        repositories.push({
          ...empty,
          status: "not-scanned",
          reason: "Checkout missing. Check selected repository permissions and token expiry."
        });
        continue;
      }
      if (!stat.isDirectory()) fail("Checkout must be a real directory.");
      const head = tree(dir, "HEAD");
      const base = prBase ? tree(dir, prBase) : void 0;
      const policy = (base ?? head).policy();
      if (base) head.policy();
      if (!head.files.length) fail("No supported tracked lockfiles. Check deletions and ecosystem.");
      const osv = excludeNamespaces ? advisoryCoverage(excludeNamespaces) : void 0;
      const findings = await inventory(head, policy, base, osv);
      osv?.summary.matches.sort((a, b) => {
        const x = JSON.stringify(a), y = JSON.stringify(b);
        return x < y ? -1 : x > y ? 1 : 0;
      });
      let history = null;
      if (previous) {
        try {
          const past = tree(dir, previous);
          if (!past.files.length) fail("No baseline coverage.");
          const old = await inventory(past, policy);
          const retained = new Set(head.files);
          history = {
            previous,
            new: difference(findings, old),
            resolved: difference(
              old.filter((f) => retained.has(f.file)),
              findings
            ),
            removedFiles: past.files.filter((f) => !retained.has(f))
          };
        } catch {
        }
      }
      repositories.push({
        name,
        commit: head.commit,
        osv: osv?.summary ?? null,
        files: head.files,
        findings,
        counts: counts(findings),
        status: "complete",
        compliance: findings.some((f) => f.disposition === "violation") ? "fail" : "pass",
        history,
        ...previous && !history ? { historyUnavailable: true } : {}
      });
    } catch (err) {
      const reason = err instanceof CoverageError || err instanceof Error && err.message.startsWith("Invalid .orvian.json:") ? err.message : "Checkout inaccessible. Check read access.";
      repositories.push({ ...empty, status: "failed", reason });
    }
  }
  const all = repositories.flatMap((r) => r.findings);
  const complete = repositories.filter((r) => r.status === "complete").length;
  const partial = repositories.some((r) => "osv" in r && r.osv?.status === "partial");
  const missingHistory = repositories.some((r) => r.historyUnavailable);
  const code = missingHistory || partial || complete !== repositories.length ? 2 : repositories.some((r) => r.compliance === "fail") ? 1 : 0;
  return {
    version: 1,
    mode: prBase ? "pull-request" : "inventory",
    advisories: !excludeNamespaces ? "skipped" : partial || complete !== repositories.length ? "partial" : "complete",
    complete,
    counts: counts(all),
    repositories,
    code
  };
}
var historyError = "Requested history unavailable. Check the previous commit and checkout depth.";
function markdown(report) {
  const lines = [
    "# Lockfile policy review",
    "",
    report.complete + " / " + report.repositories.length + " complete \xB7 " + report.counts.high + " high \xB7 " + report.counts.medium + " medium",
    "",
    report.mode + " \xB7 OSV " + report.advisories + ". Registry metadata skipped. Review high violations first. Local counts include advisory and excepted signals."
  ];
  for (const r of report.repositories) {
    lines.push("", "## `" + r.name + "` \xB7 " + r.status + " \xB7 policy " + r.compliance, "");
    if ("reason" in r) {
      lines.push(r.reason);
      continue;
    }
    lines.push(
      "`" + r.commit + "`",
      `${r.files.length} ${r.files.length === 1 ? "lockfile" : "lockfiles"} \xB7 ${r.counts.high} high \xB7 ${r.counts.medium} medium`,
      r.history ? "New " + r.history.new.length + " \xB7 resolved " + r.history.resolved.length + " \xB7 removed files " + r.history.removedFiles.length : r.historyUnavailable ? historyError : "History not requested"
    );
    lines.push("Files: " + r.files.map((file) => "`" + file + "`").join(", "));
    if (r.osv) {
      lines.push(
        "OSV " + r.osv.status + " \xB7 " + r.osv.eligible + " eligible \xB7 " + r.osv.unchecked + " unchecked \xB7 " + r.osv.excluded + " excluded \xB7 " + r.osv.matches.length + " matches. Check affected versions and review available fixes. Retry incomplete lookups."
      );
      for (const m of r.osv.matches)
        lines.push(
          "- OSV " + m.severity + " `" + m.id + " " + m.file + " " + m.package + "@" + m.version + "`"
        );
    }
    for (const f of r.findings)
      lines.push(
        "- **" + f.severity + " / " + f.disposition + "** " + f.signal + " `" + f.rule + " " + f.file + " " + f.package + "@" + f.version + "` \xB7 `" + f.evidence + "` " + f.guidance
      );
    if (!r.findings.length) lines.push("No local policy findings.");
    if (r.history)
      for (const [label, items] of Object.entries({ New: r.history.new, Resolved: r.history.resolved }))
        for (const f of items)
          lines.push(
            "- " + label + " `" + f.rule + " " + f.file + " " + f.package + "@" + f.version + " " + f.evidence + "`"
          );
  }
  return lines.join("\n") + "\n";
}
function sarif(report) {
  return {
    version: "2.1.0",
    runs: report.repositories.map((r) => ({
      tool: { driver: { name: "Orvian" } },
      automationDetails: { id: r.name + "/" },
      invocations: [
        {
          executionSuccessful: r.status === "complete" && !r.historyUnavailable,
          ..."reason" in r || r.historyUnavailable ? { toolExecutionNotifications: [{ level: "error", message: { text: "reason" in r ? r.reason : historyError } }] } : {}
        }
      ],
      results: r.findings.map((f) => ({
        ruleId: f.rule,
        level: f.disposition === "violation" ? "error" : f.disposition === "excepted" ? "note" : "warning",
        message: { text: f.package + "@" + f.version + " " + f.evidence + ". " + f.guidance },
        locations: [{ physicalLocation: { artifactLocation: { uri: f.file } } }],
        properties: f
      }))
    }))
  };
}

// action/src/index.ts
var SAFE_REL_PATH_RE = /^[A-Za-z0-9._/-]{1,220}$/;
var SAFE_GIT_REF_RE = /^[A-Za-z0-9._/-]{1,120}$/;
function getInput(env, name, fallback = "") {
  const key = `INPUT_${name.toUpperCase()}`;
  const underscoreKey = `INPUT_${name.replace(/-/g, "_").toUpperCase()}`;
  const raw = (env[key] ?? env[underscoreKey])?.trim();
  return raw ? raw : fallback;
}
function getBoolInput(env, name, fallback = false) {
  const val = getInput(env, name, fallback ? "true" : "false").toLowerCase();
  return val === "true" || val === "1" || val === "yes";
}
function validateSafeRelativePath(relPath) {
  const cleaned = relPath.replace(/\\/g, "/").replace(/^\/+/, "");
  if (!cleaned || cleaned.startsWith("-") || cleaned.includes("..") || !SAFE_REL_PATH_RE.test(cleaned)) {
    throw new Error(`Unsafe or invalid lockfile path: "${relPath}"`);
  }
  return cleaned;
}
async function writeReport(destination, content) {
  const parent = path3.dirname(destination);
  let current = path3.parse(destination).root;
  for (const part of destination.slice(current.length).split(path3.sep)) {
    current = path3.join(current, part);
    const stat = await fs2.lstat(current).catch((err) => {
      if (err.code !== "ENOENT") throw err;
      return void 0;
    });
    if (!stat) break;
    if (stat.isSymbolicLink() || current === destination && !stat.isFile()) {
      throw new Error("Refusing symlink or non-file report destination.");
    }
  }
  await fs2.mkdir(parent, { recursive: true });
  const dir = await fs2.mkdtemp(path3.join(parent, ".orvian-"));
  try {
    const temp = path3.join(dir, "report");
    await fs2.writeFile(temp, content, { flag: "wx", mode: 384 });
    await fs2.rename(temp, destination);
  } finally {
    await fs2.rm(dir, { recursive: true, force: true });
  }
}
function offlineGitEnv() {
  return { ...process.env, GIT_ALLOW_PROTOCOL: "", GIT_NO_LAZY_FETCH: "1", GIT_TERMINAL_PROMPT: "0" };
}
function gitSucceeds(args, cwd) {
  try {
    execFileSync2("git", args, { cwd, env: offlineGitEnv(), timeout: 15e3, stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}
function readGitBaseLockfile(baseRef, lockfileRelPath, cwd) {
  if (!baseRef) {
    return { kind: "unreadable", reason: "GITHUB_BASE_REF is not set" };
  }
  if (!SAFE_GIT_REF_RE.test(baseRef) || baseRef.startsWith("-") || baseRef.includes("..")) {
    return { kind: "unreadable", reason: `base ref "${baseRef}" is not a valid branch name` };
  }
  const ref = [`origin/${baseRef}`, baseRef].find(
    (candidate) => gitSucceeds(["rev-parse", "--verify", "--quiet", `${candidate}^{commit}`], cwd)
  );
  if (!ref) {
    return { kind: "unreadable", reason: `base ref "${baseRef}" was not found in the checkout` };
  }
  try {
    const entry = execFileSync2("git", ["ls-tree", "-z", ref, "--", lockfileRelPath], {
      cwd,
      env: offlineGitEnv(),
      timeout: 15e3,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"]
    });
    if (!entry) return { kind: "absent", ref };
    if (!/^100(?:644|755) blob /.test(entry)) return { kind: "unreadable", reason: "Expected regular base file" };
    const text = execFileSync2("git", ["cat-file", "blob", `${ref}:${lockfileRelPath}`], {
      cwd,
      env: offlineGitEnv(),
      timeout: 15e3,
      encoding: "utf8",
      maxBuffer: 20 * 1024 * 1024,
      stdio: ["ignore", "pipe", "ignore"]
    });
    return { kind: "ok", text, ref };
  } catch (err) {
    return {
      kind: "unreadable",
      reason: `could not read ${ref}:${lockfileRelPath} (${err instanceof Error ? err.message.split("\n")[0] : "git error"})`
    };
  }
}
var MAX_DISCOVERED_LOCKFILES = 50;
async function autoDetectActionLockfiles(cwd, baseRef, eventName) {
  if ((eventName === "pull_request" || eventName === "pull_request_target") && baseRef && SAFE_GIT_REF_RE.test(baseRef) && !baseRef.startsWith("-") && !baseRef.includes("..")) {
    const ref = [`origin/${baseRef}`, baseRef].find(
      (candidate) => gitSucceeds(["rev-parse", "--verify", "--quiet", `${candidate}^{commit}`], cwd)
    );
    if (ref) {
      let diffOut;
      try {
        diffOut = execFileSync2("git", ["diff", "--name-only", "-z", "--diff-filter=d", `${ref}...HEAD`], {
          cwd,
          env: offlineGitEnv(),
          timeout: 15e3,
          encoding: "utf8",
          maxBuffer: 4 * 1024 * 1024,
          stdio: ["ignore", "pipe", "ignore"]
        });
      } catch {
        throw new Error("Could not enumerate changed lockfiles. Check checkout history and diff size.");
      }
      const candidates = filterAndSortLockfilePaths(diffOut.split("\0"));
      if (candidates.length > MAX_DISCOVERED_LOCKFILES) {
        throw new Error("More than 50 lockfiles changed. Split the review.");
      }
      if (candidates.length) return candidates;
    }
  }
  const discovered = await discoverLockfiles(cwd, { maxFiles: MAX_DISCOVERED_LOCKFILES });
  return discovered.length > 0 ? discovered : ["package-lock.json"];
}
var EMPTY_LOCKFILE = JSON.stringify({ lockfileVersion: 3, packages: { "": {} } });
async function appendOutput(filePath, key, value) {
  if (!filePath) return;
  await fs2.appendFile(filePath, `${key}=${value}
`, "utf8");
}
function escapeCommandData(value) {
  return value.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
}
var ACTION_GATE_WORDING = {
  allowedSources: "allowed-sources",
  baseline: "the base branch",
  integrityOff: "Set fail-on-integrity-change: false to only warn.",
  sourceOff: "Set fail-on-source-change: false to only warn.",
  unverifiedOn: "Set fail-on-unverified-integrity: true to fail on this.",
  unverifiedOff: "Set fail-on-unverified-integrity: false to only warn.",
  uncheckedOff: "Set allow-unchecked-sources: true to accept this.",
  uncheckedAdvisoryOff: "Set fail-on-unchecked-advisory: false to only warn."
};
async function runGitHubAction(options) {
  const log = options?.log ?? ((m) => process.stdout.write(`${m}
`));
  try {
    return await runGitHubActionUnchecked(options, log);
  } catch (err) {
    const message = err instanceof LockfileParseError ? `Lockfile error (${err.code}): ${err.message}` : `Orvian could not complete: ${err instanceof Error ? err.message : String(err)}`;
    log(`::error::${escapeCommandData(sanitizeText(message))}`);
    return 2;
  }
}
async function runGitHubActionUnchecked(options, log) {
  const env = options?.env ?? process.env;
  const cwd = options?.cwd ?? process.cwd();
  const command = (kind, message) => log(`::${kind}::${escapeCommandData(message)}`);
  const targets = getInput(env, "policy-review");
  if (!targets && getInput(env, "policy-base")) {
    command("error", "policy-base requires policy-review.");
    return 2;
  }
  if (targets) {
    const pr = env.GITHUB_EVENT_NAME === "pull_request";
    if (!["pull_request", "schedule", "workflow_dispatch", "push"].includes(env.GITHUB_EVENT_NAME ?? "") || pr && targets !== "." || !getBoolInput(env, "local-only")) {
      command(
        "error",
        'Policy review requires local-only: true and a supported event. For pull_request use ".".'
      );
      return 2;
    }
    const failed = (env.ORVIAN_FAILED_CHECKOUTS ?? "").split(/\s+/).filter(Boolean);
    const report = await review(cwd, targets.split(","), pr ? getInput(env, "policy-base") : void 0, void 0, failed);
    const dir = await fs2.mkdtemp(path3.join(env.RUNNER_TEMP || os.tmpdir(), "orvian-"));
    const md = markdown(report);
    for (const [key, file, content] of [
      ["json-report", "report.json", JSON.stringify(report)],
      ["markdown-report", "report.md", md],
      ["sarif-report", "report.sarif", JSON.stringify(sarif(report))]
    ]) {
      const dest = path3.join(dir, file);
      await fs2.writeFile(dest, content, { flag: "wx", mode: 384 });
      await appendOutput(env.GITHUB_OUTPUT, key, dest);
    }
    await appendOutput(env.GITHUB_OUTPUT, "scan-status", report.code === 2 ? "partial" : "complete");
    if (env.GITHUB_STEP_SUMMARY) {
      const notice = "\n\nTruncated. See full report.";
      const summary = Buffer.byteLength(md) > 95e4 ? md.slice(0, 45e4) + notice : md;
      await fs2.appendFile(env.GITHUB_STEP_SUMMARY, summary);
    }
    for (const repo of report.repositories) {
      if (repo.historyUnavailable) command("error", repo.name + " " + historyError);
      if ("reason" in repo) command("error", repo.name + " " + repo.reason);
      for (const f of repo.findings.slice(0, 10)) {
        log(
          "::" + (f.disposition === "violation" ? "error" : "warning") + (repo.name === "." ? " file=" + f.file : "") + "::" + escapeCommandData(
            repo.name + " " + f.file + " " + f.rule + " " + f.severity + " " + f.disposition + " " + f.package + "@" + f.version + " " + f.evidence + " " + f.guidance
          )
        );
      }
    }
    log(
      "Local policy review: " + report.complete + "/" + report.repositories.length + " complete. Advisory lookups skipped."
    );
    return report.code;
  }
  const explicitLockfileInput = getInput(env, "lockfile", "");
  const baseRef = env.GITHUB_BASE_REF?.trim();
  const eventName = env.GITHUB_EVENT_NAME?.trim();
  const lockfileTargets = explicitLockfileInput ? [explicitLockfileInput] : await autoDetectActionLockfiles(cwd, baseRef, eventName);
  const failOnRaw = getInput(env, "fail-on", "none").toLowerCase();
  const failOnNewRaw = getInput(env, "fail-on-new", "none").toLowerCase();
  const prodOnly = getBoolInput(env, "prod-only", false);
  const localOnly = getBoolInput(env, "local-only", false);
  const allowPartial = getBoolInput(env, "allow-partial", false);
  const allowUncheckedSources = getBoolInput(env, "allow-unchecked-sources", false);
  const assumePublicUnresolved = getBoolInput(env, "assume-public-unresolved", false);
  const compareBase = getBoolInput(env, "compare-base", true);
  const writeSummary = getBoolInput(env, "write-summary", true);
  const generateSarif = getBoolInput(env, "generate-sarif", false);
  const excludeScopes = normalizeExcludedNamespaces(getInput(env, "exclude-scopes", ""));
  const failOnIntegrityChange = getBoolInput(env, "fail-on-integrity-change", true);
  const failOnSourceChange = getBoolInput(env, "fail-on-source-change", true);
  const failOnUnverifiedIntegrity = getBoolInput(env, "fail-on-unverified-integrity", false);
  const failOnUncheckedAdvisory = getBoolInput(env, "fail-on-unchecked-advisory", true);
  const explicitAllowedSourcesRaw = getInput(env, "allowed-sources", "");
  let explicitAllowedSources;
  if (explicitAllowedSourcesRaw) {
    try {
      explicitAllowedSources = parseAllowedSources(explicitAllowedSourcesRaw);
    } catch (err) {
      command("error", err instanceof Error ? err.message : String(err));
      return 2;
    }
  }
  if (!isValidFailThreshold(failOnRaw)) {
    command("error", `Invalid fail-on threshold "${failOnRaw}". Use critical, high, medium, low or none.`);
    return 2;
  }
  if (!isValidFailThreshold(failOnNewRaw)) {
    command("error", `Invalid fail-on-new threshold "${failOnNewRaw}". Use critical, high, medium, low or none.`);
    return 2;
  }
  const workspaceRoot = path3.resolve(cwd);
  const realWorkspace = await fs2.realpath(path3.resolve(env.GITHUB_WORKSPACE?.trim() || cwd));
  const readValidatedLockfile = async (rawInput) => {
    let relLockfile;
    try {
      relLockfile = validateSafeRelativePath(rawInput);
    } catch (err) {
      command("error", `${err instanceof Error ? err.message : String(err)}`);
      return { ok: false, code: 2 };
    }
    const resolvedLockfile = path3.resolve(cwd, relLockfile);
    if (!resolvedLockfile.startsWith(workspaceRoot + path3.sep) && resolvedLockfile !== workspaceRoot) {
      command("error", "Lockfile path escapes repository workspace.");
      return { ok: false, code: 2 };
    }
    let lockfileStat;
    try {
      lockfileStat = await fs2.lstat(resolvedLockfile);
    } catch {
      command("error", `Could not read lockfile at "${relLockfile}".`);
      return { ok: false, code: 2 };
    }
    if (lockfileStat.size > MAX_LOCKFILE_BYTES) {
      command(
        "error",
        `Lockfile error (FILE_TOO_LARGE): "${relLockfile}" exceeds the 15 MB size limit (${(lockfileStat.size / (1024 * 1024)).toFixed(1)} MB).`
      );
      return { ok: false, code: 2 };
    }
    if (lockfileStat.isSymbolicLink()) {
      command("error", `Lockfile "${relLockfile}" is a symlink; refusing to follow it.`);
      return { ok: false, code: 2 };
    }
    const realLockfile = await fs2.realpath(resolvedLockfile);
    if (!realLockfile.startsWith(realWorkspace + path3.sep)) {
      command("error", `Lockfile "${relLockfile}" resolves outside the workspace; refusing to read it.`);
      return { ok: false, code: 2 };
    }
    try {
      const rawLockfile = await fs2.readFile(realLockfile, "utf8");
      return { ok: true, relLockfile, rawLockfile };
    } catch {
      command("error", `Could not read lockfile at "${relLockfile}".`);
      return { ok: false, code: 2 };
    }
  };
  const outDir = path3.join(env.RUNNER_TEMP || os.tmpdir(), "orvian-action-reports");
  const jsonPath = getInput(env, "json-output", path3.join(outDir, "orvian-report.json"));
  const mdPath = getInput(env, "markdown-output", path3.join(outDir, "orvian-summary.md"));
  const sarifPath = getInput(env, "sarif-output", path3.join(outDir, "orvian-report.sarif.json"));
  const cache = new RequestCache({ persistence: null });
  const needsBase = failOnNewRaw !== "none" || failOnIntegrityChange || failOnSourceChange || failOnUnverifiedIntegrity || failOnUncheckedAdvisory;
  const scannedTargets = [];
  const multiMode = lockfileTargets.length > 1;
  const tag = (rel, msg) => multiMode ? `[${rel}] ${msg}` : msg;
  for (const targetInput of lockfileTargets) {
    const readRes = await readValidatedLockfile(targetInput);
    if (!readRes.ok) return readRes.code;
    const { relLockfile, rawLockfile } = readRes;
    let current;
    try {
      current = await runLockfileScan(rawLockfile, relLockfile, {
        cache,
        fetchImpl: options?.fetchImpl,
        localOnly,
        excludeNamespaces: excludeScopes,
        allowUncheckedSources,
        assumePublicUnresolved
      });
    } catch (err) {
      if (err instanceof LockfileParseError) {
        command("error", `Lockfile error (${err.code}) in "${relLockfile}": ${sanitizeText(err.message)}`);
        return 2;
      }
      throw err;
    }
    const allowedSources = explicitAllowedSources ?? parseAllowedSources(defaultAllowedSourcesFor(current.lockfileFormat));
    let basePartial = false;
    let baseUnchecked = false;
    let diff = null;
    let baseUnreadableReason;
    if (compareBase && (eventName === "pull_request" || eventName === "pull_request_target")) {
      const base = readGitBaseLockfile(baseRef, relLockfile, cwd);
      if (base.kind === "unreadable") {
        baseUnreadableReason = base.reason;
        const message = tag(
          relLockfile,
          `Could not compare against the base branch: ${base.reason}. The base lockfile must be readable for pull request comparisons; use actions/checkout with fetch-depth: 0.`
        );
        command(needsBase ? "error" : "warning", message);
      } else {
        if (base.kind === "absent") {
          command("notice", tag(relLockfile, `${relLockfile} does not exist on ${base.ref}; every dependency counts as new.`));
        }
        try {
          const baseline = await runLockfileScan(
            base.kind === "ok" ? base.text : EMPTY_LOCKFILE,
            base.kind === "ok" ? relLockfile : "package-lock.json",
            {
              cache,
              fetchImpl: options?.fetchImpl,
              localOnly,
              excludeNamespaces: excludeScopes,
              allowUncheckedSources,
              assumePublicUnresolved
            }
          );
          basePartial = baseline.status === "partial";
          baseUnchecked = baseline.incompleteReasons?.includes("unchecked-sources") ?? false;
          diff = compareSnapshots(baseline, current);
        } catch (err) {
          baseUnreadableReason = `the base lockfile could not be parsed (${sanitizeText(err instanceof Error ? err.message : String(err))})`;
          command(
            needsBase ? "error" : "warning",
            tag(relLockfile, `Could not compare against the base branch: ${baseUnreadableReason}.`)
          );
        }
      }
    }
    scannedTargets.push({ relLockfile, current, diff, baseUnreadableReason, allowedSources, basePartial, baseUnchecked, messages: [] });
  }
  const reportItems = scannedTargets.map((t) => ({
    path: t.relLockfile,
    snapshot: t.current,
    diff: t.diff
  }));
  const jsonContent = multiMode ? exportMultiLockfileToJson(reportItems, void 0, { prodOnly }) : exportSnapshotToJson(scannedTargets[0].current, scannedTargets[0].diff, void 0, { prodOnly });
  const mdContent = multiMode ? exportMultiLockfileToMarkdown(reportItems, { prodOnly }) : exportSnapshotToMarkdown(scannedTargets[0].current, scannedTargets[0].diff, void 0, { prodOnly });
  await writeReport(path3.resolve(cwd, jsonPath), jsonContent);
  await writeReport(path3.resolve(cwd, mdPath), mdContent);
  let writtenSarif = "";
  if (generateSarif) {
    const sarifContent = multiMode ? exportMultiLockfileToSarif(reportItems, { prodOnly }) : exportSnapshotToSarif(scannedTargets[0].current, { prodOnly });
    const resolvedSarif = path3.resolve(cwd, sarifPath);
    await writeReport(resolvedSarif, sarifContent);
    writtenSarif = resolvedSarif;
  }
  const scopedSnapshots = scannedTargets.map(
    (t) => prodOnly ? applyProdOnlyScope(t.current).snapshot : t.current
  );
  const totalDeps = scopedSnapshots.reduce((sum, s) => sum + s.stats.totalDependencies, 0);
  const totalVulns = scopedSnapshots.reduce((sum, s) => sum + s.stats.totalVulnerabilities, 0);
  const totalNewAdv = scannedTargets.reduce((sum, t) => sum + (t.diff?.summary.newAdvisories ?? 0), 0);
  const combinedStatus = scannedTargets.some((t) => t.current.status === "partial" || t.basePartial || t.baseUnreadableReason) ? "partial" : "complete";
  const anyBaseCompared = scannedTargets.some((t) => Boolean(t.diff));
  const ghOutput = env.GITHUB_OUTPUT;
  await appendOutput(ghOutput, "json-report", path3.resolve(cwd, jsonPath));
  await appendOutput(ghOutput, "markdown-report", path3.resolve(cwd, mdPath));
  await appendOutput(ghOutput, "sarif-report", writtenSarif);
  await appendOutput(ghOutput, "vulnerability-count", String(totalVulns));
  await appendOutput(ghOutput, "new-advisory-count", String(totalNewAdv));
  await appendOutput(ghOutput, "scan-status", combinedStatus);
  await appendOutput(ghOutput, "base-compared", anyBaseCompared ? "true" : "false");
  if (multiMode) {
    log(
      `Orvian scanned ${scannedTargets.length} lockfiles (${totalDeps} dependencies, ${totalVulns} advisories, status: ${combinedStatus}).`
    );
  } else {
    const single = scopedSnapshots[0];
    log(
      `Orvian scanned ${single.stats.totalDependencies} ${single.stats.totalDependencies === 1 ? "dependency" : "dependencies"} (${single.stats.totalVulnerabilities} advisories, status: ${single.status}).`
    );
  }
  let hasFailExit1 = false;
  let hasIncompleteExit2 = false;
  for (const { relLockfile, current, diff, baseUnreadableReason, basePartial, baseUnchecked, allowedSources, messages } of scannedTargets) {
    if (diff && diff.summary.sourceChanges > 0) {
      command(
        "warning",
        tag(
          relLockfile,
          `${diff.summary.sourceChanges} dependency source or integrity change${diff.summary.sourceChanges === 1 ? "" : "s"} compared with the base branch. See the job summary.`
        )
      );
    }
    const scriptChanges = diff?.metadataChanges.filter((c) => c.kind === "install_script_changed") ?? [];
    if (scriptChanges.length > 0) {
      command(
        "warning",
        tag(
          relLockfile,
          `Install scripts added or changed compared with the base branch: ${scriptChanges.map((c) => `${c.packageName}@${c.relevantVersion}`).join(", ")}. They run on install; review them before merging. See the job summary.`
        )
      );
    }
    const lockfileIssueCount = current.lockfileIssues?.length ?? 0;
    if (lockfileIssueCount > 0) {
      command(
        "error",
        tag(
          relLockfile,
          `Orvian found ${lockfileIssueCount} lockfile source finding${lockfileIssueCount === 1 ? "" : "s"}: the lockfile does not match what the package manager would install. See the job summary.`
        )
      );
      hasFailExit1 = true;
      continue;
    }
    if (diff) {
      const gate = runSourceGate(
        diff,
        current,
        {
          allowedSources,
          failOnIntegrityChange,
          failOnSourceChange,
          failOnUnverifiedIntegrity,
          allowUncheckedSources,
          failOnUncheckedAdvisory
        },
        ACTION_GATE_WORDING
      );
      for (const message of gate.messages) {
        command(message.level, tag(relLockfile, message.text));
        messages.push(message.text);
      }
      if (gate.failed) {
        hasFailExit1 = true;
        continue;
      }
      if (gate.unchecked) {
        hasIncompleteExit2 = true;
        continue;
      }
    }
    if (basePartial && (baseUnchecked || !allowPartial)) {
      command("error", tag(relLockfile, "Base scan incomplete. Check source coverage and upstream availability."));
      hasIncompleteExit2 = true;
    }
    if (baseUnreadableReason && needsBase) {
      if (failOnNewRaw !== "none") {
        command(
          "error",
          tag(
            relLockfile,
            "fail-on-new is set but the base branch lockfile could not be read, so new advisories cannot be determined. Failing closed."
          )
        );
      }
      if (failOnIntegrityChange || failOnSourceChange || failOnUnverifiedIntegrity) {
        command(
          "error",
          tag(
            relLockfile,
            "The source and integrity checks (fail-on-integrity-change, fail-on-source-change, fail-on-unverified-integrity) need the base branch lockfile, which could not be read. Failing closed. Use actions/checkout with fetch-depth: 0, or set compare-base: false to skip pull request comparison."
          )
        );
      }
      hasIncompleteExit2 = true;
      continue;
    }
    const reasons = current.incompleteReasons ?? (current.status === "partial" ? ["upstream"] : []);
    if (reasons.includes("unchecked-sources") && current.coverage) {
      command("error", tag(relLockfile, notCheckedMessage(current.coverage, current, ACTION_GUIDANCE)));
      hasIncompleteExit2 = true;
      continue;
    }
    if (reasons.includes("upstream") && !allowPartial) {
      command(
        "error",
        tag(
          relLockfile,
          "Orvian scan completed with partial or unavailable upstream data. Set allow-partial: true to accept incomplete scans."
        )
      );
      hasIncompleteExit2 = true;
      continue;
    }
    const totalBreaches = countThresholdBreaches(current, failOnRaw, prodOnly);
    if (totalBreaches > 0) {
      messages.push(`OSV matches at or above ${failOnRaw}: ${totalBreaches}`);
      command(
        "error",
        tag(relLockfile, `Orvian threshold exceeded: ${totalBreaches} advisories at or above "${failOnRaw}".`)
      );
      hasFailExit1 = true;
      continue;
    }
    if (diff) {
      const newBreaches = countNewAdvisoryThresholdBreaches(diff, current, failOnNewRaw, prodOnly);
      if (newBreaches > 0) {
        messages.push(`New OSV matches at or above ${failOnNewRaw}: ${newBreaches}`);
        command(
          "error",
          tag(relLockfile, `Orvian PR threshold exceeded: ${newBreaches} newly introduced advisories at or above "${failOnNewRaw}".`)
        );
        hasFailExit1 = true;
        continue;
      }
    }
  }
  const code = hasFailExit1 ? 1 : hasIncompleteExit2 ? 2 : 0;
  if (writeSummary && env.GITHUB_STEP_SUMMARY) {
    await fs2.appendFile(env.GITHUB_STEP_SUMMARY, jobSummary(scannedTargets, code, mdContent), "utf8");
  }
  return code;
}
function jobSummary(scannedTargets, code, mdContent) {
  const findings = [];
  const gaps = /* @__PURE__ */ new Set();
  const localOnly = scannedTargets[0]?.current.localOnly;
  if (localOnly) gaps.add("Local-only run. OSV and npm lookups were skipped.");
  for (const { relLockfile, current, diff, baseUnreadableReason, messages, basePartial } of scannedTargets) {
    const prefix = scannedTargets.length > 1 ? `${mdName(relLockfile)} \u2014 ` : "";
    const gap = (message) => gaps.add(prefix + message);
    if (baseUnreadableReason) gap("Base comparison unavailable. Check the base ref and fetch-depth: 0.");
    if (basePartial) gap("Base scan was partial. Advisory changes may be incomplete.");
    if (current.incompleteReasons?.includes("upstream")) gap("Some OSV or npm lookups failed.");
    if (current.coverage?.notChecked) gap(`Not checked: ${describeNotChecked(current.coverage)}`);
    if (current.coverage?.assumedPublic) gap(`Assumed public: ${current.coverage.assumedPublic}`);
    if (current.coverage?.excludedByScope) gap(`Excluded by scope: ${current.coverage.excludedByScope}`);
    if (diff?.advisoriesNoLongerChecked?.length) gap(`Advisories no longer checked: ${diff.advisoriesNoLongerChecked.length}`);
    if (!localOnly && diff?.unavailableMetadataComparisons) gap(`npm metadata comparisons unavailable: ${diff.unavailableMetadataComparisons}`);
    if (diff?.unverifiedIntegrityUpgrades.length) gap("Stronger integrity hashes could not be verified.");
    const highlights = [];
    if (current.lockfileIssues?.length) highlights.push(`Lockfile source findings: ${current.lockfileIssues.length}`);
    if (current.vulnerabilities.length) highlights.push(`OSV matches: ${current.vulnerabilities.length}`);
    if (diff) {
      const { newAdvisories, sourceChanges, metadataChanges } = diff.summary;
      if (newAdvisories) highlights.push(`New OSV matches: ${newAdvisories}`);
      if (sourceChanges) highlights.push(`Source or integrity changes: ${sourceChanges}`);
      if (metadataChanges) highlights.push(`Informational npm changes: ${metadataChanges}`);
      if (diff.summary.addedDependencies) highlights.push(`Added: ${diff.summary.addedDependencies}`);
      if (diff.summary.removedDependencies) highlights.push(`Removed: ${diff.summary.removedDependencies}`);
      if (diff.summary.versionChanges > 3) highlights.push(`Version changes: ${diff.summary.versionChanges}`);
      for (const change of diff.dependencyChanges) {
        if (change.kind === "version_changed" && diff.summary.versionChanges <= 3) {
          highlights.push(`${mdName(change.packageName)} ${mdName(change.previousValue)} \u2192 ${mdName(change.currentValue)}`);
        }
      }
    }
    if (highlights.length) findings.push(prefix + highlights.join(" \xB7 "));
    for (const message of messages) findings.push(prefix + mdText(message));
  }
  const result = ["Passed configured checks", "Failed configured checks", "Review incomplete"][code];
  const compared = scannedTargets.filter((t) => t.diff).length;
  const scope = compared ? `Lockfiles compared with base: ${compared} of ${scannedTargets.length}.` : "Inventory only. No base comparison.";
  const lines = [`## Orvian \u2014 ${result} (exit ${code})`, "", scope, ""];
  for (const finding of findings) lines.push(`- ${finding}`);
  if (gaps.size) lines.push("", "**Coverage limits**", "", ...Array.from(gaps, (gap) => `- ${gap}`));
  lines.push("", "<details><summary>Full dependency report</summary>", "", mdContent, "", "</details>", "");
  return lines.join("\n");
}

// action/src/main.ts
runGitHubAction().then((code) => {
  process.exitCode = code;
}).catch(() => {
  process.exitCode = 2;
});
