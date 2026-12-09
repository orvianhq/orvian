// action/src/index.ts
import { execFileSync } from "node:child_process";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";

// packages/core/src/brand.ts
var BRAND = {
  name: "Orvian",
  wordmark: "orvian",
  version: "0.1.3",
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
    return PUBLIC_NPM_HOSTS.has(parsed.hostname.toLowerCase());
  } catch {
    return false;
  }
}
var SCHEME_WITH_SLASHES_RE = /^[a-z][a-z0-9+.-]+:[/\\]+/i;
var SPECIAL_SCHEME_NO_SLASH_RE = /^(?:https?|wss?|ftp):(?![/\\])/i;
var PROTOCOL_RELATIVE_RE = /^[/\\]{2,}/;
var NORMALIZED_SCHEME_RE = /^(?:https?|wss?|ftp):/i;
var SCOPE_SEGMENT_RE = /^@[a-z0-9-~][a-z0-9-._~]*(?:\/|%2f)/i;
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
function extractInstallScripts(rawScripts) {
  const result = {};
  if (!rawScripts || typeof rawScripts !== "object" || Array.isArray(rawScripts)) {
    return result;
  }
  const record = rawScripts;
  for (const key of INSTALL_LIFECYCLE_SCRIPTS) {
    const val = record[key];
    if (typeof val === "string" && val.trim().length > 0) {
      result[key] = val.trim().slice(0, 1e3);
    }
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

// packages/core/src/coverage.ts
var UNCHECKED_REASON_LABELS = {
  "private-registry": "private registry, mirror or other host",
  git: "git",
  file: "file or tarball path",
  "no-resolved-url": "no resolved URL, registry not recorded",
  alias: "npm alias without resolved URL",
  bundled: "bundled, origin not proven",
  "unrecognized-source": "unrecognised source"
};
function checkBasis(dep, options = {}) {
  if (dep.sourceType === "registry") return "registry";
  if (dep.sourceType !== "unknown" || dep.resolvedUrl) return void 0;
  const kind = dep.unresolvedKind ?? "no-resolved";
  if (kind === "bundled-public") return "bundled";
  if (kind === "bundled-nonpublic") return void 0;
  return options.assumePublicUnresolved ? "assumed-public" : void 0;
}
function isOsvCheckable(dep, excludedNamespaces, options = {}) {
  return checkBasis(dep, options) !== void 0 && !matchesExcludedNamespace(dep.name, excludedNamespaces) && isValidNpmPackageName(dep.name) && isValidPackageVersion(dep.resolvedVersion);
}
function isNpmMetadataCheckable(dep, excludedNamespaces, options = {}) {
  const basis = checkBasis(dep, options);
  return (basis === "registry" || basis === "assumed-public") && isOsvCheckable(dep, excludedNamespaces, options);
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
    const assumable = assumableUnresolved(dependencies, excludedNamespaces);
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
function dependencyCheckStatus(dep, snapshot) {
  if (dep.sourceType === "local") return { checked: false, reason: "workspace-or-link" };
  if (snapshot.localOnly) return { checked: false, reason: "local-only" };
  if (matchesExcludedNamespace(dep.name, snapshot.excludedNamespaces)) {
    return { checked: false, reason: "excluded-by-scope" };
  }
  const options = { assumePublicUnresolved: snapshot.assumePublicUnresolved === true };
  const basis = checkBasis(dep, options);
  if (basis && isOsvCheckable(dep, void 0, options)) return { checked: true, basis };
  return { checked: false, reason: basis ? "unrecognized-source" : uncheckedReason(dep, options) ?? "unrecognized-source" };
}
function assumableUnresolved(dependencies, excludedNamespaces) {
  let n = 0;
  for (const dep of dependencies) {
    if (matchesExcludedNamespace(dep.name, excludedNamespaces)) continue;
    if (checkBasis(dep) !== void 0) continue;
    if (checkBasis(dep, { assumePublicUnresolved: true }) === "assumed-public" && isOsvCheckable(dep, void 0, { assumePublicUnresolved: true })) n++;
  }
  return n;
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
  const other = coverage.notChecked - assumable - hosted;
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
  if (!state.allowUncheckedSources) {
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
function notCheckedLine(snapshot) {
  const coverage = snapshot.coverage;
  if (!coverage || coverage.notChecked === 0) return void 0;
  if (snapshot.allowUncheckedSources) {
    return `${NOT_CHECKED_PREFIX} ${describeNotChecked(coverage)}; accepted with --allow-unchecked-sources`;
  }
  return notCheckedMessage(coverage, snapshot, REPORT_GUIDANCE);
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
        if (Object.keys(meta.installScripts).length > 0) {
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

// packages/core/src/exporter.ts
var REPORT_DISCLAIMER = "Results reflect OSV advisories and npm registry metadata observed at scan time. Advisory severity reflects the published vulnerability record and does not confirm exploitability in your project. An absence of findings does not prove software is safe. Informational metadata changes are not proof of compromise or malicious behavior.";
function exportSnapshotToJson(snapshot, diff, exportedAt = (/* @__PURE__ */ new Date()).toISOString()) {
  const payload = {
    tool: BRAND.name,
    toolVersion: BRAND.version,
    exportedAt,
    disclaimer: REPORT_DISCLAIMER,
    scan: {
      id: snapshot.id,
      projectName: snapshot.projectName,
      projectVersion: snapshot.projectVersion,
      fileName: snapshot.fileName,
      sourceLabel: snapshot.sourceLabel,
      localOnly: snapshot.localOnly,
      excludedNamespaces: snapshot.excludedNamespaces,
      lockfileVersion: snapshot.lockfileVersion,
      createdAt: snapshot.createdAt,
      completedAt: snapshot.completedAt,
      status: snapshot.status,
      vulnerabilityQueryStatus: snapshot.vulnerabilityQueryStatus,
      withdrawnAdvisoriesFiltered: snapshot.withdrawnAdvisoriesFiltered,
      lockfileIssues: snapshot.lockfileIssues ?? [],
      coverage: snapshot.coverage,
      coverageSummary: coverageLine(snapshot),
      assumePublicUnresolved: snapshot.assumePublicUnresolved,
      incompleteReasons: snapshot.incompleteReasons,
      allowUncheckedSources: snapshot.allowUncheckedSources,
      warnings: snapshot.warnings,
      stats: snapshot.stats
    },
    vulnerabilities: snapshot.vulnerabilities,
    dependencies: snapshot.dependencies.map((dep) => ({
      name: dep.name,
      resolvedVersion: dep.resolvedVersion,
      direct: dep.direct,
      dev: dep.dev,
      sourceType: dep.sourceType,
      ...dep.unresolvedKind ? { unresolvedKind: dep.unresolvedKind } : {},
      check: dependencyCheckStatus(dep, snapshot),
      aliasNames: dep.aliasNames,
      paths: dep.paths,
      introducedBy: dep.introducedBy,
      metadata: snapshot.metadataByKey[dep.key] ?? null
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
  if (dep.direct) return "Direct";
  const chain = dep.introducedBy?.[0];
  if (!chain || chain.length === 0) return "Transitive";
  return chain.join(" -> ");
}
function exportSnapshotToMarkdown(snapshot, diff, exportedAt = (/* @__PURE__ */ new Date()).toISOString()) {
  const lines = [];
  const { stats } = snapshot;
  const depByKey = new Map(snapshot.dependencies.map((d) => [d.key, d]));
  lines.push(`# ${BRAND.name} Dependency Report: ${mdText(snapshot.projectName)}`);
  lines.push("");
  lines.push(`- File: ${mdName(snapshot.fileName)} (lockfileVersion ${snapshot.lockfileVersion})`);
  if (snapshot.sourceLabel) {
    lines.push(`- Origin: ${mdText(snapshot.sourceLabel)}`);
  }
  if (snapshot.localOnly) {
    lines.push("- Mode: Local-only inventory (no external API queries performed)");
  }
  lines.push(`- Scanned: ${snapshot.createdAt}`);
  lines.push(`- Exported: ${exportedAt}`);
  lines.push(
    `- Status: ${describeStatus(snapshot)}`
  );
  lines.push(`- ${coverageLine(snapshot)}`);
  const notChecked = notCheckedLine(snapshot);
  if (notChecked) lines.push(`- ${notChecked}`);
  if (snapshot.coverage?.assumedPublic) lines.push(`- ${ASSUMED_PUBLIC_NOTE}`);
  lines.push(`- OSV query status: ${snapshot.vulnerabilityQueryStatus}`);
  lines.push("");
  lines.push(`> ${REPORT_DISCLAIMER}`);
  lines.push("");
  const lockfileIssues = snapshot.lockfileIssues ?? [];
  if (lockfileIssues.length > 0) {
    lines.push("## Lockfile Source Findings");
    lines.push("");
    lines.push(
      "These lockfile entries do not agree with what npm would install. Review them before merging."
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
    `- Dependencies: ${stats.totalDependencies} (${stats.directDependencies} direct, ${stats.transitiveDependencies} transitive; ${stats.productionDependencies} production, ${stats.optionalDependencies ?? 0} optional, ${stats.devDependencies} development)`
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
  const mdWarnings = snapshot.warnings.filter(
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
  if (snapshot.vulnerabilityQueryStatus === "skipped") {
    lines.push("Vulnerability queries were skipped (local-only inventory mode).");
  } else if (snapshot.vulnerabilityQueryStatus === "unavailable") {
    lines.push("Vulnerability data was unavailable due to an upstream OSV API failure.");
  } else if (snapshot.vulnerabilities.length === 0) {
    lines.push("No known vulnerabilities found for checked public registry packages.");
  } else {
    lines.push(
      "| Severity | Scope | Advisory | Package | Version | Path | Fixed In | Summary |"
    );
    lines.push("| --- | --- | --- | --- | --- | --- | --- | --- |");
    for (const v of snapshot.vulnerabilities) {
      const dep = depByKey.get(v.packageKey);
      const scope = dep ? { production: "Prod", optional: "Optional", development: "Dev" }[dependencyScope(dep)] : "Unknown";
      const fixed = v.fixedVersions.length > 0 ? v.fixedVersions.join(", ") : "None listed";
      lines.push(
        `| ${v.severity.toUpperCase()} | ${scope} | ${mdText(v.id)} | ${mdName(v.packageName)} | ${mdName(v.packageVersion)} | ${mdText(formatIntroPath(dep))} | ${mdText(fixed)} | ${mdText(v.summary)} |`
      );
    }
  }
  lines.push("");
  const deprecatedDeps = snapshot.dependencies.filter(
    (d) => snapshot.metadataByKey[d.key]?.deprecated
  );
  if (deprecatedDeps.length > 0) {
    lines.push("## Deprecated Packages");
    lines.push("");
    for (const d of deprecatedDeps) {
      const msg = snapshot.metadataByKey[d.key]?.deprecated ?? "";
      lines.push(`- ${mdName(`${d.name}@${d.resolvedVersion}`)} (${dependencyScope(d)}): ${mdText(msg)}`);
    }
    lines.push("");
  }
  const scriptDeps = snapshot.dependencies.filter((d) => {
    const meta = snapshot.metadataByKey[d.key];
    return meta && Object.keys(meta.installScripts).length > 0;
  });
  if (scriptDeps.length > 0) {
    lines.push("## Declared Installation Lifecycle Scripts");
    lines.push("");
    lines.push("Declared install scripts are informational and are not proof of malicious behavior.");
    lines.push("");
    for (const d of scriptDeps) {
      const scripts = snapshot.metadataByKey[d.key]?.installScripts ?? {};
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
  const counts = stats.uniqueAdvisorySeverityCounts ?? stats.severityCounts;
  const matches = unique !== stats.totalVulnerabilities ? `, matched ${stats.totalVulnerabilities} times across package versions` : "";
  return `${unique} ${unique === 1 ? "advisory" : "advisories"}${matches} (critical: ${counts.critical}, high: ${counts.high}, medium: ${counts.medium}, low: ${counts.low})`;
}
function sarifLevel(severity) {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}
function exportSnapshotToSarif(snapshot) {
  const depByKey = new Map(snapshot.dependencies.map((d) => [d.key, d]));
  const rulesById = /* @__PURE__ */ new Map();
  const results = [];
  for (const vuln of snapshot.vulnerabilities) {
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
              uri: snapshot.fileName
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
  for (const issue of snapshot.lockfileIssues ?? []) {
    const ruleId = `orvian/${issue.kind}`;
    if (!rulesById.has(ruleId)) {
      rulesById.set(ruleId, {
        id: ruleId,
        name: issue.kind,
        shortDescription: { text: "Lockfile entry does not match what npm would install" },
        properties: { tags: ["security", "dependency", "lockfile"] }
      });
    }
    results.push({
      ruleId,
      level: "error",
      message: { text: issue.message },
      locations: [{ physicalLocation: { artifactLocation: { uri: snapshot.fileName } } }],
      properties: { lockfilePath: issue.path, claimed: issue.claimed, actual: issue.actual }
    });
  }
  const sarif = {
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
              { level: "note", message: { text: coverageLine(snapshot) } },
              ...notCheckedLine(snapshot) ? [{ level: "warning", message: { text: notCheckedLine(snapshot) } }] : [],
              ...snapshot.coverage?.assumedPublic ? [{ level: "warning", message: { text: ASSUMED_PUBLIC_NOTE } }] : []
            ]
          }
        ],
        properties: { coverage: snapshot.coverage ?? null, assumePublicUnresolved: snapshot.assumePublicUnresolved === true }
      }
    ]
  };
  return JSON.stringify(sarif, (_key, value) => typeof value === "string" ? sanitizeText(value) : value, 2);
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
  return {
    ...raw,
    dependencies: deps,
    ...Array.isArray(raw.lockfileEntries) ? { lockfileEntries: raw.lockfileEntries.map(restripEntry) } : {},
    dependencyEdges: Array.isArray(raw.dependencyEdges) ? raw.dependencyEdges : [],
    lockfileIssues: Array.isArray(raw.lockfileIssues) ? raw.lockfileIssues.map(restripIssue) : [],
    stats: computeScanStats(
      deps,
      raw.metadataByKey ?? {},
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
function snapshotEntries(snapshot) {
  if (snapshot.lockfileEntries) return snapshot.lockfileEntries;
  return entriesFromRecords(snapshot.dependencies);
}
function entriesFromRecords(dependencies) {
  const entries = [];
  for (const dep of dependencies) {
    for (const path2 of dep.paths) {
      entries.push({
        path: path2,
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
  const options = { assumePublicUnresolved: current.assumePublicUnresolved === true };
  for (const dep of currDeps) {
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
    const prevScriptsStr = formatScripts(prevMeta.installScripts);
    const currScriptsStr = formatScripts(currMeta.installScripts);
    if (prevScriptsStr !== currScriptsStr) {
      const addedKeys = INSTALL_LIFECYCLE_SCRIPTS.filter(
        (k) => !prevMeta.installScripts[k] && Boolean(currMeta.installScripts[k])
      );
      const removedKeys = INSTALL_LIFECYCLE_SCRIPTS.filter(
        (k) => Boolean(prevMeta.installScripts[k]) && !currMeta.installScripts[k]
      );
      const modifiedKeys = INSTALL_LIFECYCLE_SCRIPTS.filter(
        (k) => Boolean(prevMeta.installScripts[k]) && Boolean(currMeta.installScripts[k]) && prevMeta.installScripts[k] !== currMeta.installScripts[k]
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
  for (const change of diff.dependencyChanges) {
    if (change.kind === "integrity_changed") {
      integrityChanges.push(`${change.packageName}@${change.relevantVersion}`);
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
  return { integrityChanges, disallowedSources };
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

// packages/core/src/lockfileParser.ts
var MAX_LOCKFILE_BYTES = 15 * 1024 * 1024;
var MAX_PACKAGE_ENTRIES = 15e3;
var LockfileParseError = class extends Error {
  code;
  constructor(code, message) {
    super(message);
    this.name = "LockfileParseError";
    this.code = code;
  }
};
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
var UNRESOLVED_RANK = {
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
function collectDirectSpecifiers(rootEntry) {
  const map = /* @__PURE__ */ new Map();
  if (!rootEntry) return map;
  const sections = [
    rootEntry.dependencies,
    rootEntry.devDependencies,
    rootEntry.optionalDependencies,
    rootEntry.peerDependencies
  ];
  for (const section of sections) {
    if (!section || typeof section !== "object" || Array.isArray(section)) continue;
    for (const [depName, spec] of Object.entries(section)) {
      if (typeof spec === "string" && !map.has(depName)) {
        map.set(depName, spec);
      }
    }
  }
  return map;
}
function collectDeclaredChildNames(entry, includeDev = false) {
  const names = /* @__PURE__ */ new Set();
  const sections = [entry.dependencies, entry.optionalDependencies, entry.peerDependencies];
  if (includeDev) sections.push(entry.devDependencies);
  for (const section of sections) {
    if (!section || typeof section !== "object" || Array.isArray(section)) continue;
    for (const key of Object.keys(section)) {
      if (key) names.add(key);
    }
  }
  return Array.from(names);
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
function computeDependencyPaths(dependencies, adjacency) {
  const maxDepth = 50;
  const maxPathsPerNode = 3;
  const pathsByKey = /* @__PURE__ */ new Map();
  const queue = [];
  for (const dep of dependencies) {
    if (dep.direct) {
      pathsByKey.set(dep.key, [[dep.key]]);
      queue.push({ key: dep.key, chain: [dep.key] });
    }
  }
  let head = 0;
  while (head < queue.length) {
    const current = queue[head++];
    if (current.chain.length >= maxDepth) continue;
    const children = adjacency.get(current.key);
    if (!children) continue;
    for (const childKey of children) {
      if (current.chain.includes(childKey)) continue;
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
  for (const dep of dependencies) {
    const chains = pathsByKey.get(dep.key);
    if (chains && !dep.direct) {
      dep.introducedBy = chains;
    } else if (dep.direct) {
      dep.introducedBy = [[dep.key]];
    }
  }
}
function parsePackageLock(rawText, fileName = "package-lock.json") {
  const byteSize = rawText.length > MAX_LOCKFILE_BYTES || rawText.length * 3 <= MAX_LOCKFILE_BYTES ? rawText.length : new TextEncoder().encode(rawText).byteLength;
  if (byteSize > MAX_LOCKFILE_BYTES) {
    throw new LockfileParseError(
      "FILE_TOO_LARGE",
      `File exceeds the 15 MB size limit (${(byteSize / (1024 * 1024)).toFixed(1)} MB).`
    );
  }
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
  const projectName = typeof root.name === "string" && root.name.trim() || typeof rootPkg?.name === "string" && rootPkg.name.trim() || fileName.replace(/\.json$/i, "") || "unnamed-project";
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
    if (sanitizedResolved && isRedactedResolvedValue(sanitizedResolved) && typeof entry.resolved === "string") {
      rememberRawResolved(lockfileEntry, entry.resolved.trim());
    }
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
      return { rank: 1 + UNRESOLVED_RANK[kind], unresolvedKind: kind };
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
  const folderPaths = [
    "",
    ...Array.from(rawEntryByPath.keys()).filter((p) => !p.includes("node_modules/"))
  ];
  for (const folder of folderPaths) {
    const folderEntry = folder === "" ? rootPkg : rawEntryByPath.get(folder);
    for (const [depName, spec] of collectDirectSpecifiers(folderEntry)) {
      const depKey = resolveChildPath(folder, depName, pathToKey);
      const record = depKey ? byKey.get(depKey) : void 0;
      if (!record || record.sourceType === "local") continue;
      record.direct = true;
      record.specifier ??= spec;
    }
  }
  const adjacency = /* @__PURE__ */ new Map();
  const edgeSeen = /* @__PURE__ */ new Set();
  const dependencyEdges = [];
  const addEdge = (parentKey, childKey) => {
    if (childKey === parentKey) return;
    let set = adjacency.get(parentKey);
    if (!set) {
      set = /* @__PURE__ */ new Set();
      adjacency.set(parentKey, set);
    }
    set.add(childKey);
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
      if (targetKey) addEdge(parentKey, targetKey);
    }
    const isFolder = !pkgPath.includes("node_modules/");
    for (const childName of collectDeclaredChildNames(entry, isFolder)) {
      const childKey = resolveChildPath(pkgPath, childName, pathToKey);
      if (childKey) addEdge(parentKey, childKey);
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
  computeDependencyPaths(dependencies, adjacency);
  dependencyEdges.sort((a, b) => a.from.localeCompare(b.from) || a.to.localeCompare(b.to));
  return {
    projectName,
    projectVersion,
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
function skipReasonFor(dep, excludedByNamespace) {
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
  if (checkBasis(dep) === "bundled") {
    return "Bundled inside a public npm registry package: checked against OSV by name and version, but registry metadata describes a separate download, so it is not used.";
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
    now = () => (/* @__PURE__ */ new Date()).toISOString(),
    onProgress
  } = options;
  const results = {};
  const toFetch = [];
  const initialSkipped = [];
  for (const dep of dependencies) {
    const excludedByNamespace = matchesExcludedNamespace(dep.name, excludeNamespaces);
    if (excludedByNamespace || !isNpmMetadataCheckable(dep, excludeNamespaces, { assumePublicUnresolved })) {
      const meta = {
        key: dep.key,
        name: dep.name,
        version: dep.resolvedVersion,
        status: "skipped",
        error: skipReasonFor(dep, excludedByNamespace),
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
              installScripts: extractInstallScripts(raw.scripts),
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
    now = () => (/* @__PURE__ */ new Date()).toISOString()
  } = options;
  const queryable = dependencies.filter(
    (d) => isOsvCheckable(d, excludeNamespaces, { assumePublicUnresolved })
  );
  if (queryable.length === 0) {
    return {
      findings: [],
      status: "ok",
      withdrawnFiltered: 0,
      warnings: []
    };
  }
  const warnings = [];
  const hitsByPackageKey = /* @__PURE__ */ new Map();
  const allVulnIds = /* @__PURE__ */ new Set();
  let failedBatches = 0;
  let totalBatches = 0;
  let unfinishedPagination = 0;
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
              }
            }
          }
          if (typeof res.next_page_token === "string" && res.next_page_token.trim()) {
            nextPending.push({ dep: item.dep, pageToken: res.next_page_token });
          }
        }
        pending = nextPending;
      } catch (err) {
        if (signal?.aborted || err instanceof Error && err.name === "AbortError") {
          throw err;
        }
        failedBatches++;
        warnings.push(
          `OSV vulnerability batch query failed (${err instanceof Error ? err.message : "network error"}).`
        );
        break;
      }
    }
    if (pending.length > 0 && failedBatches === failedBeforeSlice) {
      unfinishedPagination += pending.length;
    }
  }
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
      warnings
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
          (val) => Boolean(val && typeof val.id === "string")
        );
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
  const status = failedBatches > 0 || failedDetailCount > 0 || unfinishedPagination > 0 ? "partial" : "ok";
  return {
    findings,
    status,
    withdrawnFiltered: withdrawnSeen.size,
    warnings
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
function appendIntegrityIssues(issues, warnings, entries, metadataByKey) {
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
  if (vulnerabilityQueryStatus !== "ok" || metadataUnavailable > 0) reasons.push("upstream");
  if (coverage && coverage.notChecked > 0 && !allowUncheckedSources) {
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
  const coverage = localOnly ? void 0 : computeCoverage(parsed.dependencies, excludedNamespaces, { assumePublicUnresolved });
  const createdAt = now();
  const id = createScanId();
  const state = {
    metadataByKey: {},
    vulnerabilities: [],
    vulnerabilityQueryStatus: localOnly ? "skipped" : "pending",
    withdrawnAdvisoriesFiltered: 0,
    lockfileIssues: [...parsed.issues]
  };
  const warnings = [
    ...parsed.warnings,
    ...parsed.issues.map((i) => i.message),
    ...coverageWarning(coverage, assumePublicUnresolved)
  ];
  const queryableCount = localOnly ? 0 : parsed.dependencies.filter(
    (d) => isNpmMetadataCheckable(d, excludedNamespaces, { assumePublicUnresolved })
  ).length;
  let osvDone = localOnly;
  let metadataCompleted = 0;
  const buildSnapshot = (status, completedAt, incompleteReasons) => ({
    id,
    projectName: parsed.projectName,
    projectVersion: parsed.projectVersion,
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
    now
  }).then((res) => {
    state.vulnerabilities = res.findings;
    state.vulnerabilityQueryStatus = res.status;
    state.withdrawnAdvisoriesFiltered = res.withdrawnFiltered;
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
  appendIntegrityIssues(state.lockfileIssues, warnings, parsed.entries, state.metadataByKey);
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
function gitSucceeds(args, cwd) {
  try {
    execFileSync("git", args, { cwd, stdio: "ignore" });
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
  if (!gitSucceeds(["cat-file", "-e", `${ref}:${lockfileRelPath}`], cwd)) {
    return { kind: "absent", ref };
  }
  try {
    const text = execFileSync("git", ["show", `${ref}:${lockfileRelPath}`], {
      cwd,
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
var EMPTY_LOCKFILE = JSON.stringify({ lockfileVersion: 3, packages: { "": {} } });
async function appendOutput(filePath, key, value) {
  if (!filePath) return;
  await fs.appendFile(filePath, `${key}=${value}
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
  const lockfileInput = getInput(env, "lockfile", "package-lock.json");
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
  let allowedSources;
  try {
    allowedSources = parseAllowedSources(getInput(env, "allowed-sources", DEFAULT_ALLOWED_SOURCES));
  } catch (err) {
    command("error", err instanceof Error ? err.message : String(err));
    return 2;
  }
  if (!isValidFailThreshold(failOnRaw)) {
    command("error", `Invalid fail-on threshold "${failOnRaw}". Use critical, high, medium, low or none.`);
    return 2;
  }
  if (!isValidFailThreshold(failOnNewRaw)) {
    command("error", `Invalid fail-on-new threshold "${failOnNewRaw}". Use critical, high, medium, low or none.`);
    return 2;
  }
  let relLockfile;
  try {
    relLockfile = validateSafeRelativePath(lockfileInput);
  } catch (err) {
    command("error", `${err instanceof Error ? err.message : String(err)}`);
    return 2;
  }
  const resolvedLockfile = path.resolve(cwd, relLockfile);
  const workspaceRoot = path.resolve(cwd);
  if (!resolvedLockfile.startsWith(workspaceRoot + path.sep) && resolvedLockfile !== workspaceRoot) {
    command("error", "Lockfile path escapes repository workspace.");
    return 2;
  }
  const realWorkspace = await fs.realpath(path.resolve(env.GITHUB_WORKSPACE?.trim() || cwd));
  let lockfileStat;
  try {
    lockfileStat = await fs.lstat(resolvedLockfile);
  } catch {
    command("error", `Could not read lockfile at "${relLockfile}".`);
    return 2;
  }
  if (lockfileStat.size > MAX_LOCKFILE_BYTES) {
    command(
      "error",
      `Lockfile error (FILE_TOO_LARGE): "${relLockfile}" exceeds the 15 MB size limit (${(lockfileStat.size / (1024 * 1024)).toFixed(1)} MB).`
    );
    return 2;
  }
  if (lockfileStat.isSymbolicLink()) {
    command("error", `Lockfile "${relLockfile}" is a symlink; refusing to follow it.`);
    return 2;
  }
  const realLockfile = await fs.realpath(resolvedLockfile);
  if (!realLockfile.startsWith(realWorkspace + path.sep)) {
    command("error", `Lockfile "${relLockfile}" resolves outside the workspace; refusing to read it.`);
    return 2;
  }
  let rawLockfile;
  try {
    rawLockfile = await fs.readFile(realLockfile, "utf8");
  } catch {
    command("error", `Could not read lockfile at "${relLockfile}".`);
    return 2;
  }
  const outDir = path.join(env.RUNNER_TEMP || os.tmpdir(), "orvian-action-reports");
  await fs.mkdir(outDir, { recursive: true });
  const jsonPath = getInput(env, "json-output", path.join(outDir, "orvian-report.json"));
  const mdPath = getInput(env, "markdown-output", path.join(outDir, "orvian-summary.md"));
  const sarifPath = getInput(env, "sarif-output", path.join(outDir, "orvian-report.sarif.json"));
  const cache = new RequestCache({ persistence: null });
  const current = await runLockfileScan(rawLockfile, path.basename(relLockfile), {
    cache,
    fetchImpl: options?.fetchImpl,
    localOnly,
    excludeNamespaces: excludeScopes,
    allowUncheckedSources,
    assumePublicUnresolved
  });
  let diff = null;
  let baseUnreadableReason;
  const baseRef = env.GITHUB_BASE_REF?.trim();
  const eventName = env.GITHUB_EVENT_NAME?.trim();
  const needsBase = failOnNewRaw !== "none" || failOnIntegrityChange || failOnSourceChange || failOnUnverifiedIntegrity || failOnUncheckedAdvisory;
  if (compareBase && (eventName === "pull_request" || eventName === "pull_request_target")) {
    const base = readGitBaseLockfile(baseRef, relLockfile, cwd);
    if (base.kind === "unreadable") {
      baseUnreadableReason = base.reason;
      const message = `Could not compare against the base branch: ${base.reason}. The base lockfile must be readable for pull request comparisons; use actions/checkout with fetch-depth: 0.`;
      command(needsBase ? "error" : "warning", message);
    } else {
      if (base.kind === "absent") {
        command("notice", `${relLockfile} does not exist on ${base.ref}; every dependency counts as new.`);
      }
      try {
        const baseline = await runLockfileScan(
          base.kind === "ok" ? base.text : EMPTY_LOCKFILE,
          path.basename(relLockfile),
          {
            cache,
            fetchImpl: options?.fetchImpl,
            localOnly,
            excludeNamespaces: excludeScopes,
            allowUncheckedSources,
            assumePublicUnresolved
          }
        );
        diff = compareSnapshots(baseline, current);
      } catch (err) {
        baseUnreadableReason = `the base lockfile could not be parsed (${sanitizeText(err instanceof Error ? err.message : String(err))})`;
        command(
          needsBase ? "error" : "warning",
          `Could not compare against the base branch: ${baseUnreadableReason}.`
        );
      }
    }
  }
  const jsonContent = exportSnapshotToJson(current, diff);
  const mdContent = exportSnapshotToMarkdown(current, diff);
  await fs.mkdir(path.dirname(path.resolve(cwd, jsonPath)), { recursive: true });
  await fs.mkdir(path.dirname(path.resolve(cwd, mdPath)), { recursive: true });
  await fs.writeFile(path.resolve(cwd, jsonPath), jsonContent, "utf8");
  await fs.writeFile(path.resolve(cwd, mdPath), mdContent, "utf8");
  let writtenSarif = "";
  if (generateSarif) {
    const sarifContent = exportSnapshotToSarif(current);
    const resolvedSarif = path.resolve(cwd, sarifPath);
    await fs.mkdir(path.dirname(resolvedSarif), { recursive: true });
    await fs.writeFile(resolvedSarif, sarifContent, "utf8");
    writtenSarif = resolvedSarif;
  }
  if (writeSummary && env.GITHUB_STEP_SUMMARY) {
    await fs.appendFile(env.GITHUB_STEP_SUMMARY, `${mdContent}
`, "utf8");
  }
  const ghOutput = env.GITHUB_OUTPUT;
  await appendOutput(ghOutput, "json-report", path.resolve(cwd, jsonPath));
  await appendOutput(ghOutput, "markdown-report", path.resolve(cwd, mdPath));
  await appendOutput(ghOutput, "sarif-report", writtenSarif);
  await appendOutput(ghOutput, "vulnerability-count", String(current.stats.totalVulnerabilities));
  await appendOutput(ghOutput, "new-advisory-count", String(diff?.summary.newAdvisories ?? 0));
  await appendOutput(ghOutput, "scan-status", current.status);
  await appendOutput(ghOutput, "base-compared", diff ? "true" : "false");
  log(
    `Orvian scanned ${current.stats.totalDependencies} dependencies (${current.stats.totalVulnerabilities} advisories, status: ${current.status}).`
  );
  if (diff && diff.summary.sourceChanges > 0) {
    command(
      "warning",
      `${diff.summary.sourceChanges} dependency source or integrity change${diff.summary.sourceChanges === 1 ? "" : "s"} compared with the base branch. See the job summary.`
    );
  }
  const scriptChanges = diff?.metadataChanges.filter((c) => c.kind === "install_script_changed") ?? [];
  if (scriptChanges.length > 0) {
    command(
      "warning",
      `Install scripts added or changed compared with the base branch: ${scriptChanges.map((c) => `${c.packageName}@${c.relevantVersion}`).join(", ")}. They run on npm install; review them before merging. See the job summary.`
    );
  }
  const lockfileIssueCount = current.lockfileIssues?.length ?? 0;
  if (lockfileIssueCount > 0) {
    command(
      "error",
      `Orvian found ${lockfileIssueCount} lockfile source finding${lockfileIssueCount === 1 ? "" : "s"}: the lockfile does not match what npm would install. See the job summary.`
    );
    return 1;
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
    for (const message of gate.messages) command(message.level, message.text);
    if (gate.failed) return 1;
    if (gate.unchecked) return 2;
  }
  if (baseUnreadableReason && needsBase) {
    if (failOnNewRaw !== "none") {
      command(
        "error",
        "fail-on-new is set but the base branch lockfile could not be read, so new advisories cannot be determined. Failing closed."
      );
    }
    if (failOnIntegrityChange || failOnSourceChange || failOnUnverifiedIntegrity) {
      command(
        "error",
        "The source and integrity checks (fail-on-integrity-change, fail-on-source-change, fail-on-unverified-integrity) need the base branch lockfile, which could not be read. Failing closed. Use actions/checkout with fetch-depth: 0, or set compare-base: false to skip pull request comparison."
      );
    }
    return 2;
  }
  const reasons = current.incompleteReasons ?? (current.status === "partial" ? ["upstream"] : []);
  if (reasons.includes("unchecked-sources") && current.coverage) {
    command(
      "error",
      notCheckedMessage(current.coverage, current, ACTION_GUIDANCE)
    );
    return 2;
  }
  if (reasons.includes("upstream") && !allowPartial) {
    command(
      "error",
      "Orvian scan completed with partial or unavailable upstream data. Set allow-partial: true to accept incomplete scans."
    );
    return 2;
  }
  const totalBreaches = countThresholdBreaches(current, failOnRaw, prodOnly);
  if (totalBreaches > 0) {
    command(
      "error",
      `Orvian threshold exceeded: ${totalBreaches} advisories at or above "${failOnRaw}".`
    );
    return 1;
  }
  if (diff) {
    const newBreaches = countNewAdvisoryThresholdBreaches(diff, current, failOnNewRaw, prodOnly);
    if (newBreaches > 0) {
      command(
        "error",
        `Orvian PR threshold exceeded: ${newBreaches} newly introduced advisories at or above "${failOnNewRaw}".`
      );
      return 1;
    }
  }
  return 0;
}

// action/src/main.ts
runGitHubAction().then((code) => {
  process.exitCode = code;
}).catch(() => {
  process.exitCode = 2;
});
