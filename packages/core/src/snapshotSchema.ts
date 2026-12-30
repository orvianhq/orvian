// Validates snapshot files read from disk (for example `orvian compare baseline.json`).
// Builds fresh objects from known, correctly typed fields only; unknown fields are dropped.
import { stripUrlCredentials } from './security';
import {
  INSTALL_LIFECYCLE_SCRIPTS,
  type DependencyEdge,
  type DependencyRecord,
  type DependencySourceType,
  type LockfileEntry,
  type LockfileFormat,
  type LockfileIssue,
  type PackageMetadata,
  type ScanSnapshot,
  type SeverityLevel,
  type UnresolvedKind,
  type VulnerabilityFinding,
} from './types';

export class SnapshotValidationError extends Error {
  constructor(path: string, problem: string) {
    super(`Invalid snapshot: ${path} ${problem}`);
    this.name = 'SnapshotValidationError';
  }
}

const MAX_ITEMS = 100_000;
const LOCKFILE_FORMATS: readonly LockfileFormat[] = ['npm', 'pnpm', 'yarn-classic', 'yarn-berry'];
const SOURCE_TYPES: readonly DependencySourceType[] = [
  'registry', 'private-registry', 'local', 'git', 'file', 'unknown',
];
const UNRESOLVED_KINDS: readonly UnresolvedKind[] = [
  'bundled-public', 'alias', 'no-resolved', 'bundled-unknown', 'bundled-nonpublic',
];
const SEVERITIES: readonly SeverityLevel[] = ['critical', 'high', 'medium', 'low', 'unknown'];
const STATUSES: readonly ScanSnapshot['status'][] = ['scanning', 'complete', 'partial', 'cancelled', 'error'];
const QUERY_STATUSES: readonly ScanSnapshot['vulnerabilityQueryStatus'][] = [
  'pending', 'ok', 'partial', 'unavailable', 'skipped',
];
const META_STATUSES: readonly PackageMetadata['status'][] = ['ok', 'unavailable', 'skipped'];
const ISSUE_KINDS: readonly LockfileIssue['kind'][] = [
  'tarball_version_mismatch', 'tarball_name_mismatch', 'unrecognized_registry_tarball', 'integrity_mismatch',
  'unsupported_integrity_algorithm',
];

type Obj = Record<string, unknown>;

function isObject(v: unknown): v is Obj {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}
function obj(v: unknown, path: string): Obj {
  if (!isObject(v)) throw new SnapshotValidationError(path, 'must be an object');
  return v;
}
function arr(v: unknown, path: string): unknown[] {
  if (!Array.isArray(v)) throw new SnapshotValidationError(path, 'must be an array');
  if (v.length > MAX_ITEMS) throw new SnapshotValidationError(path, `has more than ${MAX_ITEMS} items`);
  return v;
}
function str(v: unknown, path: string): string {
  if (typeof v !== 'string') throw new SnapshotValidationError(path, 'must be a string');
  return v;
}
function optStr(v: unknown, path: string): string | undefined {
  return v === undefined || v === null ? undefined : str(v, path);
}
function bool(v: unknown, path: string, fallback?: boolean): boolean {
  if ((v === undefined || v === null) && fallback !== undefined) return fallback;
  if (typeof v !== 'boolean') throw new SnapshotValidationError(path, 'must be true or false');
  return v;
}
function num(v: unknown, path: string, fallback?: number): number {
  if ((v === undefined || v === null) && fallback !== undefined) return fallback;
  if (typeof v !== 'number' || !Number.isFinite(v)) throw new SnapshotValidationError(path, 'must be a number');
  return v;
}
function oneOf<T extends string>(v: unknown, allowed: readonly T[], path: string, fallback?: T): T {
  if ((v === undefined || v === null) && fallback !== undefined) return fallback;
  if (typeof v !== 'string' || !(allowed as readonly string[]).includes(v)) {
    throw new SnapshotValidationError(path, `must be one of: ${allowed.join(', ')}`);
  }
  return v as T;
}
function strList(v: unknown, path: string): string[] {
  if (v === undefined || v === null) return [];
  return arr(v, path).map((item, i) => str(item, `${path}[${i}]`));
}

function dependency(v: unknown, p: string): DependencyRecord {
  const d = obj(v, p);
  const claim = d.lockfileClaim === undefined ? undefined : obj(d.lockfileClaim, `${p}.lockfileClaim`);
  return {
    key: str(d.key, `${p}.key`),
    name: str(d.name, `${p}.name`),
    resolvedVersion: str(d.resolvedVersion, `${p}.resolvedVersion`),
    specifier: optStr(d.specifier, `${p}.specifier`),
    direct: bool(d.direct, `${p}.direct`),
    dev: bool(d.dev, `${p}.dev`),
    optional: bool(d.optional, `${p}.optional`, false),
    devOptional: bool(d.devOptional, `${p}.devOptional`, false),
    peer: bool(d.peer, `${p}.peer`, false),
    bundled: bool(d.bundled, `${p}.bundled`, false),
    extraneous: bool(d.extraneous, `${p}.extraneous`, false),
    aliasNames: strList(d.aliasNames, `${p}.aliasNames`),
    sourceType: oneOf(d.sourceType, SOURCE_TYPES, `${p}.sourceType`),
    // Snapshots written by older versions may hold credentials the parser now strips.
    resolvedUrl: stripUrlCredentials(optStr(d.resolvedUrl, `${p}.resolvedUrl`)),
    integrity: optStr(d.integrity, `${p}.integrity`),
    paths: strList(d.paths, `${p}.paths`),
    introducedBy:
      d.introducedBy === undefined
        ? []
        : arr(d.introducedBy, `${p}.introducedBy`).map((c, i) => strList(c, `${p}.introducedBy[${i}]`)),
    dependsOnKeys: strList(d.dependsOnKeys, `${p}.dependsOnKeys`),
    versionCountForPackage: num(d.versionCountForPackage, `${p}.versionCountForPackage`, 1),
    // Left unset when a snapshot did not record it, so a comparison never mistakes "not
    // recorded" for "not set".
    ...(d.hasInstallScriptInLockfile === undefined
      ? {}
      : { hasInstallScriptInLockfile: bool(d.hasInstallScriptInLockfile, `${p}.hasInstallScriptInLockfile`, false) }),
    licenseFromLockfile: optStr(d.licenseFromLockfile, `${p}.licenseFromLockfile`),
    ...(d.unresolvedKind === undefined
      ? {}
      : { unresolvedKind: oneOf(d.unresolvedKind, UNRESOLVED_KINDS, `${p}.unresolvedKind`) }),
    ...(claim
      ? {
          lockfileClaim: {
            name: str(claim.name, `${p}.lockfileClaim.name`),
            version: str(claim.version, `${p}.lockfileClaim.version`),
          },
        }
      : {}),
  };
}

function metadata(v: unknown, p: string): PackageMetadata {
  const m = obj(v, p);
  const scriptsIn = m.installScripts === undefined ? {} : obj(m.installScripts, `${p}.installScripts`);
  const installScripts: PackageMetadata['installScripts'] = {};
  for (const k of INSTALL_LIFECYCLE_SCRIPTS) {
    const s = optStr(scriptsIn[k], `${p}.installScripts.${k}`);
    if (s !== undefined) installScripts[k] = s;
  }
  return {
    key: str(m.key, `${p}.key`),
    name: str(m.name, `${p}.name`),
    version: str(m.version, `${p}.version`),
    status: oneOf(m.status, META_STATUSES, `${p}.status`),
    error: optStr(m.error, `${p}.error`),
    deprecated: optStr(m.deprecated, `${p}.deprecated`),
    maintainers: strList(m.maintainers, `${p}.maintainers`),
    publisher: optStr(m.publisher, `${p}.publisher`),
    installScripts,
    license: optStr(m.license, `${p}.license`),
    registryIntegrity: optStr(m.registryIntegrity, `${p}.registryIntegrity`),
    description: optStr(m.description, `${p}.description`),
    homepage: optStr(m.homepage, `${p}.homepage`),
    repository: optStr(m.repository, `${p}.repository`),
    observedAt: optStr(m.observedAt, `${p}.observedAt`) ?? '',
    source: optStr(m.source, `${p}.source`) ?? '',
  };
}

function vulnerability(v: unknown, p: string): VulnerabilityFinding {
  const f = obj(v, p);
  const summary = str(f.summary, `${p}.summary`);
  return {
    id: str(f.id, `${p}.id`),
    aliases: strList(f.aliases, `${p}.aliases`),
    packageKey: str(f.packageKey, `${p}.packageKey`),
    packageName: str(f.packageName, `${p}.packageName`),
    packageVersion: str(f.packageVersion, `${p}.packageVersion`),
    summary,
    details: optStr(f.details, `${p}.details`) ?? summary,
    severity: oneOf(f.severity, SEVERITIES, `${p}.severity`),
    cvssScore: f.cvssScore === undefined ? undefined : num(f.cvssScore, `${p}.cvssScore`),
    cvssVector: optStr(f.cvssVector, `${p}.cvssVector`),
    fixedVersions: strList(f.fixedVersions, `${p}.fixedVersions`),
    references:
      f.references === undefined
        ? []
        : arr(f.references, `${p}.references`).map((r, i) => {
            const ref = obj(r, `${p}.references[${i}]`);
            return {
              url: str(ref.url, `${p}.references[${i}].url`),
              type: optStr(ref.type, `${p}.references[${i}].type`),
            };
          }),
    published: optStr(f.published, `${p}.published`),
    modified: optStr(f.modified, `${p}.modified`),
    observedAt: optStr(f.observedAt, `${p}.observedAt`) ?? '',
    source: 'OSV',
    evidence: optStr(f.evidence, `${p}.evidence`) ?? '',
  };
}

function lockfileEntry(v: unknown, p: string): LockfileEntry {
  const e = obj(v, p);
  return {
    path: str(e.path, `${p}.path`),
    key: str(e.key, `${p}.key`),
    name: str(e.name, `${p}.name`),
    version: str(e.version, `${p}.version`),
    sourceType: oneOf(e.sourceType, SOURCE_TYPES, `${p}.sourceType`),
    resolvedUrl: stripUrlCredentials(optStr(e.resolvedUrl, `${p}.resolvedUrl`)),
    ...(bool(e.resolvedHasQuery, `${p}.resolvedHasQuery`, false) ? { resolvedHasQuery: true as const } : {}),
    integrity: optStr(e.integrity, `${p}.integrity`),
  };
}

function issue(v: unknown, p: string): LockfileIssue {
  const i = obj(v, p);
  const kind = oneOf(i.kind, ISSUE_KINDS, `${p}.kind`);
  const actual = str(i.actual, `${p}.actual`);
  return {
    kind,
    path: str(i.path, `${p}.path`),
    packageKey: str(i.packageKey, `${p}.packageKey`),
    claimed: str(i.claimed, `${p}.claimed`),
    // For this kind, actual is the resolved URL.
    actual: kind === 'unrecognized_registry_tarball' ? (stripUrlCredentials(actual) ?? '') : actual,
    message: str(i.message, `${p}.message`),
  };
}

/**
 * Validates an untrusted snapshot object and returns a clean copy. Throws
 * SnapshotValidationError naming the first invalid field. Stats are not trusted and must
 * be recomputed by the caller (normalizeStoredSnapshot does this).
 */
export function validateSnapshot(raw: unknown): ScanSnapshot {
  const s = obj(raw, 'snapshot');
  const dependencies = arr(s.dependencies, 'dependencies').map((d, i) =>
    dependency(d, `dependencies[${i}]`),
  );
  const metadataByKey: Record<string, PackageMetadata> = Object.create(null);
  if (s.metadataByKey !== undefined) {
    const entries = Object.entries(obj(s.metadataByKey, 'metadataByKey'));
    if (entries.length > MAX_ITEMS) throw new SnapshotValidationError('metadataByKey', 'has too many entries');
    for (const [k, m] of entries) metadataByKey[k] = metadata(m, `metadataByKey[${JSON.stringify(k)}]`);
  }
  const dependencyEdges: DependencyEdge[] =
    s.dependencyEdges === undefined
      ? []
      : arr(s.dependencyEdges, 'dependencyEdges').map((e, i) => {
          const edge = obj(e, `dependencyEdges[${i}]`);
          return { from: str(edge.from, `dependencyEdges[${i}].from`), to: str(edge.to, `dependencyEdges[${i}].to`) };
        });
  let lockfileVersion: number | string;
  if (s.lockfileVersion === undefined) {
    lockfileVersion = 3;
  } else if (typeof s.lockfileVersion === 'number' && Number.isFinite(s.lockfileVersion) && s.lockfileVersion >= 1) {
    lockfileVersion = s.lockfileVersion;
  } else if (typeof s.lockfileVersion === 'string' && s.lockfileVersion.trim().length > 0 && s.lockfileVersion.length <= 40) {
    lockfileVersion = s.lockfileVersion.trim();
  } else {
    throw new SnapshotValidationError('lockfileVersion', 'must be a valid version number or string');
  }
  const lockfileFormat =
    s.lockfileFormat === undefined ? undefined : oneOf(s.lockfileFormat, LOCKFILE_FORMATS, 'lockfileFormat');
  return {
    id: optStr(s.id, 'id') ?? 'baseline',
    projectName: optStr(s.projectName, 'projectName') ?? 'baseline',
    projectVersion: optStr(s.projectVersion, 'projectVersion'),
    ...(lockfileFormat ? { lockfileFormat } : {}),
    lockfileVersion,
    fileName: optStr(s.fileName, 'fileName') ?? 'package-lock.json',
    sourceLabel: optStr(s.sourceLabel, 'sourceLabel'),
    localOnly: s.localOnly === undefined ? undefined : bool(s.localOnly, 'localOnly'),
    excludedNamespaces: s.excludedNamespaces === undefined ? undefined : strList(s.excludedNamespaces, 'excludedNamespaces'),
    ...(s.assumePublicUnresolved === undefined
      ? {}
      : { assumePublicUnresolved: bool(s.assumePublicUnresolved, 'assumePublicUnresolved') }),
    ...(s.assumedPublicKeys === undefined
      ? {}
      : { assumedPublicKeys: strList(s.assumedPublicKeys, 'assumedPublicKeys') }),
    ...(s.assumedPublicMetadata === undefined
      ? {}
      : { assumedPublicMetadata: bool(s.assumedPublicMetadata, 'assumedPublicMetadata') }),
    ...(s.failedOsvKeys === undefined
      ? {}
      : { failedOsvKeys: strList(s.failedOsvKeys, 'failedOsvKeys') }),
    createdAt: optStr(s.createdAt, 'createdAt') ?? '',
    completedAt: optStr(s.completedAt, 'completedAt'),
    status: oneOf(s.status, STATUSES, 'status', 'complete'),
    dependencies,
    ...(s.lockfileEntries === undefined
      ? {}
      : {
          lockfileEntries: arr(s.lockfileEntries, 'lockfileEntries').map((v, i) =>
            lockfileEntry(v, `lockfileEntries[${i}]`),
          ),
        }),
    dependencyEdges,
    metadataByKey,
    vulnerabilities:
      s.vulnerabilities === undefined
        ? []
        : arr(s.vulnerabilities, 'vulnerabilities').map((v, i) => vulnerability(v, `vulnerabilities[${i}]`)),
    vulnerabilityQueryStatus: oneOf(s.vulnerabilityQueryStatus, QUERY_STATUSES, 'vulnerabilityQueryStatus', 'ok'),
    withdrawnAdvisoriesFiltered: num(s.withdrawnAdvisoriesFiltered, 'withdrawnAdvisoriesFiltered', 0),
    lockfileIssues:
      s.lockfileIssues === undefined
        ? []
        : arr(s.lockfileIssues, 'lockfileIssues').map((v, i) => issue(v, `lockfileIssues[${i}]`)),
    warnings: strList(s.warnings, 'warnings'),
    stats: undefined as unknown as ScanSnapshot['stats'], // recomputed by normalizeStoredSnapshot
  };
}
