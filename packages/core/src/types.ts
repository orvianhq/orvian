export type LockfileFormat = 'npm' | 'pnpm' | 'yarn-classic' | 'yarn-berry';

export type DependencySourceType =
  | 'registry'
  | 'private-registry'
  | 'local'
  | 'git'
  | 'file'
  | 'unknown';

export type SeverityLevel = 'critical' | 'high' | 'medium' | 'low' | 'unknown';

export const INSTALL_LIFECYCLE_SCRIPTS = [
  'preinstall',
  'install',
  'postinstall',
  'prepare',
  'preuninstall',
  'uninstall',
  'postuninstall',
] as const;

export type LifecycleScriptKey = (typeof INSTALL_LIFECYCLE_SCRIPTS)[number];

export interface DependencyEdge {
  from: string;
  to: string;
}

export interface DependencyRecord {
  /** Deterministic key: `${name}@${resolvedVersion}` (or path-scoped for unversioned local deps) */
  key: string;
  /** Actual npm package name (resolves npm aliases) */
  name: string;
  /** Exact resolved version from lockfile */
  resolvedVersion: string;
  /** Direct specifier from root package if direct */
  specifier?: string;
  direct: boolean;
  /** Lockfile "dev": only needed for development */
  dev: boolean;
  /** Lockfile "optional": only reachable through optional dependencies */
  optional: boolean;
  /** Lockfile "devOptional": in the dev tree and the optional tree, not required in production */
  devOptional?: boolean;
  peer: boolean;
  bundled: boolean;
  extraneous: boolean;
  /** Alias names if imported under an alias (e.g., node_modules/my-alias -> actual pkg) */
  aliasNames: string[];
  sourceType: DependencySourceType;
  /** Sanitized resolved URL (credentials/tokens stripped) */
  resolvedUrl?: string;
  integrity?: string;
  /** All lockfile paths where this exact name@version appears */
  paths: string[];
  /** Shortest derived chains from direct dependencies to this dependency */
  introducedBy: string[][];
  /** Direct child dependency keys declared by this package in the lockfile */
  dependsOnKeys: string[];
  /** Number of distinct versions of this package name present in the same lockfile */
  versionCountForPackage: number;
  hasInstallScriptInLockfile?: boolean;
  licenseFromLockfile?: string;
  /** Name/version written in the lockfile entry when it disagrees with the resolved tarball */
  lockfileClaim?: { name: string; version: string };
  /**
   * Set when the lockfile records no source for this package (no "resolved" value): why.
   * Decides whether it can be checked; see checkBasis in coverage.ts.
   */
  unresolvedKind?: UnresolvedKind;
}

/**
 * Why a lockfile entry without a "resolved" value has none, ordered from the most to the
 * least provable source (a record with several paths takes its least provable one):
 * - bundled-public: inside the published tarball of a public npm registry package
 * - alias: installed under another name (npm:name@version), registry not recorded
 * - no-resolved: a plain entry with no source recorded (for example npm's
 *   omit-lockfile-registry-resolved option, or node_modules committed to the repository)
 * - bundled-unknown: bundled by the project itself or by a package with no recorded source
 * - bundled-nonpublic: inside a package from a private registry, git, a file or another host
 */
export type UnresolvedKind =
  | 'bundled-public'
  | 'alias'
  | 'no-resolved'
  | 'bundled-unknown'
  | 'bundled-nonpublic';

/**
 * Why a package was checked against OSV:
 * - registry: its resolved URL is a public npm registry tarball
 * - bundled: it ships inside the tarball of such a package (matched by name and version)
 * - assumed-public: no source is recorded, and the user chose to assume the public registry
 */
export type CheckBasis = 'registry' | 'bundled' | 'assumed-public';

/**
 * One entry of the lockfile's `packages` map, keyed by its path. Several entries can share
 * a name@version (and so one DependencyRecord) while resolving from different sources or
 * with different integrity; diffs and the source and integrity gate compare entries.
 */
export interface LockfileEntry {
  /** The `packages` key, for example node_modules/a/node_modules/foo */
  path: string;
  /** Key of the DependencyRecord this entry belongs to */
  key: string;
  name: string;
  version: string;
  sourceType: DependencySourceType;
  /** Sanitized resolved URL (credentials/tokens stripped) */
  resolvedUrl?: string;
  /**
   * True when the original http(s) resolved URL had a query string or fragment, which the
   * sanitized value drops (it can hold a token). Only presence is kept, never the content.
   */
  resolvedHasQuery?: true;
  integrity?: string;
}

export type LockfileIssueKind =
  | 'tarball_version_mismatch'
  | 'tarball_name_mismatch'
  | 'unrecognized_registry_tarball'
  | 'integrity_mismatch'
  | 'unsupported_integrity_algorithm';

/** A lockfile entry that does not agree with what npm would actually install. */
export interface LockfileIssue {
  kind: LockfileIssueKind;
  /** Lockfile path of the entry, e.g. node_modules/lodash */
  path: string;
  /** Key of the dependency record as reported (based on the resolved tarball) */
  packageKey: string;
  /** What the lockfile entry claims */
  claimed: string;
  /** What the resolved URL or registry says */
  actual: string;
  message: string;
}

export interface PackageMetadata {
  key: string;
  name: string;
  version: string;
  status: 'ok' | 'unavailable' | 'skipped';
  error?: string;
  deprecated?: string;
  /** Normalized sorted unique npm maintainer handles */
  maintainers: string[];
  publisher?: string;
  /** Only installation lifecycle scripts declared by this exact resolved version */
  installScripts: Partial<Record<LifecycleScriptKey, string>>;
  license?: string;
  /** dist.integrity published by the registry for this exact version */
  registryIntegrity?: string;
  description?: string;
  homepage?: string;
  repository?: string;
  observedAt: string;
  source: string;
}

export interface VulnerabilityReference {
  type?: string;
  url: string;
}

export interface VulnerabilityFinding {
  id: string;
  aliases: string[];
  packageKey: string;
  packageName: string;
  packageVersion: string;
  summary: string;
  details: string;
  severity: SeverityLevel;
  cvssScore?: number;
  cvssVector?: string;
  fixedVersions: string[];
  references: VulnerabilityReference[];
  published?: string;
  modified?: string;
  observedAt: string;
  source: 'OSV';
  evidence: string;
}

export interface ScanStats {
  /** Third-party packages (excludes workspace folders and links) */
  totalDependencies: number;
  /** Workspace folders, workspace links and other local folders (project code) */
  localPackages?: number;
  directDependencies: number;
  transitiveDependencies: number;
  /** Required in production (no dev, optional or devOptional flag) */
  productionDependencies: number;
  /** Installed by npm ci --omit=dev but skipped by --omit=optional (optional or devOptional) */
  optionalDependencies?: number;
  devDependencies: number;
  registryDependencies: number;
  privateRegistryDependencies: number;
  nonRegistryDependencies: number;
  duplicateVersionPackages: number;
  /** Findings: one per advisory per affected package version */
  totalVulnerabilities: number;
  /** Distinct advisory IDs among the findings */
  uniqueAdvisories?: number;
  vulnerablePackages: number;
  /** Findings by severity (one per advisory per affected package version) */
  severityCounts: Record<SeverityLevel, number>;
  /** Distinct advisory IDs by severity */
  uniqueAdvisorySeverityCounts?: Record<SeverityLevel, number>;
  deprecatedCount: number;
  installScriptCount: number;
  metadataChecked: number;
  metadataUnavailable: number;
  metadataSkipped: number;
  withdrawnAdvisoriesFiltered: number;
}

export type UncheckedReason =
  | 'private-registry'
  | 'git'
  | 'file'
  | 'no-resolved-url'
  | 'alias'
  | 'bundled'
  | 'unrecognized-source'
  | 'lookup-failed';

export interface CoverageDimension {
  covered: number;
  total: number;
}

export interface AdvisoryCoverageDimension extends CoverageDimension {
  /** Checked with a provably public npm registry tarball URL */
  verifiedPublic: number;
  /** Checked because bundled inside a provably public npm registry tarball */
  bundledPublic: number;
  /** Checked only because the user explicitly authorized assumed-public lookup */
  assumedPublic: number;
  /** Eligible for lookup, but the upstream OSV query failed or was incomplete */
  failed: number;
  /** Not checked because origin could not be verified (or local-only mode) */
  unchecked: number;
}

export interface MetadataCoverageDimension extends CoverageDimension {
  /** Successfully fetched from registry.npmjs.org */
  ok: number;
  /** Request to registry.npmjs.org failed (retryable) */
  unavailable: number;
  /** Intentionally skipped (bundled, non-public, local-only, or advisory-only expansion) */
  skipped: number;
}

export interface SourceVerificationDimension extends CoverageDimension {
  /** Direct public registry tarball URL verified against claimed name/version */
  verifiedRegistry: number;
  /** Bundled inside a verified public registry tarball */
  verifiedBundled: number;
  /** No recorded origin (missing resolved URL, alias, or unverified bundle) */
  unresolvedOrigin: number;
  /** Non-public origin (private registry, git, file, unrecognized) */
  nonPublicOrigin: number;
}

export interface CoverageDimensions {
  /** Lockfile parsing, graph derivation, scope classification, and static tampering checks */
  staticAnalysis: CoverageDimension;
  /** OSV security advisory lookups (only successful lookups count as covered) */
  advisoryLookup: AdvisoryCoverageDimension;
  /** npm registry metadata lookups (deprecations, maintainers, install scripts, registry integrity) */
  registryMetadata: MetadataCoverageDimension;
  /** URL/bundle provenance confirming public npm registry origin (never inflated by assumed-public) */
  sourceVerification: SourceVerificationDimension;
}

export interface CoverageSummary {
  /** Packages whose OSV advisory lookup succeeded, including bundled and assumed-public below */
  checked: number;
  /** Of checked: bundled inside a public registry package's tarball */
  checkedBundled?: number;
  /** Of checked: no source recorded, checked only because the user assumed the public registry */
  assumedPublic?: number;
  /** Third-party packages that could not be checked or whose lookup failed (coverage gap) */
  notChecked: number;
  notCheckedByReason: Partial<Record<UncheckedReason, number>>;
  /** Of notChecked: entries with no recorded source that user-authorized assumed-public lookup would check */
  assumableUnresolved?: number;
  /** Excluded by an explicit scope filter (user choice, not a gap) */
  excludedByScope: number;
  /** Local folders and workspace links (project code, not a gap) */
  local: number;
  /** Breakdown across static analysis, advisory lookup, registry metadata and source verification */
  dimensions?: CoverageDimensions;
}

/** Why a scan is partial: upstream lookups failed, or some packages could not be checked */
export type IncompleteReason = 'upstream' | 'unchecked-sources';

export type ScanStatus = 'scanning' | 'complete' | 'partial' | 'cancelled' | 'error';

export type VulnerabilityQueryStatus = 'pending' | 'ok' | 'partial' | 'unavailable' | 'skipped';

export interface ScanSnapshot {
  id: string;
  projectName: string;
  projectVersion?: string;
  lockfileFormat?: LockfileFormat;
  lockfileVersion: number | string;
  fileName: string;
  /** Optional origin label such as "Example project" or "GitHub: owner/repo" */
  sourceLabel?: string;
  localOnly?: boolean;
  excludedNamespaces?: string[];
  createdAt: string;
  completedAt?: string;
  status: ScanStatus;
  dependencies: DependencyRecord[];
  /** Every lockfile entry by path; absent in snapshots from older versions */
  lockfileEntries?: LockfileEntry[];
  dependencyEdges: DependencyEdge[];
  metadataByKey: Record<string, PackageMetadata>;
  vulnerabilities: VulnerabilityFinding[];
  vulnerabilityQueryStatus: VulnerabilityQueryStatus;
  withdrawnAdvisoriesFiltered: number;
  /** Entries whose version, name or integrity disagree with the resolved tarball */
  lockfileIssues?: LockfileIssue[];
  /** Which packages were checked, excluded or could not be checked (absent in local-only mode) */
  coverage?: CoverageSummary;
  /** Set when status is partial */
  incompleteReasons?: IncompleteReason[];
  /** The user accepted unchecked sources (--allow-unchecked-sources) */
  allowUncheckedSources?: boolean;
  /** Entries with no recorded source were checked as public registry packages (--assume-public-unresolved) */
  assumePublicUnresolved?: boolean;
  /** Specific unresolved dependency keys explicitly authorized by the user for assumed-public lookup */
  assumedPublicKeys?: string[];
  /** Whether npm registry metadata was also requested for assumed-public entries (default true when unset) */
  assumedPublicMetadata?: boolean;
  /** Dependency keys whose OSV advisory lookup failed or returned incomplete data */
  failedOsvKeys?: string[];
  warnings: string[];
  stats: ScanStats;
}

export interface ScanProgress {
  phase: 'parsing' | 'scanning' | 'complete' | 'cancelled';
  osvDone: boolean;
  metadataCompleted: number;
  metadataTotal: number;
}

export type DiffChangeKind =
  | 'advisory_added'
  | 'advisory_resolved'
  | 'advisory_unchecked'
  | 'dependency_added'
  | 'dependency_removed'
  | 'version_changed'
  | 'deprecated_changed'
  | 'maintainers_changed'
  | 'install_script_changed'
  | 'source_changed'
  | 'resolved_url_changed'
  | 'integrity_changed'
  | 'install_script_flag_added';

export interface DiffChange {
  id: string;
  kind: DiffChangeKind;
  /** 'security': where the package comes from or its integrity changed */
  classification: 'advisory' | 'informational' | 'security';
  packageName: string;
  relevantVersion: string;
  previousValue: string;
  currentValue: string;
  observedAt: string;
  source: string;
  explanation: string;
}

/**
 * A package that kept its version while its integrity gained a stronger hash algorithm that
 * could not be checked against the npm registry.
 */
export interface UnverifiedIntegrityUpgrade {
  packageName: string;
  version: string;
  /** The new strongest algorithm, for example sha512 */
  algorithm: string;
  /** Why it could not be checked */
  reason: string;
}

export interface SnapshotDiff {
  previousScanId: string;
  previousScanCreatedAt: string;
  currentScanId: string;
  currentScanCreatedAt: string;
  /** Confirmed advisory changes: added, or no longer matched by a lookup that was made */
  advisoryChanges: DiffChange[];
  /**
   * Advisories of the baseline that the current scan could not look up again (the package
   * moved to a source that is not checked, was excluded, or the lookup was incomplete).
   * They are not known to be fixed. Kind advisory_unchecked.
   */
  advisoriesNoLongerChecked?: DiffChange[];
  dependencyChanges: DiffChange[];
  metadataChanges: DiffChange[];
  unavailableMetadataComparisons: number;
  /** Stronger-algorithm hashes added at the same version that could not be verified */
  unverifiedIntegrityUpgrades: UnverifiedIntegrityUpgrade[];
  /**
   * Packages whose sources cannot be compared: both sides show a resolved value redacted
   * because it may hold a credential, and one side was read from a snapshot file, which
   * keeps nothing of the original value.
   */
  unverifiableSourceComparisons?: string[];
  summary: {
    addedDependencies: number;
    removedDependencies: number;
    versionChanges: number;
    newAdvisories: number;
    resolvedAdvisories: number;
    /** Baseline advisories that could not be looked up again */
    advisoriesNoLongerChecked?: number;
    metadataChanges: number;
    /** Packages whose resolved source host or integrity changed */
    sourceChanges: number;
  };
}
