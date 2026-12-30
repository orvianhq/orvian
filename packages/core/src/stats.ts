import { effectiveInstallScripts } from './security';
import type {
  DependencyRecord,
  PackageMetadata,
  ScanStats,
  SeverityLevel,
  VulnerabilityFinding,
} from './types';

export type DependencyScope = 'production' | 'optional' | 'development';

/**
 * Scope from the lockfile's own flags: "dev" is development; "optional" or "devOptional"
 * (npm ci --omit=dev still installs these, --omit=optional skips them) is optional;
 * anything else is required in production.
 */
export function dependencyScope(dep: DependencyRecord): DependencyScope {
  if (dep.dev) return 'development';
  if (dep.optional || dep.devOptional) return 'optional';
  return 'production';
}

export function computeScanStats(
  dependencies: readonly DependencyRecord[],
  metadataByKey: Readonly<Record<string, PackageMetadata>>,
  vulnerabilities: readonly VulnerabilityFinding[],
  withdrawnAdvisoriesFiltered: number,
): ScanStats {
  let directDependencies = 0;
  let transitiveDependencies = 0;
  let productionDependencies = 0;
  let devDependencies = 0;
  let optionalDependencies = 0;
  let registryDependencies = 0;
  let privateRegistryDependencies = 0;
  let nonRegistryDependencies = 0;
  const duplicateNames = new Set<string>();

  let deprecatedCount = 0;
  let installScriptCount = 0;
  let metadataChecked = 0;
  let metadataUnavailable = 0;
  let metadataSkipped = 0;
  let localPackages = 0;

  for (const dep of dependencies) {
    // Workspace folders and links are the project itself, not dependencies.
    if (dep.sourceType === 'local') {
      localPackages++;
      continue;
    }
    if (dep.direct) directDependencies++;
    else transitiveDependencies++;

    const scope = dependencyScope(dep);
    if (scope === 'development') devDependencies++;
    else if (scope === 'optional') optionalDependencies++;
    else productionDependencies++;

    if (dep.sourceType === 'registry') registryDependencies++;
    else if (dep.sourceType === 'private-registry') {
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
      if (meta.status === 'ok') {
        metadataChecked++;
        if (meta.deprecated) deprecatedCount++;
        if (Object.keys(effectiveInstallScripts(meta.installScripts, dep)).length > 0) {
          installScriptCount++;
        }
      } else if (meta.status === 'unavailable') {
        metadataUnavailable++;
        if (dep.hasInstallScriptInLockfile) {
          installScriptCount++;
        }
      } else if (meta.status === 'skipped') {
        metadataSkipped++;
        if (dep.hasInstallScriptInLockfile) {
          installScriptCount++;
        }
      }
    } else if (dep.hasInstallScriptInLockfile) {
      installScriptCount++;
    }
  }

  const severityCounts: Record<SeverityLevel, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    unknown: 0,
  };

  // One advisory can match several package versions (lodash@4.17.20 and lodash@4.17.19):
  // each match is a finding, but it is still one advisory.
  const uniqueAdvisorySeverityCounts: Record<SeverityLevel, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    unknown: 0,
  };
  const advisoryIds = new Set<string>();
  const vulnerableKeys = new Set<string>();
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
    withdrawnAdvisoriesFiltered,
  };
}
