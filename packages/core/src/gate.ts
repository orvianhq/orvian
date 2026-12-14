// The source and integrity gate shared by the CLI (orvian compare) and the GitHub Action.
import { dependencySource } from './diffEngine';
import { snapshotEntries } from './lockfileEntries';
import { sanitizeText } from './security';
import type { LockfileFormat, ScanSnapshot, SnapshotDiff } from './types';

/** Default for allowed-sources (Action) and --allowed-sources (CLI). */
export const DEFAULT_ALLOWED_SOURCES = 'registry.npmjs.org';

/** Default allowed sources by lockfile format (Yarn Classic resolves from registry.yarnpkg.com). */
export function defaultAllowedSourcesFor(lockfileFormat?: LockfileFormat): string {
  if (lockfileFormat === 'yarn-classic') {
    return 'registry.npmjs.org,registry.yarnpkg.com';
  }
  return DEFAULT_ALLOWED_SOURCES;
}

const ALLOWED_SOURCE_RE = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?(?::\d{1,5})?$/;
const MAX_LISTED_CHANGES = 10;

/**
 * Parses a comma-separated list of hosts (host or host:port), compared case-insensitively.
 * Schemes and paths are rejected, so a plain-http source can never be allowed.
 * `settingName` is how the caller spells the setting in error messages.
 */
export function parseAllowedSources(raw: string, settingName = 'allowed-sources'): Set<string> {
  const hosts = raw
    .split(',')
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean);
  if (hosts.length === 0) {
    throw new Error(`${settingName} must list at least one host, for example registry.npmjs.org.`);
  }
  for (const host of hosts) {
    if (!ALLOWED_SOURCE_RE.test(host)) {
      throw new Error(
        `Invalid ${settingName} entry "${sanitizeText(host)}". Use host names such as registry.npmjs.org or npm.example.com:8443, without a scheme or path.`,
      );
    }
  }
  return new Set(hosts);
}

export interface SourceGateResult {
  /** "name@version" of packages whose integrity changed at the same version */
  integrityChanges: string[];
  /** Changed or newly added packages with a source not in the allowed list */
  disallowedSources: string[];
  /** "name@version" whose resolved URL changed on the same host at the same version */
  sameHostUrlChanges: string[];
  /** "name@version" newly marked hasInstallScript at the same version (reported, never fails) */
  installScriptFlags: string[];
}

/**
 * Integrity changes at the same version, and changed or newly added dependencies that
 * resolve from a source not in the allowed list.
 */
export function evaluateSourceGate(
  diff: SnapshotDiff,
  current: ScanSnapshot,
  allowedSources: ReadonlySet<string>,
): SourceGateResult {
  const integrityChanges: string[] = [];
  const disallowedSources: string[] = [];
  const sameHostUrlChanges: string[] = [];
  const installScriptFlags: string[] = [];
  for (const change of diff.dependencyChanges) {
    if (change.kind === 'integrity_changed') {
      integrityChanges.push(`${change.packageName}@${change.relevantVersion}`);
    } else if (change.kind === 'resolved_url_changed') {
      sameHostUrlChanges.push(`${change.packageName}@${change.relevantVersion}`);
    } else if (change.kind === 'install_script_flag_added') {
      installScriptFlags.push(`${change.packageName}@${change.relevantVersion}`);
    } else if (change.kind === 'source_changed' || change.kind === 'dependency_added') {
      const added = change.kind === 'dependency_added';
      // Workspace links point at code in the repository itself, not at a download source.
      // Every lockfile entry of the package, so a copy at another path is not missed.
      const sources = new Set(
        snapshotEntries(current)
          .filter((d) => d.name === change.packageName && !(added && d.sourceType === 'local'))
          .map(dependencySource),
      );
      const disallowed = [...sources].filter((s) => !allowedSources.has(s.toLowerCase())).sort();
      if (disallowed.length > 0) {
        disallowedSources.push(
          added
            ? `${change.packageName} (new: ${disallowed.join(', ')})`
            : `${change.packageName} (${change.previousValue} -> ${disallowed.join(', ')})`,
        );
      }
    }
  }
  return { integrityChanges, disallowedSources, sameHostUrlChanges, installScriptFlags };
}

export interface SourceGateOptions {
  allowedSources: ReadonlySet<string>;
  failOnIntegrityChange: boolean;
  failOnSourceChange: boolean;
  /** Fail on a stronger hash that could not be verified (default: only warn) */
  failOnUnverifiedIntegrity?: boolean;
  /** Accept source comparisons that cannot be made (default: exit 2) */
  allowUncheckedSources?: boolean;
  /**
   * Fail when a baseline advisory could not be looked up again (default: on). Not waived by
   * allowUncheckedSources: accepting unchecked packages must not hide a known advisory.
   */
  failOnUncheckedAdvisory?: boolean;
}

/** How the caller names its settings and baseline, so messages match its own interface. */
export interface SourceGateWording {
  /** For example "allowed-sources" or "--allowed-sources" */
  allowedSources: string;
  /** For example "the base branch" or "the baseline snapshot" */
  baseline: string;
  /** Sentence telling the user how to only warn about integrity changes */
  integrityOff: string;
  /** Sentence telling the user how to only warn about disallowed sources */
  sourceOff: string;
  /** Sentence telling the user how to fail on unverified hashes */
  unverifiedOn?: string;
  /** Sentence telling the user how to only warn about unverified hashes */
  unverifiedOff?: string;
  /** Sentence telling the user how to accept source comparisons that cannot be made */
  uncheckedOff?: string;
  /** Sentence telling the user how to only warn about advisories that are no longer checked */
  uncheckedAdvisoryOff?: string;
}

export interface SourceGateMessage {
  level: 'error' | 'warning';
  text: string;
}

export interface SourceGateOutcome {
  /** True when a check that is set to fail found something: exit 1 */
  failed: boolean;
  /** Set when a source comparison could not be made and that is not accepted: exit 2 */
  unchecked?: true;
  messages: SourceGateMessage[];
}

function listChanges(items: readonly string[]): string {
  const shown = items.slice(0, MAX_LISTED_CHANGES).join('; ');
  const rest = items.length - MAX_LISTED_CHANGES;
  return rest > 0 ? `${shown}; and ${rest} more` : shown;
}

/**
 * Runs the gate and returns what to print and whether to fail. A check that is switched
 * off still reports what it found, as a warning.
 */
export function runSourceGate(
  diff: SnapshotDiff,
  current: ScanSnapshot,
  options: SourceGateOptions,
  wording: SourceGateWording,
): SourceGateOutcome {
  const gate = evaluateSourceGate(diff, current, options.allowedSources);
  const messages: SourceGateMessage[] = [];
  let failed = false;
  if (gate.integrityChanges.length > 0) {
    failed ||= options.failOnIntegrityChange;
    messages.push({
      level: options.failOnIntegrityChange ? 'error' : 'warning',
      text: sanitizeText(
        `Integrity changed, gained another hash for an algorithm it already had, was removed or was downgraded to a weaker hash algorithm without a version change, compared with ${wording.baseline}: ${listChanges(gate.integrityChanges)}. A published npm version cannot change, so the lockfile no longer pins the same content.${options.failOnIntegrityChange ? ` ${wording.integrityOff}` : ''}`,
      ),
    });
  }
  if (gate.disallowedSources.length > 0) {
    failed ||= options.failOnSourceChange;
    messages.push({
      level: options.failOnSourceChange ? 'error' : 'warning',
      text: sanitizeText(
        `Changed or newly added dependencies resolve from a source not in ${wording.allowedSources} (${[...options.allowedSources].join(', ')}): ${listChanges(gate.disallowedSources)}. If the new host is your registry mirror, add it to ${wording.allowedSources}.${options.failOnSourceChange ? ` ${wording.sourceOff}` : ''}`,
      ),
    });
  }
  if (gate.sameHostUrlChanges.length > 0) {
    failed ||= options.failOnSourceChange;
    messages.push({
      level: options.failOnSourceChange ? 'error' : 'warning',
      text: sanitizeText(
        `Resolved URL changed on the same host without a version change, compared with ${wording.baseline}: ${listChanges(gate.sameHostUrlChanges)}. npm would download a different URL for the same version (for example another path or an added query string).${options.failOnSourceChange ? ` ${wording.sourceOff}` : ''}`,
      ),
    });
  }
  if (gate.installScriptFlags.length > 0) {
    messages.push({
      level: 'warning',
      text: sanitizeText(
        `Newly marked as running install scripts without a version change, compared with ${wording.baseline}: ${listChanges(gate.installScriptFlags)}. A published npm version cannot gain install scripts, so the lockfile entry changed. Regeneration on another platform can restore this flag on optional packages; check that it is expected. This is reported and does not fail the check.`,
      ),
    });
  }
  const unverified = diff.unverifiedIntegrityUpgrades ?? [];
  if (unverified.length > 0) {
    const failOn = options.failOnUnverifiedIntegrity === true;
    const hint = failOn ? wording.unverifiedOff : wording.unverifiedOn;
    failed ||= failOn;
    messages.push({
      level: failOn ? 'error' : 'warning',
      text: sanitizeText(
        `Unverified integrity hash, compared with ${wording.baseline}: ${listChanges(
          unverified.map((u) => `${u.packageName}@${u.version} (new ${u.algorithm} hash; ${u.reason})`),
        )}. The package keeps its version, but its integrity now includes a stronger hash algorithm that could not be checked against the npm registry. npm verifies the tarball against the strongest algorithm only, so the new hash alone decides which content is accepted.${hint ? ` ${hint}` : ''}`,
      ),
    });
  }
  const noLongerChecked = diff.advisoriesNoLongerChecked ?? [];
  if (noLongerChecked.length > 0) {
    const failOn = options.failOnUncheckedAdvisory !== false;
    failed ||= failOn;
    messages.push({
      level: failOn ? 'error' : 'warning',
      text: sanitizeText(
        `Advisories no longer checked, compared with ${wording.baseline}: ${listChanges(
          noLongerChecked.map((c) => `${c.previousValue} (${c.packageName} now ${c.relevantVersion})`),
        )}. The current scan could not look these packages up (see the report for why), so these advisories are not known to be fixed. Confirm each package is safe before merging.${
          failOn && wording.uncheckedAdvisoryOff ? ` ${wording.uncheckedAdvisoryOff}` : ''
        }`,
      ),
    });
  }
  const unverifiable = diff.unverifiableSourceComparisons ?? [];
  const unchecked = unverifiable.length > 0 && options.allowUncheckedSources !== true;
  if (unverifiable.length > 0) {
    messages.push({
      level: 'warning',
      text: sanitizeText(
        `Cannot tell whether the source of these dependencies changed, compared with ${wording.baseline}: ${listChanges(unverifiable)}. Their resolved values are shown only as [redacted] because they may hold a credential, and a value read from a snapshot file keeps nothing that could be compared.${
          unchecked ? (wording.uncheckedOff ? ` ${wording.uncheckedOff}` : '') : ' Accepted because unchecked sources are allowed.'
        }`,
      ),
    });
  }
  return { failed, messages, ...(unchecked ? { unchecked: true as const } : {}) };
}
