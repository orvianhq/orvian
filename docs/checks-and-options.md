# Checks, Options, Coverage, and Limitations

This document covers the technical details of Orvian's lockfile checks, CLI and GitHub Action options, coverage rules, exit codes, and known limitations.

## Supported input

- **npm:** `package-lock.json` lockfile versions 2 and 3.
- **pnpm:** `pnpm-lock.yaml` lockfile versions 6 and 9 (including multi-document pnpm v10+ lockfiles whose primary project lockfile is v9).
- **Yarn:** `yarn.lock` Classic (v1) and Berry (v2+ YAML).
- **Zero-config discovery (monorepos and workspaces):**
  - Workspace traversal covers the root and six directory levels. Check deeper paths explicitly. Starting with v0.3.1, workspace scans return exit 2 on discovery overflow (more than 50 lockfiles) or unreadable directories. Split large reviews or use explicit targets. In PR comparisons an incomplete base scan also marks scan-status partial. Upstream gaps require allow-partial, and unchecked sources require allow-unchecked-sources.
  - **CLI (`scan`, `snapshot`, `compare`/`diff`):** when `--lockfile` is omitted, Orvian recursively discovers all `package-lock.json`, `pnpm-lock.yaml`, and `yarn.lock` files in the current directory and workspace/package subdirectories (skipping `node_modules`, `.git`, `dist`, `vendor`, and symlinks). When multiple lockfiles are found, Orvian scans or compares them in a single run, grouping findings by lockfile path in table, Markdown, JSON (`kind: "orvian-multi-scan"`), and SARIF 2.1.0 (one run per lockfile) outputs. `orvian snapshot` writes a multi-lockfile baseline (`kind: "orvian-multi-snapshot"`) for `orvian compare` / `orvian diff`. Pass `--lockfile <path>` to target a single file.
  - **GitHub Action:** when `lockfile` is omitted on `pull_request` or `pull_request_target` events, Orvian inspects `git diff --name-only <base>...HEAD` to detect all changed lockfiles across the PR (including nested workspace lockfiles, excluding `node_modules`, `.git`, `dist`, `vendor`, and symlinks), compares each against the base branch, and aggregates all results into one Markdown job summary / Check Run report, JSON report, and SARIF file. Outside PR events (or if no lockfile changed in the diff), it uses the same workspace discovery limits as the CLI. Set `lockfile: <path>` to review a single file.
- **Not supported:** npm lockfile v1 (fails closed with actionable upgrade guidance; multi-lockfile discovery aborts rather than silently skipping unsupported files), Bun lockfiles, and non-JavaScript ecosystems.
- **Scoped and nested reporting:** `--prod-only` scopes headers, dependency/advisory/coverage counts, tables, and JSON/Markdown/SARIF exports to production and optional dependencies. Single nested and multi-lockfile scans preserve repository-relative lockfile paths in results, SARIF locations, and error diagnostics. Registry tarballs that only declare a `prepare` script are excluded from install-script notices (while `prepare` is kept for `git`, `local`, and directory `file:` sources).

## Pull request and snapshot comparison checks

`orvian compare` and the Orvian GitHub Action run the same source, integrity, and advisory checks from the same core code, with the same defaults and exit codes.

### Base branch requirement (GitHub Action)

The Action needs no token. It reads the lockfile from the workspace, reads the base branch lockfile on `pull_request` events with `git show`, and writes a Markdown job summary plus optional JSON and SARIF files. All inputs and outputs are documented in [`action.yml`](../action.yml).

**`fetch-depth: 0` is required for pull request comparisons.** With the default shallow checkout the base branch is not available. If the base lockfile cannot be read, the Action fails closed with exit code `2` instead of passing whenever a check needs it: `fail-on-new`, or the source, integrity, and unchecked-advisory checks below (which are on by default). With `fail-on-new: none`, `fail-on-integrity-change`, `fail-on-source-change` and `fail-on-unchecked-advisory` set to `'false'`, and `fail-on-unverified-integrity` left at `'false'`, it only warns. `compare-base: 'false'` skips the comparison and these checks. If the base branch exists but has no lockfile yet, every dependency counts as new.

### Source and integrity changes

When comparing against a base branch or baseline snapshot, Orvian exits `1` by default if:

- A package keeps its version but its `integrity` changes, is removed, or is downgraded to a weaker hash algorithm only (for example `sha512` to `sha1`). A second hash added for an algorithm the entry already had (`sha512-A` to `sha512-A sha512-B`) also counts as a change, because npm accepts a tarball that matches either hash. A published npm version cannot change, so the lockfile no longer pins the same content. This is checked whether or not the package's source also changes, including a move between two allowed hosts. Adding integrity where there was none is not reported. A hash added for a stronger algorithm is covered below. Set `--no-fail-on-integrity-change` / `fail-on-integrity-change: 'false'` to only warn.
- A package's resolved source changes to a host not in `allowed-sources` (default `registry.npmjs.org`, plus `registry.yarnpkg.com` for Yarn Classic `yarn.lock`).
- A dependency added in the pull request (or since the baseline) resolves from a host not in `allowed-sources`. This applies even with `allow-unchecked-sources: 'true'`. If the base branch has no lockfile, every dependency counts as added.

If you install through a registry mirror, add its host, for example:

```bash
orvian compare baseline.json --lockfile ./package-lock.json \
  --allowed-sources registry.npmjs.org,npm.example.com --allow-unchecked-sources
```

or in the Action: `allowed-sources: registry.npmjs.org,npm.example.com`.

Git, `file:` tarball, and missing `resolved` sources have no host to list, so they fail these two checks. A `resolved` URL that uses plain `http://` counts as a different source from the same host over `https://` (insecure transport) and cannot be listed either, so moving a package to `http://` or adding one from an `http://` URL fails. New workspace links are code in the repository itself and are not checked. Set `--no-fail-on-source-change` / `fail-on-source-change: 'false'` to only warn about both.

### Same-version changes on the same host

**A locked version whose `resolved` URL changes on the same host fails the source check.** The host is allowed, but npm would download a different URL for the same version: another tarball path, a differently escaped scoped name (`@scope%2Fname` vs `@scope/name`) or an added or changed query string. It is reported as `resolved_url_changed` and fails under `--fail-on-source-change` / `fail-on-source-change`. The URL is not shown. Provably equivalent spellings are not reported: host case, an explicit default port, and RFC 3986 percent-encoding equivalences (hex case, encoded unreserved characters). Query strings are never stored; within one run they are compared in memory, and against a snapshot file only an added or removed query is seen.

**A locked version newly marked `hasInstallScript: true` is a warning, never a failure.** A published version cannot gain install scripts, so the lockfile entry changed (`install_script_flag_added`). Regenerating a lockfile on another platform restores this flag on optional, platform-specific packages (for example `fsevents`), which is why it does not fail the check. It works with `--local-only`. A baseline snapshot written before this flag was recorded is not compared.

### Stronger hash algorithm upgrades

**A stronger hash algorithm that cannot be verified only warns, by default.** npm verifies a tarball against the strongest algorithm in `integrity` only. So when a package keeps its version and its integrity gains a stronger algorithm (`sha1-X` to `sha512-Y`, or to `sha1-X sha512-Y`), the new hash alone decides which content is accepted. Two lockfiles cannot show whether that is a genuine upgrade.

- For packages resolved from `registry.npmjs.org` in a non-local scan, the new hash is compared with the registry's published `dist.integrity`, and a mismatch is a lockfile source finding (exit `1`).
- Otherwise Orvian prints an `Unverified integrity hash` warning, and the report/job summary lists each package with the reason. This applies with `--local-only` / `local-only`, to packages on a registry mirror or other non-public host in every mode, and when the registry publishes no hash of that algorithm. Set `--fail-on-unverified-integrity` / `fail-on-unverified-integrity: 'true'` to fail on it.

### Advisories that can no longer be checked

**An advisory that can no longer be checked fails, by default.** If an advisory matched a package on the base branch (or baseline) and the pull request moves that package somewhere Orvian does not check (a registry mirror, git, a `file:` path, an entry with no `resolved` URL, an excluded scope), or the OSV lookup is incomplete or skipped, the advisory is reported as `advisory_unchecked` ("no longer checked"), never as resolved. Orvian exits `1`, also with `--allow-unchecked-sources` / `allow-unchecked-sources: 'true'` and with the mirror in `allowed-sources`: accepting unchecked packages must not hide an advisory that is already known. Set `--no-fail-on-unchecked-advisory` / `fail-on-unchecked-advisory: 'false'` to only warn.

These comparison checks only run when a lockfile is compared against a base branch or baseline snapshot. They say nothing about whether the content at an allowed host is safe.

## Lockfile source checks

npm installs the tarball named by an entry's `resolved` URL (verified against `integrity`), not the `version` field. On every scan, for packages on the public registry, Orvian checks two things:

- The tarball path matches the entry's name and version.
- When registry metadata is fetched, the lockfile `integrity` matches the registry's published `dist.integrity` (for npm, pnpm, and Yarn Classic v1; Yarn Berry `checksum` hashes Yarn's `.zip` cache archive rather than npm's `.tgz` tarball, so Berry checksums are compared across PR/snapshot diffs rather than against `dist.integrity`).

These checks run for every entry in the lockfile, including nested copies of a version that also appears elsewhere. An `integrity` that lists a hash in an algorithm other than `sha1`, `sha256`, `sha384` or `sha512` is also a finding. Disagreements are reported as lockfile source findings, the package is reported under the identity of the tarball, and the CLI and Action exit `1`.

## CLI and Action flag matrix

| CLI flag (`orvian compare`) | Default | Action input |
| --- | --- | --- |
| `--allowed-sources <hosts>` | `registry.npmjs.org` (+ `registry.yarnpkg.com` for Yarn v1) | `allowed-sources` |
| `--fail-on-integrity-change`, `--no-fail-on-integrity-change` | on | `fail-on-integrity-change` |
| `--fail-on-source-change`, `--no-fail-on-source-change` | on | `fail-on-source-change` |
| `--fail-on-unverified-integrity` | off (warn only) | `fail-on-unverified-integrity` |
| `--fail-on-unchecked-advisory`, `--no-fail-on-unchecked-advisory` | on | `fail-on-unchecked-advisory` |
| `--allow-unchecked-sources` | off | `allow-unchecked-sources` |
| `--assume-public-unresolved` | off | `assume-public-unresolved` |

The CLI switches also accept `=true` / `=false`. A check that is turned off still prints what it finds, as a warning. See [`packages/cli/README.md`](../packages/cli/README.md) for all CLI flags and [`action.yml`](../action.yml) for all Action inputs and outputs.

## Exit codes

- `0`: completed within configured thresholds.
- `1`: a `--fail-on` / `--fail-on-new` threshold was exceeded, lockfile source findings were detected (the lockfile does not match what npm would install or has an unsupported integrity algorithm), or `orvian compare` / the Action found an enabled source or integrity problem or a baseline advisory that is no longer checked.
- `2`: invalid usage (including an invalid `--allowed-sources` value or conflicting switches), unreadable or unsupported lockfile, unreadable base lockfile when a comparison check requires it, redacted sources that cannot be compared against a snapshot without `--allow-unchecked-sources`, or incomplete upstream data / unchecked sources without `--allow-partial` / `--allow-unchecked-sources`.

## Coverage: packages that are not checked

Orvian looks a package up only when its lockfile entry proves it comes from the public npm registry:

- **Resolved from `registry.npmjs.org`:** checked against OSV and npm.
- **Bundled inside such a package** (`inBundle`, with no `resolved` URL of its own): checked against OSV by name and version, because its name and version are part of a public tarball. npm registry metadata is not used for it, since it describes a separate download.

Everything else is **not checked**: its name is never sent, so its advisories are unknown. Each is counted under one reason:

| Reason | Example |
| --- | --- |
| private registry, mirror or other host | Artifactory, Nexus, Verdaccio, GitHub Packages, a tarball URL on another host |
| git | `git+ssh://…` |
| file or tarball path | `file:../pkg` |
| no resolved URL, registry not recorded | npm's `omit-lockfile-registry-resolved`, or entries npm wrote without a source |
| npm alias without resolved URL | `"my-alias": "npm:real@1.0.0"` with no `resolved` |
| bundled, origin not proven | bundled by the project itself, or inside a package that is not from the public registry |
| unrecognised source | a `registry.npmjs.org` URL that is not a tarball path |

Workspace folders and links are project code and are counted separately, not as a gap.

**`--assume-public-unresolved`** (Action input `assume-public-unresolved: 'true'`) checks entries that record no source at all (no resolved URL, aliases without one, and packages bundled by the project) as if they came from `registry.npmjs.org`. Their names and versions are then sent to OSV and npm, and every report labels them `assumed public`. Use it only if you know all such packages are public. It never applies to packages bundled inside a private, git or file package.

Every report (table, JSON, Markdown, SARIF, and the Action job summary) has a `Coverage:` line: how many third-party packages were checked, how many of those are bundled or assumed public, and how many were not checked, by reason. JSON also gives each dependency a `check` field (`{ "checked": true, "basis": "registry" | "bundled" | "assumed-public" }` or `{ "checked": false, "reason": … }`).

Every report lists packages that are not checked as `Not checked`, by reason. If any exist, the scan status is `partial` and the CLI and Action exit `2`. To accept this explicitly, pass `--allow-unchecked-sources` (Action input `allow-unchecked-sources: 'true'`); the packages are still listed as not checked. `--allow-partial` only covers upstream API failures. Packages excluded with `--exclude-scope` are an explicit choice and do not count as a gap.

## Limitations

- An absence of known advisories does not prove a dependency is safe.
- Published advisory severity is not the same as exploitability in a given project.
- Deprecations, install scripts, and maintainer differences are informational npm metadata and are not evidence of compromise. Maintainer differences compare the maintainers recorded when each version was published, not who maintains a package today.
- If OSV or the npm registry cannot be reached, the scan is reported as partial and exits `2` unless `--allow-partial` is set. Failed lookups are never reported as clean.
- **An integrity upgrade to a stronger hash algorithm is not reported as an integrity change and does not fail by default,** even when the stronger hash names different content. This covers a package that keeps its version while its `integrity` goes from, for example, `sha1-X` to `sha512-Y` with no hash in common, or to `sha1-X sha512-Y`.
  - It is checked only for packages resolved from `registry.npmjs.org` in a non-local scan, against the registry's published `dist.integrity`, and only when the registry publishes a hash of that algorithm.
  - It is not checked with `--local-only` / `local-only`, and not checked **in any mode** for packages on registry mirrors or other non-public hosts. In those cases Orvian prints an `Unverified integrity hash` warning naming the package. It fails only with `--fail-on-unverified-integrity` / `fail-on-unverified-integrity: 'true'`.
- Credential stripping fails closed, at the cost of some false source changes (`@` inside a path segment, dotless hosts with scoped packages). See [SECURITY.md](../SECURITY.md#credentials-in-resolved-urls).
- Snapshots written before lockfile entries were recorded per path keep one `resolved` and `integrity` per name and version. Comparing against such a baseline treats every copy of a version as the first one. Write a new baseline snapshot to compare copies at nested paths.
- Integrity hashes in algorithms other than `sha1`, `sha256`, `sha384` and `sha512` (for example `sha3-512`) cannot be compared or verified. Any such hash is a lockfile source finding (exit `1`), even next to a known hash.
