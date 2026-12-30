# Changelog

All notable changes to the Orvian core, CLI and GitHub Action are documented here. Earlier development happened in a private repository; this public repository starts with a fresh history.

## [0.3.2] - Release candidate

- Add multi-dimensional coverage accounting (`staticAnalysis`, `advisoryLookup`, `registryMetadata`, `sourceVerification`) across core snapshots, JSON, Markdown, and SARIF reports, keeping verified-public and assumed-public results distinct.
- Record failed OSV lookups explicitly under `lookup-failed` (never counted as checked) and add targeted `expandSnapshotCoverage` and `retryFailedSnapshotLookups` helpers in `@orvianlabs/core/scanner` for explicit user-authorized expansion and failed-request retries.
- Exclude `prepare`-only lifecycle scripts on public registry tarballs from install-script counts and reports while keeping `prepare` for sources where npm executes it (`git`, `local`, and non-archive `file:` directories).
- Follow production dependency edges (`dependencies` / `peerDependencies`) before shorter `devDependencies` or `optionalDependencies` edges when computing `introducedBy` paths for production findings (npm and pnpm).
- Scope `--prod-only` summary counts, headers, tables, JSON (`scopeFilter: "prod-only"`), Markdown, SARIF (`prodOnly: true`), and multi-lockfile reports (CLI and GitHub Action) consistently to production and optional dependencies.
- Preserve relative lockfile paths in single nested and multi-lockfile scan results, SARIF `artifactLocation.uri`, and parse/read error diagnostics.
- Provide actionable upgrade guidance (`npm install --package-lock-only`) for unsupported npm lockfile v1 files and abort multi-lockfile discovery fail-closed without emitting partial clean reports.
- Emit stderr-only progress feedback for longer CLI scans (TTY single-line updates cleared on exit; plain newline milestones in CI/non-TTY; silent for `--local-only` and fast scans), preserving clean machine-readable stdout.
- List affected deprecated and install-script packages in CLI table output and use dynamic column widths so long scoped versions and fix versions are not truncated.
- Update `RELEASED_ACTION_PIN` fallback for local builds to `v0.3.1` (`6ae379f`).

## [0.3.1] - 2026-12-27

- Print `1 lockfile` in Markdown policy reports and keep the plural for multiple lockfiles.
- Keep current findings when requested weekly history is unavailable, mark the report partial and return exit code 2.
- Report incomplete workspace discovery and unreadable PR baselines. Reject symlink report destinations and invalid lockfile paths in generated workflows.
- Mark OSV coverage partial for malformed hits or mismatched advisory details while retaining valid matches.
- Tighten public registry checks for npm, pnpm and Yarn, including nested Yarn Berry sources. Redact sensitive workspace and archive references.
- Add an offline comparison with OSV-Scanner using a fixed advisory subset and document how to verify scheduled reporting.

## [0.3.0]

- Add offline review of committed npm, pnpm and Yarn lockfiles with versioned policies, scoped exceptions, annotations and JSON, Markdown and SARIF reports.
- Compare against trusted PR policy and aggregate selected local checkouts with optional history. OSV inventory requires explicit CLI opt-in.
- Reject malformed package mappings and ambiguous source approvals. Correct encoded npm scope handling.
- Keep optional Checks publishing off pull requests. Provide private setup and rollback instructions in docs/pilot.md.

## [0.2.3] - 2026-12-20

- Added a workflow-only quickstart for trying Orvian as an optional pull request check.
- The Action summary leads with the result, dependency version changes, findings, and coverage limits. The full report remains available below.

## [0.2.2] - 2026-12-14

Two same-version lockfile changes that a host comparison cannot show. Found by the ORV-001 synthetic fixture suite (Orvian Research), where 0.2.1 in `--local-only` compare missed 3 of 11 anomaly fixtures; this build flags all 11, with no new alerts on the benign fixtures.

- **Resolved URL changed on the same host (`resolved_url_changed`, security):** a locked version keeps its host but its `resolved` URL changes, for example another tarball path, a differently escaped scoped name (`%2F` vs `/`) or an added or changed query string. Provably equivalent spellings (host case, default port, RFC 3986 percent-encoding of unreserved characters and hex case) are not reported. Fails `orvian compare` and the Action under the existing source check (`--fail-on-source-change` / `fail-on-source-change`); the URL itself is never shown.
- **Query strings compared without being stored:** the sanitized `resolved` value still drops query strings and fragments. Within one run (the Action's base-branch comparison) they are compared in memory. A snapshot file now records only whether a query or fragment existed (`resolvedHasQuery: true`), never its content, so an added or removed query is seen against a snapshot baseline; a changed query on both sides is not, because nothing of it is stored.
- **Install-script flag set at the same version (`install_script_flag_added`, security, warning only):** the lockfile newly marks a locked version `hasInstallScript: true`. A published version cannot gain install scripts, so the lockfile changed. Reported as a warning and never fails the check, because regenerating a lockfile on another platform restores this flag on optional platform-specific packages (seen in real repositories by ORV-001). Works with `--local-only`. Snapshots written before this flag was recorded are not compared, so an old baseline cannot produce false reports.

- **Research regression suite:** the 18 ORV-001 synthetic lockfile fixtures (Orvian Research) now run in the core tests (`orv001Synthetic.test.ts`). Every anomaly fixture must be reported and no plain benign fixture may be; the install-script fixture must warn without failing. Run against 0.2.1, the suite fails on exactly the three gaps fixed here.
- Updated `RELEASED_ACTION_PIN` fallback for local builds to `v0.2.1` (`8e79633`).

## [0.2.1] - 2026-12-09

Smart zero-config multi-lockfile discovery across the CLI and GitHub Action for monorepos and multi-package repositories, while keeping explicit `--lockfile` / `lockfile` single-file filtering and single-lockfile output formats backwards-compatible.

- **Recursive monorepo discovery in CLI (`orvian scan`, `orvian diff` / `compare`, `orvian snapshot`, `orvian init`):**
  - When `--lockfile` is omitted, recursively discovers all supported lockfiles (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`) in the repository root and workspace/package subdirectories (skipping `node_modules`, `.git`, `dist`, `vendor`, and symlinks; bounded depth 6 / max 50 files).
  - Scans and compares all discovered lockfiles in a single run with a shared request cache, grouping output by lockfile path in `table` (`=== <path> ===`), `markdown`, `json`, and `sarif`, prefixing diagnostics with `[<path>]`, and aggregating exit codes fail-closed.
  - `orvian snapshot` writes a `kind: "orvian-multi-snapshot"` envelope for multi-lockfile repositories, consumed directly by `orvian compare` / `orvian diff`.
  - `orvian init` detects nested monorepo lockfiles, omits `lockfile:` from `.github/workflows/orvian.yml` when multiple lockfiles exist so the Action auto-discovers changed lockfiles per PR, and expands the Claude Code `Stop` hook pathspecs to catch nested lockfile edits.
  - Explicit `--lockfile <path>` remains a single-file filter preserving the single-lockfile output format.
- **GitHub Action multi-lockfile PR discovery (`action/src/index.ts`, `action.yml`):**
  - When `lockfile` is omitted on `pull_request` / `pull_request_target` events, inspects `git diff --name-only <base>...HEAD` to detect and review all changed lockfiles across the PR (including nested workspace lockfiles, excluding ignored dirs, deleted files, and symlinks).
  - Compares each changed lockfile against the base branch and aggregates all findings into one unified `markdown-report` / `GITHUB_STEP_SUMMARY` (used by the `Orvian Lockfile Review` Check Run), `json-report`, and `sarif-report`, with `[<path>]`-prefixed annotations and summed advisory counts.
  - Outside PR events (or when no lockfile changed in the diff), discovers all workspace lockfiles automatically.
- **Browser-safe core discovery & multi-lockfile exporters (`packages/core`):**
  - Added shared `IGNORED_DISCOVERY_DIRS`, `isSupportedLockfileName`, `shouldSkipDiscoveryDir`, and `filterAndSortLockfilePaths` helpers (`packages/core/src/lockfileCommon.ts`) and `exportMultiLockfileToJson` (`kind: "orvian-multi-scan"`), `exportMultiLockfileToMarkdown`, and `exportMultiLockfileToSarif` (`packages/core/src/exporter.ts`), keeping `packages/core` free of Node-only imports.
- **Release pin:**
  - Updated `RELEASED_ACTION_PIN` fallback for local builds to `v0.2.0`.

## [0.2.0] - 2026-12-09

Multi-lockfile static analysis and pull request comparison for **`pnpm-lock.yaml`** (v6 & v9) and **`yarn.lock`** (Classic v1 & Berry YAML) alongside `package-lock.json` (v2 & v3), keeping `packages/core` browser-compatible with zero Node-only imports and zero added runtime dependencies.

- **`pnpm-lock.yaml` support (versions 6 and 9):**
  - Parses `importers`, `packages`, and `snapshots` (v9), peer-dependency suffixes (`(...)` and v6 `_`), `resolution` (`integrity`, `tarball`, `git`, `directory`), `requiresBuild` lifecycle indicators, `workspace:`/`link:`/`file:`/`git:`/private-registry specifiers, aliases, and prod/dev/optional reachability for `--prod-only`.
  - Pure-TypeScript, browser-safe YAML parser (`packages/core/src/yamlParser.ts`) using null-prototype objects, nesting/line limits, inline flow collections, explicit `?` mapping keys (>1024 chars), and multi-document YAML streams (`---`, selecting the main project lockfile document in pnpm v10+ lockfiles).
  - Handles direct public-registry tarball alias keys (e.g. `zod443@https://registry.npmjs.org/zod/-/zod-4.4.3.tgz`) without false tarball-name mismatches.
- **`yarn.lock` support (Classic v1 and Berry YAML):**
  - **Yarn Classic v1:** Parses multi-descriptor blocks, `resolved` URLs, `integrity` hashes (with pure-JS hex→SRI SHA-1 fallback from `#<40-hex>` URL fragments when `integrity` is omitted), aliases, git/file/private-registry entries, and dependency graph introduction paths. Default `allowed-sources` includes `registry.yarnpkg.com` alongside `registry.npmjs.org` for Yarn Classic.
  - **Yarn Berry (v2+ YAML):** Parses `__metadata`, workspace entries (`@workspace:...`) for direct dependency attribution, protocols (`npm:`, `https:`, `http:`, `git+`, `github:`, `file:`, `portal:`, `link:`, `virtual:`, `patch:` with built-in compat shims `#~builtin<...>` / `#optional!builtin<...>` recognized as registry and custom local patches kept unchecked as `file`), and Berry `checksum` (`<cacheKey>/<128-hex>`) for PR tampering detection without false `integrity_mismatch` errors against npm `.tgz` `dist.integrity`.
- **Shared hardening & real-world corpus verification (40 public pnpm & Yarn repos, 79,013 entries):**
  - All npm, pnpm, and Yarn parsers share the v0.1.3 hardening pipeline (`packages/core/src/lockfileCommon.ts`): least-provable multi-path source precedence, key-order-independent deterministic parsing, depth-50 BFS `introducedBy` resolution, tarball identity and unsupported integrity algorithm checks, and credential stripping on `resolved` URLs as well as URLs/SCP remotes embedded in lockfile keys and specifiers (`sanitizeLocatorText`).
  - Fails closed (`UNSUPPORTED_VERSION`) on unsupported lockfile versions (including unreleased pnpm v13 alpha lockfiles).
- **CLI & GitHub Action auto-detection:**
  - `orvian scan`, `orvian snapshot`, `orvian compare` (plus new `orvian diff` alias), and `orvian init` automatically detect `package-lock.json`, `pnpm-lock.yaml`, or `yarn.lock` when `--lockfile` is omitted.
  - `orvian init` generates workflow `paths:` triggers, Claude Code `Stop` hooks, and `CLAUDE.md`/`AGENTS.md`/Antigravity rule templates covering all three lockfiles.
  - The GitHub Action (`action.yml` / `action/src/index.ts`) auto-detects changed lockfiles from `git diff --name-only <base>...HEAD` on pull requests (falling back to workspace detection) when `lockfile` is omitted.
  - Updated `RELEASED_ACTION_PIN` fallback for local builds to `v0.1.3`.

## [0.1.3] - 2026-12-09

- **Parser hardening (differential testing across 63 real-world lockfiles):**
  - **Public registry copies no longer mask non-public or unproven copies of the same `name@version`.** Previously, when a lockfile contained two copies of the same package version at different paths (for example, `marked@18.2.0` from both `registry.npmjs.org` and a GitHub tarball URL in `markedjs/marked`, or a top-level registry copy alongside an unresolved bundled copy in `npm/cli`), whichever path appeared first won `DependencyRecord.sourceType`. A public registry copy listed first hid the non-public copy from coverage (`notChecked: 0`). Multi-path records now deterministically select the least-provable source across all paths (while keeping `registry` when paired only with a `bundled-public` sibling).
  - **Key-order-independent parsing.** `packages` entries are sorted by path before processing, and `peer`, `bundled`, `extraneous` and `licenseFromLockfile` merge deterministically across paths so permuting lockfile key order produces identical results.
  - **Deeper transitive introduction paths.** Raised the BFS depth cap in `computeDependencyPaths` from 10 to 50 so transitive dependencies deeper than 10 hops (observed at depth 11 in `mochajs/mocha`, `socketio/socket.io` and `npm/node-tar`) still receive valid `introducedBy` chains.
  - **Metadata comparison with mixed sources.** `selectRepresentativeMetadata` in snapshot comparison now prefers a `registry` record when a package has entries from multiple sources.
- **Documentation & GitHub Marketplace listing:**
  - Branded `README.md` with the Orvian light/dark wordmark (#56).
  - Streamlined `README.md` for GitHub Marketplace readability and moved detailed check/flag/coverage specifications to [`docs/checks-and-options.md`](docs/checks-and-options.md), setup/agent/build docs to [`docs/project-setup.md`](docs/project-setup.md), and the network allowlist and credential-redaction specification to [`SECURITY.md`](SECURITY.md) (#58). Updated `SECURITY.md` supported versions for `0.1.x`.
- **CI & tooling:**
  - Folded the Orvian lockfile scan into `.github/workflows/ci.yml` and added Check Run reporting (`Orvian Lockfile Review`) via the Orvian Security GitHub App (#57).
  - Updated dev-dependency `esbuild` from `0.25.12` to `0.28.2` (#53).
  - Updated `RELEASED_ACTION_PIN` fallback for local builds to `v0.1.2`.

## [0.1.2] - 2026-12-07

- **`orvian init`** sets a project up in one step. It looks for `package-lock.json`, the git repository, `.github/` and existing agent files, shows one combined diff and asks once (`--yes` to skip, required outside a terminal; `--dry-run` to only show the changes). It offers:
  - `.github/workflows/orvian.yml` (also alone as **`orvian init github`**): runs the Action on pull requests, pinned to the full commit SHA of the release the CLI was published from, with `fetch-depth: 0`, `persist-credentials: false`, `permissions: contents: read` and `fail-on-new: high`. For a lockfile in a subfolder, the workflow goes to the repository root with the right `lockfile` path. It is not added when another workflow already uses `orvianhq/orvian`. A hand-edited `orvian.yml` is not changed; one that differs only in its pin is moved to the new release.
  - Agent instructions, as `orvian init agents`, for the agent files that exist (all three if none do).
  - With `--hook` only (never by default, also not with `--yes`): a Claude Code `Stop` hook in `.claude/settings.json`. When `package-lock.json` has uncommitted changes it runs `npx --yes @orvianlabs/cli@0.1.2 scan --fail-on high`; a failing scan exits 2 so Claude keeps working with the output. It does not block a second time in a row (`stop_hook_active`). Other settings are kept byte for byte; a settings file Orvian cannot rewrite that way is left alone and the hook is printed to add by hand.
  - Running it again changes nothing. It refuses symbolic links (files and folders), and checks every file again before writing any.
- **Agent instructions:** run the scan as shown and never pipe it through `head`, `tail` or `grep` (the pipe hides the exit code); check that a version exists with `npm view <package> versions` instead of choosing one from memory. Both come from a test with Claude Code. Run `orvian init agents` again to update existing files.
- **Release build:** the release workflow builds the CLI with the commit it publishes from, which `orvian init github` pins; the GitHub release is tagged at that commit. No change to scans, comparisons or the Action's behaviour.

## [0.1.1] - 2026-12-07

- **`orvian init agents`** writes or updates instructions for AI coding agents: `CLAUDE.md` (Claude Code), `AGENTS.md` (Codex) and `.agents/rules/orvian.md` (Antigravity, with `trigger: always_on` frontmatter). The instructions say to run `npx @orvianlabs/cli scan --fail-on high` after dependency changes, to fix failures by updating to a fixed version along the introduction path, and never to bypass the check. Only the section between Orvian's markers is changed; the command shows a diff and asks first (`--yes` to skip, required outside a terminal; `--agent` to pick files), is idempotent, and refuses symbolic links, damaged markers and an Antigravity rule file it did not write.
- **Action metadata:** the `action.yml` description is shorter than 125 characters, as GitHub Marketplace requires. No change to the Action's behaviour.

## [0.1.0] - 2026-12-07

First release: `@orvianlabs/cli` 0.1.0 on npm, published with npm provenance from this repository by `.github/workflows/release.yml`, and the GitHub Action `orvianhq/orvian` at tag `v0.1.0`. `@orvianlabs/cli` is the only official package. Everything below was fixed or added before this release; nothing earlier was published or tagged.

- **Install:** `npm install --global @orvianlabs/cli` or `npx @orvianlabs/cli scan`. Requires Node.js 22 or newer.
- **Action:** pin `orvianhq/orvian` to the full commit SHA of the `v0.1.0` tag, with `actions/checkout` `fetch-depth: 0`.
- **Packaging:** `bin` is `dist/orvian.mjs` (npm's publish step removed the earlier `./dist/orvian.mjs` value, which would have shipped the CLI without the `orvian` command). CI and the release workflow now fail if npm would correct `package.json`, if the packed package lacks `bin.orvian`, or if the CLI does not run from the packed tarball.
- **Not supported:** lockfile v1, Yarn, pnpm and Bun lockfiles. The Action writes a job summary; it does not post pull request comments.

### Correctness and coverage before v0.1.0 (2026-12-07)

- **Advisories on packages that moved to an unchecked source were reported as resolved.** If a package with a known advisory moved to a registry mirror, git, a `file:` path or an entry without a `resolved` URL, the current scan no longer looked it up, and the comparison called the advisory "resolved". The same happened when the package was excluded by scope, the current scan was local-only, or the OSV lookup was incomplete. Such advisories are now `advisory_unchecked` ("no longer checked", not known to be fixed), listed in their own section of every output and counted in `summary.advisoriesNoLongerChecked`. `orvian compare` and the Action exit 1 on them by default, also with `--allow-unchecked-sources`; `--no-fail-on-unchecked-advisory` / `fail-on-unchecked-advisory: 'false'` only warns.
- **Removed integrity was printed as "None".** The current value of an `integrity_changed` entry whose integrity was removed is now `(removed)`.
- **Packages bundled inside public registry packages were not checked.** Entries marked `inBundle` have no `resolved` URL of their own. When the package that bundles them resolves from `registry.npmjs.org`, they are now checked against OSV by name and version (npm registry metadata is not used for them). Packages bundled by the project itself, or inside a private, git or file package, stay unchecked.
- **Unchecked packages are classified by reason:** private registry or other host, git, file, no resolved URL, npm alias without resolved URL, bundled with unproven origin, unrecognised source.
- **`--assume-public-unresolved`** (Action input `assume-public-unresolved`, default off) checks entries that record no source as `registry.npmjs.org` packages. Results are labelled assumed public in every output.
- **Install script changes are annotated in pull requests.** When a pull request adds or changes a package's install scripts (found from npm registry metadata, so not with `local-only`), the Action now adds a warning annotation naming the packages, besides the job summary entry. It does not fail the check.
- **What to do about unchecked packages.** Every "Not checked" message now says what to do for each kind: how many record no source and can be checked with `--assume-public-unresolved` if they are public, how many come from a private registry or mirror (review them there), how many come from git, file or other sources (review by hand), and when `--allow-unchecked-sources` accepts the rest. The CLI's error names CLI flags; the Action's error names Action inputs. JSON adds `coverageSummary.assumableUnresolved`.
- **Coverage in every output.** The table, JSON, Markdown and SARIF reports (and so the Action job summary) show a `Coverage:` line: checked (with bundled and assumed-public counts), not checked by reason, excluded by scope, and workspace or link entries. JSON adds a per-dependency `check` field and `scan.coverageSummary`; SARIF adds the coverage as run properties and tool notifications.
- **Advisory counts.** One advisory that matches several versions of a package was counted once per version as "advisories". Reports now show distinct advisories, and the number of package-version matches when it differs (`stats.uniqueAdvisories`, `stats.uniqueAdvisorySeverityCounts`).
- **Workspace folder entries without a `name` were dropped.** npm omits `name` for a workspace folder whose name matches its directory. Those entries were skipped, so their dependencies were not marked direct and had no introduction path (6 packages in npm/cli). They are now kept as workspace entries.
- **Regression fixtures.** Unmodified lockfiles of six public repositories, pinned by commit, with tests for each coverage category, valid introduction paths, and what is sent over the network (`packages/core/test/fixtures/real-repos`).

### Security: internal security audit (2026-12-04)

We ran an internal security review of this repository shortly after making it public. It was not an independent or third-party audit. It found the issues below, and all of them were fixed before any tagged release or npm publication. Each fix has a regression test that reproduces the original problem.

- **Lockfile entries that disagree with their tarball (high).** A pull request could set an entry's `version` to a clean release while `resolved`/`integrity` pointed at a different tarball, which is what npm installs. Orvian now compares public-registry tarball URLs and registry integrity with each entry. It reports and checks the tarball's identity, records a lockfile source finding, and the CLI and Action exit 1. (#8)
- **Private package names sent to OSV and npm.** Entries without a `resolved` URL (npm's `omit-lockfile-registry-resolved`) were treated as public. They are now never sent and are reported as not checked. (#7)
- **`fail-on-new` failed open.** With a shallow checkout the base branch was missing and the Action passed. It now exits 2 when `fail-on-new` is set and the base lockfile cannot be read. `fetch-depth: 0` is documented as required. (#9)
- **Malformed or truncated OSV responses counted as clean.** They now mark the scan partial, as does unfinished pagination. (#10)
- **Registry mirrors and non-npm sources reported as a complete scan.** Packages that cannot be checked are now listed as not checked by reason, and the scan is partial (exit 2) unless `--allow-unchecked-sources` is given. (#11)
- **Injection through untrusted text.** Package names, deprecation messages, install scripts and advisory summaries could inject Markdown or HTML into job summaries and terminal escape sequences into CLI output. All such text is now escaped. (#12)
- **Workspace lockfiles.** Workspace folders and links were counted as production dependencies, and workspace-only dependencies had no introduction path. (#13)
- **Source changes missing from diffs.** A package moving to another host, or changing integrity at the same version, is now reported. (#14)
- **Action input handling.** An invalid lockfile now exits 2 instead of crashing with exit 1. Workflow commands are escaped, and lockfiles that are symlinks or resolve outside `GITHUB_WORKSPACE` are refused. (#15)
- **Resource limits.** File sizes are checked before reading, response bodies are size-capped and covered by the timeout, and redirects are refused. (#16) GitHub API redirects are followed only while they stay on `https://api.github.com`, so renamed repositories can still be imported. (#23)

The lower-severity items from the same review were fixed afterwards:

- **"Fixed in" versions** now come from the affected range that contains the installed version, compared by SemVer precedence. Fixes for other release lines are no longer shown. (#19)
- **Dependency scope** follows the lockfile's own `dev`, `optional` and `devOptional` flags: `devOptional` and `optional` packages are counted as optional, not production. `--prod-only` still evaluates everything `npm ci --omit=dev` installs. (#20)
- **Baseline snapshots** read by `orvian compare` are schema-validated, with an error that names the invalid field. (#21)
- **Maintainer differences** are described as what they are: the maintainers recorded when two versions were published, not who maintains a package today. (#22)
- Messages about packages that are not checked explain why and when `--allow-unchecked-sources` is appropriate. (#18)

There are no open items from this review.

### Further fixes

- **Action exited 0 without scanning when started through a symlinked path.** Its "is main module" check compared paths and was false for a symlink. The bundle now starts from a separate entry file (`action/src/main.ts`) that always runs the scan, as the CLI does. (#26)
- **Source and integrity changes in pull requests only warned.** With the base branch compared, the Action now exits 1 when a package's `integrity` changes at the same version, when a package's resolved source changes to a host not in the new `allowed-sources` input (default `registry.npmjs.org`), or when a newly added dependency resolves from such a host. This also applies with `allow-unchecked-sources`. Registry mirror users add their host to `allowed-sources`. `fail-on-integrity-change: 'false'` and `fail-on-source-change: 'false'` turn these into warnings. New workspace links are not checked. (#27)
- **Credentials in relative and non-standard `resolved` values.** Query strings, fragments and `user:secret@` prefixes were kept in values that are not absolute URLs, such as relative paths, `//host/...` and scp-style git remotes. They are now stripped. `file:../x` keeps its relative form instead of becoming `file:///x`. (#29)
- **Workflow command escaping had no effective test.** The existing test passed with escaping removed. New tests fail if `escapeCommandData` stops encoding `%`, CR and LF, or if annotations stop using it. (#28)
- **Integrity removed or downgraded at the same version was not reported.** The diff skipped entries without `integrity` on one side, and treated values with no hash algorithm in common as unchanged. Removed integrity, and a downgrade to a weaker algorithm only (for example `sha512` to `sha1`), are now `integrity_changed`. The Action fails on them by default (`fail-on-integrity-change`). Adding integrity or a stronger algorithm is not reported. (#31)
- **The source and integrity checks were skipped when the base lockfile could not be read.** On pull requests with `compare-base`, an unreadable or unparseable base lockfile only produced a warning unless `fail-on-new` was set. The Action now exits 2 while `fail-on-integrity-change` or `fail-on-source-change` is on, which is the default. `fetch-depth: 0` is documented in the input descriptions. (#32)
- **A move from `https://` to `http://` on the same host was not a source change.** Plain-http sources are now recorded as `http://host`. The diff reports the move as an insecure-transport source change, and since `allowed-sources` cannot list them, the Action fails by default. (#33)
- **The credential-stripping fallback for `scheme://user:pass@` values that the URL parser rejects had no test.** It now has one. (#34)

A review of #31–#34 (2026-12-04) found the following. Each fix has a regression test that reproduced the problem first:

- **An integrity change was not checked when the package's source also changed (high).** The integrity comparison only ran when a package's set of sources was unchanged. A hash conflict at the same version therefore passed in two cases: when the package moved between two allowed hosts (mirror users, any mode), or when another copy of the package from a different source was dropped (`--local-only`). Integrity is now compared whether or not the source changed. (#36)
- **A second hash for an algorithm the entry already had was not reported.** `sha512-A` → `sha512-A sha512-B` counted as unchanged because one hash was shared. npm accepts a tarball that matches either hash, so on a mirror a pull request could point a package at different content with no signal. It is now `integrity_changed`, and the Action fails on it by default. (#37)
- **Some credential forms were not stripped and reached output.** These were kept:
  - passwords with an unencoded `/`, `?` or `#`
  - `https:/user:pass@host` (one slash)
  - values the URL parser rejects, which were echoed as the dependency source

  They reached Action annotations, `orvian compare` output and `orvian snapshot` files. Credentials are now removed from the raw text, and unparseable values are never printed. A baseline snapshot written by an older version is stripped again when read. (#38)
- **Ambiguous credentials are redacted whole.** If a password ends in `/` right before what looks like a scoped package path (`https://u:abc/@registry.example.com/pkg/-/pkg-1.0.0.tgz`), the value is replaced with a redacted form instead of being guessed at (since #46 without a fingerprint). Scoped package paths and `host:port` registry URLs still display normally. Also adds regression tests for the review's X4 case (copy dropped + integrity change) in non-local mode. (#41)
- **The private core package used an unclaimed npm scope.** `@orvian/core` was listed in the published `@orvianlabs/cli` manifest's `devDependencies`. It is now `@orvianlabs/core` (still private), and the CLI manifest lists no packages; core is bundled. Code that imports `@orvian/core/<module>`, such as the web app's submodule checkout, must switch to `@orvianlabs/core/<module>`. (#39)
- **The CLI had no source or integrity gate.** `orvian compare` printed `integrity_changed` and `source_changed` but exited 0. The gate now lives in `packages/core` and the CLI and Action share it. `orvian compare` gains `--allowed-sources`, `--fail-on-integrity-change` / `--no-fail-on-integrity-change` and `--fail-on-source-change` / `--no-fail-on-source-change`, with the Action's defaults and exit codes. (#40)
- **A stronger hash algorithm that cannot be verified is now named.** npm verifies a tarball against the strongest algorithm only, so `sha1-X` → `sha512-Y` (or `sha1-X sha512-Y`) at the same version lets the new hash decide what is installed. Orvian can check it against the registry only for `registry.npmjs.org` packages in non-local scans. In other cases (`--local-only`, mirror hosts in any mode, or no published hash of that algorithm) the CLI and Action now print an `Unverified integrity hash` warning naming the package, and the job summary lists it. It does not fail by default. `fail-on-unverified-integrity: 'true'` / `--fail-on-unverified-integrity` makes it exit 1. (#42)
- **A nested copy of an unchanged version was invisible.** Lockfile entries with the same name and version were merged, keeping the first entry's `resolved` and `integrity`. Adding `node_modules/x/node_modules/foo` at the same version as the top-level `foo`, from another host or with another integrity, therefore passed. Entries are now recorded per lockfile path. Sources and integrity are compared for each path, and the registry integrity check runs for each. This also stops a copy from being compared with the wrong copy of the same version. (#44)
- **Integrity hashes in other algorithms were ignored.** `sha512-A` → `sha512-A sha3-512-X` (or an unknown algorithm) counted as unchanged. Orvian cannot check such hashes, and a client that prefers that algorithm would verify the tarball against it. Any algorithm other than `sha1`, `sha256`, `sha384` and `sha512` is now an `unsupported_integrity_algorithm` lockfile source finding (exit 1). (#45)
- **Redacted values carried a fingerprint of the original value.** The 32-bit fingerprint in `[redacted:<fingerprint>]`, and in the label of unparseable values, could be used to test guesses of a weak password. Nothing computed from an unstripped value is shown or stored any more; the output is `[redacted]`. Within one run, the original values are compared in memory only. Against a snapshot file, two redacted values cannot be compared: `orvian compare` and the Action warn and exit 2 unless unchecked sources are allowed. (#46)
- **Credential gaps in scp-style git values and dotless hosts.**
  - scp-style values keep their user part only if it is exactly `git`; tokens such as `ghp_xxxx@github.com:o/r.git` were kept before.
  - scp-style values now lose everything up to the last `@` before the host (`user:se/cret@github.com:o/r.git`).
  - `https://abc/@registry.example.com/…`, where a scope-style `@` leaves a dotless host, is redacted whole.
  - IPv6 literal hosts before a scoped path are no longer redacted.

  (#47)
- **Documentation.** The stronger-algorithm limitation, credential handling, per-path comparison, the new CLI flags and the remaining limitations are documented. (#43)
- **Browser scan history was not stripped again when read.** Snapshot files are re-stripped when loaded (#38), but the web app reads its saved history through `normalizeStoredSnapshot`, which did not strip. A scan saved by an older build could keep a credential form that build missed. Resolved values in records, per-path entries and unrecognized-tarball findings are now stripped again on read. Tests added for gaps found by removing each guard: `fail-on-new` on its own failing closed, credentials in a legacy snapshot's entries and findings, and per-path comparison of an existing path.

### Behaviour changes

- New exit conditions: lockfile source findings (exit 1), packages that cannot be checked (exit 2 unless `--allow-unchecked-sources`), and an unreadable base lockfile with `fail-on-new` in the Action (exit 2).
- New exit condition in the Action on pull requests (exit 1): integrity changed, removed or downgraded at the same version, or a changed or newly added dependency resolves from a host not in `allowed-sources` or over plain http. (#27, #31, #33)
- New exit condition in the Action on pull requests (exit 2): the base lockfile cannot be read while `fail-on-new`, `fail-on-integrity-change`, `fail-on-source-change` or `fail-on-unverified-integrity` is enabled. With default inputs, a shallow checkout now fails instead of passing. (#32, #42)
- New exit conditions (exit 1): a same-version integrity change is reported even when the source also changed (#36), and a second hash for an algorithm the entry already had counts as an integrity change (#37).
- `orvian compare` now exits 1 by default on an integrity change, or on a changed or newly added dependency from a source not in `--allowed-sources`, as the Action does. It exits 2 for an invalid `--allowed-sources` value or conflicting switches. (#40)
- A resolved value whose credentials cannot be separated safely is shown and stored as `https://[redacted]`. Unparseable values are labelled by host or as `[redacted]` instead of being echoed. (#38, #41, #46)
- A changed redacted value is a source change within one run. Two redacted values that must be compared with a snapshot file cannot be compared: exit 2 unless `--allow-unchecked-sources` / `allow-unchecked-sources: true`. (#46)
- New exit conditions (exit 1): a nested copy of a version with another source or integrity (#44), and an integrity hash in an algorithm other than `sha1`/`sha256`/`sha384`/`sha512` (#45).
- scp-style git values keep only the user `git`; other user parts are removed. Scoped packages on a dotless host other than `localhost` are redacted whole. (#47)
- Snapshots now include `lockfileEntries` (one per lockfile path). Older snapshots still load; their entries are derived from the dependency records. (#44)
- New options: CLI `--allow-unchecked-sources`, `--allowed-sources`, `--fail-on-integrity-change` / `--no-fail-on-integrity-change`, `--fail-on-source-change` / `--no-fail-on-source-change` and `--fail-on-unverified-integrity`; Action inputs `allow-unchecked-sources`, `allowed-sources`, `fail-on-integrity-change`, `fail-on-source-change` and `fail-on-unverified-integrity`; Action output `base-compared`. (#40, #42)
- The private core workspace package is renamed from `@orvian/core` to `@orvianlabs/core`. (#39)
- Reports show three dependency scopes (production, optional, development) instead of two.
- `--allow-partial` only covers upstream API failures.

Initial public source release. The package manifests said `0.2.0` until the first release, which was published as `0.1.0`.

### Core (`packages/core`)
- npm `package-lock.json` v2/v3 parser with dependency paths (`introducedBy`) and production/development classification.
- OSV batch advisory matching with withdrawn-advisory filtering and CVSS v3 base score calculation.
- npm registry metadata inspection (deprecations, install scripts) and differences in publish-time maintainers between the versions in two snapshots.
- Snapshot comparison and JSON, Markdown and SARIF 2.1.0 export.
- HTTPS origin allowlist, input validation, private-registry exclusion and URL credential stripping.
- Bounded concurrency, timeouts, retries and cancellation for network calls. Failed lookups are reported as partial, never as clean.

### CLI (`packages/cli`)
- `orvian scan`, `orvian snapshot`, `orvian compare`.
- Output formats: table, JSON, Markdown, SARIF.
- `--fail-on`, `--fail-on-new`, `--prod-only`, `--local-only`, `--exclude-scope`, `--allow-partial`.
- Exit codes `0`, `1`, `2`.

### GitHub Action
- Node 24 action with a committed self-contained bundle (`action/dist/index.mjs`).
- Markdown job summary, pull request base-branch comparison via `git show`, optional JSON and SARIF reports, threshold inputs.
