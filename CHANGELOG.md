# Changelog

All notable changes to the Orvian core, CLI and GitHub Action are documented here. Earlier development happened in a private repository; this public repository starts with a fresh history.

## [Unreleased]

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

### Behaviour changes

- New exit conditions: lockfile source findings (exit 1), packages that cannot be checked (exit 2 unless `--allow-unchecked-sources`), and an unreadable base lockfile with `fail-on-new` in the Action (exit 2).
- New exit condition in the Action on pull requests (exit 1): integrity changed, removed or downgraded at the same version, or a changed or newly added dependency resolves from a host not in `allowed-sources` or over plain http. (#27, #31, #33)
- New exit condition in the Action on pull requests (exit 2): the base lockfile cannot be read while `fail-on-new`, `fail-on-integrity-change` or `fail-on-source-change` is enabled. With default inputs, a shallow checkout now fails instead of passing. (#32)
- New options: CLI `--allow-unchecked-sources`, Action inputs `allow-unchecked-sources`, `allowed-sources`, `fail-on-integrity-change` and `fail-on-source-change`, Action output `base-compared`.
- Reports show three dependency scopes (production, optional, development) instead of two.
- `--allow-partial` only covers upstream API failures.

Initial public source release. Version `0.2.0` in the package manifests; not yet tagged and not published to npm.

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
