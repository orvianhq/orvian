# Changelog

All notable changes to the Orvian core, CLI and GitHub Action are documented here. Earlier development happened in a private repository; this public repository starts with a fresh history.

## [Unreleased]

Initial public source release. Version `0.2.0` in the package manifests; not yet tagged and not published to npm.

### Core (`packages/core`)
- npm `package-lock.json` v2/v3 parser with dependency paths (`introducedBy`) and production/development classification.
- OSV batch advisory matching with withdrawn-advisory filtering and CVSS v3 base score calculation.
- npm registry metadata inspection (deprecations, install scripts) and maintainer-list changes between snapshots.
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
