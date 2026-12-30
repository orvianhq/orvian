<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/orvian-wordmark-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/orvian-wordmark-light.svg">
  <img alt="Orvian" src=".github/assets/orvian-wordmark-light.svg" height="36">
</picture>

Review npm, pnpm, and Yarn lockfile changes in every pull request—without installing or running packages.

[Website](https://orvianlabs.dev) · [GitHub Marketplace](https://github.com/marketplace/actions/orvian-dependency-check) · [npm (`@orvianlabs/cli`)](https://www.npmjs.com/package/@orvianlabs/cli) · [License (Apache-2.0)](LICENSE)

> Early development: interfaces may change before 1.0. `@orvianlabs/cli` is the only official package, published with npm provenance from `github.com/orvianhq/orvian`.

[Private repository policy review and weekly reporting](docs/pilot.md) · version 0.3.2 (release candidate)

## Quick start

Try Orvian on one Renovate or Dependabot PR. Check that the version bump is expected, then look for changes to where packages come from, what pins their contents, and which OSV advisories match.

1. From the repository root with Node.js 22+ and a committed npm, pnpm or Yarn lockfile, preview and install only the workflow.

   ```bash
   npx @orvianlabs/cli init github --dry-run
   npx @orvianlabs/cli init github --yes
   ```

2. Review and merge `.github/workflows/orvian.yml` into the base branch. **Leave `dependency-check` optional** in branch protection, rulesets and any automerge policy. A failed check stays visible during the trial. Keep the pinned actions, read-only permissions, `fetch-depth: 0`, `persist-credentials: false` and `fail-on-new: high`. No extra token or install step is needed in CI.
3. Open a bot PR that changes a supported lockfile, or rebase an existing one onto the updated base. In **Checks → Orvian / dependency-check**, open the workflow run's **Summary**. A manifest-only PR skips this workflow. A manual run scans the checkout without a PR comparison.

For example, a `package-lock.json` update with mocked OSV and npm responses produced this summary in the local build.

> **Orvian — Passed configured checks (exit 0)**
>
> Lockfiles compared with base: 1 of 1.
>
> - `ms` `2.1.2` → `2.1.3`

Review coverage limits even on a pass. Expand **Full dependency report** for package paths, advisory IDs, fixes when available and the comparison table. npm install scripts, deprecations and maintainer changes are informational.

| Exit | Meaning with the generated workflow |
| --- | --- |
| `0` | Configured checks passed. Lower-severity matches and warnings may remain. |
| `1` | A policy check failed. Inspect new high or critical OSV matches, lockfile source or integrity findings, and previously matched advisories that can no longer be checked. |
| `2` | The review could not finish as configured. Check the logs for missing base history, invalid input, unchecked sources or failed lookups. |

**Before requiring the check**, remove the generated `pull_request.paths` filter so every PR creates a check. A skipped workflow can leave a required check pending. With no changed lockfile, the Action falls back to scanning the configured file or discovering workspace lockfiles. Requiring `dependency-check` makes failures block merges without changing what Orvian checks. The Action's own advisory thresholds default to `none`. The generated workflow sets `fail-on-new: high` and keeps the default source and integrity checks.

See [project setup](docs/project-setup.md) for monorepos and optional agent instructions, [Action inputs](action.yml) for configuration and [checks and options](docs/checks-and-options.md) for coverage rules.

## What it catches

Orvian statically analyzes `package-lock.json` (v2 and v3), `pnpm-lock.yaml` (v6 and v9), and `yarn.lock` (Classic v1 and Berry YAML) lockfiles and compares pull requests or snapshots against a baseline:

- **Zero-config monorepo discovery**: discovers `package-lock.json`, `pnpm-lock.yaml`, and `yarn.lock` across the repository root and workspace subdirectories (skipping `node_modules`, `.git`, `dist`, and `vendor`). On pull requests, the Action automatically reviews all changed lockfiles and aggregates them into a single report; pass `--lockfile` or `lockfile` to target one file.
- **Registry and source swaps**: flags dependencies added from or moved to hosts outside `allowed-sources` (default `registry.npmjs.org`), plain `http://`, git, or `file:` sources, and detects tarball paths that disagree with a package's locked name or version.
- **Same-version location changes**: flags a locked version whose `resolved` URL changes on the same host (another path, a re-escaped name, an added query string), and warns when an entry is newly marked `hasInstallScript` without a version change.
- **Weakened or modified integrity hashes**: fails when a locked version's `integrity` changes, is removed, gains an alternate hash for the same algorithm, or downgrades to a weaker hash, and verifies public registry entries against npm's published `dist.integrity`.
- **Informational npm metadata**: surfaces new install scripts, deprecations, and publisher maintainer changes (reported separately from security advisories as informational signals, not evidence of compromise).
- **OSV advisories**: matches locked versions against published [OSV](https://osv.dev) advisories with dependency introduction paths, can fail on newly introduced PR advisories, and flags known advisories that move to an unchecked source rather than marking them resolved.
- **Zero package execution**: never installs, imports, or runs analyzed packages.

An absence of findings does not prove a dependency is safe, and advisory severity is not the same as exploitability. See [docs/checks-and-options.md](docs/checks-and-options.md) for full check behavior, coverage rules, and limitations.

## CLI

Requires Node.js 22 or newer. Install globally with `npm install --global @orvianlabs/cli`, or run directly with `npx`:

```bash
# Discover and scan all lockfiles in the repo (or filter with --lockfile <path>)
npx @orvianlabs/cli scan --fail-on high --prod-only

# Capture a baseline snapshot (single or multi-lockfile) and compare later (`diff` is an alias for `compare`)
npx @orvianlabs/cli snapshot --output baseline.json
npx @orvianlabs/cli diff baseline.json --fail-on-new high

# Set up the GitHub Action workflow and AI agent instructions
npx @orvianlabs/cli init
```

See [`packages/cli/README.md`](packages/cli/README.md) for all CLI commands and flags, [docs/checks-and-options.md](docs/checks-and-options.md#cli-and-action-flag-matrix) for the full CLI/Action option matrix and exit codes, and [docs/project-setup.md](docs/project-setup.md#building-from-source) to build from source.

## Privacy & security

- **Strict network allowlist**: default scans only send public package names and versions to `https://api.osv.dev` and `https://registry.npmjs.org`—no Orvian server, account, or API key. Packages from non-public registries or `--exclude-scope` are never sent externally.
- **Offline mode**: pass `--local-only` (CLI) or `local-only: 'true'` (Action) for zero network requests. Failed or unavailable lookups are reported as partial (exit `2`), never as clean.
- **Fail-closed credential redaction**: usernames, passwords, query strings, and fragments are stripped from `resolved` URLs before anything is stored or printed, with no hashes or fingerprints kept. Snapshots record only whether a query string existed, so an added one can be noticed later.

See [SECURITY.md](SECURITY.md) for the full network allowlist, credential-redaction specification, edge cases, and vulnerability reporting process.

## Repository layout

| Path | Contents |
| --- | --- |
| `packages/core` | Platform-independent analysis core: lockfile parser, OSV and npm clients, snapshot diffing, JSON/Markdown/SARIF export. Used by the CLI, GitHub Action, and orvianlabs.dev. |
| `packages/cli` | `@orvianlabs/cli`, the `orvian` command (`scan`, `snapshot`, `compare`, `init`). |
| `action/`, `action.yml` | The Orvian GitHub Action (Node 24). `action/dist/index.mjs` is the committed bundle that GitHub runs. |

## Documentation & license

- [docs/checks-and-options.md](docs/checks-and-options.md) — check details, CLI/Action flag matrix, coverage, exit codes, and limitations
- [docs/project-setup.md](docs/project-setup.md) — `orvian init`, AI coding agent instructions, Claude Code `--hook`, and building from source
- [packages/cli/README.md](packages/cli/README.md) — full CLI reference
- [SECURITY.md](SECURITY.md) — network allowlist, credential redaction, and vulnerability reporting
- [CONTRIBUTING.md](CONTRIBUTING.md) · [CHANGELOG.md](CHANGELOG.md) · [AGENTS.md](AGENTS.md)

Licensed under [Apache License 2.0](LICENSE). Advisory data is retrieved at run time from [OSV](https://osv.dev) (CC-BY-4.0); package metadata is retrieved from the public npm registry.
