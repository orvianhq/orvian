<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/orvian-wordmark-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/orvian-wordmark-light.svg">
  <img alt="Orvian" src=".github/assets/orvian-wordmark-light.svg" height="36">
</picture>

Review npm, pnpm, and Yarn lockfile changes in every pull request—without installing or running packages.

[Website](https://orvianlabs.dev) · [GitHub Marketplace](https://github.com/marketplace/actions/orvian-dependency-check) · [npm (`@orvianlabs/cli`)](https://www.npmjs.com/package/@orvianlabs/cli) · [License (Apache-2.0)](LICENSE)

> Early development: interfaces may change before 1.0. `@orvianlabs/cli` is the only official package, published with npm provenance from `github.com/orvianhq/orvian`.

## What it catches

Orvian statically analyzes `package-lock.json` (v2 and v3), `pnpm-lock.yaml` (v6 and v9), and `yarn.lock` (Classic v1 and Berry YAML) lockfiles and compares pull requests or snapshots against a baseline:

- **Zero-config monorepo discovery**: discovers `package-lock.json`, `pnpm-lock.yaml`, and `yarn.lock` across the repository root and workspace subdirectories (skipping `node_modules`, `.git`, `dist`, and `vendor`). On pull requests, the Action automatically reviews all changed lockfiles and aggregates them into a single report; pass `--lockfile` or `lockfile` to target one file.
- **Registry and source swaps**: flags dependencies added from or moved to hosts outside `allowed-sources` (default `registry.npmjs.org`), plain `http://`, git, or `file:` sources, and detects tarball paths that disagree with a package's locked name or version.
- **Same-version location changes**: flags a locked version whose `resolved` URL changes on the same host (another path, a re-escaped name, an added query string), and warns when an entry is newly marked `hasInstallScript` without a version change.
- **Weakened or modified integrity hashes**: fails when a locked version's `integrity` changes, is removed, gains an alternate hash for the same algorithm, or downgrades to a weaker hash, and verifies public registry entries against npm's published `dist.integrity`.
- **Informational npm metadata**: surfaces new install scripts, deprecations, and publisher maintainer changes (reported separately from security advisories as informational signals, not evidence of compromise).
- **OSV advisories**: matches locked versions against published [OSV](https://osv.dev) advisories with dependency introduction paths, fails on newly introduced PR advisories, and flags known advisories that move to an unchecked source rather than marking them resolved.
- **Zero package execution**: never installs, imports, or runs analyzed packages.

An absence of findings does not prove a dependency is safe, and advisory severity is not the same as exploitability. See [docs/checks-and-options.md](docs/checks-and-options.md) for full check behavior, coverage rules, and limitations.

## Quick start

### One-step setup (CLI)

Run in the directory containing your `package-lock.json`, `pnpm-lock.yaml`, or `yarn.lock` (requires Node.js 22+):

```bash
npx @orvianlabs/cli init
```

`init` shows one combined diff and asks once to add a pinned `.github/workflows/orvian.yml` workflow and AI coding agent instructions (`CLAUDE.md`, `AGENTS.md`, `.agents/rules/orvian.md`). Pass `--hook` to opt into a Claude Code `Stop` hook. See [docs/project-setup.md](docs/project-setup.md) for details.

### GitHub Action

Pin the action to the full commit SHA of a release from the [releases page](https://github.com/orvianhq/orvian/releases) and keep `fetch-depth: 0` so the base branch lockfile is available for comparison:

```yaml
permissions:
  contents: read

jobs:
  dependency-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: orvianhq/orvian@<full-commit-sha> # v0.2.2
        with:
          # Optional: omit to auto-discover all changed lockfiles in the PR (including monorepo workspaces)
          compare-base: 'true'
          fail-on-new: high
```

No GitHub token is required. When `lockfile` is omitted on `pull_request` events, the Action detects every changed `package-lock.json`, `pnpm-lock.yaml`, and `yarn.lock` in the PR diff (including nested workspace lockfiles) and aggregates them into one Markdown summary and Check Run report (plus optional JSON and SARIF outputs). Source and integrity checks fail closed by default. See [`action.yml`](action.yml) and [docs/checks-and-options.md](docs/checks-and-options.md) for all inputs, outputs, and comparison rules.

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
