# Orvian

Static dependency analysis for npm `package-lock.json` files. Orvian lists every locked package, shows how it was introduced, matches versions against published [OSV](https://osv.dev) advisories, reports npm registry metadata (deprecations, install scripts) and compares snapshots over time.

Orvian never installs, imports or executes the packages it analyzes.

Website: https://orvianlabs.dev

> Orvian is in early development. Interfaces may change before 1.0. `@orvianlabs/cli` is **not yet published to npm** and there are no tagged releases yet.

## What is in this repository

| Path | Contents |
| --- | --- |
| `packages/core` | Platform-independent analysis core: lockfile parser, OSV and npm clients, snapshot diffing, JSON/Markdown/SARIF export. Used by the CLI, the GitHub Action and the orvianlabs.dev web app. Not published separately. |
| `packages/cli` | `@orvianlabs/cli`, the `orvian` command (`scan`, `snapshot`, `compare`). |
| `action/`, `action.yml` | The Orvian GitHub Action (Node 24). `action/dist/index.mjs` is the committed, self-contained bundle that GitHub runs. |

## Supported input

- npm `package-lock.json` lockfile versions 2 and 3.
- Not supported: lockfile v1, Yarn, pnpm, Bun and other ecosystems.

## Network access

By default the CLI and Action send package names and versions to:

- `https://api.osv.dev` (advisory lookups)
- `https://registry.npmjs.org` (package metadata)

`api.github.com` and `raw.githubusercontent.com` are also on the allowlist (`packages/core/src/http.ts`) for the web app's public repository import. No other origins are contacted. There is no Orvian server, account or API key.

- `--local-only` (CLI) / `local-only: 'true'` (Action) performs no network requests.
- `--exclude-scope @internal,@company` keeps matching package names out of external lookups.
- Packages resolved from non-public registries, and packages with no `resolved` URL in the lockfile (for example with npm's `omit-lockfile-registry-resolved`), are never sent to external services. They are reported as not checked. Credentials in URLs are stripped from output.

## CLI

Requires Node.js 22 or newer. Until the package is on npm, build it from source:

```bash
git clone https://github.com/orvianhq/orvian.git
cd orvian
npm ci --ignore-scripts
npm run build
node packages/cli/dist/orvian.mjs --help
```

Examples:

```bash
orvian scan --lockfile ./package-lock.json
orvian scan --fail-on high --prod-only
orvian scan --format sarif --output results.sarif.json
orvian scan --local-only
orvian snapshot --output baseline.json
orvian compare baseline.json --lockfile ./package-lock.json --fail-on-new high
```

Exit codes: `0` completed within thresholds, `1` a `--fail-on`/`--fail-on-new` threshold was exceeded or the lockfile does not match what npm would install (see below), `2` invalid usage, unreadable or unsupported lockfile, or incomplete upstream data without `--allow-partial`.

See [`packages/cli/README.md`](packages/cli/README.md) for all options.

## GitHub Action

There are no release tags yet. Pin the action to a full commit SHA from this repository:

```yaml
permissions:
  contents: read

jobs:
  dependency-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0 # required: the base branch must be in the checkout
          persist-credentials: false
      - uses: orvianhq/orvian@<full-commit-sha>
        with:
          lockfile: package-lock.json
          compare-base: 'true'
          fail-on-new: high
```

**`fetch-depth: 0` is required for pull request comparisons.** With the default shallow checkout the base branch is not available. If the base lockfile cannot be read, the action fails closed with exit code `2` instead of passing whenever a check needs it: `fail-on-new`, or the source and integrity checks below, which are on by default. With `fail-on-new: none` and both `fail-on-integrity-change` and `fail-on-source-change` set to `'false'` it only warns. `compare-base: 'false'` skips the comparison and these checks. If the base branch exists but has no lockfile yet, every dependency counts as new.

**Source and integrity changes fail pull requests by default.** When the base branch is compared, the action exits `1` if:

- a package keeps its version but its `integrity` changes, is removed, or is downgraded to a weaker hash algorithm only (for example `sha512` to `sha1`). A second hash added for an algorithm the entry already had (`sha512-A` to `sha512-A sha512-B`) also counts as a change, because npm accepts a tarball that matches either hash. A published npm version cannot change, so the lockfile no longer pins the same content. This is checked whether or not the package's source also changes, including a move between two allowed hosts. Adding integrity, or a hash for an algorithm the entry did not have before, is not reported. Set `fail-on-integrity-change: 'false'` to only warn.
- a package's resolved source changes to a host not in `allowed-sources` (default `registry.npmjs.org`), or
- a dependency added in the pull request resolves from a host not in `allowed-sources`. This applies even with `allow-unchecked-sources: 'true'`. If the base branch has no lockfile, every dependency counts as added.

If you install through a registry mirror, add its host, for example `allowed-sources: registry.npmjs.org,npm.example.com`. Git, `file:` tarball and missing `resolved` sources have no host to list, so they fail these two checks. A `resolved` URL that uses plain `http://` counts as a different source from the same host over `https://` (insecure transport) and cannot be listed either, so moving a package to `http://` or adding one from an `http://` URL fails. New workspace links are code in the repository itself and are not checked. Set `fail-on-source-change: 'false'` to only warn about both.

These checks only run when the pull request is compared with its base branch. They say nothing about whether the content at an allowed host is safe.

The action needs no token. It reads the lockfile from the workspace, on `pull_request` events reads the base branch lockfile with `git show`, writes a Markdown job summary and optional JSON/SARIF files. All inputs and outputs are documented in [`action.yml`](action.yml).

## Development

```bash
npm ci --ignore-scripts
npm run typecheck
npm test
npm run build        # packages/cli/dist and action/dist
```

If you change anything under `packages/core/src` or `action/src`, run `npm run build:action` and commit the updated `action/dist/index.mjs`. CI fails if the committed bundle does not match the source.

## Coverage: packages that are not checked

Only packages resolved from the public npm registry are checked against OSV and npm. Packages from registry mirrors or private registries (Artifactory, Nexus, Verdaccio, GitHub Packages), git, local tarballs, or entries with no `resolved` URL are **not checked**: their names are never sent, so their advisories are unknown.

Every report lists them as `Not checked`, by reason. If any exist, the scan status is `partial` and the CLI and Action exit `2`. To accept this explicitly, pass `--allow-unchecked-sources` (Action input `allow-unchecked-sources: true`); the packages are still listed as not checked. `--allow-partial` only covers upstream API failures. Packages excluded with `--exclude-scope` are an explicit choice and do not count as a gap.

## Lockfile source checks

npm installs the tarball named by an entry's `resolved` URL (verified against `integrity`), not the `version` field. For packages on the public registry, Orvian checks that the tarball path matches the entry's name and version and, when registry metadata is fetched, that the lockfile `integrity` matches the registry's published `dist.integrity`. Disagreements are reported as lockfile source findings, the package is reported under the identity of the tarball, and the CLI and Action exit `1`.

## Limitations

- An absence of known advisories does not prove a dependency is safe.
- Published advisory severity is not the same as exploitability in a given project.
- Deprecations, install scripts and maintainer differences are informational and are not evidence of compromise. Maintainer differences compare the maintainers recorded when each version was published, not who maintains a package today.
- If OSV or the npm registry cannot be reached, the scan is reported as partial and exits `2` unless `--allow-partial` is set. Failed lookups are never reported as clean.

## Documentation

- [SECURITY.md](SECURITY.md): how to report a vulnerability
- [CONTRIBUTING.md](CONTRIBUTING.md)
- [CHANGELOG.md](CHANGELOG.md)
- [AGENTS.md](AGENTS.md): conventions for contributors and coding agents

## License

Apache License 2.0. See [LICENSE](LICENSE).

Advisory data is retrieved at run time from OSV (https://osv.dev), which publishes it under CC-BY-4.0. Package metadata is retrieved from the public npm registry.
