<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/orvian-wordmark-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/orvian-wordmark-light.svg">
  <img alt="Orvian" src=".github/assets/orvian-wordmark-light.svg" height="36">
</picture>

Static dependency analysis for npm `package-lock.json` files. Orvian lists every locked package, shows how it was introduced, matches versions against published [OSV](https://osv.dev) advisories, reports npm registry metadata (deprecations, install scripts) and compares snapshots over time.

Orvian never installs, imports or executes the packages it analyzes.

Website: https://orvianlabs.dev

> Orvian is in early development. Interfaces may change before 1.0.
>
> `@orvianlabs/cli` is the only official package, published with npm provenance from github.com/orvianhq/orvian.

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
- Packages resolved from non-public registries, and packages with no `resolved` URL in the lockfile (for example with npm's `omit-lockfile-registry-resolved`), are never sent to external services. They are reported as not checked.

### Credentials in `resolved` URLs

User names, passwords, query strings and fragments are removed from `resolved` values before anything is stored or printed. This works on the raw text, so a password that contains an unencoded `/`, `?`, `#` or `@` is removed whole, and forms that URL parsers accept, such as `https:/user:pass@host`, are covered.

- **Ambiguous values are redacted whole.** Sometimes Orvian cannot tell where a credential ends. The value then becomes `https://[redacted]`, keeping only the scheme. This happens in two cases:
  - A password ends in `/` right before what looks like a scoped package path, as in `https://u:abc/@registry.example.com/pkg/-/pkg-1.0.0.tgz`.
  - Splitting at a scope-style `/@` leaves a "host" with no dot that is neither `localhost` nor an IP literal, as in `https://abc/@registry.example.com/…`.
- **Nothing computed from the original value is shown or stored.** There is no hash or fingerprint, because a short hash of a weak password can be brute-forced. Values the URL parser rejects are shown only as their host or as `[redacted]`.
- **Changes to a redacted value:**
  - Within one run, the original values are compared in memory only. This covers `orvian compare` against a lockfile, and the Action comparing the base branch with the pull request. A change is reported as a source change from `[redacted]` to `[redacted]`.
  - A snapshot file stores only `[redacted]`, so two redacted values can't be compared when one side comes from a snapshot file. `orvian compare` then prints a warning naming the package and exits `2`, unless `--allow-unchecked-sources` is set.
  - Snapshots written by earlier versions may hold `[redacted:<fingerprint>]`. That fingerprint is dropped when the snapshot is read.
- **scp-style git values keep only the user `git`.** `git@github.com:org/repo.git` is kept as is. Any other user part is removed, such as `ghp_xxxx@` or `user:se/cret@`: everything up to the last `@` before the host goes.
- **Ordinary values are shown in full.** Scoped package paths (`/@scope/name/-/…`), `host:port` registry URLs, `localhost` and IP-literal hosts display normally.

## CLI

Requires Node.js 22 or newer.

```bash
npm install --global @orvianlabs/cli
orvian --help

# or run it once without installing
npx @orvianlabs/cli scan --lockfile package-lock.json
```

`@orvianlabs/cli` is the only official package, published with npm provenance from github.com/orvianhq/orvian. To build from source instead:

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

`orvian compare` runs the same source and integrity checks as the Action ([below](#github-action)), from the same code, with the same defaults and exit codes:

```bash
orvian compare baseline.json --lockfile ./package-lock.json \
  --allowed-sources registry.npmjs.org,npm.example.com --allow-unchecked-sources
```

| CLI flag | Default | Action input |
| --- | --- | --- |
| `--allowed-sources <hosts>` | `registry.npmjs.org` | `allowed-sources` |
| `--fail-on-integrity-change`, `--no-fail-on-integrity-change` | on | `fail-on-integrity-change` |
| `--fail-on-source-change`, `--no-fail-on-source-change` | on | `fail-on-source-change` |
| `--fail-on-unverified-integrity` | off (warn only) | `fail-on-unverified-integrity` |
| `--fail-on-unchecked-advisory`, `--no-fail-on-unchecked-advisory` | on | `fail-on-unchecked-advisory` |
| `--allow-unchecked-sources` | off | `allow-unchecked-sources` |
| `--assume-public-unresolved` | off | `assume-public-unresolved` |

The switches also accept `=true` / `=false`. A check that is turned off still prints what it finds, as a warning.

Exit codes: `0` completed within thresholds, `1` a `--fail-on`/`--fail-on-new` threshold was exceeded, the lockfile does not match what npm would install (see below), or `orvian compare` found an enabled source or integrity problem or a baseline advisory that is no longer checked, `2` invalid usage (including an invalid `--allowed-sources` value or conflicting switches), unreadable or unsupported lockfile, or incomplete upstream data without `--allow-partial`.

See [`packages/cli/README.md`](packages/cli/README.md) for all options.

## Set up a project in one step

Run this in the folder that has your `package-lock.json`:

```bash
npx @orvianlabs/cli init
```

It looks at the project (lockfile, git repository, `.github/`, agent files) and shows one combined diff of everything it would add, then asks once:

- **`.github/workflows/orvian.yml`**: runs the Orvian Action on every pull request, pinned to the full commit SHA of the release (`orvianhq/orvian@<sha> # v0.1.2`), with `fetch-depth: 0`, `persist-credentials: false` and read-only `permissions: contents: read`. It fails a pull request that adds a high or critical advisory (`fail-on-new: high`) and keeps the Action's default source and integrity checks. If another workflow already uses `orvianhq/orvian`, none is added. An `orvian.yml` that was edited by hand is left alone; one that only differs in its pin is moved to the new release.
- **Agent instructions**: the same as `orvian init agents` (below), for the agent files that already exist, or for all three if none do.
- **A Claude Code hook** in `.claude/settings.json`, only with `--hook` (never by default, also not with `--yes`, because it keeps Claude from finishing while the scan fails). It is a `Stop` hook: when Claude is about to finish and `package-lock.json` has uncommitted changes, it runs `npx --yes @orvianlabs/cli@<this version> scan --fail-on high`. If the scan fails, the hook exits `2`, which makes Claude keep working with the scan output. If Claude is already continuing because of a stop hook, the hook lets it stop, so a problem it cannot fix does not loop. Other settings and hooks stay as they were; a settings file Orvian cannot rewrite without changing other lines is left alone, and the hook to add by hand is printed. The hook needs git and a POSIX shell (macOS, Linux, WSL).

`--dry-run` shows the changes and writes nothing. `--yes` writes without asking (required outside a terminal). Running `init` again changes nothing that is already set up. It refuses to write through a symbolic link. `orvian init github` sets up only the workflow, `orvian init agents` only the instructions.

## AI coding agents

`orvian init agents` writes instructions that tell an AI coding agent to run `npx @orvianlabs/cli scan --fail-on high` after any dependency change, to fix a failing scan by updating along the advisory's introduction path to a fixed version that `npm view <package> versions` lists (JSON only through a filter, for details), never to pipe the scan through `head` or `tail` (that hides its exit code), and never to pass the check with `--assume-public-unresolved`, `--allow-unchecked-sources`, a lower threshold or by disabling it.

```bash
npx @orvianlabs/cli init agents
```

| Agent | File |
| --- | --- |
| Claude Code | `CLAUDE.md` |
| Codex | `AGENTS.md` |
| Antigravity | `.agents/rules/orvian.md` (with `trigger: always_on` frontmatter) |

Orvian only changes the text between its `<!-- orvian:agent-instructions:start -->` and `<!-- orvian:agent-instructions:end -->` markers and leaves the rest of each file as it was. It shows what it will change and asks first; `--yes` skips the question (needed outside a terminal), `--agent claude,codex` picks files. Running it again changes nothing unless the instructions changed. It refuses to write through a symbolic link, into a file with damaged markers, or into an existing `.agents/rules/orvian.md` it did not write. Antigravity also reads `AGENTS.md`, so `--agent antigravity` alone is enough if you only use Antigravity.

An MCP server is planned, not available.

## GitHub Action

Pin the action to the full commit SHA of a release (for v0.1.2, the commit the `v0.1.2` tag points to, shown on the [release page](https://github.com/orvianhq/orvian/releases)). A SHA cannot be moved later, unlike a tag:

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
      - uses: orvianhq/orvian@<full-commit-sha> # v0.1.2
        with:
          lockfile: package-lock.json
          compare-base: 'true'
          fail-on-new: high
```

**`fetch-depth: 0` is required for pull request comparisons.** With the default shallow checkout the base branch is not available. If the base lockfile cannot be read, the action fails closed with exit code `2` instead of passing whenever a check needs it: `fail-on-new`, or the source and integrity checks below, which are on by default. With `fail-on-new: none`, `fail-on-integrity-change`, `fail-on-source-change` and `fail-on-unchecked-advisory` set to `'false'`, and `fail-on-unverified-integrity` left at `'false'`, it only warns. `compare-base: 'false'` skips the comparison and these checks. If the base branch exists but has no lockfile yet, every dependency counts as new.

**Source and integrity changes fail pull requests by default.** When the base branch is compared, the action exits `1` if:

- a package keeps its version but its `integrity` changes, is removed, or is downgraded to a weaker hash algorithm only (for example `sha512` to `sha1`). A second hash added for an algorithm the entry already had (`sha512-A` to `sha512-A sha512-B`) also counts as a change, because npm accepts a tarball that matches either hash. A published npm version cannot change, so the lockfile no longer pins the same content. This is checked whether or not the package's source also changes, including a move between two allowed hosts. Adding integrity where there was none is not reported. A hash added for a stronger algorithm is covered below. Set `fail-on-integrity-change: 'false'` to only warn.
- a package's resolved source changes to a host not in `allowed-sources` (default `registry.npmjs.org`), or
- a dependency added in the pull request resolves from a host not in `allowed-sources`. This applies even with `allow-unchecked-sources: 'true'`. If the base branch has no lockfile, every dependency counts as added.

If you install through a registry mirror, add its host, for example `allowed-sources: registry.npmjs.org,npm.example.com`. Git, `file:` tarball and missing `resolved` sources have no host to list, so they fail these two checks. A `resolved` URL that uses plain `http://` counts as a different source from the same host over `https://` (insecure transport) and cannot be listed either, so moving a package to `http://` or adding one from an `http://` URL fails. New workspace links are code in the repository itself and are not checked. Set `fail-on-source-change: 'false'` to only warn about both.

**A stronger hash algorithm that cannot be verified only warns, by default.** npm verifies a tarball against the strongest algorithm in `integrity` only. So when a package keeps its version and its integrity gains a stronger algorithm (`sha1-X` to `sha512-Y`, or to `sha1-X sha512-Y`), the new hash alone decides which content is accepted. Two lockfiles cannot show whether that is a genuine upgrade.
- For packages resolved from `registry.npmjs.org` in a non-local scan, the new hash is compared with the registry's published `dist.integrity`, and a mismatch is a lockfile source finding (exit `1`).
- Otherwise the action prints an `Unverified integrity hash` warning, and the job summary lists each package with the reason. This applies with `local-only`, to packages on a registry mirror or other non-public host in every mode, and when the registry publishes no hash of that algorithm. Set `fail-on-unverified-integrity: 'true'` to fail on it.

**An advisory that can no longer be checked fails, by default.** If an advisory matched a package on the base branch and the pull request moves that package somewhere Orvian does not check (a registry mirror, git, a `file:` path, an entry with no `resolved` URL, an excluded scope), or the OSV lookup is incomplete or skipped, the advisory is reported as `advisory_unchecked` ("no longer checked"), never as resolved. The action exits `1`, also with `allow-unchecked-sources: 'true'` and with the mirror in `allowed-sources`: accepting unchecked packages must not hide an advisory that is already known. Set `fail-on-unchecked-advisory: 'false'` to only warn.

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

**`--assume-public-unresolved`** (Action input `assume-public-unresolved: true`) checks entries that record no source at all (no resolved URL, aliases without one, and packages bundled by the project) as if they came from `registry.npmjs.org`. Their names and versions are then sent to OSV and npm, and every report labels them `assumed public`. Use it only if you know all such packages are public. It never applies to packages bundled inside a private, git or file package.

Every report (table, JSON, Markdown, SARIF and the Action job summary) has a `Coverage:` line: how many third-party packages were checked, how many of those are bundled or assumed public, and how many were not checked, by reason. JSON also gives each dependency a `check` field (`{ "checked": true, "basis": "registry" | "bundled" | "assumed-public" }` or `{ "checked": false, "reason": … }`).

Every report lists packages that are not checked as `Not checked`, by reason. If any exist, the scan status is `partial` and the CLI and Action exit `2`. To accept this explicitly, pass `--allow-unchecked-sources` (Action input `allow-unchecked-sources: true`); the packages are still listed as not checked. `--allow-partial` only covers upstream API failures. Packages excluded with `--exclude-scope` are an explicit choice and do not count as a gap.

## Lockfile source checks

npm installs the tarball named by an entry's `resolved` URL (verified against `integrity`), not the `version` field. For packages on the public registry, Orvian checks two things:

- the tarball path matches the entry's name and version
- when registry metadata is fetched, the lockfile `integrity` matches the registry's published `dist.integrity`

These checks run for every entry in the lockfile, including nested copies of a version that also appears elsewhere. An `integrity` that lists a hash in an algorithm other than `sha1`, `sha256`, `sha384` or `sha512` is also a finding. Disagreements are reported as lockfile source findings, the package is reported under the identity of the tarball, and the CLI and Action exit `1`.

## Limitations

- An absence of known advisories does not prove a dependency is safe.
- Published advisory severity is not the same as exploitability in a given project.
- Deprecations, install scripts and maintainer differences are informational and are not evidence of compromise. Maintainer differences compare the maintainers recorded when each version was published, not who maintains a package today.
- If OSV or the npm registry cannot be reached, the scan is reported as partial and exits `2` unless `--allow-partial` is set. Failed lookups are never reported as clean.
- **An integrity upgrade to a stronger hash algorithm is not reported as an integrity change and does not fail by default,** even when the stronger hash names different content. This covers a package that keeps its version while its `integrity` goes from, for example, `sha1-X` to `sha512-Y` with no hash in common, or to `sha1-X sha512-Y`.
  - It is checked only for packages resolved from `registry.npmjs.org` in a non-local scan, against the registry's published `dist.integrity`, and only when the registry publishes a hash of that algorithm.
  - It is not checked with `--local-only` / `local-only`, and not checked **in any mode** for packages on registry mirrors or other non-public hosts. In those cases Orvian prints an `Unverified integrity hash` warning naming the package. It fails only with `--fail-on-unverified-integrity` / `fail-on-unverified-integrity: 'true'`.
- Credential stripping fails closed, at the cost of some false source changes. See [Credentials in `resolved` URLs](#credentials-in-resolved-urls).
  - **`@` inside a path segment:** an `@` inside a URL path segment, other than a scoped package segment, is taken as the end of a user name and password. For example, `https://npm.example.com/files/a@b/foo-1.0.0.tgz` is read as host `b`. It is then reported as a source change to a host not in `allowed-sources`, which fails by default.
  - **Dotless hosts with scoped packages:** a scoped package on a registry host without a dot is redacted whole, for example `https://verdaccio:4873/@corp/sdk/-/sdk-1.0.0.tgz`. Unscoped packages on such hosts are not affected. Against a snapshot file, such packages can't be compared and `orvian compare` exits `2` unless `--allow-unchecked-sources` is set.
- Snapshots written before lockfile entries were recorded per path keep one `resolved` and `integrity` per name and version. Comparing against such a baseline treats every copy of a version as the first one. Write a new baseline snapshot to compare copies at nested paths.
- Integrity hashes in algorithms other than `sha1`, `sha256`, `sha384` and `sha512` (for example `sha3-512`) cannot be compared or verified. Any such hash is a lockfile source finding (exit `1`), even next to a known hash.

## Documentation

- [SECURITY.md](SECURITY.md): how to report a vulnerability
- [CONTRIBUTING.md](CONTRIBUTING.md)
- [CHANGELOG.md](CHANGELOG.md)
- [AGENTS.md](AGENTS.md): conventions for contributors and coding agents

## License

Apache License 2.0. See [LICENSE](LICENSE).

Advisory data is retrieved at run time from OSV (https://osv.dev), which publishes it under CC-BY-4.0. Package metadata is retrieved from the public npm registry.
