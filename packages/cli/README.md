# @orvianlabs/cli

For policy review of committed Git files, use `orvian review markdown .` after committing a version 1 policy. This command defaults to offline analysis. See [setup, schema and weekly reports](https://github.com/orvianhq/orvian/blob/main/docs/pilot.md). Standard scan and init use different options.

Static dependency inventory, OSV advisory matching, npm registry metadata inspection and snapshot comparison for `package-lock.json` (v2 and v3), `pnpm-lock.yaml` (v6 and v9), and `yarn.lock` (Classic v1 and Berry YAML).

`@orvianlabs/cli` is the only official package, published with npm provenance from github.com/orvianhq/orvian.

```bash
npm install --global @orvianlabs/cli
# or, without installing
npx @orvianlabs/cli scan
```

Documentation: https://orvianlabs.dev/cli

## Requirements

- Node.js 22 or newer

## Commands

```bash
# Discover and scan all lockfiles in the repo (root + workspace subdirectories;
# skips node_modules, .git, dist, vendor, and symlinks)
orvian scan

# Filter to a single lockfile and fail on high or critical advisories in production deps
orvian scan --lockfile ./package-lock.json --fail-on high --prod-only

# Output JSON, Markdown or SARIF 2.1.0 (grouped by lockfile path in multi-lockfile repos)
orvian scan --format json --output report.json
orvian scan --format markdown --output summary.md
orvian scan --format sarif --output results.sarif.json

# Local-only inventory with no network requests
orvian scan --local-only

# Keep matching scopes out of external OSV/npm queries
orvian scan --exclude-scope @internal,@company

# Capture a baseline snapshot (single or multi-lockfile) and compare later (`diff` is an alias)
orvian snapshot --output baseline.json
orvian diff baseline.json --fail-on-new high

# Compare through a registry mirror
orvian compare baseline.json --allowed-sources registry.npmjs.org,npm.example.com --allow-unchecked-sources
```

## Source and integrity checks (`orvian compare`)

`orvian compare` applies the same checks as the Orvian GitHub Action, from the same code. Two are on by default; each exits `1` when it finds something:

- `--fail-on-integrity-change` (default on): a package keeps its version but its `integrity` changes, gains another hash for an algorithm it already had, is removed, or is downgraded to a weaker algorithm only. `--no-fail-on-integrity-change` only warns.
- `--fail-on-source-change` (default on): a changed or newly added dependency resolves from a host not in `--allowed-sources` (default `registry.npmjs.org`), from plain `http://`, or from a source with no host (git, `file:`, no `resolved`); or a locked version keeps its host but its `resolved` URL changes (another path, a differently escaped name, an added or changed query string; provably equivalent spellings are ignored). `--no-fail-on-source-change` only warns.
- Always a warning, never a failure: a locked version newly marked `hasInstallScript: true`. A published version cannot gain install scripts, but regenerating a lockfile on another platform restores this flag on optional packages, so it is reported for review only.

One check only warns unless you turn it on:

- `--fail-on-unverified-integrity` (default off, warn only): a package keeps its version but its `integrity` gains a stronger algorithm (for example `sha1` to `sha512`) that could not be checked against the npm registry. This applies with `--local-only`, for packages not resolved from `registry.npmjs.org`, or when the registry publishes no hash of that algorithm. npm verifies the strongest algorithm only, so the new hash alone decides which content is accepted.

Sources and integrity are compared for each lockfile entry (each `packages` path), so a nested copy of an unchanged version that resolves from another host or has another integrity is reported.

If a package's resolved values are shown as `[redacted]` in both the baseline snapshot and the lockfile, they cannot be compared: the snapshot keeps nothing of the original value. `orvian compare` then prints a warning naming the package and exits `2`, unless `--allow-unchecked-sources` is set.

`--allowed-sources` takes host names, optionally with a port, without a scheme or path. An invalid value, `--x` together with `--no-x`, or a switch value other than `true`/`false` exits `2`.

Run `orvian --help` for the full option list.

## Set up a project in one step

Run this in the folder that has your `package-lock.json`:

```bash
npx @orvianlabs/cli init
```

It looks at the project (lockfile, git repository, `.github/`, agent files) and shows one combined diff of everything it would add, then asks once:

- **`.github/workflows/orvian.yml`**: runs the Orvian Action on pull requests touching a supported lockfile, pinned to the full commit SHA of the release (`orvianhq/orvian@<sha> # v0.2.3`), with `fetch-depth: 0`, `persist-credentials: false` and read-only `permissions: contents: read`. It fails a pull request that adds a high or critical advisory (`fail-on-new: high`) and keeps the Action's default source and integrity checks. If another workflow already uses `orvianhq/orvian`, none is added. An `orvian.yml` that was edited by hand is left alone; one that only differs in its pin is moved to the new release.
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

## Packages that are not checked

Only packages whose lockfile entry proves they come from the public npm registry are looked up: those resolved from `registry.npmjs.org`, and copies bundled inside such a package (checked against OSV by name and version). Packages from registry mirrors, private registries, git, local tarballs, without a `resolved` URL, npm aliases without one, and packages bundled by the project itself are not sent anywhere and are listed as `Not checked`, by reason. Every output format includes a `Coverage:` line with these counts. If any exist the scan is `partial` and exits `2`, unless you pass `--allow-unchecked-sources` (they remain listed as not checked).

`--assume-public-unresolved` checks entries that record no source as `registry.npmjs.org` packages. Their names and versions are sent to OSV and npm, and results are labelled `assumed public`. Use it only if every such package is public.

In `orvian compare`, an advisory of the baseline that the current scan could not look up (the package moved to a mirror, git or another unchecked source, was excluded, or the OSV lookup was incomplete) is reported as `advisory_unchecked`, never as resolved, and exits `1`. `--allow-unchecked-sources` does not waive this; `--no-fail-on-unchecked-advisory` turns it into a warning.

## Network access

Without `--local-only`, package names and versions are sent to `api.osv.dev` and `registry.npmjs.org`. No other origins are contacted and no account or API key is needed.

## Exit codes

- `0`: completed without exceeding configured thresholds
- `1`: `--fail-on` or `--fail-on-new` threshold exceeded, lockfile source findings (an entry's version, name or integrity disagrees with its resolved tarball), or `orvian compare` found an integrity change at the same version or a changed or new dependency from a source not in `--allowed-sources` (unless `--no-fail-on-integrity-change` / `--no-fail-on-source-change`), or an unverified stronger integrity hash with `--fail-on-unverified-integrity`, or a baseline advisory that is no longer checked (unless `--no-fail-on-unchecked-advisory`)
- `2`: invalid usage (including an invalid `--allowed-sources` value or conflicting switches), missing or unsupported lockfile, incomplete upstream data without `--allow-partial`, or redacted sources that cannot be compared with the baseline snapshot without `--allow-unchecked-sources`

## Safety

- Never installs, imports or executes analyzed packages.
- Excludes packages from non-public registries from external lookups and strips URL credentials. Values whose credentials cannot be separated safely are shown and stored only as `[redacted]`, with nothing computed from them. scp-style git values keep only the user `git`. See [SECURITY.md](https://github.com/orvianhq/orvian/blob/main/SECURITY.md#credentials-in-resolved-urls).

## License

Apache-2.0
