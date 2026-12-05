# @orvianlabs/cli

Static dependency inventory, OSV advisory matching, npm registry metadata inspection and snapshot comparison for npm `package-lock.json` (versions 2 and 3).

> Not yet published to npm. Build from source: see the [repository README](https://github.com/orvianhq/orvian#cli).

Documentation: https://orvianlabs.dev/cli

## Requirements

- Node.js 22 or newer

## Commands

```bash
# Scan ./package-lock.json and print a terminal table
orvian scan

# Fail on high or critical advisories in what npm ci --omit=dev installs
orvian scan --lockfile ./package-lock.json --fail-on high --prod-only

# Output JSON, Markdown or SARIF 2.1.0
orvian scan --format json --output report.json
orvian scan --format markdown --output summary.md
orvian scan --format sarif --output results.sarif.json

# Local-only inventory with no network requests
orvian scan --local-only

# Keep matching scopes out of external OSV/npm queries
orvian scan --exclude-scope @internal,@company

# Capture a baseline snapshot and compare later
orvian snapshot --output baseline.json
orvian compare baseline.json --lockfile ./package-lock.json --fail-on-new high
```

Run `orvian --help` for the full option list.

## Packages that are not checked

Packages from registry mirrors, private registries, git, local tarballs or without a `resolved` URL are not sent anywhere and are listed as `Not checked`. If any exist the scan is `partial` and exits `2`, unless you pass `--allow-unchecked-sources` (they remain listed as not checked).

## Network access

Without `--local-only`, package names and versions are sent to `api.osv.dev` and `registry.npmjs.org`. No other origins are contacted and no account or API key is needed.

## Exit codes

- `0`: completed without exceeding configured thresholds
- `1`: `--fail-on` or `--fail-on-new` threshold exceeded, lockfile source findings (an entry's version, name or integrity disagrees with its resolved tarball), or `orvian compare` found an integrity change at the same version or a changed or new dependency from a source not in `--allowed-sources` (unless `--no-fail-on-integrity-change` / `--no-fail-on-source-change`)
- `2`: invalid usage, missing or unsupported lockfile, or incomplete upstream data without `--allow-partial`

## Safety

- Never installs, imports or executes analyzed packages.
- Excludes packages from non-public registries from external lookups and strips URL credentials.

## License

Apache-2.0
