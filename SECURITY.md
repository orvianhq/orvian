# Security Policy

This policy covers the Orvian analysis core (`packages/core`), the CLI (`packages/cli`) and the GitHub Action (`action/`, `action.yml`). Reports about the website at https://orvianlabs.dev are also welcome through the same channels.

## Supported versions

Orvian is in early development (`0.x`). Security fixes are made on the `main` branch and shipped in the latest release.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Report it privately by either:

- GitHub private vulnerability reporting: **Security** tab → **Report a vulnerability** in https://github.com/orvianhq/orvian, or
- Email: hello@orvianlabs.dev

Please include:

- The affected component (core, CLI, Action or website)
- The commit SHA you tested
- Steps to reproduce, ideally with a minimal sanitized lockfile
- The impact you expect (for example: origin allowlist bypass, path traversal, command injection, output injection, denial of service)

## What to expect

Orvian is maintained by a small team. We aim to acknowledge reports within 72 hours, keep you informed while we work on a fix, add a regression test, and credit you in the changelog if you wish once a fix is available.

## Security design

- Lockfiles (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`) and upstream API responses are treated as untrusted input.
- Analyzed packages are never installed, imported or executed.
- YAML and lockfile parsing in `packages/core` uses a pure-TypeScript, browser-safe parser with null-prototype objects and entry/depth limits (zero Node-only imports, zero shell execution).
- Outbound requests are limited to an HTTPS origin allowlist in `packages/core/src/http.ts`.
- Package names, versions and GitHub identifiers are validated before URLs are built (`packages/core/src/security.ts`).
- Packages from non-public registries are excluded from external lookups, and URL credentials are stripped.
- The Action runs `git` through `execFileSync` with argument arrays (no shell) and validates paths and refs before use.

## Network access

By default the CLI and Action send package names and versions to:

- `https://api.osv.dev` (advisory lookups)
- `https://registry.npmjs.org` (package metadata)

`api.github.com` and `raw.githubusercontent.com` are also on the allowlist (`packages/core/src/http.ts`) for the web app's public repository import. No other origins are contacted. There is no Orvian server, account or API key.

- `--local-only` (CLI) / `local-only: 'true'` (Action) performs no network requests.
- `--exclude-scope @internal,@company` (CLI) / `exclude-scopes: '@internal,@company'` (Action) keeps matching package names out of external lookups.
- Packages resolved from non-public registries, and packages with no `resolved` URL in the lockfile (for example with npm's `omit-lockfile-registry-resolved`), are never sent to external services. They are reported as not checked (see [docs/checks-and-options.md](docs/checks-and-options.md#coverage-packages-that-are-not-checked)).

## Credentials in `resolved` URLs

User names, passwords, query strings and fragments are removed from `resolved` values—as well as any URL or scp-style git remote embedded in pnpm or Yarn lockfile keys/specifiers—before anything is stored or printed. This works on the raw text, so a password that contains an unencoded `/`, `?`, `#` or `@` is removed whole, and forms that URL parsers accept, such as `https:/user:pass@host`, are covered.

- **Ambiguous values are redacted whole.** Sometimes Orvian cannot tell where a credential ends. The value then becomes `https://[redacted]`, keeping only the scheme. This happens in two cases:
  - A password ends in `/` right before what looks like a scoped package path, as in `https://u:abc/@registry.example.com/pkg/-/pkg-1.0.0.tgz`.
  - Splitting at a scope-style `/@` leaves a "host" with no dot that is neither `localhost` nor an IP literal, as in `https://abc/@registry.example.com/…`.
- **Nothing computed from the original value is shown or stored, except one presence flag.** There is no hash or fingerprint, because a short hash of a weak password can be brute-forced. Values the URL parser rejects are shown only as their host or as `[redacted]`. The one exception: a snapshot records `resolvedHasQuery: true` when an `http(s)` `resolved` URL had a query string or fragment. It says only that one existed, nothing about its content or length, so an added query can be noticed against a snapshot baseline.
- **Changes to a query string or fragment:** within one run they are compared in memory only and reported as a same-host URL change without showing the URL. Against a snapshot file only an added or removed query can be seen.
- **Changes to a redacted value:**
  - Within one run, the original values are compared in memory only. This covers `orvian compare` against a lockfile, and the Action comparing the base branch with the pull request. A change is reported as a source change from `[redacted]` to `[redacted]`.
  - A snapshot file stores only `[redacted]`, so two redacted values can't be compared when one side comes from a snapshot file. `orvian compare` then prints a warning naming the package and exits `2`, unless `--allow-unchecked-sources` is set.
  - Snapshots written by earlier versions may hold `[redacted:<fingerprint>]`. That fingerprint is dropped when the snapshot is read.
- **scp-style git values keep only the user `git`.** `git@github.com:org/repo.git` is kept as is. Any other user part is removed, such as `ghp_xxxx@` or `user:se/cret@`: everything up to the last `@` before the host goes.
- **Ordinary values are shown in full.** Scoped package paths (`/@scope/name/-/…`, including a scope written with percent-encoded unreserved characters such as `/@%6Aridgewell/`; other escapes in a scope are treated as a possible credential boundary), `host:port` registry URLs, `localhost` and IP-literal hosts display normally.

### Redaction edge cases

Credential stripping fails closed, at the cost of some false source changes:

- **`@` inside a path segment:** an `@` inside a URL path segment, other than a scoped package segment, is taken as the end of a user name and password. For example, `https://npm.example.com/files/a@b/foo-1.0.0.tgz` is read as host `b`. It is then reported as a source change to a host not in `allowed-sources`, which fails by default.
- **Dotless hosts with scoped packages:** a scoped package on a registry host without a dot is redacted whole, for example `https://verdaccio:4873/@corp/sdk/-/sdk-1.0.0.tgz`. Unscoped packages on such hosts are not affected. Against a snapshot file, such packages can't be compared and `orvian compare` exits `2` unless `--allow-unchecked-sources` is set.

## Offline policy review

The opt-in policy-review Action mode and CLI review command read committed Git objects in standalone checkouts. Original URL values with an @ may be compared in memory to prevent an ambiguous credential boundary from granting registry approval. They are never serialized by policy review. Local reports contain package names, versions, file paths, sanitized host evidence and commit IDs. Keep these reports within the customer access boundary. Only the explicit CLI review --osv option sends eligible identifiers and versions to OSV. See [private setup](docs/pilot.md) for branch protections and cross-repository token isolation.
