# AGENTS.md

Conventions for anyone changing this repository, including coding agents.

## Layout

- `packages/core/src`: analysis core. Imported as `@orvianlabs/core/<module>` by the CLI, the Action and the orvianlabs.dev web app (which pins this repository as a git submodule).
- `packages/cli/src/orvian.ts`: CLI entry. Built to `packages/cli/dist/orvian.mjs`.
- `action/src/main.ts`: Action entry (runs `runGitHubAction` from `action/src/index.ts`). Built to `action/dist/index.mjs`, which is committed.

## Commands

```bash
npm ci --ignore-scripts
npm run typecheck
npm test
npm run build
```

Rebuild and commit `action/dist/index.mjs` after changing `packages/core/src` or `action/src`.

## Security invariants

- Treat lockfiles, remote lockfiles and upstream API responses as untrusted data.
- Never install, execute or evaluate analyzed packages.
- Outbound requests only to the HTTPS allowlist enforced by `assertAllowedUpstreamUrl` in `packages/core/src/http.ts` (`api.osv.dev`, `registry.npmjs.org`, `api.github.com`, `raw.githubusercontent.com`).
- Validate package names, versions and GitHub `owner/repo` values before building URLs (`packages/core/src/security.ts`).
- Exclude non-public registry packages from external lookups. Strip URL credentials before storing or printing.
- Never store or print anything computed from an unstripped value (no hashes or fingerprints of secrets). Compare unstripped values in memory only. The single exception is `resolvedHasQuery: true` on a snapshot entry: whether an http(s) `resolved` URL had a query or fragment, never its content or length (see SECURITY.md). Do not add others without updating SECURITY.md.
- Keep local-only mode and scope exclusions working in every entry point.
- Never treat a failed or unavailable lookup as a clean result.
- In the Action, call external programs with `execFileSync` and argument arrays only. Never pass input through a shell.
- Pin third-party GitHub Actions to verified full commit SHAs and use `permissions: contents: read` and `persist-credentials: false`.

## Writing rules

- Keep copy direct and technically accurate. No marketing buzzwords.
- Do not claim that an absence of findings means software is safe.
- Distinguish OSV advisories from informational npm metadata (deprecations, install scripts, maintainer changes), and advisory severity from exploitability.
- Do not invent numeric risk scores, customers, statistics or vulnerabilities.
- Label anything not implemented as "Planned".

## Architecture

- Keep `packages/core` free of Node-only and framework imports so it runs in browsers and Node.
- Use bounded concurrency, timeouts, limited retries and `AbortSignal` for network calls.
- Keep dependencies minimal. The CLI and Action bundles have no runtime dependencies.
