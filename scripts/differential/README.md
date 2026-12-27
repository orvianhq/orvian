# Offline differential

Use Node 22.12+ or 24, Linux x86-64, zip, and a trusted copy of [Google OSV-Scanner 2.5.1](https://api.github.com/repos/google/osv-scanner/releases/tags/v2.5.1). The runner checks the Linux amd64 binary digest before execution. From the repository root after installing the development toolchain, set SCANNER to that binary.

```bash
set -eu
work=$(mktemp -d)
node scripts/differential/fetch.mjs "$work/locks"
node_modules/.bin/esbuild scripts/differential/run.mjs --bundle --platform=node --format=esm --outfile="$work/run.mjs"
# Disconnect here. Only the preceding fetch needs the network.
node "$work/run.mjs" "$SCANNER" "$work/locks" > "$work/actual.json"
diff -u scripts/differential/expected.json "$work/actual.json"
```

Keep the input directory separate from projects. The fetcher reads only package-lock.json at the public commits in corpus.json. No dependency installation, manifest execution or project configuration is needed. Retain the directory for offline repeats. Treat any failed step as incomplete. Review changes to the ledger manually.

The 50 distinct files are historical revisions from 11 public projects, starting with the six existing fixture pins and sampling lockfile-changing commits. Index is zero-based in corpus.json. This sample includes repeated projects and cannot estimate ecosystem accuracy.

The fixed **subset** in snapshot.json projects nine real records from https://api.osv.dev/v1/vulns/{id} (December 26, 2026) to ID, modified time and npm affected package/ranges. It covers selected build and transitive dependencies with single-interval SEMVER ranges. Both tools consume the same data. The runner builds an isolated offline all.zip and supplies an independent test-only querybatch/detail adapter to Orvian's production OSV client. Orvian normally delegates matching to the OSV API. This checks extraction, eligibility and handling of matches, without verifying live server behavior, aliases, severity or completeness of the full advisory database.

## Ledger interpretation

Compare sets of npm name and version within each file, ignoring multiplicity, then exact advisory IDs per package version. A trailing @ means an empty version. The runner also checks every non-root path is represented and each merged Orvian dev flag equals the conjunction of the raw dev flags across its paths.

- All 29,533 paths reconciled. Orvian reported 27,232 nonlocal identities across files, 22,354 eligible for lookup. OSV-Scanner reported 27,449. All 217 scanner-only rows correspond to local workspace folders or links in npm/cli, TypeScript and mocha-related fixtures (see exact repositories in corpus.json). Orvian separates local entries. Neither tool's total alone describes coverage.
- 46 advisory tuples matched on both sides. Six npm/cli revisions (0, 6, 16, 27, 38, 49) have bundled minimatch 3.1.2 without proven public origin. Revision 39 of the corpus (microsoft/vscode-test) omits resolved URLs for minimatch 3.1.2 and 9.0.4. OSV-Scanner matched GHSA-3ppc-4f35-3m26 in those eight cases. Orvian withheld the identities from lookup. Review the bundled or unresolved copies locally before making any public-source assumption.
- No Orvian-only tuples or eligible scanner-only tuples occurred in this subset. expected.json lists every differing identity and shared advisory tuple by fixture.
