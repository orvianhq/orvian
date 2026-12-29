# Verify before requiring the job

## Prepare a protected trial base

Use a private test branch with owner review. Disable automation that installs PR dependencies or merges sample changes. Keep the job optional in rulesets, branch protection and automerge. Use an ordinary GitHub-hosted Ubuntu runner.

1. Obtain a reviewed policy-capable CLI and matching Action bundle from the provider. Verify their digests independently. Use the CLI outside the repo. Check `node "$ORVIAN" --help` lists `review` after setting the absolute path below.
2. Put the chosen root `.orvian.json`, approved Action bundle as `.github/orvian.mjs` and Apache license as `.github/orvian-LICENSE` on the protected base first. Preserve LF. Compare `sha256sum .github/orvian.mjs` with the independently approved digest and the literal in [sample-pr.yml](sample-pr.yml). Stop on any mismatch. For a different reviewed build update the literal under owner review, never from PR bytes.
3. Copy [the complete workflow](sample-pr.yml) into `.github/workflows/orvian-policy.yml` on the base through normal review. It uses the [vendored preview approach](../pilot.md#running-before-a-public-release). Keep checkout and setup-node pins, full history, no saved credentials, contents read, no caches and no path filters. It runs the verified **base** bundle on every PR. Protect the workflow itself against edits. GitHub still receives logs and summaries.

## Rehearse locally and in CI

Open separate disposable PRs against that base. For each, use a standalone clone with the sample recorded at HEAD and the full event base commit available. Run from the clone root in a shell without automatic exit on error.

```sh
export ORVIAN=/absolute/path/to/trusted/orvian.mjs
BASE_SHA=replace_with_40_character_PR_base_SHA
node "$ORVIAN" review markdown --base "$BASE_SHA" .
printf 'Review exit %s\n' "$?"
```

Compare with **Orvian offline trial / orvian-policy** in GitHub Checks. CI normally checks the merge result. Rebase onto the same base if results differ. Expect one complete repo, the expected files, PR comparison and skipped OSV. Inspect the rule and disposition, even on exit 0. Counts include existing findings. These outcomes assume a baseline without other violations.

| Sample | Rollout | Monorepo | Strict |
| --- | --- | --- | --- |
| A. Documentation-only change on a compliant baseline | 0 | 0 | 0 |
| B. In one disposable npm or Classic entry replace just the HTTPS registry hostname with mirror.example.invalid | source advisory, 0 | source violation, 1 | source violation, 1 |
| B alternative for pnpm or Berry. Remove the sole integrity field or checksum from one registry entry, retaining valid syntax and version | integrity advisory, 0 | integrity violation, 1 | integrity violation, 1 |
| C. Optional npm test with a valid strong pin. Set hasInstallScript to true | script advisory, 0 | script advisory, 0 | script violation, 1 |

For inline pnpm resolution keep an empty mapping if needed. Removing a pin at the same version can also trigger changed. An empty pnpm resolution can add source. Record all signals. Never install, run or merge modified samples. Restore the original lockfile and rerun. Close test PRs. If the baseline already fails, record the additional rule separately and clear the baseline before enforcement.

## Decide

- Record sample ID, policy, expected/actual rule and exit, files expected/seen and reviewer. Exit 2, missing jobs, invalid input or incomplete coverage require investigation. A failed checkout is not evidence that a rule blocked.
- Land the target policy on the trial base separately, then repeat A and B. A proposed exception has no effect in its own PR. Verify each approved exception appears as excepted on the next run.
- Repeat on the intended protected branch. Require only the observed job after a complete pass, a confirmed violation, successful restoration and owner approval. Otherwise leave optional. To roll back, remove the required status first, then restore the last approved setup and retest.
