#!/usr/bin/env bash
# Standalone local Git histories, no remotes, no customer code.
set -euo pipefail
umask 077
root="$(cd "$(dirname "$0")/.." && pwd)"
action="$root/action/dist/index.mjs"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_ALLOW_PROTOCOL=''
export GIT_AUTHOR_NAME=Fixture GIT_AUTHOR_EMAIL=fixture@example.invalid
export GIT_COMMITTER_NAME="$GIT_AUTHOR_NAME" GIT_COMMITTER_EMAIL="$GIT_AUTHOR_EMAIL"
export RUNNER_TEMP="$tmp" INPUT_LOCAL_ONLY=true
cd "$tmp"
for alias in api web; do
  git init -qb main "$alias"
  (
    cd "$alias"
    node -e 'console.log(JSON.stringify({lockfileVersion:3,packages:{"":{dependencies:{widget:"1.0.0"}},"node_modules/widget":{version:"1.0.0",integrity:"sha512-"+"A".repeat(86)+"==",resolved:"https://registry.npmjs.org/widget/-/widget-1.0.0.tgz"}}},null,2))' >package-lock.json
    git add package-lock.json
    git commit -qm initial
    mkdir -p .github/workflows
    cp "$root/docs/pilot/recommended.json" .orvian.json
    cp "$action" .github/orvian.mjs
    cp "$root/LICENSE" .github/orvian-LICENSE
    git add .
    git commit -qm policy
    cp "$root/docs/pilot/pr-vendored.yml" .github/workflows/orvian.yml
    git add .
    git commit -qm workflow
  )
done
run_review() {
  local label="$1" expected="$2" targets="$3" code=0
  export GITHUB_OUTPUT="$tmp/$label.out" GITHUB_STEP_SUMMARY="$tmp/$label.md"
  export INPUT_POLICY_REVIEW="$targets"
  node "$action" >"$tmp/$label.log" || code=$?
  test "$code" = "$expected"
  local json
  json="$(sed -n 's/^json-report=//p' "$GITHUB_OUTPUT")"
  test "$(stat -c %a "$json")" = 600
  cp "$json" "$tmp/$label.json"
  cmp "$GITHUB_STEP_SUMMARY" "$(sed -n 's/^markdown-report=//p' "$GITHUB_OUTPUT")"
  node -e 'const r=require(process.argv[1]); if(r.code!==Number(process.argv[2]))process.exit(1)' "$tmp/$label.json" "$expected"
  echo "$label exit $code"
}
base="$(git -C api rev-parse HEAD)"
(
  cd api
  export GITHUB_EVENT_NAME=pull_request INPUT_POLICY_BASE="$base"
  git switch -qc trial
  sed -i 's/1\.0\.0/1.0.1/g;s/AAAA/BBBB/g' package-lock.json
  git commit -qam update
  run_review routine 0 .
  sed -i 's@registry.npmjs.org@user:NEVER_LOG\@mirror.invalid@;s/tgz"/tgz?token=REDACT_ME"/' package-lock.json
  sed -i 's/"high"/"none"/' .orvian.json
  git commit -qam substitution
  run_review violation 1 .
  grep -q '::error file=package-lock.json::.*orvian/source' "$tmp/violation.log"
  git show main:.orvian.json >.orvian.json
  git commit -qam enforce
)
bad="$(git -C api rev-parse HEAD)"
export GITHUB_EVENT_NAME=schedule
run_review introduced 1 "api@$base,web"
run_review repeated 1 "api@$base,web"
cmp introduced.json repeated.json
git -C api switch -q main
git -C api show trial:package-lock.json | sed 's/user:NEVER_LOG@mirror.invalid/registry.npmjs.org/;s/?token=REDACT_ME//' >api/package-lock.json
git -C api commit -qam repair
run_review repaired 0 "api@$bad,web"
run_review unavailable 2 "api@0000000000000000000000000000000000000000,web"
grep -q "scan-status=partial" unavailable.out
grep -q "Requested history unavailable" unavailable.md
ORVIAN_FAILED_CHECKOUTS=web run_review denied 2 api,web
node - <<'JS'
const assert=require('node:assert/strict');
const report=name=>require('./'+name+'.json');
assert.equal(report('routine').counts.high,0);
assert.equal(report('introduced').repositories[0].history.new[0].rule,'orvian/source');
assert.equal(report('repaired').repositories[0].history.resolved.length,1);
assert.equal(report('denied').complete,1);
assert.equal(report('denied').repositories[1].status,'failed');
JS
if grep -Eq 'NEVER_LOG|REDACT_ME' *.log *.md *.json orvian-*/*; then exit 1; fi
for alias in api web; do
  (
    cd "$alias"
    sha256sum package-lock.json >"$tmp/lock"
    git rm -q .github/workflows/orvian.yml .github/orvian.mjs .github/orvian-LICENSE .orvian.json
    git commit -qm uninstall
    test "$(git ls-files)" = package-lock.json
    sha256sum --check "$tmp/lock"
    test -z "$(git status --porcelain)"
  )
done
echo 'Pilot installation, PR, reporting and removal passed.'
