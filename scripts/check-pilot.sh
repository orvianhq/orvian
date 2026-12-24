#!/usr/bin/env bash
# Linux release rehearsal with synthetic Git histories. Build the CLI and Action first.
set -euo pipefail
umask 077
root="$(cd "$(dirname "$0")/.." && pwd)"
cli="$root/packages/cli/dist/orvian.mjs"
action="$root/action/dist/index.mjs"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
cd "$tmp"
for dir in api web broken; do
  git init -q "$dir"
  cp "$root/docs/pilot/recommended.json" "$dir/.orvian.json"
  node -e 'console.log(JSON.stringify({lockfileVersion:3,packages:{"":{},"node_modules/widget":{version:"1.0.0",integrity:"sha512-"+"A".repeat(86)+"==",resolved:"https://registry.npmjs.org/widget/-/widget-1.0.0.tgz"}}}))' > "$dir/package-lock.json"
  mkdir "$dir/.github"
  cp "$action" "$dir/.github/orvian.mjs"
  git -C "$dir" add .
  git -C "$dir" -c user.name=Test -c user.email=test@example.invalid commit -qm clean
done
base="$(git -C api rev-parse HEAD)"
sed -i 's/registry.npmjs.org/user:SECRET@mirror.invalid/' api/package-lock.json
echo 'throw new Error("Never execute PR scanner")' > api/.github/orvian.mjs
echo '{}' > broken/package-lock.json
for dir in api broken; do
  git -C "$dir" -c user.name=Test -c user.email=test@example.invalid commit -qam changed
done

trace_offline() {
  local label="$1" expected="$2" code=0
  shift 2
  strace -f -qq -e trace=network -o "$tmp/$label.trace" node "$@" > "$tmp/$label.stdout" || code=$?
  test "$code" = "$expected"
  if grep -Eq 'socket\(AF_INET|connect\(|sendto\(|sendmsg\(' "$tmp/$label.trace"; then
    echo "Unexpected network activity in $label" >&2
    exit 1
  fi
  echo "$label passed (exit $code)"
}
sha256sum */package-lock.json >before
trace_offline scan 0 "$cli" scan --local-only --lockfile web/package-lock.json
trace_offline weekly 2 "$cli" review json "api@$base" web broken missing
trace_offline baseline 1 "$cli" review markdown --base "$base" api
node -e '
const assert=require("node:assert/strict");
const r=JSON.parse(require("node:fs").readFileSync("weekly.stdout"));
assert.equal(r.complete,2);
assert.equal(r.counts.high,1);
assert.equal(r.repositories[0].history.new.length,1);
assert.deepEqual(r.repositories.map(x=>x.status),["complete","failed","not-scanned","complete"]);
'
(
  cd api
  export INPUT_LOCAL_ONLY=true INPUT_POLICY_REVIEW=. INPUT_POLICY_BASE="$base"
  export RUNNER_TEMP="$tmp" GITHUB_EVENT_NAME=pull_request GITHUB_STEP_SUMMARY="$tmp/summary"
  trace_offline pr 1 "$action"
  export GITHUB_STEP_SUMMARY="$tmp/vendored"
  sed -n '/^        run: |/,$p' "$root/docs/pilot/pr-vendored.yml" | tail -n +2 > "$tmp/verified.sh"
  result=0
  bash "$tmp/verified.sh" > "$tmp/verified.stdout" || result=$?
  test "$result" = 1
  grep -q 'orvian/source' "$tmp/vendored"
  echo 'Verified base bundle passed with replaced PR scanner'
)
export INPUT_LOCAL_ONLY=true INPUT_POLICY_REVIEW=api,web,missing RUNNER_TEMP="$tmp" GITHUB_EVENT_NAME=schedule
export GITHUB_STEP_SUMMARY="$tmp/organization"
trace_offline schedule 2 "$action"
grep -q 'orvian/source' summary
grep -q 'not-scanned' organization
if grep -q SECRET *.stdout summary organization orvian-*/*; then exit 1; fi
sha256sum --check before
