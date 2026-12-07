#!/usr/bin/env bash
# Checks the @orvianlabs/cli package exactly as npm would publish it. Used by CI on every
# pull request and by the release workflow right before `npm publish`.
#
# 1. `npm pkg fix` must change nothing: npm silently "auto-corrects" some package.json
#    errors at publish time (it once removed our bin entry), so any correction is a failure.
# 2. `npm publish --dry-run` must not print an "auto-corrected" warning.
# 3. The packed tarball's package.json must keep bin.orvian -> dist/orvian.mjs.
# 4. The CLI is run from the packed tarball in an empty temp directory with npx.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PKG_DIR="$ROOT/packages/cli"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

cd "$PKG_DIR"
VERSION="$(node -p "require('./package.json').version")"

cp package.json "$TMP_DIR/package.json.before"
npm pkg fix
if ! diff -u "$TMP_DIR/package.json.before" package.json; then
  cp "$TMP_DIR/package.json.before" package.json
  echo "::error::npm pkg fix changed packages/cli/package.json (diff above). Fix the field instead of letting npm correct it at publish time."
  exit 1
fi

DRY_RUN="$(npm publish --dry-run --ignore-scripts 2>&1 || true)"
echo "$DRY_RUN"
if grep -qi "auto-corrected" <<< "$DRY_RUN"; then
  echo "::error::npm publish --dry-run auto-corrected package.json (see above)."
  exit 1
fi

TARBALL="$(npm pack --ignore-scripts --pack-destination "$TMP_DIR" | tail -n 1)"
tar -xzf "$TMP_DIR/$TARBALL" -C "$TMP_DIR" package/package.json
BIN="$(node -p "(require('$TMP_DIR/package/package.json').bin || {}).orvian || ''")"
if [ "$BIN" != "dist/orvian.mjs" ]; then
  echo "::error::Packed package.json has bin.orvian='$BIN', expected dist/orvian.mjs."
  exit 1
fi

# Run the CLI from the tarball, as a user would with npx, in an empty directory.
mkdir "$TMP_DIR/run"
cd "$TMP_DIR/run"
HELP="$(npm_config_ignore_scripts=true npm_config_cache="$TMP_DIR/cache" npx --yes --package "$TMP_DIR/$TARBALL" orvian --help)"
grep -Fq "Orvian CLI (${VERSION})" <<< "$HELP" || { echo "::error::npx $TARBALL --help did not print the CLI help"; echo "$HELP"; exit 1; }
test "$(npm_config_ignore_scripts=true npm_config_cache="$TMP_DIR/cache" npx --yes --package "$TMP_DIR/$TARBALL" orvian --version)" = "orvian ${VERSION}"

echo "@orvianlabs/cli ${VERSION}: package.json clean, bin.orvian present, runs from the packed tarball."
