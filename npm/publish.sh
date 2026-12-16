#!/usr/bin/env bash
# Publishes the packages written by npm/build.mjs.
#
# Usage: npm/publish.sh [out-dir]
#
# Platform packages go first, so the main package never points at a version
# that does not exist yet. A package whose version is already on the registry
# is skipped, which makes a failed release safe to run again. Extra npm
# publish flags, such as --provenance, can be given in NPM_PUBLISH_FLAGS.
set -euo pipefail

out="${1:-npm/out}"
read -r -a flags <<<"${NPM_PUBLISH_FLAGS:-}"

publish() {
  local dir="$1" name version
  name="$(node -p 'require(require("path").resolve(process.argv[1], "package.json")).name' "$dir")"
  version="$(node -p 'require(require("path").resolve(process.argv[1], "package.json")).version' "$dir")"
  if npm view "$name@$version" version >/dev/null 2>&1; then
    echo "skip $name@$version: already published"
    return
  fi
  echo "publish $name@$version"
  npm publish "$dir" --access public ${flags[@]+"${flags[@]}"}
}

for dir in "$out"/skillsniffer-*/; do
  publish "${dir%/}"
done
publish "$out/skillsniffer"
