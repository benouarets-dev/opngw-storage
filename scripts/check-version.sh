#!/usr/bin/env bash
# The crate version and the release tags agree: a tag v<version> on HEAD must name the version in
# Cargo.toml ([workspace.package]), and a tag for that version, if one exists, must not lie off
# this branch's history. Run by check.sh, and before tagging a release.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

version="$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)"
if [[ -z "$version" ]]; then
  echo "check-version: no version in [workspace.package] of Cargo.toml" >&2
  exit 1
fi

status=0
for tag in $(git tag --points-at HEAD --list 'v*'); do
  if [[ "$tag" != "v$version" ]]; then
    echo "check-version: HEAD is tagged $tag, but Cargo.toml says $version" >&2
    status=1
  fi
done

if git rev-parse -q --verify "refs/tags/v$version" >/dev/null; then
  if ! git merge-base --is-ancestor "v$version^{commit}" HEAD; then
    echo "check-version: tag v$version exists off this history; bump the version in Cargo.toml" >&2
    status=1
  fi
fi

exit "$status"
