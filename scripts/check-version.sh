#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
#
# Version consistency gate for the PHP binding of Knish.IO Crypto Core (wishknish/knishio-kcore).
#
#   check-version.sh              -> every place this repo declares its version must agree, and no
#                                    bundled library may be UNPINNED
#   check-version.sh 0.5.0        -> ...and they must all equal that value (the release tag)
#
# Composer takes the package version from the git tag (composer.json has no "version"), so the tag
# is the one source this script cannot read: publish.yml passes it in. The package version is the
# version of the kcore it bundles, so the in-code constant, the kcore pin file and the README must
# all name the same version. A kcore/UNPINNED or kcore/<target>/UNPINNED file means the libraries
# came from a local package (scripts/fetch-kcore.sh --from-dir) that no sha256 pin covers; nothing
# may be tagged or published from such a tree.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

expected="${1:-}"
# Tolerate a leading 'v' so callers can pass a raw tag ref without pre-stripping.
expected="${expected#v}"

declare -a names=() values=()

collect() {
  names+=("$1")
  values+=("$2")
}

# --- version sources for this repo ------------------------------------------------------
collect "src/Kcore.php VERSION" \
  "$(sed -n "s/^  public const VERSION = '\([^']*\)';.*/\1/p" src/Kcore.php | head -1)"
collect "scripts/kcore-pins.json version" \
  "$(sed -n 's/^ *"version": *"\([^"]*\)".*/\1/p' scripts/kcore-pins.json | head -1)"
# shellcheck disable=SC2016  # the backticks are literal Markdown, not command substitution
collect "README.md kcore version" \
  "$(sed -n 's/^| `Kcore::version(): string` | the bundled kcore `\([^`]*\)`.*/\1/p' README.md | head -1)"
# -----------------------------------------------------------------------------------------

mismatches=()

for i in "${!names[@]}"; do
  if [[ -z "${values[$i]}" ]]; then
    mismatches+=("${names[$i]}: could not parse a version — the source moved or the pattern is stale")
  fi
done

# Every declared source must agree with the first one.
reference="${values[0]}"
for i in "${!names[@]}"; do
  [[ -n "${values[$i]}" ]] || continue
  if [[ "${values[$i]}" != "$reference" ]]; then
    mismatches+=("${names[$i]} is '${values[$i]}' but ${names[0]} is '$reference'")
  fi
done

# And, when a version was supplied, they must all equal it.
if [[ -n "$expected" ]]; then
  for i in "${!names[@]}"; do
    [[ -n "${values[$i]}" ]] || continue
    if [[ "${values[$i]}" != "$expected" ]]; then
      mismatches+=("${names[$i]} is '${values[$i]}' but the expected version is '$expected'")
    fi
  done
fi

# No library from an unpinned local package.
for marker in kcore/UNPINNED kcore/*/UNPINNED; do
  if [[ -e "$marker" ]]; then
    mismatches+=("$marker exists: the bundled kcore came from scripts/fetch-kcore.sh --from-dir; run scripts/fetch-kcore.sh --write against the published, pinned release")
  fi
done

for i in "${!names[@]}"; do
  printf '  %-34s %s\n' "${names[$i]}" "${values[$i]:-<unparsed>}"
done
[[ -n "$expected" ]] && printf '  %-34s %s\n' "expected (tag)" "$expected"

if [[ ${#mismatches[@]} -gt 0 ]]; then
  echo "::error::version consistency check FAILED"
  printf '::error::%s\n' "${mismatches[@]}"
  exit 1
fi

echo "OK: version is $reference${expected:+ and matches the expected $expected}"

# Export for downstream workflow steps when running under Actions.
if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
  echo "version=$reference" >> "$GITHUB_OUTPUT"
fi
