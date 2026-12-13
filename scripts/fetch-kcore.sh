#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
# Writes or checks the bundled kcore library in kcore/<target>/, and the third-party licence texts
# and kcore NOTICE it carries in kcore/, against scripts/kcore-pins.json.
#
#   bash scripts/fetch-kcore.sh --write   download each pinned KnishIO-Crypto-Core release package,
#                                         check its sha256 and the SHAKE256SUMS line of every file
#                                         taken from it, extract the library to kcore/<target>/<name>
#                                         and the licence texts to kcore/<name>
#   bash scripts/fetch-kcore.sh --check   the same downloads and checks, then require the files in
#                                         kcore/ to be byte-identical and no UNPINNED marker to exist
#
#   --from-dir <dir>   read knishio-crypto-core-<version>-<target>.tar.gz from <dir> instead of
#                      downloading it (for a kcore version that is not published yet). The tarball
#                      sha256 pin is skipped; the SHAKE256SUMS lines inside each package are still
#                      checked. --write then leaves a file named UNPINNED next to what it extracted
#                      (kcore/UNPINNED and kcore/<target>/UNPINNED), and scripts/check-version.sh
#                      fails while any exists.
#
# Prints "FETCH_KCORE ok <target|licence>" per file, or "FETCH_KCORE FAIL <target|licence> <reason>"
# and exits 1. Needs curl (without --from-dir), tar, php, python3 (SHAKE-256) and sha256sum or shasum.
set -euo pipefail

usage() { echo "usage: bash scripts/fetch-kcore.sh --write|--check [--from-dir <dir>]" >&2; exit 2; }
mode="${1:-}"
case "$mode" in --write|--check) ;; *) usage ;; esac
shift
from_dir=""
if [ "$#" -gt 0 ]; then
  [ "$1" = --from-dir ] && [ "$#" -eq 2 ] || usage
  from_dir="$(cd "$2" && pwd)"
fi

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
pins="$root/scripts/kcore-pins.json"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

sha256() {
  if command -v sha256sum > /dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  else shasum -a 256 "$1" | awk '{print $1}'; fi
}

# SHAKE-256 with a 32-byte digest, the format of the packages' SHAKE256SUMS files.
shake256() {
  python3 -c 'import hashlib, sys
with open(sys.argv[1], "rb") as f:
    print(hashlib.shake_256(f.read()).hexdigest(32))' "$1"
}

pin() {
  # shellcheck disable=SC2016  # $p and $argv are PHP variables, not shell expansions
  php -r '
    $p = json_decode(file_get_contents($argv[1]), true, 512, JSON_THROW_ON_ERROR);
    switch ($argv[2]) {
      case "version": echo $p["version"], "\n"; break;
      case "targets":
        foreach ($p["members"] as $t => $m) {
          $url = str_replace(["{version}", "{target}"], [$p["version"], $t], $p["url"]);
          echo $t, " ", $url, " ", $p["targets"][$t] ?? "-", " ", $m["member"], " ", $m["name"], "\n";
        }
        break;
      case "licenses": foreach ($p["licenses"] as $n => $m) { echo $n, " ", $m, "\n"; } break;
    }' "$pins" "$1"
}

version="$(pin version)"
licenses="$(pin licenses)"
mkdir -p "$tmp/licenses"
status=0

# Copies (write) or compares (check) one extracted file with its place under kcore/.
place() {
  local src="$1" dest="$2"
  if [ "$mode" = --write ]; then
    mkdir -p "$(dirname "$dest")"
    cp "$src" "$dest"
    chmod 0644 "$dest"
  elif ! cmp -s "$src" "$dest"; then
    return 1
  fi
}

marker() {
  local dir="$1"
  if [ "$mode" = --write ]; then
    if [ -n "$from_dir" ]; then
      printf 'Extracted from %s, a local kcore %s package not checked against a sha256 pin.\n' "$from_dir" "$version" > "$dir/UNPINNED"
    else
      rm -f "$dir/UNPINNED"
    fi
  elif [ -z "$from_dir" ] && [ -e "$dir/UNPINNED" ]; then
    return 1
  fi
}

while read -r target url want member name; do
  fail() { echo "FETCH_KCORE FAIL $target $1"; status=1; }
  top="knishio-crypto-core-$version-$target"
  tgz="$tmp/$target.tar.gz"
  if [ -n "$from_dir" ]; then
    if [ ! -f "$from_dir/$top.tar.gz" ]; then fail "no $from_dir/$top.tar.gz"; continue; fi
    cp "$from_dir/$top.tar.gz" "$tgz"
  else
    if [ "$want" = - ]; then fail "no sha256 pin in scripts/kcore-pins.json targets"; continue; fi
    if ! curl -fsSL --retry 3 -o "$tgz" "$url"; then fail "download failed: $url"; continue; fi
    got="$(sha256 "$tgz")"
    if [ "$got" != "$want" ]; then fail "sha256 $got, pinned $want"; continue; fi
  fi
  mkdir -p "$tmp/$target"
  members=("$top/SHAKE256SUMS" "$top/$member")
  while read -r _ lic; do members+=("$top/$lic"); done <<< "$licenses"
  if ! tar -xzf "$tgz" -C "$tmp/$target" "${members[@]}"; then fail "package lacks one of: ${members[*]}"; continue; fi
  bad=""
  for m in "${members[@]:1}"; do
    rel="${m#"$top"/}"
    sum="$(awk -v p="$rel" '$2 == p { print $1 }' "$tmp/$target/$top/SHAKE256SUMS")"
    if [ -z "$sum" ] || [ "$sum" != "$(shake256 "$tmp/$target/$m")" ]; then bad="$rel"; break; fi
  done
  if [ -n "$bad" ]; then fail "$bad does not match its SHAKE256SUMS line"; continue; fi
  # Every package must carry the same licence texts; the first one becomes the reference.
  while read -r lname lic; do
    if [ -f "$tmp/licenses/$lname" ]; then
      cmp -s "$tmp/licenses/$lname" "$tmp/$target/$top/$lic" || bad="$lname"
    else
      cp "$tmp/$target/$top/$lic" "$tmp/licenses/$lname"
    fi
  done <<< "$licenses"
  if [ -n "$bad" ]; then fail "$bad differs from the other packages' copy"; continue; fi
  if ! place "$tmp/$target/$top/$member" "$root/kcore/$target/$name"; then
    fail "kcore/$target/$name is not $member of the package"; continue
  fi
  if ! marker "$root/kcore/$target"; then fail "kcore/$target/UNPINNED exists"; continue; fi
  echo "FETCH_KCORE ok $target"
done <<< "$(pin targets)"

while read -r lname _; do
  if [ ! -f "$tmp/licenses/$lname" ]; then echo "FETCH_KCORE FAIL $lname no package supplied it"; status=1; continue; fi
  if ! place "$tmp/licenses/$lname" "$root/kcore/$lname"; then
    echo "FETCH_KCORE FAIL $lname kcore/$lname is not the packages' copy"; status=1; continue
  fi
  echo "FETCH_KCORE ok $lname"
done <<< "$licenses"
if [ "$status" -eq 0 ] && ! marker "$root/kcore"; then echo "FETCH_KCORE FAIL licences kcore/UNPINNED exists"; status=1; fi
exit "$status"
