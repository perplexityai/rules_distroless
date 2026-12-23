#!/usr/bin/env bash
set -o pipefail -o errexit -o nounset

readonly bsdtar="$1"
readonly out="$2"
readonly package_path="$3"
readonly time="$4"
readonly coreutils="$5"
readonly awk="$6"
shift 6

tmp=$("$coreutils" mktemp -d)
trap '"$coreutils" rm -rf "$tmp"' EXIT
"$bsdtar" -xf "$package_path" "$@" -C "$tmp"
"$bsdtar" -cf - "$@" --format=mtree --options '!gname,!uname,!sha1,!nlink,!time' "@$package_path" |
    "$awk" '{ print $0 " time='"$time"'" }' |
    "$bsdtar" --gzip --options 'gzip:!timestamp' -cf "$out" -C "$tmp/" @-
