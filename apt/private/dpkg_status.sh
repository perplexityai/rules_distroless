#!/usr/bin/env bash
set -o pipefail -o errexit -o nounset

readonly bsdtar="$1"
readonly out="$2"
awk="$3"
readonly coreutils="$4"
shift 4

# A source file in the root package has no slash in its path. Bash would search PATH for it.
[[ "$awk" == */* ]] || awk="./$awk"
readonly awk

tmp_out=$("$coreutils" mktemp)
trap '"$coreutils" rm -f "$tmp_out"' EXIT

while  (( $# > 0 )); do
    "$bsdtar" -xf "$1" --to-stdout ./control |
    "${awk}" '{
        print $0; 
        if (NR == 1) { print "Status: install ok installed"};
    } END { print "" }
    ' >> "$tmp_out"
    shift
done

echo "#mtree
./var/lib/dpkg/status type=file uid=0 gid=0 mode=0644 time=1672560000 contents=$tmp_out
" | "$bsdtar" -cf "$out" "@-"
