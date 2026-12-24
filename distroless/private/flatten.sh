#!/usr/bin/env bash
set -o pipefail -o errexit

bsdtar="$1";
deduplicate="$2";
awk="$3"
readonly coreutils="$4"
shift 4;

# A source file in the root package has no slash in its path. Bash would search PATH for it.
[[ "$awk" == */* ]] || awk="./$awk"
readonly awk

# Deduplication requested, use this complex pipeline to deduplicate.
if [[ "$deduplicate" == "True" ]]; then

    mtree=$("$coreutils" mktemp)
    trap '"$coreutils" rm -f "$mtree"' EXIT

    # List files in all archives and append to single column mtree.
    for arg in "$@"; do
        if [[ "$arg" == "@"* ]]; then
            "$bsdtar" -tf "${arg:1}" >> "$mtree"
        fi
    done

    # There not a lot happening here but there is still too many implicit knowledge.
    #
    # When we run bsdtar, we ask for it to prompt every entry, in the same order we created above, the mtree.
    # See: https://github.com/libarchive/libarchive/blob/f745a848d7a81758cd9fcd49d7fd45caeebe1c3d/tar/write.c#L683
    #
    # For every prompt, therefore entry, we have write 31 bytes of data, one of which has to be either 'Y' or 'N'.
    # And the reason for it is that since we are not TTY and pretending to be one, we can't interleave write calls
    # so we have to interleave it by filling up the buffer with 31 bytes of 'Y' or 'N'.
    # See: https://github.com/libarchive/libarchive/blob/f745a848d7a81758cd9fcd49d7fd45caeebe1c3d/tar/util.c#L240
    # See: https://github.com/libarchive/libarchive/blob/f745a848d7a81758cd9fcd49d7fd45caeebe1c3d/tar/util.c#L216
    #
    # To match the extraction behavior of tar itself, we want to preserve only the final occurrence of each file
    # and directory in the archive. To do this, we iterate over all the entries twice. The first pass computes the
    # number of occurrences of each path, and the second pass determines whether each entry is the final (or only)
    # occurrence of that path.

    # Compute all answers before running bsdtar. It reads the end of input as 'no', so if awk failed
    # in a process substitution, the entries would be dropped without an error.
    answers=$("${awk}" '
    function normalize(p) {
        if (p == "") return "/"
        if (p ~ /^(\/|\.\/)/) {
            return p
        }
        return "./" p
    }
    {
        # Paths may contain spaces, so use the whole line.
        key = normalize($0)
        count[key]++
        keys[NR] = key
    }
    END {
        ORS=""
        for (i=1; i<=NR; i++) {
            seen[keys[i]]++
            keep="n"
            if (count[keys[i]] == seen[keys[i]]) {
                keep="y"
            }
            for (j=0; j<31; j++) print keep
        }
    }' "$mtree")

    "$bsdtar" --confirmation -P -s ',^\([^/.]\),./\1,' "$@" 2<<<"$answers"
else
    # No deduplication, business as usual
    "$bsdtar" "$@"
fi
