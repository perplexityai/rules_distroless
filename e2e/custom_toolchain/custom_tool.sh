#!/bin/sh
# Writes its command and `--mtime` to the output, instead of a layer.
set -eu

command="$1"
shift
# Bazel uses a parameter file if there are many arguments.
case "${1:-}" in
@*) args="$(cat "${1#@}")" ;;
*) args="$(printf '%s\n' "$@")" ;;
esac
output="$(echo "$args" | sed -n 's/^--out=//p')"
{
    echo "custom tool: $command"
    echo "$args" | grep '^--mtime='
} > "$output"
