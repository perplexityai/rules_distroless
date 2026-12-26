#!/usr/bin/env bash
# The tool, which the rules use as a released binary, needs Bazel 8.5 to build. Bazel 7
# tests the rules without it. The `tool` job tests it with cargo too.
set -euo pipefail

cd "$(dirname "$0")/../.."
sed -i.bak '/^# Builds `\/\/tools\/distroless`/,$d' MODULE.bazel
if cmp -s MODULE.bazel MODULE.bazel.bak || grep -q rules_rs MODULE.bazel; then
  echo "MODULE.bazel still has the build of the tool."
  exit 1
fi
sed -i.bak '/^common:.*_CPP_TOOLCHAIN=1$/d' .bazelrc
rm MODULE.bazel.bak .bazelrc.bak
echo "common --deleted_packages=tools/distroless,tools/platforms" >> .bazelrc.user
