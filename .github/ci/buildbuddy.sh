#!/usr/bin/env bash
# Tests every workspace on Linux with USE_BAZEL_VERSION. BuildBuddy Workflows runs this.
set -euo pipefail

root=$PWD
work=$(mktemp -d)
rc="$work/ci.bazelrc"
{
  echo "import $root/.github/ci/buildbuddy.bazelrc"
  echo "build --config=rbe"
  # Only builds of main may write the cache that main reads.
  if [[ "${GIT_PR_NUMBER:-}" == 0 && "${GIT_BRANCH:-}" == main ]]; then
    echo "build --remote_upload_local_results"
  else
    echo "build --remote_instance_name=pr --noremote_upload_local_results"
  fi
} > "$rc"

# Usage: in_workspace <dir>. BuildBuddy sets one output base for the whole run, so give
# each workspace a new one. The checks of fetched repositories depend on that.
in_workspace() {
  echo "--- $1 with Bazel $USE_BAZEL_VERSION"
  cd "$root/$1"
  output_base="$work/output/${1//[.\/]/_}"
}

bazel_ci() {
  bazel "--bazelrc=$rc" "--output_base=$output_base" "$@"
}

run_tests() {
  in_workspace "$1"
  bazel_ci test --test_output=errors //...
}

check_unfetched_repos() {
  local repos
  repos=$(ls "$output_base/external")
  # An empty list would pass, so check that this is the right directory.
  grep -q rules_distroless <<< "$repos"
  if grep -E "$1" <<< "$repos"; then
    echo "The build fetched the repositories above."
    exit 1
  fi
}

check_lock_failure() {
  in_workspace "$1"
  # Without a lockfile, a build must still work.
  bazel_ci build //...
  if bazel_ci run @bullseye//:lock > stderr.log 2>&1; then
    cat stderr.log
    echo "Expected the lock target to fail, but it succeeded!"
    exit 1
  fi
  cat stderr.log
  grep -qF "$2" stderr.log
  test ! -e bullseye.lock.json
}

stop_bazel() {
  bazel_ci shutdown
}

run_tests examples
stop_bazel
run_tests e2e/smoke
# This build is for amd64.
check_unfetched_repos "[+~]bullseye_arm64$"
stop_bazel
run_tests e2e/custom_toolchain
check_unfetched_repos "distroless_tool_"
stop_bazel
check_lock_failure e2e/invalid_key "GPG verification failed"
stop_bazel
check_lock_failure e2e/no_gpg_keys "signature verification is required by default"
stop_bazel

# Last, since this edits the root module, which the other workspaces use.
if [[ "$USE_BAZEL_VERSION" == 7.* ]]; then
  bash "$root/.github/ci/remove-tool-build.sh"
fi
run_tests .
