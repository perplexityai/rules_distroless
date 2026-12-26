#!/usr/bin/env bash
# Writes the source archive of a tag like v1.2.3 to the current directory, and the release
# notes to stdout. module_release.yaml runs this.
set -euo pipefail

tag="${1:-${GITHUB_REF_NAME:-}}"
if [[ ! "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "Expected a tag like v1.2.3, got '$tag'" >&2
  exit 1
fi

# Keep the names in sync with .bcr/source.template.json.
version="${tag#v}"
module=perplexity_rules_distroless
prefix="$module-$version"
archive="$module-$tag.tar.gz"

git archive --format=tar --prefix="$prefix/" "refs/tags/$tag" | gzip -n -9 > "$archive"
integrity="sha256-$(openssl dgst -sha256 -binary "$archive" | openssl base64 -A)"

cat <<EOF
## Setup with Bazel 9 or later

Add this to \`MODULE.bazel\`:

\`\`\`starlark
bazel_dep(name = "$module", version = "$version")
\`\`\`

To use the archive of this release in place of the Bazel Central Registry, add this too:

\`\`\`starlark
archive_override(
    module_name = "$module",
    integrity = "$integrity",
    strip_prefix = "$prefix",
    urls = ["https://github.com/${GITHUB_REPOSITORY:-perplexityai/rules_distroless}/releases/download/$tag/$archive"],
)
\`\`\`
EOF
