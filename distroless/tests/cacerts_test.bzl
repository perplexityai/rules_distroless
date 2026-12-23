"tests for cacerts"

load("@bazel_lib//lib:diff_test.bzl", "diff_test")
load("@bazel_skylib//rules:write_file.bzl", "write_file")
load("//distroless:defs.bzl", "cacerts")

_TEST_SUITE_PREFIX = "cacerts/"

def cacerts_tests():
    # A certificate file does not have to end with a newline.
    native.genrule(
        name = "_cacerts_no_newline_package",
        outs = ["cacerts_no_newline.tar"],
        cmd = """
#!/usr/bin/env bash
set -o pipefail -o errexit -o nounset

tmpdir=$$(mktemp -d)
bsdtar="$$(pwd)/$(BSDTAR_BIN)"
out="$$(pwd)/$@"
trap 'rm -rf "$$tmpdir"' EXIT

mkdir -p "$$tmpdir/usr/share/ca-certificates" "$$tmpdir/usr/share/doc/ca-certificates"
echo "copyright" > "$$tmpdir/usr/share/doc/ca-certificates/copyright"
printf 'BEGIN a\\nEND a' > "$$tmpdir/usr/share/ca-certificates/a.crt"
printf 'BEGIN b\\nEND b\\n' > "$$tmpdir/usr/share/ca-certificates/b.crt"

cd "$$tmpdir"
"$$bsdtar" -cf "$$out" ./usr
""",
        toolchains = ["@bsd_tar_toolchains//:resolved_toolchain"],
    )

    cacerts(
        name = "_cacerts_no_newline",
        package = ":_cacerts_no_newline_package",
    )

    native.genrule(
        name = "_cacerts_no_newline_actual",
        srcs = [":_cacerts_no_newline"],
        outs = ["cacerts_no_newline.actual"],
        cmd = "$(BSDTAR_BIN) -xOf $< ./etc/ssl/certs/ca-certificates.crt > $@",
        toolchains = ["@bsd_tar_toolchains//:resolved_toolchain"],
    )

    write_file(
        name = "_cacerts_no_newline_expected",
        out = "cacerts_no_newline.expected",
        content = [
            "BEGIN a",
            "END a",
            "BEGIN b",
            "END b",
            "",
        ],
        newline = "unix",
    )

    diff_test(
        name = _TEST_SUITE_PREFIX + "missing_trailing_newline",
        file1 = ":_cacerts_no_newline_actual",
        file2 = ":_cacerts_no_newline_expected",
        timeout = "short",
    )
