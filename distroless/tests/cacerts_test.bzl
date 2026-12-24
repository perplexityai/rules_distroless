"tests for cacerts"

load("@bazel_lib//lib:diff_test.bzl", "diff_test")
load("@bazel_skylib//rules:write_file.bzl", "write_file")
load("//distroless:defs.bzl", "cacerts")
load("//distroless/tests:fixtures.bzl", "tar_fixture")

_TEST_SUITE_PREFIX = "cacerts/"

def cacerts_tests():
    """Defines the cacerts tests."""

    # A certificate file does not have to end with a newline.
    tar_fixture(
        name = "_cacerts_no_newline_package",
        out = "cacerts_no_newline.tar",
        files = {
            "./usr/share/doc/ca-certificates/copyright": "copyright\n",
            "./usr/share/ca-certificates/a.crt": "BEGIN a\nEND a",
            "./usr/share/ca-certificates/b.crt": "BEGIN b\nEND b\n",
        },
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
