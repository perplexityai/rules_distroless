"tests for deb_postfix"

load("@bazel_lib//lib:diff_test.bzl", "diff_test")
load("//apt/private:deb_postfix.bzl", "deb_postfix")
load("//distroless/tests:asserts.bzl", "assert_tar_listing")
load("//distroless/tests:fixtures.bzl", "tar_fixture")

_TEST_SUITE_PREFIX = "deb_postfix/"

def deb_postfix_tests():
    """Defines the deb_postfix tests."""
    tar_fixture(
        name = "_deb_postfix_mergedusr_data",
        out = "deb_postfix_data.tar",
        files = {
            "./bin/tool": "",
            "./sbin/helper": "",
            "./lib/libfoo.so": "",
            "./usr/share/doc/keep": "",
        },
    )

    deb_postfix(
        name = "_deb_postfix_mergedusr_layer",
        srcs = [":_deb_postfix_mergedusr_data"],
        outs = ["deb_postfix_layer.tar.gz"],
        mergedusr = True,
    )

    assert_tar_listing(
        name = _TEST_SUITE_PREFIX + "mergedusr",
        actual = ":_deb_postfix_mergedusr_layer",
        expected = """\
./usr/bin/tool
./usr/sbin/helper
./usr/lib/libfoo.so
./usr/
./usr/share/
./usr/share/doc/
./usr/share/doc/keep
""",
    )

    # Test basic normalization without mergedusr (uncompressed tar input)
    tar_fixture(
        name = "_deb_postfix_basic_data",
        out = "basic_data.tar",
        files = {
            "./usr/bin/app": "executable\n",
            "./usr/lib/libapp.so": "library\n",
        },
    )

    deb_postfix(
        name = "_deb_postfix_basic_layer",
        srcs = [":_deb_postfix_basic_data"],
        outs = ["deb_postfix_basic.tar.gz"],
    )

    assert_tar_listing(
        name = _TEST_SUITE_PREFIX + "basic_normalization",
        actual = ":_deb_postfix_basic_layer",
        expected = """\
./usr/
./usr/lib/
./usr/bin/
./usr/bin/app
./usr/lib/libapp.so
""",
    )

    # Test with pre-gzipped input (already compressed)
    tar_fixture(
        name = "_deb_postfix_gzip_data",
        out = "pkg_data.tar.gz",
        compress = "gzip",
        files = {
            "./etc/config/app.conf": "config_value=1\n",
        },
    )

    deb_postfix(
        name = "_deb_postfix_gzip_layer",
        srcs = [":_deb_postfix_gzip_data"],
        outs = ["deb_postfix_gzip_normalized.tar.gz"],
    )

    assert_tar_listing(
        name = _TEST_SUITE_PREFIX + "gzip_input",
        actual = ":_deb_postfix_gzip_layer",
        expected = """\
./etc/
./etc/config/
./etc/config/app.conf
""",
    )

    # Test with xz-compressed input
    tar_fixture(
        name = "_deb_postfix_xz_data",
        out = "lib_data.tar.xz",
        compress = "xz",
        files = {
            "./var/log/app.log": "",
        },
    )

    deb_postfix(
        name = "_deb_postfix_xz_layer",
        srcs = [":_deb_postfix_xz_data"],
        outs = ["deb_postfix_xz_normalized.tar.gz"],
    )

    assert_tar_listing(
        name = _TEST_SUITE_PREFIX + "xz_input",
        actual = ":_deb_postfix_xz_layer",
        expected = """\
./var/
./var/log/
./var/log/app.log
""",
    )

    # Test with complex directory structure (multiple levels)
    tar_fixture(
        name = "_deb_postfix_complex_data",
        out = "complex_data.tar",
        files = {
            "./usr/share/doc/myapp/README": "documentation\n",
            "./usr/share/man/man1/myapp.1": ".TH myapp\n",
            "./usr/local/bin/myapp": "#!/bin/sh\n",
        },
    )

    deb_postfix(
        name = "_deb_postfix_complex_layer",
        srcs = [":_deb_postfix_complex_data"],
        outs = ["deb_postfix_complex.tar.gz"],
    )

    assert_tar_listing(
        name = _TEST_SUITE_PREFIX + "complex_structure",
        actual = ":_deb_postfix_complex_layer",
        expected = """\
./usr/
./usr/local/
./usr/share/
./usr/share/man/
./usr/share/doc/
./usr/share/doc/myapp/
./usr/share/doc/myapp/README
./usr/share/man/man1/
./usr/share/man/man1/myapp.1
./usr/local/bin/
./usr/local/bin/myapp
""",
    )

    # Run without a sandbox, where an action can damage its real inputs.
    tar_fixture(
        name = "_deb_postfix_gzip_local_data",
        out = "gzip_local/data.tar.gz",
        compress = "gzip",
        files = {
            "./usr/bin/app": "executable\n",
        },
    )

    deb_postfix(
        name = "_deb_postfix_gzip_local_layer",
        srcs = [":_deb_postfix_gzip_local_data"],
        outs = ["deb_postfix_gzip_local.tar.gz"],
        local = True,
    )

    # Reads the input only after the layer has been built.
    native.genrule(
        name = "_deb_postfix_gzip_local_input_after",
        srcs = [
            ":_deb_postfix_gzip_local_data",
            ":_deb_postfix_gzip_local_layer",
        ],
        outs = ["deb_postfix_gzip_local_input_after.tar.gz"],
        cmd = "$(COREUTILS_BIN) cat $(execpath :_deb_postfix_gzip_local_data) > $@",
        toolchains = ["@coreutils_toolchains//:resolved_toolchain"],
        local = True,
    )

    diff_test(
        name = _TEST_SUITE_PREFIX + "gzip_keeps_input",
        file1 = ":_deb_postfix_gzip_local_input_after",
        file2 = ":_deb_postfix_gzip_local_layer",
        timeout = "short",
    )
