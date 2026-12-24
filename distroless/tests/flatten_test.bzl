"tests for flatten"

load("@bazel_skylib//rules:build_test.bzl", "build_test")
load("//distroless:defs.bzl", "flatten")
load("//distroless/tests:asserts.bzl", "assert_tar_listing")
load("//distroless/tests:fixtures.bzl", "tar_fixture")

_TEST_SUITE_PREFIX = "flatten/"

def flatten_tests():
    """Defines the flatten tests."""

    # Test flattening two simple tar archives
    tar_fixture(
        name = "_flatten_data_layer1",
        out = "flatten_layer1.tar",
        files = {
            "./usr/bin/tool1": "tool1\n",
            "./usr/lib/libfoo.so": "libfoo.so\n",
        },
    )

    tar_fixture(
        name = "_flatten_data_layer2",
        out = "flatten_layer2.tar",
        files = {
            "./usr/share/doc/README": "readme\n",
            "./usr/share/doc/LICENSE": "license\n",
        },
    )

    flatten(
        name = "_flatten_basic_layer",
        tars = [":_flatten_data_layer1", ":_flatten_data_layer2"],
    )

    assert_tar_listing(
        name = _TEST_SUITE_PREFIX + "merge_simple",
        actual = ":_flatten_basic_layer",
        expected = """\
./usr/
./usr/lib/
./usr/bin/
./usr/bin/tool1
./usr/lib/libfoo.so
./usr/
./usr/share/
./usr/share/doc/
./usr/share/doc/LICENSE
./usr/share/doc/README
""",
    )

    # Test flattening with deduplication
    tar_fixture(
        name = "_flatten_dedup_layer1",
        out = "flatten_dedup1.tar",
        files = {
            "./usr/bin/app": "version1\n",
            "./etc/app.conf": "config1\n",
        },
    )

    tar_fixture(
        name = "_flatten_dedup_layer2",
        out = "flatten_dedup2.tar",
        files = {
            "./usr/bin/app": "version2\n",
            "./etc/app.conf": "config2\n",
        },
    )

    flatten(
        name = "_flatten_dedup_layer",
        tars = [":_flatten_dedup_layer1", ":_flatten_dedup_layer2"],
        deduplicate = True,
    )

    assert_tar_listing(
        name = _TEST_SUITE_PREFIX + "deduplicate",
        actual = ":_flatten_dedup_layer",
        expected = """\
./usr/
./usr/bin/
./usr/bin/app
./etc/
./etc/app.conf
""",
    )

    # Test flattening with compression (gzip)
    tar_fixture(
        name = "_flatten_compress_data1",
        out = "flatten_compress1.tar",
        files = {
            "./opt/app/bin/main": "app1\n",
        },
    )

    tar_fixture(
        name = "_flatten_compress_data2",
        out = "flatten_compress2.tar",
        files = {
            "./opt/app/lib/lib1.a": "lib1.a\n",
        },
    )

    flatten(
        name = "_flatten_compress_layer",
        tars = [":_flatten_compress_data1", ":_flatten_compress_data2"],
        compress = "gzip",
    )

    assert_tar_listing(
        name = _TEST_SUITE_PREFIX + "gzip_compression",
        actual = ":_flatten_compress_layer",
        expected = """\
./opt/
./opt/app/
./opt/app/bin/
./opt/app/bin/main
./opt/
./opt/app/
./opt/app/lib/
./opt/app/lib/lib1.a
""",
    )

    # Paths that only differ after a space are different files.
    tar_fixture(
        name = "_flatten_spaces_data",
        out = "flatten_spaces.tar",
        files = {
            "./opt/release notes.txt": "one\n",
            "./opt/release plan.txt": "two\n",
        },
    )

    flatten(
        name = "_flatten_spaces_layer",
        tars = [":_flatten_spaces_data"],
        deduplicate = True,
    )

    assert_tar_listing(
        name = _TEST_SUITE_PREFIX + "deduplicate_paths_with_spaces",
        actual = ":_flatten_spaces_layer",
        expected = """\
./opt/
./opt/release notes.txt
./opt/release plan.txt
""",
    )

    # Without the answers from awk, bsdtar would skip every entry.
    native.genrule(
        name = "_flatten_awk_failure",
        srcs = [":_flatten_spaces_data"],
        outs = ["flatten_awk_failure.log"],
        cmd = """
awk="$(@D)/failing_awk"
printf '#!/bin/sh\\nexit 1\\n' > "$$awk"
$(COREUTILS_BIN) chmod +x "$$awk"
if $(execpath //distroless/private:flatten.sh) $(BSDTAR_BIN) True "$$awk" $(COREUTILS_BIN) \\
    --create --file "$(@D)/flatten_awk_failure.tar" "@$(execpath :_flatten_spaces_data)" 2> $@; then
    echo "flatten.sh ignored the awk failure" >&2
    exit 1
fi
""",
        toolchains = [
            "@bsd_tar_toolchains//:resolved_toolchain",
            "@coreutils_toolchains//:resolved_toolchain",
        ],
        tools = ["//distroless/private:flatten.sh"],
    )

    build_test(
        name = _TEST_SUITE_PREFIX + "awk_failure",
        targets = [":_flatten_awk_failure"],
    )
