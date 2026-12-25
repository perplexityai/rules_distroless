"""Compare layers with expected values

These use bsdtar, to not check distroless-tool with itself. The module that uses them
needs the `toolchains` extension of tar.bzl, with `use_repo` of `bsd_tar_toolchains`.
"""

load("@bazel_skylib//rules:diff_test.bzl", "diff_test")
load("@bazel_skylib//rules:write_file.bzl", "write_file")

# A string and not a `Label`, for the module that calls the macros.
_TAR_TOOLCHAIN = "@bsd_tar_toolchains//:resolved_toolchain"

def _assert_output(name, cmd, actual, expected, toolchains = []):
    native.genrule(
        name = name + "_actual",
        testonly = True,
        srcs = [actual],
        outs = ["_{}.actual".format(name)],
        cmd = cmd + " > $@",
        toolchains = toolchains,
    )
    write_file(
        name = name + "_expected",
        testonly = True,
        out = "_{}.expected".format(name),
        content = [expected],
        newline = "unix",
    )
    diff_test(
        name = name,
        size = "small",
        file1 = name + "_expected",
        file2 = name + "_actual",
    )

def assert_tar_mtree(name, actual, expected):
    """Assert that a tar archive has the expected entries in this order, with their metadata.

    Args:
        name: name of the test
        actual: label of the archive
        expected: expected output in the mtree format
    """
    _assert_output(
        name = name,
        cmd = "$(BSDTAR_BIN) -cf - --format=mtree --options '!nlink' @$(execpath {})".format(actual),
        actual = actual,
        expected = expected,
        toolchains = [_TAR_TOOLCHAIN],
    )

def assert_tar_listing(name, actual, expected):
    """Assert that a tar archive has the expected paths in this order.

    Args:
        name: name of the test
        actual: label of the archive
        expected: expected paths, one per line
    """
    _assert_output(
        name = name,
        # On Windows, bsdtar ends the lines of a listing with CRLF.
        cmd = "$(BSDTAR_BIN) -tf $(execpath {}) | tr -d '\\r'".format(actual),
        actual = actual,
        expected = expected,
        toolchains = [_TAR_TOOLCHAIN],
    )

def assert_tar_file(name, actual, path, expected):
    """Assert that a file in a tar archive has the expected content.

    Args:
        name: name of the test
        actual: label of the archive
        path: path of the file as in the archive
        expected: expected content
    """
    _assert_output(
        name = name,
        cmd = "$(BSDTAR_BIN) -xOf $(execpath {}) {}".format(actual, path),
        actual = actual,
        expected = expected,
        toolchains = [_TAR_TOOLCHAIN],
    )

def assert_fails(name, args, srcs, message):
    """Assert that distroless-tool fails with a message.

    Args:
        name: name of the test
        args: arguments, with `$(execpath)` of files in `srcs`
        srcs: labels of the inputs
        message: a string that the error output has
    """
    tool = Label("//distroless/toolchain:distroless-tool")
    native.genrule(
        name = name + "_actual",
        testonly = True,
        srcs = srcs,
        outs = ["_{}.actual".format(name)],
        cmd = """
if $(execpath {tool}) {args} 2> $@.stderr; then
    echo >&2 "it did not fail"
    exit 1
fi
if grep -qF -- '{message}' $@.stderr; then
    echo '{message}' > $@
else
    cat >&2 $@.stderr
    exit 1
fi
""".format(args = " ".join(args), message = message, tool = tool),
        tools = [tool],
    )
    write_file(
        name = name + "_expected",
        testonly = True,
        out = "_{}.expected".format(name),
        content = [message, ""],
        newline = "unix",
    )
    diff_test(
        name = name,
        size = "small",
        file1 = name + "_expected",
        file2 = name + "_actual",
    )
