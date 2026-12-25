"tests of rootfs, flatten and dpkg_status"

load("@bazel_skylib//lib:unittest.bzl", "analysistest", "asserts")
load("//distroless:defs.bzl", "dpkg_status", "flatten", "rootfs")
load(":asserts.bzl", "assert_fails", "assert_tar_file", "assert_tar_listing", "assert_tar_mtree")
load(":fixtures.bzl", "archive", "deb")

def _arguments_test_impl(ctx):
    env = analysistest.begin(ctx)
    argv = analysistest.target_actions(env)[0].argv
    for argument in ctx.attr.arguments:
        asserts.true(env, argument in argv, "{} has no {}".format(argv, argument))
    return analysistest.end(env)

_arguments_test = analysistest.make(
    _arguments_test_impl,
    attrs = {"arguments": attr.string_list()},
)

# buildifier: disable=function-docstring
def rootfs_tests():
    archive(
        name = "first",
        entries = ["./etc type=dir mode=0755"],
        files = {
            "./etc/config": "first",
            "./etc/same": "same",
            "./opt/app/first": "1",
        },
    )
    archive(
        name = "second",
        compress = "gzip",
        entries = ["./etc type=dir mode=0755"],
        files = {
            "./etc/config": "second",
            "./etc/same": "same",
            "./opt/app/second": "2",
        },
    )
    deb(
        name = "tool-a",
        compress = "zstd",
        control = {
            "Package": "tool-a",
            "Version": "1.0",
            "Architecture": "amd64",
            "Maintainer": "Nobody <nobody@example.com>",
            "Description": "a tool",
        },
        entries = ["./bin/a-link type=link mode=0777 link=a"],
        files = {
            "./bin/a": "a",
            "./usr/share/doc/tool-a/copyright": "copyright",
        },
    )
    deb(
        name = "tool-b",
        compress = "xz",
        control = {
            "Package": "tool-b",
            "Version": "2.0",
            "Architecture": "amd64",
            "Maintainer": "Nobody <nobody@example.com>",
            "Description": "another tool",
        },
        files = {
            "./usr/bin/b": "b",
            "./usr/share/doc/tool-b/copyright": "copyright",
        },
    )

    # Conflicts are errors, unless something allows them.
    rootfs(
        name = "conflict",
        testonly = True,
        srcs = [":first", ":second"],
        tags = ["manual"],
    )
    _arguments_test(
        name = "conflict_policy_default_test",
        arguments = ["rootfs", "--conflict-policy=fail"],
        target_under_test = ":conflict",
    )
    assert_fails(
        name = "conflict_test",
        srcs = [":first", ":second"],
        args = ["rootfs", "--out=$@.tar", "$(execpath :first)", "$(execpath :second)"],
        message = "1 file conflict(s) between the inputs:",
    )

    flatten(
        name = "last_wins",
        testonly = True,
        conflict_policy = "last-wins",
        tars = [":first", ":second"],
    )
    assert_tar_listing(
        name = "last_wins_test",
        actual = ":last_wins",
        expected = """\
./etc/
./etc/config
./etc/same
./opt/app/first
./opt/app/second
""",
    )

    assert_tar_file(
        name = "last_wins_file_test",
        actual = ":last_wins",
        expected = "second",
        path = "./etc/config",
    )

    rootfs(
        name = "allow_overwrites",
        testonly = True,
        srcs = [":second", ":first"],
        allow_overwrites = ["etc/*"],
    )
    assert_tar_file(
        name = "allow_overwrites_test",
        actual = ":allow_overwrites",
        expected = "first",
        path = "./etc/config",
    )

    # The order of `srcs` does not matter.
    rootfs(
        name = "layer_order",
        testonly = True,
        srcs = [":second", ":first"],
        layer_order = ["first.tar", "second.tar.gz"],
    )
    assert_tar_file(
        name = "layer_order_test",
        actual = ":layer_order",
        expected = "second",
        path = "./etc/config",
    )

    rootfs(
        name = "options",
        testonly = True,
        srcs = [":first"],
        compress = "zstd",
        exclude = ["opt/app/first"],
        include = ["opt/**", "etc/config"],
        time = "10",
    )
    assert_tar_mtree(
        name = "options_test",
        actual = ":options",
        expected = """\
#mtree
./etc time=10.0 mode=755 gid=0 uid=0 type=dir
./etc/config time=10.0 mode=644 gid=0 uid=0 type=file size=5
""",
    )

    rootfs(
        name = "strip_prefix",
        testonly = True,
        srcs = [":first"],
        compress = "gzip",
        strip_prefix = "opt/app",
        time = "preserve",
    )
    assert_tar_mtree(
        name = "strip_prefix_test",
        actual = ":strip_prefix",
        expected = """\
#mtree
./first time=1700000000.0 mode=644 gid=0 uid=0 type=file size=1
""",
    )

    # Packages
    rootfs(
        name = "packages",
        testonly = True,
        srcs = [":tool-a", ":tool-b"],
        create_parents = True,
        dpkg_status_out = "packages_status.txt",
        embed_dpkg_status = True,
        exclude = ["usr/share/doc/**"],
        merged_usr = True,
    )
    assert_tar_mtree(
        name = "packages_test",
        actual = ":packages",
        expected = """\
#mtree
./bin time=0.0 mode=777 gid=0 uid=0 type=link link=usr/bin
./usr time=0.0 mode=755 gid=0 uid=0 type=dir
./usr/bin time=0.0 mode=755 gid=0 uid=0 type=dir
./usr/bin/a time=0.0 mode=644 gid=0 uid=0 type=file size=1
./usr/bin/a-link time=0.0 mode=777 gid=0 uid=0 type=link link=a
./usr/bin/b time=0.0 mode=644 gid=0 uid=0 type=file size=1
./var time=0.0 mode=755 gid=0 uid=0 type=dir
./var/lib time=0.0 mode=755 gid=0 uid=0 type=dir
./var/lib/dpkg time=0.0 mode=755 gid=0 uid=0 type=dir
./var/lib/dpkg/status time=0.0 mode=644 gid=0 uid=0 type=file size=284
""",
    )

    # One layer for each package, and one for the list of both.
    rootfs(
        name = "layer_a",
        testonly = True,
        srcs = [":tool-a"],
    )
    assert_tar_listing(
        name = "layer_a_test",
        actual = ":layer_a",
        expected = """\
./bin/a
./bin/a-link
./usr/share/doc/tool-a/copyright
""",
    )

    rootfs(
        name = "layer_b",
        testonly = True,
        srcs = [":tool-b"],
    )
    assert_tar_listing(
        name = "layer_b_test",
        actual = ":layer_b",
        expected = """\
./usr/bin/b
./usr/share/doc/tool-b/copyright
""",
    )

    dpkg_status(
        name = "dpkg_status",
        testonly = True,
        srcs = [":tool-a", ":tool-b"],
    )
    assert_tar_mtree(
        name = "dpkg_status_test",
        actual = ":dpkg_status",
        expected = """\
#mtree
./var time=0.0 mode=755 gid=0 uid=0 type=dir
./var/lib time=0.0 mode=755 gid=0 uid=0 type=dir
./var/lib/dpkg time=0.0 mode=755 gid=0 uid=0 type=dir
./var/lib/dpkg/status time=0.0 mode=644 gid=0 uid=0 type=file size=284
""",
    )

    assert_tar_file(
        name = "dpkg_status_file_test",
        actual = ":dpkg_status",
        path = "./var/lib/dpkg/status",
        expected = """\
Package: tool-a
Status: install ok installed
Version: 1.0
Architecture: amd64
Maintainer: Nobody <nobody@example.com>
Description: a tool

Package: tool-b
Status: install ok installed
Version: 2.0
Architecture: amd64
Maintainer: Nobody <nobody@example.com>
Description: another tool

""",
    )

    dpkg_status(
        name = "dpkg_statusd",
        testonly = True,
        controls = [":tool-a_control"],
        format = "status.d",
    )
    assert_tar_listing(
        name = "dpkg_statusd_test",
        actual = ":dpkg_statusd",
        expected = """\
./var/
./var/lib/
./var/lib/dpkg/
./var/lib/dpkg/status.d/
./var/lib/dpkg/status.d/tool-a
""",
    )
