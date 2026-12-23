"unit tests for deb_archive"

load("@bazel_skylib//lib:unittest.bzl", "asserts", "unittest")
load("//apt/private:deb_archive.bzl", "control_archive", "parse_verbose_listing", "with_hardlink_targets")

_TEST_SUITE_PREFIX = "deb_archive/"

def _fake_rctx(members):
    return struct(
        path = lambda _directory: struct(
            readdir = lambda: [struct(basename = member) for member in members],
        ),
    )

def _control_archive_test(ctx):
    env = unittest.begin(ctx)

    for member in ["control.tar", "control.tar.gz", "control.tar.xz", "control.tar.zst"]:
        rctx = _fake_rctx(["debian-binary", member, "data.tar.xz", "_gpgbuilder"])
        asserts.equals(env, member, control_archive(rctx).basename)

    return unittest.end(env)

control_archive_test = unittest.make(_control_archive_test)

# Lines are real `bsdtar -tvf` output.
def _parse_verbose_listing_test(ctx):
    env = unittest.begin(ctx)

    entries = parse_verbose_listing("""\
drwxr-xr-x  0 root   root        0 Jan  1  2020 ./usr/lib/
-rw-r--r--  0 root   root       12 Jan  1 10:20 ./usr/lib/liba.so.1
hrw-r--r--  0 root   root        0 Jan  1  2020 ./usr/lib/liba-alias.so link to ./usr/lib/liba.so.1
lrwxrwxrwx  0 root   root        0 Jan  1  2020 ./usr/lib/liba.so -> ./liba.so.1
-rw-r--r--  0 root   root        2 Jan  1  2020 lib/libnoprefix.a
-rw-r--r--  0 root   root        2 Jan  1  2020 ./usr/include/two words -> x.h
crw-r--r--  0 root   root      1,3 Jan  1  2020 ./dev/null
""")

    asserts.equals(env, [
        struct(path = "usr/lib/liba.so.1", symlink = None, hardlink = None, size = 12),
        struct(path = "usr/lib/liba-alias.so", symlink = None, hardlink = "usr/lib/liba.so.1", size = 0),
        struct(path = "usr/lib/liba.so", symlink = "./liba.so.1", hardlink = None, size = 0),
        struct(path = "lib/libnoprefix.a", symlink = None, hardlink = None, size = 2),
        struct(path = "usr/include/two words -> x.h", symlink = None, hardlink = None, size = 2),
        struct(path = "dev/null", symlink = None, hardlink = None, size = 0),
    ], entries)

    return unittest.end(env)

parse_verbose_listing_test = unittest.make(_parse_verbose_listing_test)

def _with_hardlink_targets_test(ctx):
    env = unittest.begin(ctx)

    hardlinks = {"b": "a", "c": "b"}
    asserts.equals(env, ["c", "b", "a", "d"], with_hardlink_targets(["c", "d"], hardlinks))
    asserts.equals(env, ["a", "b"], with_hardlink_targets(["a", "b"], hardlinks))

    return unittest.end(env)

with_hardlink_targets_test = unittest.make(_with_hardlink_targets_test)

def deb_archive_tests():
    parse_verbose_listing_test(name = _TEST_SUITE_PREFIX + "parse_verbose_listing")
    with_hardlink_targets_test(name = _TEST_SUITE_PREFIX + "with_hardlink_targets")
    control_archive_test(name = _TEST_SUITE_PREFIX + "control_archive")
