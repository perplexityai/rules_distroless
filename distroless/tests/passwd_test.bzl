"tests for passwd"

load("@bazel_lib//lib:diff_test.bzl", "diff_test")
load("@bazel_skylib//rules:write_file.bzl", "write_file")
load("//distroless:defs.bzl", "passwd")
load("//distroless/tests:asserts.bzl", "assert_tar_mtree")

_TEST_SUITE_PREFIX = "passwd/"

# Loaded .bzl globals are frozen, so passwd must not modify its entries.
_ENTRIES = [
    {
        "gecos": ["Service", "Room 1"],
        "gid": 1000,
        "home": "/home/app",
        "password": "x",
        "shell": "/bin/sh",
        "uid": 1000,
        "username": "app",
    },
]

def passwd_tests():
    """Defines the passwd tests."""
    passwd(
        name = "_passwd_shared_entries",
        entries = _ENTRIES,
    )

    write_file(
        name = "_passwd_shared_entries_expected",
        out = "passwd_shared_entries.expected",
        content = [
            "app:x:1000:1000:Service,Room 1:/home/app:/bin/sh",
            "",
        ],
        newline = "unix",
    )

    diff_test(
        name = _TEST_SUITE_PREFIX + "shared_entries",
        file1 = ":_passwd_shared_entries_content",
        file2 = ":_passwd_shared_entries_expected",
        timeout = "short",
    )

    passwd(
        name = "_passwd_time",
        entries = _ENTRIES,
        time = "1700000000.0",
    )

    assert_tar_mtree(
        name = _TEST_SUITE_PREFIX + "time",
        actual = ":_passwd_time",
        expected = """\
#mtree
./etc time=1700000000.0 mode=755 gid=0 uid=0 type=dir
./etc/passwd time=1700000000.0 mode=644 gid=0 uid=0 type=file size=49
""",
    )
