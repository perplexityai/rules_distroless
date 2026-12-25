"tests of passwd, group, home and os_release"

load("//distroless:defs.bzl", "group", "home", "os_release", "passwd")
load(":asserts.bzl", "assert_tar_file", "assert_tar_mtree")

# buildifier: disable=function-docstring
def etc_tests():
    passwd(
        name = "passwd",
        entries = [
            dict(username = "root", uid = 0, gid = 0, gecos = ["root"], home = "/root", shell = "/bin/bash"),
            dict(username = "app", uid = 1000, gid = 1000, home = "/home/app", shell = "/bin/sh", password = "x"),
        ],
        mode = "0600",
        time = "1",
    )
    assert_tar_mtree(
        name = "passwd_mtree_test",
        actual = ":passwd",
        expected = """\
#mtree
./etc time=1.0 mode=755 gid=0 uid=0 type=dir
./etc/passwd time=1.0 mode=600 gid=0 uid=0 type=file size=67
""",
    )
    assert_tar_file(
        name = "passwd_file_test",
        actual = ":passwd",
        path = "./etc/passwd",
        expected = """\
root:!:0:0:root:/root:/bin/bash
app:x:1000:1000::/home/app:/bin/sh
""",
    )

    group(
        name = "group",
        compress = "none",
        entries = [
            dict(name = "root", gid = 0),
            dict(name = "app", gid = 1000, users = ["app", "other"]),
        ],
    )
    assert_tar_mtree(
        name = "group_mtree_test",
        actual = ":group",
        expected = """\
#mtree
./etc time=0.0 mode=755 gid=0 uid=0 type=dir
./etc/group time=0.0 mode=644 gid=0 uid=0 type=file size=31
""",
    )
    assert_tar_file(
        name = "group_file_test",
        actual = ":group",
        path = "./etc/group",
        expected = """\
root:!:0:
app:!:1000:app,other
""",
    )

    home(
        name = "home",
        compress = "zstd",
        dirs = [
            dict(home = "/root", uid = 0, gid = 0, time = 5),
            dict(home = "/home/app", uid = 1000, gid = 1001, mode = "755"),
        ],
    )
    assert_tar_mtree(
        name = "home_mtree_test",
        actual = ":home",
        expected = """\
#mtree
./home/app time=0.0 mode=755 gid=1001 uid=1000 type=dir
./root time=5.0 mode=700 gid=0 uid=0 type=dir
""",
    )

    os_release(
        name = "os_release",
        # The file has the same order.
        content = {
            "NAME": "Test OS",
            "ID": "test",
        },
    )
    assert_tar_mtree(
        name = "os_release_mtree_test",
        actual = ":os_release",
        expected = """\
#mtree
./etc time=0.0 mode=755 gid=0 uid=0 type=dir
./etc/os-release time=0.0 mode=777 gid=0 uid=0 type=link link=../usr/lib/os-release
./usr time=0.0 mode=755 gid=0 uid=0 type=dir
./usr/lib time=0.0 mode=755 gid=0 uid=0 type=dir
./usr/lib/os-release time=0.0 mode=644 gid=0 uid=0 type=file size=23
""",
    )
    assert_tar_file(
        name = "os_release_file_test",
        actual = ":os_release",
        path = "./usr/lib/os-release",
        expected = """\
NAME="Test OS"
ID=test
""",
    )

    os_release(
        name = "os_release_path",
        content = {"ID": "test"},
        path = "/etc/os-release",
    )
    assert_tar_mtree(
        name = "os_release_path_mtree_test",
        actual = ":os_release_path",
        expected = """\
#mtree
./etc time=0.0 mode=755 gid=0 uid=0 type=dir
./etc/os-release time=0.0 mode=644 gid=0 uid=0 type=file size=8
""",
    )
