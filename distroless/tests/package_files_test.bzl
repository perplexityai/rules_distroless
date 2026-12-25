"tests of cacerts, locale and java_keystore"

load("//distroless:defs.bzl", "cacerts", "java_keystore", "locale")
load(":asserts.bzl", "assert_tar_listing", "assert_tar_mtree")
load(":fixtures.bzl", "archive", "deb")

_LOCALE_FILES = {
    "./usr/lib/locale/C.UTF-8/LC_CTYPE": "ctype",
    "./usr/lib/locale/C.UTF-8/LC_MESSAGES/SYS_LC_MESSAGES": "messages",
    "./usr/lib/locale/en_US.utf8/LC_CTYPE": "ctype",
    "./usr/share/doc/libc-bin/copyright": "copyright",
}

# buildifier: disable=function-docstring
def package_files_tests():
    for compress in ["none", "gzip", "xz", "zstd"]:
        archive(
            name = "locale_archive_" + compress,
            compress = None if compress == "none" else compress,
            files = _LOCALE_FILES,
        )
        locale(name = "locale_" + compress, testonly = True, package = "locale_archive_" + compress)
        assert_tar_listing(
            name = "locale_{}_test".format(compress),
            actual = "locale_" + compress,
            expected = """\
./usr/
./usr/lib/
./usr/lib/locale/
./usr/lib/locale/C.UTF-8/
./usr/lib/locale/C.UTF-8/LC_CTYPE
./usr/lib/locale/C.UTF-8/LC_MESSAGES/
./usr/lib/locale/C.UTF-8/LC_MESSAGES/SYS_LC_MESSAGES
./usr/share/
./usr/share/doc/
./usr/share/doc/libc-bin/
./usr/share/doc/libc-bin/copyright
""",
        )

    deb(
        name = "locale_package",
        compress = "zstd",
        control = {"Package": "libc-bin", "Version": "1", "Architecture": "amd64"},
        files = _LOCALE_FILES,
    )
    locale(
        name = "locale_deb",
        testonly = True,
        charset = "en_US.UTF-8",
        package = ":locale_package",
        time = "2",
    )
    assert_tar_mtree(
        name = "locale_deb_test",
        actual = ":locale_deb",
        expected = """\
#mtree
./usr time=2.0 mode=755 gid=0 uid=0 type=dir
./usr/lib time=2.0 mode=755 gid=0 uid=0 type=dir
./usr/lib/locale time=2.0 mode=755 gid=0 uid=0 type=dir
./usr/lib/locale/en_US.utf8 time=2.0 mode=755 gid=0 uid=0 type=dir
./usr/lib/locale/en_US.utf8/LC_CTYPE time=2.0 mode=644 gid=0 uid=0 type=file size=5
./usr/share time=2.0 mode=755 gid=0 uid=0 type=dir
./usr/share/doc time=2.0 mode=755 gid=0 uid=0 type=dir
./usr/share/doc/libc-bin time=2.0 mode=755 gid=0 uid=0 type=dir
./usr/share/doc/libc-bin/copyright time=2.0 mode=644 gid=0 uid=0 type=file size=9
""",
    )

    native.genrule(
        name = "cacerts_archive",
        testonly = True,
        srcs = ["ca.crt"],
        outs = ["cacerts_archive.tar.zst"],
        cmd = "\n".join([
            "set -e",
            "dir=$$(mktemp -d)",
            "mkdir -p $$dir/usr/share/ca-certificates/test $$dir/usr/share/doc/ca-certificates",
            "cp $< $$dir/usr/share/ca-certificates/test/ca.crt",
            "echo copyright > $$dir/usr/share/doc/ca-certificates/copyright",
            "$(BSDTAR_BIN) -cf $@ --zstd -C $$dir ./usr",
            "rm -r $$dir",
        ]),
        toolchains = ["@bsd_tar_toolchains//:resolved_toolchain"],
    )
    cacerts(
        name = "cacerts",
        testonly = True,
        mode = "0600",
        package = ":cacerts_archive",
        time = "3",
    )
    assert_tar_mtree(
        name = "cacerts_test",
        actual = ":cacerts",
        expected = """\
#mtree
./etc time=3.0 mode=755 gid=0 uid=0 type=dir
./etc/ssl time=3.0 mode=755 gid=0 uid=0 type=dir
./etc/ssl/certs time=3.0 mode=755 gid=0 uid=0 type=dir
./etc/ssl/certs/ca-certificates.crt time=3.0 mode=600 gid=0 uid=0 type=file size=1188
./usr time=3.0 mode=755 gid=0 uid=0 type=dir
./usr/share time=3.0 mode=755 gid=0 uid=0 type=dir
./usr/share/doc time=3.0 mode=755 gid=0 uid=0 type=dir
./usr/share/doc/ca-certificates time=3.0 mode=755 gid=0 uid=0 type=dir
./usr/share/doc/ca-certificates/copyright time=3.0 mode=600 gid=0 uid=0 type=file size=10
""",
    )

    java_keystore(
        name = "java_keystore",
        certificates = ["ca.crt"],
        mode = "0600",
        time = "4",
    )
    assert_tar_mtree(
        name = "java_keystore_test",
        actual = ":java_keystore",
        expected = """\
#mtree
./etc time=4.0 mode=755 gid=0 uid=0 type=dir
./etc/ssl time=4.0 mode=755 gid=0 uid=0 type=dir
./etc/ssl/certs time=4.0 mode=755 gid=0 uid=0 type=dir
./etc/ssl/certs/java time=4.0 mode=755 gid=0 uid=0 type=dir
./etc/ssl/certs/java/cacerts time=4.0 mode=600 gid=0 uid=0 type=file size=927
""",
    )

    java_keystore(
        name = "java_keystore_pkcs12",
        certificates = ["ca.crt"],
        format = "pkcs12",
    )
    assert_tar_mtree(
        name = "java_keystore_pkcs12_test",
        actual = ":java_keystore_pkcs12",
        expected = """\
#mtree
./etc time=0.0 mode=755 gid=0 uid=0 type=dir
./etc/ssl time=0.0 mode=755 gid=0 uid=0 type=dir
./etc/ssl/certs time=0.0 mode=755 gid=0 uid=0 type=dir
./etc/ssl/certs/java time=0.0 mode=755 gid=0 uid=0 type=dir
./etc/ssl/certs/java/cacerts time=0.0 mode=644 gid=0 uid=0 type=file size=1257
""",
    )
