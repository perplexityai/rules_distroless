"tests for dpkg_statusd"

load("//apt/private:dpkg_statusd.bzl", "dpkg_statusd")
load("//distroless/tests:asserts.bzl", "assert_tar_listing")
load("//distroless/tests:fixtures.bzl", "tar_fixture")

_TEST_SUITE_PREFIX = "dpkg_statusd/"

def dpkg_statusd_tests():
    # Test basic dpkg_statusd with single package
    tar_fixture(
        name = "_dpkg_statusd_basic_data",
        out = "dpkg_statusd_basic.tar",
        files = {
            "./control": """\
Package: test-pkg
Version: 1.0.0
Architecture: amd64
Maintainer: Test <test@example.com>
Description: A test package
""",
            "./md5sums": """\
1234567890abcdef1234567890abcdef  /usr/bin/test
""",
        },
    )

    dpkg_statusd(
        name = "_dpkg_statusd_basic_layer",
        control = ":_dpkg_statusd_basic_data",
        package_name = "test-pkg",
    )

    assert_tar_listing(
        name = _TEST_SUITE_PREFIX + "basic",
        actual = ":_dpkg_statusd_basic_layer",
        expected = """\
./var/lib/dpkg/status.d/test-pkg
./var/lib/dpkg/status.d/test-pkg.md5sums
""",
    )
