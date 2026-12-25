"tests for dpkg_status"

load("//apt/private:dpkg_status.bzl", "dpkg_status")
load("//distroless/tests:asserts.bzl", "assert_tar_listing")
load("//distroless/tests:fixtures.bzl", "tar_fixture")

_TEST_SUITE_PREFIX = "dpkg_status/"

def dpkg_status_tests():
    """Defines the dpkg_status tests."""

    # Test with single control archive
    tar_fixture(
        name = "_dpkg_status_single_data",
        out = "dpkg_status_single.tar",
        files = {
            "./control": """\
Package: test-package
Version: 1.0.0
Architecture: amd64
Maintainer: Test <test@example.com>
Description: A test package
""",
        },
    )

    dpkg_status(
        name = "_dpkg_status_single_layer",
        controls = [":_dpkg_status_single_data"],
    )

    assert_tar_listing(
        name = _TEST_SUITE_PREFIX + "single",
        actual = ":_dpkg_status_single_layer",
        expected = """\
./var/lib/dpkg/status
""",
    )

    # Test with multiple control archives (merge behavior)
    tar_fixture(
        name = "_dpkg_status_multi_data1",
        out = "dpkg_status_multi1.tar",
        files = {
            "./control": """\
Package: package1
Version: 1.0
Architecture: amd64
maintainer: Test <test@example.com>
Description: Package 1
""",
        },
    )

    tar_fixture(
        name = "_dpkg_status_multi_data2",
        out = "dpkg_status_multi2.tar",
        files = {
            "./control": """\
Package: package2
Version: 2.0
Architecture: amd64
Maintainer: Test <test@example.com>
Description: Package 2
""",
        },
    )

    dpkg_status(
        name = "_dpkg_status_multi_layer",
        controls = [":_dpkg_status_multi_data1", ":_dpkg_status_multi_data2"],
    )

    assert_tar_listing(
        name = _TEST_SUITE_PREFIX + "merge_multiple",
        actual = ":_dpkg_status_multi_layer",
        expected = """\
./var/lib/dpkg/status
""",
    )
