"tests for locale"

load("//distroless:defs.bzl", "locale")
load("//distroless/tests:asserts.bzl", "assert_tar_listing")
load("//distroless/tests:fixtures.bzl", "tar_fixture")

_TEST_SUITE_PREFIX = "locale/"

def locale_tests():
    """Defines the locale tests."""

    # Test basic locale extraction
    tar_fixture(
        name = "_locale_data_basic",
        out = "locale_basic.tar",
        files = {
            "./usr/lib/locale/C.utf8/LC_COLLATE/COLLATE": "collate_data\n",
            "./usr/share/doc/libc-bin/copyright": "LICENSE\n",
        },
    )

    locale(
        name = "_locale_basic_layer",
        package = ":_locale_data_basic",
        charset = "C.utf8",
    )

    assert_tar_listing(
        name = _TEST_SUITE_PREFIX + "basic_extraction",
        actual = ":_locale_basic_layer",
        expected = """\
./usr/
./usr/lib/
./usr/lib/locale/
./usr/lib/locale/C.utf8/
./usr/lib/locale/C.utf8/LC_COLLATE/
./usr/lib/locale/C.utf8/LC_COLLATE/COLLATE
./usr/share/
./usr/share/doc/
./usr/share/doc/libc-bin/
./usr/share/doc/libc-bin/copyright
""",
    )

    # Packages can have any compression
    tar_fixture(
        name = "_locale_data_zstd",
        out = "locale_zstd.tar.zst",
        compress = "zstd",
        files = {
            "./usr/lib/locale/C.utf8/LC_COLLATE/COLLATE": "collate_data\n",
            "./usr/lib/locale/en_US.utf8/LC_COLLATE/COLLATE": "en_collate\n",
            "./usr/share/doc/libc-bin/copyright": "LICENSE\n",
        },
    )

    locale(
        name = "_locale_zstd_layer",
        package = ":_locale_data_zstd",
        charset = "C.utf8",
    )

    assert_tar_listing(
        name = _TEST_SUITE_PREFIX + "zstd",
        actual = ":_locale_zstd_layer",
        expected = """\
./usr/
./usr/lib/
./usr/lib/locale/
./usr/lib/locale/C.utf8/
./usr/lib/locale/C.utf8/LC_COLLATE/
./usr/lib/locale/C.utf8/LC_COLLATE/COLLATE
./usr/share/
./usr/share/doc/
./usr/share/doc/libc-bin/
./usr/share/doc/libc-bin/copyright
""",
    )

    # Test locale with multiple character sets (keeps only specified one)
    tar_fixture(
        name = "_locale_data_multi",
        out = "locale_multi.tar",
        files = {
            "./usr/lib/locale/C.utf8/LC_COLLATE/COLLATE": "utf8_collate\n",
            "./usr/lib/locale/en_US.UTF-8/LC_COLLATE/COLLATE": "en_collate\n",
            "./usr/lib/locale/de_DE.UTF-8/LC_COLLATE/COLLATE": "de_collate\n",
            "./usr/share/doc/libc-bin/copyright": "COPYRIGHT\n",
        },
    )

    locale(
        name = "_locale_en_us_layer",
        package = ":_locale_data_multi",
        charset = "en_US.UTF-8",
    )

    assert_tar_listing(
        name = _TEST_SUITE_PREFIX + "filtered_charset",
        actual = ":_locale_en_us_layer",
        expected = """\
./usr/
./usr/lib/
./usr/lib/locale/
./usr/lib/locale/en_US.UTF-8/
./usr/lib/locale/en_US.UTF-8/LC_COLLATE/
./usr/lib/locale/en_US.UTF-8/LC_COLLATE/COLLATE
./usr/share/
./usr/share/doc/
./usr/share/doc/libc-bin/
./usr/share/doc/libc-bin/copyright
""",
    )

    # Test locale with custom time parameter
    tar_fixture(
        name = "_locale_data_time",
        out = "locale_time.tar",
        files = {
            "./usr/lib/locale/C.utf8/LC_TIME/TIME": "time_data\n",
            "./usr/share/doc/libc-bin/copyright": "LICENSE\n",
        },
    )

    locale(
        name = "_locale_custom_time_layer",
        package = ":_locale_data_time",
        charset = "C.utf8",
        time = "1672560000",
    )

    assert_tar_listing(
        name = _TEST_SUITE_PREFIX + "custom_time",
        actual = ":_locale_custom_time_layer",
        expected = """\
./usr/
./usr/lib/
./usr/lib/locale/
./usr/lib/locale/C.utf8/
./usr/lib/locale/C.utf8/LC_TIME/
./usr/lib/locale/C.utf8/LC_TIME/TIME
./usr/share/
./usr/share/doc/
./usr/share/doc/libc-bin/
./usr/share/doc/libc-bin/copyright
""",
    )
