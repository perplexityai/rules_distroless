"unit tests for the BUILD files of packages"

load("@bazel_skylib//lib:unittest.bzl", "asserts", "unittest")
load("//sysroot/private:deb_import.bzl", "uses_libc_template")

_TEST_SUITE_PREFIX = "deb_import/"

def _uses_libc_template_test(ctx):
    env = unittest.begin(ctx)

    # Names of `-dev` packages in Debian and Ubuntu, without that suffix.
    for name in [
        "libc++",
        "libc++-19",
        "libc++abi-19",
        "libc0.1",
        "libc0.3",
        "libc6",
        "libc6-i386",
        "libc6.1",
        "libgcc-12",
        "libstdc++-12",
        "linux-libc",
    ]:
        asserts.true(env, uses_libc_template(name), name)

    for name in [
        "libc-ares",
        "libc3p0-java",
        "libcairo2",
        "libcap",
        "libclang-19",
        "libcrypt",
        "libcurl4-openssl",
        "libcups2",
        "libc60",
        "musl",
        "zlib1g",
    ]:
        asserts.false(env, uses_libc_template(name), name)

    return unittest.end(env)

uses_libc_template_test = unittest.make(_uses_libc_template_test)

def deb_import_tests():
    uses_libc_template_test(name = _TEST_SUITE_PREFIX + "uses_libc_template")
