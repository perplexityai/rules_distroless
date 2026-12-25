"unit tests for pkgconfig"

load("@bazel_skylib//lib:unittest.bzl", "asserts", "unittest")
load("//sysroot/private:pkgconfig.bzl", "pkgconfig")

_TEST_SUITE_PREFIX = "pkgconfig/"

def _parse(content):
    return pkgconfig(struct(read = lambda _path: content), "test.pc")

def _pkgconfig_test(ctx):
    env = unittest.begin(ctx)

    parsed = _parse("""\
# comment
prefix=/usr
includedir=${prefix}/include
libdir=${prefix}/lib/x86_64-linux-gnu

Name: hiredis
Description: a = b
Libs: -L${libdir} -lhiredis -pthread
Libs.private: -lssl -lz
Cflags: -I${includedir}/hiredis -D_FILE_OFFSET_BITS=64
""")
    asserts.equals(env, ["libhiredis", "libssl"], parsed.libnames)
    asserts.equals(env, ["/usr/lib/x86_64-linux-gnu"], parsed.link_paths)
    asserts.equals(env, ["-Wl,-rpath=/usr/lib/x86_64-linux-gnu", "-pthread"], parsed.linkopts)
    asserts.equals(env, ["/usr/include/hiredis", "/usr/include"], parsed.includes)
    asserts.equals(env, ["_FILE_OFFSET_BITS=64"], parsed.defines)

    # Any spacing around separators and between flags is valid, and `Name` may be missing.
    spaced = _parse("""\
prefix = /usr
libdir = ${prefix}/lib
includedir = ${prefix}/include
Libs:-L${libdir}  -lfoo\t-pthread
Cflags : -I${includedir}/foo
""")
    asserts.equals(env, ["libfoo"], spaced.libnames)
    asserts.equals(env, ["/usr/lib"], spaced.link_paths)
    asserts.equals(env, ["-Wl,-rpath=/usr/lib", "-pthread"], spaced.linkopts)
    asserts.equals(env, ["/usr/include/foo"], spaced.includes)

    return unittest.end(env)

pkgconfig_test = unittest.make(_pkgconfig_test)

def pkgconfig_tests():
    pkgconfig_test(name = _TEST_SUITE_PREFIX + "parse")
