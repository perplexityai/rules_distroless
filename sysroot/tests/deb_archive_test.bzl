"unit tests for deb_archive"

load("@bazel_skylib//lib:unittest.bzl", "asserts", "unittest")
load("//sysroot/private:deb_archive.bzl", "normalize_contents")

def _normalize_contents_test(ctx):
    env = unittest.begin(ctx)
    asserts.equals(env, [
        struct(path = "usr/lib/liba.so.1", size = 12, symlink = None, hardlink = None),
        struct(path = "usr/lib/liba.so", size = 0, symlink = "./liba.so.1", hardlink = None),
        struct(path = "usr/lib/liba-alias.so", size = 0, symlink = None, hardlink = "usr/lib/liba.so.1"),
        struct(path = "usr/lib/libb.so", size = 0, symlink = "/usr/lib/liba.so.1", hardlink = None),
    ], normalize_contents([
        {"mode": "0755", "path": "usr/lib", "type": "directory"},
        {"mode": "0644", "path": "usr/lib/liba.so.1", "size": 12, "type": "file"},
        {"link": "./liba.so.1", "path": "usr/lib/liba.so", "type": "symlink"},
        {"link": "/usr/lib/liba.so.1", "path": "usr/lib/liba-alias.so", "type": "hardlink"},
        {"link": "/usr/lib/liba.so.1", "path": "usr/lib/libb.so", "type": "symlink"},
    ]))
    return unittest.end(env)

normalize_contents_test = unittest.make(_normalize_contents_test)

def deb_archive_tests():
    normalize_contents_test(name = "deb_archive/normalize_contents")
