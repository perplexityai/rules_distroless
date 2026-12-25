"unit tests for the lockfile"

load("@bazel_skylib//lib:unittest.bzl", "asserts", "unittest")
load("//private:lockfile.bzl", "lockfile")

def _parse_test(ctx):
    env = unittest.begin(ctx)
    for content, error in {
        "": "x is empty",
        "[]": "x is not a lockfile of rules_distroless 2",
        "not JSON": "x is not a lockfile of rules_distroless 2",
        "{}\n": "x is empty",
        # rules_distroless 1
        '{"packages": [], "version": 2}': "x is not a lockfile of rules_distroless 2",
        '{"kind": "distroless-lock", "version": 3}': "x has version 3, but this version of rules_distroless needs 2",
    }.items():
        result = lockfile.parse(content, "x")
        asserts.equals(env, None, result.lock)
        asserts.equals(env, error, result.error)

    result = lockfile.parse('{"kind": "distroless-lock", "version": 2}', "x")
    asserts.equals(env, None, result.error)
    asserts.equals(env, 2, result.lock["version"])
    return unittest.end(env)

parse_test = unittest.make(_parse_test)

def _packages_test(ctx):
    env = unittest.begin(ctx)

    def package(name, architecture, *depends_on):
        return {"architecture": architecture, "depends_on": depends_on, "name": name}

    lock = {"packages": {
        "s/c:amd64=1": package("c", "amd64", "s/a:amd64=1"),
        # a and b depend on each other.
        "s/a:amd64=1": package("a", "amd64", "s/b:amd64=1"),
        "s/b:amd64=1": package("b", "amd64", "s/a:amd64=1"),
        "s/d:amd64=1": package("d", "amd64"),
        "s/a:arm64=1": package("a", "arm64"),
    }}
    asserts.equals(env, ["amd64", "arm64"], lockfile.architectures(lock))

    packages = lockfile.packages(lock, "amd64")
    asserts.equals(env, ["a", "b", "c", "d"], packages.keys())
    asserts.equals(env, {
        "a": ["a", "b"],
        "b": ["a", "b"],
        "c": ["a", "b", "c"],
        "d": ["d"],
    }, lockfile.closures(packages, lock))
    asserts.equals(env, {"a": ["a"]}, lockfile.closures(lockfile.packages(lock, "arm64"), lock))
    return unittest.end(env)

packages_test = unittest.make(_packages_test)

def lockfile_tests():
    parse_test(name = "lockfile/parse")
    packages_test(name = "lockfile/packages")
