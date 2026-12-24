"unit tests for the validation of apt.package_override tags"

load("@bazel_skylib//lib:unittest.bzl", "asserts", "unittest")
load("//apt/private:package_overrides.bzl", "package_overrides")

_TEST_SUITE_PREFIX = "package_overrides/"

def _override(package, version = "1.0"):
    return struct(bzl = "//:{}.bzl".format(package), package = package, version = version)

def _module(name, overrides, is_root = False):
    return struct(is_root = is_root, name = name, tags = struct(package_override = overrides))

def _assert_error(env, expected, actual):
    asserts.true(env, actual != None and expected in actual, "expected '{}' in '{}'".format(expected, actual))

def _collect_test(ctx):
    env = unittest.begin(ctx)

    foo = _override("foo")
    bar = _override("bar")
    asserts.equals(
        env,
        ({"bar": bar, "foo": foo}, None),
        package_overrides.collect([_module("root", [foo, bar], is_root = True), _module("dep", [])]),
    )

    (_, error) = package_overrides.collect([_module("root", [], is_root = True), _module("dep", [foo])], root_only = True)
    _assert_error(env, "was declared in module 'dep'", error)

    (_, error) = package_overrides.collect([_module("root", [foo, _override("foo", "2.0")], is_root = True)])
    _assert_error(env, "more than once for 'foo'", error)

    return unittest.end(env)

def _check_test(ctx):
    env = unittest.begin(ctx)

    packages = [
        "/bookworm/foo:amd64=1.0",
        "/bookworm/foo:arm64=1.0",
        "/bookworm/foo-dev:amd64=3.0",
        "/bookworm/bar:amd64=1:2.0-1+b1",
    ]
    asserts.equals(env, None, package_overrides.check(packages, {}))
    asserts.equals(env, None, package_overrides.check(packages, {
        "bar": _override("bar", "1:2.0-1+b1"),
        "foo": _override("foo"),
    }))

    # A security suite has a newer version for one architecture.
    _assert_error(
        env,
        "for 'foo' replaces version 1.0, but 1.1 was resolved for arm64",
        package_overrides.check(packages + ["/bookworm-security/foo:arm64=1.1"], {"foo": _override("foo")}),
    )

    _assert_error(
        env,
        "no dependency set installs: baz, qux.",
        package_overrides.check(packages, {name: _override(name) for name in ["qux", "foo", "baz"]}),
    )

    return unittest.end(env)

def _required_test(ctx):
    env = unittest.begin(ctx)

    packages = ["/bookworm/foo:amd64=1.0", "/bookworm/bar:amd64=1.0"]
    _assert_error(
        env,
        "foo 1.0 (amd64) is installed without an apt.package_override",
        package_overrides.check(packages, {"bar": _override("bar")}, required = ["foo"]),
    )
    asserts.equals(env, None, package_overrides.check(packages, {"foo": _override("foo")}, required = ["foo"]))

    # Required only if it is installed.
    asserts.equals(env, None, package_overrides.check(packages, {}, required = ["baz"]))

    return unittest.end(env)

def _collect_library_test(ctx):
    env = unittest.begin(ctx)

    root = _override("foo", "root")
    library = _override("foo", "library")
    bar = _override("bar")

    # A library can override packages, and the root module wins. The order of the
    # modules does not matter.
    asserts.equals(
        env,
        ({"foo": library}, None),
        package_overrides.collect([_module("root", [], is_root = True), _module("dep", [library])]),
    )
    modules = [_module("root", [root], is_root = True), _module("dep", [library, bar]), _module("other", [library])]
    for order in [modules, reversed(modules)]:
        (overrides, error) = package_overrides.collect(order)
        asserts.equals(env, None, error)
        asserts.equals(env, {"bar": bar, "foo": root}, {key: overrides[key] for key in sorted(overrides)})

    # Without the root module, there is no right choice.
    (_, error) = package_overrides.collect([_module("root", [], is_root = True), _module("dep", [library]), _module("other", [library])])
    _assert_error(env, "for 'foo' is declared by the modules 'dep' and 'other'", error)

    (_, error) = package_overrides.collect([_module("dep", [library, library])])
    _assert_error(env, "more than once for 'foo'", error)

    return unittest.end(env)

collect_library_test = unittest.make(_collect_library_test)
collect_test = unittest.make(_collect_test)
check_test = unittest.make(_check_test)
required_test = unittest.make(_required_test)

def package_overrides_tests():
    collect_library_test(name = _TEST_SUITE_PREFIX + "collect_library")
    collect_test(name = _TEST_SUITE_PREFIX + "collect")
    check_test(name = _TEST_SUITE_PREFIX + "check")
    required_test(name = _TEST_SUITE_PREFIX + "required")
