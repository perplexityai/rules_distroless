"unit tests for resolving apt.install tags"

load("@bazel_skylib//lib:unittest.bzl", "asserts", "unittest")
load("//apt/private:apt_deb_repository.bzl", "deb_repository")
load("//apt/private:apt_dep_resolver.bzl", "dependency_resolver")
load("//apt/private:install_resolver.bzl", "resolve_installs")
load("//apt/private:lockfile.bzl", "lockfile")

_TEST_SUITE_PREFIX = "install_resolver/"

def _package(name, architecture, depends = ""):
    return """\
Package: {name}
Version: 1.0
Architecture: {architecture}
Depends: {depends}
Filename: {name}.deb
SHA256: 00
Size: 1
""".format(name = name, architecture = architecture, depends = depends)

def _install(packages, **kwargs):
    attrs = {
        "dependency_set": "set",
        "include_transitive": True,
        "mergedusr": False,
        "suites": [],
    }
    attrs.update(kwargs)
    return struct(packages = packages, **attrs)

def _resolve(suites, installs):
    """Resolves installs from a dict of suite name to (architectures, packages)."""
    glock = lockfile.empty(struct())
    repo = deb_repository.new()
    for (suite, (architectures, packages)) in suites.items():
        glock.add_source(suite, ["deb"], ["https://example.com"], ["main"], architectures)
        repo.parse_package_index("\n".join(packages), ["https://example.com"], suite)

    resolve_installs(
        resolver = dependency_resolver.new(repo),
        glock = glock,
        installs = installs,
        report_progress = lambda message: None,
    )
    return glock

def _default_architectures_test(ctx):
    env = unittest.begin(ctx)

    # No source has to provide amd64.
    glock = _resolve(
        {"stable": (["arm64"], [_package("foo", "arm64")])},
        [_install(["foo"])],
    )
    asserts.equals(env, ["/stable/foo:arm64=1.0"], glock.packages().keys())

    # Each architecture can come from its own suite.
    glock = _resolve(
        {
            "stable": (["amd64"], [_package("foo", "amd64")]),
            "ports": (["arm64", "riscv64"], [
                _package("foo", "arm64"),
                _package("foo", "riscv64"),
            ]),
            "unrelated": (["s390x"], []),
        },
        [_install(["foo"])],
    )
    asserts.equals(
        env,
        ["amd64", "arm64", "riscv64"],
        sorted(glock.dependency_sets()["set"]["sets"].keys()),
    )

    # The install limits the suites.
    glock = _resolve(
        {
            "stable": (["amd64"], [_package("foo", "amd64")]),
            "ports": (["arm64"], [_package("foo", "arm64")]),
        },
        [_install(["foo"], suites = ["ports"])],
    )
    asserts.equals(env, ["/ports/foo:arm64=1.0"], glock.packages().keys())

    return unittest.end(env)

default_architectures_test = unittest.make(_default_architectures_test)

def install_resolver_tests():
    default_architectures_test(name = _TEST_SUITE_PREFIX + "default_architectures")
