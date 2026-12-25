"unit tests for resolving apt.install tags"

load("@bazel_skylib//lib:unittest.bzl", "analysistest", "asserts", "unittest")
load("//apt:extensions.bzl", "compute_package_repo_modes")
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
        "strict_dependencies": False,
        "suites": [],
    }
    attrs.update(kwargs)
    return struct(packages = packages, **attrs)

def _resolve(suites, installs, warnings = None):
    """Resolves installs from a dict of suite name to (architectures, packages)."""
    return _resolve_all(suites, installs, warnings).glock

def _resolve_all(suites, installs, warnings = None):
    glock = lockfile.empty(struct())
    repo = deb_repository.new()
    for (suite, (architectures, packages)) in suites.items():
        glock.add_source(suite, ["deb"], ["https://example.com"], ["main"], architectures)
        repo.parse_package_index("\n".join(packages), ["https://example.com"], suite)

    (roots, dependency_set_mergedusr) = resolve_installs(
        resolver = dependency_resolver.new(repo),
        glock = glock,
        installs = installs,
        report_progress = lambda message: None,
        warn = (warnings if warnings != None else []).append,
    )
    return struct(
        dependency_set_mergedusr = dependency_set_mergedusr,
        glock = glock,
        roots = roots,
    )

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

def _include_transitive_test(ctx):
    env = unittest.begin(ctx)

    suites = {
        "stable": (["amd64"], [
            _package("app", "amd64", depends = "libfoo"),
            _package("libfoo", "amd64", depends = "libbar"),
            _package("libbar", "amd64"),
        ]),
    }

    glock = _resolve(suites, [_install(["app"], include_transitive = False)])
    asserts.equals(env, ["/stable/app:amd64=1.0"], glock.packages().keys())
    asserts.equals(env, [], glock.packages()["/stable/app:amd64=1.0"]["depends_on"])

    # The order in which a package is requested with and without its
    # dependencies does not matter.
    installs = [
        _install(["app"]),
        _install(["libfoo"], dependency_set = "other", include_transitive = False),
    ]
    for order in [installs, reversed(installs)]:
        packages = _resolve(suites, order).packages()
        asserts.equals(env, 3, len(packages))
        asserts.equals(
            env,
            ["/stable/libbar:amd64=1.0"],
            packages["/stable/libfoo:amd64=1.0"]["depends_on"],
        )

    return unittest.end(env)

include_transitive_test = unittest.make(_include_transitive_test)

def _mixed_mergedusr_test(ctx):
    env = unittest.begin(ctx)

    suites = {
        "stable": (["amd64"], [
            _package("app", "amd64", depends = "libfoo"),
            _package("tool", "amd64", depends = "libfoo"),
            _package("libfoo", "amd64", depends = "libbar"),
            _package("libbar", "amd64"),
        ]),
    }

    # The repository of the set only refers to the merged variant of each package, so
    # that has to exist for the packages of every install, whichever comes first.
    installs = [
        _install(["app", "libfoo"]),
        _install(["tool", "libfoo"], mergedusr = True),
    ]
    for order in [installs, reversed(installs)]:
        result = _resolve_all(suites, order)
        asserts.equals(env, {"set": True}, result.dependency_set_mergedusr)
        modes = compute_package_repo_modes(result.glock.packages(), result.roots)
        asserts.equals(
            env,
            {"/stable/{}:amd64=1.0".format(name): {True: True} for name in ["app", "libbar", "libfoo", "tool"]},
            {key: modes[key] for key in sorted(modes.keys())},
        )

    # Another set, and installs without a set, keep their own mode.
    result = _resolve_all(suites, installs + [
        _install(["libbar"], dependency_set = "other"),
        _install(["libfoo"], dependency_set = ""),
    ])
    asserts.equals(env, {"other": False, "set": True}, result.dependency_set_mergedusr)
    modes = compute_package_repo_modes(result.glock.packages(), result.roots)
    asserts.equals(env, {True: True}, modes["/stable/app:amd64=1.0"])
    asserts.equals(env, [False, True], sorted(modes["/stable/libfoo:amd64=1.0"].keys()))
    asserts.equals(env, [False, True], sorted(modes["/stable/libbar:amd64=1.0"].keys()))

    return unittest.end(env)

mixed_mergedusr_test = unittest.make(_mixed_mergedusr_test)

_UNMET_SUITES = {"stable": (["amd64"], [
    _package("app", "amd64", depends = "libfoo"),
    _package("libfoo", "amd64", depends = "missing"),
])}

def _unmet_dependencies_test(ctx):
    env = unittest.begin(ctx)

    warnings = []
    glock = _resolve(_UNMET_SUITES, [_install(["app"])], warnings)
    asserts.equals(env, 2, len(glock.packages()))
    asserts.true(env, warnings and "could not be resolved for app: missing" in warnings[0], str(warnings))

    # Nothing is missing.
    warnings = []
    _resolve(
        {"stable": (["amd64"], [_package("app", "amd64")])},
        [_install(["app"], strict_dependencies = True)],
        warnings,
    )
    asserts.equals(env, [], warnings)

    return unittest.end(env)

unmet_dependencies_test = unittest.make(_unmet_dependencies_test)

# Each of these fails, which only an analysis test can check.
_FAILURES = {
    "strict_dependencies": (
        _UNMET_SUITES,
        [_install(["app"], strict_dependencies = True)],
        "could not be resolved for app: missing",
    ),
    "unknown_suite": (
        {"stable": (["amd64"], [_package("app", "amd64")]), "updates": (["amd64"], [])},
        [_install(["app"], suites = ["stable", "stabel"])],
        "unknown suite(s) [stabel]. The configured suites are [stable, updates]",
    ),
}

def _failing_resolve_impl(ctx):
    (suites, installs, _) = _FAILURES[ctx.attr.case]
    _resolve(suites, installs)

_failing_resolve = rule(
    implementation = _failing_resolve_impl,
    attrs = {"case": attr.string()},
)

def _failure_test_impl(ctx):
    env = analysistest.begin(ctx)
    asserts.expect_failure(env, _FAILURES[ctx.attr.case][2])
    return analysistest.end(env)

_failure_test = analysistest.make(
    _failure_test_impl,
    attrs = {"case": attr.string()},
    expect_failure = True,
)

def install_resolver_tests():
    """Tests for `resolve_installs`."""
    mixed_mergedusr_test(name = _TEST_SUITE_PREFIX + "mixed_mergedusr")
    unmet_dependencies_test(name = _TEST_SUITE_PREFIX + "unmet_dependencies")
    for case in _FAILURES:
        _failing_resolve(
            name = "_install_resolver_" + case,
            case = case,
            tags = ["manual"],
        )
        _failure_test(
            name = _TEST_SUITE_PREFIX + case,
            case = case,
            target_under_test = ":_install_resolver_" + case,
        )
    default_architectures_test(name = _TEST_SUITE_PREFIX + "default_architectures")
    include_transitive_test(name = _TEST_SUITE_PREFIX + "include_transitive")
