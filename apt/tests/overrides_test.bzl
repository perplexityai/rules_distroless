"unit tests for overrides"

load("@bazel_skylib//lib:unittest.bzl", "asserts", "unittest")
load("//apt/private:hub_repository.bzl", "hub")
load("//apt/private:overrides.bzl", "overrides")

def _set(name, module = "root", **architectures):
    return struct(name = name, module = module, packages = {
        architecture: {package: {"version": version} for package, version in packages.items()}
        for architecture, packages in architectures.items()
    })

def _override(package, version, debs, module = "root", sets = []):
    return struct(module = module, is_root = module == "root", sets = sets, package = package, version = version, debs = debs)

def _require(packages, module = "root", sets = []):
    return struct(module = module, is_root = module == "root", sets = sets, packages = packages)

_BOTH = {"amd64": "//:a_amd64", "arm64": "//:a_arm64"}

def _applies_test(ctx):
    env = unittest.begin(ctx)
    result = overrides.resolve(
        [
            _set("one", amd64 = {"a": "1", "b": "1"}, arm64 = {"a": "1"}),
            _set("other_version", amd64 = {"a": "2"}),
            _set("dep", module = "dep", amd64 = {"a": "1", "b": "1"}),
        ],
        [
            _override("a", "1", {"amd64": "//:dep"}, module = "dep"),
            _override("a", "1", _BOTH),
            _override("a", "2", {"amd64": "//:a2"}, sets = ["other_version"]),
            # Not for the package sets of the root module.
            _override("b", "1", {"amd64": "//:b"}, module = "dep"),
        ],
        [_require(["a", "not-there"]), _require(["b"], module = "dep")],
    )
    asserts.equals(env, None, result.error)
    asserts.equals(env, {
        "one": {"amd64": {"a": "//:a_amd64"}, "arm64": {"a": "//:a_arm64"}},
        "other_version": {"amd64": {"a": "//:a2"}},
        # The root module has precedence.
        "dep": {"amd64": {"a": "//:a_amd64", "b": "//:b"}},
    }, {name: s.debs for name, s in result.sets.items()})
    asserts.equals(env, {"one": [], "other_version": [], "dep": []}, {name: s.problems for name, s in result.sets.items()})
    return unittest.end(env)

applies_test = unittest.make(_applies_test)

def _problems_test(ctx):
    env = unittest.begin(ctx)
    sets = [_set("one", amd64 = {"a": "1"}, arm64 = {"a": "1+b1"}), _set("two", amd64 = {"b": "1"})]
    amd64 = _override("a", "1", {"amd64": "//:a"})
    arm64 = _override("a", "1+b1", {"arm64": "//:a"})
    for title, tags, requirements, one, two in [
        ("each architecture has its version", [amd64, arm64], [_require(["a"])], [], []),
        ("no override", [], [_require(["a"])], ["a 1 for amd64 needs an override", "a 1+b1 for arm64 needs an override"], []),
        ("one architecture has none", [amd64], [_require(["a"])], ["a 1+b1 for arm64 needs an override"], []),
        ("requirement for another set", [], [_require(["a"], sets = ["two"])], [], []),
        (
            "other version",
            [_override("a", "0", _BOTH, sets = ["one"])],
            [],
            ["the override of a 0 is not used, because the lockfiles have 1, 1+b1"],
            [],
        ),
        (
            "not installed",
            [_override("c", "1", _BOTH)],
            [],
            ["the override of c 1 is not used, because no lockfile has the package"],
            ["the override of c 1 is not used, because no lockfile has the package"],
        ),
        (
            "missing architecture",
            [_override("a", "1", {"arm64": "//:a"})],
            [],
            [
                "the override of a 1 has no package for amd64",
                "the override of a 1 is not used for arm64, because the lockfile has 1+b1",
            ],
            [],
        ),
        (
            "one architecture has another version",
            [_override("a", "1", _BOTH)],
            [],
            ["the override of a 1 is not used for arm64, because the lockfile has 1+b1"],
            [],
        ),
        ("another override has the other version", [_override("a", "1", _BOTH), arm64], [], [], []),
        ("the override is not for the other architecture", [amd64], [], [], []),
        ("two overrides", [amd64, amd64], [], ["the override of a 1 for amd64 is there twice"], []),
    ]:
        result = overrides.resolve(sets, tags, requirements)
        asserts.equals(env, None, result.error, title)
        asserts.equals(env, one, result.sets["one"].problems, title)
        asserts.equals(env, two, result.sets["two"].problems, title)

    # An update of one package set must not lose the replacement, even if another still uses it.
    result = overrides.resolve(
        [_set("old", amd64 = {"a": "1"}), _set("updated", amd64 = {"a": "2"})],
        [_override("a", "1", _BOTH)],
        [],
    )
    asserts.equals(env, [
        [],
        ["the override of a 1 is not used for amd64, because the lockfile has 2"],
    ], [s.problems for s in result.sets.values()])

    # The package may be in the lockfile that does not exist yet.
    new = struct(name = "new", module = "root", packages = None)
    result = overrides.resolve(sets + [new], [_override("c", "1", _BOTH)], [_require(["c"])])
    asserts.equals(env, [[], [], []], [s.problems for s in result.sets.values()])
    result = overrides.resolve([_set("one", amd64 = {"a": "2"}), new], [_override("a", "1", _BOTH)], [])
    asserts.equals(env, [
        ["the override of a 1 is not used for amd64, because the lockfile has 2"],
        [],
    ], [s.problems for s in result.sets.values()])
    return unittest.end(env)

problems_test = unittest.make(_problems_test)

def _unknown_sets_test(ctx):
    env = unittest.begin(ctx)
    sets = [_set("one", amd64 = {"a": "1"})]
    for tags, requirements, message in [
        ([_override("a", "1", _BOTH, sets = ["one", "typo"])], [], "sets \"typo\", but there are none with that name"),
        ([], [_require(["a"], sets = ["typo"])], "there are none with that name"),
        ([_override("a", "1", _BOTH, module = "dep", sets = ["one"])], [], "only the root module can change"),
    ]:
        error = overrides.resolve(sets, tags, requirements).error
        asserts.true(env, message in (error or ""), "{} is not in {}".format(message, error))
    return unittest.end(env)

unknown_sets_test = unittest.make(_unknown_sets_test)

def _build_file_test(ctx):
    env = unittest.begin(ctx)
    lock = {
        "layers": [{"name": "default", "packages": {"amd64": ["s/a:amd64=1", "s/b:amd64=1"]}}],
        "packages": {
            "s/{}:amd64=1".format(name): {"architecture": "amd64", "name": name, "version": "1"}
            for name in ["a", "b"]
        },
    }

    def build(problems = []):
        return hub.arch_build(struct(
            allow_overwrites = [],
            compress = "none",
            conflict_policy = "fail",
            overrides = json.encode({"amd64": {"a": "@@//patched:a"}, "arm64": {"b": "@@//patched:b"}}),
            problems = problems,
            set_name = "set",
        ), lock, "amd64")

    aliases = {}
    for block in build().split("\n\n"):
        if block.startswith("alias("):
            _, name, _, actual = block.split("\"")[:4]
            aliases[name] = actual
    asserts.equals(env, {
        "a.deb": "@@//patched:a",
        "a.original.deb": "@set_amd64//:a.deb",
        "b.deb": "@set_amd64//:b.deb",
    }, aliases)

    # No target for the packages may exist, or an image could have the original package.
    failed = build(problems = ["a needs an override"])
    asserts.true(env, "fail(\"The package set set cannot be used:\\n  - a needs an override\")" in failed, failed)
    asserts.false(env, "alias(" in failed or "rootfs" in failed, failed)
    return unittest.end(env)

build_file_test = unittest.make(_build_file_test)

def overrides_tests():
    applies_test(name = "overrides/applies")
    problems_test(name = "overrides/problems")
    unknown_sets_test(name = "overrides/unknown_sets")
    build_file_test(name = "overrides/build_file")
