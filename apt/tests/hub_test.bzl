"tests of the repositories that the module extension makes"

load("@apt_test//:defs.bzl", "LAYERS", "LOCK", "PACKAGES")
load("@apt_test_no_lock//:defs.bzl", NO_LOCK_LAYERS = "LAYERS", NO_LOCK_LOCK = "LOCK", NO_LOCK_PACKAGES = "PACKAGES")
load("@bazel_skylib//lib:unittest.bzl", "analysistest", "asserts", "unittest")
load("//distroless/tests:asserts.bzl", "assert_tar_listing")

def _defs_test(ctx):
    env = unittest.begin(ctx)
    asserts.equals(env, ["amd64", "arm64"], PACKAGES.keys())
    asserts.equals(env, {
        "gcc-10-base": "10.2.1-6",
        "libc6": "2.31-13+deb11u11",
        "libcrypt1": "1:4.4.18-4",
        "libgcc-s1": "10.2.1-6",
        "libtinfo6": "6.2+20201114-2+deb11u2",
        "media-types": "4.0.0",
        "netbase": "6.3",
    }, PACKAGES["arm64"])
    asserts.equals(env, ["layer_base", "layer_extra", "layer_default"], [layer.name for layer in LAYERS])
    asserts.equals(env, "distroless-lock", LOCK["kind"])

    # Without a lockfile, there is only a target to make it.
    asserts.equals(env, [], NO_LOCK_LAYERS)
    asserts.equals(env, {}, NO_LOCK_PACKAGES)
    asserts.equals(env, None, NO_LOCK_LOCK)
    return unittest.end(env)

defs_test = unittest.make(_defs_test)

def _files_test_impl(ctx):
    env = analysistest.begin(ctx)
    files = [
        file.short_path.partition("apt_test")[2]
        for file in analysistest.target_under_test(env)[DefaultInfo].files.to_list()
    ]
    asserts.equals(env, ctx.attr.expected, files)
    return analysistest.end(env)

def _rootfs_test_impl(ctx):
    env = analysistest.begin(ctx)
    action = analysistest.target_actions(env)[0]
    asserts.true(env, "--conflict-policy=fail" in action.argv, "conflicts must be errors by default")

    # Only the packages of one architecture.
    debs = [file.short_path for file in action.inputs.to_list() if file.extension == "deb"]
    asserts.equals(env, len(PACKAGES[ctx.attr.architecture]), len(debs))
    for deb in debs:
        asserts.true(env, "apt_test_{}/".format(ctx.attr.architecture) in deb, deb)
    return analysistest.end(env)

def _platform(architecture):
    return {"//command_line_option:platforms": str(Label("//apt/tests:linux_" + architecture))}

_ATTRS = {"architecture": attr.string(), "expected": attr.string_list()}

_files_amd64_test = analysistest.make(_files_test_impl, attrs = _ATTRS, config_settings = _platform("amd64"))
_files_arm64_test = analysistest.make(_files_test_impl, attrs = _ATTRS, config_settings = _platform("arm64"))
_rootfs_amd64_test = analysistest.make(_rootfs_test_impl, attrs = _ATTRS, config_settings = _platform("amd64"))
_rootfs_arm64_test = analysistest.make(_rootfs_test_impl, attrs = _ATTRS, config_settings = _platform("arm64"))

# buildifier: disable=function-docstring
def hub_tests():
    defs_test(name = "hub/defs")

    # An analysis test needs a rule, and not a source file.
    native.filegroup(
        name = "libc6_deb",
        srcs = ["@apt_test//libc6:deb"],
    )

    for architecture, files_test, rootfs_test in [
        ("amd64", _files_amd64_test, _rootfs_amd64_test),
        ("arm64", _files_arm64_test, _rootfs_arm64_test),
    ]:
        rootfs_test(
            name = "hub/{}/rootfs".format(architecture),
            architecture = architecture,
            target_under_test = "@apt_test//:rootfs",
        )
        for target, expected in {
            "@apt_test//:layer_extra": ["/{}/layer_extra.tar"],
            # In the order of the manifest, with the other packages at the end.
            "@apt_test//:layers": ["/{}/layer_base.tar", "/{}/layer_extra.tar", "/{}/layer_default.tar"],
            "@apt_test//libc6": ["_{}/" + name + ".deb" for name in ["gcc-10-base", "libc6", "libcrypt1", "libgcc-s1"]],
            ":libc6_deb": ["_{}/libc6.deb"],
        }.items():
            files_test(
                name = "hub/{}/{}".format(architecture, target.split(":")[-1].split("/")[-1]),
                expected = [path.format(architecture) for path in expected],
                target_under_test = target,
            )

        assert_tar_listing(
            name = "hub/{}/dpkg_status_listing".format(architecture),
            actual = "@apt_test//{}:dpkg_status".format(architecture),
            expected = """\
./var/
./var/lib/
./var/lib/dpkg/
./var/lib/dpkg/status
""",
        )
        assert_tar_listing(
            name = "hub/{}/layer_extra_listing".format(architecture),
            actual = "@apt_test//{}:layer_extra".format(architecture),
            expected = """\
./etc/
./etc/ethertypes
./etc/protocols
./etc/rpc
./etc/services
./usr/
./usr/share/
./usr/share/doc/
./usr/share/doc/netbase/
./usr/share/doc/netbase/changelog.gz
./usr/share/doc/netbase/copyright
""",
        )
