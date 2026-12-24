"unit tests for dependency set translation"

load("@bazel_skylib//lib:unittest.bzl", "asserts", "unittest")
load("//apt/private:lockfile.bzl", "lockfile")
load("//apt/private:translate_dependency_set.bzl", "ARCHITECTURE_MAP", "check_template_variable_collision", "package_deps_for_architecture", "resolve_package_template", "translate_dependency_set_impl")
load("//apt/private:util.bzl", "util")

_TEST_SUITE_PREFIX = "translate_dependency_set/"

# Regression test for commit "Avoid mixing architectures": dpkg_status and
# packages targets accidentally mixed architectures, leading to file
# duplications which confuse flatten and lead to unusable artifacts. A
# package's `depends_on` (computed from the whole, possibly multi-arch,
# lockfile) must only contribute deps that match the architecture being
# built (or are architecture-independent).
def _no_mixed_architectures_test(ctx):
    env = unittest.begin(ctx)

    packages = {
        "/repo/libfoo:amd64=1.0": {
            "architecture": "amd64",
        },
        "/repo/libfoo:arm64=1.0": {
            "architecture": "arm64",
        },
        "/repo/libbar:all=1.0": {
            "architecture": "all",
        },
    }
    package = {
        "depends_on": [
            "/repo/libfoo:amd64=1.0",
            "/repo/libfoo:arm64=1.0",
            "/repo/libbar:all=1.0",
        ],
    }

    deps = package_deps_for_architecture(packages, package, "amd64")

    asserts.true(env, "@repo_libfoo-amd64_1.0//:data" in deps)
    asserts.true(env, "@repo_libbar-all_1.0//:data" in deps)
    asserts.false(env, "@repo_libfoo-arm64_1.0//:data" in deps)
    asserts.equals(env, 2, len(deps))

    return unittest.end(env)

no_mixed_architectures_test = unittest.make(_no_mixed_architectures_test)

# Regression test for commit "Add mergedusr support to apt.install()": package
# repo names must be distinguishable per mergedusr mode so that the same
# package can be materialized both with and without mergedusr normalization
# when pulled in by different apt.install roots.
def _package_repo_name_modes_test(ctx):
    env = unittest.begin(ctx)

    package_key = "/bullseye/bash:amd64=5.1"

    asserts.equals(env, "bullseye_bash-amd64_5.1", util.package_repo_name(package_key))
    asserts.equals(env, "bullseye_bash-amd64_5.1_mergedusr", util.package_repo_name(package_key, mergedusr = True))

    return unittest.end(env)

package_repo_name_modes_test = unittest.make(_package_repo_name_modes_test)

def _resolve_package_template_test(ctx):
    env = unittest.begin(ctx)

    default_template = "default: {name}"
    custom_nvidia_template = "nvidia: {name}"
    custom_dev_template = "dev: {name}"

    templates = [
        {
            "packages": ["nvidia-*"],
            "template": custom_nvidia_template,
            "additional_variables": {"cuda_version": "12.0"},
        },
        {
            "packages": ["*-dev", "libc6"],
            "template": custom_dev_template,
            "additional_variables": {"is_dev": "true"},
        },
    ]

    # Matching nvidia-* prefix
    (tmpl, vars) = resolve_package_template("nvidia-driver", templates, default_template)
    asserts.equals(env, custom_nvidia_template, tmpl)
    asserts.equals(env, {"cuda_version": "12.0"}, vars)

    # Matching *-dev suffix
    (tmpl, vars) = resolve_package_template("libssl-dev", templates, default_template)
    asserts.equals(env, custom_dev_template, tmpl)
    asserts.equals(env, {"is_dev": "true"}, vars)

    # Matching exact "libc6"
    (tmpl, vars) = resolve_package_template("libc6", templates, default_template)
    asserts.equals(env, custom_dev_template, tmpl)
    asserts.equals(env, {"is_dev": "true"}, vars)

    # Fallback to default template when unmatched
    (tmpl, vars) = resolve_package_template("bash", templates, default_template)
    asserts.equals(env, default_template, tmpl)
    asserts.equals(env, {}, vars)

    # First match takes precedence
    overlapping_templates = [
        {
            "packages": ["lib*"],
            "template": "lib_template",
            "additional_variables": {"tier": "1"},
        },
        {
            "packages": ["libc6"],
            "template": "libc6_template",
            "additional_variables": {"tier": "2"},
        },
    ]
    (tmpl, vars) = resolve_package_template("libc6", overlapping_templates, default_template)
    asserts.equals(env, "lib_template", tmpl)
    asserts.equals(env, {"tier": "1"}, vars)

    return unittest.end(env)

resolve_package_template_test = unittest.make(_resolve_package_template_test)

def _check_template_variable_collision_test(ctx):
    env = unittest.begin(ctx)

    # No collision with custom variables
    asserts.equals(env, None, check_template_variable_collision({
        "custom_var": "val",
        "another_var": "123",
    }))

    # New optional placeholders must not reject existing custom variables.
    asserts.equals(env, None, check_template_variable_collision({"control_deps": "custom"}))

    # Collisions with reserved built-in keys
    asserts.equals(env, "name", check_template_variable_collision({
        "name": "override",
    }))
    asserts.equals(env, "deps", check_template_variable_collision({
        "deps": "[]",
    }))
    asserts.equals(env, "version", check_template_variable_collision({
        "version": "1.0",
    }))
    asserts.equals(env, "suite", check_template_variable_collision({
        "suite": "bookworm",
    }))

    return unittest.end(env)

check_template_variable_collision_test = unittest.make(_check_template_variable_collision_test)

def _architectures_test(ctx):
    env = unittest.begin(ctx)

    architectures = ["armhf", "riscv64"]
    lock = lockfile.empty(struct())
    lock.add_source("stable", ["deb"], ["https://example.org"], ["main"], architectures)
    lock.dependency_sets()["tools"] = {"sets": {}}
    for architecture in architectures:
        package = {
            "Architecture": architecture,
            "Dist": "stable",
            "Filename": "app.deb",
            "Package": "app",
            "Roots": ["https://example.org"],
            "SHA256": "abc",
            "Size": "1",
            "Version": "1",
        }
        lock.add_package(package)
        lock.dependency_sets()["tools"]["sets"][architecture] = {lockfile.short_package_key(package): "1"}

    files = {}
    translate_dependency_set_impl(struct(
        attr = struct(
            depset_name = "tools",
            lock_content = lock.dependency_set_as_json("tools"),
            mergedusr = False,
            name = "tools",
            package_template = "package.BUILD.tmpl",
            package_templates = "[]",
        ),
        file = lambda path, content: files.update({path: content}),
        read = lambda _: "# {target_name}",
    ))

    build = files["BUILD.bazel"]
    asserts.true(env, "\"armhf\": \"armv7\"," in build, build)
    asserts.true(env, "\"riscv64\": \"riscv64\"," in build, build)
    asserts.true(env, """_ARCHITECTURES = [
    "armhf",
    "riscv64",
]""" in build, build)
    for architecture in architectures:
        asserts.true(env, "//:linux_" + architecture in files["app/BUILD.bazel"], files["app/BUILD.bazel"])
        asserts.true(env, "app/{}/BUILD.bazel".format(architecture) in files)

    return unittest.end(env)

architectures_test = unittest.make(_architectures_test)

def translate_dependency_set_tests():
    """Tests for the repository of a dependency set."""
    architectures_test(name = _TEST_SUITE_PREFIX + "architectures")

    # The repositories have settings like these, so every CPU has to exist.
    for (architecture, cpu) in ARCHITECTURE_MAP.items():
        if architecture == "all":
            continue
        native.config_setting(
            name = "_cpu_" + architecture,
            constraint_values = ["@platforms//cpu:" + cpu],
        )
    no_mixed_architectures_test(name = _TEST_SUITE_PREFIX + "no_mixed_architectures")
    package_repo_name_modes_test(name = _TEST_SUITE_PREFIX + "package_repo_name_modes")
    resolve_package_template_test(name = _TEST_SUITE_PREFIX + "resolve_package_template")
    check_template_variable_collision_test(name = _TEST_SUITE_PREFIX + "check_template_variable_collision")
