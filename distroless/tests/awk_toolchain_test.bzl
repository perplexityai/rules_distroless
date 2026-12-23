"tests that the rules run the awk of the selected toolchain"

load("@bazel_skylib//lib:unittest.bzl", "analysistest", "asserts")
load("@bazel_skylib//rules:write_file.bzl", "write_file")
load("//apt:defs.bzl", "dpkg_status", "dpkg_statusd")
load("//distroless:defs.bzl", "flatten", "locale")
load("//distroless:toolchains.bzl", "awk_toolchain")
load("//distroless/tests:fixtures.bzl", "tar_fixture")

_TEST_SUITE_PREFIX = "awk_toolchain/"

def _is_from_ape(file):
    return file.owner.workspace_name.replace("~", "+").strip("+").split("+")[0] == "ape"

def _awk_test_impl(ctx):
    env = analysistest.begin(ctx)

    actions = [action for action in analysistest.target_actions(env) if action.mnemonic == ctx.attr.mnemonic]
    asserts.equals(env, 1, len(actions))

    # The script gets the path as an argument, and the file has to be an input.
    # The name of the default awk depends on the platform, so check its repository.
    awk = [
        file.basename == "other_awk"
        for file in actions[0].inputs.to_list()
        if file.path in actions[0].argv and (file.basename == "other_awk" or _is_from_ape(file))
    ]
    asserts.equals(env, [ctx.attr.other_awk], awk, "arguments: {}".format(actions[0].argv))

    return analysistest.end(env)

_ATTRS = {
    "mnemonic": attr.string(),
    "other_awk": attr.bool(),
}

_default_awk_test = analysistest.make(_awk_test_impl, attrs = _ATTRS)
_other_awk_test = analysistest.make(
    _awk_test_impl,
    attrs = _ATTRS,
    config_settings = {
        "//command_line_option:extra_toolchains": [str(Label("//distroless/tests:other_awk_toolchain"))],
    },
)

def awk_toolchain_tests():
    """Tests for the awk toolchain."""
    write_file(
        name = "_other_awk",
        out = "other_awk",
        content = ["#!/bin/sh", ""],
        is_executable = True,
    )

    awk_toolchain(
        name = "_other_awk_toolchain",
        awk = ":_other_awk",
    )

    native.toolchain(
        name = "other_awk_toolchain",
        toolchain = ":_other_awk_toolchain",
        toolchain_type = "//distroless:awk_toolchain_type",
    )

    tar_fixture(
        name = "_awk_archive",
        out = "awk_archive.tar",
        files = {"./control": "Package: example\n"},
    )

    flatten(
        name = "_awk_flatten",
        tags = ["manual"],
        tars = [":_awk_archive"],
    )
    locale(
        name = "_awk_locale",
        package = ":_awk_archive",
        tags = ["manual"],
    )
    dpkg_status(
        name = "_awk_dpkg_status",
        controls = [":_awk_archive"],
        tags = ["manual"],
    )
    dpkg_statusd(
        name = "_awk_dpkg_statusd",
        control = ":_awk_archive",
        package_name = "example",
        tags = ["manual"],
    )

    for (rule, mnemonic) in {
        "dpkg_status": "DpkgStatus",
        "dpkg_statusd": "DpkgStatusD",
        "flatten": "Flatten",
        "locale": "Locale",
    }.items():
        _default_awk_test(
            name = _TEST_SUITE_PREFIX + rule + "_default",
            mnemonic = mnemonic,
            other_awk = False,
            target_under_test = ":_awk_" + rule,
        )
        _other_awk_test(
            name = _TEST_SUITE_PREFIX + rule + "_other",
            mnemonic = mnemonic,
            other_awk = True,
            target_under_test = ":_awk_" + rule,
        )
