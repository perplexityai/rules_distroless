"The target that updates a lockfile"

load("@platforms//host:constraints.bzl", "HOST_CONSTRAINTS")
load("//distroless/toolchain:toolchain.bzl", "TOOLCHAIN_TYPE")

_SCRIPT = """\
#!/usr/bin/env bash
set -o errexit -o nounset -o pipefail

if [[ -z "${{BUILD_WORKSPACE_DIRECTORY:-}}" ]]; then
    echo >&2 "error: run this target with 'bazel run'"
    exit 1
fi

# `bazel run` starts in the runfiles of the main repository.
tool="$PWD"/{tool}
cd "$BUILD_WORKSPACE_DIRECTORY"
exec "$tool" apt-lock --manifest={manifest} --out={lock} "$@"
"""

# Windows cannot start a shell script. `bazel run` makes no directory of runfiles there
# by default, so the tool is next to the script.
_WINDOWS_SCRIPT = """\
@echo off
setlocal
if not defined BUILD_WORKSPACE_DIRECTORY (
    echo error: run this target with 'bazel run' 1>&2
    exit /b 1
)
cd /d "%BUILD_WORKSPACE_DIRECTORY%" || exit /b 1
"%~dp0{tool}" apt-lock "--manifest={manifest}" "--out={lock}" %*
exit /b %ERRORLEVEL%
"""

def _quote(value):
    return "'" + value.replace("'", "'\\''") + "'"

def _windows_launcher(ctx, tool):
    executable = tool.files_to_run.executable
    link = ctx.actions.declare_file("{}_tool.{}".format(ctx.label.name, executable.extension))
    ctx.actions.symlink(output = link, target_file = executable, is_executable = True)
    script = ctx.actions.declare_file(ctx.label.name + ".bat")
    ctx.actions.write(
        script,
        _WINDOWS_SCRIPT.format(
            lock = ctx.attr.lock.replace("%", "%%"),
            manifest = ctx.attr.manifest.replace("%", "%%"),
            tool = link.basename.replace("%", "%%"),
        ).replace("\n", "\r\n"),
        is_executable = True,
    )
    return [DefaultInfo(
        executable = script,
        runfiles = ctx.runfiles([link, executable]).merge(tool.runfiles),
    )]

def _apt_lock_impl(ctx):
    tool = ctx.toolchains[TOOLCHAIN_TYPE].distroless_tool
    if ctx.attr.windows:
        return _windows_launcher(ctx, tool)
    script = ctx.actions.declare_file(ctx.label.name + ".sh")
    ctx.actions.write(
        script,
        _SCRIPT.format(
            lock = _quote(ctx.attr.lock),
            manifest = _quote(ctx.attr.manifest),
            tool = _quote(tool.files_to_run.executable.short_path),
        ),
        is_executable = True,
    )
    return [DefaultInfo(
        executable = script,
        runfiles = ctx.runfiles([tool.files_to_run.executable]).merge(tool.runfiles),
    )]

_apt_lock = rule(
    implementation = _apt_lock_impl,
    attrs = {
        "lock": attr.string(mandatory = True),
        "manifest": attr.string(mandatory = True),
        "windows": attr.bool(doc = "Whether the host runs Windows."),
    },
    executable = True,
    toolchains = [TOOLCHAIN_TYPE],
)

def apt_lock(name, manifest, lock, **kwargs):
    """Updates a lockfile with `bazel run`.

    Extra arguments go to `distroless-tool apt-lock`, for example `-- --check`.

    Args:
        name: name of the target
        manifest: path of the manifest in the main repository
        lock: path of the lockfile in the main repository
        **kwargs: common attributes
    """
    _apt_lock(
        name = name,
        manifest = manifest,
        lock = lock,
        # `bazel run` starts it on the host, so it needs the tool for the host, and not
        # for another execution platform.
        exec_compatible_with = HOST_CONSTRAINTS,
        windows = "@platforms//os:windows" in HOST_CONSTRAINTS,
        **kwargs,
    )
