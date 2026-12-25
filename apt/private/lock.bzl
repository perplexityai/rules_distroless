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

def _quote(value):
    return "'" + value.replace("'", "'\\''") + "'"

def _apt_lock_impl(ctx):
    tool = ctx.toolchains[TOOLCHAIN_TYPE].distroless_tool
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
        **kwargs
    )
