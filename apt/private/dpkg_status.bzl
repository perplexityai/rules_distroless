"dpkg_status"

# buildifier: disable=bzl-visibility
load("//distroless/private:tar.bzl", "tar_lib")

_DOC = """Create `/var/lib/dpkg/status` from the control archives of Debian packages.

Tools such as `dpkg` and vulnerability scanners read this file to find out which
packages are installed.
"""

def _dpkg_status_impl(ctx):
    bsdtar = ctx.toolchains[tar_lib.TOOLCHAIN_TYPE]
    coreutils = ctx.toolchains["@bazel_lib//lib:coreutils_toolchain_type"]

    output = ctx.actions.declare_file(ctx.attr.name + ".tar")

    args = ctx.actions.args()
    args.add(bsdtar.tarinfo.binary)
    args.add(output)
    args.add(ctx.executable._gawk)
    args.add(coreutils.coreutils_info.bin)
    args.add_all(ctx.files.controls)

    ctx.actions.run(
        executable = ctx.executable._dpkg_status_sh,
        inputs = ctx.files.controls,
        outputs = [output],
        tools = [
            bsdtar.default.files,
            ctx.executable._gawk,
            coreutils.default.files,
        ],
        arguments = [args],
        mnemonic = "DpkgStatus",
        progress_message = "Writing dpkg status %{label}",
        # The tools come from several toolchains.
        toolchain = None,
    )

    return [
        DefaultInfo(files = depset([output])),
    ]

dpkg_status = rule(
    doc = _DOC,
    attrs = {
        "_dpkg_status_sh": attr.label(
            allow_single_file = True,
            executable = True,
            cfg = "exec",
            default = ":dpkg_status.sh",
        ),
        "controls": attr.label_list(
            allow_files = [".tar.zst", ".tar.xz", ".tar.gz", ".tar"],
            doc = "Control archives (`control.tar.*`) of the installed packages.",
            mandatory = True,
        ),
        "_gawk": attr.label(
            allow_single_file = True,
            executable = True,
            cfg = "exec",
            default = "@ape//ape:awk",
        ),
    },
    implementation = _dpkg_status_impl,
    toolchains = [tar_lib.TOOLCHAIN_TYPE, "@bazel_lib//lib:coreutils_toolchain_type"],
)
