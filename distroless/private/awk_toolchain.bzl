"awk_toolchain"

AWK_TOOLCHAIN_TYPE = Label("//distroless:awk_toolchain_type")

def _awk_toolchain_impl(ctx):
    return [platform_common.ToolchainInfo(
        awk_info = struct(files_to_run = ctx.attr.awk[DefaultInfo].files_to_run),
    )]

awk_toolchain = rule(
    doc = "Defines the `awk` for `flatten`, `locale`, `dpkg_status` and `dpkg_statusd`.",
    implementation = _awk_toolchain_impl,
    attrs = {
        "awk": attr.label(
            allow_files = True,
            cfg = "exec",
            doc = "The `awk` executable.",
            executable = True,
            mandatory = True,
        ),
    },
)
