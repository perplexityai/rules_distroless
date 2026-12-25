"dpkg_status"

load(":tool.bzl", "PACKAGE_EXTENSIONS", "TOOLCHAINS", "layer_args", "layer_attrs", "run_tool")

_DOC = """Make a layer with the list of installed packages.

`dpkg` and vulnerability scanners read it. `rootfs` can also add it to its own layer.
"""

def _dpkg_status_impl(ctx):
    # The name of the output has the compression, which is all that the tool needs.
    output, _ = layer_args(ctx)
    args = ctx.actions.args()
    args.add(output, format = "--dpkg-status-out=%s")
    args.add(ctx.attr.time, format = "--mtime=%s")
    args.add(ctx.attr.format, format = "--dpkg-status-format=%s")
    args.add_all(ctx.files.controls, format_each = "--control=%s", uniquify = True)

    # Only the control files matter here, so conflicts between other files do not.
    args.add("--conflict-policy=last-wins")
    args.add_all(ctx.files.srcs, uniquify = True)

    if not ctx.files.srcs and not ctx.files.controls:
        fail("dpkg_status needs `srcs` or `controls`")
    run_tool(
        ctx,
        "rootfs",
        args,
        inputs = ctx.files.srcs + ctx.files.controls,
        outputs = [output],
        mnemonic = "DistrolessDpkgStatus",
        progress_message = "Listing packages %{label}",
    )
    return [DefaultInfo(files = depset([output]))]

dpkg_status = rule(
    doc = _DOC,
    implementation = _dpkg_status_impl,
    attrs = dict(
        layer_attrs(),
        srcs = attr.label_list(
            allow_files = [".deb"],
            doc = "The installed Debian packages.",
        ),
        controls = attr.label_list(
            allow_files = PACKAGE_EXTENSIONS,
            doc = "Control archives (`control.tar.*`) of installed packages, if there is no `.deb`.",
        ),
        format = attr.string(
            default = "status",
            doc = "`status` for the file `/var/lib/dpkg/status`, or `status.d` for a file per package in `/var/lib/dpkg/status.d`.",
            values = ["status", "status.d"],
        ),
    ),
    toolchains = TOOLCHAINS,
)
