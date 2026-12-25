"rootfs and flatten"

load(":tool.bzl", "PACKAGE_EXTENSIONS", "TOOLCHAINS", "layer_args", "layer_attrs", "run_tool")

_DOC = """Merge Debian packages and tar archives into one layer.

```starlark
rootfs(
    name = "rootfs",
    srcs = [
        "@bookworm//bash",
        ":config",
    ],
    exclude = ["usr/share/doc/**"],
    merged_usr = True,
)
```

By default, the build fails if two inputs have different files with the same path.
Equal files are fine, and so are files of packages that may replace each other
according to their `Replaces` field. Use `allow_overwrites`, `layer_order` or
`conflict_policy` to allow more.

In globs, `*` does not match a slash, and `**` does.
"""

def _rootfs_impl(ctx):
    output, args = layer_args(ctx)
    outputs = [output]

    args.add(ctx.attr.conflict_policy, format = "--conflict-policy=%s")
    args.add_all(ctx.attr.allow_overwrites, format_each = "--allow-overwrite=%s")
    args.add_all(ctx.attr.layer_order, format_each = "--layer-order=%s")
    args.add_all(ctx.attr.include, format_each = "--include=%s")
    args.add_all(ctx.attr.exclude, format_each = "--exclude=%s")
    args.add(ctx.attr.strip_prefix, format = "--strip-prefix=%s")
    if ctx.attr.merged_usr:
        args.add("--merged-usr")
    if ctx.attr.create_parents:
        args.add("--create-parents")
    if ctx.attr.embed_dpkg_status:
        args.add("--embed-dpkg-status")
    if ctx.outputs.dpkg_status_out:
        args.add(ctx.outputs.dpkg_status_out, format = "--dpkg-status-out=%s")
        outputs.append(ctx.outputs.dpkg_status_out)
    args.add(ctx.attr.dpkg_status_format, format = "--dpkg-status-format=%s")

    # Several targets in `srcs` can have the same package.
    args.add_all(ctx.files.srcs, uniquify = True)

    run_tool(
        ctx,
        "rootfs",
        args,
        inputs = ctx.files.srcs,
        outputs = outputs,
        mnemonic = "DistrolessRootfs",
        progress_message = "Merging root file system %{label}",
    )
    return [DefaultInfo(files = depset([output]))]

rootfs = rule(
    doc = _DOC,
    implementation = _rootfs_impl,
    attrs = dict(
        layer_attrs(compress = "none"),
        srcs = attr.label_list(
            allow_empty = False,
            allow_files = PACKAGE_EXTENSIONS,
            doc = "Debian packages and tar archives, in the order in which they are merged.",
            mandatory = True,
        ),
        allow_overwrites = attr.string_list(
            doc = "Globs of the paths that a later input can replace.",
        ),
        conflict_policy = attr.string(
            default = "fail",
            doc = "What to do if inputs have different files with the same path. With `last-wins`, a later input can replace everything.",
            values = ["fail", "last-wins"],
        ),
        create_parents = attr.bool(
            doc = "Add the parent directories that no input has.",
        ),
        dpkg_status_format = attr.string(
            default = "status",
            doc = "`status` for the file `/var/lib/dpkg/status`, or `status.d` for a file per package in `/var/lib/dpkg/status.d`.",
            values = ["status", "status.d"],
        ),
        dpkg_status_out = attr.output(
            doc = "Also write the list of packages to this file. It is a layer if the name ends with `.tar`, `.tar.gz` or `.tar.zst`, or else the text.",
        ),
        embed_dpkg_status = attr.bool(
            doc = "Add the list of packages to the layer, for `dpkg` and vulnerability scanners.",
        ),
        exclude = attr.string_list(
            doc = "Globs of paths to remove.",
        ),
        include = attr.string_list(
            doc = "Globs of paths to keep. The default is to keep everything.",
        ),
        layer_order = attr.string_list(
            doc = "Names of inputs. Each one can replace files of those before it. The name is that of the package, or the file name of an archive.",
        ),
        merged_usr = attr.bool(
            doc = "Move `/bin`, `/sbin` and `/lib*` to `/usr`, and add links to them.",
        ),
        strip_prefix = attr.string(
            doc = "The directory of the inputs that becomes the root.",
        ),
    ),
    toolchains = TOOLCHAINS,
)

def flatten(name, tars, **kwargs):
    """Merge tar archives into one. This is `rootfs` with another name for `srcs`.

    Every path is in the output once. As in `rootfs`, conflicts are errors by default.

    Args:
        name: name of the target
        tars: the archives
        **kwargs: other attributes of `rootfs`
    """
    rootfs(name = name, srcs = tars, **kwargs)
