"Extracts files of a Debian package"

load("//distroless/toolchain:toolchain.bzl", "TOOLCHAIN_TYPE")

def _archive_path(file):
    # Strip "../<repo name>/".
    return file.short_path[len(file.owner.repo_name) + 4:]

def _deb_export_impl(ctx):
    # foreign_symlinks maps a label to the indices of its links in `symlink_outs`.
    for (target, indices_json) in ctx.attr.foreign_symlinks.items():
        for i in json.decode(indices_json):
            ctx.actions.symlink(
                output = ctx.outputs.symlink_outs[i],
                target_file = target[DefaultInfo].files.to_list()[0],
            )

    if ctx.outputs.outs:
        args = ctx.actions.args()
        args.add(ctx.bin_dir.path + "/" + ctx.label.workspace_root, format = "--out-dir=%s")
        args.add(ctx.file.src)

        # Header-only packages can have more files than fit on a command line.
        args.add_all(ctx.outputs.outs, map_each = _archive_path)
        args.set_param_file_format("multiline")
        args.use_param_file("@%s")
        ctx.actions.run(
            executable = ctx.toolchains[TOOLCHAIN_TYPE].distroless_tool.files_to_run,
            arguments = ["extract", args],
            # Links in the package can point to links to files of other packages, so
            # `symlink_outs` must be in the sandbox for Bazel to follow them.
            inputs = [ctx.file.src] + ctx.outputs.symlink_outs,
            outputs = ctx.outputs.outs,
            mnemonic = "DebExtract",
            progress_message = "Extracting %{label}",
            toolchain = TOOLCHAIN_TYPE,
        )

    return DefaultInfo(files = depset(
        ctx.outputs.outs + ctx.outputs.symlink_outs + ctx.files.foreign_symlinks,
    ))

deb_export = rule(
    implementation = _deb_export_impl,
    attrs = {
        "foreign_symlinks": attr.label_keyed_string_dict(allow_files = True),
        "outs": attr.output_list(),
        "src": attr.label(allow_single_file = [".deb"], mandatory = True),
        "symlink_outs": attr.output_list(),
    },
    toolchains = [TOOLCHAIN_TYPE],
)
