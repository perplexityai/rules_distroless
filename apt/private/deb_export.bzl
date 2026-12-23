"normalization rules"

load("@tar.bzl//tar:tar.bzl", tar = "tar_lib")

TAR_TOOLCHAIN_TYPE = tar.toolchain_type

def _archive_path(file):
    # Strip "../<repo name>/".
    return file.short_path[len(file.owner.repo_name) + 4:]

def _deb_export_impl(ctx):
    bsdtar = ctx.toolchains[TAR_TOOLCHAIN_TYPE]

    # foreign_symlinks maps label -> index string (reversed for Bazel 7.0.0 compatibility)
    for (target, indices_json) in ctx.attr.foreign_symlinks.items():
        indices = json.decode(indices_json)
        for i in indices:
            ctx.actions.symlink(
                output = ctx.outputs.symlink_outs[i],
                target_file = target[DefaultInfo].files.to_list()[0],
            )

    if len(ctx.outputs.outs):
        fout = ctx.outputs.outs[0]
        output = fout.path[:fout.path.find(fout.owner.repo_name) + len(fout.owner.repo_name)]
        args = ctx.actions.args()
        args.add("-xf")
        args.add_all(ctx.files.srcs)
        args.add("-C")
        args.add(output)

        # Header-only packages can have more files than fit on a command line.
        files = ctx.actions.args()
        files.add_all(ctx.outputs.outs, map_each = _archive_path)
        files.set_param_file_format("multiline")
        files.use_param_file("--files-from=%s")
        ctx.actions.run(
            executable = bsdtar.tarinfo.binary,
            # the archive may contain symlinks that point to symlinks that reference
            # files from other packages, therefore symlink_outs must be present in the
            # sandbox for Bazel to succesfully track them.
            inputs = ctx.files.srcs + ctx.outputs.symlink_outs,
            outputs = ctx.outputs.outs,
            tools = bsdtar.default.files,
            arguments = [args, files],
            mnemonic = "Unpack",
            progress_message = "Unpacking %{label}",
            toolchain = TAR_TOOLCHAIN_TYPE,
        )

    return DefaultInfo(
        files = depset(
            ctx.outputs.outs +
            ctx.outputs.symlink_outs +
            ctx.files.foreign_symlinks,
        ),
    )

deb_export = rule(
    implementation = _deb_export_impl,
    attrs = {
        "srcs": attr.label_list(allow_files = True),
        # mapping of foreign label -> symlink_outs index (label_keyed for Bazel 7.0 compat)
        "foreign_symlinks": attr.label_keyed_string_dict(allow_files = True),
        "symlink_outs": attr.output_list(),
        "outs": attr.output_list(),
    },
    toolchains = [
        TAR_TOOLCHAIN_TYPE,
    ],
)
