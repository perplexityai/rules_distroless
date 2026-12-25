"Helpers for rules that run distroless-tool"

load("//distroless/toolchain:toolchain.bzl", "TOOLCHAIN_TYPE")

TOOLCHAINS = [TOOLCHAIN_TYPE]

# The archives that the tool can read.
TAR_EXTENSIONS = [".tar", ".tar.gz", ".tgz", ".tar.xz", ".tar.zst", ".tar.bz2"]
PACKAGE_EXTENSIONS = [".deb"] + TAR_EXTENSIONS

_LAYER_EXTENSIONS = {
    "gzip": ".tar.gz",
    "none": ".tar",
    "zstd": ".tar.zst",
}

def layer_attrs(compress = "gzip"):
    """The attributes of all rules that make a layer.

    Args:
        compress: the default compression.

    Returns:
        A dict of attributes.
    """
    return {
        "compress": attr.string(
            default = compress,
            doc = "The compression of the layer.",
            values = _LAYER_EXTENSIONS.keys(),
        ),
        "time": attr.string(
            default = "0",
            doc = "The modification time of all entries in seconds since 1970, or `preserve` to keep that of the inputs.",
        ),
    }

def mode_attr():
    return attr.string(default = "0644", doc = "The mode of the files, as an octal number.")

def layer_args(ctx):
    """Declares the layer of a rule with `layer_attrs`.

    Args:
        ctx: the rule context.

    Returns:
        The file, and the `Args` that describe it.
    """
    output = ctx.actions.declare_file(ctx.label.name + _LAYER_EXTENSIONS[ctx.attr.compress])
    args = ctx.actions.args()
    args.add(output, format = "--out=%s")
    args.add(ctx.attr.compress, format = "--compression=%s")
    args.add(ctx.attr.time, format = "--mtime=%s")
    return output, args

def run_tool(ctx, command, args, inputs, outputs, mnemonic, progress_message):
    """Runs a command of distroless-tool.

    Args:
        ctx: the rule context.
        command: name of the command.
        args: its `Args`. Values need the form `--flag=value`, since the tool drops
            empty lines of a parameter file.
        inputs: list or depset of files.
        outputs: list of files.
        mnemonic: mnemonic of the action.
        progress_message: progress message of the action.
    """
    args.set_param_file_format("multiline")
    args.use_param_file("@%s")
    ctx.actions.run(
        executable = ctx.toolchains[TOOLCHAIN_TYPE].distroless_tool.files_to_run,
        arguments = [command, args],
        inputs = inputs,
        outputs = outputs,
        mnemonic = mnemonic,
        progress_message = progress_message,
        toolchain = TOOLCHAIN_TYPE,
    )
