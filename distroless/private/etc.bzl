"Layers with system files that do not come from a package"

load(":tool.bzl", "TOOLCHAINS", "layer_args", "layer_attrs", "mode_attr", "run_tool")

def _run_spec(ctx, command, flags = []):
    output, args = layer_args(ctx)
    spec = ctx.actions.declare_file(ctx.label.name + ".spec.json")
    ctx.actions.write(spec, ctx.attr.spec)
    args.add(spec, format = "--spec=%s")
    args.add_all(flags)
    run_tool(
        ctx,
        command,
        args,
        inputs = [spec],
        outputs = [output],
        mnemonic = "DistrolessEtc",
        progress_message = "Writing %{label}",
    )
    return [DefaultInfo(files = depset([output]))]

# The entries have values of several types, which attributes cannot have. The macros
# below encode them as JSON.
_SPEC = {"spec": attr.string(mandatory = True)}

_passwd = rule(
    implementation = lambda ctx: _run_spec(ctx, "passwd", ["--mode=" + ctx.attr.mode]),
    attrs = dict(layer_attrs(), mode = mode_attr(), **_SPEC),
    toolchains = TOOLCHAINS,
)

_group = rule(
    implementation = lambda ctx: _run_spec(ctx, "group", ["--mode=" + ctx.attr.mode]),
    attrs = dict(layer_attrs(), mode = mode_attr(), **_SPEC),
    toolchains = TOOLCHAINS,
)

_home = rule(
    implementation = lambda ctx: _run_spec(ctx, "home"),
    attrs = dict(layer_attrs(), **_SPEC),
    toolchains = TOOLCHAINS,
)

_os_release = rule(
    implementation = lambda ctx: _run_spec(ctx, "os-release", [
        "--mode=" + ctx.attr.mode,
        "--path=" + ctx.attr.path,
        "--symlink=" + ("true" if ctx.attr.symlink else "false"),
    ]),
    attrs = dict(
        layer_attrs(),
        mode = mode_attr(),
        path = attr.string(),
        symlink = attr.bool(),
        **_SPEC,
    ),
    toolchains = TOOLCHAINS,
)

def passwd(name, entries, **kwargs):
    """Make a layer with `/etc/passwd`.

    ```starlark
    passwd(
        name = "passwd",
        entries = [
            dict(username = "root", uid = 0, gid = 0, home = "/root", shell = "/bin/bash"),
        ],
    )
    ```

    Args:
        name: name of the target
        entries: list of dicts with `username`, `uid`, `gid`, `home` and `shell`, and
            optionally `password` and `gecos`, which is a list
        **kwargs: `mode`, `time`, `compress`, and the [common attributes](https://bazel.build/reference/be/common-definitions#common-attributes)
    """
    _passwd(name = name, spec = json.encode(entries), **kwargs)

def group(name, entries, **kwargs):
    """Make a layer with `/etc/group`.

    Args:
        name: name of the target
        entries: list of dicts with `name` and `gid`, and optionally `password` and
            `users`, which is a list
        **kwargs: `mode`, `time`, `compress`, and the [common attributes](https://bazel.build/reference/be/common-definitions#common-attributes)
    """
    _group(name = name, spec = json.encode(entries), **kwargs)

def home(name, dirs, **kwargs):
    """Make a layer with home directories.

    Args:
        name: name of the target
        dirs: list of dicts with `home`, `uid` and `gid`, and optionally `mode`, which
            defaults to `700`, and `time`
        **kwargs: `time`, `compress`, and the [common attributes](https://bazel.build/reference/be/common-definitions#common-attributes)
    """
    _home(name = name, spec = json.encode(dirs), **kwargs)

def os_release(name, content, path = "/usr/lib/os-release", symlink = True, **kwargs):
    """Make a layer with an [os-release](https://www.freedesktop.org/software/systemd/man/latest/os-release.html) file.

    Args:
        name: name of the target
        content: dict of the variables. Values are quoted if necessary.
        path: the path of the file
        symlink: link `/etc/os-release` to the file, if it is elsewhere
        **kwargs: `mode`, `time`, `compress`, and the [common attributes](https://bazel.build/reference/be/common-definitions#common-attributes)
    """

    # A JSON object of Starlark has sorted keys, but the order of the file is that of `content`.
    spec = "{" + ",".join([json.encode(key) + ":" + json.encode(value) for (key, value) in content.items()]) + "}"
    _os_release(name = name, spec = spec, path = path, symlink = symlink, **kwargs)
