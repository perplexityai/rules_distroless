"locale"

load(":tool.bzl", "PACKAGE_EXTENSIONS", "TOOLCHAINS", "layer_args", "layer_attrs", "run_tool")

_DOC = """Make a layer with one locale of a Debian package.

```starlark
locale(
    name = "locale",
    package = "@bookworm//libc-bin:deb",
)
```

`libc-bin` only has `C.UTF-8`, and `locales-all` has all others. The `locales` package
does not work, since it only has the sources.
"""

def _locale_impl(ctx):
    output, args = layer_args(ctx)
    args.add(ctx.attr.charset, format = "--locale=%s")
    args.add(ctx.file.package)
    run_tool(
        ctx,
        "locale",
        args,
        inputs = [ctx.file.package],
        outputs = [output],
        mnemonic = "DistrolessLocale",
        progress_message = "Extracting locale %{label}",
    )
    return [DefaultInfo(files = depset([output]))]

locale = rule(
    doc = _DOC,
    implementation = _locale_impl,
    attrs = dict(
        layer_attrs(),
        charset = attr.string(
            default = "C.UTF-8",
            doc = "The name of the locale, e.g. `en_US.UTF-8`. `C.utf8` and `C.UTF-8` are the same.",
        ),
        package = attr.label(
            allow_single_file = PACKAGE_EXTENSIONS,
            doc = "A package with compiled locales, or its data archive.",
            mandatory = True,
        ),
    ),
    toolchains = TOOLCHAINS,
)
