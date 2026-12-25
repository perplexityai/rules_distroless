"cacerts"

load(":tool.bzl", "PACKAGE_EXTENSIONS", "TOOLCHAINS", "layer_args", "layer_attrs", "mode_attr", "run_tool")

_DOC = """Make a layer with the certificates of the `ca-certificates` package.

They are in `/etc/ssl/certs/ca-certificates.crt`, like after `update-ca-certificates`.
The output group `pem` has the bundle itself.

```starlark
cacerts(
    name = "cacerts",
    package = "@bookworm//ca-certificates:deb",
)
```

Some programs only find the bundle if the image sets `SSL_CERT_FILE`:

```starlark
oci_image(
    name = "image",
    env = {"SSL_CERT_FILE": "/etc/ssl/certs/ca-certificates.crt"},
    tars = [":cacerts"],
)
```
"""

def _cacerts_impl(ctx):
    output, args = layer_args(ctx)
    pem = ctx.actions.declare_file(ctx.label.name + ".crt")
    args.add(pem, format = "--pem-out=%s")
    args.add(ctx.attr.mode, format = "--mode=%s")
    if ctx.attr.symlinks:
        args.add("--symlinks")
    args.add(ctx.file.package)
    run_tool(
        ctx,
        "cacerts",
        args,
        inputs = [ctx.file.package],
        outputs = [output, pem],
        mnemonic = "DistrolessCaCerts",
        progress_message = "Bundling CA certificates %{label}",
    )
    return [
        DefaultInfo(files = depset([output])),
        OutputGroupInfo(pem = depset([pem])),
    ]

cacerts = rule(
    doc = _DOC,
    implementation = _cacerts_impl,
    attrs = dict(
        layer_attrs(),
        mode = mode_attr(),
        package = attr.label(
            allow_single_file = PACKAGE_EXTENSIONS,
            doc = "The `ca-certificates` package, or its data archive.",
            mandatory = True,
        ),
        symlinks = attr.bool(
            doc = "Also add the single certificates, and the links that OpenSSL uses to find one by its hash.",
        ),
    ),
    toolchains = TOOLCHAINS,
)
