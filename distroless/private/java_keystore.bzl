"java_keystore"

load(":tool.bzl", "TOOLCHAINS", "layer_args", "layer_attrs", "mode_attr", "run_tool")

_DOC = """Make a layer with a Java keystore of trusted certificates.

It is in `/etc/ssl/certs/java/cacerts`, and has the password `changeit`. The output group
`keystore` has the keystore itself.
"""

def _java_keystore_impl(ctx):
    output, args = layer_args(ctx)
    keystore = ctx.actions.declare_file(ctx.label.name + (".jks" if ctx.attr.format == "jks" else ".p12"))
    args.add(keystore, format = "--keystore-out=%s")
    args.add(ctx.attr.format, format = "--format=%s")
    args.add(ctx.attr.mode, format = "--mode=%s")
    args.add_all(ctx.files.certificates)
    run_tool(
        ctx,
        "java-keystore",
        args,
        inputs = ctx.files.certificates,
        outputs = [output, keystore],
        mnemonic = "DistrolessJavaKeystore",
        progress_message = "Writing Java keystore %{label}",
    )
    return [
        DefaultInfo(files = depset([output])),
        OutputGroupInfo(keystore = depset([keystore])),
    ]

java_keystore = rule(
    doc = _DOC,
    implementation = _java_keystore_impl,
    attrs = dict(
        layer_attrs(),
        certificates = attr.label_list(
            allow_empty = False,
            allow_files = True,
            doc = "PEM files with one or more X.509 certificates.",
            mandatory = True,
        ),
        format = attr.string(
            default = "jks",
            doc = "`pkcs12` needs Java 8u301 or later.",
            values = ["jks", "pkcs12"],
        ),
        mode = mode_attr(),
    ),
    toolchains = TOOLCHAINS,
)
