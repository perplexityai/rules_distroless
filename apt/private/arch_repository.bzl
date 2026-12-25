"The repository with the .deb files of one architecture"

load("//private:auth.bzl", "get_auth")

def _arch_repository_impl(rctx):
    packages = {name: json.decode(source) for name, source in rctx.attr.packages.items()}
    auth = get_auth(rctx, [url for source in packages.values() for url in source["urls"]])

    downloads = [
        rctx.download(
            auth = auth,
            block = False,
            output = name + ".deb",
            sha256 = source["sha256"],
            url = source["urls"],
        )
        for name, source in packages.items()
    ]
    for download in downloads:
        download.wait()

    rctx.file("BUILD.bazel", "exports_files({}, visibility = [\"//visibility:public\"])\n".format(
        json.encode_indent([name + ".deb" for name in packages], indent = "    "),
    ))

    # Bazel < 8.3.0 has no repo_metadata.
    if hasattr(rctx, "repo_metadata"):
        return rctx.repo_metadata(reproducible = True)
    return None

arch_repository = repository_rule(
    doc = "Downloads the packages of one architecture, at the same time.",
    implementation = _arch_repository_impl,
    attrs = {
        "packages": attr.string_dict(
            doc = "The name of each package, and a JSON object with its `urls` and `sha256`.",
            mandatory = True,
        ),
    },
)
