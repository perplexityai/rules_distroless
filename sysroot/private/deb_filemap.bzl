"""A repository with the list of files of one package

`deb_import` needs the lists of the dependencies of a package, to find the targets of
links. They are separate repositories since dependencies of packages can have cycles.
"""

load(":deb_archive.bzl", "deb_archive")

def _deb_filemap_impl(rctx):
    deb_archive.download(rctx)
    rctx.file("filemap.json", json.encode([entry.path for entry in deb_archive.contents(rctx)]))
    rctx.delete(deb_archive.PACKAGE)
    rctx.file("BUILD.bazel", 'exports_files(["filemap.json"], visibility = ["//visibility:public"])\n')

    # Bazel < 8.3.0 has no repo_metadata.
    if hasattr(rctx, "repo_metadata"):
        return rctx.repo_metadata(reproducible = True)
    return None

deb_filemap = repository_rule(
    doc = "Lists the files of a Debian package. The name has to be that of the `deb_import` with the suffix `_filemap`.",
    implementation = _deb_filemap_impl,
    attrs = {
        "sha256": attr.string(mandatory = True),
        "urls": attr.string_list(mandatory = True, allow_empty = False),
    },
)
