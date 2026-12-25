"Inspects Debian packages with distroless-tool in repository rules"

load("//private:auth.bzl", "get_auth")

_PACKAGE = "package.deb"

_ARCHITECTURES = {
    "aarch64": "arm64",
    "amd64": "amd64",
    "arm64": "arm64",
    "x86_64": "amd64",
}

def _host_tool(rctx):
    # Repository rules run before the toolchain resolution, so this is always the prebuilt tool.
    os = rctx.os.name.lower()
    if os.startswith("mac"):
        os = "darwin"
    elif os.startswith("windows"):
        # Windows can run it on arm64 too.
        return rctx.path(Label("@distroless_tool_windows_amd64//:distroless-tool.exe"))
    architecture = _ARCHITECTURES.get(rctx.os.arch.lower())
    if os not in ["darwin", "linux"] or not architecture:
        fail("There is no prebuilt distroless-tool for {} {}".format(rctx.os.name, rctx.os.arch))
    return rctx.path(Label("@distroless_tool_{}_{}//:distroless-tool.exe".format(os, architecture)))

def _run(rctx, arguments):
    result = rctx.execute([_host_tool(rctx)] + arguments)
    if result.return_code:
        fail("distroless-tool {} failed: {}".format(arguments[0], result.stderr))
    return result.stdout

def _download(rctx):
    rctx.download(
        auth = get_auth(rctx, rctx.attr.urls),
        output = _PACKAGE,
        sha256 = rctx.attr.sha256,
        url = rctx.attr.urls,
    )

def _contents(rctx):
    """Lists the files of the package, without directories.

    Args:
        rctx: a repository_ctx, after `download`.

    Returns:
        A list of dicts with `path`, `type`, `size` and `link`.
    """
    return normalize_contents(json.decode(_run(rctx, ["contents", _PACKAGE])))

def normalize_contents(entries):
    """Removes directories, and leading slashes of paths and hard links.

    Args:
        entries: the output of `distroless-tool contents`.

    Returns:
        A list of structs. `symlink` is the target as in the archive. `hardlink` is the path of the file with the content.
        Both are None for other files.
    """
    return [
        struct(
            path = _relative(entry["path"]),
            size = int(entry.get("size") or 0),
            symlink = entry["link"] if entry["type"] == "symlink" else None,
            hardlink = _relative(entry["link"]) if entry["type"] == "hardlink" else None,
        )
        for entry in entries
        if entry["type"] != "directory"
    ]

def _relative(path):
    return path.removeprefix("./").removeprefix("/")

def _extract(rctx, directory, paths):
    # A package can have more files than fit on a command line.
    rctx.file("_paths", "\n".join(paths) + "\n")
    _run(rctx, ["extract", "--out-dir=" + directory, _PACKAGE, "@_paths"])
    rctx.delete("_paths")

deb_archive = struct(
    PACKAGE = _PACKAGE,
    contents = _contents,
    download = _download,
    extract = _extract,
)
