"Create archives to use as test inputs"

load("@bazel_skylib//rules:write_file.bzl", "write_file")
load("@tar.bzl//tar:tar.bzl", "tar")

def tar_fixture(name, out, files, compress = None, **kwargs):
    """
    Create an archive with the given files and their parent directories.

    Args:
        name: name of the target
        out: name of the archive
        files: dict of path, starting with `./`, to content
        compress: compression of the archive
        **kwargs: other arguments of `tar`
    """
    srcs = []
    mtree = []
    seen = {".": True}
    for (index, (path, content)) in enumerate(files.items()):
        parts = path.split("/")
        for end in range(1, len(parts)):
            parent = "/".join(parts[:end])
            if parent not in seen:
                seen[parent] = True
                mtree.append(_entry(parent, "0755", "type=dir"))

        src = "_{}_{}".format(name, index)
        write_file(
            name = src,
            out = src + ".content",
            content = [content],
            newline = "unix",
        )
        srcs.append(":" + src)
        mtree.append(_entry(path, "0644", "type=file content=$(execpath :{})".format(src)))

    tar(
        name = name,
        srcs = srcs,
        out = out,
        compress = compress,
        mtree = mtree,
        **kwargs
    )

def _entry(path, mode, rest):
    return "{} uid=0 gid=0 time=0 mode={} {}".format(path.replace(" ", "\\040"), mode, rest)
