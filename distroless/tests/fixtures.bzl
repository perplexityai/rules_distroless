"Archives for the tests"

load("@bazel_skylib//rules:write_file.bzl", "write_file")
load("@tar.bzl//tar:tar.bzl", "tar")

def archive(name, files = {}, entries = [], compress = None):
    """Make a tar archive.

    Args:
        name: name of the target
        files: dict from the path to the content
        entries: more lines of the mtree specification
        compress: compression, or None
    """
    mtree = ["#mtree", "/set uid=0 gid=0 time=1700000000 mode=0644"]
    srcs = []
    for (i, (path, content)) in enumerate(files.items()):
        src = "{}_{}".format(name, i)
        srcs.append(src)
        write_file(
            name = src,
            testonly = True,
            out = "_{}.txt".format(src),
            content = [content],
            newline = "unix",
        )
        mtree.append("{} type=file content=$(execpath {})".format(path, src))
    tar(
        name = name,
        testonly = True,
        srcs = srcs,
        compress = compress,
        mtree = mtree + entries,
    )

def deb(name, control, files = {}, entries = [], compress = None):
    """Make a Debian package.

    Args:
        name: name of the target
        control: dict of the control file
        files: dict from the path to the content
        entries: more lines of the mtree specification
        compress: compression of the data, or None
    """
    archive(
        name = name + "_control",
        files = {"./control": "".join(["{}: {}\n".format(key, value) for (key, value) in control.items()])},
    )
    archive(name = name + "_data", compress = compress, entries = entries, files = files)

    data = "data.tar" + {"gzip": ".gz", "xz": ".xz", "zstd": ".zst"}.get(compress, "")
    native.genrule(
        name = name,
        testonly = True,
        srcs = [name + "_control", name + "_data"],
        outs = [name + ".deb"],
        cmd = """
set -e
dir=$$(mktemp -d)
echo 2.0 > $$dir/debian-binary
cp $(execpath {name}_control) $$dir/control.tar
cp $(execpath {name}_data) $$dir/{data}
$(BSDTAR_BIN) -cf $@ --format=argnu -C $$dir debian-binary control.tar {data}
rm -r $$dir
""".format(data = data, name = name),
        toolchains = ["@bsd_tar_toolchains//:resolved_toolchain"],
    )
