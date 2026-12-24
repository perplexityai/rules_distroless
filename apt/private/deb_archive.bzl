"""Inspect Debian package archives with tar.bzl's host toolchain binary."""

load("@bazel_lib//lib:repo_utils.bzl", "repo_utils")

# Repository rules run before toolchain resolution. Use the same pinned
# binary tar.bzl makes available for the repository host.
def host_bsdtar(rctx):
    platform = repo_utils.platform(rctx)
    binary = "tar.exe" if platform.startswith("windows_") else "tar"
    return rctx.path(Label("@bsd_tar_toolchains_{}//:{}".format(platform, binary)))

def host_coreutils(rctx):
    platform = repo_utils.platform(rctx)
    binary = "coreutils.exe" if platform.startswith("windows_") else "coreutils"
    return rctx.path(Label("@coreutils_{}//:{}".format(platform, binary)))

def host_zstd(rctx):
    """Finds the pinned zstd, which also reads gzip and xz.

    Args:
        rctx: the repository context.
    Returns:
        The path of the binary, or None on platforms without one.
    """
    platform = repo_utils.platform(rctx)
    if platform not in ["darwin_amd64", "darwin_arm64", "linux_amd64", "linux_arm64"]:
        return None
    return rctx.path(Label("@zstd_{}//:zstd".format(platform)))

def _member_archive(rctx, member, directory):
    archives = [path for path in rctx.path(directory).readdir() if path.basename.startswith(member + ".tar")]
    if len(archives) != 1:
        fail("expected one %s archive, found: %s" % (member, archives))
    return archives[0]

def data_archive(rctx, directory = "."):
    return _member_archive(rctx, "data", directory)

def control_archive(rctx, directory = "."):
    return _member_archive(rctx, "control", directory)

def parse_verbose_listing(listing):
    """Parses `bsdtar -tvf` output, leaving out directories.

    Args:
        listing: the output of `bsdtar -tvf`.

    Returns:
        A list of structs in archive order. `path` and `hardlink` have no
        leading `./`. `symlink` is the link target exactly as stored.
        `hardlink` is the path of the archive member that holds the content.
        `size` is in bytes, and 0 for links and devices.
    """
    entries = []
    for line in listing.splitlines():
        entry_type = line[:1]
        if not entry_type or entry_type == "d":
            continue

        # Mode, link count, user, group, size, month, day, and time or year.
        path = line
        fields = []
        for _ in range(8):
            (field, _, path) = path.partition(" ")
            path = path.lstrip(" ")
            fields.append(field)

        # Devices have "major,minor" in place of a size.
        size = int(fields[4]) if fields[4].isdigit() else 0

        symlink = None
        hardlink = None
        if entry_type == "l":
            (path, _, symlink) = path.partition(" -> ")
        elif entry_type == "h":
            (path, _, hardlink) = path.partition(" link to ")
            hardlink = hardlink.removeprefix("./")

        entries.append(struct(
            path = path.removeprefix("./"),
            symlink = symlink,
            hardlink = hardlink,
            size = size,
        ))
    return entries

def with_hardlink_targets(paths, hardlinks):
    """Adds the members that must be extracted along with the given paths.

    bsdtar can only create a hardlink when its target is extracted too.

    Args:
        paths: list of archive paths.
        hardlinks: dict of hardlink path to target path.

    Returns:
        The paths followed by any missing targets, without duplicates.
    """
    result = {}
    for path in paths:
        result[path] = None
        for _ in range(len(hardlinks)):
            path = hardlinks.get(path)
            if path == None:
                break
            result[path] = None
    return result.keys()
