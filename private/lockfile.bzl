"Reads the lockfiles of `distroless-tool apt-lock`"

_KIND = "distroless-lock"
_VERSION = 2

# The constraint of the target platform for each Debian architecture.
_CPUS = {
    "amd64": "@platforms//cpu:x86_64",
    "arm64": "@platforms//cpu:aarch64",
    "armel": "@platforms//cpu:arm",
    "armhf": "@platforms//cpu:armv7",
    "i386": "@platforms//cpu:x86_32",
    "ppc64el": "@platforms//cpu:ppc64le",
    "riscv64": "@platforms//cpu:riscv64",
    "s390x": "@platforms//cpu:s390x",
}

def _parse(content, name):
    """Decodes a lockfile.

    Args:
        content: content of the file.
        name: how to call the file in error messages.

    Returns:
        A struct with `lock`, the decoded file or None, and `error`, which says why there is none.
    """
    lock = json.decode(content, default = None) if content.strip() else {}
    if lock == {}:
        return struct(lock = None, error = "{} is empty".format(name))
    if type(lock) != "dict" or lock.get("kind") != _KIND:
        return struct(lock = None, error = "{} is not a lockfile of rules_distroless 2".format(name))
    if lock.get("version") != _VERSION:
        return struct(lock = None, error = "{} has version {}, but this version of rules_distroless needs {}".format(
            name,
            lock.get("version"),
            _VERSION,
        ))
    return struct(lock = lock, error = None)

def _read(ctx, label):
    """Reads a lockfile.

    Args:
        ctx: a module_ctx or repository_ctx.
        label: label of the lockfile.

    Returns:
        The result of `parse`, with the `content`.
    """
    path = ctx.path(label)

    # The file does not have to exist, but then the result changes when it does.
    ctx.watch(path)
    if not path.exists:
        return struct(lock = None, error = "{} does not exist".format(label), content = "")
    content = ctx.read(path)
    result = _parse(content, str(label))
    return struct(lock = result.lock, error = result.error, content = content)

def _architectures(lock):
    return sorted({package["architecture"]: None for package in lock["packages"].values()})

def _packages(lock, architecture):
    """Returns the packages of an architecture.

    Args:
        lock: the decoded lockfile.
        architecture: a Debian architecture.

    Returns:
        A dict from the name of the package, of which there is only one version, to the package. It is sorted by name.
    """
    packages = {
        package["name"]: package
        for package in lock["packages"].values()
        if package["architecture"] == architecture
    }
    return {name: packages[name] for name in sorted(packages)}

def _closures(packages, lock):
    """Finds all direct and indirect dependencies of each package.

    Args:
        packages: the result of `packages` for an architecture.
        lock: the decoded lockfile.

    Returns:
        A dict from the name of each package to the sorted names of it and its dependencies.
    """
    direct = {
        name: [lock["packages"][id]["name"] for id in package.get("depends_on") or []]
        for name, package in packages.items()
    }

    closures = {}
    for name in packages:
        # Dependencies of Debian packages can have cycles. Starlark has no recursion or
        # `while`, but can append to a list while it iterates over a range.
        seen = {name: None}
        queue = [name]
        for i in range(len(packages)):
            if i >= len(queue):
                break
            for dependency in direct[queue[i]]:
                if dependency not in seen:
                    seen[dependency] = None
                    queue.append(dependency)
        closures[name] = sorted(queue)
    return closures

lockfile = struct(
    CPUS = _CPUS,
    parse = _parse,
    read = _read,
    architectures = _architectures,
    packages = _packages,
    closures = _closures,
)
