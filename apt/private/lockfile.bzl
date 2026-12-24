"lock"

def _make_package_key(suite, name, version, arch):
    return "/%s/%s:%s=%s" % (
        suite,
        name,
        arch,
        version,
    )

def _parse_package_key(key):
    rest = key[1:]
    (suite, rest) = rest.split("/", 1)
    (name, rest) = rest.split(":", 1)
    (arch, version) = rest.split("=", 1)
    return (suite, name, arch, version)

# `arch`, when set, overrides the package's own `Architecture` field for keying
# purposes. This is how `Architecture: all` packages are "expanded": the same
# package is keyed once per target architecture (e.g. `.../ucf:amd64` and
# `.../ucf:arm64`) so each can carry its own architecture-specific dependency
# closure.
def _short_package_key(package, arch = None):
    """Create a key for a given package.

    `arch`, when set, overrides the package's own `Architecture` field in the key.
    This is used to "expand" `Architecture: all` packages, to create one package per relevant architecture.
    This allows `Architecture: all` packages that depend on per-architecture packages (e.g. `/bullseye/ucf`)
    to create one dependency closure per architecture.
    """
    return "/%s/%s:%s" % (
        package["Dist"],
        package["Package"],
        arch or package["Architecture"],
    )

def _package_key(package, arch = None):
    return _make_package_key(package["Dist"], package["Package"], package["Version"], arch or package["Architecture"])

def _add_package(lock, package, arch = None):
    k = _package_key(package, arch)
    if k in lock.packages:
        # Refresh provenance from the selected index when reading an older lock.
        lock.packages[k]["urls"] = [root + "/" + package["Filename"] for root in package["Roots"]]
        return
    lock.packages[k] = {
        "name": package["Package"],
        "version": package["Version"],
        "architecture": package["Architecture"],
        "sha256": package["SHA256"],
        "filename": package["Filename"],
        "urls": [root + "/" + package["Filename"] for root in package["Roots"]],
        "suite": package["Dist"],
        "section": package.get("Section", ""),
        "size": int(package["Size"]),
        "depends_on": [],
    }

def _add_package_dependency(lock, package, dependency, arch = None):
    k = _package_key(package, arch)
    if k not in lock.packages:
        fail("illegal state: %s is not in the lockfile." % package["Package"])
    sk = _package_key(dependency, arch)
    if sk in lock.packages[k]["depends_on"]:
        return
    lock.packages[k]["depends_on"].append(sk)

def _add_source(lock, suite, types, uris, components, architectures):
    # Several sources can share a suite, e.g. one per architecture or mirror.
    source = lock.sources.setdefault(suite, {
        "types": [],
        "uris": [],
        "components": [],
        "architectures": [],
    })
    for (key, values) in {
        "types": types,
        "uris": uris,
        "components": components,
        "architectures": architectures,
    }.items():
        source[key].extend([value for value in values if value not in source[key]])

def _create(mctx, lock):
    return struct(
        add_source = lambda *args, **kwargs: _add_source(lock, *args, **kwargs),
        add_package = lambda *args, **kwargs: _add_package(lock, *args, **kwargs),
        add_package_dependency = lambda *args, **kwargs: _add_package_dependency(lock, *args, **kwargs),
        packages = lambda: lock.packages,
        sources = lambda: lock.sources,
        dependency_sets = lambda: lock.dependency_sets,
        facts = lambda: lock.facts,
        write = lambda out: mctx.file(out, _encode_readable(lock)),
        as_json = lambda: _encode_compact(lock),
        dependency_set_as_json = lambda name: _encode_compact(_slice(lock, name)),
    )

def _empty(mctx):
    lock = struct(
        version = 2,
        dependency_sets = dict(),
        packages = dict(),
        sources = dict(),
        facts = dict(),
    )
    return _create(mctx, lock)

def _slice(lock, name):
    """Returns a lock with only the content that the repository of a dependency set needs.

    Other changes to the lock then do not invalidate the repository. This is also
    why it has no facts, which are only for the extension.
    """
    dependency_set = lock.dependency_sets[name]
    pending = [
        short_key + "=" + version
        for packages in dependency_set["sets"].values()
        for (short_key, version) in packages.items()
    ]
    reachable = {}

    # Every round adds at least one package.
    for _ in range(len(lock.packages) + 1):
        pending = [key for key in pending if key not in reachable]
        if not pending:
            break
        reachable.update({key: True for key in pending})
        pending = [dep for key in pending for dep in lock.packages[key]["depends_on"]]

    # Keep the order of the whole lock, whatever the order of the traversal.
    packages = {key: package for (key, package) in lock.packages.items() if key in reachable}
    suites = {package["suite"]: True for package in packages.values()}
    return struct(
        version = lock.version,
        dependency_sets = {name: dependency_set},
        packages = packages,
        sources = {suite: source for (suite, source) in lock.sources.items() if suite in suites},
        facts = {},
    )

def _encode_compact(lock):
    return json.encode(lock)

def _encode_readable(lock):
    # `apt.lock` writes this to the source tree, where people review its diff.
    return json.encode_indent(lock)

def _from_json(mctx, content):
    if not content:
        return _empty(mctx)

    lock = json.decode(content)
    if lock["version"] != 2:
        fail("lock file version %d is not supported anymore. please upgrade your lock file" % lock["version"])

    # Existing v2 locks only recorded source URLs at suite granularity.
    # Preserve their download locations until a selected index refreshes them.
    for package in lock.get("packages", {}).values():
        if "urls" not in package:
            package["urls"] = [
                root + "/" + package["filename"]
                for root in lock["sources"][package["suite"]]["uris"]
            ]

    lock = struct(
        version = lock["version"],
        dependency_sets = lock["dependency_sets"] if "dependency_sets" in lock else dict(),
        packages = lock["packages"] if "packages" in lock else dict(),
        sources = lock["sources"] if "sources" in lock else dict(),
        facts = lock["facts"] if "facts" in lock else dict(),
    )
    return _create(mctx, lock)

def _merge(mctx, locks):
    mlock = _empty(mctx)
    packages = mlock.packages()
    facts = mlock.facts()
    for lock in locks:
        for (key, pkg) in lock.packages().items():
            packages[key] = pkg
        for (key, fact) in lock.facts().items():
            facts[key] = fact
    return mlock

lockfile = struct(
    empty = _empty,
    from_json = _from_json,
    package_key = _package_key,
    short_package_key = _short_package_key,
    parse_package_key = _parse_package_key,
    merge = _merge,
)
