"Decides which packages of the package sets a target replaces"

def _applies(tag, package_set):
    """Returns whether a tag is for a package set.

    The root module can change all package sets, and other modules only their own.
    """
    visible = tag.is_root or tag.module == package_set.module
    return visible and (not tag.sets or package_set.name in tag.sets)

def _quoted(names):
    return ", ".join([repr(name) for name in names])

def _check_sets(tag, package_sets):
    names = [s.name for s in package_sets if tag.is_root or tag.module == s.module]
    unknown = [name for name in tag.sets if name not in names]
    if not unknown:
        return None
    return "The module {} has an override for the package sets {}, but {}".format(
        repr(tag.module),
        _quoted(unknown),
        "there are none with that name" if tag.is_root else "only the root module can change those of other modules",
    )

def _resolve(package_sets, overrides, requirements):
    """Applies the tags of all modules to the package sets.

    Args:
        package_sets: structs with the `name` of the set, its `module`, and `packages`, a dict from the
            architecture to the packages of `lockfile.packages`, or None if it has no lockfile.
        overrides: structs with `module`, `is_root`, `sets`, `package`, `version`, and `debs`, a dict from
            the architecture to a label.
        requirements: structs with `module`, `is_root`, `sets` and `packages`.

    Returns:
        A struct with `error`, for tags that are always wrong, or None, and `sets`. That is a dict from the
        name of the set to a struct with `debs`, a dict from the architecture to a dict from the name of the
        package to a label, and `problems`, the reasons why the set cannot be used.
    """
    for tag in overrides + requirements:
        error = _check_sets(tag, package_sets)
        if error:
            return struct(error = error, sets = {})

    debs = {s.name: {architecture: {} for architecture in s.packages or {}} for s in package_sets}
    problems = {s.name: [] for s in package_sets}
    outdated = []

    # The root module is first, so that it has precedence.
    for is_root in [True, False]:
        for tag in overrides:
            if tag.is_root != is_root:
                continue
            title = "the override of {} {}".format(tag.package, tag.version)
            targets = [s for s in package_sets if _applies(tag, s)]
            used = False
            versions = {}
            others = []
            for s in targets:
                for architecture, packages in (s.packages or {}).items():
                    if tag.package not in packages:
                        continue
                    version = packages[tag.package]["version"]
                    versions[version] = None
                    if version != tag.version:
                        if architecture in tag.debs:
                            others.append(struct(
                                architecture = architecture,
                                package = tag.package,
                                problem = "{} is not used for {}, because the lockfile has {}".format(title, architecture, version),
                                set_name = s.name,
                            ))
                        continue
                    used = True
                    known = debs[s.name][architecture].get(tag.package)
                    if architecture not in tag.debs:
                        problems[s.name].append("{} has no package for {}".format(title, architecture))
                    elif not known:
                        debs[s.name][architecture][tag.package] = struct(
                            is_root = is_root,
                            label = tag.debs[architecture],
                        )
                    elif known.is_root == is_root:
                        problems[s.name].append("{} for {} is there twice".format(title, architecture))

            # A set without a lockfile may have the package later.
            if used or [s for s in targets if s.packages == None]:
                outdated.extend(others)
                continue
            reason = "the lockfiles have " + ", ".join(versions.keys()) if versions else "no lockfile has the package"
            for s in targets:
                problems[s.name].append("{} is not used, because {}".format(title, reason))

    # Without this, an update of only one architecture or package set would silently bring back
    # the original package. Another override can have the other version.
    for other in outdated:
        if other.package not in debs[other.set_name][other.architecture]:
            problems[other.set_name].append(other.problem)

    for tag in requirements:
        for s in package_sets:
            if not _applies(tag, s):
                continue
            for architecture, packages in (s.packages or {}).items():
                for name in tag.packages:
                    if name in packages and name not in debs[s.name][architecture]:
                        problems[s.name].append("{} {} for {} needs an override".format(
                            name,
                            packages[name]["version"],
                            architecture,
                        ))

    return struct(error = None, sets = {
        s.name: struct(
            debs = {
                architecture: {name: deb.label for name, deb in packages.items()}
                for architecture, packages in debs[s.name].items()
            },
            problems = problems[s.name],
        )
        for s in package_sets
    })

overrides = struct(
    resolve = _resolve,
)
