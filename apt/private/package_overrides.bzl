"Validation of apt.package_override tags"

load(":lockfile.bzl", "lockfile")

def _collect(modules):
    """Collects the overrides of the root module.

    Args:
        modules: the modules of a module_ctx.

    Returns:
        A tuple of a dict from package name to its tag, and an error message or None.
    """
    overrides = {}
    for mod in modules:
        for override in mod.tags.package_override:
            if not mod.is_root:
                return ({}, "apt.package_override can only be declared by the root module, but was declared in module '{}'.".format(mod.name))
            if override.package in overrides:
                return ({}, "apt.package_override is declared more than once for '{}'. Keep one.".format(override.package))
            overrides[override.package] = override
    return (overrides, None)

def _check(package_keys, overrides, required = []):
    """Checks that every override applies to the packages that are installed.

    Args:
        package_keys: the lockfile keys of all installed packages.
        overrides: dict from package name to its tag.
        required: names of packages that must have an override if they are installed.

    Returns:
        An error message, or None.
    """
    unused = dict(overrides)
    for package_key in package_keys:
        (_, name, arch, version) = lockfile.parse_package_key(package_key)
        override = overrides.get(name)
        if not override:
            if name in required:
                return "{} {} ({}) is installed without an apt.package_override, but this extension requires one. Add the tag to the root module.".format(name, version, arch)
            continue
        unused.pop(name, None)
        if version != override.version:
            return "apt.package_override for '{}' replaces version {}, but {} was resolved for {}. Check whether the new version still needs the override, then update or remove it.".format(
                name,
                override.version,
                version,
                arch,
            )

    if unused:
        return "apt.package_override names packages that no dependency set installs: {}. Remove them.".format(", ".join(sorted(unused.keys())))
    return None

package_overrides = struct(
    check = _check,
    collect = _collect,
)
