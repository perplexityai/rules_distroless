"Validation of apt.package_override tags"

load(":lockfile.bzl", "lockfile")

def _collect(modules, root_only = False):
    """Collects the overrides of all modules. Those of the root module win.

    Args:
        modules: the modules of a module_ctx.
        root_only: whether only the root module can declare overrides.

    Returns:
        A tuple of a dict from package name to its tag, and an error message or None.
    """
    overrides = {}
    declared_by = {}
    root_packages = {
        override.package: True
        for mod in modules
        if mod.is_root
        for override in mod.tags.package_override
    }
    for mod in modules:
        for override in mod.tags.package_override:
            if root_only and not mod.is_root:
                return ({}, "apt.package_override can only be declared by the root module, but was declared in module '{}'. A module can use it in an extension of its own, see `make_apt_extension`.".format(mod.name))
            if not mod.is_root and override.package in root_packages:
                continue
            if override.package in overrides:
                if declared_by[override.package] == mod.name:
                    return ({}, "apt.package_override is declared more than once for '{}'. Keep one.".format(override.package))
                return ({}, "apt.package_override for '{}' is declared by the modules '{}' and '{}'. Declare it in the root module to choose one.".format(
                    override.package,
                    declared_by[override.package],
                    mod.name,
                ))
            overrides[override.package] = override
            declared_by[override.package] = mod.name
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
                return "{} {} ({}) is installed without an apt.package_override, but this extension requires one. Add the tag.".format(name, version, arch)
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
