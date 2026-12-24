"https://wiki.debian.org/DebianRepository"

load(":util.bzl", "util")
load(":version_constraint.bzl", "version_constraint")

def _parse_stanza(group):
    last_key = ""
    pkg = {}
    for line in group.split("\n"):
        if line.strip() == "":
            continue
        if line[0] in [" ", "\t"]:
            pkg[last_key] += "\n" + line
            continue

        # This allows for (more) graceful parsing of Package metadata (such as X-* attributes)
        # which may contain patterns that are non-standard. This logic is intended to closely follow
        # the Debian team's parser logic:
        # * https://salsa.debian.org/python-debian-team/python-debian/-/blob/master/src/debian/deb822.py?ref_type=heads#L788
        split = line.split(": ", 1)
        key = split[0]
        value = ""

        if len(split) == 2:
            value = split[1]

        last_key = key
        pkg[key] = value
    return pkg

def _simple_field(group, key):
    """Returns the value `_parse_stanza` would assign to `key`, or None.

    None means the field is absent or might not be a plain single-line field,
    so the caller must parse the whole stanza instead.
    """

    # `_parse_stanza` also assigns `key` for a bare `key` line.
    if group == key or group.startswith(key + "\n") or group.endswith("\n" + key) or group.find("\n" + key + "\n") != -1:
        return None
    prefix = key + ": "
    start = group.rfind("\n" + prefix)
    if start != -1:
        start += 1
    elif group.startswith(prefix):
        start = 0
    else:
        return None
    start += len(prefix)
    end = group.find("\n", start)
    if end == -1:
        return group[start:]

    # A continuation line, possibly after blank lines, could extend the value.
    if group[end + 1:end + 2].strip() == "":
        return None
    return group[start:end]

def _parse_repository(state, contents, roots, dist):
    state.generation[0] += 1
    for group in contents.split("\n\n"):
        # Resolution reads only a few hundred of the tens of thousands of
        # stanzas in an index, so index plain stanzas by name, architecture
        # and version and parse them on first use. Stanzas that start with a
        # blank or continuation line, or might provide virtual packages, go
        # through the full parser.
        if group[:1].strip() != "" and group.find("\nProvides") == -1 and not group.startswith("Provides"):
            name = _simple_field(group, "Package")
            arch = _simple_field(group, "Architecture")
            version = _simple_field(group, "Version")
            if name != None and arch != None and version != None:
                _store_entry(state, arch, name, version, dist, (group, roots, dist))
                continue

        pkg = _parse_stanza(group)
        if len(pkg.keys()) != 0:
            if "Package" not in pkg:
                fail("Invalid debian package index format. No 'Package' key found in entry: {}".format(pkg))
            pkg["Roots"] = roots
            pkg["Dist"] = dist
            _add_package(state, pkg)

def _store_entry(state, arch, name, version, dist, entry):
    # Suites can carry the same version, so keep one entry for each suite.
    # Remove an earlier one first, so that the last indexed suite is always last.
    entries = state.packages.setdefault(arch, {}).setdefault(name, {}).setdefault(version, {})
    entries.pop(dist, None)
    entries[dist] = entry

def _select_dist(entries, suites):
    """Returns the last indexed suite of `entries` that is in `suites`, or None."""
    selected = None
    for dist in entries:
        if not suites or dist in suites:
            selected = dist
    return selected

def _materialize(entries, name, version, arch, dist):
    entry = entries[dist]
    if type(entry) != "tuple":
        return entry
    (group, roots, _) = entry
    pkg = _parse_stanza(group)
    pkg["Roots"] = roots
    pkg["Dist"] = dist
    if (pkg.get("Package"), pkg.get("Architecture"), pkg.get("Version")) != (name, arch, version):
        fail("internal error: indexed {} as {}:{}={}".format(pkg.get("Package"), name, arch, version))
    entries[dist] = pkg
    return pkg

def _add_package(state, package):
    arch = package["Architecture"]
    name = package["Package"]
    _store_entry(state, arch, name, package["Version"], package["Dist"], package)

    # https://www.debian.org/doc/debian-policy/ch-relationships.html#virtual-packages-provides
    if "Provides" not in package:
        return

    # Every architecture's index repeats the same `Provides` values.
    provides = package["Provides"]
    if provides not in state.provides:
        state.provides[provides] = version_constraint.parse_depends(provides)

    providers_by_name = state.virtual_packages.setdefault(arch, {})
    for virtual in state.provides[provides]:
        providers = providers_by_name.setdefault(virtual["name"], [])

        # If multiple versions of a package expose the same virtual package,
        # we should only keep a single reference for the one with greater
        # version. Providers are unique by this key, so index them instead of
        # scanning the list for every provider.
        key = (arch, virtual["name"], name, package["Dist"], virtual["version"])
        i = state.provider_index.get(key)
        if i != None:
            if version_constraint.relop(
                package["Version"],
                providers[i][0]["Version"],
                ">>",
            ):
                providers[i] = (package, virtual["version"])
            continue

        # Otherwise, first time encountering package.
        state.provider_index[key] = len(providers)
        providers.append((package, virtual["version"]))

def _virtual_packages(state, name, arch, suites = None):
    all_providers = util.get_dict(state.virtual_packages, [arch, name], [])
    if not suites:
        return all_providers
    return [(pkg, v) for (pkg, v) in all_providers if pkg["Dist"] in suites]

def _package_versions(state, name, arch, suites = None):
    all_packages = util.get_dict(state.packages, [arch, name], {})
    if not suites:
        return all_packages.keys()
    return [version for version, entries in all_packages.items() if _select_dist(entries, suites) != None]

def _package(state, name, version, arch, suites = None):
    if not version:
        return None
    versions = util.get_dict(state.packages, keys = (arch, name))
    if not versions or version not in versions:
        return None
    dist = _select_dist(versions[version], suites)
    if dist == None:
        return None
    return _materialize(versions[version], name, version, arch, dist)

def _add_source_if_not_present(state, source):
    (urls, dist, components, architectures, gpg_keys) = source

    for arch in architectures:
        for comp in components:
            keys = [
                "%".join((url, dist, comp, arch))
                for url in urls
            ]
            found = False
            for key in keys:
                if key in state.sources:
                    found = True
                    (_, _, _, _, old_keys) = state.sources[key]
                    if sorted([str(k) for k in old_keys]) != sorted([str(k) for k in gpg_keys]):
                        fail("Conflicting GPG configuration for source '{url}' suite '{dist}' component '{comp}' arch '{arch}': previously registered with gpg_keys = {old}; conflicting definition has gpg_keys = {new}.".format(
                            url = key.split("%")[0],
                            dist = dist,
                            comp = comp,
                            arch = arch,
                            old = old_keys,
                            new = gpg_keys,
                        ))
            if found:
                continue
            for key in keys:
                state.sources[key] = (urls, dist, comp, arch, gpg_keys)

def _create():
    state = struct(
        sources = dict(),
        packages = dict(),
        virtual_packages = dict(),
        provider_index = dict(),
        provides = dict(),
        generation = [0],
    )

    return struct(
        add_source = lambda source: _add_source_if_not_present(state, source),
        generation = lambda: state.generation[0],
        sources = lambda: state.sources,
        parse_package_index = lambda contents, roots, dist: _parse_repository(state, contents, roots, dist),
        package_versions = lambda **kwargs: _package_versions(state, **kwargs),
        virtual_packages = lambda **kwargs: _virtual_packages(state, **kwargs),
        package = lambda **kwargs: _package(state, **kwargs),
    )

deb_repository = struct(
    new = _create,
)

# TESTONLY: DO NOT DEPEND ON THIS
def _create_test_only():
    state = struct(
        packages = dict(),
        virtual_packages = dict(),
        provider_index = dict(),
        provides = dict(),
        generation = [0],
    )

    def reset():
        state.packages.clear()
        state.virtual_packages.clear()
        state.provider_index.clear()
        state.generation[0] += 1

    return struct(
        generation = lambda: state.generation[0],
        package_versions = lambda **kwargs: _package_versions(state, **kwargs),
        virtual_packages = lambda **kwargs: _virtual_packages(state, **kwargs),
        package = lambda **kwargs: _package(state, **kwargs),
        parse_repository = lambda contents, dist = "test": _parse_repository(state, contents, "http://nowhere", dist),
        packages = state.packages,
        virtual_packages_by_arch = state.virtual_packages,
        reset = reset,
    )

DO_NOT_DEPEND_ON_THIS_TEST_ONLY = struct(
    new = _create_test_only,
)
