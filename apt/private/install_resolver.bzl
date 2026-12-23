"resolves apt.install tags into the lockfile"

load(":lockfile.bzl", "lockfile")
load(":util.bzl", "util")
load(":version_constraint.bzl", "version_constraint")

_ITERATION_MAX = 2147483646

def resolve_installs(resolver, glock, installs, report_progress):
    """Resolves packages and their dependencies, and adds them to the lockfile.

    Args:
        resolver: the dependency resolver.
        glock: the lockfile to add packages and dependency sets to.
        installs: list of `apt.install` tags.
        report_progress: function that is called with progress messages.

    Returns:
        A tuple of two dicts. The first maps a `mergedusr` mode to the set of
        package keys requested in that mode. The second maps a dependency set
        to its `mergedusr` mode.
    """
    sources = glock.sources()
    dependency_sets = glock.dependency_sets()

    resolution_queue = []
    already_resolved = {}
    dependency_set_mergedusr = {}
    package_repo_roots = {
        False: {},
        True: {},
    }

    for install in installs:
        if install.dependency_set:
            current_mergedusr = dependency_set_mergedusr.get(install.dependency_set, False)
            dependency_set_mergedusr[install.dependency_set] = current_mergedusr or install.mergedusr

        for dep_constraint in install.packages:
            constraint = version_constraint.parse_dep(dep_constraint)
            architectures = constraint["arch"]
            if not architectures:
                # For cases where architecture for the package is not specified we need
                # to first find out which source contains the package. in order to do
                # that we first need to resolve the package for amd64 architecture.
                # Once the repository is found, then resolve the package for all the
                # architectures the repository supports.
                package = resolver.resolve_package(
                    name = constraint["name"],
                    version = constraint["version"],
                    arch = "amd64",
                    suites = install.suites,
                )

                # If the package is not found then add the package
                # to the resolution_queue to let the resolver handle
                # the error messages.
                if not package:
                    resolution_queue.append((
                        install.dependency_set,
                        constraint["name"],
                        constraint["version"],
                        "amd64",
                        install.suites,
                        install.mergedusr,
                        False,
                    ))
                    continue

                source = sources[package["Dist"]]
                architectures = source["architectures"]

            for arch in architectures:
                resolution_queue.append((
                    install.dependency_set,
                    constraint["name"],
                    constraint["version"],
                    arch,
                    install.suites,
                    install.mergedusr,
                    False,
                ))

    for i in range(0, _ITERATION_MAX + 1):
        if not len(resolution_queue):
            break
        if i == _ITERATION_MAX:
            fail("apt.install exhausted, please file a bug")

        (dependency_set_name, name, version, arch, suites, mergedusr, is_transitive_dependency) = resolution_queue.pop()

        report_progress("Resolving %s:%s" % (name, arch))

        # TODO: Flattening approach of resolving dependencies has to change.
        (package, dependencies, unmet_dependencies) = resolver.resolve_all(
            name = name,
            version = version,
            arch = arch,
            include_transitive = True,
            suites = suites,
        )

        if not package:
            suite_msg = " in suite(s) [%s]" % ", ".join(suites) if suites else ""
            version_msg = " at version `%s`" % "".join(version) if version else ""
            fail(
                "\n\nUnable to locate package `%s`%s for %s%s. It may only exist for specific set of architectures or suites. \n" % (name, version_msg, arch, suite_msg) +
                "   1 - Ensure that the package is available for the specified architecture. \n" +
                "   2 - Ensure that the specified version of the package is available for the specified architecture. \n" +
                "   3 - Ensure that an apt.sources_list is added for the specified architecture.\n" +
                "   4 - If using suite constraints, ensure the package exists in the specified suite(s).",
            )

        if len(unmet_dependencies):
            util.warning(
                "Following dependencies could not be resolved for %s: %s (dependency set %s)" % (
                    name,
                    ",".join([up[0] for up in unmet_dependencies]),
                    dependency_set_name,
                ),
            )

        # Key every package by the architecture we are resolving for, not by the
        # package's own `Architecture` field.
        # For arch-specific packages these are the same.
        # For `Architecture: all` packages this "expands" them into one entry per target architecture,
        # so each carries its own arch-specific dependency closure instead of a single frozen one shared across arches.
        # This solves the cases where an `Architecture: all` package depends on a per-architecture package
        # (e.g. bullseye ucf: https://packages.debian.org/bullseye/ucf).
        #
        # TODO:
        # Ensure following statements are true.
        #  1- Package was resolved from a source that module listed explicitly.
        #  2- Package resolution was skipped because some other module asked for this package.
        #  3- 1) is enforced even if 2) is the case.
        glock.add_package(package, arch)

        package_key = lockfile.package_key(package, arch)
        if not is_transitive_dependency:
            package_repo_roots[mergedusr][package_key] = True

        pkg_short_key = lockfile.short_package_key(package, arch)

        already_resolved[pkg_short_key] = True

        for dep in dependencies:
            glock.add_package(dep, arch)
            dep_key = lockfile.short_package_key(dep, arch)
            if dep_key not in already_resolved:
                resolution_queue.append((
                    None,
                    dep["Package"],
                    ("=", dep["Version"]),
                    arch,
                    suites,
                    mergedusr,
                    True,
                ))
            glock.add_package_dependency(package, dep, arch)

        # Add it to dependency set
        if dependency_set_name:
            dependency_set = dependency_sets.setdefault(dependency_set_name, {
                "sets": {},
            })
            arch_set = dependency_set["sets"].setdefault(arch, {})
            arch_set[pkg_short_key] = package["Version"]

    return (package_repo_roots, dependency_set_mergedusr)
