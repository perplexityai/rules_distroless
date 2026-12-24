"unit tests that compare the lazy package index parser with a straightforward one"

load("@bazel_skylib//lib:unittest.bzl", "asserts", "unittest")
load("//apt/private:apt_deb_repository.bzl", deb_repository = "DO_NOT_DEPEND_ON_THIS_TEST_ONLY")
load("//apt/private:apt_dep_resolver.bzl", "dependency_resolver")
load("//apt/private:version_constraint.bzl", "version_constraint")

_TEST_SUITE_PREFIX = "index_parser/"

def _parse_eagerly(indices):
    """Parses every stanza when it is read, and scans the list for each provider.

    `indices` is a list of (contents, dist) tuples. Returns the packages by
    (architecture, name, version) and suite, and the providers by (architecture, name).
    """
    packages = {}
    virtual_packages = {}

    for (contents, dist) in indices:
        for group in contents.split("\n\n"):
            package = {}
            last_key = ""
            for line in group.split("\n"):
                if line.strip() == "":
                    continue
                if line[0] in [" ", "\t"]:
                    package[last_key] += "\n" + line
                    continue
                parts = line.split(": ", 1)
                last_key = parts[0]
                package[last_key] = parts[1] if len(parts) == 2 else ""

            if not package:
                continue
            package["Roots"] = "http://nowhere"
            package["Dist"] = dist
            arch = package["Architecture"]
            by_dist = packages.setdefault((arch, package["Package"], package["Version"]), {})
            by_dist.pop(dist, None)
            by_dist[dist] = package

            for virtual in version_constraint.parse_depends(package["Provides"]) if "Provides" in package else []:
                _add_provider(virtual_packages.setdefault((arch, virtual["name"]), []), package, virtual["version"])

    return (packages, virtual_packages)

def _add_provider(providers, package, provided_version):
    for (i, (other, other_provided_version)) in enumerate(providers):
        if (other["Package"], other["Dist"], other_provided_version) == (package["Package"], package["Dist"], provided_version):
            if version_constraint.relop(package["Version"], other["Version"], ">>"):
                providers[i] = (package, provided_version)
            return
    providers.append((package, provided_version))

def _stanza(*lines):
    return "\n".join(lines)

# Each value is the content of one index.
_FIXTURES = {
    "typical": "\n\n".join([
        _stanza(
            "Package: base-files",
            "Version: 11.1+deb11u9",
            "Architecture: amd64",
            "Maintainer: Santiago Vila <sanvila@debian.org>",
            "Description: Debian base system miscellaneous files",
            "Homepage: https://example.com/a: b",
        ),
        _stanza(
            "Package: mawk",
            "Architecture: amd64",
            "Version: 1.3.4",
            "Provides: awk",
        ),
        _stanza(
            "Package: tzdata",
            "Version: 2024a",
            "Architecture: all",
            "Provides: tzdata-bookworm (= 1), zoneinfo",
        ),
    ]) + "\n",
    "folded_fields": _stanza(
        "Package: folded",
        "Version: 1",
        "Architecture: amd64",
        "Description: first line",
        " second line",
        " .",
        "\ttab: not a field",
        " Package: not-the-name",
        "Tag: a::b,",
        " c::d",
    ),
    # A continuation of the fields that are read before the rest of the stanza.
    "folded_index_fields": "\n\n".join([
        _stanza("Package: folded-name", " more", "Version: 1", "Architecture: amd64"),
        _stanza("Package: folded-version", "Version: 1", " more", "Architecture: amd64"),
        _stanza("Package: folded-arch", "Version: 1", "Architecture: amd64", "\tmore"),
        _stanza("Package: folded-after-blank", "Version: 1", "  ", " more", "Architecture: amd64"),
    ]),
    "bare_keys": "\n\n".join([
        _stanza("Package: bare", "Essential", "Version: 1", "Architecture: amd64", "X-Empty:", "X-Url:http://x"),
        # The last assignment of a key wins, even if it has no value.
        _stanza("Package: bare-version", "Version: 1", "Architecture: amd64", "Version"),
        _stanza("Version", "Package: bare-version-first", "Version: 1", "Architecture: amd64"),
        _stanza("Package: bare-arch", "Version: 1", "Architecture: amd64", "Architecture", "Section: misc"),
    ]),
    "duplicate_keys": "\n\n".join([
        _stanza("Package: first", "Version: 1", "Architecture: amd64", "Package: last", "Version: 2"),
        _stanza("Package: repeated", "Version: 1", "Architecture: amd64", "Section: old"),
        _stanza("Package: repeated", "Version: 1", "Architecture: amd64", "Section: new"),
    ]),
    "similar_keys": _stanza(
        "Package-Type: deb",
        "Original-Version: 9",
        "Package: similar",
        "Version: 1",
        "Multi-Architecture: same",
        "Architecture: amd64",
        "Version-Note: 8",
        "Provides-Note: not-a-provider",
    ),
    "blank_lines": "\n\n\n" + _stanza(
        "Package: blank",
        "Version: 1",
        "Architecture: amd64",
        "   ",
        "Section: misc",
    ) + "\n\n\n\n" + _stanza(
        "Package: after-blank",
        "Version: 1",
        "Architecture: amd64",
    ) + "\n\n\n",
    "provides_first": _stanza("Provides: virtual", "Package: provides-first", "Version: 1", "Architecture: amd64"),
    "provides_repeated": "\n\n".join([
        _stanza("Package: provider", "Version: 2", "Architecture: amd64", "Provides: virtual, other (= 1), virtual"),
        _stanza("Package: provider", "Version: 10", "Architecture: amd64", "Provides: virtual, other (= 2)"),
        _stanza("Package: provider", "Version: 9", "Architecture: amd64", "Provides: virtual, other (= 1)"),
        _stanza("Package: another", "Version: 1", "Architecture: amd64", "Provides: virtual"),
        _stanza("Package: provider", "Version: 9", "Architecture: arm64", "Provides: virtual, other (= 1)"),
    ]),
    "empty": "",
    "only_newlines": "\n\n\n",
}

def _assert_same(env, indices, msg):
    (packages, virtual_packages) = _parse_eagerly(indices)
    repository = deb_repository.new()
    for (contents, dist) in indices:
        repository.parse_repository(contents, dist = dist)

    dists = {dist: None for (_, dist) in indices}.keys()

    versions = {}
    for (arch, name, version) in packages.keys():
        versions.setdefault((arch, name), []).append(version)
    asserts.equals(
        env,
        versions,
        {
            (arch, name): repository.package_versions(name = name, arch = arch)
            for (arch, names) in repository.packages.items()
            for name in names
        },
        msg,
    )

    for ((arch, name), expected) in versions.items():
        for dist in dists:
            # Before the packages are parsed.
            asserts.equals(
                env,
                [v for v in expected if dist in packages[(arch, name, v)]],
                repository.package_versions(name = name, arch = arch, suites = [dist]),
                msg,
            )

    for ((arch, name, version), by_dist) in packages.items():
        # A lookup needs a version.
        if not version:
            asserts.equals(env, None, repository.package(name = name, arch = arch, version = version), msg)
            continue

        for dist in dists:
            asserts.equals(
                env,
                by_dist.get(dist),
                repository.package(name = name, arch = arch, version = version, suites = [dist]),
                msg,
            )

        # Without suites, the last index wins. The first and a repeated lookup.
        expected = by_dist.values()[-1]
        for _ in range(2):
            actual = repository.package(name = name, arch = arch, version = version)
            asserts.equals(env, expected, actual, msg)
            asserts.equals(env, expected.keys(), actual.keys(), msg)
        asserts.equals(env, None, repository.package(name = name, arch = arch, version = version + ".1"), msg)

    asserts.equals(
        env,
        virtual_packages,
        {
            (arch, name): repository.virtual_packages(name = name, arch = arch)
            for (arch, names) in repository.virtual_packages_by_arch.items()
            for name in names
        },
        msg,
    )

def _equivalence_test(ctx):
    env = unittest.begin(ctx)

    for (name, contents) in _FIXTURES.items():
        _assert_same(env, [(contents, "bookworm")], name)

    # The same versions and providers in several suites.
    every = [
        (contents, dist)
        for dist in ["bookworm", "bookworm-security"]
        for contents in _FIXTURES.values()
    ]
    _assert_same(env, every, "every fixture in two suites")

    return unittest.end(env)

def _later_index_test(ctx):
    env = unittest.begin(ctx)

    repository = deb_repository.new()
    resolver = dependency_resolver.new(repository)

    def resolve(name):
        package = resolver.resolve_package(name = name, version = None, arch = "amd64")
        return (package["Package"], package["Version"]) if package else None

    asserts.equals(env, None, resolve("awk"))

    # An earlier answer must not hide what a new index adds.
    repository.parse_repository(_stanza("Package: mawk", "Version: 1", "Architecture: amd64", "Provides: awk"))
    asserts.equals(env, ("mawk", "1"), resolve("mawk"))
    asserts.equals(env, ("mawk", "1"), resolve("awk"))

    repository.parse_repository(_stanza("Package: mawk", "Version: 2", "Architecture: amd64", "Provides: awk"))
    asserts.equals(env, ("mawk", "2"), resolve("mawk"))
    asserts.equals(env, ("mawk", "2"), resolve("awk"))

    # The suites are part of the question.
    package = resolver.resolve_package(name = "mawk", version = None, arch = "amd64", suites = ["other"])
    asserts.equals(env, None, package)

    return unittest.end(env)

equivalence_test = unittest.make(_equivalence_test)
later_index_test = unittest.make(_later_index_test)

def index_parser_tests():
    equivalence_test(name = _TEST_SUITE_PREFIX + "equivalence")
    later_index_test(name = _TEST_SUITE_PREFIX + "later_index")
