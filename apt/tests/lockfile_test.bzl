"unit tests for lockfile.bzl"

load("@bazel_skylib//lib:unittest.bzl", "asserts", "unittest")
load("//apt/private:lockfile.bzl", "lockfile")

_TEST_SUITE_PREFIX = "lockfile/"

# Sources that share a suite are recorded together, without duplicates.
def _add_source_merges_test(ctx):
    env = unittest.begin(ctx)

    lock = lockfile.empty(struct())

    lock.add_source(
        suite = "bookworm",
        types = ["deb"],
        uris = ["https://deb.debian.org/debian"],
        components = ["main"],
        architectures = ["amd64"],
    )
    lock.add_source(
        suite = "bookworm",
        types = ["deb"],
        uris = ["https://deb.debian.org/debian"],
        components = ["main"],
        architectures = ["arm64"],
    )

    source = lock.sources()["bookworm"]
    asserts.equals(env, ["amd64", "arm64"], source["architectures"])

    # Re-adding an architecture that's already recorded must not duplicate it.
    lock.add_source(
        suite = "bookworm",
        types = ["deb"],
        uris = ["https://deb.debian.org/debian"],
        components = ["main"],
        architectures = ["amd64", "arm64"],
    )

    source = lock.sources()["bookworm"]
    asserts.equals(env, ["amd64", "arm64"], source["architectures"])

    # A different suite must not be affected by other suites' architectures.
    lock.add_source(
        suite = "sid",
        types = ["deb"],
        uris = ["https://deb.debian.org/debian"],
        components = ["main"],
        architectures = ["riscv64"],
    )
    asserts.equals(env, ["riscv64"], lock.sources()["sid"]["architectures"])
    asserts.equals(env, ["amd64", "arm64"], lock.sources()["bookworm"]["architectures"])

    # Another repository can have the same suite.
    lock.add_source(
        suite = "bookworm",
        types = ["deb"],
        uris = ["https://example.com/debian"],
        components = ["main", "contrib"],
        architectures = ["amd64"],
    )
    asserts.equals(
        env,
        {
            "types": ["deb"],
            "uris": ["https://deb.debian.org/debian", "https://example.com/debian"],
            "components": ["main", "contrib"],
            "architectures": ["amd64", "arm64"],
        },
        lock.sources()["bookworm"],
    )

    return unittest.end(env)

add_source_merges_test = unittest.make(_add_source_merges_test)

def lockfile_tests():
    dependency_set_slice_test(name = _TEST_SUITE_PREFIX + "dependency_set_slice")
    package_without_section_test(name = _TEST_SUITE_PREFIX + "package_without_section")
    package_source_urls_test(name = _TEST_SUITE_PREFIX + "package_source_urls")
    add_source_merges_test(name = _TEST_SUITE_PREFIX + "add_source_merges")

def _package_source_urls_test(ctx):
    env = unittest.begin(ctx)
    lock = lockfile.empty(struct())
    package = {
        "Architecture": "amd64",
        "Dist": "noble",
        "Filename": "pool/main/e/example_1_amd64.deb",
        "Package": "example",
        "Roots": ["https://example.org/ppa"],
        "SHA256": "abc",
        "Section": "libs",
        "Size": "1",
        "Version": "1",
    }
    lock.add_source("noble", ["deb"], ["https://example.org/ubuntu"], ["main"], ["amd64"])
    lock.add_package(package)
    key = lockfile.package_key(package)
    expected = ["https://example.org/ppa/" + package["Filename"]]
    asserts.equals(env, expected, lock.packages()[key]["urls"])

    # A v2 lock without per-package URLs remains readable. Resolving its
    # package again must replace the old suite URL with the selected PPA URL.
    legacy = json.decode(lock.as_json())
    legacy["packages"][key].pop("urls")
    restored = lockfile.from_json(struct(), json.encode(legacy))
    asserts.equals(env, ["https://example.org/ubuntu/" + package["Filename"]], restored.packages()[key]["urls"])
    restored.add_package(package)
    asserts.equals(env, expected, restored.packages()[key]["urls"])
    return unittest.end(env)

package_source_urls_test = unittest.make(_package_source_urls_test)

# `Section` is optional, and third-party repositories often leave it out.
def _package_without_section_test(ctx):
    env = unittest.begin(ctx)
    lock = lockfile.empty(struct())
    package = {
        "Architecture": "amd64",
        "Dist": "stable",
        "Filename": "pool/example_1_amd64.deb",
        "Package": "example",
        "Roots": ["https://example.org/apt"],
        "SHA256": "abc",
        "Size": "1",
        "Version": "1",
    }
    lock.add_package(package)
    asserts.equals(env, "", lock.packages()[lockfile.package_key(package)]["section"])
    return unittest.end(env)

package_without_section_test = unittest.make(_package_without_section_test)

def _dependency_set_slice_test(ctx):
    env = unittest.begin(ctx)
    lock = lockfile.empty(struct())

    def add(name, dist, depends_on = []):
        package = {
            "Architecture": "amd64",
            "Dist": dist,
            "Filename": name + ".deb",
            "Package": name,
            "Roots": ["https://example.org/" + dist],
            "SHA256": "abc",
            "Size": "1",
            "Version": "1",
        }
        lock.add_package(package)
        for dependency in depends_on:
            lock.add_package_dependency(package, dependency)
        return package

    for dist in ["stable", "updates", "sid"]:
        lock.add_source(dist, ["deb"], ["https://example.org/" + dist], ["main"], ["amd64"])

    libbar = add("libbar", "updates")
    libfoo = add("libfoo", "stable", [libbar])

    # Dependencies can be circular.
    lock.add_package_dependency(libbar, libfoo)
    app = add("app", "stable", [libfoo])
    lock.dependency_sets()["app"] = {"sets": {"amd64": {lockfile.short_package_key(app): "1"}}}
    lock.facts()["index"] = "sha256-INDEX"
    before = lock.dependency_set_as_json("app")

    # What other sets need does not change the slice.
    other = add("other", "sid", [libfoo])
    lock.dependency_sets()["other"] = {"sets": {"amd64": {lockfile.short_package_key(other): "1"}}}
    lock.facts()["other"] = "sha256-OTHER"
    asserts.equals(env, before, lock.dependency_set_as_json("app"))
    asserts.false(env, "\n" in before, "the JSON must be compact")

    restored = lockfile.from_json(struct(), before)
    asserts.equals(env, {"app": lock.dependency_sets()["app"]}, restored.dependency_sets())
    asserts.equals(
        env,
        {lockfile.package_key(package): lock.packages()[lockfile.package_key(package)] for package in [libbar, libfoo, app]},
        restored.packages(),
    )
    asserts.equals(env, ["stable", "updates"], sorted(restored.sources().keys()))
    asserts.equals(env, {}, restored.facts())

    return unittest.end(env)

dependency_set_slice_test = unittest.make(_dependency_set_slice_test)
