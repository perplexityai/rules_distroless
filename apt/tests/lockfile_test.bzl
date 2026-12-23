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
