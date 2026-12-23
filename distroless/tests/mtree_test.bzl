"tests for the paths that macros write to tar archives"

load("//distroless:defs.bzl", "home", "os_release")
load("//distroless/tests:asserts.bzl", "assert_tar_listing")

_TEST_SUITE_PREFIX = "mtree/"

def mtree_tests():
    home(
        name = "_mtree_paths",
        dirs = [
            {"gid": 1000, "home": home_dir, "uid": 1000}
            for home_dir in ["/home/app", "home/two words", ".cache", "./data"]
        ],
    )

    assert_tar_listing(
        name = _TEST_SUITE_PREFIX + "paths",
        actual = ":_mtree_paths",
        expected = """\
./.cache/
./data/
./home/app/
./home/two words/
""",
    )

    # A path without a directory has no parents, and keeps its leading dot.
    os_release(
        name = "_mtree_top_level_file",
        content = {"ID": "test"},
        path = ".os-release",
    )

    assert_tar_listing(
        name = _TEST_SUITE_PREFIX + "top_level_file",
        actual = ":_mtree_top_level_file",
        expected = """\
./.os-release
""",
    )
