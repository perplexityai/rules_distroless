"Checks a keystore with the keytool of Java"

load("@bazel_skylib//rules:diff_test.bzl", "diff_test")

def assert_keystore_listing(name, actual, expected):
    """Assert that keytool can read a keystore, and lists the expected certificates.

    Args:
        name: name of the test
        actual: label of the keystore
        expected: label of the file with the expected output
    """
    runtime = "@rules_java//toolchains:current_java_runtime"
    native.genrule(
        name = name + "_actual",
        srcs = [
            actual,
            runtime,
        ],
        outs = ["_{}.listing".format(name)],
        cmd = """
$(JAVABASE)/bin/keytool -J-Duser.language=en -J-Duser.country=US -J-Duser.timezone=UTC \
    -list -rfc -keystore $(location {}) -storepass changeit > $@
""".format(actual),
        toolchains = [runtime],
    )
    diff_test(
        name = name,
        size = "small",
        file1 = expected,
        file2 = name + "_actual",
    )
