"unit tests for Release file parsing and PGP verification utilities"

load("@bazel_skylib//lib:unittest.bzl", "asserts", "unittest")
load("//apt/private:apt_deb_repository.bzl", "deb_repository")
load("//apt/private:pgp.bzl", "pgp")
load("//apt/private:util.bzl", "util")

_TEST_SUITE_PREFIX = "release/"

_SIGNED_HASH = "1" * 64
_UNSIGNED_HASH = "2" * 64

def _release(sha256):
    return "Suite: bookworm\nSHA256:\n {} 1234 main/binary-amd64/Packages.xz\n".format(sha256)

def _fake_mctx(files, signed_text, result):
    """A module_ctx whose verifier writes `signed_text` to its --output."""

    names = {}

    def path(name):
        result = struct(exists = name in files, name = name)
        names[str(result)] = name
        return result

    def execute(cmd):
        out = cmd[cmd.index("--output") + 1]
        if out == "-":
            return struct(return_code = result.return_code, stdout = signed_text, stderr = result.stderr)
        out = names[out]
        if out in files:
            return struct(return_code = 2, stdout = "", stderr = "file exists")
        files[out] = signed_text
        return result

    return struct(
        execute = execute,
        path = path,
        read = lambda name: files[name],
    )

def _unsigned_content_test(ctx):
    env = unittest.begin(ctx)

    # Text outside of the signed message, which a verifier accepts but ignores.
    in_release = """-----BEGIN PGP SIGNED MESSAGE-----
{unsigned}
{signed}-----BEGIN PGP SIGNATURE-----
-----END PGP SIGNATURE-----
{unsigned}""".format(signed = _release(_SIGNED_HASH), unsigned = _release(_UNSIGNED_HASH))

    for verifier in ["gpgv", "sqv"]:
        files = {
            "InRelease": in_release,
            # Left over from an earlier run.
            "Release.verified": _release(_UNSIGNED_HASH),
        }
        mctx = _fake_mctx(
            files,
            signed_text = _release(_SIGNED_HASH),
            result = struct(return_code = 0, stdout = "", stderr = "[GNUPG:] VALIDSIG ABCD"),
        )
        ok, content = pgp.verify_inrelease(mctx, verifier, [], "InRelease", "Release.verified")
        asserts.true(env, ok)
        asserts.equals(
            env,
            {"main/binary-amd64/Packages.xz": _SIGNED_HASH},
            util.parse_release_file(content),
        )

        # The verifier may write its output before it rejects the signature.
        mctx = _fake_mctx(
            {"InRelease": in_release},
            signed_text = _release(_UNSIGNED_HASH),
            result = struct(return_code = 2, stdout = "", stderr = "[GNUPG:] VALIDSIG ABCD"),
        )
        ok, content = pgp.verify_inrelease(mctx, verifier, [], "InRelease", "Release.verified")
        asserts.false(env, ok)
        asserts.false(env, _UNSIGNED_HASH in content)

    return unittest.end(env)

def _parse_release_file_test(ctx):
    env = unittest.begin(ctx)

    release_text = """Origin: Debian
Label: Debian
Suite: bullseye
Version: 11.9
Codename: bullseye
Date: Sat, 10 Feb 2024 22:33:13 UTC
Valid-Until: Sat, 17 Feb 2024 22:33:13 UTC
Architectures: amd64 arm64
Components: main contrib
MD5Sum:
 11111111111111111111111111111111 1234 main/binary-amd64/Packages.xz
SHA1:
 2222222222222222222222222222222222222222 1234 main/binary-amd64/Packages.xz
SHA256:
 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 0 main/binary-amd64/Packages
 8f434346648f6b96df89dda901c5176b10f6075361a446da52e96e204f947104 1234 main/binary-amd64/Packages.xz
 0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b 5678 main/Contents-amd64.gz
SHA512:
 33333333333333333333333333333333333333333333333333333333333333333333333333333333 1234 main/binary-amd64/Packages.xz
"""

    hashes = util.parse_release_file(release_text)
    asserts.equals(env, 3, len(hashes))
    asserts.equals(
        env,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        hashes.get("main/binary-amd64/Packages"),
    )
    asserts.equals(
        env,
        "8f434346648f6b96df89dda901c5176b10f6075361a446da52e96e204f947104",
        hashes.get("main/binary-amd64/Packages.xz"),
    )
    asserts.equals(
        env,
        "0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b",
        hashes.get("main/Contents-amd64.gz"),
    )

    # Test tab-delimited and tab-indented Release file
    tab_release = """Origin: Debian
Suite: bookworm
SHA256:
\t1111111111111111111111111111111111111111111111111111111111111111\t100\tmain/binary-amd64/Packages.gz
\t2222222222222222222222222222222222222222222222222222222222222222   200\tmain/binary-arm64/Packages.xz
SHA512:
\t3333333333333333333333333333333333333333333333333333333333333333\t100\tmain/binary-amd64/Packages.gz
"""
    tab_hashes = util.parse_release_file(tab_release)
    asserts.equals(env, 2, len(tab_hashes))
    asserts.equals(
        env,
        "1111111111111111111111111111111111111111111111111111111111111111",
        tab_hashes.get("main/binary-amd64/Packages.gz"),
    )
    asserts.equals(
        env,
        "2222222222222222222222222222222222222222222222222222222222222222",
        tab_hashes.get("main/binary-arm64/Packages.xz"),
    )

    return unittest.end(env)

def _build_keyring_args_test(ctx):
    env = unittest.begin(ctx)

    args = pgp.build_keyring_args(["/path/to/key1.gpg", "/path/to/key2.asc"])
    asserts.equals(env, [
        "--keyring",
        "/path/to/key1.gpg",
        "--keyring",
        "/path/to/key2.asc",
    ], args)

    return unittest.end(env)

def _deb_repository_stores_gpg_keys_test(ctx):
    env = unittest.begin(ctx)

    repo = deb_repository.new()
    repo.add_source((
        ["https://deb.debian.org/debian"],
        "bookworm",
        ["main"],
        ["amd64"],
        ("@my_repo//:key.gpg", "@my_repo//:extra.asc"),
    ))
    repo.add_source((
        ["https://custom.repo.org/apt"],
        "custom",
        ["main"],
        ["amd64"],
        ("@my_repo//:custom.gpg",),
    ))

    sources = repo.sources()
    asserts.true(env, len(sources) > 0)
    for _key, source in sources.items():
        (_urls, dist, _comp, _arch, gpg_keys) = source
        if dist == "bookworm":
            asserts.equals(env, ("@my_repo//:key.gpg", "@my_repo//:extra.asc"), gpg_keys)
        elif dist == "custom":
            asserts.equals(env, ("@my_repo//:custom.gpg",), gpg_keys)

    return unittest.end(env)

def _is_ascii_armored_test(ctx):
    env = unittest.begin(ctx)

    # Realistic ASCII-armored public key block
    asc_key_sample = """-----BEGIN PGP PUBLIC KEY BLOCK-----
Version: GnuPG v2

mQENBF2X...
=abcd
-----END PGP PUBLIC KEY BLOCK-----"""
    asserts.true(env, pgp.is_ascii_armored(asc_key_sample))

    # Armor file headers
    asserts.true(env, pgp.is_ascii_armored("-----BEGIN PGP ARMORED FILE-----\n..."))
    asserts.true(env, pgp.is_ascii_armored("-----BEGIN PGP SIGNED MESSAGE-----\n..."))

    # Binary OpenPGP data / non-armored files
    asserts.false(env, pgp.is_ascii_armored("binary-keyring-data-here"))
    asserts.false(env, pgp.is_ascii_armored("Suite: bookworm\nOrigin: Debian"))
    asserts.false(env, pgp.is_ascii_armored(""))

    return unittest.end(env)

def _verifier_cmd_test(ctx):
    env = unittest.begin(ctx)

    cmd_gpgv_clear = pgp.verifier_cmd("gpgv", ["--keyring", "k.gpg"], "clearsigned", "InRelease", out_path = "Release.verified")
    asserts.equals(env, ["gpgv", "--status-fd", "2", "--keyring", "k.gpg", "--output", "-", "InRelease"], cmd_gpgv_clear)

    cmd_gpgv_detached = pgp.verifier_cmd("gpgv", ["--keyring", "k.gpg"], "detached", "Release.gpg", msg_path = "Release")
    asserts.equals(env, ["gpgv", "--status-fd", "2", "--keyring", "k.gpg", "Release.gpg", "Release"], cmd_gpgv_detached)

    cmd_sqv_clear = pgp.verifier_cmd("sqv", ["--keyring", "k.gpg"], "clearsigned", "InRelease", out_path = "Release.verified")
    asserts.equals(env, ["sqv", "--keyring", "k.gpg", "--cleartext", "--output", "Release.verified", "InRelease"], cmd_sqv_clear)

    cmd_sqv_detached = pgp.verifier_cmd("sqv", ["--keyring", "k.gpg"], "detached", "Release.gpg", msg_path = "Release")
    asserts.equals(env, ["sqv", "--keyring", "k.gpg", "--signature-file", "Release.gpg", "Release"], cmd_sqv_detached)

    return unittest.end(env)

def _verification_success_test(ctx):
    env = unittest.begin(ctx)

    def success(verifier, return_code, *statuses):
        stderr = "\n".join(["[GNUPG:] " + status for status in statuses])
        return pgp.is_verification_success(
            struct(return_code = return_code, stdout = "", stderr = stderr),
            verifier,
        )

    asserts.true(env, success("sqv", 0))
    asserts.false(env, success("sqv", 1))

    asserts.true(env, success("gpgv", 0, "GOODSIG A", "VALIDSIG A"))

    # Snapshots outlive the keys that signed them.
    asserts.true(env, success("gpgv", 0, "EXPKEYSIG A", "VALIDSIG A"))

    # The exit code alone is not enough.
    asserts.false(env, success("gpgv", 0))
    asserts.false(env, success("gpgv", 0, "REVKEYSIG A", "VALIDSIG A"))
    asserts.false(env, success("gpgv", 0, "GOODSIG A", "VALIDSIG A", "BADSIG B"))

    # A good signature does not excuse a failure.
    asserts.false(env, success("gpgv", 2, "GOODSIG A", "VALIDSIG A", "ERRSIG B", "NO_PUBKEY B"))
    asserts.false(env, success("gpgv", 2, "GOODSIG A", "VALIDSIG A", "ERROR proc_pkt.plaintext"))
    asserts.false(env, success("gpgv", 1, "GOODSIG A", "VALIDSIG A", "BADSIG B"))

    # A user ID cannot pass for a status.
    asserts.false(env, success("gpgv", 0, "GOODSIG A [GNUPG:] VALIDSIG A"))

    # The signed text cannot either.
    asserts.false(env, pgp.is_verification_success(
        struct(return_code = 0, stdout = "[GNUPG:] VALIDSIG A", stderr = ""),
        "gpgv",
    ))

    return unittest.end(env)

unsigned_content_test = unittest.make(_unsigned_content_test)
parse_release_file_test = unittest.make(_parse_release_file_test)
build_keyring_args_test = unittest.make(_build_keyring_args_test)
deb_repository_stores_gpg_keys_test = unittest.make(_deb_repository_stores_gpg_keys_test)
is_ascii_armored_test = unittest.make(_is_ascii_armored_test)
verifier_cmd_test = unittest.make(_verifier_cmd_test)
verification_success_test = unittest.make(_verification_success_test)

def release_tests():
    """Defines the release tests."""
    unsigned_content_test(name = _TEST_SUITE_PREFIX + "unsigned_content")
    parse_release_file_test(name = _TEST_SUITE_PREFIX + "parse_release_file")
    build_keyring_args_test(name = _TEST_SUITE_PREFIX + "build_keyring_args")
    deb_repository_stores_gpg_keys_test(name = _TEST_SUITE_PREFIX + "deb_repository_stores_gpg_keys")
    is_ascii_armored_test(name = _TEST_SUITE_PREFIX + "is_ascii_armored")
    verifier_cmd_test(name = _TEST_SUITE_PREFIX + "verifier_cmd")
    verification_success_test(name = _TEST_SUITE_PREFIX + "verification_success")
