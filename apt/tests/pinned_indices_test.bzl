"unit tests for which package indices need a signature check"

load("@bazel_skylib//lib:unittest.bzl", "asserts", "unittest")
load("//apt:extensions.bzl", "fetch_and_parse_sources")
load("//apt/private:apt_deb_repository.bzl", "deb_repository")
load("//apt/private:lockfile.bzl", "lockfile")

_TEST_SUITE_PREFIX = "pinned_indices/"

_SNAPSHOT = "https://snapshot.debian.org/archive/debian/20240210T223313Z"
_ROLLING = "https://deb.debian.org/debian"

_INDEX = """\
Package: base-files
Version: 1
Architecture: amd64
"""

_INDEX_SHA256 = "a" * 64
_INDEX_INTEGRITY = "sha256-INDEX"

_RELEASE = """\
Suite: bookworm
SHA256:
 {} 1234 main/binary-amd64/Packages
""".format(_INDEX_SHA256)

def _fake_mctx(keyrings, downloads, watched, release, served):
    """A module_ctx for a repository with one uncompressed index.

    `keyrings` maps labels to file contents. The arguments of each download are
    appended to `downloads`. `served` has the names of the index files that exist.
    """
    content_by_path = {}

    def path(name):
        if name in keyrings:
            result = "/keys/{}.gpg".format(name)
            content_by_path[result] = keyrings[name]
            return result

        # Anything else, such as an output that does not exist yet.
        return struct(exists = False, name = str(name))

    def execute(cmd, **_kwargs):
        if cmd[0] == "uname":
            return struct(return_code = 0, stdout = "x86_64\n", stderr = "")
        if "sha256sum" in cmd:
            return struct(
                return_code = 0,
                stdout = "digest-of-{}  {}\n".format(content_by_path[cmd[-1]], cmd[-1]),
                stderr = "",
            )

        # gpgv writes the signed text to stdout.
        return struct(return_code = 0, stdout = release, stderr = "[GNUPG:] VALIDSIG ABCD")

    def download(url, integrity = "", sha256 = "", block = True, **_kwargs):
        urls = [url] if type(url) == "string" else url
        name = urls[0].split("/")[-1]
        downloads.append(struct(integrity = integrity, name = name, sha256 = sha256, urls = urls))
        result = struct(
            success = name == "InRelease" or name in served,
            integrity = _INDEX_INTEGRITY,
        )
        return result if block else struct(wait = lambda: result)

    return struct(
        download = download,
        execute = execute,
        os = struct(arch = "amd64", environ = {}, name = "linux"),
        path = path,
        read = lambda _: _INDEX,
        report_progress = lambda _: None,
        watch = watched.append,
        which = lambda name: "/usr/bin/gpgv" if name == "gpgv" else None,
    )

def _fetch(facts, gpg_keys, keyrings, uris = [_SNAPSHOT], release = _RELEASE, served = ["Packages"], formats = {}, reproducible_uris = {}):
    """Fetches the index and returns what was downloaded and the facts to store."""
    downloads = []
    watched = []
    mctx = _fake_mctx(keyrings, downloads, watched, release, served)
    formats = dict(formats)

    glock = lockfile.empty(mctx)
    glock.facts().update(facts)

    repo = deb_repository.new()
    repo.add_source((uris, "bookworm", ["main"], ["amd64"], tuple(gpg_keys)))
    used_keys = fetch_and_parse_sources(mctx, repo, glock, {}, formats, reproducible_uris)

    return struct(
        facts = {k: v for (k, v) in glock.facts().items() if k in used_keys},
        formats = formats,
        index = [d for d in downloads if d.name == "Packages"][0],
        indices = [d for d in downloads if d.name.startswith("Packages")],
        verified = any([d.name == "InRelease" for d in downloads]),
        versions = repo.package_versions(name = "base-files", arch = "amd64"),
        watched = watched,
    )

def _pinned_test(ctx):
    env = unittest.begin(ctx)
    keyrings = {"debian": "OLD"}

    first = _fetch({}, ["debian"], keyrings)
    asserts.true(env, first.verified, "an index without a pin must be verified")
    asserts.equals(env, _INDEX_SHA256, first.index.sha256)
    asserts.equals(env, [_INDEX_INTEGRITY], first.facts.values())

    second = _fetch(first.facts, ["debian"], keyrings)
    asserts.false(env, second.verified, "a pinned index must not need the Release file")
    asserts.equals(env, _INDEX_INTEGRITY, second.index.integrity)
    asserts.equals(env, first.facts, second.facts)
    asserts.equals(env, ["1"], second.versions)

    # The keyring decides whether the pin is valid, so a change must be noticed.
    asserts.equals(env, ["/keys/debian.gpg"], second.watched)

    return unittest.end(env)

def _key_change_test(ctx):
    env = unittest.begin(ctx)

    facts = _fetch({}, ["debian"], {"debian": "OLD"}).facts

    # Same label, new content.
    result = _fetch(facts, ["debian"], {"debian": "NEW"})
    asserts.true(env, result.verified, "new keyring content must verify again")
    asserts.equals(env, _INDEX_SHA256, result.index.sha256)
    asserts.false(env, result.facts.keys() == facts.keys())

    result = _fetch(facts, ["debian", "extra"], {"debian": "OLD", "extra": "EXTRA"})
    asserts.true(env, result.verified, "an additional keyring must verify again")

    # The label and the order of the keyrings do not matter.
    result = _fetch(facts, ["renamed"], {"renamed": "OLD"})
    asserts.false(env, result.verified)

    keyrings = {"debian": "OLD", "extra": "EXTRA"}
    facts = _fetch({}, ["debian", "extra"], keyrings).facts
    asserts.false(env, _fetch(facts, ["extra", "debian"], keyrings).verified)

    return unittest.end(env)

def _unsigned_test(ctx):
    env = unittest.begin(ctx)

    unsigned = _fetch({}, [], {})
    asserts.false(env, unsigned.verified)
    asserts.equals(env, _INDEX_INTEGRITY, _fetch(unsigned.facts, [], {}).index.integrity)

    result = _fetch(unsigned.facts, ["debian"], {"debian": "OLD"})
    asserts.true(env, result.verified, "a pin that was never verified must not be reused")

    # Lockfiles from before the keyring was part of the key.
    facts = {key.replace("Packages+unsigned", "Packages"): value for (key, value) in unsigned.facts.items()}
    asserts.true(env, _fetch(facts, ["debian"], {"debian": "OLD"}).verified)

    return unittest.end(env)

def _rolling_test(ctx):
    env = unittest.begin(ctx)
    keyrings = {"debian": "OLD"}

    first = _fetch({}, ["debian"], keyrings, uris = [_ROLLING])
    asserts.equals(env, {}, first.facts)

    # Such a pin is never written, but a lockfile can be edited.
    snapshot = _fetch({}, ["debian"], keyrings).facts
    facts = {key.replace(_SNAPSHOT, _ROLLING): value for (key, value) in snapshot.items()}
    asserts.true(env, _fetch(facts, ["debian"], keyrings, uris = [_ROLLING]).verified)

    return unittest.end(env)

_MIRROR = "https://mirror.example.com/debian"

_RELEASE_WITH_FORMATS = """\
Suite: bookworm
SHA256:
 {} 1234 main/binary-amd64/Packages
 {} 123 main/binary-amd64/Packages.gz
 {} 12 main/binary-amd64/Packages.xz
""".format(_INDEX_SHA256, "b" * 64, "c" * 64)

def _index_urls(name, uris = [_ROLLING, _MIRROR]):
    return ["{}/dists/bookworm/main/binary-amd64/{}".format(uri, name) for uri in uris]

def _one_download_test(ctx):
    env = unittest.begin(ctx)

    def fetch(served, **kwargs):
        return _fetch(
            {},
            ["debian"],
            {"debian": "OLD"},
            uris = [_ROLLING, _MIRROR + "/"],
            release = _RELEASE_WITH_FORMATS,
            served = ["Packages"] + served,
            **kwargs
        )

    # The fake needs a download of the uncompressed index, so make that the preferred format.
    key = fetch([]).formats.keys()[0]
    result = fetch(["Packages.xz", "Packages.gz"], formats = {key: ""})
    asserts.equals(env, [_index_urls("Packages")], [d.urls for d in result.indices])
    asserts.equals(env, _INDEX_SHA256, result.index.sha256)

    # A Release file can list a file that is not served. Try one format after the other.
    result = fetch([])
    asserts.equals(
        env,
        [
            (_index_urls("Packages.xz"), "c" * 64),
            (_index_urls("Packages.gz"), "b" * 64),
            (_index_urls("Packages"), _INDEX_SHA256),
        ],
        [(d.urls, d.sha256) for d in result.indices],
    )
    asserts.equals(env, {key: ""}, result.formats)

    # The cached format is not served anymore.
    result = fetch([], formats = {key: ".gz"})
    asserts.equals(env, ["Packages.gz", "Packages.xz", "Packages"], [d.name for d in result.indices])

    return unittest.end(env)

def _unknown_content_test(ctx):
    env = unittest.begin(ctx)

    # Without a hash, a mirror can have other content, and any format can be missing.
    result = _fetch({}, [], {}, uris = [_ROLLING, _MIRROR])
    asserts.equals(
        env,
        [
            _index_urls("Packages" + ext, [uri])
            for uri in [_ROLLING, _MIRROR]
            for ext in [".xz", ".gz", "", ".bz2"]
        ],
        [d.urls for d in result.indices],
    )

    return unittest.end(env)

def _reproducible_uri_test(ctx):
    env = unittest.begin(ctx)

    # The trailing slash does not matter.
    uris = [_SNAPSHOT, _MIRROR + "/"]
    asserts.equals(env, {}, _fetch({}, [], {}, uris = uris).facts)

    first = _fetch({}, [], {}, uris = uris, reproducible_uris = {_MIRROR: True})
    asserts.equals(env, [_INDEX_INTEGRITY], first.facts.values())

    # The mirrors have the same content if its hash is known.
    second = _fetch(first.facts, [], {}, uris = uris, formats = first.formats, reproducible_uris = {_MIRROR: True})
    asserts.equals(env, [_index_urls("Packages", [_SNAPSHOT, _MIRROR])], [d.urls for d in second.indices])
    asserts.equals(env, _INDEX_INTEGRITY, second.index.integrity)

    return unittest.end(env)

one_download_test = unittest.make(_one_download_test)
unknown_content_test = unittest.make(_unknown_content_test)
reproducible_uri_test = unittest.make(_reproducible_uri_test)
pinned_test = unittest.make(_pinned_test)
key_change_test = unittest.make(_key_change_test)
unsigned_test = unittest.make(_unsigned_test)
rolling_test = unittest.make(_rolling_test)

def pinned_indices_tests():
    """Defines the pinned_indices tests."""
    one_download_test(name = _TEST_SUITE_PREFIX + "one_download")
    unknown_content_test(name = _TEST_SUITE_PREFIX + "unknown_content")
    reproducible_uri_test(name = _TEST_SUITE_PREFIX + "reproducible_uri")
    pinned_test(name = _TEST_SUITE_PREFIX + "pinned")
    key_change_test(name = _TEST_SUITE_PREFIX + "key_change")
    unsigned_test(name = _TEST_SUITE_PREFIX + "unsigned")
    rolling_test(name = _TEST_SUITE_PREFIX + "rolling")
