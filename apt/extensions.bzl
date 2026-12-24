"apt extensions"

load("//apt/private:apt_deb_repository.bzl", "deb_repository")
load("//apt/private:apt_dep_resolver.bzl", "dependency_resolver")
load("//apt/private:auth.bzl", "get_auth")
load("//apt/private:deb_archive.bzl", "host_coreutils", "host_zstd")
load("//apt/private:deb_filemap.bzl", "deb_filemap")
load("//apt/private:deb_import.bzl", "deb_import")
load("//apt/private:install_resolver.bzl", "resolve_installs")
load("//apt/private:lockfile.bzl", "lockfile")
load("//apt/private:package_overrides.bzl", "package_overrides")
load("//apt/private:pgp.bzl", "pgp")
load("//apt/private:translate_dependency_set.bzl", "check_template_variable_collision", "translate_dependency_set")
load("//apt/private:util.bzl", "util")

def _index_download(mctx, urls, output, sha256, integrity, auth, ext):
    """Describes the download of one index file. `start` returns a token to wait on."""
    return struct(
        ext = ext,
        output = output,
        start = lambda: mctx.download(
            url = urls,
            output = output,
            integrity = integrity,
            sha256 = sha256,
            allow_fail = True,
            auth = auth,
            block = False,
        ),
        urls = urls,
    )

def _start_downloads(mctx, urls, dist, comp, arch, integrity, source_id, cached_format = None, hashes = None):
    """Initiate package index downloads with block=False.

    If the hash of the index is known, every mirror has to serve the same content.
    Then this starts one download of the preferred format, with the mirrors as
    alternatives. Otherwise it is not known what each mirror serves, so this tries
    every format on every mirror.

    If cached_format is set, that extension is attempted first. Without hashes from a
    Release file it is the only one, to avoid 404 warnings for formats the remote
    doesn't serve.

    Returns a list of (index download, token). The token is None if the download is
    only a fallback that did not start yet.
    """
    target_triple = "{}/{}/{}".format(dist, comp, arch)

    # Order of these matter, we want to try the one that is most likely first.
    # .bz2 is last since it is the only one that needs a tool from the host.
    extensions = [".xz", ".gz", "", ".bz2"]

    # Filter extensions if we have verified hashes from Release file
    if hashes != None:
        extensions = [
            ext
            for ext in extensions
            if "{}/binary-{}/Packages{}".format(comp, arch, ext) in hashes
        ]
        if not extensions:
            fail("No Packages index found in Release file for suite '{}', component '{}', arch '{}'".format(dist, comp, arch))

        # The repository may have stopped serving the cached format, so keep the others.
        if cached_format in extensions:
            extensions = [cached_format] + [ext for ext in extensions if ext != cached_format]
    elif cached_format in extensions:
        extensions = [cached_format]

    base_auth = get_auth(mctx, urls)
    known_content = hashes != None or bool(integrity)
    mirror_groups = [urls] if known_content else [[url] for url in urls]
    downloads = []

    for (group_idx, mirrors) in enumerate(mirror_groups):
        for ext in extensions:
            # Each download gets a unique output directory to prevent
            # concurrent downloads from clobbering each other's files.
            # Without this, the uncompressed variant ("") and a decompressed
            # .xz/.gz/.bz2 would both write to the same final path.
            ext_name = ext.lstrip(".") if ext else "raw"
            path = "{}/binary-{}/Packages{}".format(comp, arch, ext)
            index_urls = {url: "{}/dists/{}/{}".format(url, dist, path) for url in mirrors}

            downloads.append(_index_download(
                mctx,
                urls = index_urls.values(),
                output = "{}/{}/{}/{}/Packages{}".format(source_id, target_triple, group_idx, ext_name, ext),
                sha256 = hashes[path] if hashes != None else "",
                integrity = integrity if hashes == None else "",
                auth = {index_urls[url]: base_auth[url] for url in mirrors if url in base_auth},
                ext = ext,
            ))

    return [
        (download, download.start() if index == 0 or not known_content else None)
        for (index, download) in enumerate(downloads)
    ]

def _decompress(mctx, zstd, ext, archive, output):
    if zstd and ext != ".bz2":
        return mctx.execute([zstd, "--decompress", "--force", "--quiet", "-o", output, archive])

    # There is no pinned tool for bzip2, or for other host platforms.
    #  --keep       -> keep the original file (Bazel might be still committing the output to the cache)
    #  --force      -> overwrite the output if it exists
    tool = {".bz2": "bzip2", ".gz": "gzip", ".xz": "xz"}[ext]
    return mctx.execute([tool, "--decompress", "--keep", "--force", archive])

def _resolve_downloads(mctx, zstd, downloads):
    """Wait on downloads in priority order, decompress the first success.

    Returns (output_path, integrity, ext) on success.
    """
    failed_attempts = []
    result = None
    for (index_download, token) in downloads:
        # A download that is running has to end, even if it is not needed anymore.
        if result != None and token == None:
            continue
        download = (token or index_download.start()).wait()
        if result != None:
            continue

        ext = index_download.ext
        decompress_r = None
        if download.success:
            index = index_download.output.removesuffix(ext)
            if ext:
                decompress_r = _decompress(mctx, zstd, ext, index_download.output, index)
            if not ext or decompress_r.return_code == 0:
                result = (index, download.integrity, ext)
                continue
        failed_attempts.append((", ".join(index_download.urls), download, decompress_r))
    if result != None:
        return result

    attempt_messages = []
    for (failed_url, download, decompress) in failed_attempts:
        reason = "unknown"
        if not download.success:
            reason = "Download failed. See warning above for details."
        elif decompress.return_code != 0:
            reason = "Decompression failed with non-zero exit code.\n\n{}\n{}".format(decompress.stderr, decompress.stdout)
        attempt_messages.append("""\n*) Failed '{}'\n\n{}""".format(failed_url, reason))

    fail("""
** Tried to download {} different package indices and all failed.

{}
        """.format(len(failed_attempts), "\n".join(attempt_messages)))

def _key_digests(mctx, gpg_keys):
    """Returns a dict from each keyring label to the sha256 of the file."""
    gpg_keys = {key: True for key in gpg_keys}.keys()
    if not gpg_keys:
        return {}

    paths = [mctx.path(key) for key in gpg_keys]

    # Bazel 8 and later do not watch the path of a label, and nothing else may
    # read the keyring when all of its indices are pinned.
    for path in paths:
        mctx.watch(path)

    coreutils = host_coreutils(mctx)
    digests = {}
    for (key, path) in zip(gpg_keys, paths):
        result = mctx.execute([coreutils, "sha256sum", path])
        if result.return_code != 0:
            fail("Could not hash the keyring {}: {}".format(key, result.stderr))

        # The line starts with a backslash if the path needs escaping.
        digests[key] = result.stdout.split(" ")[0].removeprefix("\\")
    return digests

def fetch_and_parse_sources(mctx, repo, glock, snapshot_indices, formats, reproducible_uris = {}):
    """Fetch all package indices in parallel, then parse them.

    Args:
        mctx: the module_ctx.
        repo: a deb_repository with the sources. The indices are added to it.
        glock: the lockfile, which holds the pinned index hashes.
        snapshot_indices: dict to which the fact keys of snapshot indices are added.
        formats: dict from fact key to the known index format. Updated in place.
        reproducible_uris: set (as a dict) of URIs, without a trailing slash, whose
            content never changes. The known snapshot archives do not need to be in it.

    Returns:
        The set (as a dict) of fact keys that belong to the current sources,
        so the caller can prune stale facts left behind by previous URLs.
    """

    # Resolving a label can restart the extension, and Bazel 7 crashes if that
    # happens while downloads are running. Do it before starting any.
    zstd = host_zstd(mctx)
    key_digests = _key_digests(mctx, [
        key
        for (_, _, _, _, gpg_keys) in repo.sources().values()
        for key in gpg_keys
    ])

    pending = []
    seen = {}
    used_keys = {}
    verified_releases = {}

    def get_release_hashes(dist, urls, gpg_keys):
        cache_key = (dist, tuple(urls), tuple([str(k) for k in gpg_keys]))
        if cache_key in verified_releases:
            return verified_releases[cache_key]
        release_content = pgp.download_and_verify_release(mctx, urls, dist, gpg_keys)
        hashes = util.parse_release_file(release_content)
        verified_releases[cache_key] = hashes
        return hashes

    for source in repo.sources().values():
        (urls, dist, component, architecture, gpg_keys) = source

        # Deduplicate: multiple dict entries can map to the same logical source
        # (one entry per URL in the urls list). Only process each unique
        # (URLs, dist, component, architecture) combination once.
        dedup_key = util.index_fact_key(dist, component, architecture, "Packages", urls)
        if dedup_key in seen:
            continue
        seen[dedup_key] = True

        # We assume that `url` does not contain a trailing forward slash when passing to
        # functions below. If one is present, remove it. Some HTTP servers do not handle
        # redirects properly when a path contains "//"
        urls = [url.rstrip("/") for url in urls]

        # A pinned hash is only as trustworthy as the check it passed when it was
        # pinned. Separate the pins of unsigned sources, and the pins that were
        # verified with other keyrings, so that those get verified again.
        index_type = util.signed_index_type([key_digests[key] for key in gpg_keys])
        pkg_fact_key = util.index_fact_key(dist, component, architecture, index_type, urls)
        used_keys[pkg_fact_key] = True
        if util.is_immutable_source(urls, reproducible_uris):
            snapshot_indices[pkg_fact_key] = True

        # Check cached format info to avoid 404 warnings on subsequent runs
        cached_pkg_format = formats.get(pkg_fact_key)

        # A snapshot does not change, so a pinned index needs no Release file.
        # Its hash is checked by the download.
        pinned = pkg_fact_key in snapshot_indices and glock.facts().get(pkg_fact_key)
        hashes = None
        if gpg_keys and not pinned:
            hashes = get_release_hashes(dist, urls, gpg_keys)

        # Pass 1: Initiate all downloads with block=False
        # For snapshot suites, integrity hashes from facts enable instant cache hits.
        # Cached formats put the known-good extension first.
        mctx.report_progress("starting downloads: {}/{} for {}".format(dist, component, architecture))
        pkg_tokens = _start_downloads(
            mctx,
            urls,
            dist,
            component,
            architecture,
            glock.facts().get(pkg_fact_key, ""),
            source_id = len(seen),
            cached_format = cached_pkg_format,
            hashes = hashes,
        )

        pending.append((urls, dist, component, architecture, pkg_tokens, pkg_fact_key))

    # Pass 2: Wait, decompress, parse
    for (urls, dist, comp, arch, pkg_tokens, pkg_fk) in pending:
        if not pkg_tokens:
            continue
        mctx.report_progress("resolving Package indices: {}/{} for {}".format(dist, comp, arch))
        (output, integrity, ext) = _resolve_downloads(mctx, zstd, pkg_tokens)
        if pkg_fk in snapshot_indices:
            glock.facts()[pkg_fk] = integrity
        formats[pkg_fk] = ext

        mctx.report_progress("parsing Package indices: {}/{} for {}".format(dist, comp, arch))
        repo.parse_package_index(mctx.read(output), urls, dist)

    return used_keys

def compute_package_repo_modes(packages, roots_by_mode):
    """Finds which variants of each package repository the dependency sets need.

    Args:
        packages: the packages of the lockfile.
        roots_by_mode: dict from `mergedusr` to the set (as a dict) of requested package keys.

    Returns:
        A dict from package key to the set (as a dict) of `mergedusr` values.
    """
    modes = {}

    for (mergedusr, roots) in roots_by_mode.items():
        pending = roots.keys()
        seen = {}

        for _ in range(len(packages)):
            if not pending:
                break

            current = pending
            pending = []
            for package_key in current:
                if package_key in seen:
                    continue
                if package_key not in packages:
                    fail("illegal state: package %s is not in lockfile" % package_key)

                seen[package_key] = True
                modes.setdefault(package_key, {})[mergedusr] = True
                pending.extend(packages[package_key]["depends_on"])

        if pending:
            fail("dependency traversal for package repository generation did not converge")

    return modes

def filter_package_templates(package_templates, depset_name):
    """Filters package templates applicable to a specific dependency set.

    Args:
        package_templates: list of package template dictionaries.
        depset_name: name of the dependency set.

    Returns:
        A list of package template dictionaries applicable to depset_name.
    """
    return [
        pt
        for pt in package_templates
        if not pt.get("dependency_sets") or depset_name in pt["dependency_sets"]
    ]

def extension_metadata(mctx, facts, formats, used_keys, snapshot_indices):
    """Returns what Bazel stores in `MODULE.bazel.lock` about the evaluation.

    Args:
        mctx: the module_ctx.
        facts: dict from fact key to the hash of the index.
        formats: dict from fact key to the known index format.
        used_keys: set (as a dict) of the fact keys of the current sources.
        snapshot_indices: set (as a dict) of the fact keys of snapshot indices.

    Returns:
        The `extension_metadata`. None if this Bazel version does not have it.
    """
    if not hasattr(mctx, "extension_metadata"):
        return None

    reproducible = util.is_reproducible(used_keys, snapshot_indices)
    if not hasattr(mctx, "facts"):
        return mctx.extension_metadata(reproducible = reproducible)

    (cacheable_indices, cacheable_formats) = util.prune_uncacheable_facts(
        facts,
        formats,
        used_keys,
        snapshot_indices,
    )
    return mctx.extension_metadata(
        facts = {"indices": cacheable_indices, "formats": cacheable_formats},
        reproducible = reproducible,
    )

def _distroless_extension(mctx, required_overrides, root_only_overrides = False):
    # Detect facts API availability
    use_facts = hasattr(mctx, "facts")
    cached_facts = mctx.facts if use_facts else {}
    coreutils = None

    # Seed glock from facts or lockfile
    if use_facts:
        glock = lockfile.empty(mctx)
        for (k, v) in cached_facts.get("indices", {}).items():
            glock.facts()[k] = v
    else:
        # Find this before any download starts. Bazel 7 fails if it has to restart
        # the extension to fetch a tool while downloads are running.
        coreutils = host_coreutils(mctx)

        # as-in-mach 9
        glock = lockfile.merge(mctx, [
            lockfile.from_json(mctx, mctx.read(lock.into))
            for mod in mctx.modules
            for lock in mod.tags.lock
        ])

    snapshot_indices = {}
    reproducible_uris = {}

    repo = deb_repository.new()
    resolver = dependency_resolver.new(repo)

    for mod in mctx.modules:
        # TODO: also enfore that every module explicitly lists their sources_list
        # otherwise they'll break if the sources_list that the module depends on
        # magically disappears.
        for sl in mod.tags.sources_list:
            uris = [uri.removeprefix("mirror+") for uri in sl.uris]
            architectures = sl.architectures
            gpg_keys = list(sl.gpg_keys)

            if gpg_keys and sl.allow_unsigned:
                fail(
                    "\n\nRepository source for suite(s) {} from {} specified both GPG keyring(s) and `allow_unsigned = True`.\n\n".format(sl.suites, sl.uris) +
                    "These options are mutually exclusive. Either remove `allow_unsigned = True` to enable signature verification, or remove `gpg_keys` to allow unsigned repositories.\n",
                )

            if not gpg_keys and not sl.allow_unsigned:
                fail(
                    "\n\nRepository source for suite(s) {} from {} has no GPG/OpenPGP keyring specified (`gpg_keys`).\n\n".format(sl.suites, sl.uris) +
                    "Cryptographic OpenPGP signature verification is required by default to guarantee repository integrity.\n" +
                    "To resolve this, either:\n" +
                    "  1 - Provide the repository GPG keyring(s) via `gpg_keys = [\"//keys:debian.gpg\"]` (or `.asc`).\n" +
                    "  2 - Explicitly allow unsigned repositories by setting `allow_unsigned = True` in `apt.sources_list`.\n",
                )

            if sl.reproducible:
                reproducible_uris.update({uri.rstrip("/"): True for uri in uris})

            for suite in sl.suites:
                glock.add_source(
                    suite,
                    uris = uris,
                    types = sl.types,
                    components = sl.components,
                    architectures = architectures,
                )

                repo.add_source(
                    (uris, suite, sl.components, architectures, tuple(gpg_keys)),
                )

    # Seed cached formats from facts (which extensions each remote serves)
    formats = dict(cached_facts.get("formats", {}))

    # Fetch all sources_list in parallel and parse them. `used_keys` is the set
    # of fact keys for the current sources, used below to prune stale facts.
    used_keys = fetch_and_parse_sources(mctx, repo, glock, snapshot_indices, formats, reproducible_uris)

    dependency_sets = glock.dependency_sets()

    (package_repo_roots, dependency_set_mergedusr) = resolve_installs(
        resolver = resolver,
        glock = glock,
        installs = [install for mod in mctx.modules for install in mod.tags.install],
        report_progress = mctx.report_progress,
    )

    package_templates = []
    for mod in mctx.modules:
        for pt in mod.tags.package_template:
            if not mod.is_root:
                fail("apt.package_template can only be declared by the root module, but was declared in module '{}'.".format(mod.name))
            if pt.template and pt.template_file:
                fail("apt.package_template: exactly one of 'template' or 'template_file' must be specified, not both.")
            if not pt.template and not pt.template_file:
                fail("apt.package_template: either 'template' or 'template_file' must be specified.")

            if not pt.packages:
                fail("apt.package_template: 'packages' attribute must not be empty.")

            collision = check_template_variable_collision(pt.additional_variables)
            if collision:
                fail("apt.package_template: additional variable '{}' conflicts with built-in template variable.".format(collision))

            for ds in pt.dependency_sets:
                if ds not in dependency_sets:
                    fail("apt.package_template: unknown dependency_set '{}'. Available dependency sets: {}".format(
                        ds,
                        sorted(dependency_sets.keys()),
                    ))

            tmpl = pt.template if pt.template else mctx.read(pt.template_file)
            package_templates.append({
                "dependency_sets": pt.dependency_sets,
                "packages": pt.packages,
                "template": tmpl,
                "additional_variables": dict(pt.additional_variables),
            })

    # Generate a hub repo for every dependency set
    package_repo_modes = compute_package_repo_modes(glock.packages(), package_repo_roots)

    # The lockfile can still have packages that are no longer installed.
    (overrides, error) = package_overrides.collect(mctx.modules, root_only = root_only_overrides)
    error = error or package_overrides.check(package_repo_modes.keys(), overrides, required_overrides)
    if error:
        fail(error)

    for depset_name in dependency_sets.keys():
        depset_mergedusr = dependency_set_mergedusr.get(depset_name, False)
        depset_templates = filter_package_templates(package_templates, depset_name)
        translate_dependency_set(
            name = depset_name,
            depset_name = depset_name,
            lock_content = glock.dependency_set_as_json(depset_name),
            mergedusr = depset_mergedusr,
            package_templates = json.encode(depset_templates),
        )

    # Generate a repo per package which will be aliased by hub repo.
    for (package_key, package) in glock.packages().items():
        (_, name, arch, _) = lockfile.parse_package_key(package_key)

        # Each package publishes its own file list in a leaf repo to avoid circular deps.
        # Storing these in a file instead of passing filemaps as attributes cuts down lockfile size considerably.
        deb_filemap(
            name = util.sanitize(package_key) + "_filemap",
            urls = package["urls"],
            sha256 = package["sha256"],
        )

        override = overrides.get(name) if package_key in package_repo_modes else None
        modes = package_repo_modes.get(package_key, {False: True})
        repo_variants = [(util.package_repo_name(package_key), False if False in modes else True)]
        if True in modes:
            repo_variants.append((util.package_repo_name(package_key, mergedusr = True), True))

        for (repo_name, mergedusr) in repo_variants:
            deb_import(
                name = repo_name,
                target_name = repo_name,
                urls = package["urls"],
                sha256 = package["sha256"],
                mergedusr = mergedusr,
                depends_on = package["depends_on"],
                # Dependency filemaps retain resolver order.
                dep_filemaps = [
                    "@" + util.sanitize(dep) + "_filemap//:filemap.json"
                    for dep in package["depends_on"]
                ],
                package_name = package["name"],
                architecture = arch,
                override_bzl = str(override.bzl) if override else "",
                override_version = override.version if override else "",
            )

    if not use_facts:
        for mod in mctx.modules:
            if not mod.is_root:
                continue

            if len(mod.tags.lock) > 1:
                fail("There can only be one apt.lock per module.")
            elif len(mod.tags.lock) == 1:
                lock = mod.tags.lock[0]
                lock_tmp = mctx.path("apt.lock.json")
                glock.write(lock_tmp)
                lockf_wksp = mctx.path(lock.into)

                # mctx.file can only write to the directory of the extension.
                result = mctx.execute([coreutils, "cp", "-f", lock_tmp, lockf_wksp])
                if result.return_code != 0:
                    util.warning("Could not write the lockfile {}: {}".format(lockf_wksp, result.stderr))

    return extension_metadata(mctx, glock.facts(), formats, used_keys, snapshot_indices)

_doc = """
Module extension to create Debian repositories.

Create Debian repositories with packages "installed" in them and available
to use in Bazel.


Here's an example how to create a Debian repo:

```starlark
apt = use_extension("@rules_distroless//apt:extensions.bzl", "apt")
apt.sources_list(
    types = ["deb"],
    uris = [
        "https://snapshot.ubuntu.com/ubuntu/20240301T030400Z",
        "mirror+https://snapshot.ubuntu.com/ubuntu/20240301T030400Z"
    ],
    suites = ["noble", "noble-security", "noble-updates"],
    components = ["main"],
    architectures = ["all"]
)
apt.install(
    # dependency set isolates these installs into their own scope.
    dependency_set = "noble",
    suites = ["noble", "noble-security", "noble-updates"],
    packages = [
        "ncurses-base",
        "libncurses6",
        "tzdata",
        "coreutils:arm64",
        "libstdc++6:i386"
    ]
)
```


`apt.install` generates a package repository for each package and architecture
combination in the form of `@<TARGET_RELEASE>_<PKG_NAME>_<PKG_ARCH>`.

Each `<PACKAGE>/<ARCH>` has two targets that match the usual structure of a
Debian package: `data` and `control`.

You can use the package like so: `@<REPO>//<PACKAGE>/<ARCH>:<TARGET>`.

E.g. for the previous example, you could use `@bullseye//perl/amd64:data`.

### Resolved packages

Each dependency set repository also provides `resolved_packages.bzl`. It
defines `RESOLVED_PACKAGES`, which maps each Debian architecture to a list of
structs with the `data` and `control` labels of every resolved package,
including transitive dependencies. Use it in rules that need both archives of
each package, for example to write the file lists in `/var/lib/dpkg/info`:

```starlark
load("@noble//:resolved_packages.bzl", "RESOLVED_PACKAGES")

filegroup(
    name = "amd64_controls",
    srcs = [package.control for package in RESOLVED_PACKAGES["amd64"]],
)
```

The list describes the resolution result, so it does not reflect dependencies
that a custom `apt.package_template` leaves out.

### Lockfiles

The extension pins the hashes of the package indices that cannot change, see below.
Then it does not have to verify and download them again. Where the pins are depends
on the Bazel version:

  * If Bazel can store extension facts, they are in `MODULE.bazel.lock`. There is
    nothing to configure, check in that file. `apt.lock` has no effect.
  * Otherwise, the root module can name a file for them with `apt.lock`. The extension
    reads the file, and updates it whenever it is evaluated. The file has to exist, and
    its first content can be `{}`. Check it in.

```starlark
apt.lock(into = "//:apt.lock.json")
```

The packages are always resolved from the indices. The file that `apt.lock` writes also
lists the result, so that a change to it is visible in a review. Each dependency set
repository has the part that belongs to it in `lock.json`.

### Best Practice: use snapshot archive URLs

Debian repositories are rolling by default. The index of such a repository is not
pinned, so the resolved packages change when the upstream repository publishes a new
version. A build with an older `MODULE.bazel.lock` can fail because the repository
removed a package.

To avoid these problems and increase the reproducibility it's recommended to
avoid using normal Debian mirrors and use snapshot archives instead.

Snapshot archives provide a way to access Debian package mirrors at a point
in time. Basically, it's a "wayback machine" that allows access to (almost)
all past and current packages based on dates and version numbers.

Debian has had snapshot archives for [10+
years](https://lists.debian.org/debian-announce/2010/msg00002.html). Ubuntu
began providing a similar service recently and has packages available since
March 1st 2023.

To use these services, use a snapshot URL in `apt.sources_list`. Here are two
examples showing how to do this for Debian and Ubuntu:
  * [/examples/debian_snapshot](https://github.com/bazel-contrib/rules_distroless/tree/main/examples/debian_snapshot)
  * [/examples/ubuntu_snapshot](https://github.com/bazel-contrib/rules_distroless/tree/main/examples/ubuntu_snapshot)

For more information, please check https://snapshot.debian.org and/or
https://snapshot.ubuntu.com.

A mirror of a snapshot archive is not recognized by its host name. If its content never
changes, set `reproducible = True` in its `apt.sources_list` to pin the indices too.

If all sources are snapshots and the Bazel version can store extension facts,
`MODULE.bazel.lock` has only the pinned index hashes, not the generated repositories.

### More than one extension

Use `make_apt_extension` to define extensions with other names in your own module.
Each one resolves its packages independently.

### GPG / OpenPGP Signature Verification

`rules_distroless` supports verifying the cryptographic OpenPGP signatures on repository
indices (`InRelease` or `Release` + `Release.gpg`) before downloading package indexes.

You can specify keyring files using `gpg_keys`:

```starlark
apt.sources_list(
    architectures = ["amd64", "arm64"],
    components = ["main"],
    gpg_keys = ["//keys:debian-archive-keyring.gpg"],
    suites = ["bookworm"],
    types = ["deb"],
    uris = ["https://deb.debian.org/debian"],
)
```

The extension auto-detects `gpgv` or `sqv` (Sequoia PGP) on `PATH`:
- Verifies `InRelease` clearsigned files (or `Release.gpg` detached signatures).
- Extracts the verified `SHA256:` checksum table for package index files (`Packages.xz`, `Packages.gz`).
- Passes SHA256 hashes to Bazel download actions to guarantee end-to-end repository integrity.

The hashes of the indices of snapshot archives, and of sources with `reproducible = True`,
are pinned in the lockfile. While a
pin is present, the index is downloaded by that hash and the `Release` signature is
not checked again. A pin belongs to the content of the `gpg_keys` files that verified
it, so replacing a keyring verifies the signature again. Pins of `allow_unsigned`
sources are never used for a source that has `gpg_keys`.

> **Keyring Formats**: Both binary OpenPGP keyrings (`.gpg` / `.kbx`) and ASCII-armored
> keyrings (`.asc`) are supported. When using `gpgv`, ASCII-armored keyrings are
> automatically converted to binary format using `gpg --dearmor` if needed.

> **Valid-Until & Expiration Notice**: `Valid-Until` timestamps in `Release` files are
> intentionally not enforced. Bazel's execution model is hermetic (no host clock in Starlark),
> snapshot archives have expired dates by definition, and wall-clock enforcement would cause
> reproducible builds to spontaneously fail ("time bombs") when evaluated in the future.
>
> **Security Implication**: Snapshot repositories (`snapshot.debian.org`, `snapshot.ubuntu.com`)
> are immutably tied to a point-in-time snapshot, mitigating rollback and freeze attacks.
> However, for rolling suites (such as `deb.debian.org/debian bookworm`), an active network
> attacker or compromised mirror could theoretically serve a stale-but-validly-signed `Release`
> file without being detected by `rules_distroless`. Users requiring protection against freeze
> attacks should use snapshot archive URLs.

If you are using an unsigned internal repository or do not wish to verify signatures,
you must explicitly opt in with `allow_unsigned = True`:

```starlark
apt.sources_list(
    allow_unsigned = True,
    architectures = ["amd64"],
    components = ["main"],
    suites = ["custom"],
    types = ["deb"],
    uris = ["https://internal.repo.corp.example.com"],
)
```
"""

sources_list = tag_class(
    attrs = {
        "allow_unsigned": attr.bool(
            default = False,
            doc = "Allow unverified/unsigned repository indices without GPG keys.",
        ),
        "architectures": attr.string_list(),
        "components": attr.string_list(),
        "gpg_keys": attr.label_list(
            allow_files = True,
            doc = "Optional list of GPG/OpenPGP keyring files (.gpg or .asc) for repository signature verification.",
        ),
        "reproducible": attr.bool(
            default = False,
            doc = "Whether the content of all `uris` never changes, for example because " +
                  "they are a mirror of a snapshot archive. The indices are then pinned like " +
                  "those of the known snapshot archives. If the content changes anyway, " +
                  "a pinned index fails to download.",
        ),
        "sources": attr.string_list(
            # mandatory = True,
        ),
        "suites": attr.string_list(),
        "types": attr.string_list(),
        "uris": attr.string_list(),
    },
)

install = tag_class(
    attrs = {
        "packages": attr.string_list(
            mandatory = True,
            allow_empty = False,
        ),
        "dependency_set": attr.string(),
        "suites": attr.string_list(),
        "include_transitive": attr.bool(
            default = True,
            doc = "Whether to also install the dependencies of the packages. " +
                  "A package has them regardless if another `apt.install` in the build needs them.",
        ),
        "mergedusr": attr.bool(
            default = False,
            doc = "Whether to move files from `/bin`, `/sbin` and `/lib*` to `/usr`. " +
                  "It applies to the whole dependency set if one of its installs has it.",
        ),
        "strict_dependencies": attr.bool(
            default = False,
            doc = "Whether a dependency that no suite provides is an error instead of a warning.",
        ),
    },
)

lock = tag_class(
    attrs = {
        "into": attr.label(
            mandatory = True,
        ),
    },
)

package_template = tag_class(
    doc = """Configures a custom BUILD file template for packages matching specific name patterns.

This tag can only be declared by the root module. Templates are evaluated in declaration order;
the first matching template applies. Place specific package patterns before broader wildcards.

Target Contract:
The template is rendered into each architecture subpackage (`//<package>/<arch>/BUILD.bazel`).
Custom templates must define the following public targets so the package root's multi-platform aliases and hub repo targets function correctly:
  * `:data` (alias or target pointing to `{data_targets}`, with `visibility = ["//visibility:public"]`)
  * `:control` (alias or target pointing to `{control_targets}`, with `visibility = ["//visibility:public"]`)
  * `:{target_name}` (target representing the package for this architecture, with `visibility = ["//visibility:public"]`, referenced by the root package target `//<package>` and hub repo `:packages` target). While the default template uses a `filegroup(srcs = {deps} + [":data"])`, custom templates may use other rules or omit transitive `{deps}` (e.g. for `include_transitive = False`).

The generated `dpkg_status` includes the root `:control` targets and metadata for
unmodified dependency archives present in `:packages`. If a custom rule repacks
dependency archives into new outputs, its `:control` must include their metadata
explicitly; `{control_deps}` provides the controls corresponding to `{deps}`.

Template Syntax & Rules:
  * Root module references: Because templates render inside external hub repos (`@<depset_name>`), rules or files loaded from the root workspace must use the canonical repository prefix `@@//` (e.g. `load("@@//:custom_rule.bzl", "my_rule")`).
  * Brace escaping: Because Python-style `str.format()` is used, literal braces in templates (such as `{}` in comments or Starlark dictionaries) must be escaped by doubling them as `{{` and `}}`.
  * Quoting conventions: Built-in label variables (`{data_targets}`, `{control_targets}`, `{src}`) already include double quotes (e.g. `actual = {data_targets}`). String metadata (`{name}`, `{version}`, `{suite}`, `{arch}`, `{target_name}`, `{sha256}`, `{repo_name}`) and `additional_variables` do not (e.g. `package_name = "{name}"`). List variables (`{deps}`, `{urls}`) format as Starlark lists (e.g. `srcs = {deps} + [":data"]`).

Built-in variables available for formatting:
  * `{target_name}`: Target architecture name (e.g. 'amd64').
  * `{name}`: Package name (raw string).
  * `{version}`: Package version (raw string).
  * `{suite}`: Distribution suite (e.g. 'bookworm') (raw string).
  * `{arch}`: Package architecture (raw string).
  * `{deps}`: List of dependency data archives formatted as labels.
  * `{control_deps}`: Corresponding dependency control archives, in the same order.
  * `{data_targets}`: Label pointing to the package data archive (quoted).
  * `{control_targets}`: Label pointing to the package control archive (quoted).
  * `{src}`: Label pointing to the package data archive (quoted, alias for `{data_targets}`).
  * `{repo_name}`: Generated repository name for the package (raw string).
  * `{urls}`: List of package download URLs.
  * `{sha256}`: SHA256 checksum of the package archive (raw string).

For reference on the standard structure, see the default template at
`//apt/private:package.BUILD.tmpl` (https://github.com/bazel-contrib/rules_distroless/blob/main/apt/private/package.BUILD.tmpl).
""",
    attrs = {
        "dependency_sets": attr.string_list(
            doc = "List of dependency set names this template applies to. If empty, applies to all dependency sets.",
            default = [],
        ),
        "packages": attr.string_list(
            doc = "List of package names or glob patterns (e.g. ['nvidia-*', 'libc6', '*']) this template applies to.",
            default = ["*"],
        ),
        "template": attr.string(
            doc = "Inline template string for the package BUILD file. Must define ':data', ':control', and ':{target_name}' targets. Literal braces '{' and '}' must be escaped as '{{' and '}}'.",
        ),
        "template_file": attr.label(
            doc = "Template file for the package BUILD file. Must define ':data', ':control', and ':{target_name}' targets. Literal braces '{' and '}' must be escaped as '{{' and '}}'.",
            allow_single_file = True,
        ),
        "additional_variables": attr.string_dict(
            doc = "Additional variables to pass into template formatting. Must not conflict with built-in template variables (e.g. 'name', 'version', 'suite', 'arch', 'deps', 'src', 'repo_name', 'target_name', 'data_targets', 'control_targets', 'urls', 'sha256').",
            default = {},
        ),
    },
)

package_override = tag_class(
    doc = """Replaces the archives of one package, for example with a rebuild that has a security fix.

`apt.package_template` changes only the targets of the package in a dependency set
repository. This tag changes the package itself, so packages that depend on it
get the replacement too.

`bzl` is a file that defines this macro:

```starlark
def overridden_package(package, version, architecture, data, control):
```

`data` and `control` are the labels of the original archives. The macro must create
the public targets `:data` and `:control`, with exactly one archive each. It is
called once for each architecture of the package.

Scope and limits:
  * Each module can use this tag once for each package. The tag of the root module wins
    over those of other modules. Two other modules that override the same package are an
    error, unless the root module overrides it too.
  * In the shared `apt` extension, only the root module can use this tag. Otherwise, any
    dependency could replace packages of the root module. A module that needs its own
    overrides can define an extension with `make_apt_extension`.
  * The override applies to every dependency set and suite of the extension that
    declares it. Other extensions are not affected.
  * `version` must be the resolved version on every architecture. Another version is
    an error, so that an update does not silently drop or keep the replacement. An
    override of a package that is not installed is also an error.
  * Dependencies are resolved from the original package index. Changes to the
    dependencies in the new control archive have no effect.
  * `data` is already adjusted for `mergedusr`. The replacement is used as is.
  * Only `:data` and `:control` are replaced. The files for compiling against the
    package (`:export`, `:directory` and the cc targets) are from the original archive.
""",
    attrs = {
        "bzl": attr.label(
            doc = "The `.bzl` file that defines `overridden_package`.",
            mandatory = True,
        ),
        "package": attr.string(
            doc = "Name of the package to replace.",
            mandatory = True,
        ),
        "version": attr.string(
            doc = "Exact version of the package to replace.",
            mandatory = True,
        ),
    },
)

def _make_extension(required_overrides, root_only_overrides):
    return module_extension(
        doc = _doc,
        implementation = lambda mctx: _distroless_extension(mctx, required_overrides, root_only_overrides),
        tag_classes = {
            "install": install,
            "sources_list": sources_list,
            "lock": lock,
            "package_override": package_override,
            "package_template": package_template,
        },
    )

def make_apt_extension(required_overrides = []):
    """Creates a module extension with the same tags as `apt`.

    All tags of one extension are evaluated together, so installing from one more
    suite also evaluates every other dependency set again, and a `package_override`
    applies to all of them. Define more extensions to keep unrelated sets apart, or to
    enforce a policy. Call this at the top level of a `.bzl` file:

    ```starlark
    load("@rules_distroless//apt:extensions.bzl", "make_apt_extension")

    apt_tools = make_apt_extension()
    ```

    Then use the extension in `MODULE.bazel`:

    ```starlark
    apt_tools = use_extension("//:apt.bzl", "apt_tools")
    ```

    The module that defines the extension does not have to be the root module. Unlike in
    `apt`, every module can declare a `package_override`. That of the root module wins.

    Args:
        required_overrides: Names of packages that must have an `apt.package_override`
            if they are installed, also as a dependency. The extension fails if one is
            missing. Use it for packages that are only acceptable with a patch.

    Returns:
        A module extension. Assign it to a global variable.
    """
    return _make_extension(required_overrides, root_only_overrides = False)

apt = _make_extension([], root_only_overrides = True)
