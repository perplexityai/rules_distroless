"""The module extension for Debian and Ubuntu packages

```starlark
apt = use_extension("@perplexity_rules_distroless//apt:extensions.bzl", "apt")
apt.from_lock(
    name = "bookworm",
    lock = "//:bookworm.lock.json",
    manifest = "//:bookworm.yaml",
)
use_repo(apt, "bookworm")
```

The extension only reads the lockfile, and never uses the network. `bazel run @bookworm//:lock`
resolves the manifest, and updates the lockfile.

The packages of each architecture are in a repository of their own, which Bazel fetches
when something for that architecture needs it.

| Target | Content |
| --- | --- |
| `@bookworm//:rootfs` | All packages in one layer, with the list of packages |
| `@bookworm//:layers` | All layers of the manifest, in order |
| `@bookworm//:layer_<name>` | One layer of the manifest |
| `@bookworm//:dpkg_status` | A layer with the list of packages, to use with `layers` |
| `@bookworm//:packages` | The `.deb` files of all packages |
| `@bookworm//<package>` | The `.deb` files of a package and its dependencies |
| `@bookworm//<package>:deb` | Only the `.deb` file of the package |
| `@bookworm//:lock` | Updates the lockfile |

These select the architecture of the target platform. For a fixed one, use for example
`@bookworm//amd64:rootfs`, `@bookworm//amd64:<package>` or `@bookworm//amd64:<package>.deb`.

`@bookworm//:defs.bzl` has `PACKAGES`, the versions of all packages by architecture,
`LAYERS`, the labels of the layers, and `LOCK`, the lockfile.
"""

load("//apt/private:arch_repository.bzl", "arch_repository")
load("//apt/private:hub_repository.bzl", "hub_repository")
load("//private:lockfile.bzl", "lockfile")

def _apt_impl(mctx):
    owners = {}
    for mod in mctx.modules:
        for tag in mod.tags.from_lock:
            if tag.name in owners:
                fail("The modules {} and {} both have a package set with the name {}".format(
                    owners[tag.name],
                    mod.name,
                    tag.name,
                ))
            owners[tag.name] = mod.name

            result = lockfile.read(mctx, tag.lock)
            if result.error:
                # The lock target must exist to be able to fix this.
                # buildifier: disable=print
                print("\nWARNING: {error}. To create it, run\n\n    bazel run @{name}//:lock\n".format(
                    error = result.error,
                    name = tag.name,
                ))

            hub_repository(
                name = tag.name,
                allow_overwrites = tag.allow_overwrites,
                compress = tag.compress,
                conflict_policy = tag.conflict_policy,
                lock = tag.lock,
                manifest = tag.manifest,
                set_name = tag.name,
            )

            if not result.lock:
                continue
            for architecture in lockfile.architectures(result.lock):
                # Only what the downloads need, so that other changes of the lockfile
                # do not fetch the packages again.
                arch_repository(
                    name = "{}_{}".format(tag.name, architecture),
                    packages = {
                        name: json.encode({"sha256": package["sha256"], "urls": package["urls"]})
                        for name, package in lockfile.packages(result.lock, architecture).items()
                    },
                )

    return mctx.extension_metadata(reproducible = True)

_from_lock = tag_class(
    doc = "Defines a set of packages.",
    attrs = {
        "name": attr.string(
            doc = "Name of the repository with the targets.",
            mandatory = True,
        ),
        "allow_overwrites": attr.string_list(
            doc = "As in `rootfs`: globs of the paths that a later package can replace.",
        ),
        "compress": attr.string(
            default = "none",
            doc = "The compression of the root file system and the layers.",
            values = ["gzip", "none", "zstd"],
        ),
        "conflict_policy": attr.string(
            default = "fail",
            doc = "As in `rootfs`: what to do if packages have different files with the same path.",
            values = ["fail", "last-wins"],
        ),
        "lock": attr.label(
            doc = "The lockfile. It does not have to exist before the first run of the `lock` target.",
            mandatory = True,
        ),
        "manifest": attr.label(
            doc = "The YAML or JSON manifest, which only the `lock` target uses.",
            mandatory = True,
        ),
    },
)

apt = module_extension(
    doc = "Makes repositories for sets of Debian packages.",
    implementation = _apt_impl,
    tag_classes = {"from_lock": _from_lock},
)
