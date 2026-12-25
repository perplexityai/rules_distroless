"""The module extension for Debian packages as C and C++ libraries

```starlark
sysroot = use_extension("@rules_distroless//sysroot:extensions.bzl", "sysroot")
sysroot.from_lock(
    name = "bookworm_dev",
    lock = "//:bookworm_dev.lock.json",
)
use_repo(sysroot, "bookworm_dev")
```

`@bookworm_dev//amd64:zlib1g-dev` is a `cc_library`, and
`@bookworm_dev//amd64:zlib1g-dev.directory` has its files. See `deb_import`.
Each package is in a repository of its own, which is only fetched if a target needs it.

The lockfile is the same as for `//apt:extensions.bzl`.
"""

load("//private:lockfile.bzl", "lockfile")
load("//sysroot/private:deb_filemap.bzl", "deb_filemap")
load("//sysroot/private:deb_import.bzl", "deb_import")

_ALIAS = """\
alias(
    name = "{name}",
    actual = "{actual}",
)
"""

def _sysroot_hub_impl(rctx):
    rctx.file("BUILD.bazel", "")
    for architecture, packages in rctx.attr.packages.items():
        result = ["package(default_visibility = [\"//visibility:public\"])\n"]
        for name in packages:
            repo = "@" + _repo_name(rctx.attr.set_name, architecture, name)
            result.append(_ALIAS.format(name = name, actual = "{}//:{}".format(repo, name.removesuffix("-dev"))))
            result.append(_ALIAS.format(name = name + ".directory", actual = repo + "//:directory"))
        rctx.file(architecture + "/BUILD.bazel", "\n".join(result))

    # Bazel < 8.3.0 has no repo_metadata.
    if hasattr(rctx, "repo_metadata"):
        return rctx.repo_metadata(reproducible = True)
    return None

_sysroot_hub = repository_rule(
    implementation = _sysroot_hub_impl,
    attrs = {
        "packages": attr.string_list_dict(),
        "set_name": attr.string(),
    },
)

def _repo_name(set_name, architecture, package):
    # Repository names cannot have a plus sign everywhere, and those of packages have no underscore.
    return "{}_{}_{}".format(set_name, architecture, package.replace("+", "_"))

def _sysroot_impl(mctx):
    names = {}
    for mod in mctx.modules:
        for tag in mod.tags.from_lock:
            if tag.name in names:
                fail("The modules {} and {} both have a package set with the name {}".format(names[tag.name], mod.name, tag.name))
            names[tag.name] = mod.name

            result = lockfile.read(mctx, tag.lock)
            if result.error:
                fail(result.error)

            packages = {}
            for architecture in lockfile.architectures(result.lock):
                packages[architecture] = []
                for name, package in lockfile.packages(result.lock, architecture).items():
                    packages[architecture].append(name)
                    repo = _repo_name(tag.name, architecture, name)
                    dependencies = {}
                    for id in package.get("depends_on") or []:
                        dependency = result.lock["packages"][id]["name"]
                        if dependency != name:
                            dependencies[dependency] = _repo_name(tag.name, architecture, dependency)
                    deb_filemap(
                        name = repo + "_filemap",
                        sha256 = package["sha256"],
                        urls = package["urls"],
                    )
                    deb_import(
                        name = repo,
                        dep_filemaps = ["@{}_filemap//:filemap.json".format(dep) for dep in dependencies.values()],
                        depends_on = dependencies,
                        package_name = name,
                        sha256 = package["sha256"],
                        urls = package["urls"],
                    )
            _sysroot_hub(
                name = tag.name,
                packages = packages,
                set_name = tag.name,
            )
    return mctx.extension_metadata(reproducible = True)

sysroot = module_extension(
    doc = "Makes repositories with C and C++ targets for the packages of a lockfile.",
    implementation = _sysroot_impl,
    tag_classes = {
        "from_lock": tag_class(attrs = {
            "name": attr.string(
                doc = "Name of the repository with the targets.",
                mandatory = True,
            ),
            "lock": attr.label(
                doc = "A lockfile of `distroless-tool apt-lock`.",
                mandatory = True,
            ),
        }),
    },
)
