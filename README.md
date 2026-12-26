# `rules_distroless`

Bazel rules that make the root file system of a container image from Debian or Ubuntu packages, without a `Dockerfile`, and without `apt` or `dpkg` on the machine.
They replace commands such as `apt-get install`, `useradd` or `update-ca-certificates`.

> [!CAUTION]
> `main` has version 2, which has another API than the releases up to 0.x.
> See [Changes from version 1](#changes-from-version-1).

## Overview

- `bazel run @<name>//:lock` resolves the packages in a manifest, checks the signatures of the repositories, and writes a lockfile.
  Only this command needs the package indices.
- The module extension reads the lockfile, and never uses the network.
  Each package set has one repository with the targets, and one per architecture with the packages.
  A build for `amd64` does not download the packages for `arm64`.
- All rules run one static binary, [`distroless-tool`](tools/distroless/README.md).
  Bazel downloads a prebuilt one for the execution platform, or uses [your own](#toolchain).
  The rules need no shell, `tar`, `awk` or Java.
- The layers are reproducible.
  Two packages with different files at the same path are an error, unless you allow it.

It works with Bazel 9 and later, on Linux and macOS.

## Setup

The module is `perplexity_rules_distroless`, since `rules_distroless` in the Bazel Central Registry is the project that this one is a fork of.
Until version 2 is released, add this to `MODULE.bazel`, with the commit that you want to use:

```starlark
bazel_dep(name = "perplexity_rules_distroless", version = "2.0.0")
git_override(
    module_name = "perplexity_rules_distroless",
    commit = "...",
    remote = "https://github.com/perplexityai/rules_distroless.git",
)
```

To keep `@rules_distroless` in existing `load` statements, add `repo_name = "rules_distroless"` to `bazel_dep`.

## Packages

1. Write a manifest, for example `bookworm.yaml`.
   The paths of the keys are relative to it.

   ```yaml
   sources:
     - urls: [https://snapshot.debian.org/archive/debian/20250101T000000Z]
       suites: [bookworm, bookworm-updates]
       components: [main]
       architectures: [amd64, arm64]
       gpg_keys: [keys/debian-archive-keyring.asc]
       reproducible: true

   packages:
     - bash
     - ca-certificates
     - tzdata

   # Optional. All other packages are in the layer `default`.
   layers:
     - name: base
       packages: [bash, tzdata]
   ```

2. Add the package set to `MODULE.bazel`:

   ```starlark
   apt = use_extension("@perplexity_rules_distroless//apt:extensions.bzl", "apt")
   apt.from_lock(
       name = "bookworm",
       lock = "//:bookworm.lock.json",
       manifest = "//:bookworm.yaml",
   )
   use_repo(apt, "bookworm")
   ```

3. Create the lockfile, and commit it.
   Do the same after each change of the manifest.

   ```shell
   bazel run @bookworm//:lock
   ```

   `bazel run @bookworm//:lock -- --check` only checks that the lockfile is up to date.

4. Use the targets, for example with `rules_oci`:

   ```starlark
   oci_image(
       name = "image",
       os = "linux",
       architecture = "amd64",
       tars = ["@bookworm//:rootfs"],
   )
   ```

These targets are for the architecture of the target platform:

| Target                     | Content                                                 |
| -------------------------- | ------------------------------------------------------- |
| `@bookworm//:rootfs`       | All packages in one layer, with the list of packages    |
| `@bookworm//:layers`       | All layers of the manifest, in order                    |
| `@bookworm//:layer_<name>` | One layer of the manifest                               |
| `@bookworm//:dpkg_status`  | A layer with the list of packages, to use with `layers` |
| `@bookworm//:packages`     | The `.deb` files of all packages                        |
| `@bookworm//<package>`     | The `.deb` files of a package and its dependencies      |
| `@bookworm//<package>:deb` | Only the `.deb` file of the package                     |

For a fixed architecture, use `@bookworm//amd64:rootfs` or `@bookworm//amd64:<package>`, for example.
`@bookworm//:defs.bzl` has `PACKAGES`, `LAYERS` and `LOCK`, to use in `BUILD` files.

The manifest has more options, such as pins, overrides of single packages and sources without a signature.
They are in the [documentation of the tool](tools/distroless/README.md).

### Replace a package with a target

`apt.override` replaces a package with a `.deb` file that Bazel builds, for example to add a security fix that the distribution does not have yet:

```starlark
apt.override(
    package = "libexample1",
    version = "1.2-3",
    debs = {
        "amd64": "//patched:libexample1_amd64",
        "arm64": "//patched:libexample1_arm64",
    },
)
apt.require_overrides(packages = ["libexample1"])
```

- All targets of the package sets then use the replacement.
  Its control file, and so its version, is in the list of packages.
  `PACKAGES` and `LOCK` still have what is in the lockfile.
- The replacement can be made from the original package, which is `@bookworm//amd64:libexample1.original.deb`.
- `version` is the one in the lockfile.
  If an update changes it for an architecture in `debs`, in any of the package sets, that is an error until an override has the new version.
- With `require_overrides`, it is also an error if a package set has the package without an override.
- After such an error, `bazel run @bookworm//:lock` still works.
- The root module changes the package sets of all modules, and other modules only their own.
  `sets` limits either tag to some package sets.

The resolver still uses the dependencies of the original package.
`sysroot` does not support these overrides, since it reads the packages before the build.
To replace a package with another download, use `overrides` in the manifest.

### One image layer per group of packages

With `layers` in the manifest, an update of one package only changes its layer.
`LAYERS` has the labels, so that each one becomes a layer of the image:

```starlark
load("@bookworm//:defs.bzl", "LAYERS")

oci_image(
    name = "image",
    tars = LAYERS + ["@bookworm//:dpkg_status"],
    ...
)
```

## Rules

Load these from `@perplexity_rules_distroless//distroless:defs.bzl`.
Each one makes a layer.

| Rule            | Content                                                     | Example                                     |
| --------------- | ----------------------------------------------------------- | ------------------------------------------- |
| `rootfs`        | Packages and archives, merged into one layer                | [ubuntu_snapshot](examples/ubuntu_snapshot) |
| `flatten`       | The same as `rootfs`, with `tars` in place of `srcs`        | [flatten](examples/flatten)                 |
| `passwd`        | `/etc/passwd`                                               | [passwd](examples/passwd)                   |
| `group`         | `/etc/group`                                                | [group](examples/group)                     |
| `home`          | Home directories                                            | [home](examples/home)                       |
| `os_release`    | `/usr/lib/os-release`                                       | [os_release](examples/os_release)           |
| `cacerts`       | The CA certificates of a `ca-certificates` package          | [cacerts](examples/cacerts)                 |
| `java_keystore` | A JKS or PKCS #12 keystore from PEM certificates            | [java_keystore](examples/java_keystore)     |
| `locale`        | One locale of a `libc-bin` package                          | [locale](examples/locale)                   |
| `dpkg_status`   | The list of packages, for `dpkg` and vulnerability scanners | [statusd](examples/statusd)                 |

### Conflicts

`rootfs` fails if two inputs have different files at the same path.
Files that are the same are fine, and so are those that a package may replace according to its `Replaces` field.
To allow more, use the narrowest of these:

```starlark
rootfs(
    name = "rootfs",
    srcs = [
        "@bookworm//:packages",
        ":config",
    ],
    # A later input can replace these paths.
    allow_overwrites = ["etc/nginx/**"],
    # Or: each input can replace files of those before it.
    # layer_order = ["nginx-common", "config"],
    # Or: a later input can replace everything.
    # conflict_policy = "last-wins",
)
```

`apt.from_lock` has `allow_overwrites` and `conflict_policy` too.

## Toolchain

To not use the prebuilt binary, define a toolchain with an executable of your own:

```starlark
load("@perplexity_rules_distroless//distroless/toolchain:toolchain.bzl", "distroless_tool_toolchain")

distroless_tool_toolchain(
    name = "my_tool",
    tool = "//path/to:distroless-tool",
)

toolchain(
    name = "my_tool_toolchain",
    toolchain = ":my_tool",
    toolchain_type = "@perplexity_rules_distroless//distroless/toolchain:type",
)
```

Then add `register_toolchains("//:my_tool_toolchain")` to `MODULE.bazel`.
The rules for layers and the `lock` target use it, and Bazel does not download the prebuilt binary.
See [e2e/custom_toolchain](e2e/custom_toolchain).

## C and C++ libraries

`sysroot` makes `cc_library` targets from development packages.
It is independent of the rules for images, but uses the same lockfiles.

```starlark
sysroot = use_extension("@perplexity_rules_distroless//sysroot:extensions.bzl", "sysroot")
sysroot.from_lock(
    name = "bookworm_dev",
    lock = "//:bookworm_dev.lock.json",
)
use_repo(sysroot, "bookworm_dev")
```

Then use for example `@bookworm_dev//amd64:zlib1g-dev` in `deps`.
The rules in `@perplexity_rules_distroless//sysroot:defs.bzl` import single packages.
The repositories of `sysroot` always use the prebuilt binary for the host, since repository rules cannot use toolchains.

## Changes from version 1

| Version 1                                         | Version 2                                                                           |
| ------------------------------------------------- | ----------------------------------------------------------------------------------- |
| `apt.sources_list`, `apt.install`, `apt.lock`     | A manifest, and `apt.from_lock`                                                     |
| `apt.package_override`                            | `apt.override` for a target, or `overrides` in the manifest for a download          |
| `apt.package_template`, `make_apt_extension`      | Removed. Use `rootfs` with `@<name>//<package>:deb`.                                |
| `required_overrides`                              | `apt.require_overrides`                                                             |
| `@<name>//:flat`                                  | `@<name>//:rootfs`                                                                  |
| `@<name>//<package>:data`, `:control`             | `@<name>//<package>:deb`, which all rules accept                                    |
| `flatten(deduplicate = True)`                     | `flatten`, which always does this                                                   |
| `dpkg_status`, `dpkg_statusd` in `//apt:defs.bzl` | `dpkg_status` in `//distroless:defs.bzl`, with `format = "status.d"` for the latter |
| `awk_toolchain`                                   | `distroless_tool_toolchain`                                                         |
| The module `rules_distroless`                     | `perplexity_rules_distroless`                                                       |
| Libraries in the same repository as the packages  | `sysroot.from_lock`                                                                 |

Lockfiles of version 1 do not work.
Write a manifest, and run the `lock` target.

By default, all entries of a layer now have the modification time 0. Use `time = "preserve"` to keep that of the inputs.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

The project is a fork of [bazel-contrib/rules_distroless](https://github.com/bazel-contrib/rules_distroless).
