"""Toolchains for the tools that the rules run

The rules run `awk` when they build an archive. By default, this is a prebuilt
portable binary. To use another one, define a toolchain:

```starlark
load("@rules_distroless//distroless:toolchains.bzl", "awk_toolchain")

awk_toolchain(
    name = "gawk",
    awk = "@gawk//:gawk",
)

toolchain(
    name = "gawk_toolchain",
    toolchain = ":gawk",
    toolchain_type = "@rules_distroless//distroless:awk_toolchain_type",
)
```

Then register it in the `MODULE.bazel` of the root module. It takes precedence over
the default. Use `exec_compatible_with` in `toolchain` to select it only for some
execution platforms.

```starlark
register_toolchains("//:gawk_toolchain")
```

An `awk` that is built from source needs a C++ toolchain. If that toolchain contains
files from rules_distroless, this is a dependency cycle.
"""

load("//distroless/private:awk_toolchain.bzl", _awk_toolchain = "awk_toolchain")

awk_toolchain = _awk_toolchain
