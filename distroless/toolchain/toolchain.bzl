"""The toolchain for `distroless-tool`, which all rules run

By default, this is a prebuilt static binary. To use another one, for example built
from source, define a toolchain:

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

Then register it in the `MODULE.bazel` of the root module. It takes precedence over
the default, which Bazel does not fetch then. Use `exec_compatible_with` in
`toolchain` to select it only for some execution platforms.

```starlark
register_toolchains("//:my_tool_toolchain")
```
"""

TOOLCHAIN_TYPE = Label("//distroless/toolchain:type")

def _distroless_tool_toolchain_impl(ctx):
    info = ctx.attr.tool[DefaultInfo]
    return [platform_common.ToolchainInfo(
        distroless_tool = struct(
            files_to_run = info.files_to_run,
            runfiles = info.default_runfiles,
        ),
    )]

distroless_tool_toolchain = rule(
    doc = "Defines the `distroless-tool` that the rules run.",
    implementation = _distroless_tool_toolchain_impl,
    attrs = {
        "tool": attr.label(
            allow_files = True,
            cfg = "exec",
            doc = "The `distroless-tool` executable.",
            executable = True,
            mandatory = True,
        ),
    },
)

def _distroless_tool_binary_impl(ctx):
    tool = ctx.toolchains[TOOLCHAIN_TYPE].distroless_tool
    executable = tool.files_to_run.executable
    output = ctx.actions.declare_file(ctx.label.name + ".exe")
    ctx.actions.symlink(output = output, target_file = executable, is_executable = True)
    runfiles = ctx.runfiles([executable]).merge(tool.runfiles)
    return [DefaultInfo(executable = output, files = depset([output]), runfiles = runfiles)]

distroless_tool_binary = rule(
    doc = "The tool of the selected toolchain as an executable target.",
    implementation = _distroless_tool_binary_impl,
    executable = True,
    toolchains = [TOOLCHAIN_TYPE],
)
