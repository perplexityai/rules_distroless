"The module extension for the prebuilt distroless-tool"

load("//distroless/toolchain/private:versions.bzl", "SHA256", "VERSION")

_URL = "https://github.com/perplexityai/rules_distroless/releases/download/tool-v{version}/distroless-tool_{platform}{extension}"

_BUILD = """\
load("{toolchain_bzl}", "distroless_tool_toolchain")

exports_files(["distroless-tool.exe"])

distroless_tool_toolchain(
    name = "toolchain",
    tool = "distroless-tool.exe",
    visibility = ["//visibility:public"],
)
"""

def _distroless_tool_repository_impl(rctx):
    # Windows needs the extension, and the others do not mind.
    rctx.download(
        url = _URL.format(
            extension = ".exe" if rctx.attr.platform.startswith("windows_") else "",
            platform = rctx.attr.platform,
            version = VERSION,
        ),
        executable = True,
        output = "distroless-tool.exe",
        sha256 = SHA256[rctx.attr.platform],
    )
    rctx.file("BUILD.bazel", _BUILD.format(toolchain_bzl = Label("//distroless/toolchain:toolchain.bzl")))

    # Bazel < 8.3.0 has no repo_metadata.
    if hasattr(rctx, "repo_metadata"):
        return rctx.repo_metadata(reproducible = True)
    return None

_distroless_tool_repository = repository_rule(
    implementation = _distroless_tool_repository_impl,
    attrs = {"platform": attr.string(mandatory = True, values = SHA256.keys())},
)

def _distroless_toolchains_impl(mctx):
    for platform in SHA256:
        _distroless_tool_repository(
            name = "distroless_tool_" + platform,
            platform = platform,
        )
    return mctx.extension_metadata(reproducible = True)

distroless_toolchains = module_extension(
    doc = "Makes a repository for each platform, which is only fetched if a build uses it.",
    implementation = _distroless_toolchains_impl,
)
