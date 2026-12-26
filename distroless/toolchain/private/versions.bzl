"The release of distroless-tool that the default toolchains use"

VERSION = "2.0.0-alpha.3"

SHA256 = {
    "darwin_amd64": "3ceca017317e2ac72c5154d1ab9b4b24ec39e41fecd6aca44694dcd20ccda857",
    "darwin_arm64": "597ff4c58b87828604aaf60da07e2bfebde2a05a352cbf89f12c6fddb42311ed",
    "linux_amd64": "c9790795d035f9c06eb751527b171ebf6aaa2ae7ccfa357cc6f9a8ed8d163f20",
    "linux_arm64": "f32a8da6ec95438183c6c53635d270ab08682afb2c5f1ba3b66d4057a138acf3",
    "windows_amd64": "a1e2e39775f910c7c6f8dba741535849712ff4c8968f6cf48ca01b5b808de922",
}

# The constraints of the execution platform.
PLATFORMS = {
    "darwin_amd64": ["@platforms//cpu:x86_64", "@platforms//os:macos"],
    "darwin_arm64": ["@platforms//cpu:arm64", "@platforms//os:macos"],
    "linux_amd64": ["@platforms//cpu:x86_64", "@platforms//os:linux"],
    "linux_arm64": ["@platforms//cpu:arm64", "@platforms//os:linux"],
    # Windows can run it on arm64 too.
    "windows_amd64": ["@platforms//os:windows"],
}
