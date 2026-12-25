"The release of distroless-tool that the default toolchains use"

VERSION = "2.0.0-alpha.1"

SHA256 = {
    "darwin_amd64": "db222bb7e17d3b460349ab8c9f87c97eb03faab363a4472ca6fc732e8a577543",
    "darwin_arm64": "d82d938d9df949fa42a2a3c44c645b12192d3ce2160f6e48bebdc1a603c5d606",
    "linux_amd64": "7d6363ff4641a6cfbec37f835e53d51ed9e2dec573cd28cfcce185d2bf9cc774",
    "linux_arm64": "01e18730405125fc2161c8b97a8695d9ce578695ce7ab35d742d23a96be5a379",
    "windows_amd64": "7ef92d18306b22edd8717267d9a741583e0be156c70092740a4d5ba453cb95d8",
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
