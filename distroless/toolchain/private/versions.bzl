"The release of distroless-tool that the default toolchains use"

VERSION = "2.0.0-alpha.4"

SHA256 = {
    "darwin_amd64": "e4c6ec352621d7c91c378cbdc71fcf8b6e82b7ca0b6b389a2fdbfd9eb76f8edf",
    "darwin_arm64": "fd6bb8459a1652d39093471f9b569c1d1919cddbac4af6491006333416076440",
    "linux_amd64": "09dfcd8a33305a778510dbc3898d8a8a85771862c4d50aaff44607d8b59e80cb",
    "linux_arm64": "1fd2a158411442883a0a848a4eb611011ed3df556e4b3f7cadfe019860088772",
    "windows_amd64": "a414ea1b4b416b8d0f811698f99e2cb6345738c2140b08edb0e1374c412c6cda",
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
