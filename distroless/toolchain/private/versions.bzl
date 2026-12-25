"The release of distroless-tool that the default toolchains use"

VERSION = "2.0.0-alpha.2"

SHA256 = {
    "darwin_amd64": "f5023e7b140fd5327dcd7fca8903729bba5b2e0f7fc3e6a3e1a4b5734b826d27",
    "darwin_arm64": "5902e5187078287608ec85f8271b5ced97e7ac252f4ba2a6ae4710666161a616",
    "linux_amd64": "38ba989135b5c339c8d9b94c9dc6a3e801d2522c1c5f2a782ee0bbe5bd3806b6",
    "linux_arm64": "1946af7e8fc00bae3f4e1c55a977035ac1c0cc9b563b3cf1877148829bb1dde9",
    "windows_amd64": "6163166db5643cb8c1e30b182ee6d2043d9e8d0350356fbe188a0410bf1f2114",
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
