"An apt extension that belongs to this module"

load("@distroless_rules//apt:extensions.bzl", "make_apt_extension")

apt_tools = make_apt_extension(required_overrides = ["libtinfo6"])
