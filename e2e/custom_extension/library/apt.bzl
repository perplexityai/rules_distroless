"An apt extension that belongs to the library"

load("@rules_distroless//apt:extensions.bzl", "make_apt_extension")

apt_library = make_apt_extension()
