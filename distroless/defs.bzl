"Rules that make the layers of container images"

load("//distroless/private:cacerts.bzl", _cacerts = "cacerts")
load("//distroless/private:dpkg_status.bzl", _dpkg_status = "dpkg_status")
load("//distroless/private:etc.bzl", _group = "group", _home = "home", _os_release = "os_release", _passwd = "passwd")
load("//distroless/private:java_keystore.bzl", _java_keystore = "java_keystore")
load("//distroless/private:locale.bzl", _locale = "locale")
load("//distroless/private:rootfs.bzl", _flatten = "flatten", _rootfs = "rootfs")

cacerts = _cacerts
dpkg_status = _dpkg_status
flatten = _flatten
group = _group
home = _home
java_keystore = _java_keystore
locale = _locale
os_release = _os_release
passwd = _passwd
rootfs = _rootfs
