"""Debian packages as C and C++ libraries, and as parts of a sysroot

`//sysroot:extensions.bzl` makes these repositories from a lockfile. Use the rules here
to import single packages.
"""

load("//sysroot/private:cc_deb_library.bzl", _cc_deb_library = "cc_deb_library")
load("//sysroot/private:deb_filemap.bzl", _deb_filemap = "deb_filemap")
load("//sysroot/private:deb_import.bzl", _deb_import = "deb_import")
load("//sysroot/private:linker_script.bzl", _linker_script = "linker_script")
load("//sysroot/private:pkgconfig.bzl", _pkgconfig = "pkgconfig")
load("//sysroot/private:so_library.bzl", _so_library = "so_library")

cc_deb_library = _cc_deb_library
deb_filemap = _deb_filemap
deb_import = _deb_import
linker_script = _linker_script
pkgconfig = _pkgconfig
so_library = _so_library
