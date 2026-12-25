"deb_import"

load(":deb_archive.bzl", "deb_archive")
load(":linker_script.bzl", "linker_script")
load(":pkgconfig.bzl", "pkgconfig")

# The module that defines the extension decides which repository names are visible in
# the generated repositories. It may not have these modules, or may rename them, so
# use canonical labels.
_LOADS = {
    "cc_deb_library_bzl": str(Label("//sysroot/private:cc_deb_library.bzl")),
    "cc_import_bzl": str(Label("@rules_cc//cc:cc_import.bzl")),
    "cc_library_bzl": str(Label("@rules_cc//cc:cc_library.bzl")),
    "deb_export_bzl": str(Label("//sysroot/private:deb_export.bzl")),
    "directory_bzl": str(Label("@bazel_skylib//rules/directory:directory.bzl")),
    "so_library_bzl": str(Label("//sysroot/private:so_library.bzl")),
}

# BUILD.bazel template
_DEB_IMPORT_BUILD_TMPL = '''
load("{deb_export_bzl}", "deb_export")
load("{so_library_bzl}", "so_library")
load("{cc_import_bzl}", "cc_import")
load("{cc_library_bzl}", "cc_library")
load("{cc_deb_library_bzl}", "cc_deb_library")
load("{directory_bzl}", "directory")

exports_files(["package.deb"], visibility = ["//visibility:public"])

deb_export(
    name = "export",
    src = "package.deb",
    foreign_symlinks = {foreign_symlinks},
    symlink_outs = {symlink_outs},
    outs = {outs},
    visibility = ["//visibility:public"],
)

directory(
    name = "directory",
    srcs = {symlink_outs} + {outs},
    visibility = ["//visibility:public"],
)

{cc_import_targets}
'''

_CC_LIBRARY_LIBC_TMPL = """
alias(
    name = "{name}_wodeps",
    actual = ":{name}",
    visibility = ["//visibility:public"]
)

cc_library(
    name = "{name}",
    hdrs = {hdrs},
    additional_compiler_inputs = {additional_compiler_inputs},
    additional_linker_inputs = {additional_linker_inputs},
    includes = {includes},
    linkopts = {linkopts},
    visibility = ["//visibility:public"],
)
"""

_CC_IMPORT_TMPL = """
cc_import(
    name = "{name}",
    linkopts = {linkopts},
    shared_library = {shared_lib},
)
"""

_CC_LIBRARY_TMPL = """
cc_library(
    name = "{name}_wodeps",
    hdrs = {hdrs},
    includes = {includes},
    deps = {direct_deps},
    linkopts = {linkopts},
    additional_compiler_inputs = {additional_compiler_inputs},
    additional_linker_inputs = {additional_linker_inputs},
    strip_include_prefix = {strip_include_prefix},
    visibility = ["//visibility:public"],
)

cc_library(
    name = "{name}",
    deps = [":{name}_wodeps"] + {deps},
    visibility = ["//visibility:public"],
)
"""

_CC_SYS_LIBRARY_TMPL = """
cc_deb_library(
    name = "{name}_wodeps",
    hdrs = {hdrs},
    deps = {direct_deps},
    linkopts = {linkopts},
    additional_compiler_inputs = {additional_compiler_inputs},
    additional_linker_inputs = {additional_linker_inputs},
    visibility = ["//visibility:public"],
)

cc_library(
    name = "{name}",
    deps = [":{name}_wodeps"] + {deps},
    visibility = ["//visibility:public"],
)
"""

# The runtime packages of glibc. Their names have its ABI version, which depends on
# the architecture. Other packages from the same source add a suffix, e.g. `libc6-dev-i386`.
_GLIBC_PACKAGES = ["libc0.1", "libc0.3", "libc6", "libc6.1"]

def uses_libc_template(target_name):
    """Returns whether a package has the headers of the C or C++ runtime.

    Every library builds on those, so they must not bring link options or
    dependencies of their own.

    Args:
        target_name: name of the package, without the `-dev` suffix.

    Returns:
        True for glibc, the kernel headers it needs, libc++, libstdc++ and libgcc.
    """
    return (
        target_name.split("-")[0] in _GLIBC_PACKAGES or
        target_name == "linux-libc" or
        target_name.startswith("libc++") or
        "libstdc" in target_name or
        "libgcc" in target_name
    )

# buildifier: disable=function-docstring
def resolve_symlink(target_path, relative_symlink):
    # Split paths into components
    target_parts = target_path.split("/")
    symlink_parts = relative_symlink.split("/")

    # Remove the file name from target path to get the directory
    target_dir_parts = target_parts[:-1]

    # Process the relative symlink
    result_parts = target_dir_parts[:]
    for part in symlink_parts:
        if part == "..":
            # Move up one directory by removing the last component
            if result_parts:
                result_parts.pop()
        elif part == "." or part == "":
            # Ignore current directory or empty components
            continue
        else:
            # Append the component to the path
            result_parts.append(part)

    # Join the parts back into a path
    resolved_path = "/".join(result_parts)
    return resolved_path

# Scratch directory (inside the repo) into which we extract the files we need to
# inspect on disk.
_EXTRACT_DIR = "_extracted"

# Linker scripts are a few hundred bytes. Larger `.so` files are real libraries.
_LINKER_SCRIPT_MAX_SIZE = 64 * 1024

def _warning(message):
    # buildifier: disable=print
    print("WARNING: " + message)

def _remap_linkopts(rctx, extract_dir, so_regular_files, self_files, depends_file_map, target_name):
    # Some .so files are GNU ld linker scripts (e.g. libc.so, libbsd.so) that
    # reference libraries by absolute install path (e.g. /usr/lib/x86_64-linux-gnu/libbsd.so.0.11.7).
    # The hermetic linker cannot open those paths,
    # so we emit --remap-inputs pointing at the Bazel-provided copy of each referenced file (in this package or a dependency).
    # The candidate .so files are expected to have already been extracted into `extract_dir`.
    if not so_regular_files:
        return []

    referenced = []
    for so in so_regular_files:
        content = rctx.read(extract_dir + "/" + so)
        if linker_script.is_linker_script(content):
            referenced += linker_script.files_to_remap(content)

    result = linker_script.remap_linkopts(referenced, self_files, depends_file_map, rctx.name)

    if len(result.unresolved):
        _warning(
            "some linker-script paths could not be resolved for {}. unresolved: {}".format(
                target_name,
                json.encode_indent(result.unresolved),
            ),
        )

    return result.linkopts

def _discover_contents(rctx, depends_file_map, target_name):
    so_files = []
    a_files = []
    h_files = []
    hpp_files = []
    hpp_files_woext = []
    pc_files = []
    o_files = []
    symlinks = {}
    so_regular_files = []

    entries = deb_archive.contents(rctx)
    sizes = {entry.path: entry.size for entry in entries}
    for entry in entries:
        line = entry.path

        # Skip everything in man pages and examples
        if line.startswith("usr/share"):
            continue

        resolved_symlink = None
        if entry.symlink != None:
            symlink_target = entry.symlink
            if line.endswith(".pc"):
                continue

            # An absolute symlink
            if symlink_target.startswith("/"):
                resolved_symlink = symlink_target.removeprefix("/")
            else:
                resolved_symlink = resolve_symlink(line, symlink_target).removeprefix("./")

        if (line.endswith(".so") or line.find(".so.") != -1) and line.find("lib") != -1:
            if line.find("libthread_db") != -1:
                continue
            so_files.append(line)

            # Regular-file .so (not a symlink) may be a GNU ld linker script.
            if resolved_symlink == None and sizes.get(entry.hardlink or line, 0) <= _LINKER_SCRIPT_MAX_SIZE:
                so_regular_files.append(line)
        elif line.endswith(".a"):
            a_files.append(line)
        elif line.endswith(".pc"):
            pc_files.append(line)
        elif line.endswith(".h"):
            h_files.append(line)
        elif line.endswith(".hpp"):
            hpp_files.append(line)
        elif line.find("include/c++") != -1 or (line.find("usr/include/") != -1 and line[line.rfind("/") + 1:].find(".") == -1):
            hpp_files_woext.append(line)
        elif line.endswith(".o"):
            o_files.append(line)
        else:
            continue

        if resolved_symlink:
            symlinks[line] = resolved_symlink

    # Resolve symlinks
    # For each symlink, we check:
    #  - If provided by a dependency -> rewrite to that dependency's label
    #  - If shipped by this package  -> drop it from `symlinks` so it is emitted as a plain output
    #  - Else                        -> leave unresolved, and warn
    self_files = {
        f: None
        for f in so_files + h_files + hpp_files + a_files + hpp_files_woext
    }
    unresolved_symlinks = {}
    for (symlink, symlink_target) in symlinks.items():
        dep_repo = depends_file_map.get(symlink_target)
        if dep_repo:
            # dep_repo is a canonical repo name, so reference it with "@@".
            symlinks[symlink] = "@@{dep}//:{file}".format(dep = dep_repo, file = symlink_target)
        elif symlink_target in self_files:
            symlinks.pop(symlink)
        else:
            unresolved_symlinks[symlink] = symlink_target

    if len(unresolved_symlinks):
        _warning(
            "some symlinks could not be solved for {}. \nresolved: {}\nunresolved:{}".format(
                target_name,
                json.encode_indent(symlinks),
                json.encode_indent(unresolved_symlinks),
            ),
        )

    # Extract, in a single pass, the files we need to inspect on disk:
    # - small `.so` regular files because they may be linker scripts we need to inspect,
    # - pkgconfig files because we need them to generate cc targets.
    files_to_extract = so_regular_files + pc_files
    if files_to_extract:
        deb_archive.extract(rctx, _EXTRACT_DIR, files_to_extract)

    remap_linkopts = _remap_linkopts(
        rctx,
        _EXTRACT_DIR,
        so_regular_files,
        self_files,
        depends_file_map,
        target_name,
    )

    outs = []

    for out in so_files + h_files + hpp_files + a_files + hpp_files_woext + o_files:
        if out not in symlinks:
            outs.append(out)

    deps = []
    for name, repo in rctx.attr.depends_on.items():
        deps.append("@{}//:{}_wodeps".format(repo, name.removesuffix("-dev")))

    pkgconfigs = []
    for pc in pc_files:
        if rctx.path(_EXTRACT_DIR + "/" + pc).exists:
            pkgconfigs.append(pc)

    build_file_content = """
so_library(
    name = "_so_libs",
    dynamic_libs = {}
)
""".format(so_files)

    rpaths = {}
    for so in so_files + a_files:
        rpath = so[:so.rfind("/")]
        rpaths[rpath] = None

    # Package has a pkgconfig, use that as the source of truth.
    if len(pkgconfigs):
        link_paths = []
        includes = []

        import_targets = []

        # Multiarch headers, e.g. usr/include/aarch64-linux-gnu/foo.h
        include_dirs = {"/usr/include": None}
        for header in h_files + hpp_files + hpp_files_woext:
            segments = header.split("/")
            if len(segments) > 3 and segments[:2] == ["usr", "include"] and "-linux-gnu" in segments[2]:
                include_dirs["/usr/include/" + segments[2]] = None

        for pc_file in pkgconfigs:
            pkgc = pkgconfig(rctx, _EXTRACT_DIR + "/" + pc_file)
            includes += pkgc.includes
            link_paths += pkgc.link_paths

            if len(pkgc.libnames) == 0:
                continue

            for libname in pkgc.libnames:
                if libname + "_import" in import_targets:
                    continue

                subtarget = libname + "_import"
                import_targets.append(subtarget)

                # Look for a dynamic library
                shared_lib = None
                IGNORE = ["libfl"]
                for so_lib in so_files:
                    if libname and libname not in IGNORE and so_lib.endswith("/" + libname + ".so"):
                        shared_lib = '":%s"' % so_lib
                        break

                build_file_content += _CC_IMPORT_TMPL.format(
                    name = subtarget,
                    shared_lib = shared_lib,
                    linkopts = pkgc.linkopts,
                )

        build_file_content += _CC_LIBRARY_TMPL.format(
            name = target_name,
            hdrs = h_files + hpp_files,
            includes = {
                include.removeprefix("/"): True
                for include in includes + include_dirs.keys()
            }.keys(),
            additional_compiler_inputs = hpp_files_woext,
            additional_linker_inputs = so_files + o_files,
            linkopts = {
                opt: True
                for opt in [
                    "-L$(BINDIR)/external/{}/{}".format(rctx.name, lp)
                    for lp in link_paths
                ] + [
                    "-Wl,-rpath=/" + rp
                    for rp in rpaths
                ] + remap_linkopts
            }.keys(),
            direct_deps = import_targets + [":_so_libs"],
            deps = deps,
            strip_include_prefix = None,
        )

    elif (hpp_files or h_files) and uses_libc_template(target_name):
        build_file_content += _CC_LIBRARY_LIBC_TMPL.format(
            name = target_name,
            hdrs = h_files + hpp_files,
            additional_compiler_inputs = hpp_files_woext,
            additional_linker_inputs = so_files + a_files + o_files,
            includes = [],
            linkopts = remap_linkopts,
        )
    else:
        build_file_content += _CC_SYS_LIBRARY_TMPL.format(
            name = target_name,
            hdrs = h_files + hpp_files,
            deps = deps,
            additional_compiler_inputs = hpp_files_woext,
            additional_linker_inputs = so_files + o_files,
            linkopts = [
                # Required for linker to find .so libraries
                "-L$(BINDIR)/external/{}/{}".format(rctx.name, rp)
                for rp in rpaths
            ] + [
                # Required for ld to validate rpath entries
                "-Wl,-rpath-link=$(BINDIR)/external/{}/{}".format(rctx.name, rp)
                for rp in rpaths
            ] + [
                # Required for containers to find the dependencies at runtime.
                "-Wl,-rpath=/" + rp
                for rp in rpaths
            ] + remap_linkopts,
            direct_deps = [":_so_libs"],
        )

    # Don't leave a second copy of the libraries in the repository.
    rctx.delete(_EXTRACT_DIR)

    return (build_file_content, outs, symlinks)

def _deb_import_impl(rctx):
    deb_archive.download(rctx)

    # Rebuild the {file: canonical_name(dependency_repo)} index from each dependency's own filemap.
    # The first dependency that provides a path wins.
    provided_by = {}
    for i in range(len(rctx.attr.dep_filemaps)):
        filemap_path = rctx.path(rctx.attr.dep_filemaps[i])
        dep_repo = filemap_path.dirname.basename.removesuffix("_filemap")
        for file in json.decode(rctx.read(filemap_path)):
            if file not in provided_by:
                provided_by[file] = dep_repo

    # TODO: only do this if package is -dev or dependent of a -dev pkg.
    cc_import_targets, outs, symlinks = _discover_contents(
        rctx,
        provided_by,
        rctx.attr.package_name.removesuffix("-dev"),
    )

    foreign_symlinks = {}
    for (i, symlink) in enumerate(symlinks.values()):
        if symlink not in foreign_symlinks:
            foreign_symlinks[symlink] = []
        foreign_symlinks[symlink].append(i)

    foreign_symlinks = {
        symlink: json.encode(indices)
        for (symlink, indices) in foreign_symlinks.items()
    }

    rctx.file("BUILD.bazel", _DEB_IMPORT_BUILD_TMPL.format(
        cc_import_targets = cc_import_targets,
        outs = outs,
        foreign_symlinks = foreign_symlinks,
        symlink_outs = symlinks.keys(),
        **_LOADS
    ))

    # Bazel < 8.3.0 has no repo_metadata.
    if hasattr(rctx, "repo_metadata"):
        return rctx.repo_metadata(reproducible = True)
    return None

deb_import = repository_rule(
    doc = """Imports a Debian package for C and C++ toolchains and libraries.

The repository has these targets:

- `:<package>`, a `cc_library`, without the suffix `-dev`. It has the headers, libraries, and dependencies.
- `:<package>_wodeps`, the same without the dependencies.
- `:export`, all headers, libraries and object files.
- `:directory`, the same as a `directory` of bazel_skylib, for example for a sysroot.
- `:package.deb`, the package itself.

It always uses the prebuilt `distroless-tool` of the host to look at the package.
""",
    implementation = _deb_import_impl,
    attrs = {
        "depends_on": attr.string_dict(
            doc = "The names of the direct dependencies, and of their `deb_import` repositories.",
        ),
        "dep_filemaps": attr.label_list(
            doc = "The `filemap.json` of the `deb_filemap` repository of each dependency, to find the targets of links.",
        ),
        "package_name": attr.string(
            doc = "The name of the Debian package.",
            mandatory = True,
        ),
        "sha256": attr.string(mandatory = True),
        "urls": attr.string_list(mandatory = True, allow_empty = False),
    },
)
