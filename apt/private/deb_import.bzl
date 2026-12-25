"deb_import"

load(":auth.bzl", "get_auth")
load(":deb_archive.bzl", "control_archive", "data_archive", "host_bsdtar", "parse_verbose_listing", "with_hardlink_targets")
load(":linker_script.bzl", "linker_script")
load(":lockfile.bzl", "lockfile")
load(":pkgconfig.bzl", "pkgconfig")
load(":util.bzl", "util")

# The module that defines the extension decides which repository names are visible in
# the generated repositories. It may not have these modules, or may rename them, so
# use canonical labels.
_LOADS = {
    "cc_deb_library_bzl": str(Label("//apt/private:cc_deb_library.bzl")),
    "cc_import_bzl": str(Label("@rules_cc//cc:cc_import.bzl")),
    "cc_library_bzl": str(Label("@rules_cc//cc:cc_library.bzl")),
    "deb_export_bzl": str(Label("//apt/private:deb_export.bzl")),
    "deb_postfix_bzl": str(Label("//apt/private:deb_postfix.bzl")),
    "directory_bzl": str(Label("@bazel_skylib//rules/directory:directory.bzl")),
    "so_library_bzl": str(Label("//apt/private:so_library.bzl")),
}

# BUILD.bazel template
_DEB_IMPORT_BUILD_TMPL = '''
load("{deb_postfix_bzl}", "deb_postfix")
load("{deb_export_bzl}", "deb_export")
load("{so_library_bzl}", "so_library")
load("{cc_import_bzl}", "cc_import")
load("{cc_library_bzl}", "cc_library")
load("{cc_deb_library_bzl}", "cc_deb_library")
load("{directory_bzl}", "directory")
{override_load}
deb_postfix(
    name = "{data_name}",
    srcs = glob(["data.tar*"]),
    outs = ["content.tar.gz"],
    mergedusr = {mergedusr},
    visibility = ["//visibility:public"],
)

filegroup(
    name = "{control_name}",
    srcs = ["{control_archive}"],
    visibility = ["//visibility:public"],
)

filegroup(
    name = "{target_name}",
    srcs = {depends_on} + [":data"],
    visibility = ["//visibility:public"],
)


deb_export(
    name = "export",
    srcs = glob(["data.tar*"]),
    foreign_symlinks = {foreign_symlinks},
    symlink_outs = {symlink_outs},
    outs = {outs},
    visibility = ["//visibility:public"]
)

directory(
    name = "directory",
    srcs = {symlink_outs} + {outs},
    visibility = ["//visibility:public"]
)

{cc_import_targets}
{override_targets}
'''

_OVERRIDE_TARGETS_TMPL = '''
overridden_package(
    package = "{package}",
    version = "{version}",
    architecture = "{architecture}",
    data = ":upstream_data",
    control = ":upstream_control",
)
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
    hdrs = {hdrs},
    includes = {includes},
    linkopts = {linkopts},
    shared_library = {shared_lib},
)
"""

_CC_LIBRARY_TMPL = """
cc_library(
    name = "{name}_wodeps",
    hdrs = {hdrs},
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

    result = linker_script.remap_linkopts(referenced, self_files, depends_file_map, rctx.attr.name)

    if len(result.unresolved):
        util.warning(
            "some linker-script paths could not be resolved for {}. unresolved: {}".format(
                target_name,
                json.encode_indent(result.unresolved),
            ),
        )

    return result.linkopts

def _discover_contents(rctx, depends_on, depends_file_map, target_name, mergedusr = False):
    archive = data_archive(rctx)
    tar = host_bsdtar(rctx)
    result = rctx.execute([tar, "-tvf", archive])
    if result.return_code:
        fail("failed to inspect %s: %s" % (archive, result.stderr))

    so_files = []
    a_files = []
    h_files = []
    hpp_files = []
    hpp_files_woext = []
    pc_files = []
    o_files = []
    symlinks = {}
    hardlinks = {}
    so_regular_files = []

    entries = parse_verbose_listing(result.stdout)
    sizes = {entry.path: entry.size for entry in entries}
    for entry in entries:
        line = entry.path
        if entry.hardlink != None:
            hardlinks[line] = entry.hardlink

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
        util.warning(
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
        # bsdtar needs an existing directory, and `rctx.file` creates it.
        rctx.file(_EXTRACT_DIR + "/.keep")
        result = rctx.execute(
            [tar, "-xf", archive, "-C", _EXTRACT_DIR] +
            ["./" + f for f in with_hardlink_targets(files_to_extract, hardlinks)],
        )
        if result.return_code:
            fail("failed to extract %s from %s: %s" % (files_to_extract, archive, result.stderr))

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
    outs = with_hardlink_targets(outs, hardlinks)

    deps = []
    for dep in depends_on:
        (_, name, _, _) = lockfile.parse_package_key(dep)
        deps.append(
            "@%s//:%s_wodeps" % (util.package_repo_name(dep, mergedusr = mergedusr), name.removesuffix("-dev")),
        )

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
                    hdrs = [],
                    includes = {
                        "external/.." + include: True
                        for include in includes + include_dirs.keys()
                    }.keys(),
                    linkopts = pkgc.linkopts,
                )

        build_file_content += _CC_LIBRARY_TMPL.format(
            name = target_name,
            hdrs = h_files + hpp_files,
            additional_compiler_inputs = hpp_files_woext,
            additional_linker_inputs = so_files + o_files,
            linkopts = {
                opt: True
                for opt in [
                    "-L$(BINDIR)/external/{}/{}".format(rctx.attr.name, lp)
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
                "-L$(BINDIR)/external/{}/{}".format(rctx.attr.name, rp)
                for rp in rpaths
            ] + [
                # Required for ld to validate rpath entries
                "-Wl,-rpath-link=$(BINDIR)/external/{}/{}".format(rctx.attr.name, rp)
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
    rctx.download_and_extract(
        url = rctx.attr.urls,
        sha256 = rctx.attr.sha256,
        auth = get_auth(rctx, rctx.attr.urls),
    )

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
        rctx.attr.depends_on,
        provided_by,
        rctx.attr.package_name.removesuffix("-dev"),
        mergedusr = rctx.attr.mergedusr,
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
        mergedusr = rctx.attr.mergedusr,
        control_archive = control_archive(rctx).basename,
        depends_on = ["@" + util.package_repo_name(dep_key, mergedusr = rctx.attr.mergedusr) + "//:data" for dep_key in rctx.attr.depends_on],
        target_name = rctx.attr.target_name,
        cc_import_targets = cc_import_targets,
        outs = outs,
        foreign_symlinks = foreign_symlinks,
        symlink_outs = symlinks.keys(),
        data_name = "upstream_data" if rctx.attr.override_bzl else "data",
        control_name = "upstream_control" if rctx.attr.override_bzl else "control",
        override_load = 'load("{}", "overridden_package")\n'.format(rctx.attr.override_bzl) if rctx.attr.override_bzl else "",
        override_targets = _OVERRIDE_TARGETS_TMPL.format(
            package = rctx.attr.package_name,
            version = rctx.attr.override_version,
            architecture = rctx.attr.architecture,
        ) if rctx.attr.override_bzl else "",
        **_LOADS
    ))

    # Bazel < 8.3.0 has no repo_metadata.
    if hasattr(rctx, "repo_metadata"):
        return rctx.repo_metadata(reproducible = True)
    return None

deb_import = repository_rule(
    implementation = _deb_import_impl,
    attrs = {
        "urls": attr.string_list(mandatory = True, allow_empty = False),
        "sha256": attr.string(mandatory = True),
        "depends_on": attr.string_list(doc = "Names of packages this package depends on"),
        "dep_filemaps": attr.label_list(doc = "Each dependency's filemap.json, in depends_on order, used to resolve cross-package symlinks."),
        "mergedusr": attr.bool(),
        "target_name": attr.string(),
        "package_name": attr.string(),
        "architecture": attr.string(),
        "override_bzl": attr.string(doc = "Label of the .bzl file with the `overridden_package` macro that creates :data and :control."),
        "override_version": attr.string(doc = "The version of the original package, passed to `overridden_package`."),
    },
)
