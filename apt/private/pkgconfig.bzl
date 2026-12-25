"""Parses pkg-config files and turns them into compiler and linker options."""

# Copyright thesayyn 2025
# Taken from https://github.com/thesayyn/pkgconfig/blob/main/extensions.bzl
def _expand_value(value, variables):
    # fast path
    if value.find("$") == -1:
        return value

    expanded_value = ""
    key = ""
    in_subs = False

    def assert_in_subs():
        if not in_subs:
            fail("corrupted pc file")

    for c in value.elems():
        if c == "$":
            in_subs = True
        elif c == "{":
            assert_in_subs()
        elif c == "}":
            assert_in_subs()
            if key not in variables:
                # fail("corrupted pc file")
                value_of_key = ""
            else:
                value_of_key = variables[key]

            # reset subs state
            key = ""
            in_subs = False

            expanded_value += value_of_key
        elif in_subs:
            key += c
        else:
            expanded_value += c

    return expanded_value

def _words(str):
    return [word for word in str.replace("\t", " ").split(" ") if word]

def parse_pc(pc):
    """Parses a pkg-config file and expands its variables.

    Args:
        pc: the content of the file.
    Returns:
        A tuple of the directives and the variables, both dictionaries.
    """
    variables = {}
    directives = {}
    for line in pc.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue

        # The first separator decides: "Key: value" or "name = value".
        # Both allow any spacing around it.
        colon = line.find(":")
        equals = line.find("=")
        if colon != -1 and (equals == -1 or colon < equals):
            directives[line[:colon].strip()] = _expand_value(line[colon + 1:].strip(), variables)
        elif equals != -1:
            variables[line[:equals].strip()] = _expand_value(line[equals + 1:].strip(), variables)

    return (directives, variables)

def process_pcconfig(pc):
    """Collects the compiler and linker options from a parsed pkg-config file.

    Args:
        pc: the result of `parse_pc`.
    Returns:
        A tuple of library names, include directory, library directory, linker
        options, library search paths, include directories and defines.
    """
    (directives, variables) = pc
    includedir = ""
    libdir = ""
    if "includedir" in variables:
        includedir = variables["includedir"]
    if "libdir" in variables:
        libdir = variables["libdir"]
    linkopts = []
    includes = []
    link_paths = []
    defines = []
    libnames = []

    IGNORE = [
        "-licui18n",
        "-licuuc",
        "-licudata",
        "-lz",
        "-llzma",
        "-lfl",
    ]

    if "Libs" in directives:
        libs = _words(directives["Libs"])
        for arg in libs:
            if arg.startswith("-L"):
                linkpath = arg.removeprefix("-L")

                # skip bare -L args
                if not linkpath:
                    continue
                link_paths.append(linkpath)
                linkopts.append("-Wl,-rpath=" + arg.removeprefix("-L"))
                continue
            elif arg.startswith("-l"):
                libnames.append("lib" + arg.removeprefix("-l"))
                continue
            elif arg in IGNORE:
                continue
            linkopts.append(arg)

    if "Libs.private" in directives:
        libs = _words(directives["Libs.private"])
        for arg in libs:
            if arg in IGNORE:
                continue
            elif arg.startswith("-l"):
                # The cc_imports we create based on these names are private already,
                # so we don't need to do anything special for `Libs.private`.
                libnames.append("lib" + arg.removeprefix("-l"))

    if "Cflags" in directives:
        cflags = _words(directives["Cflags"])
        for flag in cflags:
            if flag.startswith("-I"):
                include = flag.removeprefix("-I")

                # skip bare -I arguments
                if not include:
                    continue
                includes.append(include)

                # If the include is direct include eg $includedir (/usr/include/hiredis)
                # equals to  -I/usr/include/hiredis then we need to add /usr/include into
                # includes array to satify imports as `#include <hiredis/hiredis.h>`
                if "Name" in directives and include.startswith(includedir):
                    includes.append(include.removesuffix("/" + directives["Name"]))
            elif flag.startswith("-D"):
                define = flag.removeprefix("-D")
                defines.append(define)

    if len(includes) == 0:
        includes = [
            # Standard include path if the package does not specify includes
            "/usr/include",
        ]

    return (libnames, includedir, libdir, linkopts, link_paths, includes, defines)

def pkgconfig(rctx, path):
    pc = parse_pc(rctx.read(path))
    (libnames, includedir, libdir, linkopts, link_paths, includes, defines) = process_pcconfig(pc)

    return struct(
        libnames = libnames,
        includedir = includedir,
        libdir = libdir,
        linkopts = linkopts,
        link_paths = link_paths,
        includes = includes,
        defines = defines,
    )
