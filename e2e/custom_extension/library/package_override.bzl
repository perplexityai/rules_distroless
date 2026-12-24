"Replaces a package with a repacked copy that is easy to recognize"

_TAR = Label("@bsd_tar_toolchains//:resolved_toolchain")

def overridden_package(package, version, architecture, data, control):
    """Adds a file to the data archive and changes the version in the control archive.

    Args:
        package: Name of the package.
        version: Version of the original package.
        architecture: Debian architecture.
        data: Label of the original data archive.
        control: Label of the original control archive.
    """
    marker = "usr/share/doc/{}/overridden".format(package)
    native.genrule(
        name = "data",
        srcs = [data],
        outs = ["overridden_data.tar.gz"],
        cmd = """
mkdir -p $(@D)/data/$$(dirname {marker})
echo "{package} {version} {architecture}" > $(@D)/data/{marker}
$(BSDTAR_BIN) -czf $@ @$< -C $(@D)/data ./{marker}
rm -r $(@D)/data
""".format(
            architecture = architecture,
            marker = marker,
            package = package,
            version = version,
        ),
        toolchains = [_TAR],
        visibility = ["//visibility:public"],
    )
    native.genrule(
        name = "control",
        srcs = [control],
        outs = ["overridden_control.tar.gz"],
        cmd = """
mkdir -p $(@D)/control
$(BSDTAR_BIN) -xf $< -C $(@D)/control
sed 's/^Version: .*/&+overridden/' $(@D)/control/control > $@.control
mv $@.control $(@D)/control/control
$(BSDTAR_BIN) -czf $@ -C $(@D)/control .
rm -r $(@D)/control
""",
        toolchains = [_TAR],
        visibility = ["//visibility:public"],
    )
