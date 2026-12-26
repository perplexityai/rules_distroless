# distroless-tool

A static binary that resolves Debian packages and builds the layers of container images.
It needs no other programs: no shell, `gpgv`, `awk`, `tar` or `keytool`.

The Bazel rules in this repository use a released binary.
After a release, update the version and the hashes in `distroless/toolchain/private/versions.bzl`.

```shell
cargo test
DISTROLESS_TOOL_VERSION=dev cargo build --release --locked
```

In this repository, `bazel test //tools/distroless:all` works too.
It downloads Rust and, except on Windows, a C compiler.
After a change to the sources or crates, `bazel run //:gazelle` updates `BUILD.bazel`.
A new crate also needs a `gazelle:resolve` line there.

The unit tests of `foo.rs` are in `foo.test.rs`, and those of `foo/mod.rs` in `foo/tests.rs`.

With cargo, the build needs Rust and a C compiler, since the crates for zstd and TLS include C code.
It needs no system libraries.
For a static binary on Linux, build for `x86_64-unknown-linux-musl` or `aarch64-unknown-linux-musl`.
The `release-tool` workflow builds the binaries for all platforms when a tag `tool-v*` is pushed.

## Commands

| Command                                 | Output                                                         |
| --------------------------------------- | -------------------------------------------------------------- |
| `apt-lock`                              | A lockfile with the packages that a manifest needs             |
| `rootfs`                                | A layer with the files of `.deb` packages and tar archives     |
| `passwd`, `group`, `os-release`, `home` | A layer from a JSON file                                       |
| `cacerts`                               | A layer with the certificates of the `ca-certificates` package |
| `locale`                                | A layer with some locales of `libc-bin` or `locales-all`       |
| `java-keystore`                         | A layer with a JKS or PKCS#12 keystore                         |
| `contents`                              | A JSON list of the files in a package or archive               |
| `extract`                               | Files of a package or archive, in a directory                  |

`distroless-tool <command> --help` lists the flags.
An argument `@<file>` is replaced with the lines of that file.
The exit code is 1 for an error and 2 for wrong usage.

All commands that write a layer have these flags:

- `--out`: `.tar`, `.tar.gz` or `.tar.zst`.
  `--compression` overrides the extension.
- `--mtime`: the time of all entries in seconds since 1970, or `preserve`.
  The default is 0.

The same inputs always give the same bytes with the same version of the tool.
Inputs can be `.deb` files, and tar archives that are not compressed or use gzip, xz, zstd or bzip2.

## apt-lock

```shell
distroless-tool apt-lock --manifest=packages.yaml --out=packages.lock.json
```

`--check` fails if the lockfile is not up to date, and does not write it.

```yaml
sources:
  - urls: # The first one that works is used. The others are mirrors.
      - https://snapshot.debian.org/archive/debian/20250101T000000Z
    suites: [bookworm, bookworm-updates]
    components: [main]
    architectures: [amd64, arm64]
    gpg_keys: [keys/debian.asc] # Relative to the manifest, armored or binary.
    # allow_unsigned: true      # Instead of gpg_keys.
    reproducible: true # The content of the URLs never changes.

packages:
  - bash
  - tzdata (>= 2024a)
  - name: openssl
    suites: [bookworm] # Also for its dependencies.
    architectures: [amd64] # The default is all that have the package.
    include_transitive: false # Without the dependencies.

# All of the following are optional.
strict_dependencies: true # Unmet dependencies are errors.
allow_conflicts: false # Conflicts and Breaks are errors.
mergedusr: true # Only copied to the lockfile, for the build.
overrides: # Replace the file of one version of a package.
  - package: openssl
    version: 3.0.15-1~deb12u1
    architectures: [amd64]
    urls: [https://example.com/openssl.deb]
    sha256: 0000000000000000000000000000000000000000000000000000000000000000
layers: # Without a layer, a package is in `default`.
  - name: base
    packages: [libc6, tzdata]
```

- `InRelease`, or `Release` with `Release.gpg`, needs a valid signature from one of the keys.
  Expired and revoked keys are not valid.
- The indices are checked with the SHA256 in the Release file.
  The tool prefers zstd, xz and gzip, in that order, and then no compression.
- `~/.netrc`, or the file in `NETRC`, and the usual proxy variables work.
- As in apt, a name in `packages` is that package, if it exists, even if another package provides the name.
  A dependency can be met by any package that provides it, and one that is installed anyway is preferred.
- Flat repositories, which have no components, are not supported.

The lockfile is sorted JSON with `"kind": "distroless-lock"` and `"version": 2`.
The lockfiles of the Starlark extension also have version 2, so check the kind.

| Field             | Content                                                                                                                            |
| ----------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| `manifest_sha256` | The hash of the manifest                                                                                                           |
| `sources`         | The repositories, with verified `indices` if they are reproducible                                                                 |
| `requested`       | The IDs of the packages in the manifest, by architecture                                                                           |
| `packages`        | By ID, `<suite>/<name>:<architecture>=<version>`: `urls`, `sha256`, `size`, `control`, and the direct dependencies in `depends_on` |
| `layers`          | The IDs by layer and architecture. Every package is in one layer                                                                   |

## rootfs

```shell
distroless-tool rootfs --merged-usr --lock=packages.lock.json \
  --embed-dpkg-status --exclude='usr/share/doc/**' --out=rootfs.tar.zst *.deb
```

It fails if two inputs have different files with the same path.
Files with the same content, mode and owner are fine, and so are files of packages that `Replaces` allows.
There are three ways to allow more:

- `--allow-overwrite=<glob>`: a later input can replace these paths.
- `--layer-order=<name>,<name>`: every input can replace files of those before it.
  The name of an input is that of its package, or its file name.
- `--conflict-policy=last-wins`: a later input can replace everything.

Other flags:

- `--merged-usr` moves `/bin`, `/sbin`, `/lib`, `/lib32`, `/lib64` and `/libx32` to `/usr`, and adds links to them.
- `--include`, `--exclude`: globs, where `*` does not match a slash and `**` does.
- `--strip-prefix`: the directory that becomes the root.
- `--create-parents`: add directories that no input has.
- `--lock`: check the packages with the hashes in a lockfile.
- `--embed-dpkg-status`, or `--dpkg-status-out=<file>` for a separate file or layer: the list of packages, for `dpkg` and for scanners.
  `--dpkg-status-format=status.d` writes a file per package.
- `--inputs`: a JSON list of inputs, `[{"path", "name", "package", "strip_prefix"}]`.
  `package` is an ID in the lockfile, which is needed for a data archive without a control file.

## Files in /etc

`passwd`, `group`, `os-release` and `home` read `--spec`:

```json
[{"username": "root", "uid": 0, "gid": 0, "home": "/root", "shell": "/bin/bash", "gecos": ["root"]}]
[{"name": "root", "gid": 0, "users": []}]
{"ID": "debian", "PRETTY_NAME": "Debian GNU/Linux"}
[{"home": "/home/user", "uid": 1000, "gid": 1000, "mode": "0700"}]
```

`os-release` writes `/usr/lib/os-release` and links `/etc/os-release` to it.
`--path` and `--symlink=false` change that.

## cacerts, locale and java-keystore

- `cacerts` writes `/etc/ssl/certs/ca-certificates.crt`.
  With `--symlinks`, it also adds the single certificates, and the links that OpenSSL uses to find one by hash.
- `locale` needs a package with compiled locales.
  The `locales` package only has their sources, which `localedef` would have to compile.
- `java-keystore` writes JKS, which all versions of Java read.
  The file is the same as that of `java.security.KeyStore`, but the tool has its own small writer, since a keystore with only certificates is simple.
  `--format=pkcs12` needs Java 8u301 or later.
  Its salts depend on the certificates, so that the output is reproducible.
