use std::path::Path;
use std::sync::Mutex;
use std::time::{Instant, SystemTime};

use super::flags::{Args, Flag, Kind};
use super::{Command, Env, contents, extract};
use crate::apt::{Fetcher, Manifest, Resolver};
use crate::archive::Compression;
use crate::certs::{Bundle, DEFAULT_PASSWORD, KEYSTORE_PATH, Keystore, keystore_entries};
use crate::glob::Set;
use crate::layer::{self, Entry, Store};
use crate::lock::Lockfile;
use crate::rootfs::{self, StatusFormat};
use crate::util::{Context, Result, quote, read_file};
use crate::{bail, etcfiles, json, locale};

/// The flags of all commands that write a layer.
const OUTPUT: &[Flag] = &[
    Flag::text("out", "path of the layer"),
    Flag::new(
        "compression",
        Kind::Text,
        "auto",
        "none, gzip or zstd; auto depends on the extension of the output",
    ),
    Flag::new(
        "mtime",
        Kind::Text,
        "0",
        "modification time of all entries in seconds since 1970, or preserve",
    ),
];

const MODE: &[Flag] = &[Flag::new("mode", Kind::Text, "0644", "mode of the files")];
const SPEC: &[Flag] = &[Flag::text("spec", "path of a JSON file with the content")];

pub const COMMANDS: &[Command] = &[
    Command {
        name: "apt-lock",
        args: "--manifest=<file> --out=<file>",
        summary: "resolve Debian packages and write a lockfile",
        flags: &[&[
            Flag::text("manifest", "path of the JSON or YAML manifest"),
            Flag::text("out", "path of the lockfile"),
            Flag::bool(
                "check",
                "fail if the lockfile would change, instead of writing it",
            ),
            Flag::text(
                "key-dir",
                "directory that relative gpg_keys start from (default: that of the manifest)",
            ),
            Flag::new(
                "timeout",
                Kind::Duration,
                "10m0s",
                "time limit for the whole command",
            ),
        ]],
        run: apt_lock,
    },
    Command {
        name: "rootfs",
        args: "[flags] <input>...",
        summary: "merge .deb files and tar archives into one layer",
        flags: &[
            OUTPUT,
            &[
                Flag::text(
                    "inputs",
                    "path of a JSON list of inputs with path, name, package and strip_prefix",
                ),
                Flag::bool(
                    "merged-usr",
                    "move /bin, /sbin and /lib* to /usr, and link them",
                ),
                Flag::text(
                    "strip-prefix",
                    "directory of the inputs that becomes the root",
                ),
                Flag::list("include", "glob of paths to keep; repeatable"),
                Flag::list("exclude", "glob of paths to remove; repeatable"),
                Flag::new(
                    "conflict-policy",
                    Kind::Text,
                    "fail",
                    "what to do if inputs have different files with the same path: fail or last-wins",
                ),
                Flag::list(
                    "allow-overwrite",
                    "glob of paths that a later input can replace; repeatable",
                ),
                Flag::list(
                    "layer-order",
                    "comma-separated names of inputs; each can replace files of those before it",
                ),
                Flag::bool("create-parents", "add missing parent directories"),
                Flag::text(
                    "lock",
                    "lockfile to check the packages with, and to get missing control data from",
                ),
                Flag::text(
                    "dpkg-status-out",
                    "also write the list of packages; a layer if the name ends with .tar, .tar.gz or .tar.zst, or else the text",
                ),
                Flag::new(
                    "dpkg-status-format",
                    Kind::Text,
                    "status",
                    "status for /var/lib/dpkg/status, or status.d for a file per package",
                ),
                Flag::bool(
                    "embed-dpkg-status",
                    "add the list of packages to the layer itself",
                ),
                Flag::list(
                    "control",
                    "control archive of a package that is only in the list of packages; repeatable",
                ),
            ],
        ],
        run: rootfs,
    },
    Command {
        name: "passwd",
        args: "--spec=<file> --out=<file>",
        summary: "make a layer with /etc/passwd",
        flags: &[OUTPUT, SPEC, MODE],
        run: |_, args| {
            spec(args, |data, _| {
                let file = Entry::file("etc/passwd", mode(args)?, etcfiles::passwd(data)?);
                Ok(with_parents(vec![file]))
            })
        },
    },
    Command {
        name: "group",
        args: "--spec=<file> --out=<file>",
        summary: "make a layer with /etc/group",
        flags: &[OUTPUT, SPEC, MODE],
        run: |_, args| {
            spec(args, |data, _| {
                let file = Entry::file("etc/group", mode(args)?, etcfiles::group(data)?);
                Ok(with_parents(vec![file]))
            })
        },
    },
    Command {
        name: "os-release",
        args: "--spec=<file> --out=<file>",
        summary: "make a layer with os-release",
        flags: &[
            OUTPUT,
            SPEC,
            MODE,
            &[
                Flag::new(
                    "path",
                    Kind::Text,
                    "/usr/lib/os-release",
                    "path of the file in the layer",
                ),
                Flag::new(
                    "symlink",
                    Kind::Bool,
                    "true",
                    "link /etc/os-release to the file, if it is elsewhere",
                ),
            ],
        ],
        run: |_, args| {
            spec(args, |data, _| {
                let text = etcfiles::os_release(data)?;
                etcfiles::os_release_entries(
                    args.get("path"),
                    mode(args)?,
                    &text,
                    args.is_set("symlink"),
                )
            })
        },
    },
    Command {
        name: "home",
        args: "--spec=<file> --out=<file>",
        summary: "make a layer with home directories",
        flags: &[
            OUTPUT,
            &[Flag::text(
                "spec",
                "path of a JSON file with the directories",
            )],
        ],
        run: |_, args| {
            spec(args, |data, opts| {
                // The entries have their own times.
                let mtime = opts.mtime.take();
                etcfiles::home(data, mtime)
            })
        },
    },
    Command {
        name: "cacerts",
        args: "--out=<file> <ca-certificates package>",
        summary: "make a layer with a bundle of CA certificates",
        flags: &[
            OUTPUT,
            MODE,
            &[
                Flag::bool(
                    "symlinks",
                    "also add the single certificates, and links to them by name and OpenSSL hash",
                ),
                Flag::text("pem-out", "also write the bundle itself to this path"),
            ],
        ],
        run: cacerts,
    },
    Command {
        name: "locale",
        args: "--out=<file> --locale=<name> <package>",
        summary: "make a layer with locales",
        flags: &[
            OUTPUT,
            &[Flag::list(
                "locale",
                "locale to extract, e.g. en_US.UTF-8; repeatable (default C.UTF-8)",
            )],
        ],
        run: |_, args| {
            let input = one_arg(args, "package")?;
            let opts = options(args)?;
            let default = ["C.UTF-8".into()];
            let locales = match args.list("locale") {
                [] => &default,
                locales => locales,
            };
            let store = Store::default();
            layer::write_file(
                args.get("out"),
                &locale::extract(&store, input, locales)?,
                opts,
            )
        },
    },
    Command {
        name: "java-keystore",
        args: "--out=<file> <certificates>...",
        summary: "make a layer with a Java keystore",
        flags: &[
            OUTPUT,
            MODE,
            &[
                Flag::new("format", Kind::Text, "jks", "jks or pkcs12"),
                Flag::new(
                    "path",
                    Kind::Text,
                    KEYSTORE_PATH,
                    "path of the keystore in the layer",
                ),
                Flag::new(
                    "password",
                    Kind::Text,
                    DEFAULT_PASSWORD,
                    "password of the keystore",
                ),
                Flag::text(
                    "keystore-out",
                    "also write the keystore itself to this path",
                ),
            ],
        ],
        run: java_keystore,
    },
    Command {
        name: "contents",
        args: "<input>",
        summary: "list the files of a package or tar archive as JSON",
        flags: &[&[Flag::text(
            "out",
            "path of the output (default: standard output)",
        )]],
        run: |env, args| {
            let text = contents::list(one_arg(args, "input")?)?;
            match args.get("out") {
                "" => Ok(env.stdout.write_all(text.as_bytes())?),
                out => write_file(out, text.as_bytes()),
            }
        },
    },
    Command {
        name: "extract",
        args: "--out-dir=<dir> <input> [<path>...]",
        summary: "extract files of a package or tar archive",
        flags: &[&[Flag::text("out-dir", "directory to extract to")]],
        run: |_, args| {
            let dir = args.get("out-dir");
            if dir.is_empty() {
                bail!("--out-dir is missing");
            }
            match args.rest.split_first() {
                Some((input, paths)) => extract::extract(dir, input, paths),
                None => bail!("there is no input"),
            }
        },
    },
];

fn no_args(args: &Args) -> Result<()> {
    match args.rest.first() {
        Some(arg) => bail!("unexpected argument {}", quote(arg)),
        None => Ok(()),
    }
}

fn one_arg<'a>(args: &'a Args, what: &str) -> Result<&'a str> {
    match args.rest.as_slice() {
        [arg] => Ok(arg),
        rest => bail!("expected one {what}, got {} arguments", rest.len()),
    }
}

fn options(args: &Args) -> Result<layer::Options> {
    if args.get("out").is_empty() {
        bail!("--out is missing");
    }
    options_for(args.get("compression"), args.get("out"), args)
}

fn options_for(compression: &str, path: &str, args: &Args) -> Result<layer::Options> {
    Ok(layer::Options {
        compression: Compression::new(compression, path)?,
        mtime: layer::parse_time(args.get("mtime")).context("--mtime")?,
    })
}

fn mode(args: &Args) -> Result<i64> {
    etcfiles::parse_mode(args.get("mode")).context("--mode")
}

fn write_file(path: &str, data: &[u8]) -> Result<()> {
    layer::create_file(path, |w| Ok(w.write_all(data)?))
}

fn with_parents(mut entries: Vec<Entry>) -> Vec<Entry> {
    layer::add_parents(&mut entries);
    entries
}

/// Makes a layer from a JSON file.
fn spec(
    args: &Args,
    build: impl Fn(&[u8], &mut layer::Options) -> Result<Vec<Entry>>,
) -> Result<()> {
    no_args(args)?;
    let spec = args.get("spec");
    if spec.is_empty() {
        bail!("--spec is missing");
    }
    let mut opts = options(args)?;
    let entries = build(&read_file(spec)?, &mut opts).context(spec)?;
    layer::write_file(args.get("out"), &entries, opts)
}

fn apt_lock(env: &mut Env, args: &Args) -> Result<()> {
    no_args(args)?;
    let deadline = Instant::now().checked_add(args.duration("timeout"));
    let (manifest, out) = (args.get("manifest"), args.get("out"));
    if manifest.is_empty() || out.is_empty() {
        bail!("--manifest or --out is missing");
    }
    let (m, data) = Manifest::load(manifest)?;
    let dir = match args.get("key-dir") {
        "" => Path::new(manifest).parent().unwrap_or(Path::new("")),
        dir => Path::new(dir),
    };
    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    let stderr = Mutex::new(&mut *env.stderr);
    let warn = |message: &str| {
        let mut stderr = stderr.lock().unwrap_or_else(|e| e.into_inner());
        let _ = writeln!(stderr, "warning: {message}");
    };
    let mut fetcher = Fetcher::from_env()?;
    fetcher.deadline = deadline;
    let resolver = Resolver {
        fetcher,
        now: now.map_or(0, |now| now.as_secs() as i64),
        dir: dir.into(),
        warn: &warn,
    };
    let text = resolver.lock(&m, &data)?.marshal();
    if !args.is_set("check") {
        return write_file(out, text.as_bytes());
    }
    if read_file(out)? != text.as_bytes() {
        bail!("{out} is not up to date, run the command without --check");
    }
    Ok(())
}

fn read_inputs(name: &str) -> Result<Vec<rootfs::Input>> {
    let data = read_file(name)?;
    // Text after the list has always been allowed.
    let value = serde_json::Deserializer::from_slice(&data)
        .into_iter()
        .next();
    let value = value
        .unwrap_or_else(|| serde_json::from_slice(b""))
        .map_err(|e| json::message(&e))?;
    let input = |v| {
        let [path, name, package, strip_prefix] =
            json::fields(v, ["path", "name", "package", "strip_prefix"])?;
        Ok(rootfs::Input {
            path: json::string(path)?,
            name: json::string(name)?,
            package: json::string(package)?,
            strip_prefix: json::string(strip_prefix)?,
        })
    };
    json::list(&value)?.iter().map(input).collect()
}

fn rootfs(_: &mut Env, args: &Args) -> Result<()> {
    let globs = |name: &str| Set::compile(args.list(name)).with_context(|| format!("--{name}"));
    let last_wins = match args.get("conflict-policy") {
        "fail" => false,
        "last-wins" => true,
        policy => bail!(
            "invalid --conflict-policy {}, expected fail or last-wins",
            quote(policy)
        ),
    };
    let (include, exclude, allow_overwrite) = (
        globs("include")?,
        globs("exclude")?,
        globs("allow-overwrite")?,
    );
    let layer_order = args
        .list("layer-order")
        .iter()
        .flat_map(|names| names.split(','))
        .map(String::from);
    let format = match args.get("dpkg-status-format") {
        "status" => StatusFormat::File,
        "status.d" => StatusFormat::Dir,
        format => bail!(
            "invalid --dpkg-status-format {}, expected status or status.d",
            quote(format)
        ),
    };

    let mut inputs = match args.get("inputs") {
        "" => Vec::new(),
        name => read_inputs(name).map_err(|e| if e.not_found { e } else { e.context(name) })?,
    };
    inputs.extend(args.rest.iter().map(|path| rootfs::Input {
        path: path.clone(),
        ..Default::default()
    }));
    let controls = args.list("control");
    if inputs.is_empty() && controls.is_empty() {
        bail!("there are no inputs");
    }
    let (out, status_out) = (args.get("out"), args.get("dpkg-status-out"));
    if out.is_empty() && status_out.is_empty() {
        bail!("--out is missing");
    }
    let lock = match args.get("lock") {
        "" => None,
        name => Some(Lockfile::load(name)?),
    };
    let lookup = lock.as_ref().map(|lock| {
        |id: &str, name: &str, version: &str, arch: &str| {
            let (control, sha256) = lock.lookup(id, name, version, arch)?;
            Ok((control.to_string(), sha256.to_string()))
        }
    });

    let store = Store::default();
    let mut tree = rootfs::merge(
        &store,
        &inputs,
        &rootfs::Options {
            merged_usr: args.is_set("merged-usr"),
            strip_prefix: args.get("strip-prefix").into(),
            include,
            exclude,
            last_wins,
            allow_overwrite,
            layer_order: layer_order.collect(),
            parents: args.is_set("create-parents"),
            lock: lookup.as_ref().map(|lookup| lookup as _),
        },
    )?;
    for control in controls {
        tree.add_control(control)?;
    }
    if !status_out.is_empty() {
        write_status(args, status_out, format, tree.status(format)?)?;
    }
    if args.is_set("embed-dpkg-status") {
        tree.add_status(format)?;
    }
    if out.is_empty() {
        return Ok(());
    }
    layer::write_file(out, &tree.entries, options(args)?)
}

fn write_status(args: &Args, name: &str, format: StatusFormat, entries: Vec<Entry>) -> Result<()> {
    if [".tar", ".tar.gz", ".tgz", ".tar.zst"]
        .iter()
        .any(|ext| name.ends_with(ext))
    {
        // The compression of --out does not have to be the same.
        let opts = options_for("auto", name, args)?;
        return layer::write_file(name, &with_parents(entries), opts);
    }
    if format == StatusFormat::Dir {
        bail!("--dpkg-status-out has to be a .tar, .tar.gz or .tar.zst for the format status.d");
    }
    layer::create_file(name, |mut w| {
        entries
            .iter()
            .filter_map(|e| e.body.as_ref())
            .try_for_each(|body| body.copy_to(&mut w))
    })
}

fn cacerts(_: &mut Env, args: &Args) -> Result<()> {
    let input = one_arg(args, "ca-certificates package")?;
    let opts = options(args)?;
    let mode = mode(args)?;
    let bundle = Bundle::read(input)?;
    let entries = bundle.entries(mode, args.is_set("symlinks"))?;
    if !args.get("pem-out").is_empty() {
        write_file(args.get("pem-out"), &bundle.pem())?;
    }
    layer::write_file(args.get("out"), &entries, opts)
}

fn java_keystore(_: &mut Env, args: &Args) -> Result<()> {
    if args.rest.is_empty() {
        bail!("there are no certificates");
    }
    let opts = options(args)?;
    let mode = mode(args)?;
    let mut keystore = Keystore::default();
    for name in &args.rest {
        keystore.add(&read_file(name)?).context(name)?;
    }
    let password = args.get("password");
    let data = match args.get("format") {
        "jks" => keystore.jks(password)?,
        "pkcs12" => keystore.pkcs12(password)?,
        format => bail!("invalid --format {}, expected jks or pkcs12", quote(format)),
    };
    if !args.get("keystore-out").is_empty() {
        write_file(args.get("keystore-out"), &data)?;
    }
    layer::write_file(
        args.get("out"),
        &keystore_entries(args.get("path"), mode, data),
        opts,
    )
}
