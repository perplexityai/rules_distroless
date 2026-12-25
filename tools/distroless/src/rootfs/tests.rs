use super::*;
use crate::testutil::*;

/// The inputs of a test, which are files in a temporary directory.
struct Files(TempDir);

impl Files {
    fn new() -> Self {
        Files(TempDir::new())
    }

    fn input(&self, name: &str, data: Vec<u8>) -> Input {
        Input {
            path: self.0.write(name, data),
            ..Input::default()
        }
    }

    fn deb(&self, name: &str, more: &str, files: &[File]) -> Input {
        self.input(
            &format!("{name}.deb"),
            deb(&control(name, "1", "amd64", more), ".gz", files),
        )
    }

    fn tar(&self, name: &str, files: &[File]) -> Input {
        self.input(name, make_tar(files))
    }
}

fn globs(patterns: &[&str]) -> Set {
    Set::compile(patterns).unwrap()
}

fn names(names: &[&str]) -> Vec<String> {
    names.iter().map(ToString::to_string).collect()
}

fn render(entries: &[Entry]) -> Vec<String> {
    read_tar(&layer::write(Vec::new(), entries, layer::Options::default()).unwrap())
}

fn try_merge(opts: &Options, inputs: &[&Input]) -> Result<Vec<String>> {
    let inputs: Vec<Input> = inputs.iter().map(|&i| i.clone()).collect();
    merge(&Store::default(), &inputs, opts).map(|tree| render(&tree.entries))
}

#[track_caller]
fn want(opts: &Options, inputs: &[&Input], lines: &[&str]) {
    assert_eq!(try_merge(opts, inputs).unwrap(), lines);
}

fn none() -> Options<'static> {
    Options::default()
}

#[test]
fn merges() {
    let f = Files::new();
    let a = f.deb(
        "a",
        "",
        &[
            file("./", ""),
            with(file("./usr/", ""), |h| h.mode = 0o700),
            with(file("./usr/su", "x"), |h| {
                (h.mode, h.uid, h.gid) = (0o4755, 1, 2)
            }),
            hard_link("./usr/hard", "./usr/su"),
            symlink("./usr/link", "su"),
        ],
    );
    let b = f.tar(
        "b.tar",
        &[
            file("usr/", ""),
            file("/usr//b", "y"),
            with(file("run/pipe", ""), |h| h.kind = tar::FIFO),
        ],
    );
    let lines = [
        "d 0755 0:0 ./run/",
        "p 0644 0:0 ./run/pipe",
        "d 0755 0:0 ./usr/",
        "f 0644 0:0 ./usr/b y",
        "f 4755 1:2 ./usr/hard x",
        "l 0777 0:0 ./usr/link -> su",
        "h 4755 1:2 ./usr/su -> ./usr/hard",
    ];
    want(&none(), &[&a, &b], &lines[1..]);
    want(
        &Options {
            parents: true,
            ..none()
        },
        &[&a, &b],
        &lines,
    );
    want(&none(), &[], &[]);
}

#[test]
fn merged_usr() {
    let f = Files::new();
    let opts = Options {
        merged_usr: true,
        ..none()
    };
    let a = f.deb(
        "a",
        "",
        &[
            file("./bin/", ""),
            symlink("./bin/sh", "dash"),
            file("./bin/dash", "x"),
            symlink("./bin/up", "../usr/bin/env"),
            symlink("./bin/etc", "../etc/x"),
            symlink("./bin/abs", "/bin/dash"),
            file("./lib64/", ""),
            symlink("./lib64/ld.so", "../lib/x/ld.so"),
            file("./lib/x/ld.so", "ld"),
            hard_link("./lib/x/hard", "./lib/x/ld.so"),
            symlink("./usr/lib/up.so", "../../lib/x/ld.so"), // From below /usr, it still works.
            symlink("./usr/bin/same", "/bin/same"),
            file("./bin/same", "same"),
        ],
    );
    let base = f.deb(
        "base",
        "",
        &[
            symlink("./bin", "usr/bin"),
            symlink("./sbin", "/usr/sbin"),
            with(file("./usr/bin/", ""), |h| h.mode = 0o711),
            file("./usr/sbin/", ""),
        ],
    );
    want(
        &opts,
        &[&a, &base],
        &[
            "l 0777 0:0 ./bin -> usr/bin",
            "l 0777 0:0 ./lib -> usr/lib",
            "l 0777 0:0 ./lib64 -> usr/lib64",
            "l 0777 0:0 ./sbin -> usr/sbin",
            "d 0755 0:0 ./usr/",
            "d 0711 0:0 ./usr/bin/",
            "l 0777 0:0 ./usr/bin/abs -> /bin/dash",
            "f 0644 0:0 ./usr/bin/dash x",
            "l 0777 0:0 ./usr/bin/etc -> ../../etc/x",
            "f 0644 0:0 ./usr/bin/same same",
            "l 0777 0:0 ./usr/bin/sh -> dash",
            "l 0777 0:0 ./usr/bin/up -> env",
            "d 0755 0:0 ./usr/lib/",
            "l 0777 0:0 ./usr/lib/up.so -> ../../lib/x/ld.so",
            "f 0644 0:0 ./usr/lib/x/hard ld",
            "h 0644 0:0 ./usr/lib/x/ld.so -> ./usr/lib/x/hard",
            "d 0755 0:0 ./usr/lib64/",
            "l 0777 0:0 ./usr/lib64/ld.so -> ../lib/x/ld.so",
            "d 0755 0:0 ./usr/sbin/",
        ],
    );

    for name in usrmerge::ALIASES {
        want(
            &opts,
            &[&f.tar("a.tar", &[file(&format!("{name}/x"), "")])],
            &[
                &format!("l 0777 0:0 ./{name} -> usr/{name}"),
                "d 0755 0:0 ./usr/",
                &format!("d 0755 0:0 ./usr/{name}/"),
                &format!("f 0644 0:0 ./usr/{name}/x"),
            ],
        );
    }
    // There is nothing to link.
    want(
        &opts,
        &[&f.tar("a.tar", &[file("library/x", "")])],
        &["f 0644 0:0 ./library/x"],
    );
    want_error(
        try_merge(&opts, &[&f.tar("a.tar", &[file("bin", "x")])]),
        "a.tar: cannot merge /usr, because /bin is not a directory",
    );
    want_error(
        try_merge(&opts, &[&f.tar("a.tar", &[symlink("bin", "opt")])]),
        "/bin is a symlink to opt",
    );

    // The paths are different in the packages, but not after the merge.
    let one = f.tar("one.tar", &[file("bin/x", "1")]);
    let two = f.tar("two.tar", &[file("usr/bin/x", "2")]);
    want_error(
        try_merge(&opts, &[&one, &two]),
        "/usr/bin/x: one.tar and two.tar (different content)",
    );
    try_merge(&none(), &[&one, &two]).unwrap();
}

#[test]
fn symlinked_directories() {
    // The second package has files below a symlink of the first.
    let f = Files::new();
    let a = f.tar("a.tar", &[file("usr/lib/", ""), symlink("lib", "usr/lib")]);
    let b = f.tar("b.tar", &[file("lib/", ""), file("lib/x", "x")]);
    want(
        &none(),
        &[&a, &b],
        &[
            "l 0777 0:0 ./lib -> usr/lib",
            "d 0755 0:0 ./usr/lib/",
            "f 0644 0:0 ./usr/lib/x x",
        ],
    );
    let cycle = f.tar(
        "a.tar",
        &[symlink("a", "b"), symlink("b", "a"), file("a/x", "")],
    );
    want_error(try_merge(&none(), &[&cycle]), "too many levels of symlinks");
}

#[test]
fn conflicts() {
    let f = Files::new();
    let a = f.deb("a", "", &[file("etc/x", "1")]);
    let pax = |h: &mut tar::Header| {
        h.pax.insert("SCHILY.xattr.user.a".into(), "b".into());
    };
    for (new, reason) in [
        (file("etc/x", "2"), "different content"),
        (
            with(file("etc/x", "1"), |h| h.mode = 0o755),
            "modes 0644 and 0755",
        ),
        (
            with(file("etc/x", "1"), |h| h.uid = 5),
            "owners 0:0 and 5:0",
        ),
        (symlink("etc/x", "y"), "file and symlink"),
        (file("etc/x/", ""), "file and directory"),
        (file("etc/x/y", ""), "file, but another input has etc/x/y"),
        (
            with(file("etc/x", "1"), pax),
            "different extended attributes",
        ),
    ] {
        let got = try_merge(&none(), &[&a, &f.tar("b.tar", &[new])]);
        want_error(got.clone(), "1 file conflict(s)");
        want_error(got.clone(), &format!("/etc/x: a and b.tar ({reason})"));
        want_error(got, "--allow-overwrite");
    }
    let one = f.tar("a.tar", &[symlink("l", "a")]);
    let two = f.tar("b.tar", &[symlink("l", "b")]);
    want_error(try_merge(&none(), &[&one, &two]), "symlinks to a and b");

    let many = |body| Vec::from_iter((0..30).map(|i| file(&format!("f{i:02}"), body)));
    let got = try_merge(
        &none(),
        &[&f.tar("a.tar", &many("1")), &f.tar("b.tar", &many("2"))],
    );
    for text in ["30 file conflict(s)", "/f00", "/f19", "and 10 more"] {
        want_error(got.clone(), text);
    }

    // The same file twice is fine, whatever its time is. Directories can differ.
    let b = f.deb(
        "b",
        "",
        &[
            with(file("etc/", ""), |h| h.mode = 0o700),
            with(file("etc/x", "1"), |h| h.mtime = (5, 0)),
        ],
    );
    let c = f.tar("c.tar", &[with(file("etc/", ""), |h| h.uid = 3)]);
    want(
        &none(),
        &[&a, &b, &c],
        &["d 0755 3:0 ./etc/", "f 0644 0:0 ./etc/x 1"],
    );
    // In a single archive, the last one wins, as with tar.
    want(
        &none(),
        &[&f.tar("a.tar", &[file("x", "1"), file("x", "2")])],
        &["f 0644 0:0 ./x 2"],
    );
}

#[test]
fn conflict_policies() {
    let f = Files::new();
    let a = f.deb("a", "", &[file("x", "1"), file("y", "1")]);
    let b = f.deb("b", "", &[file("x", "2")]);
    let last_wins = Options {
        last_wins: true,
        ..none()
    };
    let overwrite = |p| Options {
        allow_overwrite: globs(&[p]),
        ..none()
    };
    let order = |list: &[&str]| Options {
        layer_order: names(list),
        ..none()
    };
    let first = ["f 0644 0:0 ./x 1", "f 0644 0:0 ./y 1"];
    let second = ["f 0644 0:0 ./x 2", "f 0644 0:0 ./y 1"];
    want(&last_wins, &[&a, &b], &second);
    want(&last_wins, &[&b, &a], &first);
    want(&overwrite("x"), &[&a, &b], &second);
    want(&order(&["a", "b"]), &[&b, &a], &second);
    want(&order(&["b", "a"]), &[&a, &b], &first);
    want(
        &Options {
            exclude: globs(&["x"]),
            ..none()
        },
        &[&a, &b],
        &first[1..],
    );
    want(
        &Options {
            include: globs(&["y"]),
            ..none()
        },
        &[&a, &b],
        &first[1..],
    );
    let named = Input {
        name: "other".into(),
        ..b.clone()
    };
    want(&order(&["a", "other"]), &[&named, &a], &second);

    want_error(
        try_merge(&order(&["a", "typo"]), &[&a, &b]),
        r#""typo", which is not an input"#,
    );
    want_error(try_merge(&order(&["a", "a"]), &[&a, &b]), r#""a" twice"#);
    want_error(try_merge(&overwrite("y"), &[&a, &b]), "/x: a and b");
    want_error(try_merge(&order(&["a"]), &[&a, &b]), "/x: a and b");

    // A directory and a file cannot both be there.
    let dir = f.tar("dir.tar", &[file("x/", ""), file("x/y", "1")]);
    let plain = f.tar("plain.tar", &[file("x", "2")]);
    let no_entry = f.tar("no-entry.tar", &[file("x/y", "1")]);
    want(&last_wins, &[&dir, &plain], &["f 0644 0:0 ./x 2"]);
    want(
        &last_wins,
        &[&plain, &dir],
        &["d 0755 0:0 ./x/", "f 0644 0:0 ./x/y 1"],
    );
    want(&last_wins, &[&plain, &no_entry], &["f 0644 0:0 ./x/y 1"]);
    want(&last_wins, &[&no_entry, &plain], &["f 0644 0:0 ./x 2"]);
}

#[test]
fn replaces() {
    let f = Files::new();
    let a = f.deb("a", "", &[file("x", "1")]);
    let b = f.deb("b", "Replaces: a (<< 2)\n", &[file("x", "2")]);
    want(&none(), &[&a, &b], &["f 0644 0:0 ./x 2"]);
    want(&none(), &[&b, &a], &["f 0644 0:0 ./x 2"]);
    let b = f.deb("b", "Replaces: a (<< 1)\n", &[file("x", "2")]);
    want_error(try_merge(&none(), &[&a, &b]), "/x: a and b");
}

#[test]
fn filters() {
    let f = Files::new();
    let a = f.tar(
        "a.tar",
        &[
            file("usr/", ""),
            file("usr/bin/", ""),
            file("usr/bin/a", "a"),
            file("usr/share/", ""),
            file("usr/share/doc/", ""),
            file("usr/share/doc/a", "doc"),
            file("etc/", ""),
        ],
    );
    let lines = [
        "d 0755 0:0 ./usr/",
        "d 0755 0:0 ./usr/bin/",
        "f 0644 0:0 ./usr/bin/a a",
        "d 0755 0:0 ./usr/share/",
    ];
    want(
        &Options {
            exclude: globs(&["usr/share/doc", "etc"]),
            ..none()
        },
        &[&a],
        &lines,
    );
    want(
        &Options {
            include: globs(&["usr/bin/*"]),
            ..none()
        },
        &[&a],
        &lines[..3],
    );
    let both = Options {
        include: globs(&["usr/**"]),
        exclude: globs(&["**/share"]),
        ..none()
    };
    want(&both, &[&a], &lines[..3]);
    let prefix = |p: &str| Options {
        strip_prefix: p.into(),
        ..none()
    };
    want(&prefix("/usr/bin"), &[&a], &["f 0644 0:0 ./a a"]);
    let stripped = Input {
        strip_prefix: "usr/share/doc/".into(),
        ..a.clone()
    };
    want(&prefix("usr/bin"), &[&stripped], &["f 0644 0:0 ./a doc"]);
    want_error(
        try_merge(&prefix("opt"), &[&a]),
        r#"nothing below the prefix "opt""#,
    );
}

#[test]
fn package_lists() {
    let f = Files::new();
    let b = f.deb("b", "Status: x\nDescription: text\n more\n", &[]);
    let a = f.deb("a", "", &[]);
    let other = f.tar("other.tar", &[]);
    let mut tree = merge(&Store::default(), &[b, a.clone(), a, other], &none()).unwrap();
    let c = compress(&control_tar(&control("c", "2", "all", "")), ".gz");
    tree.add_control(&f.0.write("control.tar.gz", c)).unwrap();
    assert_eq!(
        render(&tree.status(StatusFormat::File).unwrap()),
        [
            "f 0644 0:0 ./var/lib/dpkg/status Package: a\nStatus: install ok installed\nVersion: 1\nArchitecture: amd64\n\n\
         Package: b\nStatus: install ok installed\nVersion: 1\nArchitecture: amd64\nDescription: text\n more\n\n\
         Package: c\nStatus: install ok installed\nVersion: 2\nArchitecture: all\n\n"
        ]
    );
    assert_eq!(
        render(&tree.status(StatusFormat::Dir).unwrap()),
        [
            "f 0644 0:0 ./var/lib/dpkg/status.d/a Package: a\nVersion: 1\nArchitecture: amd64\n",
            "f 0644 0:0 ./var/lib/dpkg/status.d/a.md5sums 0  usr/file\n",
            "f 0644 0:0 ./var/lib/dpkg/status.d/b Package: b\nVersion: 1\nArchitecture: amd64\nStatus: x\nDescription: text\n more\n",
            "f 0644 0:0 ./var/lib/dpkg/status.d/b.md5sums 0  usr/file\n",
            "f 0644 0:0 ./var/lib/dpkg/status.d/c Package: c\nVersion: 2\nArchitecture: all\n",
            "f 0644 0:0 ./var/lib/dpkg/status.d/c.md5sums 0  usr/file\n",
        ]
    );
    tree.add_status(StatusFormat::File).unwrap();
    assert_eq!(tree.entries.len(), 1);
    want_error(
        tree.add_status(StatusFormat::File),
        "already has /var/lib/dpkg/status",
    );

    let newer = control_tar(&control("a", "2", "amd64", ""));
    tree.add_control(&f.0.write("control.tar", newer)).unwrap();
    want_error(
        tree.status(StatusFormat::File),
        "package a is installed twice",
    );
}

#[test]
fn lockfiles() {
    let f = Files::new();
    let a = f.deb("a", "", &[file("x", "")]);
    let sum = crate::util::sha256_hex(&std::fs::read(&a.path).unwrap());
    let check = |result: Result<&str>| {
        let lookup = |id: &str, name: &str, version: &str, arch: &str| {
            assert_eq!([id, name, version, arch], ["", "a", "1", "amd64"]);
            result.clone().map(|sum| (String::new(), sum.to_string()))
        };
        try_merge(
            &Options {
                lock: Some(&lookup),
                ..none()
            },
            &[&a],
        )
    };
    check(Ok(&sum)).unwrap();
    check(Ok("")).unwrap();
    want_error(check(Ok("0123")), "but the lockfile has 0123");
    want_error(
        check(Err(Error::new("not in the lockfile"))),
        "a.deb: not in the lockfile",
    );

    // A data archive has its control file in the lockfile.
    let mut data = f.tar("data.tar", &[file("x", "")]);
    data.package = "main/z:amd64=3".into();
    let lookup = |id: &str, _: &str, _: &str, _: &str| {
        assert_eq!(id, "main/z:amd64=3");
        Ok((control("z", "3", "amd64", ""), String::new()))
    };
    let tree = merge(
        &Store::default(),
        &[data],
        &Options {
            lock: Some(&lookup),
            ..none()
        },
    )
    .unwrap();
    let paths: Vec<_> = tree
        .status(StatusFormat::Dir)
        .unwrap()
        .into_iter()
        .map(|e| e.path)
        .collect();
    assert_eq!(paths, ["var/lib/dpkg/status.d/z"]);
}

#[test]
fn invalid_inputs() {
    let f = Files::new();
    let missing = Input {
        path: "does-not-exist".into(),
        ..Input::default()
    };
    for (input, want) in [
        (
            f.tar("a.tar", &[hard_link("a", "b")]),
            "a is a hard link to b, which is not in the archive",
        ),
        (missing, "does-not-exist"),
        (
            f.input("a.deb", deb(&control("../a", "1", "all", ""), "", &[])),
            "invalid package name",
        ),
        (
            f.input("b.deb", deb("Package: a\n", "", &[])),
            "no Package, Version or Architecture",
        ),
        (
            f.tar("b.tar", &[with(file("a", ""), |h| h.kind = b'7')]),
            "unsupported type",
        ),
    ] {
        want_error(try_merge(&none(), &[&input]), want);
    }
    // Paths cannot lead out of the root.
    want(
        &none(),
        &[&f.tar("c.tar", &[file("../../etc/x", "")])],
        &["f 0644 0:0 ./etc/x"],
    );
}
