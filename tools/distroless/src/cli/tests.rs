use std::fs;
use std::path::Path;

use super::*;
use crate::certs::tests::AMAZON;
use crate::testutil::*;
use crate::util::sha256_hex;
use crate::{archive, tar};

fn run<S: AsRef<str>>(args: &[S]) -> (u8, String, String) {
    let args = args.iter().map(|arg| arg.as_ref().into()).collect();
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let code = main(args, &mut stdout, &mut stderr);
    (
        code,
        String::from_utf8(stdout).unwrap(),
        String::from_utf8(stderr).unwrap(),
    )
}

#[track_caller]
fn ok<S: AsRef<str>>(args: &[S]) -> String {
    let (code, stdout, stderr) = run(args);
    assert!(code == 0 && stderr.is_empty(), "exit code {code}, {stderr}");
    stdout
}

#[track_caller]
fn fails<S: AsRef<str>>(want: &str, args: &[S]) {
    let (code, _, stderr) = run(args);
    assert!(
        code == 1 && stderr.contains(want),
        "exit code {code}, {stderr:?} does not have {want:?}"
    );
}

fn read_layer(name: &str) -> Vec<String> {
    let mut data = Vec::new();
    let mut r = archive::decompress(fs::File::open(name).unwrap()).unwrap();
    std::io::Read::read_to_end(&mut r, &mut data).unwrap();
    read_tar(&data)
}

fn package(dir: &TempDir, name: &str, files: &[File]) -> String {
    dir.write(
        &format!("{name}.deb"),
        deb(&control(name, "1", "amd64", ""), ".xz", files),
    )
}

#[test]
fn usage_and_exit_codes() {
    let (code, _, stderr) = run::<&str>(&[]);
    assert!(code == 2 && stderr.contains("apt-lock"));
    assert!(ok(&["help"]).contains("java-keystore"));
    assert_eq!(ok(&["version"]), format!("{VERSION}\n"));
    let (code, _, stderr) = run(&["x"]);
    assert!(code == 2 && stderr.contains(r#"unknown command "x""#));
    for c in commands::COMMANDS {
        let (code, stdout, stderr) = run(&[c.name, "--help"]);
        assert!(code == 0 && stdout.is_empty(), "{}", c.name);
        assert!(
            stderr.starts_with(&format!("Usage: distroless-tool {} ", c.name)),
            "{stderr}"
        );
        let (code, _, stderr) = run(&[c.name, "--not-a-flag"]);
        assert!(
            code == 2 && stderr.contains("not-a-flag") && stderr.contains("Usage: "),
            "{stderr}"
        );
        let (code, _, stderr) = run(&[c.name]);
        assert!(
            code == 1 && stderr.starts_with(&format!("error: {}: ", c.name)),
            "{stderr}"
        );
    }
}

#[test]
fn param_files() {
    let dir = TempDir::new();
    let file = dir.write("params", "a b\r\n\n--c=d\n@e");
    let args = expand_args(vec!["x".into(), format!("@{file}"), "y".into()]).unwrap();
    assert_eq!(args, ["x", "a b", "--c=d", "@e", "y"]);
    fails("does-not-exist", &["@does-not-exist"]);
}

#[test]
fn specs() {
    let dir = TempDir::new();
    let (out, bad) = (dir.path("out.tar"), dir.write("bad.json", "x"));
    for (command, spec, flags, want) in [
        (
            "passwd",
            r#"[{"username": "a", "uid": 1, "gid": 1, "home": "/", "shell": "/x"}]"#,
            None,
            &[
                "d 0755 0:0 ./etc/",
                "f 0644 0:0 ./etc/passwd a:!:1:1::/:/x\n",
            ][..],
        ),
        (
            "group",
            r#"[{"name": "a", "gid": 1}]"#,
            Some("--mode=0600"),
            &["d 0755 0:0 ./etc/", "f 0600 0:0 ./etc/group a:!:1:\n"],
        ),
        (
            "os-release",
            r#"{"ID": "x"}"#,
            Some("--path=/etc/os-release"),
            &["d 0755 0:0 ./etc/", "f 0644 0:0 ./etc/os-release ID=x\n"],
        ),
        (
            "home",
            r#"[{"home": "/a", "uid": 1, "gid": 2}]"#,
            None,
            &["d 0700 1:2 ./a/"],
        ),
    ] {
        let spec = dir.write("spec.json", spec);
        let mut args = vec![command, "--spec", &spec, "--out", &out];
        args.extend(flags);
        ok(&args);
        assert_eq!(read_layer(&out), want);
        fails("--spec is missing", &[command, "--out", &out]);
        fails("--out is missing", &[command, "--spec", &spec]);
        fails(
            "unexpected argument",
            &[command, "--spec", &spec, "--out", &out, "x"],
        );
        fails(
            "does-not-exist",
            &[command, "--spec", "does-not-exist", "--out", &out],
        );
        fails("bad.json", &[command, "--spec", &bad, "--out", &out]);
        if command != "home" {
            fails(
                "--mode",
                &[command, "--spec", &spec, "--out", &out, "--mode=x"],
            );
        }
    }
}

#[test]
fn rootfs() {
    let dir = TempDir::new();
    let a = package(&dir, "a", &[file("./bin/x", "a"), file("./doc/x", "")]);
    let b = package(&dir, "b", &[file("./usr/bin/x", "b")]);
    let (out, status) = (dir.path("out.tar.zst"), dir.path("status"));
    fails(
        "/usr/bin/x: a and b (different content)",
        &["rootfs", "--merged-usr", "--out", &out, &a, &b],
    );
    assert!(
        !Path::new(&out).exists(),
        "there is an output after an error"
    );

    // Flags can be after the inputs, and in a file.
    let params = "@".to_string()
        + &dir.write(
            "params",
            format!("--merged-usr\n{a}\r\n\n{b}\n--exclude=doc\n"),
        );
    for (flag, want) in [
        ("--conflict-policy=last-wins", "b"),
        ("--allow-overwrite=/usr/bin/x", "b"),
        ("--layer-order=a,b", "b"),
        ("--layer-order=b,a", "a"),
    ] {
        ok(&[
            "rootfs",
            &params,
            flag,
            "--out",
            &out,
            "--dpkg-status-out",
            &status,
        ]);
        assert_eq!(
            read_layer(&out),
            [
                "l 0777 0:0 ./bin -> usr/bin",
                "d 0755 0:0 ./usr/",
                "d 0755 0:0 ./usr/bin/",
                &format!("f 0644 0:0 ./usr/bin/x {want}"),
            ]
        );
    }
    let text = fs::read_to_string(&status).unwrap();
    assert_eq!(text.matches("Status: install ok installed").count(), 2);

    let inputs = dir.write(
        "inputs.json",
        serde_json::json!([{"path": a, "strip_prefix": "doc"}]).to_string(),
    );
    ok(&[
        "rootfs",
        "--inputs",
        &inputs,
        "--out",
        &out,
        "--embed-dpkg-status",
        "--create-parents",
    ]);
    assert_eq!(
        read_layer(&out),
        [
            "d 0755 0:0 ./var/",
            "d 0755 0:0 ./var/lib/",
            "d 0755 0:0 ./var/lib/dpkg/",
            "f 0644 0:0 ./var/lib/dpkg/status Package: a\nStatus: install ok installed\nVersion: 1\nArchitecture: amd64\n\n",
            "f 0644 0:0 ./x",
        ]
    );

    let layer = dir.path("s.tar.gz");
    ok(&[
        "rootfs",
        &a,
        "--dpkg-status-out",
        &layer,
        "--dpkg-status-format=status.d",
    ]);
    let lines = read_layer(&layer);
    assert!(
        lines.len() == 6 && lines[4].contains("status.d/a Package: a"),
        "{lines:?}"
    );

    let (lock, unknown) = (
        dir.write("lock", "{}"),
        dir.write("in", r#"[{"paht": "x"}]"#),
    );
    for (want, args) in [
        ("no inputs", &["--out", &out][..]),
        ("--out is missing", &[&a]),
        (
            "--conflict-policy",
            &[&a, "--out", &out, "--conflict-policy=x"],
        ),
        (
            "--dpkg-status-format",
            &[&a, "--out", &out, "--dpkg-status-format=x"],
        ),
        ("--exclude", &[&a, "--out", &out, "--exclude=[x"]),
        (
            "has to be a .tar",
            &[
                &a,
                "--dpkg-status-out",
                &status,
                "--dpkg-status-format=status.d",
            ],
        ),
        ("--mtime", &[&a, "--out", &out, "--mtime=x"]),
        ("not a lockfile", &[&a, "--out", &out, "--lock", &lock]),
        ("unknown field", &["--out", &out, "--inputs", &unknown]),
    ] {
        fails(want, &[&["rootfs"], args].concat());
    }
}

#[test]
fn determinism() {
    let dir = TempDir::new();
    let a = package(
        &dir,
        "a",
        &[file("./bin/x", "a"), hard_link("./bin/y", "./bin/x")],
    );
    let b = package(&dir, "b", &[symlink("./usr/z", "x")]);
    for ext in [".tar", ".tar.gz", ".tar.zst"] {
        let out = dir.path(&format!("out{ext}"));
        // Without conflicts, the order does not matter.
        let layers = [[&a, &b], [&a, &b], [&b, &a]].map(|[first, second]| {
            ok(&[
                "rootfs",
                "--merged-usr",
                "--embed-dpkg-status",
                "--out",
                &out,
                first,
                second,
            ]);
            fs::read(&out).unwrap()
        });
        assert!(layers.iter().all(|layer| *layer == layers[0]), "{ext}");
    }
}

#[test]
fn certificates() {
    let dir = TempDir::new();
    let files = [
        file("./usr/share/ca-certificates/a.crt", AMAZON),
        file("./usr/share/doc/ca-certificates/copyright", ""),
    ];
    let input = package(&dir, "ca-certificates", &files);
    let (out, pem, store) = (dir.path("out.tar"), dir.path("out.pem"), dir.path("store"));
    ok(&["cacerts", &input, "--out", &out, "--pem-out", &pem]);
    assert_eq!(read_layer(&out).len(), 9);
    assert_eq!(fs::read_to_string(&pem).unwrap(), AMAZON);
    ok(&["cacerts", &input, "--out", &out, "--symlinks"]);
    assert!(
        read_layer(&out)
            .join("\n")
            .contains("./etc/ssl/certs/ce5e74ef.0 -> a.pem")
    );

    for (format, magic) in [("jks", &b"\xfe\xed\xfe\xed"[..]), ("pkcs12", b"\x30\x82")] {
        ok(&[
            "java-keystore",
            &pem,
            "--out",
            &out,
            "--format",
            format,
            "--keystore-out",
            &store,
        ]);
        let data = fs::read(&store).unwrap();
        assert!(data.starts_with(magic), "{format}");
        let want = format!(
            "f 0644 0:0 ./etc/ssl/certs/java/cacerts {}",
            String::from_utf8_lossy(&data)
        );
        assert_eq!(*read_layer(&out).last().unwrap(), want);
    }
    fails(
        "--format",
        &["java-keystore", &pem, "--out", &out, "--format=x"],
    );
    fails(
        "invalid certificate",
        &["java-keystore", &input, "--out", &out],
    );
}

#[test]
fn locale() {
    let dir = TempDir::new();
    let input = package(&dir, "libc-bin", &[file("./usr/lib/locale/C.utf8/x", "x")]);
    let out = dir.path("out.tar.gz");
    ok(&["locale", &input, "--out", &out]);
    assert_eq!(
        read_layer(&out).last().unwrap(),
        "f 0644 0:0 ./usr/lib/locale/C.utf8/x x"
    );
    fails(
        r#"the locale "x""#,
        &["locale", &input, "--out", &out, "--locale=x"],
    );
}

#[test]
fn contents() {
    let dir = TempDir::new();
    let files = [
        file("./", ""),
        with(file("./a", "xy"), |h| h.mode = 0o4755),
        hard_link("./b", "./a"),
        symlink("./c", "./a"),
    ];
    let input = package(&dir, "a", &files);
    let want = r#"[
  {
    "path": "a",
    "type": "file",
    "mode": "4755",
    "size": 2
  },
  {
    "path": "b",
    "type": "hardlink",
    "mode": "0644",
    "link": "a"
  },
  {
    "path": "c",
    "type": "symlink",
    "mode": "0644",
    "link": "./a"
  }
]
"#;
    assert_eq!(ok(&["contents", &input]), want);
    let out = dir.path("out.json");
    assert_eq!(ok(&["contents", &input, "--out", &out]), "");
    assert_eq!(fs::read_to_string(&out).unwrap(), want);
    assert_eq!(ok(&["contents", &package(&dir, "empty", &[])]), "[]\n");
}

#[test]
fn extract() {
    let dir = TempDir::new();
    let files = [
        with(file("./d/a", "xy"), |h| h.mode = 0o755),
        hard_link("./d/b", "./d/a"),
        file("./c", "c"),
        file("./empty/", ""),
    ];
    let input = package(&dir, "a", &files);
    let to = dir.path("out");
    ok(&["extract", "--out-dir", &to, &input, "/d/b"]);
    assert_eq!(fs::read_to_string(dir.path("out/d/b")).unwrap(), "xy");
    assert!(
        !Path::new(&dir.path("out/c")).exists(),
        "another file is there"
    );
    for _ in 0..2 {
        ok(&["extract", "--out-dir", &to, &input]); // It replaces files.
    }
    for name in ["c", "d/a", "empty"] {
        assert!(Path::new(&to).join(name).exists(), "{name}");
    }
    #[cfg(unix)]
    {
        let mode = |name| {
            std::os::unix::fs::PermissionsExt::mode(
                &fs::metadata(Path::new(&to).join(name))
                    .unwrap()
                    .permissions(),
            )
        };
        assert_eq!((mode("d/b") & 0o700, mode("c") & 0o700), (0o700, 0o600));
    }
    fails(
        "does not have x",
        &["extract", "--out-dir", &to, &input, "x"],
    );
    let special = dir.write(
        "special.tar",
        make_tar(&[with(file("p", ""), |h| h.kind = tar::FIFO)]),
    );
    fails(
        "p is a special file",
        &["extract", "--out-dir", &to, &special],
    );
}

/// The links that it makes can be followed, on Windows too.
#[test]
fn extract_symlinks() {
    let dir = TempDir::new();
    let files = [
        file("a/b", "x"),
        symlink("c/file", "../a/b"),
        symlink("c/dir", "../a"),
    ];
    let input = dir.write("links.tar", make_tar(&files));
    let to = dir.path("out");
    ok(&["extract", "--out-dir", &to, &input]);
    for name in ["c/file", "c/dir/b"] {
        let path = Path::new(&to).join(name);
        assert_eq!(fs::read_to_string(path).unwrap(), "x", "{name}");
    }
}

/// An archive cannot write to another directory through a symlink.
#[cfg(unix)]
#[test]
fn extract_stays_in_directory() {
    let dir = TempDir::new();
    let (to, outside) = (dir.path("out"), dir.path("outside"));
    fs::create_dir(&outside).unwrap();
    for target in [&outside, "../outside", "/"] {
        let evil = dir.write(
            "evil.tar",
            make_tar(&[symlink("l", target), file("l/x", "x")]),
        );
        fails("l/x", &["extract", "--out-dir", &to, &evil]);
        assert_eq!(fs::read_link(dir.path("out/l")).unwrap(), Path::new(target));
        assert!(
            fs::read_dir(&outside).unwrap().next().is_none(),
            "the file is outside of the directory"
        );
    }
}

#[test]
fn apt_lock() {
    let dir = TempDir::new();
    fs::create_dir_all(dir.path("repo/dists/s/main/binary-amd64")).unwrap();
    let packages = |version: &str| {
        let text = format!(
            "Package: a\nVersion: {version}\nArchitecture: amd64\nFilename: pool/a.deb\nSize: 1\nSHA256: {}\n",
            "0".repeat(64)
        );
        dir.write("repo/dists/s/main/binary-amd64/Packages", &text);
        let (sum, size) = (sha256_hex(text.as_bytes()), text.len());
        dir.write(
            "repo/dists/s/Release",
            format!("Suite: s\nDate: Mon, 01 Jan 2024 00:00:00 UTC\nSHA256:\n {sum} {size} main/binary-amd64/Packages\n"),
        );
    };
    packages("1");
    let url = format!(
        "file:///{}",
        dir.path("repo").replace('\\', "/").trim_start_matches('/')
    );
    let manifest = dir.write(
        "manifest.yaml",
        format!("sources:\n  - urls: ['{url}']\n    suites: [s]\n    components: [main]\n    architectures: [amd64]\n    allow_unsigned: true\npackages: [a]\n"),
    );
    let out = dir.path("lock.json");
    let args = [
        "apt-lock",
        "--manifest",
        &manifest,
        "--out",
        &out,
        "--check",
    ];
    fails("lock.json", &args);
    let (code, _, stderr) = run(&args[..5]);
    assert_eq!(code, 0, "{stderr}");
    let data = fs::read_to_string(&out).unwrap();
    assert!(data.contains(r#""s/a:amd64=1""#), "{data}");
    assert_eq!(run(&args).0, 0);
    packages("2");
    fails("not up to date", &args);
    assert_eq!(
        fs::read_to_string(&out).unwrap(),
        data,
        "--check writes the lockfile"
    );
    fails(
        "deadline exceeded",
        &[
            "apt-lock",
            "--manifest",
            &manifest,
            "--out",
            &out,
            "--timeout=0",
        ],
    );
    dir.write("manifest.yaml", "packages: [a]\n");
    fails("sources", &args[..5]);
    fails(
        "--manifest or --out is missing",
        &["apt-lock", "--out", &out],
    );
}
