use super::*;
use crate::err;
use crate::testutil::*;

fn pack(entries: &[Entry], opts: Options) -> Vec<u8> {
    write(Vec::new(), entries, opts).unwrap()
}

#[test]
fn writes() {
    let file = Entry::file("/usr/bin/b", 0o4755, "body");
    let hard = Entry {
        path: "usr/bin/a".into(),
        node: file.node.clone(),
    };
    let fifo = Inode {
        kind: tar::FIFO,
        mode: 0o600,
        uid: 1,
        gid: 2,
        ..Inode::default()
    };
    let mut entries = vec![
        file,
        hard,
        Entry::symlink("usr/bin/c", "a"),
        Entry::new("run/fifo", fifo),
        Entry::dir("usr/bin", 0o700),
        Entry::dir("", 0o755),
    ];
    add_parents(&mut entries);
    let out = pack(&entries, Options::default());
    assert_eq!(
        read_tar(&out),
        [
            "d 0755 0:0 ./run/",
            "p 0600 1:2 ./run/fifo",
            "d 0755 0:0 ./usr/",
            "d 0700 0:0 ./usr/bin/",
            "f 4755 0:0 ./usr/bin/a body",
            "h 4755 0:0 ./usr/bin/b -> ./usr/bin/a",
            "l 0777 0:0 ./usr/bin/c -> a",
        ]
    );
    // The order of the entries does not matter.
    entries.reverse();
    assert!(pack(&entries, Options::default()) == out);
    let twice = [Entry::dir("a", 0), Entry::dir("a", 0)];
    want_error(
        write(io::sink(), &twice, Options::default()),
        "duplicate path a",
    );
}

#[test]
fn metadata() {
    let long = "d/".repeat(150) + "file";
    let node = Inode {
        kind: tar::REG,
        mode: 0o644,
        mtime: (5, 0),
        uid: 3_000_000, // Does not fit in the octal field.
        pax: [("SCHILY.xattr.security.capability".into(), b"\x01\0".into())].into(),
        ..Inode::default()
    };
    let e = Entry::new(&long, node);
    for (mtime, want) in [(None, 5), (Some(7), 7)] {
        let out = pack(
            std::slice::from_ref(&e),
            Options {
                mtime,
                ..Options::default()
            },
        );
        let h = tar::Reader::new(&out[..]).next_entry().unwrap().unwrap();
        assert_eq!(h.name, format!("./{long}"));
        assert_eq!((h.mtime, h.uid), ((want, 0), 3_000_000));
        assert_eq!(
            h.pax
                .get(&b"SCHILY.xattr.security.capability".as_bstr().to_owned()),
            Some(&b"\x01\0".into())
        );
    }
}

#[test]
fn store() {
    let s = Store {
        limit: 4,
        ..Store::default()
    };
    let texts = ["abc", "too long for memory", "d", "", "in the file"];
    let blobs = texts.map(|t| {
        s.put(&mut format!("{t}rest").as_bytes(), t.len() as i64)
            .unwrap()
    });
    assert!(s.state.lock().unwrap().file.is_some());
    drop(s);
    for (blob, text) in blobs.iter().zip(texts) {
        for _ in 0..2 {
            let mut got = Vec::new();
            blob.copy_to(&mut got).unwrap();
            assert_eq!(got, text.as_bytes());
        }
        assert_eq!(
            crate::util::hex(&blob.sha256),
            crate::util::sha256_hex(text.as_bytes())
        );
    }
    for limit in [10, 1] {
        let s = Store {
            limit,
            ..Store::default()
        };
        assert!(
            s.put(&mut &b"a"[..], 3).is_err(),
            "a truncated blob is valid"
        );
    }
}

#[test]
fn cleans() {
    for (name, want) in [
        ("./a/", "a"),
        ("/a//b/./c", "a/b/c"),
        (".", ""),
        ("/", ""),
        ("../../a", "a"),
        ("a/../../b", "b"),
    ] {
        assert_eq!(clean(name.as_bytes()), want);
    }
    assert_eq!(parent(b"a/b/c"), b"a/b");
    assert_eq!(parent(b"a"), b"");
}

#[test]
fn times() {
    for (s, want) in [
        ("0", 0),
        ("1700000000", 1_700_000_000),
        ("0.0", 0),
        ("12.75", 12),
    ] {
        assert_eq!(parse_time(s).unwrap(), Some(want));
    }
    assert_eq!(parse_time("preserve").unwrap(), None);
    for s in ["", "-1", "now", "1.x"] {
        assert!(parse_time(s).is_err(), "{s:?} is valid");
    }
}

#[test]
fn creates_files() {
    let dir = TempDir::new();
    let name = dir.path("out");
    let put = |text: &str, result: Result<()>| {
        create_file(&name, |w| {
            w.write_all(text.as_bytes())?;
            result
        })
    };
    let read = || fs::read_to_string(&name).unwrap();
    put("old", Ok(())).unwrap();
    want_error(put("broken", Err(err!("failed"))), "failed");
    assert_eq!(read(), "old");
    put("new", Ok(())).unwrap();
    assert_eq!(read(), "new");
    assert_eq!(fs::read_dir(dir.path("")).unwrap().count(), 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&name).unwrap().permissions().mode() & 0o777,
            0o644
        );
    }
    let missing = dir.path("missing/out");
    want_error(write_file(&missing, &[], Options::default()), "create ");
}
