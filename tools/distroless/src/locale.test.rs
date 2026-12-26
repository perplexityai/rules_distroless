use super::*;
use crate::testutil::*;

fn try_extract(name: &str, data: &[u8], locales: &[&str]) -> Result<Vec<String>> {
    let dir = TempDir::new();
    let locales: Vec<String> = locales.iter().map(ToString::to_string).collect();
    let entries = extract(&Store::default(), &dir.write(name, data), &locales)?;
    Ok(read_tar(&layer::write(
        Vec::new(),
        &entries,
        layer::Options::default(),
    )?))
}

fn files() -> Vec<File> {
    vec![
        file("./usr/", ""),
        with(file("./usr/lib/locale/", ""), |h| h.mode = 0o711),
        file("./usr/lib/locale/C.utf8/", ""),
        file("./usr/lib/locale/C.utf8/empty/", ""),
        file("./usr/lib/locale/C.utf8/LC_CTYPE", "c"),
        hard_link(
            "./usr/lib/locale/de_DE.utf8/LC_CTYPE",
            "./usr/lib/locale/C.utf8/LC_CTYPE",
        ),
        symlink("./usr/lib/locale/de_DE.utf8/LC_TIME", "../C.utf8/x"),
        file("./usr/lib/locale/de_DE@euro/LC_TIME", "euro"),
        file("./usr/share/doc/libc-bin/copyright", "copyright"),
        file("./usr/share/doc/libc-bin/changelog", ""),
        file("./bin/x", ""),
    ]
}

fn want(lines: &[&'static str]) -> Vec<&'static str> {
    let head = [
        "d 0755 0:0 ./usr/",
        "d 0755 0:0 ./usr/lib/",
        "d 0711 0:0 ./usr/lib/locale/",
    ];
    let doc = [
        "d 0755 0:0 ./usr/share/",
        "d 0755 0:0 ./usr/share/doc/",
        "d 0755 0:0 ./usr/share/doc/libc-bin/",
        "f 0644 0:0 ./usr/share/doc/libc-bin/copyright copyright",
    ];
    [&head, lines, &doc].concat()
}

#[test]
fn layers() {
    let package = deb(&control("libc-bin", "1", "amd64", ""), ".zst", &files());
    let mut inputs = vec![("a.deb".to_string(), package.clone())];
    for ext in [".gz", ".xz", ".zst"] {
        inputs.push((format!("a.tar{ext}"), compress(&make_tar(&files()), ext)));
    }
    for (name, data) in inputs {
        for l in ["C.UTF-8", "C.utf8"] {
            assert_eq!(
                try_extract(&name, &data, &[l]).unwrap(),
                want(&[
                    "d 0755 0:0 ./usr/lib/locale/C.utf8/",
                    "f 0644 0:0 ./usr/lib/locale/C.utf8/LC_CTYPE c",
                    "d 0755 0:0 ./usr/lib/locale/C.utf8/empty/",
                ])
            );
        }
    }
    // The file is a hard link to one of another locale.
    assert_eq!(
        try_extract("a.deb", &package, &["de_DE.UTF-8", "de_DE@euro"]).unwrap(),
        want(&[
            "d 0755 0:0 ./usr/lib/locale/de_DE.utf8/",
            "f 0644 0:0 ./usr/lib/locale/de_DE.utf8/LC_CTYPE c",
            "l 0777 0:0 ./usr/lib/locale/de_DE.utf8/LC_TIME -> ../C.utf8/x",
            "d 0755 0:0 ./usr/lib/locale/de_DE@euro/",
            "f 0644 0:0 ./usr/lib/locale/de_DE@euro/LC_TIME euro",
        ])
    );
}

#[test]
fn errors() {
    let data = make_tar(&files());
    for (l, want) in [
        ("fr_FR.UTF-8", "it has C.utf8, de_DE.utf8, de_DE@euro"),
        ("", "invalid locale"),
        ("../x", "invalid locale"),
        ("..", "invalid locale"),
    ] {
        want_error(try_extract("a.tar", &data, &[l]), want);
    }
    want_error(try_extract("a.tar", &data, &[]), "no locales");
    want_error(try_extract("a.tar", &make_tar(&[]), &["C"]), "it has none");
    let link = make_tar(&[hard_link("usr/lib/locale/C/a", "b")]);
    want_error(try_extract("a.tar", &link, &["C"]), "hard link to b");
}
