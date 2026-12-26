use super::*;

fn write(headers: &[(Header, &[u8])]) -> Vec<u8> {
    let mut w = Writer::new(Vec::new());
    for (h, body) in headers {
        w.write_header(h).unwrap();
        w.write_all(body).unwrap();
    }
    w.finish().unwrap()
}

fn read(data: &[u8]) -> Result<Vec<(Header, Vec<u8>)>> {
    let mut r = Reader::new(data);
    let mut entries = Vec::new();
    while let Some(h) = r.next_entry()? {
        let mut body = Vec::new();
        r.read_to_end(&mut body)?;
        entries.push((h, body));
    }
    Ok(entries)
}

fn file(name: &str, size: usize) -> Header {
    Header {
        kind: REG,
        name: name.into(),
        mode: 0o644,
        size: size as i64,
        ..Header::default()
    }
}

#[test]
fn round_trip() {
    let split = format!("{}/{}", "p".repeat(150), "n".repeat(100));
    let long = format!("./{}é", "d/".repeat(200));
    let mut special = file(&long, 3);
    special.uid = 3_000_000;
    special.mtime = (-5, 0);
    special
        .pax
        .insert("SCHILY.xattr.user.a".into(), b"\0\n=".into());
    let mut link = file("link", 0);
    (link.kind, link.link) = (SYMLINK, "t".repeat(101).into());
    let mut device = file("device", 0);
    (device.kind, device.major, device.minor) = (CHAR, 5, 1);
    let entries = [
        (file("a", 1), &b"x"[..]),
        (file(&split, 512), &[7; 512]),
        (special, b"abc"),
        (link, b""),
        (device, b""),
    ];
    let data = write(&entries);
    assert_eq!(data.len() % BLOCK_SIZE, 0);
    // Only the names and numbers that do not fit need more than USTAR.
    assert_eq!(data[BLOCK_SIZE * 2 + 156], REG);
    assert_eq!(
        data[BLOCK_SIZE * 2..][345..][..150],
        *"p".repeat(150).as_bytes()
    );
    let got = read(&data).unwrap();
    assert_eq!(got.len(), entries.len());
    for ((h, body), (want, want_body)) in got.iter().zip(&entries) {
        assert_eq!(
            (&h.name, &h.link, h.kind),
            (&want.name, &want.link, want.kind)
        );
        assert_eq!((h.uid, h.mtime, h.size), (want.uid, want.mtime, want.size));
        assert_eq!(
            (h.major, h.minor, h.mode),
            (want.major, want.minor, want.mode)
        );
        assert_eq!(body, want_body);
        for (key, value) in &want.pax {
            assert_eq!(h.pax.get(key), Some(value));
        }
    }
}

#[test]
fn rounds_times() {
    let mut h = file("a", 0);
    h.mtime = (5, 500_000_000);
    assert_eq!(read(&write(&[(h, b"")])).unwrap()[0].0.mtime, (6, 0));
    assert_eq!(parse_time(b"-1.25").unwrap(), (-2, 750_000_000));
    assert_eq!(parse_time(b"1.5").unwrap(), (1, 500_000_000));
    assert!(parse_time(b"1.x").is_err());
}

#[test]
fn writer_checks_the_data() {
    let mut w = Writer::new(Vec::new());
    w.write_header(&file("a", 2)).unwrap();
    assert!(w.write_all(b"abc").is_err());
    assert!(w.finish().is_err());
    for h in [file("a/", 0), file("a\0b", 0)] {
        assert!(
            Writer::new(Vec::new()).write_header(&h).is_err(),
            "{}",
            h.name
        );
    }
}

#[test]
fn records_have_their_own_length() {
    for n in 0..1200 {
        let record = format_record(b"k", &vec![b'v'; n]);
        assert!(
            record.starts_with(format!("{} k=", record.len()).as_bytes()),
            "{n}"
        );
    }
}

#[test]
fn invalid_archives() {
    let data = write(&[(file("a", 600), &[1; 600])]);
    let mut broken = data.clone();
    broken[0] = b'b';
    assert!(read(&broken).is_err(), "the checksum is wrong");
    assert!(read(&data[..700]).is_err(), "the data is truncated");
    assert!(read(&data[..100]).is_err(), "the header is truncated");
    assert!(read(b"").unwrap().is_empty());
    // Some programs do not write the end of the archive.
    assert_eq!(read(&data[..BLOCK_SIZE * 3]).unwrap().len(), 1);
    assert_eq!(read(&data[..BLOCK_SIZE * 4]).unwrap().len(), 1);
    assert!(parse_pax(b"5 a=\n").is_ok());
    for bad in [
        "", "3 a", "9 a=b\n", "6 a=bc", "4 =\n", "-1 a=b\n", "0 a=b\n",
    ] {
        assert!(
            bad.is_empty() || parse_pax(bad.as_bytes()).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn gnu_long_names() {
    let name = "x/".repeat(100) + "file";
    let mut data = Vec::new();
    for (kind, text) in [(GNU_LONG_NAME, name.as_str()), (GNU_LONG_LINK, "target")] {
        let mut h = file("././@LongLink", text.len() + 1);
        h.kind = kind;
        let part = write(&[(h, &[text.as_bytes(), b"\0"].concat())]);
        data.extend_from_slice(&part[..BLOCK_SIZE * 2]);
    }
    let mut h = file("short", 0);
    h.kind = SYMLINK;
    data.extend(write(&[(h, b"")]));
    let got = read(&data).unwrap();
    assert_eq!(
        (&got[0].0.name[..], &got[0].0.link[..]),
        (name.as_bytes(), &b"target"[..])
    );
}

#[test]
fn numbers() {
    assert_eq!(parse_number(b"0000644\0").unwrap(), 0o644);
    assert_eq!(parse_number(b"   644 \0").unwrap(), 0o644);
    assert_eq!(parse_number(b"\0\0\0\0").unwrap(), 0);
    assert_eq!(parse_number(b"\x80\0\0\0\0\0\x01\0").unwrap(), 256);
    assert_eq!(parse_number(&[0xff; 8]).unwrap(), -1);
    assert!(parse_number(b"0000648\0").is_err());
    assert!(parse_number(&[0xbf; 12]).is_err());
}

#[test]
fn sparse_files() {
    let want = [&b"abc"[..], &[0; 7], b"de", &[0; 8]].concat();
    // The map is in the records.
    let records = [
        format_record(b"GNU.sparse.map", b"0,3,10,2"),
        format_record(b"GNU.sparse.numblocks", b"2"),
        format_record(b"GNU.sparse.size", b"20"),
    ]
    .concat();
    let pax = |records: &[u8], body: &[u8]| {
        let mut h = file("pax", records.len());
        h.kind = PAX;
        let mut data = write(&[(h, records)]);
        data.truncate(BLOCK_SIZE * 2);
        data.extend(write(&[(file("s", body.len()), body)]));
        data
    };
    let got = read(&pax(&records, b"abcde")).unwrap();
    assert_eq!((got[0].0.size, &got[0].1), (20, &want));

    // The format 0.0 has repeated records.
    let records = [
        format_record(b"GNU.sparse.size", b"20"),
        format_record(b"GNU.sparse.numblocks", b"2"),
        format_record(b"GNU.sparse.offset", b"0"),
        format_record(b"GNU.sparse.numbytes", b"3"),
        format_record(b"GNU.sparse.offset", b"10"),
        format_record(b"GNU.sparse.numbytes", b"2"),
    ]
    .concat();
    assert_eq!(read(&pax(&records, b"abcde")).unwrap()[0].1, want);

    // The format 1.0 has the map in front of the data.
    let records = [
        format_record(b"GNU.sparse.major", b"1"),
        format_record(b"GNU.sparse.minor", b"0"),
        format_record(b"GNU.sparse.name", b"real"),
        format_record(b"GNU.sparse.realsize", b"20"),
    ]
    .concat();
    let mut body = b"2\n0\n3\n10\n2\n".to_vec();
    body.resize(BLOCK_SIZE, 0);
    body.extend_from_slice(b"abcde");
    let got = read(&pax(&records, &body)).unwrap();
    assert_eq!((&got[0].0.name[..], &got[0].1), (&b"real"[..], &want));
    body.push(b'f');
    assert!(
        read(&pax(&records, &body)).is_err(),
        "there is more data than in the map"
    );
    assert!(
        read(&pax(&records, b"2\n0\n")).is_err(),
        "the map is truncated"
    );
}

#[test]
fn sparse_files_of_gnu_tar() {
    let dir = crate::testutil::TempDir::new();
    let path = dir.path("sparse");
    let f = std::fs::File::create(&path).unwrap();
    f.set_len(1 << 20).unwrap();
    {
        use std::io::{Seek, SeekFrom};
        let mut f = &f;
        for i in 0..10 {
            f.seek(SeekFrom::Start(i * 90_000)).unwrap();
            f.write_all(b"data").unwrap();
        }
    }
    let want = std::fs::read(&path).unwrap();
    for format in [
        &["--format=gnu"][..],
        &["--format=pax", "--sparse-version=0.0"],
        &["--format=pax", "--sparse-version=0.1"],
        &["--format=pax", "--sparse-version=1.0"],
    ] {
        let out = std::process::Command::new("tar")
            .args(["-c", "-S", "-C", &dir.path("")])
            .args(format)
            .arg("sparse")
            .output();
        let Ok(out) = out.as_ref().map(|out| &out.stdout) else {
            return;
        };
        if out.is_empty() {
            return; // Another tar than that of GNU.
        }
        let got = read(out).unwrap();
        assert_eq!(got[0].0.name, "sparse", "{format:?}");
        assert!(got[0].1 == want, "{format:?}: the content is not the same");
    }
}
