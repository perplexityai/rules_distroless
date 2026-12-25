//! Reads and writes tar archives.
//!
//! The output is USTAR if the metadata fits in it, and PAX if not. The bytes depend
//! only on the entries, so this format is a part of the interface: a change of it
//! changes the digest of every layer.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};

use bstr::{BString, ByteSlice};

use crate::util::{Error, Result, quote};
use crate::{bail, err};

pub const REG: u8 = b'0';
pub const LINK: u8 = b'1';
pub const SYMLINK: u8 = b'2';
pub const CHAR: u8 = b'3';
pub const BLOCK: u8 = b'4';
pub const DIR: u8 = b'5';
pub const FIFO: u8 = b'6';
pub const GNU_SPARSE: u8 = b'S';
const PAX: u8 = b'x';
const PAX_GLOBAL: u8 = b'g';
const GNU_LONG_NAME: u8 = b'L';
const GNU_LONG_LINK: u8 = b'K';

const BLOCK_SIZE: usize = 512;
const NAME_SIZE: usize = 100;
const PREFIX_SIZE: usize = 155;
/// Long names, PAX records and sparse maps are never larger than this in practice.
const MAX_SPECIAL_SIZE: i64 = 1 << 20;

pub type Records = BTreeMap<BString, BString>;

/// The metadata of an entry.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Header {
    pub kind: u8,
    pub name: BString,
    pub link: BString,
    pub mode: i64,
    pub uid: i64,
    pub gid: i64,
    pub size: i64,
    /// Seconds since 1970, and the nanoseconds after that.
    pub mtime: (i64, u32),
    pub major: i64,
    pub minor: i64,
    pub pax: Records,
}

fn has_no_data(kind: u8) -> bool {
    matches!(kind, LINK | SYMLINK | CHAR | BLOCK | DIR | FIFO)
}

fn padding(size: i64) -> usize {
    (size.wrapping_neg() & (BLOCK_SIZE as i64 - 1)) as usize
}

fn invalid() -> Error {
    Error::new("invalid tar header")
}

/// Whether a read can fail with the end of the file.
fn read_block(r: &mut impl Read, block: &mut [u8; BLOCK_SIZE]) -> Result<bool> {
    let mut have = 0;
    while have < BLOCK_SIZE {
        match r.read(&mut block[have..]) {
            Ok(0) if have == 0 => return Ok(false),
            Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
            Ok(n) => have += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(true)
}

/// A block of the header, with access to its fields.
struct Fields<'a>(&'a [u8; BLOCK_SIZE]);

impl Fields<'_> {
    fn text(&self, at: usize, len: usize) -> BString {
        until_nul(&self.0[at..at + len]).into()
    }

    fn number(&self, at: usize, len: usize) -> Result<i64> {
        parse_number(&self.0[at..at + len])
    }
}

fn until_nul(b: &[u8]) -> &[u8] {
    &b[..b.find_byte(0).unwrap_or(b.len())]
}

fn parse_number(b: &[u8]) -> Result<i64> {
    if b[0] & 0x80 == 0 {
        return parse_octal(b);
    }
    // A set bit at the start means a big-endian number in two's complement.
    let invert = if b[0] & 0x40 != 0 { 0xff } else { 0 };
    let mut x: u64 = 0;
    for (i, c) in b.iter().enumerate() {
        let c = (c ^ invert) & if i == 0 { 0x7f } else { 0xff };
        if x >> 56 > 0 {
            return Err(invalid());
        }
        x = x << 8 | u64::from(c);
    }
    let x = i64::try_from(x).map_err(|_| invalid())?;
    Ok(if invert == 0 { x } else { !x })
}

fn parse_octal(b: &[u8]) -> Result<i64> {
    let b = until_nul(b.trim_with(|c| c == ' ' || c == '\0'));
    if b.is_empty() {
        return Ok(0);
    }
    if !b.iter().all(|c| (b'0'..=b'7').contains(c)) {
        return Err(invalid());
    }
    u64::from_str_radix(&b.to_str_lossy(), 8)
        .map(|x| x as i64)
        .map_err(|_| invalid())
}

fn parse_decimal(b: &[u8]) -> Result<i64> {
    b.to_str()
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or_else(invalid)
}

/// Returns the sum of the bytes as if the field of the checksum had spaces. Some old
/// programs added signed bytes.
fn checksums(block: &[u8; BLOCK_SIZE]) -> (i64, i64) {
    let (mut unsigned, mut signed) = (0, 0);
    for (i, &c) in block.iter().enumerate() {
        let c = if (148..156).contains(&i) { b' ' } else { c };
        unsigned += i64::from(c);
        signed += i64::from(c as i8);
    }
    (unsigned, signed)
}

/// Reads the entries of an archive one by one.
pub struct Reader<R> {
    r: R,
    /// The bytes of the current entry that are left in the archive, and its padding.
    left: i64,
    pad: usize,
    /// The holes of a sparse file, as pairs of start and end. The last one can be empty.
    holes: Option<Vec<(i64, i64)>>,
    pos: i64,
    size: i64,
}

impl<R: Read> Reader<R> {
    pub fn new(r: R) -> Self {
        Reader {
            r,
            left: 0,
            pad: 0,
            holes: None,
            pos: 0,
            size: 0,
        }
    }

    pub fn into_inner(self) -> R {
        self.r
    }

    /// Returns the next entry, or `None` at the end. Global headers are skipped.
    pub fn next_entry(&mut self) -> Result<Option<Header>> {
        let mut pax = Records::new();
        let mut long_name = BString::default();
        let mut long_link = BString::default();
        loop {
            self.holes = None;
            let skip = self.left as u64;
            if io::copy(&mut (&mut self.r).take(skip), &mut io::sink())? != skip {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
            }
            // The last entry of an archive can miss its padding.
            io::copy(&mut (&mut self.r).take(self.pad as u64), &mut io::sink())?;
            (self.left, self.pad) = (0, 0);

            let mut block = [0; BLOCK_SIZE];
            if !read_block(&mut self.r, &mut block)? {
                return Ok(None);
            }
            if block == [0; BLOCK_SIZE] {
                if !read_block(&mut self.r, &mut block)? || block == [0; BLOCK_SIZE] {
                    return Ok(None);
                }
                return Err(invalid());
            }
            let mut h = parse_header(&block)?;
            self.start(&h)?;
            match h.kind {
                // It applies to all entries, but no program puts anything useful in it.
                PAX_GLOBAL => {
                    parse_pax(&self.special()?)?;
                    pax.clear();
                }
                PAX => pax = parse_pax(&self.special()?)?,
                GNU_LONG_NAME => long_name = until_nul(&self.special()?).into(),
                GNU_LONG_LINK => long_link = until_nul(&self.special()?).into(),
                _ => {
                    merge_pax(&mut h, pax)?;
                    if !long_name.is_empty() {
                        h.name = long_name;
                    }
                    if !long_link.is_empty() {
                        h.link = long_link;
                    }
                    if h.kind == 0 {
                        // Before there were types, a slash marked a directory.
                        h.kind = if h.name.ends_with(b"/") { DIR } else { REG };
                    }
                    self.start(&h)?;
                    self.start_sparse(&mut h, &mut block)?;
                    return Ok(Some(h));
                }
            }
        }
    }

    fn start(&mut self, h: &Header) -> Result<()> {
        let size = if has_no_data(h.kind) { 0 } else { h.size };
        if size < 0 {
            return Err(invalid());
        }
        (self.left, self.pad) = (size, padding(size));
        (self.pos, self.size) = (0, size);
        Ok(())
    }

    /// Reads the data of an entry that describes the next one.
    fn special(&mut self) -> Result<Vec<u8>> {
        if self.left > MAX_SPECIAL_SIZE {
            bail!("tar header is too long");
        }
        let mut data = vec![0; self.left as usize];
        self.r.read_exact(&mut data)?;
        self.left = 0;
        Ok(data)
    }

    fn start_sparse(&mut self, h: &mut Header, block: &mut [u8; BLOCK_SIZE]) -> Result<()> {
        let data = if h.kind == GNU_SPARSE {
            h.size = Fields(block).number(483, 12)?;
            self.old_sparse_map(block)?
        } else {
            let get = |key: &str| {
                h.pax
                    .get(key.as_bytes().as_bstr())
                    .filter(|v| !v.is_empty())
            };
            let version = (get("GNU.sparse.major"), get("GNU.sparse.minor"));
            let in_data = match (version.0.map(|v| &v[..]), version.1.map(|v| &v[..])) {
                (Some(b"0"), Some(b"0" | b"1")) => false,
                (Some(b"1"), Some(b"0")) => true,
                (None, None) if get("GNU.sparse.map").is_some() => false,
                _ => return Ok(()),
            };
            let name = get("GNU.sparse.name").cloned();
            if let Some(size) = get("GNU.sparse.size").or_else(|| get("GNU.sparse.realsize")) {
                h.size = parse_decimal(size)?;
            }
            let data = if in_data {
                self.sparse_map_in_data()?
            } else {
                sparse_map_in_records(&h.pax)?
            };
            if let Some(name) = name {
                h.name = name;
            }
            data
        };
        if has_no_data(h.kind) || h.size < 0 {
            return Err(invalid());
        }
        let mut holes = Vec::new();
        let mut end = 0;
        for (offset, length) in data {
            let next = offset.checked_add(length).ok_or_else(invalid)?;
            if offset < end || length < 0 || next > h.size {
                return Err(invalid());
            }
            if offset > end {
                holes.push((end, offset));
            }
            end = next;
        }
        holes.push((end, h.size));
        holes.reverse(); // The next one is at the end.
        self.holes = Some(holes);
        self.size = h.size;
        Ok(())
    }

    /// Reads the map of the old GNU format from the header and the blocks after it.
    fn old_sparse_map(&mut self, block: &mut [u8; BLOCK_SIZE]) -> Result<Vec<(i64, i64)>> {
        if &block[257..265] != b"ustar  \0" {
            return Err(invalid());
        }
        let mut map = Vec::new();
        let (mut at, mut entries) = (386, 4);
        loop {
            for i in 0..entries {
                let at = at + i * 24;
                if block[at] == 0 {
                    break;
                }
                let fields = Fields(block);
                map.push((fields.number(at, 12)?, fields.number(at + 12, 12)?));
            }
            if block[at + entries * 24] == 0 {
                return Ok(map);
            }
            if map.len() as i64 > MAX_SPECIAL_SIZE / 24 {
                bail!("sparse map of the tar header is too long");
            }
            self.r.read_exact(block)?;
            (at, entries) = (0, 21);
        }
    }

    /// Reads the map of the PAX format 1.0, which is in front of the data.
    fn sparse_map_in_data(&mut self) -> Result<Vec<(i64, i64)>> {
        let mut text = Vec::new();
        let mut numbers: Vec<i64> = Vec::new();
        loop {
            while let Some(end) = text.find_byte(b'\n') {
                numbers.push(parse_decimal(&text[..end])?);
                text.drain(..=end);
                let count = usize::try_from(numbers[0]).map_err(|_| invalid())?;
                if numbers.len() - 1 == count.checked_mul(2).ok_or_else(invalid)? {
                    return Ok(numbers[1..]
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|p| (p[0], p[1]))
                        .collect());
                }
            }
            if numbers.len() as i64 > MAX_SPECIAL_SIZE / 2 || text.len() > BLOCK_SIZE {
                bail!("sparse map of the tar header is too long");
            }
            let mut block = [0; BLOCK_SIZE];
            if self.left < BLOCK_SIZE as i64 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
            }
            self.r.read_exact(&mut block)?;
            self.left -= BLOCK_SIZE as i64;
            text.extend_from_slice(&block);
        }
    }
}

/// Reads the data of the current entry.
impl<R: Read> Read for Reader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut max = (self.size - self.pos).min(buf.len() as i64);
        if max == 0 {
            if self.holes.is_some() && self.pos == self.size && self.left > 0 && !buf.is_empty() {
                return Err(err!("sparse file has more data than its map").into());
            }
            return Ok(0);
        }
        if let Some(holes) = &mut self.holes {
            while holes.len() > 1 && holes[holes.len() - 1].1 <= self.pos {
                holes.pop();
            }
            let (start, end) = holes[holes.len() - 1];
            if self.pos >= start {
                let n = max.min(end - self.pos) as usize;
                buf[..n].fill(0);
                self.pos += n as i64;
                return Ok(n);
            }
            max = max.min(start - self.pos).min(self.left);
        }
        let n = self.r.read(&mut buf[..max as usize])?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.pos += n as i64;
        self.left -= n as i64;
        Ok(n)
    }
}

fn parse_header(block: &[u8; BLOCK_SIZE]) -> Result<Header> {
    let f = Fields(block);
    let sum = parse_octal(&block[148..156])?;
    let (unsigned, signed) = checksums(block);
    if sum != unsigned && sum != signed {
        return Err(invalid());
    }
    let mut h = Header {
        kind: block[156],
        name: f.text(0, NAME_SIZE),
        link: f.text(157, NAME_SIZE),
        size: f.number(124, 12)?,
        mode: f.number(100, 8)?,
        uid: f.number(108, 8)?,
        gid: f.number(116, 8)?,
        mtime: (f.number(136, 12)?, 0),
        ..Header::default()
    };
    let ustar = &block[257..263] == b"ustar\0";
    let gnu = &block[257..265] == b"ustar  \0";
    if ustar || gnu {
        h.major = f.number(329, 8)?;
        h.minor = f.number(337, 8)?;
    }
    if ustar {
        // The star program has times after a shorter prefix.
        let star = &block[508..512] == b"tar\0";
        let prefix = f.text(345, if star { 131 } else { PREFIX_SIZE });
        if !prefix.is_empty() {
            h.name = [&prefix[..], &h.name].join(&b"/"[..]).into();
        }
    }
    Ok(h)
}

fn merge_pax(h: &mut Header, pax: Records) -> Result<()> {
    for (key, value) in &pax {
        if value.is_empty() {
            continue; // Keep the value of the header.
        }
        match &key[..] {
            b"path" => h.name = value.clone(),
            b"linkpath" => h.link = value.clone(),
            b"uid" => h.uid = parse_decimal(value)?,
            b"gid" => h.gid = parse_decimal(value)?,
            b"size" => h.size = parse_decimal(value)?,
            b"mtime" => h.mtime = parse_time(value)?,
            b"atime" | b"ctime" => {
                parse_time(value)?;
            }
            _ => {}
        }
    }
    h.pax = pax;
    Ok(())
}

fn parse_time(value: &[u8]) -> Result<(i64, u32)> {
    let (whole, fraction) = value.split_once_str(".").unwrap_or((value, b""));
    let seconds = parse_decimal(whole)?;
    if !fraction.iter().all(u8::is_ascii_digit) {
        return Err(invalid());
    }
    let nanos = (0..9).fold(0, |n, i| {
        n * 10 + u32::from(fraction.get(i).map_or(0, |c| c - b'0'))
    });
    if whole.starts_with(b"-") && nanos > 0 {
        return Ok((
            seconds.checked_sub(1).ok_or_else(invalid)?,
            1_000_000_000 - nanos,
        ));
    }
    Ok((seconds, nanos))
}

fn parse_pax(mut data: &[u8]) -> Result<Records> {
    let mut records = Records::new();
    let mut sparse: Vec<&[u8]> = Vec::new();
    while !data.is_empty() {
        let (length, _) = data.split_once_str(" ").ok_or_else(invalid)?;
        let size = usize::try_from(parse_decimal(length)?).map_err(|_| invalid())?;
        if size < length.len() + 2 || size > data.len() || data[size - 1] != b'\n' {
            return Err(invalid());
        }
        let (key, value) = data[length.len() + 1..size - 1]
            .split_once_str("=")
            .ok_or_else(invalid)?;
        if !is_valid_record(key, value) {
            return Err(invalid());
        }
        data = &data[size..];
        // The sparse format 0.0 repeats these keys. It becomes the format 0.1.
        let is_offset = key == b"GNU.sparse.offset";
        if is_offset || key == b"GNU.sparse.numbytes" {
            if is_offset != sparse.len().is_multiple_of(2) || value.contains(&b',') {
                return Err(invalid());
            }
            sparse.push(value);
        } else {
            records.insert(key.into(), value.into());
        }
    }
    if !sparse.is_empty() {
        records.insert("GNU.sparse.map".into(), sparse.join(&b","[..]).into());
    }
    Ok(records)
}

fn is_valid_record(key: &[u8], value: &[u8]) -> bool {
    !key.is_empty()
        && !key.contains(&b'=')
        && match key {
            b"path" | b"linkpath" | b"uname" | b"gname" => !value.contains(&0),
            _ => !key.contains(&0),
        }
}

fn sparse_map_in_records(records: &Records) -> Result<Vec<(i64, i64)>> {
    let get = |key: &str| {
        records
            .get(key.as_bytes().as_bstr())
            .map_or(&b""[..], |v| v)
    };
    let count = parse_decimal(get("GNU.sparse.numblocks"))?;
    let map = get("GNU.sparse.map");
    let numbers = if map.is_empty() {
        Vec::new()
    } else {
        map.split_str(",")
            .map(parse_decimal)
            .collect::<Result<_>>()?
    };
    if count < 0 || Some(numbers.len() as i64) != count.checked_mul(2) {
        return Err(invalid());
    }
    Ok(numbers
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| (p[0], p[1]))
        .collect())
}

/// Writes an archive. After each header the data of the entry has to follow.
pub struct Writer<W> {
    w: W,
    left: i64,
    pad: usize,
}

impl<W: Write> Writer<W> {
    pub fn new(w: W) -> Self {
        Writer { w, left: 0, pad: 0 }
    }

    /// Writes the end of the archive, and returns the inner writer.
    pub fn finish(mut self) -> Result<W> {
        self.finish_entry()?;
        self.w.write_all(&[0; 2 * BLOCK_SIZE])?;
        Ok(self.w)
    }

    fn finish_entry(&mut self) -> Result<()> {
        if self.left > 0 {
            bail!("the data of a tar entry misses {} bytes", self.left);
        }
        self.w.write_all(&[0; BLOCK_SIZE][..self.pad])?;
        self.pad = 0;
        Ok(())
    }

    pub fn write_header(&mut self, h: &Header) -> Result<()> {
        self.finish_entry()?;
        if h.name.ends_with(b"/") && matches!(h.kind, REG | CHAR | BLOCK | FIFO) {
            bail!("the name of a file must not end with a slash");
        }
        // The time has no fraction in the output.
        let mtime = h.mtime.0 + i64::from(h.mtime.1 >= 500_000_000);

        let mut records = Records::new();
        if h.name.len() > NAME_SIZE && split_name(&h.name).is_none() || !h.name.is_ascii() {
            records.insert("path".into(), h.name.clone());
        }
        if h.link.len() > NAME_SIZE || !h.link.is_ascii() {
            records.insert("linkpath".into(), h.link.clone());
        }
        for (key, value, size) in [
            ("uid", h.uid, 8),
            ("gid", h.gid, 8),
            ("size", h.size, 12),
            ("mtime", mtime, 12),
        ] {
            if !fits(value, size) {
                records.insert(key.into(), value.to_string().into());
            }
        }
        for (name, value) in [("mode", h.mode), ("device", h.major), ("device", h.minor)] {
            if !fits(value, 8) {
                bail!("the {name} {value} does not fit in a tar header");
            }
        }
        for (key, value) in &h.pax {
            // The fields of the header decide about the basic keys.
            let basic = matches!(
                &key[..],
                b"path"
                    | b"linkpath"
                    | b"uid"
                    | b"gid"
                    | b"size"
                    | b"mtime"
                    | b"uname"
                    | b"gname"
                    | b"atime"
                    | b"ctime"
            );
            if !basic && !key.starts_with(b"GNU.sparse.") {
                records.insert(key.clone(), value.clone());
            }
        }
        // PAX has a record for every name that does not fit, even if it can be split.
        if !records.is_empty() && h.name.len() > NAME_SIZE {
            records.insert("path".into(), h.name.clone());
        }
        let mut data = Vec::new();
        for (key, value) in &records {
            if !is_valid_record(key, value) {
                bail!("the metadata has invalid characters: {}", quote(value));
            }
            data.extend(format_record(key, value));
        }
        if h.name.contains(&0) || h.link.contains(&0) {
            bail!("the name {} has a NUL character", quote(&h.name));
        }

        let mut main = Block::new(h.kind);
        if data.is_empty() {
            let (prefix, name) = split_name(&h.name).unwrap_or((b"", &h.name));
            main.text(0, NAME_SIZE, name);
            main.text(345, PREFIX_SIZE, prefix);
        } else {
            self.write_records(&h.name, &data)?;
            main.text(0, NAME_SIZE, &to_ascii(&h.name));
        }
        main.text(157, NAME_SIZE, &to_ascii(&h.link));
        main.number(100, 8, h.mode);
        main.number(108, 8, h.uid);
        main.number(116, 8, h.gid);
        main.number(124, 12, h.size);
        main.number(136, 12, mtime);
        main.number(329, 8, h.major);
        main.number(337, 8, h.minor);
        self.write_block(main, if has_no_data(h.kind) { 0 } else { h.size })
    }

    /// Writes an entry with the records of the next one.
    fn write_records(&mut self, name: &[u8], data: &[u8]) -> Result<()> {
        if data.len() as i64 > MAX_SPECIAL_SIZE {
            bail!("the metadata of a tar entry is too long");
        }
        let (dir, file) = match name.rfind_byte(b'/') {
            Some(i) => (&name[..=i], &name[i + 1..]),
            None => (&b""[..], name),
        };
        let joined = [dir, b"/PaxHeaders.0/", file].concat();
        let absolute = joined.starts_with(b"/") && !dir.is_empty();
        let mut name = to_ascii(&crate::layer::clean(&joined));
        if absolute && dir.starts_with(b"/") {
            name.insert(0, b'/');
        }
        name.truncate(NAME_SIZE);
        while name.ends_with(b"/") {
            name.pop();
        }
        let mut block = Block::new(PAX);
        block.text(0, NAME_SIZE, &name);
        for (at, len) in [(100, 8), (108, 8), (116, 8), (136, 12)] {
            block.number(at, len, 0);
        }
        block.number(124, 12, data.len() as i64);
        self.write_block(block, data.len() as i64)?;
        self.write_all(data)?;
        self.finish_entry()
    }

    fn write_block(&mut self, mut block: Block, size: i64) -> Result<()> {
        block.0[257..265].copy_from_slice(b"ustar\x0000");
        let (sum, _) = checksums(&block.0);
        block.number(148, 7, sum);
        block.0[155] = b' ';
        self.w.write_all(&block.0)?;
        (self.left, self.pad) = (size, padding(size));
        Ok(())
    }
}

/// Writes the data of the current entry.
impl<W: Write> Write for Writer<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() as i64 > self.left {
            return Err(err!("the data of a tar entry is too long").into());
        }
        let n = self.w.write(buf)?;
        self.left -= n as i64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.w.flush()
    }
}

/// Whether a number fits in a field of octal digits with a NUL at the end.
fn fits(value: i64, size: usize) -> bool {
    value >= 0 && value < 1 << ((size - 1) * 3)
}

/// Splits a long name in a prefix of at most 155 bytes and a name of at most 100.
fn split_name(name: &[u8]) -> Option<(&[u8], &[u8])> {
    if name.len() <= NAME_SIZE || !name.is_ascii() {
        return None;
    }
    let end = if name.len() > PREFIX_SIZE + 1 {
        PREFIX_SIZE + 1
    } else {
        name.len() - usize::from(name.ends_with(b"/"))
    };
    let i = name[..end].rfind_byte(b'/')?;
    let (prefix, rest) = (&name[..i], &name[i + 1..]);
    (!prefix.is_empty() && !rest.is_empty() && rest.len() <= NAME_SIZE).then_some((prefix, rest))
}

fn to_ascii(s: &[u8]) -> Vec<u8> {
    if s.is_ascii() {
        return s.to_vec();
    }
    s.iter().copied().filter(|&c| c != 0 && c < 0x80).collect()
}

fn format_record(key: &[u8], value: &[u8]) -> Vec<u8> {
    let rest = key.len() + value.len() + 3; // A space, `=` and the line break.
    // The length includes its own digits.
    let mut size = rest + rest.to_string().len();
    size = rest + size.to_string().len();
    [size.to_string().as_bytes(), b" ", key, b"=", value, b"\n"].concat()
}

struct Block([u8; BLOCK_SIZE]);

impl Block {
    fn new(kind: u8) -> Self {
        let mut block = Block([0; BLOCK_SIZE]);
        block.0[156] = kind;
        block
    }

    fn text(&mut self, at: usize, size: usize, s: &[u8]) {
        let field = &mut self.0[at..at + size];
        let n = s.len().min(size);
        field[..n].copy_from_slice(&s[..n]);
        // Some programs take a file for a directory if its cut name ends with a slash.
        if s.len() > size && field[size - 1] == b'/' {
            let end = s[..size - 1].trim_end_with(|c| c == '/').len();
            field[end] = 0;
        }
    }

    /// Writes an octal number, or zero if a record has the value.
    fn number(&mut self, at: usize, size: usize, value: i64) {
        let value = if fits(value, size) { value } else { 0 };
        let digits = format!("{value:0width$o}", width = size - 1);
        self.0[at..at + size - 1].copy_from_slice(digits.as_bytes());
        self.0[at + size - 1] = 0;
    }
}

#[cfg(test)]
mod tests {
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
}
