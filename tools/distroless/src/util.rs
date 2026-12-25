//! Errors and the formatting of values in them.

use std::fmt;
use std::path::Path;

/// An error is a message for the user.
#[derive(Clone, Debug, PartialEq)]
pub struct Error {
    msg: String,
    /// Whether a file does not exist, so that another one can take its place.
    pub not_found: bool,
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

impl Error {
    pub fn new(msg: impl Into<String>) -> Self {
        Error {
            msg: msg.into(),
            not_found: false,
        }
    }

    pub fn not_found(msg: impl Into<String>) -> Self {
        Error {
            msg: msg.into(),
            not_found: true,
        }
    }

    /// Puts what was going on in front of the message.
    pub fn context(mut self, what: impl fmt::Display) -> Self {
        self.msg = format!("{what}: {}", self.msg);
        self
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.msg)
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        // An error of this program can pass through a reader or a writer.
        if let Some(own) = e.get_ref().and_then(|inner| inner.downcast_ref::<Error>()) {
            return own.clone();
        }
        Error {
            msg: os_message(&e),
            not_found: e.kind() == std::io::ErrorKind::NotFound,
        }
    }
}

impl From<Error> for std::io::Error {
    fn from(e: Error) -> Self {
        std::io::Error::other(e)
    }
}

/// Returns an error with a formatted message.
#[macro_export]
macro_rules! err {
    ($($arg:tt)*) => { $crate::util::Error::new(format!($($arg)*)) };
}

/// Returns from the function with an error.
#[macro_export]
macro_rules! bail {
    ($($arg:tt)*) => { return Err($crate::err!($($arg)*)) };
}

pub trait Context<T> {
    fn context(self, what: impl fmt::Display) -> Result<T>;
    fn with_context<D: fmt::Display>(self, what: impl FnOnce() -> D) -> Result<T>;
}

impl<T, E: Into<Error>> Context<T> for std::result::Result<T, E> {
    fn context(self, what: impl fmt::Display) -> Result<T> {
        self.map_err(|e| e.into().context(what))
    }

    fn with_context<D: fmt::Display>(self, what: impl FnOnce() -> D) -> Result<T> {
        self.map_err(|e| e.into().context(what()))
    }
}

/// The message of the system, without the number of the error.
fn os_message(e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::NotFound if e.raw_os_error().is_some() => {
            "no such file or directory".into()
        }
        std::io::ErrorKind::UnexpectedEof if e.raw_os_error().is_none() => "unexpected EOF".into(),
        _ => {
            let mut msg = e.to_string();
            if let Some(i) = msg.find(" (os error ") {
                msg.truncate(i);
                // The other messages of this program start in lower case too.
                if msg.as_bytes().get(1).is_some_and(u8::is_ascii_lowercase) {
                    msg[..1].make_ascii_lowercase();
                }
            }
            msg
        }
    }
}

pub fn open(path: impl AsRef<Path>) -> Result<std::fs::File> {
    let path = path.as_ref();
    std::fs::File::open(path).with_context(|| format!("open {}", path.display()))
}

pub fn read_file(path: impl AsRef<Path>) -> Result<Vec<u8>> {
    let path = path.as_ref();
    let mut file = open(path)?;
    let mut data = Vec::new();
    std::io::Read::read_to_end(&mut file, &mut data)
        .with_context(|| format!("read {}", path.display()))?;
    Ok(data)
}

/// Quotes text for a message, with escapes for all that is not printable.
pub fn quote(text: impl AsRef<[u8]>) -> String {
    let mut out = String::from("\"");
    for chunk in text.as_ref().utf8_chunks() {
        for c in chunk.valid().chars() {
            quote_char(&mut out, c, '"');
        }
        for b in chunk.invalid() {
            out.push_str(&format!("\\x{b:02x}"));
        }
    }
    out.push('"');
    out
}

/// Quotes a single character for a message.
pub fn quote_rune(c: char) -> String {
    let mut out = String::from("'");
    quote_char(&mut out, c, '\'');
    out.push('\'');
    out
}

fn quote_char(out: &mut String, c: char, delimiter: char) {
    match c {
        '\\' => out.push_str("\\\\"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        '\x07' => out.push_str("\\a"),
        '\x08' => out.push_str("\\b"),
        '\x0b' => out.push_str("\\v"),
        '\x0c' => out.push_str("\\f"),
        _ if c == delimiter => {
            out.push('\\');
            out.push(c);
        }
        ' '..='~' => out.push(c),
        '\0'..='\x7f' => out.push_str(&format!("\\x{:02x}", c as u32)),
        _ if c.is_alphanumeric() || c.escape_debug().count() == 1 => out.push(c),
        _ if (c as u32) < 0x10000 => out.push_str(&format!("\\u{:04x}", c as u32)),
        _ => out.push_str(&format!("\\U{:08x}", c as u32)),
    }
}

pub fn hex(data: &[u8]) -> String {
    use std::fmt::Write;
    data.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest;
    hex(&sha2::Sha256::digest(data))
}

/// Calls a function for every item, on several threads. The results are in the order of
/// the items. If it fails for some, this returns the first of their errors.
pub fn parallel<T: Sync, R: Send>(
    threads: usize,
    items: &[T],
    f: impl Fn(&T) -> Result<R> + Sync,
) -> Result<Vec<R>> {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
    let next = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let work = || {
        let mut results = Vec::new();
        while !failed.load(Relaxed) {
            let i = next.fetch_add(1, Relaxed);
            let Some(item) = items.get(i) else { break };
            let result = f(item);
            failed.fetch_or(result.is_err(), Relaxed);
            results.push((i, result));
        }
        results
    };
    let mut results = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..threads.min(items.len()))
            .map(|_| scope.spawn(work))
            .collect();
        let join = |t: std::thread::ScopedJoinHandle<_>| {
            t.join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
        };
        threads.into_iter().flat_map(join).collect::<Vec<_>>()
    });
    results.sort_by_key(|(i, _)| *i);
    results.into_iter().map(|(_, result)| result).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes() {
        assert_eq!(quote("a\"b\\\n\x01é\u{200b}"), r#""a\"b\\\n\x01é\u200b""#);
        assert_eq!(quote(b"a\xff"), r#""a\xff""#);
        assert_eq!(quote_rune('\''), r"'\''");
    }

    #[test]
    fn os_errors() {
        let e = read_file("does-not-exist").unwrap_err();
        assert!(e.not_found);
        assert_eq!(
            e.to_string(),
            "open does-not-exist: no such file or directory"
        );
    }
}
