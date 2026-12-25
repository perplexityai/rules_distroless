//! Compares Debian package versions as described in deb-version(7).

use std::cmp::Ordering;

use crate::bail;
use crate::util::{Result, quote, quote_rune};

pub fn compare(a: &str, b: &str) -> Ordering {
    let (epoch_a, upstream_a, revision_a) = split(a);
    let (epoch_b, upstream_b, revision_b) = split(b);
    // An absent epoch is 0, and part of a run of digits has no other rules.
    compare_part(epoch_a, epoch_b)
        .then_with(|| compare_part(upstream_a, upstream_b))
        .then_with(|| compare_part(revision_a, revision_b))
}

fn split(v: &str) -> (&str, &str, &str) {
    let (epoch, v) = v.split_once(':').unwrap_or(("", v));
    let (upstream, revision) = v.rsplit_once('-').unwrap_or((v, ""));
    (epoch, upstream, revision)
}

/// The sort weight of a character outside of a run of digits. The end of the string
/// and digits both weigh 0, so that only `~` sorts before them.
fn order(s: &[u8], i: usize) -> i32 {
    match s.get(i) {
        None | Some(b'0'..=b'9') => 0,
        Some(b'~') => -1,
        Some(&c) if c.is_ascii_alphabetic() => c.into(),
        Some(&c) => i32::from(c) + 256,
    }
}

/// The algorithm of dpkg's verrevcmp. It alternates between runs of non-digits,
/// compared by weight, and runs of digits, compared as numbers of any size.
fn compare_part(a: &str, b: &str) -> Ordering {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j) = (0, 0);
    let in_text = |s: &[u8], i: usize| s.get(i).is_some_and(|c| !c.is_ascii_digit());
    while i < a.len() || j < b.len() {
        while in_text(a, i) || in_text(b, j) {
            match order(a, i).cmp(&order(b, j)) {
                Ordering::Equal => {}
                other => return other,
            }
            i += 1;
            j += 1;
        }
        let digits_a = digits(a, &mut i);
        let digits_b = digits(b, &mut j);
        let order = digits_a
            .len()
            .cmp(&digits_b.len())
            .then_with(|| digits_a.cmp(digits_b));
        if order != Ordering::Equal {
            return order;
        }
    }
    Ordering::Equal
}

/// Takes a run of digits without its leading zeros.
fn digits<'a>(s: &'a [u8], i: &mut usize) -> &'a [u8] {
    while s.get(*i) == Some(&b'0') {
        *i += 1;
    }
    let start = (*i).min(s.len());
    while s.get(*i).is_some_and(u8::is_ascii_digit) {
        *i += 1;
    }
    &s[start..(*i).min(s.len())]
}

/// Returns whether version `have` meets the constraint `op want`.
pub fn satisfies(have: &str, op: &str, want: &str) -> bool {
    let c = compare(have, want);
    match op {
        "<<" => c.is_lt(),
        "<=" => c.is_le(),
        "=" => c.is_eq(),
        ">=" => c.is_ge(),
        ">>" => c.is_gt(),
        _ => false,
    }
}

/// Checks the syntax of a version.
pub fn validate(v: &str) -> Result<()> {
    let (epoch, upstream, revision) = split(v);
    if v.contains(':') && (epoch.is_empty() || !epoch.bytes().all(|c| c.is_ascii_digit())) {
        bail!("version {}: the epoch must be a number", quote(v));
    }
    if upstream.is_empty() {
        bail!("version {}: the upstream version is empty", quote(v));
    }
    if v.ends_with('-') {
        bail!("version {}: the revision is empty", quote(v));
    }
    for c in upstream.chars().chain(revision.chars()) {
        if !(c.is_ascii_alphanumeric() || ".+-~:".contains(c)) {
            bail!("version {}: invalid character {}", quote(v), quote_rune(c));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares() {
        // Every version sorts before the next one.
        let lists: &[&[&str]] = &[
            &["~~", "~~a", "~", "", "a"], // From deb-version(7).
            &[
                "1.0~~",
                "1.0~~a",
                "1.0~",
                "1.0~beta1~svn1245",
                "1.0~beta1",
                "1.0",
                "1.0a",
                "1.0+b",
                "1.0.1",
            ],
            &[
                "1.0~rc1-1",
                "1.0-1~bpo1",
                "1.0-1",
                "1.0-1+b1",
                "1.0-1+deb12u1",
                "1.0-1.1",
                "1.0-2",
                "1.0-10",
            ],
            &["999", "1:0.1", "1:1", "2:0", "10:0"],
            &["1.2", "1.10", "1.100"],
            &["1.a", "1.b", "1.+", "1.."], // Letters sort before others.
            &["1.0A", "1.0Z", "1.0a", "1.0z"],
            &[
                "9",
                "99999999999999999999998",
                "99999999999999999999999",
                "100000000000000000000000",
            ],
            &["2.36-9+deb12u3", "2.36-9+deb12u10", "2.37-1"],
            &["1-1", "1-1-1", "1-2-1"],
            &[
                "7.88.1-10+deb12u4",
                "7.88.1-10+deb12u5~a",
                "7.88.1-10+deb12u5",
            ],
        ];
        for sorted in lists {
            for (i, a) in sorted.iter().enumerate() {
                for (j, b) in sorted.iter().enumerate() {
                    assert_eq!(compare(a, b), i.cmp(&j), "{a} and {b}");
                }
            }
        }
        for (a, b) in [
            ("0:1", "1"),
            ("1.0", "1.00"),
            ("01", "1"),
            ("1", "1-0"),
            ("1.0-", "1.0"),
            ("00:1", "1"),
            ("1.", "1.0"),
        ] {
            assert_eq!(compare(a, b), Ordering::Equal, "{a} and {b}");
        }
    }

    #[test]
    fn compares_like_dpkg() {
        let dpkg = |args: &[&str]| std::process::Command::new("dpkg").args(args).status();
        if dpkg(&["--compare-versions", "1", "=", "1"]).is_err() {
            return; // dpkg is not installed.
        }
        let versions = [
            "1", "1~", "1~~", "1-1", "1-1~a", "1:0", "0:1", "1.0", "1.00", "1.a", "1.+", "1+b",
            "1a1", "1a01", "1.-1", "01", "1-0", "1.0-0~",
        ];
        for a in versions {
            for b in versions {
                for op in ["<<", "="] {
                    let want = dpkg(&["--compare-versions", a, op, b]).unwrap().success();
                    assert_eq!(satisfies(a, op, b), want, "{a} {op} {b}");
                }
            }
        }
    }

    #[test]
    fn satisfies_operators() {
        for (op, less, same, greater) in [
            ("<<", true, false, false),
            ("<=", true, true, false),
            ("=", false, true, false),
            (">=", false, true, true),
            (">>", false, false, true),
            ("?", false, false, false),
        ] {
            assert_eq!(satisfies("1~", op, "1"), less, "1~ {op} 1");
            assert_eq!(satisfies("1", op, "1"), same, "1 {op} 1");
            assert_eq!(satisfies("1+", op, "1"), greater, "1+ {op} 1");
        }
    }

    #[test]
    fn validates() {
        for v in ["1", "1:1.0-1", "1.0~rc1+dfsg-1-2", "1:2:3", "a"] {
            validate(v).unwrap();
        }
        for v in [
            "", ":1", "a:1", "-1:1", "1:", "1-", "1 2", "1/2", "1_2", "é",
        ] {
            assert!(validate(v).is_err(), "{v:?} is valid");
        }
    }

    #[test]
    fn order_is_consistent() {
        // Every version of up to 4 characters from an alphabet with all of the classes.
        let mut versions = vec![String::new()];
        for _ in 0..4 {
            let longer: Vec<String> = versions
                .iter()
                .flat_map(|v| "0a~:-".chars().map(move |c| format!("{v}{c}")))
                .collect();
            versions.extend(longer);
            versions.sort();
            versions.dedup();
        }
        for a in &versions {
            assert_eq!(compare(a, a), Ordering::Equal);
            for b in &versions {
                assert_eq!(compare(a, b), compare(b, a).reverse(), "{a} and {b}");
            }
        }
    }
}
