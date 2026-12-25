//! Lists the files of an archive.

use crate::archive::Input;
use crate::util::{Context, Result};
use crate::{layer, tar};

/// Returns a JSON list of the files.
pub fn list(input: &str) -> Result<String> {
    let mut files = Vec::new();
    Input::open(input)?
        .each(|h, _| {
            let path = layer::clean(&h.name);
            if path.is_empty() {
                return Ok(());
            }
            let kind = match h.kind {
                tar::REG | tar::GNU_SPARSE => "file",
                tar::DIR => "directory",
                tar::SYMLINK => "symlink",
                tar::LINK => "hardlink",
                tar::CHAR => "character_device",
                tar::BLOCK => "block_device",
                tar::FIFO => "fifo",
                _ => "",
            };
            let mode = format!("{:04o}", h.mode & 0o7777);
            let mut fields = vec![
                ("path", quote(&path)),
                ("type", quote(kind.as_bytes())),
                ("mode", quote(mode.as_bytes())),
            ];
            if h.size != 0 {
                fields.push(("size", h.size.to_string()));
            }
            // The target of a hard link is relative to the root.
            let link = if h.kind == tar::LINK {
                layer::clean(&h.link)
            } else {
                h.link.clone()
            };
            if !link.is_empty() {
                fields.push(("link", quote(&link)));
            }
            let fields: Vec<String> = fields
                .iter()
                .map(|(name, value)| format!("    \"{name}\": {value}"))
                .collect();
            files.push(format!("  {{\n{}\n  }}", fields.join(",\n")));
            Ok(())
        })
        .context(input)?;
    if files.is_empty() {
        return Ok("[]\n".into());
    }
    Ok(format!("[\n{}\n]\n", files.join(",\n")))
}

/// Makes a JSON string that is also safe in HTML. A path does not have to be UTF-8.
fn quote(text: &[u8]) -> String {
    let mut out = String::from("\"");
    for chunk in text.utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '"' | '\\' => out.extend(['\\', c]),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                '\x08' => out.push_str("\\b"),
                '\x0c' => out.push_str("\\f"),
                '\0'..='\x1f' | '<' | '>' | '&' | '\u{2028}' | '\u{2029}' => {
                    out.push_str(&format!("\\u{:04x}", c as u32));
                }
                _ => out.push(c),
            }
        }
        out.push_str(&"\\ufffd".repeat(chunk.invalid().len()));
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::quote;

    #[test]
    fn quotes() {
        assert_eq!(
            quote(b"a\"\\\n\x01<b>&\xff\xfe \xc3\xa9"),
            r#""a\"\\\n\u0001\u003cb\u003e\u0026\ufffd\ufffd é""#
        );
    }
}
