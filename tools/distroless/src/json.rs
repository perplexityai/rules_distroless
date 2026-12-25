//! Reads JSON the way that the lists of the Starlark rules need it.

use serde_json::{Map, Value};

use crate::util::{Error, Result, quote};
use crate::{bail, err};

pub fn parse(data: &[u8]) -> Result<Value> {
    serde_json::from_slice(data).map_err(|e| message(&e))
}

pub fn message(e: &serde_json::Error) -> Error {
    if e.is_eof() {
        err!("unexpected end of JSON input")
    } else if e.to_string().starts_with("trailing characters") {
        err!("there is text after the JSON value")
    } else {
        err!("invalid JSON: {e}")
    }
}

fn mismatch(v: &Value, want: &str) -> Error {
    let kind = match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    };
    err!("cannot unmarshal JSON {kind} as {want}")
}

/// Returns the items of a list. Null is an empty one, here and below.
pub fn list(v: &Value) -> Result<&[Value]> {
    match v {
        Value::Null => Ok(&[]),
        Value::Array(items) => Ok(items),
        _ => Err(mismatch(v, "a list")),
    }
}

pub fn object(v: &Value) -> Result<Option<&Map<String, Value>>> {
    match v {
        Value::Null => Ok(None),
        Value::Object(map) => Ok(Some(map)),
        _ => Err(mismatch(v, "an object")),
    }
}

/// Returns the values of an object in the order of the names. It is an error if the
/// object has others.
pub fn fields<'a, const N: usize>(v: &'a Value, names: [&str; N]) -> Result<[&'a Value; N]> {
    let mut found = [&Value::Null; N];
    for (key, value) in object(v)?.into_iter().flatten() {
        let Some(i) = names.iter().position(|name| name.eq_ignore_ascii_case(key)) else {
            bail!("unknown field {}", quote(key));
        };
        found[i] = value;
    }
    Ok(found)
}

pub fn string(v: &Value) -> Result<String> {
    match v {
        Value::Null => Ok(String::new()),
        Value::String(s) => Ok(s.clone()),
        _ => Err(mismatch(v, "a string")),
    }
}

pub fn strings(v: &Value) -> Result<Vec<String>> {
    list(v)?.iter().map(string).collect()
}

/// Returns the text of a string or a number. Starlark macros accept both for IDs and
/// modes.
pub fn scalar(v: &Value) -> Result<String> {
    match v {
        Value::Null => Ok(String::new()),
        Value::String(s) => Ok(s.clone()),
        Value::Number(n) => Ok(n.to_string()),
        _ => bail!("expected a string or a number"),
    }
}
