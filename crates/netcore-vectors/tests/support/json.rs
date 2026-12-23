//! Strict reading of the C8 JSON form (CONTRACTS.md C8 › JSON form of a record, Encoding),
//! the encoders for Rust's results, and the structural diff that locates a mismatch.
//!
//! Every reader returns a typed [`FieldErr`] naming the field's JSON path; none panics.
//! Reading is strict: a field the op does not take is an error, a number must be an
//! integer of its width, bytes are lowercase hex, and a u64 is a canonical decimal string.

use netcore_vectors::VectorError;
use serde_json::{Map, Value};

/// The most bytes one hex field may hold. A Data plaintext is at most 1175 bytes and a
/// sealed token 1024; the cap leaves room for over-limit reject vectors while bounding what
/// a hostile file can make the runner allocate per field.
pub const MAX_HEX_BYTES: usize = 1 << 20;

/// The most items one JSON array may hold (events, ops, results, messages).
pub const MAX_ARRAY: usize = 1 << 16;

/// A failure inside one record, located by its JSON path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldErr {
    /// The field's JSON path, such as `in.events[2].plaintext`.
    pub field: String,
    /// What failed.
    pub error: VectorError,
    /// The cause.
    pub detail: String,
}

/// A record-level result.
pub type R<T> = Result<T, FieldErr>;

/// A [`FieldErr`].
pub fn err<T>(field: &str, error: VectorError, detail: impl Into<String>) -> R<T> {
    Err(FieldErr {
        field: field.to_owned(),
        error,
        detail: detail.into(),
    })
}

/// A JSON object read field by field. [`Obj::finish`] refuses any key not taken, so a
/// misspelt or extra field never passes unread.
pub struct Obj<'a> {
    map: &'a Map<String, Value>,
    path: String,
    taken: Vec<&'a str>,
}

impl<'a> Obj<'a> {
    /// Wraps `v`, which must be an object; `path` names it in errors.
    pub fn new(v: &'a Value, path: &str) -> R<Self> {
        match v {
            Value::Object(map) => Ok(Self {
                map,
                path: path.to_owned(),
                taken: Vec::new(),
            }),
            _ => err(path, VectorError::NotObject, "expected an object"),
        }
    }

    /// The JSON path of field `name`.
    pub fn path_of(&self, name: &str) -> String {
        if self.path.is_empty() {
            name.to_owned()
        } else {
            format!("{}.{name}", self.path)
        }
    }

    /// Whether field `name` is present (without taking it).
    pub fn has(&self, name: &str) -> bool {
        self.map.contains_key(name)
    }

    /// Takes optional field `name`.
    pub fn opt(&mut self, name: &str) -> Option<(&'a Value, String)> {
        let (k, v) = self.map.get_key_value(name)?;
        self.taken.push(k.as_str());
        Some((v, self.path_of(name)))
    }

    /// Takes required field `name`.
    pub fn req(&mut self, name: &str) -> R<(&'a Value, String)> {
        match self.opt(name) {
            Some(x) => Ok(x),
            None => err(&self.path_of(name), VectorError::MissingField, "required"),
        }
    }

    /// Refuses every key not taken.
    pub fn finish(self) -> R<()> {
        for k in self.map.keys() {
            if !self.taken.contains(&k.as_str()) {
                return err(
                    &self.path_of(k),
                    VectorError::UnknownField,
                    "a field this op does not take, or no C8 field",
                );
            }
        }
        Ok(())
    }

    /// Lowercase hex of at most `max` bytes.
    pub fn hex(&mut self, name: &str, max: usize) -> R<Vec<u8>> {
        let (v, p) = self.req(name)?;
        hex_v(v, &p, max)
    }

    /// Lowercase hex of exactly `N` bytes.
    pub fn hex_n<const N: usize>(&mut self, name: &str) -> R<[u8; N]> {
        let (v, p) = self.req(name)?;
        hex_n_v(v, &p)
    }

    /// An unsigned integer of `T`'s width.
    pub fn uint<T: TryFrom<u64>>(&mut self, name: &str) -> R<T> {
        let (v, p) = self.req(name)?;
        uint_v(v, &p)
    }

    /// A signed integer of `T`'s width.
    pub fn int<T: TryFrom<i64>>(&mut self, name: &str) -> R<T> {
        let (v, p) = self.req(name)?;
        int_v(v, &p)
    }

    /// A u64 as a canonical decimal string.
    pub fn dec(&mut self, name: &str) -> R<u64> {
        let (v, p) = self.req(name)?;
        dec_v(v, &p)
    }

    /// A bool.
    pub fn boolean(&mut self, name: &str) -> R<bool> {
        let (v, p) = self.req(name)?;
        bool_v(v, &p)
    }

    /// One of `names`, by index.
    pub fn choice(&mut self, name: &str, names: &[&str]) -> R<usize> {
        let (v, p) = self.req(name)?;
        enum_v(v, &p, names)
    }

    /// An array of at most [`MAX_ARRAY`] items.
    pub fn array(&mut self, name: &str) -> R<(&'a [Value], String)> {
        let (v, p) = self.req(name)?;
        Ok((array_v(v, &p)?, p))
    }
}

/// Lowercase hex of at most `max` bytes.
pub fn hex_v(v: &Value, path: &str, max: usize) -> R<Vec<u8>> {
    let Value::String(s) = v else {
        return err(path, VectorError::WrongType, "expected a hex string");
    };
    if s.len() % 2 != 0 {
        return err(path, VectorError::BadHex, "odd length");
    }
    if s.len() / 2 > max {
        return err(
            path,
            VectorError::OverLimit,
            format!("{} bytes over the cap of {max}", s.len() / 2),
        );
    }
    let digit = |b: u8| match b {
        b'0'..=b'9' => Some(b.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(b.wrapping_sub(b'a').wrapping_add(10)),
        _ => None,
    };
    let mut out = Vec::with_capacity(s.len() / 2);
    for &[hi, lo] in s.as_bytes().as_chunks::<2>().0 {
        match (digit(hi), digit(lo)) {
            (Some(h), Some(l)) => out.push((h << 4) | l),
            _ => return err(path, VectorError::BadHex, "not lowercase hex"),
        }
    }
    Ok(out)
}

/// Lowercase hex of exactly `N` bytes.
pub fn hex_n_v<const N: usize>(v: &Value, path: &str) -> R<[u8; N]> {
    let bytes = hex_v(v, path, N)?;
    match <[u8; N]>::try_from(bytes.as_slice()) {
        Ok(a) => Ok(a),
        Err(_) => err(
            path,
            VectorError::BadHex,
            format!("{} bytes, expected exactly {N}", bytes.len()),
        ),
    }
}

/// An unsigned integer of `T`'s width.
pub fn uint_v<T: TryFrom<u64>>(v: &Value, path: &str) -> R<T> {
    let Value::Number(n) = v else {
        return err(path, VectorError::WrongType, "expected a number");
    };
    if n.is_f64() {
        return err(path, VectorError::WrongType, "expected an integer");
    }
    let Some(u) = n.as_u64() else {
        return err(path, VectorError::OutOfRange, format!("{n} is negative"));
    };
    match T::try_from(u) {
        Ok(t) => Ok(t),
        Err(_) => err(
            path,
            VectorError::OutOfRange,
            format!("{u} exceeds its width"),
        ),
    }
}

/// A signed integer of `T`'s width.
pub fn int_v<T: TryFrom<i64>>(v: &Value, path: &str) -> R<T> {
    let Value::Number(n) = v else {
        return err(path, VectorError::WrongType, "expected a number");
    };
    if n.is_f64() {
        return err(path, VectorError::WrongType, "expected an integer");
    }
    let Some(i) = n.as_i64() else {
        return err(path, VectorError::OutOfRange, format!("{n} exceeds i64"));
    };
    match T::try_from(i) {
        Ok(t) => Ok(t),
        Err(_) => err(
            path,
            VectorError::OutOfRange,
            format!("{i} exceeds its width"),
        ),
    }
}

/// A u64 as a canonical decimal string: `0`, or a non-zero digit then digits.
pub fn dec_v(v: &Value, path: &str) -> R<u64> {
    let Value::String(s) = v else {
        return err(path, VectorError::WrongType, "expected a decimal string");
    };
    let canonical =
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'));
    if !canonical {
        return err(
            path,
            VectorError::BadDecimal,
            format!("{s:?} is not canonical"),
        );
    }
    match s.parse::<u64>() {
        Ok(u) => Ok(u),
        Err(_) => err(path, VectorError::OutOfRange, format!("{s} exceeds u64")),
    }
}

/// A bool.
pub fn bool_v(v: &Value, path: &str) -> R<bool> {
    match v {
        Value::Bool(b) => Ok(*b),
        _ => err(path, VectorError::WrongType, "expected true or false"),
    }
}

/// One of `names`, by index.
pub fn enum_v(v: &Value, path: &str, names: &[&str]) -> R<usize> {
    let Value::String(s) = v else {
        return err(path, VectorError::WrongType, "expected a name");
    };
    match names.iter().position(|n| n == s) {
        Some(i) => Ok(i),
        None => err(
            path,
            VectorError::UnknownEnum,
            format!("{s:?} is not one of {names:?}"),
        ),
    }
}

/// An array of at most [`MAX_ARRAY`] items.
pub fn array_v<'a>(v: &'a Value, path: &str) -> R<&'a [Value]> {
    let Value::Array(a) = v else {
        return err(path, VectorError::WrongType, "expected an array");
    };
    if a.len() > MAX_ARRAY {
        return err(
            path,
            VectorError::OverLimit,
            format!("{} items over the cap of {MAX_ARRAY}", a.len()),
        );
    }
    Ok(a)
}

/// The path of item `i` of the array at `path`.
pub fn item(path: &str, i: usize) -> String {
    format!("{path}[{i}]")
}

/// Bytes as a lowercase hex string.
pub fn hex_str(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Bytes as a lowercase hex JSON string.
pub fn hex(bytes: &[u8]) -> Value {
    Value::String(hex_str(bytes))
}

/// A u64 as a decimal string.
pub fn dec(u: u64) -> Value {
    Value::String(u.to_string())
}

/// An object from `(name, value)` pairs.
pub fn obj<const N: usize>(fields: [(&str, Value); N]) -> Value {
    Value::Object(fields.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

/// Shortens a value for a report line.
fn show(v: &Value) -> String {
    let s = v.to_string();
    if s.chars().count() > 120 {
        let head: String = s.chars().take(117).collect();
        format!("{head}...")
    } else {
        s
    }
}

/// The first difference between `expected` (the record's) and `actual` (Rust's), as its
/// JSON path and a description; `None` when they are equal. Object keys are compared as
/// sets, so a field present on one side only is a difference at that field.
pub fn diff(expected: &Value, actual: &Value, path: &str) -> Option<(String, String)> {
    match (expected, actual) {
        (Value::Object(e), Value::Object(a)) => {
            let mut keys: Vec<&String> = e.keys().chain(a.keys()).collect();
            keys.sort_unstable();
            keys.dedup();
            for k in keys {
                let p = format!("{path}.{k}");
                match (e.get(k), a.get(k)) {
                    (Some(ev), Some(av)) => {
                        if let Some(d) = diff(ev, av, &p) {
                            return Some(d);
                        }
                    }
                    (Some(ev), None) => {
                        return Some((p, format!("expected {}, Rust has no such field", show(ev))));
                    }
                    (None, Some(av)) => {
                        return Some((
                            p,
                            format!("Rust has {}, the record has no such field", show(av)),
                        ));
                    }
                    (None, None) => {}
                }
            }
            None
        }
        (Value::Array(e), Value::Array(a)) => {
            for (i, (ev, av)) in e.iter().zip(a.iter()).enumerate() {
                if let Some(d) = diff(ev, av, &item(path, i)) {
                    return Some(d);
                }
            }
            if e.len() == a.len() {
                None
            } else {
                Some((
                    path.to_owned(),
                    format!("expected {} items, Rust has {}", e.len(), a.len()),
                ))
            }
        }
        (e, a) if e == a => None,
        (e, a) => Some((
            path.to_owned(),
            format!("expected {}, Rust gave {}", show(e), show(a)),
        )),
    }
}
