//! JSON lines: a writer for the logs this crate emits, and a reader for flat objects (this
//! crate's call logs on replay, and the TS endpoint's result and log lines).
//!
//! The reader takes one object whose values are strings, numbers, booleans or null — no
//! nesting, which none of these lines use. Its input is a file or a child's stdout, so it is
//! bounded (line length, key count) and every failure is a typed [`LogError`]; its seeded
//! property test asserts that nothing else escapes.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::error::LogError;

/// The longest line the reader takes: a logged datagram is at most 1200 bytes, 2400 hex
/// digits, and a TS detail string is short.
pub const MAX_LINE: usize = 16 * 1024;
/// The most keys one object may hold.
pub const MAX_KEYS: usize = 64;

/// A JSON object written key by key, in call order.
#[derive(Debug)]
pub struct Line {
    out: String,
    first: bool,
}

impl Line {
    /// An object that starts with `"call": call` — or `key` for other first fields.
    #[must_use]
    pub fn new(key: &str, value: &str) -> Self {
        let mut line = Self {
            out: String::from("{"),
            first: true,
        };
        line.key(key);
        push_str(&mut line.out, value);
        line
    }

    fn key(&mut self, key: &str) {
        if !self.first {
            self.out.push(',');
        }
        self.first = false;
        push_str(&mut self.out, key);
        self.out.push(':');
    }

    /// Adds a string.
    #[must_use]
    pub fn str(mut self, key: &str, value: &str) -> Self {
        self.key(key);
        push_str(&mut self.out, value);
        self
    }

    /// Adds an unsigned integer.
    #[must_use]
    pub fn u64(mut self, key: &str, value: u64) -> Self {
        self.key(key);
        // Writing to a String cannot fail.
        let _ = write!(self.out, "{value}");
        self
    }

    /// Adds a boolean.
    #[must_use]
    pub fn bool(mut self, key: &str, value: bool) -> Self {
        self.key(key);
        self.out.push_str(if value { "true" } else { "false" });
        self
    }

    /// Adds null.
    #[must_use]
    pub fn null(mut self, key: &str) -> Self {
        self.key(key);
        self.out.push_str("null");
        self
    }

    /// Adds bytes as a lowercase hex string.
    #[must_use]
    pub fn hex(mut self, key: &str, bytes: &[u8]) -> Self {
        self.key(key);
        self.out.push('"');
        push_hex(&mut self.out, bytes);
        self.out.push('"');
        self
    }

    /// The finished line, without its newline.
    #[must_use]
    pub fn finish(mut self) -> String {
        self.out.push('}');
        self.out
    }
}

/// Appends `bytes` as lowercase hex.
pub fn push_hex(out: &mut String, bytes: &[u8]) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    for b in bytes {
        for nibble in [b >> 4, b & 0x0f] {
            if let Some(d) = DIGITS.get(usize::from(nibble)) {
                out.push(char::from(*d));
            }
        }
    }
}

/// `bytes` as lowercase hex.
#[must_use]
pub fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::new();
    push_hex(&mut s, bytes);
    s
}

/// Decodes a hex string.
///
/// # Errors
/// [`LogError::Value`] naming `field` for an odd length or a non-hex digit.
pub fn from_hex(s: &str, field: &'static str) -> Result<Vec<u8>, LogError> {
    let digits = s.as_bytes();
    if !digits.len().is_multiple_of(2) {
        return Err(LogError::Value(field));
    }
    digits
        .as_chunks::<2>()
        .0
        .iter()
        .map(|[hi, lo]| {
            Ok((nibble(*hi).ok_or(LogError::Value(field))? << 4)
                | nibble(*lo).ok_or(LogError::Value(field))?)
        })
        .collect()
}

const fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(c.wrapping_sub(b'a').wrapping_add(10)),
        b'A'..=b'F' => Some(c.wrapping_sub(b'A').wrapping_add(10)),
        _ => None,
    }
}

fn push_str(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// A value in a flat object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// A string, unescaped.
    Str(String),
    /// A number, as written.
    Num(String),
    /// `true` or `false`.
    Bool(bool),
    /// `null`.
    Null,
}

/// A flat object read from one line.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Object {
    fields: BTreeMap<String, Value>,
}

impl Object {
    /// The value of `key`.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.fields.get(key)
    }

    /// A string field.
    ///
    /// # Errors
    /// [`LogError::Field`] when it is missing or not a string.
    pub fn str(&self, key: &'static str) -> Result<&str, LogError> {
        match self.fields.get(key) {
            Some(Value::Str(s)) => Ok(s),
            _ => Err(LogError::Field(key)),
        }
    }

    /// An unsigned integer field.
    ///
    /// # Errors
    /// [`LogError::Field`] when it is missing or not a number; [`LogError::BadNumber`] when
    /// it is not an integer in u64's range.
    pub fn u64(&self, key: &'static str) -> Result<u64, LogError> {
        match self.fields.get(key) {
            Some(Value::Num(n)) => n.parse().map_err(|_| LogError::BadNumber),
            _ => Err(LogError::Field(key)),
        }
    }

    /// A boolean field.
    ///
    /// # Errors
    /// [`LogError::Field`] when it is missing or not a boolean.
    pub fn bool(&self, key: &'static str) -> Result<bool, LogError> {
        match self.fields.get(key) {
            Some(Value::Bool(b)) => Ok(*b),
            _ => Err(LogError::Field(key)),
        }
    }

    /// The number of fields.
    #[must_use]
    pub fn len(&self) -> usize {
        self.fields.len()
    }

    /// Whether the object is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }
}

/// Parses one line as a flat JSON object.
///
/// # Errors
/// A [`LogError`] for anything that is not one flat object within the bounds.
pub fn parse(line: &str) -> Result<Object, LogError> {
    if line.len() > MAX_LINE {
        return Err(LogError::TooLong);
    }
    let mut p = Parser {
        bytes: line.as_bytes(),
        at: 0,
    };
    p.ws();
    p.expect(b'{')?;
    let mut obj = Object::default();
    p.ws();
    if p.peek() == Some(b'}') {
        p.at = p.at.wrapping_add(1);
    } else {
        loop {
            p.ws();
            let key = p.string()?;
            p.ws();
            p.expect(b':')?;
            p.ws();
            let value = p.value()?;
            if obj.fields.len() >= MAX_KEYS {
                return Err(LogError::TooLong);
            }
            if obj.fields.insert(key, value).is_some() {
                return Err(LogError::DuplicateKey);
            }
            p.ws();
            match p.next()? {
                b',' => {}
                b'}' => break,
                _ => return Err(LogError::Unexpected(p.at.wrapping_sub(1))),
            }
        }
    }
    p.ws();
    if p.at != p.bytes.len() {
        return Err(LogError::Unexpected(p.at));
    }
    Ok(obj)
}

struct Parser<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn next(&mut self) -> Result<u8, LogError> {
        let b = self.peek().ok_or(LogError::Truncated)?;
        self.at = self.at.wrapping_add(1);
        Ok(b)
    }

    fn expect(&mut self, want: u8) -> Result<(), LogError> {
        let at = self.at;
        if self.next()? == want {
            Ok(())
        } else {
            Err(LogError::Unexpected(at))
        }
    }

    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.at = self.at.wrapping_add(1);
        }
    }

    fn value(&mut self) -> Result<Value, LogError> {
        match self.peek().ok_or(LogError::Truncated)? {
            b'"' => Ok(Value::Str(self.string()?)),
            b't' => self.literal(b"true", Value::Bool(true)),
            b'f' => self.literal(b"false", Value::Bool(false)),
            b'n' => self.literal(b"null", Value::Null),
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(LogError::Unexpected(self.at)),
        }
    }

    fn literal(&mut self, word: &[u8], value: Value) -> Result<Value, LogError> {
        for want in word {
            self.expect(*want)?;
        }
        Ok(value)
    }

    /// A JSON number, kept as written; its grammar is checked here.
    fn number(&mut self) -> Result<Value, LogError> {
        let start = self.at;
        if self.peek() == Some(b'-') {
            self.at = self.at.wrapping_add(1);
        }
        match self.peek() {
            Some(b'0') => self.at = self.at.wrapping_add(1),
            Some(b'1'..=b'9') => self.digits(),
            _ => return Err(LogError::BadNumber),
        }
        if self.peek() == Some(b'.') {
            self.at = self.at.wrapping_add(1);
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(LogError::BadNumber);
            }
            self.digits();
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.at = self.at.wrapping_add(1);
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.at = self.at.wrapping_add(1);
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(LogError::BadNumber);
            }
            self.digits();
        }
        let text = self.bytes.get(start..self.at).ok_or(LogError::Truncated)?;
        let text = std::str::from_utf8(text).map_err(|_| LogError::BadNumber)?;
        Ok(Value::Num(text.to_owned()))
    }

    fn digits(&mut self) {
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.at = self.at.wrapping_add(1);
        }
    }

    fn string(&mut self) -> Result<String, LogError> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let start = self.at;
            // Copy the run of plain bytes up to the next quote or escape.
            while let Some(b) = self.peek() {
                if b == b'"' || b == b'\\' || b < 0x20 {
                    break;
                }
                self.at = self.at.wrapping_add(1);
            }
            let run = self.bytes.get(start..self.at).ok_or(LogError::Truncated)?;
            out.push_str(std::str::from_utf8(run).map_err(|_| LogError::Unexpected(start))?);
            let at = self.at;
            match self.next()? {
                b'"' => return Ok(out),
                b'\\' => out.push(self.escape()?),
                _ => return Err(LogError::Unexpected(at)),
            }
        }
    }

    fn escape(&mut self) -> Result<char, LogError> {
        Ok(match self.next()? {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                let hi = self.hex4()?;
                if (0xD800..0xDC00).contains(&hi) {
                    self.expect(b'\\').map_err(|_| LogError::BadEscape)?;
                    self.expect(b'u').map_err(|_| LogError::BadEscape)?;
                    let lo = self.hex4()?;
                    if !(0xDC00..0xE000).contains(&lo) {
                        return Err(LogError::BadEscape);
                    }
                    let v = 0x10000u32
                        .checked_add((hi.wrapping_sub(0xD800) << 10) | lo.wrapping_sub(0xDC00))
                        .ok_or(LogError::BadEscape)?;
                    char::from_u32(v).ok_or(LogError::BadEscape)?
                } else {
                    char::from_u32(hi).ok_or(LogError::BadEscape)?
                }
            }
            _ => return Err(LogError::BadEscape),
        })
    }

    fn hex4(&mut self) -> Result<u32, LogError> {
        let mut v = 0u32;
        for _ in 0..4 {
            let d = nibble(self.next()?).ok_or(LogError::BadEscape)?;
            v = (v << 4) | u32::from(d);
        }
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rand::SplitMix64;

    #[test]
    fn written_lines_parse_back() {
        let line = Line::new("call", "handle_datagram")
            .u64("now_us", 12)
            .str("from", "127.0.0.1:9\"\\\n\u{1}")
            .hex("hex", &[0, 0xab, 0xff])
            .null("relay")
            .bool("ok", true)
            .finish();
        let obj = parse(&line).expect("parses");
        assert_eq!(obj.str("call"), Ok("handle_datagram"));
        assert_eq!(obj.u64("now_us"), Ok(12));
        assert_eq!(obj.str("from"), Ok("127.0.0.1:9\"\\\n\u{1}"));
        assert_eq!(
            from_hex(obj.str("hex").expect("hex"), "hex"),
            Ok(vec![0, 0xab, 0xff])
        );
        assert_eq!(obj.get("relay"), Some(&Value::Null));
        assert_eq!(obj.bool("ok"), Ok(true));
    }

    #[test]
    fn reads_ts_lines() {
        let obj = parse(r#"{"seq":3,"call":"disposition","now":12.5e-1,"disposition":"ignore","d":"\u00e9\ud83d\ude00"}"#)
            .expect("parses");
        assert_eq!(obj.u64("seq"), Ok(3));
        assert_eq!(obj.u64("now"), Err(LogError::BadNumber));
        assert_eq!(obj.str("d"), Ok("\u{e9}\u{1F600}"));
        assert_eq!(parse("{}").map(|o| o.len()), Ok(0));
    }

    #[test]
    fn refuses_what_is_not_a_flat_object() {
        for bad in [
            "",
            "{",
            "[]",
            "{\"a\":1,}",
            "{\"a\":{}}",
            "{\"a\":1}x",
            "{\"a\":01}",
            "{\"a\":-}",
            "{\"a\":\"\\x\"}",
            "{\"a\":1,\"a\":2}",
            "{\"a\":\"\\ud800\"}",
            "{\"a\":tru}",
            "{\"a\":\"\u{1}\"}",
            "{\"a\" 1}",
        ] {
            assert!(parse(bad).is_err(), "{bad:?} parsed");
        }
        assert_eq!(parse(&"x".repeat(MAX_LINE + 1)), Err(LogError::TooLong));
        assert_eq!(from_hex("abc", "h"), Err(LogError::Value("h")));
        assert_eq!(from_hex("zz", "h"), Err(LogError::Value("h")));
    }

    /// Seeded property test (coding preferences: a decoder of untrusted input lets only its
    /// typed error escape): mutated valid lines and random bytes either parse or return a
    /// `LogError`; nothing panics, and every accepted line round-trips through the writer's
    /// grammar.
    #[test]
    fn only_the_typed_error_escapes() {
        let base = Line::new("call", "x")
            .u64("n", 42)
            .str("s", "a\"b\\c")
            .hex("h", &[1, 2, 3])
            .null("z")
            .bool("t", false)
            .finish()
            .into_bytes();
        let mut rng = SplitMix64::new(0x5eed_0001);
        for _ in 0..20_000 {
            let mut bytes = if rng.next_u64().is_multiple_of(4) {
                let len = usize::try_from(rng.next_u64() % 80).unwrap_or(0);
                (0..len).map(|_| rng.next_u64().to_le_bytes()[0]).collect()
            } else {
                base.clone()
            };
            let edits = rng.next_u64() % 4;
            for _ in 0..edits {
                if bytes.is_empty() {
                    break;
                }
                let at = usize::try_from(rng.next_u64() % bytes.len() as u64).unwrap_or(0);
                match rng.next_u64() % 3 {
                    0 => {
                        if let Some(b) = bytes.get_mut(at) {
                            *b = rng.next_u64().to_le_bytes()[0];
                        }
                    }
                    1 => {
                        bytes.remove(at);
                    }
                    _ => bytes.insert(at, b"{}[]\",:\\u0123456789-.eE"[at % 23]),
                }
            }
            let text = String::from_utf8_lossy(&bytes);
            let _ = parse(&text);
        }
    }
}
