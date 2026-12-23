//! A strict reader for the committed JSON records, and the repository-root file reader,
//! shared by this crate's integration tests (test only). Each test crate that declares
//! `mod support;` uses a different subset, hence the module-level `dead_code` allowance.
#![allow(dead_code)] // Shared by several test crates; each uses only part of it.

/// A JSON value: the record holds integers, strings, booleans, arrays and objects only.
#[derive(Clone, Debug, PartialEq)]
pub enum Jv {
    Int(i128),
    Str(String),
    Bool(bool),
    Arr(Vec<Jv>),
    Obj(Vec<(String, Jv)>),
}

impl Jv {
    pub fn get(&self, k: &str) -> &Jv {
        match self {
            Jv::Obj(v) => {
                &v.iter()
                    .find(|(n, _)| n == k)
                    .unwrap_or_else(|| panic!("no {k}"))
                    .1
            }
            _ => panic!("{k} of a non-object"),
        }
    }
    pub fn int(&self) -> i128 {
        match self {
            Jv::Int(v) => *v,
            _ => panic!("not an integer: {self:?}"),
        }
    }
    pub fn str(&self) -> &str {
        match self {
            Jv::Str(v) => v,
            _ => panic!("not a string: {self:?}"),
        }
    }
    pub fn arr(&self) -> &[Jv] {
        match self {
            Jv::Arr(v) => v,
            _ => panic!("not an array"),
        }
    }
    pub fn bool(&self) -> bool {
        match self {
            Jv::Bool(b) => *b,
            _ => panic!("not a boolean"),
        }
    }
}

/// A strict parser for the record's JSON (test only).
struct P<'a>(&'a [u8], usize);

impl P<'_> {
    fn ws(&mut self) {
        while matches!(self.0.get(self.1), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.1 += 1;
        }
    }
    fn eat(&mut self, c: u8) {
        self.ws();
        assert_eq!(self.0.get(self.1), Some(&c), "at {}", self.1);
        self.1 += 1;
    }
    fn string(&mut self) -> String {
        self.eat(b'"');
        let start = self.1;
        let mut out = Vec::new();
        loop {
            let c = self.0[self.1];
            self.1 += 1;
            match c {
                b'"' => break,
                b'\\' => {
                    let e = self.0[self.1];
                    self.1 += 1;
                    match e {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'u' => {
                            let h = std::str::from_utf8(&self.0[self.1..self.1 + 4]).unwrap();
                            let ch = char::from_u32(u32::from_str_radix(h, 16).unwrap()).unwrap();
                            let mut buf = [0; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                            self.1 += 4;
                        }
                        _ => panic!("escape {e} after {start}"),
                    }
                }
                _ => out.push(c),
            }
        }
        String::from_utf8(out).unwrap()
    }
    fn value(&mut self) -> Jv {
        self.ws();
        match self.0[self.1] {
            b'{' => {
                self.1 += 1;
                let mut v = Vec::new();
                self.ws();
                if self.0[self.1] == b'}' {
                    self.1 += 1;
                    return Jv::Obj(v);
                }
                loop {
                    let k = self.string();
                    self.eat(b':');
                    v.push((k, self.value()));
                    self.ws();
                    let c = self.0[self.1];
                    self.1 += 1;
                    if c == b'}' {
                        return Jv::Obj(v);
                    }
                    assert_eq!(c, b',');
                }
            }
            b'[' => {
                self.1 += 1;
                let mut v = Vec::new();
                self.ws();
                if self.0[self.1] == b']' {
                    self.1 += 1;
                    return Jv::Arr(v);
                }
                loop {
                    v.push(self.value());
                    self.ws();
                    let c = self.0[self.1];
                    self.1 += 1;
                    if c == b']' {
                        return Jv::Arr(v);
                    }
                    assert_eq!(c, b',');
                }
            }
            b'"' => Jv::Str(self.string()),
            b't' => {
                assert_eq!(&self.0[self.1..self.1 + 4], b"true");
                self.1 += 4;
                Jv::Bool(true)
            }
            b'f' => {
                assert_eq!(&self.0[self.1..self.1 + 5], b"false");
                self.1 += 5;
                Jv::Bool(false)
            }
            _ => {
                let start = self.1;
                while matches!(self.0.get(self.1), Some(b'-' | b'0'..=b'9')) {
                    self.1 += 1;
                }
                Jv::Int(
                    std::str::from_utf8(&self.0[start..self.1])
                        .unwrap()
                        .parse()
                        .unwrap(),
                )
            }
        }
    }
}

pub fn parse(text: &str) -> Jv {
    let mut p = P(text.as_bytes(), 0);
    let v = p.value();
    p.ws();
    assert_eq!(p.1, text.len(), "trailing bytes");
    v
}

pub fn read(path: &str) -> String {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../");
    std::fs::read_to_string(format!("{root}{path}")).unwrap_or_else(|e| panic!("{path}: {e}"))
}
