//! The lockstep `simId` manifest (SPEC §4.12; docs/m2/CONTRACTS.md C14 › The kit): a canonical text
//! of the sim crate's packaged files and its resolved dependency tree, and the SHA-256 of it.
//!
//! It runs outside the sim crate's digested tree, so the value never feeds back into its own
//! input: `examples/simid.rs` prints it for a build to hand to `Arena::with_sim_id`, and
//! `tests/simid.rs` holds it equal on Linux and on Windows. Shared by both through `#[path]`.
//!
//! - A file enters only if `cargo package --list` lists it, so a stray does not move the id: each
//!   digested crate's `include` says what it packages, which also makes the list the same with
//!   `.git` and without. It enters as its `/`-separated path from the crate root and the digest of
//!   its bytes, with CRLF normalised to LF unless `.gitattributes` marks it `-text` or `binary`.
//!
//! What the digest is for: it guards against accidental drift between builds of one source tree. It
//! is not a defence against a hostile sim author, who ships their own build anyway.
//!
//! Some compile inputs a package list cannot hold. These are refused, typed: a build script or
//! build-dependency anywhere in the digested tree; a digested path package with no `include`, or
//! an empty one; a target whose own file is not in the list; a tracked crate file left out of the
//! list; and, in a digested `.rs` source, by a lexical scan for accidental reach-outs, a `#[path]`, an
//! `env!` or `option_env!`, and an `include*!` of anything but a literal naming a listed file.
//!
//! The rest are its limits, so the id does not move for them. The scan reads tokens, not expansions:
//! - an alias: `use core::env as e`, `use core::include_bytes as i`;
//! - an `env`, `include_bytes` or `path` identifier passed through a macro, and an attribute a macro
//!   builds;
//! - a listed file that is not `.rs`, which `include!` can compile and which is not scanned;
//! - a plain `mod stray;` whose file the crate's `include` leaves out and git does not track, because
//!   finding that file needs the module tree. Under `/src/**` that file is listed, so this needs a
//!   narrower `include`;
//! - what a proc-macro dependency reads at build time;
//! - compiler flags and `--cfg` from the build (`RUSTFLAGS`, `.cargo/config.toml`), and the toolchain.
//!
//! - A registry dependency enters as (name, version, source, checksum, enabled features); a path
//!   dependency as (name, version, edition, enabled features) and the digest of its own files, in
//!   place of a checksum. The edition is cargo's resolved one, because a workspace-inherited edition
//!   is not in the crate's own manifest text. Absolute paths never enter.
//! - It is never a digest of a binary or of a version-control revision, and debug and release
//!   share it.

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest, Sha256};

/// The tool's refusals, typed. It writes no digest on any of them.
#[derive(Debug, PartialEq, Eq)]
pub enum SimIdError {
    /// A file or directory could not be read.
    Io(String),
    /// `cargo tree` failed or printed a line this tool does not read.
    Tree(String),
    /// A registry dependency has no checksum in `Cargo.lock`, so its bytes are unpinned.
    NoChecksum(String),
    /// A digested path is not valid UTF-8.
    NonUtf8Path(String),
    /// A `.gitattributes` line, or file, this tool does not read. It never guesses, because the
    /// wrong guess is two contents with one id.
    Attributes(String),
    /// `cargo metadata` failed, or does not name a package the tree does.
    Metadata(String),
    /// A digested package has a build script or a build-dependency: a compile input no package
    /// list holds, so two behaviours could share one id.
    CompileInput(String),
    /// A digested path package declares no `include`, so its package list depends on `.git`.
    NoInclude(String),
    /// A tracked file of a digested crate is not in its package list, so a compile input could
    /// sit outside the digest.
    Unpackaged(String),
    /// The crate is in a repository, and no git could be run to read it, so whether a compile input
    /// sits outside the digest is unknown.
    GitMissing(String),
    /// The crate is in a repository, and git failed to read it.
    Git(String),
}

impl fmt::Display for SimIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(s) => write!(f, "simid: read: {s}"),
            Self::Tree(s) => write!(f, "simid: cargo tree: {s}"),
            Self::NoChecksum(s) => write!(f, "simid: no checksum for {s}"),
            Self::NonUtf8Path(s) => write!(f, "simid: a path is not UTF-8: {s}"),
            Self::Attributes(s) => write!(f, "simid: .gitattributes: {s}"),
            Self::Metadata(s) => write!(f, "simid: cargo metadata: {s}"),
            Self::CompileInput(s) => write!(f, "simid: a compile input outside the digest: {s}"),
            Self::NoInclude(s) => write!(f, "simid: a digested package with no include: {s}"),
            Self::GitMissing(s) => write!(f, "simid: in a repository, with no git to read it: {s}"),
            Self::Git(s) => write!(f, "simid: git ls-files: {s}"),
            Self::Unpackaged(s) => write!(f, "simid: a tracked file not in its package list: {s}"),
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// CRLF to LF. A lone CR or LF is left as it is.
pub fn normalise_crlf(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut it = bytes.iter().copied().peekable();
    while let Some(b) = it.next() {
        if b == b'\r' && it.peek() == Some(&b'\n') {
            continue;
        }
        out.push(b);
    }
    out
}

/// One byte-exact mark: a suffix `*.ext` of any path, or one root-relative path.
#[derive(Debug, PartialEq, Eq)]
pub enum NoText {
    /// `*.ext`: the suffix, dot included.
    Suffix(String),
    /// `crates/x/data/map.bin`, from the repository root.
    Exact(String),
}

/// The marks a root `.gitattributes` makes, from a closed set of shapes: `* text=auto eol=lf`, the
/// default, before any mark; lines that do not touch line endings; and `-text` or `binary` on `*.ext`
/// or on an exact path with a `/`. Anything else is refused, not approximated: `crlf` is git's alias
/// for `text`, `eol` implies it, a quoted pattern or a macro needs git's parser, a bare basename
/// matches at any depth, a leading `/` or a glob needs git's matcher, and a later line overrides.
///
/// # Errors
/// [`SimIdError::Attributes`] naming the line.
pub fn parse_attributes(gitattributes: &str) -> Result<Vec<NoText>, SimIdError> {
    let mut marks = Vec::new();
    for line in gitattributes.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let refused = || SimIdError::Attributes(format!("unread line: {line}"));
        if line == "* text=auto eol=lf" {
            // It overrides every mark before it, as git reads the file top down.
            if !marks.is_empty() {
                return Err(refused());
            }
            continue;
        }
        if line.starts_with('"') || line.starts_with("[attr]") {
            return Err(refused());
        }
        let mut parts = line.split_whitespace();
        let pattern = parts.next().ok_or_else(refused)?;
        let mut byte_exact = false;
        let mut touches_text = false;
        for a in parts {
            if a == "-text" || a == "binary" {
                byte_exact = true;
            } else if matches!(a, "text" | "!text" | "crlf" | "-crlf" | "!crlf")
                || a.starts_with("text=")
                || a.starts_with("crlf=")
                || a.starts_with("eol=")
            {
                touches_text = true;
            }
        }
        if touches_text {
            return Err(refused());
        }
        if !byte_exact {
            continue;
        }
        let glob = |s: &str| s.contains(['*', '?', '[', '!', '\\']);
        let mark = match pattern.strip_prefix('*') {
            Some(suffix) if suffix.starts_with('.') && !suffix.contains('/') && !glob(suffix) => {
                NoText::Suffix(suffix.to_string())
            }
            Some(_) => return Err(refused()),
            None if pattern.contains('/') && !pattern.starts_with('/') && !glob(pattern) => {
                NoText::Exact(pattern.to_string())
            }
            None => return Err(refused()),
        };
        marks.push(mark);
    }
    Ok(marks)
}

fn is_no_text(root_rel: &str, marks: &[NoText]) -> bool {
    marks.iter().any(|m| match m {
        NoText::Suffix(suffix) => root_rel.ends_with(suffix.as_str()),
        NoText::Exact(path) => root_rel == path,
    })
}

/// Refuses a `.gitattributes` inside a digested crate, which would override the root's, unread.
fn refuse_nested_attributes(dir: &Path) -> Result<(), SimIdError> {
    let io = |e: std::io::Error| SimIdError::Io(format!("{}: {e}", dir.display()));
    for entry in fs::read_dir(dir).map_err(io)? {
        let entry = entry.map_err(io)?;
        if entry.file_type().map_err(io)?.is_dir() {
            refuse_nested_attributes(&entry.path())?;
        } else if entry.file_name() == ".gitattributes" {
            return Err(SimIdError::Attributes(format!(
                "one inside a digested crate: {}",
                entry.path().display()
            )));
        }
    }
    Ok(())
}

/// Refuses a `.gitattributes` in any directory from the root, exclusive, down to a crate: git reads
/// it for the crate's files, and only the root's is read here.
fn refuse_attributes_above(root: &Path, root_rel: &str) -> Result<(), SimIdError> {
    let mut dir = root.to_path_buf();
    let mut parts = root_rel.split('/').peekable();
    while let Some(part) = parts.next() {
        dir.push(part);
        // The crate's own directory is the nested sweep's.
        if parts.peek().is_some() && dir.join(".gitattributes").exists() {
            return Err(SimIdError::Attributes(format!(
                "one above a digested crate: {}",
                dir.display()
            )));
        }
    }
    Ok(())
}

/// Whether a package from `cargo metadata` has a compile input no package list holds: a
/// `custom-build` target or a build-dependency. `None` when it has neither.
pub fn compile_input(package: &serde_json::Value) -> Option<String> {
    let name = package["name"].as_str().unwrap_or("?");
    let script = package["targets"].as_array().is_some_and(|ts| {
        ts.iter().any(|t| {
            t["kind"]
                .as_array()
                .is_some_and(|k| k.iter().any(|x| x == "custom-build"))
        })
    });
    if script {
        return Some(format!("{name}: a build script"));
    }
    package["dependencies"]
        .as_array()?
        .iter()
        .find(|d| d["kind"] == "build")
        .map(|d| format!("{name}: the build-dependency {}", d["name"]))
}

/// A manifest's statements as (table, key, value): tables and keys with quotes and spaces removed,
/// values with their comments removed. It reads TOML's statement structure, so a line inside a
/// multi-line string or an array is not a statement. Cargo has parsed the file by now, so it is valid
/// TOML.
fn toml_statements(text: &str) -> Vec<(String, String, String)> {
    let norm = |s: &[u8]| -> String {
        s.iter()
            .filter(|c| !matches!(**c, b' ' | b'\t' | b'"' | b'\''))
            .map(|c| char::from(*c))
            .collect()
    };
    let b = text.as_bytes();
    // Where the string opening at `i` ends, past its closing quotes.
    let past_string = |i: usize| -> usize {
        let q = b[i];
        let triple = [q, q, q];
        let (close, start): (&[u8], usize) = if b[i..].starts_with(&triple) {
            (&triple, i + 3)
        } else {
            (&triple[..1], i + 1)
        };
        let mut j = start;
        while j < b.len() {
            if q == b'"' && b[j] == b'\\' {
                j += 2;
            } else if b[j..].starts_with(close) {
                return j + close.len();
            } else {
                j += 1;
            }
        }
        b.len()
    };
    let to_eol = |i: usize| {
        b[i..]
            .iter()
            .position(|c| *c == b'\n')
            .map_or(b.len(), |n| i + n)
    };
    let (mut out, mut table, mut i) = (Vec::new(), String::new(), 0);
    while i < b.len() {
        if b[i].is_ascii_whitespace() {
            i += 1;
        } else if b[i] == b'#' {
            i = to_eol(i);
        } else if b[i] == b'[' {
            let open = if b.get(i + 1) == Some(&b'[') {
                i + 2
            } else {
                i + 1
            };
            let mut j = open;
            while j < b.len() && b[j] != b']' {
                j = if matches!(b[j], b'"' | b'\'') {
                    past_string(j)
                } else {
                    j + 1
                };
            }
            table = norm(&b[open..j.min(b.len())]);
            i = to_eol(j.min(b.len()));
        } else {
            let mut j = i;
            while j < b.len() && b[j] != b'=' {
                j = if matches!(b[j], b'"' | b'\'') {
                    past_string(j)
                } else {
                    j + 1
                };
            }
            let key = norm(&b[i..j.min(b.len())]);
            let (mut k, mut depth, mut value) = (j + 1, 0_u32, Vec::new());
            while k < b.len() {
                match b[k] {
                    b'\n' if depth == 0 => break,
                    b'#' => k = to_eol(k),
                    b'"' | b'\'' => {
                        let end = past_string(k);
                        value.extend_from_slice(&b[k..end]);
                        k = end;
                    }
                    c => {
                        match c {
                            b'[' | b'{' => depth += 1,
                            b']' | b'}' => depth = depth.saturating_sub(1),
                            _ => {}
                        }
                        value.push(c);
                        k += 1;
                    }
                }
            }
            out.push((
                table.clone(),
                key,
                String::from_utf8_lossy(&value).trim().to_string(),
            ));
            i = k;
        }
    }
    out
}

/// Whether the manifest's `[package]` table has an `include` key listing something, as cargo reads
/// it. Any other shape is a refusal, loudly, as [`SimIdError::NoInclude`]: an inline `package = {..}`,
/// an inherited `include.workspace`, a key behind an escape.
fn package_declares_include(manifest: &str) -> bool {
    toml_statements(manifest).iter().any(|(table, key, value)| {
        let named = (table == "package" && key == "include")
            || (table.is_empty() && key == "package.include");
        named && value.starts_with('[') && value.contains(['"', '\''])
    })
}

/// Refuses a package whose manifest declares no `include`.
fn require_include(name: &str, dir: &Path) -> Result<(), SimIdError> {
    let path = dir.join("Cargo.toml");
    let text = fs::read_to_string(&path)
        .map_err(|e| SimIdError::Io(format!("{}: {e}", path.display())))?;
    if package_declares_include(&text) {
        Ok(())
    } else {
        Err(SimIdError::NoInclude(name.to_string()))
    }
}

/// Rust source with comments and string contents blanked, byte for byte, so an offset here is an
/// offset in the original, and only code is read. Quote characters stay.
fn code_only(src: &str) -> Vec<u8> {
    let b = src.as_bytes();
    let mut out = b.to_vec();
    let mut i = 0;
    let blank = |out: &mut Vec<u8>, from: usize, to: usize| {
        for x in out.iter_mut().take(to).skip(from) {
            if *x != b'\n' {
                *x = b' ';
            }
        }
    };
    while i < b.len() {
        let rest = &b[i..];
        if rest.starts_with(b"//") {
            let end = rest
                .iter()
                .position(|c| *c == b'\n')
                .map_or(b.len(), |n| i + n);
            blank(&mut out, i, end);
            i = end;
        } else if rest.starts_with(b"/*") {
            let (mut depth, mut j) = (0_u32, i);
            while j < b.len() {
                if b[j..].starts_with(b"/*") {
                    depth += 1;
                    j += 2;
                } else if b[j..].starts_with(b"*/") {
                    depth -= 1;
                    j += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    j += 1;
                }
            }
            blank(&mut out, i, j);
            i = j;
        } else if matches!(b[i], b'r' | b'b' | b'c')
            && !(i > 0 && (b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_'))
        {
            // A raw string: r"..", r#".."#, br"..", cr#".."#, or just an identifier starting so.
            let after_prefix = if b[i] == b'r' {
                1
            } else if rest.get(1) == Some(&b'r') {
                2
            } else {
                i += 1;
                continue;
            };
            let hashes = rest[after_prefix..]
                .iter()
                .take_while(|c| **c == b'#')
                .count();
            if rest.get(after_prefix + hashes) == Some(&b'"') {
                let mut close = vec![b'"'];
                close.extend(std::iter::repeat_n(b'#', hashes));
                let start = i + after_prefix + hashes + 1;
                let end = b[start..]
                    .windows(close.len())
                    .position(|w| w == close.as_slice())
                    .map_or(b.len(), |n| start + n);
                // Marked as a non-literal for the include reader, by keeping no quote.
                blank(&mut out, i, (end + close.len()).min(b.len()));
                i = (end + close.len()).min(b.len());
            } else {
                i += 1;
            }
        } else if b[i] == b'"' {
            let mut j = i + 1;
            while j < b.len() && b[j] != b'"' {
                j += if b[j] == b'\\' { 2 } else { 1 };
            }
            blank(&mut out, i + 1, j.min(b.len()));
            i = j + 1;
        } else if b[i] == b'\'' {
            // A char literal, not a lifetime: '"', '\'', '\x22', 'a', and one of several bytes.
            let width = src[i + 1..].chars().next().map_or(1, char::len_utf8);
            let end = if rest.get(1) == Some(&b'\\') {
                rest.iter()
                    .skip(3)
                    .position(|c| *c == b'\'')
                    .map(|n| i + 3 + n)
            } else if rest.get(1 + width) == Some(&b'\'') {
                Some(i + 1 + width)
            } else {
                None
            };
            if let Some(end) = end {
                blank(&mut out, i, end + 1);
                i = end + 1;
            } else {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    out
}

/// `path` normalised against its `/`-separated directory, or `None` above the crate's root.
fn resolve_relative(from_file: &str, path: &str) -> Option<String> {
    let mut parts: Vec<&str> = from_file.split('/').collect();
    parts.pop();
    for p in path.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    Some(parts.join("/"))
}

/// The refusal for one digested source, if it has one, reading identifiers from code alone.
fn source_escape(rel: &str, src: &str, rels: &[String]) -> Option<String> {
    let code = code_only(src);
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let next_past_space = |mut k: usize| {
        while code.get(k).is_some_and(u8::is_ascii_whitespace) {
            k += 1;
        }
        k
    };
    let mut i = 0;
    while i < code.len() {
        if !word(code[i]) {
            // An attribute: `#[..]` or `#![..]`, naming `path =` anywhere in it, `cfg_attr` too.
            if code[i] == b'#' {
                let open = next_past_space(i + 1);
                let open = if code.get(open) == Some(&b'!') {
                    next_past_space(open + 1)
                } else {
                    open
                };
                if code.get(open) == Some(&b'[') {
                    // Its closing bracket, past any nested in it. Strings are blanked already.
                    let (mut end, mut depth) = (open, 0_u32);
                    while end < code.len() {
                        match code[end] {
                            b'[' => depth += 1,
                            b']' => {
                                depth -= 1;
                                if depth == 0 {
                                    break;
                                }
                            }
                            _ => {}
                        }
                        end += 1;
                    }
                    let attr = String::from_utf8_lossy(&code[open..end]).into_owned();
                    let names_path = attr.match_indices("path").any(|(at, _)| {
                        let before = attr
                            .as_bytes()
                            .get(at.wrapping_sub(1))
                            .copied()
                            .unwrap_or(b' ');
                        !word(before) && attr[at + 4..].trim_start().starts_with('=')
                    });
                    if names_path {
                        return Some(format!("{rel}: a #[path]"));
                    }
                }
            }
            i += 1;
            continue;
        }
        let end = code[i..]
            .iter()
            .position(|c| !word(*c))
            .map_or(code.len(), |n| i + n);
        let ident = &code[i..end];
        let bang = next_past_space(end);
        let is_macro = code.get(bang) == Some(&b'!');
        match ident {
            b"env" | b"option_env" if is_macro => {
                return Some(format!("{rel}: {}!", String::from_utf8_lossy(ident)));
            }
            b"include" | b"include_str" | b"include_bytes" if is_macro => {
                // Whatever this reads between the next two quotes names a listed file only when it
                // is the macro's literal: a `concat!` or an escape names none.
                let open = next_past_space(bang + 1);
                let lit = next_past_space(open + 1);
                let close = code
                    .get(lit + 1..)
                    .and_then(|c| c.iter().position(|c| *c == b'"'))
                    .map_or(code.len(), |n| lit + 1 + n);
                let literal = src.get(lit + 1..close).unwrap_or("");
                if !resolve_relative(rel, literal).is_some_and(|t| rels.contains(&t)) {
                    let name = String::from_utf8_lossy(ident);
                    return Some(format!("{rel}: {name} does not name a packaged file"));
                }
            }
            _ => {}
        }
        i = end;
    }
    None
}

/// Refuses a digested source that reaches past the package list.
fn refuse_source_escapes(dir: &Path, rels: &[String]) -> Result<(), SimIdError> {
    for rel in rels.iter().filter(|r| r.ends_with(".rs")) {
        let p = dir.join(rel);
        let bytes = fs::read(&p).map_err(|e| SimIdError::Io(format!("{}: {e}", p.display())))?;
        let src = String::from_utf8(bytes)
            .map_err(|e| SimIdError::Io(format!("{}: {e}", p.display())))?;
        if let Some(why) = source_escape(rel, &src, rels) {
            return Err(SimIdError::CompileInput(why));
        }
    }
    Ok(())
}

/// `git`, with every `GIT_*` of this process's environment removed. Under a pre-push hook those name
/// the repository being pushed, absolutely from a linked worktree, so a command run for another tree
/// would read or write that one. Every git this tool or its tests run comes from here.
#[allow(dead_code, reason = "the tests' git; the tool names its program")]
pub fn git_command() -> Command {
    git_command_at("git")
}

/// [`git_command`], with the program named.
pub fn git_command_at(program: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut c = Command::new(program);
    for (key, _) in std::env::vars_os() {
        if key
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with("GIT_")
        {
            c.env_remove(key);
        }
    }
    c
}

/// What lets `ls-files` read a repository another user owns: git refuses that because a repository's
/// config can name commands, and `ls-files` runs only `core.fsmonitor`, which this turns off. A
/// clean checkout that a build user did not create is then checked, not refused.
pub const GIT_READ_ANY_OWNER: [&str; 4] = ["-c", "safe.directory=*", "-c", "core.fsmonitor=false"];

/// Refuses a file of the crate at `dir` that git tracks, that exists, and that `rels` leaves out.
pub fn refuse_tracked_outside(dir: &Path, rels: &[String]) -> Result<(), SimIdError> {
    refuse_tracked_outside_with("git", dir, rels)
}

/// The command that lists a crate's tracked files.
pub fn tracking_command(program: &str, dir: &Path) -> Command {
    let mut c = git_command_at(program);
    c.current_dir(dir)
        .args(GIT_READ_ANY_OWNER)
        .args(["ls-files", "-z", "--", "."]);
    c
}

/// [`refuse_tracked_outside`], with the program named. Whether a tree has a repository is read from
/// the tree, not from git's message, which is localised: with no `.git` at or above it, nothing is
/// tracked and git is not run. With one, git has to answer:
/// [`SimIdError::GitMissing`] when it cannot be run, [`SimIdError::Git`] on any failure, never `Ok`.
/// A file deleted on disk and not staged is listed by git and compiles nothing, so it is skipped.
pub fn refuse_tracked_outside_with(
    program: &str,
    dir: &Path,
    rels: &[String],
) -> Result<(), SimIdError> {
    if !dir.ancestors().any(|d| d.join(".git").exists()) {
        return Ok(());
    }
    let out = tracking_command(program, dir)
        .output()
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => {
                SimIdError::GitMissing(format!("{}: {e}", dir.display()))
            }
            _ => SimIdError::Git(e.to_string()),
        })?;
    if !out.status.success() {
        return Err(SimIdError::Git(
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ));
    }
    let tracked =
        String::from_utf8(out.stdout).map_err(|e| SimIdError::NonUtf8Path(e.to_string()))?;
    for file in tracked.split('\0').filter(|f| !f.is_empty()) {
        if !rels.iter().any(|r| r == file) && dir.join(file).exists() {
            return Err(SimIdError::Unpackaged(format!("{}: {file}", dir.display())));
        }
    }
    Ok(())
}

/// A package as `cargo metadata` resolves it.
struct Package {
    version: String,
    edition: String,
    /// The crate's directory.
    dir: PathBuf,
    /// The same, from the workspace root, `/`-separated.
    root_rel: String,
    /// Each target's own file, as cargo will compile it.
    target_files: Vec<PathBuf>,
}

/// `cargo metadata`'s arguments. The workspace's own packages need no download. A registry package
/// in the digested tree needs the whole graph, which a fresh `CARGO_HOME` may not hold yet (a build
/// fetches only this platform's crates, and the gates build before `cargo deny`), so that one call
/// may reach the network, as every gate's first build does.
pub fn metadata_args(whole_graph: bool) -> Vec<&'static str> {
    if whole_graph {
        vec!["metadata", "--locked", "--format-version", "1"]
    } else {
        vec![
            "metadata",
            "--no-deps",
            "--locked",
            "--offline",
            "--format-version",
            "1",
        ]
    }
}

fn run_metadata(
    root: &Path,
    cargo: &str,
    whole_graph: bool,
) -> Result<serde_json::Value, SimIdError> {
    let out = Command::new(cargo)
        .current_dir(root)
        .args(metadata_args(whole_graph))
        .output()
        .map_err(|e| SimIdError::Metadata(e.to_string()))?;
    if !out.status.success() {
        return Err(SimIdError::Metadata(
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ));
    }
    serde_json::from_slice(&out.stdout).map_err(|e| SimIdError::Metadata(e.to_string()))
}

/// The refusals of every package in a `cargo metadata`, by (name, version).
fn compile_input_refusals(
    v: &serde_json::Value,
) -> Result<BTreeMap<(String, String), String>, SimIdError> {
    let bad = |what: &str| SimIdError::Metadata(format!("no {what}"));
    let mut refusals = BTreeMap::new();
    for p in v["packages"].as_array().ok_or_else(|| bad("packages"))? {
        let field = |k: &str| p[k].as_str().map(str::to_string).ok_or_else(|| bad(k));
        if let Some(why) = compile_input(p) {
            refusals.insert((field("name")?, field("version")?), why);
        }
    }
    Ok(refusals)
}

/// The workspace's packages, by name. A path package outside the workspace has no root-relative
/// path, and is refused when the tree reaches it.
fn workspace_packages(v: &serde_json::Value) -> Result<BTreeMap<String, Package>, SimIdError> {
    let bad = |what: &str| SimIdError::Metadata(format!("no {what}"));
    let workspace = PathBuf::from(
        v["workspace_root"]
            .as_str()
            .ok_or_else(|| bad("workspace_root"))?,
    );
    let mut map = BTreeMap::new();
    for p in v["packages"].as_array().ok_or_else(|| bad("packages"))? {
        let field = |k: &str| p[k].as_str().map(str::to_string).ok_or_else(|| bad(k));
        let manifest = PathBuf::from(field("manifest_path")?);
        let dir = manifest
            .parent()
            .ok_or_else(|| bad("manifest directory"))?
            .to_path_buf();
        let Ok(rel) = dir.strip_prefix(&workspace) else {
            continue;
        };
        map.insert(
            field("name")?,
            Package {
                version: field("version")?,
                edition: field("edition")?,
                root_rel: slash_path(rel)?,
                target_files: p["targets"]
                    .as_array()
                    .ok_or_else(|| bad("targets"))?
                    .iter()
                    .filter_map(|t| t["src_path"].as_str().map(PathBuf::from))
                    .collect(),
                dir,
            },
        );
    }
    Ok(map)
}

fn slash_path(rel: &Path) -> Result<String, SimIdError> {
    let mut parts = Vec::new();
    for c in rel.components() {
        parts.push(
            c.as_os_str()
                .to_str()
                .ok_or_else(|| SimIdError::NonUtf8Path(format!("{}", rel.display())))?,
        );
    }
    Ok(parts.join("/"))
}

/// The files of `package` that cargo would package, `/`-separated from the crate root, without the
/// three entries cargo generates: they are not on disk, or (`Cargo.lock`) are the workspace's.
pub fn packaged_files(root: &Path, package: &str, cargo: &str) -> Result<Vec<String>, SimIdError> {
    let out = Command::new(cargo)
        .current_dir(root)
        .args([
            "package",
            "--list",
            "--allow-dirty",
            "--locked",
            "--offline",
        ])
        .args(["-p", package])
        .output()
        .map_err(|e| SimIdError::Io(e.to_string()))?;
    if !out.status.success() {
        return Err(SimIdError::Io(
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ));
    }
    let list = String::from_utf8(out.stdout).map_err(|e| SimIdError::NonUtf8Path(e.to_string()))?;
    let mut files: Vec<String> = list
        .lines()
        .map(|l| l.trim().replace('\\', "/"))
        .filter(|l| !l.is_empty())
        .filter(|l| {
            !matches!(
                l.as_str(),
                "Cargo.lock" | "Cargo.toml.orig" | ".cargo_vcs_info.json"
            )
        })
        .collect();
    files.sort_unstable();
    Ok(files)
}

/// `rels`, files of the crate at `dir`, as sorted (relative path, digest) lines, and the digest of
/// those lines. `root_rel` is the crate's directory from the repository root, which a mark reads.
pub fn files_digest(
    dir: &Path,
    root_rel: &str,
    rels: &[String],
    marks: &[NoText],
) -> Result<(String, String), SimIdError> {
    let mut lines = BTreeMap::new();
    for rel in rels {
        let p = dir.join(rel);
        let raw = fs::read(&p).map_err(|e| SimIdError::Io(format!("{}: {e}", p.display())))?;
        let bytes = if is_no_text(&format!("{root_rel}/{rel}"), marks) {
            raw
        } else {
            normalise_crlf(&raw)
        };
        lines.insert(rel.as_str(), hex(&Sha256::digest(&bytes)));
    }
    let mut text = String::new();
    for (rel, digest) in &lines {
        let _ = writeln!(text, "file {rel} {digest}");
    }
    let digest = hex(&Sha256::digest(text.as_bytes()));
    Ok((text, digest))
}

/// `Cargo.lock`'s (source, checksum) per (name, version).
pub fn lock_entries(lock: &str) -> BTreeMap<(String, String), (String, String)> {
    let mut out = BTreeMap::new();
    for block in lock.split("[[package]]") {
        let field = |key: &str| {
            block.lines().find_map(|l| {
                let rest = l.strip_prefix(key)?.strip_prefix(" = \"")?;
                rest.strip_suffix('"').map(str::to_string)
            })
        };
        if let (Some(name), Some(version)) = (field("name"), field("version")) {
            let source = field("source").unwrap_or_default();
            let checksum = field("checksum").unwrap_or_default();
            out.insert((name, version), (source, checksum));
        }
    }
    out
}

/// A registry dependency's row. One with no checksum in `Cargo.lock` is unpinned.
///
/// # Errors
/// [`SimIdError::NoChecksum`].
pub fn registry_row(
    dep: &str,
    version: &str,
    features: &str,
    lock: &BTreeMap<(String, String), (String, String)>,
) -> Result<String, SimIdError> {
    let key = (dep.to_string(), version.to_string());
    let (source, checksum) = lock
        .get(&key)
        .filter(|(_, c)| !c.is_empty())
        .ok_or_else(|| SimIdError::NoChecksum(format!("{dep} {version}")))?;
    Ok(format!(
        "dep {dep} {version} {source} {checksum} [{features}]"
    ))
}

/// A `cargo tree --format "{p}|{f}"` line: name, version, whether it is a path dependency, and its
/// sorted features. The head is `name vX`, then `(proc-macro)` if it is one, then its source if it is
/// not from the default registry. `(*)` should not appear under `--no-dedupe`, and is refused if it
/// does; so is any source but a local path, which has no digest here.
pub fn parse_tree_line(line: &str) -> Result<(String, String, bool, String), SimIdError> {
    let bad = || SimIdError::Tree(format!("unread line: {line}"));
    let (head, features) = line.rsplit_once('|').ok_or_else(bad)?;
    if features.trim_end().ends_with("(*)") || head.trim_end().ends_with("(*)") {
        return Err(bad());
    }
    let mut parts = head.splitn(3, ' ');
    let name = parts.next().ok_or_else(bad)?.to_string();
    let version = parts
        .next()
        .and_then(|v| v.strip_prefix('v'))
        .ok_or_else(bad)?
        .to_string();
    let rest = parts.next().unwrap_or("");
    let source = rest.strip_prefix("(proc-macro)").unwrap_or(rest).trim();
    let is_path = if source.is_empty() {
        false
    } else {
        let inner = source
            .strip_prefix('(')
            .and_then(|p| p.strip_suffix(')'))
            .ok_or_else(bad)?;
        if !Path::new(inner).is_absolute() {
            return Err(bad());
        }
        true
    };
    let mut f: Vec<&str> = features.split(',').filter(|s| !s.is_empty()).collect();
    f.sort_unstable();
    Ok((name, version, is_path, f.join(",")))
}

/// Refuses a target whose own file is not in the list, which `include` alone cannot see: cargo
/// compiles it wherever the manifest says.
fn refuse_targets_outside(name: &str, p: &Package, rels: &[String]) -> Result<(), SimIdError> {
    for file in &p.target_files {
        let listed = file
            .strip_prefix(&p.dir)
            .ok()
            .and_then(|rel| slash_path(rel).ok())
            .is_some_and(|rel| rels.contains(&rel));
        if !listed {
            return Err(SimIdError::CompileInput(format!(
                "{name}: the target {} is not a packaged file",
                file.display()
            )));
        }
    }
    Ok(())
}

/// A digested path package's files, after what the tool demands of it.
fn checked_files(
    root: &Path,
    name: &str,
    p: &Package,
    cargo: &str,
) -> Result<Vec<String>, SimIdError> {
    require_include(name, &p.dir)?;
    refuse_attributes_above(root, &p.root_rel)?;
    refuse_nested_attributes(&p.dir)?;
    let rels = packaged_files(root, name, cargo)?;
    refuse_targets_outside(name, p, &rels)?;
    refuse_tracked_outside(&p.dir, &rels)?;
    refuse_source_escapes(&p.dir, &rels)?;
    Ok(rels)
}

/// The canonical manifest of sim `name` in crate `package` of the workspace at `root`.
pub fn manifest(root: &Path, package: &str, name: &str, cargo: &str) -> Result<String, SimIdError> {
    let attrs = fs::read_to_string(root.join(".gitattributes"))
        .map_err(|e| SimIdError::Io(format!(".gitattributes: {e}")))?;
    let marks = parse_attributes(&attrs)?;
    let lock = fs::read_to_string(root.join("Cargo.lock"))
        .map_err(|e| SimIdError::Io(format!("Cargo.lock: {e}")))?;
    let lock = normalise_crlf(lock.as_bytes());
    let lock = lock_entries(&String::from_utf8_lossy(&lock));
    let local = run_metadata(root, cargo, false)?;
    let packages = workspace_packages(&local)?;
    let member = |dep: &str| {
        packages
            .get(dep)
            .ok_or_else(|| SimIdError::Metadata(format!("{dep} is not a workspace member")))
    };
    // --target all: a target-specific dependency enters on every OS, or the id would differ by OS.
    // --no-dedupe: every node prints the same way, with no marker.
    let out = Command::new(cargo)
        .current_dir(root)
        .args(["tree", "--locked", "--offline", "--no-dedupe"])
        .args(["--target", "all", "-e", "normal", "--prefix", "none"])
        .args(["-p", package, "--format", "{p}|{f}"])
        .output()
        .map_err(|e| SimIdError::Tree(e.to_string()))?;
    if !out.status.success() {
        return Err(SimIdError::Tree(
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let lines = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(parse_tree_line)
        .collect::<Result<Vec<_>, _>>()?;
    // The sweep covers the whole digested tree: its path packages from the workspace's metadata, and
    // the whole graph only if it holds a registry package, which only that call can describe.
    let refusals = if lines.iter().any(|(_, _, is_path, _)| !is_path) {
        compile_input_refusals(&run_metadata(root, cargo, true)?)?
    } else {
        compile_input_refusals(&local)?
    };
    let mut deps = BTreeMap::new();
    let mut own = None;
    for (dep, version, is_path, features) in lines {
        if let Some(why) = refusals.get(&(dep.clone(), version.clone())) {
            return Err(SimIdError::CompileInput(why.clone()));
        }
        let row = if is_path {
            if dep == package {
                own = Some(features);
                continue;
            }
            let p = member(&dep)?;
            let rels = checked_files(root, &dep, p, cargo)?;
            let (_, digest) = files_digest(&p.dir, &p.root_rel, &rels, &marks)?;
            let edition = &p.edition;
            format!("dep {dep} {version} path edition={edition} [{features}] {digest}")
        } else {
            registry_row(&dep, &version, &features, &lock)?
        };
        deps.insert(row, ());
    }
    let features =
        own.ok_or_else(|| SimIdError::Tree(format!("{package} is not in its own tree")))?;
    let this = member(package)?;
    let rels = checked_files(root, package, this, cargo)?;
    let (files, _) = files_digest(&this.dir, &this.root_rel, &rels, &marks)?;
    let (version, edition) = (&this.version, &this.edition);
    let mut m = String::new();
    let _ = writeln!(m, "netcore-simid-manifest-v2");
    let _ = writeln!(m, "sim {name}");
    let _ = writeln!(
        m,
        "crate {package} {version} edition={edition} [{features}]"
    );
    // The determinism-relevant configuration: every sim's parameters are constructor arguments
    // bound with the session (SPEC §4.12), and its arithmetic is explicit, so a build setting does
    // not change a state. It has nothing to add; the line says so, so that one can be added.
    let _ = writeln!(m, "config -");
    m.push_str(&files);
    for row in deps.keys() {
        let _ = writeln!(m, "{row}");
    }
    Ok(m)
}

/// The `simId` of a manifest.
pub fn digest(manifest: &str) -> [u8; 32] {
    Sha256::digest(manifest.as_bytes()).into()
}

/// A digest as lowercase hex.
pub fn to_hex(id: &[u8; 32]) -> String {
    hex(id)
}
