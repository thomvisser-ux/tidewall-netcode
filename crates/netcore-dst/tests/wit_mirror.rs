//! The WIT mirror against the Rust traits' shape (docs/m2/CONTRACTS.md C14 › The kit; M2-WP17 Done
//! (4)). It compares:
//! - every method of `Simulation`, `StateCodec` and `Authoritative` with its WIT function: the same
//!   arguments in the same order, each argument and result of the type [`TYPES`] or [`OVERRIDES`]
//!   maps it to, and no WIT function the traits lack. A Rust type neither table names fails;
//! - every named WIT type with what it stands for, through `type` aliases, record fields and enum
//!   cases, against the Rust newtype, struct or enum it mirrors ([`check_named`]), so changing what
//!   `tick` means is seen though every signature still says `tick`.
//!
//! The WIT side is read by `wit-parser`, as C14 names, so the file is real WIT and its `use`s
//! resolve. The Rust side is read from its source text, the only form of a trait's shape a test can
//! see, anchored on `fn` at the trait's own indent so a comment cannot satisfy it.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test code: a panic is a test failure"
)]

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use wit_parser::{Resolve, Type, TypeDefKind};

/// `(arguments as (name, type), the result's type)`: WIT's rendered types, or Rust's text.
type Func = (Vec<(String, String)>, String);

/// How a Rust type reads in WIT. Inputs and states cross as their canonical encodings, which the
/// file names `input` and `state`; a reference crosses as its value.
const TYPES: &[(&str, &str)] = &[
    ("Self::Input", "input"),
    ("&Self::Input", "input"),
    ("&[Self::Input]", "list<input>"),
    ("&Self::State", "state"),
    ("&mut Self::State", "state"),
    ("Tick", "tick"),
    ("PlayerCount", "player-count"),
    ("PlayerHandle", "player-handle"),
    ("EntityId", "entity-id"),
    ("EntityRef<'_>", "entity"),
    ("u32", "u32"),
    ("u64", "u64"),
    ("bool", "bool"),
    ("usize", "u64"),
    ("NonZeroU32", "u32"),
    ("SimId", "sim-digest"),
    ("&'static str", "string"),
    ("&Schema", "list<schema-entry>"),
    ("Option<FuelBand>", "option<fuel-band>"),
    ("Option<GameFuelBand>", "option<game-fuel-band>"),
    ("Option<NonZeroU32>", "option<u32>"),
    (
        "impl Iterator<Item = (EntityId, EntityRef<'_>)>",
        "list<entity>",
    ),
    ("Result<(), SimError>", "result<_, sim-error>"),
    ("Result<u32, SimError>", "result<u32, sim-error>"),
    ("Result<Self::State, SimError>", "result<state, sim-error>"),
    (
        "Result<Self::State, WireError>",
        "result<state, wire-error>",
    ),
    ("&mut Reader<'_>", "list<u8>"),
    ("&mut SliceCursor<Self::Cursor>", "u64"),
];

/// A result that differs by method, per the file's header: state crosses by value, so a step returns
/// it, and the meter's charge returns as a value.
const OVERRIDES: [(&str, &str, &str, &str); 4] = [
    (
        "simulation",
        "step",
        "Result<(), SimError>",
        "result<tuple<state, u64>, sim-error>",
    ),
    (
        "authoritative",
        "step",
        "Result<(), SimError>",
        "result<u64, sim-error>",
    ),
    (
        "authoritative",
        "apply-input",
        "Result<(), SimError>",
        "result<u64, sim-error>",
    ),
    (
        "simulation",
        "encode-from",
        "Result<Progress, SliceError>",
        "result<tuple<list<u8>, progress>, slice-error>",
    ),
];

fn sim_crate(rel: &str) -> String {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../netcore-sim")
        .join(rel);
    fs::read_to_string(&p)
        .unwrap_or_else(|e| panic!("{}: {e}", p.display()))
        .replace("\r\n", "\n")
}

/// The file, resolved by `wit-parser`; a syntax or name error in it fails here.
fn resolve(wit: &str) -> (Resolve, wit_parser::PackageId) {
    let mut r = Resolve::default();
    let pkg = r
        .push_str("simulation.wit", wit)
        .unwrap_or_else(|e| panic!("the WIT does not parse: {e:#}"));
    (r, pkg)
}

/// A type as the file spells it: a named type by its name, an anonymous one by its shape.
fn render(r: &Resolve, t: Type) -> String {
    let id = match t {
        Type::Bool => return "bool".into(),
        Type::U8 => return "u8".into(),
        Type::U32 => return "u32".into(),
        Type::U64 => return "u64".into(),
        Type::S32 => return "s32".into(),
        Type::String => return "string".into(),
        Type::Id(id) => id,
        other => panic!("the mirror does not use {other:?}"),
    };
    let def = &r.types[id];
    if let Some(name) = &def.name {
        return name.clone();
    }
    let opt = |t: Option<Type>| t.map_or_else(|| "_".to_string(), |t| render(r, t));
    match &def.kind {
        TypeDefKind::Result(x) => format!("result<{}, {}>", opt(x.ok), opt(x.err)),
        TypeDefKind::Option(t) => format!("option<{}>", render(r, *t)),
        TypeDefKind::List(t) => format!("list<{}>", render(r, *t)),
        TypeDefKind::Tuple(x) => format!(
            "tuple<{}>",
            x.types
                .iter()
                .map(|t| render(r, *t))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        other => panic!("the mirror does not use an anonymous {other:?}"),
    }
}

/// The functions of one WIT interface, as `wit-parser` resolved them.
fn wit_interface(wit: &str, name: &str) -> BTreeMap<String, Func> {
    let (r, pkg) = resolve(wit);
    let id = *r.packages[pkg]
        .interfaces
        .get(name)
        .unwrap_or_else(|| panic!("no interface {name}"));
    r.interfaces[id]
        .functions
        .iter()
        .map(|(fname, f)| {
            let args = f
                .params
                .iter()
                .map(|p| (p.name.clone(), render(&r, p.ty)))
                .collect();
            let result = f.result.map_or_else(String::new, |t| render(&r, t));
            (fname.clone(), (args, result))
        })
        .collect()
}

fn matching_paren(s: &str) -> usize {
    let mut depth = 0;
    for (i, c) in s.char_indices() {
        match c {
            '(' | '<' => depth += 1,
            '>' if depth > 0 => depth -= 1,
            ')' if depth == 0 => return i,
            ')' => depth -= 1,
            _ => {}
        }
    }
    panic!("unbalanced: {s}");
}

fn split_top(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0;
    let mut cur = String::new();
    for c in s.chars() {
        match c {
            '<' | '(' => depth += 1,
            '>' | ')' => depth -= 1,
            ',' if depth == 0 => {
                out.push(cur.trim().to_string());
                cur.clear();
                continue;
            }
            _ => {}
        }
        cur.push(c);
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

/// The methods of `pub trait {name}` in `src`, as kebab-case name to (arguments without `self`, the
/// `->` text), in Rust's types. Only `    fn ` at the trait's own indent counts.
fn rust_trait(src: &str, name: &str) -> BTreeMap<String, Func> {
    let open = format!("pub trait {name} {{\n");
    let start = src.find(&open).unwrap_or_else(|| panic!("no trait {name}")) + open.len();
    let body = &src[start..];
    let body = &body[..body.find("\n}\n").expect("the trait closes")];
    let mut out = BTreeMap::new();
    let mut rest = body;
    while let Some(i) = rest
        .find("\n    fn ")
        .map(|i| i + 1)
        .or_else(|| rest.starts_with("    fn ").then_some(0))
    {
        let sig = &rest[i + "    fn ".len()..];
        let open = sig.find('(').expect("a method has arguments");
        let fname = sig[..open].split('<').next().unwrap().to_string();
        let args_and_more = &sig[open + 1..];
        let close = matching_paren(args_and_more);
        let args: Vec<(String, String)> = split_top(&args_and_more[..close])
            .iter()
            .filter(|a| !a.contains("self"))
            .map(|a| {
                let (n, t) = a.split_once(':').expect("name: type");
                (n.trim().to_string(), t.trim().to_string())
            })
            .collect();
        let tail = &args_and_more[close + 1..];
        let end = tail.find([';', '{']).expect("a signature ends");
        let result = tail[..end]
            .trim_start_matches(|c: char| c.is_whitespace() || c == '-' || c == '>')
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        out.insert(fname.replace('_', "-"), (args, result));
        rest = &sig[open..];
    }
    out
}

/// A Rust type's WIT type, from [`TYPES`]. An unmapped type fails: the check does not skip it.
fn mapped(method: &str, rust: &str) -> String {
    TYPES
        .iter()
        .find(|(r, _)| *r == rust)
        .map(|(_, w)| (*w).to_string())
        .unwrap_or_else(|| panic!("{method}: no WIT mapping for the Rust type `{rust}`"))
}

fn mapped_result(iface: &str, method: &str, rust: &str) -> String {
    OVERRIDES
        .iter()
        .find(|(i, m, r, _)| *i == iface && *m == method && *r == rust)
        .map_or_else(|| mapped(method, rust), |(_, _, _, w)| (*w).to_string())
}

/// `InputContext`'s fields as they cross, from the struct in `src`, with the one named divergence.
fn input_context_args(src: &str) -> Vec<(String, String)> {
    let start = src.find("pub struct InputContext {\n").expect("the struct");
    let body = &src[start..];
    let body = &body[..body.find("\n}\n").expect("the struct closes")];
    let mut out = Vec::new();
    for line in body.lines().skip(1).map(str::trim) {
        if line.starts_with("//") || line.is_empty() {
            continue;
        }
        let field = line.strip_prefix("pub ").expect("a public field");
        let (name, ty) = field.split_once(':').expect("name: type");
        let (name, ty) = (name.trim(), ty.trim().trim_end_matches(','));
        out.push((name.replace('_', "-"), mapped("InputContext", ty)));
    }
    out
}

/// How a Rust argument list reads in WIT: the meter crosses as its `limit`, the input context as
/// its fields, a codec's reader as its bytes, its cursor as `written`, and its writer as a returned
/// list.
fn expected_args(
    method: &str,
    rust: &[(String, String)],
    context: &[(String, String)],
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (name, ty) in rust {
        let wit_name = name.replace('_', "-");
        match (method, wit_name.as_str(), ty.as_str()) {
            (_, "meter", "&mut Meter") => out.push(("limit".to_string(), "u64".to_string())),
            ("apply-input", "ctx", "InputContext") => out.extend(context.iter().cloned()),
            ("encode-from", "cursor", _) => out.push(("written".to_string(), mapped(method, ty))),
            ("encode-from", "out", "&mut Writer<'_>") => {}
            ("decode", "r", _) => out.push(("bytes".to_string(), mapped(method, ty))),
            _ => out.push((wit_name, mapped(method, ty))),
        }
    }
    out
}

/// Rust methods with no WIT function of their own: the codec accessors become functions over
/// bytes, and a type's associated codec has no object to name.
const NOT_MIRRORED: [&str; 3] = ["input-codec", "state-codec", "encode"];

fn check_with(
    iface: &str,
    wit: &BTreeMap<String, Func>,
    rust: &BTreeMap<String, Func>,
    context: &[(String, String)],
) -> usize {
    let mut compared = 0;
    for (method, (args, result)) in rust {
        if NOT_MIRRORED.contains(&method.as_str()) {
            continue;
        }
        let (wit_args, wit_result) = wit
            .get(method)
            .unwrap_or_else(|| panic!("the WIT mirror has no {method}"));
        assert_eq!(
            *wit_args,
            expected_args(method, args, context),
            "{method}: its arguments"
        );
        assert_eq!(
            *wit_result,
            mapped_result(iface, method, result),
            "{method}: its result, Rust `{result}`"
        );
        compared += 1;
    }
    for name in wit.keys() {
        assert!(
            rust.contains_key(name),
            "the WIT mirror has {name}, which the trait does not"
        );
    }
    compared
}

fn check_iface(iface: &str, wit: &BTreeMap<String, Func>, rust: &BTreeMap<String, Func>) -> usize {
    let context = input_context_args(&sim_crate("src/authoritative.rs"));
    check_with(iface, wit, rust, &context)
}

fn wit() -> String {
    sim_crate("wit/simulation.wit")
}

#[test]
fn the_simulation_interface_mirrors_the_trait_and_its_codec() {
    let mut rust = rust_trait(&sim_crate("src/simulation.rs"), "Simulation");
    rust.extend(rust_trait(&sim_crate("src/wire/mod.rs"), "StateCodec"));
    assert!(rust.len() >= 14, "read {} methods", rust.len());
    let n = check_iface("simulation", &wit_interface(&wit(), "simulation"), &rust);
    assert!(n >= 12, "compared {n}");
}

#[test]
fn the_authoritative_interface_mirrors_the_trait() {
    let rust = rust_trait(&sim_crate("src/authoritative.rs"), "Authoritative");
    assert!(rust.len() >= 13, "read {} methods", rust.len());
    let n = check_iface(
        "authoritative",
        &wit_interface(&wit(), "authoritative"),
        &rust,
    );
    assert!(n >= 12, "compared {n}");
}

/// `SimError`'s variants in WIT are the Rust enum's, in code order.
#[test]
fn the_error_enum_mirrors_sim_error_in_code_order() {
    let src = sim_crate("src/simulation.rs");
    let start = src.find("pub enum SimError {\n").unwrap();
    let body = &src[start..];
    let body = &body[..body.find("\n}\n").unwrap()];
    let mut rust: Vec<String> = Vec::new();
    for line in body.lines().skip(1).map(str::trim) {
        if line.starts_with("///") || line.is_empty() {
            continue;
        }
        let name = line.split(['(', ',']).next().unwrap();
        let mut k = String::new();
        for (i, c) in name.chars().enumerate() {
            if c.is_uppercase() && i > 0 {
                k.push('-');
            }
            k.extend(c.to_lowercase());
        }
        rust.push(k);
    }
    // Rust declares by concern and numbers by code; the code order is what WIT carries.
    let code_order = [
        "fault",
        "input-count",
        "player-count",
        "slot",
        "tick-out-of-range",
        "param",
        "unknown-player",
        "field-count",
        "duplicate-entity-type",
        "overflow",
        "duplicate-player",
        "handle-out-of-range",
        "malformed-entity",
        "over-ceiling",
    ];
    assert_eq!(rust, code_order, "the Rust enum");
    let (r, pkg) = resolve(&wit());
    let types = r.packages[pkg].interfaces["types"];
    let id = r.interfaces[types].types["sim-error"];
    let TypeDefKind::Enum(e) = &r.types[id].kind else {
        panic!("sim-error is not an enum");
    };
    let wit_order: Vec<&str> = e.cases.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(wit_order, code_order, "the WIT enum");
}

/// The controls: the reader must see each way the mirror can drift.
#[test]
fn the_check_sees_a_missing_extra_or_changed_function() {
    let wit_text = wit();
    let good = rust_trait(&sim_crate("src/authoritative.rs"), "Authoritative");
    let iface = wit_interface(&wit_text, "authoritative");
    let panics = |rust: BTreeMap<String, Func>, wit: BTreeMap<String, Func>| {
        std::panic::catch_unwind(|| check_iface("authoritative", &wit, &rust)).is_err()
    };
    let mut missing = iface.clone();
    missing.remove("step");
    assert!(panics(good.clone(), missing), "a function removed");
    let mut extra = iface.clone();
    extra.insert("stray".to_string(), (Vec::new(), String::new()));
    assert!(panics(good.clone(), extra), "a function added");
    let mut args = iface.clone();
    args.get_mut("on-join")
        .unwrap()
        .0
        .push(("more".to_string(), "u32".to_string()));
    assert!(panics(good.clone(), args), "an argument added");
    let mut result = iface.clone();
    result.get_mut("on-join").unwrap().1 = "u32".to_string();
    assert!(
        panics(good.clone(), result),
        "a fallible call made infallible"
    );
    let mut scalar = iface.clone();
    scalar.get_mut("max-step-wu").unwrap().1 = "u32".to_string();
    assert!(panics(good.clone(), scalar), "a scalar changed");
    let mut renamed = good;
    let v = renamed.remove("on-join").unwrap();
    renamed.insert("on-enter".to_string(), v);
    assert!(panics(renamed, iface), "a trait method renamed");
    // A prose mention of a method is not a method: only `    fn ` at the indent reads.
    let prose = "pub trait T {\n    /// fn nope(&self);\n    // fn nor_this(&self);\n    fn yes(&self) -> u8;\n}\n";
    let only = rust_trait(prose, "T");
    assert_eq!(only.keys().collect::<Vec<_>>(), ["yes"]);
    // A file that is not WIT is refused rather than read as having no functions.
    let broken = wit_text.replace("on-join: func(", "on-join func(");
    assert!(std::panic::catch_unwind(|| wit_interface(&broken, "authoritative")).is_err());
    // A name its interface does not `use` is refused too: a parser, not a line reader.
    let unresolved = wit_text.replace("-> result<_, sim-error>;", "-> result<_, not-a-type>;");
    assert!(std::panic::catch_unwind(|| wit_interface(&unresolved, "authoritative")).is_err());
}

/// The verifier's probes, at the level of the file: each edit keeps valid WIT and breaks only a type.
/// A check that compares names alone passes all of them.
#[test]
fn a_changed_type_in_the_wit_fails_for_every_kind() {
    let wit_text = wit();
    let edits: [(&str, &str, &str, &str); 12] = [
        (
            "authoritative",
            "scalar argument",
            "max-state-mem-bytes: func(slots: u32)",
            "max-state-mem-bytes: func(slots: string)",
        ),
        (
            "authoritative",
            "named argument",
            "on-join: func(player: player-handle)",
            "on-join: func(player: string)",
        ),
        (
            "simulation",
            "two arguments",
            "create: func(seed: u32, players: player-count)",
            "create: func(seed: string, players: string)",
        ),
        (
            "simulation",
            "list argument",
            "inputs: list<input>, tick: tick, limit: u64",
            "inputs: input, tick: tick, limit: u64",
        ),
        (
            "simulation",
            "the meter's limit",
            "tick: tick, limit: u64) -> result<tuple<state, u64>",
            "tick: tick, limit: u32) -> result<tuple<state, u64>",
        ),
        (
            "authoritative",
            "named result",
            "neutral-input: func() -> input;\n    schema",
            "neutral-input: func() -> u32;\n    schema",
        ),
        (
            "authoritative",
            "list result",
            "entities: func() -> list<entity>",
            "entities: func() -> string",
        ),
        (
            "simulation",
            "scalar result",
            "max-len: func() -> u64",
            "max-len: func() -> string",
        ),
        (
            "simulation",
            "option result",
            "min-slice-bytes: func() -> option<u32>",
            "min-slice-bytes: func() -> option<u64>",
        ),
        (
            "simulation",
            "result's ok",
            "create: func(seed: u32, players: player-count) -> result<state, sim-error>",
            "create: func(seed: u32, players: player-count) -> result<input, sim-error>",
        ),
        (
            "simulation",
            "result's error",
            "decode: func(bytes: list<u8>) -> result<state, wire-error>",
            "decode: func(bytes: list<u8>) -> result<state, sim-error>",
        ),
        (
            "authoritative",
            "a tuple-less charge",
            "step: func(tick: tick, limit: u64) -> result<u64, sim-error>",
            "step: func(tick: tick, limit: u64) -> result<_, sim-error>",
        ),
    ];
    for (iface, kind, from, to) in edits {
        assert!(wit_text.contains(from), "{kind}: the edit reads nothing");
        let edited = wit_text.replace(from, to);
        let rust = if iface == "simulation" {
            let mut r = rust_trait(&sim_crate("src/simulation.rs"), "Simulation");
            r.extend(rust_trait(&sim_crate("src/wire/mod.rs"), "StateCodec"));
            r
        } else {
            rust_trait(&sim_crate("src/authoritative.rs"), "Authoritative")
        };
        let parsed = wit_interface(&edited, iface);
        assert!(
            std::panic::catch_unwind(|| check_iface(iface, &parsed, &rust)).is_err(),
            "{kind}: the mirror did not see it"
        );
    }
}

/// And from the Rust side: a changed type in a trait fails, and a type the table has not been told
/// about fails rather than being skipped.
#[test]
fn a_changed_type_in_the_trait_fails() {
    let wit_text = wit();
    let iface = wit_interface(&wit_text, "authoritative");
    let src = sim_crate("src/authoritative.rs");
    let edits = [
        (
            "fn max_step_wu(&self) -> u64;",
            "fn max_step_wu(&self) -> u32;",
        ),
        (
            "fn on_join(&mut self, player: PlayerHandle)",
            "fn on_join(&mut self, player: u32)",
        ),
        (
            "fn max_handle(&self) -> u32 {",
            "fn max_handle(&self) -> Unmapped {",
        ),
        (
            "fn input_codec_id(&self) -> &'static str;",
            "fn input_codec_id(&self) -> String;",
        ),
    ];
    for (from, to) in edits {
        assert!(src.contains(from), "{from}: the edit reads nothing");
        let rust = rust_trait(&src.replace(from, to), "Authoritative");
        assert!(
            std::panic::catch_unwind(|| check_iface("authoritative", &iface, &rust)).is_err(),
            "{to}"
        );
    }
}

/// `view-tick-256` mirrors with no exception since M2-WP16 widened it to `u64` (C14): narrowing either
/// side fails the interface.
#[test]
fn the_view_tick_mirrors_as_u64_on_both_sides() {
    let src = sim_crate("src/authoritative.rs");
    let here = input_context_args(&src);
    assert_eq!(here[1], ("view-tick-256".to_string(), "u64".to_string()));
    let rust = rust_trait(&src, "Authoritative");
    let narrowed = wit().replace("view-tick-256: u64", "view-tick-256: u32");
    assert_ne!(narrowed, wit(), "the edit reads nothing");
    let iface = wit_interface(&narrowed, "authoritative");
    assert!(std::panic::catch_unwind(|| check_iface("authoritative", &iface, &rust)).is_err());
    let narrowed = src.replace("pub view_tick_256: u64,", "pub view_tick_256: u32,");
    assert_ne!(narrowed, src, "the edit reads nothing");
    let iface = wit_interface(&wit(), "authoritative");
    let context = input_context_args(&narrowed);
    assert!(
        std::panic::catch_unwind(|| check_with("authoritative", &iface, &rust, &context)).is_err()
    );
}

/// Every table row is used, so the table cannot keep a mapping no signature reads.
#[test]
fn every_mapping_row_is_read() {
    let mut rust = rust_trait(&sim_crate("src/simulation.rs"), "Simulation");
    rust.extend(rust_trait(&sim_crate("src/wire/mod.rs"), "StateCodec"));
    let game = rust_trait(&sim_crate("src/authoritative.rs"), "Authoritative");
    let mut seen: Vec<String> = Vec::new();
    for (_, (args, result)) in rust.iter().chain(game.iter()) {
        seen.extend(args.iter().map(|(_, t)| t.clone()));
        seen.push(result.clone());
    }
    let ctx = sim_crate("src/authoritative.rs");
    let start = ctx.find("pub struct InputContext {\n").unwrap();
    let body = &ctx[start..];
    let body = &body[..body.find("\n}\n").unwrap()];
    for (rust_ty, _) in TYPES.iter().copied() {
        assert!(
            seen.iter().any(|t| t == rust_ty) || body.contains(&format!(": {rust_ty},")),
            "the row for `{rust_ty}` is read by no signature"
        );
    }
}

/// A type with every name resolved: aliases followed, records and enums spelled out.
fn expanded(r: &Resolve, t: Type) -> String {
    let id = match t {
        Type::Id(id) => id,
        other => return render(r, other),
    };
    let def = &r.types[id];
    let opt = |t: Option<Type>| t.map_or_else(|| "_".to_string(), |t| expanded(r, t));
    match &def.kind {
        TypeDefKind::Type(inner) => expanded(r, *inner),
        TypeDefKind::Record(x) => {
            let fields: Vec<String> = x
                .fields
                .iter()
                .map(|f| format!("{}: {}", f.name, expanded(r, f.ty)))
                .collect();
            format!("record{{{}}}", fields.join(", "))
        }
        TypeDefKind::Enum(x) => {
            let cases: Vec<&str> = x.cases.iter().map(|c| c.name.as_str()).collect();
            format!("enum{{{}}}", cases.join(", "))
        }
        TypeDefKind::Result(x) => format!("result<{}, {}>", opt(x.ok), opt(x.err)),
        TypeDefKind::Option(t) => format!("option<{}>", expanded(r, *t)),
        TypeDefKind::List(t) => format!("list<{}>", expanded(r, *t)),
        other => panic!("the mirror does not use {other:?}"),
    }
}

/// A named type of an interface, expanded.
fn named(r: &Resolve, pkg: wit_parser::PackageId, iface: &str, name: &str) -> String {
    let i = r.packages[pkg].interfaces[iface];
    let id = *r.interfaces[i]
        .types
        .get(name)
        .unwrap_or_else(|| panic!("{iface} has no type {name}"));
    expanded(r, Type::Id(id))
}

/// A Rust struct's fields as `kebab-name: mapped type`, by `map`.
fn rust_record(src: &str, name: &str, map: &[(&str, &str)]) -> String {
    let open = format!("pub struct {name}");
    let start = src
        .find(&open)
        .unwrap_or_else(|| panic!("no struct {name}"));
    let body = &src[start..];
    let body = &body[..body
        .find("\n}\n")
        .unwrap_or_else(|| panic!("{name} closes"))];
    let mut fields = Vec::new();
    for line in body.lines().skip(1).map(str::trim) {
        if line.starts_with("//") || line.is_empty() {
            continue;
        }
        let (field, ty) = line
            .strip_prefix("pub ")
            .and_then(|f| f.split_once(':'))
            .unwrap_or_else(|| panic!("{name}: {line}"));
        let ty = ty.trim().trim_end_matches(',');
        let (_, wit) = map
            .iter()
            .find(|(r, _)| *r == ty)
            .unwrap_or_else(|| panic!("{name}: no mapping for `{ty}`"));
        fields.push(format!("{}: {wit}", field.trim().replace('_', "-")));
    }
    format!("record{{{}}}", fields.join(", "))
}

/// A Rust enum's variants, kebab-cased, as an expanded WIT enum.
fn rust_enum(src: &str, name: &str) -> String {
    let start = src
        .find(&format!("pub enum {name} {{\n"))
        .unwrap_or_else(|| panic!("no enum {name}"));
    let body = &src[start..];
    let body = &body[..body.find("\n}\n").expect("the enum closes")];
    let mut cases = Vec::new();
    for line in body.lines().skip(1).map(str::trim) {
        if line.starts_with("//") || line.is_empty() {
            continue;
        }
        let mut k = String::new();
        for (i, c) in line.split(['(', ',']).next().unwrap().chars().enumerate() {
            if c.is_uppercase() && i > 0 {
                k.push('-');
            }
            k.extend(c.to_lowercase());
        }
        cases.push(k);
    }
    format!("enum{{{}}}", cases.join(", "))
}

/// Which of the sources a control edits.
type Pick = fn(&mut RustSources) -> &mut String;

/// The Rust the named types mirror.
struct RustSources {
    simulation: String,
    authoritative: String,
    wire: String,
}

fn rust_sources() -> RustSources {
    RustSources {
        simulation: sim_crate("src/simulation.rs"),
        authoritative: sim_crate("src/authoritative.rs"),
        wire: sim_crate("src/wire/mod.rs"),
    }
}

/// Every named WIT type against what it stands for: each alias against its Rust newtype's field, each
/// record against its struct, each enum against its Rust enum. An alias's Rust side is the exact
/// declaration, so a change on either side fails.
fn check_named(wit: &str, rust: &RustSources) -> usize {
    let (r, pkg) = resolve(wit);
    let aliases: [(&str, &str, &str, &str); 5] = [
        (
            "tick",
            "u32",
            "pub struct Tick(u32);",
            rust.simulation.as_str(),
        ),
        (
            "player-count",
            "u8",
            "pub struct PlayerCount(NonZeroU8);",
            rust.simulation.as_str(),
        ),
        (
            "sim-digest",
            "list<u8>",
            "pub struct SimId(pub [u8; 32]);",
            rust.simulation.as_str(),
        ),
        (
            "player-handle",
            "u32",
            "pub struct PlayerHandle(u32);",
            rust.authoritative.as_str(),
        ),
        (
            "entity-id",
            "u32",
            "pub struct EntityId(u32);",
            rust.authoritative.as_str(),
        ),
    ];
    let mut compared = 0;
    for (name, wit_ty, decl, src) in aliases {
        assert_eq!(named(&r, pkg, "types", name), wit_ty, "the alias {name}");
        assert!(src.contains(decl), "{name}: Rust no longer says `{decl}`");
        compared += 1;
    }
    // Inputs and states cross as their canonical encodings, in both interfaces that name them.
    for (iface, name) in [
        ("simulation", "input"),
        ("simulation", "state"),
        ("authoritative", "input"),
    ] {
        assert_eq!(named(&r, pkg, iface, name), "list<u8>", "{iface}'s {name}");
        compared += 1;
    }
    let scalars: [(&str, &str); 1] = [("u32", "u32")];
    let band = rust_record(&rust.simulation, "FuelBand", &scalars);
    assert_eq!(named(&r, pkg, "types", "fuel-band"), band, "fuel-band");
    let bands = [("FuelBand", band.as_str())];
    assert_eq!(
        named(&r, pkg, "types", "game-fuel-band"),
        rust_record(&rust.authoritative, "GameFuelBand", &bands),
        "game-fuel-band"
    );
    // `EntityRef` is a kind and fields; the WIT's entity also carries its id, which `entities()`
    // yields beside it.
    let entity = rust_record(
        &rust.authoritative,
        "EntityRef<'a>",
        &[("u32", "u32"), ("&'a [i32]", "list<s32>")],
    );
    assert_eq!(
        named(&r, pkg, "types", "entity"),
        entity.replacen("record{", "record{id: u32, ", 1),
        "entity"
    );
    // A schema's row is a key and a `FieldCount`, whose number is a `u8`.
    assert_eq!(
        named(&r, pkg, "types", "schema-entry"),
        "record{kind: u32, field-count: u8}",
        "schema-entry"
    );
    assert!(
        rust.authoritative
            .contains("pub struct FieldCount(NonZeroU8);")
    );
    assert!(
        rust.authoritative
            .contains("types: BTreeMap<u32, FieldCount>,")
    );
    compared += 4;
    for (name, rust_name, src) in [
        ("wire-error", "WireError", rust.wire.as_str()),
        ("slice-error", "SliceError", rust.wire.as_str()),
        ("progress", "Progress", rust.wire.as_str()),
        ("sim-error", "SimError", rust.simulation.as_str()),
    ] {
        assert_eq!(
            named(&r, pkg, "types", name),
            rust_enum(src, rust_name),
            "{name}"
        );
        compared += 1;
    }
    compared
}

#[test]
fn every_named_wit_type_is_what_its_rust_type_holds() {
    let n = check_named(&wit(), &rust_sources());
    assert_eq!(n, 16, "the named types compared");
}

/// The controls: each edit keeps every signature's spelling and valid WIT, and changes what a name
/// means. A check of names alone passes all of them.
#[test]
fn a_changed_alias_field_or_case_fails() {
    let text = wit();
    let rust = rust_sources();
    let edits = [
        ("type tick = u32;", "type tick = u64;"),
        ("type player-count = u8;", "type player-count = u32;"),
        ("type player-handle = u32;", "type player-handle = u64;"),
        ("type entity-id = u32;", "type entity-id = u64;"),
        (
            "type sim-digest = list<u8>;",
            "type sim-digest = list<u32>;",
        ),
        ("type state = list<u8>;", "type state = list<s32>;"),
        ("min-fuel-per-wu: u32,", "min-fuel-per-wu: u64,"),
        ("max-fuel-per-wu: u32,", "ceiling: u32,"),
        ("apply-input: fuel-band,", "apply-input: u32,"),
        ("fields: list<s32>,", "fields: list<u32>,"),
        ("field-count: u8,", "field-count: u32,"),
        ("kind: u32,\n        fields", "kind: u64,\n        fields"),
        ("        more,\n", ""),
        ("        inconsistent,\n", ""),
        ("        finished,\n", "        finished,\n        extra,\n"),
        ("        over-ceiling,\n", ""),
    ];
    for (from, to) in edits {
        assert!(text.contains(from), "{from}: the edit reads nothing");
        let edited = text.replace(from, to);
        assert!(
            std::panic::catch_unwind(|| check_named(&edited, &rust)).is_err(),
            "{from} to {to}: the mirror did not see it"
        );
    }
    // Each interface's input alias on its own.
    let first = text.replacen("type input = list<u8>;", "type input = list<u32>;", 1);
    assert!(std::panic::catch_unwind(|| check_named(&first, &rust)).is_err());
    let i = text.rfind("type input = list<u8>;").unwrap();
    let second = format!("{}type input = list<u32>;{}", &text[..i], &text[i + 22..]);
    assert!(std::panic::catch_unwind(|| check_named(&second, &rust)).is_err());
    // And from the Rust side.
    let rust_edits: [(Pick, &str, &str); 5] = [
        (
            |r| &mut r.simulation,
            "pub struct Tick(u32);",
            "pub struct Tick(u64);",
        ),
        (
            |r| &mut r.authoritative,
            "pub struct EntityId(u32);",
            "pub struct EntityId(u64);",
        ),
        (
            |r| &mut r.simulation,
            "pub max_fuel_per_wu: u32,",
            "pub max_fuel_per_wu: u64,",
        ),
        (
            |r| &mut r.authoritative,
            "pub fields: &'a [i32],",
            "pub fields: &'a [u32],",
        ),
        (|r| &mut r.wire, "    Inconsistent,\n", ""),
    ];
    for (field, from, to) in rust_edits {
        let mut edited = rust_sources();
        let target = field(&mut edited);
        assert!(target.contains(from), "{from}: the edit reads nothing");
        *target = target.replace(from, to);
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| check_named(&text, &edited)))
                .is_err(),
            "{from}: the mirror did not see it"
        );
    }
}
