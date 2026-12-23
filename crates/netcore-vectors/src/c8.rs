//! The C8 table, encoded in code (CONTRACTS.md C8 › Categories, Case names, Kernels,
//! Digests). The grader checks vectors against this, never against the generator's
//! manifest, so a generator that under-produces cannot also lower the bar it is graded
//! against. A change here is a CONTRACTS.md erratum first.

/// The protocolId the vectors and C9 targets fix (`0x4d500001`, C9 `0x0A`, `0x0E`).
pub const PROTOCOL_ID: u32 = 0x4d50_0001;

/// A category's class (C8 manifest): wire, state or behaviour.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// Wire bytes and kernels.
    W,
    /// State traces.
    S,
    /// Behaviour (no M1 category uses it).
    B,
}

impl Class {
    /// The manifest's spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::W => "W",
            Self::S => "S",
            Self::B => "B",
        }
    }

    /// Parses the manifest's spelling.
    #[must_use]
    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "W" => Some(Self::W),
            "S" => Some(Self::S),
            "B" => Some(Self::B),
            _ => None,
        }
    }
}

/// A category's lettered minimum cases: `prefix-a` through `prefix-last`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lettered {
    /// The case-name prefix, without its hyphen (`rx`).
    pub prefix: &'static str,
    /// The last letter; the cases run from `a`.
    pub last: char,
}

impl Lettered {
    /// The case names, `prefix-a` onward.
    #[must_use]
    pub fn names(&self) -> Vec<String> {
        ('a'..=self.last)
            .map(|l| format!("{}-{l}", self.prefix))
            .collect()
    }
}

/// One C8 table row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Category {
    /// The category name; its file is `<name>.jsonl`.
    pub name: &'static str,
    /// Its class.
    pub class: Class,
    /// The fewest records its file may hold.
    pub min_count: u32,
    /// Its lettered minimum cases, if C8 lists any.
    pub lettered: Option<Lettered>,
}

impl Category {
    /// The category's file name under `vectors/v1/`.
    #[must_use]
    pub fn file_name(&self) -> String {
        format!("{}.jsonl", self.name)
    }
}

const fn row(name: &'static str, class: Class, min_count: u32) -> Category {
    Category {
        name,
        class,
        min_count,
        lettered: None,
    }
}

const fn lettered(
    name: &'static str,
    class: Class,
    min_count: u32,
    prefix: &'static str,
    last: char,
) -> Category {
    Category {
        name,
        class,
        min_count,
        lettered: Some(Lettered { prefix, last }),
    }
}

/// Every C8 category, in the table's order.
pub const CATEGORIES: [Category; 31] = [
    row("varint", Class::W, 64),
    row("primitives", Class::W, 64),
    row("aead", Class::W, 8),
    row("seq_diff", Class::W, 32),
    row("sealed_header", Class::W, 24),
    lettered("seal_packet", Class::W, 8, "seal", 'b'),
    row("connect_request", Class::W, 24),
    lettered("token", Class::W, 32, "token", 'b'),
    row("client_token", Class::W, 16),
    row("reliable_packet", Class::W, 32),
    lettered("runs", Class::W, 32, "runs", 'e'),
    row("fx", Class::W, 4575),
    row("fx_digest", Class::W, 9),
    lettered("rng", Class::W, 28, "rng", 'd'),
    lettered("fnv", Class::W, 16, "fnv", 'b'),
    lettered("replay", Class::S, 16, "replay", 'c'),
    lettered("receiver_trace", Class::S, 48, "rx", 'p'),
    lettered("handshake_trace", Class::S, 30, "hs", 'o'),
    // M2-WP1, erratum C-E33: the arena reference sims (netcore-sim).
    row("arena_input", Class::W, 257),
    row("arena_state", Class::W, 24),
    lettered("arena_hash", Class::S, 32, "ah", 'd'),
    row("arena_world", Class::S, 8),
    // M2-WP2, erratum C-E34: the lockstep model messages and commit trace (netcore-lockstep).
    row("lockstep_state", Class::W, 32),
    row("lockstep_inputs", Class::W, 32),
    row("lockstep_confirm", Class::W, 32),
    lettered("lockstep_commit", Class::S, 16, "lc", 'g'),
    // M2-WP3, erratum C-E35: the replication messages, decode-and-apply and the server.
    row("replication_welcome", Class::W, 16),
    row("replication_input", Class::W, 32),
    row("replication_snapshot", Class::W, 32),
    row("replication_apply", Class::S, 8),
    row("replication_server", Class::S, 8),
];

/// The C8 row for `name`.
#[must_use]
pub fn category(name: &str) -> Option<&'static Category> {
    CATEGORIES.iter().find(|c| c.name == name)
}

/// Q16.16 one.
pub const FX_ONE: i32 = 1 << 16;

/// The C8 special-value set S, in its listed order.
pub const S: [i32; 15] = [
    i32::MIN,
    i32::MIN + 1,
    -FX_ONE - 1,
    -FX_ONE,
    -FX_ONE + 1,
    -2,
    -1,
    0,
    1,
    2,
    FX_ONE - 1,
    FX_ONE,
    FX_ONE + 1,
    i32::MAX - 1,
    i32::MAX,
];

/// The `fromInt` edge rows (C8 Kernels).
pub const FROM_INT_EDGES: [i32; 4] = [32767, 32768, -32768, -32769];

/// An `fx` op (C8 `fx`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FxOp {
    /// `a + b`, wrapping.
    Add,
    /// `a − b`, wrapping.
    Sub,
    /// `−a`, wrapping.
    Neg,
    /// `fromInt(a)`.
    FromInt,
    /// `toInt(a)`, floor.
    ToInt,
    /// `a × b`.
    Mul,
    /// `a ÷ b`; faults on 0.
    Div,
    /// `ratio(a, b)` of two ints; faults on 0.
    Ratio,
    /// `√a`; faults below 0.
    Sqrt,
    /// `|a|`.
    Abs,
    /// `clamp(a, b, c)`; faults when b > c.
    Clamp,
}

impl FxOp {
    /// Every op, in C8's listed order.
    pub const ALL: [Self; 11] = [
        Self::Add,
        Self::Sub,
        Self::Neg,
        Self::FromInt,
        Self::ToInt,
        Self::Mul,
        Self::Div,
        Self::Ratio,
        Self::Sqrt,
        Self::Abs,
        Self::Clamp,
    ];

    /// The JSON name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Sub => "sub",
            Self::Neg => "neg",
            Self::FromInt => "from_int",
            Self::ToInt => "to_int",
            Self::Mul => "mul",
            Self::Div => "div",
            Self::Ratio => "ratio",
            Self::Sqrt => "sqrt",
            Self::Abs => "abs",
            Self::Clamp => "clamp",
        }
    }

    /// Parses the JSON name.
    #[must_use]
    pub fn from_name(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|op| op.name() == s)
    }

    /// The operand count: `a`; `a`, `b`; or `a`, `b`, `c`.
    #[must_use]
    pub const fn arity(self) -> usize {
        match self {
            Self::Neg | Self::FromInt | Self::ToInt | Self::Sqrt | Self::Abs => 1,
            Self::Add | Self::Sub | Self::Mul | Self::Div | Self::Ratio => 2,
            Self::Clamp => 3,
        }
    }
}

/// The nine `fx_digest` (op, domain) pairs (C8 `fx_digest`, Digests).
pub const DIGESTS: [(&str, &str); 9] = [
    ("neg", "exhaustive"),
    ("abs", "exhaustive"),
    ("from_int", "exhaustive"),
    ("to_int", "exhaustive"),
    ("sqrt", "exhaustive"),
    ("mul", "sampled"),
    ("div", "sampled"),
    ("ratio", "sampled"),
    ("clamp", "sampled"),
];

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    reason = "test code: a panic is a test failure"
)]
mod tests {
    use super::*;

    #[test]
    fn the_kernel_rows_sum_to_fx_min_count() {
        // 75 unary rows, 1,125 for the five binary ops, 3,375 for clamp (C8 Kernels).
        let rows: usize = FxOp::ALL
            .iter()
            .map(|op| match op.arity() {
                1 => S.len(),
                2 => S.len() * S.len(),
                _ => S.len() * S.len() * S.len(),
            })
            .sum();
        assert_eq!(rows, 4575);
        assert_eq!(category("fx").map(|c| c.min_count), Some(4575));
    }

    #[test]
    fn table_names_are_unique() {
        let mut names: Vec<&str> = CATEGORIES.iter().map(|c| c.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), CATEGORIES.len());
    }

    #[test]
    fn lettered_names() {
        let rx = category("receiver_trace").and_then(|c| c.lettered);
        let names = rx.unwrap().names();
        assert_eq!(names.len(), 16);
        assert_eq!(names.first().map(String::as_str), Some("rx-a"));
        assert_eq!(names.last().map(String::as_str), Some("rx-p"));
        let hs = category("handshake_trace").and_then(|c| c.lettered);
        assert_eq!(hs.map(|l| l.names().len()), Some(15));
    }
}
