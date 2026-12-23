// Negative controls for tools/check-settings.ts: an all-good in-memory repo passes every
// item; each control breaks exactly one item, which must FAIL while every other item still
// passes; and a repo with no files fails every item (no sweep passes on nothing).
//
// Run from the repo root: node --test tools/check-settings.test.ts

import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { test } from 'node:test';
import { ITEMS, clippyBans, deniesWarnings, gitEnv, parseToml, runAll, type Repo } from './check-settings.ts';

type Files = Record<string, string>;
type Modes = Record<string, string>;

const member = (name: string): string => `[package]
name = "${name}"
version.workspace = true
edition.workspace = true
publish.workspace = true

[lints]
workspace = true
`;

const LIB = `//! A crate that parses untrusted input.
#![no_std]
// Untrusted input reaches this crate.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

pub mod conn;
`;

/** A model crate's root: LIB plus the float-arithmetic deny (item sim-bans). */
const MODEL_LIB = `${LIB}
// #![allow(clippy::float_arithmetic)] quoted in a comment is prose (item sim-bans).
#![forbid(clippy::disallowed_types, clippy::disallowed_methods, clippy::float_arithmetic)]
`;

/** A model crate's wire module: the one place it may name the bounded reader. */
const MODEL_WIRE = `//! Decoders.
use netcore_base::codec::{CodecError, Reader};
use netcore_base::runs::decode_run;

type Cursor<'a> = Reader<'a>;

pub fn byte(r: &mut Cursor<'_>) -> Result<u8, CodecError> {
    r.read_u8()
}
`;

/**
 * A model-crate file outside wire/ that quotes every banned name only in prose: comments,
 * doc comments, a nested block comment, string, raw-string and char literals, and a longer
 * identifier. wire-only-decoding must pass it, so a detector that reads prose fails here.
 */
const MODEL_PROSE = `//! Decoding (codec::Reader, decode_run) happens in wire/ only.
/// Never a Reader here; see \`codec::*\`.
/* An outer /* nested Reader */ block decode_var_u32 comment. */
pub const NOTE: &str = "a Reader, decode_row and codec as c in a string";
pub const RAW: &str = r#"runs::* and "Reader" in a raw string"#;
pub const CRAW: &core::ffi::CStr = cr#"#[allow(warnings)] and #[$a] in a C raw string\\"#;
pub const QUOTE: char = '"';
pub const TICK: char = '\\'';
/// #[allow(clippy::disallowed_types)] and #![allow(warnings)] in a doc comment.
// #[expect(clippy::float_arithmetic)] in a line comment.
pub const ALLOW: &str = "#[allow(clippy::all, clippy::style, clippy::restriction)]";
#[allow(dead_code)]
const UNUSED_STYLE_OK: u8 = 0;
pub struct ReaderState<'a>(&'a [u8]);
// The product is exact: 255 × 2 < 2^16.
#[allow(clippy::arithmetic_side_effects)]
pub const fn two(x: u8) -> u16 { x as u16 * 2 }
`;

const GUEST_TOML = 'crates/netcore-dst/guest/Cargo.toml';
const GUEST_RS = 'crates/netcore-dst/guest/src/main.rs';
const GUEST_LOCK_PATH = 'crates/netcore-dst/guest/Cargo.lock';
/** The FFI boundary as item unsafe-forbidden accepts it. */
const GUEST_OK = '#![deny(unsafe_code)]\n#[allow(unsafe_code, reason = "x")]\nunsafe extern "C" {\n    safe fn h();\n}\nfn main() {}\n';
const GUEST_MANIFEST = `[package]
name = "netcore-sim-guest"
version = "0.1.0"
edition = "2024"
publish = false

[[bin]]
name = "netcore-sim-guest"
path = "src/main.rs"

[dependencies]
netcore-sim = { path = "../../netcore-sim" }

[lints.rust]
unsafe_code = "deny"

[lints.clippy]
todo = "deny"
unimplemented = "deny"

[workspace]
`;
const GUEST_LOCK = 'version = 4\n\n[[package]]\nname = "netcore-base"\nversion = "0.1.0"\n\n[[package]]\nname = "netcore-sim"\nversion = "0.1.0"\n\n[[package]]\nname = "netcore-sim-guest"\nversion = "0.1.0"\n';

const DENY = `[graph]
all-features = true

[licenses]
allow = ["MIT", "Apache-2.0", "Unicode-3.0"]

[bans]
multiple-versions = "warn"
wildcards = "deny"

[sources]
unknown-registry = "deny"
unknown-git = "deny"
allow-registry = ["https://github.com/rust-lang/crates.io-index"]
allow-git = []
`;

const CHECK_SH = `#!/bin/sh
set -eu
# An unwired clone must not pass silently.
if [ -z "\${CI:-}" ]; then
  if [ "$(git config core.hooksPath || true)" != ".githooks" ]; then
    echo "check: not wired; cargo clippy alone proves nothing" >&2
    exit 1
  fi
fi
step() { echo "check: $*"; }
step "cargo clippy"
cargo clippy --workspace --all-targets --locked -- -D warnings
step "cargo fmt"
cargo fmt --all -- --check
step "cargo deny"
cargo deny --locked check
cargo deny --locked --manifest-path fuzz/Cargo.toml check
cargo deny --locked --manifest-path crates/netcore-dst/guest/Cargo.toml check
cargo clippy --manifest-path fuzz/Cargo.toml --locked -- -D warnings
cargo clippy --manifest-path crates/netcore-dst/guest/Cargo.toml --target wasm32-unknown-unknown --locked -- -D warnings
features=$(cargo tree -p netcore-proto -e features --locked)
step "lint canary"
bash tools/ci/lint-canary.sh --control
bash tools/ci/lint-canary.sh
step "ban canary"
node --test tools/ci/sim-bans-canary.test.ts
bash tools/ci/sim-bans-canary.sh --control
bash tools/ci/sim-bans-canary.sh
step "rows and settings"
node tools/check-dependencies.ts
node --test tools/check-settings.test.ts
node tools/check-settings.ts
`;

const SHA = '3d3c42e5aac5ba805825da76410c181273ba90b1';

/** A model crate's determinism bans (item sim-bans): every required path, plus extras. */
const CLIPPY_TOML = `# The bans; a comment that names disallowed-types = [] is not read.
disallowed-types = [
  { path = "f32", reason = "no floats" },
  { path = "f64", reason = "no floats" },
  { path = "core::time::Duration", reason = "no time types" },
  { path = "std::time::Instant", reason = "no clocks" },
  { path = "std::time::SystemTime", reason = "no clocks" },
  { path = "std::collections::HashMap", reason = "hash-ordered" },
  # { path = "std::collections::HashSet" } in a comment does not count.
  { path = "std::collections::HashSet", reason = "hash-ordered" },
  { path = "hashbrown::HashMap", reason = "hash-ordered", allow-invalid = true },
  { path = "hashbrown::HashSet", reason = "hash-ordered", allow-invalid = true },
  { path = "rustc_hash::FxHashMap", reason = "hash-ordered", allow-invalid = true },
  { path = "rustc_hash::FxHashSet", reason = "hash-ordered", allow-invalid = true },
  { path = "ahash::AHashMap", reason = "hash-ordered", allow-invalid = true },
  { path = "ahash::AHashSet", reason = "hash-ordered", allow-invalid = true },
]

disallowed-methods = [
  { path = "std::time::Instant::now", reason = "no clocks" },
  { path = "std::time::SystemTime::now", reason = "no clocks" },
  { path = "std::env::var", reason = "the host" },
]
`;

const CI_YML = `name: ci
on:
  push:
    branches: [main]

permissions: {}

concurrency:
  group: \${{ github.workflow }}-\${{ github.ref == 'refs/heads/main' && github.sha || github.ref }}
  cancel-in-progress: \${{ github.ref != 'refs/heads/main' }}

jobs:
  all:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
    steps:
      # uses: some/action@v1 is a comment and is never read as a step.
      - uses: actions/checkout@${SHA} # v7.0.1
        with:
          persist-credentials: false
      - name: cargo clippy without flags, as a step name only
        run: cargo clippy --workspace --locked -- -D warnings
      - run: corepack pnpm install --frozen-lockfile
        working-directory: ts
      - run: |
          cargo nextest run --workspace --locked
          cargo deny --locked check
      - run: cargo deny --locked --manifest-path fuzz/Cargo.toml check
      - run: cargo deny --locked --manifest-path crates/netcore-dst/guest/Cargo.toml check
      - run: cargo clippy --manifest-path fuzz/Cargo.toml --locked -- -D warnings
      - run: cargo clippy --manifest-path crates/netcore-dst/guest/Cargo.toml --target wasm32-unknown-unknown --locked -- -D warnings
      - run: cargo install --locked kani-verifier && cargo kani setup
      - run: bash tools/ci/lint-canary.sh --control
      - run: bash tools/ci/lint-canary.sh
      - run: node --test tools/ci/sim-bans-canary.test.ts
      - run: bash tools/ci/sim-bans-canary.sh --control
      - run: bash tools/ci/sim-bans-canary.sh
      - run: node tools/check-dependencies.ts
      - run: node --test tools/check-settings.test.ts
      - run: node tools/check-settings.ts
      - run: osv-scanner scan source -L Cargo.lock -L fuzz/Cargo.lock -L crates/netcore-dst/guest/Cargo.lock -L ts/pnpm-lock.yaml
`;

const KANI_SH = `#!/usr/bin/env bash
# cargo kani takes no --locked (Kani rejects it).
cargo kani -p "$crate" 2>&1 | tee "$log"
`;

// The continuation lines join the RUSTFLAGS prefix to its cargo call, as in the real script.
const FUZZ_SMOKE_SH = `#!/usr/bin/env bash
# cargo-fuzz takes no --locked: refuse a stale lockfile first.
cargo +"$toolchain" metadata --locked --manifest-path fuzz/Cargo.toml \\
  >/dev/null
RUSTFLAGS="x" \\
  cargo +"$toolchain" fuzz build --target-dir "$t" >"$w/build.log" 2>&1
`;

const README = `# x

## Setup

1. Wire the pre-push hook, once per clone:

   \`\`\`bash
   git config core.hooksPath .githooks
   \`\`\`

2. Install the TS tools:

   \`\`\`bash
   cd ts && corepack pnpm install --frozen-lockfile
   \`\`\`
`;

const PNPM_HASH = 'b7f98934c0b1f29a65f5da52f2d7f994e7faad573ffdddea1497fb4dcb5aec051590ee7c7d95a38172b4bfae103a5b83edf2ee866e11731c2cafa96063610ac5';

const PNPM_WORKSPACE = `# pnpm settings.
minimumReleaseAge: 10080
strictDepBuilds: true
allowBuilds: {}
trustPolicy: no-downgrade
blockExoticSubdeps: true
`;

const DEPENDABOT = `version: 2
updates:
  - package-ecosystem: cargo
    directories: ["/", "/fuzz"]
    cooldown:
      default-days: 7
  - package-ecosystem: npm
    directory: /ts
    cooldown:
      default-days: 7
    ignore:
      - dependency-name: "@types/node"
        update-types: ["version-update:semver-major"]
  - package-ecosystem: github-actions
    directory: /
    cooldown:
      default-days: 7
`;

function good(): { files: Files; modes: Modes } {
  return {
    files: {
      'Cargo.toml': `[workspace]
resolver = "3"
members = [
    "crates/netcore-base",
    "crates/netcore-proto",
    "crates/netcore-sim",
    "crates/netcore-lockstep",
    "crates/netcore-replication",
    "crates/netcore-async",
]

[workspace.package]
version = "0.1.0"
edition = "2024"
publish = false

[workspace.lints.rust]
unsafe_code = "forbid"
unexpected_cfgs = { level = "warn", check-cfg = ["cfg(kani)"] }

[workspace.lints.clippy]
todo = "deny"
unimplemented = "deny"
`,
      'Cargo.lock': 'version = 4\n',
      'rust-toolchain.toml': '[toolchain]\nchannel = "1.99.0"\n',
      'deny.toml': DENY,
      'crates/netcore-base/Cargo.toml': member('netcore-base'),
      'crates/netcore-base/src/lib.rs': LIB,
      'crates/netcore-proto/Cargo.toml': member('netcore-proto'),
      'crates/netcore-proto/src/lib.rs': LIB,
      'crates/netcore-io/src/lib.rs': LIB,
      'crates/netcore-server/src/lib.rs': LIB,
      'crates/netcore-sim/Cargo.toml': member('netcore-sim'),
      'crates/netcore-sim/src/lib.rs': MODEL_LIB,
      'crates/netcore-sim/src/wire/mod.rs': MODEL_WIRE,
      'crates/netcore-sim/src/simulation.rs': MODEL_PROSE,
      'crates/netcore-sim/clippy.toml': CLIPPY_TOML,
      'crates/netcore-lockstep/clippy.toml': CLIPPY_TOML,
      'crates/netcore-replication/clippy.toml': CLIPPY_TOML,
      'crates/netcore-async/clippy.toml': CLIPPY_TOML,
      'tools/ci/sim-bans-canary.test.ts': '',
      'tools/ci/sim-bans-canary.sh': '#!/usr/bin/env bash\ncargo clippy -p "$c" --locked --message-format=json -- -D warnings\n',
      '.cargo/config.toml': '[env]\nNETCORE = "1"\n',
      'crates/netcore-lockstep/Cargo.toml': member('netcore-lockstep'),
      'crates/netcore-lockstep/src/lib.rs': MODEL_LIB,
      'crates/netcore-lockstep/src/wire/mod.rs': MODEL_WIRE,
      'crates/netcore-lockstep/src/server/mod.rs': 'use netcore_base::codec::{CodecError, Writer};\n',
      'crates/netcore-replication/Cargo.toml': member('netcore-replication'),
      'crates/netcore-async/Cargo.toml': member('netcore-async'),
      'crates/netcore-async/src/lib.rs': MODEL_LIB,
      'crates/netcore-async/src/wire/mod.rs': MODEL_WIRE,
      'crates/netcore-replication/src/lib.rs': MODEL_LIB,
      'crates/netcore-replication/src/wire/mod.rs': MODEL_WIRE,
      'crates/netcore-replication/src/client/mod.rs': 'use netcore_base::codec::{\n    CodecError,\n    Writer,\n};\n',
      'crates/netcore-proto/src/conn.rs': `// The product is exact: u32::MAX × 1000 < 2^42.
#[allow(clippy::arithmetic_side_effects)]
pub const fn micros(ms: u32) -> u64 { ms as u64 * 1000 }

#[allow(
    clippy::panic,
    reason = "const evaluation: a zero literal is a build error"
)]
pub const X: u8 = 1;
`,
      'fuzz/Cargo.toml': `[package]
name = "netcore-fuzz"
version = "0.1.0"
edition = "2024"
publish = false

[dependencies]
netcore-proto = { path = "../crates/netcore-proto" }

[workspace]

[lints.rust]
unsafe_code = "forbid"

[lints.clippy]
todo = "deny"
unimplemented = "deny"
`,
      'fuzz/Cargo.lock': 'version = 4\n',
      'crates/netcore-dst/guest/Cargo.toml': GUEST_MANIFEST,
      'crates/netcore-dst/guest/Cargo.lock': GUEST_LOCK,
      'crates/netcore-dst/guest/deny.toml': DENY,
      'crates/netcore-dst/guest/src/main.rs': GUEST_OK,
      'fuzz/deny.toml': DENY.replace(
        '[bans]',
        'exceptions = [{ crate = "libfuzzer-sys", allow = ["NCSA"] }]\n\n[bans]',
      ),
      'tools/check.sh': CHECK_SH,
      'tools/ci/kani.sh': KANI_SH,
      'tools/ci/fuzz-smoke.sh': FUZZ_SMOKE_SH,
      'tools/ci/alloc-release.sh': 'test_cmd=(cargo test --release --locked -p netcore-proto)\n',
      'tools/check-dependencies.ts': '',
      'tools/ci/lint-canary.sh': '#!/usr/bin/env bash\ncargo clippy -p "$c" --locked --message-format=json -- -D warnings\n',
      'tools/check-settings.ts': '',
      'tools/check-settings.test.ts': '',
      '.github/workflows/ci.yml': CI_YML,
      '.githooks/pre-push': '#!/bin/sh\n# The pre-push gate.\nexec sh "$(git rev-parse --show-toplevel)/tools/check.sh"\n',
      '.gitattributes': '* text=auto eol=lf\n',
      '.gitignore': 'node_modules/\n# local secrets\n.env\ntarget/\n',
      'README.md': README,
      'ts/package.json': `{ "name": "x", "private": true, "packageManager": "pnpm@12.12.1+sha512.${PNPM_HASH}", "scripts": { "check": "node --run typecheck && node --run test" } }\n`,
      'ts/pnpm-lock.yaml': "lockfileVersion: '9.0'\n",
      'ts/pnpm-workspace.yaml': PNPM_WORKSPACE,
      '.github/dependabot.yml': DEPENDABOT,
      'ts/tsconfig.json': '{ "compilerOptions": { "strict": true } }\n',
      'docs/settings-checklist.md': ITEMS.map((i, n) => `${n + 1}. A setting. Check: mechanical, \`${i.id}\`.`).join('\n'),
    },
    modes: { '.githooks/pre-push': '100755' },
  };
}

function repoOf(files: Files, modes: Modes): Repo {
  return {
    files: Object.keys(files),
    mode: (p) => (p in files ? (modes[p] ?? '100644') : undefined),
    read: (p) => files[p],
  };
}

/** Replaces exactly one occurrence, so a control cannot silently miss its target. */
function edit(files: Files, path: string, from: string, to: string): void {
  const text = files[path];
  assert.ok(text !== undefined, `fixture has no ${path}`);
  const at = text.indexOf(from);
  assert.ok(at >= 0 && text.indexOf(from, at + 1) < 0, `${path}: "${from}" must occur exactly once`);
  files[path] = text.slice(0, at) + to + text.slice(at + from.length);
}

/** Wraps a crate root's `#![deny(...)]` in a block comment, so only prose holds it. */
function wrapDeny(files: Files, path: string): void {
  edit(files, path, '#![deny(', '/*\n#![deny(');
  edit(files, path, ')]\n\npub mod conn;', ')]\n*/\n\npub mod conn;');
}

/** Moves a crate root's `#![deny(...)]` into an inline `#[cfg(any())]` module, where it is no root attribute. */
function denyInDeadModule(files: Files, path: string): void {
  const text = files[path] ?? '';
  const deny = /#!\[deny\([^\]]*\]/.exec(text)?.[0];
  assert.ok(deny !== undefined, `${path} has no deny`);
  files[path] = `${text.replace(deny, '')}\n#[cfg(any())]\nmod never {\n    ${deny}\n}\n`;
}

interface Control {
  id: string;
  what: string;
  mutate(files: Files, modes: Modes): void;
}

const CONTROLS: Control[] = [
  { id: 'rust-edition', what: 'a member on edition 2021', mutate: (f) => edit(f, 'crates/netcore-base/Cargo.toml', 'edition.workspace = true', 'edition = "2021"') },
  { id: 'rust-edition', what: 'the fuzz crate on edition 2021', mutate: (f) => edit(f, 'fuzz/Cargo.toml', 'edition = "2024"', 'edition = "2021"') },
  { id: 'rust-toolchain-stable', what: 'an unpinned channel', mutate: (f) => edit(f, 'rust-toolchain.toml', '"1.99.0"', '"stable"') },
  { id: 'rust-toolchain-stable', what: 'a nightly channel', mutate: (f) => edit(f, 'rust-toolchain.toml', '"1.99.0"', '"nightly-2026-09-27"') },
  { id: 'unsafe-forbidden', what: 'fuzz unsafe_code deny, not forbid', mutate: (f) => edit(f, 'fuzz/Cargo.toml', 'unsafe_code = "forbid"', 'unsafe_code = "deny"') },
  { id: 'unsafe-forbidden', what: 'the forbid commented out', mutate: (f) => edit(f, 'fuzz/Cargo.toml', 'unsafe_code = "forbid"', '# unsafe_code = "forbid"') },
  { id: 'unsafe-forbidden', what: 'the FFI boundary at allow', mutate: (f) => edit(f, GUEST_TOML, 'unsafe_code = "deny"', 'unsafe_code = "allow"') },
  { id: 'unsafe-forbidden', what: 'the FFI boundary holds an unsafe block', mutate: (f) => (f[GUEST_RS] += 'fn g() { unsafe { h() } }\n') },
  { id: 'unsafe-forbidden', what: 'the FFI boundary allows a second time', mutate: (f) => (f[GUEST_RS] += '#[allow(unsafe_code)]\nfn g() {}\n') },
  { id: 'unsafe-forbidden', what: 'the allow also names another lint, elsewhere', mutate: (f) => (f[GUEST_RS] += '#[allow(dead_code, unsafe_code)]\nfn g() {}\n') },
  { id: 'unsafe-forbidden', what: 'a crate-level allow', mutate: (f) => (f[GUEST_RS] = '#![allow(unsafe_code)]\n' + (f[GUEST_RS] ?? '')) },
  { id: 'unsafe-forbidden', what: 'the allow not on the block', mutate: (f) => edit(f, GUEST_RS, '#[allow(unsafe_code, reason = "x")]\nunsafe extern', '#[allow(unsafe_code, reason = "x")]\nfn g() {}\nunsafe extern') },
  { id: 'unsafe-forbidden', what: 'unsafe behind the block-comment trick', mutate: (f) => (f[GUEST_RS] += '/*\n// */ fn g() { unsafe { h() } }\n') },
  { id: 'unsafe-forbidden', what: 'an out-of-line module', mutate: (f) => (f[GUEST_RS] += 'mod evil;\n') },
  { id: 'unsafe-forbidden', what: 'a module file beside it', mutate: (f) => (f['crates/netcore-dst/guest/src/evil.rs'] = 'pub fn e() {}\n') },
  { id: 'unsafe-forbidden', what: 'a build.rs', mutate: (f) => (f['crates/netcore-dst/guest/build.rs'] = 'fn main() {}\n') },
  { id: 'unsafe-forbidden', what: 'a src/bin target', mutate: (f) => (f['crates/netcore-dst/guest/src/bin/evil.rs'] = 'fn main() {}\n') },
  { id: 'unsafe-forbidden', what: 'a build key', mutate: (f) => edit(f, GUEST_TOML, 'publish = false\n', 'publish = false\nbuild = "src/main.rs"\n') },
  { id: 'unsafe-forbidden', what: 'the bin path moved, main.rs a decoy', mutate: (f) => edit(f, GUEST_TOML, 'path = "src/main.rs"', 'path = "../../elsewhere.rs"') },
  { id: 'unsafe-forbidden', what: 'a second target', mutate: (f) => (f[GUEST_TOML] = (f[GUEST_TOML] ?? '').replace('[workspace]', '[lib]\n\n[workspace]')) },
  { id: 'unsafe-forbidden', what: 'an include', mutate: (f) => (f[GUEST_RS] += 'include!("../../evil.inc");\n') },
  { id: 'unsafe-forbidden', what: 'a path attribute', mutate: (f) => (f[GUEST_RS] += '#[path = "../../evil.txt"]\nmod e {}\n') },
  { id: 'unsafe-forbidden', what: 'a key above its first section', mutate: (f) => (f[GUEST_TOML] = `x = 1\n${f[GUEST_TOML] ?? ''}`) },
  { id: 'unsafe-forbidden', what: 'a build key behind a TOML escape', mutate: (f) => edit(f, GUEST_TOML, 'publish = false\n', 'publish = false\n"bui\\u006Cd" = "../../../tools/evil.rs"\n') },
  { id: 'unsafe-forbidden', what: 'a harmless key behind a TOML escape', mutate: (f) => edit(f, GUEST_TOML, 'publish = false\n', 'publish = false\n"x\\u0079" = 1\n') },
  { id: 'unsafe-forbidden', what: 'a bin path behind a TOML escape, with a decoy', mutate: (f) => edit(f, GUEST_TOML, 'path = "src/main.rs"', 'path = "src/main.rs"\n"p\\u0061th" = "../../../tools/evil.rs"') },
  { id: 'unsafe-forbidden', what: 'a build-dependency behind a bracket in its quoted header', mutate: (f) => (f[GUEST_TOML] = (f[GUEST_TOML] ?? '').replace('[workspace]', `[target.'cfg(not(target_os="["))'.build-dependencies]\nevil = { path = "../../netcore-base" }\n\n[workspace]`)) },
  { id: 'unsafe-forbidden', what: 'a dependency behind a closing bracket in its quoted header', mutate: (f) => (f[GUEST_TOML] = (f[GUEST_TOML] ?? '').replace('[workspace]', `[target.'cfg(not(target_os="]"))'.dependencies]\nevil = { path = "../../netcore-base" }\n\n[workspace]`)) },
  { id: 'unsafe-forbidden', what: 'a build key after a bracket in a string', mutate: (f) => edit(f, GUEST_TOML, 'publish = false\n', 'publish = false\ndescription = "["\nbuild = "../../../tools/evil.rs"\n') },
  { id: 'unsafe-forbidden', what: 'a quoted build key', mutate: (f) => edit(f, GUEST_TOML, 'publish = false\n', 'publish = false\n"build" = "../../../tools/evil.rs"\n') },
  { id: 'unsafe-forbidden', what: 'a single-quoted build key', mutate: (f) => edit(f, GUEST_TOML, 'publish = false\n', "publish = false\n'build' = '../../../tools/evil.rs'\n") },
  { id: 'unsafe-forbidden', what: 'a quoted bin path, with a decoy in package.metadata', mutate: (f) => (f[GUEST_TOML] = (f[GUEST_TOML] ?? '').replace('path = "src/main.rs"', '"path" = "../../../tools/evil.rs"').replace('[workspace]', '[package.metadata.x]\npath = "src/main.rs"\n\n[workspace]')) },
  { id: 'unsafe-forbidden', what: 'a second path under package.metadata', mutate: (f) => (f[GUEST_TOML] = (f[GUEST_TOML] ?? '').replace('[workspace]', '[package.metadata.x]\npath = "other.rs"\n\n[workspace]')) },
  { id: 'unsafe-forbidden', what: 'a second bin', mutate: (f) => (f[GUEST_TOML] = (f[GUEST_TOML] ?? '').replace('[workspace]', '[[bin]]\nname = "two"\npath = "src/main.rs"\n\n[workspace]')) },
  { id: 'unsafe-forbidden', what: 'an example target', mutate: (f) => (f[GUEST_TOML] = (f[GUEST_TOML] ?? '').replace('[workspace]', '[[example]]\nname = "e"\npath = "src/main.rs"\n\n[workspace]')) },
  { id: 'unsafe-forbidden', what: 'a test target', mutate: (f) => (f[GUEST_TOML] = (f[GUEST_TOML] ?? '').replace('[workspace]', '[[test]]\nname = "e"\npath = "src/main.rs"\n\n[workspace]')) },
  { id: 'unsafe-forbidden', what: 'a bench target', mutate: (f) => (f[GUEST_TOML] = (f[GUEST_TOML] ?? '').replace('[workspace]', '[[bench]]\nname = "e"\npath = "src/main.rs"\n\n[workspace]')) },
  { id: 'unsafe-forbidden', what: 'the dependency moved out of tree', mutate: (f) => edit(f, GUEST_TOML, 'path = "../../netcore-sim"', 'path = "../../../tools/evil-sim"') },
  { id: 'unsafe-forbidden', what: 'the dependency by a dotted key', mutate: (f) => edit(f, GUEST_TOML, 'netcore-sim = { path = "../../netcore-sim" }', 'netcore-sim.path = "../../../tools/evil-sim"') },
  { id: 'unsafe-forbidden', what: 'the dependency by a table', mutate: (f) => edit(f, GUEST_TOML, '[dependencies]\nnetcore-sim = { path = "../../netcore-sim" }', '[dependencies.netcore-sim]\npath = "../../../tools/evil-sim"') },
  { id: 'unsafe-forbidden', what: 'the dependency under another name, at the same path', mutate: (f) => edit(f, GUEST_TOML, 'netcore-sim = { path = "../../netcore-sim" }', 'other = { path = "../../netcore-sim" }') },
  { id: 'unsafe-forbidden', what: 'the root deny weakened to a warn', mutate: (f) => edit(f, GUEST_RS, '#![deny(unsafe_code)]\n', '#![warn(unsafe_code)]\n') },
  { id: 'unsafe-forbidden', what: 'a second dependency', mutate: (f) => edit(f, GUEST_TOML, 'netcore-sim = { path = "../../netcore-sim" }', 'netcore-sim = { path = "../../netcore-sim" }\nother = { path = "../../other" }') },
  { id: 'unsafe-forbidden', what: 'a build-dependency', mutate: (f) => (f[GUEST_TOML] = (f[GUEST_TOML] ?? '').replace('[workspace]', '[build-dependencies]\nt = { path = "../../t" }\n\n[workspace]')) },
  { id: 'unsafe-forbidden', what: 'a target-specific dependency', mutate: (f) => (f[GUEST_TOML] = (f[GUEST_TOML] ?? '').replace('[workspace]', "[target.'cfg(unix)'.dependencies]\nt = { path = \"../../t\" }\n\n[workspace]")) },
  { id: 'unsafe-forbidden', what: 'no root deny', mutate: (f) => edit(f, GUEST_RS, '#![deny(unsafe_code)]\n', '') },
  { id: 'unsafe-forbidden', what: 'an include_str', mutate: (f) => (f[GUEST_RS] += 'const S: &str = include_str!("../../evil.txt");\n') },
  { id: 'unsafe-forbidden', what: 'an include_bytes', mutate: (f) => (f[GUEST_RS] += 'const B: &[u8] = include_bytes!("../../evil.bin");\n') },
  { id: 'guest-gated', what: 'check.sh allows warnings on the guest', mutate: (f) => edit(f, 'tools/check.sh', 'cargo clippy --manifest-path crates/netcore-dst/guest/Cargo.toml --target wasm32-unknown-unknown --locked -- -D warnings\n', 'cargo clippy --manifest-path crates/netcore-dst/guest/Cargo.toml --target wasm32-unknown-unknown --locked -- -D warnings -A warnings\n') },
  { id: 'guest-gated', what: 'check.sh allows warnings on fuzz', mutate: (f) => edit(f, 'tools/check.sh', 'cargo clippy --manifest-path fuzz/Cargo.toml --locked -- -D warnings\n', 'cargo clippy --manifest-path fuzz/Cargo.toml --locked -- -D warnings -A warnings\n') },
  { id: 'guest-gated', what: 'a workflow denies and then allows warnings', mutate: (f) => edit(f, '.github/workflows/ci.yml', '--target wasm32-unknown-unknown --locked -- -D warnings\n', '--target wasm32-unknown-unknown --locked -- -D warnings -A warnings\n') },
  { id: 'guest-gated', what: 'a package with a source', mutate: (f) => (f[GUEST_LOCK_PATH] = GUEST_LOCK.replace('name = "netcore-base"\nversion = "0.1.0"\n', 'name = "netcore-base"\nversion = "0.1.0"\nsource = "git+file:///x"\n')) },
  { id: 'guest-gated', what: 'a fourth package, by path', mutate: (f) => (f[GUEST_LOCK_PATH] = `${GUEST_LOCK}\n[[package]]\nname = "other"\nversion = "0.1.0"\n`) },
  { id: 'guest-gated', what: 'check.sh skips the guest clippy', mutate: (f) => edit(f, 'tools/check.sh', 'cargo clippy --manifest-path crates/netcore-dst/guest/Cargo.toml --target wasm32-unknown-unknown --locked -- -D warnings\n', '') },
  { id: 'guest-gated', what: 'check.sh skips the fuzz clippy', mutate: (f) => edit(f, 'tools/check.sh', 'cargo clippy --manifest-path fuzz/Cargo.toml --locked -- -D warnings\n', '') },
  { id: 'guest-gated', what: 'no workflow runs the guest clippy', mutate: (f) => edit(f, '.github/workflows/ci.yml', '      - run: cargo clippy --manifest-path crates/netcore-dst/guest/Cargo.toml --target wasm32-unknown-unknown --locked -- -D warnings\n', '') },
  { id: 'untrusted-input-lints', what: 'proto without indexing_slicing', mutate: (f) => edit(f, 'crates/netcore-proto/src/lib.rs', '    clippy::indexing_slicing,\n', '') },
  { id: 'untrusted-input-lints', what: 'base warns instead of denying', mutate: (f) => edit(f, 'crates/netcore-base/src/lib.rs', '#![deny(', '#![warn(') },
  { id: 'untrusted-input-lints', what: 'netcore-io without clippy::panic', mutate: (f) => edit(f, 'crates/netcore-io/src/lib.rs', '    clippy::panic,\n', '') },
  { id: 'lint-allows-justified', what: 'an unjustified allow in netcore-io', mutate: (f) => (f['crates/netcore-io/src/lib.rs'] += '#[allow(clippy::unwrap_used)]\npub fn u() {}\n') },
  { id: 'untrusted-input-lints', what: 'netcore-server without clippy::arithmetic_side_effects', mutate: (f) => edit(f, 'crates/netcore-server/src/lib.rs', '    clippy::arithmetic_side_effects\n', '') },
  { id: 'lint-allows-justified', what: 'an unjustified allow in netcore-server', mutate: (f) => (f['crates/netcore-server/src/lib.rs'] += '#[allow(clippy::indexing_slicing)]\npub fn i() {}\n') },
  {
    id: 'untrusted-input-lints',
    what: 'the deny only in a comment',
    mutate: (f) => {
      const text = f['crates/netcore-base/src/lib.rs'] ?? '';
      f['crates/netcore-base/src/lib.rs'] = text.replace(/#!\[deny\([^\]]*\]/, (m) => m.split('\n').map((l) => `// ${l}`).join('\n'));
    },
  },
  { id: 'lint-allows-justified', what: 'an allow with no comment or reason', mutate: (f) => edit(f, 'crates/netcore-proto/src/conn.rs', '// The product is exact: u32::MAX × 1000 < 2^42.\n', '') },
  { id: 'lint-allows-justified', what: 'an allow under a doc comment only', mutate: (f) => edit(f, 'crates/netcore-proto/src/conn.rs', '// The product', '/// The product') },
  { id: 'untrusted-input-lints', what: 'the deny only inside a block comment', mutate: (f) => wrapDeny(f, 'crates/netcore-proto/src/lib.rs') },
  { id: 'lint-allows-justified', what: 'a blanket clippy::restriction allow with no comment', mutate: (f) => (f['crates/netcore-proto/src/conn.rs'] += '#[allow(clippy::restriction)]\npub fn r() {}\n') },
  { id: 'model-crate-lints', what: 'the deny only inside a block comment', mutate: (f) => wrapDeny(f, 'crates/netcore-lockstep/src/lib.rs') },
  { id: 'untrusted-input-lints', what: 'the deny inside a #[cfg(any())] inline mod', mutate: (f) => denyInDeadModule(f, 'crates/netcore-base/src/lib.rs') },
  { id: 'lint-allows-justified', what: 'an allow of a spaced path clippy :: unwrap_used', mutate: (f) => (f['crates/netcore-proto/src/conn.rs'] += '#[allow(clippy :: unwrap_used)]\npub fn u() {}\n') },
  { id: 'lint-allows-justified', what: 'an allow under an empty // comment', mutate: (f) => (f['crates/netcore-proto/src/conn.rs'] += '//\n#[allow(clippy::unwrap_used)]\npub fn u() {}\n') },
  { id: 'model-crate-lints', what: 'the deny inside a #[cfg(any())] inline mod', mutate: (f) => denyInDeadModule(f, 'crates/netcore-lockstep/src/lib.rs') },
  { id: 'model-crate-lints', what: 'an allow of a spaced path clippy :: unwrap_used', mutate: (f) => (f['crates/netcore-lockstep/src/server/mod.rs'] += '#[allow(clippy :: unwrap_used)]\npub fn u() {}\n') },
  { id: 'model-crate-lints', what: 'a macro_rules! that builds allow(clippy::$lint)', mutate: (f) => (f['crates/netcore-sim/src/simulation.rs'] += '// Quiet.\nmacro_rules! quiet { ($l:ident, $i:item) => { #[allow(clippy::$l)] $i }; }\n') },
  { id: 'model-crate-lints', what: 'an allow under an empty // comment', mutate: (f) => (f['crates/netcore-replication/src/client/mod.rs'] += '//\n#[allow(clippy::unwrap_used)]\npub fn u() {}\n') },
  { id: 'model-crate-lints', what: 'a module-level indexing_slicing allow with no comment', mutate: (f) => (f['crates/netcore-lockstep/src/server/mod.rs'] = '#![allow(clippy::indexing_slicing)]\n' + (f['crates/netcore-lockstep/src/server/mod.rs'] ?? '')) },
  { id: 'todo-unimplemented-denied', what: 'todo only warns', mutate: (f) => edit(f, 'Cargo.toml', 'todo = "deny"', 'todo = "warn"') },
  { id: 'todo-unimplemented-denied', what: 'the fuzz crate allows unimplemented', mutate: (f) => edit(f, 'fuzz/Cargo.toml', 'unimplemented = "deny"', 'unimplemented = "allow"') },
  { id: 'clippy-deny-warnings', what: 'check.sh clippy without -D warnings', mutate: (f) => edit(f, 'tools/check.sh', '--workspace --all-targets --locked -- -D warnings', '--workspace --all-targets --locked') },
  { id: 'clippy-deny-warnings', what: 'workflow clippy with -W warnings', mutate: (f) => edit(f, '.github/workflows/ci.yml', '--workspace --locked -- -D warnings', '--workspace --locked -- -W warnings') },
  { id: 'cargo-locked', what: 'nextest in a run block without --locked', mutate: (f) => edit(f, '.github/workflows/ci.yml', 'cargo nextest run --workspace --locked', 'cargo nextest run --workspace') },
  { id: 'cargo-locked', what: 'cargo tree in $( ) without --locked', mutate: (f) => edit(f, 'tools/check.sh', '-e features --locked)', '-e features)') },
  { id: 'cargo-locked', what: 'a nightly script without --locked', mutate: (f) => edit(f, 'tools/ci/alloc-release.sh', '--release --locked', '--release') },
  { id: 'cargo-locked', what: 'an exempt call without its comment', mutate: (f) => edit(f, 'tools/ci/kani.sh', '# cargo kani takes no --locked (Kani rejects it).\n', '') },
  { id: 'cargo-locked', what: 'an exemption used outside its script', mutate: (f) => (f['tools/ci/alloc-release.sh'] += '# cargo-fuzz takes no --locked\ncargo fuzz build\n') },
  { id: 'cargo-locked', what: 'a non-exempt call in an exempt script', mutate: (f) => (f['tools/ci/fuzz-smoke.sh'] += 'cargo build -p x\n') },
  { id: 'deny-sources', what: 'unknown-git warns', mutate: (f) => edit(f, 'deny.toml', 'unknown-git = "deny"', 'unknown-git = "warn"') },
  { id: 'deny-sources', what: 'a second registry', mutate: (f) => edit(f, 'fuzz/deny.toml', 'crates.io-index"]', 'crates.io-index", "https://example.invalid/index"]') },
  { id: 'deny-sources', what: 'unknown-registry commented out', mutate: (f) => edit(f, 'deny.toml', 'unknown-registry = "deny"', '# unknown-registry = "deny"') },
  { id: 'deny-bans', what: 'wildcards allowed', mutate: (f) => edit(f, 'fuzz/deny.toml', 'wildcards = "deny"', 'wildcards = "allow"') },
  { id: 'deny-bans', what: 'duplicates allowed', mutate: (f) => edit(f, 'deny.toml', 'multiple-versions = "warn"', 'multiple-versions = "allow"') },
  { id: 'deny-licences', what: 'a GPL licence allowed', mutate: (f) => edit(f, 'deny.toml', '"Unicode-3.0"]', '"Unicode-3.0", "GPL-3.0-only"]') },
  { id: 'deny-licences', what: 'an unreviewed inline exception', mutate: (f) => edit(f, 'deny.toml', '[bans]', 'exceptions = [{ crate = "x", allow = ["MPL-2.0"] }]\n\n[bans]') },
  { id: 'deny-licences', what: 'an unreviewed exception table', mutate: (f) => (f['fuzz/deny.toml'] += '\n[[licenses.exceptions]]\ncrate = "y"\nallow = ["NCSA"]\n') },
  { id: 'deny-runs', what: 'check.sh skips fuzz/', mutate: (f) => edit(f, 'tools/check.sh', 'cargo deny --locked --manifest-path fuzz/Cargo.toml check\n', '') },
  { id: 'deny-runs', what: 'a workflow runs only the licence check', mutate: (f) => edit(f, '.github/workflows/ci.yml', 'cargo deny --locked check', 'cargo deny --locked check licenses') },
  { id: 'gha-permissions', what: 'write-all', mutate: (f) => edit(f, '.github/workflows/ci.yml', 'permissions: {}', 'permissions: write-all') },
  { id: 'gha-permissions', what: 'the top-level key commented out', mutate: (f) => edit(f, '.github/workflows/ci.yml', 'permissions: {}', '# permissions: {}') },
  { id: 'gha-permissions', what: 'contents: write at top level', mutate: (f) => edit(f, '.github/workflows/ci.yml', 'permissions: {}', 'permissions:\n  contents: write') },
  { id: 'gha-concurrency', what: 'always cancel', mutate: (f) => edit(f, '.github/workflows/ci.yml', "cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}", 'cancel-in-progress: true') },
  { id: 'gha-concurrency', what: 'a shared main group', mutate: (f) => edit(f, '.github/workflows/ci.yml', "&& github.sha || github.ref }}", "}}") },
  { id: 'gha-pinned', what: 'a tag', mutate: (f) => edit(f, '.github/workflows/ci.yml', `actions/checkout@${SHA}`, 'actions/checkout@v4') },
  { id: 'gha-pinned', what: 'a short SHA', mutate: (f) => edit(f, '.github/workflows/ci.yml', `actions/checkout@${SHA}`, 'actions/checkout@3d3c42e') },
  { id: 'no-npm-installs', what: 'npm ci in a workflow', mutate: (f) => edit(f, '.github/workflows/ci.yml', '      - run: node tools/check-dependencies.ts\n', '      - run: npm ci --ignore-scripts\n      - run: node tools/check-dependencies.ts\n') },
  { id: 'no-npm-installs', what: 'npm i in a tools script', mutate: (f) => (f['tools/ci/alloc-release.sh'] += '(cd ts && npm i)\n') },
  { id: 'no-npm-installs', what: 'npm install in a package.json script', mutate: (f) => edit(f, 'ts/package.json', 'node --run typecheck &&', 'npm install && node --run typecheck &&') },
  { id: 'lockfiles-committed', what: 'fuzz/Cargo.lock untracked', mutate: (f) => delete f['fuzz/Cargo.lock'] },
  { id: 'lockfiles-committed', what: 'ts/pnpm-lock.yaml untracked', mutate: (f) => delete f['ts/pnpm-lock.yaml'] },
  {
    id: 'lockfiles-committed',
    what: 'an npm lockfile beside the pnpm one',
    // Scanned by osv-scanner, so only the item under test fails.
    mutate: (f) => {
      f['ts/package-lock.json'] = '{}\n';
      edit(f, '.github/workflows/ci.yml', ' -L ts/pnpm-lock.yaml', ' -L ts/pnpm-lock.yaml -L ts/package-lock.json');
    },
  },
  { id: 'osv-every-lockfile', what: 'a lockfile not scanned', mutate: (f) => edit(f, '.github/workflows/ci.yml', ' -L ts/pnpm-lock.yaml', '') },
  { id: 'hook-lf', what: 'hooks set to CRLF', mutate: (f) => (f['.gitattributes'] += '.githooks/* eol=crlf\n') },
  { id: 'hook-lf', what: 'no eol at all', mutate: (f) => edit(f, '.gitattributes', '* text=auto eol=lf', '* text=auto') },
  { id: 'hook-lf', what: 'the hook marked -text', mutate: (f) => (f['.gitattributes'] += '.githooks/pre-push -text\n') },
  { id: 'hook-runs-check', what: 'the hook not executable', mutate: (_f, m) => (m['.githooks/pre-push'] = '100644') },
  { id: 'hook-runs-check', what: 'check.sh named only in a comment', mutate: (f) => edit(f, '.githooks/pre-push', 'exec sh "$(git rev-parse --show-toplevel)/tools/check.sh"', '# tools/check.sh\nexit 0') },
  {
    id: 'unwired-clone-refused',
    what: 'no refusal',
    mutate: (f) => edit(f, 'tools/check.sh', 'if [ -z "${CI:-}" ]; then\n  if [ "$(git config core.hooksPath || true)" != ".githooks" ]; then\n    echo "check: not wired; cargo clippy alone proves nothing" >&2\n    exit 1\n  fi\nfi\n', ''),
  },
  {
    id: 'unwired-clone-refused',
    what: 'the refusal after a check step',
    mutate: (f) => edit(f, 'tools/check.sh', '# An unwired clone must not pass silently.\n', 'step "early"\n'),
  },
  {
    id: 'hook-setup-documented',
    what: 'wiring not the first setup step',
    mutate: (f) => {
      edit(f, 'README.md', '   git config core.hooksPath .githooks\n   ```\n\n2.', '   echo wired later\n   ```\n\n2.');
      edit(f, 'README.md', '   cd ts && corepack pnpm install --frozen-lockfile\n', '   git config core.hooksPath .githooks\n');
    },
  },
  { id: 'env-gitignored', what: '.env not ignored', mutate: (f) => edit(f, '.gitignore', '.env\n', '') },
  { id: 'env-gitignored', what: '.env re-included', mutate: (f) => (f['.gitignore'] += '!.env\n') },
  { id: 'ts-strict', what: 'strict false', mutate: (f) => edit(f, 'ts/tsconfig.json', '"strict": true', '"strict": false') },
  { id: 'ts-strict', what: 'a second tsconfig without strict', mutate: (f) => (f['ts/tsconfig.build.json'] = '{ "compilerOptions": {} }\n') },
  { id: 'not-for-registry', what: 'a public npm package', mutate: (f) => edit(f, 'ts/package.json', '"private": true', '"private": false') },
  { id: 'not-for-registry', what: 'a publishable fuzz crate', mutate: (f) => edit(f, 'fuzz/Cargo.toml', 'publish = false\n', '') },
  { id: 'lint-canary-wired', what: 'check.sh skips the canary control', mutate: (f) => edit(f, 'tools/check.sh', 'bash tools/ci/lint-canary.sh --control\n', '') },
  { id: 'lint-canary-wired', what: 'no workflow runs the canary', mutate: (f) => edit(f, '.github/workflows/ci.yml', '      - run: bash tools/ci/lint-canary.sh\n', '') },
  {
    id: 'lint-canary-wired',
    what: 'the canary script not tracked',
    mutate: (f) => {
      delete f['tools/ci/lint-canary.sh'];
    },
  },
  { id: 'checks-wired', what: 'check.sh skips the settings check', mutate: (f) => edit(f, 'tools/check.sh', 'node tools/check-settings.ts\n', '') },
  { id: 'checks-wired', what: 'no workflow runs the dependency rows', mutate: (f) => edit(f, '.github/workflows/ci.yml', '      - run: node tools/check-dependencies.ts\n', '') },
  {
    id: 'checklist-matches-script',
    what: 'an item missing from the checklist',
    mutate: (f) => {
      const text = f['docs/settings-checklist.md'] ?? '';
      f['docs/settings-checklist.md'] = text.replace('mechanical, `gha-pinned`', 'manual');
    },
  },
  { id: 'pnpm-pinned', what: 'a version range', mutate: (f) => edit(f, 'ts/package.json', '"pnpm@12.12.1+', '"pnpm@^12.12.1+') },
  { id: 'pnpm-pinned', what: 'no integrity hash', mutate: (f) => edit(f, 'ts/package.json', `+sha512.${PNPM_HASH}`, '') },
  { id: 'pnpm-pinned', what: 'another package manager', mutate: (f) => edit(f, 'ts/package.json', '"pnpm@12.12.1+', '"npm@12.12.1+') },
  { id: 'pnpm-frozen-installs', what: 'an install that may rewrite the lockfile', mutate: (f) => edit(f, '.github/workflows/ci.yml', 'corepack pnpm install --frozen-lockfile', 'corepack pnpm install') },
  { id: 'pnpm-frozen-installs', what: '--no-frozen-lockfile', mutate: (f) => edit(f, '.github/workflows/ci.yml', 'corepack pnpm install --frozen-lockfile', 'corepack pnpm install --frozen-lockfile --no-frozen-lockfile') },
  { id: 'pnpm-frozen-installs', what: 'pnpm add in a tools script', mutate: (f) => (f['tools/ci/alloc-release.sh'] += '(cd ts && pnpm add left-pad)\n') },
  { id: 'pnpm-frozen-installs', what: 'pnpm update in a package.json script', mutate: (f) => edit(f, 'ts/package.json', 'node --run typecheck &&', 'pnpm update && node --run typecheck &&') },
  { id: 'pnpm-frozen-installs', what: 'no pnpm install anywhere', mutate: (f) => edit(f, '.github/workflows/ci.yml', '      - run: corepack pnpm install --frozen-lockfile\n        working-directory: ts\n', '') },
  { id: 'pnpm-min-release-age', what: 'a one-day cooldown', mutate: (f) => edit(f, 'ts/pnpm-workspace.yaml', 'minimumReleaseAge: 10080', 'minimumReleaseAge: 1440') },
  { id: 'pnpm-min-release-age', what: 'the setting commented out', mutate: (f) => edit(f, 'ts/pnpm-workspace.yaml', 'minimumReleaseAge: 10080', '# minimumReleaseAge: 10080') },
  { id: 'pnpm-min-release-age', what: 'a wildcard exclude', mutate: (f) => (f['ts/pnpm-workspace.yaml'] += "minimumReleaseAgeExclude:\n  - '*'\n") },
  { id: 'pnpm-min-release-age', what: 'an .npmrc override', mutate: (f) => (f['ts/.npmrc'] = 'minimum-release-age=0\n') },
  { id: 'pnpm-min-release-age', what: 'an environment override in a workflow', mutate: (f) => edit(f, '.github/workflows/ci.yml', 'permissions: {}\n', 'permissions: {}\n\nenv:\n  PNPM_CONFIG_MINIMUM_RELEASE_AGE: 0\n') },
  { id: 'pnpm-min-release-age', what: 'a command-line override', mutate: (f) => edit(f, '.github/workflows/ci.yml', 'corepack pnpm install --frozen-lockfile', 'corepack pnpm install --frozen-lockfile --config.minimum-release-age=0') },
  { id: 'pnpm-strict-dep-builds', what: 'strictDepBuilds false', mutate: (f) => edit(f, 'ts/pnpm-workspace.yaml', 'strictDepBuilds: true', 'strictDepBuilds: false') },
  { id: 'pnpm-strict-dep-builds', what: 'no explicit allowBuilds', mutate: (f) => edit(f, 'ts/pnpm-workspace.yaml', 'allowBuilds: {}\n', '') },
  { id: 'pnpm-strict-dep-builds', what: 'an unreviewed allowed build', mutate: (f) => edit(f, 'ts/pnpm-workspace.yaml', 'allowBuilds: {}\n', 'allowBuilds:\n  esbuild: true\n') },
  { id: 'pnpm-strict-dep-builds', what: 'dangerouslyAllowAllBuilds', mutate: (f) => (f['ts/pnpm-workspace.yaml'] += 'dangerouslyAllowAllBuilds: true\n') },
  { id: 'pnpm-strict-dep-builds', what: 'a command-line override', mutate: (f) => edit(f, '.github/workflows/ci.yml', 'corepack pnpm install --frozen-lockfile', 'corepack pnpm install --frozen-lockfile --dangerously-allow-all-builds') },
  { id: 'pnpm-trust-policy', what: 'trustPolicy off', mutate: (f) => edit(f, 'ts/pnpm-workspace.yaml', 'trustPolicy: no-downgrade', 'trustPolicy: off') },
  { id: 'pnpm-trust-policy', what: 'trustPolicy unset', mutate: (f) => edit(f, 'ts/pnpm-workspace.yaml', 'trustPolicy: no-downgrade\n', '') },
  { id: 'pnpm-block-exotic-subdeps', what: 'blockExoticSubdeps false', mutate: (f) => edit(f, 'ts/pnpm-workspace.yaml', 'blockExoticSubdeps: true', 'blockExoticSubdeps: false') },
  { id: 'pnpm-block-exotic-subdeps', what: 'the key given twice', mutate: (f) => (f['ts/pnpm-workspace.yaml'] = 'blockExoticSubdeps: false\n' + (f['ts/pnpm-workspace.yaml'] ?? '')) },
  { id: 'dependabot-cooldown', what: 'an ecosystem without a cooldown', mutate: (f) => edit(f, '.github/dependabot.yml', '    directory: /ts\n    cooldown:\n      default-days: 7\n', '    directory: /ts\n') },
  { id: 'dependabot-cooldown', what: 'a three-day cooldown', mutate: (f) => edit(f, '.github/dependabot.yml', '    directory: /\n    cooldown:\n      default-days: 7\n', '    directory: /\n    cooldown:\n      default-days: 3\n') },
  { id: 'runner-images-pinned', what: 'a runs-on -latest label', mutate: (f) => edit(f, '.github/workflows/ci.yml', '    runs-on: ubuntu-24.04\n', '    runs-on: ubuntu-latest\n') },
  { id: 'runner-images-pinned', what: 'a -latest label in a matrix os list', mutate: (f) => edit(f, '.github/workflows/ci.yml', '    runs-on: ubuntu-24.04\n', '    runs-on: ${{ matrix.os }}\n    strategy:\n      matrix:\n        os: [ubuntu-24.04, windows-latest]\n') },
  { id: 'checklist-matches-script', what: 'an item the script does not run', mutate: (f) => (f['docs/settings-checklist.md'] += '\n99. Check: mechanical, `bogus`.') },
  { id: 'model-crate-lints', what: 'lockstep without arithmetic_side_effects', mutate: (f) => edit(f, 'crates/netcore-lockstep/src/lib.rs', '    clippy::arithmetic_side_effects\n', '') },
  { id: 'model-crate-lints', what: 'replication warns instead of denying', mutate: (f) => edit(f, 'crates/netcore-replication/src/lib.rs', '#![deny(', '#![warn(') },
  { id: 'model-crate-lints', what: 'a sim allow with no comment or reason', mutate: (f) => edit(f, 'crates/netcore-sim/src/simulation.rs', '// The product is exact: 255 × 2 < 2^16.\n', '') },
  {
    id: 'model-crate-lints',
    what: 'a model crate root not tracked',
    mutate: (f) => {
      delete f['crates/netcore-replication/src/lib.rs'];
    },
  },
  { id: 'wire-only-decoding', what: 'a Reader import in lockstep server/', mutate: (f) => (f['crates/netcore-lockstep/src/server/mod.rs'] += 'use netcore_base::codec::Reader;\n') },
  { id: 'wire-only-decoding', what: 'Reader in a multi-line brace import', mutate: (f) => edit(f, 'crates/netcore-replication/src/client/mod.rs', '    Writer,\n', '    Writer,\n    Reader,\n') },
  { id: 'wire-only-decoding', what: 'a glob import of codec', mutate: (f) => (f['crates/netcore-sim/src/simulation.rs'] += 'use netcore_base::codec::*;\n') },
  { id: 'wire-only-decoding', what: 'an alias of the codec module', mutate: (f) => (f['crates/netcore-lockstep/src/server/mod.rs'] += 'use netcore_base::codec as c;\n') },
  { id: 'wire-only-decoding', what: 'a slice varint decoder after a char literal', mutate: (f) => (f['crates/netcore-sim/src/simulation.rs'] += "pub const Q2: char = '\"'; pub fn v(b: &[u8]) { let _ = netcore_base::codec::decode_var_u32(b); }\n") },
  { id: 'wire-only-decoding', what: 'a run decoder in a test file', mutate: (f) => (f['crates/netcore-replication/src/tests.rs'] = 'use netcore_base::runs::decode_run;\n') },
  { id: 'wire-only-decoding', what: 'a #[path] module pulling a file from outside src/', mutate: (f) => (f['crates/netcore-lockstep/src/server/mod.rs'] += '#[path = "../../decode.rs"]\nmod dec;\n') },
  { id: 'wire-only-decoding', what: 'include! of a non-.rs file', mutate: (f) => (f['crates/netcore-replication/src/client/mod.rs'] += 'include!("dec.in");\n') },
  { id: 'wire-only-decoding', what: 'include_bytes! inside wire/', mutate: (f) => (f['crates/netcore-sim/src/wire/mod.rs'] += 'pub const B: &[u8] = include_bytes!("x.bin");\n') },
  { id: 'wire-only-decoding', what: 'wire/ re-exporting Reader under an alias', mutate: (f) => (f['crates/netcore-lockstep/src/wire/mod.rs'] += 'pub use netcore_base::codec::Reader as Cursor;\n') },
  { id: 'wire-only-decoding', what: 'a pub(crate) use of a runs decoder in wire/', mutate: (f) => (f['crates/netcore-replication/src/wire/mod.rs'] += 'pub(crate) use netcore_base::runs::{\n    decode_run as dr,\n};\n') },
  { id: 'wire-only-decoding', what: 'a codec::{self as c} alias', mutate: (f) => (f['crates/netcore-lockstep/src/server/mod.rs'] += 'use netcore_base::codec::{self as c};\n') },
  { id: 'wire-only-decoding', what: 'a path inside cfg_attr', mutate: (f) => (f['crates/netcore-lockstep/src/server/mod.rs'] += '#[cfg_attr(all(), path = "../../decode.rs")]\nmod dec;\n') },
  { id: 'wire-only-decoding', what: 'include handed to a macro as an identifier', mutate: (f) => (f['crates/netcore-replication/src/client/mod.rs'] += 'macro_rules! inc { ($m:ident) => { $m!("dec.in"); }; }\ninc!(include);\n') },
  { id: 'wire-only-decoding', what: 'a pub type alias of a codec item in wire/', mutate: (f) => (f['crates/netcore-lockstep/src/wire/mod.rs'] += "pub type Out<'a> = netcore_base::codec::Reader<'a>;\n") },
  { id: 'wire-only-decoding', what: 'a pub(crate) type alias of Reader in wire/', mutate: (f) => (f['crates/netcore-replication/src/wire/mod.rs'] += "pub(crate) type R<'a> = Reader<'a>;\n") },
  { id: 'wire-only-decoding', what: 'a glob inside braces, codec::{*}', mutate: (f) => (f['crates/netcore-sim/src/simulation.rs'] += 'use netcore_base::codec::{*};\n') },
  { id: 'sim-bans', what: 'an inner-module allow of disallowed_types', mutate: (f) => (f['crates/netcore-sim/src/simulation.rs'] += '// Quiet.\nmod m {\n    #![allow(clippy::disallowed_types)]\n}\n') },
  { id: 'sim-bans', what: 'an item allow of disallowed_methods with a reason', mutate: (f) => (f['crates/netcore-lockstep/src/server/mod.rs'] += '#[allow(clippy::disallowed_methods, reason = "timing")]\npub fn t() {}\n') },
  { id: 'sim-bans', what: 'an expect of float_arithmetic', mutate: (f) => (f['crates/netcore-replication/src/client/mod.rs'] += '#[expect(clippy::float_arithmetic)]\npub fn t() {}\n') },
  { id: 'sim-bans', what: 'an allow of clippy::style', mutate: (f) => (f['crates/netcore-sim/src/simulation.rs'] += '#[allow(clippy::style)]\npub fn t() {}\n') },
  { id: 'sim-bans', what: 'an allow of clippy::all inside cfg_attr', mutate: (f) => (f['crates/netcore-sim/src/simulation.rs'] += '#[cfg_attr(test, allow(clippy::all))]\npub fn t() {}\n') },
  { id: 'sim-bans', what: 'a multi-line allow of clippy :: restriction', mutate: (f) => (f['crates/netcore-lockstep/src/server/mod.rs'] += '// Quiet.\n#[allow(\n    clippy :: restriction,\n)]\npub fn t() {}\n') },
  { id: 'sim-bans', what: 'an inner allow of warnings', mutate: (f) => (f['crates/netcore-replication/src/client/mod.rs'] = '#![allow(warnings)]\n' + (f['crates/netcore-replication/src/client/mod.rs'] ?? '')) },
  { id: 'sim-bans', what: 'an allow in a model crate tests/ file', mutate: (f) => (f['crates/netcore-sim/tests/t.rs'] = '#[allow(clippy::disallowed_types)]\nfn t() {}\n') },
  { id: 'sim-bans', what: 'a model crate root without the forbid', mutate: (f) => edit(f, 'crates/netcore-lockstep/src/lib.rs', '#![forbid(clippy::disallowed_types, clippy::disallowed_methods, clippy::float_arithmetic)]\n', '') },
  { id: 'sim-bans', what: 'the forbid only in a comment', mutate: (f) => edit(f, 'crates/netcore-sim/src/lib.rs', '#![forbid(clippy::disallowed_types', '// #![forbid(clippy::disallowed_types') },
  { id: 'sim-bans', what: 'the forbid inside an inline module', mutate: (f) => edit(f, 'crates/netcore-replication/src/lib.rs', '#![forbid(clippy::disallowed_types, clippy::disallowed_methods, clippy::float_arithmetic)]\n', 'mod inner {\n    #![forbid(clippy::disallowed_types, clippy::disallowed_methods, clippy::float_arithmetic)]\n}\n') },
  { id: 'sim-bans', what: 'the root denies, not forbids', mutate: (f) => edit(f, 'crates/netcore-sim/src/lib.rs', '#![forbid(clippy::disallowed_types', '#![deny(clippy::disallowed_types') },
  { id: 'sim-bans', what: 'the forbid lacks disallowed_methods', mutate: (f) => edit(f, 'crates/netcore-lockstep/src/lib.rs', ' clippy::disallowed_methods, clippy::float_arithmetic)]', ' clippy::float_arithmetic)]') },
  { id: 'sim-bans', what: 'a renamed lint name, with renamed_and_removed_lints allowed', mutate: (f) => (f['crates/netcore-sim/src/simulation.rs'] += '#[allow(renamed_and_removed_lints, clippy::disallowed_type)]\npub fn t() {}\n') },
  { id: 'sim-bans', what: 'a raw-identifier lint name', mutate: (f) => (f['crates/netcore-lockstep/src/server/mod.rs'] += '#[allow(clippy::r#disallowed_types)]\npub fn t() {}\n') },
  { id: 'sim-bans', what: 'a macro-built attribute', mutate: (f) => (f['crates/netcore-replication/src/client/mod.rs'] += 'macro_rules! q { ($a:meta, $i:item) => { #[$a] $i }; }\nq!(allow(clippy::disallowed_types), pub fn t() {});\n') },
  { id: 'sim-bans', what: 'an allow after a C raw string', mutate: (f) => (f['crates/netcore-sim/src/simulation.rs'] += 'pub const C: &core::ffi::CStr = cr#"x\\"#;\n#[allow(clippy::disallowed_types)]\npub fn t() {}\n') },
  { id: 'sim-bans', what: 'a model crate without its clippy.toml', mutate: (f) => void delete f['crates/netcore-replication/clippy.toml'] },
  { id: 'sim-bans', what: 'f64 no longer banned', mutate: (f) => edit(f, 'crates/netcore-sim/clippy.toml', '  { path = "f64", reason = "no floats" },\n', '') },
  {
    id: 'sim-bans',
    what: 'HashSet banned only in a comment, in all three files',
    mutate: (f) => {
      for (const c of ['sim', 'lockstep', 'replication']) edit(f, `crates/netcore-${c}/clippy.toml`, '  { path = "std::collections::HashSet", reason = "hash-ordered" },\n', '')
    },
  },
  {
    id: 'sim-bans',
    what: 'Instant::now banned as a type, not a method, in all three files',
    mutate: (f) => {
      for (const c of ['sim', 'lockstep', 'replication']) {
        edit(f, `crates/netcore-${c}/clippy.toml`, '  { path = "std::time::Instant::now", reason = "no clocks" },\n', '');
        edit(f, `crates/netcore-${c}/clippy.toml`, '  { path = "f32", reason = "no floats" },\n', '  { path = "f32", reason = "no floats" },\n  { path = "std::time::Instant::now", reason = "no clocks" },\n');
      }
    },
  },
  { id: 'sim-bans', what: 'the three files differ', mutate: (f) => (f['crates/netcore-lockstep/clippy.toml'] += '# local\n') },
  {
    id: 'sim-bans',
    what: 'allow-invalid on a std path, in all three files',
    mutate: (f) => {
      for (const c of ['sim', 'lockstep', 'replication']) edit(f, `crates/netcore-${c}/clippy.toml`, '"std::collections::HashMap", reason = "hash-ordered" }', '"std::collections::HashMap", reason = "hash-ordered", allow-invalid = true }')
    },
  },
  { id: 'sim-bans', what: 'a .clippy.toml beside a clippy.toml', mutate: (f) => (f['crates/netcore-sim/.clippy.toml'] = 'disallowed-types = []\n') },
  { id: 'sim-bans', what: 'CLIPPY_CONF_DIR in .cargo/config.toml', mutate: (f) => (f['.cargo/config.toml'] += 'CLIPPY_CONF_DIR = "x"\n') },
  { id: 'sim-bans', what: 'check.sh skips the ban canary control', mutate: (f) => edit(f, 'tools/check.sh', 'bash tools/ci/sim-bans-canary.sh --control\n', '') },
  { id: 'sim-bans', what: 'check.sh skips the ban canary tests', mutate: (f) => edit(f, 'tools/check.sh', 'node --test tools/ci/sim-bans-canary.test.ts\n', '') },
  {
    id: 'sim-bans',
    what: 'the ban canary tests not tracked',
    mutate: (f) => {
      delete f['tools/ci/sim-bans-canary.test.ts'];
    },
  },
  { id: 'sim-bans', what: 'no workflow runs the ban canary', mutate: (f) => edit(f, '.github/workflows/ci.yml', '      - run: bash tools/ci/sim-bans-canary.sh\n', '') },
  {
    id: 'sim-bans',
    what: 'the ban canary not tracked',
    mutate: (f) => {
      delete f['tools/ci/sim-bans-canary.sh'];
    },
  },
  {
    id: 'wire-only-decoding',
    what: 'a model crate with no wire/',
    mutate: (f) => {
      delete f['crates/netcore-sim/src/wire/mod.rs'];
    },
  },
];

function failing(files: Files, modes: Modes): string[] {
  return runAll(repoOf(files, modes)).filter((r) => !r.ok).map((r) => `${r.id}: ${r.detail}`);
}

test('the all-good fixture passes every item', () => {
  const { files, modes } = good();
  assert.deepEqual(failing(files, modes), []);
});

test('every item has at least one negative control', () => {
  const controlled = new Set(CONTROLS.map((c) => c.id));
  assert.deepEqual(ITEMS.map((i) => i.id).filter((id) => !controlled.has(id)), []);
});

for (const c of CONTROLS) {
  test(`${c.id} fails on ${c.what}, and only it`, () => {
    const { files, modes } = good();
    c.mutate(files, modes);
    const failed = runAll(repoOf(files, modes)).filter((r) => !r.ok);
    assert.deepEqual(failed.map((r) => r.id), [c.id], failed.map((r) => `${r.id}: ${r.detail}`).join('\n'));
  });
}

test('an empty repo fails every item: no sweep passes on nothing', () => {
  const passed = runAll(repoOf({}, {})).filter((r) => r.ok).map((r) => r.id);
  assert.deepEqual(passed, []);
});

test("under a hook's exported GIT_DIR, run from tools/, the checker still reads the whole tree", () => {
  // The pre-push hook runs check.sh with GIT_DIR exported; git then takes the current
  // directory as the working tree's top, and the checker once read tools/ as the repo.
  const root = execFileSync('git', ['rev-parse', '--show-toplevel'], { cwd: import.meta.dirname, env: gitEnv(), encoding: 'utf8' }).trim();
  const gitDir = execFileSync('git', ['rev-parse', '--absolute-git-dir'], { cwd: root, env: gitEnv(), encoding: 'utf8' }).trim();
  const r = spawnSync(process.execPath, [join(root, 'tools', 'check-settings.ts')], {
    cwd: join(root, 'tools'),
    env: { ...gitEnv(), GIT_DIR: gitDir },
    encoding: 'utf8',
  });
  assert.equal(r.status, 0, `${r.stdout}
${r.stderr}`);
  assert.match(r.stdout, /^settings: OK \(\d+ mechanical items\)$/m);
});

test('the ban list reads an entry on the key line, as the canary must plant it (review G)', () => {
  // Negative control: the canary's former awk skipped the first entry here, so a misspelled
  // ban written on the key line banned nothing and passed every gate.
  const text = 'disallowed-types = [{ path = "f64x", reason = "typo" },\n  { path = "f32" },\n]\ndisallowed-methods = [ { path = "std::env::var", allow-invalid = true } ]\n';
  assert.deepEqual(clippyBans(text, 'disallowed-types')?.map((b) => b.path), ['f64x', 'f32']);
  assert.deepEqual(clippyBans(text, 'disallowed-methods'), [{ path: 'std::env::var', allowInvalid: true }]);
});

test('the ban list ignores a ban that only a comment holds (review G, prose control)', () => {
  const text = '# disallowed-types = [{ path = "f16" }]\ndisallowed-types = [\n  # { path = "f128" },\n  { path = "f64" }, # { path = "u8" }\n]\ndisallowed-methods = []\n';
  assert.deepEqual(clippyBans(text, 'disallowed-types')?.map((b) => b.path), ['f64']);
  assert.deepEqual(clippyBans(text, 'disallowed-methods'), []);
});

test('sim-bans-list prints what the canary plants, from the real clippy.toml', () => {
  const root = execFileSync('git', ['rev-parse', '--show-toplevel'], { cwd: import.meta.dirname, env: gitEnv(), encoding: 'utf8' }).trim();
  const out = execFileSync(process.execPath, [join(root, 'tools', 'ci', 'sim-bans-list.ts'), join(root, 'crates', 'netcore-sim', 'clippy.toml')], { encoding: 'utf8' });
  const ls = out.trim().split('\n');
  assert.ok(ls.includes('type f64 resolve') && ls.includes('method std::time::Instant::now resolve') && ls.includes('type hashbrown::HashMap invalid'), out);
});

test('deniesWarnings needs -D warnings after the --, and nothing relaxing it', () => {
  const yes = (a: string) => assert.equal(deniesWarnings(a.split(' ')), true, a);
  const no = (a: string) => assert.equal(deniesWarnings(a.split(' ')), false, a);
  yes('--locked -- -D warnings');
  yes('--target x -- -D warnings -D dead_code');
  no('--locked');
  no('--locked -D warnings');
  no('--locked -- warnings');
  no('--locked -- -D dead_code warnings');
  no('--locked -- -A warnings');
  no('--locked -- -W warnings');
  no('--locked -- -D warnings -A warnings');
  no('--locked -- -D warnings --allow warnings');
  no('--locked -- -D warnings --cap-lints allow');
  no('warnings -- -D');
});

test('parseToml reads a header whose quoted part holds brackets, and anything else as its own section', () => {
  const headers = (t: string) => parseToml(t).slice(1).map((s) => [s.header, s.isArrayTable]);
  assert.deepEqual(headers(`[target.'cfg(not(x="["))'.build-dependencies]\nk = 1\n`), [[`target.'cfg(not(x=[))'.build-dependencies`, false]]);
  assert.deepEqual(headers(`[target."a]b".deps]\n`), [['target.a]b.deps', false]]);
  assert.deepEqual(headers(`[[bin]] # one\n[a.b]\n`), [['bin', true], ['a.b', false]]);
  // What is not a whole header is kept as a section of its own, so a closed list refuses it.
  assert.deepEqual(headers(`[a] x = 1\n`), [['[a] x = 1', false]]);
  // A value that spans lines is still a value.
  const multi = parseToml(`x = [\n  "a]",\n  "b",\n]\ny = 1\n`);
  assert.equal(multi[0]?.entries.get('x'), '[ "a]", "b", ]');
  assert.equal(multi[0]?.entries.get('y'), '1');
});
