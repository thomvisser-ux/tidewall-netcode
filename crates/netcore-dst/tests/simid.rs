//! `simId` (SPEC §4.12; docs/m2/CONTRACTS.md C14 › The kit; M2-WP17 Done (5)). The lockstep digest
//! is pinned here, so this test running in both gates is the measurement that Linux and Windows
//! compute the same 32 bytes. The pin moves with every change to netcore-sim's or netcore-base's
//! files, as a `simId` must: rerun `cargo run -p netcore-dst --example simid --locked -- --write`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test code: a panic is a test failure"
)]

#[path = "../tools/simid.rs"]
mod simid;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use netcore_sim::arena::Arena;
use netcore_sim::arena_replicated::{
    ARENA_GAME_SIM_ID, ArenaGame, ArenaOptions, INPUT_CODEC_ID, arena_schema,
};
use netcore_sim::authoritative::replication_sim_id_preimage;
use netcore_sim::tictactoe::TicTacToe;
use netcore_sim::{Authoritative, FieldCount, Schema, SimId, Simulation};
use sha2::{Digest, Sha256};
use simid::{
    digest, files_digest, lock_entries, manifest, normalise_crlf, parse_tree_line, to_hex,
};

/// Python, from the layout: see the test below.
const ARENA_GAME_PREIMAGE_HEX: &str = "6e6574636f72652d7265706c69636174696f6e2d73696d69642d76310200000001000000040200000002160000006e6574636f72652e6172656e612e696e7075742e7631";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn cargo() -> String {
    std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string())
}

fn computed(name: &str) -> String {
    let m = manifest(&root(), "netcore-sim", name, &cargo()).unwrap();
    to_hex(&digest(&m))
}

#[test]
fn the_lockstep_sim_ids_are_the_pinned_ones_on_this_os() {
    let pin =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/simid.pin")).unwrap();
    let pin = pin.replace("\r\n", "\n");
    let mut rows = 0;
    for line in pin.lines() {
        let (name, want) = line.split_once(' ').unwrap();
        assert_eq!(
            computed(name),
            want,
            "{name}: rerun `cargo run -p netcore-dst --example simid --locked -- --write`, if this \
             OS's digest is the other's too: the pin is what makes the two comparable"
        );
        rows += 1;
    }
    assert_eq!(rows, 2, "the pin holds the two reference lockstep sims");
}

#[test]
fn the_manifest_names_what_spec_4_12_lists_and_no_absolute_path() {
    let m = manifest(&root(), "netcore-sim", "arena", &cargo()).unwrap();
    assert!(m.starts_with("netcore-simid-manifest-v2\nsim arena\ncrate netcore-sim "));
    assert!(m.contains("\nconfig -\n"));
    assert!(m.contains("\nfile Cargo.toml "), "{m}");
    assert!(m.contains("\nfile src/arena.rs "), "{m}");
    assert!(
        m.contains("\nfile src/wire/arena.rs "),
        "paths are /-separated: {m}"
    );
    assert!(m.contains("\ndep netcore-base "), "a path dependency: {m}");
    let root = root().canonicalize().unwrap();
    let text = root.to_string_lossy();
    assert!(!m.contains(text.as_ref()), "an absolute path entered: {m}");
    assert!(!m.contains('\\'), "a backslash entered: {m}");
    // The files are sorted, and the sims differ only by name.
    let files: Vec<&str> = m.lines().filter(|l| l.starts_with("file ")).collect();
    let mut sorted = files.clone();
    sorted.sort_unstable();
    assert_eq!(files, sorted);
    assert!(files.len() >= 10, "read {} files", files.len());
    assert_ne!(computed("arena"), computed("tictactoe"));
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("netcore-simid-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src")).unwrap();
    dir
}

#[test]
fn crlf_normalises_only_a_crlf_pair() {
    assert_eq!(normalise_crlf(b"a\r\nb\rc\n"), b"a\nb\rc\n");
}

/// Each input the digest names moves it: a file's bytes and its path.
#[test]
fn a_change_to_a_listed_file_moves_the_digest() {
    let a = scratch("change");
    let one = ["src/a.rs".to_string()];
    let two = ["src/b.rs".to_string()];
    fs::write(a.join("src/a.rs"), "one").unwrap();
    let first = files_digest(&a, "x", &one, &[]).unwrap();
    fs::write(a.join("src/a.rs"), "two").unwrap();
    let second = files_digest(&a, "x", &one, &[]).unwrap();
    assert_ne!(first, second);
    fs::rename(a.join("src/a.rs"), a.join("src/b.rs")).unwrap();
    assert_ne!(second, files_digest(&a, "x", &two, &[]).unwrap());
    let _ = fs::remove_dir_all(&a);
}

#[test]
fn a_registry_dependency_is_read_with_its_checksum_and_an_unread_line_is_refused() {
    let lock = lock_entries(
        "[[package]]\nname = \"sha2\"\nversion = \"0.11.0\"\nsource = \"registry+x\"\nchecksum = \"abc\"\n\n\
         [[package]]\nname = \"netcore-base\"\nversion = \"0.1.0\"\n",
    );
    assert_eq!(
        lock[&("sha2".to_string(), "0.11.0".to_string())],
        ("registry+x".to_string(), "abc".to_string())
    );
    assert_eq!(
        lock[&("netcore-base".to_string(), "0.1.0".to_string())],
        (String::new(), String::new())
    );
    assert_eq!(
        parse_tree_line("sha2 v0.11.0|b,a").unwrap(),
        (
            "sha2".to_string(),
            "0.11.0".to_string(),
            false,
            "a,b".to_string()
        )
    );
}

/// The lockstep sims carry what a build hands them, and report unbound otherwise.
#[test]
fn a_sim_reports_the_id_it_was_handed() {
    let id = SimId([7; 32]);
    assert_eq!(Arena::with_sim_id(id).sim_id(), id);
    assert_eq!(TicTacToe::with_sim_id(id).sim_id(), id);
    assert_eq!(Arena::new().sim_id(), SimId::UNBOUND);
    assert_eq!(TicTacToe::new().sim_id(), SimId::UNBOUND);
    assert!(!SimId::UNBOUND.is_bound());
    assert!(id.is_bound());
    assert_eq!(id.as_bytes(), &[7; 32]);
}

fn replication_id(schema: &Schema, codec: &str) -> SimId {
    let preimage = replication_sim_id_preimage(schema, codec).unwrap();
    SimId(Sha256::digest(&preimage).into())
}

/// M2-WP17 Done (5), the replication `simId`: SHA-256 of the schema and the codec's id, equal to
/// the constant the game holds, whatever its options, and moved by either input.
#[test]
fn the_replication_sim_id_is_the_digest_of_schema_and_codec() {
    let schema = arena_schema().unwrap();
    // The pre-image, by C14's layout: the label, a u32 LE row count, each row's u32 LE kind and u8
    // field count in kind order, a u32 LE id length, the id. Built outside Rust, so a layout and
    // constant changed together still fail here.
    let preimage = replication_sim_id_preimage(&schema, INPUT_CODEC_ID).unwrap();
    assert_eq!(hex(&preimage), ARENA_GAME_PREIMAGE_HEX, "the layout moved");
    let want = replication_id(&schema, INPUT_CODEC_ID);
    assert_eq!(
        ARENA_GAME_SIM_ID,
        want,
        "the constant is stale: {}",
        to_hex(&want.0)
    );
    for pickups in [0, 468, 1936] {
        let g = ArenaGame::new(ArenaOptions {
            pickups,
            moving_pickups: true,
            interest_radius_mm: None,
        })
        .unwrap();
        assert_eq!(g.sim_id(), want);
        assert_eq!(g.input_codec_id(), INPUT_CODEC_ID);
        assert_eq!(
            replication_id(g.schema(), g.input_codec_id()),
            want,
            "the game's own schema and id"
        );
    }
    let other = Schema::new([
        (1, FieldCount::new(5).unwrap()),
        (2, FieldCount::new(2).unwrap()),
    ])
    .unwrap();
    assert_ne!(
        replication_id(&other, INPUT_CODEC_ID),
        want,
        "a field count"
    );
    let more = Schema::new([
        (1, FieldCount::new(4).unwrap()),
        (2, FieldCount::new(2).unwrap()),
        (3, FieldCount::new(1).unwrap()),
    ])
    .unwrap();
    assert_ne!(replication_id(&more, INPUT_CODEC_ID), want, "a new type");
    assert_ne!(
        replication_id(&schema, "netcore.other.v1"),
        want,
        "the codec"
    );
    // Order of construction does not matter: the encoding is canonical.
    let reversed = Schema::new([
        (2, FieldCount::new(2).unwrap()),
        (1, FieldCount::new(4).unwrap()),
    ])
    .unwrap();
    assert_eq!(replication_id(&reversed, INPUT_CODEC_ID), want);
}

// ---- the manifest over a small workspace of its own, without and with git (reviews C, D, I, J) ----

/// A workspace in a scratch directory whose path holds a space: `crates/netcore-sim` with one
/// source file and a path dependency `crates/netcore-base`, each declaring its packaged files.
struct Mini {
    root: PathBuf,
}

const MINI_INCLUDE: &str = "include = [\"/src/**\", \"/Cargo.toml\"]\n";

impl Mini {
    fn new(name: &str, attrs: &str) -> Self {
        let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("sim id {name} {}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("crates/netcore-sim/src")).unwrap();
        fs::create_dir_all(root.join("crates/netcore-base/src")).unwrap();
        let m = Self { root };
        m.write(".gitattributes", attrs);
        m.root_manifest("2024");
        m.write(
            "crates/netcore-sim/Cargo.toml",
            &format!(
                "[package]\nname = \"netcore-sim\"\nversion = \"0.1.0\"\nedition.workspace = true\npublish = false\n{MINI_INCLUDE}\n\
                 [dependencies]\nnetcore-base = {{ path = \"../netcore-base\", version = \"0.1.0\" }}\n"
            ),
        );
        m.write(
            "crates/netcore-base/Cargo.toml",
            &format!(
                "[package]\nname = \"netcore-base\"\nversion = \"0.1.0\"\nedition.workspace = true\npublish = false\n{MINI_INCLUDE}"
            ),
        );
        m.write("crates/netcore-sim/src/lib.rs", "pub fn a() {}\n");
        m.write("crates/netcore-base/src/lib.rs", "pub fn b() {}\n");
        m.lock();
        m
    }

    fn root_manifest(&self, edition: &str) {
        self.write(
            "Cargo.toml",
            &format!(
                "[workspace]\nresolver = \"3\"\nmembers = [\"crates/netcore-sim\", \"crates/netcore-base\"]\n\n[workspace.package]\nedition = \"{edition}\"\n"
            ),
        );
    }

    fn lock(&self) {
        let out = Command::new(cargo())
            .current_dir(&self.root)
            .args(["generate-lockfile", "--offline"])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn write(&self, rel: &str, text: &str) {
        fs::write(self.root.join(rel), text).unwrap();
    }

    fn write_bytes(&self, rel: &str, bytes: &[u8]) {
        fs::write(self.root.join(rel), bytes).unwrap();
    }

    fn id(&self) -> String {
        to_hex(&digest(&self.manifest().unwrap()))
    }

    fn manifest(&self) -> Result<String, simid::SimIdError> {
        manifest(&self.root, "netcore-sim", "arena", &cargo())
    }

    fn git(&self, args: &[&str]) {
        let parent = self.root.parent().unwrap();
        let out = simid::git_command()
            .current_dir(&self.root)
            // It stops at this tree, so a repository around the scratch directory is never found.
            .env("GIT_CEILING_DIRECTORIES", parent)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

impl Drop for Mini {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

const ATTRS: &str = "* text=auto eol=lf\n";

/// Review C: only packaged files enter. A stray at the crate's root, ignored by git or not, leaves
/// the id alone, in a tree with git and in one without, and removing it changes nothing either.
#[test]
fn a_stray_file_does_not_move_the_id_with_or_without_git() {
    for with_git in [false, true] {
        let m = Mini::new(if with_git { "stray git" } else { "stray" }, ATTRS);
        if with_git {
            m.write(".gitignore", "coverage/\n");
            m.git(&["init", "--quiet"]);
            m.git(&["add", "-A"]);
        }
        let clean = m.id();
        fs::create_dir_all(m.root.join("crates/netcore-sim/coverage")).unwrap();
        m.write("crates/netcore-sim/coverage/lcov.log", "ignored by git");
        assert_eq!(m.id(), clean, "an ignored stray, git {with_git}");
        m.write("crates/netcore-sim/x.orig", "not ignored");
        assert_eq!(m.id(), clean, "an unignored stray, git {with_git}");
        // A file under src/ is packaged, by the include: it enters, so content cannot leave.
        m.write("crates/netcore-sim/src/data.bin", "packaged");
        assert_ne!(m.id(), clean, "a packaged file, git {with_git}");
    }
}

/// Review C: the real tree holds what the tool demands of every digested package, and what cargo
/// generates does not enter.
#[test]
fn the_real_manifest_holds_its_packaged_files_and_nothing_generated() {
    let m = manifest(&root(), "netcore-sim", "arena", &cargo()).unwrap();
    assert!(m.contains("\nfile wit/simulation.wit "), "{m}");
    assert!(m.contains("\nfile clippy.toml "), "{m}");
    assert!(!m.contains("Cargo.toml.orig"), "{m}");
    assert!(!m.contains(".cargo_vcs_info"), "{m}");
    assert!(!m.contains("file Cargo.lock"), "{m}");
}

/// Round 2: a compile input outside the package list is two behaviours with one id, so each is a
/// typed refusal: a build script, in the sim or in a dependency; a build-dependency.
#[test]
fn a_build_script_or_build_dependency_in_the_tree_is_refused() {
    let compile = |e: Result<String, simid::SimIdError>, what: &str| {
        assert!(
            matches!(e, Err(simid::SimIdError::CompileInput(_))),
            "{what}: {e:?}"
        );
    };
    let m = Mini::new("build", ATTRS);
    m.write("crates/netcore-sim/build.rs", "fn main() {}\n");
    compile(m.manifest(), "the sim's build.rs");
    let m = Mini::new("build base", ATTRS);
    m.write("crates/netcore-base/build.rs", "fn main() {}\n");
    compile(m.manifest(), "a dependency's build.rs");
    let m = Mini::new("build key", ATTRS);
    let text = fs::read_to_string(m.root.join("crates/netcore-sim/Cargo.toml")).unwrap();
    m.write(
        "crates/netcore-sim/Cargo.toml",
        &text.replace(
            "publish = false\n",
            "publish = false\nbuild = \"src/gen.rs\"\n",
        ),
    );
    m.write("crates/netcore-sim/src/gen.rs", "fn main() {}\n");
    compile(m.manifest(), "a build key naming a packaged file");
    for (krate, what) in [
        ("netcore-sim", "the sim's"),
        ("netcore-base", "a dependency's"),
    ] {
        let m = Mini::new("build dep", ATTRS);
        fs::create_dir_all(m.root.join("crates/tool/src")).unwrap();
        m.write("crates/tool/src/lib.rs", "pub fn t() {}\n");
        m.write(
            "crates/tool/Cargo.toml",
            &format!("[package]\nname = \"tool\"\nversion = \"0.1.0\"\nedition.workspace = true\npublish = false\n{MINI_INCLUDE}"),
        );
        let path = format!("crates/{krate}/Cargo.toml");
        let text = fs::read_to_string(m.root.join(&path)).unwrap();
        m.write(
            &path,
            &format!("{text}\n[build-dependencies]\ntool = {{ path = \"../tool\" }}\n"),
        );
        m.write(
            "Cargo.toml",
            "[workspace]\nresolver = \"3\"\nmembers = [\"crates/netcore-sim\", \"crates/netcore-base\", \"crates/tool\"]\n\n[workspace.package]\nedition = \"2024\"\n",
        );
        m.lock();
        compile(m.manifest(), what);
    }
}

/// Round 2: a tracked file of a digested crate that its package list leaves out could be a compile
/// input (`include_bytes!("../data/x")`), so it is refused, in the sim and in a dependency. The same
/// file untracked is a stray.
#[test]
fn a_tracked_file_outside_the_package_list_is_refused() {
    for krate in ["netcore-sim", "netcore-base"] {
        let m = Mini::new("tracked", ATTRS);
        m.git(&["init", "--quiet"]);
        m.git(&["add", "-A"]);
        fs::create_dir_all(m.root.join(format!("crates/{krate}/data"))).unwrap();
        let rel = format!("crates/{krate}/data/x.bin");
        m.write(&rel, "one");
        let clean = m.id();
        m.git(&["add", "-A"]);
        let e = m.manifest();
        assert!(
            matches!(&e, Err(simid::SimIdError::Unpackaged(s)) if s.contains("data/x.bin")),
            "{krate}: {e:?}"
        );
        m.git(&["rm", "--cached", "--quiet", &rel]);
        assert_eq!(m.id(), clean, "{krate}: untracked again, a stray");
    }
}

/// What the hook environment tests run in a process of their own: the helpers' whole git path, in a
/// repository of their own, with whatever `GIT_*` its parent set, which needs `unsafe` to set here.
#[test]
#[ignore = "run by the hook environment tests, which set its environment"]
fn the_git_helpers_under_the_probes_environment() {
    // Every GIT_* this process holds, whichever the parent set, is removed from a git command.
    let held: Vec<_> = std::env::vars_os()
        .map(|(k, _)| k)
        .filter(|k| k.to_string_lossy().starts_with("GIT_"))
        .collect();
    let cmd = simid::git_command();
    let removed: Vec<_> = cmd
        .get_envs()
        .filter(|(_, v)| v.is_none())
        .map(|(k, _)| k.to_os_string())
        .collect();
    for k in &held {
        assert!(removed.contains(k), "{k:?} stays in git's environment");
    }
    assert!(
        std::env::var_os("NETCORE_SIMID_PROBE_EXPECTS").is_none_or(|want| held.contains(&want)),
        "the probe did not hold the variable under test"
    );
    let m = Mini::new("hook probe", ATTRS);
    m.git(&["init", "--quiet"]);
    m.git(&["add", "-A"]);
    m.manifest().unwrap();
    assert!(m.root.join(".git").is_dir(), "git init reached this tree");
    m.write("crates/netcore-sim/x.dat", "one");
    m.git(&["add", "-A"]);
    assert!(
        matches!(m.manifest(), Err(simid::SimIdError::Unpackaged(_))),
        "the tracking check read this tree's index"
    );
}

/// A throwaway repository with a linked worktree, standing in for this checkout under a pre-push: the
/// only repository a failed test can touch. Its git runs with no inherited `GIT_*` of its own.
struct LinkedRepo {
    base: PathBuf,
    main: PathBuf,
    linked: PathBuf,
    git_dir: PathBuf,
}

impl LinkedRepo {
    fn new(name: &str) -> Self {
        let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("sim id linked {name} {}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let main = base.join("main");
        fs::create_dir_all(&main).unwrap();
        let r = Self {
            linked: base.join("linked"),
            git_dir: main.join(".git/worktrees/linked"),
            base,
            main,
        };
        r.git(&r.main, &["init", "--quiet"]);
        fs::write(r.main.join("seed.txt"), "seed\n").unwrap();
        r.git(&r.main, &["add", "-A"]);
        r.git(
            &r.main,
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "--quiet",
                "-m",
                "seed",
            ],
        );
        let linked = r.linked.to_string_lossy().into_owned();
        r.git(
            &r.main,
            &["worktree", "add", "--quiet", "--detach", &linked],
        );
        r
    }

    fn git(&self, dir: &Path, args: &[&str]) -> String {
        let out = simid::git_command()
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    /// What must not move: the shared config's `core.bare`, both indexes' bytes, both HEADs, and its
    /// object store's file names.
    fn fingerprint(&self) -> (String, Vec<u8>, Vec<u8>, String, String, Vec<PathBuf>) {
        fn files(dir: &Path, out: &mut Vec<PathBuf>) {
            for entry in fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    files(&path, out);
                } else {
                    out.push(path);
                }
            }
        }
        let mut objects = Vec::new();
        files(&self.main.join(".git/objects"), &mut objects);
        objects.sort();
        (
            self.git(&self.main, &["config", "--get", "core.bare"]),
            fs::read(self.main.join(".git/index")).unwrap(),
            fs::read(self.git_dir.join("index")).unwrap(),
            self.git(&self.main, &["rev-parse", "HEAD"]),
            self.git(&self.linked, &["rev-parse", "HEAD"]),
            objects,
        )
    }

    /// Runs the helpers' probe with `env`, from the linked worktree, as the hook would.
    fn probe(&self, env: &[(&str, &Path)]) {
        let mut c = Command::new(std::env::current_exe().unwrap());
        c.args([
            "--ignored",
            "--exact",
            "the_git_helpers_under_the_probes_environment",
        ])
        .current_dir(&self.linked)
        .env("CARGO", cargo());
        for (k, v) in env {
            c.env(k, v);
        }
        let out = c.output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{env:?}: {text}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(text.contains("1 passed"), "the probe ran: {text}");
    }
}

impl LinkedRepo {
    /// [`LinkedRepo::probe`] of one variable, which the probe confirms it held.
    fn probe_expecting(&self, case: (&str, &Path)) {
        self.probe(&[case, ("NETCORE_SIMID_PROBE_EXPECTS", Path::new(case.0))]);
    }
}

impl Drop for LinkedRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

/// Round 3's blocker: a pre-push from a linked worktree exports an absolute `GIT_DIR`, under which
/// `git init` in a test's own directory set the shared `core.bare=true` and `git add` rewrote the real
/// index. The helpers drop the environment, so here the throwaway repository stands still.
#[test]
fn a_linked_worktree_hook_environment_touches_nothing() {
    let r = LinkedRepo::new("hook");
    let before = r.fingerprint();
    assert_eq!(before.0, "false");
    r.probe(&[("GIT_DIR", &r.git_dir)]);
    assert_eq!(r.fingerprint(), before, "the hook's repository moved");
    let index = r.git_dir.join("index");
    let common = r.main.join(".git");
    r.probe(&[
        ("GIT_DIR", &r.git_dir),
        ("GIT_WORK_TREE", &r.linked),
        ("GIT_INDEX_FILE", &index),
        ("GIT_COMMON_DIR", &common),
    ]);
    assert_eq!(r.fingerprint(), before, "the hook's repository moved");
}

/// Each variable alone, because a helper that drops only some of them still reads the wrong tree.
#[test]
fn each_git_variable_alone_is_dropped() {
    let r = LinkedRepo::new("each");
    let before = r.fingerprint();
    let index = r.git_dir.join("index");
    let common = r.main.join(".git");
    let objects = common.join("objects");
    let cases: [(&str, &Path); 6] = [
        ("GIT_DIR", &common),
        ("GIT_WORK_TREE", &r.linked),
        ("GIT_INDEX_FILE", &index),
        ("GIT_COMMON_DIR", &common),
        ("GIT_OBJECT_DIRECTORY", &objects),
        ("GIT_PREFIX", Path::new("elsewhere/")),
    ];
    for case in cases {
        r.probe_expecting(case);
        assert_eq!(r.fingerprint(), before, "{}", case.0);
    }
}

/// Round 3: `cargo metadata --offline` of the whole graph fails on a fresh `CARGO_HOME` before
/// `cargo deny`, because a build fetches only this platform's crates. So the whole graph is asked for
/// only when the digested tree holds a registry package, and then not offline. A tree of path packages
/// needs no download.
#[test]
fn the_whole_graph_is_asked_for_only_when_a_registry_package_is_digested() {
    let local = simid::metadata_args(false);
    assert!(
        local.contains(&"--no-deps") && local.contains(&"--offline"),
        "{local:?}"
    );
    let whole = simid::metadata_args(true);
    assert!(
        !whole.contains(&"--no-deps"),
        "the sweep must reach registry packages: {whole:?}"
    );
    assert!(
        !whole.contains(&"--offline"),
        "a fresh CARGO_HOME has not got them: {whole:?}"
    );
    assert!(whole.contains(&"--locked"));
}

/// Round 3: the sweep reaches a registry package when the tree holds one. Both crates are this
/// workspace's own dev-dependencies, so a build has fetched them and no network is asked for. `anyhow`
/// has a build script, `equivalent` has none and enters as a checksummed row.
#[test]
fn a_registry_package_in_the_tree_is_swept_and_pinned() {
    let with_dep = |name: &str, dep: &str| {
        let m = Mini::new(name, ATTRS);
        let path = "crates/netcore-base/Cargo.toml";
        let text = fs::read_to_string(m.root.join(path)).unwrap();
        m.write(path, &format!("{text}\n[dependencies]\n{dep}\n"));
        m.lock();
        m
    };
    // From the workspace's lock, so a lock bump moves this with it, and what the build fetched is
    // what this asks for.
    let lock = fs::read_to_string(root().join("Cargo.lock")).unwrap();
    let lock = lock_entries(&lock.replace("\r\n", "\n"));
    let locked = |name: &str| {
        let versions: Vec<&String> = lock
            .keys()
            .filter(|(n, _)| n == name)
            .map(|(_, v)| v)
            .collect();
        assert_eq!(versions.len(), 1, "{name} locked once: {versions:?}");
        versions[0].clone()
    };
    let m = with_dep(
        "registry script",
        &format!("anyhow = \"={}\"", locked("anyhow")),
    );
    let e = m.manifest();
    assert!(
        matches!(&e, Err(simid::SimIdError::CompileInput(s)) if s.contains("anyhow")),
        "{e:?}"
    );
    let equivalent = locked("equivalent");
    let m = with_dep("registry plain", &format!("equivalent = \"={equivalent}\""));
    let text = m.manifest().unwrap();
    let row = text
        .lines()
        .find(|l| l.starts_with("dep equivalent "))
        .unwrap_or_else(|| panic!("{text}"));
    assert!(
        row.starts_with(&format!("dep equivalent {equivalent} registry+")),
        "{row}"
    );
}

/// Round 3: where the tracking check cannot apply, and where it can and fails. A tree with no
/// repository has nothing tracked, with or without git, in any language. A repository with no git to
/// read it, or a git that fails, is a typed refusal: never `Ok`, and not `Io`.
#[test]
fn a_tree_with_no_repository_needs_no_git_and_any_real_git_failure_is_typed() {
    let dir = std::env::temp_dir().join(format!("netcore-simid-norepo-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("sub")).unwrap();
    assert!(
        !dir.ancestors().any(|d| d.join(".git").exists()),
        "the control needs a temp directory outside any repository"
    );
    let nothing: [String; 0] = [];
    let run = |program: &str, at: &Path| simid::refuse_tracked_outside_with(program, at, &nothing);
    assert_eq!(run("no-such-git-program", &dir.join("sub")), Ok(()));
    fs::create_dir_all(dir.join(".git")).unwrap();
    assert!(
        matches!(
            run("no-such-git-program", &dir.join("sub")),
            Err(simid::SimIdError::GitMissing(_))
        ),
        "a repository with no git to read it"
    );
    assert!(
        matches!(run("git", &dir.join("sub")), Err(simid::SimIdError::Git(_))),
        "a .git that is not a repository"
    );
    let _ = fs::remove_dir_all(&dir);

    let m = Mini::new("corrupt", ATTRS);
    m.git(&["init", "--quiet"]);
    m.git(&["add", "-A"]);
    m.write(".git/index", "not an index");
    let crate_dir = m.root.join("crates/netcore-sim");
    let e = simid::refuse_tracked_outside(&crate_dir, &nothing);
    assert!(
        matches!(e, Err(simid::SimIdError::Git(_))),
        "a corrupt index: {e:?}"
    );
    // cargo reads the repository too, so through the manifest it is a refusal either way, never an id.
    assert!(m.manifest().is_err());
}

/// Round 3: a repository of another owner is still read, read-only, with its fsmonitor off, so the
/// tool neither refuses a clean tree nor runs that repository's configured commands.
#[test]
fn a_repository_of_another_owner_is_read() {
    let m = Mini::new("owner", ATTRS);
    m.git(&["init", "--quiet"]);
    m.git(&["add", "-A"]);
    let ls = |trusted: &[&str]| {
        simid::git_command()
            .current_dir(&m.root)
            .env("GIT_TEST_ASSUME_DIFFERENT_OWNER", "1")
            // A machine may trust every owner, as GitHub's runners do; the control needs git's own rule.
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args(trusted)
            .args(["ls-files", "-z"])
            .output()
            .unwrap()
    };
    let refused = ls(&[]);
    assert!(
        !refused.status.success(),
        "the control: git refuses another owner's repository"
    );
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("dubious ownership"),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );
    assert!(ls(&simid::GIT_READ_ANY_OWNER).status.success());
    assert!(simid::GIT_READ_ANY_OWNER.contains(&"core.fsmonitor=false"));
}

/// The tool's own command carries what `a_repository_of_another_owner_is_read` proves, with its
/// environment cleared.
#[test]
fn the_tracking_command_reads_any_owner_with_a_clean_environment() {
    let c = simid::tracking_command("git", Path::new("."));
    let args: Vec<String> = c
        .get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        args,
        [
            "-c",
            "safe.directory=*",
            "-c",
            "core.fsmonitor=false",
            "ls-files",
            "-z",
            "--",
            "."
        ]
    );
}

/// `cargo`, logging its arguments to a file, so a test can see which calls the tool makes.
fn logging_cargo(dir: &Path) -> (PathBuf, PathBuf) {
    let log = dir.join("cargo-calls.log");
    let real = cargo();
    let shim = if cfg!(windows) {
        let shim = dir.join("cargo-shim.cmd");
        fs::write(
            &shim,
            format!(
                "@echo off\r\necho %* >> \"{}\"\r\n\"{real}\" %*\r\n",
                log.display()
            ),
        )
        .unwrap();
        shim
    } else {
        let shim = dir.join("cargo-shim.sh");
        fs::write(
            &shim,
            format!(
                "#!/bin/sh\necho \"$*\" >> \"{}\"\nexec \"{real}\" \"$@\"\n",
                log.display()
            ),
        )
        .unwrap();
        let chmod = Command::new("chmod").arg("+x").arg(&shim).status().unwrap();
        assert!(chmod.success());
        shim
    };
    (shim, log)
}

/// Round 3's regression, seen from the outside: a tree of path packages never asks for the whole
/// graph, which a fresh `CARGO_HOME` cannot answer offline; one with a registry package does.
#[test]
fn a_tree_of_path_packages_never_asks_for_the_whole_graph() {
    let calls = |name: &str, dep: Option<String>| {
        let m = Mini::new(name, ATTRS);
        if let Some(dep) = dep {
            let path = "crates/netcore-base/Cargo.toml";
            let text = fs::read_to_string(m.root.join(path)).unwrap();
            m.write(path, &format!("{text}\n[dependencies]\n{dep}\n"));
            m.lock();
        }
        let (shim, log) = logging_cargo(&m.root);
        manifest(&m.root, "netcore-sim", "arena", &shim.to_string_lossy()).unwrap();
        let text = fs::read_to_string(&log).unwrap();
        text.lines()
            .filter(|l| l.trim_start().starts_with("metadata"))
            .map(str::to_string)
            .collect::<Vec<_>>()
    };
    let path_only = calls("calls path", None);
    assert!(!path_only.is_empty(), "the log read nothing");
    for call in &path_only {
        assert!(
            call.contains("--no-deps") && call.contains("--offline"),
            "{call}"
        );
    }
    let lock = fs::read_to_string(root().join("Cargo.lock")).unwrap();
    let lock = lock_entries(&lock.replace("\r\n", "\n"));
    let (_, version) = lock.keys().find(|(n, _)| n == "equivalent").unwrap();
    let with_registry = calls(
        "calls registry",
        Some(format!("equivalent = \"={version}\"")),
    );
    assert!(
        with_registry.iter().any(|c| !c.contains("--no-deps")),
        "a registry package was not swept: {with_registry:?}"
    );
}

/// Round 3: a tracked file deleted on disk, not staged, cannot be a compile input.
#[test]
fn an_unstaged_deletion_is_not_unpackaged() {
    let m = Mini::new("deleted", ATTRS);
    m.write("crates/netcore-sim/x.dat", "one");
    m.git(&["init", "--quiet"]);
    m.git(&["add", "-A"]);
    assert!(matches!(
        m.manifest(),
        Err(simid::SimIdError::Unpackaged(_))
    ));
    fs::remove_file(m.root.join("crates/netcore-sim/x.dat")).unwrap();
    m.manifest().unwrap();
}

/// The scan is a lexical check for accidental reach-outs, not a defence against a hostile sim author,
/// who ships their own build anyway (`tools/simid.rs`'s header). These are its stated limits, pinned,
/// so that the header stays true: each gives an id, and each compiles to a reach the id misses.
#[test]
fn the_scans_stated_limits_are_what_it_does() {
    let narrow = "include = [\"/src/lib.rs\", \"/src/gen.inc\", \"/Cargo.toml\"]\n";
    let cases: [(&str, bool); 8] = [
        (
            "use core::env as e;\npub const E: &str = e!(\"X\");\n",
            false,
        ),
        (
            "use core::include_bytes as i;\npub const B: &[u8] = i!(\"../outside.bin\");\n",
            false,
        ),
        (
            "macro_rules! m { ($n:ident) => { $n!(\"X\") } }\npub const E: &str = m!(env);\n",
            false,
        ),
        (
            "macro_rules! m { ($n:ident) => { $n!(\"x\") } }\npub const B: &[u8] = m!(include_bytes);\n",
            false,
        ),
        (
            "macro_rules! m { ($a:meta) => { #[$a] pub mod o; } }\nm!(path = \"../outside.rs\");\n",
            false,
        ),
        (
            "macro_rules! m { ($a:ident) => { #[$a = \"../outside.rs\"] pub mod o; } }\nm!(path);\n",
            false,
        ),
        // A listed file that is not Rust's own extension is not scanned, whatever `include!` makes of it.
        ("include!(\"gen.inc\");\n", true),
        // A plain `mod` of a file the include leaves out: resolving it needs the module tree.
        ("pub mod stray;\n", true),
    ];
    for (i, (code, is_narrow)) in cases.iter().enumerate() {
        let m = Mini::new(&format!("limit {i}"), ATTRS);
        m.write("crates/netcore-sim/src/lib.rs", code);
        if *is_narrow {
            let path = "crates/netcore-sim/Cargo.toml";
            let text = fs::read_to_string(m.root.join(path)).unwrap();
            m.write(path, &text.replace(MINI_INCLUDE, narrow));
            m.write(
                "crates/netcore-sim/src/gen.inc",
                "pub const E: &str = env!(\"X\");\n",
            );
            m.write("crates/netcore-sim/src/stray.rs", "pub const V: u8 = 1;\n");
        }
        assert!(m.manifest().is_ok(), "{code}: {:?}", m.manifest());
    }
}

/// Round 4: a target's own file is what cargo compiles, so one outside the list is refused, whatever
/// the target's kind and whether or not it sits in the crate.
#[test]
fn a_target_outside_the_list_is_refused() {
    for (name, table, file) in [
        (
            "lib out",
            "[lib]\npath = \"../outside-lib.rs\"\n",
            "crates/outside-lib.rs",
        ),
        (
            "lib in",
            "[lib]\npath = \"other/lib.rs\"\n",
            "crates/netcore-sim/other/lib.rs",
        ),
        (
            "bin",
            "[[bin]]\nname = \"b\"\npath = \"other/b.rs\"\n",
            "crates/netcore-sim/other/b.rs",
        ),
        ("test", "", "crates/netcore-sim/tests/t.rs"),
    ] {
        let m = Mini::new(name, ATTRS);
        let path = "crates/netcore-sim/Cargo.toml";
        let text = fs::read_to_string(m.root.join(path)).unwrap();
        m.write(path, &format!("{text}\n{table}"));
        fs::create_dir_all(m.root.join(file).parent().unwrap()).unwrap();
        m.write(file, "pub const V: u8 = 1;\n");
        let e = m.manifest();
        assert!(
            matches!(&e, Err(simid::SimIdError::CompileInput(s)) if s.contains("target")),
            "{name}: {e:?}"
        );
    }
    // The dependency's targets too.
    let m = Mini::new("dep lib", ATTRS);
    let path = "crates/netcore-base/Cargo.toml";
    let text = fs::read_to_string(m.root.join(path)).unwrap();
    m.write(path, &format!("{text}\n[lib]\npath = \"../base-lib.rs\"\n"));
    m.write("crates/base-lib.rs", "pub const V: u8 = 1;\n");
    assert!(matches!(
        m.manifest(),
        Err(simid::SimIdError::CompileInput(_))
    ));
}

/// Round 4: the `include` gate reads tables and keys, not lines: an empty list packages nothing,
/// and text that only looks like the key is not one. Anything it does not read is a refusal.
#[test]
fn the_include_gate_reads_a_real_key() {
    let with = |name: &str, include: &str| {
        let m = Mini::new(name, ATTRS);
        let path = "crates/netcore-base/Cargo.toml";
        let text = fs::read_to_string(m.root.join(path)).unwrap();
        m.write(path, &text.replace(MINI_INCLUDE, include));
        m
    };
    for (name, include) in [
        ("empty", "include = []\n"),
        ("empty spaced", "include = [ ]\n"),
        ("empty multi", "include = [\n  # nothing yet\n]\n"),
        ("string", "description = \"\"\"\ninclude = \"x\"\n\"\"\"\n"),
        ("literal", "description = '''\ninclude = \"x\"\n'''\n"),
        // A lone quote inside a triple-quoted string does not close it.
        (
            "string quote",
            "description = \"\"\"\n\"\ninclude = [\"/src/**\"]\n\"\"\"\n",
        ),
        // A comment inside the array is not one of its elements.
        ("comment element", "include = [ # \"/src/**\"\n]\n"),
        ("element", "keywords = [\n\"include = x\",\n]\n"),
        ("commented", "# include = [\"/src/**\"]\n"),
        (
            "another table",
            "\n[package.metadata.x]\ninclude = [\"/src/**\"]\n",
        ),
    ] {
        let m = with(&format!("gate {name}"), include);
        let e = m.manifest();
        assert!(
            matches!(e, Err(simid::SimIdError::NoInclude(_))),
            "{name}: {e:?}"
        );
    }
    // Inherited, the key is the workspace's, which this gate does not read: a refusal.
    let m = with("workspace", "include.workspace = true\n");
    let root_text = fs::read_to_string(m.root.join("Cargo.toml")).unwrap();
    m.write(
        "Cargo.toml",
        &format!("{root_text}include = [\"/src/**\", \"/Cargo.toml\"]\n"),
    );
    assert!(
        matches!(m.manifest(), Err(simid::SimIdError::NoInclude(_))),
        "{:?}",
        m.manifest()
    );
    let m = with(
        "multi line",
        "include = [\n  \"/src/**\",\n  \"/Cargo.toml\", # a comment\n]\n",
    );
    m.manifest().unwrap();
    // The table's other spellings, a comment after it, and a value after a string holding a bracket.
    let m = with("table comment", MINI_INCLUDE);
    let path = "crates/netcore-base/Cargo.toml";
    let text = fs::read_to_string(m.root.join(path)).unwrap();
    m.write(
        path,
        &text.replacen("[package]", "[package] # the crate", 1),
    );
    m.manifest().unwrap();
    m.write(path, &text.replacen("[package]", "[ \"package\" ]", 1));
    m.manifest().unwrap();
    m.write(
        path,
        &text.replacen(
            "publish = false\n",
            "publish = false\ndescription = \"[\"\n",
            1,
        ),
    );
    m.manifest().unwrap();
    // The dotted form, where no [package] header stands.
    let dotted = "package.name = \"netcore-base\"\npackage.version = \"0.1.0\"\npackage.edition.workspace = true\npackage.publish = false\npackage.include = [\"/src/**\", \"/Cargo.toml\"]\n";
    m.write(path, dotted);
    m.manifest().unwrap();
    m.write(
        path,
        &dotted.replace("package.include = [\"/src/**\", \"/Cargo.toml\"]\n", ""),
    );
    assert!(matches!(m.manifest(), Err(simid::SimIdError::NoInclude(_))));
}

/// Round 3: `include` is the `[package]` table's key, as cargo reads it.
#[test]
fn include_is_read_from_the_package_table() {
    let edit = |name: &str, from: &str, to: &str| {
        let m = Mini::new(name, ATTRS);
        let path = "crates/netcore-base/Cargo.toml";
        let text = fs::read_to_string(m.root.join(path)).unwrap();
        assert!(text.contains(from), "{from}");
        m.write(path, &text.replace(from, to));
        m
    };
    // In another table it is not the package's, so the list still depends on .git.
    let m = edit(
        "metadata",
        MINI_INCLUDE,
        &format!("\n[package.metadata.x]\n{MINI_INCLUDE}"),
    );
    assert!(
        matches!(m.manifest(), Err(simid::SimIdError::NoInclude(_))),
        "{:?}",
        m.manifest()
    );
    // A quoted key and an indented one are the same key to cargo.
    let m = edit("quoted", "include = [", "\"include\" = [");
    m.manifest().unwrap();
    let m = edit("single quoted", "include = [", "'include' = [");
    m.manifest().unwrap();
    let m = edit("spaced", "include = [", "  include   = [");
    m.manifest().unwrap();
}

/// Round 3: what a digested source could read that no package list holds is refused, in a tree with
/// no `.git` too: a `#[path]`, an include outside the list or not spelled as a literal, an
/// environment read. Prose and strings that quote them are not code.
#[test]
fn a_source_that_reaches_outside_the_list_is_refused() {
    let cases = [
        "#[path = \"../outside.rs\"] mod o;\n",
        "#[cfg_attr(unix, path = \"../outside.rs\")] mod o;\n",
        "const B: &[u8] = include_bytes!(\"../data/x\");\n",
        "const S: &str = include_str!(\"../data/x\");\n",
        "include!(\"../outside.rs\");\n",
        "const B: &[u8] = core::include_bytes!(\"../data/x\");\n",
        "const B: &[u8] = include_bytes ! ( \"../data/x\" );\n",
        "const B: &[u8] = include_bytes!(concat!(\"a\", \"b\"));\n",
        "const B: &[u8] = include_bytes!(\"a\\x62\");\n",
        "const E: &str = env!(\"X\");\n",
        "const E: Option<&str> = option_env!(\"X\");\n",
        // A char literal of a quote must not open a string that hides what follows.
        "const C: char = '\"'; const E: &str = env!(\"X\");\n",
        "const D: u8 = b'\"'; const E: &str = env!(\"X\");\n",
        // Prefixed raw strings, where a backslash is not an escape: read as plain strings, these
        // would hide the macro after them.
        "pub const A: &[u8] = br\"\\\"; pub const E: &str = env!(\"X\"); // \"\n",
        "pub const A: &core::ffi::CStr = cr\"\\\"; pub const E: &str = env!(\"X\"); // \"\n",
        "pub const A: &[u8] = br#\"x\"y\"#; pub const E: &str = env!(\"X\"); // \"\n",
        // A multi-byte char literal, then a quote's.
        "pub const A: [char; 2] = ['\u{e9}', '\"']; pub const E: &str = env!(\"X\"); // \"\n",
        // Its closing quote, read as a one-byte char's, would pair with the next and open a string.
        "pub fn f(c: char) -> &'static str { match c { '\u{e9}'|'\"' => env!(\"X\"), _ => \"\" } }\n",
        // An escaped char literal of a quote.
        "pub const C: char = '\\\"'; pub const E: &str = env!(\"X\");\n",
        // A block comment's nesting: this one ends before the macro.
        "/* /* */ */ pub const E: &str = env!(\"X\");\n",
        // Above the crate's root and back in is outside it.
        "const B: &[u8] = include_bytes!(\"../../src/lib.rs\");\n",
        // An inner attribute, and one with brackets nested before the path.
        "#![path = \"../outside.rs\"]\n",
        "#[cfg_attr(all(), rustfmt::skip[a], path = \"../outside.rs\")] pub mod o;\n",
    ];
    for (i, code) in cases.iter().enumerate() {
        let m = Mini::new(&format!("reach {i}"), ATTRS);
        m.write("crates/netcore-sim/src/lib.rs", code);
        assert!(
            matches!(m.manifest(), Err(simid::SimIdError::CompileInput(_))),
            "{code}: {:?}",
            m.manifest()
        );
        let m = Mini::new(&format!("reach base {i}"), ATTRS);
        m.write("crates/netcore-base/src/lib.rs", code);
        assert!(
            matches!(m.manifest(), Err(simid::SimIdError::CompileInput(_))),
            "in a dependency: {code}"
        );
    }
    for (i, code) in [
        "// include!(\"../outside.rs\"); #[path = \"x\"]\n",
        "/* env!(\"X\") /* nested include_bytes!(\"y\") */ */\n",
        "/// `include_str!(\"../x\")`\npub fn a() {}\n",
        "pub const S: &str = \"include!(\\\"x\\\") #[path = \\\"y\\\"]\";\n",
        "pub const S: &str = r#\"env!(\"X\")\"#;\n",
        // A raw string holding a quote: read as a plain one, the macro after it would surface.
        "pub const S: &str = r#\"a\" env!(\"X\") \"#;\n",
        "pub const C: char = '\"'; pub const D: u8 = b'\"';\n",
        "pub fn f<'a>(x: &'a str) -> &'a str { x }\n",
        "pub fn my_include() {}\nmod env { pub fn path() {} }\n",
        "macro_rules! my_include { () => {} }\nmy_include!();\n",
        // A plain identifier named include is not a macro's invocation.
        "pub struct S { pub include: u8, pub include_str: u8, pub include_bytes: u8 }\n",
        "pub fn f(include: u8) -> u8 { include }\n",
        // A block comment that nests: the macro is still inside it.
        "/* /* */ pub const E: &str = env!(\"X\"); */\n",
        // A string's escaped quote: the macro is still inside it.
        "pub const S: &str = \"a\\\" env!(\\\"X\\\") b\";\n",
        // An attribute named for a path, which is not `path`.
        "#[doc_path = \"x\"] pub fn g() {}\n",
        // An identifier ending in r before a string is not a raw string: this is lexical, and need
        // not compile.
        "m!(letter\"a\\\" env!(\\\"X\\\") b\");\n",
    ]
    .iter()
    .enumerate()
    {
        let m = Mini::new(&format!("prose {i}"), ATTRS);
        m.write("crates/netcore-sim/src/lib.rs", code);
        assert!(m.manifest().is_ok(), "{code}: {:?}", m.manifest());
    }
    // An include of a packaged file is digested, so it stays, and its bytes move the id.
    let m = Mini::new("in list", ATTRS);
    m.write(
        "crates/netcore-sim/src/lib.rs",
        "pub const B: &[u8] = include_bytes!(\"../src/data/x.bin\");\n",
    );
    fs::create_dir_all(m.root.join("crates/netcore-sim/src/data")).unwrap();
    m.write("crates/netcore-sim/src/data/x.bin", "one");
    let first = m.id();
    m.write("crates/netcore-sim/src/data/x.bin", "two");
    assert_ne!(first, m.id());
    // And one whose target is gone is refused, not read as outside the question.
    fs::remove_file(m.root.join("crates/netcore-sim/src/data/x.bin")).unwrap();
    assert!(matches!(
        m.manifest(),
        Err(simid::SimIdError::CompileInput(_))
    ));
}

/// Round 2: every digested package declares its packaged files, or the list depends on `.git`.
/// Any package, not two named ones.
#[test]
fn a_digested_package_with_no_include_is_refused() {
    let no_include = |krate: &str| {
        let m = Mini::new("no include", ATTRS);
        let path = format!("crates/{krate}/Cargo.toml");
        let text = fs::read_to_string(m.root.join(&path)).unwrap();
        assert!(text.contains(MINI_INCLUDE));
        m.write(&path, &text.replace(MINI_INCLUDE, ""));
        let e = m.manifest();
        assert!(
            matches!(&e, Err(simid::SimIdError::NoInclude(s)) if s.contains(krate)),
            "{krate}: {e:?}"
        );
    };
    no_include("netcore-sim");
    no_include("netcore-base");
    // A commented-out include is not one.
    let m = Mini::new("commented", ATTRS);
    let path = "crates/netcore-base/Cargo.toml";
    let text = fs::read_to_string(m.root.join(path)).unwrap();
    m.write(path, &text.replace("include = [", "# include = ["));
    assert!(matches!(m.manifest(), Err(simid::SimIdError::NoInclude(_))));
}

/// Review C5, by the row: a registry dependency with no checksum in the lock is unpinned, typed.
#[test]
fn a_registry_dependency_with_no_checksum_is_refused() {
    let lock = lock_entries(
        "[[package]]\nname = \"pinned\"\nversion = \"1.0.0\"\nsource = \"registry+x\"\nchecksum = \"abc\"\n\n\
         [[package]]\nname = \"unpinned\"\nversion = \"1.0.0\"\nsource = \"registry+x\"\n\n\
         [[package]]\nname = \"blank\"\nversion = \"1.0.0\"\nsource = \"registry+x\"\nchecksum = \"\"\n",
    );
    assert_eq!(
        simid::registry_row("pinned", "1.0.0", "a", &lock).unwrap(),
        "dep pinned 1.0.0 registry+x abc [a]"
    );
    for (name, version) in [
        ("unpinned", "1.0.0"),
        ("blank", "1.0.0"),
        ("absent", "1.0.0"),
        ("pinned", "2.0.0"),
    ] {
        assert!(
            matches!(
                simid::registry_row(name, version, "", &lock),
                Err(simid::SimIdError::NoChecksum(_))
            ),
            "{name} {version}"
        );
    }
}

/// Round 2, by the JSON: a registry package reaches the tool only through `cargo metadata`, and no
/// workspace here has one to spare, so its build script is read at the row.
#[test]
fn a_package_is_refused_by_its_targets_and_dependency_kinds() {
    let clean = serde_json::json!({"name": "x", "version": "1.0.0",
        "targets": [{"kind": ["lib"]}], "dependencies": [{"name": "y", "kind": null}, {"name": "z", "kind": "dev"}]});
    assert_eq!(simid::compile_input(&clean), None);
    let script = serde_json::json!({"name": "x", "version": "1.0.0",
        "targets": [{"kind": ["lib"]}, {"kind": ["custom-build"]}], "dependencies": []});
    assert!(simid::compile_input(&script).is_some());
    let build_dep = serde_json::json!({"name": "x", "version": "1.0.0",
        "targets": [{"kind": ["lib"]}], "dependencies": [{"name": "y", "kind": "build"}]});
    assert!(simid::compile_input(&build_dep).is_some());
}

/// Review D: a byte-exact file, marked root-relatively or by `binary`, digests its bytes: an LF and a
/// CRLF of it are different ids.
#[test]
fn a_byte_exact_file_keeps_its_line_endings_in_the_id() {
    for attr in [
        "crates/netcore-sim/src/map.bin -text\n",
        "crates/netcore-sim/src/map.bin binary\n",
        "*.bin -text\n",
        "*.bin binary\n",
    ] {
        let m = Mini::new("exact", &format!("{ATTRS}{attr}"));
        m.write_bytes("crates/netcore-sim/src/map.bin", b"a\nb");
        let lf = m.id();
        m.write_bytes("crates/netcore-sim/src/map.bin", b"a\r\nb");
        assert_ne!(lf, m.id(), "{attr}");
    }
    // And an unmarked file is normalised.
    let m = Mini::new("text", ATTRS);
    m.write_bytes("crates/netcore-sim/src/map.txt", b"a\nb");
    let lf = m.id();
    m.write_bytes("crates/netcore-sim/src/map.txt", b"a\r\nb");
    assert_eq!(lf, m.id());
}

/// Review D: a line this tool does not read, which sets or unsets `text`, is refused, typed. It
/// never guesses, because the wrong guess is two contents with one id.
#[test]
fn an_attribute_shape_the_tool_does_not_read_is_refused() {
    for attr in [
        "map.bin -text\n",
        "/crates/netcore-sim/src/map.bin -text\n",
        "crates/netcore-sim/src/*.bin -text\n",
        "crates/netcore-sim/** -text\n",
        "*.bin -text\n*.bin text\n",
        "*.rs text\n",
        "*.bin !text\n",
        "*.rs text=auto\n",
        "*data -text\n",
        "*.b?n -text\n",
        "*.a/b -text\n",
        "*.bin -crlf\n",
        "*.bin crlf\n",
        "*.bin !crlf\n",
        "*.bin crlf=input\n",
        "*.bin eol=crlf\n",
        "\"crates/netcore-sim/src/map.bin\" -text\n",
        "\"*.bin\" -text\n",
        "[attr]exact -text\n",
        "[attr]exact diff=rust\n",
        "*.bin -text\n* text=auto eol=lf\n",
    ] {
        let m = Mini::new("refused", &format!("{ATTRS}{attr}"));
        let e = m.manifest().unwrap_err();
        assert!(matches!(e, simid::SimIdError::Attributes(_)), "{attr}: {e}");
    }
    // A line that has nothing to do with `text` is not this tool's concern.
    let m = Mini::new("other", &format!("{ATTRS}*.rs diff=rust\n"));
    assert!(m.manifest().is_ok());
    // A .gitattributes inside a digested crate would override the root's, unread.
    let m = Mini::new("nested", ATTRS);
    m.write("crates/netcore-sim/src/.gitattributes", "** binary\n");
    assert!(matches!(
        m.manifest(),
        Err(simid::SimIdError::Attributes(_))
    ));
    // And so would one anywhere between the root and a crate, which git reads too.
    let m = Mini::new("between", ATTRS);
    m.write("crates/.gitattributes", "netcore-sim/src/map.bin -text\n");
    assert!(matches!(
        m.manifest(),
        Err(simid::SimIdError::Attributes(_))
    ));
    let m = Mini::new("nested base", ATTRS);
    m.write("crates/netcore-base/.gitattributes", "** binary\n");
    assert!(matches!(
        m.manifest(),
        Err(simid::SimIdError::Attributes(_))
    ));
}

/// Review J: an edition inherited from the workspace is digested, for the crate and its path
/// dependency, though the crate's manifest does not change. Red: both ids stayed put.
#[test]
fn a_workspace_edition_moves_the_id() {
    let m = Mini::new("edition", ATTRS);
    let before = m.manifest().unwrap();
    assert!(
        before.contains("crate netcore-sim 0.1.0 edition=2024 "),
        "{before}"
    );
    assert!(
        before.contains("dep netcore-base 0.1.0 path edition=2024 "),
        "{before}"
    );
    m.root_manifest("2021");
    let after = m.manifest().unwrap();
    assert_ne!(digest(&before), digest(&after));
    assert!(
        after.contains("crate netcore-sim 0.1.0 edition=2021 "),
        "{after}"
    );
}

/// Review I: a target-specific dependency enters on every OS, so the id is the same on all.
#[test]
fn a_dependency_of_another_target_is_in_the_manifest() {
    let m = Mini::new("target", ATTRS);
    fs::create_dir_all(m.root.join("crates/other/src")).unwrap();
    m.write("crates/other/src/lib.rs", "pub fn c() {}\n");
    m.write(
        "crates/other/Cargo.toml",
        &format!("[package]\nname = \"other\"\nversion = \"0.1.0\"\nedition.workspace = true\npublish = false\n{MINI_INCLUDE}"),
    );
    let text = fs::read_to_string(m.root.join("crates/netcore-sim/Cargo.toml")).unwrap();
    let cfg = if cfg!(windows) {
        "cfg(unix)"
    } else {
        "cfg(windows)"
    };
    m.write(
        "crates/netcore-sim/Cargo.toml",
        &format!("{text}\n[target.'{cfg}'.dependencies]\nother = {{ path = \"../other\", version = \"0.1.0\" }}\n"),
    );
    m.write(
        "Cargo.toml",
        "[workspace]\nresolver = \"3\"\nmembers = [\"crates/netcore-sim\", \"crates/netcore-base\", \"crates/other\"]\n\n[workspace.package]\nedition = \"2024\"\n",
    );
    m.lock();
    let text = m.manifest().unwrap();
    assert!(text.contains("\ndep other 0.1.0 path "), "{text}");
}

/// Review I: a package reached twice, with a dependency of its own, is what `cargo tree` marks `(*)`
/// without `--no-dedupe`. It reads clean, and enters once.
#[test]
fn a_dependency_reached_twice_enters_once() {
    let m = Mini::new("diamond", ATTRS);
    for (name, deps) in [("leaf", ""), ("other", "base")] {
        fs::create_dir_all(m.root.join(format!("crates/{name}/src"))).unwrap();
        m.write(&format!("crates/{name}/src/lib.rs"), "pub fn c() {}\n");
        let dep = if deps.is_empty() {
            String::new()
        } else {
            "\n[dependencies]\nnetcore-base = { path = \"../netcore-base\", version = \"0.1.0\" }\n"
                .to_string()
        };
        m.write(
            &format!("crates/{name}/Cargo.toml"),
            &format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition.workspace = true\npublish = false\n{MINI_INCLUDE}{dep}"),
        );
    }
    for (krate, dep) in [("netcore-base", "leaf"), ("netcore-sim", "other")] {
        let path = format!("crates/{krate}/Cargo.toml");
        let text = fs::read_to_string(m.root.join(&path)).unwrap();
        let sep = if text.contains("[dependencies]") {
            ""
        } else {
            "\n[dependencies]\n"
        };
        m.write(
            &path,
            &format!("{text}{sep}{dep} = {{ path = \"../{dep}\", version = \"0.1.0\" }}\n"),
        );
    }
    m.write(
        "Cargo.toml",
        "[workspace]\nresolver = \"3\"\nmembers = [\"crates/netcore-sim\", \"crates/netcore-base\", \"crates/other\", \"crates/leaf\"]\n\n[workspace.package]\nedition = \"2024\"\n",
    );
    m.lock();
    let text = m.manifest().unwrap();
    assert_eq!(text.matches("\ndep netcore-base ").count(), 1, "{text}");
    assert_eq!(text.matches("\ndep leaf ").count(), 1, "{text}");
    assert_eq!(text.matches("\ndep other ").count(), 1, "{text}");
}

/// SPEC §4.12's own test (review L): a whole checkout with CRLF on every text file, in a path with a
/// space and no `.git`, gives the same manifests as this tree.
#[test]
fn a_checkout_that_converts_line_endings_gives_the_same_ids() {
    fn copy(from: &Path, to: &Path, converted: &mut u32) {
        fs::create_dir_all(to).unwrap();
        for entry in fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let (src, dst) = (entry.path(), to.join(entry.file_name()));
            if entry.file_type().unwrap().is_dir() {
                copy(&src, &dst, converted);
                continue;
            }
            let bytes = fs::read(&src).unwrap();
            if bytes.contains(&0) || bytes.contains(&b'\r') {
                fs::write(&dst, &bytes).unwrap();
                continue;
            }
            let text = String::from_utf8_lossy(&bytes).replace('\n', "\r\n");
            *converted += u32::from(text.contains('\r'));
            fs::write(&dst, text).unwrap();
        }
    }
    let tree = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("sim id crlf checkout {}", std::process::id()));
    let _ = fs::remove_dir_all(&tree);
    fs::create_dir_all(&tree).unwrap();
    let mut converted = 0;
    for f in [
        "Cargo.toml",
        "Cargo.lock",
        ".gitattributes",
        "rust-toolchain.toml",
    ] {
        let text = fs::read_to_string(root().join(f))
            .unwrap()
            .replace('\n', "\r\n");
        fs::write(tree.join(f), text).unwrap();
    }
    copy(&root().join("crates"), &tree.join("crates"), &mut converted);
    assert!(converted > 30, "converted {converted} files");
    let sim = fs::read(tree.join("crates/netcore-sim/src/arena.rs")).unwrap();
    assert!(sim.windows(2).any(|w| w == b"\r\n"), "the copy has CRLF");
    for name in ["arena", "tictactoe"] {
        let here = manifest(&root(), "netcore-sim", name, &cargo()).unwrap();
        let there = manifest(&tree, "netcore-sim", name, &cargo()).unwrap();
        assert_eq!(here, there, "{name}");
    }
    let _ = fs::remove_dir_all(&tree);
}

/// Review I: each shape `cargo tree` prints, and the refusals.
#[test]
fn each_tree_line_shape_is_read_or_refused_typed() {
    let abs = if cfg!(windows) {
        "D:\\x y\\m"
    } else {
        "/x y/m"
    };
    let tree = |line: &str| parse_tree_line(line);
    let row = tree(&format!("m v0.1.0 (proc-macro) ({abs})|b,a")).unwrap();
    assert_eq!(
        row,
        (
            "m".to_string(),
            "0.1.0".to_string(),
            true,
            "a,b".to_string()
        )
    );
    assert_eq!(
        tree("reg v1.2.3 (proc-macro)|").unwrap(),
        ("reg".to_string(), "1.2.3".to_string(), false, String::new())
    );
    assert_eq!(
        tree(&format!("m v0.1.0 ({abs})|")).unwrap(),
        ("m".to_string(), "0.1.0".to_string(), true, String::new())
    );
    let refused = |line: &str| matches!(tree(line), Err(simid::SimIdError::Tree(_)));
    assert!(refused("x v1.0.0|a,b (*)"), "the dedupe marker");
    assert!(
        refused("x v1.0.0 (*)|"),
        "the dedupe marker, before the bar"
    );
    assert!(
        refused("x v1.0.0 (https://example.invalid/r?rev=1#abc)|"),
        "a git source"
    );
    assert!(refused("x v1.0.0 (registry `other`)|"), "another registry");
    assert!(refused("no bar here"));
    assert!(refused("noversion|"));
}
