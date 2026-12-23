//! The host-independent budgets record (M2-WP11 A; `docs/m2/design/budgets.md`): every
//! number in budgets.md §1–§4 and SPEC §5's part-A rows comes from `netcore_dst::budgets`,
//! which computes bytes, counts and work units from the real codecs and configurations, so
//! the whole record runs in the normal suite and must equal
//! `docs/m2/baselines/budgets-v1.txt` byte for byte. `tools/ci/budgets.sh write` rewrites
//! the record (`NETCORE_BUDGETS_WRITE=1`); a deliberate change rewrites it in the same
//! commit.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test harness: a failed expectation is the test failing"
)]

use std::path::PathBuf;

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(repo().join(rel))
        .unwrap_or_else(|e| panic!("{rel}: {e}"))
        .replace("\r\n", "\n")
}

/// C19's shard share at the default `max_identities`, as the shard reserves it (fix round 1, K).
fn shard_share(capacity: u32) -> Option<u64> {
    let identities = capacity.checked_mul(netcore_server::alloc_agent::IDENTITIES_PER_SLOT)?;
    netcore_server::shard::shard_share_bytes(capacity, identities).ok()
}

#[test]
fn the_record_matches() {
    let record = netcore_dst::budgets::record(&shard_share).unwrap();
    let path = repo().join("docs/m2/baselines/budgets-v1.txt");
    if std::env::var_os("NETCORE_BUDGETS_WRITE").is_some() {
        std::fs::write(&path, &record).unwrap();
        eprintln!("wrote {}", path.display());
    }
    print!("{record}");
    assert_eq!(
        read("docs/m2/baselines/budgets-v1.txt"),
        record,
        "the record drifted: rerun tools/ci/budgets.sh write and review the diff"
    );
}

/// SPEC §5's part-A rows and budgets.md carry the record's summary lines verbatim, so the
/// documents cannot drift from the computation.
#[test]
fn spec_and_budgets_md_carry_the_summary() {
    let spec = read("docs/SPEC.md");
    let doc = read("docs/m2/design/budgets.md");
    let lines = netcore_dst::budgets::spec_lines().unwrap();
    assert_eq!(lines.len(), 4);
    for line in &lines {
        assert!(spec.contains(line.as_str()), "SPEC §5 lacks: {line}");
        assert!(doc.contains(line.as_str()), "budgets.md lacks: {line}");
    }
}

/// The rule's text, the rulings' clauses and the derived figures, in each document that states
/// them, so reweighting or a stray edit cannot leave one behind (review C6).
#[test]
fn the_documents_carry_the_rule_and_the_rulings() {
    for (path, text) in netcore_dst::budgets::document_pins().unwrap() {
        assert!(read(path).contains(text.as_str()), "{path} lacks: {text}");
    }
}

/// The AEAD rule is derived from the committed cost record, at every length: its per-datagram
/// term is the least that holds 0.915 ns/wu over the record, and no other quarter-wu slope gives
/// a smaller L32 tick, on time or all-burst (budgets.md §3.1).
#[test]
fn the_aead_rule_is_the_least_that_covers_the_record() {
    use netcore_dst::budgets::{
        AEAD_RULE, AEAD_WU_PER_4_BYTES, AEAD_WU_PER_DATAGRAM, AeadRule, PLAINTEXT_CEILING,
        arena_l32_under, least_per_datagram, parse_aead_cost,
    };
    let text = read("docs/m2/baselines/aead-cost-v1.csv");
    assert!(
        text.contains("dirty_paths=0"),
        "the record was measured on a dirty tree"
    );
    assert!(
        text.contains("\n# rounds=5 "),
        "the record is the median of five sweeps"
    );
    let rec = parse_aead_cost(&text).unwrap();
    let lens: Vec<u64> = rec.rows.iter().map(|r| r.len).collect();
    assert_eq!(lens, (0..=PLAINTEXT_CEILING).collect::<Vec<u64>>());
    assert_eq!(
        least_per_datagram(&rec.rows, AEAD_WU_PER_4_BYTES)
            .unwrap()
            .0,
        AEAD_WU_PER_DATAGRAM
    );
    let (chosen, _, _) = arena_l32_under(AEAD_RULE).unwrap();
    for k in (1..=16).filter(|k| *k != AEAD_WU_PER_4_BYTES) {
        let (f, _) = least_per_datagram(&rec.rows, k).unwrap();
        let (w, _, _) = arena_l32_under(AeadRule {
            per_datagram: f,
            per_4_bytes: k,
        })
        .unwrap();
        assert!(
            w.on_time_tick > chosen.on_time_tick,
            "{k} wu per 4 B, on time"
        );
        assert!(
            w.worst_tick > chosen.worst_tick,
            "{k} wu per 4 B, all-burst"
        );
    }
}

/// The record names the crates it measured, and they are the locked ones, in both workspaces,
/// and only those: a second poly1305 coexisting in a lockfile would also fail. A dependency bump
/// can move the sawtooth or drop the backend setting's effect, so it must re-measure: **editing
/// the `# crates:` line to pass this test is not the fix; re-run tools/ci/aead-cost.sh** (budgets.md
/// §3.1; review C1).
#[test]
fn the_aead_cost_records_name_the_locked_crates() {
    for record in [
        "docs/m2/baselines/aead-cost-v1.csv",
        "docs/m2/baselines/aead-cost-sibling-busy-v1.csv",
    ] {
        let rec = netcore_dst::budgets::parse_aead_cost(&read(record)).unwrap();
        let names: Vec<&str> = rec.crates.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            ["poly1305", "chacha20", "chacha20poly1305"],
            "{record}"
        );
        for lockfile in ["Cargo.lock", "fuzz/Cargo.lock"] {
            let lock = read(lockfile);
            for (name, version) in &rec.crates {
                let entry = format!("name = \"{name}\"\n");
                assert_eq!(
                    lock.matches(&entry).count(),
                    1,
                    "{lockfile} has {name} other than once: {record} measured one version"
                );
                assert!(
                    lock.contains(&format!("{entry}version = \"{version}\"\n")),
                    "{name} is not {version} in {lockfile}: re-measure with tools/ci/aead-cost.sh, \
                     and recheck the --cfg in .cargo/config.toml against the new release"
                );
            }
        }
    }
}

/// budgets.md §3.3's tick table and its slow-mode figure are what the committed cost record
/// gives, so neither the record nor the document can move alone (review V5).
#[test]
fn the_tick_figures_come_from_the_cost_records() {
    use netcore_dst::budgets::{arena_tick_table, arena_tick_times, parse_aead_cost};
    let doc = read("docs/m2/design/budgets.md");
    let rec = parse_aead_cost(&read("docs/m2/baselines/aead-cost-v1.csv")).unwrap();
    for line in arena_tick_table(&rec.rows).unwrap() {
        assert!(doc.contains(line.as_str()), "budgets.md lacks: {line}");
    }
    let t = arena_tick_times(&rec.rows).unwrap();
    let slow = format!(
        "**about {} µs if the whole AEAD runs in C12's slow mode** (×1.44 on its {} µs",
        t.on_time_slow_mode, t.on_time_aead
    );
    assert!(doc.contains(&slow), "budgets.md lacks: {slow}");
    let text = read("docs/m2/baselines/aead-cost-sibling-busy-v1.csv");
    assert!(
        text.contains(" sibling=busy"),
        "the record says its sibling was busy"
    );
    assert!(text.contains("dirty_paths=0"), "measured on a clean tree");
    let busy = arena_tick_times(&parse_aead_cost(&text).unwrap().rows).unwrap();
    let line = format!(
        "**{} µs with a busy SMT sibling** (`docs/m2/baselines/aead-cost-sibling-busy-v1.csv`: this bench looping on logical CPU 3, the AEAD's {} µs becoming {} µs",
        busy.on_time, t.on_time_aead, busy.on_time_aead
    );
    assert!(doc.contains(&line), "budgets.md lacks: {line}");
}

/// Wall-clock, informative (SPEC §5: timing is tracked, never gated; part B calibrates on
/// the §9.1 host): the real ballast codec's one-shot encode at both K6 sizes, which answers
/// resilience.md §6's open question, and the per-class time of a work unit on this machine.
/// Run in release with `--ignored --nocapture`; `tools/ci/budgets.sh` prints it unrecorded.
#[test]
#[ignore = "wall-clock: run in release with --ignored --nocapture"]
#[allow(
    clippy::cast_precision_loss,
    clippy::indexing_slicing,
    reason = "timing report: f64 ratios of small counts"
)]
fn ballast_timing() {
    use std::hint::black_box;
    use std::time::Instant;

    use netcore_base::codec::{Reader, Writer};
    use netcore_base::hash::fnv1a32;
    use netcore_dst::ballast::{Ballast, arena_step_wu};
    use netcore_sim::arena::Arena;
    use netcore_sim::{PlayerCount, Simulation, StateCodec, Tick};

    const TICK_NS: f64 = 200_000.0;
    fn median_ns(rounds: usize, reps: usize, mut f: impl FnMut()) -> f64 {
        let mut v: Vec<f64> = (0..rounds)
            .map(|_| {
                let t = Instant::now();
                for _ in 0..reps {
                    f();
                }
                t.elapsed().as_nanos() as f64 / reps as f64
            })
            .collect();
        v.sort_by(f64::total_cmp);
        v[v.len() / 2]
    }

    println!("## ballast codec, one shot, median of 31 (wall-clock, this machine; informative)");
    let (k6, _) = netcore_dst::budgets::k6_ballast().unwrap();
    let small = Ballast::for_max_len(netcore_dst::budgets::BALLAST_SMALL_BYTES).unwrap();
    let mut per_byte_encode = 0.0;
    for (name, sim, reps) in [("ballast-64k", small, 200), ("ballast-k6", k6, 10)] {
        let state = sim.create_widest(1).unwrap();
        let codec = sim.state_codec();
        let mut buf = vec![0_u8; codec.max_len()];
        let enc = median_ns(31, reps, || {
            let mut w = Writer::new(&mut buf);
            codec.encode(black_box(&state), &mut w).unwrap();
            black_box(w.len());
        });
        let len = {
            let mut w = Writer::new(&mut buf);
            codec.encode(&state, &mut w).unwrap();
            w.len()
        };
        let hash = median_ns(31, reps, || {
            black_box(fnv1a32(black_box(&buf[..len])));
        });
        let dec = median_ns(31, reps, || {
            let mut r = Reader::new(black_box(&buf[..len]));
            black_box(codec.decode(&mut r).unwrap());
        });
        per_byte_encode = enc / len as f64;
        println!(
            "{name} ({len} B): encode {:.0} us ({:.0}% of the 0.2 ms tick), + FNV-1a {:.0} us = {:.0}%; decode {:.0} us",
            enc / 1e3,
            enc / TICK_NS * 100.0,
            hash / 1e3,
            (enc + hash) / TICK_NS * 100.0,
            dec / 1e3
        );
    }
    let quarter_bytes = 0.25 * TICK_NS / per_byte_encode;
    println!(
        "encode alone fits the 25% per-tick share up to about {:.0} KiB on this machine",
        quarter_bytes / 1024.0
    );

    println!("## work-unit classes, ns per wu on this machine (part B calibrates on §9.1)");
    let src: Vec<u8> = (0..1 << 20).map(|i: u32| (i * 131 % 251) as u8).collect();
    let mut dst = vec![0_u8; 1 << 20];
    let fnv = median_ns(31, 20, || {
        black_box(fnv1a32(black_box(&src)));
    }) / (1 << 20) as f64;
    let copy = median_ns(31, 50, || {
        dst.copy_from_slice(black_box(&src));
        black_box(&dst);
    }) / (1 << 20) as f64;
    let arena = Arena::new();
    let players = PlayerCount::new(32).unwrap();
    let mut s = arena.create(1, players).unwrap();
    let inputs = vec![arena.neutral_input(); 32];
    let mut t = 0_u32;
    let step = median_ns(31, 20_000, || {
        arena
            .step(
                black_box(&mut s),
                &inputs,
                Tick::new(t % 1_000_000).unwrap(),
                &mut netcore_sim::Meter::new(u64::MAX),
            )
            .unwrap();
        t = t.wrapping_add(1);
    });
    println!(
        "pass (FNV-1a): {fnv:.3} ns/wu; pass (ballast encode): {per_byte_encode:.3} ns/wu; copy: {:.3} ns/wu ({copy:.4} ns/B, 16 B per wu); arena step (32 players, {} wu): {:.3} ns/wu",
        copy * 16.0,
        arena_step_wu(32),
        step / arena_step_wu(32) as f64
    );
}

/// §1.3's row for `name` carries what C19 reserves and the sessions per shard.
fn section_1_3_holds(doc: &str, rows: &[(&str, u64, u64)]) -> Result<(), String> {
    for (name, allocation, sessions) in rows {
        let row = doc
            .lines()
            .find(|l| l.starts_with(&format!("| {name} |")))
            .ok_or(format!("no §1.3 row for {name}"))?;
        let bytes = format!("| {} B |", netcore_dst::budgets::grouped(*allocation));
        let count = format!("| {sessions} |");
        if !row.contains(&bytes) || !row.contains(&count) {
            return Err(format!("{name}: {row} lacks {bytes} or {count}"));
        }
    }
    Ok(())
}

/// The pin's own controls: it reads a right row, and refuses a stale one.
#[test]
fn the_section_1_3_pin_reads_a_row_and_refuses_a_stale_one() {
    let rows = [("arena L32", 7_008_583, 76)];
    let good = "| arena L32 | 212,573 B | 6,928,071 B | 0 | 7,008,583 B | 76 |\n";
    assert_eq!(section_1_3_holds(good, &rows), Ok(()));
    assert!(section_1_3_holds(good, &[("arena L32", 7_008_584, 76)]).is_err());
    assert!(section_1_3_holds(good, &[("arena L32", 7_008_583, 75)]).is_err());
    assert!(section_1_3_holds("", &rows).is_err());
}

/// budgets.md §1.3 against the record (review P).
#[test]
fn budgets_md_section_1_3_carries_the_record() {
    let rows = netcore_dst::budgets::memory_figures(&shard_share).unwrap();
    section_1_3_holds(&read("docs/m2/design/budgets.md"), &rows).unwrap();
}

/// The number after `C19 reserves` on the record's line starting `row:`.
fn c19_reserves(record: &str, row: &str) -> u64 {
    let line = record
        .lines()
        .find(|l| l.starts_with(&format!("{row}:")) && l.contains("C19 reserves "))
        .unwrap_or_else(|| panic!("no row {row}"));
    let at = line.find("C19 reserves ").unwrap() + "C19 reserves ".len();
    line[at..]
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == ',')
        .filter(char::is_ascii_digit)
        .collect::<String>()
        .parse()
        .unwrap()
}

/// Fix round 1, K (review SC10): what the record says C19 reserves for R32 and R64 is what the shard
/// reserves for that allocation, `Sizing::total_bytes` through the catalogue entry, so the record's
/// sessions per shard are the shard's own.
#[test]
fn the_records_c19_reserves_is_the_shards_sizing() {
    use std::num::NonZeroU32;

    use netcore_replication::server::ServerConfig;
    use netcore_server::session::{
        ReplicationHost, ReplicationParams, SessionParams, SimHost, Terms,
    };
    use netcore_sim::arena_replicated::{ArenaGame, ArenaOptions};

    let record = read("docs/m2/baselines/budgets-v1.txt");
    for (row, players, entities) in [("R32", 32_u32, 500_u32), ("R64", 64, 2_000)] {
        let game = ArenaGame::new(ArenaOptions {
            pickups: entities - players,
            moving_pickups: true,
            interest_radius_mm: None,
        })
        .unwrap();
        let params = SessionParams::Replication(ReplicationParams {
            base: ServerConfig::new(),
            max_world_entities: entities,
            max_players: players,
            max_game_entities: entities,
            grace_ms: 10_000,
            max_identities: None,
            identity_records: None,
        });
        let terms = Terms {
            slice_bytes: NonZeroU32::new(1_000).unwrap(),
        };
        let sized = ReplicationHost::new(game)
            .size(&params, &terms)
            .unwrap()
            .total_bytes()
            .unwrap();
        assert_eq!(c19_reserves(&record, row), sized, "{row}");
    }
}

/// Review IJKL-2 (M2-WP19 fix round 2): the record's three L32 "C19 reserves" rows are what the shard
/// reserves (`LockstepHost::size(..).total_bytes()`), at the record's own L32 parameters and slice:
/// a change that grows the shard's lockstep sizing, or the record's, moves this. The arena is not
/// sliced, so its figure is the shard's at any share; the ballasts' slice room is the record's
/// slice's (`l32_slice_bytes`, the least that folds in L32's 30-tick interval). Control: at the
/// development share's slice the shard reserves a different figure for the sliced ballasts, so the
/// pin reads the slice it names.
#[test]
fn the_records_l32_c19_reserves_is_the_shards_sizing() {
    use std::num::{NonZeroU32, NonZeroU64};

    use netcore_dst::ballast::Ballast;
    use netcore_dst::budgets::{BALLAST_SMALL_BYTES, k6_ballast, l32_slice_bytes};
    use netcore_lockstep::server::ServerConfig as LsBase;
    use netcore_lockstep::wire::TickRate;
    use netcore_server::budget::{DEVELOPMENT_FOLD_SHARE_WU, slice_bytes};
    use netcore_server::session::{LockstepHost, LockstepParams, SessionParams, SimHost, Terms};
    use netcore_sim::{PlayerCount, Simulation, arena::Arena};

    fn sized<S: Simulation + Clone + 'static>(sim: S, slice: NonZeroU32) -> u64 {
        let params = SessionParams::Lockstep(LockstepParams {
            base: LsBase::new(PlayerCount::new(32).unwrap(), TickRate::new(60).unwrap(), 1)
                .with_hash_interval(30)
                .unwrap()
                .with_history_ticks(1_024)
                .unwrap(),
            grace_us: 30_000_000,
            input_max_bytes: NonZeroU32::new(1).unwrap(),
            max_identities: None,
            identity_records: None,
        });
        LockstepHost::new(sim)
            .size(&params, &Terms { slice_bytes: slice })
            .unwrap()
            .total_bytes()
            .unwrap()
    }

    let record = read("docs/m2/baselines/budgets-v1.txt");
    let dev = slice_bytes(NonZeroU64::new(DEVELOPMENT_FOLD_SHARE_WU).unwrap()).unwrap();
    let arena = Arena::new();
    let small = Ballast::for_max_len(BALLAST_SMALL_BYTES).unwrap();
    let (big, _) = k6_ballast().unwrap();
    let rows: [(&str, u64, u64); 3] = [
        (
            "L32 arena",
            sized(arena, l32_slice_bytes(&arena).unwrap()),
            sized(arena, dev),
        ),
        (
            "L32 ballast-64k",
            sized(small, l32_slice_bytes(&small).unwrap()),
            sized(small, dev),
        ),
        (
            "L32 ballast-k6",
            sized(big, l32_slice_bytes(&big).unwrap()),
            sized(big, dev),
        ),
    ];
    for (row, at_record_slice, at_dev_slice) in rows {
        assert_eq!(c19_reserves(&record, row), at_record_slice, "{row}");
        if row == "L32 arena" {
            assert_eq!(at_dev_slice, at_record_slice, "the arena is not sliced");
        } else {
            assert_ne!(
                at_dev_slice, at_record_slice,
                "{row}: the slice moved nothing"
            );
        }
    }
}
