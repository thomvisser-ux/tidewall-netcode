//! The AEAD cost record and the charge's derivation (budgets.md §3.1). Run by
//! `tools/ci/aead-cost.sh`, which builds it in release, pins it and supplies the provenance.
//!
//! ```text
//! aead_cost measure --out <csv> [--rounds N]     AEAD_COST_HEADER_[A-D]: provenance lines
//! aead_cost derive <csv>
//! ```
//!
//! **Measure.** For every plaintext length from 0 to the v2 ceiling, `seal_packet` and
//! `open_packet_in_place`, the server's own packet path (the open includes copying the datagram
//! into its work buffer). A batch of calls is timed with one `Instant` pair, sized to about
//! 200 µs, far above the clock's resolution; a round's value is the median of its batches, and
//! the row is the median of the rounds, each a full sweep, so a slow patch of the machine falls
//! in one round. Every length because the cost is a sawtooth (budgets.md §3.1): a sample of
//! lengths can miss its peaks.
//!
//! **Derive.** For each per-byte term, the least per-datagram term that holds the record at or
//! under the class bound, with the row that binds and the L32 ticks that rule gives; then each
//! tick's time summed from the record's rows, with the other classes at their fitted rates.

use std::hint::black_box;
use std::process::ExitCode;
use std::time::Instant;

use netcore_dst::DstError;
use netcore_dst::budgets::{
    AEAD_RULE, AeadRule, PLAINTEXT_CEILING, arena_l32_under, arena_tick_table, arena_tick_times,
    least_per_datagram, parse_aead_cost,
};
use netcore_proto::wire::{Key, SealedType, open_packet_in_place, seal_packet};

const PID: u32 = 0x4d50_0001;
const COUNTER_MASK: u64 = (1 << 52) - 1;
const BATCHES: usize = 31;
const TARGET_BATCH_NS: u128 = 200_000;
const DEFAULT_ROUNDS: usize = 5;

fn median(v: &mut [f64]) -> f64 {
    v.sort_by(f64::total_cmp);
    v.get(v.len() / 2).copied().unwrap_or(f64::NAN)
}

/// The median of a batch's ns per call over [`BATCHES`] batches.
fn bench(mut f: impl FnMut(u64)) -> f64 {
    let mut ctr = 0_u64;
    let mut calls = 16_u64;
    let per_call = loop {
        let t = Instant::now();
        for _ in 0..calls {
            f(ctr);
            ctr = ctr.wrapping_add(1);
        }
        let dt = t.elapsed().as_nanos();
        if dt > TARGET_BATCH_NS / 4 {
            break dt / u128::from(calls);
        }
        calls = calls.saturating_mul(4);
    };
    let n = u64::try_from(TARGET_BATCH_NS / per_call.max(1))
        .unwrap_or(u64::MAX)
        .max(16);
    for _ in 0..n {
        f(ctr);
        ctr = ctr.wrapping_add(1);
    }
    let mut v = [0.0_f64; BATCHES];
    for slot in &mut v {
        let t = Instant::now();
        for _ in 0..n {
            f(ctr);
            ctr = ctr.wrapping_add(1);
        }
        *slot = t.elapsed().as_nanos() as f64 / n as f64;
    }
    median(&mut v)
}

/// One sweep: seal and open per length.
fn sweep(max_len: usize) -> Vec<(f64, f64)> {
    let key = Key::from_bytes([0x33; 32]);
    let mut seal_buf = vec![0x5C_u8; 1_300];
    let mut pristine = vec![0_u8; 1_300];
    let mut work = vec![0_u8; 1_300];
    let mut out = Vec::with_capacity(max_len + 1);
    for len in 0..=max_len {
        let seal = bench(|c| {
            black_box(
                seal_packet(
                    SealedType::Data,
                    PID,
                    c & COUNTER_MASK,
                    &key,
                    &mut seal_buf,
                    len,
                )
                .ok(),
            );
        });
        let Ok(dlen) = seal_packet(SealedType::Data, PID, 7, &key, &mut pristine, len) else {
            return Vec::new();
        };
        let (Some(from), Some(to)) = (pristine.get(..dlen), work.get_mut(..dlen)) else {
            return Vec::new();
        };
        let open = bench(|_| {
            to.copy_from_slice(from);
            black_box(open_packet_in_place(to, PID, &key).ok());
        });
        out.push((seal, open));
    }
    out
}

fn measure(out_path: &str, rounds: usize) -> Result<(), String> {
    let max_len = usize::try_from(PLAINTEXT_CEILING).map_err(|e| e.to_string())?;
    let mut all: Vec<Vec<(f64, f64)>> = Vec::with_capacity(rounds);
    for r in 0..rounds {
        let t = Instant::now();
        let s = sweep(max_len);
        if s.len() != max_len + 1 {
            return Err("seal_packet refused a length".into());
        }
        eprintln!(
            "round {} of {rounds}: {:.0} s",
            r + 1,
            t.elapsed().as_secs_f64()
        );
        all.push(s);
    }
    let mut text = String::from("# netcore-aead-cost/1 (budgets.md 3.1; tools/ci/aead-cost.sh)\n");
    for name in [
        "AEAD_COST_HEADER_A",
        "AEAD_COST_HEADER_B",
        "AEAD_COST_HEADER_C",
        "AEAD_COST_HEADER_D",
    ] {
        let line = std::env::var(name).map_err(|_| format!("{name} is not set"))?;
        text.push_str("# ");
        text.push_str(&line);
        text.push('\n');
    }
    text.push_str(&format!(
        "# rounds={rounds} batches={BATCHES} batch_ns={TARGET_BATCH_NS}\nlen,seal_tenths_ns,open_tenths_ns\n"
    ));
    for len in 0..=max_len {
        let mut seal: Vec<f64> = all.iter().filter_map(|r| r.get(len)).map(|x| x.0).collect();
        let mut open: Vec<f64> = all.iter().filter_map(|r| r.get(len)).map(|x| x.1).collect();
        text.push_str(&format!(
            "{len},{:.0},{:.0}\n",
            median(&mut seal) * 10.0,
            median(&mut open) * 10.0
        ));
    }
    std::fs::write(out_path, text).map_err(|e| e.to_string())
}

fn derive(path: &str) -> Result<(), String> {
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let rec = parse_aead_cost(&text).map_err(|e| e.to_string())?;
    let e = |e: DstError| e.to_string();
    println!("## least per-datagram term, by per-byte term (0.915 ns/wu at every row)");
    println!("wu per 4 B | per datagram | binding row | L32 on-time | L32 all-burst");
    for k in 3..=12 {
        let (f, row) = least_per_datagram(&rec.rows, k).map_err(e)?;
        let (w, _, _) = arena_l32_under(AeadRule {
            per_datagram: f,
            per_4_bytes: k,
        })
        .map_err(e)?;
        println!(
            "{k} | {f} | {} B seal {:.1} open {:.1} ns | {} | {}",
            row.len,
            row.seal_tenths_ns as f64 / 10.0,
            row.open_tenths_ns as f64 / 10.0,
            w.on_time_tick,
            w.worst_tick
        );
    }
    let rule = AEAD_RULE;
    let max_ratio = rec
        .rows
        .iter()
        .filter_map(|r| {
            let wu = rule.wu(r.len).ok()?;
            Some((
                r.seal_tenths_ns.max(r.open_tenths_ns) as f64 / 10.0 / wu as f64,
                r.len,
            ))
        })
        .fold((0.0, 0), |a: (f64, u64), b| if b.0 > a.0 { b } else { a });
    println!(
        "## the rule in the code: {} + {} per 4 B: largest ns/wu {:.4} at {} B over {} lengths",
        rule.per_datagram,
        rule.per_4_bytes,
        max_ratio.0,
        max_ratio.1,
        rec.rows.len()
    );

    println!("## ticks, L32 arena: budgets.md §3.3's table");
    for line in arena_tick_table(&rec.rows).map_err(e)? {
        println!("{line}");
    }
    let t = arena_tick_times(&rec.rows).map_err(e)?;
    println!(
        "on-time AEAD from the rows {} us; the same tick with the AEAD at C12's slow mode (x1.44) {} us",
        t.on_time_aead, t.on_time_slow_mode
    );
    Ok(())
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("measure") => {
            let (mut out, mut rounds) = (None, DEFAULT_ROUNDS);
            let mut it = args.iter().skip(1);
            while let Some(a) = it.next() {
                let v = it.next().ok_or_else(|| format!("{a}: no value"))?;
                match a.as_str() {
                    "--out" => out = Some(v.clone()),
                    "--rounds" => rounds = v.parse().map_err(|_| format!("--rounds {v}"))?,
                    _ => return Err(format!("unknown option {a}")),
                }
            }
            if rounds == 0 {
                return Err("--rounds 0 measures nothing".into());
            }
            measure(&out.ok_or("measure needs --out")?, rounds)
        }
        Some("derive") => derive(args.get(1).ok_or("derive needs a path")?),
        _ => Err("usage: aead_cost measure --out <csv> [--rounds N] | derive <csv>".into()),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("aead_cost: {e}");
            ExitCode::FAILURE
        }
    }
}
