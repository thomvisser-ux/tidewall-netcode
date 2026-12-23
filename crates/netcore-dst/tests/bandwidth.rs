//! The bandwidth record's suite tests (docs/m2/PLAN.md M2-WP5; C17).
//!
//! - The short drift test: a reduced record (two small sessions, two seeds, C1 and C2, a
//!   2 s warm-up and 3 measured seconds) taken twice is identical, and its bytes are pinned
//!   on both OSes. The full record's drift test reruns every seed of
//!   `docs/m2/baselines/bandwidth-v1.json` and is `tools/ci/bandwidth.sh check`, its own
//!   lane: it takes minutes, too long for the pre-push gate.
//! - The control: another seed moves the short record.
//! - The committed record's targets, shares and allowances re-derive from its runs, and
//!   SPEC §5's row and `bandwidth.md` state them per session and direction.
//! - M2SPIKE-ACK, measured: an idle connection at one flush per tick.

use std::num::{NonZeroU64, NonZeroUsize};

use netcore_base::rng::Xoshiro128ss;
use netcore_dst::bandwidth::{
    C1, C2, Method, Provenance, Record, SessionSpec, reference_sessions, take_record,
};
use netcore_dst::network::fnv1a64;
use netcore_dst::{
    ClientLink, ClientModel, Conditions, DstError, Network, NetworkConfig, NodeName, ServerLink,
    ServerModel, TokenRequest, Verdict,
};
use netcore_proto::{ConnId, Time};

mod support;
use support::json::{Jv, parse, read};

fn short_method(seeds: Vec<u32>) -> Method {
    Method {
        warmup_s: 2,
        duration_s: 3,
        seeds,
        conditions: vec![C1, C2],
    }
}

fn short_sessions() -> Vec<SessionSpec> {
    reference_sessions()
        .into_iter()
        .filter(|s| s.id == "L2" || s.id == "R8x100")
        .map(|mut s| {
            // Exercise the target computation on both models.
            s.binding = true;
            s
        })
        .collect()
}

fn short_record(seeds: Vec<u32>) -> Record {
    let provenance = Provenance {
        commit: "test".to_owned(),
        rustc: "test".to_owned(),
        os: "test".to_owned(),
    };
    take_record(
        &short_sessions(),
        &short_method(seeds),
        provenance,
        None,
        NonZeroUsize::new(2).unwrap(),
        |_, _, _, _| {},
    )
    .unwrap()
}

/// The short record's pin (C16 › Determinism, "on both OSes"): checked on Windows and in
/// the WSL leg. A deliberate change to any stack's bytes or timing, the drivers, or the
/// record's format moves it; update it in the same commit, with the full record.
const SHORT_RECORD_DIGEST: u64 = 0xf594_a81f_36d7_57c9;

#[test]
fn the_short_record_is_identical_twice_and_pinned() {
    let a = short_record(vec![1, 2]).to_json().unwrap();
    let b = short_record(vec![1, 2]).to_json().unwrap();
    assert_eq!(a, b, "two takes of one record differ");
    let digest = fnv1a64(0xcbf2_9ce4_8422_2325, a.as_bytes());
    eprintln!("short record: {} bytes, digest {digest:#018x}", a.len());
    assert!(a.contains("\"target\""), "the targets were computed");
    assert_eq!(digest, SHORT_RECORD_DIGEST, "the short record moved:\n{a}");
}

#[test]
fn another_seed_moves_the_short_record() {
    let a = short_record(vec![1]).to_json().unwrap();
    let b = short_record(vec![3]).to_json().unwrap();
    // The seed is in the record; compare the measurements only.
    let strip = |s: &str| {
        s.replace("\"seed\": 3", "\"seed\": 1")
            .replace("[3]", "[1]")
    };
    assert_ne!(strip(&a), strip(&b), "C2's loss draws see the seed");
}

// ---- the committed record, re-derived ------------------------------------------------------

/// A target as the record states it, or as its runs give it.
#[derive(Debug, PartialEq, Eq)]
struct Derived {
    kbit: i128,
    max_p99: i128,
    condition: String,
    seed: i128,
    pps: i128,
    share_ppm: i128,
    allowance_mb: i128,
    allowance_rounded_mb: i128,
}

/// Re-derives one binding session's target in one direction from its runs (PLAN §2.1 ›
/// Target rule; C17 › target), independently of `netcore_dst::bandwidth`.
fn derive(session: &Jv, dir: &str) -> Derived {
    let runs: Vec<&Jv> = session
        .get("runs")
        .arr()
        .iter()
        .filter(|r| matches!(r.get("condition").str(), "C1" | "C2"))
        .collect();
    assert_eq!(runs.len(), 16, "C1 and C2, 8 seeds each");
    let (mut best, mut max) = (runs[0], -1);
    let (mut total, mut payload) = (0, 0);
    for r in &runs {
        let d = r.get(dir);
        let p99 = d.get("ipv6_bytes_per_window").get("client_p99_max").int();
        if p99 > max {
            (best, max) = (r, p99);
        }
        let l = d.get("bytes_by_layer");
        total += l.get("udp_payload").int() + l.get("ip_udp_ipv6").int();
        payload += l.get("model_payload").int();
    }
    let pps = best.get(dir).get("packets_per_window").get("p50").int();
    let kbit = (88 * max + 9_999) / 10_000;
    Derived {
        kbit,
        max_p99: max,
        condition: best.get("condition").str().to_owned(),
        seed: best.get("seed").int(),
        pps,
        share_ppm: (total - payload) * 1_000_000 / total,
        allowance_mb: max * 100 / pps,
        allowance_rounded_mb: (125 * kbit - max) * 1000 / pps,
    }
}

fn stated(t: &Jv) -> Derived {
    Derived {
        kbit: t.get("target_kbit_per_s").int(),
        max_p99: t.get("max_client_p99_ipv6_bytes_per_s").int(),
        condition: t.get("set_by_condition").str().to_owned(),
        seed: t.get("set_by_seed").int(),
        pps: t.get("packets_per_s_p50").int(),
        share_ppm: t.get("v1_overhead_share_ppm").int(),
        allowance_mb: t.get("allowance_per_packet_millibytes").int(),
        allowance_rounded_mb: t
            .get("allowance_per_packet_after_rounding_millibytes")
            .int(),
    }
}

/// `ppm` as a percentage to one decimal, rounded half up.
fn pct(ppm: i128) -> String {
    let tenths = (ppm + 500) / 1000;
    format!("{}.{}%", tenths / 10, tenths % 10)
}

/// Millibytes as bytes to two decimals, rounded half up.
fn bytes2(mb: i128) -> String {
    let h = (mb + 5) / 10;
    format!("{}.{:02}", h / 100, h % 100)
}

/// The one line SPEC §5's row and `bandwidth.md` §1 both carry for a binding session.
fn summary(id: &str, up: &Derived, down: &Derived) -> String {
    format!(
        "{id}: {} / {} kbit/s; v1 overhead {} / {}; allowance {} / {} B per packet",
        up.kbit,
        down.kbit,
        pct(up.share_ppm),
        pct(down.share_ppm),
        bytes2(up.allowance_mb),
        bytes2(down.allowance_mb)
    )
}

/// Review F4: the committed record's targets, overhead shares and allowances are what its
/// own runs give, re-derived here without the crate's code; and SPEC §5's row and
/// `bandwidth.md` say the same, per session and direction.
#[test]
fn the_committed_targets_rederive_and_spec_and_design_agree() {
    let record = parse(&read("docs/m2/baselines/bandwidth-v1.json"));
    assert_eq!(record.get("schema").str(), "netcore-m2-bandwidth/1");
    let spec = read("docs/SPEC.md");
    let row = spec
        .lines()
        .find(|l| l.starts_with("| Per-client wire bandwidth"))
        .expect("SPEC §5's bandwidth row");
    let design = read("docs/m2/design/bandwidth.md");
    let mut binding = Vec::new();
    for s in record.get("sessions").arr() {
        let spec_of = s.get("session");
        if !spec_of.get("binding").bool() {
            continue;
        }
        let id = spec_of.get("id").str();
        let t = s.get("target");
        let (up, down) = (derive(s, "up"), derive(s, "down"));
        assert_eq!(stated(t.get("up")), up, "{id} up");
        assert_eq!(stated(t.get("down")), down, "{id} down");
        let line = summary(id, &up, &down);
        assert!(row.contains(&line), "SPEC §5 lacks \"{line}\": {row}");
        assert!(design.contains(&line), "bandwidth.md lacks \"{line}\"");
        binding.push(id.to_owned());
    }
    assert_eq!(binding, ["L32", "R32", "R64"]);
}

// ---- M2SPIKE-ACK ----------------------------------------------------------------------------

/// A model that sends nothing: the connection carries only what the transport sends.
#[derive(Debug, Default)]
struct Idle;

impl ServerModel for Idle {
    fn join(&mut self, _: Time, _: ConnId, _: &mut ServerLink<'_>) -> Result<Verdict, DstError> {
        Ok(Verdict::Accepted)
    }
    fn leave(&mut self, _: ConnId) -> Result<(), DstError> {
        Ok(())
    }
    fn receive(&mut self, _: Time, _: ConnId, _: &[u8]) -> Result<Verdict, DstError> {
        Ok(Verdict::Accepted)
    }
    fn update(
        &mut self,
        _: Time,
        _: &mut ServerLink<'_>,
        _: &mut Xoshiro128ss,
    ) -> Result<(), DstError> {
        Ok(())
    }
    fn next_deadline(&self) -> Option<Time> {
        None
    }
}

impl ClientModel for Idle {
    fn receive(&mut self, _: Time, _: &[u8]) -> Result<Verdict, DstError> {
        Ok(Verdict::Accepted)
    }
    fn update(
        &mut self,
        _: Time,
        _: &mut ClientLink<'_>,
        _: &mut Xoshiro128ss,
    ) -> Result<(), DstError> {
        Ok(())
    }
    fn next_deadline(&self) -> Option<Time> {
        None
    }
}

/// M2SPIKE-ACK, measured on the Rust stack (the erratum candidate is M2-WP8's): every
/// accepted Data packet, an ack-only one included, makes an acknowledgement owed at the next
/// flush, so two endpoints with nothing to send acknowledge each other's acknowledgements
/// once per round trip, and never fall back to S7's 100 ms keepalive (10 a second). At RTT
/// 40 ms and one flush per tick that is 25 ack-only packets a second each way on an idle
/// connection; in a session, every flush that carries no data still carries one, so a
/// direction never drops below the flush rate. This test pins the behaviour as v1 has it;
/// a v2 that makes ack-only packets non-ack-eliciting changes it deliberately.
#[test]
fn an_idle_connection_acknowledges_acknowledgements_once_per_round_trip() {
    let tick = NonZeroU64::new(16_667).unwrap();
    let mut net: Network<Idle, Idle> = Network::new(NetworkConfig::new(1));
    let link = Conditions::new(20_000, 0, 0, 0).unwrap();
    net.add_server("server", Conditions::PERFECT, Idle, |c| {
        c.flush_interval_us = tick
    })
    .unwrap();
    net.add_client(
        "client-0",
        link,
        TokenRequest::new("server", 1),
        Idle,
        |c| {
            c.flush_interval_us = tick;
        },
    )
    .unwrap();
    net.run_until(Time::from_micros(10_000_000)).unwrap();
    let (s, c) = (
        NodeName::new("server").unwrap(),
        NodeName::new("client-0").unwrap(),
    );
    for (src, dst) in [(&s, &c), (&c, &s)] {
        let windows = &net.meter().links()[&(src.clone(), Some(dst.clone()))];
        for w in 5..10 {
            let sent = windows[&w].sent;
            assert!(
                (24..=26).contains(&sent.datagrams),
                "{src:?} -> {dst:?} window {w}: {sent:?}"
            );
            assert_eq!(sent.bytes, sent.datagrams * 33, "every one is ack-only");
        }
    }
}
