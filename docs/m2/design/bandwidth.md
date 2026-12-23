# Bandwidth: the reference sessions' rates and the provisional target

**Status:** draft for the M2 adversarial design review (M2-WP5, 2026-10-29; revised after the derivation review, findings F1–F6, AI review, not independent review). It covers SPEC §7 M2 item 1's record and target (docs/m2/PLAN.md §2.1, the M2-WP5 row, §6 K1). The record is `docs/m2/baselines/bandwidth-v1.json` (C17, schema `netcore-m2-bandwidth/1`), written by `tools/ci/bandwidth.sh`; this document derives the target from it, and SPEC §5's bandwidth row carries the result as provisional. Every call is *decided* (engineering; the maintainer can veto). No item is maintainer-class.

## 1. Targets

Per client, IP headers included (IPv6, +48 B per datagram), rounded up to a whole kbit/s: 1.10 × the largest per-client p99 1-second window over C1, C2 and every seed (PLAN §2.1 › Target rule). Each client steps at its own time within the tick (§2), so the largest per-client p99 is the worst client's, over 32 or 64 timings per run and 16 runs.

| Session | Direction | Largest p99, B/s (set by) | **Target, kbit/s** (before review) | Packets/s | v1 overhead share | Allowance per packet, before / after rounding |
|---|---|---|---|---|---|---|
| L32 | up | 5,668 (C2, seed 4) | **50** (48) | 60 | 90.9% | **9.45 B** / 9.70 B |
| L32 | down | 13,425 (C2, seed 8) | **119** (114) | 60 | 43.8% | 22.38 B / 24.17 B |
| R32 | up | 5,816 (C2, seed 8) | **52** (50) | 60 | 87.0% | 9.69 B / 11.40 B |
| R32 | down | 37,467 (C1, seed 7) | **330** (330) | 60 | 13.2% | 62.45 B / 63.05 B |
| R64 | up | 5,816 (C2, seed 8) | **52** (50) | 60 | 87.0% | 9.69 B / 11.40 B |
| R64 | down | 37,461 (C1, seed 1) | **330** (330) | 60 | 13.2% | 62.44 B / 63.15 B |

The same per-session lines are in SPEC §5's row, and a test in the normal suite (`crates/netcore-dst/tests/bandwidth.rs`) re-derives every value above from the record's runs and requires this file and SPEC to carry these lines:

- L32: 50 / 119 kbit/s; v1 overhead 90.9% / 43.8%; allowance 9.45 / 22.38 B per packet
- R32: 52 / 330 kbit/s; v1 overhead 87.0% / 13.2%; allowance 9.69 / 62.45 B per packet
- R64: 52 / 330 kbit/s; v1 overhead 87.0% / 13.2%; allowance 9.69 / 62.44 B per packet

- The overhead share is everything but model payload at the IPv6 layer, over the binding runs (C1 and C2, every seed).
- The allowance is the 10% spread over the packets of the client-second that set the target: 10% of the p99 ÷ 60 before rounding, and (target − p99) ÷ 60 after. **The budget is the "before" column**, paired with the same session's own traffic: the rounding slack is an accident of the kbit grid.
- R64 equals R32 per client: each client's snapshot is at the 1,100-byte budget in both (§3), and upstream does not depend on the session size.

## 2. Method

As PLAN §2.1 and C17 state it. Choices M2-WP5 made inside them (decided; you can veto):

- **Driver cadence = tick.** Every model steps once per tick and every endpoint flushes once per tick (16,667 µs), so the packet rate is the tick rate: 60 packets/s in each direction in every binding session (`packets_per_window` p50 = 60 everywhere but C3, where losses of the server's data leave some flushes empty).
- **Each client its own time within the tick** (review F1). A client steps 1 + φ µs before its endpoint's flush, φ uniform over the tick, drawn from the first word of the client's `Driver` stream and fixed for the session. The first record stepped every client 1 µs before its flush, so all 32 shared one timing, which is the best case for upstream bytes (§5, finding 1). The server's per-connection flush grids start at each accept, so a server message waits up to one tick for its connection's flush.
- **Replication clients render** (review F6): each Input carries the view tick a TS client rendering 3 ticks behind sends (TS's interpolation delay with no jitter), so the record's Inputs are a rendering client's size. The port renders nothing itself before M2-WP16; the driver sets the client's view tick (`ReplicationClient::set_view_tick_256`).
- **Conditions.** The server node is perfect and each client node carries the condition, so the RTT is twice the client's latency and the loss is drawn once per direction. No jitter. C1 has no random draws on the network, but the clients' phases come from the seed, so C1's seeds differ. C3 (250 ms one way, 10% loss each way) is applied to every client, recorded for M2-WP10 and not binding.
- **Per client.** The record pools every client's windows and also gives the largest and smallest per-client p99. The target uses the largest per-client p99: a per-client target has to hold for the worst client.
- **What the self-checks cover** (review F3). Every datagram is taken from the transmit trace, which the record drains each second, and checked window by window and link by link against the meter's totals. The trace and the meter record the same datagrams at one point (`Network::route`), so a mismatch (`MeterMismatch`) catches only this module's drain and windowing bookkeeping; it is not a second observation of the wire. Model payload comes from the meter's C13-seam record. A client that has not started by the end of the warm-up, or that sends nothing in a measured window, is `Unmeasured`, never a zero.
- **Informative sessions:** L2, L8, R8×100, R32 under a 25,000 mm interest radius, and `L32-u2` (L32 with clients stepping twice per tick, flushing once).

## 3. Where the bytes go (seed 1, per packet, IPv6)

| Session, condition, direction | Bytes per packet | IP+UDP | Sealed | Reliability header | Framing | Model payload |
|---|---|---|---|---|---|---|
| L32 C1 up | 89.8 | 48 | 25 | 8 | 1.4 | 7.3 (Inputs, 10.4 B per message, in 75% of packets) |
| L32 C2 up | 90.8 | 48 | 25 | 8 | 1.4 | 8.4 |
| L32 C1 down | 163.2 | 48 | 25 | 8 | 2.0 | 80.2 (Confirm) |
| L32 C2 down | 218.9 | 48 | 25 | 8 | 3.0 | 134.9 |
| R32 C1 up | 94.6 | 48 | 25 | 8 | 2.0 | 11.6 (Input, with a rendering client's view tick) |
| R32 C1 down | 623.7 | 48 | 25 | 8 | 1.5 | 541.2 (Snapshot, 1,082 B every other packet) |

- **Against the spike** (TS, L32 up about 93 B per packet and a 9.7 B allowance): the record's L32 up is 89.8–90.8 B per packet and its allowance 9.45 B. The difference is model payload: a quarter of the clients' flushes carry no Inputs (§5, finding 1), where the spike's half-tick step put Inputs in almost every packet. `L32-u2` reproduces the spike's figure: 93.1 B per packet at C1, 10.1 B of it Inputs.
- **Replication** fills every snapshot to the budget at R32 and R64 (1,082.5 B mean, 1,086 B largest), deferring 361 entities per snapshot at R32 and 1,864 at R64, so the per-client downstream is the budget × 30 Hz plus headers whatever the session size.
- **Server egress per session**, IPv6 p99: L32 2.5 Mbit/s (C1) and 3.4 Mbit/s (C2); R32 9.6 Mbit/s; R64 19.2 Mbit/s.
- **Redundancy depth** (inputs per message, p50 / max): L32 5 / 6 at C1, 11 / 16 at C2; replication Input 5 / 6 at C1, 13 / 16 at C2 (its cap).

## 4. K1

- **K1 holds, narrowly.** The binding allowance is L32 upstream: **9.45 B per packet** before rounding, against L32's own p99 (PLAN estimated about 9.3 B; the spike measured 9.7 B). The CID (8 B) plus the `varU` resync epoch in Inputs (at least 1 B) takes 9 B of it, leaving 0.45 B. **M2-WP8's shorter counter encoding is required**, and every other v2 byte on the L32 upstream packet has to be paid for by it.
- Replication upstream has 9.69 B, so it binds nearly as hard: R.Input's v2 view tick and `simId` also have to fit under it. Its Inputs already carry a rendering client's v1 view tick (§2).
- A lockstep client whose Inputs go out every tick (`L32-u2`: p99 5,700 B/s at C2) stays inside L32's 50 kbit/s target (6,250 B/s) with 9.17 B per packet to spare. That is not a second budget: M2-WP8 budgets against the 9.45 B above, and `L32-u2`'s margin shows that the target does not depend on how the clients' timings fall.

## 5. Findings

1. **Lead control's 0-then-2 cycle depends on where in the tick the client steps (erratum candidate M2WP5-LEAD, for M2-WP15).** It is not a property of stepping once per tick. Lead control's clock scale (±5% per tick of error) settles, for some timings within the tick, into a two-update cycle: 0 local ticks, then 2. Inputs then go out on every other tick, two inputs newer each time, and those flushes carry only an acknowledgement. The reviewer's sweep, L32 at C1 with every client at one fixed offset before its flush:

   | Offset before the flush | Inputs per client per second | Ack-only upstream packets | Largest per-client p99, B/s |
   |---|---|---|---|
   | 1 µs (the first record) | 30.2 | 49.6% | 5,253 |
   | 2 µs | 30.2 | 49.6% | 5,253 |
   | 1,000 µs | 33.7 | 43.8% | 5,288 |
   | 8,000 µs | 59.8 | 0.4% | 5,588 |
   | 16,000 µs | 32.1 | 46.5% | 5,281 |

   Near the flush (and near the tick's start) the cycle holds; in mid-tick it is gone. With each client at its own timing (§2) the record has 25.0% ack-only L32 upstream packets at C1, and 45 Inputs per client-second. Stepping twice per tick removes the cycle at any timing (`L32-u2`: 13.7% ack-only, which is finding 2's acknowledgements). Inputs on the cycle reach the server half a tick later on average; the record does not measure what that does to commit lateness, which M2-WP15's prediction work should.
2. **M2SPIKE-ACK appears in Rust, bounded by the flush rate (for M2-WP8).** Every accepted Data packet, an ack-only one included, makes an acknowledgement owed at the next flush. In a session, a direction therefore never falls below one packet per flush: 25% of L32's upstream packets and 50% of R32's downstream packets are ack-only (R32's snapshots go every other tick). On an idle connection, two endpoints acknowledge each other's acknowledgements once per round trip and never fall back to S7's 100 ms keepalive: 25 ack-only packets a second each way at RTT 40 ms (`tests/bandwidth.rs` pins it). With one flush per tick there is no ping-pong above the tick rate; the spike's 200 packets a second came from its 5 ms flush. v2 should make ack-only packets non-ack-eliciting, or the per-packet budget meets every flush, data or not.
3. **The v1 overhead dominates upstream.** 90.9% of L32's upstream and 87% of R32's is header, so the target is mostly a header budget, as K1 says.

## 6. TS cross-check

L32 and R32 at C1, every seed, the TS lockstep run at `tickRate: 60`, a step of 1000/60 ms and a 16 ms flush (TS takes whole milliseconds; one flush per step). Model-message bytes per client-second, as each side's link accepted them. TS's C1 runs have no random draws, so its eight seeds give the same numbers; the Rust runs differ by seed through the clients' timings. The ranges below are over the eight seeds.

| Session | Direction | Rust | TS | Gap (TS − Rust) | Within 2%? |
|---|---|---|---|---|---|
| L32 | up | 440–504 B/s | 335.0 B/s | −24.0% to −33.6% | no: explained below |
| L32 | down | 4,758–4,850 B/s | 4,511.6 B/s | −5.2% to −7.0% | no: explained below |
| R32 | up | 693–695 B/s | 695.8 B/s | +0.04% to +0.35% | yes |
| R32 | down | 32,473–32,475 B/s | 32,473.9 B/s | −0.004% to −0.0001% | yes |

- **L32, both directions: the clients' timings.** The TS harness steps every client at the same instant, straight after the server and just before the flushes: one timing for all 32, the same as the first Rust record's 1 µs. That timing sits in finding 1's cycle (TS sends 31.8 Inputs per client-second; Rust at 1 µs sent 30.2). The Rust record now spreads the clients over the tick, so most leave the cycle (45 Inputs per client-second). Upstream bytes follow the message count; bytes per message agree (TS 10.54 B; Rust 10.59 B at the shared timing, 10.39 B now). The first record, with every client at the shared timing, agreed with TS to 4.65% upstream and 0.30% downstream, so the downstream gap also comes with the timing spread, not from a model difference; which mechanism moves the Confirm bytes is not isolated. No TS run with spread timings exists to compare against; the harness has no per-client step offset.
- **R32 up: within 0.35%** now that the record's clients render (§2). The reference run (`C1-norender`, committed in the TS rows) has TS's clients not rendering: 575.8 B/s, 17.0% below the rendering Rust run, so the view tick costs about 2 B per Input. In the first record, where the port sent 0, the gap was +22.5%.
- **R32 down: within 0.005%**, so the replication server models are at parity in bytes.

So item 1's exit 4 holds for R32 within 2%, and for L32 as "explained": the gap is the clients' timing distribution, which the TS harness cannot vary.

## 7. Determinism and cost

- The record is identical twice and on both OSes (item 1 exit 2): `tools/ci/bandwidth.sh check` reruns every seed and compares everything but the provenance line, on Windows and in the WSL leg. netcore-dst's `tests/bandwidth.rs` pins a reduced record (L2 and R8×100, two seeds, C1 and C2, 2 + 3 s) in the normal suite on both OSes; a parallel take and a serial take of it are identical.
- **Run times on the development PC** (16 threads, 32 GB, other builds running): the Rust record takes about 95–105 minutes at two runs at once (an R64 run is 6–8 minutes alone and holds gigabytes, chiefly its 64 clients' 128-world histories; six at once thrashed and ran out of memory). L32 runs take 7–12 s, R32 about 50 s. The TS cross-check takes about 18–24 minutes at two runs at once (L32 95–125 s, R32 175–345 s per run). So `bandwidth.sh` is its own lane, not in `tools/check.sh`.
