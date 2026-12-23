# Budgets: worst-state sizes, the state-transfer budget, cost ceilings, per-client caps

**Status:** draft for the M2 adversarial design review (M2-WP11 part A, 2026-10-29; revised after the M2-WP11 review, findings P1–P7, S1–S3 and C1–C6; AI review, not independent review; revised again by the AEAD cost fix and the maintainer's rulings of 2026-10-30 and 2026-11-01, §3.1, §3.3 and §4, after a security, protocol and contract review and a skeptic pass; AI review, not independent review). It covers SPEC §7 M2 design item 7's host-independent half (docs/m2/PLAN.md, the M2-WP11 row; §6 K6 and K8): the worst-state sizes, measured through an arena `ballast`; the per-client state-transfer budget, a rate; the cost ceilings in work units, with the draft of C14's meter (`docs/m2/CONTRACTS.md` › C14); and the per-client caps. **Part B** (the time budgets) waits on the §9.1 host and is listed as blocked in §5. Every call is *decided* (engineering; the maintainer can veto). No item is maintainer-class.

Every number below is bytes, a count or work units, computed from the real codecs and configurations by `netcore_dst::budgets` (`crates/netcore-dst/src/budgets.rs`). The record is `docs/m2/baselines/budgets-v1.txt`. It is machine-independent and deterministic, so the normal suite reruns all of it (`crates/netcore-dst/tests/budgets.rs`, `the_record_matches`), and a second test requires SPEC §5 and this file to carry §0's four summary lines verbatim. Wall-clock figures (§3.4) are informative: they come from this development PC (16 threads, 32 GB, Windows 10, other builds running), and part B calibrates them on the §9.1 host.

## 0. Decisions at a glance

| Item | Decision |
|---|---|
| Worst-state sizes (§1) | Measured through the arena `ballast` (`crates/netcore-dst/src/ballast.rs`) at K6's two sizes and the reference sessions; what they reserve under M2-WP10's per-model `Config` (§1.3: 70 arena L32 sessions per 512 MiB shard, 37 at ballast-64k, 4 at ballast-k6; M2-WP15's record, M2-E21, M2-E51) |
| State-transfer budget (§2) | **262,144 B/s per client** (2.1 Mbit/s), server → client, one token bucket per player identity for the session's life: the largest State in 4.0 s. Replication's transfer is its Snapshot budget, with no second mechanism |
| Work unit (§3.1) | 1 wu = one byte through a sequential pass (encode, decode, FNV-1a); an AEAD seal or open costs **505 wu per datagram plus 5 wu per 4 B of real plaintext**; a copy costs 1 wu per 16 B; a datagram is charged at least 128 B against its bucket and its parse; a step charges what its sim declares |
| AEAD build (§3.1) | Poly1305's portable backend on x86 and x86_64 (`--cfg poly1305_backend="soft"`), with a compile-time assert refusing any other: the same bytes, about 1.1 µs less per packet |
| What the time row binds, and admission (§3.3) | **Operator rulings, 2026-10-30 and 2026-11-01:** SPEC §5's 0.2 ms L32 row binds an on-time tick with one commit in which no client spends beyond its refill, sends past its bucket, or costs a path challenge. Late catch-up ticks, and any tick in which any client does any of those, are bounded in work units only. Admission reserves the on-time cost and accepts lateness when sessions burst together |
| Session ceiling (§3.2) | The sim's declared worst-case step, per commit; the meter stops a step at it, atomically. Resilience's culprit search attributes an overrun: a single-input culprit closes `sim_culprit`; the session ends `session_cost` (a candidate code) only for the all-neutral row or a third unattributed overrun in 60 s. Native sims are trusted; the kit checks cost independently (H5) |
| Per-client budget (§3.2) | The per-client outbound worst of §3.3 plus its State's copies, charged to that client's meter; inbound is enforced by its own bucket; an overrun closes that client alone (`client_cost`, a candidate code) |
| Two new per-session rules (§3.3) | At most **4 commits per catch-up iteration**; at most **1 State queued per session per tick** |
| Whole or sliced (§3.4) | **Sliced serialization is needed.** The real ballast codec encodes 1 MiB in about 0.5 ms, 250% of the 0.2 ms tick, so C14 needs a resumable encode (erratum candidate M2WP11-RESUMABLE) |
| Per-client caps (§4) | One inbound budget per connection (256 B per tick of the session's rate, a 2,400 B depth, at least 128 B per authenticated datagram), plus the model caps, each with its attack model and typed outcome |

The summary lines, which SPEC §5 carries too:

- Worst-state sizes: arena L32 697 B (v2 State 789 B); ballast-64k 65,526 B (v2 State 65,619 B); ballast-k6 1,048,474 B (v2 State 1,048,567 B); R32 / R64 full world 5,386 / 21,609 B.
- State-transfer budget: 262,144 B/s per client; the largest State in 4000.0 ms.
- Cost ceilings: session ceiling (step) L32 664 wu, R32 3,744 wu, R64 15,488 wu; per-client budget (closing; inbound is its bucket's) L32 6,583 wu per tick (ballast-k6 143,601 wu, its State's copies included), R32 13,509 wu and R64 38,021 wu per snapshot tick; L32 tick 195,150 wu on time, 704,918 wu all-burst; snapshot tick R32 421,834 wu on time, 929,610 wu all-burst, R64 2,420,936 wu on time, 3,436,488 wu all-burst.
- Per-client inbound cap: 256 B per tick (15,360 B/s at 60 Hz), depth 2,400 B, at least 128 B per authenticated datagram.

## 1. Worst-state sizes (PLAN §6 K6)

### 1.1 The ballast

`netcore_dst::ballast::Ballast` is the lockstep arena plus `props` inert props. A prop has an arena player's shape and encoding: four little-endian `i32` and a `varU` tag, at most 21 B. So its codec is a per-field encoding like the arena's, never a bulk byte copy, which is what K6's "real codec" question needs (§3.4). Its encoding is the arena state, a `varU` prop count that must equal the declared one (capped before any prop is read, else `Inconsistent`), then the props. `max_len()` is exact: `create_widest` builds a state that encodes to exactly `max_len()` bytes (scores at `u32::MAX`, tags at the widest `varU`). Its step is the arena's plus a window of at most 32 props moved by their velocity, so its declared step cost is the arena's plus 640 wu.

- **Why it models a large, mostly static world.** K6 is about the State: its serialization, hash and transfer. A sim that stepped all of a 1 MiB state every tick could not run a 60 Hz lockstep tick at all (about 1 ms per pass on this machine), so it is no reference.
- **Why netcore-dst, not netcore-sim.** It is a measurement sim, never shipped. It stays out of the shipped sim crate and its security-class `wire/` path. M2-WP15 and M2-WP20 drive it through DST: M2-WP20 forces sliced resync on with it (resilience.md §6).
- It has a seeded property test (only `WireError` escapes, and every accepted input re-encodes to itself), a round-trip test at `max_len()`, and a count-mismatch test.

### 1.2 The sizes

"State message, widest header" is the State any session could send: a resync, slot 31 of 32, 1000 Hz, a hash interval and tick at their widest `varU`, and a 32-input row. It is measured through `encode_state` (v1). Every measured state is created from seed 1 (`create_widest(1)`; the arena's `create(1, 32)` with every score at `u32::MAX`); the sizes do not depend on the seed, because the widest state fixes every variable-width field. The ballast's property test uses seed `0x5EED`. v2 adds 37 B: a `varU` epoch below 2³¹ (5 B) and the 32-byte `simId` (wire-v2.md §7.2).

| State | Props | Declared `max_len` | v1 State | v2 State |
|---|---|---|---|---|
| arena, L32 | — | 697 B | 752 B | 789 B |
| ballast-64k (K6's first size: `max_len` ≤ 64 KiB) | 3,087 | 65,526 B | 65,582 B | 65,619 B |
| ballast-k6 (K6's largest: the v2 State fits C6's 2²⁰-byte message) | 49,894 | 1,048,474 B | 1,048,530 B | 1,048,567 B |

One more prop puts the v2 State at 1,048,588 B, past 2²⁰ (1,048,576): ballast-k6 is the largest. The search walks the declared maximum down from the State field's limit until the measured worst message fits.

**Lockstep messages (v1, widest):** an Inputs with 32 changing inputs and a hash report is 59 B. A Confirm at the 1,100 B budget is 1,093 B: the rows budget of 1,076 B to the byte, and the widest header of 17 B. It holds only **29** rows when every row changes all 32 inputs (1,073 B), and three unchanged rows of 1 B each fill the rest. So SPEC §5's "64-row Confirms" are 64 rows only when rows compress, and the byte budget, not the row count, is the worst case.

**Replication**, the full world a client with no baseline needs, every entity encoded as new through `encode_entity`:

| Session | Entities | Fields in memory | Full world | Largest entity | Worst Snapshot |
|---|---|---|---|---|---|
| R32 | 500 (32 avatars, 468 pickups) | 4,256 B | 5,386 B | 11 B | 1,096 B |
| R64 | 2,000 (64 avatars, 1,936 pickups) | 16,512 B | 21,609 B | 11 B | 1,096 B |

SPEC §5's worst state for the tick rows is "the netcore-sim arena sim, at the serialized state size recorded with the M2 budgets": 697 B. The ballast sizes are the resync design's (K6), not a tick row's.

### 1.3 What the sizes reserve (resilience.md §2.3–§2.4)

M2-WP10's per-model reliable `Config` reserves one State per server connection (a reliable queue of "that maximum + 1"), and its shard budget admits a session by its declared reservation (512 MiB per shard by default in development). At the sizes above (record §5; 32 players, L32's 1,024-tick history):

| State | Per connection | Session (declared) | Generations pinned, in the session | C19 reserves | Sessions per 512 MiB shard |
|---|---|---|---|---|---|
| arena L32 | 212,573 B | 7,245,767 B | 46,080 B | 7,596,937 B | 70 |
| ballast-64k | 278,400 B | 13,880,717 B | 4,194,816 B | 14,231,887 B | 37 |
| ballast-k6 | 1,276,470 B | 114,472,240 B | 67,103,744 B | 114,823,410 B | 4 |

- These are M2-WP15's `reservation()`, regenerated into the record (§5) and pinned against an allocation count at near-widest states with the fault last (M2-E21). Hosts size from this table, which is pinned to the shard's own sizing (`LockstepHost::size(..).total_bytes()`) by `crates/netcore-dst/tests/budgets.rs`, `the_records_l32_c19_reserves_is_the_shards_sizing` (M2-E51). The CPU's 69 L32 sessions per core stays the tighter limit for the arena, against 70 by memory.
- The connection is `connection_reservation` at this record's measured v2 State (789 B for the arena; M2-E17).
- C19 reserves the session, its used-token share, 89,080 B (136 entries × 655 B: each entry, its expiry index slot and its identity's list, M2-E37), and the shard's own share, 262,090 B at 32 slots (M2-E51). A sliced session's slice room is sized at its slice. In this table that is the least slice that folds in L32's 30 ticks: 2,284 B for ballast-64k and 36,179 B for ballast-k6. A shard sizes it at the slice its share gives, 26,350 B at the development share, where it reserves 14,255,953 B for ballast-64k. At that share it refuses ballast-k6 at L32's 30 ticks (§3.4). A shard counts 11,856 B of map roots before its sessions.
- A session reserves its connections, its state, the State cache and build buffer (with one slice of room when sliced), the hash-tick clone when sliced, the sim-fault path's pre-step copy and its restore's transient, the input history, the hash ring, per-client state, identity records, and per client two State generations: the newest it was sent, and its desync bundle's pre-mismatch one (SPEC §5). Bundles hold references, not copies (C13).
- The bundles' generations are counted independently of the history, so for a sliced session at L32's 1,024-tick history the figure is conservative: about 49 distinct bodies at most against 64 declared. Kept by decision: a tighter bound would give ballast-k6 5 sessions rather than 4, and ballast-64k 40 rather than 37 (M2-E51). The record computes it.
- The encoded `max_len` stands in for the in-memory state where it bounds it; a sim whose in-memory state can exceed its encoding declares `max_state_mem_bytes()` (C14).

## 2. The state-transfer budget (SPEC §7 M2 › Lockstep resync)

**Decided: 262,144 B/s per client, server → client** (2,097 kbit/s), as a token bucket per player identity, refilled at that rate, with a depth of one tick's share (4,370 B at 60 Hz, about four guaranteed chunks of 1,159 B) (superseded: docs/m2/CONTRACTS.md C15v2 › Lockstep). It paces every reliable byte of a lockstep State, start and resync alike.

| State | v2 bytes | Ticks at 60 Hz | Time |
|---|---|---|---|
| arena L32 | 789 | 1 | 3.1 ms |
| ballast-64k | 65,619 | 16 | 250.4 ms |
| ballast-k6 | 1,048,567 | 240 | 4000.0 ms |

**Why this rate.**
- **R1.** The R1 bound's `state bytes ÷ r` term is 4.0 s for the largest State, 0.25 s at 64 KiB and 3 ms for the arena. SPEC §7 M2's exit needs "convergence of a transfer longer than 3 s": at this budget that case is the K6 ballast itself, not a contrived slow link.
- **The scheduler's own bound.** W × c ÷ RTT = 128 × 1,159 B ÷ RTT is at least 262,144 B/s up to an RTT of 566 ms, so on a clean path the budget binds, not the window. On the §5 R2 degraded profile (about 520 ms RTT and 10% loss), the window term W × c ÷ (RTT + p × (RTO_b + g)) is lower and binds, as SPEC's minimum already allows.
- **The downstream targets** (SPEC §5, M2-WP5): L32 119 kbit/s, R32 and R64 330 kbit/s. A transfer at the budget is about 17.6× L32's steady downstream target and 6.4× R32's. The targets are steady-state targets: their binding runs carry only the start State, in the warm-up. A transfer is a bounded excursion above them, at most one State per transfer, and §2's rules bound how often one happens. Fitting a 1 MiB State inside L32's headroom (14,875 − 13,425 B/s) would take 12 minutes, which no R1 bound can carry. So the budget sits above the targets by design, and the bandwidth assertion under DST (SPEC §5) measures sessions without resyncs.
- **The client's link.** A client whose downlink is slower than the budget plus its steady target gets r replaced by its link capacity in the R1 bound (SPEC's minimum). Its own transfer is slower; nobody else's is.
- **Server egress.** A session transfers at most players × r: 67 Mbit/s for a 32-player K6 session start, for 4 s. With one State queued per session per tick (§3.3), the starts are staggered by one tick each. Whether a core's NIC share carries it is part B's (§9.1). For the arena, a join's State is 789 B.

**Replication needs no second mechanism.** A client with no baseline gets its world through Snapshots that the 1,100 B budget already bounds: at most 1,076 B of updates at 30 Hz (32,280 B/s, inside the 330 kbit/s target). The full world takes at least 6 snapshots (166.9 ms) at R32 and 21 (669.5 ms) at R64. A rejoin "receives a full snapshot within the per-client state-transfer budget" (SPEC §7 M2 › Rejoin) because its snapshots are the budget.

**Attack model.** An adversarial resync client fakes mismatches, and a churner rejoins, to draw States. Without the budget, each State goes out at the window's rate, about 1 MB/s at 150 ms RTT, and each costs the server its copies (§3.3): a 1 MiB reply to a few bytes of hash report.
- With the budget, a client draws at most 262,144 B/s, whatever it does.
- The bucket is keyed by player identity and persists for the session (SPEC §7 M2: "the state-transfer budget ... kept per player identity for the session's lifetime"). So a supersede or a rejoin shares the old connection's bucket: two connections of one identity never transfer at 2r.
- resilience.md §4's rules cap the count: 2 mismatch resyncs per identity per session, and `too_slow` at 3 behind-history resyncs in 300 s.
- Across identities, the session's capacity bounds the total at players × r.

**Outcomes.** The budget refuses nothing. A State waits for its bucket. A State not acknowledged within twice the R1 bound, evaluated with r in it, closes `resync_timeout` (wire-v2.md §5, code 9). A hash report that arrives while a State is in flight is dropped, counted `hash_drops.resync_pending` (C15, as today).

**Needs a contract** (gap G1, §6): C6's reliable scheduler sends a queued message as fast as its window allows, and a model cannot pace fragments. So the budget needs a per-connection reliable-send rate in the scheduler seam (C6v2), set by the model per message class.

**Retransmissions are paced by the same bucket** (review P7). Every reliable byte of a State the connection sends, a retransmission after an RTO or a loss declaration included, draws on its identity's bucket. So a burst of retransmissions (up to the window, 128 chunks) waits for the bucket like a first send, and a tick's transfer work stays at the share §3.3 charges (four chunks at 60 Hz). A retransmission held back this way is not a new loss: the scheduler's timers run from its actual send.

**A downlink slower than the budget** (review C6). Before M6 the sender has no capacity estimate, so a client whose downlink carries less than the budget plus its steady traffic loses the excess. On a 0.8 Mbit/s downlink a ballast-k6 transfer would run at about 62% loss for about 11 s: ten or more bad intervals, so the breaker (resilience.md §1) trips, the State pauses on the floor, and a client that cannot recover closes `congestion`. **Decided: a client receiving a K6-sized state needs a downlink of at least the budget plus its steady downstream target (about 2.2 Mbit/s for L32); below it, the breaker's response is the accepted pre-M6 behaviour**, and M6's congestion budget replaces it. The arena's States (789 B) are below any downlink. M2-WP20 adds the DST case: a ballast-k6 transfer over a link modelled at 0.8 Mbit/s, expecting the breaker's trip and no effect on the other clients' R2 projection (handoff H6).

## 3. Cost ceilings in work units (SPEC §4.7; C14's meter, PLAN §6 K8)

### 3.1 The work unit

SPEC §4.7 charges work "in deterministic work units that no other session can inflate, never wall time". **Decided:** one work unit (wu) is one byte through a sequential pass. Every charge is a byte count of the state or message an operation reads or writes:

| Class | Charge | On this machine (informative, §3.4) |
|---|---|---|
| Pass: a codec's encode or decode, FNV-1a | 1 wu per byte | FNV-1a 0.92 ns/wu; the ballast's encode 0.47 ns/wu |
| AEAD: a seal or an open | **505 wu per datagram + 5 wu per 4 B of its real plaintext, rounded up** (derivation below) | netcore's packet path with the portable Poly1305 backend: at most 0.915 ns/wu at every length from 0 to 1,173 B, seal and open, in the record's sweep |
| Copy: a state clone, a message into a queue | 1 wu per 16 bytes, rounded up | 0.58–0.59 ns/wu (0.036–0.037 ns per byte) |
| Datagram | at least 128 B against its bucket and its parse, so a flood of tiny datagrams spends the bucket as fast as 128 B ones. The AEAD's per-datagram term pays for the open itself | — |
| Step | what the sim declares, by the same rule: the bytes of state the step reads and writes. Arena: 24 B (its RNG and coin) + 20 B per player = 664 wu at 32. arena_replicated: 8 wu per moving pickup per step, 16 wu per input applied. Ballast: the arena's + 20 wu per moved prop | arena step 0.28 ns/wu |

- **Why bytes.** They are deterministic, the same on every host, cheap to count, and declarable as functions of a sim's parameters (SPEC §4.2's declared worst-case step cost). With AEAD charged as below, one wu costs 0.28–0.92 ns across the classes on this machine, a spread of 3.3×, so one conversion taken at the costliest class bounds them all. An AEAD is the one class whose cost is not proportional to bytes alone, so it alone has a per-datagram term. Counted as one pass, AEAD would have cost 2.72 ns per wu, a 9.7× spread (review P3), and the flat 3 wu per byte that replaced it charged 303 wu for a 101 B plaintext that took about 1.4 µs on the AVX2 backend, about 5× too little at 0.92 ns per wu, on the small datagrams a flood is made of. An instruction count would be closer but not deterministic across compilers and targets. Wasm fuel (SPEC §8's sandboxed sims) maps onto it by a per-sim factor.
- **The AEAD's cost is mostly a build setting** (measured on this PC). poly1305 0.9.1's runtime-selected AVX2 backend costs about 1,100 ns fixed per packet, because its helpers are not inlined; its portable backend costs about 40 ns, and the whole AEAD falls from about 1,298 + 0.89 ns/B to 252 + 1.13 ns/B on netcore's own `seal_packet`. So `.cargo/config.toml` sets `--cfg poly1305_backend="soft"` for x86 and x86_64. It is the crate's portable backend, the only one its NCC audit could have covered (its README: the audit predates AVX2); 0.9.1 itself is a cargo-vet exemption. It is constant-time on CPUs with constant-time multiply, and checked: no conditional jump in `compute_block` or `finalize` on x86-64 release (review S). The bytes are identical (200,240 tags against AVX2's, and the AEAD vectors), and `zeroize` wipes its state on drop. ChaCha20 keeps its runtime-selected SIMD. No wire byte changes.
- **Cargo loses that setting silently, three ways.** A `RUSTFLAGS` or `CARGO_ENCODED_RUSTFLAGS` variable replaces the table (`cargo fuzz`, WP13-3's `-C target-cpu` runs); a working directory outside this tree never reads it; a downstream workspace never reads it. The build still works, on AVX2, about 1.1 µs per packet slower, which would put the on-time tick (§3.3) past the 0.2 ms row. So a compile-time assert in `crates/netcore-proto/src/lib.rs` reads what the crate selected, its state's size (soft 56 B, AVX2 576 B), and stops the build with E0080. It also catches a poly1305 release that renames the cfg, which has happened before. Kani is exempt: it replaces the flags, and its harnesses (`codec`, `fixed`, `replay`) reach no AEAD. `tools/ci/fuzz-smoke.sh` passes the cfg, so the assert checks its export in every build, the replay's included. An embedder must set the flag too, and loses nothing by it: the backends' fitted lines cross near 4,287 B, above any datagram. A C12 record names the backend from the build's cfg, and `tools/ci/timing.sh` fails on x86 unless it reads soft.
- **The charge's derivation.** Calibrated on what the server runs, at every length: `docs/m2/baselines/aead-cost-v1.csv` holds `seal_packet` and `open_packet_in_place` at each plaintext length from 0 to 1,173 B, the median of five full sweeps, pinned to one CPU (`tools/ci/aead-cost.sh`, §7). The rule is the smallest that keeps both at or under 0.915 ns per wu, FNV-1a's fitted rate, at every one of those lengths: for each slope, the least integer per-datagram term.

  | Per-byte term | Least per-datagram term | Row that binds | L32 on-time tick | All-burst |
  |---|---|---|---|---|
  | 3 wu per 4 B | 988 | open, 1,157 B: 1,698 ns | 222,926 | 976,662 |
  | 1 wu/B | 720 | open, 965 B: 1,541 ns | 205,582 | 820,918 |
  | **5 wu per 4 B** | **505** | **seal, 193 B: 683 ns** | **195,150** | **704,918** |
  | 3 wu per 2 B | 457 | seal, 193 B | 206,030 | 711,158 |
  | 3 wu/B | 351 | open, 1 B: 323 ns | 294,542 | 883,094 |

  5 wu per 4 B gives the smallest tick, on time and all-burst, of every slope from 1 to 16 wu per 4 B; a test derives the term from the record and checks both. Four sweeps gave 505 (the record; CPU load 8% to 12% around it), 504 (11% to 15%), 505 (25% to 28%) and 515 (42% to 8%), the sibling uncontrolled in all. So 0.915 holds for the record, not for every run: the 515 sweep reads 0.926 ns/wu at its peak under this rule, and a sweep with a busy sibling (§3.3) 1.355. The record names the crate versions it measured, and a test holds them to `Cargo.lock`, so a dependency bump re-measures.
- **The cost is a sawtooth, and that is why every length.** ChaCha20's AVX2 backend makes keystream four blocks (256 B) at a time. Past the last full 256 B, each further 64 B block takes a whole AVX2 `rounds` call of its own (`gen_ks_block`, chacha20 0.10.2), so the cost steps up about 100 ns at each 64k + 1 B and falls about 200 ns at each multiple of 256 B. The peaks are at the low end of each cycle, where the charge is smallest: 193 B binds. The first derivation sampled 13 lengths, and read 0.914 ns/wu at its worst while 193 B ran at about 1.02 (review P4); its 434 undercharged every peak. The tick's own lengths are well inside: 101 B 0.69, 197 B 0.83, 803 B 0.80, 1,123 B 0.84, 1,173 B 0.85 ns/wu.
- **C12 under the setting.** The records are `docs/m2/baselines/c12-timing-polysoft-{windows,linux}.json`, at commit 6b2c717, each naming its backend. M1's signed-off records stay as they are: `docs/m1/**` is frozen and no M1 erratum rule covers re-recording them (§6, M2-C12-RECORD). SPEC §5's budget is a p99 of 2 µs, tracked. Ns, p50 / p99, on this PC, the second of two batches of runs below:

  | Row | M1's record (Windows; Linux WSL2) | main before this fix (Windows, 2 runs) | With it: Windows, 6 runs, median (p99 range) | WSL2, 3 runs |
  |---|---|---|---|---|
  | decode_server | 3,700 / 5,100; 3,400 / 3,900 | 2,600 / 2,800–3,000 | 1,800 / 2,000 (2,000–2,100) | 1,800 / 2,000 |
  | decode_client | 3,500 / 4,300; 3,400 / 4,000 | 2,500–2,700 / 3,400 | 1,800 / 2,000 (2,000–3,000) | 1,700 / 1,900 |
  | seal, 1,175 B | 3,200 / 4,000 (Windows) | — | 1,600 / 1,800 (1,800–2,100) | 1,600 / 1,800 |
  | open, 1,175 B | 3,200 / 3,900 (Windows) | — | 1,600 / 1,800 (1,800–1,800) | 1,600 / 1,800 |

  **The 2 µs row is at its edge in one batch and missed in the other, and we do not know why.** Two batches, loads overlap, cause unknown. The second, nine runs at 6b2c717 (the table; CPU load 5–17% around the Windows runs): decode_server's p99 is 2,000 in 8 and 2,100 in one; decode_client's is at or under 2,000 in 8 and 3,000 in one. The first, nine runs at 2eef337 (CPU load 8–19%): decode_server's p99 is 2,100–4,500, 0 of 9 at 2,000, and decode_client's 2,000–3,300, 1 of 9, with the p50 bimodal on the same pinned CPU, about 2,000 or about 3,000. All six Windows records of the second batch say the machine was otherwise in ordinary use, as three of the first do, and the code differs only by the assert and a record field, so no reproducible condition separates them and neither batch is a quiet baseline. Timer resolution is about 100 ns, so "met" is within one tick of missed. The slow mode's ×1.44 is close to the ×1.39 a busy SMT sibling costs the AEAD (§3.3), but neither batch recorded the sibling; **that it is the cause is a hypothesis, untested.** M2-WP24 re-measures under v2, and part B on the §9.1 host, each with the sibling's state recorded, which both timing scripts now require.
- **Part B's calibration** (§5) fixes one ns-per-wu conversion on the §9.1 host, at the costliest class. It reweights any class whose ratio is off by more than 2×, as AEAD's was (above). Reweighting reruns `tools/ci/budgets.sh write`, so the ceilings change by one rerun, not by redesign (PLAN §5).

### 3.2 The ceilings

- **Session ceiling** = the sim's declared worst-case step (SPEC §4.7: "charges only the sim's `step`"), charged per commit.
  - **The meter stops a step at the ceiling** (C14's draft): a charge that would pass the limit returns `SimError::OverCeiling`, and the step is atomic on it as on a fault (resilience.md §3's L6), so the pre-step state survives. A charge past `u64` is past any ceiling and is the same error. `OverCeiling` is not a fault (`is_fault()` is false): it routes to the attribution below, not to the sim-fault response.
  - **Attribution, decided** (review S1; C19). An over-ceiling commit runs resilience.md §3's culprit search with the same trial steps, which is exact here because charges are deterministic. The all-neutral row over the ceiling means the declaration is wrong for the sim's own work: the session ends `session_cost` (gap G4), with a diagnostic (the tick, the charge, the declaration, the build), counted in the per-core "ticks over the cost ceiling" signal (SPEC §5). A single input whose trial is over the ceiling is a culprit: its client is closed `sim_culprit` (15), its identity refused for the session, as for a faulting input, and the row steps with that input neutral. An overrun that needs two or more inputs together is not attributed: the server commits the all-neutral row and counts a `cost_substitution`; the third within 60 s ends the session `session_cost`, as resilience.md's pair-fault rule. So one hostile client that found a mis-declared input loses its identity at its first try, and cannot end session after session.
  - **Attack model, corrected** (review S2). The charge is reported by the sim itself, and the kit's "charged ≤ declared" fuzz checks those same reported charges. So the ceiling catches a declaration that disagrees with the sim's own charging, nothing more: a hostile native sim, or one whose bug is in its charging, under-charges and is never caught. **Native sims are trusted code**, as every crate the server links is. The independent check is the kit's: M2-WP17 runs each sim under wasmi (already in its scope) and compares the harness-measured fuel per step, which the sim does not report, against the declared cost, over fuzzed inputs, failing when the ratio leaves a declared band (handoff H5). Hostile sims are SPEC §8's sandbox, metered by wasm fuel at runtime, not by this ceiling.
- **Per-client budget** = that client's outbound worst per tick plus its State's two copies in the tick the State is queued (review P2) and one padded path challenge (S12; review P6): its Confirms or Snapshots, its share of a transfer (retransmissions included, §2), its State's copies, its applied inputs and that challenge, charged to a meter keyed by its identity. At ballast-k6 that is 143,601 wu, so an honest client's own resync tick (Confirm, four transfer chunks, both copies, and a challenge if it rebinds as it resyncs) stays within it; tests pin both sizes (`an_honest_resync_tick_stays_within_the_client_budget`, `an_honest_rebind_and_resync_tick_stays_within_the_client_budget`).
  - **Inbound is outside the closing meter** (review P6). Its bucket (§4) enforces it by dropping, so a client that stayed within its cap is never closed because a late tick brought several refills at once (a test pins it). Inbound still counts in the ticks of §3.3.
  - **Decided:** a tick in which a client's charge exceeds its budget closes that client alone, with `client_cost` (gap G4), and is counted.
  - Under §4's caps a conforming server never reaches it: every input to that work is capped before the work is done. The meter is the backstop against a cap the implementation forgot. SPEC §4.7: "an overrun closes that client alone".

### 3.3 The worst state, per tick

As SPEC §5 defines it: every per-client cap saturated at once.
- Lockstep: inbound at its cap, a Confirm at its byte budget, a tick's share of a transfer sealed, a hash tick, and one State queued. Two ticks head the table: **on-time**, one commit with every client spending only its refill, none sending past its bucket or costing a path challenge, which SPEC §5's time row binds and admission reserves; and **all-burst**, a catch-up iteration with every client spending its inbound depth and costing a challenge.
- Replication: no client holds a baseline, the byte budget binds, and every entity changes.

| Session | Session ceiling (step) | Session overhead: hash tick, whole | Catch-up iteration | Per client: inbound, depth spent / refill only | Per client: outbound | + State queued | + Challenge | Per-client budget | Tick, on time | Tick, all-burst |
|---|---|---|---|---|---|---|---|---|---|---|
| L32 arena | 664 | 1,394 | 4,050 | 15,416 / 1,520 | 4,511 | 100 | 1,972 | 6,583 | **195,150** | **704,918** |
| L32 ballast-64k | 1,304 | 131,052 | 136,268 | 15,416 / 1,520 | 10,557 | 8,204 | 1,972 | 20,733 | 527,024 | 1,038,712 |
| L32 ballast-k6 | 1,304 | 2,096,948 | 2,102,164 | 15,416 / 1,520 | 10,557 | 131,072 | 1,972 | 143,601 | 2,615,788 | 3,127,476 |

| Session (per snapshot tick) | Session ceiling (step) | Session overhead: world record | Per client: inbound | Per-client budget | Snapshot tick, on time | Snapshot tick, all-burst |
|---|---|---|---|---|---|---|
| R32 | 3,744 | 266 | 15,416 | 13,509 | 421,834 | **929,610** |
| R64 | 15,488 | 1,032 | 15,416 | 38,021 | 2,420,936 | **3,436,488** |

The on-time tick is one commit under the ceiling, the hash tick, every client's refill and outbound, and one State queued. The all-burst tick is the catch-up iteration (its commits each under the ceiling, and the hash tick), every client's inbound with its depth spent, its outbound and a challenge, and one State queued (review C1). A snapshot tick is the step, the world record and every client's inbound and outbound, on time with the refill and no challenge, all-burst with the depth and the budget. SPEC §5's Tick gate names the same four terms (review C2): the per-commit ceiling, the session overhead, the per-client budgets and the inbound budgets.

- **Lockstep per client:**
  - inbound with its depth spent, 15,416 wu (§4): 2,656 B of bucket parsed at 1 wu per byte, and 20 datagrams opened, each charged the 128 B floor and so at most 101 B of plaintext, the last taking the 96 B the floor leaves over (a test checks this split is the worst). With only the refill spent, 1,520 wu: two datagrams;
  - a Confirm encoded (1,093 B) and sealed at its real length (1,123 B of plaintext, 1,909 wu);
  - one tick's transfer share sealed: for the arena's State one datagram of 803 B (1,509 wu); for a ballast, 4,370 B in three full chunks at the 1,173 B ceiling and one of 907 B (7,555 wu). Retransmissions draw on the same share (§2, review P7);
  - in the budget and the all-burst tick, one padded path challenge at the ceiling (1,972 wu; S12, review P6).
- **The transfer sender's bound** (review P6), which the charge assumes and M2-WP14 must keep: a State is fragmented at the guaranteed chunk, so every fragment is full but the final one, and one State is in flight, so a tick's transfer bytes take at most ⌈bytes ÷ 1,159⌉ datagrams (`transfer_datagrams_per_tick`; 4 at 60 Hz). A retransmission resends a fragment at its own size. A test enumerates every split under the bound. Each datagram now costs at least 505 wu, so a sender that fragments smaller breaks the closing budget.
- **Real lengths, at their widest** (wire-v2.md B.5). A closing budget has to hold what an honest client can really cost, so these are not the shortest forms:
  - Confirm: the 6 B reliability header, 21 B of feedback extensions (ack_delay 4 B, ECN counts 17 B, each at most once per 100 ms; a path that remarks Not-ECT sends ECN counts to an honest client), and a kind and a two-byte length around 1,093 B. Without the extensions it would be 1,102 B, and with a Confirm of changed rows alone 1,099 B.
  - State: the 6 B header, a kind, a five-byte `varU` id and a two-byte length around 789 B, 803 B. The id's width is the one C6's guaranteed chunk assumes; a one-byte id (799 B) holds only for a connection's first 127 fragments.
- **The State queued:** two copies of the v2 State, from the per-head-tick cache into the message and from the message into the reliable queue.
- **Replication per client:**
  - inbound at its cap;
  - one input applied (16 wu);
  - every entity's priority and diff (its fields and its baseline's, read once each: 2 × the fields in memory);
  - the worst Snapshot (1,096 B) encoded, and sealed at its real length (1,126 B of plaintext, 1,913 wu);
  - in the budget and the all-burst tick, one padded path challenge (1,972 wu).
- **World record:** the server's copy of the world for baselines, once per snapshot tick.

**Two per-session rules, decided** (inputs to M2-WP15 and C19):
- **At most 4 commits per catch-up iteration.** TS's cap lets one update commit 4 s of ticks (240 at 60 Hz), with 8 hash ticks among them. At the ballast-k6 size that is about 17 million wu in one iteration, roughly 16 ms of the core on this machine, during which every other session on the core waits (R2). At 4 commits per iteration a stalled session catches up at 4× real time. TS's 4 s skip cap stays. Catch-up is not client-driven (a stalled core or a clock step causes it); lateness is the per-core signal it shows in.
- **At most 1 State queued per session per tick**, in join order. Each queued State costs two copies in its tick (131,072 wu at ballast-k6), so a session start, or 32 clients whose resyncs fall in one tick, would put 4.2 million wu into one tick. Staggered, the cost is one State per tick, and the R1 delay is at most players − 1 ticks (0.52 s at L32). A waiting State is counted (`state_deferred`, a C15v2 counter for M2-WP15). Gap G2 would remove both copies.

**What the time row binds** (maintainer rulings, 2026-10-30 and 2026-11-01, the later refining the earlier). SPEC §5's 0.2 ms row binds an on-time tick with one commit in which no client spends beyond its refill, sends past its bucket, or costs a path challenge. A late catch-up tick, and a tick in which any client does any of those, are bounded in work units only, by the cost ceilings; for the sends past the bucket that bound waits on the verify budget's value (§4, H7). **The row does not bound p99 under coordinated clients:** a client can spend its depth about once per 10.4 ticks, 9.6% of ticks, so clients that coordinate set both p99 and p99.9. Part B re-measures on the §9.1 host with the sibling's state recorded.

**Admission** (maintainer ruling, 2026-11-01; SPEC §4.7). A core reserves each session's on-time cost, because the buckets hold sustained inbound to the refill, and accepts lateness when sessions burst together. At this PC's 0.92 ns per wu and 60 Hz: **69 L32 sessions per core at 75%**. Ten sessions whose clients all burst in one tick use up the 25% margin, and all 69 in one tick cost 44,147,718 wu, about 41 ms, about 2.4 ticks of lateness. A burst is one tick's, and shows in the per-core lateness signal (SPEC §5). Part B sets these on the §9.1 host.

**The L32 arena's ticks, this PC, informative.** "At 0.92" is the work units at the costliest class's conversion. "From the rows" sums each datagram's seal or open from the cost record, and the other classes at their fitted rates, at medians.

| Tick | Work units | At 0.92 | From the rows | Bound |
|---|---|---|---|---|
| On time: one commit, refill only | 195,150 | 180 µs | 159 µs | **the 0.2 ms row** |
| Late, honest: 4 commits, 4 widest Inputs per client | 240,278 | 221 µs | 195 µs | work units |
| Late, hostile: 4 commits, 8 floor datagrams per client, all refill | 343,062 | 316 µs | 265 µs | work units |
| On time, 3 / 4 / 5 clients spending their depth | 236,838 / 250,734 / 264,630 | 218 / 231 / 243 µs | 189 / 199 / 210 µs | work units |
| On time, all 32 clients costing a path challenge | 258,254 | 238 µs | 212 µs | work units |
| All-burst | 704,918 | 649 µs | 539 µs | work units |

So a 50 ms stall with every client honest gives a tick at the row's edge or over it, and about four clients spending their depth in one on-time tick reach it. That is what the rulings accept.

**Findings for part B** (engineering; recorded, not acted on here).
- **The on-time tick is inside the row at medians, not with margin at p99.** 195,150 wu is 180 µs at 0.92, and from four sweeps' rows 154–159 µs at medians, the record's 159 µs, with the sibling uncontrolled. It is **205 µs with a busy SMT sibling** (`docs/m2/baselines/aead-cost-sibling-busy-v1.csv`: this bench looping on logical CPU 3, the AEAD's 117 µs becoming 163 µs, ×1.39, the other classes at their fitted rates; the review's 13 rows at 6c31ce5 gave 190 µs), and **about 210 µs if the whole AEAD runs in C12's slow mode** (×1.44 on its 117 µs, §3.1). Both are over the row, so a core whose sibling is this busy does not hold it. The row is p99 and p99.9; these are medians. Whether a sibling caused C12's slow mode is a hypothesis, untested: the ratios are close, but neither batch recorded the sibling. FNV-1a read 0.98 ns per wu in one busy run; at that rate the tick is 191 µs.
- **The AEAD's share.** 128 datagrams of the on-time tick cost 149,824 of its 195,150 wu, and 736 datagrams 580,800 of the all-burst tick's 704,918. A build or a host that changes the AEAD's cost changes the ticks almost in proportion, which is why the setting is asserted (§3.1).
- **What these ticks leave out:** the opens past the bucket (§4 and H7).
- **R32's all-burst snapshot tick is 929,610 wu:** about 0.86 ms at 0.92, inside the 1 ms row on this machine. Its on-time tick is 421,834 wu, about 0.39 ms.
- **R64's all-burst snapshot tick is 3,436,488 wu:** about 3.2 ms on this machine, and 2.2 ms on time. Every client's priority and diff read the whole world, so the work grows as clients × entities: 3.7× R32 for 2× the clients and 4× the world. SPEC sets R64's tick budget on the §9.1 host (part B). If it binds, the remedy is a change set computed once per tick and shared by every client whose baseline is the previous snapshot (M2-WP16).
- **The ballast sessions exceed any per-tick share whole.** That is §3.4's subject.

### 3.4 Whole or sliced: resilience.md §6's open question, answered

M2-WP10 asked whether the real 1 MiB ballast codec encodes within a tick, or whether C14's `StateCodec` needs a resumable encode. Measured (`tests/budgets.rs`, `ballast_timing`, release, median of 31, two runs on this machine):

| State | Encode | Encode + FNV-1a | Decode |
|---|---|---|---|
| ballast-64k (65,526 B) | 31–32 µs (16% of the 0.2 ms tick) | 91–93 µs (46%) | 45–46 µs |
| ballast-k6 (1,048,474 B) | 493–499 µs (247–250%) | 1,461–1,477 µs (731–739%) | 996–1,170 µs |

**Answer: no, it does not fit. Serialization must be sliced too, so C14 needs a resumable encode** (erratum candidate **M2WP11-RESUMABLE**, for M2-WP9 at the freeze; this work package writes only C14's meter).
- At 1 MiB the one-shot encode alone is ten times the 25% per-tick share that resilience.md's whole-state limit allows.
- Encode plus hash fits 25% only up to about 35 KiB with this codec (0.47 + 0.92 ns per byte, 50 µs). resilience.md §6's "about 52 KiB" is the copy-plus-hash floor; with a real codec the limit is lower. Part B re-measures it.
- Even the 64 KiB ballast is sliced on this machine.

**The shape** (a design input for M2-WP9 and M2-WP17):
- `StateCodec` gains a resumable encode: `encode_from(&State, &mut Cursor, &mut Writer, max_bytes)`, with a sim-defined `Cursor: Default`.
- A new codec law, with progress and termination (review C3): the codec declares `min_slice_bytes()`; for every `max_bytes` ≥ it, each call writes at least one byte until the encoding is complete, so it completes within ⌈`max_len()` ÷ `min_slice_bytes()`⌉ calls (superseded: docs/m2/CONTRACTS.md C14 L7); and the concatenated slices equal `encode` byte for byte. A `max_bytes` below the minimum is a typed refusal (`SliceTooSmall`), and so is a cursor used with a state other than the one it started on (`CursorMismatch`: the cursor records the state's identity, its encoded length so far and a generation the server bumps at each clone). The kit checks all of it.
- The server clones the head-tick state at the hash tick (a copy: 65,536 wu at 1 MiB, 38 µs or 19% of the tick here) and encodes the clone in slices on the following ticks. Into each slice it folds FNV-1a (resilience.md §6) and the per-head-tick cache. The wire, the hash and the R1 bound are unchanged, as SPEC requires.
- Clients fold the same way.
- **The fold must finish within one hash interval** (review P1), or detection leaves it (SPEC §7 M2) and a second clone and cache would be live. So admission (C19) requires ⌈(clone + encode + hash) ÷ per-tick share⌉ ≤ the hash interval, in work units, and refuses otherwise, typed (G5: `slices_exceed_hash_interval`). No clone is taken while a fold runs. **Ballast-k6's verdict at L32's interval of 30 ticks: refused.** In work units it needs 2,162,478 wu, 40 slices at this machine's informative share of 54,347 wu (50 µs at 0.92 ns per wu). In measured time it needs 1,499–1,563 µs (clone 38–43 µs, encode and hash 1,461–1,520 µs), 30.0–31.3 slices of 50 µs: over 30 either way. It is admitted at a hash interval of 41 ticks or more, or on a host where the share holds enough (M2-E50: C19 › Lockstep state admission governs, one tick for the clone plus L7's ⌈`max_len()` ÷ (m − `min_slice_bytes()` + 1)⌉ = 40 slices at the slice m = 26,350 B the shard passes at the development share; refused at 30 and 40, admitted at 41, pinned by `crates/netcore-dst/tests/shard_budget.rs`). Ballast-64k needs 3 slices and is admitted. Part B re-measures the share on the §9.1 host (the record's `sliced resync` lines). The live count under the rule: one clone and two State caches (§1.3).
- A codec that cannot slice declares it. Admission (C19) then refuses an allocation whose sim's declared `max_len` exceeds the whole-state limit, with a typed refusal (`state_needs_slicing`, gap G5), rather than run a session whose hash tick breaks the core's budget.
- **Alternative rejected:** a copy-on-write or persistent state, so the server could encode the live state across ticks without a clone. It is a sim-specific data-structure requirement, where the clone is generic, and the clone fits the share here. Part B rechecks the clone on the §9.1 host. If it does not fit there, the sim's declaration must offer a cheaper frozen view.

**Client side** (informative): applying a 1 MiB State decodes it in about 1.0–1.2 ms on this machine, once per transfer, and a lockstep client hashes its state each hash interval, as the server does. So clients fold slices too (resilience.md §6).

## 4. Per-client caps

Each cap bounds one thing a client controls. For each: what a hostile client could do without it, and the typed outcome of hitting it, named for the contract that owns it.

| Cap | Value | Owner | Without it (attack model) | Outcome at the cap |
|---|---|---|---|---|
| **Inbound budget** per connection (new) | 256 B per tick of the session's rate (15,360 B/s at 60 Hz, 256,000 B/s at 1000 Hz); depth 2,400 B; each authenticated datagram charged at least 128 B; so at most 2 datagrams per tick sustained, 1,520 wu per tick at the cap, 15,416 wu with the depth spent | C7v2 (gap G3; M2-WP14) | A client holding valid keys sends at line rate. Each datagram costs an AEAD open (about 0.43 µs at 101 B and 1.7 µs at 1,173 B on this PC) and a parse, and the handshake limiter covers only the time before the connection opens. On a 10 Gbit/s NIC one client's 1,200 B datagrams, about a million a second, take more than a core (R2) | Over the cap: dropped after the AEAD and the replay check, before any parse, without a reply (anti-amplification), counted `conn_rate`. A datagram that fails the AEAD or the replay check is never charged to the connection's bucket: it is counted (the integrity limit) and its AEAD cost is charged to the source prefix's share of the shard limiter (§4.5; M2-WP14), dropped `prefix_rate` past it (superseded: docs/m2/CONTRACTS.md C7v2 › The inbound budget) |
| Inputs per message | Inputs 32 (lockstep); Input 16 (replication) | C15 wire; wire-v2.md B.8 | The decode of one message grows without bound | FATAL: `protocol_violation`, cause `model` (wire-v2.md §5) |
| Pending inputs | max lead + 1 (121 at L32); v2 lead ≤ 2¹⁴ | C15 lockstep server; wire-v2.md §7.2 | Server memory and commit work grow with inputs far ahead | Inputs past the lead are rejected and counted, `rejected_inputs` (C15) |
| Held hashes | ⌈history ÷ hash interval⌉ (35 at L32) | SPEC §7 M2; C15v2 (M2-WP15) | Hash comparisons and memory grow with reports | Dropped and counted, `hash_drops` by reason (C15) |
| State transfer | 262,144 B/s per identity (§2); one State in flight | C15v2 (M2-WP15), with C6v2's reliable pacing (gap G1) | An adversarial resync client or a churner draws 1 MiB States at the window's rate | The State waits; `resync_timeout` (code 9) past twice the R1 bound; reports during a transfer are counted, `hash_drops.resync_pending` |
| Resyncs per identity | 2 mismatch resyncs per session, the third closes; `too_slow` at 3 behind-history resyncs in 300 s | resilience.md §4 (M2-WP10) | Unbounded serialization and transfer | `nondeterminism` (10), `too_slow` (8), with server-enforced rejoin backoff |
| Replication input queue | 8 per player; one applied per tick | C15 replication server | A jitter buffer grown by a flood | The oldest is evicted, counted `inputsEvicted` (C15) |
| Snapshot bytes | 1,100 B per snapshot, every 2 ticks | C15 replication server | — (server output, not client-driven); it is replication's transfer budget (§2) | Entities deferred by priority, counted (C17 › snapshot fill) |
| Baselines | 64 ticks of history | C15 replication server | An old ack forces a diff against an old world | An ack outside the history gets no baseline (a full diff, inside the Snapshot budget), as v1; under v2 the baseline is the newest ack's record, kept past the ring (M2-E23) |
| Per-client work | §3.3's per-client budget (outbound and its State's copies; inbound is its bucket's) | C19 (M2-WP19) | Any work a cap above forgot | `client_cost` close, that client alone (gap G4) |

**The inbound budget's numbers.**
- **It scales with the tick rate** (review P4). Packets go out once per tick (bandwidth.md §2) and `tickRate` may be 1..1000. An honest client sends one datagram per tick of under 128 B of UDP payload (bandwidth.md §3: about 42–47 B). Charged at the 128 B floor, that is half the 256 B refill at every rate: a 2× margin, which a fixed rate (the draft's 16,384 B/s) lost above 64 Hz and broke above 128 Hz. The per-model `Config` sets the rate from the session's tick rate (G3).
- **Why the depth is two datagrams** (review P5). S12 pads a path response, and the client's first packet on a new path, to 1,200 B. With a depth of one datagram, any Input in the previous refill interval left the bucket short of 1,200 B, and after a padded first packet the bucket took 73 ms to refill, so the response to the server's challenge was dropped whenever the RTT was under about 70 ms. At 2,400 B both padded frames pass back to back after an ordinary Input. The attack model is unchanged: the depth is spent once, then the client is held to its 256 B per tick, so a burst costs at most 2,656 B in a tick (15,416 wu), and it cannot be repeated until the bucket refills in 9.4 ticks.
- **Only authenticated datagrams charge it** (review S3). The draft charged by CID before the AEAD, which let an attacker who can sniff the CID and inject (shared Wi-Fi, without the power to drop) drain an honest client's bucket with about 16 KB/s of forgeries. Charging after the AEAD and the replay check means only the client's own, new datagrams spend its bucket. The forger's cost to the server, an AEAD open per forgery, is bounded by the shard limiter's per-prefix share, not by the victim's bucket. That is the residual: a forger on the victim's own prefix (the same NAT) shares that prefix's share, and its forgeries can delay the victim's handshake-limited traffic, never its connection's.
- **It is not part of the closing meter** (review P6, §3.2): the bucket itself enforces it, so a client that stayed within its cap is never closed for inbound work after a late tick.
- **Opens past the bucket are not bounded by it** (handoff H7). The bucket is charged after the AEAD (wire-v2.md B.7, step 7 after step 5), so a datagram over it has already been opened, and §3.3's inbound terms count opens only up to the bucket. A client holding valid keys can therefore cost the server opens at line rate, dropped one by one. What bounds them is B.7 step 2's pre-authentication verify budget (SPEC §4.5), and that budget has no number yet. It is local policy, not a wire value, so it does not touch the freeze.
  - **The bound, derived.** With V datagrams per connection per tick through step 2, the worst tick is V opens at the ceiling (1,972 wu each) and what the bucket admits parsed: at most two 1,200 B datagrams, 2,400 wu, because a third would pass its 2,656 B. So **V × 1,972 + 2,400 wu**. §3.3's inbound counts 15,416 wu of that tick, 12,760 of opens (20 at the floor) and 2,656 of parse, and both of its terms describe the same bucket, so the add-on is **V × 1,972 + 2,400 − 15,416 wu**: 26,424 wu per connection at V = 20, where the formula's total is 41,840 wu.
  - **The least V is a sustained cost.** V must be at least what the bucket admits, 20 datagrams in a tick with the depth spent and more after a late tick's refills, or step 2 would refuse them first. An empty bucket stops nothing, since the open comes first, so at V = 20 a flood costs 20 full opens per connection every tick, not once per 10.4 ticks: 1,416,782 wu, **about 1.30 ms per tick, for about 11.5 Mbit/s per client**.
  - **Both baselines.** Against the all-burst tick, one burst, the add-on is the formula above. Against the on-time tick, which admission reserves, the sustained flood adds V × 1,972 + 256 − 1,520 wu: 38,176 wu per connection and 1,221,632 wu per session at V = 20. So about 3.7 flooding sessions use up the 25% margin of a core sized on the on-time tick, and a flood needs no coordination beyond that. A flat datagram count is therefore the wrong unit. H7 sizes the verify budget as a token bucket denominated in work units, and M2-WP14 weighs its size against victim starvation by spoofed junk (handshake.md §2.8).

## 5. Part B: blocked on §9.1

Part B waits for the maintainer's §9.1 ruling (the production host class) and is not attempted here (PLAN §5). It is:
- the §5 tick budgets at the reference sizes and the §9.6 size (R64): for L32 the on-time tick against the row, with the sibling's state recorded (§3.3);
- the work-unit-to-time calibration (§3.1), with AEAD's class from `tools/ci/aead-cost.sh`'s rows on that host. Every timing run records what the core's SMT sibling was doing, and part B tests the sibling hypothesis (§3.1, §3.3);
- the sizing margin (at least 25% headroom) and sessions per core, reserving the on-time cost (§3.3);
- decode p99 and the build flags (WP13-3: baseline, `x86-64-v3`, native), each with Poly1305's portable backend (§3.1);
- the verify budget's value for the opens past the bucket, with M2-WP14 (H7);
- the whole-state limit re-measured with the ballast codec (§3.4), and the hash-tick clone's share;
- server egress per core against the host's NIC share (§2).

Meanwhile the method is fixed. `tools/ci/budgets.sh` prints this machine's timings unrecorded, and a ruling costs one rerun.

## 6. Gaps, erratum candidates and handoffs

Each is classified. None is maintainer-class.

| Id | What | Owner | Class |
|---|---|---|---|
| G1 | The state-transfer budget needs a per-connection reliable-send rate in the scheduler seam, set by the model per message class: C6 sends a queued message as fast as its window allows | C6v2 (M2-WP9 folds; M2-WP14 builds) | engineering: decided (§2) |
| G2 | One serialization per head tick, shared by every client's reliable queue: a refcounted send in C7v2, so a State is not copied twice per client (superseded: docs/m2/CONTRACTS.md C13 › Shared reliable messages). Until it exists, the one-State-per-tick rule bounds the copies | C7v2 (M2-WP9; M2-WP14) | engineering: decided (§3.3) |
| G3 | The per-connection inbound budget: 256 B per tick of the session's rate (set by the per-model `Config` from the tick rate, review P4), a 2,400 B depth, charged after the AEAD and the replay check (review S3); its drop reason `conn_rate`; forgeries charged to the shard limiter's per-prefix share, drop reason `prefix_rate` (superseded: docs/m2/CONTRACTS.md C7v2 › The inbound budget) | C7v2 (M2-WP9; M2-WP14) | engineering: decided (§4) |
| G4 | Two v2 close reasons: 18 `session_cost` (server; the session exceeded its step ceiling with no single-input culprit: the all-neutral row over it, or a third unattributed `cost_substitution` in 60 s; the client may rejoin elsewhere through the backend) and 19 `client_cost` (server; that client's outbound work exceeded its budget; no automatic rejoin). A single-input culprit of an over-ceiling step closes `sim_culprit` (15). And **C19 runs the attribution** (review S1): on `SimError::OverCeiling`, resilience.md §3's trial steps from the pre-step state, `cost_substitution` counted. wire-v2.md §5 (M2-WP8's) has neither code, and `sim_fault` would blame a sim fault for a declaration bug | wire-v2.md §5 and C19 (M2-WP9; M2-WP19) | engineering: decided (§3.2) |
| G5 | Admission refusals for a lockstep state (C19's `StateAdmission`): `state_needs_slicing`, for a sim whose declared state exceeds the whole-state limit with a codec that cannot slice; and `slices_exceed_hash_interval`, when ⌈(clone + encode + hash) ÷ per-tick share⌉ exceeds the hash interval (review P1; ballast-k6 at L32's 30 ticks is refused) | C19 (M2-WP9; M2-WP19) | engineering: decided (§3.4) |
| M2WP11-RESUMABLE | C14's `StateCodec` gains a resumable encode and its laws: a declared minimum slice, progress, termination within ⌈max_len ÷ minimum⌉ calls (superseded: docs/m2/CONTRACTS.md C14 L7), slice concatenation equal to `encode`, typed `SliceTooSmall` and `CursorMismatch` (§3.4, review C3) | C14 at the freeze (M2-WP9); the kit (M2-WP17) | engineering: decided |
| M2-C12-RECORD | C-E28 makes `docs/m1/baselines/c12-timing-*.json` the home of C12's record, while the M1 sign-off record cites those files as M1's evidence at 99598bf. `tools/ci/timing.sh` now requires its output path and refuses `docs/m1/`, and CONTRIBUTING's C12 row names `docs/m2/baselines/`. An M1 erratum should say the same, so the contract stops pointing at frozen evidence | M1 CONTRACTS erratum (M2-WP9 or M2-WP24) | engineering: decided |
| H1 | C15v2: the transfer bucket per identity, one State queued per tick, 4 commits per catch-up iteration, `state_deferred` | M2-WP15 | engineering: decided |
| H2 | R64's per-client diff grows as clients × entities (§3.3): if part B finds it over budget, a shared per-tick change set | M2-WP16 | engineering: input to part B |
| H3 | resilience.md §6's whole-state limit (about 52 KiB) is the copy floor; with a real codec it is about 35 KiB on this machine. resilience.md is M2-WP10's and is not edited here | M2-WP11 B re-measures | engineering: recorded |
| H4 | A desync bundle's State (SPEC §5) is a reference to the generation the client held at the mismatch, not a copy: one body per client, 33.6 MB of a ballast-k6 session's 114.5 MB (§1.3; M2-E21). The session's reservation also carries the sim-fault path's pre-step copy and, sliced, a second State cache (review C4, P1): `reservation()` includes both | M2-WP15 (the bundle and `reservation()`) | engineering: decided |
| H5 | The kit checks a sim's cost independently of its own charging: wasm32 under wasmi, harness-measured fuel per step against the declared cost over fuzzed inputs, within a declared band (review S2) | M2-WP17 | engineering: decided |
| H6 | A DST case for a downlink slower than the transfer budget (a ballast-k6 transfer at 0.8 Mbit/s): the breaker trips, other clients' R2 projection unchanged (review C6) | M2-WP20 | engineering: decided |
| H7 | Opens past the inbound bucket are bounded only by wire-v2.md B.7 step 2's verify budget, which has no number (§4). M2-WP14 builds it per connection as a token bucket in work units, admitting at least the bucket's 20 datagrams per tick, drops counted `verify_budget`, weighs its size against victim starvation by spoofed junk (handshake.md §2.8), and adds the DST case of a valid-key flood at line rate. M2-WP11 B calibrates it on the §9.1 host and adds the add-on to what the sizing margin carries: V × 1,972 + 2,400 − 15,416 wu per connection over the all-burst tick, V × 1,972 + 256 − 1,520 wu over the on-time tick. Local policy, no wire change | M2-WP14; M2-WP11 B | engineering: decided |

## 7. Reproduce

- `cargo test -p netcore-dst --test budgets` reruns the whole record and the documents check in the normal suite, on both OSes.
- `tools/ci/budgets.sh check` runs the same test target (the record and the SPEC and budgets.md lines; review C5: it ran only the record before) and then prints the wall-clock ballast timing (release; one process; a few seconds), unrecorded. `tools/ci/budgets.sh write` rewrites the record after a deliberate change, in the same commit.
- The ballast's own tests: `cargo test -p netcore-dst --lib ballast`.
- The AEAD charge (§3.1): `NETCORE_TIMING_SIBLING=<state> tools/ci/aead-cost.sh <out.csv>` sweeps every length on the host, pinned, writes a record and prints the derivation; `tools/ci/aead-cost.sh --derive <csv>` reprints it. It is `crates/netcore-dst/examples/aead_cost.rs`, attended, wall-clock and in no gate. The committed records are checked in the normal suite (`the_aead_rule_is_the_least_that_covers_the_record`, `the_aead_cost_records_name_the_locked_crates`, `the_tick_figures_come_from_the_cost_records`).
- C12 under the setting: `NETCORE_TIMING_SIBLING=<state> tools/ci/timing.sh <out.json>`, on each OS; `docs/m1/` is refused, in any case.
