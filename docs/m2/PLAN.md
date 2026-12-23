# M2 plan

**Status:** adopted 2026-10-18 (draft 0.2, after an AI critic pass; AI review, not independent review). Plan altitude: order, work packages, baselines, freezes and gates. Types and signatures go in `docs/m2/CONTRACTS.md` (M2-WP0 drafts it; M2-WP9 freezes it). Written against SPEC draft 0.6 at `main` 3ab4441, after M2 prep. Every call is *decided* (engineering; the maintainer can veto) unless it is marked *maintainer*. It lands as `docs/m2/PLAN.md`, together with the SPEC edits in §8.

0.2 applies the critic's findings, as the seat ruled them (D1–D12).

**Scope:** SPEC §7 M2, plus the M1 residuals routed here (§4 › Residuals).

## 1. Shape

SPEC §7 (L589) fixes the order. Every milestone follows M1's process:
1. its design;
2. an adversarial design review;
3. the maintainer's rulings on its findings;
4. the maintainer's go;
5. a contracts freeze;
6. a parallel build;
7. verification;
8. sign-off.

M2 follows it exactly.

- **Stage 1, design.** Design items 1–7, plus only the port that item 1 needs: "far enough to record the reference sessions' tick and snapshot rates" (§7 M2 L658).
  - The port builds against the **port baseline**: a draft of C13–C17 merged with M2-WP0. It is a baseline, not a freeze. It carries no tag, and the design review may change it without errata.
  - C13's slot-by-identity binding is a draft owned by item 3 (M2-WP7). C14's work-unit meter is a draft owned by item 7 (M2-WP11).
- **Gate** (§7 L589):
  - the M2 adversarial design review over `docs/m2/design/*`, the draft `docs/m2/CONTRACTS.md` and the draft v2 part of `PROTOCOL.md`;
  - then the maintainer's rulings on its findings;
  - then the **maintainer's go**.
- **Stage 2, build.** It opens with the **M2 contracts freeze**: tag `m2-contracts-freeze`, on the M2-WP9 merge after the go.
  - Every contract, C13–C14 included, freezes there.
  - Later changes are errata `M2-E1…`.
  - Everything the port left out (rollback and prediction, resync, interpolation, lag compensation, the kit, the async code) is built here.
- **One `PROTOCOL.md`.**
  - The v1 text stays frozen and untouched (errata only).
  - Wire v2 is added as a v2 part at the M2 freeze, under a new `protocolId`. Until then the v2 text is drafted in `docs/m2/design/`.
  - The async-log layout is versioned independently of `protocolId`: its records lead with their own format-version byte (SPEC §4.6).
  - v1 stays implemented and tested, because every M1 exit stays met. The M2 server binds only v2 listeners.
- **Contract ids** continue M1's series: C13 and up, and an addendum of `C3v2`, `C4v2`, `C6v2`, `C7v2`, `C8v2`, `C9v2` and `C10v2`. SPEC item 5 names only C6, C8, C9 and C10, but C3, C4 and C7 change too and parallel work packages build against them.

## 2. Order of work: SPEC §7 M2 design items 1–7

| Item | Work packages | Starts | Must finish before |
|---|---|---|---|
| 1. Port over v1 far enough; record rates; set the bandwidth target | M2-WP0–M2-WP5 | now | item 4 (M2-WP8) |
| 2. Confirm the provisionals; async-log byte layout | M2-WP7; M2-WP6 (layout document only) | now | M2-WP8 (profile, token-key scope); the design review |
| 3. Handshake design (and C13's slot-by-identity binding) | M2-WP7 | now | M2-WP8, M2-WP9 |
| 4. v2 header design against the target | M2-WP8 | after M2-WP5 and a draft of M2-WP7 | M2-WP9 |
| 5. v2 contracts addendum | M2-WP9 | alongside M2-WP7; after M2-WP8 and M2-WP10 | the design review |
| 6. Breaker, memory budget, sim-fault response, windows | M2-WP10 | after M2-WP2 and M2-WP4 | M2-WP9 |
| 7. Budgets (and C14's meter) | M2-WP11 A (host-independent); B (§9.1) | A after M2-WP5 and M2-WP10; B once §9.1 is ruled | A: the design review. B: exit X8a only |

### 2.1 Item 1, concretely (M2-WP1–M2-WP5)

**Port scope:** only the paths that produce wire bytes in steady state.

| Crate | Ported for item 1 | Deferred to stage 2 |
|---|---|---|
| `netcore-sim` | the `Simulation` trait (C14 draft, without the meter); `arena` (from `ts/examples/arena-lockstep.ts`, with `botInput`); `arena_replicated`; `wire` (input codecs) | tictactoe; the kit (M2-WP17) |
| `netcore-lockstep` | `wire` (State with reason start, Inputs, Confirm under v1); `server` (commit rule, Confirm streaming, hash recording and comparison, with a mismatch counted only); `client` (confirmed-state stepping, hash reports, acknowledgements, lead control, input redundancy) | prediction and rollback, resync (M2-WP15) |
| `netcore-replication` | `wire` (Welcome, Input, Snapshot); `server` (acknowledged baselines, byte budget, priority accumulators, interest, input queue); `client` (snapshot decode-and-apply, acknowledgements, input sending) | prediction, interpolation, lag compensation (M2-WP16) |
| `netcore-dst` v0 | a multi-node network over C7 endpoints and the C13 seam (the Rust `MessageLink`/`LinkStats`, with peers named by `ConnId`); per-link streams; a byte meter | the full harness (M2-WP20) |

**Reference sessions** (SPEC §5 Sizes; the §9.6 default):

| Id | Model and sim | Size | Rates | Role |
|---|---|---|---|---|
| L32 | lockstep, arena | 32 players | 60 Hz; hash every 30 ticks; history 1024; max lead 120 | the §5 reference and the §9.6 lockstep size |
| R32 | replication, arena_replicated | 32 players, 500 entities (468 moving pickups) | 60 Hz tick, 30 Hz snapshots, 1100-byte budget, input queue 8 | the §5 reference |
| R64 | as R32 | 64 players, 2,000 entities | as R32 | the §9.6 size |
| L2, L8, R8×100 | as above | small | as above | informative scaling |

- **Rates.**
  - The plan **overrides the TS harness's 30 Hz lockstep default with 60 Hz**: the rate SPEC §4.8's breaker floor and §4.5's packet-rate examples assume.
  - Replication keeps the TS defaults.
  - Each driver flushes once per tick, so the packet rate equals the tick rate.
- **Interest.** Replication runs without interest, where the budget binds (the binding case), and with a radius (informative).
- **Link conditions.** 8 seeds × 120 s of virtual time after a 10 s warm-up:
  - **C1:** RTT 40 ms, clean;
  - **C2:** RTT 150 ms, 2% loss each way;
  - **C3:** the §5 R2 degraded profile, recorded for M2-WP10 and not binding.

**Measured,** per client and direction:
- bytes per 1-second window at the IP layer (p50, p99, maximum), with IPv4 (+28 B) and IPv6 (+48 B) header accounting;
- packets per second;
- bytes by layer: IP+UDP, the 25 B sealed overhead, the 8 B reliability header, framing, and model payload by message kind;
- redundancy depth;
- snapshot fill and entities deferred;
- the server's per-session egress.

**Recorded** in `docs/m2/baselines/bandwidth-v1.json`, schema `netcore-m2-bandwidth/1` (C17), written by `tools/ci/bandwidth.sh`.
- A test reruns the seeds and fails on any difference: wire bytes are deterministic under DST.
- The target and its derivation go in `docs/m2/design/bandwidth.md` and SPEC §5's row (provisional).

**Target rule.**
- Per session and direction: 1.10 × the maximum p99 1-second window over C1, C2 and every seed, with IPv6 accounting, rounded up to a whole kbit/s.
- The 10% is v2's **entire** growth allowance: header and model-message changes together.

**TS cross-check.**
- L32 and R32 at C1 also run on TS `SimNetwork` with the same seeds, the lockstep run passing **`tickRate: 60`**.
- Model-message bytes per client-second agree within 2%. Exact equality is impossible, because class-B scheduling moves acknowledgement timing.
- A larger gap is explained before the target is set.

**Estimate** (informative): L32 upstream is about 60 × (81 B of overhead + about 12 B of Inputs) per second, about 87% of it header. So the 10% is about 9.3 B per packet. The CID (8 B) plus the `varU` resync epoch in Inputs (§4.4 L251) already adds at least 9 B, which **exhausts the allowance** (K1).

**Item 1 exit** (M2-WP5 done):
1. M2-WP2 and M2-WP3 pass the v1 model-message vectors (rejects included) and the arena per-tick hash vectors against TS.
2. Every binding session gives an identical record twice, on both OSes.
3. The record is committed and its drift test is green.
4. The cross-check holds, or each gap is explained.
5. SPEC §5 carries the provisional target, with the v1 overhead share per session.

## 3. Work packages

### 3.1 The security-class path rule for M2 (CONTRIBUTING; M2-WP0)

SPEC §6, applied everywhere it reaches:
- **netcore-proto:** `crates/netcore-proto/src/{wire,token,replay,reliable,conn,keys}`. `keys` is new: the HKDF schedule, key update and the cookie key.
- **Model decoders:** `crates/netcore-{lockstep,replication,async,sim}/src/wire/**`, including the client-side decoders of server bytes.
- **Server-side input handling:** `netcore-{lockstep,replication}/src/server/**` and `netcore-async/src/session/**`.
- **Client-side handling of server bytes:** `crates/netcore-{lockstep,replication}/src/client/**` (added by the M2-WP0 review, F).
- **Edges:** `crates/netcore-{io,server}/**`.
- **TS:** `ts/src/{net,security,lockstep,replication,async}`, and the arena codecs `ts/examples/arena-*.ts` that the TS server decodes input through (M2-WP0 review, C11).
- **Docs:** `docs/PROTOCOL.md`.
- **Enforcement:** a settings-checklist item, with a negative control, fails if a model crate uses `netcore_base::codec::Reader` outside `wire/`.

### 3.2 New contracts

| Id | Covers | Port baseline (draft) | M2 freeze |
|---|---|---|---|
| C13 | Model seam: `MessageLink`/`LinkStats` in Rust | peers by `ConnId` | plus the slot-by-identity binding (M2-WP7's draft) |
| C14 | `Simulation` trait, codec laws, determinism kit | the trait and codecs | plus the work-unit meter that `step` charges (M2-WP11's draft) and the kit |
| C15 | Lockstep, replication and async APIs, errors, per-client counters | the item 1 subset | the full v2 APIs |
| C16 | DST: nodes, network, the stream layout (the per-link layout of TS's `SimNetwork`; every other stream disjoint, M2PREP-C3), clocks, faults, meter, nonce audit, paired runs, seed budgets | v0 | full |
| C17 | Measurement records: bandwidth now; tick, wall-clock R2 and syscall records later | bandwidth | all |
| C18 | io driver contract (SPEC §4.7): `RecvMeta`/`Transmit` growth; the per-destination send-error enum | — | yes |
| C19 | Server: a sans-IO `shard` that DST drives (sessions, admission, reservations, cost ceilings, panic containment, signals) plus thin tokio/io glue. Without this split, SPEC's "R1 and R2 on the Rust server under DST" cannot be shown | — | yes |
| v2 addendum | C3v2; C4v2; C6v2 (breaker in the scheduler seam; backoff exactly 2; `docs/m2/c6v2-scenarios.json`); C7v2 (migration, ECN and local address, a typed fatal cause, FUSEC-C8-RUST); C8v2; C9v2; C10v2; test hooks (2³⁶ preset, key-update threshold) | — | yes |

### 3.3 Stage 1 (design, and the item 1 port)

| WP | Scope | Needs | Writes | Sec. | Verification | Exits |
|---|---|---|---|---|---|---|
| M2-WP0 | `docs/m2/` skeleton; skeleton crates sim, lockstep, replication and dst (modules, error enums, code ranges in `netcore_base::code`); the §3.1 rule; CI covered paths; checklist items (lint profile, `wire/`-only decoding, sim bans); the GitHub M2 milestone with an issue per exit bullet | M1 freeze | the port baseline | **yes** (stubs in security-class paths; M1's WP0 needed a retroactive review) | builds on both OSes; a negative control per item | process |
| M2-WP1 | netcore-sim for item 1 (§2.1); the bans made mechanical (clippy `disallowed_types`/`disallowed_methods`); wasm32 and no_std builds | M2-WP0 | C14 draft | yes (`wire/`) | arena hash vectors as new `vectors/v1` categories (C8 erratum, TS-generated); proptest that only the typed error escapes; fuzz per codec | item 1; X4 (part) |
| M2-WP2 | Lockstep port for item 1 (§2.1) | M2-WP0, M2-WP1 | C15 subset | yes | v1 State/Inputs/Confirm vectors and a commit-trace category against TS; fuzz Inputs (server side), State and Confirm (client side) | item 1; X5g (start) |
| M2-WP3 | Replication port for item 1 (§2.1); M2PREP-C4's `inputsEvicted` counter (TS first, behind a failing test) | M2-WP0, M2-WP1 | C15 subset | yes | Welcome/Input/Snapshot vectors including decode-and-apply; fuzz Input and Snapshot | item 1; X5g (start) |
| M2-WP4 | DST v0; every key and entropy stream seeded (M2PREP-P3). The TS half adds a seedable token and key randomness seam in `ts/src/security` | M2-WP0 | C16 v0 | **yes, for the TS half** (review record); the Rust half is T2 | a byte-identical replay; a shared-stream control diverges; a disjointness test | base of X1 |
| M2-WP5 | Bandwidth record and target (§2.1) | M2-WP2–M2-WP4 | C17 record; `bandwidth.md`; the SPEC §5 value | no | drift test; TS cross-check | item 1; X8b |
| M2-WP6 | Item 2, the async-log byte layout only: genesis, entry encoding, a u32 chain version (≥ 2³² rejected), and the format-version byte | — | `design/async-log.md`; into `PROTOCOL.md` at the freeze; M3 confirms it | no (reviewed in the design review) | layout vectors are specified for M2-WP25 | X5g (layout) |
| M2-WP7 | Items 2 and 3: port per core; transport-secured profile; token-key scope; forward secrecy and server_random; admission or a stateless challenge (S3b); used-token partitioning; per-family prefixes; CID routing bits; C13's slot-by-identity; the ProVerif decision (K5) | the io spike | `design/handshake.md`; the PROTOCOL v2 handshake draft | yes | the design review; ProVerif if adopted | X5f, X6 |
| M2-WP8 | Item 4: prefix, CID, key phase, the **required** shorter counter encoding (K1), plaintext ceiling, token fields, close reasons (with the fatal cause), ECN and ack_delay, the extension range; v2 model messages (resync epoch, `simId`, a per-input view tick with FUSEC-V5 fixed, E9 leniency, K7) | M2-WP5, M2-WP7 | the PROTOCOL v2 draft; a byte-budget table | yes | v2 bytes × packet rate ≤ target for every binding session (computed here; M2-WP20 asserts it) | X5, X8b |
| M2-WP9 | Item 5: the addendum, C13–C19 final, each WP's Done criteria. After the go: the M2 freeze, landing the v2 part of `PROTOCOL.md`, the async-log section and the stage 2 skeleton crates (async, io, server) | M2-WP6–M2-WP8, M2-WP10, M2-WP11 A | the M2 freeze | yes (`PROTOCOL.md`) | — | all |
| M2-WP10 | Item 6: breaker thresholds against M1 exit 2 and exit 9 (a)–(g) and the §5 R1/R2 impairments, with C-E32's two cases as trip scenarios; the per-shard memory budget, the receiver fragment-buffer guarantee, and per-model reliable `Config` (WP13-S1, K2); the sim-fault response; recurrence and `too_slow` windows; the convergence count; whole or sliced resync (K6) | M2-WP2, M2-WP4 | `design/resilience.md`; C6v2 rows | no | thresholds justified by DST sweeps, with margin | X1, X2, X5b |
| M2-WP11 | Item 7. **A, now:** worst-state sizes via an arena `ballast` (K6), the state-transfer budget (a rate), cost ceilings in work units with C14's meter, per-client caps. **B, on the §9.1 host:** tick budgets, work-unit calibration, sizing margin, sessions per core, decode p99 and build flags (WP13-3) | M2-WP5, M2-WP10; B also §9.1 | `design/budgets.md`; SPEC §5 values | no | B blocked (§5) | X8a, X8b |

### 3.4 Stage 2 (build, after the go and the M2 freeze)

| WP | Scope | Needs | Sec. | Verification | Exits |
|---|---|---|---|---|---|
| M2-WP12 | TS v2, the oracle (as WP-T): wire, hardening, migration, key update, close reasons, breaker, model messages; **exit 9 under v2 on the TS side** (the exit9 lane, `c6v2-scenarios.json`); REVIEW-WP7-R4; TS Config parity (0x1534, 2 MiB). Each change lands behind a failing test, all before v2 vectors. | freeze | yes | TS suite; ordering | X5 (8, TS 9), X5b, X5h |
| M2-WP13 | Rust wire v2 (`wire`, `token`, `keys`): HKDF per-attempt keys, token fields and key ID, key update, the 2³⁶ close, cookie and CookieReply, padded handshake, close reasons; one `COUNTER_LIMIT` | freeze | yes | W-class v2 vectors; Kani re-run | X4, X5, X5e, X5f |
| M2-WP14 | Rust conn v2: token-keyed state, M2-WP7's admission, a partitioned used-token record, a byte-charging hierarchical limiter, the shard memory budget, migration with the 3× limit, ECN counters, the breaker, backoff exactly 2; **exit 9 under v2 on the Rust side** (the exit9 lane) | M2-WP13 | yes | v2 conn traces; fair-race and byte-flood regressions; (h) ≥ 63 s, no trip elsewhere, C-E32's cases trip | X5 (Rust 9), X5b, X5c, X5f, X6, X7 |
| M2-WP15 | Lockstep completion: prediction and rollback; the SPEC §7 resync rework; v2 messages; rejoin, grace and supersede; the client's `incompatible` close before stepping (L713); the sim-fault response; the typed closes; the server side of the desync bundle; counters | M2-WP2, freeze | yes | resync traces against TS | X1–X4, X5g |
| M2-WP16 | Replication completion: prediction, interpolation, lag compensation and the view floor (two tests); the per-input view tick; v2 leniency, and **v1's leniency labels in `PROTOCOL.md`** (L700, by PROTOCOL erratum); rejoin with a full snapshot; the held entity; replication supersede (L706); the `incompatible` close on Welcome | M2-WP3, freeze | yes | decode-and-apply v2 vectors | X3, X4, X5g, X6 |
| M2-WP17 | The kit: tictactoe; the round-trip shadow and codec laws; wasm32 under wasmi (T2) against native; the WIT mirror checked by a parser test; the `simId` manifest digest with the Linux = Windows test; replication `simId`; declarations held under fuzz | M2-WP1, freeze | yes (codecs) | kit suites | X4, X8b |
| M2-WP18 | netcore-io: quinn-udp, dual stack, canonical addresses, DF probe semantics with a typed refusal, ECN read with Not-ECT sends, pacer, the per-destination error enum, the GRO duplicate test | freeze, spike | yes | Linux and Windows driver tests | X8a |
| M2-WP19 | netcore-server (C19): a runtime per core, port per core, the driver contract, fairness, admission, cost ceilings, panic containment (an unwind boundary at session calls ends that session with a diagnostic), a local allocation agent; refusal of a token whose `simId` differs from its allocation's; refusal of any token whose identity has a sim-nondeterminism close in this session (L705); server-enforced exponential rejoin backoff after `too_slow` (L705); polled signals; a churn limit that keeps a replication session's joins under the game's max_handle(), with a test (M2-WP3 review E); a runtime limit on the memory a replication client retains, with a typed, counted reset or close of the offender, since `reservation` is not a worst case under lagging acks (M2-E23; maintainer's ruling, 2026-11-10) | M2-WP15, M2-WP16, M2-WP18 | yes | shard under DST | X2–X4, X8a, X8b |
| M2-WP20 | DST full: per-node clock drift and steps, Unix offsets, process loss, per-link MTU, cross-process nonce audit, paired R2 runs, the R1-bound evaluator. Suites: X1–X3, X6, X7, X8b; **the sim-fault test** (one client's inputs crafted to fault while other sessions continue, L673); **the breaker's no-trip on the §5 R1/R2 degraded client** (X5b) | M2-WP4, M2-WP14–M2-WP19 | no | a planted-coupling negative control per suite | X1–X3, X5b, X5f, X6, X7, X8b |
| M2-WP21 | v2 conformance: `vectors/v2/` (generator, manifest, C8v2 grader, coverage over v2 TS modules); oracle and fuzz targets for every new decoder, the sim codecs, migration and key-phase traces; canaries; the campaign. WP10-T1: the minimal trace `Config` already landed (`crates/netcore-difftest/src/engine.rs` 396–415), so this WP profiles the remaining throughput cost. ERRATA-REVIEW-P4: `oracle_error` for v2. | M2-WP12–M2-WP17, M2-WP25 | no | M1 exits 1, 3, 4 under v2 | X5, X5d, X5e, X5g, X5h |
| M2-WP22 | v2 interop, **exit 2 only** (C10v2 on `netcore-interop` std sockets): clean and impaired, with a forced migration, a key update and the 3× check | M2-WP12, M2-WP14 | no | — | X5 (2), X5c |
| M2-WP23 | Supply chain and CI, continuous (§3.5); the model crates join exit 7's loop; new lanes as runner-agnostic `tools/ci/*.sh` | throughout | no | negative controls | X5 (5, 7) |
| M2-WP24 | Measurement: zero allocation on the v2 packet path; C12 timing for v2. **B (§9.1):** tick budgets at both sizes, the wall-clock R2 check (10 A/A + 10 runs), syscall counts | M2-WP13, M2-WP14, M2-WP19 | no | C17 records | X5a, X8a |
| M2-WP25 | netcore-async port: chain, replica, expected-head CAS, per-player idempotency, deadlines, on M2-WP6's layout | freeze | yes | chain vectors against TS, every divergence kind; fuzz the command decoder | X5g |
| M2-WP26 | Replication loss recovery (M2-E22's follow-up, M2-E23): a lost write's score comes back; baselines past the ring, so a stale or late ack keeps the client's world; a v2 client's 128-tick history | M2-WP16 | yes | the loss-recovery bar, Rust and TS | X3, X5g |

**Merge order.**
- M2-WP0 first. Then M2-WP1 → M2-WP2/M2-WP3 → M2-WP5; M2-WP4; and M2-WP6 and M2-WP7 at any time.
- Then M2-WP8 → M2-WP10/M2-WP11 A → M2-WP9's draft. Then the design review, the rulings, the go, and M2-WP9's freeze.
- Stage 2:
  - M2-WP12 alongside M2-WP13 → M2-WP14;
  - M2-WP15, M2-WP16, M2-WP17 and M2-WP25 in parallel;
  - M2-WP18 → M2-WP19;
  - M2-WP20 to M2-WP22 as their inputs land;
  - M2-WP23 throughout; M2-WP24 last.
- **Critical paths:** M2-WP1 → M2-WP2 → M2-WP5 → M2-WP8 → M2-WP9 (stage 1); M2-WP13 → M2-WP14 → M2-WP22, and M2-WP12 → M2-WP21 (stage 2).
- **Security-class work packages** carry a review record ("AI review, not independent review"): M2-WP0 to M2-WP3, the TS half of M2-WP4, M2-WP7, M2-WP8, M2-WP9, M2-WP12 to M2-WP19, M2-WP25 and M2-WP26.

### 3.5 Dependencies

- **T0:**
  - `hkdf` 0.13 and `sha2` arrive with wire v2. `hkdf` re-exports `hmac`, which serves the cookie MAC, so there is **no direct `hmac`**.
  - `x25519-dalek` 3 arrives only if K5's ephemeral share is adopted. Before it is used, M2-WP23 records audited-crypto evidence for its `curve25519-dalek` 5.x, by a cargo-vet import or a recorded audit. Without that evidence, K5's ephemeral share is dropped. It is an input to the handshake design, not a requirement.
- **T1:** `quinn-udp`, `tokio`.
- **T2:** `wasmi`, `wit-parser`.
- **ProVerif** is a GPL, build-time-only tool: never shipped or linked, and not from a public registry. It needs:
  - an exact-source pin (official URL plus sha256);
  - the 7-day cooldown;
  - an allowlist entry: a `docs/DEPENDENCIES.md` tools row.
- **SPEC §4.9** is updated for these additions (§8, E-2).
- **Rows:** each lands with the work package that adds the dependency. After the M2 freeze, a new dependency needs an M2 CONTRACTS erratum first, as WP12's rule did in M1.

## 4. Traceability: M2 exit bullets → work packages

| Exit (SPEC §7 M2) | Work packages |
|---|---|
| X1. R1 and R2 under DST, paired exact: one State per divergence, a transfer over 3 s, an adversarial resync client, a slow device, clock faults | M2-WP15, M2-WP20 (M2-WP4, M2-WP10, M2-WP14) |
| X2. `too_slow`; nondeterminism; `resync_timeout` | M2-WP15, M2-WP19, M2-WP20, M2-WP10 |
| X3. Rejoin within grace with R2 unchanged; `superseded`; panic containment | M2-WP15, M2-WP16, M2-WP19, M2-WP20 |
| X4. Kit; `incompatible` before stepping; token `simId` refusal | M2-WP1, M2-WP17, M2-WP15, M2-WP16, M2-WP13, M2-WP19 |
| X5. M1 exits stay met; v2 meets 1–10 with `vectors/v2/` | M2-WP21 (1, 3, 4), M2-WP22 (2), M2-WP24 (6), M2-WP23 (5, 7), M2-WP12 (8), M2-WP12 and M2-WP14 (9), all security-class WPs (10) |
| X5a. Exit 6 on the v2 path; exit 10 for every v2 security-class PR | M2-WP24; the security-class WPs |
| X5b. (h) keeps 60 s; the breaker's (h) close ≥ 63 s; no trip in exit 2/9 or on the §5 R1/R2 degraded client | M2-WP12, M2-WP14, M2-WP10, M2-WP20 |
| X5c. Migration and key update in impaired interop; 3× on an unvalidated path | M2-WP13, M2-WP14, M2-WP22 |
| X5d. New decoders, sim codecs, migration and key-phase traces fuzzed | M2-WP21 |
| X5e. Kani replay re-run on any window change | M2-WP13, M2-WP21, M2-WP23 |
| X5f. Foreign Challenge fails; the 2³⁶ close; a too-small path fails the handshake | M2-WP13, M2-WP14, M2-WP20, M2-WP9 |
| X5g. Lockstep commit and resync traces, async chain, replication decode-and-apply match TS | M2-WP21 with M2-WP2, M2-WP3, M2-WP6, M2-WP15, M2-WP16, M2-WP25 |
| X5h. The v2 readings of exit 8 and of exit 1's coverage bar | M2-WP12, M2-WP21 |
| X6. Lag-comp tests; fair race; byte flood at each IPv6 level | M2-WP16, M2-WP14, M2-WP20 |
| X7. Backoff of exactly 2 and RTO_b under DST | M2-WP14, M2-WP20 |
| X8a. Wall-clock R2 check; tick budgets on the reference host at both sizes | M2-WP24 B, M2-WP11 B, M2-WP19, M2-WP18. **Blocked on §9.1** |
| X8b. Session cost ceiling; bandwidth target under DST | M2-WP19, M2-WP17, M2-WP20, M2-WP5, M2-WP8, M2-WP11 A |

**Residuals:**

| Residual | Work package | Disposition |
|---|---|---|
| S3b | M2-WP7, M2-WP14 | stateless challenge and cookie |
| C-E32 | M2-WP10, M2-WP12, M2-WP14 | breaker trip scenarios |
| FUSEC-C8-RUST | M2-WP14 (C7v2) | typed fatal cause |
| FUSEC-V5 | M2-WP8 | view-tick width |
| WP13-3 | M2-WP11 B, M2-WP24 | decode p99 and build flags |
| WP13-S1 | M2-WP10, M2-WP19 | per-core memory check |
| WP10-T1 | M2-WP21 | profile the remaining cost |
| ERRATA-REVIEW-P4 | M2-WP21 | `oracle_error` for v2 |
| REVIEW-WP7-R4 | M2-WP12 | ByteWriter masking → typed error |
| M2PREP-C3, M2PREP-P3 | M2-WP4 | disjoint streams; seeded keys |
| M2PREP-C4 | M2-WP3 | `inputsEvicted` counter |

## 5. What waits on the maintainer, and how work proceeds

- **§9.1 host class** (*maintainer*, deferred) blocks only M2-WP11 B and M2-WP24 B, so exit X8a, and through it **M2 sign-off**. Nothing else waits on it.
  - **Narrowed** (§8 edits E-1, E-3 to E-5). Sizes, the transfer budget and the caps are bytes and rates; ceilings are work units. All of them are set now.
  - **Meanwhile:**
    - the C17 method is fixed;
    - the tick and wall-clock R2 harnesses are dry-run on the development PC's pinned core as tracked baselines;
    - build flags are measured (baseline, `x86-64-v3`, native).

    A ruling then costs one re-run, not a redesign. Recommendation: build the server at `x86-64-v3` unless the chosen class lacks it.
- **CI lanes** block nothing. The new lanes are `tools/ci/*.sh`, which any runner invokes the same way.
- **The maintainer's go** (§7 L589) after the design review and the rulings is a scheduled checkpoint, not an open question. Stage 1 is design, item 1's port included, and needs none.

## 6. Risks and biggest unknowns

| # | Risk or unknown | Recommendation (decided; the maintainer can veto) |
|---|---|---|
| K1 | **The 10% allowance is exhausted.** The CID plus the resync epoch is at least 9 B against about 9.3 B per lockstep packet | M2-WP8 **must** define a shorter counter encoding: a truncated counter is reconstructed against the highest committed counter (H + 1, as QUIC reconstructs packet numbers), so counters need no restart per key and continue across key updates (SPEC §4.4, E-8), with the fixed-offset XDP prefix kept. Every other added byte is paid for too. A remaining shortfall is reported with numbers before the target changes. |
| K2 | **About 3.5 MB of reliable reservation per server connection** (C-E15); an R64 session holds about 224 MB | Per-model reliable `Config` from each model's declared maxima (M2-WP10). Admission refuses, typed, past the shard budget. |
| K3, K4 | **The port inherits TS behaviour, and drift between TS, native and wasm32** | A minimal port at parity; stage 2 changes land behind failing tests in both implementations. TS hash vectors from M2-WP1's first commit; wasm32 builds from M2-WP0. |
| K5 | **The handshake is the largest security unknown,** and its review is AI-only (not independent review) | **A stateless sealed challenge** plus the cookie under load: no per-attempt state, which fixes S3b. Used-token caps per allocation. **ProVerif** before the freeze, time-boxed to 5 days (§3.5). An ephemeral X25519 share computed after the token opens and passes the pacing, caps and budgets (and, under load, the cookie), subject to §3.5's audit evidence; suite 2 keeps the shares on the wire, zero, without it. Random epoch keys per epoch, erased after their life (handshake.md H3; SPEC allows both). 16 CID routing bits. IPv4 prefixes /32 within /24. |
| K6 | **Resync at a large state may exceed the tick budget** (the arena is about 0.7 KB) | `ballast` states at 64 KiB, and at the largest size whose **whole State message fits 2²⁰ bytes** (`MAX_STATE_BYTES`; PROTOCOL §Sizes). Budgets at both. Whole or sliced is decided by measurement. M2-WP20 forces sliced on if it is chosen. |
| K7 | **Leniencies and view-tick width** | v2 decoders are canonical-only. The view tick is a bounded signed offset per input, in 1/256-tick units, capped by `maxRewindTicks`. |
| K8 | **The work-unit meter** | `step` charges a C14 meter; the kit fuzzes charged ≤ declared. |
| K9 | **quinn-udp on Windows** (DF, `may_fragment`, GSO, ECN) | A week-1 spike, before M2-WP7 and C18. A refusal is typed. |
| K10 | **Compute, and scope** (about 3× M1) | About 5 h of campaign at five targets at a time; seed budgets in C16; attended. Stage 1 stays minimal. |

## 7. Suggested first two weeks (2026-10-19 to 2026-11-01)

**Week 1, in parallel:**
- **M2-WP0** (2–3 days; reviewed at once).
- **The M2-WP7 draft** and **M2-WP6** (both document-only).
- **M2-WP1** in a worktree against the draft C14. TS side: the arena hash generator and the v1 model-message categories, with their C8 erratum.
- **M2-WP4**, both halves.
- **Two one-day spikes** (informative): quinn-udp on Windows and WSL2 (K9), and a TS-only bandwidth estimate at 60 Hz to size K1.

**Week 2:**
- **M2-WP2** and **M2-WP3**.
- **M2-WP5**'s wiring once M2-WP2's byte-producing paths land.
- **M2-WP7** to a lens pass.
- **The ProVerif model** started, once its pin is in place.

**End of week 2 (target):**
- M2-WP0, M2-WP1 and M2-WP4 merged;
- M2-WP2 and M2-WP3 in review;
- the M2-WP6 and M2-WP7 drafts in hand.

Item 1's exit lands in week 3.

## 8. SPEC edits landing with this plan

They land in the PR that adds `docs/m2/PLAN.md`. Line numbers are for `docs/SPEC.md` at 3ab4441.

- **E-1, L38** (Status at a glance › Maintainer questions).
  - Old: `§9.1 production host class (due before the M2 budgets)`
  - New: `§9.1 production host class (due before the M2 time budgets, §7 M2 item 7)`
- **E-2, L398** (§4.9 Allowlist).
  - Old: `  - *Later:* `hkdf`, and `sha2` as T0, arrive with wire v2 (M2); the identity signing crates arrive with M3.`
  - New: `  - *M2:* T0: `hkdf` and `sha2`, with wire v2 and the async log (hkdf re-exports `hmac`, which serves the cookie MAC, so `hmac` is not a direct dependency); `x25519-dalek` only if the M2 handshake design adopts an ephemeral share and audit evidence for its `curve25519-dalek` 5.x is recorded. T1: `quinn-udp` and `tokio`. T2: `wasmi` and `wit-parser`; and, if the handshake design runs it, ProVerif, a GPL build-time tool that is never shipped or linked, pinned to an exact source and digest under the release-age cooldown, with an allowlist row. After the M2 contracts freeze, a new dependency needs an M2 CONTRACTS erratum. *Later:* the identity signing crates arrive with M3.`
- **E-3, L515** (§5 intro).
  - Old: `at M2 the absolute budgets are set on the production host class (§9.1).`
  - New: `at M2 the absolute time budgets are set on the production host class (§9.1); the host-independent budgets (sizes, the state-transfer budget, cost ceilings in work units) are set in the M2 design (§7 M2 item 7).`
- **E-4, L664** (§7 M2 design item 7).
  - Old: `7. On the §9.1 host class, at the §5 sizes and the §9.6 size: the absolute budgets, the worst-state size, the cost ceilings and the state-transfer budget, each reported as decided (the maintainer can veto).`
  - New: `7. The budgets, at the §5 sizes and the §9.6 size, each reported as decided (the maintainer can veto). Host-independent, set in the M2 design: the worst-state size, the cost ceilings in work units, the state-transfer budget and the per-client caps. On the §9.1 host class: the absolute time budgets (the §5 tick rows, the work-unit-to-time calibration, the sizing margin and the sessions per core).`
- **E-5, L791** (§9 Open › 9.1).
  - Question cell.
    - Old: `Engineering then sets the absolute budgets on it (§7 M2).`
    - New: `Engineering then sets the absolute time budgets on it (§7 M2 item 7); the host-independent budgets do not wait for it.`
  - Due cell.
    - Old: `before the M2 budgets are set`
    - New: `before the M2 time budgets are set`
  - Blocks cell.
    - Old: `the M2 budget exit`
    - New: `the M2 wall-clock exit (the tick budgets on the reference host and the wall-clock R2 check), and so M2 sign-off`

**Not edited now** (they land with M2-WP5 or M2-WP9):
- L523: §5's bandwidth value, with M2-WP5.
- L6 and L30: `PROTOCOL.md` gains a v2 part, with the M2 freeze.
- L215, L225 and L255: the provisional markers confirmed or replaced, with M2-WP9.
