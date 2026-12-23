# netcore specification

**Status:** DRAFT 0.6 (2026-10-14). Design altitude. Nothing here is built unless marked *exists*. Drafts 0.1–0.4 went through four AI adversarial review rounds for M1; the last, a diff check of 0.4, left only low findings, all applied. That is not independent review (§9.3). Drafts 0.5 and 0.6 are polish rounds. They also add design content, mostly for M2 and later, and close M1 contract gaps; each new item is *decided*. Draft 0.5's additions have had two AI adversarial checks, and draft 0.6's have had two AI checks, one of them adversarial, whose findings are applied. A third, read-only convergence round on 0.6 reported defects only; its fixes are applied, and a verification round then found no M1 blockers.
**Scope:** everything netcore will be: engine, server, backend, storage, bindings and operations.
**Companion documents:**
- [`PROTOCOL.md`](PROTOCOL.md) is normative for encodings and behaviour: the wire, receive processing, sender obligations S1–S10 and the determinism rules. This spec targets wire v1 as amended by errata 1 (`PROTOCOL.md` §Errata) and, from M2, wire v2 (`PROTOCOL.md` › Wire v2).
- [`ARCHITECTURE.md`](ARCHITECTURE.md) explains the models. Where ARCHITECTURE.md, CONTRIBUTING.md or README.md differs from PROTOCOL.md or this spec, PROTOCOL.md and this spec win. Two M1 work packages bring those documents into line: WP0 (repository setup) and WP-T (the TS oracle fixes), both specified in CONTRACTS.md.
- [`m1/CONTRACTS.md`](m1/CONTRACTS.md) holds the M1 interface contracts: types, signatures, the vector schema, harness parameters and the work packages.
- Coding conventions (error handling, lints, toolchain pins, CI mechanics, supply-chain settings) follow the project conventions and are applied at *build time*. This spec does not restate them.

netcore is a long-term project. This spec says where it is going, and §7 says how little we build first. Terms are defined in Appendix B.

## Reading guide

| You are | Read first | Then |
|---|---|---|
| Reviewing M1 | Status at a glance; §1; §7 M1 (process, exits, what each exit shows, sign-off); §9 | Appendix A, for how M1 serves R1–R4 and G1–G5 |
| Building M1 | §2; §3; §4.2 Sim faults; §4.5 (key and nonce uniqueness, denial of service, information exposure); §4.9; §4.10–§4.11; §5 (the first two rows); §6; §7 M1 | `PROTOCOL.md` (normative wire and behaviour); `m1/CONTRACTS.md` (types, signatures, vector schema, harness parameters, work packages) |
| Designing M2 or later | That milestone in §7, its design list first; the §4 decision for each area, with its *Revisit if*; §4.10 DST; §5; §8 | §9 items due at that milestone; *provisional* markers in §4; `m1/CONTRACTS.md` as the template for the milestone's contracts |

**Markers.** *Exists*: built in the TS reference today. *Provisional*: adopted, and confirmed when its milestone's design starts. *Decided*: an engineering call, reported so the maintainer can veto it; design content with no other marker is decided. *Ruled*: the maintainer's decision, with its date. *Build time*: applied when building, per the project conventions, and not restated here. *Informative*: explains, and binds nothing.

**Binding text.** Present-tense statements ("is", "does", "never", "only") bind the build. MUST and MUST NOT (RFC 2119) mark obligations on deployments, issuers and operators; `PROTOCOL.md` also uses them for implementation obligations.

## Status at a glance

| Item | State |
|---|---|
| This spec | Draft 0.6, design altitude. |
| `PROTOCOL.md` | Wire v1, errata 1 (E0–E9) and 2 (E10). Freezes at the WP0 freeze; after it, corrections are dated errata until the M1 freeze tag, and after the tag any change to bytes or normative behaviour bumps `protocolId` (§2 principle 3). Wire v2, a part of its own, and the async log (format 1) froze at the M2 contracts freeze (tag `m2-contracts-freeze`). |
| `m1/CONTRACTS.md` | Draft. Freezes at the WP0 freeze, then changes only by recorded errata. |
| M1 builds | The Rust protocol core (`netcore-base`, `netcore-proto`): codec, determinism kernels, wire v1 sealing, connect tokens, replay window, reliable delivery and the sans-IO connection layer. Also the TS reference fixes (WP-T), and the proof machinery: vectors, differential fuzzing, Kani proofs and interop. No game server, no models, nothing a player connects to: wire v1 never carries players (§4.4). |
| M1 proves | Rust is byte-identical to the TS reference on every encoding and trace, panic-free under hostile input, and delivers reliably through heavy loss, delay and blackout; the handshake cannot be replayed into nonce reuse; the steady-state packet path allocates nothing. Per exit: §7 M1, What each exit shows. |
| M1 does not prove | Desync recovery (R1) or slow-client isolation (R2) in Rust, any timing or throughput budget (M1 records timing baselines; zero allocation is its one asserted budget), or anything player-facing. R1 and R2 in Rust are M2's exit. |
| M1 cost | Effort: 15 work packages on two critical paths, WP5 → WP6 → WP11 and WP-T → WP8 → WP10 (CONTRACTS.md). Attended time: the fuzz campaign (14 targets, at least 14 CPU-hours under WSL2) and the timing baseline. |
| M1 risks | The review is AI, not independent (§9.3). WP-T changes the oracle before it judges anything, so a late oracle defect moves vectors. Contract gaps found while building become CONTRACTS errata (§7 M1 step 7). A CI check that cannot run on GitHub falls back to the development PC (§6). |
| M1 status | Built and signed off (tag `m1-freeze`). |
| Maintainer questions | Two open: §9.1 production host class (due before the M2 time budgets, §7 M2 item 7), §9.2 engines and distribution (due M3). §9.5 (linkability accepted) and §9.6 (the recorded default size) were ruled 2026-10-18. |
| Deferred design points | Engineering confirms or decides each at its milestone; no maintainer action. M2: the items in §7 M2's design list. M3: async hosting and the async-log layout confirmed (§4.6), Turso's pluggable IO checked (§4.6). M4: the L1 ABI addendum (§4.3) and release design (§4.9). |

---

## 1. Goals

### Hard requirements (intent unchanged since day one)

- **R1: No permanent desync.** Divergence is detected within one hash interval and repaired from authority, never silently tolerated. *Exists in TS;* recovery of large states is reworked in M2 (§7).
- **R2: A slow participant cannot degrade others.** A client with high RTT, heavy loss or a device too slow to keep up affects only its own experience. The server never waits for it, and its bandwidth, retries, CPU time and memory are bounded and isolated (§2, principle 4). *Exists in TS* for queues, budgets and retries.
- **R3: Both real-time models are first-class:** deterministic lockstep with rollback, and authoritative state replication with prediction. Asynchronous (turn-based) play is a third mode. *Exists in TS.*
- **R4: Secure by construction.** All traffic after the handshake is authenticated and encrypted, the handshake never amplifies, untrusted input is bounded, and no untrusted input can reach a panic. Spoofing a client's address can degrade at most that client and the clients that share its source prefix, and the latter only within that prefix's fair share (§4.5).

### Goals of the full system

- **G1: Performance at the frontier.** Zero allocations per packet in steady state, syscall batching, and an explicit latency and bandwidth budget per client (§5).
- **G2: Security at the frontier.**
  - Memory-safe implementation.
  - Post-quantum-safe key establishment.
  - Kani-proved varint decoding, replay window and panic-free fixed-point kernels; every decoder fuzzed and differentially checked.
  - A supply-chain policy fit for code that ships to players (§4.9).
- **G3: Engine-agnostic.** Unity, Unreal, Godot, Bevy, native apps and browsers all link one implementation (§4.3).
- **G4: Host-agnostic.** Everything runs in containers on any Linux host, and no vendor is required.
- **G5: Scale from 2 to N.** The session is the unit of scale: sessions are spread over cores, processes and hosts. The largest single session is §9.6.

### Non-goals (for now)

- Voice and video. The hook for them is §8.
- Relay networks and NAT traversal. The hook for them is §8.
- Peer-to-peer and host-migrated sessions: a netcore server is always the authority.
- Durability of real-time sessions across a server loss (§4.7). The hook for re-hosting is §8.
- Fleet orchestration and autoscaling. netcore provides the allocation API and the lifecycle signals (§4.7).
- Anti-cheat beyond server authority.
- Matchmaking skill or ranking algorithms. We provide the queue and allocation plumbing only.
- Push notifications for async turns.
- Console platforms, until a title needs one; G3's engine list is the scope.

---

## 2. Principles

1. **Sans-IO.** Every protocol and model is a pure state machine: bytes, time and randomness in; bytes and events out. No I/O, no clock reads, no threads. Time arrives as two caller-supplied inputs:
   - a monotonic clock for every protocol timer and rate limit;
   - Unix time, used only for connect-token validity and the used-token record, through token time (§4.5 Clocks).

   The protocol fixes only what these inputs mean; how time is represented is an implementation contract (CONTRACTS.md C2). Each node has its own clocks: no model reads another node's clock, and a client estimates the server's tick only from what it receives. It's the quinn-proto design. Because the core never touches I/O, the same code runs under tokio, io_uring, an engine's main loop, WASM and the deterministic simulator, and the runtime choice (§4.7) can be revisited cheaply.

   *Status:* the TS models already follow it (time is injected, and `MessageLink` separates models from transport). The TS connection layer does not: `NetServer` and `NetClient` own their socket and read the clock, and `NetServer` draws OS randomness. The Rust connection layer is sans-IO from the start (§3).
2. **Deterministic simulation testing (DST).** The whole server (transport, models, backend and storage) runs under seeded simulated clocks and a seeded network, as `SimNetwork` does today. A failing seed is a reproducible bug. Turso is built with the same discipline.
3. **One protocol, two implementations.**
   - Rust is the production implementation.
   - TypeScript is the reference implementation and test oracle: it generates conformance vectors, and both are fuzzed against each other.
   - `PROTOCOL.md` is normative. It and CONTRACTS.md freeze at the *WP0 freeze*: the commit that merges WP0, marked by the tag `m1-wp0-freeze`. After that and until the M1 freeze tag, every `PROTOCOL.md` correction is a dated erratum, continuing the E series, under the same `protocolId`; every CONTRACTS.md change is an erratum at the end of that file.
   - The **M1 freeze tag** is cut on the M1 sign-off commit (§7 M1). After it, any change to bytes or normative behaviour bumps `protocolId`, except within an extension point the wire defines (§4.4).
4. **The server never waits.** Every per-client resource (queue, budget, window, retries, CPU time and memory) is bounded and owned by that client, and the per-client caps' sustained rates sum within the per-core budget (R2); coordinated bursts run late, by decision (§5).
5. **Minimal first, extensible always.** Each milestone ships the thinnest thing that is correct end-to-end. Extension points are designed in (suite IDs, versioned ABIs, storage traits, WIT interfaces), but nothing speculative gets built.

---

## 3. System overview

```
                      HTTPS (rustls, hybrid X25519MLKEM768)
  ┌────────────┐  device-key auth, matchmaking,    ┌────────────────────┐
  │   Client   │  async turns                      │      Backend       │
  │            │ ────────────────────────────────► │ identity · queue   │
  │ engine     │ ◄─────────── connect token ────── │ allocation · async │
  │  └ L2 wrap │                                   │ Turso (embedded):  │
  │  └ L1 C ABI│                                   │ identities, async  │
  │  └ L0 Rust │                                   │ logs, allocations  │
  │    core    │                                   └──┬──────────▲──────┘
  │            │             allocate, token key ──►  │          │ ◄── heartbeat
  │            │  UDP datagrams (netcore protocol) ┌──▼──────────┴──┐
  │            │ ◄───────────────────────────────► │ Game server    │
  └────────────┘  or WebTransport datagrams        │ sessions       │
                  (browsers)                       │ pinned per     │
                                                   │ core           │
                                                   └────────────────┘
                                                     Turso (embedded):
                                                     session records

  Each database has one writer process, which also takes its backups (§4.6).
```

### Rust workspace (`crates/`)

| Crate | Contents | From | Tier (§4.9) | `unsafe` |
|---|---|---|---|---|
| `netcore-base` | Codec (reader, writer, varints), fixed-point, RNG, FNV-1a, change-mask runs. `no_std`, no `alloc`, zero dependencies. | M1 | T0 | forbidden |
| `netcore-proto` | Wire v1 packets and AEAD, connect tokens, replay window, reliable endpoint, and `conn`: the sans-IO client and server connection state machines (handshake and lifecycle). `no_std` + `alloc`; re-exports base. | M1 | T0 | forbidden |
| `netcore-vectors` | Conformance-vector loader and runner. Test only. | M1 | T2 | forbidden |
| `netcore-difftest` | Differential oracle client, corpus replay, and the one Rust trace engine (CONTRACTS.md C9). Test only. `fuzz/` sits outside the workspace with its own lockfile. | M1 | T2 | forbidden |
| `netcore-interop` | Interop driver on a blocking std UDP socket. Test only. | M1 | T2 | forbidden |
| `netcore-lockstep` | Lockstep server and rollback client state machines | M2 | T0 | forbidden |
| `netcore-replication` | Snapshot, delta, interest, prediction and lag compensation | M2 | T0 | forbidden |
| `netcore-async` | Hash-chained turn logs, replicas, deadlines | M2 | T0 | forbidden |
| `netcore-sim` | The `Simulation` trait and its WIT mirror, reference sims (arena, tictactoe), and the determinism test kit | M2 | T0 | forbidden |
| `netcore-io` | UDP driver (quinn-udp: GSO/GRO/ECN), WebTransport driver (M5), runtime glue | M2 | T1 | forbidden |
| `netcore-server` | The game-server binary: session sharding and the allocation agent | M2 | T1 | forbidden |
| `netcore-dst` | Deterministic simulation harness for all of the above. Test only. | M2 | T2 | forbidden; its test-only wasm32 guest has one import block (`docs/m2/CONTRACTS.md` M2-E20) |
| `netcore-backend` | Identity, token issuance, matchmaking queue, allocation API and registry, async sessions | M3 | T1 | forbidden |
| `netcore-store` | Storage traits, the Turso implementation, the conformance suite | M3 | T1 | forbidden |
| `netcore-ffi` | The L1 C ABI (§4.3) | M4 | T1 | allowed; Miri-checked and audited |

The TS implementation lives in `ts/` (moved there in M1 WP0) and stays the reference and oracle.

---

## 4. Decisions

Each decision records the choice, the alternatives rejected, and **what would make us revisit it**.

### 4.1 Language: Rust in production, TypeScript as reference

- **Choice:** everything shipped is Rust, including the server, backend and client core. TS stays as the reference implementation, conformance-vector generator, differential-fuzz partner and teaching implementation.
- **Why:**
  - Memory safety with no GC pauses (tick jitter).
  - One implementation serves every engine and the browser (WASM).
  - The token-sealing code is shared by backend and server, so the two can't drift.
  - Node cannot serve WebTransport: `node:quic` is experimental and has no WebTransport framing.
- **Revisit if:** never, for the core. A non-latency-critical service could be written in anything.

### 4.2 Simulations: Rust, deterministic, fixed-point

- **Choice:** lockstep simulations are Rust crates built into both the server and the client core, and engines call them through the ABI. They use Q16.16 fixed-point, the xoshiro128** RNG and FNV-1a state hashes, bit-exact with TS. `PROTOCOL.md` §Determinism defines every operation, including its operand domain.
- **Sim faults.** An out-of-domain operand (division by zero, an RNG bound outside 1..2³²−1, `clamp` with lo > hi, `sqrt` of a negative) is a fault, never a substituted value. A fault in confirmed state depends only on committed inputs, so it surfaces identically, at the same tick, on every peer. How a fault is represented is *build time*; the session's response to one is designed with the M2 lockstep port.
- **Determinism profile** (M2, enforced by the `netcore-sim` test kit):
  - Round-trip faithfulness: `step(deserialize(serialize(s)))` serializes identically to `step(s)`. A shadow test checks it every tick.
  - Codec laws: `equals` ⇔ equal encodings; decode ∘ encode = identity; `mergeInputs` and `neutralInput` are canonical, and `mergeInputs` never amplifies.
  - TS sim state stays int32: `Math.imul` or the fx helpers, never bare arithmetic on state.
  - Rust sim crates use no floats, no clock types and no hash-ordered collections (the std, hashbrown, rustc-hash and ahash maps and sets); they use `BTreeMap`, `Vec` or slot maps. These bans are enforced mechanically at build. Hash-ordered collections are banned whatever their seed, because their iteration order depends on the target: hashbrown's probe group is 16 wide on x86_64 and 8 on aarch64 and wasm32.
  - Sim state and its arithmetic use fixed-width integers, and every operation that can overflow is written explicitly (checked or wrapping), so the build's overflow-check setting cannot change behaviour. `usize` appears only as a checked index conversion.
  - The kit runs each reference sim natively and under a wasm32 runtime, and compares the per-tick FNV hashes.
  - Each sim declares its worst-case step cost and state size as functions of its parameters, and the kit fuzzes inputs against both declarations. Admission reserves from them (§4.7).
- **Recurring desync.** A hash mismatch that recurs within a configured number of hash intervals after a resync, or a configured number of mismatches in a window, closes that client with a typed sim-nondeterminism reason (§7 M2). Only resyncs caused by a hash mismatch count; a client resynced because it fell behind the input history is a slow participant, not a nondeterminism (`too_slow`, §7 M2). The counter is kept per player identity for the session's lifetime, so a rejoin does not reset it. The server counts these closes per client build and target, so a platform-wide cause shows up as a cluster. A sim mismatch never reaches this rule, because every session binds its `simId` (§4.12).
- **Extension point:** the `Simulation` trait is mirrored as a **WIT** interface, written with `netcore-sim` in M2. WASI 0.3.0 was released in June 2026 (wasi.dev), and simulations that follow the determinism profile run bit-exactly under WASM and natively, on any platform. That will later let the server host **sandboxed third-party or modded sims** (wasmtime, with fuel and memory limits) without trusting them (§8).
- **Revisit if:** a title needs floats. That would mean a soft-float or WASM-only determinism profile.

### 4.3 ABI: layered, with C as the binary contract but not the API

Rust has no stable ABI of its own: crABI is still behind the experimental `crabi` feature gate. So the only portable binary contract is the C ABI, and we keep that surface as small as possible:

| Layer | What it is | Consumers |
|---|---|---|
| **L0** | Rust crates | Our server and backend; Bevy; Godot via gdext |
| **L1** | `netcore-ffi`, about 15 functions; the full list is written in the M4 addendum below. The header is generated by cbindgen. The same surface is the **wasm32 export set**. | Unity (IL2CPP), Unreal, anything C-callable, browsers |
| **L2** | Generated idiomatic wrappers: C# via csbindgen, an RAII header-only C++ wrapper, and Swift/Kotlin for native apps | Game developers code against this layer |

**L1 rules:**
- **Handles and buffers:** opaque handles only. The caller owns every buffer; Rust never frees caller memory and the caller never frees Rust memory.
- **No callbacks, poll only:** the engine calls `netcore_update(h, now)` and then drains events. This avoids re-entrancy, IL2CPP marshalling of delegates, and threading hazards.
- **Zero-copy state views:** interpolated entity state is exposed as read-only, structure-of-arrays int32 field views. These are valid until the next `update` call.
- **Versioning:** `netcore_abi_version()` plus a `size` field leading every config struct, so the ABI extends without breaking.
- **Errors:** error codes plus `netcore_last_error(h, buf, len)`. No panic is reachable from untrusted input (§4.5). `catch_unwind` at every entry point is defence in depth on native builds only, because wasm32 aborts on panic.

**M4 addendum** (written before M4 work starts). Current positions, each confirmed there:
- **wasm32:** the export set adds allocation or staging buffers. Views are offset-and-length pairs, re-derived after every call, because `memory.grow` detaches JS views.
- **Threading:** a handle may move between threads but is never used concurrently.
- **Errors:** `netcore_last_error_global` covers failures before a handle exists. String APIs return the required length.
- **Versioning:** `abi_version = major << 16 | minor`. Output and event structs carry the size field too. Event enums are open, and wrappers skip unknown kinds.
- *Open:* **Time**, how `Time` crosses L1 and wasm.
- *Open:* **Swift and Kotlin**, bound over the cbindgen header, or UniFFI recorded as a separately versioned second binary surface.
- **Function list:** written out in full, with misuse tests for the L2 wrappers, which Miri can't see.

**Rejected:**
- UniFFI as the primary layer: its C# and C++ generators are third-party forks, and per-call serialization costs too much for per-frame data.
- Diplomat: it has no .NET backend.
- The WASM component model as the engine ABI: engines can't host components.

**Revisit if:** crABI stabilizes, or Unity can host WASM components.

### 4.4 Transport

- **Native: our UDP protocol over quinn-udp.**
  - quinn-udp exposes GSO/GRO (batched send and receive), ECN, and packet info on Linux, Windows and macOS. We use it as a socket layer only.
  - Why not QUIC for gameplay traffic: its stream-oriented reliability, its bulk-tuned congestion control and its larger headers fit game ticks poorly. Our ack-bitfield protocol plus per-message reliability is purpose-built for them.
  - **One UDP port per core** (*confirmed in the M2 design*, `m2/design/handshake.md` §1.1: one IPv4 and one IPv6-only socket per core, each bound to exactly its address). The allocation API returns host:port, so each session's datagrams reach its core with no steering, across client migration and on Windows. v2's 8-byte connection ID is the server's and opaque to the client: 16 local routing bits (the core index in M2) and 48 random bits, so relays and the XDP prefilter can claim routing bits later without a protocol change (handshake.md §2.6).
  - **IPv4 and IPv6** (from M2, `netcore-io`; the M1 interop drivers use IPv4 loopback, CONTRACTS.md C10). Listeners and client drivers support both families. Drivers build the core's address type canonically: IPv4-mapped addresses become IPv4, the IPv6 flow label is zeroed, and the scope ID is kept for link-local addresses only. The core then compares addresses as plain values. From M3 the allocation response carries a hostname or both families' addresses with the core's port, and the client driver resolves what it receives through the platform resolver, so IPv6-only (NAT64) networks work.
- **Datagram size.** `MAX_DATAGRAM` is 1200 bytes of UDP payload. That is the smallest payload QUIC requires every path to carry, and 32 bytes below the 1232 bytes that IPv6's 1280-byte minimum MTU leaves after the IPv6 and UDP headers.
  - netcore does no path-MTU discovery, and a path that cannot carry a 1228-byte IPv4 datagram (1200 + 8 + 20) is unsupported. This is a recorded deviation from RFC 8085 §3.2, which recommends PLPMTUD or, without it, IPv4 datagrams of at most 576 bytes.
  - So that such a path fails cleanly at the start, v2 pads the handshake per carrier. On UDP, ConnectRequest is padded to `MAX_DATAGRAM` and the Challenge to exactly the request's size, so it never amplifies. On WebTransport both are padded to the protocol constant `HS_WT` = 1148 bytes (QUIC's guaranteed 1200 less the worst-case QUIC, DATAGRAM and WebTransport framing), never to a size either end derives from its own stack; QUIC already validates that path and limits amplification. A path too small in either direction therefore fails the handshake, and the client driver reports a handshake timeout, counted under a typed reason. v1's handshake is not padded; v1 carries no players.
  - Migration path validation (v2) pads a probe to `MAX_DATAGRAM` once the path's 3× budget covers it; until then the path is not size-validated and its 3× limit holds (as RFC 9000 §8.2.1 does). The client pads its path response to `MAX_DATAGRAM` too, only a padded exchange validates a path, and a return to the last validated path within the inactivity timeout skips validation (RFC 9000 §9.3).
  - Drivers (M2, `netcore-io`) set the don't-fragment bit with probe semantics (ICMP-reported path MTUs are ignored), so netcore never IP-fragments. A driver refuses to start on a platform where quinn-udp reports that it may fragment.
  - Each connection fixes its plaintext ceiling at creation and keeps one carrier for life. On UDP that is 1175 bytes under v1 and 1173 under v2 (a body of 1167, unchanged). On WebTransport it is `HS_WT` (1148, a protocol constant) less v2's 11-byte short header: 1137 bytes, a body of 1131. A chunk is fixed at submission (§4.11), which keeps S4, so the ceiling must hold on every path the connection may migrate to. The receive limit is the profile's body ceiling: 1167 bytes on UDP, 1131 on WebTransport.
  - Rejected: DPLPMTUD (RFC 8899). It buys a few percent on bulk resyncs at the cost of probing state and a black-hole failure mode.
  - Revisit if resync transfers dominate a title's bandwidth.
- **Browser: the same protocol inside WebTransport datagrams**, served by quinn + web-transport-quinn. The browser's TLS layer provides transport security, so our packet layer runs in a *transport-secured* profile (*confirmed in the M2 design*, handshake.md §1.2). That profile skips the redundant AEAD on Data and Disconnect but keeps replay and ordering semantics. Its other rules:
  - Challenge and ChallengeResponse stay sealed in every profile, so a sealed token never becomes a bearer credential.
  - The listener type selects the profile, never a packet or token field.
  - A transport-secured connection is keyed by (carrier session, connection ID) and keeps its carrier for life; a packet naming another session's connection is dropped.
  - Each server keeps one used-token record across all its listeners and shards (§4.5).

  A WebSocket fallback is out of scope until a browser without WebTransport matters.
- **Wire v1** is what M1 ports (`PROTOCOL.md` with errata 1). It never carries players: player-facing surfaces start at wire v2 (§4.5).
- **Wire v2** (a new `protocolId`, landing in TS and Rust together in M2). Every v2 header byte is justified against, and its per-packet growth bounded by, the per-client bandwidth target of §5. Required:
  - **Connection ID** (8 bytes, cleartext): routing, and **connection migration** with path validation, so a phone switching from Wi-Fi to LTE keeps its session. An unvalidated path gets at most 3× the bytes it sent. v1 binds a connection to the address.
  - **Fixed-offset version + type + connection-ID prefix,** so an **XDP/eBPF prefilter** can drop junk at line rate before userspace. The prefilter is stateless. It passes only datagrams with a valid prefix, and on connect it also checks an address-bound per-epoch cookie:
    - the cookie is a MAC over the source address and port, under a per-epoch cookie key;
    - the cookie key is derived one-way from the epoch key by HKDF with its own label, or is random per epoch;
    - only the cookie key is loaded into the prefilter; the token key never leaves userspace, and no key serves two primitives;
    - under load, the server (or the prefilter) answers a cookie-less ConnectRequest, and one whose cookie is stale or fails its MAC, with a CookieReply no larger than that request, within a CookieReply budget, and the client resends with the cookie; the server must see the source address, so the backend cannot issue it;
    - the prefilter's length check applies to the UDP listener only.
  - Every cleartext header byte is bound: on packets under a traffic key, through the AAD; on ConnectRequest, whose only AEAD is the token sealed at issuance, the whole cleartext header and padding as received enter the per-attempt key derivation (the HKDF info carries their hash), so tampering fails the Challenge AEAD at the client. The key ID is also in the token AAD.
  - **Per-attempt traffic keys.** Each connection attempt derives its traffic keys with HKDF-SHA256 from the token key material.
    - The salt is client_random ‖ server_random, each fresh per attempt. server_random travels in cleartext in the Challenge header. It replaces v1's 16-byte challenge (handshake.md H5).
    - The info binds `protocolId`, the direction and the server's address, so a Challenge sealed by any other server fails the client's AEAD.
    - Counters start at 0 for each attempt and continue across key updates, one sequence per direction, which still retires the v1 random start.
    - Multi-address tokens, and shards that share a token key, are allowed only with these keys.
  - **Token fields**, all typed: the AEAD suite ID, the `simId` (§4.12), the allocation ID, and the player identity as a per-allocation pseudonym (§4.5). The key ID travels in the ConnectRequest's cleartext header, bound into the AAD, so the server picks the key before it opens anything. Binary server addresses, and a padded token.
  - **Key update** after 2³⁰ packets or 1 hour, whichever comes first, signalled by a key-phase bit in the AAD. A receiver closes after 2³⁶ failed AEAD verifications across the connection's keys (stricter than per key; handshake.md H12).
  - **Close reasons:** Disconnect carries a `varU` close-reason code from an enumerated list; an unknown code reads as a generic close.
  - **Congestion feedback:** ECN counters (ECT(0), ECT(1), CE) as `varU`, sent when they change and in at most 10 packets a second, and an optional ack_delay under the same cap.
  - **Extension range:** reliability kinds ≥ 0x40, each encoded as kind ‖ `varBytes`, are skipped when unknown, so adding one does not bump `protocolId`.
  - **Lockstep resync epoch:** a `varU` epoch in State, echoed in Inputs (§7, M2).
  - **Replication input:** a view tick per input, encoded relative to the acknowledged snapshot so that every copy of an input carries the same view, which the server clamps and counts (§4.5).
  - **Session binding:** the `simId` in State and Welcome (§4.12).
- **Settled in the M2 handshake design:**
  - **Token-key scope** (*confirmed in the M2 design*, handshake.md §1.3): per-server epoch keys, random per epoch and rotated at 1 hour or 2²⁴ seals, whichever comes first; the key ID or epoch is bound into the AAD; old keys are destroyed after the maximum token lifetime; hybrid key exchange is required on the token endpoint and on backend→server key distribution.
  - **Forward secrecy** (decided in the M2 handshake design, H4): an ephemeral X25519 share each way (32 bytes), fresh per Challenge, as AEAD suite 1, conditional on audited-crypto evidence for `curve25519-dalek` (§4.9); without it the issuer issues suite 2, the same key schedule with zero shares and epochs of at most 10 minutes. Post-quantum forward secrecy does not fit in one datagram, because an ML-KEM-768 encapsulation key is 1184 bytes. Inputs:
    - a failover-capable client token carries one sealed blob per listed server, each under that server's epoch key;
    - epoch keys are random per epoch, or come from a one-way ratchet whose earlier states are erased, never from a retained master;
    - an epoch key also rotates after a bounded number of seals, not only on time.

### 4.5 Security

- **Handshake:** netcode.io-style connect tokens (*exists*).
  - The backend issues a token sealed with the token key. The token carries both per-direction session keys, exactly one server address (v1), and the expiry; v2 adds the typed fields of §4.4.
  - Challenge/response prevents spoofing and amplification.
  - There is no in-band negotiation, so there is nothing to downgrade.
  - A v1 token works on one server only. In-token server failover returns with the v2 per-attempt keys (§4.4).
  - From M3, the token request advertises the client's versions, suites and `simId`. During a transition a server process may serve more than one `protocolId`, each session bound to one (§4.12). v1's `protocolId` is never accepted on a player-facing surface, so a transition starts at v2.
- **Player identity in the token** (v2). The token's player-identity field is a per-allocation pseudonym: an HMAC, under a backend key, of the fixed-width allocation ID followed by the fixed-width account ID. The key is fixed per allocation: its key ID is recorded in the allocation registry and used for every token of that allocation, and the key is retired only after its last allocation ends, or after the maximum token lifetime has passed since the registry recorded that allocation's session lost, unless a heartbeat restored it. Game servers never receive account IDs, so a server cannot link a player across sessions, and a later token-key compromise does not link recorded addresses to accounts.
- **Key and nonce uniqueness** (`PROTOCOL.md` §Keys, nonces and counters):
  - All processes that receive datagrams for one public address MUST share one used-token record.
    - v1: that means one process per public address.
    - M2/M5: one logical record per server, across its listeners and shards (§4.4). It is partitioned by token address, and each partition is owned by the core serving that address, so it needs no cross-core state (§4.7).
  - The public address here is the configured address bytes. Servers that share a token key MUST have pairwise distinct configured addresses, and the issuer MUST refuse a token for an address duplicated in its server registry (`PROTOCOL.md` §Handshake).
  - In production, all protocol randomness MUST come from the OS CSPRNG: token keys and nonce, challenge bytes and counter starts.
  - A server or client MUST NOT be resumed from a memory snapshot (a VM snapshot restore or clone) that holds connection or handshake state. A resume rewinds counters, and no protocol version can detect it.
  - *v1 residual (informative).* Two counter ranges of lengths L1 and L2, under one key, overlap with probability at most (L1 + L2)/2⁵².
    - In a conforming deployment, the only second sealer is a server restarted inside the token's lifetime. There L1, the range the first process sealed before the restart, is at most lifetime × send rate; L2, the restarted server's Challenges for a replayed token, is negligible. That gives about 2⁻³⁷ per restart for a 30 s token at 960 packets/s.
    - A deployment that breaks the shared-record rule gets the same bound per extra process, but with L1 the whole session of the process that admitted the token: about 2⁻³² for 4 h at 60 packets/s. v2 removes this residual: every attempt's keys come from fresh randoms (handshake.md §2.3).
- **Clocks.** A server checks token expiry against its *token time*: the highest Unix time it has seen (`PROTOCOL.md` §Connect token). It refuses a token that expires more than `maxTtl` plus a 5 s skew ahead of its token time. The token issuer and the game servers MUST therefore run NTP-disciplined clocks. Because token time never decreases, a backward clock step revives no token, and a forward glitch refuses joins until real time catches up.
- **Post-quantum.** The game protocol resists harvest-now-decrypt-later with no custom post-quantum code, *provided* both key-carrying legs use hybrid key exchange:
  - Two legs carry key material. Session keys reach the client only over HTTPS from the backend, and the token key reaches the game servers from the backend. From M3, when the backend exists, both legs **require** rustls **hybrid X25519MLKEM768** (§4.4). It is deployed by Chrome and Cloudflare, and ML-KEM is FIPS 203. HTTPS endpoints that carry no key material prefer it.
  - The datagram layer is purely symmetric with 256-bit keys, which is already post-quantum-safe.
  - v1 has no forward secrecy: whoever later obtains the token key can open recorded ConnectRequests, and with them every traffic key. That is accepted for v1, which carries no players.
- **AEAD:** ChaCha20-Poly1305 is the only suite. It's fast without AES hardware (low-end mobile, WASM), and it's what the TS reference uses. AEGIS waits in §8.
- **Identity:**
  - Anonymous **Ed25519 device keys**, held in platform secure storage. The backend stores only public keys, so a database breach leaks nothing usable.
  - Sign-in: challenge → signature → short-lived access token (15 min) → connect token (30 s).
  - The access-token format is our own, fixed-algorithm, and Ed25519-signed, with a key-ID field. It isn't JWT, which removes the `alg` confusion class of bugs.
  - Provider adapters (Steam, EOS, Apple, Google, OIDC) link external IDs to an account, and linking provides account recovery.
  - The key-ID field is the migration path to **hybrid Ed25519 + ML-DSA** signatures, once an audited ML-DSA crate exists.
  - Accepted trade-off: an anonymous account that was never linked is lost with the device.
- **Denial of service.** Pre-authentication state is keyed by a spoofable ip:port. Therefore no unauthenticated packet changes connection state, and every pre-authentication limit degrades service rather than refusing it. Until M2 there is one exception: the server-wide handshake-state cap (next bullet).
  - **The handshake-state cap** refuses rather than degrades: holders of valid tokens, sending from fresh sources, can crowd out other joins. Until M2 nothing player-facing exists (v1 carries no players). The M2 handshake design removes the refusal by one of two means, chosen there:
    - admission scoped per allocation: handshake-state, connection and used-token caps per allocation, summing within the server's caps; or
    - a stateless sealed challenge that keeps no per-attempt state.

    An M2 DST regression with a fair arrival race checks that one allocation's token flood does not delay another allocation's join. v2 resolves it with the stateless sealed challenge: the server keeps no per-attempt state, and per-allocation caps bound the used-token entries that remain (`m2/design/handshake.md` §2.3).
  - Stateless pre-checks run before any state or AEAD: size, `protocolId`, and the `expiresAt` window (`PROTOCOL.md` §Receive processing).
  - The handshake limiter is a fixed-size, O(1) structure, keyed per process with a secret drawn from the policy entropy source (§4.11). When saturated it degrades to one bounded handshake budget shared by the whole shard; it never refuses outright. Per-source-prefix accounting is a fairness layer on top, never a hard /32 key, which would penalise CGNAT. *Status:* the current TS limiter refuses new keys once 4096 are tracked, so one host can lock out every join; WP-T replaces it in M1, and the Rust M1 server implements the same v1 local policy (CONTRACTS.md C7).
  - From M2 the limiter states its prefix lengths per address family. An IPv6 prefix is never finer than /64, since one subscriber can hold 2⁶⁴ addresses. IPv6 accounting is hierarchical (/64 within /56 within /48), so a delegated prefix gets one share at each level.
  - Per connection and per handshake state (in v2, which keeps no handshake state, per connection ID, through a CID-keyed level ahead of the prefix levels): a work-conserving pre-authentication verify budget, plus a rate limit on authenticated packets once a connection exists, so spoofed junk at a victim's address cannot starve that victim.
  - A handshake state is never displaced by another token from the same address, and a used token is bound to the address that first presented it (`PROTOCOL.md` §Handshake; in v2, checked before the token AEAD).
  - Oversize datagrams are dropped before any work. A byte-charging limiter and a per-shard memory budget come in M2.
  - The XDP prefilter needs v2's fixed-offset prefix and lands in M6.
  - v1 never amplifies: the 41-byte Challenge answers a request of at least 110 bytes, and invalid requests get no reply.
- **Untrusted input:** every decoder is bounded (*exists*), fuzzed, and differentially checked against TS. The critical kernels are proven with Kani (§4.10). No panic is reachable from untrusted bytes, by construction rather than by catching panics.
- **Information exposure:**
  - Lockstep gives every client the full state, which is a map-hack surface; a title weighs that when it chooses its model.
  - In the wasm build (M5), keys sit in memory that any script in the page can read.
  - Key-holding types in `netcore-proto` own their key bytes and wipe them on drop. A token plaintext is opened only into a netcore-owned scratch buffer, which is wiped when the opened token drops, and always before the receive call returns (§4.9, CONTRACTS.md C2). This narrows exposure but does not close it. Two kinds of copy are outside netcore's reach: bytes a move leaves behind, and buffers the caller owns, such as the client token as the driver received it. The TS reference, which is not shipped, wipes nothing.
  - Wire v2 migration is linkable by a passive observer who sees both paths. *Accepted, ruled 2026-10-18* (§9.5).
- **Cheating.**
  - Inputs are bound to the authenticated slot, and a client gets at most one input per tick. A slot belongs to the authenticated player identity, never to a clientId or address (§7 M2 Rejoin).
  - Lag compensation (M2): the hard bound on rewind is `maxRewindTicks`, a title parameter. Each input also gets a view floor, computed from the server-measured RTT plus a bounded client interpolation delay. The server replaces a claimed view older than the floor with the floor, and counts it as a cheat signal. The floor is only a heuristic against naive claims, because a client controls when its acks advance.
  - Sim codecs range-check their input and are fuzzed.

### 4.6 Storage: Turso, built around it deliberately

- **Choice:** embedded **Turso** (the Rust crate, SQLite dialect) behind `netcore-store` traits.
  - **Sharding:** identities live in one database; async-session logs and session records are spread across store shards (one Turso database each) by session ID.
  - **One writer per database.** Each database is embedded in exactly one process, its only writer. The backend holds identities, async logs and the allocation registry (allocations, heartbeats, lost sessions); each game server holds its own session records (§3). In M3 the backend is one process that writes every backend database. *Revisit if* sign-in or async load needs more than one backend process: scale-out then uses per-database ownership leases with request routing, never two writers on one file.
  - **Allocation registry.** The game server is the admission authority for its cores, and refuses an over-budget allocation whatever the registry says. The registry marks a silent server suspect and stops placing on it. It records a session lost only after a heartbeat lease that starts no earlier than the backend's own start, so a backend restart loses nothing; a heartbeat naming a session marked lost restores it, until its reservation is released (§4.7).
  - Scale comes from more databases, not from a bigger database. That matches Turso's "millions of databases" model and keeps each writer small.
- **Authoritative data:** WAL mode with a single writer per database. MVCC (`BEGIN CONCURRENT`) is for non-authoritative data only, and nothing in netcore needs it today. Authoritative data never uses Turso's experimental features: encryption at rest, the Postgres frontend, full-text search, multi-process WAL. Until encryption at rest is stable, every volume holding a netcore database MUST be encrypted.
- **Durability:**
  - Turso is pre-1.0, and its own guidance is to keep independent backups. The writer process produces every backup, never a second process opening a live file. The copy reads a consistent snapshot while writes continue: automatic checkpoints are suspended during the copy, or the store's online-backup facility is used (checked when M3 starts). Backup I/O never runs on a tick loop. Every backup is verified by restoring it and opening it with rusqlite. No backup depends on CDC.
  - The files are **SQLite format**. That is the exit path that doesn't depend on Turso, and it is a requirement the store conformance suite checks rather than an assumption: every file the suite produces, including any written under MVCC, must open with rusqlite.
  - Every persisted record starts with a format-version byte.
- **Sync:** netcore takes no Turso Cloud dependency. The sync server bundled with `tursodb` has no auth, so it is for dev and tests only. A future client-side cache (§8) syncs only through a self-hosted, authenticated, pull-first endpoint, and only data its user may read. Store shards, the identity database and every other authoritative database are never synced; authority always stays with our servers.
- **The trait contract:**
  - `append(session, expected_head, entry)`, compare-and-swap on the log head.
  - Idempotency keys per player.
  - Read your own writes.
  - The conformance suite runs against Turso and an in-memory reference implementation, under DST with crash injection: through Turso's pluggable IO if the crate exposes it (checked when M3 starts), otherwise through process-kill crash tests.
- **Async hosting** (*provisional, confirmed when M3 starts*). Async sessions live in the backend, because they outlast any game-server allocation:
  - commands arrive over the backend's HTTPS API, with device-key auth, per-player idempotency keys and the `expected_head` compare-and-swap;
  - deadlines run from a durable timer table in the session's store shard;
  - clients learn of turns by polling or long-polling;
  - `PROTOCOL.md`'s model range 0x30–0x3F stays reserved. Any use of it relays commands to the backend, which stays the session's only authority.

  Rejected: hosting async sessions on game servers, which ties a durable session to an allocation that ends. Revisit if a title needs sub-second turns at high async concurrency.
- **Async log** (*provisional*): the hash chain is divergence detection, not tamper evidence. The player comes from the authenticated session, never from the payload. The genesis hash is defined from the session ID and parameters. The chain's byte layout, including how the version is encoded, is in `PROTOCOL.md` › Async log (format 1), frozen at the M2 contracts freeze, and M3 confirms it before persisting anything; versions ≥ 2³² are rejected, never wrapped.
- **Revisit if:** Turso 1.0 ships (adopt more), or a correctness bug hits authoritative data (fall back to rusqlite on the same files). A shipped rusqlite fallback bundles SQLite, which is public domain, so it needs the reviewed per-package licence exception before M3 relies on it.

### 4.7 Server runtime

- **Choice:** because the core is sans-IO (§2), the runtime is swappable. It starts on **tokio**, with one `current_thread` runtime per core, sessions pinned to a core and one UDP port per core (§4.4): shared-nothing, no work-stealing and no cross-core cache traffic.
- **Driver contract** (M2):
  - No shared transmit FIFO; at most one pending transmit per connection.
  - After `WouldBlock`, sending resumes round-robin.
  - Superseded unreliable data is dropped, not queued.
  - A local `WouldBlock` drop doesn't count as path loss.
  - `SO_SNDBUF` is sized from the per-core client count.
  - Per-destination send errors (message too large, unreachable, Windows' UDP connection reset) are enumerated, counted, and handled per destination; none is fatal to the socket. So one spoofed ICMP message cannot take down a core.
- **Per-core fairness:** lockstep catch-up is capped per session per loop iteration, and each core exports a lateness signal.
- **Admission, not degradation** (M2, M3).
  - A core admits a session only while the sum of its sessions' cost reservations, each a per-tick cost × the session's tick rate, stays within the core budget per second less the sizing margin (at least 25% headroom, §5). A session's per-tick cost is its sim's declared worst-case step cost (§4.2) plus the §5 no-burst cost of everything else for its model and size (its on-time tick, budgets.md §3.3: no client spending beyond its refill, sending past its bucket or costing a path challenge), evaluated at the sim's declared state size. So the per-client caps' sustained rates and the step sum within the core budget (§2 principle 4). Sessions bursting together run late, by decision (§5 › Tick gate).
  - Overload refuses allocations; it never slows running sessions, except coordinated bursts, §5. Measured lateness is a backstop signal, not the admission input.
  - An allocation that no matched player has joined by a join deadline is released; otherwise its unjoined slots are held with neutral input. A no-show counts against the account and backs off its matchmaking. The backend caps unjoined allocations per account and per sign-in prefix, and account creation per prefix. A reservation is released at session end, at the join deadline, or once the maximum token lifetime has passed since the registry recorded the session lost, unless a heartbeat restores it.
- **Cost ceilings.** Work is charged in deterministic work units that no other session can inflate, never wall time.
  - The session ceiling charges only the sim's `step`, and equals the sim's declared worst-case step cost (§4.2). The server ends a session that exceeds it for a configured number of consecutive ticks, with a diagnostic, so one runaway session cannot degrade the others on its core.
  - Per-client work (serialization for a resync, snapshot encoding) is charged to that client's budget, and an overrun closes that client alone.
- **Real-time sessions are not durable.** A process loss ends them. Clients detect it by the S8 inactivity timeout and return to the backend, which sees the missed allocation heartbeat and records the session as lost in its allocation registry (M3). Re-hosting a lockstep session from its State and committed rows is a §8 hook.
- **Drain** (M3). A server being replaced stops taking allocations, and exits when its last session ends or a drain deadline passes; the deadline ends any sessions still running. Live sessions never move.
- **Cutting-edge path:** **compio** (io_uring on Linux, IOCP on Windows), a thread-per-core completion runtime. Apache Iggy [moved from tokio to compio](https://dev.to/sospeter/how-apache-iggy-ditched-tokio-for-thread-per-core-iouring-and-what-it-cost-them-3m75) for this. quinn-udp sends to one destination per call, so send syscalls grow with client count; we switch only when that cost shows in a benchmark (§5).

### 4.8 Rate and congestion control

- **Choice (M6):** each client's *congestion budget*, in bytes per tick, is driven by delay gradient (RTT trend), loss and **ECN-CE marks**. It is connection state, distinct from the shard's per-call egress allowance (§4.11).
  - The approach is like WebRTC's GCC, tuned for small periodic packets.
  - From M2, the server reads and counts ECN marks but sends Not-ECT. Only once the M6 controller responds to CE are packets marked ECT(1), which makes them **L4S**-ready. L4S (RFC 9330–9332) is designed for interactive traffic and is being deployed in residential broadband.
  - A pacer bounds bursts (M2), and `LinkStats` carries each client's congestion budget.
  - Snapshot priority accumulators spend the budget (*budget exists; adaptation doesn't*).
- **Until M6,** netcore (wire v1 and v2) does not lower its sending rate on loss. This is a documented deviation from RFC 8961 requirement (3). The reliable channel's retransmission backoff (`PROTOCOL.md` S9) and, from M2, the circuit breaker are its loss responses.
- **Circuit breaker** (M2). From the first build a player can reach, each connection runs a transport circuit breaker (RFC 8084; RFC 8085 §3.1.10 recommends one for a flow without congestion control).
  - It measures over many RTTs, and lost feedback counts as loss.
  - On trigger it cuts the connection to a per-model floor: for lockstep, Inputs and Confirms batched to one packet per 100 ms; for replication, inputs and a minimum snapshot rate; for both, acks and S7's minimum, and S7 takes precedence over the batching. RFC 8084 asks for a cut of at least 10×; a lockstep link at 60 Hz falls 6× to this floor, a recorded deviation. A pending State is paused.
  - While the floor holds, the resync deadline (`resync_timeout`) and the behind-history counter are suspended, and the hold time is excluded from the R1 bound. A client that cannot recover closes with `congestion` under the persistence rule below, so production signals attribute it correctly.
  - It holds the floor for at least the triggering interval, and closes the connection with a typed `congestion` reason if the loss persists.
  - Its trigger thresholds are set in the M2 design, above the impairment of every M1 exit 2 scenario, exit 9 scenarios (a)–(g), and the §5 R1 and R2 scenarios.
  - It reads only that connection's own feedback, so it is R2-neutral. The M6 controller supersedes it.
- **Why it matters for R2:** a congested client's budget shrinks, and its snapshots get coarser. Nobody else's traffic changes.

### 4.9 Dependency policy

Code distributed to players or third parties is a supply-chain surface. The project conventions govern it, including the tier rules, and are applied at build time. netcore adds only the following.

| Tier | netcore scope | netcore addition |
|---|---|---|
| **T0: Core** | `netcore-base/proto/lockstep/replication/async/sim`; the TS `ts/src/` | TS: zero third-party packages (Node built-ins are the platform). Rust: `netcore-base` has no dependencies at all; the rest take only audited crypto. **No hand-rolled crypto** outranks zero dependencies. |
| **T1: Edges** | io, server, backend, store, ffi | none |
| **T2: Build and test** | vectors, difftest, interop, dst, `fuzz/`, proc-macros, generators, dev-dependencies | none |

- **Allowlist:** per milestone, in `docs/DEPENDENCIES.md`. Each row gives the crate's tier, version, features, audit or vet-import evidence, and first milestone; the list holds only what that milestone uses.
  - *M1, T0 (complete):* `chacha20poly1305` 0.11.0 (released 2026-06-28), with `default-features = false` plus its optional `zeroize` feature. Also the RustCrypto `zeroize` crate (Apache-2.0 OR MIT, no_std), as a direct dependency of `netcore-proto`: proto's own `Drop` impls call it, and chacha20poly1305 does not re-export it. And `poly1305` and `cipher`, feature-only, to turn on their `zeroize` features, which chacha20poly1305 does not forward (CONTRACTS.md erratum C-E1). Key-holding types wipe their key bytes on drop through it (§4.5).
  - *M1, T2:* `sha2`, a dev-dependency of the vector runner (CONTRACTS.md crate graph); `serde_json`, through its `Value` API with no derive, wherever the C8 vectors or the C6 parameter file are read; `dhat` for the allocation test (C12); and `libfuzzer-sys` for `fuzz/` (C9). The timing harness is hand-written (C12), so no benchmarking framework enters.
  - *M2:* T0: `hkdf` and `sha2`, with wire v2 and the async log (hkdf re-exports `hmac`, which serves the cookie MAC, so `hmac` is not a direct dependency); `x25519-dalek` only if the M2 handshake design adopts an ephemeral share and audit evidence for its `curve25519-dalek` 5.x is recorded. T1: `quinn-udp` and `tokio`. T2: `wasmi` and `wit-parser`; and, if the handshake design runs it, ProVerif, a GPL build-time tool that is never shipped or linked, pinned to an exact source and digest under the release-age cooldown, with an allowlist row. After the M2 contracts freeze, a new dependency needs an M2 CONTRACTS erratum. *Later:* the identity signing crates arrive with M3.
- **Licences** of shipped code, stricter than the project conventions' list: `MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib` and `Unicode-3.0`. `CDLA-Permissive-2.0` is not added: Rust clients use the platform certificate verifier and bundle no CA roots. gdext (Godot, M4) is MPL-2.0 and needs the project conventions' review before M4 uses it.
- **Audits (`cargo-vet`, a netcore addition):** `safe-to-deploy` for shipped T0 crates and `safe-to-run` for dev, build and T2 crates; audits imported from Mozilla, Google, the Bytecode Alliance and ISRG; T0 exemptions may only shrink, and every T1 exemption is justified.
- **Publication:** every crate is `publish = false` and the TS package is marked `private`: the source is public on GitHub, and nothing is published to a package registry. The first milestone that ships an artifact off our hosts (the M4 engine SDKs, §9.2) designs releases, including reproducible native builds (a netcore addition).
- **Files:** `docs/DEPENDENCIES.md`, the cargo-deny and cargo-vet configuration and the Dependabot configuration, created in M1 WP0 (M1 exit 5).

### 4.10 Verification

Beyond the unit and behaviour tests (*exist*):

| Technique | Applied to |
|---|---|
| **Conformance vectors** | §4.10.1 |
| **Differential fuzzing** | Every decoder entry point and stateful piece (below) |
| **Kani proofs** | Varint, replay window, fixed-point (below) |
| **DST** | The whole server, backend and store under seeded time, network and crash faults (below) |
| **Miri** | `netcore-ffi` |
| **Protocol model** | The v2 handshake and migration in ProVerif, run before v2 froze (`m2/design/proverif.md`: queries 1–7 proved, each with a failing positive control); the `tools/ci/proverif.sh` lane |

**Differential fuzzing.** cargo-fuzz feeds the same inputs to Rust and to a persistent TS oracle process, with one target per decoder entry point and per stateful piece (CONTRACTS.md C9). What must agree:
- *Pure decoders:* the verdict and a canonical re-encoding. Canonical encodings also satisfy encode(decode(x)) = x[..consumed].
- *Stateful pieces* (replay window, reliable receiver, handshake): disposition, delivered messages, acknowledgement state and connection state, over the same trace (connection traces as §4.10.1 defines them).
- *Oracle errors:* a TS exception other than `ProtocolError` is an oracle bug, reported as oracle_error and never as a reject. The single carve-out is the coded entropy error in a connection trace, which is a compared result (CONTRACTS.md C9).
- *Liveness:* each target carries two planted-divergence canaries, one on the verdict and codes and one on the output bytes alone. So a campaign that never reaches the comparison, or compares only verdicts, fails (CONTRACTS.md C9).

**Kani proofs.**
- *Varint:* accepts exactly the canonical encodings of u32 values, round-trips, and zig-zags correctly.
- *Replay window,* against the `PROTOCOL.md` predicate (H is the highest committed counter, W the window size):
  - P1: no counter is accepted twice under any interleaving of check and commit;
  - P2: no false reject inside the window;
  - P3: every c ≤ H − W is rejected;
  - P4: no panic or overflow for any u64;
  - P5: equivalence with a set-based model.

  P1–P3 and P5 are one-step inductive harnesses at the shipped W = 256, with a base case and satisfiable cover checks, so the invariant is shown to admit real windows (CONTRACTS.md C11). A small-W instance is optional; if one is used, its storage spans at least two words.
- *Fixed-point:* no panic only. Value equality comes from the §4.10.1 digests: exhaustive for the unary ops, sampled for mul, div, ratio and clamp.
- Kani does not run on Windows. It runs in the Linux CI job's nightly lane (§6), which gates exit 4, and locally under WSL2 on the development PC. The Rust standard library, s2n-quic and Firecracker run it in CI.

**DST.** The whole server, backend and store run under seeded time, network and crash faults, with an independent random stream per directed link.
- Each simulated node has its own monotonic clock, driven by its own random stream. Each clock gets a seeded rate offset within ±1000 ppm and injected forward steps: up to 60 s on client nodes (an app sent to the background, a throttled tab), and less than the inactivity timeout on server nodes. Unix clocks get a seeded offset within the §4.5 skew, and backward steps. A single shared virtual clock would hide every drift bug.
- Invariants on every run: R1, R2 (paired traces, §5), and a nonce audit: no (key, nonce) pair is sealed twice across all simulated processes.

**Reliable endpoint.**
- **Receiver.** The receive path is normative. Receiver-trace vectors (stateful-trace class S, §4.10.1) and the reliable-receiver fuzz target check it.
- **Sender.** The sender is bound only by `PROTOCOL.md` S1–S10. Its scheduling and policy are implementation-defined and never byte-compared across implementations.
- **How the sender is checked.** Within each implementation: the reliability acceptance test (M1 exit 9), plus DST invariants from M2. Across implementations: the impaired interop leg (M1 exit 2).

#### 4.10.1 Conformance vectors

- **Source.** TS generates the vectors, and Rust reads only the committed files, under `vectors/v1/`. A manifest records the generator's commit and Node version (provenance), and per category the class, count, minimum count and digest. Exit 1 is graded against the category table frozen in CONTRACTS.md C8, never against the generator's own manifest.
- **Classes:**
  - **W, bit-exact:** encodings, crypto, tokens, fixed-point, RNG, FNV, seq_diff.
  - **S, stateful traces:** replay operations, the reliable receiver, the handshake.
  - **B, excluded:** sender scheduling (§4.10).
- **Generation is deterministic:** fixed seeds and keys, entropy through injected seams, no clock. Receiver traces also come from a packet synthesizer, to cover shapes TS never emits.
- **Content.** Every decoder category includes reject vectors. External anchors: RFC 8439 §2.8.2, the xoshiro128** reference output, and the published FNV-1a vectors. Each fixed-point unary op is also checked by a digest over all 2³² inputs. Each of mul, div, ratio and clamp is checked by a digest over its special-value tuples plus 2²⁴ sampled tuples. The tuple vectors cover add and sub. Digest format: CONTRACTS.md C8.
- **Drift rule.** CI regenerates the vectors and fails on any difference outside the manifest's provenance fields. Adding a case is free. Changing an expected value follows §2 principle 3: an erratum before the M1 freeze tag, a `protocolId` bump after it.
- **Coverage** (part of exit 1, owned by WP7). The vector generator's run covers 100% of the branches of the conformance-relevant code in the M1 TS modules. Local-policy steps and timers are excluded, since vectors run them non-binding and carry no time; the WP-T regression tests cover them. Receiver mutants run against the vectors as a positive control and must fail. The module list and the allowlist rules are in CONTRACTS.md C8; WP7 keeps the allowlists.
- **Receiver traces.** A trace drives one endpoint, starting from a new connection or from an initial state its header gives (only states reachable under S1–S6; CONTRACTS.md C8). It has two kinds of event:
  - `tx n` (n ≥ 1): the endpoint sent n more packets. Their seqs follow from S1, and their contents are irrelevant. Result: OK, or FATAL where a packet would break S2.
  - `rx plaintext`: the endpoint received one authenticated Data plaintext, whole, header included. Result: ACCEPT, IGNORE-AFTER-AUTH (a duplicate or stale seq) or FATAL (`PROTOCOL.md` §Receive processing, Data steps 8–12). Unless the result is FATAL, the event also yields:
    - the delivered messages, in delivery order;
    - the local seqs it newly acknowledged among the 256 most recently sent (`PROTOCOL.md` RX2);
    - the ack and ackBits the endpoint would write into its next packet.

  A trace ends at its first FATAL. Traces carry no time, and no output may depend on time. Every value that enters a result is pinned by the target or the trace header (CONTRACTS.md C8, C9). M1 vectors assume the receiver buffers the full fragment window; the M2 memory budget declares its own guarantee.
- **Connection traces** (the handshake vectors and the `conn_trace` fuzz target) drive a server and one to four clients, each holding its own token, through datagram deliveries only.
  - *Timing-free:* the monotonic clock is fixed for the whole trace, so no timer fires. Each event aimed at the server supplies a Unix time, and clients take none. Handshake timers are tested within each implementation.
  - *Policy-neutral:* local policy runs non-binding, under the *reference policy* both implementations expose (CONTRACTS.md C7).
  - *Scheduler-neutral:* the reference policy also replaces the sender's scheduler (§4.11) with a *null scheduler* that sends no Data, so each endpoint's send count stays 0. That matters because Data step 11 judges a received ack against the receiver's own send count; under a real scheduler a disposition would depend on how many packets the scheduler chose to send, which is class B. Ack processing and the S2 limit are covered instead by receiver traces, whose `tx` events script local sends explicitly.
  - Several tokens let the traces reach the multi-token checks: no displacement (ConnectRequest step 8) and one live connection per clientId (ConnectRequest step 9, ChallengeResponse step 4).
  - The server's protocol entropy funds exactly one handshake state per token in the trace header. A further draw is reachable only through a token the header does not hold. It is an entropy refusal that changes nothing, and it is a compared result, never a harness failure.
  - Per event, a trace compares the disposition, every endpoint's *canonical* state and every handshake transmit. Canonical state is only state whose value `PROTOCOL.md` fixes: the replay window, as H and the committed counters in (H − W, H]; and the used-token entries whose token is unexpired at the server's token time. So implementations that prune at different times compare equal.
  - The harness choices, layouts and the Unix-time range are in CONTRACTS.md C9.

### 4.11 API conventions (the sans-IO core)

Frozen in M1 WP0; the signatures are in CONTRACTS.md.

- **Time.** The two inputs of §2 principle 1. The protocol fixes only their semantics (`PROTOCOL.md` header and §Connect token). Unix time serves token validity and the used-token record, read as token time (§4.5 Clocks). Only the server takes Unix time; a v1 client takes none. Types, units and epochs are fixed in CONTRACTS.md C2.
- **Entropy.** Each endpoint takes two injected entropy sources. The *protocol entropy* source supplies all protocol randomness. A separate *policy entropy* source supplies local-policy secrets (the limiter key), so drawing them never shifts the protocol stream that traces reproduce. Drivers supply the OS CSPRNG. A seeded source exists for tests only, separate from the simulation RNG.
- **Buffers.** Encoding and sealing write into caller-owned buffers, and sealing and opening work in place, except that a connect token opens into a netcore-owned scratch buffer (§4.5). Received messages are borrowed until the next mutating call. Only the fragment store, the send queues and reassembly allocate, into retained buffers, so in steady state nothing allocates. *Steady state*, for the zero-allocation budget, means: connection established, a warm-up of K packets (K is fixed in CONTRACTS.md C12), single-fragment messages, no new connections.
- **Sending.** Both send queues, reliable and unreliable, are bounded. A send returns the message's id or ticket. Otherwise it reports one of these to the caller, which decides what to do: backpressure, an oversize message, an unknown connection (server) or not connected (client). An exhausted message-id space (S3) is reported too, but it is not the caller's to handle: the protocol requires a close, so the connection closes itself, with a close event.
- **Errors and closes.** A call whose monotonic `now` is earlier than one already supplied returns a typed error and changes no state (CONTRACTS.md C2). A backward Unix time is not an error; token time absorbs it (§4.5 Clocks). A close the protocol requires (a FATAL receive, the S2 and S3 limits, counter exhaustion) is not a caller error: it surfaces as a close event that names its reason.
- **Output.** Transmits, deliveries and events are polled. Each can grow (ECN, segment size, delivery notices) without breaking callers. Deliveries are borrowed; events are owned.
  - *Handles.* A server names its connections by an opaque handle that it never reuses, so a stale handle can never reach a later connection. The handle is not the clientId, because a clientId is unique only among live connections (`PROTOCOL.md` ConnectRequest step 9; CONTRACTS.md C7).
  - *A delivery's player.* The clientId and userData arrive with the connect event. The server queues that event in an earlier call than any delivery or close event for the same connection, so a driver that drains events before deliveries already knows each delivery's player.
- **Parameters that can't be added later.** The egress allowance and the receive metadata both enter the signatures in M1, because neither can be added afterwards without a break.
  - Receiving takes a receive-metadata argument that can grow: the source address now, ECN marks and the local address later (§4.8, v2 migration).
  - Polling for a transmit takes the shard's per-call *egress allowance* (`SendBudget`), unlimited until M6. It is spent round-robin from a rotating deterministic cursor, with each connection charged only its own bytes. It is never a client's congestion budget, which is connection state fed only by that connection's feedback (§4.8, principle 4).
- **Reliable endpoint split.**
  - A *normative core*: sequence and ack state, the sent ledger, a fragment store whose chunks are fixed at submission, reassembly, and receive. It writes every Data plaintext from a packet plan that names the fragments and unreliable messages to carry, so S1–S6 and S10 hold by construction. Vectors and the receiver fuzz target drive the core directly.
  - A *scheduler*, implementation-defined: which messages each packet carries, the retransmission timer, the in-flight limit (at most 128 packets, CONTRACTS.md C6). It pulls one packet at a time, so no transmit queue hides inside a connection (§4.7).

  Each unreliable message is offered to at least one whole flush of the scheduler, and dropped at the start of the flush after the one that marked it, whether or not the driver stopped early (CONTRACTS.md C6).
- **Determinism of the core.** Connections and fragments are iterated in a deterministic order, never through a hash-ordered collection (§4.2). The sender draws no entropy and is deterministic given its inputs (time and the calls it receives), so a DST seed replays exactly. There is no global mutable state.
- **Stats.** Every per-connection R1 and R2 signal (§5) is a polled counter or an event of the core; per-core signals belong to the driver (§4.7). The M2 signatures carry them.

### 4.12 Compatibility (M2, M3)

`protocolId` identifies the wire only. Two peers on the same wire can still disagree on the simulation or the entity schema, and in lockstep that looks exactly like a desync.
- **Session binding** (M2). A session binds its `protocolId`, a `simId` and its parameters.
  - For lockstep, the `simId` is a digest, computed at build time, of a canonical manifest: the sim crate's packaged files, sorted, as `/`-separated relative paths, each with CRLF normalised to LF unless `.gitattributes` marks it `-text`; its resolved transitive dependencies as (name, version, source, checksum, enabled features), where a path or workspace dependency contributes the digest of its own packaged files, recursively, in place of a checksum; its determinism-relevant configuration; and its content (the data the sim loads), digested byte-exact and marked `-text` in `.gitattributes`. It is the same on every target and OS and is never a digest of a binary or a version-control revision; a test asserts it is equal on Linux and on a Windows checkout that converts line endings. Debug and release builds share it, because sim arithmetic is explicit (§4.2). Per-target builds are told apart only in diagnostics.
  - For replication, it is a digest of the entity schema and the input codec.
  - The backend allocates a session only to a server that runs all three; the token names the `simId`, and a server refuses a token whose `simId` differs from its allocation's.
  - State and Welcome carry the `simId`. A client that does not run it closes with a typed `incompatible` reason before stepping, so a mismatch never surfaces as a desync (§4.2).
- **The version gate is the token endpoint** (M3). Servers ignore any `protocolId` but their own, silently (no reply to unauthenticated input, `PROTOCOL.md` ConnectRequest step 2), so an outdated client would only see a handshake timeout. Instead, after sign-in, the token endpoint looks the advertised (`protocolId`, `simId`) up in the backend's build registry, which records every released pair with its release order and state (announced, served, retired):
  - retired, or absent from the registry, gets a typed `update_required`; absent pairs are counted under a typed unknown-build reason;
  - announced, or served with no live server pool, gets a typed `unavailable` with a coarse retry hint.

  Answering only after sign-in keeps the gate from being an unauthenticated oracle for live builds.
- **Builds never mix in a session** (M3). A server process may serve several `protocolId`s, each session bound to one. New builds get new allocations, and old sessions finish where they started. An old `protocolId` or `simId` is served for a declared support window, a deployment parameter.

---

## 5. Performance budgets

The numbers are initial targets; the Gate column says which bind, and from when. M1 records baselines on the development PC; at M2 the absolute time budgets are set on the production host class (§9.1); the host-independent budgets (sizes, the state-transfer budget, cost ceilings in work units) are set in the M2 design (§7 M2 item 7). **Asserted** means a failing test; **tracked** means recorded and compared but not gating, because wall-clock time is too noisy on shared runners.

| Metric | Target | Gate |
|---|---|---|
| Heap allocations per packet in steady state, through the connection layer (paths below) | **0** | Asserted from M1, on both OSes |
| Decrypt + decode: one 1200-byte sealed Data packet carrying one unreliable message (header, replay check, AEAD open, reliability framing; no model decode), on the x86-64 reference host (the development PC in M1; the §9.1 host class from M2) | p99 ≤ 2 µs (method: CONTRACTS.md C12) | Tracked |
| Server tick, 32-player lockstep session: an on-time tick with one commit in which no client spends beyond its refill, sends past its bucket, or costs a path challenge, every client otherwise in its worst state (below; budgets.md §3.3) | ≤ 0.2 ms at p99 and p99.9 | Tracked; a budget on the reference host from M2 |
| Server tick, 32-player replication session with 500 entities, every client in its worst state (below) | ≤ 1 ms at p99 and p99.9 | Tracked; a budget on the reference host from M2 |
| Per-client wire bandwidth, IP headers included, upstream and downstream, for the reference lockstep and replication sessions at their recorded tick and snapshot rates | **Provisional** (M2-WP5; derivation `docs/m2/design/bandwidth.md`, record `docs/m2/baselines/bandwidth-v1.json`): 1.10 × the largest per-client p99 1-second window over C1 and C2, IPv6 headers included, up / down, with the v1 overhead share (everything but model payload) and the per-packet allowance (10% of that p99 ÷ 60 packets/s). L32: 50 / 119 kbit/s; v1 overhead 90.9% / 43.8%; allowance 9.45 / 22.38 B per packet. R32: 52 / 330 kbit/s; v1 overhead 87.0% / 13.2%; allowance 9.69 / 62.45 B per packet. R64: 52 / 330 kbit/s; v1 overhead 87.0% / 13.2%; allowance 9.69 / 62.44 B per packet (R64 is the §9.6 size). The 10% is v2's entire growth allowance; v2's per-packet header growth is bounded against it (§4.4). Fixed before v2 is implemented. | Asserted under DST once v2 lands (wire bytes are deterministic there) |
| Worst-state size, serialized: the reference sims and PLAN K6's `ballast` (M2-WP11 A; derivation `docs/m2/design/budgets.md` §1, record `docs/m2/baselines/budgets-v1.txt`) | Worst-state sizes: arena L32 697 B (v2 State 789 B); ballast-64k 65,526 B (v2 State 65,619 B); ballast-k6 1,048,474 B (v2 State 1,048,567 B); R32 / R64 full world 5,386 / 21,609 B. ballast-k6 is the largest whose v2 State fits the 2²⁰-byte message. | Asserted from M2 (the record is recomputed in the normal suite) |
| Per-client state-transfer budget, a rate (§7 M2 › Lockstep resync; budgets.md §2) | State-transfer budget: 262,144 B/s per client; the largest State in 4000.0 ms. Server → client, one bucket per player identity for the session's lifetime; replication's transfer is its Snapshot byte budget. | Asserted under DST once the M2 resync lands |
| Cost ceilings, in work units (§4.7; budgets.md §3: 1 wu is one byte through a pass, an AEAD seal or open 505 wu per datagram plus 5 wu per 4 B of real plaintext, a copy 1 wu per 16 B, a step what its sim declares) | Cost ceilings: session ceiling (step) L32 664 wu, R32 3,744 wu, R64 15,488 wu; per-client budget (closing; inbound is its bucket's) L32 6,583 wu per tick (ballast-k6 143,601 wu, its State's copies included), R32 13,509 wu and R64 38,021 wu per snapshot tick; L32 tick 195,150 wu on time, 704,918 wu all-burst; snapshot tick R32 421,834 wu on time, 929,610 wu all-burst, R64 2,420,936 wu on time, 3,436,488 wu all-burst. Their time value is calibrated on the §9.1 host. | Asserted under DST from M2 (charges are deterministic); in time on the reference host from M2 |
| Per-client caps (budgets.md §4: each with its attack model and typed outcome) | Per-client inbound cap: 256 B per tick (15,360 B/s at 60 Hz), depth 2,400 B, at least 128 B per authenticated datagram. Plus the model caps (inputs per message, pending inputs, held hashes, one State in flight, the replication input queue and Snapshot budget) as budgets.md §4 lists them. | Asserted under DST from M2 |
| Syscalls per tick per core | send ≤ destinations with data; receive ≤ ⌈datagrams / batch size⌉ | Tracked from M2 (§4.7) |
| R2 isolation: paired runs (below) | Each fast client's R2 projection is exactly equal between the runs. The M6 capacity-model variant instead compares within a tolerance derived from A/A runs, initially ±5%. | Asserted under DST from M2 |
| R1 recovery: injected corruption → all peers agree | ≤ hash interval × tick period + 2 × max(the larger endpoint flush interval, tick period) + RTT + state bytes ÷ (r × (1 − p)) + A (terms below) | Asserted under DST from M2 |

**Allocation paths** (the first row): seal, open, header decode, receive-and-deliver, and the send path (unreliable and single-fragment reliable sends, packet polling, release on acknowledgement). *Steady state* is defined in §4.11.

**Sizes.** The tick rows are the reference sizes. M2 also sets budgets at the §9.6 session size (CPU per tick and bandwidth per client), and the M2 and M6 exits check both.

**Worst state** (the tick rows): the netcore-sim arena sim, at the serialized state size recorded with the M2 budgets (697 B; the larger `ballast` sizes are the resync design's, budgets.md §1), with every per-client cap saturated at once (budgets.md §3.3).
- Lockstep: full input runs, 64-row Confirms, catch-up at its per-iteration cap, a resync at the state-transfer budget, and an adversarial resync client.
- Replication: no client holds an acknowledged baseline, the byte budget binds, and all 500 entities change.

**Tick gate.** p99 and p99.9 are taken over a fixed tick count on an isolated, pinned core. A wall-clock maximum measures OS noise, not netcore, so the worst tick is bounded instead by the cost ceilings (§4.7), in the same deterministic work units: the session ceiling for each commit of the loop iteration (at most the catch-up cap), the session overhead (the hash tick's serialization and hash, replication's world record), every client's per-client work budget, and every client's inbound budget (`docs/m2/design/budgets.md` §3.3). The 0.2 ms lockstep row binds an on-time tick with one commit in which no client spends beyond its refill, sends past its bucket, or costs a path challenge. A late catch-up tick, and a tick in which any client does any of those, are bounded in work units, not by the time row; for the sends past the bucket that bound waits on the verify budget's value, which budgets.md H7 hands to M2-WP14. So the row does not bound p99 under coordinated clients. Admission reserves the no-burst cost (§4.7) and accepts lateness when sessions burst together: on the development PC about 69 L32 sessions per core at 75%, where 10 coordinated sessions use up the 25% margin and all 69 in one tick cost about 41 ms, about 2.4 ticks. Part B re-measures on the §9.1 host with the SMT sibling's state recorded (maintainer rulings, 2026-10-30 and 2026-11-01). Instruction counts are tracked to calibrate work units against time.

**R1 bound.** Every term comes from the scenario's configuration, never from the run being judged.
- p (= p_fwd) is the configured server → client loss and p_rev the configured client → server loss. RTT is the largest RTT sample the scenario allows (as for RTO_b, below) plus the sender's flush interval. The 2 × max(…) term covers the client batching its hash into its next send and the server sending State at its next flush.
- r is the smallest of the per-client state-transfer budget (a rate, §7 M2), the link capacity the scenario models, and W × c ÷ (RTT + p × (RTO_b + g)), where W is the scheduler's declared in-flight limit (at most 128) and g its loss-declaration grace; both are scheduler configuration.
- A = (2ᵏ − 1) × RTO_b is the tail-loss allowance: the time of k consecutive timeouts under doubling backoff.
  - k is the smallest integer with ⌈state bytes ÷ c⌉ × qᵏ⁺¹ ≤ 10⁻⁴, where c is the connection's guaranteed chunk size (1159 bytes on v1 UDP) and q = 1 − (1 − p_fwd)(1 − p_rev²) is the chance that a fragment times out, counting lost data and the loss of the roughly two acknowledgement packets S7 sends for it. The left side bounds the chance that any fragment of the transfer times out k + 1 times in a row, so the allowance fails in at most one run in 10⁴. For 1 MiB on v1 UDP at 10% loss each way, k = 7.
  - A assumes a backoff factor of exactly 2. M1 requires only C6's lower bounds; the M2 schedulers adopt a factor of exactly 2, asserted under DST.
- RTO_b = max(1 s, 5 × the largest RTT sample the scenario allows) bounds the sender's RTO before backoff. The largest sample is the scenario's configured link RTT plus the scenario's largest extra delay (reordering, duplication), the modelled queue's maximum delay, the 100 ms S7 acknowledgement bound, the receiver's flush interval, and the largest forward clock step the scenario injects on the sender. An RFC 6298 estimator never exceeds it, because its SRTT and RTTVAR (a mean deviation) are each at most the largest sample, so SRTT + 4 × RTTVAR ≤ 5 × that sample. DST asserts the bound.

**R2 projection.** Paired runs share the seed, roster and inputs. At t₁ one client degrades to 250 ms one-way latency and 10% loss. Further paired scenarios:
- force the degraded client through a resync, by injected corruption;
- make it a slow device: it steps at half the tick rate (in DST, a step budget per unit of virtual time);
- skew its clock (§4.10 DST);
- add an adversarial resync client (§7 M2 exit).

What the paired runs compare, per fast client:
- the tick at which each of its own inputs commits (lockstep) or is processed (replication);
- its prediction depth and lead;
- the send time of every packet it exchanges with the server, and the server's receive time of every packet the client sends.

Content derived from the degraded client's inputs or entity (rows, snapshot fields, and the rollbacks they cause) is excluded, because remote players necessarily see a slow player's actions late. Under DST, virtual time removes CPU coupling, so no run is excluded as noise; every run is compared exactly.

**Wall-clock R2 check** (M2 exit, on the reference host). It is the R2 gate on CPU coupling, which DST cannot see.
- Sessions are sized to leave at least 25% per-core CPU headroom at their no-burst cost (the sizing margin, §4.7).
- The fast clients' input-commit lateness and prediction depth are compared, as distributions, against A/A runs (no degraded client), with the tolerance taken from the A/A spread.
- At least 10 A/A pairs and 10 compared runs.
- The shared budgets that can couple clients are the per-core CPU budget and the core's send path (§4.7). A run in which either binds is a FAIL of the sizing, never an exclusion.

**Production signals** (counters from M2, exported in M6). The same R1 and R2 properties, observed on live sessions.
- Per session and client: hash comparisons, mismatches, resyncs by cause (mismatch, behind history, join) with each resync's duration, recurring-desync closes, and closes by reason.
- Per core: tick lateness, ticks over the cost ceiling, a binding egress allowance, `WouldBlock` drops, per-destination send errors, and dropped datagrams by enumerated reason.
- A production R1 breach is a resync that takes longer than the R1 bound evaluated with measured values in place of the scenario configuration: RTO_b is the sender's pre-backoff RTO at the State's first send, RTT the sender's smoothed RTT at that send, and p and p_rev the loss measured over the resync in each direction, each floored at 1%. The breach signal fires at 1× that bound; the `resync_timeout` close (§7 M2) fires at 2×. A production R2 breach is lateness or a binding send path on a core whose sizing says it has headroom.
- **Desync bundle** (server side from M2; client upload from M3). On a mismatch the server keeps the last State, the committed rows since (at most the input history; a bundle whose rows would exceed it keeps the hashes only and is counted under a typed reason), and both hashes: one bundle per client, overwritten, within the client's memory budget. It issues the client a single-use upload ticket. The client saves its serialized confirmed state at the mismatch tick locally and uploads it to the backend over HTTPS, outside the session; nothing travels on the game transport. The backend accepts one bundle per ticket, of at most the State maximum, rate-limited per account, with bounded retention. Offline replay decodes it with the fuzzed sim codec, as untrusted input. So every desync seen in the field replays offline against that client build.

---

## 6. Repository and workflow

- **Hosting and workflow:** a public GitHub repo with trunk-based development, a pre-push `check` gate, and CI on Linux and Windows (*exists*). Workflow, CI, hook wiring and toolchain mechanics follow the coding preferences; M1 WP0 brings the existing CI and hook wiring into line with them (CONTRACTS.md WP0).
- **Layout:** `crates/` holds the Rust workspace (§3), `ts/` the reference, `vectors/` the conformance vectors and `fuzz/` the fuzz targets. `docs/` contains SPEC.md, PROTOCOL.md, ARCHITECTURE.md, `m1/CONTRACTS.md`, `review/` (M2 exit 8's evidence) and, from M1 WP0, DEPENDENCIES.md.
- **CI** runs every automated check an M1 exit criterion names; the attended checks and the exit 10 review run outside CI (§7 M1 Sign-off). It runs in two lanes (*ruled 2026-10-05*):
  - **Every push:** every check not in the nightly lane, including the TS check, the Rust suite, corpus replay and the allocation test on both OSes, and the clean interop leg.
  - **Nightly, and on any push that changes the sources a check covers:** Kani, the fuzz smoke, the impaired interop matrix, and the exhaustive and sampled digests. The digests run as the TS regeneration and as the Rust recomputation on both OSes; each run is about 5 × 2³² kernel evaluations plus SHA-256. The Linux-only verifiers run on a Linux job. WP0 records each check's covered source paths.
  - **When a CI check cannot run on GitHub,** a check from either lane runs on the development PC as an attended check: its Linux legs under WSL2 and its Windows legs natively. It records its commit and counts as that check's latest run (§7 M1 Sign-off).
  - Both lanes run on `main`, so a red run in either is a red `main` under the coding preferences.
- **Security-class code.** In M1 it is sealing, tokens, the replay window, the reliable endpoint, the connection layer and `PROTOCOL.md`. From M2 it adds `netcore-io`, `netcore-server`, `netcore-proto`'s `keys` module, every decoder in the model crates (the `wire/` modules of `netcore-sim`, `netcore-lockstep`, `netcore-replication` and `netcore-async`, including the client-side decoders of server bytes), their server-side input handling, and the TS reference's `lockstep`, `replication` and `async` modules (the exact path list is in CONTRIBUTING.md and `docs/m2/PLAN.md` §3.1); from M3 the backend, including the token endpoint and the allocation API; from M4 `netcore-ffi`. The coding preferences' security-class process applies, with the interim adversarial review of §9.3, which is not independent review.
- **Tracking:** each milestone in §7 is a GitHub milestone, and each exit criterion is an issue.

---

## 7. Milestones

**Order (ruled 2026-12-23):** [ROADMAP.md](ROADMAP.md) sets what is built next, pulled by the games that use netcore. The milestones below keep their content and exits; they are no longer worked through in sequence.

Start minimal. Each milestone ends with something that works end-to-end, and nothing is built before it's needed. Every milestone follows M1's process: its design, an adversarial design review, the maintainer's rulings on its findings, the maintainer's go, a contracts freeze, a parallel build, verification, and sign-off under the M1 sign-off rule, with a tag.

### M1: Rust core, proven identical (the minimal start)

**Process** (ruled 2026-09-27):
1. An adversarial design review of this spec. *Done:* two full rounds, diff checks of drafts 0.3 and 0.4, and two polish rounds (0.5, 0.6). Round 0.6 closed M1 contract gaps: the `Seq`, `MsgId` and `SendBudget` shapes, an in-flight limit of at most 128 packets, the Rust v1 local policy and its address trait, the parameter-file path, the hand-written timing harness, and WP0's scope.
2. The maintainer's rulings on its findings. *Done:* round 1 ruled 2026-10-04; round 2's §9.5 was ruled 2026-10-18 (accepted). It did not block M1.
3. The maintainer's go. The go covers steps 4–8; there is no further maintainer checkpoint unless the maintainer asks for one.
4. WP0 freezes `PROTOCOL.md` (v1 errata 1) and the M1 contracts (CONTRACTS.md and its C6 parameter file): the WP0 freeze (§2 principle 3).
5. A parallel build, one worktree per work package (CONTRACTS.md merge order).
6. The conformance and differential-fuzz runs.
7. A multi-lens verification with skeptics, fixes, and an errata pass on CONTRACTS.md.
8. Sign-off (below), and the M1 freeze tag on the sign-off commit.

**Prerequisites:**
- `PROTOCOL.md` v1 errata 1 and CONTRACTS.md, frozen in WP0.
- A Linux environment for the verifiers that don't run on Windows: Kani and the fuzz smoke in the Linux CI job's nightly lane (§6); the attended fuzz campaign (exit 3) under WSL2 on the development PC, with a Linux host as the fallback. WSL2 was verified working on 2026-10-14 (Ubuntu on WSL 2, with Kani and cargo-fuzz installed).

**Deliverable:**
- `netcore-base` and `netcore-proto` (§3): the codec, the determinism kernels, wire v1 packets and sealing, connect tokens, the replay window, the reliable endpoint, and the sans-IO connection layer with the handshake, the lifecycle and the v1 local policy (§4.5).
- The TS oracle brought into line with `PROTOCOL.md` errata 1 (CONTRACTS.md WP-T), each change behind a failing regression test written first, all before any vector is generated.
- The vector pipeline (§4.10.1), differential fuzzing, the Kani harnesses, the interop driver (a blocking std UDP socket; on the TS side, the UDP binding's first caller), the allocation assertions and the benchmark baselines.

**Exit criteria.** Each line is the criterion; the cited contract holds the frozen detail.
1. **Vectors.** Every category in the CONTRACTS.md C8 table reaches its minimum count and holds its named minimum cases, reject vectors included. W vectors pass bit-exact, S vectors are trace-equal, the anchors pass, the receiver-mutant positive control fails as it must, and the M1 TS modules meet the §4.10.1 coverage bar. *Detail:* C8.
2. **Interop.** The CONTRACTS.md C10 transcript passes TS↔Rust in both directions, and Rust↔Rust, on Linux and Windows. It runs twice:
   - over clean loopback;
   - through a seeded impairment relay (loss, duplication, bounded reordering, 250 ms one-way delay and one 3 s blackout), carrying a 1 MiB reliable message plus unreliable traffic. On this leg every reliable message arrives exactly once, in order and byte-identical, within the C10 deadline, and the relay finds no violation of S1–S6.

   The relay's per-datagram decisions are a pure function of its seed; the blackout's extent depends on timing, and the relay logs it. Both drivers log every endpoint call, so a failure replays through the sans-IO endpoints. *Detail and frozen parameters:* C10.
3. **Fuzzing.** Every CONTRACTS.md C9 target runs for at least 1 CPU-hour on Linux with zero divergences and zero panics (the attended campaign). The corpus is committed and replayed differentially on both OSes on every push. The comparison is shown to be live: each target's two planted-divergence canaries are reported within the C9 budget, and each target's committed corpus reaches every verdict and code its target can produce. *Detail:* C9.
4. **Kani.** The varint, replay-window (at the shipped W = 256) and fixed-point no-panic harnesses (§4.10) are proved against the `PROTOCOL.md` models. *Detail:* C11.
5. **Supply chain.** The §4.9 files exist and their checks pass (cargo-deny, cargo-vet, a `DEPENDENCIES.md` row for every direct dependency). The panic-freedom lint profile for crates that parse untrusted input is in force on base and proto. CI passes a coding-preferences settings checklist that WP12 keeps in the repo.
6. **Measurement.** Allocations are asserted (§5), and timing is recorded with C12's machine record. *Detail:* C12.
7. **Builds.** Base and proto build for `wasm32-unknown-unknown` and `x86_64-unknown-none`.
8. **TS oracle.** WP-T is merged with its regression tests, and the full TS suite is green, before vectors are generated. The regression tests include the nonce-reuse tests, the state-gate test and the clock test. *Detail:* CONTRACTS.md WP-T 11.
9. **Reliability.** The acceptance scenarios (a)–(h) pass on both the TS and the Rust endpoint. Both read their parameters, including each endpoint's Config, from the one parameter file CONTRACTS.md C6 defines. Each scenario row passes on each of its 32 seeds, run twice per seed with identical transmit traces.
   - (a)–(g) cover high RTT with loss at two flush rates, mismatched flush rates, a mid-transfer blackout, very high RTT, C10's impairment profile, a send history beyond the in-flight limit, and the window wall. Each delivers exactly once, intact and in order, within the C6 bounds.
   - (h) black-holes the sender's direction: the sender's retransmission timeout reaches 60 s, every close is an S2 close, and no receive path goes FATAL.
   - Every scenario meets the `diff16` invariant and the C6 trace predicates (S7–S9, empty packets).

   *Detail:* C6 Scenarios, Acceptance bounds and Trace predicates.
10. **Review.** The interim adversarial review passes for the TS oracle fixes and for the Rust wire, token, replay, reliable and connection work.

**What each exit shows** (informative):

| Exit | Passing shows |
|---|---|
| 1 | Rust and TS agree bit for bit on every encoding, kernel, receive trace and handshake trace, rejects included. |
| 2 | They interoperate over real UDP, clean and through a lossy, delayed, blacked-out link, on both OSes. |
| 3 | An hour of hostile input per decoder finds no disagreement and no crash, and the comparison is shown to be live. |
| 4 | Varint decoding and the replay window are machine-proved correct; fixed-point never panics. |
| 5 | Every dependency is vetted and licence-checked, every direct dependency is listed, and the no-panic lints are on. |
| 6 | The packet path allocates nothing in steady state; timing baselines are recorded. |
| 7 | The core builds for wasm32 and bare-metal targets. |
| 8 | The reference was fixed before it was used as the judge. |
| 9 | Delivery meets fixed bounds in scenarios (a)–(g) (loss, delay, blackout, mismatched flush rates, the in-flight limit, the window wall), and a black-holed sender closes at its send limit (h), deterministically, in both implementations. |
| 10 | Every security-class change had the adversarial review (AI; not independent). |

**Sign-off.**
- An exit is met when every check it names has its latest run green, and that run is at or after the last change to the sources the check covers, as WP0 records them.
- The attended checks are the per-target fuzz campaign (exit 3; all fourteen C9 targets), the CONTRACTS.md C12 timing baseline (exit 6, recorded on the development PC), and any CI check run on the development PC under the fallback of §6. Each records the commit it ran on, and counts for that commit and for any later one that leaves its sources unchanged.
- Exit 8 is an ordering. It is met when the vector manifest's generator commit descends from the last WP-T commit on `main` and the full TS suite is green at that commit.
- Exit 10 is a review. It is met when every security-class PR merged at or before the sign-off commit carries a review record.
- M1 is signed off at one commit at which every exit is met. Engineering assembles the sign-off record (each exit's latest run and its commit), and the maintainer approves it, as for a merge. The M1 freeze tag is cut on that commit (§2 principle 3).

### M2: Rust models, server and wire v2

**Design, before build** (engineering, reported as decided, except where §9 names the maintainer):
1. Port the lockstep and replication models over wire v1 far enough to record the reference sessions' tick and snapshot rates. Set the provisional per-client bandwidth target from them (§5). This comes before item 4.
2. Confirm or replace each *provisional* item due in M2: one UDP port per core, the transport-secured profile and token-key scope (§4.4). Write the async-log byte layout into `PROTOCOL.md` with the port; M3 confirms it (§4.6).
3. The handshake design, whose kickoff takes §9.5's ruling (linkability accepted). It covers forward secrecy and server_random (§4.4); admission per allocation or a stateless sealed challenge (§4.5); limiter prefix lengths per family (§4.5); connection-ID bits for (instance, core) (§4.4); and whether the Tamarin or ProVerif model (§4.10) runs before v2 freezes.
4. The v2 header design against the bandwidth target, including the per-connection plaintext ceiling (§4.4 Datagram size), the token fields and the close-reason codes (§4.4).
5. The v2 contracts addendum: C6, C8, C9 and C10 re-derived for v2's packets and plaintext ceiling, written with item 3. It puts the circuit breaker in the scheduler seam, so the exit 9 sim runs it, and adds test-only hooks: a key state whose failed-verification count is preset near 2³⁶, and a settable key-update threshold.
6. The circuit-breaker thresholds (§4.8); the per-shard memory budget and the receiver fragment-buffer guarantee it declares (§4.5, §4.10.1); the sim-fault session response (§4.2); the recurrence and `too_slow` windows and the convergence count (below).
7. The budgets, at the §5 sizes and the §9.6 size, each reported as decided (the maintainer can veto). Host-independent, set in the M2 design: the worst-state size, the cost ceilings in work units, the state-transfer budget and the per-client caps. On the §9.1 host class: the absolute time budgets (the §5 tick rows, the work-unit-to-time calibration, the sizing margin and the sessions per core).

**Build:**
- Port lockstep, replication (with interest management as TS has it) and async to Rust, with the arena sims, the determinism profile and the WIT mirror (§4.2).
- **Sim faults:** the session's response (§4.2) is designed with the port. Inputs to weigh, not yet decisions:
  - a fault in predicted state stays local;
  - a step is atomic on fault;
  - the server publishes a substitute row that steps cleanly;
  - a fault that persists on all-neutral inputs is a sim bug that ends the session with a diagnostic;
  - a DST test in which one client's inputs are crafted to fault while the other sessions continue.
- A `netcore-server` on quinn-udp with one UDP port per core, the driver contract, per-core fairness, admission, the cost ceilings (§4.7), and per-session panic containment. `netcore-io` with dual-stack listeners and drivers, don't-fragment probe semantics (§4.4), ECN read and counted while sending Not-ECT, and a pacer (§4.8).
- The DST harness, with per-link random streams, per-node clocks and the nonce audit (§4.10).
- **M2 prep** (an issue under the M2 milestone, done before M2 work starts): the two TS R2 tests ported to the paired form (§5), with one random stream per directed link in SimNetwork. It is done when both pass in exact paired form and a shared-stream control diverges.
- Wire v2 (§4.4), in TS and Rust together, with the session binding of §4.12, and the M2 allowlist rows (§4.9).
- **Handshake hardening** (§4.5):
  - handshake state keyed by token;
  - admission scoped per allocation or a stateless sealed challenge, with the fair-race regression;
  - one used-token record across shards and listeners, partitioned by token address;
  - a byte-charging limiter with per-family prefix lengths;
  - a per-shard memory budget built from per-connection reservations (principle 4).
- The transport circuit breaker (§4.8), the production signals (§5) as polled counters, and the server side of the desync bundle.
- **Lockstep resync:**
  - never two States in flight;
  - the retry is derived from RTT or delivery, not a fixed 3 s, and doesn't move the resync tick;
  - rows resume from any acknowledged State still in history;
  - hashes and acks from older epochs are ignored;
  - a per-client state-transfer budget, which is a rate (bytes per second);
  - acks are monotonic (a lower ack is ignored);
  - the serialized state is cached per head tick;
  - hash history covers at least the next power of two of ⌈history ticks ÷ hash interval⌉;
  - every hash a client sends for a tick still inside the input history is compared: the server holds a client's hash until its own hash for that tick exists, and never drops one because its own is pending. Held hashes are at most one per hash tick, so at most ⌈history ticks ÷ hash interval⌉ per client; a hash for a tick that is not a hash tick is dropped and counted;
  - if serializing and hashing the recorded worst-state size would exceed the tick budget, the M2 resync design picks an incremental or sliced scheme that keeps the two rules above, detects within one hash interval (R1), and leaves the §5 R1 bound, FNV-1a 32 and the wire unchanged; a DST case then forces that scheme on, with a zero-RTT client and injected corruption;
  - a resync not acknowledged within twice the §5 R1 bound, evaluated with measured values (§5 Production signals), closes the client with a typed `resync_timeout` reason;
  - resyncs are counted by cause. A mismatch that recurs within the configured number of hash intervals after a resync, or a configured number of mismatches in a window, closes the client with the sim-nondeterminism reason (§4.2). A client resynced for falling behind the input history a configured number of times in a window closes with a typed `too_slow` reason. Both counters, the state-transfer budget and the per-client work charge are kept per player identity for the session's lifetime, so a rejoin or supersede resets none of them.
- **Replication:**
  - the lag-compensation view floor (§4.5), with two tests: a 20 ms client claims the maximum rewind, and a fake-latency client (stale acks, prompt inputs) never rewinds beyond `maxRewindTicks`;
  - M2 decides whether the snapshot and change-mask leniencies stay (such as a set mask bit on an unchanged item, `PROTOCOL.md` §Lockstep, erratum E9), and `PROTOCOL.md` labels their dispositions;
  - the GRO-batch duplicate test in `netcore-io`.
- **Rejoin.**
  - A slot belongs to the authenticated player identity, a typed v2 token field, never to a clientId or address. A clientId is per attempt, never the identity.
  - A closed player's slot is held for a session-configured grace period: in lockstep the slot commits `neutralInput`; in replication the server holds the player's entity. The player rejoins with a fresh token and receives State (lockstep) or a full snapshot (replication) within the per-client state-transfer budget. An app suspended past the inactivity timeout is a disconnect, and rejoin is its recovery.
  - A sim-nondeterminism close releases the slot with no grace period. The server reports it to the backend, which (from M3) refuses a rejoin token for that identity and allocation, and the server itself refuses any token whose identity has such a close in this session. A `too_slow` close holds the slot like any other, and a rejoin the player starts after it backs off exponentially, enforced by the server, and from M3 by token issuance, per (allocation, identity), never by the client.
  - **Supersede** is scoped to (allocation, identity). A connection for an identity that already holds a live connection supersedes it: when the new connection is created, the server closes the old one with a typed `superseded` reason and discards its pending inputs. The slot then accepts inputs only for ticks after the server's commit head at the supersede; the client discards its unacknowledged-input ledger and resends inputs for later ticks. The capacity check counts a superseding connection as replacing the old one.
  - A client does not rejoin automatically after `superseded`, `too_slow`, `congestion`, `incompatible` or a sim-nondeterminism close.

**Exit:**
- The R1 and R2 acceptance tests pass on the Rust server under DST, in the paired exact form (§5 R2 projection). They include exactly one State per divergence, convergence of a transfer longer than 3 s, an adversarial resync client, a slow-device client, and the §4.10 clock faults. Under the clock faults, each client whose clock steps stay below the inactivity timeout converges its lead within the convergence count set in the M2 resync design, and a client stepped beyond it closes with the inactivity reason and rejoins.
- A slow-device client closes with `too_slow` and never with the sim-nondeterminism reason; a slow and nondeterministic client closes with the sim-nondeterminism reason; a stalled resync closes with `resync_timeout`.
- A client drops and rejoins within the grace period and converges, with the others' R2 projection unchanged. A second connection for a live identity closes the first with `superseded`. A panic injected into one session's step leaves every other session's R2 projection unchanged.
- For each reference sim, the `netcore-sim` kit passes the per-tick round-trip shadow test and gives identical per-tick hashes natively and under wasm32, and its declared worst-case cost and size hold under input fuzzing. A `simId` mismatch closes with `incompatible` before stepping, and a server refuses a token whose `simId` differs from its allocation's.
- Every M1 exit stays met. Wire v2 meets M1 exits 1–10 against the v2 contracts addendum, with vectors under `vectors/v2/`:
  - exit 6 holds on the v2 packet path, and exit 10 covers every v2 security-class PR (not independent review);
  - under v2, exit 9 (h) keeps the 60 s RTO predicate, and the M2 thresholds put the breaker's (h) close no earlier than 63 s after the first send; either endpoint's `congestion` close is expected, and the run ends at the sender's. The breaker is shown not to trip in any other exit 2 or 9 scenario, nor on the degraded client of the §5 R1 and R2 scenarios;
  - the impaired interop leg includes one forced path migration and one key update mid-transfer, and an unvalidated path never receives more than 3× the bytes it sent;
  - every new decoder, the sim codecs, and the migration and key-phase traces are fuzzed differentially;
  - the Kani replay proofs re-run on any change to the window;
  - a Challenge sealed by another server fails the client's AEAD; a receiver closes after 2³⁶ failed verifications across the connection's keys (through the addendum's preset hook); a path too small for the padded handshake fails it (the DST network models a per-link MTU);
  - lockstep commit and resync traces, the async chain, and replication's decode and apply match TS;
  - under v2, exit 8 reads "every TS v2 change lands behind its failing test before v2 vectors are generated", and exit 1's coverage bar names the v2 TS modules.
- The two lag-compensation tests pass. The §4.5 fair-race regression passes, and a byte flood from one prefix leaves another prefix's joins within budget, at each IPv6 level.
- Backoff by exactly 2 and the RTO_b bound hold under DST.
- The wall-clock R2 check (§5) passes; the §5 tick budgets are met at p99 and p99.9 on the reference host, at the reference sizes and the §9.6 size; the session cost ceiling holds; and the bandwidth target holds under DST.

### M3: Backend and Turso

- Identity (device keys); token issuance over HTTPS (rustls, hybrid X25519MLKEM768 required, §4.5), with version, suite and `simId` advertisement and the version gate (§4.12); a minimal matchmaking queue.
- The allocation API and registry. The API returns a hostname or both families' addresses, with the core's port (§4.4). The allocation ID and the player pseudonym travel in the v2 token's typed fields (§4.5). Servers send allocation heartbeats and drain (§4.7); join deadlines and the per-account allocation cap apply (§4.7).
- Multi-`protocolId` serving and the support window (§4.12).
- `netcore-store` on Turso under §4.6, with the conformance suite, verified backups, and async sessions hosted in the backend and persisted after their chain layout is confirmed in `PROTOCOL.md`. The client upload of the desync bundle (§5).
- **Exit:**
  - Device sign-in → match → allocated server → play → an async game survives a backend restart, all in containers.
  - Every database file the suite produces opens with rusqlite, and every backup restores.
  - The token endpoint and the key-distribution leg refuse a TLS client that offers no hybrid group, shown with a positive control.
  - An outdated client gets `update_required` and an unserved one `unavailable`, both only after sign-in. A lost server's sessions are recorded as lost in the allocation registry, and an unjoined allocation is released at its join deadline.
  - A desync bundle uploads once per ticket and is refused beyond its size and rate limits.

### M4: FFI and engines

- The L1 addendum (§4.3) first; then `netcore-ffi` L1, with L2 wrappers for C# (Unity) and C++ (Unreal); Godot via gdext; a wasm32 build.
- Releases designed for the engine SDKs (§4.9, §9.2).
- **Exit:**
  - The arena game runs in the two §9.2 engines against the M3 stack.
  - `netcore-ffi` is Miri-clean and audited, and the L2 misuse tests pass.
  - A wrapper built against ABI minor N runs unchanged against a fixture library at minor N + 1 that adds a config field and an event kind.

### M5: Browsers

- WebTransport driver and the transport-secured profile (§4.4).
- **Exit:**
  - Browser and native clients share a session.
  - A lockstep session mixing wasm32 browser clients and native clients runs a stated number of hash intervals with no mismatch.
  - The §5 wall-clock R2 check passes with the degraded client in a browser, and the DST paired check passes with the wasm32 build.
  - A client holding only a sealed token, without its keys, cannot connect on the transport-secured listener.

### M6: Congestion control and operations

- Adaptive congestion budgets (delay, loss, and ECN with ECT(1) marking, §4.8). They meet RFC 8961 requirement (3) and supersede the circuit breaker.
- Metrics (OpenTelemetry, exporting the §5 production signals unchanged), structured logs, container images, a load-test harness, and the XDP prefilter.
- **Exit:**
  - The load test shows the §5 budgets at the target session counts per core recorded with the M2 budgets, and at the §9.6 session size.
  - The R2 capacity-model variant (§5) passes under synthetic congestion.
  - Under a junk flood at line rate, the XDP prefilter passes only datagrams with a valid prefix and cookie, and joins continue.
  - The M3 exit runs on the container images.

---

## 8. Future hooks (designed for, not scheduled)

- **AEGIS suites** (RFC 10032, Informational, September 2026), once an audited pure-Rust implementation exists, checked against the RFC's vectors, since TS has no AEGIS to act as oracle. AEGIS-128L and AEGIS-128X use 128-bit keys, so the variant is chosen then against the 256-bit-key property of §4.5.
- **Hybrid ML-DSA identity**, once an audited implementation exists.
- **Sandboxed WASM simulations** (§4.2).
- **Signed async heads:** the backend signs (session ID, version, head) with Ed25519, and clients keep the last verified head. For titles that need history a third party can verify.
- **Lockstep re-hosting:** a lost lockstep session restarts on another server from its last State and committed rows (§4.7).
- **Relay network:** server IP hiding and route optimization, in the style of Valve's SDR. Connection IDs (v2) make relays transparent.
- **Voice and media over QUIC (MoQ).** The IETF MoQ work has an active Rust implementation.
- **Client-side cache** for offline-first async games, synced as §4.6 allows.

---

## 9. Maintainer questions

Only items that need the maintainer: intent, priority, risk or policy. Engineering calls are made where they arise and reported as decided (the maintainer can veto); they never appear here. Ids keep their numbers across drafts.

### Open

| Id | Question | Kind | Default or draft position | Due | Blocks |
|---|---|---|---|---|---|
| 9.1 | **Production host class** for the §5 budgets: which host class (cost and policy). Engineering then sets the absolute time budgets on it (§7 M2 item 7); the host-independent budgets do not wait for it. | cost, policy | none (asked 2026-10-18; deferred by the maintainer; M2 porting proceeds without it) | before the M2 time budgets are set | the M2 wall-clock exit (the tick budgets on the reference host and the wall-clock R2 check), and so M2 sign-off |
| 9.2 | **Target engines and distribution for M4:** which engines come first and second, and whether the engine SDKs go to public registries or are distributed privately. Distribution decides whether trusted publishing, attestations and provenance apply (§4.9). | intent, policy | the draft assumes Unity, then Godot | deferred to M3 | nothing before M4 |

### Ruled, standing

| Id | Question | Ruling | Stays open until |
|---|---|---|---|
| 9.3 | **A second Rust maintainer.** CONTRIBUTING requires an independent reviewer for `ts/src/security`, `ts/src/net`, their Rust counterparts and `PROTOCOL.md`, and there is no second person. | *Ruled 2026-09-27:* until a human joins, a multi-agent adversarial review stands in (CONTRIBUTING, interim rule). It is not independent review. The maintainer still approves merges. | a second human reviewer exists |

### Ruled

| Id | Question | Ruling | Record |
|---|---|---|---|
| 9.1 (M1 part) | Reference hardware for M1 | *Ruled 2026-09-27:* M1 records baselines on the development PC, for regression tracking. | §5; §7 M1 exit 6 |
| 9.5 | v2 migration linkability: a passive observer who sees both paths can link a migrated connection to one player (§4.4). | *Ruled 2026-10-18:* (a) accepted. Wire v2 keeps one cleartext connection ID and a continuing counter across paths; unlinkable migration (fresh connection IDs per path, header protection on counters) is not required. | §4.5; §7 M2 handshake design |
| 9.6 | The largest real-time session netcore must support. | *Ruled 2026-10-18:* the recorded default. Lockstep ≤ 32 players through wire v2, as the design limit (a larger `MAX_PLAYERS` is a later wire version, taken when a title needs it). Replication: 64 players and 2,000 entities, at budgets engineering sets for that size in M2 (§5 Sizes), asserted by the M6 load test. Sessions stay pinned to one core (§4.7). | §5 Sizes; §7 M2 and M6 exits |

---

## Appendix A. Requirements traceability

| Req | Mechanism | Milestones | Exit tests |
|---|---|---|---|
| **R1** no permanent desync | §4.2 determinism profile and recurring-desync rule; §4.12 session binding; §4.10.1 bit-exact kernel vectors; §7 M2 lockstep resync; §4.4 v2 resync epoch; §4.6 async hash chain; §5 production signals and desync bundle | *exists* (TS)<br>M1 kernels<br>M2 Rust port and resync rework<br>M3 async | M1 exits 1, 4<br>M2 exit (R1 under DST, one State per divergence, a transfer over 3 s converges, clock faults, `resync_timeout`, the §5 R1 bound)<br>M3 exit<br>M5 exit (mixed wasm32 and native session) |
| **R2** slow participant isolated | §2 principle 4; §4.7 driver contract, fairness, admission, cost ceilings; §4.8 congestion budget and circuit breaker; §4.11 egress allowance; §4.5 limiter degrades rather than refuses; §7 M2 per-shard memory budget and `too_slow` | *exists* (TS)<br>M1 (allowance in the signatures)<br>M2<br>M6 | M2 prep<br>M2 exit (paired exact form, adversarial resync client, slow device, clock faults, rejoin, panic containment, wall-clock check)<br>M5 exit (degraded browser client)<br>M6 exit (capacity-model variant) |
| **R3** lockstep, replication, async first-class | §3 crates; §4.2; §4.5 Cheating; §4.6 async hosting; §7 M2 lockstep resync, replication and rejoin | *exists* (TS)<br>M2 port<br>M3 async hosting | M2 exit (lockstep, replication and the async chain match TS; R1 and R2 for both real-time models)<br>M3 exit (async game survives a backend restart)<br>M4 exit |
| **R4** secure by construction | §4.5; §4.4 v2 AAD binding, per-attempt keys, cookie, padded handshake; §4.3 L1 no panic; `PROTOCOL.md` §Receive processing | M1 (v1)<br>M2 (v2, handshake hardening)<br>M3 (hybrid key-carrying legs)<br>M6 (XDP prefilter) | M1 exits 1, 3, 4, 5, 8, 10<br>M2 exit (v2 against exits 1–10, foreign-server Challenge, fair race, byte flood)<br>M3 exit (non-hybrid refusal)<br>M5 exit (sealed token alone cannot connect)<br>M6 exit (prefilter under flood) |
| **G1** performance | §4.11 Buffers; §4.7; §4.8; §5 | M1 baselines<br>M2 budgets<br>M6 load test | M1 exit 6<br>M2 exit (tick budgets, cost ceiling, bandwidth)<br>M6 exit |
| **G2** security frontier | §4.1 memory safety; §3 `unsafe` column; §4.5 post-quantum; §4.10; §4.9 | M1<br>M3 (post-quantum legs)<br>M4 (ffi) | M1 exits 3, 4, 5<br>M3 exit (non-hybrid refusal)<br>M4 exit (Miri, audit) |
| **G3** engine-agnostic | §4.3 | M1 (portable builds)<br>M4<br>M5 | M1 exit 7<br>M4 exit (engines, ABI minor compatibility)<br>M5 exit |
| **G4** host-agnostic | §4.6 (no Turso Cloud; SQLite-format exit path); §4.7 | M3<br>M6 (container images) | M3 exit (containers, rusqlite, backups)<br>M6 exit (M3 exit on the images) |
| **G5** scale 2 to N | §4.7 sessions pinned per core, admission; §4.4 port per core and v2 connection ID; M3 allocation API; §9.6 | M2<br>M3<br>M6 | M2 exit (budgets at the §9.6 size)<br>M6 exit (target session counts per core, §9.6 session size) |

## Appendix B. Glossary

| Term | Meaning | Source |
|---|---|---|
| A/A runs | Paired runs with no degraded client; their spread sets a wall-clock tolerance | §5 |
| Attended check | A check run by hand rather than in CI, recording its commit: the per-target fuzz campaign, the C12 timing baseline, and any CI check run on the development PC when it cannot run on GitHub | §6; §7 M1 Sign-off |
| C1–C12 | The M1 interface contracts | CONTRACTS.md |
| Canary | A planted Rust-side divergence (one on verdicts and codes, one on output bytes) that every fuzz run must report, which proves the comparison is live | §4.10; CONTRACTS.md C9 |
| Canonical state | The part of endpoint state whose value `PROTOCOL.md` fixes | §4.10.1 |
| Class W / S / B | Conformance-vector classes: bit-exact; stateful trace; excluded (sender scheduling). Class W is not the replay window size W | §4.10.1 |
| Congestion budget | A client's adaptive sending budget, in bytes per tick; connection state (M6). Not the egress allowance | §4.8 |
| Connection trace | A handshake vector or `conn_trace` input: one server, one to four clients, datagram deliveries only, a fixed clock | §4.10.1 |
| Disposition | The outcome of a received datagram: IGNORE, IGNORE-AFTER-AUTH, ACCEPT or FATAL | `PROTOCOL.md` §Receive processing |
| DST | Deterministic simulation testing under seeded time, network and faults | §2 principle 2 |
| Egress allowance | The shard's per-call sending allowance (`SendBudget`), unlimited until M6. Not a client's congestion budget | §4.11 |
| Errata 1, E0–E9 | The v1 corrections, under v1's `protocolId`; later errata continue the E series. | `PROTOCOL.md` §Errata |
| Exit *n* | M1 exit criterion *n* | §7 M1 |
| Freeze tag | The tag on the M1 sign-off commit, after which any change to bytes or normative behaviour bumps `protocolId` | §2 principle 3 |
| G1–G5, R1–R4 | Goals and hard requirements. The tech-stack review's routed items R1–R6 are a different series | §1 |
| Hash interval | The lockstep period, in ticks, between state-hash checks (`hashInterval`) | `PROTOCOL.md` §Lockstep |
| Interim adversarial review | The multi-agent review that stands in for a second human reviewer; not independent review | §9.3 |
| L0 / L1 / L2 | ABI layers: Rust crates; the C ABI and wasm32 export set; generated idiomatic wrappers | §4.3 |
| Lanes | CI's every-push lane, and its nightly-and-on-change lane | §6 |
| Local step, local policy | A receive check the peer cannot see (rate limits, budgets, capacity). It can only IGNORE (IGNORE-AFTER-AUTH once the packet has authenticated), and runs non-binding in vectors and traces | `PROTOCOL.md` §Receive processing |
| Null scheduler | A test-only scheduler that never writes Data, so a trace's send count stays 0 | §4.10.1; CONTRACTS.md C6 |
| Oracle | The TS reference, run as a persistent process that answers differential-fuzz queries | §4.10 |
| Paired runs | Two runs with the same seed, roster and inputs, one with a degraded client | §5 |
| Player identity | The token's per-allocation pseudonym for an account (v2); slots belong to it | §4.5 |
| Protocol entropy, policy entropy | An endpoint's two injected entropy sources | §4.11 |
| `protocolId` | `appId:u16 << 16 \| wireVersion:u16` | `PROTOCOL.md` header |
| R2 projection | What paired runs compare per fast client | §5 |
| Receiver trace | An open-loop trace of one endpoint: `tx n` and `rx plaintext` events, no time. | §4.10.1 |
| Reference policy | The test-only local policy both implementations expose for traces | CONTRACTS.md C7 |
| RX1–RX3, S1–S10 | The receiver and sender obligations of the reliable layer | `PROTOCOL.md` §Conformance scope |
| Sans-IO | Bytes, time and randomness in; bytes and events out; no I/O, clocks or threads | §2 principle 1 |
| Security-class | Code that goes through a branch, a PR and the interim review | §6 |
| Shard | The sessions one core serves. A *store shard* is one Turso database (§4.6) | §3; §4.7; §4.11 |
| Sim fault | An out-of-domain operand: the step fails identically on every peer, with no substituted value | §4.2; `PROTOCOL.md` §Determinism |
| `simId` | The digest that binds a session to its sim (build-time, lockstep) or its entity schema and input codec (replication) | §4.12 |
| Steady state | Connected, warmed up by K packets, single-fragment messages, no new connections | §4.11 |
| T0 / T1 / T2 | Dependency tiers: core, edges, build and test. Not T₀ | §4.9 |
| T₀ | The same endpoint's unimpaired delivery time, the base of exit 9's relative bounds | CONTRACTS.md C6 |
| Token time | The highest Unix time a server has seen; every token-time check uses it, so a backward step revives no token | §4.5 Clocks |
| Transport-secured profile | The browser profile that skips the redundant AEAD on Data and Disconnect inside WebTransport | §4.4 |
| Used-token record | The record of consumed tokens, each bound to the address that first presented it. Shared by every process that receives for one public address (v1); one logical record per server, partitioned by token address (from M2/M5) | §4.5; `PROTOCOL.md` §Handshake |
| Worst state | The tick-budget workload with every per-client cap saturated | §5 |
| WP0 freeze | The commit that merges WP0 (tag `m1-wp0-freeze`), after which `PROTOCOL.md` and CONTRACTS.md change only by recorded errata | §2 principle 3 |
| WP0, WP-T, WP1–WP13 | The M1 work packages. WP0 sets up the repo and freezes the contracts; WP-T brings the TS oracle into line with errata 1 | CONTRACTS.md §Work packages |
