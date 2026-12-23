# M1 contracts

**Status:** frozen at the WP0 freeze (tag `m1-wp0-freeze`, 2026-10-15). Written with SPEC draft 0.4 (2026-10-04) and revised with drafts 0.5 and 0.6 (2026-10-14), which moved the exit 8 tests, the exit 9 scenario definitions and the coverage mechanics here and closed the gaps the 0.6 reader walkthrough found. It is frozen at the WP0 freeze: the commit that merges WP0, marked by the tag `m1-wp0-freeze` (SPEC §2 principle 3). After the freeze, every change is an erratum recorded at the end of this file, with its reason.

These contracts let the M1 work packages build in parallel against fixed interfaces. They cover types, signatures, the vector schema and the harness lists. Toolchain pins, lint configuration, CI layout and dependency configuration are not contracts: they follow the project conventions and are set in WP0 and WP12.

Names are Rust. TS mirrors the semantics wherever it has a counterpart. `PROTOCOL.md` (wire v1, errata 1) and SPEC §4.10–§4.11 are normative; this file never overrides them.

## Crate graph

```
netcore-base        no dependencies; no_std, no alloc
└─ netcore-proto    base + chacha20poly1305 0.11.0 (default-features = false, feature zeroize) + zeroize
                    + poly1305 and cipher (feature zeroize only; erratum C-E1); no_std + alloc
   ├─ netcore-vectors    test only; dev-dependencies sha2 (manifest digests, and the Rust side of the kernel digests), serde_json (C8 JSON)
   │                     and netcore-difftest (its trace engine, C9)
   ├─ netcore-difftest   test only; holds the one Rust trace engine (C9)
   └─ netcore-interop    test only; blocking std UDP socket
fuzz/               outside the workspace, own lockfile; depends on proto, difftest and libfuzzer-sys
```

Dependencies are added in WP0 (every dependency on SPEC §4.9's M1 lists, including `dhat` and `libfuzzer-sys`); WP12 adds one only by erratum, because the lockfile and the root manifest are shared. WP0 adds `serde_json` (T2, `Value` API only, no derive) wherever the C8 JSON or the C6 parameter file is read; chacha20poly1305's `zeroize` feature; `zeroize` itself as a direct dependency of netcore-proto, because proto's own `Drop` impls call it and chacha20poly1305 does not re-export it; and `sha2` (T2). WP0 also adds netcore-vectors' dev-dependency on netcore-difftest, so the shared trace engine has one home (C9). Each direct dependency gets its DEPENDENCIES.md row.

## C1: netcore-base

- `Reader<'a>` and `Writer<'a>` over caller-owned slices. Every read and write returns a `Result`. The typed errors include `BufferTooSmall` and the decode failures: truncated, non-canonical varint, out of range, trailing bytes.
- `decode_var_u32` and `encode_var_u32`, plus the zig-zag pair.
- `Fx(i32)` with wrapping `Add`, `Sub` and `Neg`, plus `from_int`, `to_int` (floor), `mul` and `abs`. `div`, `ratio`, `sqrt` and `clamp` return `Result<Fx, SimFault>` (PROTOCOL §Determinism).
- `Xoshiro128ss { s: [u32; 4] }` with `seed(u32)`, `next() -> u32` and `int(NonZeroU32) -> u32`. `NonZeroU32` makes a bound of 0 unrepresentable, and 2³² does not fit. `int` computes `limit` exactly (PROTOCOL §Determinism).
- `fnv1a32(&[u8]) -> u32` and `fnv1a32_seeded(seed: u32, &[u8]) -> u32`.
- `runs::ItemCodec`, with encode and decode of runs and rows into caller-owned slices of at most 32 items, under the PROTOCOL §Lockstep mask rules.

## C2: conventions

- **`Time(u64)`:** monotonic microseconds from an arbitrary epoch; zero is valid. Arithmetic is checked. A `now` lower than one already supplied is a typed error; it is never clamped or saturated. So every call that takes a `now` returns a `Result` (C6, C7), and an `Err` changes no state.
- **`UnixMs(u64)`:** a separate newtype, with no arithmetic against `Time`. Only the server takes it (C7); a v1 client takes no Unix time.
- No `std::time::Instant` or `SystemTime` in any API.
- TS keeps Number milliseconds for its monotonic clock, and its server takes integer Unix milliseconds as a second input.
- Vectors carry no monotonic time. Unix milliseconds are decimal strings.
- How `Time` crosses L1 and wasm is settled in the M4 addendum (SPEC §4.3).
- **`trait Entropy { fn fill(&mut self, out: &mut [u8]) … }`**, fallible per the coding preferences. Drivers supply the OS-backed implementation. A seeded implementation is test-only and separate from `Xoshiro128ss`. It is a finite byte stream: a draw longer than what remains is refused with the typed error and consumes nothing. Each endpoint has two instances: the protocol stream, drawn only as C7 lists, and a policy instance for local-policy secrets (C7).
- **Errors** are typed and enumerated, each with a stable code. Each module owns its error enum, pre-created in the WP0 skeleton, so parallel work packages never share an error file or a code range. **Events** can gain variants without breaking callers.
- **Shared types.** C2's types (`Time`, `UnixMs`, `Entropy` and its seeded test source, `SendBudget`) and the types that more than one work package consumes (`Disposition`, `Seq`, `MsgId`, `UnreliableTicket`, `ConnId`, `PrefixKey`) land in the WP0 skeleton with their bodies, so no parallel work package defines one.
- **Shapes** (decided): `Seq(u64)` is an unwrapped reliable sequence number, whose low 16 bits the wire carries and `seq_diff` takes; `MsgId(u32)` (S3); `SendBudget` is a byte allowance with a distinguished unlimited value, the only value M1 uses.
- **`SendBudget`** is passed to `poll_transmit` and `poll_packet`. It is the caller's per-call egress allowance for the shard (C7), never a client's congestion budget. In M1 it is unlimited.
- **Key memory.** Every type that holds key bytes wipes them on drop, through `zeroize`: the token key, an opened token (C4), the `ClientToken`, and both traffic keys in handshake and connection state, each held in arrays the type owns. A token plaintext is opened only into a netcore-owned scratch buffer, never into a caller's buffer. It is wiped when the opened token drops, and C7 drops it before `handle_datagram` returns (C4, C7). Copies a move leaves behind, and buffers the caller owns, are outside this guarantee (SPEC §4.5).

## C3: wire::v1

- `PacketType`: `ConnectRequest` 0, `Challenge` 1, `ChallengeResponse` 2, `Data` 3, `Disconnect` 4. Other byte-0 values have no variant; the state gate ignores them.
- `read_sealed_header(&[u8])` returns the raw type byte and the counter. It rejects inputs under 25 or over 1200 bytes, and counters ≥ 2⁵³. It does not judge the type: the state gate does, and it ignores 5–255.
- `seal_packet` seals in place in a caller buffer, with the plaintext at `out[9..]` and 16 bytes of tailroom, and returns the datagram length. It refuses a counter ≥ 2⁵³ with a typed error (vectors at 2⁵³ − 1 and 2⁵³, C8). That a connection then closes, surfacing `Event::Closed` with the counter-exhaustion reason (C7), is a unit test, because no trace reaches it from a start below 2⁵².
- `open_packet_in_place` returns the plaintext's `Range`.
- `ConnectRequest<'a>`, with encode and decode.

## C4: token

- `TokenPrivate<'s>`: client ID, exactly one opaque address slice (1..=256 bytes), and userData (≤ 256 bytes), borrowed from the scratch buffer it was opened in; both keys in arrays it owns. It holds the scratch region mutably and wipes it, and its keys, on drop (C2).
- `TokenScratch`: a netcore-owned buffer of 1008 bytes, the largest token plaintext (a 1024-byte sealed token less its tag), which wipes on drop.
- `seal_token` takes every value explicitly (key, nonce, protocolId, expiresAt, plaintext). Token vectors drive it; `issue()` is not vectored.
- `check_token_time<'a>(request: &'a ConnectRequest<'a>, token_time: UnixMs, max_ttl) -> Result<TimelyRequest<'a>, TokenError>` performs PROTOCOL ConnectRequest step 3 on the cleartext `expiresAt`: expiry, and the `maxTtl` + `TOKEN_SKEW` bound, both against the token time it is given.
  - It is the only production constructor of `TimelyRequest`, the type `open_token` takes, so no caller can open a token that has not passed step 3 (parse, don't validate; decided).
  - C7 calls it with the server's token time, before the step-4 budget. Every token-time check stays C7's: C7 owns token time and the order.
  - A test-only constructor builds a `TimelyRequest` with no time, for the C8 `token` `open` records, C9 `0x09` and their fuzz corpora. It, `wire::test_hooks` (raw AEAD seal and open and an unchecked `seal_packet`, for C8 `aead` and C9 `0x0E` choices 3 and 4; erratum C-E7), C2's seeded entropy source, the C6 initial-state constructor, null scheduler and `ack_state`, and the C7 reference policy and canonical-state accessor sit behind one netcore-proto test-only cargo feature, declared in WP0, that only netcore-vectors, netcore-difftest and `fuzz/` enable.
- `open_token<'s>(key, request: &TimelyRequest, expected_address: &[u8], scratch: &'s mut TokenScratch) -> Result<TokenPrivate<'s>, TokenError>`. It performs PROTOCOL ConnectRequest steps 5 and 6 and nothing else:
  - it copies the sealed token's ciphertext into the scratch (the tag is read from the request) and opens it there, with the request's protocolId and expiresAt as the AAD, so no plaintext reaches the datagram buffer;
  - it decodes the plaintext;
  - it compares the token's address bytewise with `expected_address`, a required argument.

  It is pure and takes no time.
- `decode_token_plaintext<'s>(plaintext: &[u8], scratch: &'s mut TokenScratch) -> Result<TokenPrivate<'s>, TokenError>` copies a plaintext into the scratch and decodes it there. It is the entry point for the C8 `token` decode records and C9 `0x08`. A plaintext longer than the scratch is a decode failure: no valid plaintext comes near that length.
- `TokenError` enumerates the step-3, open and decode failures: an expired token, a token beyond the `maxTtl` + `TOKEN_SKEW` bound, authentication failure, the C1 decode failures, an address count other than 1, and an address mismatch.
- `ClientToken`, with encode and decode in the PROTOCOL §Connect token layout; n = 1.
- `issue(entropy, …, max_ttl)` refuses a sealed token over 1024 bytes and a lifetime over `max_ttl`, and returns the `ClientToken`.
- The client's token is consumed by the connection attempt that uses it (move-only), so it cannot start a second attempt.

## C5: replay

- `Window`, with the constant `W = 256`, `check(c) -> bool`, and `commit(c) -> bool`. `commit` re-checks; `false` means drop the packet. Read-only accessors `highest()` (H, or none while nothing is committed) and `committed()` (the committed counters in (H − 256, H], ascending) give C7's canonical window (erratum C-E7). Its Kani harnesses are in C11.

## C6: reliable

- `seq_diff(a: u16, b: u16) -> i16`, where a difference of 0x8000 is −32768.
- `Config`: the per-direction maximum message size, the send-history size (≥ 256), and the reliable-queue and unreliable-queue bounds in bytes.
- **Core** (normative; vectors and the receiver fuzz target drive it directly):
  - sequence and ack state, the sent ledger, a fragment store whose chunks are fixed at submission, and reassembly;
  - `send_unreliable(&[u8]) -> Result<UnreliableTicket, SendError>`, where the error is `TooLarge` or `Backpressure`. The unreliable queue is bounded in bytes (`Config`), each queued message charged its length plus 1 byte, so the number of queued messages is bounded too (erratum C-E4), and a message that does not fit is `Backpressure`, so the queue cannot grow without bound when the driver stops early. The ticket is a per-direction `u64`, assigned in submission order and never reused; a packet plan names queued unreliable messages by ticket. A queued message waits until a packet plan carries it or the scheduler drops it (the flush rule below);
  - `drop_unreliable_through(ticket)` drops every queued unreliable message whose ticket is at most `ticket`, and counts each one in stats. The flush rule's drop goes through it;
  - `send_reliable(&[u8]) -> Result<MsgId, SendError>` (a message's `MsgId` is its first fragment id; erratum C-E4), where the error is `Backpressure`, `TooLarge` or `IdsExhausted`. The reliable queue is bounded in bytes (`Config`), each queued message charged its length plus 1 byte, so the number of queued messages is bounded too (erratum C-E4). `IdsExhausted` is S3's limit: the message would need an id above 2³² − 1, nothing is queued, and the caller must close the connection (C7);
  - `write_packet(&PacketPlan, out: &mut [u8]) -> Result<(Seq, usize), WriteError>`, called by the scheduler for each packet. The plan names the fragment ids and the unreliable tickets the packet carries. The core writes the whole Data plaintext: seq, ack and ackBits from its own state, the chunks from its own store, and the size check. So S1–S6 (S6's datagram limit included) and S10 hold by construction: the S2 limit counted from `acked`, the window, consecutive ids, byte-identical chunks, no empty non-final chunk, at most 1175 plaintext bytes, and the receive state at the moment of writing. `WriteError` is one of:
    - `SendLimit` (S2: the next seq would be 2¹⁵ or more above `acked`; the caller must close the connection);
    - `InvalidPlan` (the plan names a fragment outside S5's window, an unknown or released fragment id, or a ticket not queued, or it would exceed 1175 plaintext bytes);
    - `BufferTooSmall`.

    `write_packet` is atomic: on every `Err` nothing is written and no state changes;
  - `receive(&[u8])` returns the disposition and the newly acknowledged seqs. It is atomic: any result other than ACCEPT changes nothing. It takes no time; the scheduler samples RTT from the acknowledged seqs with its own clock;
  - `poll_delivery() -> Option<Delivery<'_>>`, borrowed until the next mutating call;
  - stats;
  - `ack_state() -> (u16, u32)`: the ack and ackBits the next packet would carry, without writing one (C9 `0x0D`). Test only.
- **Scheduler** (implementation-defined):
  - `poll_packet(now, &mut SendBudget, out: &mut [u8]) -> Result<Option<usize>, PollError>`. Each call chooses one packet's plan and has the core write it into `out`. There is no transmit queue. `Ok(None)` means only that nothing is due at `now`; it ends nothing. `PollError` is one of:
    - C2's backward `now`;
    - `TimeOverflow`, from the scheduler's checked `Time` arithmetic;
    - `SendLimit` or `InvalidPlan`, passed up from `write_packet` (either way the caller closes the connection, C7);
    - `BufferTooSmall`.

    Like every call that takes a `now`, an `Err` changes no state (C2).
  - `next_deadline() -> Option<Time>`: the earliest `now` at which `poll_packet` can return a packet if nothing is received or submitted before then. That covers its next flush, a retransmission timeout, an S7 deadline and any pacing time. C7's `poll_timeout` takes it, and the exit 9 sim polls at it (the driver rule below).
  - **Flush rule.** Per-flush state is explicit. The scheduler flushes on its own schedule; its flush interval is scheduler configuration, set per scenario by the parameter file below.
    - A flush starts at the first `poll_packet` whose `now` reaches the scheduler's next flush time. It marks the unreliable messages queued at that moment by remembering the highest ticket then queued.
    - A packet may carry any queued message.
    - When the next flush starts, the scheduler drops every marked message still unsent, through `drop_unreliable_through`.

    So each unreliable message is offered to at least one whole flush and is dropped at the start of the next. That holds whether the driver polled until `Ok(None)` or stopped early (`WouldBlock`, a binding `SendBudget`). This is SPEC §4.7's "superseded unreliable data is dropped, not queued".
  - Requirements on both implementations, gated by M1 exit 9:
    - only packets neither acknowledged nor declared lost (lost at RTO plus a grace period) count as in flight. Never use "(packets sent − oldest unacknowledged) < H";
    - the in-flight limit is at most 128 packets, so that scenario (f) is well-defined; a packet is declared lost only by the RTO rule above, never by how many packets were sent after it, including one that has left the 256 most recently sent, whose acknowledgement RX2 lets the sender skip;
    - the initial RTO is 1 s, backoff on timeout is exponential and is cleared by a fresh RTT sample, and there is no ceiling below 60 s (S9);
    - retransmissions never starve first transmissions;
    - **timeout collapse** (errata C-E3, C-E8, C-E31): a loss the RTO declares is a *timeout* unless a fragment-carrying packet sent after the lost fragment's last transmission has already been acknowledged. After a timeout, the scheduler sends no fragment-carrying packet while one is in flight, and the one it sends carries the oldest due retransmission, or first transmissions when nothing is due (the collapse to one packet, as in RFC 5681 §3.1). The collapse ends only when a fragment-carrying packet sent after the timeout is acknowledged. An RTT sample from any packet may update the RTO and clear the backoff, but a sample from a packet that carried no fragments never ends the collapse: a path that delivers only small packets (a path-MTU black hole, or a peer that acknowledges only ack-only packets) then gets one fragment-carrying packet per RTO, not a window;
    - a packet goes out after at most 16 received Data packets (S7);
    - **empty packets:** in every half-open window min(flush interval, 100 ms) long, it sends at most one packet with an empty body (an acknowledgement or keepalive only), plus one for each Data packet it received in that window. The 100 ms cap keeps the rule satisfiable together with S7's every-100 ms clause whatever the flush interval;
    - it draws no entropy, and is deterministic given its inputs: the `now` values and the calls it receives;
    - it exposes three counters in stats: its current RTO, its RTT-sample count, and its timeout count (timeouts since the connection began).
  - **Null scheduler** (test only). `poll_packet` always returns `Ok(None)` and `next_deadline` returns `None`, so it never writes a Data packet and the endpoint's send count n stays 0.
    - It exists only under the C7 reference policy, for connection traces (C8 handshake traces, C9 `0x0E`).
    - There it suspends S7, just as the reference policy suspends local budgets. Traces fix the clock, so S7's time clauses never come due; only its 16-packet clause is actually suspended.
    - No exit 9 requirement applies to it, and it is never a production scheduler.
- **Scenarios** (SPEC M1 exit 9): (a) 1 MiB at 500 ms RTT and 10% loss, flushing every 5 ms and every 33 ms; (b) a sender flushing every 5 ms against receivers at 33 ms and 100 ms; (c) a 3 s blackout mid-transfer; (d) 2.5 s RTT; (e) C10's impairment profile (below); (f) a send history larger than the in-flight limit; (g) the head fragment held lost until the sender first transmits the last fragment S5 allows (head + 1023), then for 1 s more, so the sender meets the window wall; (h) the sender's direction black-holed while the receiver's is clean, with the receiver's inactivity timeout beyond the S2 limit.
- **Acceptance bounds** (SPEC M1 exit 9; frozen here at WP0, decided as engineering). Every bound is computed from the scenario's parameters and the same implementation's T₀ run (below), never from another implementation's run.
  - **Submission.** Each scenario submits all its messages at its start, as reliable messages, in the parameter file's order, from the sender to the receiver. A `Backpressure`, `TooLarge` or `IdsExhausted` on submission fails the scenario, as in C10. A message's delivery time runs from the scenario's start to its delivery.
  - **F** for a message is Σ ⌈bytes ÷ 1159⌉ over that message and every message submitted before it, the same per-direction sum C10 uses. 1159 bytes is the largest chunk a 1167-byte body carries whatever the fragment id, so F never depends on an implementation's chunking. Messages queued ahead of a message delay it, which a per-message F would ignore.
  - **T₀** is the same endpoint's delivery time for the same message, flush intervals and RTT with no loss, reordering, duplication, blackout or hold. Scenarios (b), (d) and (f) have none of those, so for them T₀ is the run itself.
  - **Clean-path ceiling,** (a)–(g): T₀ ≤ (⌈F ÷ 64⌉ + 2) × RTT + 1 s. That is a floor of 64 full packets per RTT. For (a), one 1 MiB message, it is 9.5 s.
  - **Horizon,** (a)–(g): a message undelivered at the scenario's horizon (in the parameter file) fails. (h)'s message is never delivered, by design.
  - **Bytes,** (a)–(g): the chunk bytes of every fragment transmission, first sends and retransmissions, ≤ 1.5 × the submitted message bytes.
  - **Relative bounds,** only for the impaired scenarios (a), (c), (e) and (g):
    - delivery time ≤ 2 × T₀ + the blackout or hold duration + one RTT + 4 s. The blackout or hold duration is counted as the sim applied it in that run, from the scenario's start until it lifts (erratum C-E2); the RTT is the collapse probe's round trip after the outage, and the 4 s covers about six retransmission rounds of random loss after it (erratum C-E9);
    - per-client egress: in every 1 s window, the sender's datagram bytes sent ≤ 2 × the busiest 1 s window of its T₀ run. The receiver sends only acknowledgements, driven by what arrives, so the bound is the sender's (erratum C-E2).
  - Every `diff16` result equals the difference of the unwrapped values.
  - **Scenario definitions** that the parameter file cannot change:
    - (e) takes C10's per-direction impairment values: 250 ms one-way delay, so an RTT of 500 ms; 10% loss; reordering and duplication at C10's rates and ranges; and one 3 s blackout of both directions. It uses its own message sizes, and its blackout starts at its own fragment index, both stated in the file.
    - (g): its messages total more than 1,190,912 bytes (1024 × 1163, the largest chunk), so every implementation's transfer has a fragment 1024. Every packet carrying fragment 0 (the head) is held lost until the sender first transmits fragment 1023, the last id S5 allows while fragment 0 is unacknowledged, and then for 1 s more. The hold is anchored to transfer progress, as the blackouts are, so every sender meets the window wall during it: retransmissions never starve first transmissions. A passing run has therefore been window-blocked.
    - **Blackout extent** ((c), (e)): every datagram in either direction whose send time t satisfies start ≤ t < start + duration is dropped, where start is the send time of the first datagram carrying the row's `startFragment`, that datagram included. The drop is judged at send time.
    - (h): the sender → receiver direction is black-holed and the receiver → sender direction is clean.
      - The sender submits one single-fragment message, which is never delivered. Both endpoints flush every 100 ms.
      - The receiver's packets reach the sender, but their ack never advances, so the sender runs until its S2 close (`SendLimit`).
      - Neither endpoint's `acked` advances, so the receiver is under S2 too, and either may reach its limit first. The receiver's `SendLimit` is expected, not a failure: the sim stops polling an endpoint once its `poll_packet` returns `SendLimit`, and the run ends at the sender's `SendLimit`.
      - (h) fails if the sender's `SendLimit` has not come by the row's horizon.
      - The C6-level sim has no inactivity timer. That is scenario (h)'s "receiver's inactivity timeout beyond the S2 limit" (Scenarios, above).
      - (h) asserts that the sender closes at S2, that every close is a `SendLimit`, the `diff16` invariant and the absence of a receive-path FATAL. Like every other scenario, it is subject to the trace predicates and the determinism rule below.
- **Parameter file.** One file in the repo, read by both harnesses, so TS and Rust run the same scenarios: `docs/m1/c6-scenarios.json` (decided at WP0). It is JSON with integer values only: times in microseconds, probabilities in parts per million, sizes in bytes; its `notes` describe the fields. It is contract data: WP0 writes it and it freezes with this file, so neither the TS chain nor the Rust chain waits on the other for it. After the freeze, WP5 owns it and every change is a CONTRACTS erratum. Per row it holds (scenario (a) has one row per sender flush interval, and (b) one per receiver flush interval; each row has its own 32 seeds):
  - the message sizes, in submission order;
  - each endpoint's C6 `Config`: both directions' maxima, the send history, and both queue bounds. Every reliable-queue bound is at least the scenario's total submitted bytes, and each direction's maximum is at least the largest message the row submits in it ((a)'s 1 MiB included). (f)'s row sets a send history larger than 256, and so larger than any in-flight limit (the scheduler requirements above); (d)'s messages total at least 1,190,912 bytes (4 × 256 × 1163, the largest chunk), so spurious retransmissions of the first window at 2.5 s RTT stay inside the bytes bound;
  - the RTT (half of it each way), both endpoints' flush intervals, and the horizon ((a)–(g));
  - per direction, the impairments, each drawn independently from that direction's seeded stream:
    - the Bernoulli loss probability;
    - reordering: the probability that a datagram is delayed further, and the uniform range of that extra delay;
    - duplication: the probability, and the uniform range of the copy's extra delay;
  - any blackout: its duration, and the fragment index whose first transmission starts it. It is anchored to transfer progress, never to a time;
  - 32 fixed seeds, every one of which must pass.

  Every value must leave the bounds and the trace predicates attainable.
- **Driver.** The sim delivers each datagram at its arrival time. It calls `poll_packet` on an endpoint until `Ok(None)` after every delivery to that endpoint, and at every time the endpoint's `next_deadline` names.
- **Trace predicates,** asserted on the virtual-time transmit trace of every scenario, and on the stats read after every `poll_packet`:
  - S7: all three clauses;
  - S9(1): no fragment is retransmitted earlier than 1 s after its first send while the RTT-sample count is 0;
  - S9(4), as lower bounds:
    - whenever the timeout count rises and the RTT-sample count does not, the RTO read after that call is at least min(2 × the RTO read before it, 60 s);
    - when no RTT sample has arrived since a fragment's previous transmission, its next transmission comes no earlier than the RTO read after the call that sent that previous one.

    A retransmission quantized to a later flush, or deferred by the in-flight limit, therefore passes. So does a ceiling of exactly 60 s.
  - (h): the sender's RTO reaches at least 60 s before its S2 close. The arithmetic, which the file's (h) row must keep true:
    - Reaching 60 s takes six consecutive timeouts, 1 + 2 + 4 + 8 + 16 + 32 = 63 s after the first send.
    - The receiver hears nothing, so under the empty-packet rule it sends at most one packet per 100 ms, and none once it has closed. The sender then sends at most two empty packets per 100 ms, plus its one fragment's first send and retransmissions: at most about 1,270 packets in 63 s.
    - The S2 close comes only after 32,767 sends, so no earlier than about 1,630 s.
  - The empty-packet rule above.
  - The timeout collapse (erratum C-E8): after the timeout count rises, until a fragment-carrying sender packet sent after that call is acknowledged, at most one fragment-carrying sender packet is in flight (neither acknowledged nor declared lost).
  - S9(2)'s SHOULD is not traced; it is checked in code review, against the RTO and sample-count statistics. Its MUST holds by construction, since every packet carries a fresh seq.
- **Scheduler regression tests** (erratum C-E8), in each implementation, each with a positive control (a scheduler that violates it must fail): the timeout collapse (a window in flight, the RTO passes with no acknowledgement: exactly one fragment-carrying packet, carrying the oldest due id, until it is acknowledged); no starvation (retransmissions kept due while a new message is submitted: its first transmission still goes out); and a size-selective black hole (sender → receiver drops every fragment-carrying packet, ack-only packets pass, the reverse direction is clean: over 120 s the sender keeps at most one fragment-carrying packet in flight after its first timeout); and a release under the collapse (erratum C-E31: a timeout's probe is lost and a late acknowledgement of the fragment's original carrier releases it, then a new message is submitted: one fragment-carrying packet of first transmissions goes out while collapsed, without counting a timeout, and its acknowledgement ends the collapse). The exit 9 scenarios alone cannot show these: (g) holds a single fragment, and no row filters by size.
- **Parameter-file check** (erratum C-E8): each harness asserts that every row meets the Scenario definitions C6 fixes ((a)'s and (b)'s flushes, (c)'s and (e)'s blackouts, (d)'s RTT and total, (e)'s C10 values, (f)'s send history, (g)'s total, (h)'s flushes and directions, and no impairment in (b), (d) and (f), on which their T₀ shortcut depends), with a mutated row as the positive control.
- **Determinism.** Each scenario runs twice with the same seed, and the two transmit traces must be identical.
- TS mirrors the core and scheduler seam (WP-T 10), including the error returns, the flush rule and the null scheduler, for the vector generator and the TS side of exit 9.

## C7: conn

- `Client<A>` and `Server<A>`, where `A: Copy + Ord` is the address type. `Ord` gives a deterministic iteration order. `Server<A>` also requires `A: PolicyAddr`, which gives `key_bytes(&self) -> &[u8]` (the canonical address bytes, SPEC §4.4) and `prefix(&self, len: u8) -> PrefixKey`. The local-policy limiter hashes `key_bytes` under the policy-entropy key, and prefix accounting uses `prefix`.
- **Construction.** Each takes a non-exhaustive `Config`:
  - Server: the token key, its configured public address bytes, protocolId, maxTtl, the per-direction maxima, the C6 `Config` values (send history, queue bounds), the scheduler's configuration (its flush interval), the inactivity timeout (a type that cannot hold less than S8's 5000 ms), the local policy (budgets, rate limits, caps, and the handshake-state lifetime), and the policy entropy;
  - Client: protocolId, the per-direction maxima, the C6 `Config` values, the scheduler's configuration, the inactivity timeout, the handshake timeout (local, 5000 ms unless configured; PROTOCOL §Handshake), the local policy, the policy entropy, the `ClientToken` it consumes (C4), and the server's socket address supplied with it (PROTOCOL §Connect token).
- **`ConnId`** names one of a server's connections. It is an opaque handle that one `Server` never reuses (decided: a `u64` counting the connections that server has created), and it stays stable across v2 migration.
  - A closed connection's id stays unknown for good. `send` and `disconnect` naming it return `UnknownConnection`, whether or not the caller has drained its `Event::Closed`, and even after the same clientId connects again.
  - The clientId is not the handle, because it is unique only among live connections (PROTOCOL ConnectRequest step 9, ChallengeResponse step 4). It arrives with `userData` in `Event::Connected`.
  - `ConnId` appears in the server's `send`, `disconnect`, deliveries and events.
- **`ConnError`**, the one error of the calls that take a `now`: C2's backward `now`, a `Time` overflow (C6's `TimeOverflow` included), an entropy failure (the `Entropy` source refused a draw), and `BufferTooSmall` for a caller's `out`. An `Err` changes no state: draws happen before anything commits. Every protocol outcome is a `Disposition` or an event, never a `ConnError`.
- **`handle_datagram`**, returning `Result<Disposition, ConnError>`. Every protocol outcome is a `Disposition` (PROTOCOL §Receive processing).
  - Server: `handle_datagram(now: Time, unix: UnixMs, meta: RecvMeta<A>, buf: &mut [u8], entropy: &mut impl Entropy)`.
  - Client: the same without `unix`. A v1 client uses no Unix time (PROTOCOL header), so any check of its token's expiry is the driver's, made before it constructs the client.
  - **Token time.** On a call that returns `Ok`, the supplied Unix time raises the server's token time before any check, whatever the disposition (PROTOCOL §Connect token › Validity). A call that returns `Err` processed no datagram and raises nothing: the raised value is computed first and committed with the call's other state (decided). The `Err` cases are exactly `ConnError`'s implementation faults. A local step never returns one: it decides IGNORE or IGNORE-AFTER-AUTH, and its datagram raises token time.
  - **ConnectRequest.**
    - Step 3, the token-time checks (expiry, and the `maxTtl` + `TOKEN_SKEW` bound on the cleartext `expiresAt`), runs here, through C4's `check_token_time` with the server's token time, before the step-4 budget.
    - The token then opens through `open_token` (C4), on the `TimelyRequest` that step 3 returned, in the server's `TokenScratch`, never in `buf`.
    - The opened token drops, wiping the scratch, before the call returns.
  - `RecvMeta` is non-exhaustive: `from` now, with ECN and the local address added later without a break.
- `poll_transmit(now, &mut SendBudget, out: &mut [u8]) -> Result<Option<Transmit<A>>, ConnError>`. For a Data packet it drives the scheduler's `poll_packet` (C6), which writes the plaintext at `out[9..]`, then seals it in place. No connection holds a queue of built datagrams (SPEC §4.7).
  - These close the connection rather than surface a `ConnError`, sending Disconnect when a counter remains and surfacing `Event::Closed` with the reason:
    - a `SendLimit` from `poll_packet` (S2), or a seal refused at counter 2⁵³ (C3), as PROTOCOL §Connection lifecycle requires;
    - an `InvalidPlan` from `poll_packet`. It marks a scheduler defect and wrote nothing, so the connection could make no further progress.
- **Events** (owned, `poll_event() -> Option<Event>`):
  - server: `Connected { conn, client_id, user_data }` when ChallengeResponse step 6 creates a connection (`user_data` owned, at most 256 bytes); `Closed { conn, reason }`;
  - client: `Connected` when it becomes connected (PROTOCOL §Handshake step 4); `Closed { reason }`.
  - **Order.** A server queues a connection's `Connected` in an earlier call than any delivery or `Closed` for it: each call carries at most one datagram, and the ChallengeResponse that creates the connection carries no Data. A driver drains `poll_event` before `poll_delivery` after each call, so it has seen a connection's `Connected`, with its clientId, before that connection's first delivery.
- **Close reasons** (enumerated): peer Disconnect, FATAL receive, inactivity, handshake timeout (the client abandons its attempt, PROTOCOL §Handshake), the S2 limit, the S3 limit, counter exhaustion, internal (a scheduler's `InvalidPlan`), local `disconnect`.
- **`SendBudget` scope.** Each client's congestion budget is connection state, fed only by that connection's feedback (SPEC §2, principle 4). The `poll_transmit` argument is the caller's egress allowance for the shard, per call. The server serves connections round-robin from a rotating deterministic cursor, and charges each only its own bytes. It is unlimited in M1.
- `poll_delivery()`, borrowed until the next mutating call, separate from the owned `poll_event()`. The server's returns `Option<(ConnId, Delivery<'_>)>` and the client's `Option<Delivery<'_>>`.
- `poll_timeout() -> Option<Time>` is the earliest of every connection's scheduler `next_deadline` (C6) and the endpoint's own timers. `handle_timeout(now) -> Result<(), ConnError>`.
- **Sending and disconnecting.**
  - Server: `send(conn: ConnId, reliability, &[u8]) -> Result<Sent, SendError>` and `disconnect(conn: ConnId) -> Result<(), SendError>`.
  - Client: the same without `conn`.
  - `Sent` is the `MsgId` of a reliable message or the `UnreliableTicket` of an unreliable one (C6).
  - `SendError` is C6's `Backpressure`, `TooLarge` and `IdsExhausted`, plus `UnknownConnection` on the server and `NotConnected` on the client. `disconnect` returns only the last two.
  - `UnknownConnection` covers an id that never existed and one that has closed.
  - The client's `send` returns `NotConnected` before it is connected and after it closes. Its `disconnect` ends the attempt or the connection (close reason local `disconnect`), and returns `NotConnected` once closed.
  - `IdsExhausted` (C6, S3) also closes the connection, with `Event::Closed`.
- `Transmit`, `Event` and `RecvMeta` can gain fields and variants (ECN, segment size, delivery notices) without breaking callers.
- The receive path is PROTOCOL §Receive processing, state gate first. Creating a connection consumes the handshake state (PROTOCOL §Handshake).
- **Protocol entropy draws,** in this order and no others, so that S-class traces reproduce bit-exactly. On creating handshake state, the server draws 24 bytes in one draw: bytes 0–7 are its counter start (read as u64 LE, low 52 bits kept) and bytes 8–23 the challenge, so a refused draw consumes nothing (erratum C-E5). The client draws 8 bytes the same way before its first sealed packet. One token therefore costs the server at most 24 bytes (one handshake state per token) and the client at most 8 (one attempt per token).
- **Policy entropy.** Local-policy secrets, such as the handshake limiter's key (SPEC §4.5), come from the separate policy instance given at construction, so they never shift the protocol stream.
- **Local policy in M1** (decided). The Rust server implements SPEC §4.5's v1 local policy: the limiter that degrades to a global budget, the handshake-state cap, the per-connection and per-handshake-state verify budget, and the post-authentication rate limit. Tests driven through the sans-IO server cover WP-T 8's three scenarios (multi-port flood, spoofed flood, displacement); they gate WP6.
- **Reference policy** (test only), for the C8 handshake traces and the C9 `conn_trace` target:
  - Every local step is non-binding (numeric budgets, rate limits and caps).
  - Handshake state ends only when a connection consumes it. Its discard timer is monotonic and never fires in a trace, and token time never discards it.
  - An implementation may prune expired used-token entries, and replay counters at or below H − W, whenever it likes, because C9 compares only their canonical part.
  - Both endpoints use the null scheduler (C6), so neither ever writes a Data packet. Each endpoint's send count n therefore stays 0, and no disposition depends on how many packets a scheduler chose to send: Data step 11 reads n.

  Production policy stays local.
- Connections iterate in a deterministic order: a slot vector or an ordered map, never a hash-ordered collection.
- **Canonical state** (test only, for the C9 trace engine): the server's token time; per address, its phase, and when connected its clientId and window (H and the committed counters in (H − 256, H]); the used-token entries with expiresAt × 1000 > token time; and each client's phase and window.

## C8: vectors

- **Files:** `vectors/v1/<category>.jsonl`, plus `manifest.json` with the schema version, the protocolId, the provenance (the generator's TS commit and Node version), and per category the file, class (W, S or B), count, min_count and sha256. The digests are over the committed bytes and match on every OS. The drift comparison (SPEC §4.10.1) covers everything except the provenance fields.
- **Records:** one JSON object per line, with `case` (a name unique within the file), `in` (an object), and `out`: an object, `"reject"` for a decode failure or a refused operation (`seal_packet` at 2⁵³), or `"fault"` for a sim fault. Fields an op does not take are absent. An optional `note` is free text and never compared.
- **Reject vectors:** a reject compares only the verdict. Every decoder category holds at least one reject per failure class it can reach: truncated, non-canonical varint, out of range, over a field maximum, trailing bytes.
- **`ts_only` rows:** a row whose operand no Rust type can hold (an `int` bound of 0 or 2³², a non-u32 seed, a non-int32 operand) carries `"ts_only": true`. The Rust runner asserts that the type refuses construction (for example, `NonZeroU32::new(0)` is `None`).
- **JSON form of a record.** The table below, with the trace bullets after it, is the single authority for JSON field names and enum value names (decided). Where a C9 layout carries the same field, it uses the same name and gives only the byte order. A selector such as `op` or `kind` is a JSON field even where C9 expresses it as a choice of target byte.
- **Encoding:**
  - bytes as lowercase hex strings;
  - u8, u16 and u32 values as unsigned decimal numbers, and i16 and i32 values as signed decimal numbers;
  - u64 values (counters, unwrapped seqs, the receiver trace's `init.n`, `acked`, `nextExpected`, Unix milliseconds and token times) as decimal strings. The `rng` row's own `n` (a draw count, a u32) and `bound` are decimal numbers, `ts_only` bounds such as 2³² included;
  - a decoded `tick+1` value, an i64 in [−1, 2³² − 2], as a signed decimal number;
  - `bool` as `true` or `false`;
  - enums and result codes by their lower-case names, as listed below;
  - lists as arrays. An absent `opt` field, and a field an op does not take, are left out.
- **Categories.** Exit 1 (SPEC §7) is graded against this table, never against the generator's own manifest: each category's file exists, holds at least min_count records, and holds every minimum case listed below under its `case` name. Categories with no C9 target (`aead`, `seq_diff`, `seal_packet`, `fx`, `fx_digest`, `rng`, `fnv`, and the `token` op `seal`) are checked by the vector runner only.
- **Case names.** Each lettered minimum case below is graded by name: the list's prefix and the letter (`rx-a`), with `-1`, `-2`, … appended when one case needs several records (`rx-b-1`, `rx-b-2`). The kernel tuple sets and edge rows, and the digests, are graded by content: the grader enumerates them.
- **Coverage** (SPEC M1 exit 1, owned by WP7). 100% branch coverage, over the vector generator's run, of the conformance-relevant code in the M1 TS modules: core bytes, fixed, rng, hash and runs; security crypto and token; net packet; the net reliable receive path; and the net server and client receive paths, which hold the state gate and the per-type check order (multi-token connection traces reach the multi-token checks). Local-policy steps (budgets, limiters, capacity) and timers are not conformance-relevant, since vectors run them non-binding and carry no time. They are a named allowlist class, covered by the WP-T regression tests instead. Unreachable branches go on a separate reviewed allowlist. Mutation testing is advisory only. Positive control: a CI job runs receiver mutants against the vectors, and they must fail.

| Category | Class | min_count | `in` → `out` |
|---|---|---|---|
| `varint` | W | 64 | `op` (`var_u`, `var_i`), `bytes` → `value` (u32 for `var_u`, i32 for `var_i`), `consumed` |
| `primitives` | W | 64 | `kind` (`u8`, `u16`, `u32`, `u64`, `i32`, `bool`, `var_bytes`, `tick_plus_one`), `max` (`var_bytes` only), `bytes` → `value` (at the kind's width; `var_bytes` as bytes; `tick_plus_one` as the decoded tick), `consumed` |
| `aead` | W | 8 | `op` (`seal`, `open`), `key`, `nonce`, `aad`, `bytes` → `bytes`. RFC 8439 §2.8.2 is the anchor record. |
| `seq_diff` | W | 32 | `a`, `b` (u16) → `d` (i16) |
| `sealed_header` | W | 24 | `bytes` → `type` (u8, the raw byte), `counter` |
| `seal_packet` | W | 8 | `type` (1–4, a sealed `PacketType`), `protocolId`, `counter`, `key`, `plaintext` → `datagram` |
| `connect_request` | W | 24 | `bytes` → `protocolId`, `expiresAt`, `nonce`, `sealedToken` |
| `token` | W | 32 | `op` (`decode`, `seal`, `open`), then per op. `decode`: `bytes` (a plaintext) → the token fields. `seal`: `key`, `nonce`, `protocolId`, `expiresAt`, `bytes` (a plaintext of at most 1008 bytes; a longer one is `"reject"`, since its sealed token could not travel; erratum C-E6) → `sealed`. `open`: `key`, `nonce`, `protocolId`, `expiresAt`, `expected_address`, `sealed` → the token fields. The token fields are `clientId`, `addresses` (an array of byte strings), `c2sKey`, `s2cKey` and `userData`. No op takes a time: `open` builds its request through C4's test-only constructor, and step 3 is pinned by handshake cases (m)–(o). |
| `client_token` | W | 16 | `bytes` → `protocolId`, `clientId`, `expiresAt`, `nonce`, `sealed`, `addresses`, `c2sKey`, `s2cKey` |
| `reliable_packet` | W | 32 | `bytes` → `seq` (u16), `ack` (u16), `ackBits` (u32), `messages` (each `kind` (`unreliable`, `fragment`, `final`), `id` (`fragment` and `final` only), `bytes`) |
| `runs` | W | 32 | `kind` (`run`, `row`), `count`, `prev` (rows only: the previous row's `count` items, absent for a first row, which then needs every bit set), `bytes` → `items` (i32), `consumed`, with the C9 test item codec |
| `fx` | W | 4,575 | `op` (`add`, `sub`, `neg`, `from_int`, `to_int`, `mul`, `div`, `ratio`, `sqrt`, `abs`, `clamp`), `a`, `b`, `c` (i32, as the op takes them) → `r` (i32) |
| `fx_digest` | W | 9 | `op` and `domain`: `neg`, `abs`, `from_int`, `to_int` and `sqrt` with `exhaustive`; `mul`, `div`, `ratio` and `clamp` with `sampled` → `sha256` |
| `rng` | W | 28 | `op` (`seed`, `next`, `int`). `seed`: `seed` (u32) → `state` (four u32). `next` and `int`: `seed`, or a raw `state` (the reference-output anchor), then `bound` (`int` only) and `n` (u32, the draw count) → `values` (u32) when n ≤ 64, otherwise `sha256` over the u32le outputs |
| `fnv` | W | 16 | `seed` (u32; absent: the standard offset basis), `bytes` → `h` (u32) |
| `replay` | S | 16 | `ops` (each `op` (`check`, `commit`) and `counter`) → `results` (one bool per op) |
| `receiver_trace` | S | 48 | `maxMessage`, `init`, `events` → `results` (below) |
| `handshake_trace` | S | 30 | `maxTtl`, `publicAddress`, `maxC2S`, `tokens`, `serverEntropy`, `events` → `initial`, `results` (below) |

- **Receiver traces** (SPEC §4.10.1; PROTOCOL Data steps 8–12):
  - The target fixes the body limit (1167), the fragment window (1024) and the send history (256) (C9 `0x0D`). They are not header fields, in JSON or in bytes; the header carries only the receive direction's maximum and the optional initial state.
  - **JSON.** `in` holds:
    - `maxMessage` (u32);
    - `init`, absent without one, otherwise `n`, `acked`, `hasRemote`, `remoteSeq` (u16), `bits` (u32) and `nextExpected`;
    - `events`, each an object with `event` (`tx`, `rx`) and its field: `count` for `tx`, `plaintext` for `rx`.

    `out.results` holds one object per event, up to and including the first FATAL. Each has a `code` (`tx_ok`, `tx_fatal`, `ignore_after_auth`, `accept`, `fatal`). `ignore_after_auth` and `accept` add `deliveries` (each `kind` (`unreliable`, `reliable`) and `bytes`), `acknowledged` (u64), `ack` and `ackBits`.
  - The initial state is set through a test-only constructor in both cores. Without one, the trace starts from a new connection. Its meaning is fixed:
    - local seqs 1..=acked are acknowledged, and seqs in (acked, n] are unacknowledged and carried no fragments;
    - no fragment is stored or queued in either direction, and no message is being assembled.
  - It is valid only when all of these hold: acked ≤ n < 2⁵²; n − acked < 2¹⁵ (S2); nextExpected ≤ 2³²; hasRemote = false implies remoteSeq = 0 and bits = 0; and acked > 0 or nextExpected > 0 implies hasRemote. An `acked` advances only through a received packet's acks, and `nextExpected` only through accepted fragments. Every valid state is one S1–S6 can reach. An invalid initial state is a trace reject in both harnesses.
  - Sources: TS output, plus a packet synthesizer for shapes TS never emits (unreliable after reliable, descending ids, a repeated id in one packet, an empty non-final chunk, which is FATAL).
  - Minimum cases (`rx-`):
    - (a) the diff = 32 bitfield edge;
    - (b) diff −32 with the bit clear (ACCEPT) and set (IGNORE-AFTER-AUTH);
    - (c) diff −33;
    - (d) identical and differing duplicate fragments (RX1);
    - (e) an ack of a never-sent packet;
    - (f) an id ≥ next + 1024;
    - (g) empty, exactly-maximum and maximum + 1 messages;
    - (h) acks inside and outside the newest 256;
    - (i) the 16-bit wrap in both directions: locally, through `tx` events each below the S2 limit, separated by `rx` events whose ack names the newest seq, totalling more than 65,536 sends; remotely, through `rx` seqs that cross 0xFFFF → 0 in steps below 2¹⁵;
    - (j) the S2 limit: `tx 32767` then `tx 1` with no acknowledgement (FATAL), and the same with interleaved `rx` events whose ack does not advance (one-way loss);
    - (k) the over-maximum FATAL firing before the final fragment arrives;
    - (l) a reordered (not newest) packet whose acks are not processed, including one whose ack would name a never-sent packet;
    - (m) `rx` plaintexts of 1175 bytes (ACCEPT) and 1176 bytes (FATAL), whose bodies after the 8-byte header are 1167 and 1168 bytes (PROTOCOL Data step 8);
    - (n) a differing repeat of an id below nextExpected within one packet (ACCEPT), and a differing repeat at nextExpected whose first copy would complete a message (FATAL, judged before anything changes);
    - (o) n = 5 and a newest packet with ack = 65535 (ACCEPT, nothing acknowledged);
    - (p) from initial states with nextExpected = 2³² − 1 and 2³², where a u32 port would wrap.
- **Handshake traces** use the C9 `conn_trace` layout, event model and comparison, and run under the C7 reference policy, null scheduler included.
  - **JSON.** `in` holds `maxTtl`, `publicAddress`, `maxC2S`, `tokens`, `serverEntropy` and `events`.
    - A token holds `clientId`, `expiresAt`, `nonce`, `address`, `c2sKey`, `s2cKey`, `userData` and `clientEntropy`.
    - An event holds `target`, `source`, `unix` (server targets only), `choice` (`deliver`, `replay`, `corrupt`, `seal`, `disconnect`, `raw`), and that choice's fields under their C9 names: `index`, `offset`, `xor`, `type`, `counter`, `token`, `key` (`c2s`, `s2c`), `plaintext`, `bytes`.

    `out` holds `initial` (transmits) and `results`, one object per event, each with:
    - `code` (`ignore`, `ignore_after_auth`, `accept`, `fatal`, `no_datagram`, `entropy_refused`);
    - `server`, holding `tokenTime`; `addresses`, four objects for addresses 0–3 in order, each with a `phase` (`none`, `handshake`, `connected`) and, when connected, `clientId` and `window`; and `usedTokens`, each with `nonce`, `source` and `expiresAt`;
    - `clients`, one object per token in order, each with a `phase` (`requesting`, `responding`, `connected`, `closed`) and a `window`;
    - `transmits`.

    A transmit holds `sender`, `destination` and `datagram`. A window holds `H` and `committed` (u64), and is left out when nothing is committed or the client is closed.
  - **Acks in generated Data.** Every harness-sealed Data that a case means to accept carries ack = 0 and ackBits = 0, which name no packet at n = 0. So no vector bakes in any scheduler's send count. They are not the only valid acknowledgement state at n = 0: any ack in {0} ∪ [32769, 65535] gives back ≥ 0 and names nothing, so it is ACCEPT, whatever its ackBits (case (g)).
  - Minimum cases (`hs-`):
    - (a) counter starts of 0 and 2⁵² − 1;
    - (b) the state gate: an authentic Challenge (sealed under s2cKey) at a counter ≥ the next Data counter + 256, delivered in connected state, is IGNORED, the window is unchanged, and the next Data is accepted;
    - (c) a repeated ConnectRequest from the same address is ACCEPT (retransmit) at the next counter;
    - (d) a used token from another address is IGNORED;
    - (e) an authenticated Challenge of the wrong length is FATAL;
    - (f) consumption: connect, Disconnect, then replay the ConnectRequest and the ChallengeResponse from the same address. Each is IGNORED, nothing is sealed, and no connection exists;
    - (g) the null scheduler: after connect, at the server and at the client, a harness-sealed Data with ack = 0 is ACCEPT; one with ack = 65535 and ackBits = 0xFFFFFFFF is ACCEPT and acknowledges nothing (the connection-level twin of rx-(o)); and one with ack = 1 is FATAL (an ack of a packet never sent, at n = 0);
    - (h) no displacement (ConnectRequest step 8): a second token's ConnectRequest from an address holding the first token's handshake state is IGNORED, and the first handshake then completes;
    - (i) one connection per clientId (ConnectRequest step 9): while a token's clientId is connected, a second token with that clientId, from another address, is IGNORED;
    - (j) ChallengeResponse step 4: two tokens with one clientId reach handshake state from different addresses; the first connects, and the second's ChallengeResponse is IGNORED;
    - (k) order: in (j)'s state before the second ChallengeResponse, the second token's ConnectRequest, resent from its own address, is ACCEPT (retransmit) at step 7, ahead of step 9;
    - (l) entropy: with one header token, a raw ConnectRequest whose token is another one sealed under the pinned key creates a handshake state and draws the stream's 24 bytes. The header token's ConnectRequest, at a higher Unix time, then yields `entropy_refused` and changes nothing, token time included;
    - (m) the expiry boundary (ConnectRequest step 3): a ConnectRequest at token time expiresAt × 1000 − 1 is ACCEPT, and one at expiresAt × 1000 is IGNORED;
    - (n) the upper bound: a ConnectRequest at token time expiresAt × 1000 − maxTtl − 5000 is ACCEPT, and one at 1 ms less is IGNORED (the token then expires more than `maxTtl` + `TOKEN_SKEW` ahead);
    - (o) the ratchet (the D1 judge's V5 scenario, as a trace): a server event at a Unix time ≥ expiresAt × 1000, then the token's ConnectRequest at a lower Unix time at which it would be valid. The ConnectRequest is IGNORED and `tokenTime` is unchanged.

  Cases (m)–(o) pin the token-time checks across implementations; the branch-coverage bar alone cannot tell ≥ from >.

  Cases (h)–(k) trace the multi-token checks across implementations. WP6's unit test and WP-T 5's regression test also cover them within each implementation.
- **Replay** (`replay-`): (a) counters 2⁵³ − 1, 2⁵³, H − 255, H − 256 and H + 1000; (b) advances of 1, 63, 64, 65, 255, 256 and 257 from a populated window; (c) a refused commit (check, check, commit returns true, commit returns false).
- **Seal packet** (`seal-`): (a) counter 2⁵³ − 1 seals; (b) 2⁵³ refuses (`"reject"`).
- **Tokens** (`token-`): (a) reject n = 0, 2 and 9, an empty address and a 257-byte address; (b) accept a BOM-prefixed address and an invalid-UTF-8 address as opaque bytes, compared bytewise. Token vectors drive `seal_token` with explicit values; `issue()` is not vectored (C4).
- **Kernels:** the special-value set S = {INT_MIN, INT_MIN + 1, −FX_ONE − 1, −FX_ONE, −FX_ONE + 1, −2, −1, 0, 1, 2, FX_ONE − 1, FX_ONE, FX_ONE + 1, INT_MAX − 1, INT_MAX}, with every tuple of S for every op (75 unary rows, 1,125 rows for add, sub, mul, div and ratio, 3,375 for clamp, which include lo > hi); `fromInt` at 32767, 32768, −32768 and −32769; the fault rows, with `ts_only` rows for non-int32 operands.
- **RNG** (`rng-`): (a) splitmix seeds 0, 1 and 0xFFFFFFFF; (b) the xoshiro128\*\* reference output; (c) `int` bounds 1, 7, 2¹⁶, 2³¹, 2³¹ + 1 and 2³² − 1 for each seed, each over 2²⁰ draws (a `sha256` record), so a `limit` computed in u32 diverges at 2¹⁶ and 2³¹; (d) fault rows for bounds 0 and 2³² and for non-u32 seeds (`ts_only`).
- **FNV** (`fnv-`): (a) the published FNV-1a vectors; (b) seeded hashes.
- **Runs** (`runs-`): rejects for each PROTOCOL §Lockstep mask rule: (a) a bit at or above the count; (b) an empty run with a non-zero mask; (c) a non-empty run without bit 0; (d) a first row (no `prev`) not full. Plus (e) a set bit on an unchanged item, accepted, whose canonical re-encoding clears it (PROTOCOL §Lockstep).
- **Digests** (`fx_digest`):
  - Unary ops neg, abs, fromInt, toInt and sqrt: SHA-256 over 5-byte records for x = 0..2³² − 1 in order, each x read as i32. A record is `0x00 ‖ i32le result` for a value, or `0x01 ‖ 00000000` for a fault.
  - Binary ops mul, div, ratio and clamp: the same record format over every tuple of S (in S's listed order, the first operand varying slowest), then 2²⁴ sampled tuples. Each op starts a fresh generator `seed(0x4d500001)`; each sampled tuple draws its operands in order (a, b, then c for clamp), each one `next()` read as i32.

## C9: difftest

- **Oracle:** one persistent Node process per fuzz worker, framed over stdin and stdout.
  - Request: `u32le n | u8 target | payload[n − 1]`. Response: `u32le n | u8 verdict | output[n − 1]`.
  - Verdicts: `0x00` accept, `0x01` reject, `0x02` oracle_error. A TS exception other than `ProtocolError` is oracle_error (SPEC §4.10), never reject. The one exception is the C7 entropy error inside a `0x0E` trace: TS raises it as its own coded error class (WP-T 10), and the trace harness maps exactly that class to event code 7 before this rule applies.
  - Every request builds fresh state. No request depends on an earlier one.
- **Parsing.** A payload that does not parse into its target's fields below (too short, bytes left over, an unknown tag or enum value, a value outside its stated domain) is reject, with an empty output. Both harnesses parse with the same rules, so that verdict is compared like any other.
- **Encoding rules** for the layouts below:
  - Integers are little-endian at the width given; `i32` is i32le. Counters, unwrapped seqs and Unix ms are u64.
  - `bool` and enum fields are u8; each enum's values are listed where it appears.
  - Fixed-length byte fields (`nonce` 12 bytes, keys 32 bytes, entropy) are raw. A variable byte string, written `bytes`, is a `u32le count` then the bytes; a list `[T]` is a `u32le count` then the items. A field marked `rest` takes the rest of the payload, with no count.
  - `opt T` is a u8 presence flag (0 absent, 1 present) followed by T when present.
  - Unix ms, token times, unwrapped seqs and the receiver trace's n are below 2⁵³, so a TS Number holds them exactly; a larger value does not parse. Counters are the exception (replay ops, sealed headers, `conn_trace` choices 3 and 4): they span u64, and PROTOCOL makes every counter ≥ 2⁵³ unacceptable, so a TS harness judges that before converting.
  - A reject has an empty output.
  - Field names match C8's JSON names, which are the authority (C8).
- **Pinned test token key** (`0x09`, `0x0E` and their corpora): the 32 bytes 0x00, 0x01, …, 0x1F, byte i being i (decided). It is test data, and never a deployment key.
- **Test item codec** for runs and rows: an item is an i32 written as `varI`, and two items are equal when their values are.
- **Decoder targets.** Output on accept:

| Byte | Target | C8 category | Payload | Output |
|---|---|---|---|---|
| `0x01` | `varu` | `varint`, op `var_u` | bytes `rest` | value u32, consumed u32 |
| `0x02` | `vari` | `varint`, op `var_i` | bytes `rest` | value i32, consumed u32 |
| `0x03` | `primitives` | `primitives` | kind u8 (0 `u8`, 1 `u16`, 2 `u32`, 3 `u64`, 4 `i32`, 5 `bool`, 6 `var_bytes`, 7 `tick_plus_one`); max u32, for kind 6 only; bytes `rest` | value (kinds 0–4 at their width; bool u8; var_bytes `bytes`; tick_plus_one as the tick, i64le), consumed u32 |
| `0x04` | `runs` | `runs`, kind `run` | count u32 (0..=32), bytes `rest` | items [i32], consumed u32 |
| `0x05` | `rows` | `runs`, kind `row` | count u32 (0..=32), prev opt [i32] (exactly count items; absent for a first row), bytes `rest` | items [i32], consumed u32 |
| `0x06` | `sealed_header` | `sealed_header` | bytes `rest` | type u8 (raw; the state gate judges 5–255), counter u64 |
| `0x07` | `connect_request` | `connect_request` | bytes `rest` | protocolId u32, expiresAt u32, nonce, sealedToken `bytes` |
| `0x08` | `token_plaintext` | `token`, op `decode` (fuzzed directly, through `decode_token_plaintext`) | bytes `rest` | clientId u32, addresses [`bytes`], c2sKey, s2cKey, userData `bytes` |
| `0x09` | `token_open_random` | `token`, op `open`, under the pinned test key (no key field) | nonce, protocolId u32, expiresAt u32, expected_address `bytes`, sealed `rest` (88..=1024 bytes, the ConnectRequest domain) | as `0x08` |
| `0x0A` | `client_token` | `client_token` | bytes `rest`; the decoder implements protocolId `0x4d500001` only | protocolId u32, clientId u32, expiresAt u32, nonce, sealed `bytes`, addresses [`bytes`], c2sKey, s2cKey |
| `0x0B` | `reliable_packet_decode` | `reliable_packet` | bytes `rest` | seq u16, ack u16, ackBits u32, messages [kind u8 (0 `unreliable`, 1 `fragment`, 2 `final`), id u32 (kinds 1 and 2 only), bytes `bytes`] |

  `0x0B` applies PROTOCOL Data steps 8 and 10 exactly as `receive` does. Fewer than 8 bytes, a body over 1167 bytes, or any step-10 failure is reject.
- **`0x0C` `replay_ops`** (`replay`). Payload: ops until the payload ends, each `op u8 (0 check, 1 commit), counter u64`, starting from an empty window. Output: results, one bool per op.
- **`0x0D` `reliable_receiver_trace`** (`receiver_trace`). It drives the C6 core directly: a tx event has the core write count packets with empty plans through `write_packet`, and tx FATAL is its `SendLimit` (S2); an rx event is `receive`. The body limit (1167), the fragment window (1024) and the send history (256) are fixed by the target.
  - Payload:
    - maxMessage u32 (≤ 2²⁰): the receive direction's maximum;
    - init opt {n u64, acked u64, hasRemote bool, remoteSeq u16, bits u32, nextExpected u64}, valid only as C8 states;
    - events until the payload ends, each a tag u8: `0` tx, then count u16 (≥ 1); `1` rx, then plaintext `bytes`.
    - init n (0 without one) plus every tx count stays below 2⁵³.
  - Output: one result per event, a code u8 then its fields:
    - `0` tx OK and `1` tx FATAL: no fields;
    - `3` IGNORE-AFTER-AUTH and `4` ACCEPT: deliveries [kind u8 (0 unreliable, 1 reliable), bytes `bytes`] in delivery order; acknowledged [u64], the local seqs newly acknowledged among the 256 most recently sent (RX2), ascending; ack u16; ackBits u32;
    - `5` FATAL: no fields.

    After the first FATAL (`1` or `5`), the remaining events yield nothing.
- **`0x0E` `conn_trace`** (`handshake_trace`). It drives one `Server` and one to four `Client`s of one implementation, and is timing-free, policy-neutral, scheduler-neutral and structure-aware.
  - Every endpoint runs the C7 reference policy, so its scheduler is the null scheduler (C6). No endpoint writes a Data packet, every send count n stays 0, and no disposition depends on scheduling (decided).
  - Ack processing and the S2 limit are left to `0x0D`, whose `tx` events script local sends explicitly.
  - **Fixed by the target:**
    - protocolId `0x4d500001`, the pinned test token key, and TOKEN_SKEW 5000 ms;
    - the server → client maximum, 1 MiB;
    - a monotonic `now` of `Time(0)` throughout, so no timer fires, and an unlimited `SendBudget`;
    - a policy-entropy source per endpoint, C2's seeded test source, separate from the protocol streams and longer than every policy draw the trace makes;
    - the four harness addresses 0–3 (`A = HarnessAddr`, a netcore-difftest newtype over `u8` that implements `PolicyAddr`). Address 0 is the server's socket address, which every client's Config names, so a client accepts datagrams only from 0.
  - **Header:**
    - maxTtl u32 (ms);
    - publicAddress `bytes` (1..=256): the server's configured public address;
    - maxC2S u32 (≤ 2²⁰);
    - tokens [token] (1..=4). A token is clientId u32, expiresAt u32, nonce, address `bytes` (1..=256), c2sKey, s2cKey, userData `bytes` (≤ 256), and clientEntropy (8 bytes). The harness seals each token under the pinned key with `seal_token` and builds its `ClientToken`. Client j holds token j, and that token's clientEntropy is its protocol stream;
    - serverEntropy (24 bytes per token): the server's protocol stream, one handshake state's draw for each header token (C7).

    A draw past the end of a stream is refused (C2), and the event's code is `7`. Only a token the header does not hold, delivered through choice 5, can get there. So it is a compared result, never a harness failure (decided). On the TS side, code 7 comes from the coded entropy error class only (the verdict rule above); any other exception stays oracle_error.
  - **Events,** until the payload ends. Each is:
    - target u8: 0 for the server, 1 + j for client j (a target with no client is outside the domain);
    - source u8 (0..=3): the datagram reaches the target from `source`;
    - unix u64, for a server target only. It is supplied to the server, whose token time is the highest Unix time supplied by a call that returned `Ok` (C7). Clients take no Unix time;
    - choice u8, then the choice's fields.

    A target's peers' handshake transmits are, for the server, every client's handshake transmits in drain order; for client j, the server's handshake transmits in drain order, whatever their destination.

    | Choice | Fields | Datagram |
    |---|---|---|
    | `0` deliver | — | the peers' latest handshake transmit |
    | `1` replay | index u16 | the peers' handshake transmit number (index mod their count) |
    | `2` corrupt | index u16, offset u16, xor u8 | that transmit, with its byte at (offset mod its length) XORed with xor; offset 0 changes the type byte |
    | `3` seal | type u8, counter u64, token u8 (below the token count), key u8 (0 c2s, 1 s2c), plaintext `bytes` | sealed by the harness with the AEAD directly under that token's key, so any type byte and any u64 counter |
    | `4` disconnect | token u8 (below the token count) | an empty Disconnect, sealed by the harness with the AEAD directly, under that token's key for the target's direction (described below the table) |
    | `5` raw | bytes `bytes` | the bytes as they are |

    Choice 4's key and counter:
    - The key is the named token's c2sKey when the target is the server, and its s2cKey when the target is a client. The harness never infers a token from server state or a clientId (decided), so both harnesses build the same datagram from the same payload. A named token whose key the target does not hold makes it an IGNORE at the AEAD, on both sides alike.
    - The counter is one above the H of the window it reaches (client j's, or the server's connection at `source`), or 0 when that window does not exist or has nothing committed.
    - At H = 2⁵³ − 1 the counter is 2⁵³. `seal_packet` would refuse it, so the harness seals with the AEAD directly, and the target IGNORES the datagram at rule 3.

    Choices 0–2 with no peer handshake transmit yet deliver nothing.
  - **Transmits.** Before the first event and after each one, the harness drains `poll_transmit` on the server, then on each client in index order, each until `Ok(None)`.
    - It keeps the handshake transmits (ConnectRequest, Challenge, ChallengeResponse). It discards Disconnect transmits, whose copy count is local.
    - Under the null scheduler no Data transmit arises, so every drain is finite. An event owes at most one handshake transmit per endpoint, plus a closing endpoint's Disconnect copies.
    - A Data transmit is never discarded. It means the null scheduler is mis-wired, so it is a harness failure: the TS oracle answers oracle_error, and the Rust harness fails the run.
    - Before the first event, each client yields its ConnectRequest (PROTOCOL §Handshake step 1).
  - **Output:** initial [transmit], the transmits drained before the first event; then one result per event:
    - code u8: `2` IGNORE, `3` IGNORE-AFTER-AUTH, `4` ACCEPT, `5` FATAL, `6` no datagram (choices 0–2 with nothing to deliver; nothing changes), or `7` entropy refused (the server's draw was refused and its call returned the C7 entropy error; nothing changes, token time included). A FATAL does not end the trace;
    - server: tokenTime u64 (0 before any); for each address 0–3 in order, phase u8 (0 none, 1 handshake, 2 connected), then, when connected, clientId u32 and window; then usedTokens [nonce, source u8, expiresAt u32], only the entries with expiresAt × 1000 > tokenTime, ascending by nonce;
    - clients, one per token in index order: phase u8 (0 requesting, 1 responding, 2 connected, 3 closed), then, unless closed, window. A closed client writes no window field, not even a presence flag;
    - transmits [transmit] drained after the event.

    A transmit is sender u8 (0 server, 1 + j client j), destination u8, datagram `bytes`. A window is opt {H u64, committed [u64]}: absent while nothing is committed; otherwise H and the committed counters in (H − 256, H], ascending, H included.
  - **Canonical state only.** The output holds only state whose value PROTOCOL fixes: used-token entries and committed counters that no check can still consult are left out. So implementations that prune at different times (C7 reference policy) still compare equal.
- **Rust side:** a `Target` enum, `Verdict { class, output }`, `Oracle::spawn` and `Oracle::query`. A divergence fails the run. A corpus replay binary replays the committed corpus.
  - **Trace engine.** One module of netcore-difftest, owned by WP10, runs every Rust trace: choice resolution, drain order and transmit retention, choice 4's key and counter, the entropy streams, and canonical-state extraction for receiver and connection traces. It takes a parsed trace and returns structured results. The `0x0D` and `0x0E` targets call it from their binary payloads, and the vector runner (WP9) from C8 JSON, through its dev-dependency (crate graph). So the engine is written once, and both consumers are checked against TS through it.
- **Liveness** (SPEC M1 exit 3):
  - Each target has two planted divergences, in a cfg-gated canary build:
    - **Verdict canary.** For a payload whose last byte is `0xA5`, the Rust side swaps accept and reject. For a trace payload that parses and has at least one event, it instead replaces the first event's code c with c XOR 1.
    - **Output canary.** For a payload whose last byte is `0x5A`, it leaves the verdict and every event code alone and XORs with `0x01` the last output byte that is not an event code:
      - for a decoder, the last byte of an accept's output;
      - for `0x0C`, the last result;
      - for `0x0D`, the last byte of the last result that has fields;
      - for `0x0E`, the output's last byte.

      A comparator that checks only verdicts and codes misses it. A payload whose output has no such byte is left alone.

    A campaign, smoke run or corpus replay on that build must report each canary within 2²⁰ executions, and each target's corpus holds an input for each.
  - Each target's committed corpus reaches every verdict class and every per-event code the target can produce: accept and reject for every decoder target (`0x09`'s corpus includes tokens sealed under its pinned key, so its accept is reachable), both results for `0x0C`, codes 0, 1, 3, 4 and 5 for `0x0D`, and codes 2–7 for `0x0E`.

## C10: interop transcript

- IPv4 loopback only. Dual-stack sockets report IPv4-mapped addresses, which the TS client's source check rejects.
- The session declares the client → server maximum as 1 MiB.
- Both endpoints' Configs bound the reliable queue at 2 MiB or more, above the transcript's total, so no reliable submission back-pressures. A `Backpressure` on a reliable submission fails the run (decided).
- **Sequence:**
  1. The handshake.
  2. The client submits reliable messages of 1 B, 5,000 B, 64 KiB and 1 MiB back to back, in order. The server echoes each one on the reliable channel as it delivers it, and the client checks every echo byte for byte.
  3. Once it has checked every echo of step 2, the client sends 1,000 unreliable messages to the server. Message i is 100 bytes: u32le i, then 96 bytes each equal to i mod 256. The client submits at most one per 10 ms of its driver's clock, and retries a `Backpressure` 10 ms later.
  4. Once step 3 has submitted its last message and the unreliable queue is empty, the client sends Disconnect, and the server observes it. So the Disconnect never precedes an echo check.

  The server asserts that it received at most 1,000 unreliable messages, none twice and each intact. Unreliable delivery is not counted further (decided).
- **Negative cases:** a wrong-key token, a wrong-address token and a two-address token are refused; a 1201-byte datagram is ignored.
- **Pairs:** TS↔Rust in both directions, and Rust↔Rust, on Linux and Windows.
- **Impairment parameters** (frozen here at WP0, decided as engineering), independently per direction:
  - 250 ms one-way delay;
  - 10% independent loss;
  - 10% of datagrams delayed by a further uniform 0–50 ms (bounded reordering);
  - 2% duplicated, the copy delayed by a further uniform 0–50 ms;
  - one 3 s blackout of both directions. It starts at the first datagram carrying fragment k of the client's 1 MiB message (not its echo), with k drawn from the seed below 902. 902 is the fewest fragments a 1 MiB message can have, since a chunk is at most 1163 bytes (message boundaries follow from final flags, S3).

  The relay never drops or blacks out a Disconnect (type 4) datagram. A Disconnect is never acknowledged, and sending three copies is only a local SHOULD, so its loss would fail a conforming run. It still delays, reorders and duplicates one (decided).
- **Impaired leg:** a seeded UDP relay between the endpoints, with these parameters. It decrypts with the test keys and asserts S1–S6. It only logs S7–S9, which the virtual-time acceptance tests assert, so CI timing noise can't make the gate flaky.
  - **Per-datagram decisions** (loss, extra delay, duplication) are each a pure function of (seed, direction, key, copy index). The key is a Data datagram's unwrapped reliability seq. For any other datagram it is its type and its ordinal among that type in that direction, so extra ConnectRequest resends shift no later Disconnect. The same seed therefore makes the same per-datagram decisions whatever the OS scheduling.
  - **The blackout is the exception.** Its start is anchored to fragment k, but it lasts 3 s on the relay's clock, so which datagrams fall into it depends on timing.
  - **Logs.** The relay logs every decision, with an id and its datagram, and the blackout window. Each interop driver logs every endpoint call in order, with its inputs:
    - the call kind (`handle_datagram`, `handle_timeout`, `poll_transmit`, `send`, `disconnect`), its `now`, and its `unix` on the server;
    - for a received datagram, its digest and the relay decision id that delivered it, since loopback can still drop or reorder between the relay and the endpoint;
    - each application submission;
    - each protocol entropy draw.

    The test keys never appear in a log. So a failing run replays through the sans-IO endpoints from the call log, not from the relay log alone.
  - **Deadline,** computed from the transcript itself with the C6 formulas, so it is fixed at the WP0 freeze and does not depend on the parameter file:
    - per direction, F = Σ ⌈message bytes ÷ 1159⌉ over its reliable messages, which is 1 + 5 + 57 + 905 = 968 each way, counting the echo;
    - per direction, the clean-path ceiling is C = (⌈F ÷ 64⌉ + 2) × 500 ms + 1 s = 10 s, and C6's impaired allowance is 2 × C + 2 s;
    - the echo of the 1 MiB message cannot finish before that message arrives, so the directions are summed;
    - the deadline is 3 × (sum of both directions' allowances) + the 3 s blackout = 3 × 44 s + 3 s = 135 s. It is counted from the client's `Event::Connected` (C7). The 3× is the wall-clock margin.

    Unreliable traffic is not counted; the margin absorbs it.
- Test keys travel through a temp file and are never printed.

## C11: Kani

- **Varint:** accept ⇔ the input equals encode(v) for some u32 (a symbolic `[u8; 6]` plus a length); round-trip; zig-zag.
- **Replay:** P1–P3 and P5 (SPEC §4.10) are one-step inductive harnesses at the shipped W = 256.
  - A base harness proves that `Window::new()` satisfies the representation invariant and maps to the empty set.
  - Each step harness starts from any state that satisfies the invariant, applies one symbolic check or commit, and asserts that the invariant still holds and that the result matches the set model.
  - Each step harness carries cover checks, and every one must be satisfiable, so the invariant is shown to admit real windows: a non-empty committed set, H > W, and a committed counter in each storage word. A harness whose invariant admitted only trivial windows would otherwise pass while proving nothing.
  - P4 also runs at W = 256. A small-W instance is an optional extra, and if kept, its storage spans at least two words.
- **Fixed-point:** no panic for any operands.

## C12: measurement

- **Allocation assertions:** an allocation-counting integration test (dhat, a dev-dependency) proves zero heap allocations after a warm-up of K packets, on both OSes. K = 2048 (decided at WP0): twice the 1024-fragment window and eight times the minimum send history, so every ring, window and store has filled and wrapped before counting starts. It runs through the C7 connection layer (`handle_datagram`, `poll_delivery`, `poll_transmit`), not only the core, and covers:
  - seal, open and header decode;
  - receive-and-deliver of single-fragment traffic;
  - the send path: `send_unreliable`, a single-fragment `send_reliable`, `poll_packet` and `poll_transmit`, and fragment release when acknowledgements arrive.
- **Timing:** the SPEC §5 per-packet workload, plus seal and open alone. p50, p99 and the mean come from a hand-written per-iteration timing harness (one timestamp pair per iteration, into a histogram) over at least 10,000 iterations; no benchmarking framework is a dependency. The baseline JSON records the commit, rustc version, CPU, OS, power plan, core pinning, p50, p99, the mean and the iteration count.

## WP-T: TS oracle changes

Each change lands behind a failing regression test written first, under the interim adversarial review, and all of them land before WP7 generates vectors.
1. **Reliable sender:**
   - the C6 scheduler requirements: the in-flight rule; an initial RTO of 1 s; backoff cleared by a fresh sample; the 2 s ceiling removed; the empty-packet limit; and the RTO, RTT-sample and timeout counts in stats;
   - a packet after at most 16 received Data packets;
   - the payload copied at submission, so S4 holds by construction;
   - S2: close rather than send a packet 2¹⁵ or more above `acked`;
   - S3: close rather than assign an id above 2³² − 1, and no empty non-final chunk;
   - the C6 flush rule, with both queues bounded, a full queue reported as backpressure, and unreliable messages named by ticket.
2. **Reliable receiver:** acknowledgements processed only from the newest packet (PROTOCOL §Sequence model); a differing duplicate fragment is FATAL, for ids in [nextExpected, nextExpected + 1024) only (RX1); an out-of-window id is FATAL; an empty non-final chunk is FATAL; the 1167-byte limit enforced on the whole body at Data step 8, replacing the local MTU option, and never on each message (RX3).
3. **Sizes:** the `MAX_DATAGRAM` and empty-datagram drop on both receive paths, and `readSealedHeader` refusing inputs over 1200 bytes (C3, C9 `0x06`), with a real-UDP test that sends a 1201-byte datagram.
4. **Replay:** commit re-checks and returns a boolean.
5. **Counters and handshake:** a random start from the injected random seam; sealing refuses counters ≥ 2⁵³; the client applies the state gate before the replay check and the AEAD; an authenticated Challenge of the wrong length is FATAL; creating the connection consumes the handshake state, whose discard timer runs from creation (TS already does both; a regression test pins them); a second token whose clientId is already connected is IGNORED at ConnectRequest step 9 and ChallengeResponse step 4 (TS refuses it today, but ahead of step 7's retransmit; the check moves to its PROTOCOL place, and a regression test pins both the refusal and the order); the crypto module's uniqueness comment is corrected.
6. **Tokens and addresses:** n = 1; opaque, bytewise-compared addresses; sealed tokens of 88..1024 bytes in both the ConnectRequest and the client token; the issuer limits (sealed ≤ 1024 bytes, lifetime ≤ `maxTtl`); the expected address required; the client token per PROTOCOL; the client's destination and source filter taken from a socket address passed in, not from the token.
7. **Clocks:**
   - A monotonic `now` for the server and the client. Unix milliseconds are a second input to the server only: the client takes none, and the token opener is pure (open, decode, address check; C4), so its expiry check moves out of it.
   - Every token-time check runs in the server against token time, the highest Unix time seen: expiry and the `expiresAt` upper bound at ConnectRequest step 3, ahead of the step-4 budget, and used-token retention.
   - Token time is raised by every Unix time supplied with a datagram, whatever the disposition, and not by a call that fails with the C7 entropy error.

   Regression test: the D1 judge's V5 scenario, in which a 15 s backward Unix step must neither admit a replayed token nor seal a second Challenge.
8. **Handshake DoS:** the O(1) limiter that degrades to a global budget, keyed from the policy entropy (C7); no displacement; used tokens bound to their address; a pre-authentication verify budget per connection and per handshake state, and a post-authentication rate limit; SimNetwork regression tests for a multi-port flood, a spoofed flood and displacement.
9. **Kernels:** a fault for every out-of-domain operand (PROTOCOL §Determinism), non-u32 seeds and non-int32 operands included; `neg` added.
10. **Seams:**
    - an injectable random source for every draw, as separate protocol and policy instances (C7). It can refuse a draw (the C2 test source), and the server surfaces a refusal as the C7 entropy error, with no state change. That error is its own coded error class, distinct from `ProtocolError` and every other exception, so the `0x0E` harness maps exactly it to code 7 (C9);
    - exported decoders for the ConnectRequest (C9 `0x07`), the token plaintext (`0x08`) and the reliable packet with Data steps 8 and 10 (`0x0B`). The TS receive paths call these same functions, so the generator (WP7) and the oracle (WP8) exercise the code the reference runs, and neither edits the TS tree or keeps a private copy;
    - the reliable core/scheduler pull seam (C6 `write_packet`, `poll_packet` and `next_deadline`, unreliable tickets), with C6's typed errors, and the null scheduler;
    - the reliable core's test-only initial-state constructor (C8 receiver traces);
    - the C7 errors, connect and close events with their reasons, connection handles that are never reused, and the unknown-connection error on `send` and `disconnect`;
    - a policy seam that exposes every local step and selects the null scheduler, so traces run under the C7 reference policy;
    - the C6 `ack_state` and C7 canonical-state accessors on the reliable core, NetServer and NetClient; a `u64` read on `ByteReader` (C9 `0x03`); and `sealToken` taking every value explicitly (C4 `seal_token`);
    - the TS trace engine for C9 `0x0C`–`0x0E`: a parsed trace in, structured results out (choice resolution, drain order and transmit retention, choice 4's key and counter, the entropy streams, canonical-state extraction). The generator (WP7) calls it from C8 JSON and the oracle (WP8) from binary payloads, so TS, like Rust, has one engine.
11. **Regression tests** (SPEC M1 exit 8):
    - nonce-reuse tests: no (key, nonce) reuse after a restart inside the token lifetime; from a sibling process sharing the address; from a two-address token replayed to a second server; or from a closed connection's ConnectRequest and ChallengeResponse replayed from the same address, which must yield no Challenge and no second connection;
    - a state-gate test: an authentic out-of-state Challenge leaves the session alive;
    - a clock test: a 15 s backward Unix step neither admits a replayed token nor seals a second Challenge (item 7's V5 scenario).
12. **Docs:** ARCHITECTURE.md brought into line with errata 1 where it describes what these changes alter (clock reads and randomness, the RTO, the 64-bit counter, the address allow-list, the limiter and buckets, the "bit-for-bit" claim, backpressure reported to the caller rather than a disconnect, the pre-authentication decode-failure dispositions, the determinism contract's location in PROTOCOL §Determinism, and the port order of SPEC §7), landing with the change it describes.
13. **Per-direction maxima:** NetServer and NetClient take a per-session declaration of each direction's maximum message, client → server 16 KiB unless declared (PROTOCOL §Sizes). It is enforced as S6 on send and as FATAL during assembly on receive, with regression tests at 16 KiB and 16 KiB + 1.

## Work packages

A WP is done when its code matches the signatures here, its own tests pass on both OSes, and the SPEC M1 exit criteria in its Done column pass. Criteria that need real vectors, the vector runner, the trace engine or the oracle pass once WP7–WP10 land.

| WP | Owns | Needs | Done |
|---|---|---|---|
| WP0 | The `ts/` move: one commit that moves `src`, `test`, `examples`, the package files and `tsconfig` to `ts/` together (the tests import the examples), with no content change to any moved file so git records each as a rename, plus the CI and hook path fixes, before any worktree forks. CI and policy files, with both no_std target builds (exit 7) in CI from the start. CONTRIBUTING.md (the explicit hook setup command; `protocolId` bumps only after the M1 freeze tag; the determinism contract is PROTOCOL §Determinism; the CI lanes and the security-class list of SPEC §6; dependencies through DEPENDENCIES.md). README.md (hook setup as the first step, the `ts/` layout, SPEC.md as the entry point). The pull-request template (errata before the freeze tag; a review record for security-class PRs, exit 10). GitHub issues re-cut to the ten exit criteria. This file, and the C6 parameter file, which freezes with it. The workspace skeleton: every module file pre-created, each with its error enum, so each WP owns a disjoint set; and the C2 shared types with their bodies (`Time`, `UnixMs`, `Entropy` and its seeded test source, `SendBudget`, `Disposition`, `Seq`, `MsgId`, `UnreliableTicket`, `ConnId`, `PrefixKey`), which several WPs consume. K, recorded in C12. Every dependency on SPEC §4.9's M1 lists, each with its DEPENDENCIES.md row, plus the cargo-deny, cargo-vet and Dependabot configuration; WP12 adds no dependency without an erratum. The two CI lanes of SPEC §6, with each check's covered source paths. The pre-created trace-engine module with its signature (C9), and the Rust digest test file in `netcore-vectors` (WP2). | — | the skeleton builds with stub bodies on both OSes, CI is green, and this file and `PROTOCOL.md` are frozen (the WP0 freeze) |
| WP-T | the TS oracle changes above | errata 1; WP0 (the C6 parameter file, for 9) | 8; the TS side of 9; 10 |
| WP1 | C1 codec, varint Kani harnesses | — | 1 (varint, primitives); 4 (varint) |
| WP2 | C1 Fx, RNG, FNV and runs; the Rust-side exhaustive and sampled digest check, a test file in `netcore-vectors` (the one crate with `sha2`) that WP0 pre-creates; fixed-point Kani harness | WP1 signatures; WP0/WP12 (`sha2`) | 1 (kernels, digests, RNG, FNV, runs); 4 (fixed-point) |
| WP3 | C3, C4 | WP0 shared types; WP1 signatures | 1 (AEAD, wire, tokens); 10 |
| WP4 | C5, replay Kani harnesses | — | 1 (replay); 4 (replay); 10 |
| WP5 | C6, the exit 9 scenarios in a sans-IO sim, and the C6 parameter file after the freeze | WP0 shared types; WP1 signatures | 1 (seq_diff, reliable packets, receiver traces); the Rust side of 9; 10 |
| WP6 | C7 | WP0 shared types; WP3–WP5 signatures | 1 (handshake traces); 10; the C7 local-policy tests |
| WP7 | TS vector generator, the packet synthesizer, manifest, initial vectors | WP-T merged | every C8 category at its min_count with its minimum cases; the C8 coverage bar (both part of 1) |
| WP8 | TS oracle process, TS interop entry point | WP-T merged | oracle answers every C9 target |
| WP9 | `netcore-vectors` runner (hand-written samples until WP7), the exit 1 grader (C8 Categories and Case names), and the receiver-mutant positive control | C8; WP0/WP12 (its dev-dependencies); WP10's trace engine, for the trace categories | 1 |
| WP10 | `netcore-difftest` with the one Rust trace engine (C9), `fuzz/`, corpus seeds, the canary build, replay binary | C9; WP1–WP6 signatures; WP8 (the oracle, for 3) | 3 |
| WP11 | `netcore-interop` and the impairment relay | WP6, WP8 | 2 |
| WP12 | changes to the supply-chain and CI configuration after WP0, and the coding-preferences checklist, continuously | the crate list | 5, 7 |
| WP13 | C12 | C1–C7 signatures; WP0/WP12 (its dev-dependencies) | 6 |

**Merge order:** WP0 first. WP0 lands the C6 parameter file, so the two chains that follow share no input beyond WP0, and their trees are disjoint, so neither waits on the other: WP-T in sequential commits; and WP1, then WP2–WP5, then WP6. After them: WP7 and WP9; WP8 and WP10; WP11 and WP13. WP12 lands throughout. WP0 pre-creates the trace engine's module with its signature, so WP9 builds against it in parallel; WP9's trace categories pass once WP10's engine lands.

Security-class, and so under the interim adversarial review: WP-T, WP3, WP4, WP5 and WP6. Critical paths: WP5 → WP6 → WP11 (Rust), and WP-T → WP8 → WP10 (oracle).

## Errata

| # | Date | Change | Reason |
|---|---|---|---|
| C-E1 | 2026-10-15 | netcore-proto gains `poly1305` 0.9.1 and `cipher` 0.5.2 as direct dependencies with `default-features = false` and only their `zeroize` feature (crate graph). They add no crate to the lockfile, and netcore-proto never calls them. `tools/check.sh` asserts the features stay on. | The WP3 adversarial review (finding S1; AI review, not independent review): chacha20poly1305 0.11.0's `zeroize` feature enables only `chacha20/zeroize`. Without `poly1305/zeroize` and `cipher/zeroize` (which carries `block-buffer/zeroize`), every seal and open leaves the Poly1305 one-time key and a full keystream block in freed memory. XORing that block with a token's public ciphertext recovers up to 63 trailing plaintext bytes, which can include s2cKey. That defeats C2 › Key memory. No chacha20poly1305 feature forwards these. |
| C-E2 | 2026-10-15 | C6 Relative bounds: the blackout or hold duration is counted from the scenario's start until it lifts, for blackouts as for (g)'s hold; the per-client egress bound is the sender's. | WP5's exit 9 sim: in (e), a message whose T₀ is 0.25 s but which is still unacknowledged when the blackout starts at 1.5 s cannot be delivered before about 5.3 s, against a bound of 5.5 s, so any one loss fails it (7.8% of 1,000 seeds). Counting from the start gives 7.0 s; the worst of 1,000 seeds is 6.56 s. The ack-only receiver's egress follows what arrives, and exceeded 2× its T₀ on 7 of 1,000 (e) seeds; R2's concern is the sender's egress. |
| C-E3 | 2026-10-15 | C6 scheduler requirements: the timeout collapse forbids any fragment-carrying packet while one is in flight, and that packet carries the oldest due retransmission. | WP-T and WP5 both measured that limiting only retransmission-carrying packets still lets a window declared lost at once pour first transmissions into an outage. |
| C-E4 | 2026-10-15 | C6: a message's `MsgId` is its first fragment id; both queue bounds charge each message its length plus 1 byte. The parameter file's queue bounds are read as at least the submitted bytes plus the message count (every row meets it). | `MsgId` was unspecified; an empty unreliable message cost nothing, so the number queued was unbounded. |
| C-E5 | 2026-10-15 | C7: the server's 24 handshake-state bytes are one draw (counter start, then challenge), not two. | Two draws cannot refuse atomically; the stream layout is unchanged, so traces are unaffected. |
| C-E6 | 2026-10-15 | C8 `token` op `seal`: a plaintext over 1008 bytes is `"reject"`. | WP3 review finding C3 (AI review, not independent review): Rust refuses it, and without a stated domain TS could seal what Rust rejects. |
| C-E7 | 2026-10-15 | C4's test-only feature also covers `wire::test_hooks`; C5 gains the read-only `highest()` and `committed()` accessors for C7's canonical window. | WP3 and WP4 needed them for the C8 `aead` category, C9 `0x0E` choices 3–4, and the canonical window, which C4 and C5 did not name. |
| C-E8 | 2026-10-15 | C6: a loss the RTO declares is a timeout unless a fragment-carrying packet sent after the fragment's last transmission was acknowledged; the collapse ends only on the acknowledgement of a fragment-carrying packet sent after the timeout, while a sample from any packet may still update the RTO. A collapse trace predicate, three scheduler regression tests with positive controls, and a parameter-file check against the fixed Scenario definitions are added. | The WP5 and WP-T adversarial reviews (AI review, not independent review; WP5 finding S1 confirmed as a blocker by its skeptic, WP-T finding S1): in both implementations acknowledgements of ack-only packets ended the collapse (TS) or made every loss look isolated (Rust), so a path that drops only large packets, or a peer that acknowledges only ack-only packets, got a full window every RTO forever: 140 MB in 300 s between honest Rust endpoints, 46 MB in 120 s in TS, about 1,400× the peer's bytes. Stricter fixes that also refuse to clear the backoff on an ack-only sample fail (e)'s recovery bound. Mutation testing showed no existing test failed for a scheduler without the collapse or with starving first transmissions, and the sims accepted parameter files that broke the fixed definitions. |
| C-E9 | 2026-10-15 | C6 Relative bounds: delivery time ≤ 2 × T₀ + the outage + one RTT + 4 s (was + 2 s). | With C-E8, the first fragment-carrying packet after an outage waits for the collapse probe's round trip, and a message whose T₀ is small (in (e), 0.25 s) then has only the fixed allowance for random loss. Measured on the Rust scheduler: under the old bound (e) failed 65 of 10,000 seeds (0.65%), and + one RTT alone still failed 2 of 1,000, from one fragment lost four times at 10% loss each way. Under the new bound, 0 of 10,000 (e) seeds and 0 of 1,000 for each of (a), (c) and (g) fail; the worst (e) seed needed 8 transmissions of one fragment after the blackout lifted and kept 0.96 s. The clean-path ceiling, the bytes bound and the egress bound are unchanged. |
| C-E10 | 2026-10-15 | C7 Construction: `Server::new` and `Client::new` take a `now`, and their faults are `ConfigError` (including `Entropy` and `TimeOverflow`), not `ConnError`; `ConnError` stays the one error of the calls after construction. The policy entropy is a `Server::new` argument, not a `Config` field, and the client takes none, because it draws nothing. | WP6 adversarial review finding C4 (AI review, not independent review): handshake deadlines need a starting time, and C7 listed neither the `now` nor the construction error. |
| C-E11 | 2026-10-15 | C7 Construction: the client's per-direction maxima are the declared client→server maximum only; its server→client receive maximum is PROTOCOL §Sizes' constant 2²⁰, not configurable. The server's server→client maximum is a cap on what it sends (S6). | WP6 review finding P1 (AI review, not independent review): a client configured below 2²⁰ turned a valid server message into a FATAL receive, against RX3. TS already hard-wires it, and C9 `0x0E` fixes it. |
| C-E12 | 2026-10-15 | C7 Local policy in M1: Data step 1's verify budget has a third, server-wide pool. A counter outside [H − 256, H + 2²⁰], with H the connection's highest committed counter, is charged only to it (default 100/s, burst 100), never to the connection's bucket or the shared pool; an authentic packet refunds it; when it is spent the drop is counted as `ImplausibleCounter`. Dispositions and step order are unchanged, and the reference policy skips step 1, so traces are unaffected. Both implementations. | WP6 review finding S3, measured by its skeptic (AI review, not independent review): spoofed 25-byte junk Data at a victim's address at 100k/s closed the victim, and at 10k/s it kept 470 of 2,010 packets, against SPEC §4.5's "spoofed junk at a victim's address cannot starve that victim". With the pool, the victim keeps 100% at 100k/s. Counter starts are uniform in [0, 2⁵²), so an off-path spoofer lands in range with probability about 2⁻³². The join limiter's residual exposure (lockout from about 20k spoofed requests/s) needs a wire change and is not addressed here. |
| C-E13 | 2026-10-15 | C2 Key memory also names the handshake limiter's key (SPEC §4.5): it is held in a type that wipes it on drop and never prints it. | WP6 review finding S1 (AI review, not independent review): a derived `Debug` printed the limiter key, so a logged server let an attacker pick addresses that share a victim's limiter slot. |
| C-E14 | 2026-10-16 | C6 Core and C7: a receive is refused while any delivery from an earlier receive is still pending. `Core::receive` returns `ReceiveError::Undrained`, and `handle_datagram` returns `ConnError::Undrained`, checked before anything is read, so the refusal changes no state and the caller drains and resubmits the same buffer. `has_pending_delivery` reports it. C7's `ConnError` thereby also carries this one caller fault, beside the implementation faults it lists. | The WP13 adversarial review (finding S2, confirmed by its skeptic; AI review, not independent review): SPEC §4.11 and C7 already make draining after every call the caller's obligation, but the reliable endpoint kept undrained deliveries in an uncapped overflow, the one path left that allocated in steady state, and a remote peer set its growth (about 16–31× per byte of empty unreliable messages). A typed refusal removes that path, so SPEC §5's zero-allocation row holds unconditionally. |
| C-E15 | 2026-10-16 | C6 Config: a queue bound above 2³⁰ bytes is refused (`QueueTooLarge`), and a reliable queue bound below the direction maximum + 1 is refused (`QueueBelowMaxMessage`), since such a queue answers every maximum-size send with `Backpressure` even when empty. Small unreliable bounds stay legal. The default reliable queue is 2 MiB (was 4 MiB). | WP13's allocation fix reserves every queue byte at construction (C-E16), so a bound is resident memory: the 2³⁰ cap keeps a reservation within every target's address space, and 2 MiB keeps S5's 1024 × 1163-byte window full at every C6 row's RTT, matches every parameter-file row and C10's 2 MiB floor, and costs 3.5 MB per server connection instead of 5.6 MB (review findings C5 and the default, both skeptic-confirmed; AI review, not independent review). |
| C-E16 | 2026-10-16 | C6 and C7 construction: the reliable endpoint reserves every store at construction from its Config bounds (send rings, the 1024-slot receive window, reassembly at the receive maximum, the delivery index, the ledger) and never grows them, and the reservation is fallible: `Core::new` and the endpoint constructor return a typed reserve error. On the server a refused reservation at ChallengeResponse step 6 is a local IGNORE counted as capacity, before anything commits, so the handshake state survives; on the client `Client::new` returns `ConfigError::Reserve`. | SPEC §4.11 defines steady state without excluding loss, and WP13's allocation test found the stores still growing after the K = 2048 warm-up under 2% loss and with varying single-fragment sizes; C12's premise that the warm-up fills every store holds only once they are reserved up front. The WP13 review (finding S1; AI review, not independent review) required the reservation to fail as a typed refusal rather than abort the server. |
| C-E17 | 2026-10-16 | C6 queries: `drop_unreliable_through`, `highest_unreliable` and `unreliable_queued` return a `Result` whose error is the scheduler-defect class (`InvalidPlan`), and `write_packet` validates everything its commit needs first, so the commit cannot fail. `Core::fragment` answers only inside S5's window, which covers every id a valid plan names. | The WP13 review (finding P2; AI review, not independent review): the rewrite had discarded two unreachable inconsistency results, a silent fallback; and no scheduler can name an id outside the window, which the protocol lens showed over seeded differential runs. |
| C-E18 | 2026-10-16 | C1 and C8 failure classes: a varint whose 5th byte has its continuation bit set, or is zero, is non-canonical, and one whose 5th byte is in `0x10..=0x7F` (a value of 2³² or more) is out of range; a `bool` byte above 1 is out of range; a `var_bytes` length over its maximum is over a field maximum even when the input also ends before that length, because the maximum is judged before the body is read. The `varint`, `primitives` and `runs` categories (C9 `0x01`–`0x05`) decode one value from the start of `bytes` and report `consumed`; bytes after it are not a failure, so those categories reach no trailing-bytes class. A class appears only in a reject's `note`, and a reject still compares only its verdict; TS raises one `ProtocolError` for every class. Both implementations. | PROTOCOL's `varU` row puts the 5th-byte bound under "canonical" and also bounds the value at 2³² − 1, so a 5th byte in `0x10..=0x7F` fits both classes, and WP1 chose out of range; its `bool` row names no class at all. C8 asks each decoder category for a reject per class it can reach. WP1 decided the classes (WP1-1, WP1-2, WP1-3) and WP7 labels the reject vectors to match; WP7 found the prefix decoders' trailing-bytes reading (WP7-2). No verdict depends on a class. |
| C-E19 | 2026-10-16 | C3, C4 and C9 `0x07`: `ConnectRequest::decode` takes the whole datagram, type byte 0 included, and refuses any other byte 0 as out of range; C8 `connect_request` `bytes` and C9 `0x07`'s payload are that whole datagram, in both harnesses. C4 also names two production entry points: `seal_token_fields` (key, nonce, protocolId, expiresAt and the token's fields), which encodes the n = 1 plaintext in a netcore-owned scratch wiped on return and seals it straight into the caller's buffer, as `issue` does, so no plaintext reaches a caller's buffer (C2), refusing with `IssueError::AddressLength` (0x1383) or `UserDataTooLong` (0x1384); and `ClientToken::new` from its parts, which refuses with `ClientTokenError`: `SealedTokenLength` (0x1340) for a sealed token outside 88..=1024 bytes, then `AddressLength` (0x1341) for an address outside 1..=256. `ClientToken::encode` refuses a short buffer with `wire::BufferTooSmall` (0x1207). The C9 `0x0E` harness seals each header token with the first, whose sealed bytes equal `seal_token`'s over the same plaintext, and builds its `ClientToken` with the second. | WP3's build (WP3-2, WP3-3) and the WP3 review (finding C1; AI review, not independent review): C3 named `decode` without saying whether byte 0 is its input, and C4's list gave a harness no way to seal a token from explicit fields without holding its plaintext, or to build a `ClientToken` around a sealed token it made, nor named their errors. |
| C-E20 | 2026-10-16 | C7 `PolicyAddr`: every `PolicyAddr` keys by host, never by port, so `key_bytes` is not the whole canonical socket address. For `CanonicalAddr`, `key_bytes` is the source host tagged with its family (4 then the four IPv4 bytes; 6 then the IPv6 /64), so every port of a host shares one limiter share, and so does every address of an IPv6 /64; C9's `HarnessAddr` returns its one index byte. A spent share falls back to the server-wide handshake budget (C7), so the host key is a fairness share, never a hard /32 key (SPEC §4.5). `prefix(len)` returns `Result<PrefixKey, PrefixKeyError>` and refuses a length finer than the family's finest unit (32 for IPv4, 64 for IPv6). The production address type, `CanonicalAddr`, builds SPEC §4.4's canonical form, so an IPv4-mapped IPv6 address is the IPv4 address it maps, with its key bytes and prefixes, and one peer to the state gate. TS's `sourceKey` keys the same way, and its UDP driver canonicalizes mapped addresses (`ts/src/net/udp.ts`), so the reason C10's first bullet gives (the TS client's source check rejects IPv4-mapped addresses) no longer holds; its IPv4-loopback-only rule stays. | WP6's build (WP6-1, WP6-2): a port in the key would give a multi-port flood a share per port (WP-T 8's scenario), and a length beyond the address has no honest prefix. The WP-T adversarial review (finding S2; AI review, not independent review): hashed as IPv6, every IPv4 peer of a dual-stack socket fell in the one all-zero /64, so one IPv4 host could spend every IPv4 peer's share. |
| C-E21 | 2026-10-16 | C7 Local policy in M1, as both implementations read SPEC §4.5. The pre-authentication verify budget is work-conserving: each handshake state and each connection has its own bucket and falls back to one server-wide shared pool (C-E12's implausible-counter pool aside); a datagram that authenticates is refunded, so only datagrams that do not authenticate spend it: a failed verification, or a Data or Disconnect packet refused by the replay check (step 2) after step 1's charge. "Degrades to a global budget, never refuses outright" means that no source is refused because the limiter's table of sources is full; the shared global budget, once spent, still IGNOREs. The client's local steps (Data steps 1 and 5) do not bind in M1: the client has no verify budget and no post-authentication limit, and its local policy only selects the scheduler (the null scheduler under the reference policy); C7 Construction's client "local policy" means that. | SPEC §4.5 leaves "work-conserving" undefined, and C7 names only the server's policy. WP-T decided these readings (WPT-B3, WPT-B4, WPT-B5 and the client gap) and WP6 matched them (WP6-4). A client holds one connection, so a client-side verify budget could only starve that connection. |
| C-E22 | 2026-10-16 | C6: `InvalidPlan` also covers a plan that names one ticket twice or one fragment id twice (both implementations). In both implementations a timeout is counted, and RTO doubled, once per `poll_packet` call that declares one, however many packets or fragments that call finds lost, so the timeout count (and the S9 (4) predicate that reads it) counts declaring calls, not lost fragments: Rust counts it at the call that sends the collapse probe, TS at the call that finds the loss. When a driver has not polled at each receipt, as C6's driver rule requires, S7 takes precedence over the empty-packet rule: the packet S7 owes goes out even past that window's empty-packet allowance. | WP-T's build (WPT-A2's repeated ticket, WPT-A4, WPT-A5): C6 listed `InvalidPlan`'s cases without repeats, said "backoff on timeout" without its unit, and did not order the two rules. The refusal of a repeated fragment id is Rust's since WP5's build (commit 6546770) and reverses WPT-A2's reading that a repeated fragment id is allowed: it makes a valid packet (RX1 accepts identical repeats) but carries nothing new, so a plan that names one is the scheduler defect `InvalidPlan` marks. TS refuses a repeated fragment id too since fu-sec (commit 254df96); no vector or trace writes a non-empty plan, so the earlier TS gap was never observable in conformance. Under C6's driver rule S7 and the empty-packet rule never conflict, so exit 9 is unaffected. |
| C-E23 | 2026-10-16 | C9: `0x0C`'s output is one result byte per op with no count (C9 writes it as no list). It counts as a trace target for the canaries: each op is an event and its result its code, so the verdict canary flips the first result. `0x0C` is the exception to C9 › Liveness: having no output byte that is not a code, its output canary flips the last result. An unknown target byte is reject with an empty output, as a payload outside its target's domain is. An oracle_error's output is an ASCII diagnostic of at most 256 bytes (the exception's class and message), never compared, since any oracle_error fails the run. A request frame with n = 0, which has no target byte, or over the oracle's 16 MiB frame cap, is answered oracle_error and its bytes discarded, so the stream stays in step. | WP8's oracle (WP8-4, WP8-5, WP8-6) and WP10's canary build (WP10-1): C9 wrote `0x0C`'s results without a list, gave oracle_error no output, was silent on an unknown target byte, and did not say whether `0x0C`, whose results are both its codes and its output, takes the trace or the decoder form of the verdict canary. |
| C-E24 | 2026-10-16 | C8: `manifest.json` is `{"schema": 1, "protocolId", "provenance": {"commit", "node"}, "categories": {"<name>": {"file", "class", "count", "min_count", "sha256"}}}`. An `aead` record's `bytes` is ciphertext ‖ tag: the `seal` output and the `open` input. A JSON value outside its field's C9 domain (a `runs` count above 32, or a `prev` not exactly `count` items long) is a `"reject"` verdict, as the C9 binary form is. The coverage scope is a reviewed file beside the generator (`ts/src/conformance/gen/coverage-scope.json`): for each listed module, the functions or spans it excludes, each with its reason (encoder members that no vector or receive path calls, presentation-only helpers, application callbacks), beside C8's two allowlists; an exclusion that holds no in-scope branch fails the gate. | WP7's generator and WP9's runner (WP7-1, WP9-1, WP9-2, WP9-3, WP7-4): C8 listed the manifest's contents but not their layout, gave the AEAD bytes no layout, was silent on a JSON value outside a C9 domain, and did not say how encoder code inside a listed module is judged. WP7's review (R1, R2; AI review, not independent review) narrowed the exclusions. |
| C-E25 | 2026-10-16 | C10 Logs: a driver logs no relay decision id for a received datagram (`relay` is null), because nothing on a datagram names the decision that delivered it; the datagram's digest joins it to the relay log, which records every datagram whole. The digest is the implementation's own: FNV-1a 64 in the Rust drivers (netcore-interop has no SHA-2 dependency), whose log also carries each received datagram whole, and SHA-256 in TS. Each driver logs its own endpoints' calls: TS's `update(now)`, which does what Rust's `handle_timeout` and `poll_transmit` do, is logged as `handle_timeout` followed by a `transmit` line per datagram it sent, and each `handle_datagram` is followed by its disposition. | WP8's and WP11's drivers (WP8-1, WP8-2, WP11-2): C10 asked for a decision id no endpoint can know, and named Rust call kinds the TS endpoints do not have. A digest here needs no collision resistance: it only joins two logs of one run. |
| C-E26 | 2026-10-16 | C10 transcript and relay: the Rust interop server's post-authentication rate limit is sized not to bind (1,000,000 packets/s, burst 1,000,000), as C10 sizes the queue bounds, and every other local default stays production. A Rust server run in which Data step 5 throttled a copy of the client's Disconnect and the Disconnect is then never observed fails as `disconnect_throttled`. The TS server keeps its production limit (400/s, burst 200), and reports a Disconnect it never observes as `closed_early`. Step 4's "the unreliable queue is empty" is judged as unreliable sent + unreliable dropped = submitted, since C7 has no queue-depth accessor. Copy 0 of a datagram takes the loss draw; its duplicate, copy 1, is never lost and is delayed a further 0–50 ms beyond copy 0's delay. If the relay learns where the 1 MiB message starts only after fragment k has passed (a datagram lost between client and relay), the blackout starts at the next client datagram and is logged `late`. Crate graph: netcore-interop's driver and relay use non-blocking std UDP sockets polled every millisecond, not a blocking socket; the negative-case probe keeps a blocking socket with a read timeout. | WP8's measurement (WP8-3) and WP11's harness (WP11-1, WP11-3, WP11-4, WP11-5): at the production limit, Data step 5 (before step 6) throttled 632 to 1,905 packets of the 1 MiB burst in WP11's clean runs, so a throttled Disconnect copy could go unobserved and fail a conforming run; the bucket was full again at every Disconnect, so the TS server needs no flag today. A blocking socket's timeout runs on Windows' coarse timer, which would set the pacing. |
| C-E27 | 2026-10-16 | C11 Fixed-point: Kani proves no panic for every op except `sqrt`, which an exhaustive release test with overflow checks on covers instead, over all 2³² operands (`tools/ci/fixed-sqrt-exhaustive.sh`, nightly), plus a seeded property test in the normal suite. | WP2's build (WP2-1): CBMC did not finish `u64::isqrt` over a symbolic operand in 8 hours. For a unary op on i32, a run over the whole domain is as strong a no-panic claim as a proof. |
| C-E28 | 2026-10-16 | C12 Timing: the baseline JSON is `docs/m1/baselines/c12-timing-{windows,linux}.json` (schema `netcore-c12-timing/1`), written there by `tools/ci/timing.sh` and committed. Each record holds C12's fields plus p99.9, the maximum and the SPEC §5 budget verdict, which is tracked, not gating. | WP13's build (WP13-1): C12 named the record's fields but not its location. |
| C-E29 | 2026-10-16 | C4's test-only feature also covers `token::encode_token_plaintext(&TokenFields, &mut TokenScratch) -> Result<&[u8], IssueError>`, the issuer's n = 1 encoder, into a scratch that wipes on drop, and `reliable::encode_packet(&PacketHeader, &[Message], &mut [u8]) -> Result<usize, CodecError>`: the re-encoders for the canonical re-encoding check of C9 `0x08` and `0x0B` (SPEC §4.10 Differential fuzzing), whose mismatch netcore-difftest reports as `HarnessError::RoundTrip` (0x2122). Neither is a production entry point, so C2's rule that no plaintext reaches a caller's buffer is unaffected. The feature also covers `Core::next_expected()` (`crates/netcore-proto/src/reliable/normative.rs`), the next fragment id expected, which was behind it but unlisted. | fu-sec (WP10-2 closed; lens C finding C1; AI review, not independent review): C4 named none of them. |
| C-E30 | 2026-10-16 | C6: `write_packet` writes the plan's unreliable messages in plan order, then its fragments in plan order (both implementations). | PROTOCOL binds a sender only by S1–S10 and fixes delivery order on the receive side only, but C6 calls the Core normative and gave no order; Rust wrote fragments first and TS unreliable first, a byte divergence latent until a trace writes a mixed plan. TS's order is already in the committed vectors and C8's text, so Rust moved (fu-sec; lens P finding, confirmed by its skeptic; AI review, not independent review). |
| C-E31 | 2026-10-16 | C6 (amends C-E8): while collapsed with nothing due for retransmission, because a late acknowledgement of an earlier carrier released what a lost probe carried, the one fragment-carrying packet the collapse allows carries first transmissions, and its acknowledgement ends the collapse as C-E8 says. Both implementations, with a scheduler regression test with a positive control in each implementation. | The C10 impaired interop at the sign-off battery (3 of 18 Windows runs): the Rust scheduler sent no fragment-carrying packet when nothing was due, so with the probe lost in the blackout and its fragment released by an acknowledgement of the original carrier, nothing could end the collapse and every later message waited until the inactivity close. C-E8 named the collapse's end but not this case; TS already sent first transmissions here. The bug predates the change under test, and no C-E8 test or review covered a release by a pre-probe acknowledgement while collapsed; Rust's exit 9 scenarios did not reach it; TS's rows d and g do (fix-collapse; investigation by log replay, lenses S/P/C; AI review, not independent review). |
| C-E32 | 2026-10-16 | C6 (amends C-E8's stated consequence, not its rule): the rule classifies a loss as isolated when any later fragment-carrying packet is acknowledged, so the bound "one fragment-carrying packet per RTO, not a window" holds for a path that delivers only packets carrying no fragments. A size-selective path that still delivers small fragment-carrying packets (small reliable messages), or heavy loss of large packets on an honest path, can still draw a window per timeout. These are M1 residuals under SPEC §4.8's documented deviation (no rate reduction on loss until M6, a deviation from RFC 8961 requirement (3)); the M2 circuit breaker is their control, and both are M2 circuit-breaker acceptance scenarios. Both implementations unchanged. | Lens S on fix-collapse (finding S1) measured 42 MB in 120 s against a peer's 55 KB (759×) with a black hole for packets over 200 B and 40 B reliable messages every 100 ms, identical before and after fix-collapse. Its skeptic reproduced 232–894× in Rust and 72–976× in TS, found the code follows C-E8's rule, and showed that the proposed size-based rule fails normal small-message traffic under random loss (worst latency 2.6 s → 32 s, 502 messages undelivered at 40 s) and that no acknowledgement-classification rule closes the honest heavy-large-loss case (106–146×) (AI review, not independent review). |
| C-E33 | 2026-10-25 | C8 (M2-WP1): four categories join the Categories table, generated by the TS reference from `ts/examples/arena-lockstep.ts` and `arena-replicated.ts`; every existing category and its file stays byte-identical. `arena_input` (W, min_count 257): `bytes` → `dx` and `dy` (−1, 0 or 1), `boost`, `consumed`. `arena_state` (W, 24): `bytes` → `rng` (four u32), `coinX` and `coinY` (i32), `players` (each `x`, `y`, `vx` and `vy` (i32) and `score` (u32)), `consumed`. `arena_hash` (S, 32): a start, either `seed` (u32) and `players` (1–32) through `create`, or `state` (an arena state's bytes, nothing after it), then `tick0` (u32; absent, 0) and `ticks` → `hashes` (u32: the FNV-1a 32 of the start state's encoding, then one after each `step` at tick `tick0 + k`, every slot `i` given `botInput(i, tick0 + k)`) and `state` (the last state's bytes), or `"fault"` when a step faults. Its minimum cases (`ah-`): (a) L32, 32 players over 3,600 ticks; (b) a position sum outside int32; (c) a pickup at score 2³² − 1; (d) a zero-player state. `arena_world` (S, 8): `pickups` (u32), `moving` (bool), `events` (each `event` (`join`, `leave`, `input`, `step`) with `player` (u32) and, for `input`, the input byte as `input`, or for `step` its `tick`) → `worlds`, one per `step` event: the game's entities in its order, each `id`, `kind` and `fields` (i32). The decoder reject rule covers `arena_input` and `arena_state`. The Rust runner is netcore-vectors, with netcore-sim as a dev-dependency, and the grader's table (`crates/netcore-vectors/src/c8.rs`) gains the four rows. | docs/m2/PLAN.md §3.3 (M2-WP1) and §6 K3/K4: the Rust arena port is graded against TS per-tick hashes from its first commit, and M2-WP2, M2-WP3 and M2-WP5 build item 1's exit on the same sims. A new `vectors/v1` category needs a C8 erratum (docs/m2/PLAN.md §3.3). The `"fault"` rows pin TS's int32 operand fault and the score fault of the TS arena fix in docs/m2/CONTRACTS.md C14. |
| C-E34 | 2026-10-25 | C8 (M2-WP2): four categories join the Categories table, generated by the TS reference with the arena sim (`ts/examples/arena-lockstep.ts`); every existing category and its file stays byte-identical. `lockstep_state` (W, min_count 32): `bytes`, a whole transport message, type byte first, through the client's State decoder (`ts/src/lockstep/messages.ts` `decodeState`) → `reason` (0 or 1), `slot`, `playerCount`, `tickRate` and `hashInterval` (u32), `tick` (a decoded `tick+1`), `lastInputs` (each arena input as its wire byte, u8) and `state` (the sim state's canonical encoding). `lockstep_inputs` (W, 32): `bytes` through the server's Inputs decoder (`decodeInputs`) → `confirmedTick` (a decoded `tick+1`), `startTick` (u32), `inputs` (u8 each) and, when the message carries a report, `hashTick` and `hash` (u32), both absent otherwise. `lockstep_confirm` (W, 32): `playerCount` (1–32), `bytes` through the client's Confirm decoder (`decodeConfirm`) → `highestInputTick` and `head` (decoded `tick+1`), `startTick` (u32) and `rows` (each an array of u8 inputs). `lockstep_commit` (S, 16): a server session, `playerCount`, `tickRate`, `seed`, `hashInterval`, `historyTicks`, `maxLeadTicks` and `maxMessageBytes` (u32, every one explicit), and `events`, each `event` (`join`, `leave`, `receive`, `update`) with `peer` (u32; not for `update`), and `bytes` for `receive` or `now` (µs from an arbitrary epoch, u32) for `update` → `results`, one per event: `code` (`accept`, `full` for a refused join, `fatal` for a refused message), a join's `slot` and `sent` (the State's bytes), an update's `head` (a tick, −1 for none) and `sent` (each `peer` and `bytes`, in send order); then `stats`, one per joined peer in join order, `peer`, `lateInputs`, `substitutedTicks` and `rejectedInputs` (u64 counters, here small, as numbers), and `stateHash` (u32, the FNV-1a 32 of the final state's encoding). Its minimum cases (`lc-`): (a) on-time inputs, a substituted tick and an empty slot; (b) late inputs merged into the next uncommitted tick; (c) inputs beyond the lead rejected with the rest of their message; (d) the catch-up cap after a stall; (e) the Confirm row budget; (f) the 50 ms Confirm heartbeat; (g) FATAL messages, judged before anything changes. Every `update` time is at least 1 µs from every tick boundary, and no heartbeat falls at exactly 50 ms of an unchanged head (docs/m2/CONTRACTS.md C15 › Tick schedule); no case makes TS resync (M2-WP15). The decoder reject rule covers the three decoder categories. The Rust runner is netcore-vectors, with netcore-lockstep as a dev-dependency, and the grader's table (`crates/netcore-vectors/src/c8.rs`) gains the four rows. | docs/m2/PLAN.md §3.3 (M2-WP2) and §2.1's item 1 exit: the Rust lockstep port passes the v1 model-message vectors, rejects included, against TS. A new `vectors/v1` category needs a C8 erratum (docs/m2/PLAN.md §3.3). The commit trace pins the server's commit rule, Confirm streaming and schedule byte for byte, which the decoder categories alone cannot. |
| C-E35 | 2026-10-25 | C8 (M2-WP3): five categories join the Categories table, generated by the TS reference from `ts/src/replication` over the arena game of `ts/examples/arena-replicated.ts` (schema: type 1, 4 fields; type 2, 2 fields); every existing category and its file stays byte-identical. Ticks and sequence numbers are integers, −1 for none. `replication_welcome` (W, min_count 16): `bytes` (a whole server message) → `tickRate`, `snapshotEveryTicks`. `replication_input` (W, 32): `bytes` (a whole client message) and `serverTick` → `seqs` and `inputs` (the arena input bytes the server queued, a fresh player's queue holding them all), `ackTick` and `viewTick256` (the stored view tick, min(v, max(serverTick, 0) × 256)). `replication_snapshot` (W, 32): `bytes`, delivered to a client that has just received Welcome (60, 2, −1) → `outcome` (`applied`, with `latestTick` and `world`, or `missing_baseline`). `replication_apply` (S, 8): `messages`, delivered in order to a new client → `steps`, each an `outcome` (`welcome`, `applied` with `latestTick` and `world`, `held`, `stale` (a Snapshot a 128-tick world history behind the newest, the TS fix of docs/m2/CONTRACTS.md C15, review M2-WP3 A), `missing_baseline`, `before_welcome`, or `reject`, which only the last may be). A `world` is the client's newest world by id, each `id`, `kind` and `fields` (i32). `replication_server` (S, 8): `config` (`tickRate`, a divisor of 1000, `snapshotEveryTicks`, `maxSnapshotBytes`, `maxInputQueue`, `historyTicks`), `game` (`pickups`, `moving`, and `radius` in mm when present), `events` (`join` or `leave` with `client`, the clients joining as 1, 2, … in order; `receive` with `client` and `bytes`; `update` with `nowMs`, a delivery taking the time of the last update) → `events` (per event, `sent`: each `client`, `reliable` and `bytes`; or `fatal`) and `stats` (per player still in the session: `inputsRepeated`, `inputsEvicted` (TS `inputsDropped`), `snapshotsSent`, `fullSnapshots`, `entitiesDeferred`, `bytesSent`, `largestSnapshotBytes`). The decoder reject rule covers the three W categories, with the reject classes `unexpected type`, `ack beyond tick`, `unknown entity type`, `unknown entity` and `field mask` besides C8's. The Rust runner is netcore-vectors, with netcore-replication as a dev-dependency, and the grader's table gains the five rows. Numbered C-E35 because M2-WP2's lockstep categories take C-E34 in parallel; the merge renumbers if needed. | docs/m2/PLAN.md §2.1 item 1 exit and §3.3 (M2-WP3): the Rust replication port passes the v1 Welcome, Input and Snapshot vectors, rejects and decode-and-apply included, against TS. A new `vectors/v1` category needs a C8 erratum (docs/m2/PLAN.md §3.3). The `replication_server` cases keep a whole-millisecond step and integral priorities (no radius, or 10 mm), where the TS binary64 clock and priorities and the port's integer ones agree exactly (docs/m2/CONTRACTS.md C14, C15). |
