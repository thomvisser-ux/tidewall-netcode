# Wire v2: the header, the model messages and the byte budget (SPEC §7 M2 item 4)

**From the M2 contracts freeze, `docs/PROTOCOL.md` is normative for the wire; any table, list or rule left in this document is the rationale's snapshot and loses to it.**

**Status:** draft 0.2 (M2-WP8, 2026-10-29): draft 0.1 plus the fixes for the S/P/C design review's findings A–L, N, O and the M2-WP10 handoffs W1 and W2, as its skeptic amended them and the seat ruled; M is refuted and unchanged. Each fix cites its finding letter. Security-class: AI review, not independent review. Design altitude, as `docs/m2/PLAN.md` and `docs/m2/design/handshake.md`. Part B is the PROTOCOL v2 draft for everything but the handshake (which is handshake.md Part B); M2-WP9 moves both into `PROTOCOL.md` at the M2 contracts freeze, and `PROTOCOL.md` stays frozen until then.

Every call here is *decided* (engineering; the maintainer can veto) unless it is marked *maintainer*. There is no maintainer item (§11). Each decision states its reason and the alternative it rejected, so the review can weigh them.

**Inputs.** SPEC §4.4, §4.5, §4.8, §4.12, §5 and §7 M2; `PROTOCOL.md` v1 with errata 1; PLAN §2.1, §6 K1 and K7; `docs/m2/design/bandwidth.md` and its record `docs/m2/baselines/bandwidth-v1.json` (C17); `docs/m2/design/handshake.md` draft 0.3, B.9's path-challenge rule included; `docs/m2/design/proverif.md` model 0.2; the K9 io spike (quinn-udp 0.6.3); the erratum candidates M2SPIKE-ACK, M2WP5-LEAD and FUSEC-V5.

**Ownership** (handshake.md › Ownership). This document owns byte 0, the short header (Data and Disconnect: the CID's offset, the key phase, the counter encoding), the reliability layer's v2 changes, the plaintext ceiling, the token and client-token layouts, the close-reason and Refuse-reason code lists, ECN and ack_delay, the extension range and the v2 model messages. The handshake's messages, key schedule and rules stay handshake.md's; where this document assigns a value handshake.md marked *proposed to M2-WP8*, it says so.

## 0. Summary

**The budget result.** In steady state a v2 packet is exactly as large as a v1 packet in every binding session: the 8-byte CID is paid for by the shorter counter (8 → 2 bytes) and by taking the reliability sequence number from it (2 → 0), and the model messages' additions are paid for inside the messages. So v2 keeps v1's whole 10% allowance as margin: **9.45 B per packet on L32 upstream** (the binding one), 9.17 B against L32's target at the worst timing (`L32-u2`), 9.69 B on R32 and R64 upstream. With every stressor at once, each at its field's maximum width so that no session length, uptime or connection age is assumed (ticks and sequence numbers at their maxima, a replication client at the steady rule's bound of one view change per Input at the width cap, ack_delay and ECN feedback at their rate caps, the resync epoch at its maximum), the smallest margin is **0.19 B per packet** against the allowance (R32 and R64 upstream; 1.90 B against the target), and L32 upstream's is 1.95 B (2.13 B against the target; 1.60 B at the worst timing, `L32-u2`). §8 has the tables; `crates/netcore-dst/tests/wire_v2_budget.rs` recomputes them from the record and this document's per-field sizes, and fails if either drifts.

| # | Decision | Section |
|---|---|---|
| W1 | Byte 0: high nibble `0x4` is the v2 short header, `0x5` the v2 long header; every other value, v1's 0–4 included, is reserved | §2 |
| W2 | Short header `u8 byte0 ‖ 8B CID ‖ u16 counter`, 11 bytes at fixed offsets | §3 |
| W3 | Key phase: bit 0 of byte 0, in the AAD | §3 |
| W4 | **The shorter counter (K1):** the low 16 bits of the packet counter, reconstructed against H + 1; `COUNTER_LIMIT` = 2⁵³ | §3 |
| W5 | The reliability `seq` **is** the packet counter; the reliability header shrinks to `u16 ack ‖ u32 ackBits` | §4.1 |
| W6 | **Ack-only packets are not ack-eliciting** (M2SPIKE-ACK); an idle connection sends 10 packets a second each way | §4.2 |
| W7 | New reliability kinds: padding, ping, path challenge, path response | §4.3 |
| W8 | The extension range: kinds `0x40`–`0xFF`, each `kind ‖ varBytes`, skipped when unknown, never ack-eliciting | §4.4 |
| W9 | ECN counts (`0x40`) and ack_delay (`0x41`) as extensions, each at most 10 per second; M2 senders send ack_delay never and ECN counts only if a path marks | §4.4 |
| W10 | Plaintext ceiling: 1173 bytes on UDP (body 1167, unchanged from v1); 1137 on WebTransport (body 1131) | §4.5 |
| W11 | Disconnect carries a `varU` close reason from an enumerated list, `protocol_violation` with a `varU` fatal cause; the Refuse reason codes as handshake.md proposed | §5 |
| W12 | Token plaintext without `clientId`, with suite, address set, `K_tok`, allocation, identity, `simId` and userData; `TOKEN_SEALED` = 512; the client token has one entry per listed server | §6 |
| W13 | v2 model decoders are canonical-only (K7), including the snapshot rules of §7.1 | §7.1 |
| W14 | The lockstep resync epoch: `varU` in State; in Inputs it shares one `varU` with `hasHash` (`epoch × 2 + hasHash`), so it costs nothing while the epoch is below 64 | §7.2 |
| W15 | `simId` (32 bytes) in the token, State and Welcome | §7.2, §7.3 |
| W16 | **FUSEC-V5 fixed:** the replication Input carries each input's view, the same in every copy: a signed anchor on the acknowledged snapshot and per-input deltas from one tick, under a normative steady rule; the server clamps and counts, never closes | §7.3 |
| W17 | A protocol-level world cap: `maxWorldEntities` in Welcome | §7.3 |
| W18 | `protocolId` wire version 2; the test harness uses `0x4d500002` | §2 |
| W19 | No header protection | §3 |
| W20 | The replication Input's acknowledgement: 16 bits reconstructed against the server's tick (W4's method), its presence folded into `count`, so it costs 2 bytes at any uptime | §7.3 |
| W22 | The lockstep Inputs' session ticks (`confirmedTick`, `startTick`, `hashTick`): 16 bits reconstructed against the server's commit head, enforced by a typed `exhausted` (`tick_window`) close; `newestSeq` likewise (W20) | §7.2, §7.3 |
| W21 | The receive-window guarantee as constants: 16 fragments client to server, 1,024 server to client | §4.4a |

## 1. The constraint

The target (SPEC §5; bandwidth.md §1) is per client, IPv6 headers included: L32 50 / 119 kbit/s, R32 and R64 52 / 330 kbit/s (up / down). The 10% inside it is v2's entire growth allowance, header and model messages together (PLAN §2.1). Spread over the packets of the client-second that set the target, before rounding, it is **9.45 B per packet on L32 upstream**, 9.69 B on R32 and R64 upstream, 22.38 B on L32 downstream and 62.4 B on replication downstream. L32 upstream binds hardest: 90.9% of its bytes are header.

SPEC §4.4's required additions would cost, at v1's encodings, at least 9 B per lockstep upstream packet: the 8-byte CID and a `varU` resync epoch in Inputs. That is 95% of the allowance before the key phase, the model-message changes or any feedback field (K1). So this design's rule is **zero steady-state growth per packet in every binding direction**: every byte added is paid for by a byte removed in the same packet, and the allowance is kept as margin for what scales with session length, client behaviour and later feedback (§8.3).

## 2. Byte 0 (W1, W18)

*Decided.*

| Value | Packet | Header |
|---|---|---|
| `0x40`, `0x41` | Data, key phase 0 or 1 | short |
| `0x42`, `0x43` | Disconnect, key phase 0 or 1 | short |
| `0x50` | ConnectRequest | long |
| `0x51` | CookieReply | long |
| `0x52` | Challenge | long |
| `0x53` | ChallengeResponse | long |
| `0x54` | Refuse | long |
| every other value | reserved: IGNORED as `wrong_type` (handshake.md B.7) | — |

- **Why a nibble per form.** An XDP prefilter (SPEC §4.4) needs version, type and the CID at fixed offsets. The high nibble says "wire v2" and the form; the low bits say the type and, for a short header, the key phase. A prefilter then passes a datagram with one table lookup on byte 0 and a length check, and reads the CID at offset 1 (short) or 5 (Challenge, ChallengeResponse).
- **Why not v1's values.** v1 uses 0–4 and reserves 5–255, IGNORING them. Choosing v2 values outside 0–4, and reserving 0–4 in v2, makes each version's packets a clean `wrong_type` drop at the other's receiver, so a mis-pointed client fails loudly in the counters, never as a misparse.
- **Why no version field in the short header.** A `u32 protocolId` on every Data packet costs 4 B against a 9.45 B allowance. The short header needs none: `protocolId` is bound into every traffic key (handshake.md B.4 `ctx`), so a packet of another protocol fails the AEAD, and the listener fixes the wire version (PLAN §1: "the M2 server binds only v2 listeners"). QUIC omits the version from its short header for the same reason. Long headers keep `u32 protocolId` at offset 1, as v1's ConnectRequest did.
- **`protocolId`** is `appId << 16 | 2`; the test harness uses `0x4d500002` (v1's convention, PROTOCOL › Versioning). A later wire version takes the next free nibbles (`0x6`, `0x7`).
- **Alternative rejected:** QUIC's bit layout (a form bit, a fixed bit, reserved bits, a 2-bit packet-number length). It spends bits on a variable counter length this design does not need (W4) and on greasing, which matters for a protocol with independent implementations on the open internet; netcore's two implementations are differential-tested against each other.

## 3. The short header (W2, W3, W4, W19)

```
Data, Disconnect   u8 byte0 | 8B CID | u16 counter | ciphertext | 16B tag        (sealed profile)
                   u8 byte0 | 8B CID | u16 counter | plaintext                   (transport-secured profile)
```

- **CID** (handshake.md §2.6): 8 bytes, the server's, opaque to the client, at offset 1. SPEC §4.4 fixes the length; nothing here revisits it.
- **Key phase** (W3): bit 0 of byte 0, the phase's parity (handshake.md B.8). Byte 0 is in the AAD, so the bit is authenticated; a receiver selects the key by B.8's rule over the reconstructed counter. On the transport-secured profile there is no key update and the bit is always 0; a 1 is IGNORED (`phase`).
- **AAD** = the 11 cleartext header bytes (handshake.md K8: every cleartext byte before the ciphertext). The nonce is `0⁴ ‖ u64le counter` over the **full reconstructed** counter, so the AEAD binds all 64 bits even though the wire carries 16.

### 3.1 The counter encoding (W4, K1)

Rationale only; the rule is docs/PROTOCOL.md › Wire v2 › P.10, which wins where they differ.

*Decided:* the wire carries `counter mod 2¹⁶`. The receiver reconstructs the full counter against H + 1, H being the highest counter its one replay window has committed (handshake.md B.5), as QUIC reconstructs packet numbers (RFC 9000 Appendix A.3):

Moved to docs/PROTOCOL.md › P.10 at the M2 contracts freeze; this document keeps the rationale.

- **Always H to reconstruct against.** Both ends commit a counter in the handshake before any short-header packet can be accepted: the client the Challenge's 0, the server the accepted ChallengeResponse's. So no short-header packet arrives with an empty window.
- **The sender's bound** (S2 v2, Part B.6): an endpoint MUST NOT seal a counter at or above `acked` + 2¹⁵, `acked` being the highest of its own counters the peer has acknowledged (its first counter of the attempt until then). The receiver acknowledged only counters it committed, so H ≥ `acked`, and every counter a conforming sender seals lies below H + 1 + 2¹⁵: inside the reconstruction window. A counter below H − 255 fails the replay window whatever it reconstructs to. Under the bound reconstruction is exact; an attacker's packet that reconstructs wrongly fails the AEAD, which counts toward the integrity limit like any forgery.
- **R20 (handshake.md):** the window covers 2¹⁶ ≥ 2W = 512 counters, so every counter the replay window can still accept reconstructs unambiguously, in any key phase.
- **Why 16 bits, fixed.** 8 bits cover 256 counters, below R20's 512. More than 16 are never needed under the sender's bound, which W6's ping rule keeps from stalling (§4.2), and a fixed width costs no length bits in byte 0 and no branch in the decoder. **Alternative rejected:** QUIC's 1–4-byte length. Its 1-byte form breaks R20; its 3- and 4-byte forms buy nothing under S2.
- **`COUNTER_LIMIT` = 2⁵³** (handshake.md B.5 names it; v1's bound). Counters continue across key updates (handshake.md §2.9), so the limit bounds the sequence, not a key. 2⁵³ keeps every counter exact in a TypeScript number and keeps v1's Kani window proofs' domain (X5e re-runs them because the reconstruction step is new).

### 3.2 No header protection (W19)

*Decided:* the counter and key-phase bit are cleartext. QUIC masks them so that an observer cannot count packets or see key updates. Here the CID is cleartext and fixed for the connection's life (linkability accepted, SPEC §9.5), so an observer already counts a connection's packets; masking would cost a cipher call and a sample per packet on both ends, and the decoders and vectors that go with it, for no property the threat model asks for. **Alternative rejected:** RFC 9001 §5.4 header protection.

## 4. The reliability layer in v2

### 4.1 The sequence number is the counter (W5)

*Decided.* v1's Data plaintext begins `u16 seq | u16 ack | u32 ackBits`. In v2 it begins `u16 ack | u32 ackBits`, and a packet's sequence number is its reconstructed counter.

- **Why it is sound.** v1 already gives every Data packet a fresh counter and a fresh seq, each incrementing by one; the only difference is that counters also number the handshake packets and Disconnect. v1's sequence model is written over `seq` with `diff16`; v2 runs it unchanged over `counter mod 2¹⁶`, with three restatements (Part B.5):
  - S1 becomes "a Data packet's seq is its counter": gaps (a ChallengeResponse, a Disconnect) look like lost packets, which the model already handles;
  - S2's 2¹⁵ bound is stated over counters and **is** the reconstruction bound of §3.1, so one rule serves both;
  - the receive state starts at the handshake: `remoteSeq` = the counter of the handshake packet the receiver committed (the client the Challenge's 0, the server the accepted ChallengeResponse's), so every ack names a real packet, and v1's "0 is never a seq" special case goes.
  v1's `diff16` argument holds verbatim: a received seq is less than 256 behind `remoteSeq` (the window) and less than 2¹⁵ ahead (S2).
- **What it buys:** 2 B per packet, every packet, both directions. With it the v2 header costs exactly v1's 33 bytes (§8.1).
- **Alternative rejected:** keep `u16 seq`. It costs 2 B per packet (§8.3, "alt: u16 seq kept") and a second bound (seq against `acked`, counter against H) that the two implementations must keep consistent. QUIC numbers packets once, for both the AEAD and acknowledgements, for the same reason.

### 4.2 Ack-eliciting packets (W6; M2SPIKE-ACK)

*Decided* (RFC 9000 §13.2.1). A packet is **ack-eliciting** if it carries a message of kind 0, 1, 2, 4, 5 or 6. A packet with an empty body, or only padding and extensions, is not. S7 v2 (Part B.6):
- an endpoint MUST send an authenticated packet within 100 ms of receiving an **ack-eliciting** packet, and no later than after receiving 16 ack-eliciting packets since it last sent one;
- an endpoint that has sent no ack-eliciting packet for 100 ms makes its next packet ack-eliciting, with a ping (kind 4) if it has nothing else to send, and sends one at least every 100 ms while connected.

So an ack-only packet never makes an acknowledgement owed, and the v1 ping-pong (M2SPIKE-ACK: two idle endpoints acknowledging each other's acknowledgements once per round trip, 25 packets a second each way at RTT 40 ms) cannot happen: an idle connection sends **10 packets a second each way**, one ping each 100 ms, the peer's ack riding its own ping. The ping rule also keeps `acked` advancing for an endpoint whose traffic is otherwise ack-only (a receive-only replication client), so S2 never closes a healthy connection.

- **What it changes in the binding sessions: nothing upward.** Every binding direction carries data at 30 Hz or more, so its packets are still sent at each flush; the rule only removes packets. The budget (§8) keeps the record's packet rates as the upper bound.
- **Alternative rejected:** making packets that carry only unreliable messages non-ack-eliciting too. That would drop L32's upstream ack-only packets (25% of them) and R32's downstream ones (50%), but the circuit breaker (SPEC §4.8: "lost feedback counts as loss") and the RTT estimator read acknowledgements of exactly that traffic, and M2-WP10 derives the breaker's thresholds from them. A sender may still delay an ack to piggyback it on data within S7's 100 ms; that is conformance scope, and the budget does not count on it.

### 4.3 New kinds (W7; handshake.md R19)

| Kind | Name | Body | Ack-eliciting |
|---|---|---|---|
| 0, 1, 2 | as v1 | as v1 | yes |
| 3 | padding | none: every remaining plaintext byte is zero, and it is the packet's last message | no |
| 4 | ping | none | yes |
| 5 | path challenge | 8 bytes | yes |
| 6 | path response | 8 bytes | yes |
| 7–`0x3F` | reserved | — | FATAL |
| `0x40`–`0xFF` | extension range (§4.4) | `varBytes` | no |

- **Padding** lets the padded path challenge, the padded path response and the client's first packet on a new path reach `MAX_DATAGRAM` exactly (handshake.md §2.8, B.9; R19). A non-zero padding byte is FATAL (`padding`), so padding is canonical and cannot carry a covert field. **Alternative rejected:** padding as an unreliable message with a dummy payload; it would reach the model layer, where an empty or unknown first byte is FATAL.
- **Path challenge and response** are their own kinds, never inside a reliable fragment: B.9's rule that a challenge's bytes go only to the address they validate, never through the reliable channel, then holds by construction (proverif.md M10 assumes it).
- **Unvalidated paths** (review C). Draft 0.1 let three sends escape handshake.md B.9's 3× and size caps: a spoofed empty Data packet moved the path and then drew three 29-byte Disconnects (87 B against an 81 B budget); an unpadded 42-byte path challenge from a spoofed source obliged a 1,200-byte padded response (28.6×); and S7's 100 ms ping MUST met the 3× MUST NOT with no precedence. So, decided:
  - a path challenge travels server to client only and a path response client to server only (only the client migrates and only the server challenges, handshake.md §2.8; the ProVerif model seals them so, `ty_pchal` under s2c and `ty_presp` under c2s); the wrong direction is FATAL (`path`);
  - kind 5 or 6 in a datagram smaller than `MAX_DATAGRAM`, or on a transport-secured connection (no path layer there), is FATAL (`path`), so an unpadded challenge never obliges a padded answer;
  - only an ACCEPTED packet moves the path (B.7 step 15, after every check), so a packet that ends FATAL closes toward the path already in use, and its Disconnects never reach the spoofed address;
  - B.9's caps bind **every** send on an unvalidated path, Disconnect, ping and path response included (S13): an obligation they do not cover (S7's ping, S12's answer, a Disconnect copy) is skipped and counted (`path_budget`). The caps win because amplification is an attack on a third party, and a skipped ping or Disconnect copy costs only liveness, which the inactivity timeout already backstops.
  - **Alternatives rejected:** a counted drop instead of FATAL for a misdirected or under-padded path frame: a conforming peer never sends one, and a FATAL removes behaviours, so it cannot add an attack (the review skeptic, against proverif.md M10); letting S7 win over the 3× cap: it reopens the amplification.

### 4.4 The extension range, ECN and ack_delay (W8, W9)

*Decided* (SPEC §4.4). Kinds `0x40`–`0xFF` are `u8 kind ‖ varBytes body` (body at most 255 bytes). A receiver skips an unknown one, and counts it (`extension_skipped`); a known one whose body is not canonical is FATAL (`extension`). Extension kinds are **never** ack-eliciting: a receiver cannot know whether an unknown one wanted an ack, so the rule is the same for all, and a sender that needs an ack adds a ping. Adding a kind does not bump `protocolId`.

| Kind | Name | Body | Rate cap (sender) |
|---|---|---|---|
| `0x40` | ECN counts | `varU ect0 ‖ varU ect1 ‖ varU ce`: the packets received on this connection with each codepoint, mod 2³² | at most one packet per 100 ms carries it; sent when a count has changed, and repeated in the next allowed packet until a packet carrying the current counts is acknowledged |
| `0x41` | ack_delay | `varU delay` in units of 8 µs, at most 12,500 (100 ms, S7's bound): the time from receiving the packet this packet's `ack` names to sealing this one | at most one packet per 100 ms |

- **Why extensions and not core kinds.** Both are advisory feedback for M6's controller (SPEC §4.8); a receiver that ignored them would lose nothing normative. The length byte is the price, paid only when one is sent. M6 can add a finer feedback kind (L4S wants CE reported every round trip) without a new `protocolId`.
- **Why rate caps.** Both are per-packet fields in QUIC. Here a per-packet field would take most of the margin: ack_delay on every packet is 4 B and ECN counts up to 11 B, against L32's 9.45. Capped at 10 a second, they cost at most 0.67 B and 1.83 B per packet at 60 packets a second, which §8.3 carries in the committed worst case. Counts are cumulative, so coalescing loses nothing.
- **What M2 sends.** Every endpoint sends Not-ECT until M6 (SPEC §4.8), so its peer's counts stay zero and are never sent; a path that remarks Not-ECT packets (RFC 3168 forbids it; the K9 spike could not test bleaching on real paths) makes them flow at the cap. The reference senders do not send ack_delay in M2; RTO_b's bound already counts the receiver's flush interval (SPEC §5). A receiver MAY subtract a received ack_delay from an RTT sample only while the result stays at or above the connection's smallest RTT sample (RFC 9002 §5.3).
- **Alternative rejected:** ECN counts on every packet, as QUIC's ACK_ECN does: over budget (above), and pointless while everything is Not-ECT.
- **Receive rules** (review D; each is a place two implementations would otherwise split, which breaks the differential fuzzing §7.1 relies on):
  - extensions are **parsed and validated in every packet** that reaches the body parse, and **applied only from the newest** (B.4), as acknowledgements are: a malformed extension on a reordered packet still closes, and an older packet's counts or delay never overwrite newer ones;
  - a body over 255 bytes, known kind or unknown, is FATAL (`extension`): the bound is the grammar's, not a kind's;
  - a known kind twice in one packet is FATAL (`extension`): last-wins and first-wins would each be someone's reading;
  - a value outside a kind's range (an ack_delay above 12,500) is FATAL (`extension`). A sender whose delay would exceed 12,500 (it can, after a non-eliciting packet) omits the extension: it never clamps;
  - each count's increment is (new − old) mod 2³² against the last applied count; an increment above 2³¹ in any codepoint is a decrease (mod-2³² arithmetic would otherwise read it as up to 4.29 × 10⁹ new marks, and then freeze every later true count as "below"; V5, verification): the extension is ignored, none of its counts applied, and counted (`ecn_decrease`);
  - an increment that would make the counts' total exceed the packets this endpoint has sent on the connection (its newest counter + 1) is FATAL (`extension`): the peer cannot have received more packets than were sent, so it is a malformed count, not a measurement. (The seat's wording, "larger than the packets received since the last applied count", read as this cumulative bound: the receiver of the counts knows what it sent, not when the peer received it.);
  - S11 is a sender rule. A receiver that sees a feedback extension more than once in 100 ms counts it (`feedback_rate`) and applies it: a timer-dependent refusal would make the receive result depend on local timing (RX3).
  - **Alternatives rejected:** reading extensions only from the newest packet (draft review's first proposal): a malformed one on a reordered packet would then escape FATAL in one implementation and not the other; clamping ack_delay at 12,500 (a silent fallback).

### 4.4a The receive-window guarantee (W21; M2-WP10 handoff W1)

*Decided.* M2-WP10 (`resilience.md` §2.2) has each receiver buffer every fragment below its next expected id + G, and each sender keep its fragments below its lowest unreleased id + G (S5's window becomes min(1,024, G)); a fragment at or past next expected + G is FATAL (`fragment_window`), as one past 1,024 is in v1. The sender must know G before it sends. v2 fixes both as protocol constants (B.9): **`G_c2s` = 16** (client to server: lockstep and replication clients send nothing reliable, so 16 fragments is a floor for future control messages) and **`G_s2c` = 1,024** (server to client, where a State is up to 1 MiB; v1's window).
- **Alternative rejected:** M2-WP10's recommendation, a session-parameter field in the token. The client cannot read the sealed token, which has no session parameters, and both models use the same values, so a field would carry a constant (the review skeptic). A later model that needs another G is a new `protocolId` or an extension.

### 4.5 The plaintext ceiling (W10; SPEC §4.4 Datagram size)

*Decided.* A connection keeps one carrier for life (handshake.md H2), so its ceiling is that carrier's:
- **UDP, sealed:** `MAX_DATAGRAM` − 11 (short header) − 16 (tag) = **1173** bytes of plaintext; less the 6-byte reliability header, a body of **1167** bytes, **v1's limit**. So C6's guaranteed chunk (1159 bytes on UDP) and the R1 bound's c are unchanged.
- **WebTransport, transport-secured:** `HS_WT` − 11 = **1137** bytes of plaintext, a body of **1131** (handshake.md R14: derived from the protocol constant, never from a stack).

The receive limit is the body ceiling of the connection's profile, checked at Data step 11 (Part B.7), a protocol constant per profile (RX3 holds: the profile is fixed by the listener, never by local configuration).

## 5. Disconnect: close reasons and fatal causes (W11; FUSEC-C8-RUST)

Rationale only; the rule is docs/PROTOCOL.md › Wire v2 › P.11, which wins where they differ.

*Decided.* Disconnect's plaintext is `varU reason`, then that reason's fields, then nothing. A reason the receiver does not know reads as a generic close, and the receiver ignores every byte after its `varU`, so later versions may add reasons with fields. A known reason whose fields are malformed still closes the connection (the packet authenticated); the receiver reports `close_malformed(reason)` and counts it. A Disconnect is sent three times (v1's SHOULD) and never acknowledged.

Moved to docs/PROTOCOL.md › P.11 at the M2 contracts freeze; this document keeps the rationale.

Moved to docs/PROTOCOL.md › P.11 at the M2 contracts freeze; this document keeps the rationale.

- **Receive details** (review K). An empty Disconnect plaintext, a known reason whose fields are malformed, and a reason the sender's role never sends (a client's `superseded`, a server's `incompatible`) each close the connection and are reported as `close_malformed(reason)` and counted; the receiver never acts on them as their reason. An unknown sub-code (`exhausted`'s `which`, `protocol_violation`'s cause) is a generic close of its known reason.
- **Model-originated reasons** (review H). `too_slow`, `resync_timeout`, `nondeterminism`, `sim_fault`, `sim_culprit`, `incompatible`, `exhausted` (3) and `exhausted` (4, `tick_window`) start in a model, which C13 today can only end with a bare `disconnect`. R9 asks C13v2 for a close request that carries a §5 reason; a model's `Fatal` maps to `protocol_violation` (`model`).
- **Why the cause on the wire.** Interop failures between TS and Rust, and between versions, are diagnosed from the side that did not fail. It reveals only which check the peer's own packet failed, to the connection's own peer, once per connection: no oracle.
- **The SPEC §7 M2 auto-rejoin list** (`superseded`, `too_slow`, `congestion`, `incompatible`, sim-nondeterminism) is the "no" rows above, plus `closed`, `protocol_violation`, `key_update_violation`, `sim_culprit` (refused for the session anyway) and `application` (the title's call). `sim_fault` and `internal` end the session, not the player: the client may join another session through the backend (M2-WP10's split of `sim_fault`, review W2).
- **The Refuse reason list** stays a list of its own (handshake.md §5, review Z): *decided* as handshake.md proposed, 0 `incompatible`, 1 `allocation_unknown`, 2 `identity_refused`, 3 `rejoin_backoff` (with `varU retryAfterMs`), 4 `session_full`, 5 `server_full`.
- **Local outcomes** (`handshake_timeout`, `path_too_small`, an inactivity detected locally) are C7v2 `Closed` reasons, never sent.
- **Alternative rejected:** one list for Refuse and Disconnect. A Refuse answers an attempt that has no connection; mixing them would let a Disconnect carry `allocation_unknown`, which means nothing there.

## 6. Token fields (W12; handshake.md R3, R4)

Rationale only; the rule is docs/PROTOCOL.md › Wire v2 › P.12, which wins where they differ.

*Decided.* The sealed token's plaintext (handshake.md B.3: ChaCha20-Poly1305 under `EK[keyId]`):

Moved to docs/PROTOCOL.md › P.12 at the M2 contracts freeze; this document keeps the rationale.

- **`clientId` is gone** (handshake.md §2.7, R3): servers name connections by `ConnId` and players by `playerId`; a per-attempt ID served only v1's one-connection-per-clientId rule, which v2's supersede by identity replaces.
- **`TOKEN_SEALED` = 512** (handshake.md R3). The largest plaintext is 398 bytes (an address set of both families, 27; 256 bytes of userData), so 98 bytes stay free for fields a later `protocolId` may add, and `CR_MIN` = 618 fits both handshake sizes. The decoder reads `suite` as a `u8` and does not judge it: handshake.md B.7 step 12 refuses a suite other than 1 or 2 as `unknown_suite` (review J: draft 0.1 had the decoder refuse it, which surfaced at step 10 as `token_malformed` and left step 12's reason unreachable). The decoder rejects (`token_malformed`) a malformed address set (handshake.md B.2), userData over 256, and a non-zero padding byte.
- **`simId`** is 32 bytes, the full SHA-256 digest of SPEC §4.12's manifest (lockstep) or of the entity schema and input codec (replication). **Alternative rejected:** a 16-byte truncation. It appears only in the token, State and Welcome, never in steady state, so 16 bytes would save nothing that matters, and M2-WP17's digest stays whole.

**The client token** (the backend's response, over hybrid TLS):

Moved to docs/PROTOCOL.md › P.12 at the M2 contracts freeze; this document keeps the rationale.

- Entries are in the backend's order of preference; each has its own address set, key ID, nonce, sealed token, suite and `K_tok` (handshake.md §1.3, R4). The client uses the entry's suite to send a zero share or not (handshake.md §2.2). Decoders check `protocolId` first, then refuse, each with its own typed error (review J): n outside 1..4 (`entry_count`); a suite other than 1 or 2 (`suite`: the client must know whether to send a zero share); two entries whose address sets share any address (`address_overlap`: a stricter rule than equal sets, since one listener's address in two entries would send one attempt's request to two servers' records); two entries with equal `K_tok` (`duplicate_key`: any listed server could then impersonate the client to the others, handshake.md §1.3); and trailing bytes (`trailing`).
- **Why at most 4.** A failover list longer than a few servers has no use a single attempt can make, and the decoder needs a bound. **Alternative rejected:** v1's `varU n` with no stated maximum.

## 7. Model messages in v2

The first-byte ranges and values are v1's (`0x10`–`0x12`, `0x20`–`0x22`; `0x30`–`0x3F` reserved); the connection's `protocolId` selects the grammar. Primitive encodings are v1's.

### 7.1 Canonical-only decoders (W13; K7, E9)

Rationale only; the rule is docs/PROTOCOL.md › Wire v2 › P.13, which wins where they differ.

*Decided.* Every v2 model decoder accepts exactly the bytes its canonical encoder produces; any other is FATAL (`protocol_violation`, cause `model`). A fuzzed decoder's accepted inputs then re-encode byte for byte, which the v2 round-trip properties assert. The v1 leniencies this removes, each a reject in v2:
- **Runs and rows** (E9): a set mask bit on an item equal to its reference (the previous item in a run; the previous row's item in a row after the first).
- **Snapshot:** a set field bit whose delta is 0; an update that is not new and whose field mask is empty; `isNew` on an entity the reference world holds with the same type; an update id repeated within one snapshot; an id both despawned and updated in one snapshot (the server diffs one world against another, so an id is either gone or present); a despawn of an entity the reference world does not hold; a world that would exceed `maxWorldEntities` (§7.3).
- **Why.** A lenient decoder accepts many encodings of one value, so differential fuzzing cannot tell a decoder bug from a leniency, and every leniency is a place where TS and Rust can disagree silently. v1 keeps its leniencies, labelled by M2-WP16's PROTOCOL erratum (SPEC §7 M2; this list is its input).

### 7.2 Lockstep (W14, W15)

Rationale only; the rule is docs/PROTOCOL.md › Wire v2 › P.8, which wins where they differ.

Moved to docs/PROTOCOL.md › P.8 at the M2 contracts freeze; this document keeps the rationale.

- **The session ticks in Inputs are 16 bits** (W22; the seat's ruling after review B). v1's `confirmedTick+1`, `startTick` and `hashTick` are `varU`s of the session tick, so they grow with the session: 3 bytes each past tick 16,383 (273 s at 60 Hz), 4 past 2²¹ (9.7 h), 5 past 2²⁸. On L32's upstream, where the budget binds, that left the budget true only for sessions under 9.7 h, a silent limit. v2 sends each tick's low 16 bits, mirroring W20, and the server reconstructs it against its commit head T: the value congruent to it modulo 2¹⁶ in [T − 2¹⁵, T + 2¹⁵); a result below 0 is FATAL (`model`). `confirmedTick`'s presence (v1's `+1` encoding of −1) folds into `count`, as W20 folds `hasAck`: `count × 2 + 1` ≤ 65 stays 1 byte. In the record's range v2 spends exactly v1's bytes (count 1, start 2, confirmed 2; hashTick 2), and at any session length no more.
- **Why the window is sound, and what enforces it.** Every tick a conforming client sends lies in [T − history, T + `maxLeadTicks`]: its confirmed tick is a tick the server committed and it has not fallen out of history, its inputs are no further ahead than `maxLeadTicks` (beyond is rejected, v1), and its hash ticks are confirmed ones. So v2 bounds both lockstep parameters at 2¹⁴ ticks (a v2 configuration limit: v1's port allows 2¹⁶; R5), and the server closes a connection with `exhausted` (4, `tick_window`) when its commit head passes 2¹⁴ ticks beyond the newest `confirmedTick` it has applied from that client, or, before it has applied one (a client that never sets `hasConfirmed`, or whose every Inputs is from an older epoch), beyond the tick the client joined at (V3, verification: draft 0.2 left that reference unstated, so one implementation could measure from 0 and close while another never closed), so a client that stalls past the window is closed, typed, before its ticks could reconstruct wrongly. It is never reached by a client that history and resync keep within 1,024 ticks (L32), and a client that stops sending at all meets the inactivity close (5 s) first.
- **Alternatives rejected:** (a) keeping the `varU`s with a stated maximum session length (the silent limit above); (b) ticks relative to `confirmedTick` (start and hash as small offsets from it): one absolute anchor still grows with the session; (c) 16 bits reconstructed against the client's own last ack rather than the head: the server's head is what it holds for every client, with no per-client state to get wrong.

- **The epoch** (SPEC §4.4, §7 M2) is per connection: a start State carries 0, each resync State the previous State's epoch + 1. Inputs echo the epoch of the newest State the client has applied. The server ignores, and counts, the `confirmedTick` acknowledgement and the hash of an Inputs whose epoch is older than its newest State's for that connection; an epoch above it is FATAL (`model`). The inputs themselves are processed as in v1 (M2-WP15's resync rework may say more). A server closes with `exhausted` (3) rather than send epoch 2³¹.
- **Why the epoch shares a `varU` with `hasHash`.** v1 spends a whole byte on `bool hasHash`. Folding it into the epoch's `varU` (as Snapshot folds `isNew` into its mask) makes the epoch free while it is below 64, which every binding session is (no resyncs), and costs 1 B per Inputs up to epoch 8191. **Alternative rejected:** a separate `varU epoch` (+1 B per Inputs, 11% of the L32 allowance, for nothing).
- **Why no epoch in Confirm.** SPEC asks for it in State and Inputs only; Confirm rows carry absolute ticks, which a client after a resync filters against its State's tick. If M2-WP15 needs one, L32 downstream has 22.38 B per packet of allowance.
- **`simId`** in State: a client that does not run it closes with `incompatible` before stepping (SPEC §4.12). Every State carries it, a resync included (32 B per resync, a rare message).

### 7.3 Replication (W15, W16, W17, W20; FUSEC-V5)

Rationale only; the rule is docs/PROTOCOL.md › Wire v2 › P.8, which wins where they differ.

Moved to docs/PROTOCOL.md › P.8 at the M2 contracts freeze; this document keeps the rationale.

**The view run (W16; review A, B, I).** v1 sends one `varU floor(viewTick × 256)` per Input, applied to every input it carries. Its width grows with the world tick (3 bytes from tick 64, 4 from tick 8,192, 5 from tick 2²⁰), and it fits a `u32` only below 2²⁴ ticks, where TS silently clamps (FUSEC-V5). SPEC §4.4 asks for a view tick per input. Draft 0.1 sent each input's lag against a reference that moved with the carrying message, so redundant copies of one honest input fell outside its range after a snapshot loss, an ack jump of 2 or an early join, and were FATAL (review A). v2 now encodes each input's view so that **every copy decodes the same value**:

Moved to docs/PROTOCOL.md › P.8 at the M2 contracts freeze; this document keeps the rationale.

- **Inputs without a view** (V1, verification). An input the client created before it held any snapshot has no view, and that is fixed when the input is created, as a view is: every copy of it, including copies sent after the first snapshot arrives, carries it as viewless. Such inputs are the oldest k of a run (once a snapshot is held every later input has a view), so the run says `hasViewless` in the mask's low bit and k after it, and the anchor and deltas cover the newest n − k inputs only (no mask bit at or above n − k − 1). In steady state `hasViewless` is 0, so it costs nothing: the mask's `varU` stays 1 byte at 0, and at the steady rule's bound (bits up to 14) 3 bytes, as before. An Input with `hasAck` = 0 carries no view run, and all its inputs are viewless by the same rule. The server treats a viewless input's view as its floor (no rewind beyond what the floor allows) and counts it (`view_none`); it is never FATAL. Draft 0.2's first version left the viewless rule unstated, so the first copy to arrive decided whether an input had a view, and TS and Rust could split. **Alternative rejected:** a missing view taken as the input's own tick (the verifier's suggestion): it claims a rewind of zero, which is a value the client never sent; the floor is SPEC §4.5's own default for a claim the server will not trust.
- **Same in every copy.** The anchor is the newest input's, and each d is a fixed property of a pair of adjacent inputs, so an input decodes to the view it was created with whichever message carries it and whatever the ack did in between. There is no per-input range check left to fail.
- **A steady client is a mask and one anchor.** A client whose claimed view advances exactly one tick per input has every d = 0: mask 0 (1 byte) and a `varI` anchor (2 bytes while |anchor| < 32 ticks, as in the record; 3 bytes up to the cap), 3 bytes, v1's cost in the record's range and less than v1's after tick 8,192. The mask covers the deltas only, indexed back from the newest input, with the anchor implicit: an anchor bit in the mask would put bit n − 1 in it, and at C2's depth that alone is a 3-byte mask, +2 B per packet in steady state (the review skeptic's arithmetic).
- **The client never clamps.** The anchor is signed, so a view after the newest snapshot (extrapolation) or long before it (a stall) is encodable as it is. The only FATAL is an encoding error: an anchor or a delta of magnitude 2²⁰ or more (4,096 ticks, 68 s at 60 Hz: a fixed width cap that keeps each in 3 bytes), a mask bit at or above n − 1, or a set bit whose d is 0 (§7.1). A conforming client never reaches the cap: under the steady rule its claim is its command tick less its interpolation delay, so the anchor is its lead plus its latency plus that delay plus the age of its newest snapshot, and the snapshot-stall close below bounds that age at 5 s (300 ticks at 60 Hz), far inside the cap's 4,096 ticks. (Draft 0.2's first version leaned on the inactivity close here, which the server's S7 pings keep from firing while snapshots stall: verification V2.)
- **The server clamps, and counts** (SPEC §4.5): per input, a view after its tick × 256 is replaced by it (`view_future`), and a view older than the floor or than `maxRewindTicks` before its tick is replaced by that bound (`view_bounded`). The server stores the result as a `u64` (review I: C14's `InputContext` and C15's `InputMsg` widen, R5); the decoder works in `i64`. `maxRewindTicks` is the server's alone, so Welcome no longer carries it.
- **The steady rule (normative; review B).** A client's claimed view advances by exactly 256 per input (every d = 0), except when its interpolation delay changes, which it does at most once in any 16 consecutive inputs; a clock correction counts as a delay change. So a run holds at most one non-zero d, and §8.1's `view.change` row is a true bound. A server that decodes a run with more than one non-zero d counts `view_unsteady`; it is never FATAL, because only the client's own upstream pays for it. Why normative: a view computed from snapshot arrival times (the record's `render_view_tick_256`, TS's renderer) changes on every input as soon as arrivals jitter, which costs 17–32 B per packet at C2's depth, 5.6–20.6 B over R32's **target** (review B); a rule a conforming client may break would not bound anything. The rule keeps 1/256-tick precision and asks M2-WP16 for one thing SPEC §4.5 already implies: the claimed view is the command tick less the interpolation delay, not a per-frame sample. M2-WP16 adds a DST check under arrival jitter (C15v2, R5).
- **Alternatives rejected:** (a) one absolute view per input (2–5 bytes each, × up to 16); (b) a per-packet view with a 64-bit width (fixes the width, not the per-input requirement); (c) views only for the newest few inputs (older copies would claim a different view from the original); (d) draft 0.1's lag against a message-dependent reference (review A); (e) views quantised to whole ticks (review B's other option): the steady rule bounds the cost without giving up sub-tick precision.

**The acknowledgement (W20; review B, uptime).** `ackSnapshotTick` is a *world* tick, so v1's `varU ackSnapshotTick+1` grows with the server's uptime, to 5 bytes at the `Tick` maximum, which put R32's committed worst below 0 (review B). v2 sends its low 16 bits and a presence bit folded into `count`, and the server reconstructs it against its own tick T, as W4 reconstructs counters: `ack = T − ((T − ackLow) mod 2¹⁶)`, the latest tick at or before T with those low bits. A result below 0, or `hasAck` before the server has a tick, is v1's `AckBeyondTick` (FATAL). An ack 2¹⁶ ticks (18 minutes) old names no snapshot the server still holds for anyone, so the window loses nothing; a reconstructed ack naming a snapshot the server did not send this client gives no baseline, as in v1. Cost: 2 bytes at any uptime, v1's 2 in the record's range; `count × 2 + hasAck` ≤ 33 stays 1 byte. **Alternative rejected:** budgeting the ack at 5 bytes, which leaves R32's committed worst at −0.81 B per packet.

**The snapshot-stall close** (V2, verification). A replication client that has applied no new snapshot (one whose tick exceeds its newest held) for 5,000 ms while connected, the first counted from Welcome, closes with `stalled` (§5, code 17). The server cannot see this, and the inactivity close does not fire on it (S7's pings refresh it), so without it a client whose snapshots stop while its inputs flow would carry an ever-older ack and, after 68 s, an anchor past the width cap: an honest client closed FATAL `model` and blamed for it. 5 s keeps the ack within 300 ticks of the server tick, far inside its 2¹⁶-tick reconstruction window and the anchor's 4,096-tick cap. **Alternative rejected:** reusing `inactivity` (code 1): it means "no authenticated packet", and a connection whose packets flow but whose snapshots do not is a different fault to diagnose.

**The ack's window, enforced** (V2). An ack is never reconstructed outside its window silently, with inputs or without (count 0): the server closes a replication connection with `exhausted` (4, `tick_window`) when its tick passes 2¹⁵ ticks beyond the newest ack it has applied from that client, or beyond the tick the client joined at before it has applied one. A conforming client, held within 5 s of the server by the stall close, never reaches it.

**`newestSeq`** (W20, extended after the seat's ruling) grows with the connection's life, so it too is 16 bits, reconstructed against the highest `newestSeq` the server has received on the connection (0 before the first): the value congruent to it modulo 2¹⁶ in [R − 2¹⁵, R + 2¹⁵), R that highest; a result below 0, or above `MAX_INPUT_SEQ`, is FATAL (`model`). A conforming client's Inputs are at most 256 packets old (the replay window) and at most 2¹⁵ inputs (9 minutes at 60 Hz) ahead: every packet a replication client sends carries an Input, so a gap in its Inputs is a gap in all its packets, which the inactivity close (5 s) does end. **Alternative rejected:** a stated maximum connection length (draft 0.2's first version).

**The world cap (W17; review G).** Welcome carries `maxWorldEntities`: the server never makes a client's world exceed it, and a Snapshot that would is FATAL (`model`). A client closes with `incompatible` at Welcome when `maxWorldEntities` exceeds its own per-world limit (C15's `ClientConfig.max_world_entities`, 8,192 by default); `ReplicationClient::new` already keeps `world_history × max_world_entities` within 2²⁰. **Alternative rejected:** a protocol constant; titles differ by orders of magnitude. The field stays per-session; M2-E23 makes 8,192 its ceiling for a v2 client.

## 8. The byte budget

### 8.1 Per-field sizes

Bytes per occurrence, IPv6, for the binding sessions' steady state. The scope is `packet` (every Data packet of both directions) or a model message (`L.Inputs`, `L.Confirm`, `R.Input`, `R.Snapshot`), which counts in a direction only where the record shows that message. A scenario other than `base` is a stressor added on top of `base` (§8.3). The test reads this table.

<!-- wire-v2-budget:fields -->
| Id | Field | Scope | Scenario | v1 B | v2 B | Count |
|---|---|---|---|---|---|---|
| ip | IPv6 and UDP headers | packet | base | 48 | 48 | per packet |
| hdr.byte0 | byte 0: type (v2: form, type and key phase) | packet | base | 1 | 1 | per packet |
| hdr.cid | connection ID | packet | base | 0 | 8 | per packet |
| hdr.counter | packet counter (v2: low 16 bits, W4) | packet | base | 8 | 2 | per packet |
| hdr.tag | Poly1305 tag | packet | base | 16 | 16 | per packet |
| rel.seq | reliability seq (v2: the counter, W5) | packet | base | 2 | 0 | per packet |
| rel.ack | reliability ack | packet | base | 2 | 2 | per packet |
| rel.ackbits | reliability ackBits | packet | base | 4 | 4 | per packet |
| l.count | Inputs `count` (v2: `count × 2 + hasConfirmed`) | L.Inputs | base | 1 | 1 | per message |
| l.confirmed | Inputs `confirmedTick+1` (v2: `u16 confirmedLow`, W22) | L.Inputs | base | 2 | 2 | per message |
| l.start | Inputs `startTick` (v2: `u16 startLow`) | L.Inputs | base | 2 | 2 | per message |
| l.hashtick | Inputs `hashTick` (v2: `u16 hashLow`) | L.Inputs | base | 2 | 2 | 2 per second |
| l.hash | Inputs: `bool hasHash` (v2: `varU epoch × 2 + hasHash`, epoch < 64) | L.Inputs | base | 1 | 1 | per message |
| r.seq | Input `newestSeq` (v2: `u16 newestSeqLow`, W20) | R.Input | base | 2 | 2 | per message |
| r.count | Input `count` (v2: `count × 2 + hasAck`) | R.Input | base | 1 | 1 | per message |
| r.ack | Input `ackSnapshotTick+1` (v2: `u16 ackLow`, W20) | R.Input | base | 2 | 2 | per message |
| r.view | Input: view tick (v2: view run, steady client, anchor within ±32 ticks) | R.Input | base | 3 | 3 | per message |
| uptime.l.confirm | Confirm's three tick fields at their maximum width (5 bytes each), any session length | L.Confirm | uptime | 6 | 15 | per message |
| uptime.r.snapshot | Snapshot `tick`, `baselineTick+1` and `lastProcessedInputSeq+1` at their maximum width (5 bytes each), any uptime or connection age (outside its 1,076-byte body budget) | R.Snapshot | uptime | 6 | 15 | per message |
| view.change | Input view run at the steady rule's bound: one non-zero delta, at the width cap (mask ≤ 3, anchor ≤ 3, delta ≤ 3) | R.Input | view | 3 | 9 | per message |
| ackdelay | ack_delay extension at its cap (kind, length, `varU` ≤ 12,500) | packet | ack_delay | 0 | 4 | 10 per second |
| ecn | ECN counts at their rate cap and maximum width (kind, length, three `varU` mod 2³²) | packet | ecn | 0 | 17 | 10 per second |
| epoch.max | Inputs `epoch × 2 + hasHash` at its maximum width (epoch below 2³¹, enforced by `exhausted` (3)) | L.Inputs | epoch | 1 | 5 | per message |
| alt.seq | the rejected alternative: keep `u16 seq` (§4.1) | packet | alt_seq16 | 0 | 2 | per packet |
<!-- /wire-v2-budget:fields -->

The header constants this table implies, which Part B uses and the test checks against it:

<!-- wire-v2-budget:constants -->
| Name | Value |
|---|---|
| MAX_DATAGRAM | 1200 |
| HS_WT | 1148 |
| SHORT_HEADER | 11 |
| TAG | 16 |
| RELIABILITY_HEADER | 6 |
| PLAINTEXT_UDP | 1173 |
| BODY_UDP | 1167 |
| PLAINTEXT_WT | 1137 |
| BODY_WT | 1131 |
<!-- /wire-v2-budget:constants -->

- The v1 column is the record's: 48 B of IP and UDP, 25 B sealed and 8 B of reliability header per datagram, which the test checks against every binding run's `bytes_by_layer`.
- `base` assumes what the record's runs are: ticks and sequence numbers below 16,384 (the record ends at tick 7,800; the test checks it), so v1's tick fields are 2 bytes and its view tick 3 (tick 64 to 8,191); no resync (epoch 0); a replication client that renders steadily, as the record's does (`netcore_dst::replication::render_view_tick_256`: a fixed delay and no arrival jitter), so its view run is a mask and one anchor, the anchor within ±32 ticks.
- **No length premise** (the seat's ruling after review B). Every field whose width grows with a session, a world's uptime or a connection's age is either 16 bits upstream (W20, W22) or budgeted at its maximum width in the `uptime`, `ecn` and `epoch` stressors. What remains is enforced, never assumed: the 16-bit windows by `exhausted` (4, `tick_window`), the inactivity close and the v2 limits on history and lead (§7.2, §7.3); the epoch below 2³¹ by `exhausted` (3); the view run's width cap by FATAL (`model`). The one conditional left is the steady rule, which is normative: a client that breaks it is counted (`view_unsteady`, never closed, as the seat ruled) and pays only in its own upstream bytes.
- Framing (kind and length bytes), the model fields not listed and the snapshot body are the same bytes in v1 and v2.

### 8.2 v2 bytes × packet rate against the target

Per session and direction: the record's largest per-client p99 1-second window over C1 and C2 and every seed (IPv6), plus each per-packet and per-message growth times the most packets any binding window held (a message is counted in every packet, the worst timing, M2WP5-LEAD), plus each per-second growth. That bounds v2's p99 window from above: v2 sends the same messages in the same packets, never more packets (W6 only removes them). "v2 B/packet" is that bound ÷ the packet rate; "v2 B/s" is it × the rate. The margin per packet is against the target; "allowance − Δ" is PLAN's budget, the 10% before rounding (bandwidth.md §1). `L32-u2` (clients stepping twice per tick, Inputs in every packet: M2WP5-LEAD's worst timing) is held to L32's target. The test generates this table.

<!-- wire-v2-budget:table -->
| Session | Dir | Packets/s | Max packets/window | v1 p99 (B/s) | Δ (B/packet) | v2 (B/packet) | v2 (B/s) | Target (B/s) | Margin (B/s) | Margin (B/packet) | Allowance (B/packet) | Allowance − Δ (B/packet) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| L32 | up | 60 | 61 | 5,668 | 0.00 | 94.47 | 5,668 | 6,250 | 582 | 9.70 | 9.45 | 9.45 |
| L32 | down | 60 | 60 | 13,425 | 0.00 | 223.75 | 13,425 | 14,875 | 1,450 | 24.17 | 22.38 | 22.38 |
| R32 | up | 60 | 60 | 5,816 | 0.00 | 96.93 | 5,816 | 6,500 | 684 | 11.40 | 9.69 | 9.69 |
| R32 | down | 60 | 60 | 37,467 | 0.00 | 624.45 | 37,467 | 41,250 | 3,783 | 63.05 | 62.45 | 62.45 |
| R64 | up | 60 | 60 | 5,816 | 0.00 | 96.93 | 5,816 | 6,500 | 684 | 11.40 | 9.69 | 9.69 |
| R64 | down | 60 | 60 | 37,461 | 0.00 | 624.35 | 37,461 | 41,250 | 3,789 | 63.15 | 62.44 | 62.44 |
| L32-u2 | up | 60 | 61 | 5,700 | 0.00 | 95.00 | 5,700 | 6,250 (L32) | 550 | 9.17 | — | — |
| L32-u2 | down | 60 | 60 | 13,340 | 0.00 | 222.33 | 13,340 | 14,875 (L32) | 1,535 | 25.58 | — | — |
<!-- /wire-v2-budget:table -->

**The exit criterion holds:** v2 bytes × packet rate ≤ the target in every binding session and direction, with the margins above (computed here; M2-WP20 asserts it under DST once v2 lands). K1 is met with its whole allowance to spare: **9.45 B per packet on L32 upstream** against PLAN's budget, 9.17 B against the target at the worst timing.

### 8.3 Sensitivity: what the margin is for

Each column adds one stressor to `base`, per §8.1's rows; "committed worst" adds every one of them at once (uptime, view, ack_delay, ecn and epoch), and the next column gives the same against the target itself. "alt: u16 seq kept" is the rejected alternative of §4.1, for comparison. Values are B per packet: allowance − Δ for the binding sessions, the target margin for `L32-u2`. The test generates this table and requires every committed-worst value, against the allowance and the target, to be at least 0.

<!-- wire-v2-budget:sensitivity -->
| Session | Dir | Basis | base | +uptime | +view | +ack_delay | +ecn | +epoch | committed worst | committed worst, target margin | alt: u16 seq kept |
|---|---|---|---|---|---|---|---|---|---|---|---|
| L32 | up | allowance | 9.45 | 9.45 | 9.45 | 8.78 | 6.61 | 5.45 | 1.95 | 2.13 | 7.45 |
| L32 | down | allowance | 22.38 | 13.38 | 22.38 | 21.71 | 19.54 | 22.38 | 9.88 | 11.67 | 20.38 |
| R32 | up | allowance | 9.69 | 9.69 | 3.69 | 9.03 | 6.86 | 9.69 | 0.19 | 1.90 | 7.69 |
| R32 | down | allowance | 62.45 | 53.45 | 62.45 | 61.78 | 59.61 | 62.45 | 49.95 | 50.55 | 60.45 |
| R64 | up | allowance | 9.69 | 9.69 | 3.69 | 9.03 | 6.86 | 9.69 | 0.19 | 1.90 | 7.69 |
| R64 | down | allowance | 62.44 | 53.44 | 62.44 | 61.77 | 59.60 | 62.44 | 49.94 | 50.65 | 60.44 |
| L32-u2 | up | target (L32) | 9.17 | 9.17 | 9.17 | 8.50 | 6.33 | 5.10 | 1.60 | 1.60 | 7.13 |
| L32-u2 | down | target (L32) | 25.58 | 16.58 | 25.58 | 24.92 | 22.75 | 25.58 | 13.08 | 13.08 | 23.58 |
<!-- /wire-v2-budget:sensitivity -->

- **uptime:** any session length, world uptime or connection age: the downstream tick and sequence fields (Confirm's three, the Snapshot's three) at their maximum width of 5 bytes. Upstream nothing grows: the lockstep Inputs' ticks (W22), the replication Input's ack and `newestSeq` (W20) are 16 bits and its view run is relative (W16), where v1's would have added 9 bytes per Inputs and 7 per Input at the maximum.
- **view:** a replication client at the steady rule's bound, one non-zero view delta per Input, with anchor and delta at the 3-byte width cap (§7.3).
- **ack_delay, ecn:** each at its rate cap (§4.4), ECN's counts at their maximum width.
- **epoch:** the resync epoch at its maximum width (5 bytes, epoch up to 2³¹ − 1).
- The smallest committed-worst margin is replication upstream, 0.19 B per packet against the allowance and 1.90 B against the target: the view run at its width cap (6 B), ECN at its maximum width (2.83 B) and ack_delay (0.67 B) all land on R32's 9.69 B. L32 upstream's is 1.95 B (2.13 B against the target): the epoch at its maximum width (4 B), ECN and ack_delay. With every length premise removed these are the margins for any session length; draft 0.2's first version had 2.19 B and 3.91 B under a stated 2²¹-tick premise, draft 0.1 1.19 B under a narrower worst case.

### 8.4 The test

`crates/netcore-dst/tests/wire_v2_budget.rs`, in the normal suite on both OSes:
- reads `docs/m2/baselines/bandwidth-v1.json` and §8.1's tables from this file;
- checks §8.1's premises against the record (v1 per-datagram layers; tick, sequence, ack and view-tick widths over the measured range; every binding message kind mapped);
- checks, per 1-second window, that no window holds more messages of a kind than the busiest window holds datagrams, which is what lets §8.2 count a per-message growth in every packet: the record keeps run totals only, so the test runs short L2, L2 twice-per-tick and R8×100 sessions at C1 and C2 through `netcore_dst::bandwidth::window_maxima` (review L; the property is per client), with its own positive controls on synthetic windows (2 of a kind in 1 packet; a meter that reads 1; V8);
- checks the constants add up from the field sizes, and that the grammars carry the same sizes: B.3's and B.5's lines, B.9's sizes, offsets and ceilings, every `u16` field in B.3, B.8 and §7 (`counterLow`, `ackLow`, `newestSeqLow`, `startLow`, `confirmedLow`, `hashLow`) and B.5's ack_delay range against its §8.1 row (review L, verification V8);
- pins every stressor row and its rate to a fixed list (S11's 10 per second for ECN counts and ack_delay), so deleting or weakening one fails even though the generated tables would follow it (V8);
- regenerates §8.2's and §8.3's tables and requires this file to carry them verbatim, so the tables cannot drift from the record or from the field sizes;
- requires every binding session's v2 bound to be within its target, every allowance − Δ to be at least 0, and every committed-worst value to be at least 0 against both the allowance and the target;
- positive controls: K1's naive v2 (the CID added, nothing paid for) and a 16-byte CID must each fail the committed worst case (a 16-byte CID alone keeps L32 upstream within its target and allowance, 1.57 and 1.45 B per packet, both generated by the test; review L aligned the control with this text, verification V7 corrected the first figure), and a changed field size must change the generated tables.

M2-WP20 later asserts the same targets against v2's measured wire bytes under DST (X8b); this test is the design-time half.

## 9. The erratum candidates owned here

- **M2SPIKE-ACK** (v2 rule): addressed by W6. Ack-only packets are not ack-eliciting; the ping rule keeps liveness, RTT samples and S2 advancing; an idle connection sends 10 packets a second each way, not 25. C6v2 rows and a DST test that two idle peers send only pings are reported to their owners (§11). v1 is frozen and keeps the behaviour.
- **M2WP5-LEAD** (budget impact): addressed by budgeting against the worst timing. §8.2 counts every per-message growth in every packet (an Inputs in each, the timing that removes the cycle), and carries `L32-u2` against L32's target: 9.17 B per packet of margin, 1.60 B at the committed worst. Because v2 adds nothing to an Inputs in steady state (W14), the cycle's timing changes v2's growth by nothing. The cycle's effect on commit lateness stays M2-WP15's.
- **FUSEC-V5** (view-tick width): fixed by W16 and W20. Views are encoded relative to the acknowledged snapshot, whose own 16 bits are reconstructed against the server tick, so no upstream field's width depends on the world tick; the server holds views as `u64` (R5) and clamps them only as SPEC §4.5 says, counting each.
- **M2WP5-TS-PHASE** (owner "M2-WP8 or the next bandwidth record"): **not addressed here.** It is a TS harness change (per-client step offsets in `ts/test/bandwidth/cross-check.ts`) that moves no v2 byte and no number in this budget, which reads only the Rust record. It belongs with the next bandwidth record, which v2's own record (M2-WP20) will be.
- **IDEA-SVD** (an M2-WP8 candidate): **not adopted.** It targets replication payload, which the record shows does not bind: the snapshot is filled to its byte budget in every binding session, so better coding would raise fidelity, not lower bandwidth, and upstream (where the budget binds) is 87–91% header. Reconsider with M6's adaptive budget.

## 10. What this changes in the ProVerif model's messages

handshake.md §8 and proverif.md model the handshake, Data packets as `(ty_data, cid, counter, AEAD)` with the AAD `(ty_data, cid, counter)`, and the path challenge and response as tagged plaintexts. None of this document's choices changes a modelled message's meaning or an assumption a query rests on, so the model is not edited and need not be re-run:

- **Byte-0 values (W1):** the model's type constants are abstract.
- **The truncated counter (W4):** the AAD carries the low 16 bits, the nonce the full counter. The model's AAD carries the full counter, but an AEAD under a different nonce fails, so the binding is the same; counters are constants in the model (proverif.md §4), and the replay and reconstruction rules were never modelled.
- **The key-phase bit (W3)** is in byte 0 and so in the AAD; the model's key-update branch (query 6) is about the chain, not the bit.
- **Path challenge and response as reliability kinds (W7)** in a plaintext that may carry other messages and padding: the kinds tag them injectively, as the model's `ty_pchal` and `ty_presp` do, and other messages never carry a challenge's bytes. B.9's rule (proverif.md M10's assumption) holds by construction: a path challenge is never inside a reliable fragment.
- **Draft 0.2's path rules (review C):** a path challenge only server to client and a response only client to server is what the model already does (`ty_pchal` sealed under s2c, `ty_presp` under c2s); making the other direction, an under-padded frame or a path frame on transport-secured FATAL removes behaviours and cannot add an attack; moving the path only on ACCEPT is below the model's abstraction. M10's assumption is strengthened, not changed.
- **The seq merged into the counter (W5), ack-eliciting (W6), extensions, Disconnect reasons:** the reliability layer and Disconnect are not modelled.
- **The token plaintext (W12):** the model's token is `(suite, address, K_tok, identity, flag)`. v2 adds the allocation ID, `simId`, userData and padding, which no query reads, and drops `clientId`, which the model never had. `K_tok`'s secrecy and the identity's binding are unchanged.
- **Refuse codes:** the model's reason is an abstract constant (query 5).

## 11. Open items and changes for other owners

**Maintainer** (intent, priority, risk or policy): none. Every choice above is engineering, decided, and open to veto.

**Reported, not made** (each for its owner):
- **R1, handshake.md (M2-WP7) and Part B there:** byte-0 values `0x50`–`0x54` (W1); `TOKEN_SEALED` = 512 and the token fields (W12); the Refuse codes as proposed; `COUNTER_LIMIT` = 2⁵³; the truncated counter's 16-bit window satisfies R20; B.7's state gate reads "a reserved byte-0 value" as every value outside §2's table, v1's 0–4 included. *Made in draft 0.2, by the seat's authorization:* handshake.md §2.8, §6 T3 and B.9 now carry review E's `H_before` and review C's ACCEPT-only path change, every-send caps and one-way, padded path frames.
- **R2, C6v2 (M2-WP9, M2-WP10):** S1, S2 and S7 as Part B.6 restates them (seq = counter; S2 over counters; ack-eliciting; the 100 ms ping); rows for padding, ping and the extension rate caps; the chunk size stays 1159 on UDP and is 1123 on WebTransport (body 1131 − 8); M2SPIKE-ACK's DST test (two idle peers send only pings, 10 a second each way).
- **R3, C7v2 (M2-WP9, M2-WP14):** `disconnect` takes a §5 reason; `Closed` carries the peer's reason and cause, or `close_malformed`; the typed fatal cause of §5 (FUSEC-C8-RUST); the IGNORE reasons of B.7, of which `stale` and `path_unmatched` are new and the rest v1's codes (`verify_budget`, `replayed`, `forged`, `internal`, `post_auth_limited`) or handshake.md's (`counter`, `phase`); the counters `path_budget`, `extension_skipped`, `ecn_decrease`, `feedback_rate`, `view_future`, `view_bounded`, `view_unsteady`, `view_none` and `close_malformed`. `padding` is a fatal cause (§5), not a drop reason (draft 0.1 listed it as both; review K).
- **R4, C8v2 and C9v2 (M2-WP9, M2-WP21; review O):** vector and trace categories, each reject with its positive control:
  - **counter reconstruction:** the 2¹⁵ boundary on both sides, a 2¹⁶ wrap, the same wrap combined with a key-phase change, and a value at `COUNTER_LIMIT`;
  - **reliability plaintext:** each new kind; each extension; an unknown extension skipped and counted; an extension body of 256 bytes, known and unknown (FATAL); a known extension twice in one packet (FATAL); ack_delay 12,501 (FATAL); an ECN decrease (ignored, `ecn_decrease`), and a jump from 5 to 2³² − 1, which is a decrease too (V5); ECN counts totalling one more than the packets sent (FATAL `extension`) with their control at exactly the packets sent; a packet carrying only extensions and padding leaves no acknowledgement owed;
  - **path frames (review C):** a path challenge or response in a 1,199-byte datagram (FATAL `path`); each in the wrong direction (FATAL `path`); each on transport-secured (FATAL `path`); and the step reorder: an authenticated packet from a new source that ends FATAL leaves the path where it was and sends nothing to the new source, while the same packet made valid moves it;
  - **Disconnect:** each known reason; an unknown reason with a tail; a malformed known reason; an empty plaintext; a role-impossible reason; an unknown sub-code;
  - **tokens (review J):** the token plaintext with suite 0 and 3 (decoded, then refused at step 12 as `unknown_suite`); the client token with n = 0 and n = 5, a bad suite, overlapping address sets and duplicate `K_tok`, each its typed error;
  - **the replication Input in the view-run encoding (review A, O):** a steady run (mask 0); a snapshot stall in which the client's render extrapolates past its ack (negative anchor, accepted; every copy decodes the same views); an ack jump of +2 between two copies of one input (same views decoded); an early join, ack 2 with 5 pending inputs (views decode, and the server clamps and counts what precedes tick 0); a run with two non-zero deltas (accepted, `view_unsteady`); a set mask bit with a zero delta (FATAL); a 16-bit ack across a 2¹⁶ wrap of the server tick; a reconstruction below 0 while the server tick is below 2¹⁶ (FATAL); and the out-of-window case (V2, V6): with count 0, an ack 2¹⁵ ticks behind the server tick closes `exhausted` (4, `tick_window`) rather than reconstructing to a recent tick, with its control at 2¹⁵ − 1;
  - **the lockstep Inputs' 16-bit ticks (W22):** `startLow`, `confirmedLow` and `hashLow` at T − 2¹⁵ and T + 2¹⁵ − 1 (accepted) and one beyond each (reconstructs to the other side), across a 2¹⁶ wrap of the head, a reconstruction below 0 (FATAL), `hasConfirmed` 0; and the `tick_window` close with its control (a client at 2¹⁴ − 1 behind stays);
  - **`newestSeq` (W20):** across a 2¹⁶ wrap, a reordered older Input, and a reconstruction below 0 or above `MAX_INPUT_SEQ` (FATAL); the view run's anchor and a delta at 2²⁰ − 1 (accepted) and 2²⁰ (FATAL);
  - **viewless inputs (V1):** one input sent once before the client's first snapshot (no view run) and again after it (`hasViewless`, k = 1): both copies decode it as viewless, and the server counts `view_none` and uses the floor whichever arrives first; k = n (no anchor); k = 0 with `hasViewless` set (FATAL, non-canonical);
  - **the v2 model messages** with every §7.1 reject.
- **R5, C14, C15 and C15v2 (M2-WP15, M2-WP16, M2-WP17):** the epoch's counters (ignored acknowledgements and hashes); `ReplicationClient` sets a view per input, replacing `set_view_tick_256`; the server's clamps and counters `view_future`, `view_bounded` and `view_unsteady` (§7.3); **the steady rule** (§7.3) as a C15v2 requirement on the reference client, with a DST check under arrival jitter that its runs hold at most one non-zero delta (the record has `jitter_us` 0, so it cannot show this); the decoded view as `i64` and the stored one as `u64`, widening C14's `InputContext.view_tick_256` and C15's `InputMsg.view_tick_256` from `u32` (review I: (2³² − 2) × 256 ≈ 2⁴⁰; a `u32` overflows at tick 2²⁴, 78 h at 60 Hz); the ack's and `newestSeq`'s 16-bit reconstruction (W20); the lockstep Inputs' 16-bit ticks reconstructed against the commit head and the `tick_window` close (W22), and the v2 limits `history_ticks` ≤ 2¹⁴ and `max_lead_ticks` ≤ 2¹⁴ (the port allows 2¹⁶); Welcome's `maxWorldEntities`, checked at Welcome against `ClientConfig.max_world_entities` (§7.3).
- **R6, SPEC (M2-WP9):** §4.4 Datagram size: "1175 bytes less v2's header growth" → 1173 (body 1167, unchanged), and the WebTransport ceiling → 1137 (`HS_WT` − 11); and "The receive limit stays the 1167-byte body" → "the receive limit is the profile's body ceiling: 1167 bytes on UDP, 1131 on WebTransport" (review N); §4.4 congestion feedback: "sent when they change" → "at most 10 times a second, when they change", and ack_delay likewise capped; §4.4 Wire v2's "Replication input" → a view per input, encoded relative to the acknowledged snapshot and the same in every copy, which the server clamps and counts as §4.5 says (FUSEC-V5; review A).
- **R7, the bandwidth record (M2-WP20; finding):** the record measures 120 s after a 10 s warm-up, so every tick and sequence field is 2 bytes in it; v1 pays 1–3 more bytes per message past 273 s, which the record never sees. v2 makes every upstream one of them 16 bits (W20, W22) and §8.3 budgets the downstream ones at their maximum width, so the budget assumes no length. M2-WP20's DST assertion should still include one run past tick 2¹⁶ (both 16-bit windows wrap) and one replication world started near the `Tick` maximum.
- **R8, M2-WP16 (PROTOCOL erratum):** §7.1's list is the input for labelling v1's leniencies.
- **R9, C13v2 (M2-WP9; review H):** a model's close request carries a §5 reason (`too_slow`, `resync_timeout`, `nondeterminism`, `sim_fault`, `sim_culprit`, `incompatible`, `exhausted` (3), `exhausted` (4, `tick_window`); and the replication client's `stalled`); a model's `Fatal` maps to `protocol_violation` (`model`); a contained session panic closes its clients with `internal`. M2-WP10's sim-fault response uses `sim_fault` (code 12) for a session ended by the sim and `sim_culprit` (15) for a culprit, whose identity the server then refuses at handshake.md B.7 step 14.

Moved to docs/PROTOCOL.md › Wire v2 › P at the M2 contracts freeze; this document keeps the rationale.
