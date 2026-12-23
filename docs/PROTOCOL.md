# Protocol specification

**Version:** wire v1, errata 1 (2026-10-04, before the M1 WP0 freeze). Frozen at the WP0 freeze (tag `m1-wp0-freeze`, 2026-10-15): later corrections are errata, continuing the E series. The errata are listed at the end.

This document is normative. Encodings are normative byte for byte, and behaviour is normative as stated; an implementation in any language must match both. §Reliability layer › Conformance scope lists what a sender may choose freely.

- **Versioning.** `protocolId = appId:u16 << 16 | wireVersion:u16`. The test harness uses `0x4d500001` (appId `0x4d50`, wire v1). Until the M1 freeze tag, corrections are errata and keep v1's protocolId, because v1 has never been deployed. After the tag, any change to an encoding or to normative behaviour requires a new protocolId.
- **Keywords.** MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119. A rule marked *local* is invisible to the peer, and conformance vectors do not check it.
- **Time.** Every protocol timer and rate limit reads a monotonic clock that never decreases. Token validity and the used-token record read Unix time, through the server's token time (§Connect token › Validity). A v1 client reads no Unix time. Durations are in milliseconds, and "within 100 ms" includes 100 ms. The v1 wire carries no monotonic time; its only time field is the token's `expiresAt`, in Unix seconds.

## Primitive encodings

| Name | Encoding |
|---|---|
| `u8 u16 u32 u64 i32` | little-endian |
| `varU` | unsigned LEB128 of a value ≤ 2³²−1, at most 5 bytes, canonical: when it is longer than 1 byte its final byte is non-zero, and a 5th byte is ≤ `0x0F` |
| `varI` | zig-zag of int32 (`(v << 1) ^ (v >> 31)`), then `varU` |
| `bool` | `u8` 0 or 1; any other value is an error |
| `varBytes` | `varU length`, then the bytes. Every field states its maximum, and decoders enforce it |
| `tick+1` | a tick that may be −1, sent as `varU(tick + 1)` |

Decoders reject truncated data, over-long or non-canonical varints, values out of range, and trailing bytes.

## Datagram layer

### Sizes

- **`MAX_DATAGRAM` = 1200 bytes**, a protocol constant. A sender MUST NOT send a larger datagram. A receiver MUST drop a larger one before rate limiting, the replay check or the AEAD.
- A sealed packet has 25 bytes of overhead (type, counter, tag), so its plaintext is at most 1175 bytes, and the body of a Data packet (after its 8-byte reliability header) is at most **1167 bytes**. The limit is defined at the reliability body and enforced at Data step 8 (§Receive processing), so another carrier (WebTransport, SPEC §4.4) checks its own framing against 1167.
- **Maximum reliable message, per direction:**
  - server → client: 1 MiB (2²⁰ bytes);
  - client → server: declared by the application protocol the session runs (a model, or a test harness) and known to both endpoints out of band; 16 KiB unless declared, and never more than 1 MiB.

  A message of exactly the maximum is valid.

### Packets

```
ConnectRequest   u8 0 | u32 protocolId | u32 expiresAt | 12B nonce | varBytes sealedToken(88..1024)
Sealed packet    u8 type | u64 counter | ciphertext | 16B Poly1305 tag
                   type: 1 Challenge, 2 ChallengeResponse, 3 Data, 4 Disconnect; 5–255 reserved
                   AEAD: ChaCha20-Poly1305, nonce = 00000000 ‖ u64le counter, AAD = u32 protocolId ‖ u8 type
```

| Type | Plaintext |
|---|---|
| Challenge, ChallengeResponse | exactly 16 bytes: the challenge |
| Data | §Reliability layer |
| Disconnect | empty when sent; ignored when received |

### Keys, nonces and counters

- **Invariant.** No (key, nonce) pair is ever sealed twice. That holds within a connection, and across connection attempts, reconnects, server restarts and processes that hold the same token. Every rule below and in §Handshake exists to keep it.
- **Keys.** `c2sKey` and `s2cKey` are independent, uniformly random 32-byte keys.
  - Only the client seals with `c2sKey`, and only the server seals with `s2cKey`.
  - Neither the nonce nor the AAD names a direction, so key independence is the only thing separating the two directions.
- **Counter.** The counter is a `u64` whose valid values are [0, 2⁵³).
  - For each connection attempt, each sender draws its first counter uniformly from [0, 2⁵²) using a CSPRNG, independently of every other attempt and process. It adds 1 for each packet it seals.
  - The server draws when it creates handshake state for the attempt, before sealing the first Challenge. That attempt's Challenge, Data and Disconnect packets continue one sequence.
  - The client draws before sealing its first ChallengeResponse. Its Data and Disconnect packets continue that sequence.
  - A sender MUST close the connection rather than seal a counter ≥ 2⁵³.
- **Receiver.** A receiver MUST accept any first counter, and MUST drop a counter ≥ 2⁵³ before the AEAD. It checks the replay window before decrypting, and commits a counter only after authentication succeeds (§Replay window).
- *Informative.*
  - The random start makes the separation between attempts probabilistic. RFC 5116 §3.2 permits skipping counter values.
  - In a conforming deployment, the rules in §Handshake, together with the shared used-token record (SPEC §4.5), make the separation deterministic, except for a server restarted inside a token's lifetime. SPEC §4.5 bounds that residual.
  - Wire v2 replaces the random start with per-attempt keys (SPEC §4.4).

### Connect token

**Token plaintext.** It is sealed with ChaCha20-Poly1305 (RFC 8439) under the token key, a 32-byte key that the backend and the game servers share. The nonce is the ConnectRequest's 12-byte nonce, and the AAD is `u32 protocolId ‖ u32 expiresAt`:

```
u32 clientId | varU n | n × varBytes address(1..256) | 32B c2sKey | 32B s2cKey | varBytes userData(≤256)
```

There are no trailing bytes.
- **One address per token in v1.** The count n is exactly 1. Issuers MUST NOT issue any other count, and decoders MUST reject one. The field stays a `varU` so v2 can widen it.
- **Addresses are opaque.** An address is 1..256 bytes. The protocol never interprets it: a server compares it bytewise with its configured public address. A client sends to, and accepts datagrams only from, a socket address the deployment supplies alongside the token (from M3, the allocation response); it never derives one from token bytes.
- **Issuer limits.** An issuer MUST fail rather than issue a sealed token over 1024 bytes, or a token whose lifetime exceeds `maxTtl`.

**Client token.** The backend returns this to the client, only over an authenticated, encrypted channel:

```
u32 protocolId | u32 clientId | u32 expiresAt | 12B nonce | varBytes sealed(88..1024)
  | varU n | n × varBytes address(1..256) | 32B c2sKey | 32B s2cKey
```

There are no trailing bytes. A decoder checks protocolId first and rejects a value it does not implement. n is exactly 1, as above.

**Validity.** Every token-time check (expiry, the `maxTtl` + `TOKEN_SKEW` upper bound, and used-token retention) MUST use the server's *token time*: the highest Unix time the server has seen. Every Unix time supplied with a datagram raises it before any check, whatever that datagram's disposition. A datagram whose processing stops on an implementation fault rather than on any check of §Receive processing (a refused entropy draw, for example) counts as never received: it raises nothing and changes nothing. A *local* step never qualifies: it is a check whose refusal is a disposition (IGNORE, or IGNORE-AFTER-AUTH), so its datagram raises token time. So a backward step of a server's Unix clock never makes acceptable a token that had already expired or been used, and a forward glitch refuses joins until real time catches up.
- A token is invalid once token time ≥ `expiresAt` × 1000 ms.
- A server also refuses a token whose `expiresAt` × 1000 exceeds token time plus `maxTtl` plus `TOKEN_SKEW` (5000 ms). `maxTtl` is a deployment parameter that the issuer and the servers share; it is 30 000 ms unless configured.

*Informative.* A valid sealed token is 88..1024 bytes, so a valid ConnectRequest is at least 110 bytes and the 41-byte Challenge never amplifies. Tokens are not padded, so the sealed length reveals the address and userData lengths.

### Handshake

Rules, in addition to §Receive processing:
- **Own address.** A server MUST drop a ConnectRequest whose token address is not bytewise equal to its configured public address.
  - Servers that share a token key MUST have pairwise distinct configured public addresses. An issuer MUST refuse to issue a token for an address that appears more than once in its server registry.
  - "Public address" in the shared-record rule (SPEC §4.5) means these configured bytes.
- **One handshake state per token per process.** A token is identified by its 12-byte ConnectRequest nonce.
  - A server records a token as used, bound to the source address that presented it, when it first creates handshake state for it. It keeps that record until the token expires.
  - It MUST NOT create handshake state for a used token again.
  - A repeated ConnectRequest from the same source address only retransmits Challenge from the existing state, continuing its counter. Any other ConnectRequest presenting a used token is ignored.
- **No displacement.** A source address has at most one handshake state. A ConnectRequest carrying a different token does not replace it while that handshake state exists.
- **A client never reuses a sealed token.** A client MUST NOT start a second connection attempt with a token once it has sealed any packet under that token's keys. It requests a new token instead.

Steps:
1. The client sends ConnectRequest every 100 ms (state *requesting*).
2. The server validates it (§Receive processing) and creates handshake state: it draws its counter start and 16 random challenge bytes, and seals the challenge as Challenge. A server sends Challenge only in answer to a ConnectRequest.
3. On Challenge, the client draws its counter start and sends ChallengeResponse, echoing the 16 bytes, immediately and then every 100 ms until it is connected (state *responding*).
4. On a valid ChallengeResponse, the server creates the connection. Creating the connection consumes the handshake state: it is discarded, so a handshake state yields at most one connection, and its counter passes to the connection (one counter, never copied). The server sends its first Data packet within 100 ms. The client becomes connected when a Data packet reaches Data step 7 of §Receive processing, whatever that packet's final disposition.

*Local:* a server discards handshake state 5000 ms after creating it, unless a connection has consumed it first, and holds at most 256 handshake states; a client abandons an attempt after 5000 ms without an authenticated packet. The used-token record outlives the handshake state.

Handshake timing (the 100 ms resends and the 5000 ms limits) is checked within each implementation. Connection traces hold the monotonic clock fixed and carry no timer events, and their endpoints send no Data (any Data a trace delivers is sealed by the harness), so no receive result in them depends on a sender's schedule. Receiver traces script their sends with `tx` events (SPEC §4.10.1).

### Connection lifecycle

- **Liveness.** S7 and S8 (§Reliability layer) apply from the moment a connection exists.
- **Closing.** An endpoint closes a connection by sending Disconnect and discarding the connection. *Local:* it SHOULD send Disconnect three times, because Disconnect is never acknowledged; the peer's inactivity timeout is the backstop. An authenticated Disconnect closes the connection, with no reply.
- An endpoint also closes on a FATAL receive (§Receive processing), at the S2 and S3 limits, and rather than seal a counter ≥ 2⁵³.

### Receive processing

Every received datagram ends in exactly one disposition:

| Disposition | Effect |
|---|---|
| IGNORE | Nothing changes (local drop counters excepted). |
| IGNORE-AFTER-AUTH | The packet authenticated: its counter is committed and the inactivity timer refreshed, and a client whose packet reached Data step 7 is connected. Nothing else changes. |
| ACCEPT | The packet is processed as specified. |
| FATAL | The receiver closes the connection (§Connection lifecycle). A client still in its handshake abandons the attempt instead. A server never applies FATAL to a source address without a connection; every check on that path is IGNORE. |

Checks run in the order listed, and the first one that fails decides the disposition. Steps marked *local* are local policy: rate limits, budgets and capacity. They can only IGNORE (IGNORE-AFTER-AUTH once the packet has authenticated). Conformance vectors and traces run them non-binding, under a reference policy (SPEC §4.10.1).

**Rule 1: size.** A datagram that is empty or larger than `MAX_DATAGRAM` is IGNORED.

**Rule 2: state gate.** Every receive path checks the packet type (byte 0) against the receiver's current state before the replay check and the AEAD. A type that is not valid in that state is IGNORED: the replay window is not updated, the timeout is not refreshed, and no state changes. Valid types:
- client: only datagrams from the server's socket address (§Connect token);
  - requesting: Challenge;
  - responding or connected: Data, Disconnect;
- server, for a source address that has a connection: Data, Disconnect;
- server, for any other source address: ConnectRequest, plus ChallengeResponse when handshake state exists for that address.

Reserved types 5–255 are therefore always IGNORED.

**Rule 3: sealed header.** For every sealed type, the datagram is at least 25 bytes and its counter is < 2⁵³. Otherwise IGNORE.

**ConnectRequest** (server)
1. It decodes per §Packets: `sealedToken` is 88..1024 bytes, and there are no trailing bytes. Else IGNORE.
2. protocolId is the server's own. Else IGNORE, silently by design: an unknown protocol gets no reply.
3. `expiresAt` is valid and within `maxTtl` + `TOKEN_SKEW` (§Connect token › Validity). Else IGNORE.
4. *Local:* handshake budget (SPEC §4.5).
5. The token opens under the token key, and its plaintext decodes (§Connect token). Else IGNORE.
6. The token's address equals the server's public address, bytewise. Else IGNORE.
7. If handshake state exists for this token and belongs to this source address: ACCEPT (retransmit). Seal Challenge from that state at its next counter, and stop. Any other used token: IGNORE.
8. If this source address has handshake state for a different token: IGNORE.
9. A connection with the token's clientId already exists: IGNORE. A server never holds two connections with one clientId at once. The rule is about live connections only: a clientId whose connection has closed may connect again.
10. *Local:* capacity (a free connection slot and the handshake-state cap).
11. ACCEPT: create handshake state, record the token as used, and send Challenge (§Handshake step 2).

**ChallengeResponse** (server, handshake state exists for the source address)
1. *Local:* pre-authentication verify budget of that handshake state.
2. It opens under the state's `c2sKey`. Else IGNORE.
3. The plaintext equals the state's 16 challenge bytes. Else IGNORE. (Step 2 has authenticated it, so the comparison reveals nothing to anyone without the key.)
4. A connection with the state's clientId already exists: IGNORE. This repeats ConnectRequest step 9, because another token with the same clientId may have connected since.
5. *Local:* capacity.
6. ACCEPT: create the connection (§Handshake step 4). Creating it consumes the handshake state, so this state yields no second connection. The connection's replay window commits this counter.

**Challenge** (client, requesting)
1. The counter is acceptable (§Replay window). Else IGNORE.
2. It opens under `s2cKey`. Else IGNORE.
3. Commit the counter (a refused commit is IGNORE) and refresh the timeout.
4. The plaintext is 16 bytes. Else FATAL: the client abandons the attempt.
5. ACCEPT: §Handshake step 3.

**Data and Disconnect** (a connection exists, or the client is responding)
1. *Local:* pre-authentication verify budget.
2. The counter is acceptable (§Replay window). Else IGNORE.
3. It opens under the peer's key. Else IGNORE.
4. Commit the counter (a refused commit is IGNORE) and refresh the inactivity timer.
5. *Local:* post-authentication rate limit. Over the limit: IGNORE-AFTER-AUTH.
6. Disconnect: ACCEPT. The connection closes, with no reply.
7. Data on a responding client: the client becomes connected.
8. The plaintext holds at least the 8-byte reliability header, and the body after it is at most 1167 bytes. Else FATAL.
9. A duplicate or stale seq (§Sequence model): IGNORE-AFTER-AUTH. The body is not parsed, and its acks are not processed.
10. Parse the body: messages until the plaintext ends. A kind other than 0, 1 or 2 is FATAL, and so are truncation and a kind-1 (non-final) fragment with an empty chunk. A message's length is bounded only by the bytes remaining.
11. Validate against the current state, before anything changes:
    - the packet is the newest received and its ack names a packet never sent (§Sequence model): FATAL;
    - a fragment id ≥ nextExpected + 1024: FATAL;
    - a fragment with nextExpected ≤ id < nextExpected + 1024 that differs from a stored or same-packet fragment with the same id (RX1): FATAL. Ids below nextExpected are never compared, including within one packet;
    - appending the fragments that become contiguous would make the message being assembled exceed the direction's maximum, whether or not its final fragment has arrived: FATAL;
    - the receiver declines to buffer a fragment (a memory budget): IGNORE-AFTER-AUTH. The whole packet is dropped and the reliability state, acks included, is unchanged; the sender retransmits.
12. ACCEPT: if the packet is the newest received, process its acks (RX2); update the sequence state, store the fragments and deliver (§Fragments and delivery).

**Receiver traces.** A receiver trace (SPEC §4.10.1) covers steps 8–12 of this path. Its `rx` events yield ACCEPT, IGNORE-AFTER-AUTH (step 9 only, because M1 traces assume the receiver buffers the full fragment window) or FATAL.

**Reserved values, summarised.** Byte-0 types 5–255 are IGNORED (rule 2). Reliability kinds 3–255 are FATAL (step 10). A model first byte that the receiving side does not accept is FATAL (§Model messages).

### Replay window

A receiver keeps one window per connection. On a client it covers the whole attempt, because the server's Challenge, Data and Disconnect packets share one sequence.
- W = 256. H is the highest committed counter; initially nothing is committed.
- `acceptable(c)` ⇔ c < 2⁵³ ∧ (nothing committed ∨ c + W > H) ∧ c has not been committed.
- A receiver evaluates `acceptable(c)` before the AEAD and commits c only after the AEAD succeeds. The commit re-evaluates `acceptable(c)` and refuses if it no longer holds (a duplicate authenticated concurrently or in the same batch). A refused commit drops the packet as IGNORE.
- Committing c records it and sets H = max(H, c). Only the newest W counters need remembering, because the second clause rejects every c ≤ H − W.

## Reliability layer (plaintext of Data packets)

```
u16 seq | u16 ack | u32 ackBits | message*
message: u8 kind
  0 unreliable        | varBytes payload
  1 reliable fragment | varU id | varBytes chunk
  2 reliable final    | varU id | varBytes chunk
  3–255 reserved (FATAL)
```

### Sequence model

```
diff16(a, b) = (a − b) mod 2¹⁶, read as a value in [−32768, 32767]
               (a difference of exactly 0x8000 is −32768: older)

receive state: hasRemote = false, remoteSeq = 0, bits = 0 (u32)
send state:    n = 0 (packets sent; also the newest unwrapped seq)
               acked = 0 (the newest of its own seqs the peer has acknowledged; 0 is never a seq)
every sent packet carries ack = remoteSeq, ackBits = bits   (so 0 and 0 until the first receipt)

on an authenticated Data plaintext with sequence s:
  if hasRemote:
    d = diff16(s, remoteSeq)
    if d == 0, or d < −32, or (d < 0 and bit (−d − 1) of bits is set):
      duplicate or stale: IGNORE-AFTER-AUTH, nothing parsed
  newest = (not hasRemote) or d > 0      (the packet is the newest received)
  ... the remaining checks of §Receive processing ...
  if newest: process (ack, ackBits) as below; otherwise they are not processed
  if not hasRemote:  hasRemote = true; remoteSeq = s; bits = 0
  else if d > 0:     bits = ((d < 32 ? bits << d : 0) | (d ≤ 32 ? 1 << (d − 1) : 0)) mod 2³²
                     remoteSeq = s
  else:              bits = bits | 1 << (−d − 1)

processing (ack, ackBits) of the newest packet:
  back  = diff16(n mod 2¹⁶, ack);  back < 0 names a packet never sent: FATAL
  a     = n − back
  acked = max(acked, a)
  acknowledged: a, and a − 1 − i for every set bit i of ackBits (i = 0..31);
                any value < 1 names nothing and is skipped
```

`diff16` is unambiguous between conforming endpoints:
- *Classifying a received seq s.* s − remoteSeq < 2¹⁵, because remoteSeq is at least the sender's `acked` (S10: an endpoint acknowledges only seqs it accepted) and S2 keeps s below `acked` + 2¹⁵. And remoteSeq − s < 256, because the replay window (W = 256) has already dropped any packet sealed 256 or more counters before the newest committed one, and each Data packet consumes one counter.
- *Mapping an ack.* Only the newest packet's ack is processed. A conforming peer's ack never moves backwards from one of its packets to the next (S10: its unwrapped value never decreases), so the processed ack, unwrapped, is at least `acked` and at most n, and n − `acked` < 2¹⁵ by S2.

Processing the acknowledgements of the newest packet only is what makes the second argument independent of time, loss and send rate. An acknowledgement carried only by an older, reordered packet is lost, which costs at most a retransmission.

### Fragments and delivery

- Fragment ids are `u32` and never wrap (S3). The receiver's `nextExpected` starts at 0 and takes values in [0, 2³²]; once it is 2³², every fragment is a retransmission of a delivered one.
- An id < `nextExpected` is a retransmission of a delivered fragment. It is skipped, and the rest of the packet is processed.
- An id ≥ `nextExpected` + 1024 is FATAL, because no conforming sender produces it (S5). The comparison is made without overflow.
- Any other fragment is stored. RX1 governs an id that is already stored, or repeated within the packet.
- While fragment `nextExpected` is stored, its chunk is appended to the message being assembled and `nextExpected` advances. A final fragment completes the message.
- The receiver treats as FATAL a message being assembled whose appended bytes exceed the direction's maximum, as soon as they do, whether or not its final fragment has arrived.
- An empty message is one empty final fragment. Only a final fragment may be empty; an empty non-final chunk is FATAL, so a message's fragment count is bounded by its size.
- **Delivery order.** For each accepted packet: first the reliable messages it completes, in id order, then its unreliable messages, in wire order.

### Conformance scope

Given the same local transmissions and received bodies, every conforming endpoint produces the same receive-path results (SPEC §4.10.1). A sender is bound only by S1–S10.

Everything else a sender does is implementation-defined, and changing it is not a protocol change. This includes:
- which messages and fragments a packet carries, and when;
- chunk sizes;
- packets per flush;
- which unsent unreliable messages it drops;
- its retransmission timer, within S9;
- any in-flight limit;
- its send-history size above RX2's minimum.

**Sender obligations (per direction)**
- **S1.** The first packet has seq 1, and each later packet's seq is the previous one plus 1. The wire carries the low 16 bits.
- **S2.** An endpoint MUST NOT send a packet whose seq is 2¹⁵ or more above `acked`, the newest of its own seqs the peer has acknowledged (§Sequence model; 0 before any acknowledgement). An endpoint whose next send would break this rule MUST close the connection instead. Only processed acknowledgements advance `acked`, so receiving packets whose ack does not advance (one-way loss) does not extend the limit.
- **S3.** Fragment ids are `u32` and start at 0.
  - Each reliable message takes the next consecutive ids, in the order the application submitted the messages.
  - A message's chunks are in order, only the last one is final, and only the last one may be empty.
  - An empty message is one empty final fragment.
  - An endpoint MUST close the connection rather than assign an id above 2³² − 1.
- **S4.** A fragment id's chunk bytes and final flag are fixed when it is first sent. Every retransmission of that id MUST be byte-identical.
- **S5.** A sender MUST NOT send a fragment id ≥ (lowest unacknowledged id) + 1024.
- **S6.** A sender MUST NOT send:
  - a datagram larger than `MAX_DATAGRAM`;
  - a reliable message larger than the maximum for its direction (§Sizes).
- **S7.** While connected, an endpoint MUST send an authenticated packet:
  - at least every 100 ms (an empty body is valid);
  - within 100 ms of receiving a Data packet;
  - no later than after receiving 16 Data packets since it last sent one, because one packet acknowledges only 33 seqs.

  The server sends its first Data packet within 100 ms of creating the connection.
- **S8.** An endpoint MUST NOT close a connection for inactivity before 5000 ms have passed without an authenticated packet from the peer.
- **S9.** Retransmission timing meets RFC 8961 (BCP 233) requirements (1), (2) and (4), at the strength the RFC gives each:
  - (1) a timeout of at least 1 s until a round-trip sample exists (MUST);
  - (2) the timeout is derived from multiple round-trip samples, taken at least once per RTT while data is exchanged (SHOULD), and never from an ambiguous sample (MUST). Every packet carries a fresh seq, so no sample is ambiguous;
  - (4) exponential backoff on each timeout, and no maximum below 60 s (MUST).

  Requirement (3) waits for the M6 congestion budget (SPEC §4.8).
- **S10.** Every Data packet carries the sender's receive state at the moment it is sealed (ack = remoteSeq, ackBits = bits, §Sequence model), so it acknowledges only accepted seqs. `remoteSeq` is the newest seq *accepted*: a packet that ends IGNORE-AFTER-AUTH or FATAL does not advance it.
  - The ack's unwrapped value never decreases from one of the sender's Data packets to the next.
  - Given a peer that keeps S2, for consecutive Data packets P and P′ of one direction, diff16(P′.ack, P.ack) lies in [0, 2¹⁵). Until P′ is sent, the peer's `acked` is at most P's unwrapped ack, so S2 keeps every seq the sender accepts in between below that ack + 2¹⁵.
  - For packets further apart, diff16 of their acks says nothing: the u16 wraps from 65535 to 0, and the unwrapped advance can exceed 2¹⁵.

  S10 names the §Sequence model rule `ack = remoteSeq, ackBits = bits`; it adds no new behaviour.

**Receiver obligations** (in addition to the sequence model and §Receive processing)
- **RX1.** A fragment id with `nextExpected` ≤ id < `nextExpected` + 1024 may arrive while that id is already stored. Its chunk and final flag MUST then match the stored ones byte for byte, and a mismatch is FATAL. The same holds for an id repeated within one packet. Ids below `nextExpected` are never compared, including within one packet.
- **RX2.** An endpoint MUST act on a processed acknowledgement (§Sequence model) of any of its 256 most recently sent packets: it marks the packet acknowledged and releases the fragments it carried. It MAY skip that marking and releasing for an older packet. `acked` always follows §Sequence model, whichever packet the acknowledgement names.
- **RX3.** A receive-path result MUST NOT depend on local configuration. Only protocol constants and the per-direction message maximum declared for the session enter it. A declined buffer (§Receive processing, step 11) is the one exception, and it can only be IGNORE-AFTER-AUTH.

## Model messages (first byte of a transport message)

| Range | Model |
|---|---|
| `0x10–0x1F` | lockstep |
| `0x20–0x2F` | replication |
| `0x30–0x3F` | reserved: async over the realtime transport |

A transport message that is empty, or whose first byte is not a message that the receiving side of a model the session runs accepts, is FATAL. That covers the reserved range, unassigned bytes inside a model's range, another model's messages, and a message sent in the wrong direction.

### Lockstep

Rows and runs use change masks: `varU mask`, then the items whose bit is set. Mask bits at or above the item count MUST be zero. In a **run**, bit *i* means item *i* differs from item *i−1*; a run with count > 0 has bit 0 set, and an empty run has mask 0. In a **row**, bit *p* means player *p* differs from the previous row; the first row in a message must have every bit set. A decoder accepts a set bit on an item that equals its reference: the item is decoded, and a canonical re-encoding clears the bit. This is a v1 leniency, kept in v1 and labelled by E10; v2 refuses it (P.13).

```
0x10 State    (reliable)   u8 reason(0 start, 1 resync) | varU slot | varU playerCount(1..32) | varU tickRate(1..1000)
                           | varU hashInterval | tick+1 | row lastInputs | varBytes state
0x11 Inputs   (unreliable) confirmedTick+1 | varU startTick | varU count(≤32) | run inputs
                           | bool hasHash | [varU hashTick | u32 fnv1a32(serialize(confirmed state))]
0x12 Confirm  (unreliable) highestReceivedInputTick+1 | headTick+1 | varU startTick | varU count(≤64) | row*
```

The whole State message, header included, is bounded by the server → client maximum (S6). The `state` field has no limit of its own.

**Server commit rule for player p at tick T:**
1. Let L be the pending inputs with tick ≤ T.
2. If L is non-empty, commit `fold(mergeInputs, L)`.
3. Otherwise commit the last committed input for p.
4. For an empty slot, commit `neutralInput`.

Inputs for ticks > `head + maxLeadTicks` are rejected.

### Replication

```
0x20 Welcome  (reliable)   varU tickRate | varU snapshotEveryTicks | serverTick+1
0x21 Input    (unreliable) varU newestSeq | varU count(≤16) | run inputs | ackSnapshotTick+1 | varU floor(viewTick × 256)
0x22 Snapshot (unreliable) varU tick | baselineTick+1 | lastProcessedInputSeq+1
                           | varU despawnCount | despawnCount × varU id
                           | varU updateCount | update*
update: varU id | varU (fieldMask × 2 + isNew) | [varU type if isNew] | varI delta per set mask bit
```

- The baseline world is empty when `baselineTick` is −1. When `isNew` is set, or the type changed, deltas apply to all-zero fields; otherwise they apply to the baseline entity's fields.
- Field arithmetic wraps at int32. A client that doesn't hold the baseline drops the snapshot and keeps acknowledging its newest one.

## Determinism specification (lockstep simulations)

Every operation below is defined on its stated domain. An operand outside the domain is a **sim fault**: the operation produces no value and the simulation step that called it fails. A fault depends only on the step's inputs, so it occurs identically on every peer (SPEC §4.2). Conformance vectors record it as `fault`. An implementation whose types admit other values (TypeScript numbers) rejects non-integer or out-of-range operands with the same fault and never coerces them. Wrapping, where stated, is the defined arithmetic, not an error path.

`wrap32` is two's-complement truncation to int32, `trunc` rounds toward zero, and `INT_MIN` and `INT_MAX` are the int32 limits.

**Q16.16 fixed point** (`Fx`, an int32; operands are int32):

| Op | Definition | Domain and edge rows | Rust expression |
|---|---|---|---|
| `add(a, b)` | `wrap32(a + b)` | total | `a.wrapping_add(b)` |
| `sub(a, b)` | `wrap32(a − b)` | total | `a.wrapping_sub(b)` |
| `neg(a)` | `wrap32(−a)` | total; `neg(INT_MIN) = INT_MIN` | `a.wrapping_neg()` |
| `fromInt(n)` | `wrap32(n · 2¹⁶)` | total; n outside [−32768, 32767] wraps | `n.wrapping_shl(16)` |
| `toInt(a)` | `floor(a / 2¹⁶)` | total; rounds toward −∞ | `a >> 16` |
| `mul(a, b)` | `wrap32(trunc(a · b / 2¹⁶))` | total | `((a as i64 * b as i64) / 65536) as i32` |
| `div(a, b)` | `wrap32(trunc(a · 2¹⁶ / b))` | b ≠ 0; `div(a, 0)` is a fault | `((a as i64 * 65536) / b as i64) as i32` |
| `ratio(n, d)` | `div(fromInt(n), fromInt(d))` | a fault when `fromInt(d)` is 0 | via `div` |
| `sqrt(a)` | `floor(√(a · 2¹⁶))` | a ≥ 0 (`sqrt(0) = 0`); a < 0 is a fault | `((a as u64) << 16).isqrt() as i32` |
| `abs(a)` | `a < 0 ? wrap32(−a) : a` | total; `abs(INT_MIN) = INT_MIN` | `a.wrapping_abs()` |
| `clamp(a, lo, hi)` | `a < lo ? lo : a > hi ? hi : a` | lo ≤ hi; lo > hi is a fault | explicit comparisons (`Ord::clamp` panics) |

**RNG:** xoshiro128\*\* over a state of four u32 words, seeded by splitmix32. All arithmetic is mod 2³², except `int`'s `limit`, which is exact.

| Op | Definition | Domain |
|---|---|---|
| `seed(s)` | Run splitmix32 from x = s four times and fill the state words in order `[o₁, o₂, o₃, o₄]`. An all-zero state would be replaced by `[1, 0, 0, 0]`; it cannot occur, because the splitmix32 finalizer is a bijection. | s is a u32 |
| splitmix32 step | `x = x + 0x9e3779b9` (pre-increment); `z = x`; `z = (z ^ (z >> 16)) · 0x85ebca6b`; `z = (z ^ (z >> 13)) · 0xc2b2ae35`; output `z ^ (z >> 16)` | total |
| `next()` | `result = rotl(s₁ · 5, 7) · 9`; `t = s₁ << 9`; `s₂ ^= s₀; s₃ ^= s₁; s₁ ^= s₂; s₀ ^= s₃; s₂ ^= t; s₃ = rotl(s₃, 11)`; return result | total |
| `int(bound)` | `limit = 2³² − (2³² mod bound)`, computed exactly (for example in u64), never mod 2³²: for a power-of-two bound it is 2³², and no draw is rejected. Draw `r = next()` until `r < limit` (one `next()` per attempt); return `r mod bound` | 1 ≤ bound ≤ 2³² − 1; 0 or 2³² is a fault (use `next()` for a full-range draw) |

**State hash:** FNV-1a 32-bit over `serialize(state)`: `h = 0x811c9dc5` (or a supplied seed), then for each byte `h = (h ^ byte) · 0x01000193 mod 2³²`.

## Errata

**v1 errata 1** (2026-10-04, before the M1 WP0 freeze; protocolId unchanged; revised with SPEC draft 0.3 after the round-2 review, and with draft 0.4 after the round-3 and round-4 reviews). The TS reference conforms before any conformance vector is generated (SPEC §7, M1 exit 8).

| # | Change | Where |
|---|---|---|
| E0 | Errata clause, protocolId convention, conformance statement, time semantics | header |
| E1 | `MAX_DATAGRAM` as a constant, receive-side drop, derived limits, per-direction message maximum (client → server at most 1 MiB) | §Sizes |
| E2 | Sequence model (acknowledgements processed from the newest packet only, `acked`, the diff16 argument, which cites S10), fragment-id domain and window, empty chunks only in final fragments, over-maximum FATAL during assembly, RX1 conflicting-duplicate rule (bounded to nextExpected ≤ id < nextExpected + 1024; lower ids never compared), delivery order, conformance scope, sender obligations S1–S10 (S2 counted from `acked`; S7's 16-packet rule a MUST; S10: every Data packet carries the receive state at sealing, `remoteSeq` being the newest seq accepted; the unwrapped ack never decreases, and, given a peer that keeps S2, between consecutive Data packets it advances by less than 2¹⁵), receiver obligations RX1–RX3 (RX2's MAY covers marking and releasing only) | §Reliability layer |
| E3 | Liveness, inactivity, closing, token expiry boundary, `maxTtl` and skew, token time (every token-time check uses the highest Unix time seen, raised by every Unix time supplied with a datagram whatever its disposition, local-step IGNOREs included, but not by one whose processing stopped on an implementation fault such as a refused entropy draw, so a backward step revives nothing); a v1 client reads no Unix time | §Connection lifecycle, §Connect token |
| E4 | `u64` primitive; counter < 2⁵³; replay predicate with commit re-check | §Primitive encodings, §Replay window |
| E5 | (key, nonce) uniqueness invariant; random counter start per attempt; token identity (the nonce); handshake-state, displacement and token-reuse rules; creating the connection consumes the handshake state, whose discard timer runs from creation; distinct configured addresses for servers sharing a token key; when the client becomes connected | §Keys, nonces and counters, §Handshake |
| E6 | Size and empty-datagram rule, state gate, per-type check order, dispositions (including ACCEPT (retransmit) and a malformed authenticated Challenge as FATAL), handshake verify budget, the 1167-byte body limit at Data step 8, at most one live connection per clientId as a normative check (ConnectRequest step 9, ChallengeResponse step 4), local steps non-binding in vectors and traces, reserved values, model first bytes judged per receiving side | §Receive processing, §Model messages |
| E7 | n = 1, opaque bytewise addresses, the client's socket address supplied outside the token, issuer limits, the client token layout, the token AEAD (ChaCha20-Poly1305, 32-byte key) | §Connect token |
| E8 | One row per op with domain and edge rows; sim faults; `toInt` is floor; splitmix32 details; `int` domain, draw rule and exact `limit` | §Determinism specification |
| E9 | Change-mask bits at or above the item count are zero; an empty run has mask 0; a set bit on an unchanged item is accepted (a v1 leniency, E10) | §Lockstep |

**v1 errata 2** (2026-11-09, after the M1 freeze tag; `protocolId` unchanged; it labels existing behaviour, so no sender's or receiver's bytes change and `vectors/v1` is unchanged). From the M2-WP16 review: AI review, not independent review.

| # | Change | Where |
|---|---|---|
| E10 | v1's leniencies, each accepted by a v1 decoder and refused by v2 (P.13): a set mask bit on an item equal to its reference, in a run or a row (E9); in a Snapshot, a set field bit whose delta is 0, an update that is not new with an empty field mask, `isNew` on an entity the reference world holds with the same type, an update id repeated in one snapshot, an id despawned and re-created by an `isNew` update in one snapshot, a despawn of an entity the reference world does not hold, and a despawn repeated in one snapshot. v1 refuses a delta update to a despawned id (unknown entity) | §Lockstep, §Replication |
## Wire v2

**Version:** wire v2, frozen at the M2 contracts freeze (tag `m2-contracts-freeze`). Everything above this section is wire v1 and is unchanged by it. A connection's `protocolId` (P.1) selects the version; the M2 server binds only v2 listeners (docs/m2/PLAN.md §1). Later corrections to this part are errata, listed in its own §Errata (v2) at its end, numbered V1, V2, …. Rationale pointers (`handshake.md`, `wire-v2.md`, `resilience.md`, `budgets.md`) name the design documents under `docs/m2/design/`; they explain a rule and never add to it.

**What v2 replaces.** For wire v2, this part replaces v1's §Sizes, §Packets, §Keys, nonces and counters, §Connect token, §Handshake, the handshake paths and the Data and Disconnect path of §Receive processing, the counter reconstruction of §Replay window, the header, kinds and S1, S2, S5's window and S7 of §Reliability layer, and §Model messages. Everything else is v1's: §Primitive encodings, `MAX_DATAGRAM`, token time, the replay predicate (W = 256), fragments and delivery, S3, S4, S6 and S8–S10, RX1–RX3 (with G in place of 1024, P.7 step 13 and P.9), §Receive processing's disposition rules as amended below, §Conformance scope as amended below, and the §Determinism specification.

**Dispositions (v2).** v1's §Receive processing rules hold for every v2 datagram: every received datagram ends in exactly one disposition; checks run in the order listed, and the first that fails decides it; steps marked *local* are local policy, run non-binding in conformance vectors and traces under a reference policy. v2 adds one disposition and widens what a local step may do:

| Disposition | Effect |
|---|---|
| REFUSE | A server's answer to a ConnectRequest whose token opened but which policy refuses (H.7 steps 13, 14 and 16): it sends a sealed Refuse (H.3), and changes only what H.7 names: the budget charges committed on the way (the pre-open budget at step 7, and at step 16 the handshake budgets of step 15), the used-token entry at step 16, and the draw of H.5. There is no connection. |

IGNORE, IGNORE-AFTER-AUTH, ACCEPT and FATAL are v1's. A *local* step can only IGNORE (IGNORE-AFTER-AUTH once the packet has authenticated), except H.7 step 6, whose CookieReply answer is an IGNORE that also sends a CookieReply; a server still never applies FATAL to a source address without a connection.

**Conformance scope (v2).** v1's rule holds with the sender's obligations widened: a v2 sender is bound by S1–S13 (P.6 and v1's S3, S4, S6, S8–S10) and by the sender rules of H.6, H.8 and H.9 (the handshake's resends and draws, the key update's acknowledgement rule, the path caps and padding). Everything else a sender does stays implementation-defined.

### H. The handshake


#### H.1 Conventions

- **Profiles.** `profile` is 0 on a UDP listener (sealed) and 1 on a WebTransport listener (transport-secured). The listener fixes it; no packet or token field names it. A connection keeps its profile for life.
- **Handshake size `HS`.** On UDP, `HS` = `MAX_DATAGRAM` (1200). On WebTransport, `HS` = `HS_WT` = 1148, a protocol constant: 1200 less the worst-case QUIC short header (25 B), AEAD tag (16 B), DATAGRAM frame header (3 B) and WebTransport session ID (8 B). Neither end derives it from its own stack. A client that cannot send an `HS_WT`-byte datagram abandons the attempt with `path_too_small`.
- **Long header.** Every handshake packet starts `u8 type | u32 protocolId`. The types are ConnectRequest, CookieReply and Refuse (no CID), and Challenge and ChallengeResponse (followed by the 8-byte CID). Data and Disconnect use the short header (P.3), whose CID sits at a fixed offset.
- **Labels.** `lbl(s)` is `u8 len(s) ‖` the ASCII bytes of `s`.

#### H.2 Encodings

```
addr     u8 family | address | u16 port
           family 4: 4-byte IPv4 address
           family 6: 16-byte IPv6 address
           family 7: 16-byte IPv6 link-local address | u32 scopeId     (sources only, never in a token)
addrSet  u8 n (1..2) | n × addr      families distinct, ascending, the same port; families 4 and 6 only
```

- `addr` is the canonical address of SPEC §4.4: an IPv4-mapped address is family 4, the flow label is not encoded, the scope ID only for link-local.
- An address set names exactly one core-listener. Servers sharing an epoch key MUST have pairwise disjoint address sets; an issuer MUST refuse a token for an address set that overlaps another in its registry.
- Decoders reject any other family, a count outside 1..2, a repeated or descending family, unequal ports, port 0, an unspecified address, family 6 with an IPv4-mapped (`::ffff:0:0/96`) or link-local (`fe80::/10`) address, family 7 with an address that is not link-local, and trailing bytes.

#### H.3 Packets

```
ConnectRequest     u8 type | u32 protocolId | u32 keyId | u32 expiresAt | 12B nonce
                   | 32B client_random | 32B client_share
                   | u8 cookieTag | 16B cookie
                   | TOKEN_SEALED bytes sealedToken
                   | zero padding to exactly HS bytes
CookieReply        u8 type | u32 protocolId | 32B client_random | u8 cookieTag | 16B cookie
Challenge          u8 type | u32 protocolId | 8B CID | 32B client_random | u8 cookieTag | 16B cookie
                   | 32B server_random | 32B server_share
                   | varBytes blob(1..MAX_BLOB)
                   | ciphertext of zero bytes | 16B tag            total exactly the answered request's size
ChallengeResponse  u8 type | u32 protocolId | 8B CID | varBytes blob(1..MAX_BLOB) | u64 counter | 16B tag
Refuse             u8 type | u32 protocolId | 32B client_random | u8 cookieTag | 16B cookie | 32B server_random
                   | ciphertext of (varU reason | [varU retryAfterMs, reason rejoin_backoff only]) | 16B tag
```

- **ConnectRequest.** `cookieTag` 0 means no cookie, and then the 16 cookie bytes are zero. `CR_MIN` = 106 + `TOKEN_SEALED` = 618 (`TOKEN_SEALED` = 512, P.12), which must not exceed `HS_WT`, so `TOKEN_SEALED` can never exceed 1042. The sealed token's length is the protocol constant `TOKEN_SEALED`, so the request reveals nothing about the token's contents.
- **Token AEAD.** ChaCha20-Poly1305 under the epoch key `EK[keyId]`, nonce = `nonce`, AAD = `lbl("netcore v2 token") ‖ u32 protocolId ‖ u32 keyId ‖ u32 expiresAt`. The plaintext is P.12's: the suite ID, the address set, `K_tok` (32 bytes), the allocation ID, the player identity (32 bytes), the `simId` and userData (≤ 256 bytes), zero-padded to `TOKEN_SEALED` − 16.
- **Cookie.** `HMAC-SHA256(cookieKey[cookieTag], lbl("netcore v2 cookie") ‖ u32 protocolId ‖ u8 cookieTag ‖ addr(source))`, truncated to its first 16 bytes. `cookieTag` is 1..255, naming the cookie period; the server keeps two periods live.
- **Challenge.** Sealed under the attempt's s2c packet key at counter 0. The plaintext is zero bytes, as many as make the datagram exactly the answered request's size. AAD = every byte before the ciphertext.
- **Blob** (normative layout; only its sealer opens it):

  ```
  blob       u8 blobKeyTag | u64 blobCounter | ciphertext | 16B tag
  plaintext  u8 version (1) | 8B CID | 32B c2sSecret | 32B s2cSecret | u32 keyId | 12B nonce
             | u64 issuedAt (the core's monotonic time, µs) | addr source | 16B allocationId
             | 32B playerId | u32 expiresAt | varBytes userData(≤256)
  ```

  ChaCha20-Poly1305 under the core's blob key `blobKey[blobKeyTag]`, nonce = `0⁴ ‖ u64le blobCounter`, AAD = `lbl("netcore v2 blob") ‖ u32 protocolId ‖ u8 blobKeyTag`. `blobCounter` starts at 0 under each blob key and increases by 1 per seal; a core rotates its blob key before 2³² seals. `MAX_BLOB` = 455, the largest blob this layout can produce (a 430-byte plaintext with a family-7 source and 256 bytes of userData, plus 25 bytes of tag, key tag and counter; review finding Y). So the largest Challenge, `CH_MAX`, is 599 bytes, below both `HS` values (1200 and 1148), and since every request is exactly `HS` bytes a Challenge always fits the size of the request it answers; no start check is needed for it.
- **`issuedAt`** (review Y) is the core's C2 `Time` in microseconds, the same clock the blob lifetime is measured on; it never leaves the core's meaning. Blob vectors carry it as a raw `u64` layout field, and v2 handshake traces pin the server's monotonic time in their header (handshake.md R8), a v2 departure from C2's "vectors carry no monotonic time" that `docs/m2/CONTRACTS.md` C8v2 and C9v2 record.
- **ChallengeResponse.** Sealed under the attempt's c2s packet key at `counter`, with an empty plaintext. AAD = every byte before the tag, the counter included.
- **Refuse.** Sealed under the Refuse key (H.4) at counter 0. AAD = every byte before the ciphertext. Reasons: 0 `incompatible`, 1 `allocation_unknown`, 2 `identity_refused`, 3 `rejoin_backoff`, 4 `session_full`, 5 `server_full`.
- **Refuse plaintext grammar** (review finding P). `varU reason`, then `varU retryAfterMs` if and only if the reason is 3 (`rejoin_backoff`), then nothing. For a known reason, any other byte sequence (a missing or extra `retryAfterMs`, a non-canonical `varU`, trailing bytes) is malformed. A reason the client does not know reads as a generic refusal, and the client ignores every byte after the reason's `varU`, so later versions may add fields to new reasons. An empty plaintext is malformed: it carries no reason.

#### H.4 Key schedule

All derivations are HKDF-SHA256 (RFC 5869); `Expand` outputs 32 bytes.

```
th      = SHA-256(lbl("netcore v2 cr") ‖ the ConnectRequest datagram, all HS bytes)
DH      = X25519(own ephemeral secret, peer share)        suite 1; rejected if not contributory
          = 32 zero bytes                                  suite 2; both shares are zero on the wire
prk     = HKDF-Extract(salt = client_random ‖ server_random, IKM = K_tok ‖ DH)
ctx     = u32 protocolId ‖ u8 profile ‖ addrSet ‖ th ‖ client_share ‖ server_share
c2s_0   = HKDF-Expand(prk, lbl("netcore v2 c2s") ‖ ctx)
s2c_0   = HKDF-Expand(prk, lbl("netcore v2 s2c") ‖ ctx)
key_n   = HKDF-Expand(secret_n, lbl("netcore v2 key"))      the packet key of phase n
secret_{n+1} = HKDF-Expand(secret_n, lbl("netcore v2 ku"))
prk0    = HKDF-Extract(salt = client_random ‖ server_random, IKM = K_tok)
refuse  = HKDF-Expand(prk0, lbl("netcore v2 refuse") ‖ u32 protocolId ‖ u8 profile ‖ addrSet ‖ th)
```

- **`addrSet`** is, at the server, its own configured address set; at the client, the address set of the client-token entry it is using. A server MUST NOT use the token's address set here.
- Only the client seals with c2s keys and only the server with s2c keys.

#### H.5 Keys, nonces and counters

- **Invariant** (v1's, unchanged): no (key, nonce) pair is ever sealed twice.
- **Per-attempt keys.** Every Challenge and every Refuse uses a fresh `server_random`, and every attempt a fresh `client_random` and client share, all from the protocol entropy (the OS CSPRNG in production). So no two Challenges, Refuses or connections share a key.
- **Counters** start at 0 for each attempt, in each direction, and increase by 1 per seal. They **continue across key updates** (H.8): each direction has one sequence for the connection's life. The server seals its Challenge at 0 and its Data and Disconnect from 1; the client seals ChallengeResponses from 0, then Data and Disconnect. A sender closes rather than seal a counter at or above `COUNTER_LIMIT` (2⁵³, P.9), which bounds the sequence, not a key.
- **One replay window per direction** for the connection's life, v1's (W = 256), whatever the key phase. A receiver reconstructs a truncated counter (P.4, P.10) against H + 1, H being the window's highest committed counter.
- **One connection per blob.** A server MUST NOT create a second connection from a token whose used-token entry is consumed (H.6), so an s2c key never starts a second counter sequence.
- **Token nonces** are random; an issuer MUST rotate an epoch key after 2²⁴ seals.
- **Entropy draws** (review L). A server draws 70 bytes per Challenge and 32 per Refuse, a client 64 per attempt, each in one draw, at the step H.6 names, and a server draws 8 bytes per path challenge, each retry included, in one draw made by the call that sends the challenge (the server's transmit, never the receive that moved the path; H.9). A successful draw is consumed whatever follows. A refused draw consumes nothing, changes no state and raises no token time: the datagram counts as never received (v1's implementation-fault rule), and traces record it as `entropy_refused`. A refused path-challenge draw sends nothing: the path stays unvalidated and under H.9's caps, and the challenge is tried again at the next opportunity. Because that draw belongs to the send, the never-received rule above does not reach the datagram that moved the path: its ACCEPT, and the path change, stand.

#### H.6 Handshake rules

- **Own address set.** A server drops a ConnectRequest whose token's address set is not bytewise equal to its own configured one.
- **The used-token record**, per core-listener, keyed by (`keyId`, `nonce`):
  - The first source whose request opens creates the entry and binds it. A request from another source presenting that token is ignored before the AEAD.
  - Creating the connection marks the entry consumed. A consumed entry refuses every ChallengeResponse.
  - An entry is kept until token time ≥ `expiresAt` × 1000 **and** more than the blob lifetime has passed since its last Challenge, so it outlives every blob step 5 still accepts (V13). A ChallengeResponse whose entry is absent is ignored.
- **Reply source.** A server sends every handshake reply from the address the request arrived at, which is in its address set.
- **Stateless challenge.** A server keeps no per-attempt key or handshake state between Challenge and ChallengeResponse: the blob carries it. A server sends Challenge, CookieReply and Refuse only in answer to a ConnectRequest, each no larger than that request.
- **A client never reuses a sealed token** (v1's rule), and never reuses `client_random` or its ephemeral secret.

Steps:
1. The client reads the suite from its client-token entry. It draws `client_random` and its ephemeral key pair in one 64-byte draw under either suite, so draw sizes never depend on the suite; under suite 2 it discards the ephemeral bytes and sends an all-zero `client_share`. (The server's 70-byte draw is likewise the same under both suites.) It sends the ConnectRequest every 100 ms (state *requesting*).
2. Under load the server MAY answer a cookie-less request with a CookieReply. The client then sends the request with that cookie. *Local:* a CookieReply triggers at most one immediate send per attempt; a later one's cookie is stored and goes out at the next 100 ms send. It keeps its 4 newest cookies and sends with the newest.
3. The server validates the request (H.7). It **draws first, then changes state** (verification R4, decided). For a policy refusal it draws 32 bytes (`server_random`) in one draw, then records or updates the entry where H.7 says so, and answers with Refuse. Otherwise it draws `server_random`, its ephemeral key pair and the CID's 48 random bits in one 70-byte draw, then creates the used-token entry (or updates its Challenge count, and evicts per step 15), derives the keys, seals the blob, seals the Challenge, erases its ephemeral secret and the derived secrets, and sends the Challenge.
4. On a Challenge that authenticates, the client erases its ephemeral secret and sends ChallengeResponse immediately and then every 100 ms until connected (state *responding*), at successive counters.
5. On a valid ChallengeResponse the server creates the connection with the blob's CID and secrets, and marks the token consumed. If the identity already has a live connection on this core, the server first closes that one with `superseded`. It sends its first Data within 100 ms. The client becomes connected when a Data packet reaches v1's Data step 7.

*Local:* the blob lifetime (at most 10 s, 5000 ms unless configured); the client abandons an attempt after 5000 ms without an authenticated handshake packet or Data; the per-token pacing (250 ms) and cap (16); the per-allocation and server-wide budgets; the cookie trigger.

#### H.7 Receive processing (handshake paths)

v1's rule 1 (size) holds for every datagram. Long-header types are processed by the core's handshake path, whatever connections exist at the source; short-header types reach only a connection found by CID (P.3, P.7). On a transport-secured listener the lookup key is (carrier session, CID): a CID that belongs to another session's connection is IGNORED as `wrong_session`.

**State gate** (v1's rules 2 and 3 restated for v2; review finding Q). Before any AEAD, byte 0 is checked against the receiver and its state, and a mismatch is IGNORED under a counted reason:
- at the server: a type the server never receives (CookieReply, Challenge, Refuse) or a reserved byte-0 value → `wrong_type`; a short header whose CID names no connection (on a transport-secured listener, none of this session's) → `unknown_cid` (or `wrong_session`);
- at a requesting client: a type a client never receives (ConnectRequest `0x50`, ChallengeResponse `0x53`) or a reserved byte-0 value → `wrong_type`; a short header → `state`;
- at a responding or connected client: ConnectRequest, ChallengeResponse or a reserved value → `wrong_type`; every other long-header type → `state`; a short header whose CID is not its connection's → `unknown_cid`, before any AEAD, so it never counts toward the integrity limit (as at the server);
- a ChallengeResponse whose `counter` is at or above `COUNTER_LIMIT` → `counter`, before the blob is opened (v1's rule 3 bound counters below 2⁵³ the same way). Every check that fails is IGNORE under the named reason, except where stated; a server never applies FATAL without a connection.

**ConnectRequest** (server)
1. The datagram is exactly `HS` bytes. Else `size`.
2. `protocolId` is the server's own. Else `protocol`: an unknown protocol gets no reply.
3. It decodes (H.3), the cookie bytes are zero when `cookieTag` is 0, and the padding is all zero. Else `malformed`.
4. `expiresAt` is valid and within `maxTtl` + `TOKEN_SKEW` of token time (v1). Else `token_time`.
5. `keyId` names a live epoch key of this server. Else `unknown_key`.
6. *Local:* cookie. If the server requires one: `cookieTag` 0, or a tag naming no live period → send CookieReply within the CookieReply budget (else `cookie_budget`), and stop; a live tag whose MAC fails is counted as `bad_cookie` and answered the same way, within the same budget. A server that does not require a cookie skips this step; the cookie bytes still enter `th`.
7. *Local:* pre-open budget. Else `open_budget`.
8. The used-token entry, if any: consumed → `token_consumed`; bound to another source → `token_elsewhere`; *local* pacing and cap → `challenge_pacing`, `challenge_cap`.
9. The token opens (H.3). Else `token_open`.
10. Its plaintext decodes. Else `token_malformed`.
11. Its address set equals the server's own. Else `wrong_address`.
12. Its suite is 1 or 2. Else `unknown_suite`. The `client_share` agrees with the suite: all zero under suite 2, and not all zero under suite 1. Else `malformed` (re-verification D5: one code for every share that disagrees with the suite, decided here, before any draw).
13. The token's allocation is live and hosted on this core. Else REFUSE `allocation_unknown`. No entry is created or updated.
14. The identity is not refused and not in its rejoin backoff. Else REFUSE `identity_refused` or `rejoin_backoff`. No entry is created or updated.
15. *Local*, in this order: for a new entry, the core-wide entry cap (else `core_tokens`) and the identity's cap of 4 unconsumed entries (consumed entries never count toward it; at 4, the identity's oldest unconsumed entry is evicted, so this cap never drops a request); the allocation's entry cap (else `allocation_tokens`); the allocation's handshake budget (else `allocation_budget`); the server-wide handshake budget (else `handshake_budget`). An entry past H.6's retention (token time, as this datagram raises it, at or past its `expiresAt` × 1000, and more than the blob lifetime since its last Challenge) counts toward none of these caps and is never the entry evicted: the server treats it as absent here, whenever it frees it, and a refused draw frees none (H.5; V13).
16. Policy: the token's `simId` is the allocation's, the identity holds a slot or one is free, and the shard can admit another connection (its capacity and memory budget). Else REFUSE `incompatible`, `session_full` or `server_full`: draw 32 bytes, then record or update the entry (applying step 15's eviction, so an identity never holds more than 4 unconsumed entries on this path either; re-verification D3), then seal and send Refuse (H.3).
17. Draw and compute (H.6 step 3). A non-contributory DH (a low-order share other than all zero, which step 12 already dropped) → `share`: the draw is consumed, and the entry is recorded or updated as if a Challenge had been sent, so a `share` drop counts against the token's pacing and cap (review X).
18. ACCEPT: record or update the entry (applying step 15's eviction) and send the Challenge.

**Draw before state** (verification R4; re-verification D1). The rule applies to a request that reaches a draw (a Refuse at steps 13, 14 or 16, or a Challenge at step 17): every state change it causes (its budget charges, the identity eviction of step 15, creating or updating the entry) is committed only after that draw has succeeded, and a refused draw commits none of them, so the datagram counts as never received (H.5). A request that ends without a draw (a drop at any step, or a CookieReply at step 6) commits the charges it has incurred, its pre-open, CookieReply, verify and handshake budget charges, at the step where it ends, so a flood that is dropped is still charged.

**ChallengeResponse** (server)
1. It decodes (H.3), and its `counter` is below `COUNTER_LIMIT`. Else `malformed`, `counter`.
2. *Local:* pre-authentication verify budget: the CID bucket first, then the source's prefixes and the shared pool. Else `verify_budget`.
3. `blobKeyTag` names a live blob key and the blob opens. Else `blob_open`.
4. The blob's plaintext decodes. Else `blob_malformed`.
5. The blob's age is within the blob lifetime. Else `blob_expired`.
6. The blob's source equals the datagram's source, and its CID the header's. Else `address_mismatch`, `cid_mismatch`.
7. The used-token entry exists and is not consumed. Else `token_consumed`.
8. The response opens under the blob's c2s key at its counter, and its plaintext is empty. Else `response_open`.
9. The allocation is still live, and the identity is neither refused nor in its rejoin backoff (H.7 step 14's conditions, judged now). Else `refused_since`, counted.
10. No live connection on this core uses the CID. Else `cid_collision`.
11. *Local:* capacity, counting a superseded connection as replaced. Else `capacity`.
12. ACCEPT: H.6 step 5. The connection's replay window commits this counter.

**Client, requesting** (only datagrams from the server address it is using; a datagram from any other source is IGNORED as `wrong_source`)
- **CookieReply:** it decodes, and `client_random` matches. Else `malformed`, `echo`. ACCEPT: the client keeps its 4 newest cookies, forgetting the oldest, and later requests carry the newest.
- **Challenge:** it decodes, `client_random` matches, and its cookie field is that of a request the client sent and still holds. Else `malformed`, `echo`. Under suite 2 (from the client-token entry) its `server_share` is all zero. Else `malformed`. *Local:* at most 2 Challenges per 100 ms resend interval reach the DH, else `challenge_budget`; the budget refills each interval, so a burst of junk delays the real Challenge by at most an interval. An attacker that observes the request and injects 2 junk Challenges every interval keeps the budget spent and can deny the attempt: the residual accepted in handshake.md §2.4 (verification R6). A non-contributory DH → `share`. The client derives the keys of the request the echo names and opens at counter 0. Else `challenge_open`. A Challenge that authenticates with a non-zero plaintext, or a size other than the answered request's, is FATAL: the client abandons the attempt with `challenge_malformed`. ACCEPT: H.6 step 4; the client's replay window commits counter 0.
- **Refuse:** it decodes, and `client_random` matches. Else `malformed`, `echo`. Its cookie field names a request the client sent and still holds (else `echo`), and it opens under that request's Refuse key (else `refuse_open`). An authenticated Refuse whose plaintext is empty, or malformed for a known reason, is FATAL: the client abandons the attempt with `refuse_malformed`. ACCEPT: the client abandons the attempt with `refused(reason)`, a generic refusal for an unknown reason.

**Client, responding or connected:** Data and Disconnect, as v1; every long-header type is IGNORED (`state`).

#### H.8 Key update and the integrity limit (sealed profile)

- A sender moves from phase n to n+1 after 2³⁰ packets or 1 hour under phase n, whichever comes first, and signals it with the key-phase bit (P.1, P.3). It MUST NOT move to n+2 before it has received the peer's acknowledgement (a reliability ack) of a packet it sealed under n+1.
- The counter does not restart at an update: phase n+1's first packet carries the counter after phase n's last, and the receiver checks it against the same window (H.5).
- **Which key a packet's bit names** (RFC 9001 §6.3's rule over the continuous counter; verification finding R1). A receiver in phase m records `first_m`, the lowest counter it has committed under phase m. A packet whose key-phase bit matches phase m is opened with phase m's key. A packet whose bit differs is:
  - the **previous** phase (m − 1) if its reconstructed counter is below `first_m`: opened with the previous key while the local grace keeps it, else IGNORED (`old_phase`);
  - a **possible next** phase (m + 1) if its counter is above every counter committed in the window: opened with the next key, which the receiver **precomputed** when it committed phase m (RFC 9001 §6.3), so trying it costs no derivation and its timing does not depend on whether the packet is real. If it authenticates, the receiver commits phase m + 1 and its `first_{m+1}`, precomputes phase m + 2's key, and erases nothing until its grace for phase m ends;
  - anything else (a differing bit at a counter between `first_m` and H): IGNORED (`phase`).
  - In phase 0 there is no previous phase, so a differing-bit packet whose counter is below `first_0` is IGNORED (`phase`) as well; only one above every committed counter is tried, as a possible phase 1.

  Every one of these packets still passes the one window first (H.5).
- **Detecting an early update.** "Acknowledged" is checked against what the receiver itself has sent: a sender can have received an acknowledgement of a phase-m packet only if the receiver sent one. So a packet that authenticates as phase m + 1 when the receiver has not yet sent any acknowledgement covering a packet it received under phase m is a peer moving two phases without the required acknowledgement, and the receiver closes with `key_update_violation`. For m = 0 (the first update) there is nothing to check. A receiver that has sent such an acknowledgement accepts the update, even if that acknowledgement was lost, because it cannot tell.
- Each endpoint counts failed AEAD verifications over all of a connection's keys, and closes with `integrity_limit` at the 2³⁶th.

#### H.9 Path validation (framing: P.5–P.7)

This section applies to the sealed profile only. A transport-secured connection never changes path at this layer: its path changes are QUIC's, and its packets are bound to their carrier session (H.7).

- Only an ACCEPTED short-header packet that is the newest the connection has received moves the server's send path to its source: its reconstructed counter is above `H_before`, the highest committed counter of the direction's one window captured before the packet's own commit, in whatever key phase (P.4; wire-v2.md review E). A packet that ends IGNORE-AFTER-AUTH or FATAL moves nothing (P.7; wire-v2.md review C).
- Until the new path is validated, the server sends to it at most 3× the UDP payload bytes of authenticated packets received from it, and no datagram larger than the largest it has received from it, except the padded path challenge, which only the 3× budget binds. The challenge has the first claim on that budget: until it has been sent, no other send to the path may take the remaining budget below `MAX_DATAGRAM` (1,200 bytes), so the challenge goes out as soon as the budget first covers it. A path challenge of 8 random bytes, one protocol-entropy draw per challenge (H.5), travels in a sealed Data packet padded to `MAX_DATAGRAM`, sent once the 3× budget covers it. The client pads its path response to `MAX_DATAGRAM`. Only an authenticated, padded response echoing a padded challenge's bytes, from that address, validates the path. A path challenge's bytes are sent only to the address it validates; it is never carried by the reliable channel or re-sent on another path, and a retry draws new bytes. A client that changed its local address pads its first packet on the new path to `MAX_DATAGRAM`.
- **Every send counts** (P.6 S13; wire-v2.md review C). The 3× budget binds every datagram sent to an unvalidated path, whatever it carries: Data, a ping, a path challenge or response, a Disconnect; the size cap binds every one of them but the padded path challenge. A send they do not cover is not made, and is counted (`path_budget`); they take precedence over the S7 keepalive and the S12 answer. A path challenge travels server to client only and a path response client to server only; either in the wrong direction, in a datagram smaller than `MAX_DATAGRAM`, or on a transport-secured connection is FATAL (`path`).
- A path change back to the connection's last validated path, within the recency bound (*local*: the inactivity timeout, 5000 ms by default, since the last authenticated packet from that path), needs no validation and no 3× limit. After the bound it is validated like any new path. *Local:* a validation timeout returns the connection to its last validated path.

#### H.10 Constants

| Name | Value |
|---|---|
| `HS` (UDP) | `MAX_DATAGRAM`, 1200 |
| `HS_WT` (WebTransport) | 1148 |
| `TOKEN_SEALED` | 512 (P.12) |
| `CR_MIN` | 106 + `TOKEN_SEALED` |
| `MAX_BLOB` | 455 |
| `CH_MAX` | 599 |
| CID length | 8 |
| `client_random`, `server_random`, shares | 32 each |
| Cookie | tag 1 byte + 16-byte MAC; 2 live periods |
| Key update | 2³⁰ packets or 1 hour; counters continue across it |
| Counter sequences | one per direction per connection, from 0; one replay window (W = 256) |
| Integrity limit | 2³⁶ failures per connection |
| Epoch-key seal limit | 2²⁴ |

### P. The packet layer, the reliability layer and the model messages


#### P.1 Versioning and byte 0

`protocolId = appId:u16 << 16 | 2`. Byte 0 values: `0x40` Data phase 0, `0x41` Data phase 1, `0x42` Disconnect phase 0, `0x43` Disconnect phase 1 (short header); `0x50` ConnectRequest, `0x51` CookieReply, `0x52` Challenge, `0x53` ChallengeResponse, `0x54` Refuse (long header, H.3). Every other value is reserved, and a receiver IGNORES it (`wrong_type`).

#### P.2 Sizes

- `MAX_DATAGRAM` = 1200 (v1). `HS_WT` = 1148 (H.1).
- **Short header** 11 bytes: `u8 byte0 | 8B CID | u16 counterLow`. Sealed: then ciphertext and a 16-byte tag, so a sealed short-header datagram is at least 27 bytes. Transport-secured: then the plaintext, at least 11 bytes.
- **Plaintext ceiling:** 1173 bytes (UDP, sealed); 1137 (WebTransport, transport-secured).
- **Body ceiling** (after the 6-byte reliability header): 1167 (UDP); 1131 (WebTransport). Enforced at Data step 11.
- The maximum reliable message per direction is v1's.

#### P.3 Short-header packets

```
Data         u8 (0x40 | phase) | 8B CID | u16 counterLow | ciphertext of reliability plaintext | 16B tag
Disconnect   u8 (0x42 | phase) | 8B CID | u16 counterLow | ciphertext of (varU reason | reason fields) | 16B tag
```

- **AEAD** (as H.3's sealed packets): ChaCha20-Poly1305 under the direction's packet key of the phase the bit names (H.8), nonce = `0⁴ ‖ u64le counter` with the reconstructed counter (P.4), AAD = the 11 header bytes.
- **Transport-secured profile:** no AEAD and no tag; the key-phase bit is 0.
- **Disconnect reasons and fatal causes:** P.11's tables are normative. For a known reason, any byte sequence other than its fields (missing, extra, non-canonical) is malformed: the connection still closes, and the receiver reports `close_malformed`. So does an empty plaintext, and a reason the sender's role never sends. An unknown reason is a generic close, and the bytes after its `varU` are ignored; an unknown sub-code is a generic close of its reason.

#### P.4 Counters and reconstruction

- Counters are H.5's: one sequence per direction per connection, from 0, continuing across key updates; `COUNTER_LIMIT` = 2⁵³. A sender closes (`exhausted`, 0) rather than seal a counter ≥ `COUNTER_LIMIT`.
- `counterLow` = counter mod 2¹⁶. A receiver reconstructs it against H + 1 by P.10's procedure, H being the highest committed counter of the direction's one window, and IGNORES (`counter`) a result ≥ `COUNTER_LIMIT` before the AEAD. The replay predicate (`acceptable`, v1 §Replay window, W = 256) is evaluated on the reconstructed counter.
- **Newest** (review E). Let `H_before` be the window's highest committed counter captured before this packet's commit (P.7 step 6). A packet is the newest the connection has received if and only if its reconstructed counter c > `H_before`. That one definition is used everywhere: only the newest packet's acknowledgements are processed and its extensions applied (P.5), and only the newest moves the path (P.7, H.9). It replaces v1's `d > 0` over `remoteSeq`, which lags H after an IGNORE-AFTER-AUTH, so the two readings could split TS and Rust. Processed acks stay monotonic (each processed packet's counter exceeds every earlier committed one), so v1's S10 argument holds. **Alternative rejected:** v1's `d > 0` over `remoteSeq`.

#### P.5 Reliability plaintext

```
u16 ack | u32 ackBits | message*
message: u8 kind
  0 unreliable        | varBytes payload
  1 reliable fragment | varU id | varBytes chunk
  2 reliable final    | varU id | varBytes chunk
  3 padding           | every remaining byte of the plaintext, each 0
  4 ping
  5 path challenge    | 8B data
  6 path response     | 8B data
  7–0x3F reserved (FATAL)
  0x40–0xFF extension | varBytes body(≤255)
     0x40 ECN counts  | body: varU ect0 | varU ect1 | varU ce
     0x41 ack_delay   | body: varU delay (8 µs units, ≤ 12500)
```

- **Sequence model** (v1's, over counters). A Data packet's seq is its counter; `diff16` and every rule of v1's §Sequence model apply to `counter mod 2¹⁶`. The receive state starts at the connection's creation with `hasRemote` = true, `remoteSeq` = the counter of the handshake packet this endpoint committed (client: the Challenge's 0; server: the accepted ChallengeResponse's), `bits` = 0. The send state's `n` is the newest counter this endpoint has sealed in the direction, of any type (ChallengeResponse, Data, Disconnect), and `acked` starts at its first counter of the attempt (0) (review F: read as "Data packets sent", `n` would make the server's first ack, naming the client's accepted ChallengeResponse, FATAL `ack_unsent` on every connection). An acknowledged value below 0 (from `ackBits` near the start) names nothing and is skipped, as v1's "< 1" was. An acknowledgement may name a handshake packet or a Disconnect; it releases nothing there. `remoteSeq` and `bits` follow v1's update rules over accepted packets; whether the acks are processed follows **Newest** (P.4).
- **Stale.** v1's duplicate cases cannot reach the reliability layer in v2 (the replay window refuses a second commit of a counter) except by counter aliasing from a peer breaking S2; a counter with diff16(counter mod 2¹⁶, `remoteSeq`) = 0 is stale, IGNORE-AFTER-AUTH. A Data packet whose counter is more than 32 below `remoteSeq` is stale: IGNORE-AFTER-AUTH, nothing parsed.
- **Ack-eliciting:** a packet carrying a message of kind 0, 1, 2, 4, 5 or 6. Kinds 3 and `0x40`–`0xFF` are not.
- **Padding** is the last message by construction; a non-zero padding byte is FATAL.
- **Extensions:** parsed and validated in every packet, applied only if the packet is the newest (P.4). A body over 255 bytes, a known kind twice in one packet, a known kind's body that does not decode canonically and completely, or a value outside its range (ack_delay above 12,500) is FATAL (`extension`). A non-canonical extension length, of a known or unknown kind, is FATAL `noncanonical` (12). An unknown kind's body is skipped and counted (`extension_skipped`).
- **ECN counts** are the packets this endpoint has received on the connection with ECT(0), ECT(1) and CE, counting each packet once, when its counter is committed at P.7 step 6 (a duplicate, a replay or a forgery never counts; RFC 9000 §13.4.1), each mod 2³²; a receiver computes increments mod 2³². Each increment is (new − old) mod 2³²; if any exceeds 2³¹ the extension is not applied and is counted (`ecn_decrease`). Increments that would make the applied counts' total exceed this endpoint's newest counter + 1 are FATAL (`extension`). A feedback extension received more than once in 100 ms is applied and counted (`feedback_rate`).

#### P.6 Sender obligations (v2 changes)

- **S1.** A Data packet's seq is its counter (P.4). The wire carries its low 16 bits in the header.
- **S2.** An endpoint MUST NOT seal a counter ≥ `acked` + 2¹⁵, `acked` being the highest of its own counters the peer has acknowledged (its first counter of the attempt until then). An endpoint whose next seal would break this MUST close the connection (`exhausted`, 1).
- **S7.** While connected, an endpoint MUST send an authenticated packet within 100 ms of receiving an ack-eliciting packet, and no later than after receiving 16 ack-eliciting packets since it last sent one. It MUST send an ack-eliciting packet at least every 100 ms, using a ping when it has nothing else to send. The server sends its first Data packet within 100 ms of creating the connection.
- **S11.** An endpoint MUST NOT send the ECN counts extension, or the ack_delay extension, in more than one packet per 100 ms each. It sends ECN counts only when a count has changed since the counts it last sent were acknowledged. It omits ack_delay when the delay exceeds 12,500 units. A packet carries at most one extension of each known kind.
- **S12.** A path challenge (server only) and a path response (client only) are sent in a packet padded to `MAX_DATAGRAM`, and a path challenge only to the address it validates (H.9). Neither is sent on a transport-secured connection.
- **S13.** Every datagram sent to an unvalidated path counts against H.9's 3× budget, whatever it carries (Data, ping, path challenge or response, Disconnect), and every one but the padded path challenge is bound by its size cap. Until the path's challenge has been sent, no other send may take the remaining 3× budget below `MAX_DATAGRAM` (H.9). A send the caps do not cover is not made, and is counted (`path_budget`); the caps take precedence over S7 and S12.

- **S5.** A sender MUST NOT send a fragment id ≥ (lowest unacknowledged id) + G, G being the peer's receive-window guarantee for that direction (P.9: `G_c2s` toward the server, `G_s2c` toward the client); v1's 1024 is G's largest value.

S3, S4, S6 and S8–S10 are v1's. S9's samples come from acknowledgements of ack-eliciting packets.

#### P.7 Receive processing: Data and Disconnect

After H.7's state gate (byte 0, CID lookup, `unknown_cid`, `wrong_session`):
1. The datagram is at least 27 bytes (sealed) or 11 (transport-secured). Else IGNORE (`malformed`).
2. *Local:* pre-authentication verify budget: the connection's if the source is its current path, else the source's prefix budget (H.9). Else IGNORE (`verify_budget`). This is the one charge for the AEAD a datagram costs, a forgery's included: a forgery from the current path's address is charged to the connection's verify budget, which is work-conserving (SPEC §4.5), and never to the step 7 budget.
3. Reconstruct the counter (P.4). At or above `COUNTER_LIMIT`: IGNORE (`counter`). Not acceptable to the window: IGNORE (`replayed`). Capture `H_before` (P.4).
4. Select the key by the key-phase bit (H.8): `old_phase` or `phase` is IGNORE. On a transport-secured connection a bit of 1 is IGNORE (`phase`).
5. Open under that key. Else IGNORE (`forged`), and count a failed verification toward the integrity limit.
6. Commit the counter (a refused commit, a duplicate authenticated concurrently, is IGNORE (`internal`), v1's code) and refresh the inactivity timer. A newly authenticated next phase is committed by H.8, which may close with `key_update_violation`.
7. *Local:* post-authentication rate limit. Over it: IGNORE-AFTER-AUTH (`post_auth_limited`). In v2, at the server, it is the connection's byte-charged inbound budget, each authenticated datagram charged at least 128 bytes (budgets.md §4), so only the connection's own new datagrams spend it. A client has no inbound budget (it would drop States).
8. Disconnect: ACCEPT. The connection closes with the peer's reason (P.3), with no reply.
9. Data on a responding client: the client becomes connected.
10. Stale (P.5): IGNORE-AFTER-AUTH (`stale`, new in v2).
11. The plaintext holds the 6-byte reliability header and the body is at most the profile's body ceiling (P.2). Else FATAL (`body_size`).
12. Parse the body: messages until the plaintext ends. A reserved kind, truncation, a kind-1 fragment with an empty chunk, a non-zero padding byte, or a malformed known extension is FATAL (with P.11's cause). A path challenge received by the server, a path response received by the client, either in a datagram smaller than `MAX_DATAGRAM`, or either on a transport-secured connection, is FATAL (`path`).
13. Validate against the current state as v1's step 11, with the receive direction's guarantee G (P.9) in place of v1's 1024 in its fragment-window and RX1 rules (a fragment id ≥ `nextExpected` + G is FATAL, `fragment_window`), and a path response against H.9: a response that validates nothing is counted (`path_unmatched`, new in v2) and the rest of the packet processed. A skipped unknown extension is counted (`extension_skipped`); it is not a drop.
14. ACCEPT: if the packet is the newest (P.4), process its acks and apply its extensions; update the sequence state; store the fragments and deliver (v1); answer a path challenge (S12, S13); record a path response (H.9).
15. If the packet is the newest (P.4) and its source is not the current path: H.9's path change (server). Only an ACCEPTED packet reaches this step (review C: draft 0.1 moved the path at step 7, before the checks that could end the packet FATAL).

Every FATAL closes with `protocol_violation` and its cause.

#### P.8 Model messages

The first-byte table and its FATAL rule are v1's. Every v2 model decoder is canonical-only (P.13's list is normative); a refused model message is FATAL (`model`).

```
0x10 State    (reliable)   u8 reason(0 start, 1 resync) | varU epoch | 32B simId | varU slot | varU playerCount(1..32)
                           | varU tickRate(1..1000) | varU hashInterval | tick+1 | row lastInputs | varBytes state
0x11 Inputs   (unreliable) varU (count × 2 + hasConfirmed), count ≤ 32 | u16 startLow | [u16 confirmedLow, if hasConfirmed]
                           | run inputs | varU (epoch × 2 + hasHash) | [u16 hashLow | u32 fnv1a32(serialize(confirmed state))]
0x12 Confirm  (unreliable) highestReceivedInputTick+1 | headTick+1 | varU startTick | varU count(≤64) | row*
0x20 Welcome  (reliable)   varU tickRate | varU snapshotEveryTicks | serverTick+1 | 32B simId | varU maxWorldEntities(1..2²⁰)
0x21 Input    (unreliable) u16 newestSeqLow | varU (count × 2 + hasAck), count ≤ 16 | run inputs
                           | [u16 ackLow, if hasAck] | [view run, if hasAck and count > 0]
0x22 Snapshot (unreliable) as v1
view run: varU (mask × 2 + hasViewless) | [varU k (1..n), if hasViewless] | [varI anchor, if k < n] | for each set bit j, ascending: varI d_(j+1)
```

- **Runs and rows:** v1's rules, plus: a set bit marks a changed item, so a set bit on an item equal to its reference is malformed.
- **Epoch** (per connection). A start State carries 0, and each resync State the previous State's epoch + 1. Inputs echo the epoch of the newest State the client has applied. The server ignores, and counts, the `confirmedTick` acknowledgement and the hash of an Inputs whose epoch is older than its newest State's for that connection, and processes its inputs as any other; an epoch above it is FATAL (`model`). An Inputs of an older epoch skips its `confirmedLow` and hash range checks; `startLow` and its inputs are processed. `epoch × 2 + hasHash` is at most 2³² − 1, so the epoch is below 2³¹: a server closes with `exhausted` (3) rather than send epoch 2³¹. Confirm carries no epoch.
- **Lockstep ticks:** `startLow`, `confirmedLow` and `hashLow` reconstruct to the value congruent to them modulo 2¹⁶ in [T − 2¹⁵, T + 2¹⁵), T the server's commit head; below 0 is FATAL. A v2 lockstep session's `history_ticks` and `max_lead_ticks` are each at most 2¹⁴. The server closes a connection with `exhausted` (4, `tick_window`) when its commit head passes 2¹⁴ ticks beyond the newest `confirmedTick` it has applied from it, or, before it has applied one, beyond the tick the client joined at. A resync State whose tick is more than 2¹⁴ from the client's own local tick, either way, is FATAL (`model`), before a step: the bounds above keep an honest server inside it (M2-E52). A resync State's slot, player count, tick rate and hash interval are the session's; others are FATAL (`model`) (M2-E53). A client's prediction cap is at most 2¹⁴ − 64.
- **`newestSeq`:** `newestSeqLow` reconstructs to the value congruent to it modulo 2¹⁶ in [R − 2¹⁵, R + 2¹⁵), R the highest `newestSeq` received on the connection (0 before any); below 0 or above `MAX_INPUT_SEQ` is FATAL.
- **Acknowledgement:** `ack = T − ((T − ackLow) mod 2¹⁶)`, T the server's tick when it decodes the Input. `hasAck` with no server tick yet, or a result below 0, is FATAL (v1's `AckBeyondTick`). A reconstructed ack naming a snapshot the server did not send this client has no baseline of its own, as in v1; the server may still build on a world the client acknowledged earlier and holds (V12). The server closes a connection with `exhausted` (4, `tick_window`) when its tick passes 2¹⁵ beyond the newest ack applied from it (before one, its join tick).
- **Snapshot stall:** a replication client that has applied no new snapshot (one whose tick exceeds the newest it holds) for 5,000 ms while connected (the first counted from Welcome) closes with `stalled`. A view too far from its ack to encode (2²⁰ ÷ 256 ticks) also closes `stalled`; above 819 Hz this precedes 5,000 ms.
- **View run.** The oldest k inputs (k = 0 without `hasViewless`) have no view; a viewless input is one the client created before it held a snapshot, in every copy. An Input with `hasAck` = 0 carries no view run, and all its inputs are viewless. With the other inputs numbered 0..m−1 oldest first (m = n − k): view_(m−1) = ack × 256 − anchor and view_(m−1−j) = view_(m−j) − 256 − d_j, in 64-bit signed arithmetic. Mask bit j − 1 is set if and only if d_j ≠ 0; no bit is at or above m − 1. The server takes a viewless input's view as its floor and counts it (`view_none`). The anchor and every d have magnitude below 2²⁰; beyond is FATAL. Nothing else about a view is FATAL: the server replaces a view after its tick × 256 with that (`view_future`) and one older than its floor or than `maxRewindTicks` before its tick with that bound (`view_bounded`), counting each.
- **The steady rule:** a client's claimed view advances by exactly 256 per input except when its interpolation delay changes (a clock correction counts), at most once in any 16 consecutive inputs. A server counts an Input whose view run has more than one non-zero d (`view_unsteady`); it is never FATAL.
- **Snapshot:** v1's grammar, P.13's rejects, and the world after it applies holds at most `maxWorldEntities` entities. A client holds each world it applied until it applies a Snapshot whose tick is congruent to it modulo 128; a server may build on a world the client acknowledged while it has sent no Snapshot whose tick is congruent to that world's since (V12).
- **`simId` and the world cap:** a client that does not run the State's or Welcome's `simId` closes with `incompatible` before stepping, and so does a replication client when Welcome's `maxWorldEntities` exceeds its own per-world limit (C15's `ClientConfig.max_world_entities`, at most 8,192 by V12; review G: draft 0.1 compared it with 2²⁰, so a Welcome of 100,000 passed and the client later failed terminally with `WorldTooLarge`).

#### P.9 Constants

| Name | Value |
|---|---|
| `protocolId` wire version | 2 (test harness `0x4d500002`) |
| Short header | 11 bytes; CID at offset 1, `counterLow` at offset 9 |
| Counter on the wire | low 16 bits; reconstructed against H + 1 |
| `COUNTER_LIMIT` | 2⁵³ |
| Plaintext ceiling | 1173 (UDP); 1137 (WebTransport) |
| Body ceiling | 1167 (UDP); 1131 (WebTransport) |
| Reliability header | `u16 ack ‖ u32 ackBits`, 6 bytes |
| Extension range | `0x40`–`0xFF`, body ≤ 255 |
| Receive-window guarantee `G_c2s` | 16 fragments (client to server; S5's window is min(1,024, G)) |
| Receive-window guarantee `G_s2c` | 1,024 fragments (server to client) |
| Feedback rate caps | ECN counts and ack_delay: each at most one packet per 100 ms |
| `TOKEN_SEALED` | 512 |
| Client-token entries | 1..4 |
| `simId` | 32 bytes |
| `maxWorldEntities` | 1..2²⁰ |

#### P.10 Counter reconstruction

The wire carries `counter mod 2¹⁶`. The receiver reconstructs the full counter against H + 1, H being the highest counter its one replay window has committed (H.5), as QUIC reconstructs packet numbers (RFC 9000 Appendix A.3):

```
reconstruct(t):                 t = the 16-bit wire value; H committed
  e    = H + 1
  c    = (e − (e mod 2¹⁶)) + t
  if c + 2¹⁵ ≤ e:                c = c + 2¹⁶
  else if c > e + 2¹⁵ and c ≥ 2¹⁶: c = c − 2¹⁶
  c ≥ COUNTER_LIMIT (2⁵³): IGNORE (counter), before the AEAD
```

- **Always H to reconstruct against.** Both ends commit a counter in the handshake before any short-header packet can be accepted: the client the Challenge's 0, the server the accepted ChallengeResponse's. So no short-header packet arrives with an empty window.
- **The sender's bound** (S2, P.6): an endpoint MUST NOT seal a counter at or above `acked` + 2¹⁵, `acked` being the highest of its own counters the peer has acknowledged (its first counter of the attempt until then). The receiver acknowledged only counters it committed, so H ≥ `acked`, and every counter a conforming sender seals lies below H + 1 + 2¹⁵: inside the reconstruction window. A counter below H − 255 fails the replay window whatever it reconstructs to. Under the bound reconstruction is exact; an attacker's packet that reconstructs wrongly fails the AEAD, which counts toward the integrity limit like any forgery.

#### P.11 Close reasons and fatal causes

Disconnect's plaintext is `varU reason`, then that reason's fields, then nothing. A reason the receiver does not know reads as a generic close, and the receiver ignores every byte after its `varU`, so later versions may add reasons with fields. A known reason whose fields are malformed still closes the connection (the packet authenticated); the receiver reports `close_malformed(reason)` and counts it. A Disconnect is sent three times (v1's SHOULD) and never acknowledged.

| Code | Reason | Sent by | Fields | Client rejoins automatically | Source |
|---|---|---|---|---|---|
| 0 | `closed` | either | — | no | the application ended the connection (player left, session over) |
| 1 | `inactivity` | either | — | yes | S8's timeout (best effort: the peer is likely gone) |
| 2 | `protocol_violation` | either | `varU cause` (below) | no | a FATAL receive |
| 3 | `superseded` | server | — | no | H.6 step 5: a new connection for the identity |
| 4 | `integrity_limit` | either | — | yes, with a new token | H.8 |
| 5 | `key_update_violation` | either | — | no | H.8 |
| 6 | `exhausted` | either | `varU which`: 0 `COUNTER_LIMIT`, 1 unacknowledged (S2), 2 fragment ids (S3), 3 resync epoch (P.8), 4 `tick_window` (P.8: a lockstep client 2¹⁴ ticks behind the head, a replication client's ack 2¹⁵ behind the tick) | yes | a sequence limit |
| 7 | `congestion` | either | — | no | the circuit breaker (SPEC §4.8; M2-WP10 `resilience.md` §1: after 60 s of continuous floor, at a trip whose doubled hold would pass 60 s, or at the connection's third trip, counted over its life and never reset) |
| 8 | `too_slow` | server | `varU retryAfterMs` | no | SPEC §7 M2, server-enforced backoff (M2-WP10: 3 behind-history resyncs in 300 s) |
| 9 | `resync_timeout` | server | — | yes | SPEC §7 M2 |
| 10 | `nondeterminism` | server | — | no | the sim-nondeterminism close (SPEC §4.2; M2-WP10: a mismatch within 2 hash intervals after a resync, or the third mismatch resync of the identity in the session); the identity is refused for the session |
| 11 | `incompatible` | client | — | no | a `simId` the client does not run, or a session parameter it cannot meet (P.8) |
| 12 | `sim_fault` | server | — | yes, elsewhere, through the backend | the session ended by a sim fault (SPEC §7 M2; M2-WP10 `resilience.md` §3): a fault on the all-neutral row; in lockstep, the third unattributed substitution within 60 s (a fault that needs two inputs together is substituted and counted, and ends the session only at the third); in replication, an `Authoritative::step` fault. Every client of the session closes with it. A single-input culprit is still closed `sim_culprit`, even when a pair fault is present in the same tick |
| 13 | `server_shutdown` | server | — | yes, through the backend | the process is stopping |
| 14 | `application` | either | `varU code`, the title's own | the title decides | a title-defined close |
| 15 | `sim_culprit` | server | — | no | this client's own inputs fault the sim: lockstep's single-input culprit, replication's third faulting input in 60 s (M2-WP10 `resilience.md`); its slot is released with no grace and its identity is refused for the session, so a rejoin meets Refuse `identity_refused` (H.7 step 14) |
| 16 | `internal` | server | — | yes, through the backend | a contained panic ended the session (SPEC §7 M2 panic containment); not `sim_fault`, which would refuse nobody's identity but blames the sim, nor `sim_culprit`, which would refuse an innocent identity |
| 17 | `stalled` | client | — | yes | a replication client that has applied no new snapshot for 5,000 ms, or a view too far from its ack to encode (P.8 › Snapshot stall) |
| 18 | `session_cost` | server | — | yes, elsewhere, through the backend | the session exceeded its step cost ceiling with no single-input culprit: the all-neutral row over the ceiling, or the third unattributed `cost_substitution` within 60 s (budgets.md §3.2, G4); every client of the session closes with it. A single-input culprit of an over-ceiling step is closed `sim_culprit` |
| 19 | `client_cost` | server | — | no | this client's outbound work in one tick exceeded its per-client budget (budgets.md §3.2, G4); that client alone is closed |

**Fatal causes** (`protocol_violation`'s field): 0 `body_size` (Data step 11), 1 `kind` (an unknown or reserved kind), 2 `truncated`, 3 `empty_chunk`, 4 `ack_unsent`, 5 `fragment_window`, 6 `fragment_conflict` (RX1), 7 `message_size`, 8 `model` (a model message the receiving side refuses), 9 `extension` (a known extension, malformed), 10 `padding`, 11 `path` (a path challenge or response that is malformed, misdirected, under-padded or on transport-secured, P.7 step 12), 12 `noncanonical` (a non-canonical primitive in the reliability layer, such as an over-long `varU`). A non-canonical extension length, of a known or unknown kind, is FATAL `noncanonical` (12). A specific cause takes precedence over `truncated` (a truncated path frame is `path`, a truncated extension `extension`). An unknown cause reads as a generic violation.

- **Receive details** (review K). An empty Disconnect plaintext, a known reason whose fields are malformed, and a reason the sender's role never sends (a client's `superseded`, a server's `incompatible`) each close the connection and are reported as `close_malformed(reason)` and counted; the receiver never acts on them as their reason. An unknown sub-code (`exhausted`'s `which`, `protocol_violation`'s cause) is a generic close of its known reason. The role rule is per reason: a known sub-code its sender's role never sends reads as that reason, never `close_malformed`.
- **Local outcomes:** `handshake_timeout` and `path_too_small` are local close reasons (`docs/m2/CONTRACTS.md` C7v2), never sent. An inactivity close is both local and sent: the endpoint closes at its own timeout and sends `inactivity` (code 1) best effort, as row 1 says.
- **The Refuse reason list** is H.3's, a list of its own: a Refuse answers an attempt that has no connection, so a Disconnect never carries a Refuse code.

#### P.12 Connect token v2

The sealed token's plaintext (H.3: ChaCha20-Poly1305 under `EK[keyId]`):

```
u8 suite (1 | 2) | addrSet | 32B K_tok | 16B allocationId | 32B playerId | 32B simId
  | varBytes userData(≤256) | zero padding to exactly TOKEN_SEALED − 16 bytes
```

- **Decoding.** The decoder reads `suite` as a `u8` and does not judge it: H.7 step 12 refuses a suite other than 1 or 2 as `unknown_suite`. It rejects (`token_malformed`) a malformed address set (H.2), userData over 256 bytes, and a non-zero padding byte.
- **Sizes.** The largest plaintext is 398 bytes (an address set of both families, 27; 256 bytes of userData), so 98 bytes stay free under `TOKEN_SEALED` = 512, and `CR_MIN` = 618 fits both handshake sizes.
- **`simId`** is 32 bytes, the full SHA-256 digest of SPEC §4.12's manifest (lockstep) or of the entity schema and input codec (replication).

**The client token** (the backend's response, over hybrid TLS):

```
u32 protocolId | u32 expiresAt | u8 n (1..4) | n × entry
entry   addrSet | u8 suite | u32 keyId | 12B nonce | TOKEN_SEALED bytes sealedToken | 32B K_tok
```

- Entries are in the backend's order of preference; each has its own address set, key ID, nonce, sealed token, suite and `K_tok` (handshake.md §1.3, R4). The client uses the entry's suite to send a zero share or not (handshake.md §2.2). Decoders check `protocolId` first, then refuse, each with its own typed error (review J): n outside 1..4 (`entry_count`); a suite other than 1 or 2 (`suite`: the client must know whether to send a zero share); two entries whose address sets share any address (`address_overlap`: a stricter rule than equal sets, since one listener's address in two entries would send one attempt's request to two servers' records); two entries with equal `K_tok` (`duplicate_key`: any listed server could then impersonate the client to the others, handshake.md §1.3); and trailing bytes (`trailing`).

#### P.13 Canonical-only model decoders

Every v2 model decoder accepts exactly the bytes its canonical encoder produces; any other is FATAL (`protocol_violation`, cause `model`). A fuzzed decoder's accepted inputs then re-encode byte for byte, which the v2 round-trip properties assert. For Snapshot, equality is up to update order and despawn order, which follow the sender's priorities; P.13's list is the rule. A body is judged only when parsed: a duplicate, stale or missing-baseline Snapshot is dropped unparsed. The v1 leniencies this removes, each a reject in v2:
- **Runs and rows** (E9): a set mask bit on an item equal to its reference (the previous item in a run; the previous row's item in a row after the first).
- **Snapshot:** a set field bit whose delta is 0; an update that is not new and whose field mask is empty; `isNew` on an entity the reference world holds with the same type; an update id repeated within one snapshot; an id both despawned and updated in one snapshot (the server diffs one world against another, so an id is either gone or present; v1 already refuses the form whose update is not new, V11); a despawn repeated in one snapshot (V11); a despawn of an entity the reference world does not hold; a world that would exceed `maxWorldEntities` (P.8).
### Errata (v2)

**v2 errata, batch 1** (2026-11-02, after the tag `m2-contracts-freeze`, which does not move; `protocolId` unchanged; no conforming sender's bytes change; nothing in the v1 part, `vectors/v1` or `docs/m1` changes). From the M2-WP12 and M2-WP13 reviews: AI review, not independent review.

| # | Change | Where | Reason |
|---|---|---|---|
| V1 | An empty Refuse plaintext is malformed, and authenticated it is FATAL `refuse_malformed` | H.3 › Refuse plaintext grammar; H.7 › Client, requesting › Refuse | Rust and TS split on identical bytes; follows P.3's empty Disconnect |
| V2 | The decoders also reject family 6 with an IPv4-mapped or link-local address, and family 7 with an address that is not link-local | H.2 | A mapped address in family 6 passed the decoder, so the issuer's overlap check missed it against its family 4 form, against H.2's canonical address and its disjoint-sets rule; a link-local address without its scope passed too |
| V3 | The role rule is per reason; a known sub-code the sender's role never sends reads as its reason | P.11 › Receive details | The rule named reasons, not sub-codes, so a client's `exhausted` 3 or 4 had no stated reading. The connection closes either way; only the label differed |
| V4 | d = 0 can reach the reliability layer only by a peer breaking S2, and is stale, IGNORE-AFTER-AUTH | P.5 › Stale | "Cannot reach" was false: P.7 step 7's IGNORE-AFTER-AUTH advances H and not `remoteSeq`, so a peer breaking S2 can alias a counter onto `remoteSeq`. This pins v1's rule, which TS keeps |
| V5 | A non-canonical extension length is FATAL `noncanonical` (12), of a known or unknown kind | P.5 › Extensions; P.11 › Fatal causes, cause 12 | Causes 9 and 12 both applied. Both are FATAL, but the cause is compared, so vectors need one; this pins TS's |
| V6 | For Snapshot, equality is up to update order and despawn order; a body is judged only when parsed | P.13 | "Exactly the bytes" could not hold for Snapshot: update order follows priority scores, so permuted orders are accepted, and a body is never parsed when its tick is held or its baseline is missing. M2-E13 scopes C15v2's round-trip clause the same way |
| V7 | An older epoch's Inputs skips its `confirmedLow` and hash range checks | P.8 › Epoch | P.8 did not order the epoch check against the range checks: TS skips them for a stale epoch, so a `confirmedLow` that is FATAL in the current epoch is accepted there, and Rust could split from it |
| V8 | A view too far from its ack to encode also closes `stalled` | P.8 › Snapshot stall; P.11, row 17 | 2²⁰ ÷ 256 = 4,096 ticks, which is under 5,000 ms above 819 Hz (about 4.1 s at 1000 Hz), so the close comes before the time P.8 stated |
| V9 | The FATAL for a malformed authenticated Challenge names its outcome, `challenge_malformed` | H.7 › Client, requesting › Challenge | H.7 named no outcome for it, unlike Refuse's `refuse_malformed`; TS already reports this one, and M2-E12 adds it to C7v2 |

**v2 errata, batch 2** (2026-11-04, from the M2-WP14 review; AI review, not independent review; the tag does not move, `protocolId` unchanged, no conforming sender's bytes change).

| # | Change | Where | Reason |
|---|---|---|---|
| V10 | A CookieReply triggers at most one immediate client send per attempt; later cookies wait for the 100 ms send | H.6 step 2 | "Every 100 ms" and "then sends" left it open, and both implementations resent on every reply: an on-path party holding `client_random` got 22× its bytes sent at one instant (1,000 forgeries, 54 KB in, 1.2 MB out). Residual R6's cookie eviction is unchanged |

**v2 errata, batch 3** (2026-11-09, from the M2-WP16 review; AI review, not independent review; the tag does not move, `protocolId` unchanged, no conforming sender's bytes change).

| # | Change | Where | Reason |
|---|---|---|---|
| V11 | P.13's list gains a despawn repeated in one snapshot, and its despawned-and-updated entry is a v1 leniency only in the `isNew` form | P.13 | Both v2 decoders already refuse a repeated despawn, but "the list is the rule" (V6) left it unlisted. v1 refuses the delta form as an unknown entity, so calling it a removed leniency was wrong; both forms stay v2 rejects (E10) |

**v2 errata, batch 4** (2026-11-10, from M2-WP26; AI review, not independent review; the tag does not move, `protocolId` unchanged, no conforming sender's bytes change).

| # | Change | Where | Reason |
|---|---|---|---|
| V12 | A replication client holds each world it applied until it applies a Snapshot whose tick is congruent to it modulo 128, so `maxWorldEntities` above its own limit closes `incompatible` as before and a client's limit is at most 8,192 entities at 2²⁰ held entries. A server may build a Snapshot on a world the client acknowledged while it has sent no Snapshot whose tick is congruent to that world's since. An acknowledgement naming a snapshot the server did not send this client has no baseline of its own: the server may still build on a world the client acknowledged earlier and holds, by the rule above, and otherwise sends a Snapshot with no baseline. The field's domain stays 1..2²⁰ | P.8 › Snapshot, › `simId` and the world cap, › Acknowledgement | A sender's baseline was always its own choice. A client holding worlds for less would drop those Snapshots until it closed `stalled`. Only a client configuration changes; the decoders do not |

**v2 errata, batch 5** (2026-11-14, from the M2-WP21 part 2 review; AI review, not independent review; the tag does not move, `protocolId` unchanged, no conforming sender's bytes change).

| # | Change | Where | Reason |
|---|---|---|---|
| V13 | A used-token entry past H.6's retention counts toward no step-15 cap and is never the entry evicted; a server treats it as absent at the check, whenever it frees it, and a refused draw frees none. Retention ends strictly after the blob lifetime | H.6 › Used-token entries; H.7 › Server › step 15 | H.6 sets only the minimum retention, so when a server frees an expired entry is its own, and the identity's cap of 4 counted and evicted entries a server had not yet freed: the same datagrams evicted a live entry in one implementation and not the other. The rule fixes one answer whatever the freeing schedule. Retention ended at exactly the blob lifetime while step 5 still accepted a blob of that age, so at that instant whether a server had freed the entry decided its response (M2-WP21's review IDX-1); ending it strictly after, it outlives every blob step 5 accepts. Server behaviour only; `docs/m2/CONTRACTS.md` records it as M2-E37 |
## Async log (format 1)

**Version:** format 1, frozen at the M2 contracts freeze; provisional until M3 confirms it before persisting any record (SPEC §4.6). The async log is versioned by its own format byte, independently of `protocolId`, so this section sits outside both wire versions.

### AL.1 Conventions

The primitives (`u8`, `u32` little-endian, `varU`, `varBytes`) are those of §Primitive encodings, with its decoder rule: truncated data, over-long or non-canonical varints, out-of-range values and trailing bytes are refused. `‖` is concatenation. The async log is versioned by its own format byte, independently of `protocolId` (PLAN §1). Nothing in it uses the reserved model range `0x30–0x3F`.

### AL.2 Records

```
Genesis  u8 format(1) | u8 kind(0) | 16B sessionId | varBytes ruleId(1..64) | varU seatCount(1..64)
           | varBytes params(0..1024) | 32B initialState
Entry    u8 format(1) | u8 kind(1) | u32 version(1..2³²−1) | varU seat(0..63) | u8 origin(0..1)
           | varBytes command(0..4096) | 32B state | 32B hash
Snapshot u8 format(1) | u8 kind(2) | 32B genesisHash | u32 version | 32B head
           | (version > 0: 32B prev | varBytes headEntry(0..4170))
           | varBytes state(0..2²⁰)
```

| Field | Meaning |
|---|---|
| `format` | The layout version. This document is 1. |
| `kind` | 0 Genesis; 1 Entry; 2 Snapshot; 3–255 reserved. |
| `sessionId` | Opaque, compared bytewise. The issuer (the M3 backend) draws it from a CSPRNG; DST and tests seed it. Every value is accepted. |
| `ruleId` | Opaque, compared bytewise. It identifies the game's rules and its command, params and state codecs, the role `simId` plays for the real-time models (SPEC §4.12). Its 64-byte cap holds a `simId`, which is 32 bytes (Wire v2 P.12). |
| `seatCount` | The number of seats in the session. |
| `params` | The game's canonical encoding of its session parameters. Opaque to netcore. |
| `initialState` | `digest(state, serialize(initial(params)))`. |
| `version` | The entry's position in the chain. |
| `seat` | The seat the entry applies to. It is < `seatCount` (a chain rule, `async-log.md` §4.1; the decoder caps it at 63). |
| `origin` | 0: submitted by the seat's authenticated player. 1: the server's deadline default for that seat. 2–255 are reserved. |
| `command` | The game's command encoding: the bytes the server applied (it applies the decoded wire form, as TS does). |
| `state` | `digest(state, serialize(state after applying))`. |
| `hash` | The entry hash (AL.4); the new head. |
| `genesisHash` | Snapshot: the session's genesis hash. It catches a misrouted snapshot and nothing more: it is a label a supplier can write, and no digest ties it to a head past version 1. |
| `version`, `head` | Snapshot: the head the snapshot names, version 0 included. |
| `prev` | Snapshot: the head hash before the head entry. |
| `headEntry` | Snapshot: the head entry's record. This decoder does not decode it; the chain checks do (`async-log.md` §4.3). |
| `state` (Snapshot) | The game's state encoding, not a digest. |

### AL.3 Versions

- The head of a log is a (version, hash) pair. Genesis is head (0, `genesisHash`). Entry *n* has version *n*, and its hash is head *n*.
- Versions are consecutive. The entry after head *v* has version *v* + 1, computed with checked arithmetic.
- A writer MUST refuse an append at head 2³²−1. It MUST NOT wrap, saturate or start a new chain in place. The session can then only end; how it ends is the session API's, outside this layout.
- Every surface that carries a version as a wider type (a TS `number`, a JSON number, an HTTPS field) MUST refuse a value that is not an integer in [0, 2³²−1], or in [1, 2³²−1] where an entry is meant, with a typed error. It MUST NOT truncate or coerce it. On the record path a `u32` cannot hold 2³², so the refusal lives at those surfaces and at the append.

### AL.4 Digests and the chain

```
digest(tag, m) = SHA-256( u8 len(tag) ‖ tag ‖ m )         tag is ASCII, 1..255 bytes

stateDigest(S) = digest("netcore.async.state",   serialize(S))
genesisHash    = digest("netcore.async.genesis", the whole Genesis record)
entryHash(n)   = digest("netcore.async.entry",   head(n−1).hash ‖ Entry n's record bytes up to and excluding its 32B hash)
```

- **Domain separation.** The length byte makes the map from (tag, m) to the preimage injective, and the three tags are distinct. So two digests from different domains are equal only through a SHA-256 collision. That holds even when one domain's message is chosen to look like another's, for example a game state that serializes to an Entry record. A later domain (a signed head) takes a new tag and never reuses one of these.
- **Chain rule.** An entry *links* when its `hash` field equals `entryHash` computed over the replica's current head. Through `head(n−1)`, every head transitively commits to the genesis, and so to the session ID, the rules, the seat count, the params and the initial state.
- The digest is the full 32 bytes and is never truncated. Comparing it reveals nothing secret, so constant time is not required. TS's constant-time compare is harmless.

### AL.5 Format and kind

- A decoder accepts only the formats it implements. Today that is format 1.
- A log is single-format. Every record of a session has its genesis's format, so a format change means a new session or an M3 migration and never a mixed chain.
- **Changing format 1.** Before M3 persists any record, format 1 changes only through errata to this section. After M3's first persisted record, any change to an encoding, a cap or a digest takes the next format value, and format 1's decoder stays.
- Decoding is per kind. A genesis decoder refuses kind ≠ 0, an entry decoder refuses kind ≠ 1, and a snapshot decoder refuses kind ≠ 2.

### AL.6 Caps

| Cap | Value | Note |
|---|---|---|
| `ruleId` | 1..64 bytes | |
| `seatCount` | 1..64 | `varU`, so 1 byte |
| `seat` | 0..63 | decoder cap; the chain cap is `seatCount` − 1 |
| `params` | 0..1024 bytes | length `varU` up to 2 bytes |
| `command` | 0..4096 bytes | length `varU` up to 2 bytes; the game's codec decides whether an empty command is legal |
| Genesis record | 54..1142 bytes | 1+1+16+(1+64)+1+(2+1024)+32 at most |
| Entry record | 73..4170 bytes | 1+1+4+1+1+(2+4096)+32+32 at most |
| `headEntry` | 0..4170 bytes | the Entry record maximum; a chain check refuses an undecodable one |
| Snapshot `state` | 0..2²⁰ bytes | length `varU` up to 3 bytes |
| Snapshot record | 71..1,052,853 bytes | 1+1+32+4+32+1 at least; 1+1+32+4+32+32+(2+4170)+(3+2²⁰) at most |
| Entries in one log | 2³²−1 | AL.3 |

A serialized state has no cap as hashed, but is capped at 2²⁰ bytes in a snapshot record. A session whose state outgrows that keeps appending, and its snapshot refuses with a typed error (`SnapshotTooLarge`).

### AL.7 Decoding

A decoder takes one byte slice, which holds exactly one record. It checks the following in order, and the first failure decides the refusal:
1. The slice is empty: `Empty`.
2. It is longer than the kind's record maximum: `TooLong`.
3. Byte 0 is a format the decoder implements: otherwise `UnsupportedFormat`.
4. Byte 1 is the kind the decoder was asked for: otherwise `UnexpectedKind`, and a slice with no byte 1 is `Codec(Truncated)`.
5. Fields, left to right, each through the `PROTOCOL.md` primitive rules (`Codec(...)`) and then its own domain:
   - Genesis: `ruleId` length 0 → `EmptyRuleId`; `seatCount` outside 1..64 → `SeatCountOutOfRange`.
   - Entry: `version` 0 → `VersionZero`; `seat` > 63 → `SeatOutOfRange`; `origin` > 1 → `UnknownOrigin`.
   - Snapshot: `prev` and `headEntry` are present exactly when `version` > 0. `VersionZero` does not apply.
   - A `varBytes` length over its cap is `Codec(OverMaximum)`, judged before the body is read (`docs/m1/CONTRACTS.md` erratum C-E18's reading).
6. Bytes remain: `Codec(TrailingBytes)`.

A decoder refuses with a typed value and nothing else: no panic, no partial record, no default. The digests and the chain checks are not decoding (`async-log.md` §4.1).

### AL.8 Worked example

These values are illustrative: the state bytes are opaque stand-ins, not TS tic-tac-toe's serialization. They were computed independently twice, with Python `hashlib` and Node `crypto`, and the async vectors carry them as rows `dig-*`, `gen-a` and `ent-a` (`vectors/async/f1/`, which M2-WP25 creates; `async-log.md` §6), so this text and the vectors cannot drift apart unseen.

- Empty-message digests:
  - `digest("netcore.async.state", "")` = `f99b2657da7c77a8e4e432dce5d4ea5198f2f60ec8cf3d238deb433edc5cdbee`;
  - genesis tag: `e2341d72e12b21c6fa3f044636baed9c02fe8d9778ac9f84b9017fa4bba9c640`;
  - entry tag: `75987e5ddbbbfc4c568cb967ce0691061314c557415c77b7e9e61e5675c3dff2`.
- Genesis: sessionId `000102…0f`, ruleId `74747431` ("ttt1"), seatCount 2, empty params, and initial state bytes nine zero bytes (digest `5290026f…220b27ae`). The 57-byte record:
  `0100 000102030405060708090a0b0c0d0e0f 0474747431 02 00 5290026f2f1c73d59f87b5e2fc7d60d8252370de2f6be6388b425b01220b27ae`.
  - genesisHash = `cae3967c57a41857286dcdac06ba3fa87513fbb898d478f892908bfea3c5e027`.
- Entry 1: seat 0, origin 0, command `04`; the state after it is nine bytes with byte 4 set to 1 (digest `6c778b37…f628e200`). The 74-byte record:
  `0101 01000000 00 00 0104 6c778b37f377b8f10fa5bf7f205e859de74afc4f00075c651756e86bf628e200 f2ba02c99bcecb914f97a009eddc1e6bcf057c12cb94541596daf07e30cb0530`.
  - Its hash (the last 32 bytes) is `digest(entry, genesisHash ‖ the first 42 bytes)`.

### Errata (async log)

Format 1 has not been persisted, so AL.5 routes these here. AI review, not independent review.

| # | Change | Where | Reason |
|---|---|---|---|
| AL-E1 | Adds the Snapshot record (kind 2): its grammar, fields, caps and decoding; the 1-byte slice's refusal; the digests' list of later domains | AL.2, AL.4, AL.5, AL.6, AL.7 | M2-WP25's Done (4) and `async-log.md` §4.3 require it before M3 persists a record. It is new, so no conforming record's bytes change. Without `prev`, the head entry's `state` is not bound to the head, so the state isn't either |
