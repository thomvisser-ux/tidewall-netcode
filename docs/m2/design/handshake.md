# M2 handshake design (SPEC §7 M2 items 2 and 3)

**From the M2 contracts freeze, `docs/PROTOCOL.md` is normative for the wire; any table, list or rule left in this document is the rationale's snapshot and loses to it.**

**Status:** draft 0.3, amended by M2-WP8 (2026-10-29, the wire-v2 design review's findings C and E, by the seat's authorization: §2.8, §6 T3, B.9's newest packet, ACCEPT-only path change and every-send caps). Draft 0.3 (M2-WP7, 2026-10-26): draft 0.2 plus, by the seat's authorization after the ProVerif model review and its verification, §2.4's binding residual widened (F2), §8's positive controls for queries 3 and 4 amended to the ones the model runs (`docs/m2/design/proverif.md` M1, M2), §8's query 7 scoped to an off-path attacker, and B.9's rule that a path challenge's bytes go only to the address they validate (the off-path proof's assumption, proverif.md M10). Draft 0.2 (2026-10-25): draft 0.1 plus the fixes for the M2-WP7 adversarial design review's findings A–Z, as its skeptic amended them, and the seat's ruling on A. Each fix cites its finding letter. Security-class: its review record says "AI review, not independent review". Design altitude, as `docs/m2/PLAN.md` and `docs/m2/CONTRACTS.md`. Part B is the PROTOCOL v2 handshake draft, which moves into `PROTOCOL.md` at the M2 contracts freeze (M2-WP9); `PROTOCOL.md` stays frozen until then.

Every call here is *decided* (engineering; the maintainer can veto) unless it is marked *maintainer*. Inputs: SPEC §4.4, §4.5, §4.9, §4.10, §7 M2 and §9 (9.5: migration linkability accepted; 9.6: the session sizes); `PROTOCOL.md` v1; `docs/m1/CONTRACTS.md` C2, C4, C7 and the errata; the M1 sign-off residual S3b; PLAN K5 and K9; the K9 io spike (quinn-udp 0.6.3).

**Ownership.** This document fixes the handshake's messages, key schedule, state and refusals. M2-WP8 owns byte 0 and the short header (Data, Disconnect: CID offset, key phase, the counter encoding), the token field layout and the close-reason code list; this document states what each must carry and proposes values, marked *proposed to M2-WP8*.

## 0. Summary

A v2 connection attempt is four datagrams, or six under load:

```
client                                                    server (one core)
  ConnectRequest (exactly MAX_DATAGRAM) ───────────────▶   [under load, cookie-less:]
                                         ◀─────────────── CookieReply (≤ request, cleartext)
  ConnectRequest + cookie ─────────────────────────────▶   open token, check, X25519,
                                                           derive keys, seal state into a blob
                                         ◀─────────────── Challenge (= request size, sealed s2c)
  ChallengeResponse (blob echoed, sealed c2s) ─────────▶   open blob, verify, create connection
                                         ◀─────────────── Data (first within 100 ms)
```

The server holds **no per-attempt keys or handshake state**: everything it needs to finish the attempt travels in a blob sealed under a per-core key that never leaves the core. Its only per-token memory is the used-token entry, which exists only for a token that opened under the server's epoch key, and is capped per allocation. That closes S3b. Traffic keys are derived per attempt with HKDF-SHA256 from the token's key material, both 32-byte randoms and an ephemeral X25519 exchange, bound to `protocolId`, the carrier profile, the server's own address set and a hash of the whole ConnectRequest.

| # | Decision | Section |
|---|---|---|
| H1 | One UDP port per core: **confirmed**. Each core binds one IPv4 socket and one IPv6-only socket on its port (K9 spike). | §1.1 |
| H2 | Transport-secured profile: **confirmed**, with a connection pinned to its listener's profile for life. | §1.2 |
| H3 | Token-key scope: **confirmed**. Per-server epoch keys, random per epoch (no ratchet), at most 1 hour or 2²⁴ seals, a cleartext `u32 keyId` bound into the token AAD. | §1.3 |
| H4 | Forward secrecy: **adopt an ephemeral X25519 share each way**, fresh per Challenge, conditional on the `curve25519-dalek` 5.x audit evidence (PLAN §3.5). | §2.2 |
| H5 | `server_random` (32 B, cleartext) **replaces** the 16-byte challenge. | §2.2 |
| H6 | S3b: a **stateless sealed challenge**, plus the address cookie under load, plus per-allocation caps on what remains. No handshake-state table. | §2.3 |
| H7 | Used-token record: per core-listener partition, keyed by (`keyId`, nonce), bound to the first source, consumed at connection creation. | §2.4 |
| H8 | Limiter prefixes: IPv4 /32 within /24; IPv6 /64 within /56 within /48; byte-charged, work-conserving. | §2.5 |
| H9 | Connection ID: 8 bytes, server-chosen and opaque to the client: 16 local routing bits plus 48 random bits. | §2.6 |
| H10 | Slot by identity: the token's per-allocation pseudonym keys the slot; the connection layer supersedes before the model rejoins. C13 updated. | §2.7 |
| H11 | A typed, sealed **Refuse** answers a policy refusal of a token that opened. Load drops stay silent. | §2.3, §5 |
| H12 | The failed-verification limit (2³⁶) counts across all of a connection's keys. | §2.9 |
| H13 | **ProVerif: adopt**, before the freeze, time-boxed to 5 days. | §8 |

## 1. Item 2: the provisionals

### 1.1 One UDP port per core (SPEC §4.4): confirmed

*Decided.* Each core owns one port. The allocation API returns host:port, so a session's datagrams reach its core with no steering: across client migration (the server's port never changes), on Windows (no RSS or `SO_REUSEPORT` program needed) and through the XDP prefilter (it selects per-core state by destination port). It keeps §4.7's shared-nothing core.

- **Dual stack** (K9 spike, implication 5). Each core binds **one IPv4 socket and one IPv6-only socket** on the same port number. quinn-udp 0.6.3's `new()` fails with WSAEINVAL on a bound dual-stack socket on Windows (measured), and two sockets also remove mapped-address handling from the hot path. `CanonicalAddr` still maps an IPv4-mapped address to IPv4 (C-E20), as a guard.
- **Each socket is bound to exactly its address** (review finding R). A core binds its IPv4 socket to the IPv4 address of its address set and its IPv6 socket to the IPv6 one, never to a wildcard, and every reply leaves from the socket that received the request. On a host with a floating IP, a wildcard-bound socket would send the Challenge from the primary IP, and the client would drop it as `wrong_source`. A configuration that would bind a wildcard, or an address not in the core's set, is a typed refusal at start (`wildcard_bind`).
- **Consequence for tokens.** A core has an **address set**: its IPv4 and its IPv6 socket address, one per family, the same port. A token names one core's address set (§2.4, Part B.2), so a client can use either family with one token.
- **io requirements this design relies on** (C18, M2-WP18; spike implications 1–3):
  - every receive is checked before the core sees it: a source port 0 or an unspecified source address is dropped and counted (`source_invalid`), so a reply never goes to it;
  - every destination is checked before `try_send` (port 0, unspecified, family mismatch), so a peer-supplied address cannot put a Linux socket into quinn-udp's permanent fallback mode;
  - send and receive errors are netcore's enumerated types; Windows `ConnectionReset` is counted and ignored, never attributed to a peer;
  - receive buffers are at least 64 KiB and any segment over `MAX_DATAGRAM` is an oversize drop (Linux truncates silently);
  - a refused `new()` is a typed driver refusal; DF failing on a real Windows path stays unmeasured (spike risk 1).
- **Cost.** One port pair per core, which firewall rules state as a range. Accepted: the allocation API already returns the port.

### 1.2 The transport-secured profile (SPEC §4.4): confirmed

*Decided.* On WebTransport, Data and Disconnect skip our AEAD and keep their counter, the replay window and ordering, because TLS 1.3 in QUIC already authenticates and encrypts them. Conditions:
- **Every handshake packet stays sealed** (Challenge, ChallengeResponse, Refuse), so possession of a sealed token alone never connects anyone: the client must still prove it holds the token's key material.
- **The listener selects the profile,** never a packet or token field. A WebTransport listener has its own configured address set, so a token names one listener and therefore one profile. The profile byte also enters the key derivation (Part B.4), so keys from one profile's attempt can never authenticate the other's packets.
- **A connection keeps its profile for life.** It never migrates between carriers: a transport-secured connection's Data was never sealed, and switching it to sealed Data mid-connection would need a second key agreement. Path changes on WebTransport are QUIC's own. (Reported: SPEC §4.4's "the smallest ceiling of any carrier it may use" then means the one carrier; §9 R5.)
- **A connection is keyed by (carrier session, CID)** (review finding G). Without a tag, a transport-secured Data packet is authenticated only by the WebTransport session it arrives on. So the server binds each such connection to the session that completed its handshake, and a short-header packet naming a CID that belongs to another session is dropped and counted (`wrong_session`), never delivered. Otherwise a player could spray CIDs from its own session and inject input into another player's connection. B.9's path change applies to the sealed profile only: WebTransport path changes are QUIC's.
- **What the profile drops:** the Data tag (16 B), the key update and the 2³⁶ limit, none of which have anything to verify without a tag. The 3× limit is QUIC's.
- **The handshake size is a protocol constant, `HS_WT` = 1148** (review finding C). Each end cannot compute the DATAGRAM capacity of a QUIC connection identically: it differs per direction and per browser stack, so a size each end derives itself would make one end pad to 1150 while the other expects 1148, and every request would be dropped. `HS_WT` is QUIC's guaranteed 1200-byte UDP payload (RFC 9000 §14) less the worst-case framing: a short header with a 20-byte connection ID and a 4-byte packet number (25 B), the 16-byte AEAD tag, a DATAGRAM frame's type and 2-byte length (3 B, RFC 9221), and an 8-byte WebTransport session ID. A client whose stack cannot send a 1148-byte datagram (its `maxDatagramSize` is smaller) abandons the attempt as `path_too_small`, never as a silent timeout.

### 1.3 Token-key scope (SPEC §4.4): confirmed

*Decided.* The token key is per server and per epoch:
- **Epoch keys are random,** 32 bytes from the backend's OS CSPRNG, one per (server, epoch). SPEC allows a random key or an erased ratchet. Random is the stronger of the two: a compromise exposes exactly the epochs whose keys were live, never later ones. Its only cost, delivering each key, rides the backend→server channel M3 builds anyway, whose hybrid X25519MLKEM768 requirement is unchanged. (PLAN K5 said "ratcheted"; this narrows it; §9 R7.)
- **Delivery and lifetime.** The backend delivers epoch e+1's key before e+1 starts, at most one epoch ahead (the lead, review S), seals tokens under e's key only during epoch e, and erases it at e's end. The server holds it from delivery until token time passes end(e) + `maxTtl` + `TOKEN_SKEW`, then erases it (zeroized, C2 › Key memory).
- **Rotation bounds.** An epoch lasts at most 1 hour (a deployment parameter) and at most 2²⁴ token seals, whichever comes first. Token nonces are random 96-bit values, so 2²⁴ seals keep a nonce collision under 2⁻⁴⁹ per key.
- **Key ID.** A `u32 keyId` (the epoch number) travels in the ConnectRequest's cleartext and is bound into the token AAD (Part B.3), so the server picks the key before it opens anything and refuses an unknown key without an AEAD.
- **Scope.** One server's epoch key opens only tokens for that server's cores. Cores of one server share it; the own-address check and the per-core used-token partition keep their tokens apart, and the per-attempt keys make the sharing safe (SPEC §4.4: "shards that share a token key ... only with these keys").
- **Failover tokens.** A failover-capable client token carries one entry per listed server, each with its own sealed token under that server's epoch key **and its own token key material** `K_tok`. Sharing one `K_tok` would let any listed server, once a client connected to it, impersonate that client to the others (§9 R4 for M2-WP8's client-token layout).

## 2. Item 3: the handshake

### 2.1 Roles of each piece

| Piece | What it proves or bounds |
|---|---|
| Padding (ConnectRequest exactly `MAX_DATAGRAM`; Challenge exactly the request's size) | both directions carry a full-size datagram before a connection exists, so a too-small path fails at the start (X5f); no reply is larger than its request |
| Cookie (under load) | the source receives at its address, before any AEAD or state is spent on it (S3b) |
| Token AEAD under the epoch key | the request carries a token our backend issued for this server (authorization) |
| Challenge sealed under the attempt's s2c key | the sender holds the epoch key and the token's `K_tok`, is the server the client addressed (address set in the derivation), and saw this exact ConnectRequest (transcript hash) |
| ChallengeResponse sealed under the attempt's c2s key | the sender holds `K_tok`, received this Challenge (its `server_random`), and is at the source the blob names |
| Blob sealed under the per-core blob key | the server's own handshake state, carried by the client, unforgeable and unreadable to it |
| Used-token entry | at most one connection per token; replays from other sources cost no AEAD; per-token and per-allocation work caps |

### 2.2 Forward secrecy and server_random

*Decided: adopt the ephemeral X25519 share* (32 B each way), subject to PLAN §3.5's condition: M2-WP23 records audited-crypto evidence for `curve25519-dalek` 5.x (a cargo-vet import or a recorded audit) before M2-WP13 uses it.

- **Why.** Without it, an attacker who records traffic and later obtains a server's epoch key (a memory dump, a backend breach) opens the recorded ConnectRequests, reads `K_tok` and derives every traffic key of every session in the retained epochs. With it, the traffic keys also depend on a Diffie-Hellman secret both sides erase within the handshake, so a later compromise of the epoch key, `K_tok` or the server's long-lived state reveals no past session (classical forward secrecy).
- **Why now.** v2's bytes freeze in M2, so a share added later costs a new `protocolId`. The handshake packets are padded to `MAX_DATAGRAM` anyway, so the 64 bytes cost nothing on the wire and nothing in steady state.
- **Post-quantum.** The IKM is `K_tok ‖ DH`. Recovering the traffic keys needs both, and `K_tok` reaches the client only over hybrid TLS and the server only under the symmetric epoch key. So a future quantum attacker who breaks X25519 still faces 256-bit symmetric keys: the share adds classical forward secrecy and removes nothing of SPEC §4.5's harvest-now-decrypt-later argument. ML-KEM does not fit one datagram (SPEC §4.4) and stays out.
- **Cost.** One fixed-base and one variable-base scalar multiplication per Challenge on the server, and one of each per attempt on the client. It is spent only for a request that already passed the cookie (under load), the pre-open budget, the token AEAD, the per-token pacing and the per-allocation and server-wide handshake budgets (Part B.7). M2-WP24 measures it; the server-wide handshake budget is sized from that measurement.
- **Fresh per Challenge.** The server draws a new ephemeral secret for every Challenge and erases it, and the derived secrets, before the receive call returns; they survive only inside the blob, sealed under a key that lives at most 60 s (§4). Reusing a server share for a period would halve the cost and widen exposure to that period; rejected while M2-WP24 shows no need.
- **Contributory check** (suite 1). A share that yields the all-zero shared secret (a low-order point) is dropped and counted (`share`), on both sides, through the library's contributory test, never a hand-written point check. That test is the only rule: a non-canonical u-coordinate is not itself rejected (review W).
- **Fallback, selected by the sealed suite** (review finding X). The share fields stay on the wire in every case, and the token's sealed suite ID picks the DH mode: suite 1 is ChaCha20-Poly1305, HKDF-SHA256 and X25519; suite 2 is the same without the exchange, where both shares are 32 zero bytes (a non-zero share is `malformed`) and DH is 32 zero bytes in the IKM, so the key schedule keeps its shape. If the evidence is not recorded by the freeze, the backend issues only suite 2, and adopting X25519 later is a new suite ID, not a new `protocolId`. The suite is chosen by our backend and travels in two places an attacker cannot change: inside the sealed token, for the server, and in the client-token entry, delivered over TLS, for the client, which needs it to send a zero share and to reject a non-zero server share (verification R5; §9 R4). A server whose token suite disagrees with the client share it receives, including an all-zero share under suite 1, drops the request as `malformed` at step 12, before any draw (re-verification D5). Under suite 2 this design caps the epoch at 10 minutes to bound exposure; that cap is this design's own rule, not PLAN's (review Z, C9). The evidence search also notes any audit of `curve25519-dalek` 4.1.x, for reference only: the dependency is 5.x.

*Decided: `server_random` replaces the 16-byte challenge.* `client_random` and `server_random` are 32 bytes each, fresh per attempt and per Challenge, and form the HKDF salt (SPEC §4.4). A ChallengeResponse can only be sealed by someone who saw that Challenge's `server_random` and holds `K_tok`, which is everything the v1 echo proved, without a separate challenge field. Both randoms stay even with the share, so the fallback shape needs no new fields.

### 2.3 S3b: the stateless sealed challenge, the cookie, and admission

SPEC §4.5 offers two ways to remove the handshake-state cap's refusal: admission scoped per allocation, or a stateless sealed challenge. *Decided: the stateless challenge,* with per-allocation caps on the little state that remains. That is K5's recommendation, and it fixes the residual the maintainer accepted at M1 sign-off (S3b: joins locked out at 20k spoofed requests per second or more).

**Before the token opens** (the attacker may be spoofing):
- **Stateless pre-checks** cost no state and no AEAD: size, `protocolId`, encoding and zero padding, the `expiresAt` window, a live `keyId`.
- **Cookie under load** (*local* trigger: the pre-open budget's pressure, or a test mode). A cookie-less request gets a cleartext **CookieReply** (54 B, against a 1200-byte request) and nothing else; the client resends with the cookie. A spoofer never receives the cookie, so a spoofed flood never reaches the token AEAD, the used-token record or the handshake budget. The cookie is an HMAC over the source address and port under a per-core key that rotates every 60 s (Part B.3). A request whose cookie is stale (it names an expired period) or fails the MAC gets a fresh CookieReply within the CookieReply budget, and a failed MAC is also counted (`bad_cookie`). Dropping it silently would let an observer who forged one cookie deny the attempt (review finding H). The client keeps its 4 newest cookies and sends with the newest, so one forged cookie costs it one round trip. An observer that keeps injecting forged CookieReplies can keep the client on bad cookies and deny the attempt: the same accepted residual as §2.4's (verification R6). CookieReplies have their own per-prefix and core-wide budget; over it they are dropped and counted.
- **Pre-open budget.** The byte-charging hierarchical limiter of §2.5, work-conserving, never a hard refusal.
- **Used-token lookup** on the cleartext (`keyId`, nonce), before the AEAD: a token bound to another source or already consumed is dropped with no AEAD, so replaying an observed ConnectRequest costs a table lookup.

**After the token opens** (the request carries a real token, so its allocation is known):
- **Per-token:** one Challenge per 250 ms and at most 16 per token (*local*), so a client's 100 ms resends cost the server at most four Challenges a second, and a lost Challenge is answered at the next resend after 250 ms.
- **The allocation first** (review finding E). The server checks that the token's allocation is live and hosted on this core before it charges any per-allocation cap or creates an entry; a token for any other allocation gets Refuse `allocation_unknown` and creates no entry. Every entry also counts against a core-wide cap (*local*), so no Refuse path grows the table.
- **Per identity** (review finding F): at most 4 live unconsumed entries per (allocation, identity) (*local*). A fifth token evicts that identity's oldest unconsumed entry, which is safe because a ChallengeResponse whose entry is absent is dropped (§2.4). So one identity's **unconsumed** entries, however many tokens it holds, never fill its allocation's cap. Its **consumed** entries are another matter (re-verification D2): each completed connection leaves one for about `maxTtl` + `TOKEN_SKEW`, and they count toward the allocation's cap, so an identity that reconnects as fast as the allocation's handshake budget allows can accumulate about 30 × slots of them and fill the cap, blocking other joins (X3). The server does not bound them per identity, because a consumed entry must never be evicted (§2.4). The bound is the backend's issuance limit (§9 R13): at most 4 tokens per (allocation, identity) per `maxTtl` + `TOKEN_SKEW`, so one identity holds at most 4 consumed entries at a time. Until M3's backend exists that bound rests on the issuer, and the residual is recorded. Refuses for `identity_refused` and `rejoin_backoff` create no entry. The backend's matching limit on how fast it issues tokens per (allocation, identity) is M3's (§9 R13).
- **Per allocation:** a cap on live used-token entries (default 4 × slots + 8) and a handshake budget (default slots per second, burst 2 × slots), both *local* and degrading: an allocation's own token flood delays only its own joins (the fair-race regression, X6).
- **Server-wide:** a handshake budget sized from M2-WP24's X25519 measurement. Over it: dropped and counted; the client resends.
- **Policy refusals are typed and authenticated.** A token for an allocation this core does not host, a `simId` that differs from the allocation's (X4), an identity refused after a sim-nondeterminism close (SPEC §7 M2 Rejoin), an identity inside its `too_slow` rejoin backoff, a full session, or a shard that cannot admit another connection (PLAN K2: "admission refuses, typed"; review finding J) gets a sealed **Refuse** with an enumerated reason (§5), instead of a silent timeout. The client abandons the attempt with that reason and does not retry automatically for `incompatible`, `identity_refused` or a reason it does not know (review Y). A Refuse for `incompatible`, `session_full` or `server_full` (B.7 step 16) records or updates the token's entry and counts against its pacing and cap, like a Challenge. A Refuse for `allocation_unknown`, `identity_refused` or `rejoin_backoff` (steps 13 and 14) creates no entry, so no pacing applies to it: those are bounded only by the pre-open budget (step 7), which every request has already been charged (verification R2). A Refuse is sealed under a key derived from `K_tok` and both randoms without the share (Part B.4), so it costs an HKDF and an AEAD, no scalar multiplication; it is still paced and capped like a Challenge, and never larger than the request.

**The blob.** The Challenge carries a blob that the server sealed to itself under its per-core blob key: the attempt's two traffic secrets, the CID, the token's id, the source address, the issue time, the allocation, the player identity, the token expiry and the userData (Part B.3). The client echoes it in cleartext in the ChallengeResponse. The server opens it (one AEAD), checks its age (≤ 5 s, *local*) and that it names this source and this CID, checks the used-token entry is unconsumed, then verifies the response under the c2s key. So the server keeps no keys between the two messages, and nothing an unauthenticated packet sends grows any table.

- *Decided: the blob layout is normative,* though only its sealer ever opens it. Then the TS and Rust servers produce byte-identical Challenges from the same entropy and keys, and the v2 handshake traces stay exact (SPEC §4.10.1). Its key and lifetime stay local.
- **Restarts and siblings.** A restarted server or a sibling process holds a different blob key, so a blob from before the restart, or another process's, never opens. The v1 restart residual (SPEC §4.5, about 2⁻³⁷ per restart) is gone: every attempt's keys come from fresh randoms, and at most one connection per blob exists per process (§2.4).

### 2.4 The used-token record and its partitioning

*Decided.*
- **Partition.** Each core-listener (one address set) owns its partition; nothing is shared across cores (SPEC §4.5). A token names exactly one address set (Part B.2), and a server's listeners have pairwise distinct address sets, so a token is valid in exactly one partition: replaying it to another listener or core fails the own-address check. The union of the partitions is SPEC §4.5's one logical record per server.
- **Entry.** Keyed by (`keyId`, 12-byte nonce). It holds the source address that first presented the token with an opening token, the Challenge count and the time of the last one, the allocation, and a *consumed* flag. About 64 bytes.
- **Binding.** The first source whose request opens binds the token. Requests from any other source are dropped before the AEAD (`token_elsewhere`). The residual (review finding T): an attacker who can **observe** the request and **inject** a copy that arrives first, without being on the path (a shared Wi-Fi, say), can bind the token to another source and make that one attempt fail. With cookies off it does not even need to receive at that source: a blind spoofed copy binds it. With cookies on it needs a cookie for a source it receives at. Either way it can never connect, learn a key, or affect any other token, and the client recovers with a new token. Accepted: the attack needs the request's bytes, and costs one attempt per observed request. An injector that can also observe at the injected source may complete the attempt with the initial path there; the client's next newer packet migrates it under §2.8 (ProVerif review F2). The initial path needs no separate 3× budget: the handshake round trip validates it, as RFC 9000 §8.1 treats the handshake, and the Challenge is no larger than the request it answers.
- **The same residual, sustained** (verification R6). An observe-and-inject attacker that keeps injecting, 2 junk Challenges per resend interval (B.7's DH rate) or a stream of forged CookieReplies, denies every attempt it can observe, for as long as it keeps it up. It still never connects, learns a key, or reaches another client. Accepted with the residual above: an attacker that can observe and inject at that rate can already disrupt the client's traffic in other ways, and no per-attempt limit both bounds the client's work and outlasts a sustained injector.
- **NAT rebinding mid-handshake.** If the client's source changes between its ConnectRequest and its ChallengeResponse, the server drops the response as `address_mismatch` (counted, the typed server-side outcome). The client ends the attempt as `handshake_timeout` and retries with a new token automatically, since `handshake_timeout` is not on the no-retry list.
- **Consumption.** Creating the connection marks the entry consumed, and a consumed entry refuses every later ChallengeResponse. That is what keeps a replayed response, after the first connection closed, from creating a second connection under the same s2c key and resealing its counters.
- **Retention.** An entry lives until token time passes its `expiresAt` **and** the blob lifetime has passed since its last Challenge; a ChallengeResponse whose entry is gone is dropped (`token_consumed`), never treated as fresh.
- **Bounds.** The per-identity and per-allocation caps (§2.3) bound each allocation's entries, and the core-wide cap bounds the core's total, so the record fits the shard memory budget (M2-WP10) by construction. Only a token whose allocation is live on the core creates an entry.
- **Eviction** (verification R3, decided). The per-identity cap counts **unconsumed** entries only. A consumed entry never counts toward it and is never evicted: it stays until its retention ends, because it is what refuses a replayed ChallengeResponse. Consumed entries do count toward the allocation's cap and the core-wide cap. So the identity cap always has an unconsumed entry to evict, and its only effect is to evict the identity's oldest unconsumed entry when a fifth arrives.

### 2.5 Limiter prefix lengths per family

*Decided* (SPEC §4.5; PLAN K5):
- **IPv4:** a host (/32) within its /24.
- **IPv6:** /64 within /56 within /48. Never finer than /64.
- **Charging.** Bytes, not packets (the byte flood of X6). A datagram is charged at every level; it passes if every level has budget, and otherwise falls to the core's shared pool, which serves it if the pool has budget. A level is a fairness share, never a hard key, so a CGNAT /32 or a delegated /48 degrades to the shared pool rather than being refused.
- **Where it applies:** the pre-open budget (ConnectRequest), the CookieReply budget, and the pre-authentication verify budget of ChallengeResponse. A connection's own packets keep SPEC §4.5's per-connection verify budget.
- **A CID level for ChallengeResponse** (review finding I). The source prefix can be spoofed, so a prefix budget alone lets an off-path attacker flood junk responses "from" a victim's /32 and starve the victim's real one. SPEC §4.5 wants the budget per handshake state, and the stateless server has none, so the verify budget gains a first level keyed by the response's cleartext CID: a fixed table of buckets (default 4,096), indexed by the CID hashed under the policy-entropy key, each with a small guaranteed share. A response passes if its CID bucket has budget, and otherwise falls through to the prefix levels and the shared pool. An off-path attacker does not know the victim's CID, so its junk spreads over every bucket: to starve one victim it must exhaust the whole CID level, not one /32's share.
- **Key.** C-E20's host keying (no port), hashed under the policy-entropy key; the hierarchy adds the coarser prefixes.

### 2.6 Connection IDs and routing bits

*Decided.* The CID is 8 bytes, cleartext, chosen by the server when it seals the Challenge, and **opaque to the client**, which only echoes it.
- **Layout (local to the server):** 16 routing bits, then 48 random bits from the protocol entropy. In M2 the routing bits are the core index (the high 8) and zero; relays and the M6 prefilter may claim them later. Because the client never interprets the CID, the split costs no wire bytes and can change without a protocol change. This is the routing-bit reservation SPEC §4.4 asked for: reserved, not needed by port-per-core today.
- **Uniqueness.** A CID already used by a live connection on the core is rejected when the connection would be created (`cid_collision`, counted; about 2⁻³⁶ at 4,096 connections). The client times out and retries with a new token.
- **Unpredictability.** 48 random bits keep an off-path attacker from aiming packets at a connection it has not observed. Junk sent to a known CID from an address that is not the connection's current path is charged to the source's prefix budget, never to the connection's verify budget, so it cannot starve the victim (§2.8).
- **Linkability** across paths is accepted (§9.5): one CID for a connection's life.

### 2.7 Player identity, slots and supersede (C13)

*Decided.* The token's player identity, the per-allocation pseudonym (SPEC §4.5, 32 bytes), is the only key to a slot. The connection layer delivers it, with the allocation ID and userData, in the connection's `Connected` event (C7v2).
- **At most one live connection per (allocation, identity) per core.** The v1 rule "one live connection per clientId" becomes this. A new connection for an identity that already has one **supersedes** it: when the connection is created, the connection layer closes the old one with `superseded` (Disconnect sent, `Closed` queued), then queues `Connected` for the new one. The capacity check counts the new connection as replacing the old.
- **The model** sees `leave(old)` then `join(new, identity)`, and rebinds the identity's slot: a rejoin. It never binds by `ConnId`, clientId or address. The C13 draft paragraph says this at contract altitude.
- **How long a binding lasts** (review finding B). After `leave`, the slot stays bound to the identity for the session's grace period, and is then released. A sim-nondeterminism close releases the slot at once, with no grace (SPEC §7 M2 › Rejoin), while the identity stays refused for the session. So a refused player never holds a slot that later joins need.
- **clientId.** Nothing in v2 needs a per-attempt client ID: the server names connections by `ConnId` and players by identity. *Proposed to M2-WP8:* drop it from the v2 token (§9 R3).
- **Refused identities** are stopped at the handshake (Refuse `identity_refused`), so a model never sees them.
- **Supersede storms** (two holders of tokens for one identity) need backend-issued tokens for each turn and are counted per identity; a backoff, if needed, is M2-WP19's.

### 2.8 Migration and the 3× bound (handshake-adjacent)

The handshake fixes the pieces migration depends on; M2-WP8 owns the framing bytes, M2-WP14 the state machine. *Decided:*
- **Only the client migrates.** The server's address set never changes for a connection.
- **A path change** is triggered only by an authenticated short-header packet that is the newest the connection has received (its counter above every counter committed before it, `H_before`, wire-v2.md B.4) arriving from a new source, and only once that packet is ACCEPTED (wire-v2.md B.7). An older or replayed packet from a new source never moves the path (it fails the replay window, or is processed without moving it).
- **Unvalidated path.** Until validated, the server sends to the new address at most 3× the bytes it has received from it, counted as UDP payload bytes of authenticated packets (X5c). It sends a path challenge, 8 random bytes in a sealed Data packet, padded to `MAX_DATAGRAM`, and only once the 3× budget covers it (SPEC §4.4).
- **Size validation** (review finding D). A path is validated only by an authenticated path response, echoing the challenge, to a **padded** challenge, and the client pads its path response to `MAX_DATAGRAM` too, so both directions have carried a full-size datagram. A response to an unpadded challenge never validates. A client that knows its local address changed pads its first packet on the new path to `MAX_DATAGRAM`, so the server's 3× budget covers the padded challenge at once; after a NAT rebinding the client does not know, and the budget grows with the client's ordinary packets until it does. Until the path is validated, the server sends nothing on it larger than the largest datagram it has received from it, except the padded path challenge, which only the 3× budget binds (the M2-WP9 design review's finding A: after a rebinding the client does not know of, its datagrams stay small, and a size cap on the challenge would keep it unsendable for good; the normative text is `protocol-v2.md` H.9, E38). On a path whose MTU is below `MAX_DATAGRAM` in **both** directions (a symmetric MTU), validation never completes, and the server's sends there other than its challenges stay within the largest datagram it has received, so nothing but a path challenge is black-holed: each lost challenge costs one validation attempt, and the validation timeout returns the connection to its last validated path (re-verification D6: the earlier "in either direction" overstated this). **Residual** (verification R12; re-verification D6): the guarantee needs that symmetry. On a path smaller only toward the client, the client's padded packets arrive, so the server's cap allows full-size sends, which are lost toward the client, and the padded challenge is lost too.
  - **If the client can still be reached on its old path** (a transient path change, or a client that still holds its old interface), the validation timeout returns the connection there and the reliable channel retransmits; the loss is bounded by the local validation timeout.
  - **If the client really moved,** it cannot: every packet it sends from the new path moves the send path back to it, validation keeps failing, and the server's Data keeps being lost there, until the client's or the server's inactivity timeout closes the connection (`inactivity`). The client then rejoins with a new token, and its handshake, padded to `MAX_DATAGRAM` in both directions, fails cleanly on that path (`handshake_timeout` or `path_too_small`).
  - Accepted: netcore does no path-MTU discovery and does not support a path that cannot carry `MAX_DATAGRAM` (SPEC §4.4); this bounds how such a path fails, an inactivity close then a typed handshake failure, rather than making it work. If validation does not complete within a local timeout, the connection returns to its last validated path. On the new path the 3× limit holds until validation, whatever the connection's congestion state.
- **Returning to a validated path** (review finding U). The server remembers the connection's last validated path and when it last received an authenticated packet from it. A path change back to it within the **recency bound** (*local*, decided: the inactivity timeout, 5000 ms by default, measured from that last authenticated packet; verification R11) needs no new validation, the 3× limit does not apply to it, and the server sends full-size Data there at once, as RFC 9000 §9.3 allows for an address "seen recently". The bound is the inactivity timeout because a path silent for longer is one the connection itself would have given up on. A return after the bound, and any other address, is validated as above.
- **Verify-budget separation** (§2.6): datagrams for the CID from any source other than the current path are charged to the source's prefix budget.

### 2.9 Key update and the integrity limit

*Decided* (SPEC §4.4; sealed profile only):
- **Per-direction chains.** Each direction's traffic secret ratchets on its own: `secret_{n+1} = HKDF-Expand(secret_n, "netcore v2 ku")`, and the packet key is expanded from the secret (Part B.4). The sender erases `secret_n` once it has moved; the receiver keeps the previous receive key only for a local reordering grace, then erases it.
- **When.** A sender updates after 2³⁰ packets or 1 hour under one key, whichever comes first, and never starts update n+2 before it has received the peer's acknowledgement of a packet it sent under n+1. With continuous counters one key-phase bit then always disambiguates: a differing bit below the current phase's first committed counter is the previous phase, and above every committed counter a possible next one (RFC 9001 §6.3; B.8). A receiver in phase m ≥ 1 that authenticates a next phase before it has sent any acknowledgement of a phase-m packet closes with `key_update_violation` (verification R1). Phase 0 is exempt: the first update, to phase 1, needs no acknowledgement (re-verification D4).
- **Counters continue across updates** (the seat's ruling on review finding A, decided; RFC 9001 §6). Each direction has one counter sequence for the connection's life: it starts at 0 for the attempt and keeps counting through every key update. So each direction keeps v1's single replay window (W = 256) and its "newest packet" rule across phases, and nonce uniqueness still holds, because a (key, counter) pair can recur only if a counter does. A truncated counter on the wire (M2-WP8's shorter encoding, PLAN K1) is reconstructed against H + 1, where H is the window's highest committed counter, as QUIC reconstructs packet numbers. A restart at 0 per key would leave the first new-phase counter below H − W, so every packet after the first update would fail the window and the connection would die there.
- **Integrity limit (H12).** Each endpoint counts AEAD verification failures over all of a connection's keys, and closes with `integrity_limit` at the 2³⁶th (RFC 9001 §6.6 counts this way). That meets SPEC's "A receiver closes after 2³⁶ failed AEAD verifications under one key" a fortiori: it never closes later (§9 R6). Failures of token and blob opens are counted per key as signals, with no close: neither key belongs to a connection. The bound (review finding S): an epoch key opens tokens for its whole server-side life L = lead + epoch + `maxTtl` + `TOKEN_SKEW`, and the backend's delivery lead is capped at one epoch, so L ≤ 2 h + 35 s, assuming the default `maxTtl` + `TOKEN_SKEW` = 30 s + 5 s = 35 s (a deployment with a longer `maxTtl` adds the difference). A server of C cores, each opening at most V ≈ 330k tokens a second (the measured verify capacity), faces at most A = C × V × L forgery attempts per epoch key, and at the standard Poly1305 bound (2⁻⁹⁷·⁹¹ per attempt on a 512-byte token; verification R8) a forgery has probability at most A × 2⁻⁹⁷·⁹¹: 2⁻⁶⁰·⁷⁶ at 64 cores, 2⁻⁵⁹·¹⁷ at 192, 2⁻⁵⁸·⁷⁶ at 256. The design states it as "below 2⁻⁵⁸ for servers of up to 256 cores"; a larger server shortens its epochs to keep L × C within that. A blob key (60 s) faces about 2²⁴ attempts per core.

### 2.10 The admission seam (review finding K)

*Decided.* ConnectRequest steps 13, 14 and 16 and ChallengeResponse steps 9 and 11 read state the connection layer does not own: which allocations the core hosts and their `simId`s, refused identities, `too_slow` backoffs, free slots, and the shard's capacity and memory budget. So the connection layer asks one **admission policy**, a seam of C7v2 (and C19's shard implements it), rather than each work package inventing its own reads:
- **Questions:** is this allocation hosted and live, and with which `simId`; is this identity refused or in backoff (with the retry-after); does it hold a slot, or is one free; can the shard admit one more connection, counting a superseded one as replaced.
- **Answers:** admit, or one of B.3's Refuse reasons (at ConnectRequest), or a counted drop reason (at ChallengeResponse). The policy never sees key material and never draws entropy, so it cannot shift a trace's protocol stream.
- **Reference policy.** C9v2's handshake traces run a pinned reference policy whose whole state is in the trace header: the hosted allocations with their `simId`s and slot counts, the refused identities, the backoffs and the shard capacity. Rust and TS then reach the same dispositions from the same header.

## 3. Constructions and their domain separation

Every HKDF info and MAC input starts with a length-prefixed label, `lbl(s) = u8 len(s) ‖ s`, followed by fixed-layout context, so no label or context is a prefix of another. Every key serves exactly one primitive (SPEC §4.4).

| # | Construction | Primitive and key | Domain separation |
|---|---|---|---|
| K1 | Token seal and open | ChaCha20-Poly1305 under the epoch key `EK[keyId]`; nonce = the token's random 12-byte nonce | AAD = `lbl("netcore v2 token") ‖ u32 protocolId ‖ u32 keyId ‖ u32 expiresAt`; `EK` seals tokens only |
| K2 | Cookie | HMAC-SHA256 under the core's cookie key for that period, truncated to 16 B | input = `lbl("netcore v2 cookie") ‖ u32 protocolId ‖ u8 cookieTag ‖ canonical source address` |
| K3 | Transcript hash `th` | SHA-256 | `lbl("netcore v2 cr") ‖` the whole ConnectRequest datagram as sent or received |
| K4 | Attempt secrets | HKDF-SHA256: `prk = Extract(client_random ‖ server_random, K_tok ‖ DH)` | c2s and s2c: `Expand(prk, lbl("netcore v2 c2s" / "netcore v2 s2c") ‖ ctx)`, where `ctx = u32 protocolId ‖ u8 profile ‖ addrSet ‖ th ‖ client_share ‖ server_share` |
| K5 | Packet keys and update | HKDF-Expand from a direction's secret | `lbl("netcore v2 key")` for the packet key; `lbl("netcore v2 ku")` for the next secret |
| K6 | Refuse key | HKDF-SHA256: `prk0 = Extract(client_random ‖ server_random, K_tok)` (no DH) | `Expand(prk0, lbl("netcore v2 refuse") ‖ u32 protocolId ‖ u8 profile ‖ addrSet ‖ th)` |
| K7 | Blob seal and open | ChaCha20-Poly1305 under the core's blob key; nonce = `0⁴ ‖ u64le blobCounter` | AAD = `lbl("netcore v2 blob") ‖ u32 protocolId ‖ u8 blobKeyTag`; the blob key seals blobs only |
| K8 | Sealed packets (Challenge, ChallengeResponse, Refuse, Data, Disconnect) | ChaCha20-Poly1305 under the direction's packet key (Refuse: K6); nonce = `0⁴ ‖ u64le counter` | AAD = every cleartext byte before the ciphertext, type byte first; the two directions' keys are independent expansions |
| K9 | Player pseudonym (backend, M3; SPEC §4.5) | HMAC-SHA256 under a backend key | *proposed for M3:* input starts with `lbl("netcore v2 pseudonym")` |

- **Address binding.** The server puts its **own configured** address set in `ctx`; the client puts the address set from its client-token entry. They agree only when the client reached the server it meant, so a Challenge sealed by any other server (another core sharing the epoch key, or a misconfigured one) fails the client's AEAD (X5f).
- **Header binding.** `th` covers the whole ConnectRequest: header, cookie, shares, sealed token and padding. Tampering with any byte fails the Challenge at the client, or the token AEAD at the server. Challenge and Refuse echo the answered request's 17-byte cookie field, so the client picks the one request it answers (cookie-less, or one of its 4 newest cookies) and derives once per Challenge. A Challenge echoing a cookie field the client no longer holds is dropped (`echo`).
- **Echo before work.** Challenge, CookieReply and Refuse echo the request's `client_random` in cleartext. The client drops a mismatch before any scalar multiplication or HKDF, so an off-path attacker cannot make it compute.
- **Allowlist.** Only SPEC §4.9's M2 crypto: `chacha20poly1305`, `hkdf` (whose re-exported `hmac` serves K2 and K9, so there is no direct `hmac`), `sha2`, and `x25519-dalek` under H4's condition. Nothing hand-rolled.

## 4. Keys: lifetime and scope

| Key | Generated by, from | Scope | Lifetime, then erased |
|---|---|---|---|
| Epoch key `EK[s, e]` | backend, OS CSPRNG; to the server over hybrid TLS (M3) | tokens for server s's cores in epoch e | backend: until e ends (≤ 1 h or 2²⁴ seals); server: until token time passes end(e) + `maxTtl` + `TOKEN_SKEW` |
| Token key material `K_tok` | backend, per token and per listed server | one attempt (a client never reuses a sealed token) | client: until the attempt ends; server: only inside the receive call that opens the token (C2 scratch, wiped before return) |
| Cookie key | each core, protocol entropy, every 60 s | the core's cookies (and its prefilter map entry, M6) | 2 periods (current and previous), then erased |
| Blob key | each core, protocol entropy, every 30 s or 2³² seals | the core's blobs | 2 periods (at most 60 s), then erased |
| Ephemeral X25519 secrets | client per attempt; server per Challenge; protocol entropy | one derivation | client: until it derives the keys or abandons; server: before the receive call returns |
| Attempt secrets (c2s, s2c) | K4 | one attempt, one direction | server: in the blob only, until the connection exists; then as connection state; client: from the Challenge on |
| Packet keys | K5 | one direction, one key phase | until the next update, plus the receiver's local grace for the previous key |
| Refuse key | K6 | one Refuse | the receive call that seals or opens it |
| Limiter key | policy entropy (C-E13) | the process's limiter | process lifetime |

All of them are held in types that wipe on drop (C2 › Key memory). No key is ever written to a log, a `Debug` output or a vector outside the pinned test keys.

## 5. Refusals and drops

Every refusal is one of these enumerated outcomes; every drop is counted under its reason, per core, and is never answered. Reason names are design names; codes are M2-WP13's and M2-WP14's, inside their crates' ranges.

**Answers** (each no larger than the request it answers):
- `Challenge`; `CookieReply` (to a cookie-less, stale or bad-MAC request, within its budget; review H); `Refuse(reason)`, where the reason is a code from the **Refuse reason list**, a list of its own, separate from Disconnect's close-reason codes (review Z, C13; *proposed to M2-WP8*, which owns both): `incompatible` (the token's `simId` is not the allocation's), `allocation_unknown`, `identity_refused`, `rejoin_backoff` (with a `varU` retry-after in ms), `session_full`, `server_full` (the shard's connection capacity or memory budget is spent, review J).
- Admission is decided at ConnectRequest, where the server holds `K_tok` and can seal a Refuse. A ChallengeResponse that meets `capacity` or `refused_since` (a race inside the blob lifetime) is dropped and counted, never refused: the blob carries no `K_tok`, so the server has no key to seal a Refuse with there. An unknown reason code reads as a generic refusal (SPEC §4.4's close-reason rule).

**Server drops, ConnectRequest:** `size`, `protocol` (silent by design), `malformed` (encoding or non-zero padding), `token_time`, `unknown_key`, `cookie_budget`, `bad_cookie`, `open_budget`, `token_consumed`, `token_elsewhere`, `challenge_pacing`, `challenge_cap`, `token_open`, `token_malformed`, `wrong_address`, `unknown_suite`, `core_tokens`, `allocation_tokens`, `allocation_budget`, `handshake_budget`, `share`.

**Server drops, ChallengeResponse:** `malformed`, `counter`, `verify_budget`, `blob_open`, `blob_malformed`, `blob_expired`, `address_mismatch`, `cid_mismatch`, `token_consumed`, `response_open`, `refused_since`, `capacity`, `cid_collision`.

**Server drops, state gate** (B.7): `wrong_type`, `unknown_cid`, and on a transport-secured listener `wrong_session`.

**Client drops, state gate:** `wrong_type`, `state`.

**Drops, key phase** (either endpoint, sealed profile; B.8, verification R1): `old_phase` (a previous-phase packet after its grace), `phase` (a differing key-phase bit at a counter that names neither phase).

**Driver drops** (C18): `source_invalid`, `oversize`.

**Start refusals** (a listener or driver that refuses to start, typed; verification R7): `wildcard_bind` (§1.1).

**Implementation faults** (not a disposition: the datagram counts as never received and changes nothing; verification R7): `entropy_refused`, a refused protocol-entropy draw (B.5), C7's entropy error.

**Client drops, handshake:** `wrong_source`, `malformed`, `echo`, `challenge_budget` (at most 2 Challenges per 100 ms resend interval reach a scalar multiplication), `share`, `challenge_open`, `refuse_open`. An authenticated but malformed Challenge abandons the attempt, as in v1.

**Client attempt outcomes** (the client's `Closed` reason, C7v2): `handshake_timeout`, `refused(reason)`, `refuse_malformed`, `challenge_malformed`, and `path_too_small` when its driver refuses the padded request locally (C18 `MessageTooLarge`).

**Close reasons this design adds** (*proposed to M2-WP8's close-reason list*, which is not the Refuse reason list): `superseded`, `integrity_limit`, `key_update_violation` (a peer starting update n+2 early, FATAL).

## 6. Threats, mitigations and tests

| # | Threat | Mitigation | Test (owner) |
|---|---|---|---|
| T1 | Spoofed ConnectRequest flood locks out joins (S3b) | cookie under load before any AEAD or state; byte-charged prefix limiter | DST: 20k/s and 100k/s spoofed floods, 4+ seeds, legitimate joins complete (WP14, regression of S3b) |
| T2 | Reflection or amplification through the handshake | request exactly `MAX_DATAGRAM`; Challenge = request size; CookieReply and Refuse smaller; no reply before a full-size request | per source, bytes sent ≤ bytes received over the handshake (WP14 traces); 1199- and 1201-byte requests ignored (WP13 vectors) |
| T3 | Amplification through migration | 3× on an unvalidated path; probe padded only once covered; every send on it counted, Disconnect and pings included; path frames one-way and padded; only an ACCEPTED packet moves the path (wire-v2.md review C) | DST forced migration with byte accounting (WP14); impaired interop (WP22, X5c); X5c traces (WP14): a spoofed empty Data packet from a new source closes FATAL with no byte to that source; an unpadded path challenge is FATAL (`path`) and draws no answer; a path challenge sent by a client, or a path response sent by the server, is FATAL (`path`); with the 3× budget spent, the S7 ping and a Disconnect copy are skipped and counted (`path_budget`); control: the same trace with the caps removed sends them |
| T3b | A migrated path too small for full-size Data (review D) | validation only by a padded challenge and a padded response; sends capped at the largest received datagram until then | DST: migration onto a path with per-link MTU 1199 never validates, and the connection keeps its old path; control at 1200 validates (WP14/WP20) |
| T4 | Replayed ConnectRequest from other sources | bind to the first opening source; lookup before the AEAD | trace: replay from a second source ignored with no token open counted (WP14) |
| T5 | Replayed ChallengeResponse (after close, from elsewhere, after restart) | consumed flag; blob age and source; per-process blob key | traces: each of the three ignored under its reason; positive control: with the consumed flag removed, the replay after close creates a second connection (review V) (WP14) |
| T6 | Foreign server's Challenge accepted | own address set in the server's `ctx`; per-attempt randoms | trace: Challenge from a server sharing the epoch key with another address set fails the client's AEAD (X5f, WP14); a previous attempt's Challenge fails the echo |
| T7 | Token forgery | AEAD under per-server epoch keys; `keyId` in AAD; epoch ≤ 1 h | vectors: flipped `keyId`, `expiresAt`, `protocolId` fail open (WP13) |
| T8 | Cleartext tampering (header, cookie, shares, padding) | `th` in the derivation; AADs | trace: flip one byte in each field class, never a connection (WP14) |
| T9 | Downgrade (suite, profile, version) | no negotiation; suite inside the sealed token; profile by listener and in `ctx`; `protocolId` in every AAD and `ctx` | vectors: profile byte changes every derived key (WP13) |
| T10 | Record now, compromise the epoch key later | ephemeral X25519 (H4) | ProVerif forward-secrecy query with its positive control (§8); vector: keys change with the DH input (WP13) |
| T11 | Server memory compromise | `K_tok` never stored; ephemerals erased in-call; blob key ≤ 60 s; per-direction ratchet | review item; DST nonce audit (WP20) |
| T12 | Low-order X25519 share | contributory check on both sides | vectors: every share whose shared secret is all zero (the low-order points, including their non-canonical encodings) is dropped (`share`); a non-canonical encoding of a point that is not low order, such as u = p + 9 (the base point), is accepted (WP13) |
| T13 | Junk Challenges make the client compute, or exhaust its budget (review H) | `client_random` and cookie echo before work; a DH rate of 2 per resend interval, never a per-attempt total; a sustained injector is the accepted residual of §2.4 (verification R6) | trace: a burst of 50 injected junk Challenges with the right echo, then the real one, connects within one extra interval; control: a per-attempt cap of 8 would fail. No test claims resistance to a sustained injector (WP14) |
| T14 | Forged CookieReplies deny the attempt (review H) | echo; the client keeps its 4 newest cookies; a bad cookie is answered with a fresh CookieReply; a sustained stream of forgeries is the accepted residual of §2.4 (verification R6) | trace: a burst of 5 forged CookieReplies before the real one; the attempt still connects (WP14) |
| T15 | One allocation's token flood delays another's join | per-allocation token cap and handshake budget; prefix fairness | DST fair race (X6, WP14/WP20) |
| T16 | Byte flood from one prefix | byte-charged hierarchy, both families | DST at /32, /24, /64, /56, /48 (X6, WP14/WP20) |
| T17 | (key, nonce) reuse across attempts, processes, restarts | fresh randoms per attempt; counters from 0 per attempt, continuing across key updates; consumed flag; blob counter nonce; random token nonce with a 2²⁴ seal cap | DST nonce audit over every key class (WP20) |
| T18 | Memory-snapshot resume | SPEC §4.5's prohibition (unchanged) | — |
| T19 | Brute-force forgery on a connection | close at 2³⁶ failures across keys | addendum hook preset near 2³⁶, close at exactly the 2³⁶th (X5f, WP13/WP14) |
| T20b | Junk ChallengeResponses spoofed from a victim's prefix starve its join (review I) | a CID-keyed verify level before the prefix levels | DST: a junk-response flood from the victim's /32 at 10× its prefix share; the victim's join completes; control: without the CID level it does not (WP14) |
| T20 | Junk to a victim's CID starves its verify budget | 48 random bits; off-path sources charged to their prefix | DST (WP14) |
| T21 | Slot or identity theft | identity only from the sealed token; never clientId or address | C13 tests: two identities from one address get two slots; one identity from a new address gets its slot back (WP15/WP16) |
| T22 | Supersede storms | backend-issued token per turn; counted | counter test (WP19) |
| T23 | A refused identity rejoins | Refuse `identity_refused` at the handshake | trace (WP14, X3) |
| T24 | `simId` mismatch surfaces as a desync | Refuse `incompatible` before any connection (X4) | trace (WP14/WP19) |
| T25 | Used-token record exhaustion | core-wide, per-allocation and per-identity caps; entries only for opened tokens of a live, hosted allocation; no entry for `allocation_unknown`, `identity_refused` or `rejoin_backoff` (review E, F) | DST (WP14) |
| T25b | One identity's tokens block its allocation's joins (review F) | 4 unconsumed entries per (allocation, identity), oldest evicted | trace: one identity presents 100 tokens; another identity of the allocation still joins, and the evicted entries' ChallengeResponses are dropped (WP14) |
| T26 | Clock manipulation | v1's token time, unchanged | existing traces carried to v2 |
| T27 | Linkability across migration | accepted (§9.5) | — |
| T28 | Linkability and length leaks across attempts | per-allocation pseudonym; fixed-size sealed token; fresh randoms, shares and CID per attempt | vector: sealed token length is constant (WP13) |
| T29 | A path too small for full datagrams | padded handshake in both directions | DST per-link MTU 1199 each way: typed `handshake_timeout` or `path_too_small` (X5f, WP20) |
| T30b | CID spraying on WebTransport injects into another player's connection (review G) | connections keyed by (carrier session, CID); no B.9 path change on WebTransport | trace: a CID of another session's connection, sent on the attacker's session, is `wrong_session` and delivers nothing; control: the owner's session delivers (WP14) |
| T30 | Cross-listener or cross-profile replay | distinct address sets per listener; profile in `ctx` | trace (WP14) |
| T31 | CookieReply reflection at a victim | smaller than the request; per-prefix and core-wide budget, which also bounds the CookieReplies that answer bad cookies | trace (WP14) |
| T32 | Peer-supplied addresses degrade a socket | source and destination checks in the driver (C18) | Linux driver test (WP18) |

## 7. Tests and vectors for M2-WP13 and M2-WP14

**M2-WP13** (wire, token, keys), W-class `vectors/v2/` categories, TS-generated (C8v2):
- `keyschedule`: (`K_tok`, randoms, shares and secrets, address set, profile, request bytes) → `th`, both secrets, both packet keys, three update steps, the Refuse key.
- `cookie`: IPv4 and IPv6 sources, port boundaries, each tag.
- `token_v2`: seal and open with `keyId` in the AAD; each AAD field flipped is a reject; the fixed sealed length.
- `connect_request`, `cookie_reply`, `challenge`, `challenge_response`, `refuse`: encode and decode, with rejects: 1199 and 1201 bytes, non-zero padding, a cookie tag 0 with non-zero bytes, an over-maximum blob, trailing bytes.
- `refuse_plaintext` (review P): each known reason with and without `retryAfterMs` (accepted only for reason 3), a non-canonical `varU`, trailing bytes after a known reason (malformed), and an unknown reason with a tail (a generic refusal).
- `x25519` (review finding W): RFC 7748 anchors. The only rejection rule is the library's all-zero (contributory) test: each low-order u-coordinate, and each non-canonical encoding of one, gives the all-zero secret and is dropped; a non-canonical encoding of a point that is not low order (u = p + 9, which is the base point) is accepted and gives the base point's result. No point check is written by hand.
- `blob`: layout, seal and open; the decoder is fuzzed after the open.
- A fuzz target and a seeded "only the typed error escapes" property test per new decoder (five packets, token v2 plaintext, blob).
- The addendum's test hooks: a failed-verification count preset to 2³⁶ − 1, and a settable key-update threshold.

**M2-WP14** (conn), S-class v2 handshake traces plus DST:
- every row of §6 marked WP14, each with a positive control where the guard is a refusal (for example, the foreign-Challenge trace also runs with the address set equal and must connect);
- the stateless property: between Challenge and ChallengeResponse the server's canonical state holds only the used-token entry (C7v2 canonical state);
- cookie mode forced on and off; pacing and the 16-Challenge cap; the three replays of T5;
- supersede: `Closed(old, superseded)` before `Connected(new)`, and at a full session the capacity check counts it as a replacement;
- key update across the window boundary (findings A and N): a connection whose counter is past 256 updates its key; the first new-phase packet, at the counter after the last old-phase one, is accepted, and so is every later one. Positive control: the same trace with the counter restarted at 0 under the new key is ignored by the window;
- the integrity limit across keys (review finding M): with the addendum hook, 2³⁶ − 1 failures under phase n, then a key update, then one failure under n + 1 closes with `integrity_limit`. Positive control: the same trace against a planted per-key counter does not close, and the test must report that;
- key update, the rest (review finding N): in a phase m ≥ 1, a peer whose next-phase packet (its counter above every committed one) authenticates before the receiver has sent any acknowledgement of a phase-m packet closes the connection with `key_update_violation`; the m = 0 exemption is its own case, where the first update is accepted with no acknowledgement sent (re-verification D4); control: the same packet after the receiver has sent that acknowledgement is accepted as the next phase; and a differing-bit packet whose counter is below the current phase's first committed counter is opened as the previous phase, not as n + 2 (verification R1); a packet under the previous phase inside the local grace is accepted, and after it is ignored; an old-phase packet reordered behind new-phase ones, inside the window and the grace, is accepted; each of these also as a fuzzed key-phase trace for M2-WP21 (X5d), and the key update mid-transfer of M2-WP22's impaired interop leg (X5c);
- the S3b, fair-race, byte-flood, too-small-path and 3× DST cases, which M2-WP20 keeps as suites.

## 8. ProVerif (PLAN K5; SPEC §4.10)

**Recommendation: adopt.** Run a ProVerif model of the v2 handshake before the M2 freeze, time-boxed to 5 working days.

**Why.** The handshake is M2's largest security unknown, and every review of it is AI review, not independent review (K5). A mechanized model is the one check that does not rest on the reviewers' reasoning: it searches every interleaving of an active network attacker. This design changes exactly the properties such tools are good at: secrecy, forward secrecy, injective agreement and key binding. Its cost is bounded (5 days, build time only, nothing shipped) against a wire format that cannot change after the freeze without a new `protocolId`.

**Why ProVerif over Tamarin.** ProVerif proves secrecy and correspondence for an unbounded number of sessions automatically, which covers the core queries in days. Tamarin handles mutable state (the consumed flag) more faithfully but needs hand-written lemmas, which the time box cannot absorb. The one state-dependent property, at most one connection per token, is **not** claimed from the model (review finding V): for a stateless server only the consumed flag gives it, and the model has no mutable state that ProVerif can reason about soundly here. It is held by the T5 traces, with a positive control in which the consumed flag is removed and a replayed ChallengeResponse must then create a second connection, and by the DST nonce audit.

**Model scope**, in priority order (the time box cuts from the bottom):
1. Secrecy of both attempt secrets for honest sessions, with the attacker holding other servers' epoch keys and other tokens' `K_tok`.
2. Forward secrecy: secrecy holds when the epoch key and `K_tok` are revealed after the session.
3. Server authentication: a client that connects agrees with a server acceptance on (address set, CID, keys, `th`), injectively.
4. Client authentication: a server connection agrees with a client response on (token, identity, CID, keys). Non-injective, for the reason under "Why ProVerif".
5. Refuse authenticity: an abandon with reason r implies the server sent Refuse(r) for that attempt.
6. Key update: compromise of `secret_{n+1}` does not reveal `secret_n`.
7. Path validation: a validated address implies the client sent the response, against an off-path attacker; on-path, any address can be validated in any protocol (RFC 9000 §8.2); `docs/m2/design/proverif.md` M4, M10.

**Positive controls** (a guard's control must fail; review finding O): every query has a mutated model in which it must be **false**:
- query 1: `K_tok` given to the attacker during the session;
- query 2: the DH removed;
- query 3: the address set removed from `ctx` with a second server sharing the epoch key (one that skips the token's address-set check); and `th` removed with the client's cookie-echo check dropped (header tampering: `th` alone is not falsifiable, because the echo check and the Challenge AAD already bind the cookie field; `docs/m2/design/proverif.md` M2);
- query 4: the ChallengeResponse's AEAD check removed (the blob's source check is not a guard under Dolev-Yao, where the attacker chooses every source; `docs/m2/design/proverif.md` M1);
- query 5: the Refuse sent unsealed;
- query 6: the update made reversible (`secret_{n+1}` = `secret_n`);
- query 7: the path response's echo dropped.

**Reachability.** Every correspondence premise (client connected, server connected, abandoned with a reason, path validated) and every secret's derivation also has a reachability query that must show the event occurring in an honest run, so no query passes because its premise can never happen. A run passes only if every real query is true, every control is false and every reachability query is reached.

**Supply chain** (PLAN §3.5; SPEC §4.9 E-2):
- ProVerif is GPL-licensed, a build-time tool that is **never shipped or linked**. The model files are ours.
- It is pinned to an **exact source**: the official release tarball URL and its sha256, recorded in a `docs/DEPENDENCIES.md` tools row in the commit that adds it, with its licence.
- The release must be at least **7 days old** (the cooldown).
- It builds and runs only under WSL2, with the OCaml compiler from the WSL distribution's own archive (the platform), its version recorded in the same row.
- Its runner is a `tools/ci/proverif.sh` lane whose last line is the verdict.

**If the time box ends** with queries unproven, the model, its open queries and a recorded reason go to the design review. Whether to extend it is a priority call for the maintainer (§9 O1).

## 9. Open items and changes for other owners

**Maintainer** (intent, priority, risk or policy):
- **O1** (conditional, priority): only if ProVerif overruns its 5 days: extend it, or freeze with the open queries recorded.

There is no other maintainer item. Every choice above is engineering, decided, and open to veto.

**Reported, not made** (each for its owner):
- **R1, SPEC §4.4 (M2-WP9):** "Whether [server_random] replaces the 16-byte challenge is decided in the M2 handshake design" → it does (H5). "Forward secrecy (inputs, not yet requirements)" → adopted, conditionally (H4). "One UDP port per core (*provisional, confirmed in the M2 design*)", "a *transport-secured* profile (*provisional, confirmed before M2*)" and "Token-key scope (*provisional*, adopted)" → confirmed (review Z, C11: quoted exactly) (PLAN §8 "Not edited now": L215, L225, L255).
- **R2, SPEC §4.5 (M2-WP9):** the handshake-state cap paragraph is resolved by the stateless challenge; the v1 nonce residual paragraph gains "v2 removes it (per-attempt keys)"; "a used token is bound to the address that first presented it" stands for v2, now before the AEAD.
- **R3, M2-WP8 (token fields):** drop `clientId`; the sealed token has one fixed length (proposed 512 bytes, so a ConnectRequest needs at most 618 bytes and fits every carrier); the address set encoding of Part B.2; the suite IDs 1 = ChaCha20-Poly1305, HKDF-SHA256, X25519 and 2 = the same without the exchange (zero shares), §2.2.
- **R4, M2-WP8 (client token):** one entry per listed server, each with its own address set, sealed token, `K_tok` and **suite ID** (the same suite its sealed token names; verification R5), so the client knows whether to send a zero share and to require one.
- **R5, SPEC §4.4 Datagram size:** "the smallest ceiling of any carrier it may use" → a connection uses one carrier for life (H2).
- **R6, SPEC §4.4:** "after 2³⁶ failed AEAD verifications under one key" → "across the connection's keys" (H12; stricter, so the X5f hook test is unchanged).
- **R7, PLAN K5:** "ratcheted epoch keys with erasure" → random per epoch (H3; SPEC allows both).
- **R8, C7v2 (M2-WP9, M2-WP14):** `Connected` carries the allocation ID, the identity and userData; `RecvMeta` names the receiving socket (the family's address); protocol entropy draws become one 70-byte draw per Challenge (32 `server_random`, 32 ephemeral, 6 CID), one 32-byte draw per Refuse (`server_random`), and one 64-byte draw per attempt on the client (32 `client_random`, 32 ephemeral), plus the cookie and blob keys at their rotations (review finding L). A successful draw is consumed whatever the datagram's later disposition; a refused draw consumes nothing and ends the call with C7's entropy error (`entropy_refused` in traces, code 7 as in M1), raising no token time; the admission seam of §2.10 (`Admission`, with C9v2's pinned reference policy; review K); C9v2's trace header pins, besides v1's, the blob and cookie keys and their tags, each blob key's starting `blobCounter`, the cookie period, and the server's monotonic time (review L); `disconnect` takes a typed reason; the drop-reason counters of §5; the canonical state adds the used-token entries' consumed flags and Challenge counts.
- **R9, C15 (M2-WP15, M2-WP16):** the model servers' `join` gains the identity (C13 draft); the port keeps its join-order binding until then.
- **R10, C18 (M2-WP18):** the source and destination checks and receive-error enum of §1.1; sockets bound to exactly their address-set address, replies sent from the receiving socket, and the typed `wildcard_bind` refusal at start (review R).
- **R11, SPEC §4.10 Protocol model row:** "whether it runs before v2 freezes is decided in the M2 handshake design" → ProVerif runs before the freeze (H13).
- **R12, PLAN K5** (review Z, C10): "An ephemeral X25519 share computed after cookie validation" → computed after the token opens and passes the pacing, caps and budgets, and, under load, after the cookie (§2.2); and suite 2 keeps the shares on the wire when the exchange is not adopted (§2.2, review X).
- **R13, M3 (token issuance):** the backend issues at most 4 tokens per (allocation, identity) per `maxTtl` + `TOKEN_SKEW` window, matching the server's cap of 4 unconsumed entries per identity (review F) and bounding each identity's **consumed** entries, which the server never evicts, to 4 at a time (re-verification D2); without it, one identity reconnecting at the allocation's handshake budget accumulates about 30 × slots consumed entries and fills the allocation's cap.
- **R14, SPEC §4.4 Datagram size:** "On WebTransport both are padded to the carrier's guaranteed datagram size less the profile's framing" → padded to the protocol constant `HS_WT` = 1148 (review C). And L222's WebTransport plaintext ceiling, "the carrier's guaranteed datagram size less the profile's framing, capped at 1175", derives from the same constant: `HS_WT` less the transport-secured short header (M2-WP8), so it too is fixed rather than computed per stack (verification R10).
- **R15, SPEC §4.4 migration:** "pads a probe to `MAX_DATAGRAM` once the path's 3× budget covers it" gains: the client pads its path response, only a padded exchange validates, and a return to the last validated path skips validation (review D, U).
- **R16, SPEC §4.5 Denial of service:** the per-handshake-state verify budget becomes, for the stateless server, a CID-keyed level before the prefix levels (review I); and a stale or bad cookie is answered with a CookieReply within its budget (review H).
- **R17, SPEC §4.4 transport-secured profile:** a transport-secured connection is keyed by (carrier session, CID) (review G).
- **R18, C8v2 and C9v2 (M2-WP9, M2-WP21):** v2 handshake traces pin the server's monotonic time and the blob and cookie keys, a departure from C2's "vectors carry no monotonic time" for v2 (review L, Y).
- **R19, M2-WP8 (padding):** a padding encoding inside a sealed Data packet, so the client's padded first packet on a new path, the padded path challenge and the padded path response (§2.8, B.9) can reach `MAX_DATAGRAM` exactly; for example a padding message kind in the reliability layer, whose bytes the receiver skips (verification R12).
- **R20, M2-WP8 (counter encoding):** the truncated counter's range must cover at least 2W (512) counters, so that reconstruction against H + 1 is unambiguous for every counter the one window (W = 256) can still accept, whatever the key phase (re-verification note; §2.9, B.5).

**Next for this work package** (week 2, PLAN §7): the ProVerif pin row and model, after the lens review of this draft.

---

Moved to docs/PROTOCOL.md › Wire v2 › H at the M2 contracts freeze; this document keeps the rationale.
