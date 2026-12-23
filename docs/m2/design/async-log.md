# Async-log byte layout

**Status:** reviewed and frozen with M2 (M2-WP6, 2026-10-25; M2-WP25's changes are erratum M2-E19). Its §2 moved to `PROTOCOL.md` › Async log at the freeze, and that text is normative. It covers SPEC §7 M2 item 2's async half, the byte layout only: the genesis record, the entry encoding, the u32 chain version (versions of 2³² or more are refused) and the format-version byte (docs/m2/PLAN.md §3.3, the M2-WP6 row). M3 confirms it before anything is persisted (SPEC §4.6). Every call here is *decided* (engineering; the maintainer can veto). No item is maintainer-class (§8).

**Out of scope.** These belong to M2-WP25 (the netcore-async port) or to M3:
- the session API (submit, expected-head CAS, idempotency keys, deadlines);
- the snapshot record, which M2-WP25 defined (§4.3; erratum M2-E19);
- the batch framing of an entries response;
- the HTTPS API.

§4 states only what the layout requires of them.

**Inputs.** SPEC §4.6 (Async log, Async hosting, Durability) and §4.9 (`sha2`; `hkdf` re-exporting `hmac`); `PROTOCOL.md` §Primitive encodings; the TS reference `ts/src/async/session.ts`; docs/m2/CONTRACTS.md › Error codes.

## 1. Decisions at a glance

| # | Decision | Why |
|---|---|---|
| A1 | Three record kinds, Genesis, Entry and Snapshot (§4.3; M2-E19). Each starts with `u8 format` and then `u8 kind`. | SPEC §4.6: every persisted record starts with a format-version byte. A kind byte makes a record self-describing in a shared store, and a decoder refuses the wrong kind instead of misreading it. |
| A2 | Format 1 is this layout. Format 0 is never assigned, so an all-zero buffer never decodes. Values 2–255 are reserved. | A zeroed or truncated store page fails loudly. |
| A3 | The chain version is a fixed-width `u32`, in both the record and the hash preimage. Genesis is version 0; entries are 1..2³²−1. | One encoding instead of TS's two (§7 T3). Fixed width has no canonical-form failure class, and the record type cannot hold 2³². The 3 bytes over a `varU` are noise at turn rates. |
| A4 | The chain cannot wrap or saturate. An append at head 2³²−1 is refused with a typed error, before anything changes. | SPEC §4.6. At one turn per second, 2³² turns take 136 years, so the refusal is a guard, never a schedule. |
| A5 | Genesis commits to: the session ID (16 bytes); a rules ID; the seat count; the game's parameters; and the digest of the initial state. | SPEC §4.6 defines genesis from the session ID and parameters. A replica of the wrong session, wrong rules or a divergent `initial()` fails at version 0, before the first entry. |
| A6 | Every digest is SHA-256 behind a length-prefixed ASCII domain tag. There are three tags: state, genesis and entry. | Domain separation: a preimage in one domain is never a preimage in another (§2.4). |
| A7 | No MAC, no key and no HKDF in the async log; it uses `sha2` only. | SPEC §4.6: the chain detects divergence and is not tamper evidence. A key would add nothing the backend's authority does not already give. `hkdf`/`hmac` serve wire v2, not this. Signed heads stay a SPEC §8 hook, and would take their own tag. |
| A8 | The entry hash covers the previous head plus the entry record's own bytes, everything except its trailing hash field. | The hash binds exactly the bytes stored and sent, format and kind included. Replicas have no second encoding to reproduce. |
| A9 | An entry names a **seat** (session-local, 0..63) and never a player identity. | SPEC §4.6: the player comes from the authenticated session, never from the payload. The backend maps identity to seat. The log is shared with every replica of the session, so it carries no identity (privacy by construction). |
| A10 | An entry carries `origin`: 0 means submitted by the seat's player; 1 means a deadline default applied by the server. | The durable log is the only record of whether a move was the player's or a timeout's, and adding the field after M3 persists would need format 2. TS cannot tell them apart (§7 T10). |
| A11 | Caps: rules ID 1..64 bytes, seat count 1..64, params 0..1024 bytes, command 0..4096 bytes (TS's `MAX_COMMAND_BYTES`). Record maxima: Genesis 1142 bytes, Entry 4170 bytes, Snapshot 1,052,853 bytes (M2-E19). A longer input is refused before parsing. | Every length and count has a cap. The record maxima follow from the field caps (§2.6). |
| A12 | The decoders are exact: one record per byte slice, and trailing bytes are refused. | `PROTOCOL.md` §Primitive encodings. TS decodes from a stream and checks nothing (§7 T6, and K-ASYNC T7). |

Moved to docs/PROTOCOL.md › Async log at the M2 contracts freeze; this document keeps the rationale.

## 3. Typed errors

The `netcore-async` sub-block is `0x3C00..=0x3FFF` (CONTRACTS › Error codes). Three module ranges, registered in `netcore_base::code`, pinned, and listed in CONTRACTS. Once assigned, a code is never renumbered.

**`netcore_async::wire` › `WireError`, `0x3C00..=0x3CFF`: decode refusals (§2.7).**

| Code | Variant | Refused input |
|---|---|---|
| `0x3C00` | `Codec(CodecError)` | a primitive failure: `Truncated`, `NonCanonicalVarint`, `OutOfRange` (a `varU` of 2³² or more), `OverMaximum` (a `varBytes` length over its cap), `TrailingBytes` |
| `0x3C01` | `Empty` | an empty slice |
| `0x3C02` | `TooLong` | a slice over the kind's record maximum |
| `0x3C03` | `UnsupportedFormat(u8)` | a format other than 1 |
| `0x3C04` | `UnexpectedKind(u8)` | a kind other than the one asked for (the reserved ones included) |
| `0x3C05` | `EmptyRuleId` | a genesis `ruleId` of length 0 |
| `0x3C06` | `SeatCountOutOfRange` | a `seatCount` of 0, or over 64 |
| `0x3C07` | `VersionZero` | an entry `version` of 0 |
| `0x3C08` | `SeatOutOfRange` | a `seat` over 63 |
| `0x3C09` | `UnknownOrigin(u8)` | an `origin` over 1 |

**`netcore_async::chain` › `ChainError`, `0x3D00..=0x3DFF`: the replica's refusals of a record (§4.1, §4.3).**

| Code | Variant | When |
|---|---|---|
| `0x3D00` | `SessionMismatch` | the genesis `sessionId` is not the session the replica asked for |
| `0x3D01` | `RuleMismatch` | the genesis `ruleId` is not the replica's game |
| `0x3D02` | `ParamsRejected` | the game's params codec refuses `params`, trailing bytes included |
| `0x3D03` | `GenesisStateMismatch` | `stateDigest(initial(params))` ≠ `initialState` |
| `0x3D04` | `Gap` | `version` > head + 1 |
| `0x3D05` | `HashMismatch` | the entry does not link (AL.4), or it has the head's version and a different hash; a snapshot that proves a fork (§4.3 step 3) |
| `0x3D06` | `SeatNotInSession` | `seat` ≥ `seatCount`, in an entry or a snapshot's head entry |
| `0x3D07` | `CommandUndecodable` | the game's command codec refuses `command`, trailing bytes included |
| `0x3D08` | `CommandRejected` | the game's `validate` refuses the command |
| `0x3D09` | `StateMismatch` | the state digest after applying ≠ `state` |
| `0x3D0A` | `Wire(WireError)` | a record does not decode |
| `0x3D0B` | `Unusable` | after a `StateMismatch` and before a reset: the state is read, or an entry arrives (§4.1, Atomicity) |
| `0x3D0C` | `SnapshotSessionMismatch` | a snapshot's `genesisHash` is not this session's |
| `0x3D0D` | `SnapshotBehindHead` | a snapshot's `version` is below the replica's head |
| `0x3D0E` | `SnapshotHeadMismatch` | §4.3's head checks |
| `0x3D0F` | `SnapshotStateUndecodable` | the game's state codec refuses a snapshot's `state`, trailing bytes included |
| `0x3D10` | `SnapshotStateMismatch` | a snapshot's `state` does not re-serialize to itself, or its digest is not the committed one |

**`netcore_async::session` › `SessionError`, `0x3E00..=0x3EFF`: the server's append.** A duplicate is not an error: `Submitted::Duplicate`.

| Code | Variant | When |
|---|---|---|
| `0x3E00` | `ChainExhausted` | an append at head 2³²−1 (§2.3) |
| `0x3E01` | `CommandTooLarge` | the encoded command is over 4096 bytes |
| `0x3E02` | `Conflict { head }` | `expected_version` is not the head |
| `0x3E03` | `Invalid(GameRefusal)` | the game's `validate` refuses the command |
| `0x3E04` | `CommandUndecodable` | the game's command codec refuses the command |
| `0x3E05` | `SeatNotInSession` | `seat` ≥ `seatCount` |
| `0x3E06` | `RequestIdInvalid` | a request id outside 1..64 bytes |
| `0x3E07` | `RequestIdReused` | a remembered id with another command |
| `0x3E08` | `TimeBackward` | a `now` lower than the session's clock, which records the `now` of each call that returned `Ok` |
| `0x3E09` | `TimeOverflow` | a deadline past `Time`'s range |
| `0x3E0A` | `VersionAhead { head }` | a read from a version past the head |
| `0x3E0B` | `EntriesPruned` | a read from before the retained entries |
| `0x3E0C` | `LimitInvalid` | a page limit outside 1..1024 |
| `0x3E0D` | `SnapshotTooLarge` | a state over the snapshot record's 2²⁰ bytes |
| `0x3E0E` | `ParamsRejected` | the game refuses the session's params |
| `0x3E0F` | `GenesisInvalid(WireError)` | the session's genesis does not encode |
| `0x3E10` | `ResumeRefused(ChainError)` | a resume's snapshot fails §4.3 |

TS mirrors these as coded errors, as M1 did with `ProtocolError` and `EncodeError`. It also has codes for what a Rust signature cannot hold: `bad_version`, `bad_time`, `bad_config`, `version_out_of_range`, and `session_faulted` (§4.2). A version outside [0, 2³²−1] at a TS surface (§2.3) is a coded refusal there, and in Rust it is the edge decoder's (M3).

## 4. What the layout requires of the port (M2-WP25)

### 4.1 Replica

These are the chain rules the layout implies, checked in this order, with the first failure deciding:
1. **Start from genesis.**
   - It refuses `SessionMismatch`, then `RuleMismatch`.
   - It builds the initial state from `params` (or refuses `ParamsRejected`), and checks its digest (or refuses `GenesisStateMismatch`).
   - The head becomes (0, `genesisHash`). `initial` takes the params, in both languages (§7 T11).
2. **For each entry, in order:**
   1. Version ≤ head:
      - with version = head and an equal hash, it is already applied;
      - with version = head and a different hash, it is `HashMismatch`;
      - below the head, it cannot be compared, and is skipped.

      Both skips are counted under enumerated reasons (`duplicate_head`, `stale`), never silently.
   2. Version > head + 1: `Gap`.
   3. It does not link: `HashMismatch`. The link is checked before anything the hash commits to, so divergence is reported as divergence.
   4. `seat` ≥ `seatCount`: `SeatNotInSession`.
   5. The command does not decode, or leaves bytes: `CommandUndecodable`. It decodes but `validate` refuses: `CommandRejected`.
   6. It applies, and its state digest ≠ `state`: `StateMismatch`.
   7. The head becomes (version, hash).
3. **Atomicity.**
   - A refusal in steps 2.1–2.5 changes nothing.
   - After `StateMismatch`, the replica's state is unusable until it resets from a snapshot, and its head is unchanged. Every entry and every read of the state is then refused `Unusable`, before anything is decoded.
   - TS only: a game's `apply` that throws a `ProtocolError` or `RangeError`, or a state its serializer cannot write, is `StateMismatch`. A `validate` that throws one of those is `CommandRejected`. Any other thrown type is rethrown, as a bug.

### 4.2 Session (server)

- The seat comes from the authenticated session, never from a payload (A9).
- The server refuses `CommandTooLarge` and `ChainExhausted` before it applies anything, so a refused append leaves state, version and head untouched (§7 T8 is the TS bug this prevents).
- The `origin` is 1 exactly when the deadline policy produced the entry.
- **A submit's order,** with the first failure deciding and no refusal changing anything, the clock included: the clock (`TimeBackward`); the seat; the request id's size; a remembered id (`Duplicate`, which records its `now` and moves no deadline, or `RequestIdReused`); `ChainExhausted`; the expected head (`Conflict`); `CommandTooLarge`; `CommandUndecodable`; `Invalid`; `TimeOverflow`.
- **A resume's order:** `TimeOverflow` before `ResumeRefused`. **Its first deadline** is `now` + the timeout.
- **TS only.** A game's `apply` that throws, or a state its serializer cannot write, ends the session: `session_faulted`, judged before the time check on `submit`, `update`, `snapshot` and `currentState`. A `ProtocolError` or `RangeError` is answered with that code, and any other thrown type is rethrown, with the session ended all the same. `isUsable` reads it; `head` and `entriesSince` keep answering, because they hold committed records. A `validate` that throws a `ProtocolError` or `RangeError` is `invalid`; on a deadline default, or from `onDeadline`, it is a refused default: counted, and the deadline moves on. Any other thrown type is rethrown and ends nothing. TS also refuses `bad_version` after the seat check. Rust has no such state: its `apply` and `serialize_state` cannot refuse by signature, and its `validate` returns a `Result`.

### 4.3 Snapshot record (kind 2)

M2-WP25 defined it under format 1 (AL.2, AL.6, AL.7; erratum M2-E19). The checks, in order, with the first failure deciding:
1. The record decodes: else `Wire`.
2. `genesisHash` is this session's: else `SnapshotSessionMismatch`.
3. A replica only, against its head:
   - `version` below the head: `SnapshotBehindHead`.
   - `version` equal to the head with another hash: `HashMismatch`.
   - `version` = head + 1 with `prev` ≠ the head's hash: `HashMismatch`.
4. At version 0, `head` = `genesisHash`, else `SnapshotHeadMismatch`. Past 0:
   - `headEntry` decodes: else `Wire`.
   - It carries `version` and `head` and links over `prev`: else `SnapshotHeadMismatch`.
   - At version 1, `prev` = `genesisHash`: else `SnapshotHeadMismatch`.
   - Its seat is in the session: else `SeatNotInSession`.
5. The state decodes through the game's codec, consuming every byte (K-ASYNC, §7 T7): else `SnapshotStateUndecodable`.
6. It re-serializes to the same bytes and its digest equals the committed one (the head entry's `state`, or `initialState` at version 0): else `SnapshotStateMismatch`.

A refusal changes nothing.

**What it binds.** The digest binds the state to the head. The head is the supplier's word, except at version 0, at version 1, and at equal version or head + 1 for a replica. `genesisHash` catches misrouting only: a supplier can write it, and no digest ties a later head to it.

**Adoption** reports `unverified_entries`. At a gap of 2 or more it is the backend's word (A7), and the caller judges it. While a wrong jump's head stays ahead of the honest log, entries are `Stale` and honest snapshots `SnapshotBehindHead`, and the way back is a new replica from the genesis.

## 5. Reaching `PROTOCOL.md`

- **At the M2 contracts freeze, M2-WP9 added §2 to `PROTOCOL.md` as a new top-level section, "Async log (format 1)".** It moved the text verbatim and re-cited the primitives and decoder rule the section already names.
  - The section carries its own version line: format 1, provisional until M3 confirms it.
  - It sits outside the v1 text (frozen; errata only) and outside the v2 part, because it is versioned by its format byte and not by `protocolId` (PLAN §1).
  - It takes no v1 erratum, and the v1 errata table is untouched.
- **What moves and what stays.** §2 (layout, versions, digests, format and kind, caps, decoding) and §2.8's example move. The error codes (§3) go to CONTRACTS, because `PROTOCOL.md` names behaviour, not codes. §4 goes to C15's async rows. The rationale (§1) and the TS notes (§7) stay here.
- **M3's confirmation** changes the section's version line to "confirmed" before the first persisted record, and updates SPEC §4.6's *provisional* label. From then on, §2.5's rule for changing format 1 applies.
- **The design review** reads this file under `docs/m2/design/*` (PLAN §1 Gate). Its findings land here before the freeze moves anything.

## 6. Layout vectors (generated by M2-WP25)

- **Where.** `vectors/async/f1/<category>.jsonl`, with a `manifest.json` that names the format (1) where C8's names a `protocolId`.
- **Form.** C8's record form: `case`, `in`, `out` or `"reject"`, and an optional `note`, which carries the expected refusal variant; a reject compares its verdict and, in this tree, its note, which names the inner reason: `Codec(reason)`, `Wire(...)`, `ResumeRefused(...)`. JSON encoding follows C8: hex bytes, and decimal `u32`.
- **How they are made.** The vectors are TS-generated, after TS conforms to this layout behind failing tests (§7; the M1 exit 8 pattern). Rows a Rust type cannot hold carry `"ts_only": true`.
- **Coverage.** C8v2 covers this tree (§8 O2).
- **Added by M2-WP25 (M2-E19).** The tree also holds `async_snapshot`, `async_chain` and `async_session`, and more rows in each category than this section lists. The generator (`ts/src/conformance/gen/categories/async.ts`) is the full list.

**`async_digest`.** in: `tag` (`state`, `genesis`, `entry`) and `bytes`; out: `digest`.
- dig-a–c: each tag over empty bytes (§2.8).
- dig-d: the same 32 bytes under all three tags, giving three distinct digests. This is the positive control for domain separation; the runner also asserts the three are pairwise distinct.
- dig-e: a 4170-byte input.
- dig-f: a 1-byte input.

**`async_genesis`.** ops `decode` (`bytes` → fields and `genesisHash`) and `encode` (fields → `bytes`).
- Accept:
  - gen-a: §2.8's record;
  - gen-b: the minimum, 54 bytes (ruleId 1 byte, seatCount 1, empty params);
  - gen-c: the maximum, 1142 bytes (ruleId 64 bytes, seatCount 64, params 1024 bytes);
  - gen-d: an all-zero sessionId;
  - gen-e: `encode` round trips of gen-a to gen-c.
- Reject:
  - gen-r1: empty;
  - gen-r2: 1143 bytes;
  - gen-r3: format 0, 2 and 255;
  - gen-r4: kind 1, 2 and 255;
  - gen-r5: truncated after the format byte, after the kind byte, inside sessionId, inside ruleId, before initialState, and 1 byte short of the end;
  - gen-r6: ruleId of length 0;
  - gen-r7: ruleId of length 65;
  - gen-r8: seatCount 0 and 65;
  - gen-r9: seatCount non-canonical (`81 00`);
  - gen-r10: params of length 1025;
  - gen-r11: a params length non-canonical (`80 00`);
  - gen-r12: gen-a plus one trailing byte.

**`async_entry`.** ops `decode` (`prev` and `bytes` → fields, the computed `entryHash`, and `linked`, true when it equals the `hash` field) and `encode` (fields and `prev` → `bytes`, with the hash computed).
- Accept:
  - ent-a: §2.8's entry over `genesisHash`;
  - ent-b: the minimum, 73 bytes (empty command);
  - ent-c: version 2³²−1;
  - ent-d: seat 63;
  - ent-e: origin 1;
  - ent-f: command 127 and 128 bytes, either side of the 1-to-2-byte length boundary;
  - ent-g: the maximum, 4170 bytes;
  - ent-h: ent-a decoded over a different `prev`, which decodes with `linked` false (linking is a chain verdict, not a decode one);
  - ent-i: `encode` round trips.
- Reject:
  - ent-r1: empty;
  - ent-r2: 4171 bytes;
  - ent-r3: format 0, 2 and 255;
  - ent-r4: kind 0, 2 and 255;
  - ent-r5: version 0;
  - ent-r6: seat 64;
  - ent-r7: seat non-canonical (`80 00`);
  - ent-r8: origin 2 and 255;
  - ent-r9: a command of length 4097, carrying only the length prefix and a truncated body, because a whole record is 4171 bytes and `TooLong` would decide first;
  - ent-r10: truncated inside version, after seat, inside command, inside state, and 1 byte short of the end;
  - ent-r11: ent-a plus one trailing byte.

**`async_link`.** A game-independent chain walk that checks only §4.1 steps 2.1–2.4. in: a `start`, either a genesis record or a (version, hash, seatCount) head, and a list of entry records; out: per entry `Applied`, `DuplicateHead` or `Stale`, and the final head, or `"reject"` with the variant in `note`.
- Accept:
  - lnk-a: genesis then entries 1–3;
  - lnk-b: entry 2 repeated after 3 (`stale`);
  - lnk-c: entry 3 repeated (`duplicate_head`);
  - lnk-d: a start at (2³²−2, h) and the entry 2³²−1.
- Reject:
  - lnk-r1: entry 2 first, a `Gap`;
  - lnk-r2: entry 2 with one command byte flipped, a `HashMismatch`;
  - lnk-r3: the same version as the head with a different hash, a `HashMismatch`;
  - lnk-r4: entry 1 of the §2.8 example over a genesis with a different sessionId, a `HashMismatch` (the session binding);
  - lnk-r5: a linking entry with seat = seatCount, `SeatNotInSession`.
- The append side:
  - lnk-r6: a session at head 2³²−1 refuses the next append, `ChainExhausted`;
  - lnk-r7, `ts_only`: a TS start version of 2³², and of 1.5, is refused (§2.3).

M2-WP25's own chain vectors, run against TS with a real game, cover the rest of §4.1: the genesis checks, and `CommandUndecodable`, `CommandRejected` and `StateMismatch`. Every decoder above also gets M2-WP25's seeded property test, which asserts that only its typed error escapes, and a fuzz target.

## 7. TS reference vs this layout

All of these are fixed: M2-WP25 landed them TS-first, behind failing tests. They describe the old `session.ts`, whose line numbers no longer resolve (`git show m2-contracts-freeze:ts/src/async/session.ts`), and they stay as the reasons for the layout.

**`PROTOCOL.md` already rules these:**
- **T6.** `decodeLogEntry` (L221–228) reads from a stream and never checks for trailing bytes. Breaks PROTOCOL §Primitive encodings.
- **T7 (M2WP0-K-ASYNC).** `AsyncReplica.reset` (L188) deserializes the snapshot state without `expectEnd`, so trailing bytes are accepted. It is the same pattern as the State fix bd85298. It also adopts `version` and `headHash` unverified (§4.3).

**SPEC rules these:**
- **T1.** `GENESIS_HASH` is 32 zero bytes (L57). SPEC §4.6 defines genesis from the session ID and parameters. With TS's genesis, two sessions of one game with the same moves share a chain, and a replica accepts the wrong session's entries.
- **T4.** There is no format-version byte (L217–219). SPEC §4.6 requires one on every persisted record.
- **T8.** At version 2³²−1, `commit` applies the command (L156) before `chainHash`'s `u32` refuses 2³² with an `EncodeError` (L159). So the state is mutated while the version and head are not: a silent divergence, and an untyped throw. SPEC §4.6 says reject, never wrap.

**This draft's decisions:**
- **T2.** `chainHash` and `stateHash` (L66–74) are plain SHA-256 with no domain tag (A6).
- **T3.** The version is `varU` in the record (L218) and `u32` in the hash (L73); this layout uses one `u32` (A3).
- **T5.** `decodeLogEntry` accepts version 0, which `apply` then skips silently (L195), and any `u32` player (A9, A11).
- **T9.** The replica skips version ≤ head (L195) silently, with no comparison at head and no count (§4.1 step 2.1).
- **T10.** A deadline entry from `update` (L130–138) cannot be told apart from a submitted one (A10).
- **T11.**
  - `initial()` takes no params (A5).
  - `'invalid'` merges a decode failure and a rule refusal (§3 splits them).
  - `MAX_COMMAND_BYTES` throws a `RangeError` (L154), where §3 has `CommandTooLarge`.
- **T12.** `entriesSince` clamps a negative version to 0 (L141). It should be a typed refusal (§2.3).

## 8. Open items

There are no maintainer-class items: intent, priority, risk and policy are untouched. These are engineering, decided, and owned elsewhere:
- **O1.** Done: CONTRACTS › Error codes has the three `netcore-async` rows.
- **O2.** Done: C8v2 covers a vectors tree keyed by a format instead of a `protocolId` (§6).
- **O3.** Done: C15's async rows.
- **O4.** Done: the snapshot record, kind 2 (§4.3; M2-E19).
- **O5.** The batch framing for an entries response, and the HTTPS version fields' refusals (§2.3): M3.
- **O6.** M3's confirmation of format 1 before persisting (SPEC §4.6, §5 here).
