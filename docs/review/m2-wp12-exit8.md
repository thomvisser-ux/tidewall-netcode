# M2-WP12: exit 8's evidence for the TS v2 modules

Exit 8 under v2 (PLAN X5, X5h; CONTRACTS C8v2) asks that every TS v2 change lands behind its failing test, before any v2 vector is generated. No `vectors/v2/` exists yet, so the ordering holds. AI review, not independent review.

## Why literal red-first cannot hold for new modules

A test written first against a module that does not exist fails on its import. That red shows nothing about the test: a vacuous test goes red the same way. The review measured it: at `acd7c7b`, with every test green and each commit's red recorded, 31 of 65 hand-made mutants and 31 of 38 mechanical flips in `breaker.ts` and `conn-v2.ts` survived.

So exit 8 reads two ways here:
- **Changes to code that exists** (every review fix after `acd7c7b`, and M2WP4-TS-ENTROPY-FALLBACK): the test failed on the old code, and the commit says so. Where a fix and its test were written together, the commit says that instead.
- **New modules** (everything else): the evidence is mutant kills. `tools/ci/v2-mutants.ts` flips every comparison, equality and boolean operator in every v2 module, and runs the review's hand-made mutants, each against the v2 tests. A flip a test notices is killed. A survivor is pinned by a new test or annotated equivalent, with its reason, in `tools/ci/v2-mutants-equivalent.json`. The lane fails on an unexplained survivor, on an annotation a test now kills, and on an anchor that has gone. `tools/ci/v2-mutants.sh` also proves the sweep can fail, with a blinded control.

## Totals

Lane run at `d52baf3`: `v2-mutants: OK mutants=2028 (sites=1848 curated=180) killed=1966 (assertion=1954 timeout=12 syntax=0) survived=62 equivalent=62 modules=17 wall=7104s`, then `v2-mutants-lane: OK`, its two controls having failed as they must: a blinded sweep reports `unexplained=` above 0, and a mutant that does not parse reports `syntax=1`. No unexplained survivor, no stale annotation, no hand-made mutant whose anchor has gone.

| Module | Flips | Arithmetic | Reasons, closes, codes, counts, moves | Hand-made and wipes | Killed | Equivalent |
|---|---:|---:|---:|---:|---:|---:|
| `src/net/wire-v2.ts` | 157 | 31 | 52 | 6 | 238 | 8 |
| `src/net/reliable-v2.ts` | 320 | 95 | 83 | 10 | 486 | 22 |
| `src/net/breaker.ts` | 64 | 22 | 12 | 29 | 121 | 6 |
| `src/net/policy-v2.ts` | 34 | 3 | 2 | 7 | 45 | 1 |
| `src/net/conn-v2.ts` | 31 | 2 | 11 | 13 | 50 | 7 |
| `src/net/server-v2.ts` | 175 | 27 | 91 | 46 | 336 | 3 |
| `src/net/client-v2.ts` | 93 | 8 | 55 | 19 | 174 | 1 |
| `src/security/keys-v2.ts` | 16 | 6 | 7 | 11 | 37 | 3 |
| `src/security/token-v2.ts` | 38 | 6 | 25 | 6 | 73 | 2 |
| `src/lockstep/wire-v2.ts` | 35 | 17 | 16 | 3 | 70 | 1 |
| `src/lockstep/server-v2.ts` | 49 | 7 | 20 | 12 | 87 | 1 |
| `src/lockstep/client-v2.ts` | 10 | 3 | 5 | 0 | 16 | 2 |
| `src/replication/wire-v2.ts` | 68 | 35 | 27 | 0 | 128 | 2 |
| `src/replication/server-v2.ts` | 37 | 9 | 15 | 6 | 64 | 3 |
| `src/replication/client-v2.ts` | 16 | 5 | 6 | 0 | 27 | 0 |
| `src/net/null-scheduler-v2.ts` | 0 | 0 | 2 | 0 | 2 | 0 |
| `src/security/crypto.ts` | 0 | 0 | 0 | 1 | 1 | 0 |
| `src/security/wipe.ts` | 0 | 0 | 0 | 1 | 1 | 0 |
| `src/lockstep/server.ts` | 0 | 0 | 0 | 2 | 2 | 0 |
| `src/v2.ts` | 0 | 0 | 0 | 3 | 3 | 0 |
| `src/replication/server.ts` | 0 | 0 | 0 | 3 | 3 | 0 |
| `src/net/test-hooks-v2.ts` | 0 | 0 | 0 | 1 | 1 | 0 |
| `src/core/bytes.ts` | 0 | 0 | 0 | 1 | 1 | 0 |
| **All** | **1,143** | **276** | **429** | **180** | **1,966** | **62** |

How they died: 1,954 by a test's assertion and 12 at the 120 s limit, each printed by id in the lane's log. A timeout is a kill, in the together pass and for an annotated id only when it repeats (the flake rule below), and not always a hang: `K-spin` (the jump's skip removed) makes the file's in-thread 2^40 ms jump take 183 s quiet and 376 s under load before an assertion, and it could never become a survivor. On a faster machine it would be an assertion, so `timeout=` differs between machines, and nothing compares it. These 12: `+` in `at = len.next + len.v;`; `===` in `return this.firstReceiptSinceSend === null ? ping : Math.min`; `move` in `nextFlush += (Math.floor((now - nextFlush) / this.flushInter`; `>=` in `ping = now >= this.lastElicitingAt + KEEPALIVE_MS && budget `; `||` in `if (hasData || ping || empty !== 'none') {`; `||` in `if (hasData || ping || empty !== 'none') {`; `+` in `let at = this.lastElicitingAt + KEEPALIVE_MS;`; `+` in `if (this.firstReceiptSinceSend !== null) at = Math.min(at, t`; `!==` in `if (this.firstReceiptSinceSend !== null) at = Math.min(at, t`; `+` in `return Math.min(Math.max(at, this.lastFloorSendAt + FLOOR_PA`; `+` in `if (now < this.origin + (k + 1) * INTERVAL_MS) break;`; the hand-made `K-spin`.

Every mutant is parsed before it runs (`stripTypeScriptTypes`, `vm.SourceTextModule`). One that does not parse is not run, counts under `syntax`, and fails the lane: before W12-R3-1 such a mutant read as an assertion kill, because a failing import looks like a failing test.

Every kill records its killer: the test file, and the first failing test in it when the lane's reporter (`tools/ci/v2-mutants-reporter.ts`) saw one, and how the kill was confirmed. A timeout prints it, a kill of an annotated id prints it, and `--write-kills` writes every one. A mutant's tests run in two passes: its first-choice files one at a time, then every other v2 test file together, two at a time. The rule for flakes is `decide` in `tools/ci/v2-mutants-recheck.ts`, and `tools/ci/v2-mutants-recheck.test.ts` holds each arm. In the first pass, a failure kills an unannotated mutant at once; for an annotated id the failing file runs alone again, a second failure kills, and otherwise it is a flake and the pass goes on from the next file. In the together pass, a failure is rechecked against the same mutated tree: each file it named, alone, or every file of the pass alone if it timed out or did not name every failure. A file that fails alone kills. Otherwise the together pass runs once more and any failure kills, since a mutant can fail only under load, or overrun the pass and no single file; a pass makes it a flake. A flake is printed with what failed, counted under `flaky=`, and is not a kill. So a one-off failure cannot kill an annotated equivalent in either pass, and cannot hide a real survivor in the together pass. It can still hide one in the first pass: a first-pass kill of an unannotated mutant is not rechecked, and `first_kill_wall=` in the verdict, the time of those killing runs, is what rechecking them would cost. `unnamed=` counts together-pass assertion failures the reporter did not fully name. The lane's flake plant runs three arms end to end: a planted test that fails once must read as a flake and a survivor in each pass, and one that fails every time as a kill, with `unnamed=0` and the planted file and test named. Why: on 2026-11-11 a full lane killed the annotated equivalent `src/net/client-v2.ts|<|for (let i = 0; i < a.length; i++) acc |= a[i]! ^ b[i]!;|0`, which survived 3 isolated reruns and the next full lane, and the lane could not say which test, or which pass, had failed.

Wall time on the development PC is 132 minutes for the sweep alone, one process (2,172 mutants, measured 2026-11-12). That is too long to run on every push, so the lane has its own workflow, with no schedule and no push, on exactly its import closure. `timeout-minutes` stays at 240 until a first real run gives a measurement.

Classes, each found by shape, so new code is swept: comparison, equality and boolean flips; `+` and `-` flips; `ignore('x')` and `drop: 'x'` renamed; `{ reason: 'x' }` renamed and `which: n` moved; `new XError('code'` renamed, and a `ConfigError`'s reason too; FATAL causes swapped for another valid one; every count (`counters`, `stats`, `answers`) and every statement-level move (`x -= y`, `x += y`, `x++`) removed. Hand-made: the review's mutants, a deletion of each wipe, and each fix of rounds 2 to 4.

Every file under `src/net`, `src/security`, `src/lockstep` and `src/replication`, and `src/v2.ts`, is swept or named with why it is not, so a new file fails the lane until it is classified. In the same way, every test under `test/v2` is in a module's list or in `NOT_RUN` with why no mutant can change its outcome: a test in neither never runs against a mutant, and what it would kill reads as a survivor (M2-WP26's 57). The sweep refuses to start otherwise, and `ts/test/lane-paths.test.ts` holds the same at the pre-push gate, with its controls. It also refuses to start while a `NETCORE_*_WRITE` switch is set, since a golden test told to write its record passes any mutant.

A survivor counts as equivalent only with its written reason in `tools/ci/v2-mutants-equivalent.json`. The three verification passes refuted or found misworded 8 annotations; each was pinned, or its code changed. W12-V4's stays, reworded: with the close guard its mutant is equivalent again, and the skip does not prune.

**Still not swept by any class:** `*`, `/`, `%` and the bitwise operators; numeric constants and other literals, except those a hand-made mutant names; `?:` arms; `return` values; deletion of statements other than counts, moves and wipes; error message text; and the v1 modules, except the v2 fixes that landed in them. The verdict classifies a death, and `--write-kills` names its test, but neither can say it died for the intended reason: a test that fails for another cause counts the same.

History: the first sweep, before any pins, was 1,152 mutants with 268 survivors. Round 3's classes began with 142 survivors over 570 new sites, 80 of them thrown codes. Round 4's first full lane, at d551a27, failed on 2 unexplained survivors of 2,028: `judgedAddrSet`'s two thrown codes, which each caller maps to its own refusal. They were pinned in 5dad6da. The rerun's sweep passed and the script still failed it: d551a27's new parse makes Node warn, the warning lands after the verdict, and the script read both streams as one. It reads stdout alone since d52baf3, and `tools/ci/v2-mutants-lane.test.ts` holds its decisions against a stub. The lane above is the first to pass from end to end through the script as committed.

Rule table: 130 rows, 352 citations, every H.n and P.n heading and V1–V12 covered by id, each citation a running `test(` call with that exact title, whose options the check can read as a literal, checked by `test/v2/rule-table.test.ts`. `test.only` is accepted: without `--test-only` it runs like any other.

## Rule to test

The denominator is every normative section of PROTOCOL.md's v2 part (H.1–H.10, P.1–P.13), the errata V1–V9, and C6v2's and C7v2's rows that bind TS. `test/v2/rule-table.test.ts` checks that every H.n and P.n heading and every erratum has a row by id, and that every citation is exactly the title of a running `test(` call in the file it names, which a comment, a string or a skip cannot satisfy (W12-V13, W12-R2-13), with plants for each kind of drift. A citation of a test generated in a loop gives its title as written, template and all. The rule ids below are this table's own. "Not TS's" marks a rule whose owner is elsewhere, with the owner named.

| Rule | What | Test |
|---|---|---|
| H.1 | profiles, HS, long header, labels | wire.test.ts: "constants fit together"; wire-pin.test.ts: "HS is per profile"; keys.test.ts: "a label is u8 length then ASCII" |
| H.2 | addr, addrSet, rejects (V2) | wire.test.ts: "canonical parsing: mapped is family 4, link-local is family 7 with its scope"; wire.test.ts: "an address set: 1..2 families distinct and ascending, one port, no family 7, no trailing bytes"; hygiene.test.ts: "family 6 refuses mapped and link-local; family 7 refuses anything else; a good one passes"; wire-pin.test.ts: "a port runs from 1 to 65535"; wire-pin.test.ts: "a scope runs to 2^32 − 1"; wire-pin.test.ts: "two addresses are the same by family, port, bytes and, in family 7, scope" |
| H.3-CR | ConnectRequest layout, padding, cookie | wire.test.ts: "ConnectRequest: exactly HS bytes, zero padding, zero cookie under tag 0" |
| H.3-CY | CookieReply | wire.test.ts: "CookieReply: 54 bytes, tag 1..255"; client.test.ts: "the next request carries the newest cookie, at once" |
| H.3-CH | Challenge, AAD, blob cap | wire.test.ts: "Challenge: the AAD is every byte before the ciphertext, the blob capped"; conn.test.ts: "a Challenge is exactly the request's size; every reply no larger than it" |
| H.3-CS | ChallengeResponse | wire.test.ts: "ChallengeResponse: the counter decodes whole, no trailing bytes, blob 1..455"; wire-pin.test.ts: "a blob of one byte passes the decoder; of none it is blob_size"; wire-pin.test.ts: "a datagram of exactly the maximum is judged on its contents, one more on its size" |
| H.3-RF | Refuse and its grammar (V1) | wire.test.ts: "Refuse and its plaintext grammar"; client.test.ts: "V1: an empty plaintext, or one malformed for a known reason, is FATAL `refuse_malformed`" |
| H.3-BL | blob layout, MAX_BLOB, source (V2) | keys.test.ts: "MAX_BLOB is exactly the largest blob the layout can produce"; keys.test.ts: "a blob opens only under its key, protocol and key tag"; hygiene.test.ts: "bl-source-unspecified: a blob with an unspecified source is `blob_malformed`" |
| H.3-CK | cookie MAC | keys.test.ts: "the cookie is 16 bytes, keyed by tag, source, and protocol" |
| H.4 | key schedule, Refuse key | keys.test.ts: "RFC 5869 test case 1 anchors the HKDF"; keys.test.ts: "c2s and s2c are separated, and a change to any input changes both"; keys.test.ts: "the Refuse key takes K_tok, not the DH, and names the address set" |
| H.4-X | X25519, contributory | keys.test.ts: "RFC 7748 §6.1"; keys.test.ts: "each low-order point, and a non-canonical encoding of one, gives null; p + 9 is the base point" |
| H.5-draws | 70, 32, 64, 8 bytes, one draw | conn.test.ts: "entropy: 64 at the client, 70 per Challenge at the server, in one draw each"; conn.test.ts: "Refuse: each admission reason, authenticated, with no entry at 13 and 14 and one at 16"; path.test.ts: "a retry at exactly its interval draws new bytes; before it, none" |
| H.5-refused | a refused draw is never received | conn.test.ts: "a refused draw consumes nothing and changes no state, at either end"; budgets.test.ts: "a refused draw refunds every charge, changes nothing, and is counted"; hygiene.test.ts: "it is the EntropyError path: nothing drawn for the Challenge, no entry, no token time" |
| H.5-path | a refused path draw sends nothing | conn.test.ts: "a refused path-challenge draw sends nothing, keeps the caps, and the move stands" |
| H.5-limit | COUNTER_LIMIT at seal | wire.test.ts: "sealing refuses a counter at the limit and a plaintext over the ceiling"; reliable.test.ts: "COUNTER_LIMIT: a sender closes rather than seal 2^53" |
| H.6-record | used-token record, binding, consumed | conn.test.ts: "the used-token record: another source is ignored before the AEAD; pacing and cap; consumed refuses"; conn.test.ts: "one connection per blob: a replay of an accepted response is token_consumed"; budgets.test.ts: "an entry is forgotten only once token time passes expiresAt and more than the blob lifetime has passed since its last Challenge"; conn-pin.test.ts: "an entry pruned from the record leaves its identity’s count"; conn-pin.test.ts: "a token consumed with others held leaves those others counted" |
| H.6-stateless | the stateless challenge | conn.test.ts: "the stateless property: between Challenge and response, only the used-token entry" |
| H.6-step5 | supersede, first Data | conn.test.ts: "supersede: Closed(old, superseded) before Connected(new), at either end"; conn.test.ts: "the server sends its first Data within 100 ms; the client connects on it" |
| H.6-local | timeouts, pacing, cap | conn.test.ts: "a client abandons after 5 s with no authenticated packet"; client.test.ts: "requests resend every 100 ms exactly; 5,000 ms without an authenticated packet abandons, not before"; budgets.test.ts: "the handshake and allocation budgets, and pacing's constants"; conn-pin.test.ts: "a blob of exactly its lifetime passes; a millisecond more is blob_expired" |
| H.6-erase | erasure | hygiene.test.ts: "suite ${suite}: every draw is zero once used, at both ends"; hygiene.test.ts: "the client's ephemeral goes only once a Challenge authenticates: a forged one leaves it, and the attempt connects"; hygiene.test.ts: "a connection's keys are zero after its close, at each end" |
| H.7-gate | the state gate | conn.test.ts: "state gate and short drops, each under its reason"; client.test.ts: "the gate: wrong source first, then type, then state, at each state"; client.test.ts: "responding: long-header types are `state`; a short header too short for its CID is `malformed`; another CID `unknown_cid`" |
| H.7-CR | ConnectRequest steps 1–18 | conn.test.ts: "each drop, under its reason, with a control that connects"; conn.test.ts: "an unknown suite is `unknown_suite`, judged by the server after the token opens"; budgets.test.ts: "each budget drops under its own reason, in order"; conn-pin.test.ts: "a cookie under a tag no period holds is no cookie: not counted bad, and answered" |
| H.7-cookie | step 6 | conn.test.ts: "the cookie: asked once under load, then carried; a bad MAC is counted and answered the same"; budgets.test.ts: "a cookie drop keeps its charge, and its budget is its own" |
| H.7-evict | step 15's identity cap | conn.test.ts: "an identity holds at most 4 unconsumed entries, evicting its oldest; consumed ones do not count"; budgets.test.ts: "an allocation at its token cap evicts through the identity cap first, so a full identity still gets in" |
| H.7-refuse | steps 13, 14, 16 | conn.test.ts: "Refuse: each admission reason, authenticated, with no entry at 13 and 14 and one at 16"; conn.test.ts: "draw before state: a refused Refuse draw records nothing" |
| H.7-CS | ChallengeResponse steps | conn.test.ts: "a response from another address is address_mismatch; a stale blob is blob_expired; forged tag response_open"; conn.test.ts: "a counter at 2^53 is `counter`, before the blob opens"; conn.test.ts: "capacity counts a superseded connection as replaced" |
| H.7-client | the client's paths (V9) | client.test.ts: "a good one: responding, and the response goes at once"; client.test.ts: "a non-zero plaintext is FATAL `challenge_malformed`"; client.test.ts: "a size other than the request's is FATAL `challenge_malformed`"; client.test.ts: "what does not authenticate is `challenge_open`; a wrong echo `echo`; a share under suite 2 `malformed`"; conn-pin.test.ts: "a Challenge’s cookie field names a request held: tag and bytes both" |
| H.7-budget | Challenge budget | client.test.ts: "the Challenge budget: 2 per 100 ms interval reach the DH, the third does not, and the next interval refills" |
| H.8-send | when a sender moves, n + 2 | keyphase.test.ts: "it moves after exactly its threshold of packets, and the bit says so"; keyphase.test.ts: "it moves at exactly 1 hour under a phase, not a millisecond sooner"; keyphase.test.ts: "n + 2 needs an acknowledgement of a packet sealed under n + 1: the first such counter counts, an older one does not" |
| H.8-select | which key a bit names | keyphase.test.ts: "the previous key opens until exactly its grace ends: then `old_phase`, and no AEAD"; conn.test.ts: "a differing bit below first_m is the previous phase; after its grace `old_phase`; in between `phase`"; conn.test.ts: "in phase 0 a differing bit below first_0 is `phase`" |
| H.8-first | first_m lowers | keyphase.test.ts: "kp-first-m-lowers: commit 5 then 3 under phase 1; first_1 is 3, and a differing bit at 4 is `phase` with no AEAD"; keyphase.test.ts: "kp-first-m-previous-keeps: a previous-phase commit below first_m does not lower it" |
| H.8-early | key_update_violation, m = 0 | keyphase.test.ts: "m = 0 is exempt: the first update needs no acknowledgement sent"; keyphase.test.ts: "m ≥ 1: next phase with no acknowledgement covering this phase is the violation"; keyphase.test.ts: "an acknowledgement covering first_m clears it; one below first_m, or a Disconnect, does not" |
| H.8-limit | integrity limit, over all keys | keyphase.test.ts: "integrity: exceeded at exactly 2^36"; conn.test.ts: "a failed verification under any key counts the same, across an update (not per key)"; conn.test.ts: "a forgery counts toward the integrity limit; at 2^36 the connection closes, either end" |
| H.8-window | counters continue | conn.test.ts: "a sender moves after its threshold; counters continue; traffic keeps flowing across many updates"; conn.test.ts: "a counter restarted under a new key is refused by the one window (findings A, N)" |
| H.9-3x | the 3× budget, the size cap | path.test.ts: "399 B received: 3× does not cover the challenge; 400 B does, exactly, and it goes first"; path.test.ts: "only 3 × what it received: at 500 B one challenge and at most 300 B more, none over the largest"; path.test.ts: "bytes count only from the path itself" |
| H.9-claim | the challenge's first claim | path.test.ts: "the challenge has the first claim: under its cover nothing else takes the budget" |
| H.9-every | every send counts (S13) | path.test.ts: "every send counts: a Disconnect the budget cannot cover is not made, and is counted"; path.test.ts: "a Disconnect the budget covers goes, three times" |
| H.9-valid | validation, retry, timeout | path.test.ts: "a padded echo from the path validates it"; path.test.ts: "the same echo from another address validates nothing: the response names its own path only"; path.test.ts: "a wrong echo is counted, and the rest of the packet stands"; path.test.ts: "a validation timeout at exactly its bound returns to the last validated path" |
| H.9-return | recency bound | path.test.ts: "at exactly the recency bound it needs no validation"; path.test.ts: "past it, it is validated like any new path" |
| H.9-client | padded first packet, response | path.test.ts: "its first packet on the new path is padded, so the challenge is covered at once"; path.test.ts: "a client answers a challenge padded, from where it is; the server validates it, end to end" |
| H.10 | constants | wire.test.ts: "constants fit together"; keys.test.ts: "MAX_BLOB is exactly the largest blob the layout can produce" |
| P.1 | byte 0 | wire.test.ts: "11 bytes, CID at 1, counterLow at 9; sealed at the reconstructed counter with the header as AAD"; hygiene.test.ts: "readShortHeader returns a reserved byte 0 as it is; only the sizes refuse"; conn.test.ts: "state gate and short drops, each under its reason" |
| P.2 | sizes, ceilings | wire.test.ts: "the size floor is 27 sealed and 11 transport-secured; over MAX_DATAGRAM refuses"; wire.test.ts: "constants fit together"; reliable.test.ts: "a body of exactly 255 bytes passes; a plaintext of exactly the ceiling passes"; reliable-pin.test.ts: "each varU size boundary: a plan one byte over the limit is refused, one at it is written"; reliable-pin.test.ts: "a fragment’s chunk is 1,159 on UDP and 1,123 on the transport-secured profile" |
| P.3 | short header, AEAD, Disconnect | wire.test.ts: "11 bytes, CID at 1, counterLow at 9; sealed at the reconstructed counter with the header as AAD"; conn.test.ts: "close_malformed: the connection still closes, reported and counted"; wire-pin.test.ts: "a transport-secured frame runs to its plaintext ceiling"; conn-pin.test.ts: "a Disconnect at phase 1 is a Disconnect"; conn-pin.test.ts: "a short packet of 11 bytes reaches the CID lookup; a sealed one of exactly 27 reaches the AEAD" |
| P.4 | newest, counters | keyphase.test.ts: "newest is above H_before, whatever the phase; an older commit is not newest"; keyphase.test.ts: "a counter past the limit is `counter`, before any AEAD" |
| P.5-kinds | kinds, FATAL causes | reliable.test.ts: "every kind parses, and each malformed form has its cause"; reliable.test.ts: "padding is the last message by construction; an empty final chunk is the empty message" |
| P.5-seq | the sequence model over counters | reliable.test.ts: "the first ack may name the handshake packet, which releases nothing (review F)"; reliable.test.ts: "acknowledged names Data packets only; ackBits below 0 are skipped"; reliable.test.ts: "stale: more than 32 below remoteSeq is IGNORE-AFTER-AUTH with nothing parsed" |
| P.5-ext | extensions, ECN (V5) | reliable.test.ts: "extensions: parsed in every packet, a bad known one is FATAL even when not newest"; reliable.test.ts: "ECN counts: increments mod 2^32, a decrease not applied, a total past n + 1 FATAL"; reliable.test.ts: "V5: a non-canonical extension length, of a known or an unknown kind, is FATAL `noncanonical`"; budgets.test.ts: "a committed packet counts its codepoint; a replay or a forgery does not" |
| P.6-S1S2 | counter, S2 | reliable.test.ts: "the header is u16 ack, u32 ackBits; a Data seq is its counter from n + 1"; reliable.test.ts: "S2: no counter at or above acked + 2^15, from the first counter of the attempt" |
| P.6-S5 | window, G, the flight | reliable.test.ts: "S5: the window is min(1024, G), per direction; a receiver holds G fragments"; reliable.test.ts: "a guarantee is one of the protocol constants"; reliable-pin.test.ts: "128 packets in flight is the cap: at it no fragment goes, and none is due"; reliable-pin.test.ts: "in recovery a fragment waits for the flight to empty; then it is due at the flush"; reliable-pin.test.ts: "both ready take turns, and a first send alone between them does not reset the turn" |
| P.6-S7 | ack-eliciting, 10 a second | reliable.test.ts: "two idle peers send only pings, 10 a second each way (RTT ${2 * oneWay} ms)"; reliable.test.ts: "control: a ping elicits; an ack-only packet does not (so the ping-pong cannot start)"; reliable.test.ts: "S7: at most 16 ack-eliciting packets go unanswered"; reliable-pin.test.ts: "a ping is owed at exactly 100 ms since the last ack-eliciting packet"; reliable-pin.test.ts: "16 ack-eliciting packets make the answer due now; 15 do not"; reliable-pin.test.ts: "received data is answered at a flush, the receipt paying when the free window is shut"; reliable-pin.test.ts: "ack-eliciting: a message, a fragment, a ping or a path frame; never an ack alone" |
| P.6-S11 | feedback rate caps | reliable.test.ts: "S11: ECN counts go at most once per 100 ms, only after a change, until acknowledged"; reliable.test.ts: "feedback_rate: a second extension within 100 ms is applied and counted"; reliable-pin.test.ts: "ECN counts go again at exactly 100 ms"; reliable-pin.test.ts: "feedback_rate: 99 ms apart is counted; exactly 100 ms is not" |
| P.6-S12S13 | path frames | reliable.test.ts: "padding fills to the plaintext ceiling, 1,200 bytes on the wire"; reliable.test.ts: "path frames: direction, padding and truncation are FATAL path; a good one is reported"; path.test.ts: "every send counts: a Disconnect the budget cannot cover is not made, and is counted" |
| P.7 | Data and Disconnect, steps 1–15 | conn.test.ts: "state gate and short drops, each under its reason"; path.test.ts: "a packet dropped at step 7 moves nothing: only ACCEPT does"; path.test.ts: "a FATAL packet moves nothing"; conn.test.ts: "a FATAL closes with protocol_violation and its cause" |
| P.7-budgets | steps 2 and 7, the refund | budgets.test.ts: "a passing Data or Disconnect from the current path is refunded, once"; budgets.test.ts: "one dropped at step 7 keeps its charge"; budgets.test.ts: "a forgery and a replay keep theirs"; budgets.test.ts: "a source that is not the current path pays its prefix, never the connection"; budgets.test.ts: "the inbound budget: a depth of 2,400 B, each datagram at least 128 B, 256 B per tick" |
| P.7-V4 | d = 0 is stale | reliable.test.ts: "V4: a counter that aliases remoteSeq (d = 0, a peer breaking S2) is stale, IGNORE-AFTER-AUTH" |
| P.8-lockstep | State, Inputs, Confirm | model.test.ts: "State round-trips; each field out of range refuses"; model.test.ts: "Inputs: the layout, and count ≤ 32 with hasConfirmed in its low bit"; models-pin.test.ts: "Confirm: a last row exactly at the head passes; count 64 passes; 65 refuses" |
| P.8-epoch | the epoch (V7) | model.test.ts: "a corrupted client is resynced: the epoch advances, older Inputs lose their ack and hash and keep their inputs"; model.test.ts: "an epoch above the newest State is FATAL; a tick reconstructing below 0 is FATAL"; models-pin.test.ts: "V7, ls1: an older epoch's Inputs moves no ack and no base, and skips its range checks" |
| P.8-ticks | 16-bit ticks, tick_window | model.test.ts: "tick reconstruction: congruent, in [T − 2^15, T + 2^15), below 0 FATAL"; models-pin.test.ts: "the head at exactly 2^14 past the join tick stays; one more closes exhausted (4)"; models-pin.test.ts: "a confirmedTick moves the base; only an applied one does" |
| P.8-replication | Welcome, Input, newestSeq, ack | model.test.ts: "Welcome: simId and maxWorldEntities(1..2^20)"; model.test.ts: "newestSeq and ack reconstruction"; models-pin.test.ts: "the tick at exactly 2^15 past the join stays; one more closes exhausted (4)" |
| P.8-view | the view run, bounds, steady | model.test.ts: "the view run against P.8: ack × 256 − anchor, then back by 256 + d"; model.test.ts: "view-run rejects: a set bit with a zero d, a bit at or above m − 1, k = 0, k > n, an over-range anchor or d"; models-pin.test.ts: "a view at exactly the tick and exactly the bound passes uncounted; a step past each is replaced and counted"; models-pin.test.ts: "an input's view: none before a snapshot, in every copy; the steady 256 after; a change at most once in 16" |
| P.8-stall | stall, V8 | models-pin.test.ts: "the stall: exactly 5,000 ms after the last new snapshot closes, a re-delivered one does not reset it"; models-pin.test.ts: "V8: a view too far from its ack to encode closes `stalled`" |
| P.8-simId | incompatible, world cap | model.test.ts: "a client not running the State's simId closes `incompatible` before stepping"; model.test.ts: "`incompatible`: another simId, or a world cap above the client's limit"; hygiene.test.ts: "the cap is baseline − despawns + new: a despawn frees its slot in the same snapshot" |
| P.9 | constants | wire.test.ts: "constants fit together"; reliable.test.ts: "a guarantee is one of the protocol constants" |
| P.10 | reconstruction (M2-E2) | wire.test.ts: "P.10 reconstruct: the unique counter within 2^15 of H + 1, against a BigInt reference" |
| P.11 | closes, causes (V3) | wire.test.ts: "every code round-trips with its fields at the role that may receive it"; wire.test.ts: "V3: the role rule is per reason: a client's known sub-code it never sends reads as that reason"; wire.test.ts: "receive details: empty, malformed fields, wrong role, unknown codes" |
| P.12 | token, client token, issuer | keys.test.ts: "the plaintext is always TOKEN_SEALED − 16 bytes, and 398 at its largest before padding"; keys.test.ts: "the client token: round trip, protocolId first, and each typed refusal"; keys.test.ts: "C4v2 issuance: the lifetime, the epoch limit, and a token that opens to what was issued" |
| P.13 | canonical decoders (V6) | model.test.ts: "P.13 runs and rows: a set bit on an item equal to its reference is malformed"; models-pin.test.ts: "State: a lenient sim codec's second encoding of a state is refused"; model.test.ts: "the snapshot body applies, and every P.13 reject refuses"; models-pin.test.ts: "V6: a duplicate, stale or missing-baseline Snapshot is dropped with its body unparsed" |
| C6v2-signal | the breaker's signal (M2-E9) | breaker.test.ts: "exactly 50% of the bytes is bad"; breaker.test.ts: "bytes are plaintext + 27, P.2 (M2-E9): a lost packet bad only without the overhead, or only at v1's 25"; breaker.test.ts: "a packet acknowledged at its deadline is delivered; a millisecond late it is lost"; breaker.test.ts: "P6: an interval closes once its unacknowledged packets are past their own deadlines" |
| C6v2-spurious | spurious retransmissions | breaker.test.ts: "a delivered packet's fragments that an earlier, acknowledged packet carried count as lost"; breaker.test.ts: "its own first carrier is not spurious, however large the chunk"; exit9v2.test.ts: "the spurious-retransmission signal is needed: the late rows do not trip without it (review V1)" |
| C6v2-trip | 10 of 15, 70% | breaker.test.ts: "10 bad of the last 15 trips at the close of the tenth; 9 does not"; breaker.test.ts: "the aggregate trips at exactly 70% once 15 have closed, with only 9 bad"; breaker.test.ts: "one byte under 70% does not trip" |
| C6v2-floor | the floor (M2-E8) | breaker.test.ts: "one packet per 100 ms: exactly at 100 ms it may, a millisecond before it may not"; breaker.test.ts: "S5: 2,000 pings/s cannot lift the floor: forced packets carry no data"; breaker.test.ts: "C3: a State submitted on the floor has no fragment first-sent while it holds"; breaker.test.ts: "retransmissions continue on the floor, as (h)'s 60 s RTO predicate needs"; breaker.test.ts: "the trap: a forced poll starting a flush or moving the cadence would starve the floor's data" |
| C6v2-hold | hold, exit, close (M2-E7) | breaker.test.ts: "M2-E7: the hold passes at exactly 10 s, with 3 good closed intervals: exit at 20 s"; breaker.test.ts: "M2-E7: the window slides across the floor, and exit clears nothing: its bad intervals count at once"; breaker.test.ts: "a trip within 60 s of the last exit doubles the hold, at exactly 60 s too"; breaker.test.ts: "the third trip closes, whatever the gap: the count never resets"; breaker.test.ts: "60 s of continuous floor closes at exactly 60 s, no sooner" |
| C6v2-rows | every scenario row | exit9v2.test.ts: "the parameter file holds every C6v2 row, each with its expectation and seeds"; exit9v2.test.ts: "(h): the sender trips near 11 s, the earliest close is at least 63 s, the RTO reaches 60 s" |
| C6v2-config | Config parity, per-model | reliable.test.ts: "TS reliable Config parity: a queue below the maximum + 1 is refused, the default is 2 MiB (0x1534)"; reliable.test.ts: "the per-model Config formula (resilience.md §2.3): queue = maximum + 1, unreliable 2 × 1,165 B, history 256" |
| C13-M2-E6 | a refused send (M2-E6) | backpressure.test.ts: "S1 scenario B: a hostile client forcing resyncs at a 1,400 ms RTT throws nothing out of the receive path"; backpressure.test.ts: "S1 scenario C: one 150 ms stall with near-1,100 B snapshots throws nothing out of the replication tick"; backpressure.test.ts: "P1: a silent client, the State re-send at 3 s meets a queue of maximum + 1"; backpressure.test.ts: "retried at the next 3 s retry only, never per tick, and then its epoch is the next one"; backpressure.test.ts: "unknown_connection on a State after join changes no state, is counted, and the tick goes on (M2-E6)"; backpressure.test.ts: "not_connected on a State stays the model's typed SendErrorV2: only a client meets it, so it is never deferred (M2-E6)"; backpressure.test.ts: "a State over the maximum is counted and the tick goes on"; backpressure.test.ts: "lockstep: a refused State at join throws, and the slot stays free"; models-pin.test.ts: "a State the floor paused retries past 3 s and not at exactly it" |
| C7v2-types | per-role closes, Admit | hygiene.test.ts: "ServerClose, ClientClose and Admit refuse what their role may not hold, at compile time" |
| C7v2-closes | the local closes, each code | conn-pin.test.ts: "inactivity: exactly the timeout stays; a millisecond more closes"; conn-pin.test.ts: "a poll refused with ${code} closes ${want}"; conn-pin.test.ts: "a poll throwing ${name} closes nothing, and propagates"; conn-pin.test.ts: "a close sends its Disconnect exactly three times" |
| C7v2-rate | the reliable rate | conn-pin.test.ts: "the reliable rate spends what it sends: one chunk from a bucket of 2,000 B, then none" |
| C4v2-rotate | rotation, epoch-key erasure | conn-pin.test.ts: "${store}: rotates at exactly its period, once, with one 32-byte draw"; conn-pin.test.ts: "${store}: a refused draw is counted, keeps the key, and tries again"; conn-pin.test.ts: "a null period never rotates"; conn-pin.test.ts: "an ended epoch key goes at exactly end + maxTtl + skew, and one with no end stays"; wire-pin.test.ts: "2^32 − 1 is the last blob counter under a key" |
| C4v2-issue | the issuer's limits | wire-pin.test.ts: "four entries are the most; the count is judged before the entries"; wire-pin.test.ts: "expiresAt runs to 2^32 − 1"; wire-pin.test.ts: "a lifetime of exactly maxTtl is accepted" |
| C7v2-entropy | no silent source | entropy-option.test.ts: "NetServer: protocolEntropy and policyEntropy"; conn.test.ts: "entropy is required: the option cannot be undefined, and there is no default"; hygiene.test.ts: "v1 and v2 refuse null as they refuse undefined" |
| Seam | test hooks, the reference policy and the null scheduler behind the seam | barrel.test.ts: "src/index.ts's v2 namespace exports no value of the seam either (review C8)" |
| V1 | an empty Refuse plaintext is FATAL | client.test.ts: "V1: an empty plaintext, or one malformed for a known reason, is FATAL `refuse_malformed`" |
| V2 | H.2's further rejects | hygiene.test.ts: "family 6 refuses mapped and link-local; family 7 refuses anything else; a good one passes" |
| V3 | the role rule, per reason | wire.test.ts: "V3: the role rule is per reason: a client's known sub-code it never sends reads as that reason" |
| V4 | d = 0 is stale | reliable.test.ts: "V4: a counter that aliases remoteSeq (d = 0, a peer breaking S2) is stale, IGNORE-AFTER-AUTH" |
| V5 | a non-canonical extension length | reliable.test.ts: "V5: a non-canonical extension length, of a known or an unknown kind, is FATAL `noncanonical`" |
| V6 | Snapshot equality, a body judged when parsed | models-pin.test.ts: "V6: a duplicate, stale or missing-baseline Snapshot is dropped with its body unparsed" |
| V7 | an older epoch skips its range checks, and processes its inputs | models-pin.test.ts: "V7, ls1: an older epoch's Inputs moves no ack and no base, and skips its range checks"; verify-pin.test.ts: "(b) V7: an older epoch’s inputs are processed" |
| V8 | a view too far from its ack | models-pin.test.ts: "V8: a view too far from its ack to encode closes `stalled`" |
| V9 | `challenge_malformed` | client.test.ts: "a non-zero plaintext is FATAL `challenge_malformed`"; client.test.ts: "a size other than the request's is FATAL `challenge_malformed`" |
| V10 | one immediate send per attempt | client.test.ts: "one immediate send per attempt: a burst of forged replies sends one request, the rest wait for the tick (V10)" |
| V11 | a repeated despawn; despawned-and-updated in both forms | model.test.ts: "the snapshot body applies, and every P.13 reject refuses" |
| V12 | the client's held worlds and its limit; an ack naming a tick never sent | loss-recovery.test.ts: "M2-E23: a v2 client keeps at least 128 worlds, so its world is at most 8,192 entities"; loss-recovery.test.ts: "M2-WP26 review G6: an ack naming a tick never sent has no record of its own" |
| V13 | an entry past retention counts toward no step-15 cap and is never evicted; a refused draw frees none | conn.test.ts: "a refused draw frees no entry past retention, of its own identity or another (H.5, V13)"; conn.test.ts: "a cap-bound request visits only expired entries (V13; review C-new-3)" |
| W12-V2 | a loop's callback closes a peer ahead in it | reentrancy.test.ts: "T1: a peer closed by onClose sends nothing more, and nothing under its zeroed key"; reentrancy.test.ts: "the paused-State loop neither revives nor sends to a client that has left"; reentrancy.test.ts: "the tick-window loop neither revives nor closes a client that has left"; reentrancy.test.ts: "a player closed by its own resync State gets no Confirm after it"; reentrancy.test.ts: "a player the behind-history path closes gets no Confirm either" |
| W12-V1 | every wipe, seen on its path | wipes.test.ts: "the server’s key draw, once it has given the stores their copies (W12-V11)"; wipes.test.ts: "the server’s opened token and its K_tok"; wipes.test.ts: "a low-order share: the server’s secret goes on the drop"; wipes.test.ts: "a forged Challenge: the attempt’s secrets go, and only those"; wipes.test.ts: "a malformed authenticated Challenge: the secrets go, and the attempt ends"; wipes.test.ts: "a close at the server: every key it holds, the previous one too"; wipes.test.ts: "a close at the client: every key it holds"; wipes.test.ts: "a rotation wipes the period that falls out of the two" |
| W12-V3 | each drop reason and count | reason-pin.test.ts: "token_consumed: a request naming a consumed token"; reason-pin.test.ts: "token_malformed: a token that authenticates and does not decode"; reason-pin.test.ts: "blob_malformed: a genuine blob over an empty plaintext"; reason-pin.test.ts: "cid_mismatch: the header’s CID is not the blob’s"; reason-pin.test.ts: "cid_collision: the blob’s CID is a live connection’s"; reason-pin.test.ts: "share: a Challenge whose share is low-order"; reason-pin.test.ts: "stale, at the server: more than 32 below the newest"; reason-pin.test.ts: "the core’s stats: sent, received, stale, ECN decreases, skipped extensions" |
| W12-V5 | the jump's skip stops at a close | breaker.test.ts: "${name}: a jump of ${jump} intervals that trips a third time closes once, and stops counting"; breaker.test.ts: "K: a jump to 2^52 ms ends within its watchdog, in its own thread, so a spin fails instead of hanging" |
| W12-V16 | a scope only for link-local | wire-pin.test.ts: "the shared case: [2001:db8::1%5]:9 is [2001:db8::1]:9, as Rust’s from_socket reads it"; wire-pin.test.ts: "a link-local scope is kept; a named one is a typed refusal, until a driver maps it" |
| W12-V17 | a number at its seam | seam-numbers.test.ts: "T15: a fractional retryAfterMs from at_request is dropped and counted: a token holder’s datagram never throws"; seam-numbers.test.ts: "T16: a fractional appCode or retryAfterMs is a ConfigError, and the connection stays open"; seam-numbers.test.ts: "T17: a fractional blobLifetimeMs is a ConfigError at construction"; seam-numbers.test.ts: "the issuer: protocolId, keyId, seals and maxTtlMs are typed refusals before anything is drawn"; seam-numbers.test.ts: "a bad ConnectionConfig at the response changes nothing: the old connection stands" |
| W12-V18 | what replication counts | verify-pin.test.ts: "T10: a refused Snapshot is not counted as sent"; verify-pin.test.ts: "entitiesDeferred: one held back by the cap and then by the budget counts once" |
| W12-R2-1 | the contract's limits | seam-numbers.test.ts: "${name}.${field}"; seam-numbers.test.ts: "legal values stay legal" |
| W12-R2-2 | no budget turned off | seam-numbers.test.ts: "a limiter or budget given NaN or an infinity is refused, so it can never turn a budget off"; seam-numbers.test.ts: "config.${field}" |
| W12-R2-3 | the rest of the inputs | seam-numbers.test.ts: "epochKey: a key of any length but 32 is refused at construction, never left to fail as token_open"; seam-numbers.test.ts: "server.addressSet: empty, family 7, unequal ports and a repeated family are refused" |
| W12-R2-4 | a hook on the receive path | seam-numbers.test.ts: "R2-4: a hook that throws ConfigError is a counted drop; anything else it throws is a bug, and propagates"; seam-numbers.test.ts: "R2-4: a ConfigError from connectionConfig at the response drops the same way" |
| W12-R2-5 | arithmetic, from a non-zero start | conn-pin.test.ts: "a blob’s age is from its issue, far from 0"; conn-pin.test.ts: "a client’s handshake timeout is from its start, far from 0"; conn-pin.test.ts: "the reliable rate refills from now, not from the time since 0"; breaker.test.ts: "intervals are binned from the origin, and the trip’s time reads from it"; reliable-pin.test.ts: "ECN: the total counts every codepoint, and what was counted before" |
| W12-R2-6 | each local close | conn-pin.test.ts: "server: a send refused with ids_exhausted closes exhausted (2)"; conn-pin.test.ts: "client: the integrity limit, at the update and on a forgery"; conn-pin.test.ts: "client: a second early phase is key_update_violation; a FATAL plaintext is protocol_violation" |
| W12-R2-7 | each thrown code | code-pin.test.ts: "an address: its family, an unspecified one, port 0"; code-pin.test.ts: "State: type, reason, epoch, timing, a cut message"; code-pin.test.ts: "Snapshot: each refusal of its body"; reliable-pin.test.ts: "the transport-secured profile refuses a path frame under `path`" |
| W12-R2-8 | test-only names need the seam | verify-pin.test.ts: "P7: a literal policy, of either kind, is refused through the public class"; verify-pin.test.ts: "P21: `scheduler: null` is refused on the public endpoint; the seam reaches it" |
| W12-R2-9 | the epoch key's own copy | wipes.test.ts: "is the server’s own copy, zeroed at erasure; the caller’s stays the caller’s" |
| W12-R2-10 | queue bytes and plan sizes | reliable-pin.test.ts: "the queues’ bytes come back: on a drop, on a write, and on an acknowledgement"; reliable-pin.test.ts: "a plan one byte over the limit is refused, whichever item makes it so" |
| W12-R2-11 | H.7's order at the response | seam-numbers.test.ts: "R2-11: a capacity drop comes before a bad config, and the hook is not asked" |
| W12-R2-12 | a re-entrant call from onLeave | verify-pin.test.ts: "P13: an input received from inside the game’s onLeave returns cleanly" |
| W12-R2-13 | a citation is a running test | rule-table.test.ts: "R2-13: a citation needs a real, running test call" |
| W12-R2-14 | counts after the send | verify-pin.test.ts: "R2-14: a refused Snapshot defers nothing in the stats either" |
| W12-R2-15 | the issuer judges before it draws | seam-numbers.test.ts: "R2-15: the issuer judges every field before it draws" |
| W12-R2-16 | a decoder that refuses | wipes.test.ts: "a blob plaintext that fails late: the secrets it had sliced"; wipes.test.ts: "a token plaintext that fails late: the K_tok it had sliced" |
| W12-R3-2 | a fractional flush interval | reliable-pin.test.ts: "the cadence adds whole intervals in one step, so its rounding stays that of the one addition" |
| W12-R3-3 | a minted policy cannot be changed | hooks-pin.test.ts: "assignment, a new key, defineProperty and setPrototypeOf all fail"; hooks-pin.test.ts: "a production policy holds its own copy of what it was given, frozen"; hooks-pin.test.ts: "a changed copy is not minted" |
| W12-R3-4 | an owned copy of a Buffer is a copy | hooks-pin.test.ts: "two listeners sharing an epoch key Buffer: one’s erasure leaves the other’s"; hooks-pin.test.ts: "a store’s, a state’s and a core’s bytes do not move with the caller’s Buffer"; hooks-pin.test.ts: "what a decoder returns from a Buffer does not move with it"; hooks-pin.test.ts: "decodeClientToken(Buffer) owns what it returns" |
| W12-R3-5 | a hook’s wrong-shaped answer | hooks-pin.test.ts: "atRequest returning ${name}"; hooks-pin.test.ts: "atResponse returning ${name} fails closed"; hooks-pin.test.ts: "connectionConfig returning ${name}, at the request"; hooks-pin.test.ts: "connectionConfig returning ${name}, at the response"; hooks-pin.test.ts: "a hook’s own bug still propagates, at each of the three" |
| W12-R3-6 | each ConfigError’s reason | code-pin.test.ts: "the clocks, the queue, the seam’s names"; code-pin.test.ts: "the server’s and the client’s construction"; code-pin.test.ts: "the models" |
| W12-R3-7 | the lane’s filter | lane-paths.test.ts: "the workflow’s paths are exactly the lane’s closure"; lane-paths.test.ts: "the plants: a new import, a dropped import, and a lane list that moved are each noticed" |
| W12-R3-8 | test hooks cannot be named | hooks-pin.test.ts: "a Proxy over the options sees no key that holds them" |
| W12-R3-9 | the core cap, then the hook | hooks-pin.test.ts: "R3-9: the core cap is judged before connectionConfig" |
| W12-R3-10 | the cookie option | hooks-pin.test.ts: "R3-10: the cookie option is one of its three forms" |
| W12-R3-11 | an address set | hooks-pin.test.ts: "R3-11: an address set with ${name} is the typed refusal, at the server and the issuer"; code-pin.test.ts: "a set a local caller gives: not a list, an entry with no bytes, a port no u16 holds" |
| W12-R3-12 | a re-entrant call from join | hooks-pin.test.ts: "a game whose neutralInput calls back during join: the input is ignored, and the join completes" |
| W12-R3-13 | a client token that refuses | hooks-pin.test.ts: "R3-13: a client token refused late wipes the K_tok of every entry it had read"; wipes.test.ts: "bytes after its last entry: every K_tok it read"; wipes.test.ts: "a key repeated: the one it was reading too" |

Not TS's, by C6v2, C7v2, C13 and C19: the transport-secured listener (M5; its wire is pinned at P.2 and P.3 above), the DST runs of the R2 row (M2-WP20), the sim-fault, cost and resync closes that M2-WP15 and M2-WP19 send (P.11's codes round-trip here), `resync_timeout`'s timer (M2-WP15), and M2-E1's token time from the timer (M2-WP14, M2-WP19: TS's rises only on a datagram).

## Where each fix's red run is

Each commit's message says what was measured. In short, by the review's letter:

| Fix | Commit | Evidence |
|---|---|---|
| A | 80df3b2 | backpressure.test.ts, the review's PoCs, failed 13 of 13 on the old code |
| B | 7af1b34 | keyphase.test.ts's `kp-first-m-lowers` failed on the old code |
| J, K | d05d441 | the P6 case failed; the jump case did not end |
| E | 90d8673 | the S5 and C3 PoCs failed |
| F | ee15470 | the M2-E7 cases failed |
| D, C, I, M, N | 949d000, 01d425b, 0255227 | hygiene.test.ts failed 16 of 21 on the tree before 949d000, with two exports shimmed so it could load |
| G | c2c4709 | measured on the tree before: `tsc` reports four `@ts-expect-error` controls unused |
| L | bd12676 | not run red first. Before the fix the barrel test fails only on its import. Measured after: with `issueEntryWith` planted in the `v2` barrel, its case fails on its own assertion |
| byte 0, V2, blob source | 131005f | hygiene.test.ts's cases failed |
| `unknown_connection`, S13's held send | b34bbe0 | not run red first. Measured after: removing the counter or the count fails its case. Both are hand-made mutants in the lane |
| `not_connected` | 9e1bf0a | the case failed on the old code |
| W12-V2 | b282639 | T1, showing the 1,200 B datagram after the close, and three lockstep cases failed on the old code; the behind-history case first failed on its setup, and was measured red with its guard removed |
| W12-V4, V5, K's hang | ec4b9e5 | R5b and 40 intervals failed, `13 !== 3`; with the jump removed, the K case fails at its 20 s watchdog |
| W12-V12 | ffb9c70 | the barrel case failed: `referencePolicyV2` present |
| W12-V16 | 70ed106 | the shared case and the named-scope case failed with `bad_address` |
| W12-V17 | 39cce38 | 53 of 57 cases failed, T15, T16 and T17 among them |
| W12-V18 | 03fa325 | T10, `3 !== 1`; the double count, `3 !== 2` |
| W12-V1, V11 | 13724d9 | not run red first. Every site's evidence is its deletion mutant |
| W12-V3 | see the lane | the code was right. Each reason's and count's evidence is its mutant |
| W12-V6 to V10 | 8b73666 | the code was right. Each test's evidence is its mutant |
| W12-R2-1, R2-2, R2-3, R2-15 | c04ee0e | seam-numbers.test.ts, 25 of 72 failed on the old code |
| W12-R2-4, R2-11 | 512ab37 | seam-numbers.test.ts, 13 of 75 failed |
| W12-R2-8, R2-9, R2-12, R2-14, R2-16 | 6593855 | 7 of 45 failed: T10, R2-14, P7, P21, both decoders, the epoch key. P13 passed before; its evidence is the guard's annotated mutant |
| W12-R2-13 | 6bedf15 | written with the fix; the plants are committed, and passed the old check as the verification pass measured |
| W12-R2-5, R2-6, R2-7, R2-10 | 0197c29, 5c1aacd | the code was right. Each test's evidence is its mutant |
| W12-R3-3, 4, 5, 8, 9, 10, 11, 12, 13 | 970ad00 | hooks-pin.test.ts, 36 of 49 failed on the old code, every id but R3-12, whose code was right: its evidence is the replication guard's flip, now killed |
| W12-R3-2, R3-6 | b5c3465 | the code was right. Each test's evidence is its mutant; R3-2's was measured by flipping it in a private copy |
| W12-R3-1 | d551a27 | the lane's own control: a mutant that does not parse now reports `syntax=1` and fails it. The verification pass measured four such mutants reading as kills |
| W12-R3-7 | a7934bc | the plants in lane-paths.test.ts |
| the lane's script, found running it | d52baf3 | v2-mutants-lane.test.ts, 5 of 8 failed on the old script |
| W12-R3-11, the function's own code | 5dad6da | the code was right. Its two mutants were the unexplained survivors of the full lane at d551a27, which failed |

hygiene.test.ts landed whole with 949d000, and carries cases for fixes that followed it: it fails on each commit from there until 131005f, where all 21 pass. The series is reviewed and merged as a whole.

Three commit messages (G, L, and `unknown_connection`) first claimed more than had been run, and were rewritten before anything was pushed to say what is above.

## Erasure: what each wipe cannot reach

Every site is named in `src/security/wipe.ts` and asserted on its real path by `test/v2/wipes.test.ts`, which shows the buffer held something and holds zeros. Each is also a deletion mutant in the lane: 38 sites, W12-V11's 4, W12-R2-9's and W12-R2-16's 3, W12-R3-13's 1, and `wipe` itself.

What JavaScript cannot zero, per site W12-V11 added and by kind for the rest:

| Where | Wiped here | Left, and why |
|---|---|---|
| `server.initKeys` | the 64-byte draw; the stores copy from a view, so no slice stays | the entropy source's own state, which is not ours |
| `keys.pkcs8Raw`, `keys.der` | the concat and the Buffer made from it | the `KeyObject` `createPrivateKey` returns: OpenSSL holds the secret until GC collects it |
| `crypto.openBody` | `decipher.update`'s and `final`'s Buffers, on a forgery too | `out`, returned to a caller, which wipes it where it is a secret (`server.tokenPlain`, `server.blobPlain`); the decipher context's copy of the key |
| `token.issueDraw` | `randomBytes`' Buffer | `K_tok` in the entry returned: it is the client token's, and the caller owns it from there |
| Every HKDF, AEAD or X25519 call | the digests and inputs this code built | OpenSSL's contexts, and any copy the garbage collector has made |
| A rotated period | the key that falls out of the two | nothing else: the stores own their copies |
| `server.epochKey` | the server's copy, at erasure | the caller's, which the caller owns |
| `keys.blobDecodeSecrets`, `token.decodeKTok`, `token.clientTokenKeys` | what a refusing decoder had sliced | the decoder's input, which its caller wipes |

This is a limit of the TS oracle; Rust's key types wipe on drop (C4v2).

## Loops whose callback can close a peer (W12-V2)

Denominator: 84 `for…of`, `forEach` and `while` loops, 70 in the 15 v2 modules and 14 in the v1 classes the models run through. All were read; these 11 can reach `onClose`, `onModelClose`, `onMessage` or a game hook. The other 73 call no callback.

| Loop | Reaches | State | Test |
|---|---|---|---|
| `server-v2` update | `onClose` | **fixed**: `pathTimers` sealed under a zeroed key | reentrancy.test.ts T1 |
| `server-v2` deliveries | `onMessage` | guarded already | conn.test.ts |
| `server-v2` path responses | nothing that closes | safe | |
| `client-v2` path challenges | `onClose`, on a refused write | returns at once | conn-pin.test.ts |
| `client-v2` deliveries | `onMessage` | guarded already | conn-pin.test.ts |
| `lockstep/server-v2` paused States | `onModelClose` | **fixed**: rebuilt a left client's state | reentrancy.test.ts |
| `lockstep/server-v2` tick window | `onModelClose` | **fixed**: the same | reentrancy.test.ts |
| `lockstep/server` Confirms, in v1 | `onModelClose`, through v2's `sendState` | **fixed**: a Confirm went to the closed player. Both paths. The live Map iterator tolerates a delete | reentrancy.test.ts |
| `replication/server-v2` tick window | `onModelClose` | guarded already; pinned | reentrancy.test.ts |
| `replication/server` inputs, snapshots, in v1 | a game hook; an unreliable send never closes | live Map iterators tolerate a delete | |
| both v1 classes' committed and processed reports | `onInputCommitted`, `onInputProcessed` | iterate a local array of ints, after the tick is whole | |

## Numbers at their seams (W12-V17)

Denominator: 355 probes, 5 bad values for each of 71 `number`-typed local inputs: server, client and epoch-key options, both policy forms, `ConnectionConfig`, `Admit`, the closes, the issuer, and the model options. Before: 65 threw `EncodeError` or `RangeError` from where they were used; 99 were already refused under `ConfigError` or `IssueV2Error`, and 7 under `ClockError` or `SimFault`; 184 were accepted, some legally (a fractional time, an infinite cap), the rest to misbehave later or silently, such as `coreIndex` wrapping into the CID. After, each is judged where it enters under a typed error: table in `test/v2/seam-numbers.test.ts`. Round 3 added the fields the sweep had missed (W12-R2-1 to R2-3), and what a hook returns on the receive path is a counted drop, `admission_fault`, never a throw (W12-R2-4). No code in this repo implements `Admission` outside `test/v2/rig.ts`, so none computes `retryAfterMs` from `now`. Left as they are: `unixMs`, a clock input, which `ClockError` already judges for NaN and infinity; a lockstep `seed`, which the sim judges under `SimFault`.

## Owned bytes (W12-R3-4)

`Buffer.prototype.slice` is a view, so a `.slice()` meant as a copy aliased a caller's `Buffer`: erasing an epoch key zeroed the caller's. Denominator: every `.slice(` and `.subarray(` in the 18 v2 modules, 73 calls, after 10 owned copies became `new Uint8Array(...)` (the epoch key, the send secret, two key stores, the unreliable and reliable queues, the receive path's fragments, deliveries and path frames).

| Calls | What | Why it is sound |
|---:|---|---|
| 35 | `r.bytes(n).slice()` in a decoder | `ByteReader` now reads a plain view of a `Buffer`, so each is a copy |
| 24 | `.subarray(` | a view used within the call: an AAD, a tag, a prefix or a CID lookup, or wrapped in `new Uint8Array` on the same line. `server-v2`'s key draw is viewed so each store takes its own copy, and is then wiped |
| 8 | text | strings |
| 6 | our own `Uint8Array` or `Int32Array` | the draws, an IPv6 address's tail, a snapshot's fields |

Tests use a `Buffer` as well as a `Uint8Array`. Production's `udp.ts` already copies each datagram into a plain `Uint8Array`, so this was reachable through a caller's `Buffer`, and a custom socket's.

## A hook's fault (W12-R2-4, W12-R3-5)

`admission_fault` is TS-only. TS's hooks return untyped values, so a wrong one is possible: it is judged, and dropped under this reason, and `atResponse` fails closed. C7v2's `Admission` returns typed enums, so in Rust a wrong shape cannot be written and the reason has no counterpart, and it needs none: it names no wire behaviour and sends nothing. M2-WP21's vectors cannot carry it: a wire vector drives bytes, a trace drives bytes and time, and no bytes produce this fault. Only a faulty-hook fixture could, as a `ts_only` row with no Rust to compare, which would add nothing to the TS unit test it stays.

## A named scope (W12-V16)

Measured with real sockets on 2026-11-02: Node's `rinfo.address` for a link-local peer is `fe80::…%eth0` on Linux and `fe80::…%45` on Windows. H.2's family 7 needs a u32. `parseSocketAddress` is a function of the text, so it refuses a name (`bad_address`, counted `source_invalid`). `os.networkInterfaces()` does give `eth0`'s `scopeid`, so a driver can map it; this repo's driver does not yet. Reported as an M2 candidate.
