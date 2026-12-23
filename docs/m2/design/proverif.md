# The v2 handshake in ProVerif: model and results (handshake.md §8)

**Status:** model 0.2 (M2-WP7, 2026-10-26): model 0.1 plus the fixes for the ProVerif model review's findings F1-F3 and Q1-Q4 as its skeptic specified them. Security-class: AI review, not independent review. All 16 models have run and every result matched its expectation: `proverif: OK models=15 queries=62 proved=18 attacks=21 reached=21 axiomatic=2`, and for the off-path models after the verification fixes `proverif: OK models=3 queries=5 proved=2 attacks=1 reached=2 axiomatic=0` (§5). The model is a symbolic one; §4 says what that does not cover.

Files: `tools/proverif/handshake.pvt` (the template), `tools/proverif/models.tsv` (the 16 models and each query's expected result), `tools/proverif/gen.awk` (the generator), `tools/ci/proverif.sh` (the lane). The pin is `docs/DEPENDENCIES.md` › Tools.

## 1. What the model is

One template, 16 generated models. The real models are the template with no mutation; each positive control is a real model with one mutation. `bash tools/ci/proverif.sh --emit <dir>` writes all 16 out. The off-path models (`real-offpath`, `real-offpath-keys`, `ctl-q7-offpath-echo`) are a separate, abstract model of path validation (M10); the description below is of the other 13.

The modelled system is unbounded: any number of honest servers, each with one epoch key shared by any number of cores, some of them **misconfigured** (they skip B.7 step 11, the token's address-set check); any number of servers whose epoch key the attacker holds; any number of tokens per core, some with their `K_tok` handed to the attacker; any number of client attempts. The attacker is Dolev-Yao: it reads, drops, replays and forges every datagram and chooses every datagram's source address.

The server is stateless, as the design is: the ConnectRequest path, the Refuse path and the ChallengeResponse path are three separate replicated processes, and everything the third needs travels in the blob.

## 2. Queries, controls and expected results

A run passes only if every row matches. "reached" is a reachability query: its event occurs. "axiomatic" is a query false in any protocol under Dolev-Yao (M4); it records the model's axiom, not the design, and the verdict counts it apart (review Q2).

| Model | Class | Query (tag) | Expected |
|---|---|---|---|
| `real` | real | 1. secrecy of c2s and s2c, client side and server side (`q1-cli-c2s`, `q1-cli-s2c`, `q1-srv-c2s`, `q1-srv-s2c`) | true |
| | | 3. client connected ⇒ server Challenge on (address set, CID, keys, `th`), injective (`q3-server-auth-inj`) | true |
| | | 3, strengthened: client connected ⇒ the server created that connection (`q3-server-connected`) | true |
| | | 4. server connected ⇒ client response on (address set, token, identity, CID, keys), non-injective (`q4-client-auth`) | true |
| | axiomatic | the connection's source address agrees with the client's (`q4-source-residual`) | **false** (§3, M4) |
| | | 5. abandoned with reason r ⇒ the server sent Refuse(r) for that (address set, `client_random`, `th`) (`q5-refuse-auth`) | true |
| | | 6. `secret_1` of each direction revealed; `secret_0` stays secret (`q6-ku-c2s`, `q6-ku-s2c`) | true |
| | | 7. path challenge validated ⇒ the client sent its response to that challenge (`q7-path`) | true |
| | axiomatic | the validated address is the one the client responded from, on-path (`q7-address-residual`) | **false** (§3, M4) |
| | | reachability: client connected, server connected, client refused, key updated, path validated | reached |
| `real-fs` | real | 2. forward secrecy: every epoch key and every `K_tok` reach the attacker after the sessions (phase 1); the four witnesses of query 1 stay secret (`q2-*`) | true; and the five reachability queries, reached |
| `ctl-q1-ktok` | control | query 1 with an honest token's `K_tok` given to the attacker during the session | false (all four) |
| `ctl-q2-nodh` | control | query 2 with the DH removed from the IKM (suite 2's key schedule; suite 2's zero shares are not modelled) | false (all four) |
| `res-q2-blobkey` | residual | query 2 with the blob key also revealed after the sessions | false (all four; §3, M6) |
| `ctl-q3-addr` | control | query 3 with the address set removed from `ctx` (a misconfigured sibling core shares the epoch key) | false (both) |
| `ctl-q3-th` | control | query 3 with `th` removed from `ctx` **and** the client's cookie-echo check dropped | false |
| `spec-q3-th` | spec | query 3 with `th` removed only, as §8 worded it before draft 0.3 | **true** (§3, M2); and the five reachability queries, reached |
| `ctl-q4-resp` | control | query 4 with the ChallengeResponse's c2s AEAD check removed | false |
| `spec-q4-src` | spec | query 4 with the blob's source check removed, as §8 worded it before draft 0.3 | **true** (§3, M1); and the five reachability queries, reached |
| `ctl-q5-unsealed` | control | query 5 with the Refuse sent unsealed | false |
| `ctl-q6-reversible` | control | query 6 with `secret_{n+1}` = `secret_n` | false (both) |
| `ctl-q7-echo` | control | query 7 with the path response's echo dropped (any authenticated packet validates) | false |
| `real-offpath` | real | 7, the address form against an off-path attacker, with any flag: a validated address is one where an honest client received that challenge, or one of the attacker's own (`q7-offpath`) | true |
| | | reachability: an honest client's new address is validated (`reach-offpath-validated`) | reached |
| `real-offpath-keys` | real | `q7-offpath` with every honest connection's keys also given to the attacker | true; and `reach-offpath-validated`, reached |
| `ctl-q7-offpath-echo` | control | `q7-offpath` with the path response's echo dropped | false |

The runner refuses to start unless every query a real model expects true has a control that expects it false, and every row expecting any query true also defines its reachability queries (review Q3).

## 3. Where the model departs from §8, and why (spec-vs-model differences)

Each is reported, not papered over. None is a protocol flaw: the runs confirmed each as predicted (§5).

- **M1. Query 4's control, "the blob's source check removed", is not a guard under Dolev-Yao.** The attacker chooses every source address, so the source check cannot authenticate anyone: an on-path attacker can spoof the client's ConnectRequest from any address X and relay the client's ChallengeResponse from X, and the check passes. What keeps an attacker from creating a connection is the ChallengeResponse's seal under c2s. So the falsifiable control removes that check (`ctl-q4-resp`), and §8's own control is kept as `spec-q4-src`, expected **true**, which records that the source check is not what query 4 rests on. The source check's real job is against off-path spoofers and the amplification bound, which this model does not capture. Applied: handshake.md §8 (draft 0.3) now names "the ChallengeResponse's AEAD check removed"; `spec-q4-src` keeps the earlier wording's model.
- **M2. Query 3's control "`th` removed" is not falsifiable alone.** Every ConnectRequest field `th` covers is bound elsewhere: `keyId`, `expiresAt` and `protocolId` by the token AAD, the nonce and the sealed token by the token AEAD, `client_random` by the salt and the echo, the share by `ctx`, and the cookie field by the client's echo check together with the Challenge AAD (the server echoes the cookie it received; the client requires its own and authenticates the echoed bytes). The padding is not modelled; it must be zero (B.7 step 3). So `th` is defence in depth: the falsifiable control removes `th` and the echo check (`ctl-q3-th`), and §8's literal control is `spec-q3-th`, expected **true**. Applied: handshake.md §8 (draft 0.3) now names "`th` removed with the client's cookie-echo check dropped"; `spec-q3-th` keeps the earlier wording's model.
- **M3. Query 3's address control needs a misconfigured sibling.** With every core enforcing step 11, removing the address set from `ctx` opens no attack: a sibling core refuses the redirected token itself. The model therefore includes misconfigured cores in **every** model, real included, so the real query 3 also shows that the `ctx` binding protects a client against a sibling that skips step 11 (§3 "or a misconfigured one").
- **M4. No address is authenticated under Dolev-Yao, so queries 4 and 7 are stated on (CID, keys, challenge) in the real models, and the address versions there are axiomatic rows expected false.** `q4-source-residual`: an on-path attacker can bind a connection's initial path to any address. `q7-address-residual`: it can relay a path response from any address. Both are false in any protocol under this attacker, so they show the model's axiom, not a property of the design (review Q2). Path validation's address guarantee is against off-path attackers (RFC 9000 §8.2 makes the same claim), and the off-path model proves it (M10).
- **M5. Query 6 is one step, both directions:** the chain applies the same function at every step. Query 1 holds with `secret_1` already revealed: the key-update branch runs in every model, so `q6-*` is the same proof as `q1-cli-*` (the witnesses are published under the same keys and condition) and is counted as one proof with it, not as two; only its control, `ctl-q6-reversible`, tells them apart (review Q4).
- **M6. Forward secrecy also needs blob-key erasure.** The blob carries both attempt secrets, so a blob key revealed before it is erased (at most 60 s, §4) opens every blob it sealed: `res-q2-blobkey`, expected false. This is T11's existing mitigation, not a new flaw; query 2 as §8 words it (epoch key and `K_tok`) is the `real-fs` model.
- **M7. Suite 2 has no forward secrecy**, by construction: `ctl-q2-nodh` removes the DH from the IKM, which is suite 2's key schedule (its zero shares are not modelled: both ends still send and bind `exp(g, ·)` shares, which are public either way, so the control stays valid; review F3). This is the design's own statement (§2.2: its 10-minute epoch cap bounds the exposure).
- **M8. Server-side secrecy is witnessed at connection creation, not at the Challenge.** A Challenge answers an unauthenticated request, whose share the attacker may have replaced; its keys then depend only on `K_tok` and the attacker's DH, so revealing `K_tok` later reveals them, but no connection ever uses them (the client cannot open that Challenge). Keys of a connection the server created are the ones query 2 is about.
- **M9. Queries 3 and 5 are slightly stronger than worded:** query 3 adds `q3-server-connected`; query 5 agrees on the address set and `th` as well as `client_random`.
- **M10. Query 7's address form is proved in an abstract off-path model** (review F1). There, a datagram to an honest address V travels on a private channel `rcv(V)`, so the attacker sees nothing sent to V unless V is one of its own addresses (it holds `rcv` for those); it still injects any source and holds the keys of every `K_tok`-leaked connection, so it can be the client and spoof a victim, the case path validation exists for. The handshake is abstracted into its result: per connection a CID and two secrets, secret for an honest connection (query 1, proved in `real`) and given to the attacker for a leaked one. The proof does not need that secrecy: `real-offpath-keys` hands the attacker every honest connection's keys as well, and `q7-offpath` still holds. Three model choices, each recorded in the template:
  - the full handshake with private channels did not terminate (ProVerif ran out of memory after 18 minutes, with the Refuse path, the misconfigured cores and the attacker-held epoch keys already left out), hence the abstraction;
  - the challenge's name depends on its session and V only, because a leaked-key attacker can feed earlier challenges back as the triggering packet and saturation otherwise nests them without end;
  - the send to V runs in parallel with the rest, because an output on a private channel is a rendezvous in ProVerif and a UDP send never blocks (with it in sequence, the control's attack was derived but no trace could be built: "cannot be proved").
  Victims (public addresses where nobody answers) are part of the model. The query holds with any flag; its control without the echo is false.
  The proof assumes B.9's rule that a path challenge's bytes are sent only to the address it validates, never carried by the reliable channel or re-sent on another path, with a retry drawing new bytes: the verification's mutations show that a copy of the challenge on the public channel, or one challenge reused across addresses, makes `q7-offpath` false.
- **M11. Client-side secrecy is witnessed at the ChallengeResponse** (review Q1): the client's witnesses, and the key-update branch, run from `ClientResponds`, so queries 1, 2 and 6 cover every honest attempt whose client derived and used the secrets, whether or not it went on to connect.

## 4. What is not claimed

- **Query 7's address form against an on-path attacker** (M4): an attacker that sees the traffic to V can validate V, in any protocol; RFC 9000 §8.2 claims no more. Against an off-path attacker it is proved (M10). The off-path model abstracts the handshake (M10); its proof holds even with every connection's keys revealed (`real-offpath-keys`), so it does not rest on query 1.
- **The initial path's address against an off-path attacker:** the handshake round trip and the blob's source check (§2.4, B.6) are not modelled under private channels; M10 covers B.9's path change only.
- **At most one connection per token** (§8, review V). The model has no used-token record and no consumed flag; the server is purely stateless and accepts replays freely, so the model over-approximates, and query 4 is non-injective for this reason. That property rests on the T5 traces with their positive control, and the DST nonce audit.
- **Every denial-of-service property:** cookies (modelled as attacker-chosen bytes, never checked), the limiter, pacing, the caps, the budgets, the CID verify level, the 3× bound, the CookieReply and Challenge budgets.
- **Anything with time:** token time and `expiresAt`, the blob lifetime, epoch rotation, the key-update triggers, the grace periods.
- **The replay window, counters and key-phase rules** (B.5, B.8: including `key_update_violation` and the integrity limit). Counters are constants in the model.
- **The contributory check and low-order shares** (T12): the model's DH has no low-order points; the vectors carry it.
- **Suite negotiation and downgrade** (T9): the model has suite 1 only (the DH-removed control is suite 2's key schedule, not suite 2), so mixed-suite interaction is untested, and no profile other than the sealed one; the transport-secured profile, the WebTransport session binding and cross-profile replay (T30, T30b) are not modelled.
- **Admission, identity and slots** (§2.7, §2.10): the Refuse reason is a policy choice the attacker cannot make; supersede is absent.
- **Computational soundness:** the primitives are ideal (free constructors; AEAD opens only under the exact key, nonce and AAD). Nonce reuse, the Poly1305 forgery bound and HKDF's PRF assumptions are outside a symbolic model.
- **Failover tokens:** each modelled token has its own `K_tok` under one server, which is the per-server rule of §1.3, but a multi-entry client token is not modelled.

## 5. Results

**Verdict** (2026-10-26, commit `2b25cee`, ProVerif 2.05 built natively with Ubuntu 26.04's OCaml 5.4.0, WSL2): `proverif: OK models=15 queries=62 proved=18 attacks=21 reached=21 axiomatic=2`, total ProVerif time 1,732 s. No real query came out false, none was "cannot be proved", and no model timed out. `proved=18` counts `q6-*` and `q1-cli-*` separately; they are one proof (M5). The first run (model 0.1, commit `83f60cc`, 13 models, 1,358 s) gave `proverif: OK models=13 queries=49 proved=17 attacks=22 reached=10`, with the two axiomatic rows counted among the attacks.

| Model | Time | Query | Expected | Got |
|---|---|---|---|---|
| `real` | 506 s | `q1-cli-c2s`, `q1-cli-s2c`, `q1-srv-c2s`, `q1-srv-s2c` | true | true |
| | | `q3-server-auth-inj`, `q3-server-connected` | true | true |
| | | `q4-client-auth` | true | true |
| | | `q4-source-residual` | axiomatic (false) | false |
| | | `q5-refuse-auth` | true | true |
| | | `q6-ku-c2s`, `q6-ku-s2c` | true | true |
| | | `q7-path` | true | true |
| | | `q7-address-residual` | axiomatic (false) | false |
| | | five reachability queries | reached | reached |
| `real-fs` | 365 s | `q2-cli-c2s`, `q2-cli-s2c`, `q2-srv-c2s`, `q2-srv-s2c` (asked of phase 1) | true | true |
| | | five reachability queries | reached | reached |
| `ctl-q1-ktok` | 74 s | `q1-*` (four) | false | false |
| `ctl-q2-nodh` | 17 s | `q2-*` (four) | false | false |
| `res-q2-blobkey` | 94 s | `q2-*` (four) | false | false |
| `ctl-q3-addr` | 112 s | `q3-server-auth-inj`, `q3-server-connected` | false | false |
| `ctl-q3-th` | 31 s | `q3-server-auth-inj` | false | false |
| `spec-q3-th` | 134 s | `q3-server-auth-inj`; five reachability queries | true; reached | true; reached |
| `ctl-q4-resp` | 15 s | `q4-client-auth` | false | false |
| `spec-q4-src` | 339 s | `q4-client-auth`; five reachability queries | true; reached | true; reached |
| `ctl-q5-unsealed` | 12 s | `q5-refuse-auth` | false | false |
| `ctl-q6-reversible` | 17 s | `q6-ku-c2s`, `q6-ku-s2c` | false | false |
| `ctl-q7-echo` | 16 s | `q7-path` | false | false |
| `real-offpath` | under 1 s | `q7-offpath`; `reach-offpath-validated` | true; reached | true; reached |
| `ctl-q7-offpath-echo` | under 1 s | `q7-offpath` | false | false |

**Verification fixes** (2026-10-27, commit `ae16c5d`; the real models are byte-identical to `2b25cee`'s, so only the off-path models were re-run): `proverif: OK models=3 queries=5 proved=2 attacks=1 reached=2 axiomatic=0`.

| Model | Time | Query | Expected | Got |
|---|---|---|---|---|
| `real-offpath` | under 1 s | `q7-offpath`; `reach-offpath-validated` | true; reached | true; reached |
| `real-offpath-keys` | under 1 s | `q7-offpath`; `reach-offpath-validated` | true; reached | true; reached |
| `ctl-q7-offpath-echo` | under 1 s | `q7-offpath` | false | false |

**Attack traces** (each the one §3 predicted; the full traces are in the run's logs, `~/.cache/netcore-proverif/runs/20261026T234623Z-807/` in the WSL home):
- `q4-source-residual` (real; axiomatic): the attacker re-sends the honest client's ConnectRequest from its own source `s`, relays the Challenge to the client, then re-sends the client's ChallengeResponse from `s`, and the server creates the connection at `s`. That is an on-path relay, possible against any protocol (M4), so the query shows the model's axiom, not §2.4's residual (review F2, Q2). The attacker never learns a key; query 1 holds in the same model. §2.4 now records the related case it had omitted: an injector that can also observe at the injected source may complete the attempt with the initial path there.
- `q7-address-residual` (real; axiomatic): the same relay applied to a path response.
- `ctl-q3-addr`: the client's request is redirected to a misconfigured sibling core (another address set under the same epoch key); without the address set in `ctx`, the client accepts its Challenge and connects: `ServerChallenge` names the sibling's address set, `ClientConnected` the one the client meant.
- `ctl-q3-th`: the attacker rewrites the request's cookie field; without `th` and the echo check, client and server agree on keys but not on `th`.
- `ctl-q1-ktok`, `ctl-q4-resp`, `ctl-q5-unsealed`, `ctl-q6-reversible`, `ctl-q7-echo`: the attacker uses the leaked `K_tok` (as a man in the middle, and as a client), forges a ChallengeResponse from the cleartext blob, forges a cleartext Refuse, reads `secret_0` off the revealed `secret_1`, or replays the client's ordinary Data as a path response, respectively.
- `ctl-q2-nodh` and `res-q2-blobkey`: after phase 1 the attacker recomputes the keys from the cleartext randoms, shares and `th` plus `K_tok` (the DH-removed key schedule), or opens the public blob with the revealed blob key.
- `ctl-q7-offpath-echo`: a leaked-key attacker sends an authenticated packet from a victim address, the server's challenge goes to the victim, and the attacker's next authenticated packet from that address validates it.

**Re-running:** `bash tools/ci/proverif.sh` on Linux or under WSL2, about 29 minutes. Model 0.1 parsed and matched on its first run; model 0.2's off-path model took three attempts (M10).

## 6. Time box (§8, O1)

Spent: about two and a half working days of the five, the review fixes included. No query is open and none was cut. §8's queries 1 to 7 are proved within the scope of §4: 1 to 6 and query 7 on (CID, key, challenge) in the real models, and query 7's address form against an off-path attacker in the off-path model (M10). Each has a positive control that fails, and every premise is reached.
