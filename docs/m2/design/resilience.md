# Resilience: the breaker, the memory budget, the sim-fault response, the windows

**Status:** draft for the M2 adversarial design review (M2-WP10, 2026-10-29; revised after the M2-WP10 review, findings P1–P6 and C1–C4, and its verification, V1–V7; AI review, not independent review). It covers SPEC §7 M2 design item 6 (docs/m2/PLAN.md, the M2-WP10 row): the circuit-breaker thresholds (§4.8), the per-shard memory budget and the receiver fragment-buffer guarantee (§4.5, §4.10.1; WP13-S1, PLAN K2), per-model reliable `Config`, the sim-fault session response (§4.2; C14 › Faults), the recurrence and `too_slow` windows, the convergence count, and whole or sliced resync (K6). Its contract half is the **C6v2 rows** in `docs/m2/CONTRACTS.md`, which M2-WP9 folds into the v2 addendum. Every call is *decided* (engineering; the maintainer can veto), except the breaker's residual (§1.4), which the maintainer accepted as a risk decision on 2026-10-29.

The breaker thresholds are justified by sweeps (§1.4), recorded in `docs/m2/baselines/breaker-sweep-v1.txt` and rerun by `tools/ci/breaker-sweep.sh check`. The normal suite runs a short-seed version (`breaker_short` in `crates/netcore-proto/tests/breaker_sweep.rs`, `breaker_r2_short` in `crates/netcore-dst/tests/breaker_r2.rs`).

## 0. Decisions at a glance

| Item | Decision |
|---|---|
| Breaker signal | Per 1 s interval (by send time), the bytes the connection sent that were not acknowledged by their loss deadline (send + un-backed-off RTO + 100 ms), plus a delivered packet's bytes of fragments an earlier, acknowledged packet already carried (spurious retransmissions), over the bytes it sent. Lost feedback counts as loss. |
| Breaker trip | Either **10 bad intervals among the last 15** (bad: a loss of **50%** or more of the interval's bytes), or, once 15 intervals have closed, an **aggregate loss of 70%** or more over the last 15. |
| Breaker hold and close | The floor holds 10 s, doubling on a re-trip within 60 s of the last exit; it exits after 3 good intervals once the hold has passed; the connection closes `congestion` after 60 s of continuous floor, when a hold would exceed 60 s, or at its **third trip**, counted over the connection's life. While on the floor the unreliable queue is newest-wins. |
| Margin | No no-trip scenario has more than **5** bad intervals in any 15 (trip at 10) or an aggregate above **63%** (trip at 70%: a 7-point margin); every fixed duty-cycled attack reaches **81%** or more. Outages up to **8.5 s** never trip at any phase (SPEC needs 3 s: 2.8×). (h)'s earliest `congestion` close is 71.0 s (floor 63 s). C-E32's two cases and six duty-cycled variants, three with late delivery, trip on all 32 seeds. **Residual, accepted by the maintainer as a risk decision on 2026-10-29:** a non-tripping peer gets up to **3.3×** the sender's own lossless bytes, with a 7-point no-trip margin; M2-WP20 owns the recheck. |
| Per-model reliable `Config` | From the model's declared maxima: about **109 KiB** of reliable core per server connection for L32 and R32, against 3.35 MiB today (31×), and about 208 KiB for the whole connection (M2-E17). R64's connections: about 13.6 MB in all, against 224 MB. |
| Receiver fragment-buffer guarantee | G fragments past the next expected id; the sender's window is min(1024, G). Fixed by the protocol in v2 (M2-WP8, wire-v2.md §4.4a and B.9): **16** client → server, **1,024** server → client. |
| Shard memory budget | A required byte budget per shard; admission reserves each session's declared worst case at allocation and refuses typed (`server_full`); startup refuses a configuration whose capacity cannot fit (WP13-S1). |
| Sim-fault response | `step` is atomic on fault (a C14 law). On a fault the server copies the pre-step state once, restores it before each trial, publishes a row that steps cleanly, and closes single-input culprits with `sim_culprit` (identity refused). A fault on the all-neutral row, or a third unattributed pair-fault substitution in 60 s, ends the session with `sim_fault`. |
| Recurrence | A mismatch within **2** hash intervals after a resync, or the **third** mismatch resync of an identity in the session, closes with `nondeterminism` (10). |
| `too_slow` | **3** behind-history resyncs in **300 s**; rejoin backoff 5 s doubling to 300 s. |
| Convergence count | **2 × max_prediction_ticks + tick_rate** ticks (180 at L32), with step detection in the head-offset estimator (§5). |
| Whole or sliced resync | **Whole** up to the whole-state limit (25% of the tick budget: about 52 KiB on the development PC); **sliced** above it, which K6's 1 MiB ballast needs (5.1× the tick budget whole). |
| Close reasons | `congestion`, `sim_culprit` (15), `sim_fault` (12), `internal` (16) for a contained panic, and `nondeterminism` (10), aligned with M2-WP8's draft 0.2 (§1.7). |

## 1. The circuit breaker (SPEC §4.8)

### 1.1 Where it runs

A `Breaker<S: Scheduler>` wraps the connection's scheduler in the C6 seam (SPEC §7 M2 item 5: "it puts the circuit breaker in the scheduler seam, so the exit 9 sim runs it"). Each endpoint of each connection runs one: the server per client, and the client for its one connection. It reads only that connection's own sends and acknowledgements, through the seam's `poll_packet` and `on_receive`, so it is R2-neutral: one client's path never moves another's breaker. Until it trips it changes nothing the wrapped scheduler does, which is why a passive probe in the same seam measures it exactly (§1.4).

### 1.2 The signal

- **Per packet.** Every Data packet the endpoint sends is recorded with its unwrapped seq, its send time, its UDP payload bytes (plaintext + 27 (P.2); the sweep's numbers hold, since v1's 25 + 8 equals v2's 27 + 6) and its **loss deadline**: send time + base RTO + 100 ms (C6's loss grace). The base RTO is RFC 6298's SRTT + max(1 ms, 4 × RTTVAR), floored at 200 ms, or 1 s before any sample. It is **never backed off.**
  - *Why un-backed-off:* the backoff grows exactly in the outages that should trip. In (h) the backed-off RTO reaches 60 s, so a deadline built on it would judge the black hole a minute late, and every later packet later still.
- **Acknowledged or lost.** A packet is delivered when a receive newly acknowledges its seq by its deadline. One acknowledged later, or never, is lost: **lost feedback counts as loss** (SPEC §4.8, RFC 8084).
- **Per interval.** Packets are binned by send time into 1 s intervals. An interval's loss is its lost bytes over its sent bytes. It **closes**, and is judged, once every packet in it has been acknowledged or has passed its deadline, and every earlier interval has closed. An interval with no sends does not occur while S7 holds (a packet at least every 100 ms); it would count as good.
- **Spurious retransmissions count as loss** (review V1). A delivered packet's bytes of fragments that an earlier, acknowledged packet already carried count as lost: the byte was sent twice and arrived twice. A peer that delivers large packets after the sender's RTO but inside the deadline draws such retransmissions, and as delivered bytes they diluted the aggregate (the verifier: 4.75× without a trip). An honest lossy path draws few: a retransmission follows a loss, so usually no earlier carrier was acknowledged. The exception is a lost acknowledgement, which is why exit 9 (e) extended rises from 59% to 63% under this rule.
- **Why bytes, not packets.** C-E32's first case is a path that delivers small packets and drops large ones. Counted by packets, the acknowledgements and small messages that pass dilute the loss; counted by bytes, the loss is what it costs the network. The harm the breaker exists to bound is bytes (C-E32: 42 MB against a peer's 55 KB).

### 1.3 The rule

| Parameter | Value |
|---|---|
| Interval | 1 s |
| Bad interval | loss ≥ 50% of its sent bytes |
| Trip | 10 bad intervals among the last 15 closed ones, **or**, once 15 have closed, an aggregate loss ≥ 70% over the last 15 (their lost bytes over their sent bytes) |
| Floor hold | 10 s (the triggering span); doubled on each re-trip within 60 s of the last exit from the floor; reset after 60 s without a trip |
| Exit | once the hold has passed, after 3 consecutive good closed intervals |
| Close | `congestion`: after 60 s of continuous floor; at a trip whose hold would exceed 60 s; or at the connection's third trip, counted over its life and never reset |

- **On trip** the connection drops to its model's floor (SPEC §4.8): lockstep sends Inputs and Confirms batched to one packet per 100 ms; replication sends inputs, and snapshots at the same floor rate, one per 100 ms, each within the unchanged byte budget; both send acknowledgements and S7's minimum, and S7 takes precedence over the batching. A pending State is paused. While the floor holds, `resync_timeout` and the behind-history counter are suspended and the hold time is excluded from the R1 bound. The floor cuts a 60 Hz link 6× (a recorded deviation from RFC 8084's 10×, SPEC §4.8).
- **Newest-wins on the floor** (review P6). The per-model unreliable queue holds two messages (§2.3), and a floor packet goes every 100 ms, six ticks. So while the floor holds, submitting an unreliable message to a full queue drops the oldest queued one instead of refusing the new one, and counts it. Confirms and Snapshots are cumulative, so the floor packet carries the newest state, not one up to 100 ms stale. Off the floor, the queue refuses as C6 says.
- **Two rules, two jobs.** Ten of fifteen catches outages and sustained loss quickly, and a single good interval cannot reset it. But a peer that times its losses, lossy for 9 s and clean for 6, keeps it at 9 of 15 forever, and the clean intervals deliver the backlog in a burst, so it keeps C-E32's whole amplification (review P1: 13.2× its own lossless bytes, 181× the peer's, no trip on any seed). The aggregate rule closes that: it does not care how the loss is spread over the window. It waits for 15 closed intervals because a young connection's first intervals are dominated by its first transfer, so one outage early on would dominate the aggregate (§1.4: exit 9 (d)'s first seconds read as 100% loss before the first RTT sample).
- **The (h) close.** The close comes 60 s after the trip, and the trip comes when the tenth interval closes, once its last packet's deadline (1.1 s before any RTT sample) has passed: 11.0 s after the first send in (h). So a connection whose every packet is lost closes at 71.0 s, against SPEC's floor of 63 s (exit 9 (h) keeps its 60 s RTO predicate): 8 s of margin. Either endpoint's `congestion` close is expected in (h); the receiver hears nothing, so its feedback is lost too and it trips at the same time.
- **Counters** (SPEC §5 production signals): trips, floor time, exits, floor drops of the unreliable queue, and `congestion` closes per connection.

### 1.4 Evidence and margin

Two drivers, one breaker model (`crates/netcore-proto/tests/breaker/mod.rs`):

- **The exit 9 sim**, unchanged, with a passive probe around the flush scheduler in each endpoint's seam: every row of `docs/m1/c6-scenarios.json` on all 32 of its seeds. The probe stamps each acknowledgement at the poll the driver makes on its arrival (C6 › Driver), so the signal is exactly the breaker's. The sim ends a row once its transfer is delivered, mostly before 15 intervals have closed, so (c) and (e) are also run on the link to 60 s (next item).
- **A C6-level link** (`run_link`, the same endpoints and probe) for what the parameter file cannot express: size-selective and duty-cycled loss, periodic traffic, and blackouts at a time. It carries C-E32's cases and their duty-cycled variants, exit 2's impaired leg, exit 9 (c) and (e) extended to 60 s with the blackout at 0.5, 1, 2 and 4 s, the boundary sweeps, and the best-response search.
- **DST v0** for the SPEC §5 R1/R2 degraded client: L32 and R32 (§5 reference sizes) on 8 seeds each, every client on a clean 20 ms link and one degraded to 250 ms one way and 10% loss each way at t₁ = 10 s for 60 s. The connection layer does not expose the seam, so this reads the meter's per-link loss per 1 s window, a lower bound on the breaker's signal. The gap is the feedback path (review P5): a packet's deadline is its send time + SRTT + 4 × RTTVAR + 100 ms, and at the profile's RTT of about 520 ms with no jitter only about 6 to 9 of the peer's packets, each carrying the seq in its ack or ack bits, fall between the packet's arrival and its deadline. Its feedback is lost only if all are: 10⁻⁶ to 10⁻⁹ at 10%, negligible against a 50% threshold. A positive control at 80% loss trips on both links, so the evaluator reads the right link.

**No trip** ("bad of 15": the most bad intervals in any 15; "aggregate": the largest aggregate over 15 closed intervals; "—" where the run ends before 15 close):

| Scenario | Seeds | Most bad of 15 | Aggregate | Worst single interval |
|---|---|---|---|---|
| exit 9 (a) 5 ms and 33 ms flush (500 ms RTT, 10% loss) | 32 each | 1 | — | 69% |
| exit 9 (b), (f), (g) | 32 each | 0 | — | 46% ((g)) |
| exit 9 (c) (3 s blackout) | 32 | 4 | — | 100% |
| exit 9 (d) (2.5 s RTT; the first sample comes after the initial RTO) | 32 | 3 | 16% | 100% |
| exit 9 (e) (C10's impairments and blackout) | 32 | 4 | — | 100% |
| exit 9 (c) on the link to 60 s, blackout at 0.5–4 s | 32 × 4 | 4 | 46% | 100% |
| exit 9 (e) on the link to 60 s, blackout at 0.5–4 s | 32 × 4 | 5 | **63%** | 100% |
| exit 2 impaired leg (C10's profile, both directions bulk, 3 s blackout) | 32 | 4 | 47% | 100% |
| R2 degraded client, L32 and R32 (DST, both directions) | 8 each | 0 | 14% | 29% |
| game traffic at 10% loss each way (C6 level, the same profile with the seam) | 8 | 0 | 15% | 27% |

**Trip:**

| Scenario | Seeds | Trips | Trip time | Aggregate | Without a breaker |
|---|---|---|---|---|---|
| exit 9 (h) (sender's direction black-holed) | 32 | 32 (both endpoints) | 11.0 s | 100% | close at 71.0 s ≥ 63 s |
| C-E32 case 1: a black hole above 200 B that delivers small fragment-carrying packets | 32 | 32 | 10.2 s | 99% | 187.6× the peer's bytes, 10.3× its own lossless bytes, over 120 s |
| C-E32 case 2: an honest path losing 99% of datagrams above 200 B | 32 | 32 | 10.2 s | 99% | 183.8–195.9× the peer's, 10.2–10.9× its own |
| case 1 duty-cycled 9 s lossy / 15 s (review P1) | 32 | 32 | 15 s | 92% | 180.6× the peer's, 13.2× its own |
| case 2 duty-cycled 9 / 15 s | 32 | 32 | 15 s | 92% | 154.0–163.5× the peer's, 11.2–11.9× its own |
| case 1 duty-cycled 3 / 5 s | 32 | 32 | 15 s | **81%** | 71.5× the peer's, 5.2× its own |
| case 1 duty-cycled 2.5 / 5 s, large packets 170 ms late in the clean part (review V1) | 32 | 32 | 15.1 s | 77% | 39.5× the peer's, 4.7× its own |
| case 1 duty-cycled 2.35 / 5 s, 150 ms late | 32 | 32 | 15.1 s | 74% | 31.0× the peer's, 4.0× its own |
| case 1 duty-cycled 2.25 / 5 s, 180 ms late | 32 | 32 | 15.1 s | 73% | 37.0× the peer's, 4.0× its own |

C-E32's scenario sends, every 100 ms, a 40 B and a 1,163 B reliable message over a 100 ms RTT at 60 Hz flushes. The 40 B messages travel alone in fragment-carrying packets the path delivers, so every large loss is classified isolated and retransmitted at full window: C-E32's mechanism, reproduced at 184–196× (lens S measured 232–894× case 1 and 106–146× case 2 with its own traffic shape). The duty-cycled variants trip by the aggregate rule, at the first moment it may judge (15 closed intervals); the late-delivery ones only because spurious retransmissions count as loss.

**Boundaries** (8 seeds each; where the combined rule starts to trip):

| Sweep | Never trips | Trips on every seed | Required no-trip | Margin |
|---|---|---|---|---|
| Sustained uniform loss each way, 60 Hz game traffic, 100 ms RTT | ≤ 40% | ≥ 60% (50%: 7 of 8 seeds) | 10% (exit 9, C10, R2) | 4–5× in loss |
| One blackout of both directions, 10% loss, 500 ms RTT, starting 0, 300, 500 or 800 ms into an interval | ≤ 8.5 s at every phase | ≥ 10 s (9 s trips at +500 ms on 8 of 8 seeds) | 3 s (exit 9 (c), (e), C10) | 2.8× in time |
| Large-packet loss on C-E32's shape | ≤ 30% (50%: 2 of 8) | ≥ 60% | — | at 50% the sender sends 1.8–1.9× its lossless bytes; at 60%, 2.1–2.3× |

**The adversary's best response** (review P1, V1). Over 300 s on 4 seeds, the sweep tries 2,722 patterns on C-E32's shape: constant large-packet loss of 30–70%; and duty cycles with periods of 3, 4, 5, 6, 7.5, 10, 12.5, 15, 17.5, 20 and 30 s, lossy shares in 5% steps from 5% to 95%, large-packet loss of 90% or 100% (and 100% of every datagram, a client withholding every acknowledgement), and large packets in the clean part delivered 0, 100, 150, 170, 190 or 230 ms late (up to past the deadline at this RTT). 1,950 trip on some seed; the 12 most amplifying of the rest are rerun on 32 seeds, and 10 never trip. The most amplifying is 100% large-packet loss for 2 s in every 5 s with 170 ms late delivery: **3.3× the sender's own lossless bytes** (29.2× the peer's); 2.625 s in every 7.5 s with 100 ms late also reaches 3.3×. 100% loss for 3.75 s in every 15 s, with no delay, reaches 3.2× (44.2× the peer's) at an aggregate just under 70%: that is the floor of any rule that keeps the 70% threshold, whatever the signal. For comparison, C-E32 unchecked reaches 10.3×, review P1's duty cycle 13.2× under the 10-of-15 rule alone, and the verifier's late-delivery pattern 4.75× before spurious retransmissions counted.

- **Time margin:** 5 bad intervals in 15, the worst no-trip (exit 9 (e) extended), against 10 to trip.
- **Aggregate margin: a risk decision.** The worst no-trip aggregate is 63% (exit 9 (e)'s transfer with its blackout 4 s in, on the link to 60 s); the weakest fixed must-trip attack reaches 81%, and the late-delivery attacks 73–77%. So the threshold sits 7 points above the worst no-trip row. The short suite asserts no-trip ≤ 65% and fixed attacks ≥ 80%. A byte-weighted aggregate over 15 s is dominated by a transfer's burst, and a 3 s blackout during a 1 MiB transfer at 10% loss costs a large share of it; the spurious-retransmission signal adds the honest retransmissions a lost acknowledgement causes (59% → 63%). Excluding fully dead intervals from the aggregate was measured and rejected: it does not lower this row (57%), and it would let a peer that withholds every acknowledgement in its lossy phase escape. Counting every retransmitted byte as loss was rejected too: exit 2 then trips (86%). **The maintainer accepted this residual as a risk decision on 2026-10-29**: a non-tripping bound of 3.3× the sender's own lossless bytes (3.2× as the floor for any rule keeping the 70% threshold), with a 7-point no-trip margin. **M2-WP20 owns the recheck** on the full DST, with the seam's own signal.
- **Loss margin:** every no-trip scenario's sustained loss is 10% each way; the loss boundary starts at about 50%. The worst single interval of the game-shaped and DST runs is 29%, against the 50% threshold. A bulk transfer whose collapse probe is lost (exit 9 (a)) reaches 69% in a single interval, but never two in any 15.
- **Trip margin:** C-E32's cases sit at a 99% aggregate, their fixed duty-cycled variants at 81–92%, and the verifier's late-delivery patterns at 73–77%, against 70%.

### 1.5 Attack model

| Threshold | Guards against | Attack model and residual |
|---|---|---|
| Loss signal, by bytes, with lost feedback and spurious retransmissions as loss | An endpoint amplifying on a path, or for a peer, that drops its large packets (C-E32) | The adversary controls the peer or the path: it may acknowledge selectively, drop by size, time its losses, delay its acknowledgements to inside the deadline, or stop acknowledging. Acknowledgements are authenticated, so an off-path attacker cannot forge them. Withholding them only trips the adversary's own connection (R2-neutral). A delay inside the deadline that draws retransmissions now counts those bytes as lost (review V1); what such a peer still gets is within the best-response bound. |
| Un-backed-off deadline | A breaker that a long outage blinds | None: the deadline needs only the endpoint's own RTT samples. A peer that inflates the RTT (delaying acknowledgements) lengthens deadlines by at most 5× its added delay, and the delay also slows the sender. |
| 50% per interval, 10 of 15 | Outages and sustained loss | A peer below 50% sustained makes the sender send at most 1.8–1.9× its lossless bytes (the large-loss sweep at 50%). |
| 70% aggregate over 15 | A peer timing its losses to keep 10 of 15 unreached (review P1), with or without delayed acknowledgements (V1) | Measured best response: 3.3× the sender's own lossless bytes over 300 s (§1.4), against 13.2× without this rule; accepted by the maintainer as a risk decision on 2026-10-29. |
| Hold doubling, the 60 s close and the third-trip close | Oscillating between trip and recovery | The trip count never resets (review C1), so a connection gets at most two trips and closes at the third, however far apart they are. Between trips, a peer may run a non-tripping pattern for as long as it likes, so the residual is the best-response bound (§1.4) for the connection's life, plus at most two trips' pre-trip traffic. SPEC §7 M2's server-enforced rejoin rules then apply to the identity. |
| The floor | A congested path staying congested | Absolute rates bound it: one packet per 100 ms. The shard's per-call egress allowance (§4.11) and the per-client caps (M2-WP11 A) bound the bytes a connection can send before the trip; the breaker is not the only bound on egress. |

### 1.6 For the build

- M2-WP14 (Rust) and M2-WP12 (TS) implement `Breaker` in the seam with these values from the C6v2 rows, and the exit9 lane runs it: (h)'s close ≥ 63 s, no trip elsewhere, and C-E32's two cases and the duty-cycled rows trip (PLAN X5b). The sweep's scenarios become rows of `docs/m2/c6v2-scenarios.json` (§7).
- M2-WP20 re-runs the degraded-client no-trip on the Rust server under full DST, with the seam's own signal, a slow device and clock faults (X5b), which DST v0 cannot.

### 1.7 Close reasons

Aligned with M2-WP8's v2 close-reason codes (wire draft 0.2):

| Reason (code) | Sent by | Meaning | Client retries? |
|---|---|---|---|
| `congestion` | either endpoint | the breaker closed the connection (§1.3) | no (SPEC §7 M2 › Rejoin) |
| `sim_culprit` (15) | server | this client's input faulted the sim (§3); its slot is released and its identity refused for the session, so a rejoin meets handshake.md §2.6's `identity_refused` | no |
| `sim_fault` (12) | server | the session ended: the sim faulted on the all-neutral row, or unattributed pair faults recurred (§3) | not to this session; the client may rejoin elsewhere |
| `internal` (16) | server | a panic in the session's step was contained (C19's unwind boundary, M2-WP19): the session ends with a diagnostic, other sessions continue | not to this session; the client may rejoin elsewhere |
| `nondeterminism` (10) | server | recurring desync (§4; SPEC §4.2) | no; identity refused for the session |

## 2. Memory: per-model `Config`, the receiver guarantee, the shard budget (WP13-S1, K2)

### 2.1 What a connection reserves today

C-E16 reserves every queue byte at construction, so a `Config` is resident memory. The default server connection (`reserved_memory_at_the_default_config` in `crates/netcore-proto/src/reliable/tests.rs`) reserves **3,508,191 B**:

| Part | Bytes | Set by |
|---|---|---|
| reliable send ring + window index | 2,146,965 | queue (2 MiB) + queue ÷ 65 + 1,165 + 1,024 × 16 |
| unreliable send ring | 67,711 | queue (64 KiB) + queue ÷ 65 + 1,166 |
| ledger | 38,912 | send history (256) × 152 |
| receive slot headers | 8,192 | 1,024 × 8 |
| receive window bytes | 1,190,912 | 1,024 × 1,163 (the full fragment window, fixed) |
| assembly | 16,384 | client → server maximum |
| ready queue | 19,284 | (1,024 + 583) × 12 |
| unreliable receive bytes | 1,167 | one body |
| receive scratch | 19,825 | fixed |

So 97% of it is the reliable queue sized for a 1 MiB message the model never sends and a receive window for 1,024 fragments the client never sends.

### 2.2 The receiver fragment-buffer guarantee

**Decided:** each endpoint guarantees, per receive direction, **G** fragments (16 ≤ G ≤ 1,024): it buffers any fragment whose id is below its next expected id + G. The sender keeps every fragment it sends below its own lowest unreleased id + G (S5's window becomes min(1,024, G)). Since a sender's lowest unreleased id never exceeds the receiver's next expected id (a fragment is released only once received), an honest sender never meets the receiver's limit, and a fragment at or past next expected + G is FATAL at the receiver, as one past the 1,024-id window is in v1 (Data step 11).

- v1 is unchanged: G = 1,024, which the M1 vectors assume (SPEC §4.10.1).
- **v2 fixes G by protocol constant** (M2-WP8, wire-v2.md §4.4a and B.9, `G_c2s` and `G_s2c`): **16 for client → server** and **1,024 for server → client**. Lockstep and replication clients send nothing reliable (their Inputs and Input are unreliable), so 16 fragments is a floor for future control messages, not a working size; a State is up to 1 MiB, so the client keeps the full window. A constant needs no field: the client cannot read the sealed token, and a per-session value would have needed one in its client-token entry too. v2 vectors use the two constants.

### 2.3 Per-model reliable `Config`

From each model's declared maxima (server connection; the client side mirrors the maxima):

| Field | Lockstep | Replication |
|---|---|---|
| server → client maximum | the State message: State header + the sim's `StateCodec::max_len()` (arena: 697 + ≤ 32 B) | the Welcome message (schema-sized, under one chunk for arena_replicated) |
| reliable queue | that maximum + 1: one State at a time (SPEC: never two States in flight) | that maximum + 1 |
| unreliable queue | 2 × 1,165 B: one Confirm per tick and one flush per tick | 2 × 1,165 B: one Snapshot per snapshot tick |
| client → server maximum | 1,159 B (one guaranteed chunk; no reliable client message exists) | the same |
| send history | 256 (RX2's minimum) | 256 |
| client → server guarantee G | 16 | 16 |

Reserved per server connection (the §2.1 formulas with these values): reliable ring 18,291; unreliable ring 3,532; ledger 38,912; slot headers 128; receive window 18,608; assembly 1,159; ready queue (16 + 583) × 12 = 7,188; unreliable receive 1,167; scratch 19,825 (with 1,161 of path-frame scratch, M2-E17); 64 held shared bodies 2,560 (M2-E17): **111,370 B (109 KiB)** for L32's arena, about the same for R32 and R64. The whole connection adds the scheduler (30,720 B), its state (18,448 B) and the breaker (about 51.7 KB): declared 212,512 B (`connection_reservation`). R64's 64 connections then reserve about 13.6 MB instead of 224 MB (K2). A ballast sim (M2-WP11 A) at 1 MiB raises its own lockstep sessions' reliable queue to 1 MiB + 1, and only those.

The connection layer's `ServerConfig` takes the reliable `Config` per allocation (from the model and its sim's declarations), not one per server. M2-WP14 pins the formula with a test like §2.1's.

### 2.4 The per-shard memory budget

- **The budget** is one byte count per shard (`shard_memory_bytes`), required configuration, sized from the host (§9.1): a shard on a core never relies on memory another core's shard may claim. Development default: 512 MiB.
- **A session's reservation** is declared, not measured: the session's own state (sim state and its State cache, input history, hash ring, desync bundles, the replication world history and, per client, the three records kept past the ring, M2-E23), plus, for each slot of its capacity, one connection's reservation (§2.3), the State body a stalled client pins (M2-E17) and the model's per-client state, plus the used-token partition share for its allocation. Each model crate exposes it as a function of its configuration (`reservation()`, M2-WP15, M2-WP16; C19 sums it).
- **Admission** reserves a session's whole declared reservation when the allocation arrives, and releases it at session end. An allocation that does not fit is refused, typed, to the backend; a join beyond the reserved capacity is refused with `server_full` (handshake.md's Refuse). Nothing reserves per handshake attempt: the stateless sealed challenge (handshake.md) keeps no per-attempt state.
- **The startup check (WP13-S1):** the server refuses to start, with a typed configuration error, when the shard's map roots (M2-E17) plus max sessions per shard × the largest session reservation it is configured to host exceed the budget.
- **Attack model.** A peer cannot grow any reservation: every buffer is sized at admission from declared maxima, and a fragment past G is FATAL. A flood of joins meets the capacity check before any reservation (the reservation is per allocation, made by the backend's allocation call). The residual is the backend's: allocation calls reserve memory, so the allocation API's per-account caps (SPEC §4.7) bound it.

## 3. The sim-fault response (SPEC §4.2; C14 › Faults)

An executable reference of this section is `crates/netcore-dst/tests/sim_fault_response.rs` (for M2-WP15): the server equals every client after each commit, culprit searches included, and the bounds below hold.

- **`step` is atomic on fault** (a C14 law, L6, checked by the kit, M2-WP17): when `step` returns a fault, the state is unchanged. A clean step does change it, so the no-fault path needs no copy, and the fault path copies once. `Authoritative::apply_input` is atomic the same way.
- **A fault in predicted state stays local.** The client discards the predicted branch, keeps its confirmed state, and predicts again from the next confirmation; nothing is sent.
- **A fault in confirmed state cannot reach a client from an honest server**, because the server only publishes rows that step cleanly (below). A client whose own confirmed step faults anyway has diverged: it treats it as a hash mismatch (it reports a hash that cannot match), so the server resyncs it and the recurrence rule (§4) applies.
- **The lockstep server, committing tick T with row R** (review P2, P3):
  1. `step(R)`. Clean: publish R; nothing was copied. A fault leaves the state at the pre-step state P.
  2. Copy P (once). Step the **all-neutral row** N. If it faults too, the fault is the sim's own: the session ends with `sim_fault`, with a diagnostic (the tick and the session's build), and the server reports it.
  3. Restore P. For each slot p in order whose input in R is not neutral, step N with p's input from R; a slot whose single input faults is a **culprit** (the fault leaves the state at P); after a trial that steps cleanly, restore P.
  4. Step S, R with every culprit's input replaced by `neutral_input`. Clean: publish S. Each culprit is closed with `sim_culprit`, its slot released with no grace period, and its identity refused for the session (handshake.md §2.6 `identity_refused`): inputs crafted to fault the sim are hostile or a broken client, handled like a sim-nondeterminism close (SPEC §7 M2 › Rejoin).
  5. If S faults, the remaining fault needs two or more inputs together, and the server cannot tell which of those is hostile, so it does not attribute it: it steps N (clean from P, as in step 2), publishes it, and counts a `fault_substitution`. Single-input culprits found in step 3 are still closed with `sim_culprit` as in step 4, since each of their inputs faulted alone (review V7). The **third substitution within 60 s ends the session** with `sim_fault`, so an unattributable pair cannot nullify every player's input indefinitely.
- **Cost bound:** a faulting tick costs at most players + 4 steps (R, N, one trial per player, S, and N again after a pair fault), one state copy and players + 1 restores; the no-fault path costs one step and no copy. An identity can cause one attributed fault (it is then closed and refused), and pair faults at most two substitutions per 60 s before the session ends, so a session's extra work is at most players × (players + 4) steps for attributed faults plus 2 × (players + 4) per 60 s of pair faults until the third. The session ceiling charges the extra steps like any other. At a 1 MiB ballast state each copy or restore costs about 60 µs (§6), only on the fault path.
- **Replication:** an input whose `apply_input` faults is dropped (atomic), counted per client (`fault_inputs`), and the client is closed with `sim_culprit` at the third in 60 s; an `Authoritative::step` fault, which no single client's input can be blamed for, ends the session with `sim_fault`.
- **The DST test** (M2-WP20, SPEC L673): one client's inputs crafted to fault; it closes with `sim_culprit` while the other clients of its session and every other session keep their R2 projection.

## 4. The recurrence and `too_slow` windows (SPEC §4.2, §7 M2 › Lockstep resync)

| Rule | Value | Why |
|---|---|---|
| Recurrence after a resync | a mismatch at either of the first **2** hash ticks after the resync's State tick | A deterministic client that applied a correct State hashes identically from then on, and reports from older epochs are ignored, so one interval would do; the second allows for a hash tick inside the window in which the client applies the State. |
| Mismatch resyncs per session | the **third** mismatch-caused resync of an identity in the session closes it | A deterministic client mismatches only after memory corruption, far below once per session; a third in one session is a nondeterministic build or an adversarial resync client. The count is over the session's life, never reset (as the breaker's trip count, review V5): a sliding window would let a client faking one mismatch every 301 s keep two resyncs per 600 s forever. |
| `too_slow` | **3** behind-history resyncs in **300 s** | L32's history is 1,024 ticks, 17 s at 60 Hz. A slow device at half rate falls behind it about 34 s after each resync, so it closes in about 100 s. A client sent to the background once (≤ 60 s, SPEC §4.10) costs one such resync, so two in five minutes are forgiven. |
| `too_slow` rejoin backoff | 5 s, doubling per `too_slow` close of the identity in the session, at most 300 s | Server-enforced, per (allocation, identity), SPEC §7 M2. |

Both counters, as SPEC requires, are per player identity for the session's lifetime, so a rejoin or supersede resets none of them. The breaker's floor suspends the behind-history counter. **Attack model:** an adversarial resync client (one that fakes mismatches to make the server serialize and send State) gets at most 2 resyncs per identity per session: the recurrence rule closes it at the next mismatch if it fakes one within 2 hash intervals of a resync, and the third mismatch resync closes it however far apart they are. Its identity is then refused for the session; across identities, the per-client state-transfer budget (a rate, M2-WP11 A) bounds the bytes.

## 5. The convergence count (SPEC §7 M2 exit, clock faults)

**C = 2 × max_prediction_ticks + tick_rate ticks: 180 at L32** (60 Hz, a prediction cap of 60). A client whose monotonic clock steps forward by less than the inactivity timeout must bring its lead error within the controller's ±8-tick dead band within C ticks of the step, and stay there.

- *Derivation.* After a forward step the client's local tick runs ahead to the prediction cap (TS's `room`), so it overshoots by at most max_prediction_ticks. Once its head-offset estimate is right, it holds (error < −8) and the overshoot drains at one tick per tick. The estimate needs the next Confirms: at most an RTT (≤ 0.65 s at the R2 profile with flush) plus 3 samples. That is at most 60 + 39 + 8 = 107 ticks at L32; C is 1.7× that.
- **A change it needs (decided; input to M2-WP15, in TS and Rust):** the head offset is a `DecayingMax(20)` (TS `ts/src/time/clock.ts`), which forgets an old maximum at 20 ms per second. After a forward step of Δ the true offset falls by Δ, and the estimator takes Δ ÷ 0.02, 50 s for every second of step, so convergence would take minutes. The estimator re-seeds instead when 3 consecutive samples fall below its value by more than max(4 × RTTVAR, 2 ticks). This changes no wire byte; it lands behind a failing clock-step test in both implementations.
- M2-WP20 asserts C under its clock faults (DST v0 has no per-node clocks).

## 6. Whole or sliced resync (PLAN §6 K6; SPEC §7 M2 › Lockstep resync)

Measured on the development PC (`crates/netcore-dst/tests/resync_cost.rs`, release, median of 31; wall-clock, so tracked and never asserted):

| State | Serialize + FNV-1a 32 | Share of the 0.2 ms lockstep tick |
|---|---|---|
| arena, 32 players (697 B), through its codec | 0.80 µs | 0.4% |
| 64 KiB (K6's first ballast size), copy + hash floor | 61 µs | 31% |
| 1 MiB (K6's largest), copy + hash floor | 1,021 µs (hash alone 961 µs) | 511% |

(The ballast sims are M2-WP11 A's; until they land, a serialization's cost is bounded below by a copy of its bytes.)

**Decided:**
- **Whole** when the state's declared `max_len()` is within the **whole-state limit**: the size whose serialize + hash fits 25% of the tick budget on the reference host. On the development PC that is about 52 KiB. The arena is whole.
- **Sliced** above it. At the hash tick the server serializes the state once into the per-head-tick cache (which is also the resync's State payload), then folds FNV-1a 32 over the cached bytes in slices of at most 25% of the tick budget on the following ticks. FNV-1a is a sequential fold, so the sliced hash equals the whole one, and the wire, the hash and the R1 bound are unchanged (SPEC's conditions). The fold must end within one hash interval, so detection stays within one hash interval: at 1 MiB on the development PC that is about 20 slices of 50 µs, within L32's 30-tick interval. Clients fold the same way.
- K6's 1 MiB ballast needs it (5.1× the tick whole), so M2-WP15 builds the sliced scheme, and M2-WP20 forces it on in a DST case with a zero-RTT client and injected corruption.
- *Open for M2-WP11 A, by measurement:* if a real ballast codec's one-shot encode exceeds the per-tick share, serialization must be sliced too, which needs a resumable `StateCodec::encode` (a C14 change at the freeze). The copy floor at 1 MiB, 60 µs, is already 30% of the tick.
- The limit is re-measured on the §9.1 host (M2-WP11 B), with the tick budgets.

## 7. The C6v2 rows

`docs/m2/CONTRACTS.md` › C6v2 rows carries the breaker's values, the floor's newest-wins rule, the per-model `Config` and the receiver guarantee, and the scenario rows of §1.4 (the duty-cycled rows included), each with its expectation. M2-WP9 folds them into C6v2; M2-WP12 and M2-WP14 write them as `docs/m2/c6v2-scenarios.json`, which needs four fields the M1 parameter file has no form for: loss by datagram size, a duty cycle on the loss, periodic submissions, and a breaker expectation per row (trip, no trip, or a close time floor).

## 8. Reproduce

- `tools/ci/breaker-sweep.sh check` reruns both sweeps in release and diffs them against `docs/m2/baselines/breaker-sweep-v1.txt` (both are deterministic); `write` rewrites the record. It prints the resync timing after, unrecorded. Its lane row is in CONTRIBUTING.md.
- `cargo test -p netcore-proto --test breaker_sweep` and `cargo test -p netcore-dst --test breaker_r2` run the short versions, which assert every verdict and both margins; `cargo test -p netcore-dst --test sim_fault_response` runs §3's reference.
