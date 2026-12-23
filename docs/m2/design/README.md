# M2 design documents

Stage 1's design items (SPEC §7 M2; docs/m2/PLAN.md §2) land here, one document per item. The M2 adversarial design review reads this directory, `docs/m2/CONTRACTS.md` (the port baseline) and the v2 draft of `PROTOCOL.md`. The v2 text is drafted here until the M2 contracts freeze moves it into `PROTOCOL.md`.

| Document | Item | Work package |
|---|---|---|
| `bandwidth.md` | 1: the reference sessions' rates and the bandwidth target, with its derivation | M2-WP5 |
| `async-log.md` | 2: the async-log byte layout | M2-WP6 |
| `handshake.md` | 2 and 3: the provisionals, the handshake, the PROTOCOL v2 handshake draft | M2-WP7 |
| `proverif.md` | 3: the handshake's ProVerif model (handshake.md §8): what it proves, what it does not claim, its results | M2-WP7 |
| `wire-v2.md` | 4: the v2 header and model messages, the PROTOCOL v2 draft outside the handshake, and the byte-budget table (checked by `crates/netcore-dst/tests/wire_v2_budget.rs`) | M2-WP8 |
| `resilience.md` | 6: the breaker, the memory budget, the sim-fault response, the windows | M2-WP10 |
| `budgets.md` | 7: the host-independent budgets (A) and the time budgets (B) | M2-WP11 |
| `protocol-v2.md` | 3 and 4: the v2 part of `PROTOCOL.md`, assembled from `handshake.md`'s and `wire-v2.md`'s Part B and reconciled; the freeze moves it | M2-WP9 |

Item 5, the v2 contracts addendum, is M2-WP9's: its contract text lands in `docs/m2/CONTRACTS.md`, and the freeze has moved the v2 text into `PROTOCOL.md`. The measurement records live in `docs/m2/baselines/` (C17).
