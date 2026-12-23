# netcore roadmap

**Status:** agreed 2026-12-23. It orders the work and replaces the order of [SPEC.md](SPEC.md) §7's milestones; SPEC still says what each piece must be.

## Purpose

netcore is the networking layer for real games. A game that needs a piece pulls it into the plan; nothing is built only because it was next on a list.

## Consumers

| Consumer | What it needs | State |
|---|---|---|
| **Tidewall** ([`games/tidewall`](../games/tidewall)) | Real-time lockstep with rollback, joining and rejoining, a host anyone can run | Playable on the TS reference |
| **A strategy game with hidden information** | A server-authoritative host with a filtered feed per seat, because no client may hold the full state; large, rare messages | Not started; no date |

## Order

1. **Prove it with people.** Two people finish a Tidewall match over the internet, one on a bad link. Exit: the match completes with no unrepaired desync, and the good link never waits.
2. **Fix what that match shows,** starting with the findings in Tidewall's README.
3. **The Rust server hosts Tidewall.** The sim is ported and checked against the TS one. This takes only the M2 work it needs; the rest of M2's exits stay open and listed in [`m2/PLAN.md`](m2/PLAN.md).
4. **Hidden information.** A design note on per-recipient feeds: replication that never sends a client what it may not know, including by size or timing.
5. **Then by whichever consumer is ready:** joining without invite files (M3), engine bindings (M4), or the browser transport (M5).

## Stop rule

If no consumer beyond Tidewall uses netcore by the end of 2027, it is archived.
