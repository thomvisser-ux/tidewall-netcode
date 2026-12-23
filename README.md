# netcore

A multiplayer networking core for games: encrypted UDP, rollback lockstep and state replication, built so that one bad connection hurts only itself.

> **Experimental.** The APIs change, nothing is published to a package registry, and the security code has had no independent human review ([SECURITY.md](SECURITY.md)).

**Try it:** [Tidewall](games/tidewall) is a small multiplayer game built on it. With Node 24 or later, `node games/tidewall/main.ts local` starts a match against a bot.

| Model | Use when | Module |
|---|---|---|
| **Deterministic lockstep with rollback** | Many interacting units, tiny bandwidth, fairness matters (RTS, fighting, sports) | `ts/src/lockstep` |
| **Authoritative state replication** | Large or open worlds, untrusted clients, join-in-progress (shooters, action, MMO-lite) | `ts/src/replication` |
| **Asynchronous sessions** | Turn-based, play-by-message, mobile/intermittent connectivity | `ts/src/async` |

All three run over one transport: connect tokens, an address-ownership handshake, ChaCha20-Poly1305 per packet, replay protection, rate limits, and selective reliability over UDP.

## The two hard problems

**1. Desync must be avoided or recoverable**

- *Lockstep:* fixed-point math and simulation-owned RNG make it deterministic by construction. The server runs the same simulation, and clients report a state hash every half second. On a mismatch the server sends authoritative state, and the client heals within one interval.
- *Replication:* clients never own state, so they cannot drift. Snapshots are delta-encoded against baselines the client has acknowledged, so losing packets never corrupts a client. Losing too many just triggers a full snapshot.
- *Async:* the command log is hash-chained, and each entry commits to the resulting state. Replicas detect divergence on the first bad entry and reset from a snapshot.

**2. A high-latency participant must not affect anyone else**

- *Lockstep:* the server commits ticks on its own clock and never waits for a player. A late input gets merged into the next open tick, so only the slow player feels the delay. Each client times its lead from its own RTT.
- *Replication:* each client has its own input jitter buffer, byte budget, and priority accumulator. The simulation loop never blocks, and a congested client just gets fewer entity updates. Lag-compensated rewind is clamped, so a slow player can't get others hit behind cover.
- *Async:* a turn deadline applies a game-defined default move.

## Status

The TypeScript implementation in `ts/` is the reference and the oracle. Production moves to Rust (`crates/`), milestone by milestone; M1 builds the Rust core and proves it identical to the reference. What comes next is in [docs/ROADMAP.md](docs/ROADMAP.md); the design is in [docs/SPEC.md](docs/SPEC.md). Commit hashes and freeze tags cited in the docs and the vector manifests refer to the private development history before publication.

## Setup

1. Wire the pre-push hook, once per clone:

   ```bash
   git config core.hooksPath .githooks
   ```

2. Install the TS reference's tools (Node 24; `.ts` files run directly). pnpm comes from Corepack, which Node 24 bundles, at the version and hash `ts/package.json` pins; nothing is installed globally:

   ```bash
   cd ts && corepack pnpm install --frozen-lockfile
   ```

3. Run the full check. It needs Rust through rustup (the toolchain is pinned in `rust-toolchain.toml`), `cargo-nextest`, `cargo-deny` and `cargo-vet`:

   ```bash
   sh tools/check.sh
   ```

`corepack pnpm run demo` in `ts/` plays both real-time models with one badly connected player and prints what each participant experienced.

## Layout

```
ts/src/core         bytes (bounds-checked codec), fixed-point, RNG, hashing, ring buffers, interfaces
ts/src/time         fixed-step clock, RTT estimator, clock-offset filter
ts/src/net          UDP + simulated datagrams, reliability layer, secure client/server
ts/src/security     AEAD + replay window, connect tokens, rate limiting
ts/src/lockstep     authoritative-timeline lockstep server, rollback client
ts/src/replication  snapshot delta codec, server (priority/interest), client (interpolation/prediction), lag compensation
ts/src/async        hash-chained sessions and verifying replicas
ts/examples/        sample games for each model + the simulated-network harness used by tests
ts/test/            unit, fuzz, and full-stack network-condition tests
crates/             the Rust workspace (SPEC §3): netcore-base, netcore-proto, and the test-only vectors, difftest and interop crates
fuzz/               the cargo-fuzz targets (outside the workspace, own lockfile)
games/tidewall/     Tidewall, a playable game on netcore and its first consumer (its README says how to run it)
tools/              the repo check and the dependency-row check
docs/               SPEC.md (start here), ROADMAP.md (what comes next, and for whom), PROTOCOL.md (wire and determinism), ARCHITECTURE.md (the TS design), m1/ (the M1 contracts), DEPENDENCIES.md, review/ (M2 exit 8's evidence)
```

Contribution rules are in [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence

Licensed under either of the [Apache License, Version 2.0](LICENSE-APACHE) or the [MIT license](LICENSE-MIT), at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
