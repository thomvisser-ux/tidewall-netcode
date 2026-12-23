# Tidewall

Build dikes on a tidal flat, shell your neighbours' dikes, then plug your own breaches before the tide comes in. Two or four seats; bots play the empty ones. It is netcore's first consumer: every match runs over wire v2 (encrypted UDP) and rollback lockstep.

## Play

Needs Node 24 and nothing else. From the repo root:

```bash
node games/tidewall/main.ts local
```

Open the printed page. Two players on one PC, the second on a bad link:

```bash
node games/tidewall/main.ts local --players 2 --lag 150 --loss 8
```

With someone else, host on an address they can reach (your LAN address, or your public one with that UDP port forwarded):

```bash
node games/tidewall/main.ts host --address 192.168.1.20:41000
```

It writes one invite file per other seat into `games/tidewall/invites/` (gitignored). An invite is a secret: whoever holds it can take that seat for 4 hours. The other player has this repo too, at the same version, and runs `node games/tidewall/main.ts join seat-2.txt`.

## Rules

Five rounds of: **Build** (30 s) > **Barrage** (15 s) > **The tide** (19 s; the water moves after 5).

- Water enters any open ground it can reach sideways, up or down; diagonal gaps hold.
- Dry ground scores 1 per cell if you keep at least one lantern lit, plus 15 per lit lantern.
- Each round brings one mortar, and one more per lit lantern. Mortars survive water, not shells.

Click or Space: act; hold it in the barrage to keep firing. Right-click or R: turn the piece. E: place a mortar. Arrow keys move the cursor. M: sound on or off.

P: pause, or go on; anyone can do either. N: a new match, once everyone playing has pressed it (twice, unless this one is over). Pressing it again takes your vote back.

## How it uses netcore

- `sim.ts`: the rules, a `DeterministicSimulation` (integers only).
- `host.ts`: `NetServerV2` + `LockstepServerV2`, and the invites (connect tokens).
- `player.ts`: `NetClientV2` + `LockstepClientV2`, and reconnecting.
- `web.ts`, `web/`: the page. Its sounds are made in the browser from noise and tones; there are no audio files. Browsers cannot send UDP, so each player runs the client locally and the page talks to it on loopback only.

Not for strangers yet: no accounts, no matchmaking, and netcore has had AI review only, not an independent one.

## What it taught netcore

1. **A returning player can get someone else's slot.** `LockstepServer.join` gives the lowest free slot, so two players who dropped and returned in the other order swapped places. `join` now takes the slot, and `host.ts` passes the seat the invite names.
2. **Joining needs a backend or a stopgap.** Connect tokens are single-use, and netcore has no issuer service yet, so an invite carries eight of them.
3. **A host cannot join its own public address on many routers.** `redirected` in `sockets.ts` sends the host's client over loopback.
4. **A hostile server could hang a client.** Two States far apart in time made the lockstep client replay the whole gap in one call. Tidewall's review found it, and both clients now refuse the jump (erratum M2-E52).
5. **Player code needs a retry policy netcore does not supply.** A token is only spent once a server has seen it, so after a timeout Tidewall keeps it and tries the others first; dropping it locked a player out after a 50 s outage.
