# Tidewall

Build dikes on a tidal flat, shell your neighbours' dikes, then plug your own breaches before the tide comes in. Two or four seats; programs play the empty ones. It is netcore's first consumer: every match runs over wire v2 (encrypted UDP) and rollback lockstep.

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

Five rounds of: **Build** (30 s) > **Barrage** (15 s) > **The tide** (19 s, or 10 in Full Moon; the water moves after 5).

- Water enters any open ground it can reach sideways, up or down; diagonal gaps hold.
- Dry ground scores 1 per cell if you keep at least one lantern lit, plus 15 per lit lantern.
- Each round brings one mortar, and one more per lit lantern. Mortars survive water; a shell knocks one over for three and a half seconds.

Click or Space: act; hold it in the barrage to keep firing. Right-click, R or the wheel: turn the piece. F: swap it for the next one, shown on the left. E: place a mortar. Arrow keys move the cursor. M: sound on or off. H: hints on or off; they mark the one block that would keep a lantern dry, and where shells aimed at you will land.

1 to 6: choose a special weapon before the barrage; the same key again leaves it at home. Q: use it at the cursor.

### Full Moon

The match you get unless you ask for another. It adds five things:

- **The moon grows.** Points count x1, x1, x2, x2 and x3 in the five rounds, for everybody.
- **Timber and stone.** Blocks of four or five cells are timber: they burn, splinter when a shell lands beside them, and need dry ground. Blocks of one to three are stone: they do neither, and can be laid in standing water. A direct hit breaks both. The next block is always the other kind, so F is a choice between them.
- **Water cut off from the sea drains.** Close a ring late and what is inside still dries. What counts is what the sea can reach as the tide ends.
- **Each weapon once a match,** with two uses in that round. It is spent when the barrage begins, used or not. Rounds 1 and 2 are the Bronze Age, with its three weapons; round 3 brings the Age of Dikes and three more, and those you have not carried stay with you. If the one you want is gone or has not come yet, you get the first one left of the newest age.
- **A commander with one order.** Pick one in the lobby, or change with K until the first barrage or your first order. C gives the order, at the cursor. It comes back every round; for whoever leads, only when the moon changes.

| Commander | Order | A veteran's two forms |
|---|---|---|
| **Bricklayer** | **Loose stones**, while building or in the tide: four single stones on top of your blocks. A click lays one where your block does not fit, even in water. What is left at the end of the round is gone. | Six stones, or four that also fill craters |
| **Cinder** | **Volley**, in the barrage: up to six of your engines, loaded or not, each throw one extra stone into a spot of three by two. | The stones set timber alight, or land six in a line |
| **Dredge** | **Stone bank**, at any time in a round: five cells of stone rise in a line on your own ground after half a second, under fire or under water. | Seven cells, or five that also fill craters |
| **Magpie** | **Turncoats**, in the barrage: after half a second up to four loaded enemy engines within three cells of the cursor fire at their own nearest walls. One that fires first gets away. | Reaches five cells, or the crews also run off for three and a half seconds |
| **Heron** | **Cold light**, in the barrage or as the tide turns, until the water moves: after a second of light, one shot opens three cells in a line, through wet hides too. It needs one engine with its crew. | Five cells, or the middle one becomes a crater |

What an order will strike is outlined for everyone before it does. Right-click turns a volley, a bank and the light.

From round 3 every commander is a veteran. X changes the form until the first order fixes it for the match.

### Weapons

Bronze Age:

- **1, Fire pot:** lights the wall it hits and those touching it, and the fire goes on from there. Fire never crosses a corner, leaves stone alone, and dies when the tide starts to move.
- **2, Hornets:** drive off every crew within three cells for five and a half seconds. They break nothing.
- **3, Wet hides:** used on your own ground during the barrage. For five seconds the walls within three cells neither burn nor break.

Age of Dikes:

- **4, Heavy shell:** slow, breaks three by three, and leaves a crater nobody can build on until the tide goes out.
- **5, Skipping shot:** goes on from its landing to the next wall or mortar in line, five in all.
- **6, Pump:** used on your own ground during the tide. It keeps the water off nine by nine cells for five seconds, long enough to close a breach.

What is thrown needs a standing mortar but not a loaded one.

### One age

A, in the lobby or after a match, changes what is played, for everyone; after a match it goes back to the lobby. `--mode moon`, `--mode dikes` or `--mode bronze` starts with it.

**Age of Dikes** and **Bronze Age** stay in one age all match, with that age's three weapons (keys 1 to 3). Every point counts once, weapons come back each round (one use for the leader, two for everyone behind), all blocks are alike and need dry ground, and water that got in stays in. In the Bronze Age every wall burns.

### Any time

P: pause, or go on; anyone can do either. N: a new match, once everyone playing has pressed it (twice, unless this one is over). Pressing it again takes your vote back.

B: how well the programs play: **Calm**, **Rough** or **Storm**. It sets how fast their hands are and how often they slip. D: drums on or off.

What comes next, a third age, is in [ROADMAP.md](ROADMAP.md).

## Replays and watching

Every match you host, or play on this PC, is saved in `games/tidewall/replays/` when it ends (gitignored, about 20 KB). Between matches, T shows the last one. Any other:

```bash
node games/tidewall/main.ts replay path/to/file.twr
```

Space stops and plays, left and right jump 5 seconds, up and down change the speed, and the bar goes anywhere. A replay holds the inputs, not the pictures, so it plays only under the rules it was recorded with: after a change to `sim.ts` older ones are refused.

To let people watch a match live, host with `--watchers 2` and send each a `watch-N.txt`; they `join` with it like a player. They see everything about a second late and can touch nothing. To watch the rivals play each other:

```bash
node games/tidewall/main.ts show --seats 4
```

## Rivals

Click Change on a rival's card (or V, for the first) to change who plays that seat, or name them at the start: `--rivals heron,magpie`.

- **Bricklayer** mends the same rings all match. The gentlest, and the only one that plays inside the rules instead of at the controls.
- **Dredge** walls in all the ground it can, then doubles the walls outside.
- **Cinder** keeps small forts and never stops firing.
- **Magpie** silences your crews, then opens your walls.
- **Heron** goes for the leader, and keeps its one shot for late. In one age it silences your crews while they outnumber its own.

Each has its own order for the weapons, except Bricklayer, who carries none and gives no orders. The rest give their own.

All but Bricklayer hold your pieces, wait for your reload and join over the network like anyone else (`ai.ts`, `crew.ts`). They have no say in pausing or a new match, and a person with that seat's invite takes it over from them.

## How it uses netcore

- `sim.ts`: the rules, a `DeterministicSimulation` (integers only).
- `host.ts`: `NetServerV2` + `LockstepServerV2`, and the invites (connect tokens).
- `player.ts`: `NetClientV2` + `LockstepClientV2`, and reconnecting.
- `advice.ts`: finds the block that would stop a leak.
- `ai.ts`, `crew.ts`: the rivals, each a `Player` with a program at its controls.
- `feed.ts`: a match as one state and then everybody's inputs, checked by a hash as it goes. `replay.ts` and `store.ts` keep it in a file; `host.ts` sends it to each `Watcher` (`watcher.ts`) over wire v2's reliable channel.
- `connect.ts`: the connection a player or a watcher has, and its retries.
- `web.ts`, `screens.ts`, `web/`: the page, and what it can show. `web/water.ts` draws the ground, sea and light, `web/sprites.ts` all that stands on them or flies, each in one call to the graphics card; `web/render.ts` decides what goes where, and paints it all itself where there is no graphics card. `web/icons.ts` has the small drawings on the buttons, `web/portraits.ts` the commanders' faces and `web/voices.ts` decides what they say, and when. The sounds are made in the browser from noise and tones when the page opens; there are no audio files. Rain and shaking are left out when the system asks for less motion. Browsers cannot send UDP, so each player runs the client locally and the page talks to it on loopback only.

Not for strangers yet: no accounts, no matchmaking, and netcore has had AI review only, not an independent one.

## What it taught netcore

1. **A returning player can get someone else's slot.** `LockstepServer.join` gives the lowest free slot, so two players who dropped and returned in the other order swapped places. `join` now takes the slot, and `host.ts` passes the seat the invite names.
2. **Joining needs a backend or a stopgap.** Connect tokens are single-use, and netcore has no issuer service yet, so an invite carries eight of them.
3. **A host cannot join its own public address on many routers.** `redirected` in `sockets.ts` sends the host's client over loopback.
4. **A hostile server could hang a client.** Two States far apart in time made the lockstep client replay the whole gap in one call. Tidewall's review found it, and both clients now refuse the jump (erratum M2-E52).
5. **Lockstep has no place for an onlooker.** Everyone who joins holds a slot. Tidewall sends its watchers a feed of its own beside the match, which needed nothing new in the protocol.
6. **A closing socket dropped the goodbye.** `udp.ts` closed before Node had handed over the last datagram, so a player who left kept their seat until the timeout. It now waits for it.
7. **Player code needs a retry policy netcore does not supply.** A token is only spent once a server has seen it, so after a timeout Tidewall keeps it and tries the others first; dropping it locked a player out after a 50 s outage.
