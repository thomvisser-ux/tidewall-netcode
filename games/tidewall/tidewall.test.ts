import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ByteReader, ByteWriter, ProtocolError } from '../../ts/src/core/bytes.ts';
import { hashState } from '../../ts/src/lockstep/server.ts';
import { SimNetwork, type LinkConditions } from '../../ts/src/net/simulated.ts';
import { osEntropy } from '../../ts/src/security/entropy.ts';
import { GameError } from './errors.ts';
import { encodeStateV2 } from '../../ts/src/lockstep/wire-v2.ts';
import { Host, MAX_STATE_BYTES, SIM_ID } from './host.ts';
import { Player } from './player.ts';
import { Cell, H, MAX_MORTARS, PHASE_TICKS, Phase, W, at, canPlace, fullTide, pieceCells, territories, tideSim, type TideInput, type TideState } from './sim.ts';
import { Cues, isNewMatch, seaLevel } from './web/cues.ts';
import { REPEAT_MS, Trigger } from './web/trigger.ts';
import { viewOf } from './view.ts';
import { parseCommand } from './web.ts';

const bot = tideSim.neutralInput;
const seated: TideInput = { human: true, x: 1, y: 1, act: 0, rotate: 0, mortar: 0, again: 0, pause: 0 };

function bytesOf(s: TideState): Uint8Array {
  const w = new ByteWriter();
  tideSim.serialize(s, w);
  return w.finish();
}

/** Runs seat 0 as a human holding one input against bots until `phase` begins. */
function until(s: TideState, phase: Phase, input: TideInput): number {
  let tick = 0;
  while (s.phase !== phase) {
    tideSim.step(s, [input, ...Array.from({ length: s.players.length - 1 }, () => bot)], tick);
    assert.ok(++tick < 20_000, 'the phase never came');
  }
  return tick;
}

test('a closed ring keeps its lantern dry, and one missing block floods it', () => {
  const s = tideSim.create(1, 2);
  const [x, y] = territories(2)[0]!.lanterns[0]!;
  assert.equal(fullTide(s)[at(x, y)], 0);
  s.cells[at(x + 2, y)] = Cell.Mud;
  assert.equal(fullTide(s)[at(x, y)], 1);
});

test('every seat starts with one dry lantern, for both maps', () => {
  for (const seats of [2, 4]) {
    const water = fullTide(tideSim.create(3, seats));
    for (const t of territories(seats)) assert.equal(t.lanterns.filter(([x, y]) => water[at(x, y)] === 0).length, 1);
  }
});

test('a piece needs its own open mud: not a wall, the sea, or another territory', () => {
  const s = tideSim.create(1, 2);
  const t = territories(2)[0]!;
  assert.ok(canPlace(s, 0, [[t.x0, t.y0]]));
  assert.ok(!canPlace(s, 1, [[t.x0, t.y0]]));
  assert.ok(!canPlace(s, 0, [[t.x0 - 1, t.y0]]));
  assert.ok(!canPlace(s, 0, [[t.lanterns[0]![0] + 2, t.lanterns[0]![1]]]));
  assert.deepEqual(pieceCells(3, 1, 10, 10), [[10, 10], [10, 11], [9, 10]]);
});

test('a repeated input repeats no press, and a merged one loses none', () => {
  const s = tideSim.create(1, 2);
  tideSim.step(s, [seated, bot], 0);
  assert.equal(s.players[0]!.ready, false); // taking a seat is not a press
  const pressed = { ...seated, act: 1 };
  for (let i = 1; i < 4; i++) tideSim.step(s, [pressed, bot], i);
  assert.equal(s.phase, Phase.Build);
  const walls = (): number => s.cells.slice(at(0, 2), at(0, 4)).filter((c) => c === Cell.Wall).length;
  assert.equal(walls(), 0);
  s.players[0]!.piece = s.players[0]!.next = 0;
  const far = { ...pressed, x: 3, y: 3, act: 2 };
  for (let i = 4; i < 8; i++) tideSim.step(s, [far, bot], i);
  assert.equal(walls(), 1);
});

test('mortars, shells and the tide: a full match between bots ends, scores, and starts again', () => {
  for (const seats of [2, 4]) {
    const s = tideSim.create(9, seats);
    let tick = until(s, Phase.Build, readyAfterSeat(s));
    let shots = 0;
    while (s.phase !== Phase.Over) {
      tideSim.step(s, Array.from({ length: seats }, () => bot), tick++);
      shots += s.blasts.filter((b) => b.left === 8).length;
      assert.ok(tick < 20_000);
    }
    assert.ok(shots > 20, `${shots} shells landed`);
    assert.ok(s.players.every((p) => p.score > 0));
    for (let i = 0; i <= PHASE_TICKS[Phase.Over]; i++) tideSim.step(s, Array.from({ length: seats }, () => bot), tick++);
    assert.equal(s.phase, Phase.Lobby);
    assert.ok(s.players.every((p) => p.score === 0));
  }
});

/** Seats a human in the state, and returns the input that then says "ready". */
function readyAfterSeat(s: TideState): TideInput {
  tideSim.step(s, [seated, ...Array.from({ length: s.players.length - 1 }, () => bot)], 0);
  return { ...seated, act: 1 };
}

test('the tide warns before it rises', () => {
  const s = tideSim.create(9, 2);
  const input = readyAfterSeat(s);
  let tick = until(s, Phase.Tide, input);
  const wet = (): number => s.water.reduce((a, b) => a + b, 0);
  for (let i = 0; i < 99; i++) tideSim.step(s, [input, bot], tick++);
  assert.equal(wet(), 0);
  for (let i = 0; i < 10; i++) tideSim.step(s, [input, bot], tick++);
  assert.ok(wet() > 0);
});

test('state round-trips at every tick of a match, and the copy plays on identically', () => {
  const s = tideSim.create(5, 4);
  const ready = readyAfterSeat(s);
  let copy = tideSim.deserialize(new ByteReader(bytesOf(s)));
  for (let tick = 1; tick < 2600; tick++) {
    for (const x of [s, copy]) tideSim.step(x, [ready, bot, bot, bot], tick);
    const bytes = bytesOf(s);
    assert.deepEqual(bytesOf(copy), bytes, `tick ${tick}`);
    copy = tideSim.deserialize(new ByteReader(bytes));
  }
});

test('the largest state fits the connection', () => {
  const s = tideSim.create(1, 4);
  for (let i = 0; i < W * H; i++) s.cells[i] = 1 + (i % 2);
  const [m, b] = [{ owner: 3, x: 43, y: 27, reload: 40 }, { x: 43, y: 27, left: 8 }];
  s.mortars = Array.from({ length: 4 * MAX_MORTARS }, () => m);
  s.shells = Array.from({ length: 4 * MAX_MORTARS }, () => ({ owner: 3, fx: 1, fy: 1, tx: 9, ty: 9, left: 9, total: 9 }));
  s.blasts = Array.from({ length: 4 * MAX_MORTARS }, () => b);
  assert.ok(bytesOf(s).length + 256 < MAX_STATE_BYTES);
});

test('hostile bytes: only ProtocolError escapes the decoders', () => {
  const good = bytesOf(tideSim.create(2, 4));
  let refused = 0;
  let seed = 12345;
  const rand = (n: number): number => (seed = (Math.imul(seed, 1103515245) + 12345) >>> 0) % n;
  for (let i = 0; i < 20_000; i++) {
    const bytes = good.slice(0, rand(4) === 0 ? rand(good.length) : good.length);
    for (let k = rand(4); k >= 0 && bytes.length > 0; k--) bytes[rand(bytes.length)] = rand(256);
    for (const decode of [tideSim.deserialize, tideSim.input.decode]) {
      try {
        decode(new ByteReader(bytes));
      } catch (e) {
        assert.ok(e instanceof ProtocolError, String(e));
        refused++;
      }
    }
  }
  assert.ok(refused > 1000);
});

test('hostile states: a state the decoder accepts can be played on and sent again', () => {
  const base = tideSim.create(9, 2);
  let tick = until(base, Phase.Barrage, readyAfterSeat(base));
  for (let i = 0; i < 40; i++) tideSim.step(base, [seated, bot], tick++);
  const states: TideState[] = [structuredClone(base), structuredClone(base)];
  Object.assign(states[0]!, { phase: Phase.Tide, left: 1 });
  let seed = 99;
  const rand = (n: number): number => (seed = (Math.imul(seed, 1103515245) + 12345) >>> 0) % n;
  let played = 0;
  for (let i = 0; i < 6000; i++) {
    const bytes = bytesOf(states[i % 2]!);
    for (let k = 1 + rand(2); k > 0; k--) bytes[bytes.length - 1 - rand(rand(2) === 0 ? 200 : bytes.length)] = rand(256);
    try {
      const s = tideSim.deserialize(new ByteReader(bytes));
      for (let t = 0; t < 12; t++) tideSim.step(s, s.players.map(() => ({ ...seated, act: t & 15, mortar: t & 15, again: (t >> 1) & 3, pause: (t >> 2) & 3 })), t);
      tideSim.deserialize(new ByteReader(bytesOf(s)));
      played++;
    } catch (e) {
      assert.ok(e instanceof ProtocolError, String(e));
    }
  }
  assert.ok(played > 200, `${played} played on`);
  for (const [field, value] of [['score', 0xffffffff], ['gain', 0xffffffff]] as const) {
    const s = structuredClone(base);
    s.players[0]![field] = value;
    assert.throws(() => tideSim.deserialize(new ByteReader(bytesOf(s))), ProtocolError);
  }
  const s = structuredClone(base);
  s.blasts = Array.from({ length: 255 }, () => ({ x: 1, y: 1, left: 8 }));
  assert.throws(() => tideSim.deserialize(new ByteReader(bytesOf(s))), ProtocolError);
});

test('late inputs that share a tick keep the place of the press', () => {
  const press = { ...seated, x: 5, act: 1 };
  assert.deepEqual(tideSim.mergeInputs!(press, { ...press, x: 9 }), press);
  assert.equal(tideSim.mergeInputs!(press, { ...press, x: 9, act: 2 }).x, 9);
  assert.equal(tideSim.mergeInputs!(bot, press), press);
});

test("the page's commands are checked", () => {
  assert.deepEqual(parseCommand('{"x":3,"y":4,"press":"act"}'), { x: 3, y: 4, press: 'act' });
  assert.deepEqual(parseCommand('{"x":3,"y":4}'), { x: 3, y: 4 });
  for (const bad of ['', 'null', '[]', '{"x":1.5,"y":0}', '{"x":44,"y":0}', '{"x":-1,"y":0}', '{"x":1,"y":1,"press":"constructor"}']) assert.equal(parseCommand(bad), null, bad);
});

test('a held button repeats only while a mortar is loaded, and stops on release', () => {
  const t = new Trigger();
  assert.equal(t.poll(1000, true), false);
  t.press(0);
  const shots = (from: number, to: number, ready: boolean): number => {
    let n = 0;
    for (let now = from; now < to; now += 25) if (t.poll(now, ready)) n++;
    return n;
  };
  assert.equal(shots(0, 200, true), 0); // a plain click is one shot
  assert.equal(shots(200, 200 + 5 * REPEAT_MS, true), 5);
  assert.equal(shots(1000, 2000, false), 0);
  assert.equal(shots(2000, 2025, true), 1); // reloaded: fires at once
  t.release();
  assert.equal(shots(2025, 4000, true), 0);
});

test('a whole match is heard: every kind of cue, once per event', () => {
  const s = tideSim.create(9, 2);
  const look = () => viewOf({ status: '', attempts: 1, game: { state: structuredClone(s), stats: {}, slot: 0, localTick: 0 } } as unknown as Player).game!;
  const owner = (x: number): number => (x >= 24 ? 1 : 0);
  const cues = new Cues();
  const heard = new Map<string, number>();
  let shots = 0;
  assert.deepEqual(cues.next(look(), 0, owner, 0), []);
  const input = readyAfterSeat(s);
  for (let tick = 1; s.phase !== Phase.Over || s.left > 100; tick++) {
    const before = s.shells.length;
    tideSim.step(s, [tick < 40 ? input : bot, bot], tick);
    if (s.phase === Phase.Barrage) shots += Math.max(0, s.shells.length - before);
    for (const c of cues.next(look(), 0, owner, tick * 50)) {
      heard.set(c.kind, (heard.get(c.kind) ?? 0) + 1);
      assert.ok(Math.abs(c.pan) <= 1);
    }
    assert.ok(tick < 20_000);
  }
  for (const kind of ['build', 'mortar', 'fire', 'blast', 'drowned']) assert.ok((heard.get(kind) ?? 0) > 0, `${kind} was never heard`);
  assert.deepEqual(['phase-build', 'phase-barrage', 'phase-tide'].map((k) => heard.get(k)), [5, 5, 5]);
  assert.equal((heard.get('scored') ?? 0) + (heard.get('scoreless') ?? 0), 5);
  assert.equal((heard.get('won') ?? 0) + (heard.get('lost') ?? 0), 1);
  assert.equal(heard.get('tick'), 5 * 3 * 5);
  assert.ok(heard.get('fire')! >= shots * 0.8, `${heard.get('fire')} heard of ${shots}`);
});

test('a prediction undone and redone is heard once, and the tide is louder than low water', () => {
  const s = tideSim.create(9, 2);
  const input = readyAfterSeat(s);
  const tick = until(s, Phase.Barrage, input);
  const look = () => viewOf({ status: '', attempts: 1, game: { state: structuredClone(s), stats: {}, slot: 0, localTick: tick } } as unknown as Player).game!;
  const cues = new Cues();
  const quiet = look();
  s.shells.push({ owner: 0, fx: 5, fy: 5, tx: 30, ty: 9, left: 9, total: 20 });
  const shot = look();
  const kinds = [quiet, shot, quiet, shot].map((g, i) => cues.next(g, 0, () => 1, i * 50).map((c) => c.kind));
  assert.deepEqual(kinds, [[], ['fire'], [], []]);
  assert.ok(seaLevel({ ...quiet, phase: Phase.Tide, water: '1'.repeat(W * H) }) > seaLevel(quiet));
});

test('a paused match stands still, spends no press, and goes on where it stopped', () => {
  const s = tideSim.create(9, 2);
  const ready = readyAfterSeat(s);
  let tick = until(s, Phase.Barrage, ready);
  tideSim.step(s, [{ ...ready, x: 30, y: 9, act: 2 }, bot], tick++);
  assert.equal(s.shells.length > 0, true);
  const stop = { ...ready, x: 30, y: 9, act: 2, pause: 1 };
  tideSim.step(s, [stop, bot], tick++);
  const board = (): unknown => structuredClone([s.rng, s.phase, s.left, s.cells, s.water, s.mortars, s.shells, s.blasts]);
  const before = board();
  for (let i = 0; i < 1000; i++) tideSim.step(s, [{ ...stop, act: 2 + Math.min(i, 6) }, bot], tick++);
  assert.deepEqual(board(), before);
  const shells = s.shells.length;
  tideSim.step(s, [{ ...stop, act: 8, pause: 2 }, bot], tick++);
  assert.equal(s.paused, false);
  assert.ok(s.shells.length <= shells, 'a press made while stopped fired later');
  assert.notDeepEqual(board(), before);
});

test('a new match needs everyone who is playing, and can be asked for at any time', () => {
  for (const phase of [Phase.Build, Phase.Barrage, Phase.Tide, Phase.Result, Phase.Over]) {
    const s = tideSim.create(9, 4);
    const go = (a: TideInput, b: TideInput): void => tideSim.step(s, [a, b, bot, bot], tick++);
    let tick = 0;
    go(seated, seated);
    const a = { ...seated, act: 1 };
    while (s.phase !== phase) go(a, a);
    go(a, a);
    go({ ...a, again: 1 }, a);
    assert.equal(s.phase, phase);
    assert.deepEqual(s.players.map((p) => p.wantsNew), [true, false, false, false]);
    go({ ...a, again: 2 }, a); // taken back
    go({ ...a, again: 2 }, { ...a, again: 1 });
    assert.equal(s.phase, phase);
    if (phase !== Phase.Over) go({ ...a, again: 2, pause: 1 }, { ...a, again: 1 });
    go({ ...a, again: 3 }, { ...a, again: 1 });
    assert.deepEqual([s.phase, s.left, s.round, s.paused], [Phase.Build, PHASE_TICKS[Phase.Build], 1, false]);
    assert.ok(s.players.every((p) => p.score === 0 && !p.wantsNew));
    assert.deepEqual(s.players.map((p) => p.human), [true, true, false, false]);
    for (let i = 0; i < 20; i++) go({ ...a, again: 3 }, { ...a, again: 1 });
    assert.equal(s.left, PHASE_TICKS[Phase.Build] - 20, 'the same presses started another match');
  }
});

test('a player who drops out has not agreed to a new match', () => {
  const s = tideSim.create(9, 2);
  tideSim.step(s, [seated, seated], 0);
  const a = { ...seated, act: 1 };
  for (let t = 1; t < 50; t++) tideSim.step(s, [a, a], t);
  tideSim.step(s, [{ ...a, again: 1 }, a], 50);
  const left = s.left;
  for (let t = 0; t < 10; t++) tideSim.step(s, [{ ...a, again: 1 }, bot], 51 + t);
  assert.equal(s.left, left - 10);
});

test('the page tells a new match from the old one played on, and hears no building in it', () => {
  const s = tideSim.create(9, 2);
  const input = readyAfterSeat(s);
  const look = () => viewOf({ status: '', attempts: 1, game: { state: structuredClone(s), stats: {}, slot: 0, localTick: 0 } } as unknown as Player).game!;
  let last = look();
  let tick = 1;
  for (; s.phase !== Phase.Over; tick++) {
    tideSim.step(s, [input, bot], tick);
    const game = look();
    assert.ok(!isNewMatch(last, game), `tick ${tick}`);
    last = game;
  }
  const cues = new Cues();
  cues.next(last, 0, () => 0, 0);
  tideSim.step(s, [{ ...input, again: 1 }, bot], tick++);
  assert.ok(isNewMatch(last, look()));
  assert.deepEqual(cues.next(look(), 0, () => 0, 1000).map((c) => c.kind), ['phase-build']);
  for (let i = 0; i < 200; i++) tideSim.step(s, [{ ...input, again: 1 }, bot], tick++);
  const old = look();
  tideSim.step(s, [{ ...input, again: 2 }, bot], tick++);
  tideSim.step(s, [{ ...input, again: 3 }, bot], tick++);
  assert.ok(isNewMatch(old, look()));
  assert.ok(!isNewMatch({ ...old, phase: Phase.Barrage, seconds: 15 }, { ...old, seconds: 1 }), 'a step back over a phase end');
});

const SERVER = '10.0.0.1:5000';

function match(seats: 2 | 4, links: Partial<LinkConditions>[]) {
  const net = new SimNetwork(7);
  const clock = { now: () => net.now, entropy: osEntropy };
  const host = new Host({ ...clock, socket: net.createSocket(SERVER), address: SERVER, seats, seed: 4, unixNow: () => 1_000_000 + net.now });
  let ports = 4000;
  const players = links.map((link, i) => new Player({ ...clock, invite: host.invite(i), openSocket: async () => net.createSocket(`10.0.1.${i + 1}:${ports++}`, link) }));
  const run = async (ms: number, live = players): Promise<void> => {
    for (let t = 0; t < ms; t += 5) {
      net.advance(5);
      host.update();
      for (const p of live) p.update();
      await Promise.resolve();
    }
  };
  return { net, host, players, run };
}

test('over the network: a bad link plays the same match, and the good one never waits', async () => {
  const { net, host, players, run } = match(2, [{ latencyMs: 15 }, { latencyMs: 180, jitterMs: 40, loss: 0.1 }]);
  await Promise.all(players.map((p) => p.connect()));
  await run(3000);
  assert.deepEqual(players.map((p) => p.game!.slot), [0, 1]);
  for (const p of players) p.command({ x: 5, y: 5, press: 'act' });
  await run(1500);
  assert.equal(host.game.authoritativeState.phase, Phase.Build);
  for (let i = 0; i < 40; i++) {
    players[0]!.command({ x: 2 + (i % 18), y: 3 + (i % 20), press: i % 4 === 0 ? 'rotate' : 'act' });
    players[1]!.command({ x: 24 + (i % 18), y: 3 + (i % 20), press: 'act' });
    await run(300);
  }
  assert.ok(Math.abs(host.game.headTick - net.now / 50) < 4, 'the match kept its own time');
  await run(50_000);
  for (const p of players) p.command({ x: 1, y: 1 });
  net.setConditions('10.0.1.2:4001', { latencyMs: 0, jitterMs: 0, loss: 0 });
  await run(4000);
  for (const [i, p] of players.entries()) {
    assert.equal(p.attempts, 1);
    assert.equal(host.game.playerStats(i + 1)!.desyncs, 0);
    assert.ok(host.game.headTick - p.game!.confirmedTick <= 2);
  }
  assert.ok(players[1]!.game!.stats.maxRollbackDepth > players[0]!.game!.stats.maxRollbackDepth);
  const [a, b] = players.map((p) => p.game!);
  assert.equal(a!.confirmedTick, b!.confirmedTick);
  assert.equal(hashState(tideSim, a!.confirmedState!), hashState(tideSim, b!.confirmedState!));
});

test('over a bad link, both players pause, go on and start again together', async () => {
  const { host, players, run } = match(2, [{ latencyMs: 15 }, { latencyMs: 120, jitterMs: 30, loss: 0.1 }]);
  const [p1, p2] = players as [Player, Player];
  await Promise.all(players.map((p) => p.connect()));
  await run(3000);
  for (const p of players) p.command({ x: 5, y: 5, press: 'act' });
  await run(3000);
  const s = (): TideState => host.game.authoritativeState;
  p2.command({ x: 5, y: 5, press: 'pause' });
  await run(1500);
  const { left } = s();
  await run(5000);
  assert.deepEqual([s().paused, s().left], [true, left]);
  p1.command({ x: 5, y: 5, press: 'pause' });
  await run(1500);
  assert.ok(!s().paused && s().left < left);
  await run(3000);
  p1.command({ x: 5, y: 5, press: 'again' });
  await run(1500);
  const before = s().left;
  p2.command({ x: 5, y: 5, press: 'again' });
  await run(1500);
  assert.ok(s().phase === Phase.Build && s().left > before);
  for (const i of [1, 2]) assert.equal(host.game.playerStats(i)!.desyncs, 0);
});

test('players who drop and return in the other order get their own seats back', async () => {
  const { host, players, run } = match(4, [{}, {}, {}]);
  await Promise.all(players.map((p) => p.connect()));
  await run(500);
  const [p1, p2, p3] = players as [Player, Player, Player];
  for (const p of [p1, p2]) p.net!.disconnect();
  await run(200, [p3]);
  assert.deepEqual(host.game.authoritativeState.players.map((p) => p.human), [false, false, true, false]);
  await run(1500, [p2, p3]);
  await run(1500);
  assert.deepEqual(players.map((p) => p.game!.slot), [0, 1, 2]);
  assert.deepEqual(host.game.authoritativeState.players.map((p) => p.human), [true, true, true, false]);
});

test('a host whose State disagrees with itself about the seats is left, not crashed on', async () => {
  const { players, run } = match(2, [{}]);
  const [p] = players as [Player];
  await p.connect();
  await run(500);
  const state = { reason: 0, epoch: 0, simId: SIM_ID, slot: 0, playerCount: 4, tickRate: 20, hashInterval: 20, tick: 5, lastInputs: [bot, bot, bot, bot], state: tideSim.create(1, 2) };
  p.net!.onMessage!(encodeStateV2(tideSim, state), true);
  assert.match(p.status, /protocol_violation/);
});

test('a long outage does not use the invite up', async () => {
  const link = { loss: 0 };
  const { players, run, net, host } = match(2, [link]);
  const [p] = players as [Player];
  await p.connect();
  await run(500);
  link.loss = 1; // every later socket
  net.setConditions('10.0.1.1:4000', { loss: 1 });
  await run(120_000);
  assert.ok(p.attempts > 9);
  link.loss = 0;
  await run(12_000);
  assert.equal(p.status, 'connected');
  assert.equal(host.game.authoritativeState.players[0]!.human, true);
});

test('a second copy on the same invite takes the seat, and the first stops', async () => {
  const { net, host, players, run } = match(2, [{}]);
  const [first] = players as [Player];
  const invite = host.invite(0);
  await first.connect();
  await run(500);
  const second = new Player({ now: () => net.now, entropy: osEntropy, invite, openSocket: async () => net.createSocket('10.0.9.9:1') });
  await second.connect();
  await run(20_000, [first, second]);
  assert.match(first.status, /taken over/);
  assert.equal(first.attempts, 1);
  assert.equal(second.status, 'connected');
});

test('a press right after taking a seat over counts', async () => {
  for (let k = 0; k < 12; k++) {
    const { net, host, players, run } = match(2, [{ latencyMs: 60, jitterMs: 30 }]);
    const [first] = players as [Player];
    const invite = host.invite(0);
    await first.connect();
    await run(1000 + k * 7);
    let ports = 1;
    const second = new Player({ now: () => net.now, entropy: osEntropy, invite, openSocket: async () => net.createSocket(`10.0.9.9:${ports++}`, { latencyMs: 60, jitterMs: 30, loss: 0.2 }) });
    await second.connect();
    let pressed = false;
    for (let i = 0; i < 800; i++) {
      await run(5, [second]);
      const seated = Reflect.get(second, 'seated') as boolean;
      if (!pressed && seated) second.command({ x: 5, y: 5, press: 'act' });
      pressed ||= seated;
    }
    assert.ok(pressed);
    assert.equal(host.game.authoritativeState.phase, Phase.Build, `run ${k}`);
  }
});

test('a port that will not open is retried, not thrown', async () => {
  const net = new SimNetwork(1);
  const { host } = match(2, []);
  let fails = 2;
  const p = new Player({ now: () => net.now, entropy: osEntropy, invite: host.invite(0), openSocket: () => (fails-- > 0 ? Promise.reject(new Error('no port')) : Promise.resolve(net.createSocket('10.0.1.1:1'))) });
  await p.connect();
  for (let t = 0; t < 2500; t += 5) {
    net.advance(5);
    p.update();
    await Promise.resolve();
    await Promise.resolve();
  }
  assert.equal(p.attempts, 3);
  assert.equal(p.net!.state !== 'disconnected', true);
});

test('presses made before the match has seated the player are dropped, and the next one counts', async () => {
  const { host, players, run } = match(2, [{ latencyMs: 60 }]);
  const [p] = players as [Player];
  for (let i = 0; i < 5; i++) p.command({ x: 5, y: 5, press: 'act' });
  await p.connect();
  await run(2000);
  assert.equal(host.game.authoritativeState.phase, Phase.Lobby);
  p.command({ x: 5, y: 5, press: 'act' });
  await run(1000);
  assert.equal(host.game.authoritativeState.phase, Phase.Build);
});

test('a damaged invite is refused with a code', () => {
  const { host } = match(2, []);
  const zeroKey = (invite: string): string => {
    const [prefix, address, token] = invite.split('\n');
    const bytes = Buffer.from(token!, 'base64url');
    bytes.fill(0, bytes.length - 32); // K_tok is the last field
    return [prefix, address, token, bytes.toString('base64url')].join('\n');
  };
  const make = (invite: string) => () => new Player({ invite, now: () => 0, entropy: osEntropy, openSocket: () => Promise.reject(new Error('unused')) });
  for (const bad of ['', 'hello', host.invite(0).slice(0, -20), host.invite(0).replace(SERVER, '10.0.0.2:5000'), host.invite(0).replace(SERVER, 'nowhere'), zeroKey(host.invite(0))]) assert.throws(make(bad), (e) => e instanceof GameError && e.code === 'bad_invite');
});
