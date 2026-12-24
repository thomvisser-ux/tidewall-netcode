import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ByteReader, ByteWriter, ProtocolError } from '../../ts/src/core/bytes.ts';
import { hashState } from '../../ts/src/lockstep/server.ts';
import { SimNetwork, type LinkConditions } from '../../ts/src/net/simulated.ts';
import { osEntropy } from '../../ts/src/security/entropy.ts';
import { plugs } from './advice.ts';
import { RIVALS, Rival } from './ai.ts';
import { Crew } from './crew.ts';
import { GameError } from './errors.ts';
import { encodeStateV2 } from '../../ts/src/lockstep/wire-v2.ts';
import { Host, MAX_STATE_BYTES, SIM_ID } from './host.ts';
import { CHIEFS, FORMS, PICKS, Player, pressed } from './player.ts';
import { ARMS, BOTS, BURN_TICKS, Cell, Chief, Era, H, HIDES_TICKS, HORNETS_TICKS, KNOCKED_TICKS, LANTERN_POINTS, LIGHT_TICKS, MAX_MORTARS, MODES, MORE_SINGLES, MOON, Mode, NOTHING, PHASE_TICKS, PIECES, PUMP_RADIUS, PUMP_TICKS, Phase, ROUNDS, SINGLES, Special, WARN_TICKS, W, at, canPlace, carried, create, volleyCells, eraOf, fullTide, isStone, offered, phaseTicks, pieceCells, risesAt, specialHits, step, territories, tideSim, type TideInput, type TideState } from './sim.ts';
import { Cues, isNewMatch, seaLevel } from './web/cues.ts';
import { ARM_ICONS, ORDER_ICONS } from './web/icons.ts';
import { PORTRAITS } from './web/portraits.ts';
import { REPEAT_MS, Trigger } from './web/trigger.ts';
import { Voices, faceOf, ordersGiven } from './web/voices.ts';
import { gameView, viewOf } from './view.ts';
import { ARMS as ARM_NAMES, CHIEFS as CHIEF_NAMES, MODES as MODE_NAMES, PERSONAS } from './web/names.ts';
import { parseCommand, parseSeating } from './web.ts';

const bot = tideSim.neutralInput;
const seated: TideInput = { human: true, x: 1, y: 1, act: 0, rotate: 0, mortar: 0, again: 0, pause: 0, level: 0, swap: 0, special: 0, pick: 0, mode: 0, chief: 0, form: 0, order: 0, persona: 0 };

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

test('a swap trades the piece in hand for the next, once a press, and only while building', () => {
  const s = tideSim.create(1, 2);
  tideSim.step(s, [seated, bot], 0);
  const p = s.players[0]!;
  const swapped = { ...seated, swap: 1 };
  [p.piece, p.next, p.turn] = [2, 5, 3];
  tideSim.step(s, [swapped, bot], 1);
  assert.deepEqual([p.piece, p.next], [2, 5]); // the lobby
  s.phase = Phase.Build;
  s.left = 100;
  tideSim.step(s, [{ ...seated, swap: 2 }, bot], 2);
  tideSim.step(s, [{ ...seated, swap: 2 }, bot], 3);
  assert.deepEqual([p.piece, p.next, p.turn], [5, 2, 0]);
  tideSim.step(s, [{ ...seated, swap: 0 }, bot], 4); // two presses in one tick: there and back
  assert.deepEqual([p.piece, p.next], [5, 2]);
});

/** A weapon's place among ARMS, which is how a player asks for it. */
const arm = (special: (typeof ARMS)[number]): number => ARMS.indexOf(special);

/** Two people in a barrage, or whatever phase is asked for, with nothing in the air; the first carries `special`. */
function facing(phase: Phase, special: (typeof ARMS)[number], mode: number = Mode.Dikes, round = 1): { s: TideState; go: (change?: Partial<TideInput>, ticks?: number) => void } {
  const s = Object.assign(create(1, 2, mode), { round });
  let input = { ...seated, pick: arm(special) };
  let tick = 0;
  const go = (change: Partial<TideInput> = {}, ticks = 1): void => {
    input = { ...input, ...change };
    for (let i = 0; i < ticks; i++) tideSim.step(s, [input, seated], tick++);
  };
  go();
  go(); // the first input only takes the seat
  assert.equal(carried(s, 0), special);
  Object.assign(s, { phase, left: PHASE_TICKS[phase] });
  return { s, go };
}

test('a heavy shell breaks three by three and leaves a crater that holds nothing until the ebb', () => {
  const { s, go } = facing(Phase.Barrage, Special.Heavy);
  const [x, y] = [30, 10];
  for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++) s.cells[at(x + dx, y + dy)] = Cell.Wall;
  go({ x, y, special: 1 }, 60);
  let left = 0;
  for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++) if (s.cells[at(x + dx, y + dy)] === Cell.Wall) left++;
  assert.equal(left, 25 - 9);
  assert.equal(s.cells[at(x, y)], Cell.Crater);
  assert.ok(!canPlace(s, 1, [[x, y]]));
  assert.ok(canPlace(s, 1, [[x + 1, y]]));
  assert.ok(s.mortars.every((m) => m.reload === 0), 'it costs no mortar its load');
  Object.assign(s, { phase: Phase.Result, left: 1 });
  go();
  assert.equal(s.cells[at(x, y)], Cell.Mud);
});

test('a skipping shot goes on from wall to wall, in a line, five in all and never off that ground', () => {
  const { s, go } = facing(Phase.Barrage, Special.Skip);
  const y = 5;
  const row = [26, 28, 29, 33, 35, 37, 39];
  for (const x of row) s.cells[at(x, y)] = Cell.Wall;
  const told = specialHits(s, 0, Special.Skip, 26, y);
  go({ x: 26, y, special: 1 }, 80);
  assert.deepEqual(row.filter((x) => s.cells[at(x, y)] !== Cell.Wall), [26, 28, 29, 33, 35]);
  assert.deepEqual(told, [26, 28, 29, 33, 35].map((x) => at(x, y)), 'the page is told the truth beforehand');
  assert.equal(s.shells.length, 0);
});

test('a pump holds the tide off its own ground only, long enough to wall it in, and then no longer', () => {
  const { s, go } = facing(Phase.Tide, Special.Pump);
  s.left = 200;
  for (let i = 0; i < W * H; i++) if (s.cells[i] !== Cell.Sea && s.cells[i] !== Cell.Wall) s.water[i] = 1;
  const [x, y] = territories(2)[0]!.lanterns[1]!;
  go({ x: 30, y: 20, special: 1 });
  assert.equal(s.pumps.length, 0, 'not on another player\'s ground');
  go({ x, y, special: 2 }, 10);
  assert.equal(s.players[0]!.charges, 0);
  assert.equal(s.water[at(x, y)], 0);
  assert.equal(s.water[at(x + PUMP_RADIUS, y)], 0);
  assert.equal(s.water[at(x + PUMP_RADIUS + 1, y)], 1);
  assert.ok(canPlace(s, 0, [[x + 1, y]]));
  go({}, PUMP_TICKS + 60);
  assert.equal(s.water[at(x, y)], 1);
});

test('the special weapon in a match of one age: settled before the barrage, once for the leader and twice for the rest', () => {
  const { s, go } = facing(Phase.Barrage, Special.Heavy);
  const me = s.players[0]!;
  go({ pick: arm(Special.Pump) }, 3);
  assert.equal(me.pick, arm(Special.Heavy));
  go({ x: 5, y: 5, special: 1 }, 2);
  assert.equal(me.charges, 1, 'nothing is spent on a shot at your own ground');
  go({ x: 30, y: 10, special: 2 }, 2);
  go({ special: 3 }, 2);
  assert.deepEqual([me.charges, s.shells.length], [0, 1]);
  s.players[1]!.score = 50;
  Object.assign(s, { phase: Phase.Result, left: 1 });
  go({}, 2);
  assert.deepEqual(s.players.map((p) => p.charges), [2, 1]);
  assert.equal(me.pick, arm(Special.Pump));
});

test('fire goes along a wooden wall and not across a corner, and dies when the tide moves', () => {
  const [y, far] = [5, 41];
  let burnt = 0;
  for (let seed = 0; seed < 12; seed++) {
    const { s, go } = facing(Phase.Barrage, Special.Pot, Mode.Bronze);
    s.rng = tideSim.create(seed, 2).rng;
    for (let x = 26; x <= far; x++) s.cells[at(x, y)] = Cell.Wall;
    for (let x = 26; x <= far; x++) s.cells[at(x, y + 2)] = Cell.Wall; // apart: never touched
    s.cells[at(25, y + 1)] = Cell.Wall; // meets the end of both walls at a corner only
    go({ x: 26, y, special: 1 }, 299);
    const row = (at_: number): number => Array.from({ length: far - 25 }, (_, k) => s.cells[at(26 + k, at_)]).filter((c) => c === Cell.Wall).length;
    burnt += far - 25 - row(y);
    assert.ok(row(y) <= far - 25 - 2, 'the pot lights what it hits and what stands beside it');
    assert.equal(row(y + 2), far - 25);
    assert.equal(s.cells[at(25, y + 1)], Cell.Wall);
    assert.equal(s.mortars.filter((m) => m.owner === 0 && m.reload > 0).length, 0);
  }
  assert.ok(burnt / 12 > 2.5 && burnt / 12 < 9, `${burnt / 12} blocks a pot`);

  const { s, go } = facing(Phase.Tide, Special.Pot, Mode.Bronze);
  s.cells[at(30, y)] = Cell.Wall;
  s.left = 281 + 10;
  s.fires = [{ x: 30, y, left: BURN_TICKS }];
  go({}, 9);
  assert.equal(s.fires.length, 1);
  go({}, 4);
  assert.equal(s.fires.length, 0);
  assert.equal(s.cells[at(30, y)], Cell.Wall);
});

test('hornets drive off every crew near where they land, and break nothing', () => {
  const { s, go } = facing(Phase.Barrage, Special.Hornets, Mode.Bronze);
  const theirs = s.mortars.filter((m) => m.owner === 1);
  const walls = s.cells.slice();
  go({ x: theirs[0]!.x, y: theirs[0]!.y, special: 1 });
  for (let i = 0; s.shells.length > 0; i++) {
    assert.ok(i < 60);
    go();
  }
  assert.ok(theirs.every((m) => m.reload === HORNETS_TICKS));
  assert.deepEqual(s.cells, walls);
  assert.ok(s.mortars.filter((m) => m.owner === 0).every((m) => m.reload === 0));
});

test('wet hides put fires out and keep walls whole, on their owner\'s ground and for their time', () => {
  const { s, go } = facing(Phase.Barrage, Special.Hides, Mode.Bronze);
  const [x, y] = territories(2)[0]!.lanterns[0]!;
  const stone = (): void => void s.shells.push({ owner: 1, fx: 30, fy: 13, tx: x + 2, ty: y, left: 1, total: 10, kind: 3, hops: 0 });
  s.fires = [{ x: x - 2, y, left: 2 }];
  go({ x: 30, y: 13, special: 1 });
  assert.equal(s.pumps.length, 0, 'not on another player\'s ground');
  s.fires = [{ x: x - 2, y, left: 2 }];
  go({ x, y, special: 2 });
  assert.equal(s.fires.length, 0);
  stone();
  go();
  assert.equal(s.cells[at(x - 2, y)], Cell.Wall);
  assert.equal(s.cells[at(x + 2, y)], Cell.Wall);
  go({}, HIDES_TICKS);
  stone();
  go();
  assert.equal(s.cells[at(x + 2, y)], Cell.Mud);
});

test('what is played is chosen between matches, asks everyone again, and stays for the next match', () => {
  const s = tideSim.create(1, 2);
  assert.equal(s.mode, Mode.Moon);
  tideSim.step(s, [seated, seated], 0);
  tideSim.step(s, [{ ...seated, act: 1 }, seated], 1);
  assert.ok(s.players[0]!.ready);
  tideSim.step(s, [{ ...seated, act: 1 }, { ...seated, mode: 1 }], 2);
  assert.deepEqual([s.mode, eraOf(s), s.players[0]!.ready], [Mode.Dikes, Era.Dikes, false]);
  tideSim.step(s, [{ ...seated, act: 1 }, { ...seated, mode: 2 }], 3);
  assert.deepEqual([s.mode, eraOf(s)], [Mode.Bronze, Era.Bronze]);
  tideSim.step(s, [{ ...seated, act: 2 }, { ...seated, mode: 2, act: 1 }], 4);
  assert.equal(s.phase, Phase.Build);
  tideSim.step(s, [{ ...seated, act: 2, mode: 1 }, { ...seated, mode: 2, act: 1 }], 5);
  assert.equal(s.mode, Mode.Bronze, 'not in the middle of one');
  Object.assign(s, { phase: Phase.Over, left: 1 });
  tideSim.step(s, [{ ...seated, act: 2, mode: 1 }, { ...seated, mode: 2, act: 1 }], 6);
  assert.deepEqual([s.phase, s.mode], [Phase.Lobby, Mode.Bronze]);
  tideSim.step(s, [{ ...seated, act: 2, mode: 2 }, { ...seated, mode: 2, act: 1 }], 7);
  assert.equal(s.mode, Mode.Moon, 'and round again');
});

test('another kind of match chosen after the last tide starts from a fresh lobby, and takes nobody along who had not agreed to it', () => {
  const s = create(1, 2, Mode.Moon);
  tideSim.step(s, [seated, seated], 0);
  Object.assign(s, { phase: Phase.Over, left: 200, round: ROUNDS });
  s.players[0]!.score = 900;
  tideSim.step(s, [{ ...seated, again: 1 }, seated], 1);
  assert.ok(s.players[0]!.wantsNew);
  tideSim.step(s, [{ ...seated, again: 1 }, { ...seated, mode: 2 }], 2);
  assert.deepEqual([s.phase, s.mode, s.round, s.players.map((p) => [p.human, p.wantsNew, p.ready, p.score])], [Phase.Lobby, Mode.Bronze, 1, [[true, false, false, 0], [true, false, false, 0]]]);
  tideSim.step(s, [{ ...seated, again: 1 }, { ...seated, mode: 2, act: 1 }], 3);
  assert.equal(s.phase, Phase.Lobby, 'the first has not agreed');
});

test('a choice to carry nothing does not outlive the moon', () => {
  for (const [presses, first] of [[1, Special.Heavy], [2, Special.Pot]] as const) {
    const s = tideSim.create(1, 2);
    const none = { ...seated, pick: NOTHING };
    tideSim.step(s, [none, seated], 0);
    tideSim.step(s, [none, seated], 1);
    assert.equal(carried(s, 0), null);
    const input = { ...none, mode: presses };
    tideSim.step(s, [input, seated], 2);
    Object.assign(s, { phase: Phase.Build, left: 2 });
    for (let tick = 3; s.phase !== Phase.Barrage; tick++) tideSim.step(s, [input, seated], tick);
    assert.equal(carried(s, 0), first);
  }
});

test('a leak is pointed out only where one block of your own stops it', () => {
  const s = tideSim.create(1, 2);
  const [x, y] = territories(2)[0]!.lanterns[0]!;
  assert.deepEqual(plugs(s, 0), [], 'nothing leaks, and an open lantern needs more than one block');
  s.cells[at(x + 2, y)] = Cell.Mud;
  assert.deepEqual(plugs(s, 0), [at(x + 3, y)], 'just outside the hole does it too, and saves a cell more');
  assert.deepEqual(plugs(s, 1), []);
  assert.deepEqual(plugs(s, -1), []); // a watcher
  s.cells[at(x + 3, y)] = Cell.Wall;
  assert.equal(fullTide(s)[at(x, y)], 0);
  s.cells[at(x + 3, y)] = Cell.Mud;
  s.cells[at(x + 2, y)] = s.cells[at(x - 2, y)] = Cell.Mud;
  assert.deepEqual(plugs(s, 0), [], 'two holes: no one block does it');
});

test('every block pointed out in real matches does keep a lantern dry', () => {
  for (const mode of [Mode.Moon, Mode.Dikes]) for (const seats of [2, 4]) {
    let seen = 0;
    const s = create(seats, seats, mode);
    s.phase = Phase.Build;
    s.left = 600;
    for (let t = 0; (s.phase as Phase) !== Phase.Over; t++) {
      step(s, Array.from({ length: seats }, () => bot), t);
      assert.ok(s.players.every((p) => p.piece !== p.next), 'a swap always offers a choice');
      if (t % 5 !== 0 || (s.phase !== Phase.Build && s.phase !== Phase.Tide)) continue;
      for (let slot = 0; slot < seats; slot++) {
        const dry = (tide: Uint8Array): number => territories(seats)[slot]!.lanterns.filter(([x, y]) => tide[at(x, y)] === 0).length;
        for (const i of plugs(s, slot)) {
          assert.ok(canPlace(s, slot, [[i % W, Math.floor(i / W)]], mode === Mode.Moon));
          const before = dry(fullTide(s));
          const was = s.cells[i]!;
          s.cells[i] = Cell.Wall;
          assert.ok(dry(fullTide(s)) > before, `tick ${t} seat ${slot}`);
          s.cells[i] = was;
          seen++;
        }
      }
    }
    assert.ok(seen > 10, `only ${seen}`);
  }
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
  for (const mode of [Mode.Moon, Mode.Dikes, Mode.Bronze]) for (const seats of [2, 4]) {
    const s = create(9, seats, mode);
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
  for (let i = 0; i < W * H; i++) [s.cells[i], s.water[i], s.stone[i]] = [1 + (i % 2), 1, i % 2];
  const [m, b] = [{ owner: 3, x: 43, y: 27, reload: 40 }, { x: 43, y: 27, left: 8, kind: 3 }];
  s.mortars = Array.from({ length: 4 * MAX_MORTARS }, () => m);
  s.shells = Array.from({ length: 4 * MAX_MORTARS }, () => ({ owner: 3, fx: 1, fy: 1, tx: 9, ty: 9, left: 9, total: 9, kind: 3, hops: 4 }));
  s.blasts = Array.from({ length: 4 * MAX_MORTARS }, () => b);
  s.pumps = Array.from({ length: 8 }, () => ({ owner: 3, x: 43, y: 27, left: 100, kind: 2 }));
  s.fires = Array.from({ length: 96 }, () => ({ x: 41, y: 25, left: 50 }));
  for (const p of s.players) Object.assign(p, { spent: 63, pick: NOTHING, score: 7155, gain: 1431, gains: [1431, 1431, 1431, 1431, 1431] });
  assert.ok(bytesOf(s).length + 256 < MAX_STATE_BYTES);
  assert.deepEqual(bytesOf(tideSim.deserialize(new ByteReader(bytesOf(s)))), bytesOf(s), 'and it is one the decoder takes');
});

test('hostile bytes: only ProtocolError escapes the decoders', () => {
  const board = tideSim.create(2, 4);
  board.cells.forEach((c, i) => void (c === Cell.Wall && ([board.stone[i], board.water[i]] = [i % 2, i % 3 === 0 ? 1 : 0])));
  const good = bytesOf(board);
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
  base.cells.forEach((c, i) => void (c === Cell.Wall && (base.stone[i] = i % 2)));
  const states: TideState[] = [structuredClone(base), structuredClone(base), structuredClone(base)];
  Object.assign(states[0]!, { phase: Phase.Tide, left: 1 });
  Object.assign(states[2]!, { phase: Phase.Build, left: 6, round: 5 });
  for (const p of states[2]!.players) Object.assign(p, { spent: 61, pick: 1 });
  let seed = 99;
  const rand = (n: number): number => (seed = (Math.imul(seed, 1103515245) + 12345) >>> 0) % n;
  let played = 0;
  for (let i = 0; i < 6000; i++) {
    const bytes = bytesOf(states[i % 3]!);
    for (let k = 1 + rand(2); k > 0; k--) bytes[bytes.length - 1 - rand(rand(2) === 0 ? 200 : bytes.length)] = rand(256);
    try {
      const s = tideSim.deserialize(new ByteReader(bytes));
      for (let t = 0; t < 12; t++) tideSim.step(s, s.players.map(() => ({ ...seated, act: t & 15, mortar: t & 15, special: t & 3, pick: t % (NOTHING + 1), mode: t & 3, again: (t >> 1) & 3, pause: (t >> 2) & 3, level: t & 3 })), t);
      tideSim.deserialize(new ByteReader(bytesOf(s)));
      played++;
    } catch (e) {
      assert.ok(e instanceof ProtocolError, String(e));
    }
  }
  assert.ok(played > 200, `${played} played on`);
  for (const [field, value] of [['score', 0xffffffff], ['gain', 0xffffffff], ['pick', NOTHING + 1], ['spent', 1 << ARMS.length], ['charges', 3]] as const) {
    const s = structuredClone(base);
    s.players[0]![field] = value;
    assert.throws(() => tideSim.deserialize(new ByteReader(bytesOf(s))), ProtocolError);
  }
  for (const [field, value] of [['round', 0], ['round', ROUNDS + 1], ['mode', MODES], ['phase', 6]] as const) {
    const bad = Object.assign(structuredClone(base), { [field]: value });
    assert.throws(() => tideSim.deserialize(new ByteReader(bytesOf(bad))), ProtocolError, field);
  }
  for (const cell of [Cell.Sea, Cell.Mud, Cell.Lantern, Cell.Mortar, Cell.Crater]) {
    const bad = structuredClone(base);
    [bad.cells[at(5, 5)], bad.stone[at(5, 5)]] = [cell, 1];
    assert.throws(() => tideSim.deserialize(new ByteReader(bytesOf(bad))), ProtocolError, `stone on cell kind ${cell}`);
  }
  const s = structuredClone(base);
  s.blasts = Array.from({ length: 255 }, () => ({ x: 1, y: 1, left: 8, kind: 3 }));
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

for (const { name, option } of MODE_NAMES) test(`${name}: a whole match is heard, every kind of cue, once per event`, () => {
  const mode = MODE_NAMES.findIndex((m) => m.option === option);
  const s = create(9, 2, mode);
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
  const guns = mode === Mode.Moon ? ['fire', 'sling'] : mode === Mode.Bronze ? ['sling'] : ['fire'];
  for (const kind of ['build', 'mortar', ...guns, ...guns.map((g) => (g === 'fire' ? 'blast' : 'thud')), 'incoming', 'drowned']) assert.ok((heard.get(kind) ?? 0) > 0, `${kind} was never heard`);
  assert.deepEqual(['phase-build', 'phase-barrage', 'phase-tide'].map((k) => heard.get(k)), [5, 5, 5]);
  assert.equal((heard.get('scored') ?? 0) + (heard.get('scoreless') ?? 0), 5);
  assert.equal((heard.get('won') ?? 0) + (heard.get('lost') ?? 0), 1);
  assert.equal(heard.get('tick'), 5 * 3 * 5);
  const fired = guns.reduce((n, kind) => n + heard.get(kind)!, 0);
  assert.ok(fired >= shots * 0.8, `${fired} heard of ${shots}`);
  assert.equal(heard.get('moon') ?? 0, mode === Mode.Moon ? 2 : 0, 'the moon grows twice');
});

test('a prediction undone and redone is heard once, and the tide is louder than low water', () => {
  const s = create(9, 2, Mode.Dikes);
  const input = readyAfterSeat(s);
  const tick = until(s, Phase.Barrage, input);
  const look = () => viewOf({ status: '', attempts: 1, game: { state: structuredClone(s), stats: {}, slot: 0, localTick: tick } } as unknown as Player).game!;
  const cues = new Cues();
  const quiet = look();
  s.shells.push({ owner: 0, fx: 5, fy: 5, tx: 30, ty: 9, left: 9, total: 20, kind: 3, hops: 0 });
  const shot = look();
  const kinds = [quiet, shot, quiet, shot].map((g, i) => cues.next(g, 0, () => 1, i * 50).map((c) => c.kind));
  assert.deepEqual(kinds, [[], ['fire'], [], []]);
  assert.ok(seaLevel({ ...quiet, phase: Phase.Tide, water: '1'.repeat(W * H) }) > seaLevel(quiet));
});

test('the quick tide fill stands where the slow one, cell by cell, ends', () => {
  let seed = 5;
  const rand = (n: number): number => (seed = (Math.imul(seed, 1103515245) + 12345) >>> 0) % 65_536 % n;
  for (let k = 0; k < 60; k++) {
    const s = create(k, k % 2 === 0 ? 2 : 4, k % 4 < 2 ? Mode.Dikes : Mode.Moon);
    // Any board at all, sea inland and land at the edge included.
    for (let i = 0; i < W * H; i++) {
      s.cells[i] = [Cell.Sea, Cell.Mud, Cell.Mud, Cell.Mud, Cell.Wall, Cell.Wall, Cell.Wall, Cell.Mortar][rand(k % 3 === 0 ? 4 : 8)]!;
      s.water[i] = s.cells[i] !== Cell.Sea && s.cells[i] !== Cell.Wall && rand(60) === 0 ? 1 : 0;
    }
    // Under the moon only the sea brings water: what stands inland is no source.
    const slow = s.mode === Mode.Moon ? new Uint8Array(W * H) : s.water.slice();
    for (let changed = true; changed; ) {
      changed = false;
      for (let y = 0; y < H; y++) for (let x = 0; x < W; x++) {
        const i = at(x, y);
        if (s.cells[i] === Cell.Sea || s.cells[i] === Cell.Wall || slow[i] === 1) continue;
        if ([[1, 0], [-1, 0], [0, 1], [0, -1]].some(([dx, dy]) => {
          const [nx, ny] = [x + dx!, y + dy!];
          return nx >= 0 && ny >= 0 && nx < W && ny < H && (s.cells[at(nx, ny)] === Cell.Sea || slow[at(nx, ny)] === 1);
        })) changed = (slow[i] = 1) === 1;
      }
    }
    assert.deepEqual(fullTide(s), slow, `board ${k}`);
  }
});

test('each bot level beats the one below it, on both maps', () => {
  for (const mode of [Mode.Dikes, Mode.Moon]) for (const seats of [2, 4]) {
    for (let level = 1; level < BOTS.length; level++) {
      let [mine, others] = [0, 0];
      for (let game = 0; game < 8; game++) {
        const s = create(game * 7919 + 1, seats, mode);
        const strong = game % seats;
        Object.assign(s, { phase: Phase.Build, left: PHASE_TICKS[Phase.Build] });
        for (let tick = game; s.phase !== Phase.Over; tick++) step(s, s.players.map(() => bot), tick, (slot) => (slot === strong ? level : level - 1));
        s.players.forEach((p, i) => (i === strong ? (mine += p.score) : (others += p.score / (seats - 1))));
      }
      assert.ok(mine > others * 1.25, `mode ${mode}: level ${level} scored ${mine} against ${others} with ${seats} seats`);
    }
  }
});

/** A match of programs without the network: 0 is the bot in the rules, and `idler` builds only in the tide. Returns the scores. */
function duel(personas: readonly number[], seed: number, level: number, mode: number, idler = -1): number[] {
  let r = seed;
  const random = (): number => (r = (Math.imul(r, 1664525) + 1013904223) >>> 0) / 2 ** 32;
  const s = create(seed, personas.length, mode);
  Object.assign(s, { phase: Phase.Build, left: PHASE_TICKS[Phase.Build], level });
  const rivals = personas.map((p) => (p === 0 ? null : new Rival(p, random)));
  const inputs = personas.map((persona) => ({ ...bot, human: persona > 0, persona }));
  for (let tick = 0; s.phase !== Phase.Over; tick++) {
    rivals.forEach((rival, slot) => {
      const command = slot === idler && s.phase === Phase.Build ? null : rival?.next(s, slot, tick);
      if (command == null) return;
      assert.notEqual(parseCommand(JSON.stringify(command)), null, 'a rival pressed what the page could not');
      const { x, y, press } = command;
      const input = { ...inputs[slot]!, x, y };
      inputs[slot] = press === undefined ? input : pressed(input, press);
    });
    step(s, inputs, tick);
  }
  return s.players.map((p) => p.score);
}

for (const { name, option } of MODE_NAMES) test(`${name}: every rival beats the bot in the rules, at every level with two seats, and at Storm with four`, () => {
  const mode = MODE_NAMES.findIndex((m) => m.option === option);
  for (let persona = 1; persona < PERSONAS.length; persona++) {
    for (let level = 0; level < BOTS.length; level++) {
      let [mine, others] = [0, 0];
      for (let seat = 0; seat < 2; seat++) {
        const scores = duel(seat === 0 ? [persona, 0] : [0, persona], 31 + seat, level, mode);
        mine += scores[seat]!;
        others += scores[1 - seat]!;
      }
      assert.ok(mine > others, `${PERSONAS[persona]!.name} at level ${level}: ${mine} to ${others}`);
    }
    let [mine, others] = [0, 0];
    for (let seat = 0; seat < 4; seat++) {
      duel([0, 1, 2, 3].map((i) => (i === seat ? persona : 0)), 5 + seat, 2, mode).forEach((v, i) => (i === seat ? (mine += v) : (others += v / 3)));
    }
    assert.ok(mine > others, `${PERSONAS[persona]!.name} with four seats: ${mine} to ${others}`);
  }
  assert.throws(() => new Rival(0), RangeError);
});

test('a mortar that is hit is out for a while, not gone', () => {
  const s = tideSim.create(3, 2);
  Object.assign(s, { phase: Phase.Barrage, left: PHASE_TICKS[Phase.Barrage] });
  const m = s.mortars.find((o) => o.owner === 1)!;
  const count = s.mortars.length;
  s.shells.push({ owner: 0, fx: 1, fy: 1, tx: m.x, ty: m.y, left: 1, total: 10, kind: 3, hops: 0 });
  const hold = { ...seated, x: 30, y: 12 };
  tideSim.step(s, [hold, hold], 1);
  const hit = s.mortars.find((o) => o.x === m.x && o.y === m.y)!;
  assert.deepEqual([s.mortars.length, hit.reload, s.cells[at(m.x, m.y)]], [count, KNOCKED_TICKS, Cell.Mortar]);
  for (let t = 2; t < 2 + KNOCKED_TICKS; t++) tideSim.step(s, [hold, hold], t);
  assert.equal(s.mortars.find((o) => o.x === m.x && o.y === m.y)!.reload, 0);
});

test("the bots' level steps round for anyone playing, holds through a new match, and survives the wire", () => {
  const s = tideSim.create(9, 2);
  tideSim.step(s, [seated, bot], 0);
  const levels: number[] = [];
  for (let k = 1; k <= 4; k++) {
    tideSim.step(s, [{ ...seated, level: k & 3 }, bot], k);
    levels.push(s.level);
  }
  assert.deepEqual(levels, [1, 2, 0, 1]);
  tideSim.step(s, [{ ...seated, act: 1 }, bot], 5);
  tideSim.step(s, [{ ...seated, act: 1, again: 1 }, bot], 6);
  assert.deepEqual([s.phase, s.level], [Phase.Build, 1]);
  assert.equal(tideSim.deserialize(new ByteReader(bytesOf(s))).level, 1);
  const w = new ByteWriter();
  const input = { human: true, x: 43, y: 27, act: 15, rotate: 3, mortar: 15, again: 3, pause: 3, level: 3, swap: 3, special: 3, pick: NOTHING, mode: 3, chief: 1, form: 1, order: 3, persona: 7 };
  tideSim.input.encode(w, input);
  assert.deepEqual(tideSim.input.decode(new ByteReader(w.finish())), input);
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

test('rivals join over the network, change places, have no vote, and give their seat to its guest', async () => {
  const { net, host, players, run } = match(4, [{ latencyMs: 15 }]);
  let ports = 7000;
  const clock = { now: () => net.now, entropy: osEntropy };
  const crew = new Crew(host, [1, 2, 3], (invite, persona) => new Player({ ...clock, invite, persona, openSocket: async () => net.createSocket(`10.0.2.1:${ports++}`, { latencyMs: 60, loss: 0.05 }) }));
  const s = (): TideState => host.game.authoritativeState;
  const who = (): number[] => s().players.map((p) => (p.human ? p.persona : -1));
  const play = async (ms: number): Promise<void> => {
    for (let t = 0; t < ms; t += 25) {
      crew.update();
      await run(25);
    }
  };
  assert.ok(crew.seat(1, 1) && crew.seat(2, 3));
  assert.ok(!crew.seat(0, 1), 'the player on this PC keeps their seat');
  assert.ok(!crew.seat(3, 99) && !crew.seat(-1, 1) && !crew.seat(9, 1));
  await players[0]!.connect();
  await play(3000);
  assert.deepEqual(who(), [0, 1, 3, -1]);
  players[0]!.command({ x: 5, y: 5, press: 'act' });
  await play(500);
  assert.equal(s().phase, Phase.Build, 'the rivals kept the match waiting');
  const walls = (): number => s().cells.filter((c, i) => c === Cell.Wall && i % W > 23 && i < W * 13).length;
  const before = walls();
  await play(20_000);
  assert.ok(walls() > before + 10, 'the rival did not build');
  assert.ok(crew.seat(1, 4) && crew.seat(2, 0));
  await play(1500);
  assert.deepEqual(who(), [0, 4, -1, -1]);
  players[0]!.command({ x: 5, y: 5, press: 'again' });
  await play(500);
  assert.ok(s().left > 550, 'the rivals had a say in the new match');
  const guest = new Player({ ...clock, invite: host.invite(1), openSocket: async () => net.createSocket('10.0.3.1:5000', { latencyMs: 30 }) });
  await guest.connect();
  players.push(guest);
  await play(3000);
  assert.deepEqual([guest.status, who()], ['connected', [0, 0, -1, -1]]);
  assert.ok(!crew.free().includes(1) && !crew.seat(1, 2));
  assert.equal(host.game.playerStats(1)!.desyncs, 0);
  crew.close();
});

test("the page's choice of rival is checked", () => {
  assert.deepEqual(parseSeating('{"seat":1,"persona":2,"x":9}'), { seat: 1, persona: 2 });
  for (const bad of ['', 'null', '[]', '{}', '{"seat":1}', '{"seat":1.5,"persona":1}', '{"seat":"1","persona":1}']) assert.equal(parseSeating(bad), null, bad);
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

test('a second copy keeps the weapon that was chosen on the first', async () => {
  for (const press of ['none', 'arm3'] as const) {
    const { net, host, players, run } = match(2, [{}]);
    const [first] = players as [Player];
    const invite = host.invite(0);
    await first.connect();
    await run(500);
    first.command({ x: 5, y: 5, press });
    await run(500);
    const chosen = PICKS.indexOf(press);
    assert.equal(host.game.authoritativeState.players[0]!.pick, chosen);
    const second = new Player({ now: () => net.now, entropy: osEntropy, invite, openSocket: async () => net.createSocket('10.0.9.9:1') });
    await second.connect();
    await run(5_000, [second]);
    assert.deepEqual([second.status, host.game.authoritativeState.players[0]!.pick], ['connected', chosen]);
    second.command({ x: 5, y: 5, press: 'arm2' });
    await run(500, [second]);
    assert.equal(host.game.authoritativeState.players[0]!.pick, 1, 'and its own choice counts');
  }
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

// Full Moon: what it adds to the rules, and that the matches of one age have none of it.

test('between bots a match of one age goes on exactly as it did before there was a moon', () => {
  // Scores and the generator's last word, from the rules of commit 33c118a: bots only, seed 77.
  const before: [number, number, number, number[]][] = [
    [Mode.Dikes, 2, 0, [192, 240, 1275891043]],
    [Mode.Dikes, 2, 2, [264, 264, 3697814499]],
    [Mode.Dikes, 4, 0, [144, 192, 168, 168, 2541613452]],
    [Mode.Dikes, 4, 2, [144, 144, 144, 144, 3725578540]],
    [Mode.Bronze, 2, 0, [192, 240, 1275891043]],
    [Mode.Bronze, 2, 2, [264, 264, 3697814499]],
    [Mode.Bronze, 4, 0, [144, 192, 168, 168, 2541613452]],
    [Mode.Bronze, 4, 2, [144, 144, 144, 144, 3725578540]],
  ];
  for (const [mode, seats, level, wanted] of before) {
    const s = Object.assign(create(77, seats, mode), { level, phase: Phase.Build, left: PHASE_TICKS[Phase.Build] });
    for (let tick = 0; (s.phase as Phase) !== Phase.Over; tick++) tideSim.step(s, s.players.map(() => bot), tick);
    assert.deepEqual([...s.players.map((p) => p.score), s.rng[0]], wanted, `mode ${mode}, ${seats} seats, level ${level}`);
    assert.ok(s.stone.every((v) => v === 0) && s.players.every((p) => p.spent === 0));
  }
});

test('with people laying, swapping, shooting, choosing weapons and coming and going, a match of one age is still what it was', () => {
  // Scores, the generator's last word and a hash of the board, from the rules of commit 33c118a and the same script.
  const before: [number, number, number[]][] = [
    [Mode.Dikes, 2, [280, 179, 2745027851, 2730792620]],
    [Mode.Dikes, 4, [0, 0, 65, 117, 1241228614, 3665012077]],
    [Mode.Bronze, 2, [229, 179, 3418552660, 490017098]],
    [Mode.Bronze, 4, [125, 118, 114, 69, 1030014457, 2950390142]],
  ];
  for (const [mode, seats, wanted] of before) {
    let r = 7 * mode + seats;
    const rand = (n: number): number => ((r = (Math.imul(r, 1103515245) + 12345) >>> 0) >>> 8) % n;
    const s = Object.assign(create(77, seats, mode), { phase: Phase.Build, left: PHASE_TICKS[Phase.Build], level: 1 });
    const inputs = Array.from({ length: seats }, () => ({ ...seated }));
    for (let tick = 0; (s.phase as Phase) !== Phase.Over; tick++) {
      for (const input of inputs) {
        if (rand(2) === 0) Object.assign(input, { x: rand(W), y: rand(H), act: (input.act + 1) & 15 });
        const press = rand(60);
        if (press < 4) {
          const key = (['rotate', 'swap', 'special', 'special'] as const)[press]!;
          input[key] = (input[key] + 1) & 3;
        }
        if (press === 4) input.mortar = (input.mortar + 1) & 15;
        if (press === 5) input.pick = rand(3);
        if (rand(900) === 0) input.human = !input.human;
      }
      tideSim.step(s, inputs.map((i) => ({ ...i, pick: i.pick + (mode === Mode.Dikes ? 3 : 0) })), tick);
    }
    const board = s.cells.reduce((h, c) => (Math.imul(h, 31) + c) >>> 0, 0);
    assert.deepEqual([...s.players.map((p) => p.score), s.rng[0], board], wanted, `mode ${mode}, ${seats} seats`);
  }
});

test('in a match of one age, whoever sits down in the middle of a barrage has its first weapon', () => {
  for (const [mode, special] of [[Mode.Dikes, Special.Heavy], [Mode.Bronze, Special.Pot]] as const) {
    const s = create(1, 2, mode);
    Object.assign(s, { phase: Phase.Barrage, left: 200 });
    for (let tick = 0; tick < 3; tick++) tideSim.step(s, [{ ...seated, pick: arm(special) }, seated], tick);
    assert.equal(carried(s, 0), special, `mode ${mode}`);
  }
});

test('under the moon the tide is shorter, and the water still moves after five seconds', () => {
  for (const [mode, ticks] of [[Mode.Moon, 200], [Mode.Dikes, 380], [Mode.Bronze, 380]] as const) {
    const s = create(1, 2, mode);
    Object.assign(s, { phase: Phase.Barrage, left: 1 });
    tideSim.step(s, [seated, seated], 0);
    assert.deepEqual([s.phase, s.left, phaseTicks(mode, Phase.Tide), gameView(s, 0).phaseSeconds, gameView(s, 0).rises], [Phase.Tide, ticks, ticks, ticks / 20, ticks / 20 - 5]);
    let waited = 0;
    for (; !s.water.includes(1); waited++) tideSim.step(s, [seated, seated], waited);
    assert.equal(waited, ticks - risesAt(mode) + 1);
  }
});

test('whoever builds nothing before the tide does not win by mending in it', () => {
  // With a 19 s tide this won 70% of matches with two seats, and with 14 s 68% with four.
  let won = 0;
  for (let k = 0; k < 8; k++) {
    const scores = duel([k % 4 + 1, k % 4 + 1], 900 + k, 2, Mode.Moon, k % 2);
    if (scores[k % 2]! > scores[1 - (k % 2)]!) won++;
  }
  assert.ok(won <= 1, `two seats: ${won} of 8`);
  won = 0;
  for (let k = 0; k < 16; k++) {
    const scores = duel([1, 2, 3, 4].map((_, i) => ((k >> 2) + i) % 4 + 1), 950 + k, 2, Mode.Moon, k % 4);
    if (scores[k % 4]! === Math.max(...scores)) won++;
  }
  assert.ok(won <= 8, `four seats: ${won} of 16`);
});

/** Two people under the moon, at the start of the building in a round. `next` ends the phase; `carry` asks for a weapon and goes to the barrage. */
function moonlit(round = 1, seed = 1) {
  const s = tideSim.create(seed, 2);
  const inputs: TideInput[] = [{ ...seated, pick: NOTHING }, { ...seated, x: 30, y: 13, pick: NOTHING }];
  let tick = 0;
  const go = (change: Partial<TideInput> = {}, ticks = 1): void => {
    inputs[0] = { ...inputs[0]!, ...change };
    for (let i = 0; i < ticks; i++) tideSim.step(s, inputs, tick++);
  };
  const next = (): void => {
    s.left = 1;
    go();
  };
  const carry = (pick: number): void => {
    assert.equal(s.phase, Phase.Build);
    go({ pick });
    next();
    assert.equal(s.phase, Phase.Barrage);
  };
  /** From the barrage to the building of the next round. */
  const onward = (): void => {
    next();
    next();
    next();
  };
  go();
  Object.assign(s, { phase: Phase.Build, left: 600, round });
  go();
  return { s, me: s.players[0]!, inputs, go, next, carry, onward };
}

test('the same tide is worth 1, 1, 2, 2 and 3 times as much under the moon, and once in a match of one age', () => {
  assert.deepEqual([...MOON], [1, 1, 2, 2, 3]);
  for (const mode of [Mode.Moon, Mode.Dikes, Mode.Bronze]) {
    const s = create(3, 4, mode);
    const totals = s.players.map(() => 0);
    for (let round = 1; round <= ROUNDS; round++) {
      Object.assign(s, { phase: Phase.Tide, left: 1, round });
      const water = fullTide(s);
      const dry = territories(4).map((t) => {
        let n = 0;
        for (let y = t.y0; y <= t.y1; y++) for (let x = t.x0; x <= t.x1; x++) if (s.cells[at(x, y)] !== Cell.Wall && water[at(x, y)] === 0) n++;
        return n + LANTERN_POINTS;
      });
      const worth = mode === Mode.Moon ? MOON[round - 1]! : 1;
      const view = gameView(s, 0);
      assert.deepEqual([view.moon, view.moons[round - 1], view.moons.length], [worth, worth, ROUNDS]);
      tideSim.step(s, s.players.map(() => seated), round);
      assert.deepEqual(s.players.map((p) => p.gain), dry.map((n) => n * worth), `mode ${mode} round ${round}`);
      dry.forEach((n, i) => (totals[i]! += n * worth));
      assert.deepEqual(s.players.map((p) => p.score), totals);
      s.water.fill(0);
    }
  }
});

test('blocks of up to three cells are stone, and the next is always the other material', () => {
  const s = tideSim.create(1, 2);
  PIECES.forEach((cells, i) => assert.equal(isStone(s, i), cells.length <= 3));
  assert.ok([Mode.Dikes, Mode.Bronze].every((mode) => PIECES.every((_, i) => !isStone(create(1, 2, mode), i))));
  const both = (s_: TideState, when: string): void => s_.players.forEach((p) => assert.notEqual(isStone(s_, p.piece), isStone(s_, p.next), when));
  for (let seed = 0; seed < 100; seed++) both(tideSim.create(seed, 4), `seed ${seed}`);

  const { s: m, me, go } = moonlit();
  const t = territories(2)[0]!;
  const held = new Set<number>();
  for (let k = 0; k < 400; k++) {
    // Bare ground each time, so that every block goes down somewhere.
    m.left = 600;
    for (let y = t.y0; y <= t.y1; y++) for (let x = t.x0; x <= t.x1; x++) [m.cells[at(x, y)], m.stone[at(x, y)]] = [Cell.Mud, 0];
    if (k % 3 === 0) go({ swap: (me.swap + 1) & 3 });
    both(m, `swap ${k}`);
    const { piece, turn } = me;
    held.add(piece);
    go({ x: 8, y: 12, act: (me.act + 1) & 15 });
    for (const [x, y] of pieceCells(piece, turn, 8, 12)) assert.deepEqual([m.cells[at(x, y)], m.stone[at(x, y)]], [Cell.Wall, isStone(m, piece) ? 1 : 0]);
    both(m, `block ${k}`);
  }
  assert.equal(held.size, PIECES.length, 'some block never came');

  for (let seed = 0; seed < 40; seed++) {
    const { s: a, me: p, go: act, next } = moonlit(1, seed);
    Object.assign(a, { phase: Phase.Lobby, left: 0 });
    for (let mode = 1; mode <= 3; mode++) act({ mode: mode & 3 });
    assert.equal(a.mode, Mode.Moon);
    both(a, 'the mode went all the way round');
    act({ mode: 2 }); // three presses on: Moon again
    assert.equal(a.mode, Mode.Moon);
    both(a, 'the mode changed three times in one tick');
    const c = create(seed, 2, Mode.Dikes);
    tideSim.step(c, [seated, seated], 0);
    tideSim.step(c, [{ ...seated, mode: 2 }, seated], 1);
    assert.equal(c.mode, Mode.Moon);
    both(c, 'from a match of one age to the moon');
    a.phase = Phase.Over;
    next();
    assert.equal(a.phase, Phase.Lobby);
    both(a, 'a new match after the last');
    a.phase = Phase.Build;
    a.left = 600;
    Object.assign(a.players[1]!, { wantsNew: true });
    act({ again: (p.again + 1) & 3 });
    assert.equal(a.round, 1);
    both(a, 'a new match in the middle of one');
  }
});

/** A shell about to land. `kind` 3 is a plain one. */
const landing = (x: number, y: number, kind = 3): TideState['shells'][number] => ({ owner: 0, fx: 5, fy: y, tx: x, ty: y, left: 1, total: 10, kind, hops: kind === Special.Skip ? 4 : 0 });

function wall(s: TideState, cells: readonly (readonly [number, number])[], stone: boolean): void {
  for (const [x, y] of cells) [s.cells[at(x, y)], s.stone[at(x, y)]] = [Cell.Wall, stone ? 1 : 0];
}

test('stone does not splinter beside a shell and timber does, but a hit, a heavy shell and a skip break it', () => {
  const beside = [[31, 5], [29, 5], [30, 6], [30, 4]] as const;
  for (const stone of [true, false]) {
    let splintered = 0;
    for (let seed = 0; seed < 50; seed++) {
      const { s, go, carry } = moonlit(1, seed);
      carry(NOTHING);
      wall(s, [[30, 5]], true);
      wall(s, beside, stone);
      s.shells.push(landing(30, 5));
      go();
      assert.deepEqual([s.cells[at(30, 5)], s.stone[at(30, 5)]], [Cell.Mud, 0], 'a direct hit');
      for (const [x, y] of beside) {
        const stands = s.cells[at(x, y)] === Cell.Wall;
        if (!stands) splintered++;
        assert.equal(s.stone[at(x, y)], stands && stone ? 1 : 0, 'the mark goes with the wall');
      }
    }
    assert.ok(stone ? splintered === 0 : splintered > 25 && splintered < 75, `${splintered} of 200 splintered`);
  }
  const { s, go, carry } = moonlit();
  carry(NOTHING);
  const block = [-1, 0, 1].flatMap((dy) => [-1, 0, 1].map((dx) => [30 + dx, 5 + dy] as const));
  wall(s, block, true);
  s.shells.push(landing(30, 5, Special.Heavy));
  go();
  assert.ok(block.every(([x, y]) => s.cells[at(x, y)] !== Cell.Wall && s.stone[at(x, y)] === 0));
  const row = [26, 28, 31, 33, 36].map((x) => [x, 22] as const);
  wall(s, row, true);
  s.shells.push(landing(26, 22, Special.Skip));
  go({}, 60);
  assert.ok(row.every(([x, y]) => s.cells[at(x, y)] === Cell.Mud && s.stone[at(x, y)] === 0));
});

test('stone does not burn: a pot leaves it, and a fire stops at it', () => {
  const y = 5;
  const line = (from: number, to: number): [number, number][] => Array.from({ length: to - from + 1 }, (_, i) => [from + i, y]);
  let burnt = 0;
  for (let seed = 0; seed < 30; seed++) {
    const { s, go, carry } = moonlit(1, seed);
    carry(arm(Special.Pot));
    wall(s, line(26, 29), false);
    wall(s, line(30, 31), true);
    wall(s, line(32, 40), false);
    assert.deepEqual(specialHits(s, 0, Special.Pot, 28, y).map((i) => i % W).sort(), [26, 27, 28, 29], 'the page is not told otherwise');
    s.shells.push(landing(28, y, Special.Pot));
    go({}, 290);
    const timber = line(26, 29).filter(([x]) => s.cells[at(x, y)] !== Cell.Wall).length;
    burnt += timber;
    assert.ok(line(30, 40).every(([x]) => s.cells[at(x, y)] === Cell.Wall), 'the fire got past the stone');
  }
  assert.ok(burnt >= 30 * 3, 'the timber did not burn');
  const { s, go, carry } = moonlit();
  carry(arm(Special.Pot));
  wall(s, line(26, 40), true);
  s.shells.push(landing(28, y, Special.Pot));
  go();
  assert.equal(s.fires.length, 0);
  // Timber laid where stone stood is timber.
  s.shells.push(landing(28, y));
  go();
  wall(s, [[28, y]], false);
  s.shells.push(landing(28, y, Special.Pot));
  go();
  assert.deepEqual(s.fires.map((f) => f.x), [28]);
});

test('stone goes into water; timber and engines do not, and in a match of one age nothing does', () => {
  const [timber, stone] = [PIECES.findIndex((p) => p.length === 4), 0];
  for (const mode of [Mode.Moon, Mode.Dikes, Mode.Bronze]) {
    const s = create(1, 2, mode);
    let input = seated;
    const go = (change: Partial<TideInput>): void => void tideSim.step(s, [(input = { ...input, ...change }), seated], 1);
    go({});
    go({});
    Object.assign(s, { phase: Phase.Tide, left: 300 });
    const me = s.players[0]!;
    // A wet place that is no way out to the sea's edge.
    for (let y = 9; y <= 11; y++) for (let x = 14; x <= 18; x++) s.water[at(x, y)] = 1;
    const walls = (): number => s.cells.filter((c) => c === Cell.Wall).length;
    const before = walls();
    Object.assign(me, { piece: timber, turn: 0 });
    go({ x: 15, y: 10, act: 1 });
    assert.deepEqual([walls(), me.piece], [before, timber], 'timber floats');
    go({ x: 16, y: 10, mortar: 1 });
    assert.deepEqual([s.mortars.length, me.stock > 0], [tideSim.create(1, 2).mortars.length, true]);
    Object.assign(me, { piece: stone, turn: 0 });
    go({ x: 16, y: 10, act: 2 });
    assert.equal(walls(), before + (mode === Mode.Moon ? 1 : 0), `mode ${mode}`);
    if (mode !== Mode.Moon) continue;
    assert.equal(s.stone[at(16, 10)], 1);
    // Water is all it can ignore.
    s.cells[at(17, 10)] = Cell.Crater;
    assert.ok(!canPlace(s, 0, [[17, 10]], true));
    assert.ok(!canPlace(s, 0, [[1, 10]], true), 'the sea');
    assert.ok(!canPlace(s, 1, [[15, 10]], true), 'another player\'s ground');
    assert.ok(!canPlace(s, 0, [territories(2)[0]!.lanterns[1]!], true));
  }
});

test('a ring closed late drains and scores, to the last tick; one left open does not', () => {
  const [x, y] = territories(2)[0]!.lanterns[0]!;
  const drowned = () => {
    const m = moonlit();
    m.carry(NOTHING);
    m.next();
    m.s.cells[at(x + 2, y)] = Cell.Mud;
    m.go({}, 170);
    assert.deepEqual([m.s.phase, m.s.water[at(x, y)]], [Phase.Tide, 1]);
    m.me.piece = 0;
    return m;
  };
  const late = drowned();
  late.go({ x: x + 2, y, act: (late.me.act + 1) & 15 });
  assert.equal(late.s.cells[at(x + 2, y)], Cell.Wall);
  late.go({}, 4);
  assert.equal(late.s.water[at(x, y)], 0, 'the water stayed in');
  assert.equal(late.s.water[at(x + 3, y)], 1, 'and outside it stands');
  late.next();
  assert.deepEqual([late.me.lit, late.me.gain > LANTERN_POINTS], [1, true]);

  const rung = drowned();
  const cues = new Cues();
  const hear = (): string[] => cues.next(gameView(rung.s, 0, 0), 0, (cx) => (cx >= 24 ? 1 : 0), rung.s.left * -50).map((c) => c.kind);
  hear();
  rung.go({ x: x + 2, y, act: (rung.me.act + 1) & 15 });
  const first = hear();
  rung.go();
  assert.deepEqual([first.filter((k) => k === 'saved').length, hear().includes('saved')], [1, false], 'its bell rings once');

  const last = drowned();
  last.s.left = 1;
  last.go({ x: x + 2, y, act: (last.me.act + 1) & 15 });
  assert.deepEqual([last.s.phase, last.me.lit, last.me.gain], [Phase.Result, 1, late.me.gain]);

  const open = drowned();
  open.next();
  assert.deepEqual([open.me.lit, open.me.gain], [0, 0]);

  // In one age water once in stays in, whatever is built round it.
  const s = create(1, 2, Mode.Dikes);
  Object.assign(s, { phase: Phase.Tide, left: 40 });
  s.water[at(x, y)] = 1;
  while (s.phase === Phase.Tide) tideSim.step(s, [seated, seated], s.left);
  assert.equal(s.players[0]!.lit, 0);
});

test('each weapon is carried once a match, and with the wanted one gone or not yet come the default is taken', () => {
  const { s, me, go, carry, onward } = moonlit();
  const [pot, hornets, hides, heavy, skip, pump] = ARMS.map((_, i) => i) as [number, number, number, number, number, number];
  const shelf = (): number[] => gameView(s, 0, 0).shelf;
  const bits = (...picks: number[]): number => picks.reduce((a, p) => a | (1 << p), 0);
  assert.deepEqual([eraOf(s), shelf()], [Era.Bronze, [pot, hornets, hides]]);
  go({ pick: pump });
  assert.equal(me.pick, pot, 'not come yet: the first of this age');
  carry(pot);
  go({ pick: hides }, 3);
  assert.deepEqual([me.pick, me.spent], [pot, bits(pot)], 'settled before the barrage, and spent although unused');
  onward();
  assert.deepEqual([s.round, shelf()], [2, [hornets, hides]]);
  carry(pot);
  assert.deepEqual([me.pick, me.spent], [hornets, bits(pot, hornets)]);
  onward();
  assert.deepEqual([s.round, eraOf(s), shelf()], [3, Era.Dikes, [hides, heavy, skip, pump]]);
  carry(pot);
  assert.deepEqual([me.pick, me.spent], [heavy, bits(pot, hornets, heavy)], 'the first of the newest age');
  onward();
  assert.deepEqual(shelf(), [hides, skip, pump]);
  carry(NOTHING);
  assert.deepEqual([me.pick, me.charges, me.spent, carried(s, 0)], [NOTHING, 0, bits(pot, hornets, heavy), null]);
  go({ x: 30, y: 10, special: 1 }, 3);
  assert.equal(s.shells.length + s.pumps.length, 0);
  onward();
  assert.deepEqual([s.round, me.charges], [5, 2]);
  carry(hides);
  assert.equal(me.spent, bits(pot, hornets, hides, heavy), 'an old one kept is as good as a new one');
  assert.ok(ARMS.every((_, i) => offered(s, 0, i) === [skip, pump].includes(i)));

  const all = moonlit(5);
  all.me.spent = 63;
  all.carry(pot);
  assert.deepEqual([all.me.pick, all.me.charges], [NOTHING, 0]);
  const old = moonlit(4);
  old.me.spent = bits(heavy, skip, pump, pot);
  old.carry(heavy);
  assert.equal(old.me.pick, hornets, 'with the new age used up, the old one');
  // The page's list is the rules' list.
  assert.deepEqual([ARM_NAMES.length, PICKS.length], [ARMS.length, ARMS.length + 1]);
});

test('everyone has two uses under the moon, the leader too', () => {
  const { s, me, go, carry, onward } = moonlit();
  assert.deepEqual(s.players.map((p) => p.charges), [2, 2]);
  me.score = 500;
  carry(arm(Special.Hornets));
  for (let k = 1; k <= 3; k++) go({ x: 30, y: 10, special: k });
  assert.deepEqual([me.charges, s.shells.length], [0, 2], 'a third was thrown');
  onward();
  assert.ok(me.score >= 500);
  assert.deepEqual(s.players.map((p) => p.charges), [2, 2]);
});

test('whoever drops out has no second go, and whoever was away as the barrage began has nothing', () => {
  const away = moonlit();
  away.go({ pick: arm(Special.Pot) });
  away.go({ human: false });
  away.next();
  away.go({ human: true });
  away.go({ x: 30, y: 10, special: 1 });
  assert.deepEqual([away.s.phase, away.me.human, away.me.pick, away.me.charges, away.me.spent, away.s.shells.length], [Phase.Barrage, true, arm(Special.Pot), 0, 0, 0], 'still theirs, but not now');

  const back = moonlit();
  back.carry(arm(Special.Hornets));
  back.go({ x: 30, y: 10, special: 1 });
  back.go({ human: false }, 5);
  back.go({ human: true, pick: arm(Special.Pot) }, 2);
  assert.deepEqual([back.me.pick, back.me.charges, back.me.spent], [arm(Special.Hornets), 1, 1 << arm(Special.Hornets)]);
  back.go({ special: 2 });
  back.go({ human: false }, 5);
  back.go({ human: true });
  back.go({ special: 3 });
  assert.equal(back.me.charges, 0);
  back.onward();
  back.go({ pick: arm(Special.Hornets) });
  assert.notEqual(back.me.pick, arm(Special.Hornets), 'carried again');
});

test('a new match clears what was spent, asked for in the middle or after the last tide', () => {
  for (const over of [true, false]) {
    const { s, go, carry, next } = moonlit(5);
    carry(arm(Special.Skip));
    assert.notEqual(s.players[0]!.spent, 0);
    if (over) {
      Object.assign(s, { phase: Phase.Over });
      next();
    } else {
      s.players[1]!.wantsNew = true;
      go({ again: 1 });
    }
    assert.deepEqual([s.phase, s.round], [over ? Phase.Lobby : Phase.Build, 1]);
    go({ pick: arm(Special.Pot) });
    assert.deepEqual(s.players.map((p) => [p.spent, p.charges]), [[0, 2], [0, 2]]);
    assert.equal(s.players[0]!.pick, arm(Special.Pot));
  }
});

test('a hint followed under the moon saves the lantern, even one already under water', () => {
  let [saved, drowned] = [0, 0];
  for (let seed = 0; seed < 150; seed++) {
    let r = seed;
    const rand = (n: number): number => ((r = (Math.imul(r, 1103515245) + 12345) >>> 0) >>> 8) % n;
    const { s, me, go, next, carry } = moonlit(1, seed);
    const { x0, y0, x1, y1, lanterns } = territories(2)[0]!;
    for (const [lx, ly] of lanterns) for (let d = -2; d <= 2; d++) for (const [x, y] of [[lx + d, ly - 2], [lx + d, ly + 2], [lx - 2, ly + d], [lx + 2, ly + d]] as const) if (x >= x0 && x <= x1 && y >= y0 && y <= y1) wall(s, [[x, y]], rand(2) === 0);
    carry(NOTHING);
    next();
    for (let k = 0; k < 4; k++) {
      const [x, y] = [x0 + rand(18), y0 + rand(24)];
      if (s.cells[at(x, y)] === Cell.Wall) [s.cells[at(x, y)], s.stone[at(x, y)]] = [Cell.Mud, 0];
    }
    for (const [x, y] of lanterns.slice(0, 2)) if (rand(2) === 0 && s.cells[at(x, y + 2)] === Cell.Wall) [s.cells[at(x, y + 2)], s.stone[at(x, y + 2)]] = [Cell.Mud, 0];
    go({}, 10 + rand(180));
    if (s.phase !== Phase.Tide) continue;
    const lit = (): number => lanterns.filter(([x, y]) => fullTide(s)[at(x, y)] === 0).length;
    for (const i of plugs(s, 0)) {
      const before = lit();
      const wet = lanterns.filter(([x, y]) => s.water[at(x, y)] === 1).length;
      Object.assign(me, { piece: 0, turn: 0 });
      go({ x: i % W, y: Math.floor(i / W), act: (me.act + 1) & 15 });
      assert.equal(s.stone[i], 1, 'the stone did not go where the hint was');
      assert.ok(lit() > before, `seed ${seed}`);
      go({}, 4);
      if (s.phase === Phase.Tide && lanterns.filter(([x, y]) => s.water[at(x, y)] === 1).length < wet) drowned++;
      saved++;
    }
    const kept = lit();
    if (s.phase === Phase.Tide) next();
    assert.equal(me.lit, kept);
  }
  assert.ok(saved > 30 && drowned > 10, `${saved} saved, ${drowned} of them from under water`);
});

test('under the moon the state round-trips at every tick of a match with every weapon used, and the copy plays on identically', () => {
  const s = tideSim.create(6, 2);
  let r = 4;
  const rand = (n: number): number => ((r = (Math.imul(r, 1103515245) + 12345) >>> 0) >>> 8) % n;
  const carries = [[0, 1, 3, 4, 5], [2, 0, 4, 5, 3]];
  let inputs: TideInput[] = [seated, seated];
  let copy = tideSim.deserialize(new ByteReader(bytesOf(s)));
  const used = new Set<number>();
  let [stones, timber, sunk] = [0, 0, 0];
  for (let tick = 0; s.phase !== Phase.Over; tick++) {
    inputs = inputs.map((old, slot) => {
      const input = { ...old, pick: carries[slot]![s.round - 1]! };
      const kind = carried(s, slot);
      const own = kind === Special.Pump || kind === Special.Hides;
      const special = s.phase === (kind === Special.Pump ? Phase.Tide : Phase.Barrage) && tick % 97 === 5;
      const { x0, y0 } = territories(2)[special ? (own ? slot : 1 - slot) : s.phase === Phase.Barrage ? 1 - slot : slot]!;
      Object.assign(input, { x: x0 + rand(18), y: y0 + rand(24) });
      if (special) return pressed(input, 'special');
      if (tick % 3 === 0) return pressed(input, s.phase === Phase.Lobby ? 'act' : (['act', 'act', 'act', 'rotate', 'swap', 'mortar'] as const)[rand(6)]!);
      return input;
    });
    const wet = s.water.slice();
    for (const x of [s, copy]) tideSim.step(x, inputs, tick);
    for (const { kind } of [...s.shells, ...s.pumps]) used.add(kind);
    s.cells.forEach((c, i) => {
      if (s.stone[i] === 1) assert.equal(c, Cell.Wall, `tick ${tick}: stone where no wall is`);
      if (s.stone[i] === 1 && wet[i] === 1) sunk++;
    });
    stones = Math.max(stones, s.stone.reduce((a, b) => a + b, 0));
    timber = Math.max(timber, s.cells.filter((c, i) => c === Cell.Wall && s.stone[i] === 0).length);
    const bytes = bytesOf(s);
    assert.deepEqual(bytesOf(copy), bytes, `tick ${tick}`);
    copy = tideSim.deserialize(new ByteReader(bytes));
    assert.deepEqual(copy, s, `tick ${tick}`);
    assert.ok(tick < 20_000);
  }
  assert.deepEqual([...used].sort(), [...ARMS, 3].sort(), 'some weapon was never used');
  assert.ok(stones > 10 && timber > 10 && sunk > 0, `${stones} stones, ${timber} timber, ${sunk} in water`);
  assert.deepEqual(s.players.map((p) => p.spent), carries.map((c) => c.reduce((a, p) => a | (1 << p), 0)));
});

test('every choice and every count of mode presses goes over the wire, and no other choice does', () => {
  const roundTrip = (input: TideInput): TideInput => {
    const w = new ByteWriter();
    tideSim.input.encode(w, input);
    return tideSim.input.decode(new ByteReader(w.finish()));
  };
  for (let pick = 0; pick <= NOTHING; pick++) for (let mode = 0; mode < 4; mode++) for (const human of [true, false]) for (const act of [0, 15]) {
    const input = { ...seated, human, act, rotate: act & 3, swap: act & 3, special: act & 3, pick, mode };
    assert.deepEqual(roundTrip(input), input);
    assert.ok(tideSim.input.equals(roundTrip(input), input));
    assert.ok(!tideSim.input.equals(input, { ...input, pick: (pick + 1) % (NOTHING + 1) }));
    assert.ok(!tideSim.input.equals(input, { ...input, mode: (mode + 1) & 3 }));
  }
  assert.throws(() => roundTrip({ ...seated, pick: NOTHING + 1 }), ProtocolError);
  PICKS.forEach((press, i) => assert.equal(pressed(seated, press).pick, i));
  for (const press of [...PICKS, 'mode']) assert.deepEqual(parseCommand(JSON.stringify({ x: 1, y: 1, press })), { x: 1, y: 1, press });
  for (const press of ['era', 'arm7', 'arm0']) assert.equal(parseCommand(JSON.stringify({ x: 1, y: 1, press })), null);
});

test('a host starts the kind of match it was asked for', () => {
  const net = new SimNetwork(3);
  const hosted = (mode?: number): TideState => {
    const host = new Host({ now: () => net.now, entropy: osEntropy, socket: net.createSocket(`10.0.0.${mode ?? 9}:1`), address: SERVER, seats: 2, seed: 4, unixNow: () => 1_000_000, ...(mode === undefined ? {} : { mode }) });
    return host.game.authoritativeState;
  };
  assert.deepEqual([undefined, 0, 1, 2].map((mode) => hosted(mode).mode), [Mode.Moon, Mode.Moon, Mode.Dikes, Mode.Bronze]);
  assert.deepEqual(MODE_NAMES.map((m) => m.option), ['moon', 'dikes', 'bronze']);
  assert.equal(MODE_NAMES.length, MODES);
});

// Commanders: one order each, once a round.

/** The barrage of a round, with player one under Cinder and `engines` slings; the other side is one solid block of `stone` or timber. */
function volleying(round: number, form = 0, engines = 6, stone = true) {
  const m = moonlit(round);
  m.go({ chief: Chief.Cinder, form });
  m.me.chief = Chief.Cinder;
  m.s.mortars = m.s.mortars.filter((x) => x.owner === 1);
  for (let k = 0; k < engines; k++) {
    m.s.cells[at(4 + k, 18)] = Cell.Mortar;
    m.s.mortars.push({ owner: 0, x: 4 + k, y: 18, reload: 40 });
  }
  m.carry(NOTHING);
  for (let y = 3; y <= 9; y++) for (let x = 27; x <= 34; x++) wall(m.s, [[x, y]], stone);
  const holes = (): number[] => { const out: number[] = []; for (let y = 3; y <= 9; y++) for (let x = 27; x <= 34; x++) if (m.s.cells[at(x, y)] !== Cell.Wall) out.push(at(x, y)); return out; };
  return { ...m, holes };
}
const sorted = (cells: readonly number[]): number[] => [...cells].sort((a, b) => a - b);

test('a volley is shown for half a second, then breaks three by two, from engines still loading, once a round', () => {
  const { s, me, go, holes } = volleying(1);
  const spot = sorted(volleyCells(s, 30, 6, 0, false));
  assert.equal(spot.length, 6);
  go({ x: 30, y: 6 });
  assert.deepEqual(sorted(gameView(s, 0, 0).order.cells), spot);
  go({ order: 1 });
  assert.deepEqual([me.orders, me.wait, s.shells.length], [0, WARN_TICKS - 1, 0]);
  for (const slot of [0, 1]) assert.deepEqual(gameView(s, 0, slot).warned.map((v) => [v.owner, sorted(v.cells)]), [[0, spot]], 'both players see it');
  go({ x: 33, y: 8, order: 2 }, WARN_TICKS - 1);
  assert.deepEqual([s.shells.length, sorted(s.shells.map((b) => at(b.tx, b.ty)))], [6, spot], 'where it was ordered, and only once');
  assert.ok(s.mortars.filter((m) => m.owner === 0).every((m) => m.reload < 40), 'it cost no engine its own shot');
  go({}, 40);
  assert.deepEqual(holes(), spot);
});

test('hornets, a knocked engine and a turn of the piece change a volley, and it is refused where it would be wasted', () => {
  const stung = volleying(1);
  stung.go({ x: 30, y: 6, order: 1 });
  for (const m of stung.s.mortars.filter((x) => x.owner === 0).slice(0, 4)) m.reload = 100;
  stung.go({}, 45);
  assert.equal(stung.holes().length, 2, 'only the crews still there throw');

  const turned = volleying(1);
  turned.go({ x: 30, y: 6, rotate: 1 });
  turned.go({ order: 1 });
  turned.go({}, 45);
  assert.deepEqual(turned.holes(), sorted(volleyCells(turned.s, 30, 6, 1, false)));

  for (const [change, why] of [[{ x: 5, y: 5 }, 'own ground'], [{ x: 0, y: 0 }, 'the sea']] as const) {
    const { me, go } = volleying(1);
    go({ ...change, order: 1 });
    assert.deepEqual([me.orders, me.wait], [1, 0], why);
  }
  const late = volleying(1);
  late.s.left = WARN_TICKS;
  late.go({ x: 30, y: 6, order: 1 });
  assert.equal(late.me.orders, 1, 'too late to be thrown');
  const bare = volleying(1, 0, 0);
  bare.go({ x: 30, y: 6, order: 1 });
  assert.equal(bare.me.orders, 1, 'nobody to throw it');
  // At the edge of the ground it is cut off, never outside it.
  const { s } = volleying(1);
  for (let i = 0; i < W * H; i++) for (const turn of [0, 1]) for (const line of [false, true]) {
    const [x, y] = [i % W, Math.floor(i / W)];
    const cells = volleyCells(s, x, y, turn, line);
    const who = territories(2).findIndex((g) => x >= g.x0 && x <= g.x1 && y >= g.y0 && y <= g.y1);
    assert.ok(who < 0 ? cells.length === 0 : cells[0] === i && cells.every((c) => s.cells[c] !== Cell.Sea));
  }
});

test('a veteran volley sets timber alight or lands in a line, and its form then stays', () => {
  const young = volleying(2, 0, 6, false);
  young.go({ x: 30, y: 6, order: 1 });
  young.go({}, 40);
  assert.equal(young.s.fires.length, 0);

  const ember = volleying(3, 0, 6, false);
  ember.go({ x: 30, y: 6, order: 1 });
  let burning = 0;
  for (let k = 0; k < 40; k++) {
    ember.go({ form: 1 });
    burning = Math.max(burning, ember.s.fires.length);
  }
  assert.ok(burning >= 6, `${burning} fires`);
  assert.deepEqual([ember.me.sworn, ember.me.form], [true, 0]);

  const line = volleying(3, 1);
  line.go({ x: 30, y: 6, order: 1 });
  line.go({}, 45);
  assert.deepEqual(line.holes(), [28, 29, 30, 31, 32, 33].map((x) => at(x, 6)));
});

test('loose stones go where the block in hand does not fit, into water too, and a veteran has more or fills craters', () => {
  for (const [round, form, many] of [[1, 0, SINGLES], [3, 0, MORE_SINGLES], [3, 1, SINGLES]] as const) {
    const { s, me, go } = moonlit(round);
    go({ form });
    // A long block, and one row of ground with walls between the gaps: it fits nowhere there.
    Object.assign(me, { piece: 4, turn: 0 });
    const { piece, next } = me;
    for (let x = 7; x <= 21; x++) if (x <= 19) wall(s, [[x, 20]], true);
    const gaps = [7, 9, 11, 13, 15, 17, 19];
    for (const x of gaps) [s.cells[at(x, 20)], s.stone[at(x, 20)]] = [Cell.Mud, 0];
    go({ x: 7, y: 20, order: 1 });
    assert.deepEqual([me.singles, me.orders, me.sworn], [many, 0, round === 3]);
    s.water[at(7, 20)] = 1;
    s.cells[at(9, 20)] = Cell.Crater;
    let act = 0;
    for (const x of gaps) if (me.singles > 0) go({ x, act: ++act });
    const laid = gaps.filter((x) => s.cells[at(x, 20)] === Cell.Wall && s.stone[at(x, 20)] === 1);
    assert.equal(laid.length, many);
    assert.equal(laid.includes(9), form === 1 && round === 3, 'the crater');
    assert.deepEqual([me.singles, me.piece, me.next], [0, piece, next], 'the block in hand is still there');
    me.singles = 2;
    go({ x: 8, y: 16, act: ++act });
    assert.deepEqual([me.singles, me.piece, [7, 8, 9, 10].every((x) => s.cells[at(x, 16)] === Cell.Wall)], [2, next, true], 'where the block fits, the block goes down');
  }
  const { me, go, carry } = moonlit();
  carry(NOTHING);
  go({ x: 30, y: 6, order: 1 });
  assert.deepEqual([me.singles, me.orders], [0, 1], 'there is nothing to lay in a barrage');
});

test('an order comes back every round, to the leader only with a new moon, and unused singles do not stay', () => {
  const { s, me, go, onward, carry } = moonlit();
  const other = s.players[1]!;
  go({ order: 1 });
  assert.equal(me.singles, SINGLES);
  other.orders = 0;
  me.score = 5000;
  const seen: number[][] = [];
  for (let round = 2; round <= 5; round++) {
    carry(NOTHING);
    onward();
    assert.deepEqual([s.round, me.singles], [round, 0]);
    seen.push([me.orders, other.orders]);
    me.orders = other.orders = 0;
  }
  assert.deepEqual(seen, [[0, 1], [1, 1], [0, 1], [1, 1]]);
});

test('a commander can be changed until the first order or barrage, stays for the next match, and gives no orders in one age', () => {
  const { s, me, go, carry } = moonlit();
  go({ chief: Chief.Cinder });
  assert.equal(me.chief, Chief.Cinder);
  go({ chief: Chief.Bricklayer });
  go({ order: 1 });
  go({ chief: Chief.Cinder });
  assert.equal(me.chief, Chief.Bricklayer, 'the order was given');
  const late = moonlit();
  late.carry(NOTHING);
  late.go({ chief: Chief.Cinder });
  assert.equal(late.me.chief, Chief.Bricklayer);
  carry(NOTHING);
  Object.assign(s, { phase: Phase.Over, left: 2 });
  go({}, 3);
  assert.deepEqual([s.phase, s.players[0]!.chief, s.players[0]!.orders, s.players[0]!.sworn], [Phase.Lobby, Chief.Cinder, 1, false]);

  const old = create(1, 2, Mode.Dikes);
  Object.assign(old, { phase: Phase.Build, left: 600 });
  tideSim.step(old, [seated, seated], 0);
  tideSim.step(old, [{ ...seated, order: 1 }, seated], 1);
  assert.deepEqual([old.players[0]!.singles, old.players[0]!.orders], [0, 1]);
});

test('orders, commanders and forms go over the wire and through the state', () => {
  const trip = (input: TideInput): TideInput => {
    const w = new ByteWriter();
    tideSim.input.encode(w, input);
    return tideSim.input.decode(new ByteReader(w.finish()));
  };
  for (const chief of [0, 1, 2, 3, 4]) for (const form of [0, 1]) for (const order of [0, 1, 2, 3]) {
    const input = { ...seated, chief, form, order };
    assert.deepEqual(trip(input), input);
    for (const other of [{ chief: (chief + 1) % 5 }, { form: 1 - form }, { order: (order + 1) & 3 }]) assert.ok(!tideSim.input.equals(input, { ...input, ...other }));
  }
  assert.throws(() => trip({ ...seated, chief: 5 }), ProtocolError);
  CHIEFS.forEach((press, i) => assert.equal(pressed(seated, press).chief, i));
  FORMS.forEach((press, i) => assert.equal(pressed(seated, press).form, i));
  for (const press of [...CHIEFS, ...FORMS, 'order']) assert.deepEqual(parseCommand(JSON.stringify({ x: 1, y: 1, press })), { x: 1, y: 1, press });
  const { s, me, go } = volleying(3);
  go({ x: 30, y: 6, order: 1 });
  for (let k = 0; k < 30; k++, go()) assert.deepEqual(tideSim.deserialize(new ByteReader(bytesOf(s))), s);
  Object.assign(me, { wait: 3, ox: 5, oy: 5 });
  assert.throws(() => tideSim.deserialize(new ByteReader(bytesOf(s))), ProtocolError, 'a volley at its own ground');
  Object.assign(me, { chief: Chief.Dredge });
  assert.deepEqual(tideSim.deserialize(new ByteReader(bytesOf(s))), s, 'a bank belongs there');
  for (const wrong of [{ ox: 30, oy: 6 }, { wait: LIGHT_TICKS }, { chief: Chief.Bricklayer }]) {
    const was = { ...me };
    Object.assign(me, wrong);
    assert.throws(() => tideSim.deserialize(new ByteReader(bytesOf(s))), ProtocolError, JSON.stringify(wrong));
    Object.assign(me, was);
  }
});

test('a bank rises after half a second in a line on free ground, dry, wet or under fire, longer or over craters for a veteran', () => {
  for (const [round, form, long] of [[1, 0, 5], [3, 0, 7], [3, 1, 5]] as const) for (const phase of [Phase.Build, Phase.Barrage, Phase.Tide]) {
    const { s, me, go } = moonlit(round);
    go({ chief: Chief.Dredge, form });
    Object.assign(me, { chief: Chief.Dredge });
    Object.assign(s, { phase, left: 150 });
    for (let x = 4; x <= 18; x++) [s.cells[at(x, 20)], s.stone[at(x, 20)]] = [Cell.Mud, 0];
    s.cells[at(12, 20)] = Cell.Crater;
    s.water[at(10, 20)] = 1;
    const line = Array.from({ length: long }, (_, k) => at(11 - (long >> 1) + k, 20)).filter((i) => i !== at(12, 20) || (form === 1 && round === 3));
    go({ chief: Chief.Dredge, form, x: 11, y: 20 });
    assert.deepEqual(sorted(gameView(s, 0, 0).order.cells), line);
    go({ chief: Chief.Dredge, form, order: 1 });
    assert.deepEqual([me.orders, me.wait], [0, WARN_TICKS - 1]);
    assert.deepEqual(gameView(s, 0, 1).warned.map((w) => [w.owner, w.chief, sorted(w.cells)]), [[0, Chief.Dredge, line]], 'the other player sees it coming');
    assert.ok(line.every((i) => s.cells[i] !== Cell.Wall), 'not yet');
    go({ chief: Chief.Dredge, form, x: 3, y: 3 }, WARN_TICKS - 1);
    assert.deepEqual(line.map((i) => [s.cells[i], s.stone[i]]), line.map(() => [Cell.Wall, 1]), `round ${round}, form ${form}, phase ${phase}`);
    assert.equal(s.cells[at(12, 20)] === Cell.Crater, !line.includes(at(12, 20)));
  }
  for (const [x, y, why] of [[30, 6, 'enemy ground'], [0, 0, 'the sea']] as const) {
    const { me, go } = moonlit();
    Object.assign(me, { chief: Chief.Dredge });
    go({ chief: Chief.Dredge, x, y, order: 1 });
    assert.deepEqual([me.orders, me.wait], [1, 0], why);
  }
});

/** Player 0 as Magpie in a barrage, with four enemy engines in a row two apart and a wall two rows above each. */
function turning(round: number, form = 0): ReturnType<typeof moonlit> & { engines: () => TideState['mortars'] } {
  const m = moonlit(round);
  m.go({ chief: Chief.Magpie, form });
  m.me.chief = Chief.Magpie;
  m.carry(NOTHING);
  m.s.mortars = m.s.mortars.filter((x) => x.owner === 0);
  for (let y = 2; y <= 12; y++) for (let x = 25; x <= 40; x++) m.s.cells[at(x, y)] = Cell.Mud;
  for (const x of [28, 30, 32, 34]) {
    m.s.cells[at(x, 8)] = Cell.Mortar;
    m.s.mortars.push({ owner: 1, x, y: 8, reload: 0 });
    wall(m.s, [[x, 6]], true);
  }
  return { ...m, go: (more = {}, times) => m.go({ chief: Chief.Magpie, form, ...more }, times), engines: () => m.s.mortars.filter((x) => x.owner === 1) };
}

test('turncoats fire at their own walls unless they fired first, and a veteran reaches further or drives off the crews', () => {
  const { s, me, go, engines } = turning(1);
  go({ x: 31, y: 8 });
  const aim = gameView(s, 0, 0).order;
  assert.deepEqual([sorted(aim.engines), sorted(aim.cells)], [[28, 30, 32, 34].map((x) => at(x, 8)), [28, 30, 32, 34].map((x) => at(x, 6))]);
  go({ order: 1 });
  assert.equal(me.orders, 0);
  engines()[1]!.reload = 40; // its owner was quick
  go({}, WARN_TICKS - 1);
  assert.deepEqual(sorted(s.shells.map((b) => at(b.tx, b.ty))), [28, 32, 34].map((x) => at(x, 6)));
  assert.deepEqual(engines().map((m) => m.reload === 40), [true, false, true, true], 'the three have fired and load again, the other goes on loading');
  go({}, 30);
  assert.deepEqual([28, 30, 32, 34].map((x) => s.cells[at(x, 6)] === Cell.Wall), [false, true, false, false]);

  for (const [round, form, x, reached, reload] of [[1, 0, 36, 1, 40], [3, 0, 37, 2, 40], [3, 1, 31, 4, KNOCKED_TICKS]] as const) {
    const t = turning(round, form);
    t.go({ x, y: 8, order: 1 });
    t.go({}, WARN_TICKS - 1);
    assert.deepEqual([t.s.shells.length, t.engines().filter((m) => m.reload === reload).length], [reached, reached], `round ${round}, form ${form}`);
  }
  for (const [x, y, why] of [[5, 5, 'own ground'], [38, 11, 'nobody near'], [0, 0, 'the sea']] as const) {
    const t = turning(1);
    t.go({ x, y, order: 1 });
    assert.deepEqual([t.me.orders, t.me.wait], [1, 0], why);
  }
});

test('one shot after a second of light opens a line, through hides, in the barrage and until the water moves', () => {
  const heron = (round: number, form = 0): ReturnType<typeof volleying> => {
    const v = volleying(round, form);
    Object.assign(v.me, { chief: Chief.Heron });
    return { ...v, go: (more = {}, times) => v.go({ chief: Chief.Heron, form, ...more }, times) };
  };
  for (const [round, form, wide] of [[1, 0, 3], [3, 0, 5], [3, 1, 3]] as const) {
    const { s, me, go, holes } = heron(round, form);
    s.pumps.push({ owner: 1, x: 31, y: 6, left: 100, kind: Special.Hides });
    go({ x: 31, y: 6, order: 1 });
    assert.deepEqual([me.wait, s.shells.length, gameView(s, 0, 1).warned[0]!.cells.length], [LIGHT_TICKS - 1, 0, wide]);
    go({}, LIGHT_TICKS - 1);
    assert.equal(s.shells.length, 1);
    go({}, 30);
    assert.deepEqual(holes(), Array.from({ length: wide }, (_, k) => at(31 - (wide >> 1) + k, 6)));
    assert.equal(s.cells[at(31, 6)] === Cell.Crater, form === 1);
  }
  for (const [left, given] of [[risesAt(Mode.Moon) + LIGHT_TICKS + 1, true], [risesAt(Mode.Moon) + LIGHT_TICKS, false]] as const) {
    const { s, me, go, holes } = heron(1);
    Object.assign(s, { phase: Phase.Tide, left });
    go({ x: 31, y: 6, order: 1 });
    assert.equal(me.orders === 0, given);
    go({}, 45);
    assert.equal(holes().length, given ? 3 : 0);
  }
  const gone = heron(1);
  gone.go({ x: 31, y: 6, order: 1 });
  for (const m of gone.s.mortars.filter((x) => x.owner === 0)) m.reload = 100;
  gone.go({}, 50);
  assert.equal(gone.holes().length, 0, 'hornets stop it');
});

test('every order is heard once and announced for the seat that gave it', () => {
  for (const [chief, kinds] of [[Chief.Dredge, ['bank']], [Chief.Magpie, ['turncoats']], [Chief.Heron, ['light', 'lance']]] as const) {
    const { s, me } = turning(1);
    Object.assign(me, { chief });
    const cues = new Cues();
    const look = (): ReturnType<typeof gameView> => structuredClone(gameView(s, 0, 0));
    let last = look();
    cues.next(last, 0, (x) => (x >= 24 ? 1 : 0), 0);
    const heard: string[] = [];
    const given: number[] = [];
    const [x, y] = chief === Chief.Dredge ? [11, 20] : [31, 8];
    for (let k = 1; k < 60; k++) {
      tideSim.step(s, [{ ...seated, chief, x, y, order: 1 }, bot], 5000 + k);
      const now = look();
      heard.push(...cues.next(now, 0, (a) => (a >= 24 ? 1 : 0), k * 50).map((c) => c.kind));
      given.push(...ordersGiven(last, now));
      last = now;
    }
    for (const kind of kinds) assert.equal(heard.filter((h) => h === kind).length, 1, kind);
    assert.deepEqual(given, [0]);
  }
});

test('the rivals choose their commanders and give every order there is', () => {
  const given = new Set<string>();
  for (let k = 0; k < 6; k++) {
    let r = k + 1;
    const random = (): number => (r = (Math.imul(r, 1664525) + 1013904223) >>> 0) / 2 ** 32;
    const personas = k % 2 === 0 ? [1, 2] : [3, 4];
    const s = tideSim.create(40 + k, 2);
    Object.assign(s, { phase: Phase.Build, left: 600, level: k < 2 ? 1 : 2 });
    const rivals = personas.map((p) => new Rival(p, random));
    let inputs = personas.map((persona) => ({ ...bot, human: true, persona }));
    for (let tick = 0; s.phase !== Phase.Over; tick++) {
      const before = s.players.map((p) => p.orders);
      inputs = inputs.map((input, slot) => {
        const c = rivals[slot]!.next(s, slot, tick);
        return c === null ? input : c.press === undefined ? { ...input, x: c.x, y: c.y } : pressed({ ...input, x: c.x, y: c.y }, c.press);
      });
      tideSim.step(s, inputs, tick);
      s.players.forEach((p, i) => { if (p.orders < before[i]!) given.add(`${p.chief} ${s.round >= 3 ? p.form : 'young'}`); });
    }
  }
  assert.deepEqual([...given].sort(), [1, 2, 3, 4].flatMap((c) => [`${c} ${RIVALS.find((p) => p?.chief === c)!.form}`, `${c} young`]).sort());
});

test('every commander has a face and short lines, and never speaks while shells fly', () => {
  assert.equal(PORTRAITS.length, PERSONAS.length);
  assert.deepEqual([ORDER_ICONS.length, ARM_ICONS.length], [CHIEF_NAMES.length, ARMS.length]);
  assert.deepEqual(CHIEF_NAMES.map((c) => c.name), Object.keys(Chief));
  for (const p of PERSONAS) for (const line of Object.values(p.says)) assert.ok(line.split(' ').length <= 8, line);

  const s = tideSim.create(5, 2);
  s.players.forEach((p) => Object.assign(p, { human: true }));
  Object.assign(s.players[0]!, { chief: Chief.Cinder });
  Object.assign(s.players[1]!, { persona: 4 });
  const voices = new Voices();
  const at = (phase: number, round = 1): ReturnType<Voices['next']> => (Object.assign(s, { phase, round }), voices.next(structuredClone(gameView(s, 0)))); // a page gets a copy each time
  assert.deepEqual(at(Phase.Lobby), []);
  assert.deepEqual(gameView(s, 0).players.map(faceOf), [2, 4], 'a person has the face of the commander, a program its own');
  assert.deepEqual(at(Phase.Build).map((w) => w.text), [PERSONAS[2].says.begin, PERSONAS[4].says.begin]);
  assert.deepEqual(at(Phase.Build), [], 'said once');
  s.players[0]!.orders = 0;
  assert.deepEqual(at(Phase.Barrage), [], 'the order waits for quiet');
  assert.deepEqual(at(Phase.Tide).map((w) => [w.slot, w.text]), [[0, PERSONAS[2].says.order]]);
  Object.assign(s.players[1]!, { gain: 9, score: 9 });
  assert.deepEqual(at(Phase.Result).map((w) => [w.text, w.mood]), [[PERSONAS[2].says.bad, 'sour'], [PERSONAS[4].says.good, 'glad']]);
  at(Phase.Build, 2);
  at(Phase.Result, 2);
  assert.deepEqual(at(Phase.Build, 3).map((w) => w.text), [PERSONAS[2].says.veteran, PERSONAS[4].says.veteran]);
  assert.deepEqual(at(Phase.Over, 5).map((w) => w.text), [PERSONAS[2].says.lost, PERSONAS[4].says.won]);

  // An open page can go from a match of four, with a word still owed, to one of two: a replay, or another host.
  const four = tideSim.create(5, 4);
  Object.assign(four, { phase: Phase.Barrage });
  const open = new Voices();
  open.next(structuredClone(gameView(four, 0)));
  four.players[3]!.orders = 0;
  open.next(structuredClone(gameView(four, 0)));
  for (let k = 0; k < 2; k++) assert.deepEqual(open.next(structuredClone(gameView(tideSim.create(5, 2), 0))), []);
});
