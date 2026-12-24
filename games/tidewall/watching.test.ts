import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { hashState } from '../../ts/src/lockstep/server.ts';
import { SimNetwork, type LinkConditions } from '../../ts/src/net/simulated.ts';
import { osEntropy } from '../../ts/src/security/entropy.ts';
import { Rival } from './ai.ts';
import { Crew } from './crew.ts';
import { GameError } from './errors.ts';
import { FeedError, FeedWriter, decodeFeed, encodeRows, encodeState } from './feed.ts';
import { Host, MAX_STATE_BYTES, SIM_ID } from './host.ts';
import { Player, pressed } from './player.ts';
import { MAX_REPLAY_BYTES, Playback, Recorder, readReplay } from './replay.ts';
import { parseWatch, playScreen } from './screens.ts';
import { MAX_MORTARS, Mode, Phase, create, tideSim, type TideInput, type TideState } from './sim.ts';
import { ReplayStore } from './store.ts';
import { Watcher } from './watcher.ts';

const hash = (s: TideState): number => hashState(tideSim, s);
const code = (wanted: string) => (e: unknown): boolean => e instanceof FeedError && e.code === wanted;

/** A match between two rivals, recorded, with a pause in it. `hashes` has the state after each unpaused tick. */
function recorded(rounds = 5, mode: number = Mode.Moon): { files: Uint8Array[]; hashes: number[] } {
  const files: Uint8Array[] = [];
  const recorder = new Recorder(SIM_ID, (file) => files.push(file));
  const s = create(12, 2, mode);
  let r = 99;
  const random = (): number => (r = (Math.imul(r, 1664525) + 1013904223) >>> 0) / 2 ** 32;
  const rivals = [1, 3].map((p) => new Rival(p, random, true));
  const inputs: TideInput[] = [1, 3].map((persona) => ({ ...tideSim.neutralInput, human: true, persona }));
  const hashes: number[] = [];
  let begun = false;
  for (let tick = 0; s.phase !== Phase.Over && s.round <= rounds; tick++) {
    rivals.forEach((rival, i) => {
      const c = rival.next(s, i, tick);
      let input = { ...inputs[i]! };
      if (c !== null) Object.assign(input, { x: c.x, y: c.y });
      if (c?.press !== undefined) input = pressed(input, c.press);
      if (i === 0 && (tick === 900 || tick === 1100)) input.pause = (input.pause + 1) & 3;
      inputs[i] = input;
    });
    const row = [...inputs];
    tideSim.step(s, row, tick);
    recorder.tick(tick, row, s);
    begun ||= s.phase === Phase.Build;
    if (begun && !s.paused) hashes.push(hash(s));
  }
  recorder.finish();
  return { files, hashes };
}

const MATCH = recorded();

test('a recorded match plays back tick for tick, without its pause', () => {
  assert.equal(MATCH.files.length, 1);
  const file = MATCH.files[0]!;
  assert.ok(file.length < 80_000, `${file.length} bytes`);
  const replay = readReplay(file, SIM_ID);
  let now = 0;
  const p = new Playback(replay, () => now);
  assert.equal(p.length, MATCH.hashes.length - 1);
  assert.equal(hash(p.state), MATCH.hashes[0]);
  for (let i = 1; i <= p.length; i++) {
    now += 50;
    p.update();
    assert.equal(p.position, i);
    if (hash(p.state) !== MATCH.hashes[i]) assert.fail(`another state at ${i}`);
    assert.ok(!p.state.paused);
  }
  assert.deepEqual([p.playing, p.state.phase], [false, Phase.Over]);
  assert.deepEqual(replay.marks.slice(0, 5).map((m) => m.phase), [Phase.Build, Phase.Barrage, Phase.Tide, Phase.Result, Phase.Build]);
  p.toggle();
  assert.deepEqual([p.playing, p.position], [true, 0]);
});

test('a replay keeps what the moon added, and a match of one age is still one', () => {
  const p = new Playback(readReplay(MATCH.files[0]!, SIM_ID), () => 0);
  assert.equal(p.state.mode, Mode.Moon);
  let stones = 0;
  for (let to = 0; to < p.length; to += 400) {
    p.seek(to);
    stones = Math.max(stones, p.state.stone.reduce((a, b) => a + b, 0));
  }
  p.seek(p.length);
  assert.ok(stones > 10, `${stones} stones`);
  // One weapon a round, never the same twice.
  for (const q of p.state.players) assert.equal(q.spent.toString(2).replaceAll('0', '').length, 5);
  for (const mode of [Mode.Dikes, Mode.Bronze]) {
    const { files, hashes } = recorded(2, mode);
    const one = new Playback(readReplay(files[0]!, SIM_ID), () => 0);
    one.seek(one.length);
    assert.deepEqual([one.state.mode, hash(one.state)], [mode, hashes[one.length]]);
    assert.ok(one.state.stone.every((v) => v === 0));
  }
});

test('a replay can be shown from any point, stopped, and run at any speed', () => {
  let now = 1000;
  const p = new Playback(readReplay(MATCH.files[0]!, SIM_ID), () => now);
  for (const to of [3000, 17, 0, 99, 100, 101, p.length, 5000, -5, 1e9]) {
    p.seek(to);
    const want = Math.max(0, Math.min(p.length, to));
    assert.deepEqual([p.position, hash(p.state)], [want, MATCH.hashes[want]], `seek ${to}`);
  }
  p.seek(1000);
  p.setSpeed(4);
  now += 1000;
  p.update();
  assert.equal(p.position, 1080);
  p.toggle();
  now += 60_000;
  p.update();
  assert.equal(p.position, 1080);
  p.toggle();
  p.setSpeed(0.5);
  now += 1000;
  p.update();
  assert.deepEqual([p.position, hash(p.state)], [1090, MATCH.hashes[1090]]);
});

test('a match given up at once is not kept, and one left halfway is', () => {
  const files: Uint8Array[] = [];
  const recorder = new Recorder(SIM_ID, (f) => files.push(f));
  const s = tideSim.create(3, 2);
  const human = { ...tideSim.neutralInput, human: true, x: 5, y: 5 };
  let tick = 0;
  const step = (input: TideInput): void => {
    const row = [input, tideSim.neutralInput];
    tideSim.step(s, row, tick);
    recorder.tick(tick++, row, s);
  };
  step(human);
  step({ ...human, act: 1 });
  for (let i = 0; i < 100; i++) step({ ...human, act: 1 });
  step({ ...human, act: 1, again: 1 });
  assert.equal(files.length, 0);
  for (let i = 0; i < 900; i++) step({ ...human, act: 1, again: 1 });
  step({ ...human, act: 1, again: 2 });
  step({ ...human, act: 1, again: 3 });
  assert.equal(files.length, 1);
  const p = new Playback(readReplay(files[0]!, SIM_ID), () => 0);
  p.seek(p.length);
  assert.equal(p.state.phase, Phase.Tide);
});

test('hostile replays: only a coded refusal escapes, and changed play is noticed', () => {
  const file = recorded(1).files[0]!;
  assert.throws(() => readReplay(new Uint8Array(), SIM_ID), code('malformed'));
  assert.throws(() => readReplay(new TextEncoder().encode('hello, this is not a replay at all, only some text'), SIM_ID), code('malformed'));
  assert.throws(() => readReplay(file, new Uint8Array(32)), code('other_rules'));
  assert.throws(() => readReplay(new Uint8Array(MAX_REPLAY_BYTES + 1), SIM_ID), code('too_long'));
  let seed = 11;
  const rand = (n: number): number => ((seed = (Math.imul(seed, 1103515245) + 12345) >>> 0) >>> 8) % n;
  const refused = new Map<string, number>();
  for (let k = 0; k < 150; k++) {
    const bad = file.slice(0, k % 5 === 0 ? rand(file.length) : file.length);
    for (let i = 0; i < 1 + rand(3) && bad.length > 0; i++) bad[k % 3 === 0 ? 36 + rand(Math.max(1, Math.min(900, bad.length - 36))) : k % 10 === 1 ? 4 + rand(32) : rand(bad.length)] = rand(256); // the header, the rules' id, or anywhere
    try {
      new Playback(readReplay(bad, SIM_ID), () => 0).seek(1e9);
    } catch (e) {
      if (!(e instanceof FeedError)) throw e;
      refused.set(e.code, (refused.get(e.code) ?? 0) + 1);
    }
  }
  for (const c of ['malformed', 'other_rules', 'diverged']) assert.ok((refused.get(c) ?? 0) > 0, `${c}: ${JSON.stringify([...refused])}`);
});

test('hostile feed messages: only FeedError escapes, and the largest state fits', () => {
  const s = tideSim.create(1, 4);
  for (let i = 0; i < s.cells.length; i++) [s.cells[i], s.stone[i], s.water[i]] = i % 2 === 0 ? [1, 0, 1] : [2, 1, 1];
  s.shells = Array.from({ length: 4 * MAX_MORTARS }, () => ({ owner: 3, fx: 9, fy: 9, tx: 9, ty: 9, left: 9, total: 9, kind: 3, hops: 4 }));
  s.mortars = Array.from({ length: 4 * MAX_MORTARS }, () => ({ owner: 3, x: 9, y: 9, reload: 9 }));
  s.blasts = Array.from({ length: 4 * MAX_MORTARS }, () => ({ x: 9, y: 9, left: 8, kind: 3 }));
  s.pumps = Array.from({ length: 8 }, () => ({ owner: 3, x: 9, y: 9, left: 100, kind: 2 }));
  s.fires = Array.from({ length: 96 }, () => ({ x: 9, y: 9, left: 50 }));
  const state = encodeState(s, 2 ** 31);
  assert.ok(state.length <= MAX_STATE_BYTES);
  const row = (x: number): TideInput[] => Array.from({ length: 4 }, () => ({ ...tideSim.neutralInput, human: true, x }));
  const rows = encodeRows(77, [row(1), row(1), row(2)], 5);
  assert.deepEqual(decodeFeed(rows), { kind: 'rows', first: 77, rows: [row(1), row(1), row(2)], hash: 5 });
  assert.equal(decodeFeed(state).kind, 'state');
  let seed = 3;
  const rand = (n: number): number => ((seed = (Math.imul(seed, 1103515245) + 12345) >>> 0) >>> 8) % n;
  for (let k = 0; k < 3000; k++) {
    const source = [rows, state, Uint8Array.from({ length: rand(60) }, () => rand(256))][k % 3]!;
    const bad = source.slice(0, rand(4) === 0 ? rand(source.length + 1) : source.length);
    for (let i = 0; i < 1 + rand(4) && bad.length > 0; i++) bad[rand(bad.length)] = rand(256);
    try {
      decodeFeed(bad);
    } catch (e) {
      if (!(e instanceof FeedError)) throw e;
    }
  }
  assert.throws(() => new FeedWriter(0, () => {}), RangeError);
});

const SERVER = '10.0.0.1:5000';

/** A host whose rivals play by themselves, and every tick's hash. */
function show(personas: readonly number[]) {
  const net = new SimNetwork(21);
  const clock = { now: () => net.now, entropy: osEntropy };
  const truth = new Map<number, number>();
  const host = new Host({ ...clock, socket: net.createSocket(SERVER), address: SERVER, seats: personas.length as 2 | 4, seed: 8, unixNow: () => 1_000_000 + net.now, onTick: (tick, _row, s) => truth.set(tick, hash(s)) });
  let ports = 7000;
  /** Each address's newest socket. */
  const sockets = new Map<string, string>();
  const socket = (ip: string, link: Partial<LinkConditions>) => async () => {
    sockets.set(ip, `${ip}:${ports++}`);
    return net.createSocket(sockets.get(ip)!, link);
  };
  const crew = new Crew(host, personas.map((_, i) => i), (invite, persona) => new Player({ ...clock, invite, persona, openSocket: socket('10.0.2.1', {}) }), true);
  personas.forEach((p, i) => crew.seat(i, p));
  const watchers: Watcher[] = [];
  const watch = async (n: number, link: Partial<LinkConditions>): Promise<Watcher> => {
    const w = new Watcher({ ...clock, invite: host.watchInvite(n), openSocket: socket(`10.0.4.${n + 1}`, link) });
    watchers.push(w);
    await w.connect();
    return w;
  };
  const run = async (ms: number): Promise<void> => {
    for (let t = 0; t < ms; t += 10) {
      net.advance(10);
      host.update();
      crew.update();
      for (const w of watchers) {
        const before = w.tick;
        w.update();
        if (w.state !== undefined && w.tick !== before) assert.equal(hash(w.state), truth.get(w.tick), `tick ${w.tick}`);
      }
      await Promise.resolve();
    }
  };
  return { net, clock, host, crew, sockets, watch, run };
}

test('rivals start their own match, and watchers on bad links see every tick of it as it was', async () => {
  const { net, host, crew, sockets, watch, run } = show([1, 4]);
  await run(5000);
  assert.equal(host.game.authoritativeState.phase, Phase.Build);
  const good = await watch(0, { latencyMs: 20 });
  const poor = await watch(1, { latencyMs: 200, jitterMs: 80, loss: 0.15 });
  await run(20_000);
  const late = await watch(2, { latencyMs: 40 });
  await run(25_000);
  assert.equal(host.watching, 3);
  for (const [w, behind] of [[good, 40], [poor, 90], [late, 40]] as const) {
    assert.equal(w.link.status, 'connected');
    assert.equal(w.jumps, 1);
    assert.ok(host.game.headTick - w.tick < behind, `${host.game.headTick - w.tick} ticks behind`);
  }
  const seen = good.state!;
  assert.deepEqual([seen.mode, seen.stone.some((v) => v === 1), seen.players.every((p) => p.spent !== 0)], [Mode.Moon, true, true], 'the watcher sees stone, and what is spent');
  assert.ok(crew.seat(0, 0));
  assert.ok(!crew.seat(1, 0), 'the last rival was sent away');
  // Cut off for longer than the connection lives: it comes back to the match as it stands.
  net.setConditions(sockets.get('10.0.4.1')!, { loss: 1 });
  await run(40_000);
  assert.ok(good.jumps >= 2, 'it never came back');
  assert.ok(host.game.headTick - good.tick < 40);
});

test('an invite to watch gives no seat, and a watcher who speaks is cut off', async () => {
  const { host, clock, net, watch, run } = show([1, 2]);
  await run(1000);
  const w = await watch(0, {});
  await run(1500);
  assert.equal(host.watching, 1);
  w.link.net!.sendReliable(new Uint8Array([1, 2, 3]));
  await run(500);
  assert.equal(host.watching, 0);
  const openSocket = async () => net.createSocket('10.0.9.1:1');
  assert.throws(() => new Player({ ...clock, openSocket, invite: host.watchInvite(1) }), (e) => e instanceof GameError && e.code === 'bad_invite');
  assert.throws(() => new Watcher({ ...clock, openSocket, invite: host.invite(1) }), (e) => e instanceof GameError && e.code === 'bad_invite');
  // Renamed by hand, the token still says what it is: the host seats nobody on it.
  const forged = new Player({ ...clock, openSocket, invite: host.watchInvite(1).replace('tidewall1-watch', 'tidewall1') });
  await forged.connect();
  for (let i = 0; i < 100; i++) {
    forged.update();
    await run(20);
  }
  assert.deepEqual(host.game.authoritativeState.players.map((p) => p.persona), [1, 2]);
  assert.throws(() => host.invite(128), RangeError);
  assert.throws(() => host.watchInvite(8), RangeError);
});

test("the page's replay commands are checked, and a replay opens only between matches", async () => {
  assert.deepEqual(parseWatch('{"do":"seek","position":40,"x":1}'), { do: 'seek', position: 40 });
  assert.deepEqual(parseWatch('{"do":"speed","speed":0.5}'), { do: 'speed', speed: 0.5 });
  for (const bad of ['', 'null', '[]', '{}', '{"do":"seek"}', '{"do":"seek","position":1.5}', '{"do":"seek","position":null}', '{"do":"speed","speed":3}', '{"do":"constructor"}']) assert.equal(parseWatch(bad), null, bad);
  const s = tideSim.create(1, 2);
  const presses: unknown[] = [];
  const player = { status: '', attempts: 1, game: { state: s, stats: {}, slot: 0, localTick: 0 }, command: (c: unknown) => presses.push(c) } as unknown as Player;
  const files: (Uint8Array | null)[] = [null, new Uint8Array([1]), MATCH.files[0]!];
  const screen = playScreen(player, () => 0, undefined, () => {
    const f = files.shift()!;
    return f === null ? null : readReplay(f, SIM_ID);
  });
  assert.match(screen.watch({ do: 'open' })!, /No match/);
  assert.match(screen.watch({ do: 'open' })!, /cannot be shown/);
  assert.match(screen.watch({ do: 'toggle' })!, /no replay/);
  const playing = screen.view().scene;
  assert.equal(screen.watch({ do: 'open' }), null);
  const v = screen.view();
  assert.deepEqual([v.watch?.kind, v.slot], ['replay', -1]);
  assert.notEqual(v.scene, playing);
  screen.command({ x: 1, y: 1, press: 'act' });
  assert.equal(presses.length, 0, 'a press went through to the match behind');
  assert.equal(screen.watch({ do: 'leave' }), null);
  assert.equal(screen.view().watch, null);
  s.phase = Phase.Build;
  assert.match(screen.watch({ do: 'open' })!, /between matches/);
  assert.equal(screen.view().canReplay, false);
});

test('replay files: the newest is found, names sort by time, and other files are left alone', () => {
  const dir = mkdtempSync(join(tmpdir(), 'tidewall-'));
  try {
    const store = new ReplayStore(join(dir, 'replays'), SIM_ID);
    assert.equal(store.newestPath(), null);
    const file = MATCH.files[0]!;
    store.save(file, new Date('2026-12-24T10:00:00.005Z'));
    const last = store.save(file, new Date('2026-12-24T10:00:01.000Z'));
    store.save(file, new Date('2025-01-01T00:00:00.000Z'));
    writeFileSync(join(dir, 'replays', 'zzz.twr'), 'x');
    assert.equal(store.newestPath(), last);
    assert.equal(store.read(last).rows.length, readReplay(file, SIM_ID).rows.length);
    assert.throws(() => store.read(join(dir, 'replays', 'zzz.twr')), code('malformed'));
    assert.throws(() => store.save(file, new Date('2026-12-24T10:00:01.000Z')), /EEXIST/);
  } finally {
    rmSync(dir, { recursive: true });
  }
});
