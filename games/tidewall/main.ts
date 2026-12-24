import { randomInt } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { parseArgs } from 'node:util';
import { ProtocolError } from '../../ts/src/core/bytes.ts';
import type { DatagramSocket } from '../../ts/src/net/transport.ts';
import { bindUdp } from '../../ts/src/net/udp.ts';
import { parseSocketAddress } from '../../ts/src/net/wire-v2.ts';
import { osEntropy } from '../../ts/src/security/entropy.ts';
import { Crew } from './crew.ts';
import { GameError } from './errors.ts';
import { FeedError } from './feed.ts';
import { Host, MAX_WATCHERS, SIM_ID, splitInvite } from './host.ts';
import { Player } from './player.ts';
import { Playback, Recorder } from './replay.ts';
import { playScreen, replayScreen, showScreen, watcherScreen, type Screen } from './screens.ts';
import { isSeatCount } from './sim.ts';
import { impaired, redirected } from './sockets.ts';
import { ReplayStore } from './store.ts';
import { Watcher } from './watcher.ts';
import { serveScreen } from './web.ts';
import { MODES, PERSONAS } from './web/names.ts';

const USAGE = `Tidewall

  node games/tidewall/main.ts local [--players 1..4] [--seats 2|4] [--mode moon|dikes|bronze] [--rivals names] [--lag ms] [--loss percent]
      Play on this PC: one page per player. --lag and --loss make the LAST player's link bad.
  node games/tidewall/main.ts host --address <ip:port> [--seats 2|4] [--mode moon|dikes|bronze] [--rivals names] [--watchers 0..8]
      Host for others and play seat 1. Writes one invite file per other seat; a program keeps the seat until they come.
      --watchers writes that many invites that only watch.
      <ip:port> is what they connect to: your LAN address, or your public one with that UDP port forwarded.
  node games/tidewall/main.ts join <invite file>
      Play, or watch, by the kind of invite.
  node games/tidewall/main.ts show [--seats 2|4] [--mode moon|dikes|bronze] [--rivals names]
      Watch the rivals play each other.
  node games/tidewall/main.ts replay [file]
      Watch a recorded match: the newest one here, or a file you were given.

Programs play the empty seats. --rivals names them in seat order, as in --rivals heron,magpie:
${PERSONAS.map((p) => `  ${p.name}: ${p.style}`).join('\n')}`;

/** Who sits down when nobody is named. */
const USUAL = [1, 2, 4, 3];

const now = (): number => performance.now();
const anySocket = (): Promise<DatagramSocket> => bindUdp('0.0.0.0', 0);

function integer(text: string | undefined, fallback: number, name: string, min: number, max: number): number {
  const v = text === undefined ? fallback : Number(text);
  if (!Number.isInteger(v) || v < min || v > max) throw new GameError('bad_option', `--${name} must be a whole number from ${min} to ${max}`);
  return v;
}

function seatsOf(text: string | undefined, atLeast = 2): 2 | 4 {
  const v = integer(text, atLeast > 2 ? 4 : 2, 'seats', 2, 4);
  if (!isSeatCount(v) || v < atLeast) throw new GameError('bad_option', `--seats must be 2 or 4, and at least the number of players`);
  return v;
}

const store = new ReplayStore(join(import.meta.dirname, 'replays'), SIM_ID);
/** A match that cannot be saved is said aloud, and the game goes on. */
const recorder = new Recorder(SIM_ID, (file) => {
  try {
    console.log(`replay saved: ${store.save(file, new Date())}`);
  } catch (e) {
    console.error(`the replay could not be saved: ${e instanceof Error ? e.message : String(e)}`);
  }
});

const running: { update(): void; close(): void }[] = [];

async function startHost(address: string, bind: string, seats: 2 | 4, mode: number): Promise<Host> {
  const host = new Host({ socket: await bindUdp(bind, Number(address.slice(address.lastIndexOf(':') + 1))), address, seats, mode, seed: randomInt(2 ** 32), now, unixNow: Date.now, entropy: osEntropy, onTick: (tick, inputs, state) => recorder.tick(tick, inputs, state) });
  running.push({ update: () => host.update(), close: () => (recorder.finish(), host.close()) });
  return host;
}

function modeOf(text: string | undefined): number {
  if (text === undefined) return 0;
  const i = MODES.findIndex((m) => m.option === text.toLowerCase());
  if (i < 0) throw new GameError('bad_option', `--mode must be ${MODES.map((m) => m.option).join(', ')}`);
  return i;
}

function rivalsOf(text: string | undefined): readonly number[] {
  if (text === undefined) return USUAL;
  return text.split(',').map((name) => {
    const i = PERSONAS.findIndex((p) => p.name.toLowerCase() === name.trim().toLowerCase());
    if (i < 0) throw new GameError('bad_option', `--rivals: nobody is called "${name.trim()}"; there are ${PERSONAS.map((p) => p.name).join(', ')}`);
    return i;
  });
}

/** Programs for the seats from `first` on; the usual ones, or the bot in the rules, where fewer are named. */
function startCrew(host: Host, seats: number, first: number, rivals: readonly number[], openSocket = anySocket, show = false): Crew {
  const open = Array.from({ length: seats - first }, (_, i) => first + i);
  const crew = new Crew(host, open, (invite, persona) => new Player({ openSocket, invite, now, entropy: osEntropy, persona }), show);
  open.forEach((seat, i) => crew.seat(seat, rivals[i] ?? 0));
  running.push(crew);
  return crew;
}

async function serve(screen: Screen, port: number): Promise<string> {
  return (await serveScreen(screen, port)).url;
}

async function startPlayer(invite: string, port: number, openSocket = anySocket, crew?: Crew): Promise<string> {
  const player = new Player({ openSocket, invite, now, entropy: osEntropy });
  await player.connect();
  running.push(player);
  // Only a host has the ticks a replay is made of.
  const newest = crew === undefined ? undefined : () => {
    const path = store.newestPath();
    return path === null ? null : store.read(path);
  };
  return serve(playScreen(player, now, crew, newest), port);
}

async function main(): Promise<void> {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: { players: { type: 'string' }, seats: { type: 'string' }, mode: { type: 'string' }, rivals: { type: 'string' }, watchers: { type: 'string' }, lag: { type: 'string' }, loss: { type: 'string' }, address: { type: 'string' }, port: { type: 'string' } },
  });
  const port = integer(values.port, 8100, 'port', 1024, 65_000);
  const [command, file] = positionals;
  const rivals = rivalsOf(values.rivals);
  const mode = modeOf(values.mode);
  if (command === 'local') {
    const players = integer(values.players, 1, 'players', 1, 4);
    const link = { lagMs: integer(values.lag, 0, 'lag', 0, 2000), lossPercent: integer(values.loss, 0, 'loss', 0, 90) };
    const seats = seatsOf(values.seats, players);
    const host = await startHost('127.0.0.1:41000', '127.0.0.1', seats, mode);
    const crew = startCrew(host, seats, players, rivals);
    for (let i = 0; i < players; i++) {
      const bad = i === players - 1 && (link.lagMs > 0 || link.lossPercent > 0);
      const url = await startPlayer(host.invite(i), port + i, bad ? async () => impaired(await anySocket(), link) : anySocket, i === 0 ? crew : undefined);
      console.log(`player ${i + 1}: ${url}${bad ? `  (${link.lagMs} ms each way, ${link.lossPercent}% loss)` : ''}`);
    }
  } else if (command === 'host') {
    const address = values.address;
    if (address === undefined) throw new GameError('usage', USAGE);
    try {
      if (parseSocketAddress(address).port === 0) throw new ProtocolError('port 0');
    } catch (e) {
      if (e instanceof ProtocolError || e instanceof RangeError) throw new GameError('bad_address', `--address must be ip:port, not ${address}`);
      throw e;
    }
    if (address.startsWith('[')) throw new GameError('bad_address', 'Tidewall hosts on IPv4 for now');
    const seats = seatsOf(values.seats);
    const watchers = integer(values.watchers, 0, 'watchers', 0, MAX_WATCHERS);
    const host = await startHost(address, '0.0.0.0', seats, mode);
    const dir = join(import.meta.dirname, 'invites');
    mkdirSync(dir, { recursive: true });
    const write = (name: string, invite: string): string => {
      const path = join(dir, name);
      writeFileSync(path, `${invite}\n`, { encoding: 'utf8', mode: 0o600 });
      return path;
    };
    for (let seat = 1; seat < seats; seat++) console.log(`invite for seat ${seat + 1}: ${write(`seat-${seat + 1}.txt`, host.invite(seat))}`);
    for (let i = 0; i < watchers; i++) console.log(`invite to watch: ${write(`watch-${i + 1}.txt`, host.watchInvite(i))}`);
    console.log('Send each file to one person, privately: whoever holds it can take that place for 4 hours.');
    // The host's own client goes over loopback: many routers do not send a public address back inside.
    const loopback = `127.0.0.1:${address.slice(address.lastIndexOf(':') + 1)}`;
    const inside = async (): Promise<DatagramSocket> => redirected(await anySocket(), address, loopback);
    const crew = startCrew(host, seats, 1, rivals, inside);
    console.log(`you are seat 1: ${await startPlayer(host.invite(0), port, inside, crew)}`);
  } else if (command === 'join' && file !== undefined) {
    const invite = readFileSync(file, 'utf8');
    if (splitInvite(invite)?.purpose === 'watch') {
      const watcher = new Watcher({ openSocket: anySocket, invite, now, entropy: osEntropy });
      await watcher.connect();
      running.push(watcher);
      console.log(`watch at ${await serve(watcherScreen(watcher), port)}`);
    } else console.log(`open ${await startPlayer(invite, port)}`);
  } else if (command === 'show') {
    const seats = seatsOf(values.seats);
    if (!Array.from({ length: seats }, (_, i) => rivals[i] ?? 0).some((p) => p > 0)) throw new GameError('bad_option', `a show needs at least one rival besides ${PERSONAS[0].name}`);
    const host = await startHost('127.0.0.1:41000', '127.0.0.1', seats, mode);
    console.log(`watch at ${await serve(showScreen(host, startCrew(host, seats, 0, rivals, anySocket, true)), port)}`);
  } else if (command === 'replay') {
    const path = file ?? store.newestPath();
    if (path === null) throw new GameError('no_replay', 'no match has been recorded here yet');
    console.log(`${path}\nwatch at ${await serve(replayScreen(new Playback(store.read(path), now)), port)}`);
  } else throw new GameError('usage', USAGE);

  setInterval(() => running.forEach((r) => r.update()), 5);
  process.on('SIGINT', () => {
    running.reverse().forEach((r) => r.close());
    setTimeout(() => process.exit(0), 100);
  });
}

main().catch((e: unknown) => {
  const known = e instanceof GameError || e instanceof FeedError || (e instanceof Error && 'code' in e && ['EADDRINUSE', 'ENOENT', 'EACCES'].includes(String(e.code))) || (e instanceof TypeError && 'code' in e);
  console.error(known ? (e as Error).message : e);
  process.exit(1);
});
