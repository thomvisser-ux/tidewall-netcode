import { randomInt } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { parseArgs } from 'node:util';
import { ProtocolError } from '../../ts/src/core/bytes.ts';
import type { DatagramSocket } from '../../ts/src/net/transport.ts';
import { bindUdp } from '../../ts/src/net/udp.ts';
import { parseSocketAddress } from '../../ts/src/net/wire-v2.ts';
import { osEntropy } from '../../ts/src/security/entropy.ts';
import { GameError } from './errors.ts';
import { Host } from './host.ts';
import { Player } from './player.ts';
import { isSeatCount } from './sim.ts';
import { impaired, redirected } from './sockets.ts';
import { serveScreen } from './web.ts';

const USAGE = `Tidewall

  node games/tidewall/main.ts local [--players 1..4] [--seats 2|4] [--lag ms] [--loss percent]
      Play on this PC: one page per player. --lag and --loss make the LAST player's link bad.
  node games/tidewall/main.ts host --address <ip:port> [--seats 2|4]
      Host for others and play seat 1. Writes one invite file per other seat.
      <ip:port> is what they connect to: your LAN address, or your public one with that UDP port forwarded.
  node games/tidewall/main.ts join <invite file>

Empty seats are played by bots.`;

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

const running: { update(): void; close(): void }[] = [];

async function startHost(address: string, bind: string, seats: 2 | 4): Promise<Host> {
  const host = new Host({ socket: await bindUdp(bind, Number(address.slice(address.lastIndexOf(':') + 1))), address, seats, seed: randomInt(2 ** 32), now, unixNow: Date.now, entropy: osEntropy });
  running.push(host);
  return host;
}

async function startPlayer(invite: string, port: number, openSocket = anySocket): Promise<string> {
  const player = new Player({ openSocket, invite, now, entropy: osEntropy });
  await player.connect();
  running.push(player);
  return (await serveScreen(player, port)).url;
}

async function main(): Promise<void> {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: { players: { type: 'string' }, seats: { type: 'string' }, lag: { type: 'string' }, loss: { type: 'string' }, address: { type: 'string' }, port: { type: 'string' } },
  });
  const port = integer(values.port, 8100, 'port', 1024, 65_000);
  const [command, file] = positionals;
  if (command === 'local') {
    const players = integer(values.players, 1, 'players', 1, 4);
    const link = { lagMs: integer(values.lag, 0, 'lag', 0, 2000), lossPercent: integer(values.loss, 0, 'loss', 0, 90) };
    const host = await startHost('127.0.0.1:41000', '127.0.0.1', seatsOf(values.seats, players));
    for (let i = 0; i < players; i++) {
      const bad = i === players - 1 && (link.lagMs > 0 || link.lossPercent > 0);
      const url = await startPlayer(host.invite(i), port + i, bad ? async () => impaired(await anySocket(), link) : anySocket);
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
    const host = await startHost(address, '0.0.0.0', seats);
    const dir = join(import.meta.dirname, 'invites');
    mkdirSync(dir, { recursive: true });
    for (let seat = 1; seat < seats; seat++) {
      const path = join(dir, `seat-${seat + 1}.txt`);
      writeFileSync(path, `${host.invite(seat)}\n`, { encoding: 'utf8', mode: 0o600 });
      console.log(`invite for seat ${seat + 1}: ${path}`);
    }
    console.log('Send each file to one person, privately: whoever holds it can take that seat for 4 hours.');
    // The host's own client goes over loopback: many routers do not send a public address back inside.
    const loopback = `127.0.0.1:${address.slice(address.lastIndexOf(':') + 1)}`;
    console.log(`you are seat 1: ${await startPlayer(host.invite(0), port, async () => redirected(await anySocket(), address, loopback))}`);
  } else if (command === 'join' && file !== undefined) {
    console.log(`open ${await startPlayer(readFileSync(file, 'utf8'), port)}`);
  } else throw new GameError('usage', USAGE);

  setInterval(() => running.forEach((r) => r.update()), 5);
  process.on('SIGINT', () => {
    running.reverse().forEach((r) => r.close());
    setTimeout(() => process.exit(0), 100);
  });
}

main().catch((e: unknown) => {
  const known = e instanceof GameError || (e instanceof Error && 'code' in e && ['EADDRINUSE', 'ENOENT', 'EACCES'].includes(String(e.code))) || (e instanceof TypeError && 'code' in e);
  console.error(known ? (e as Error).message : e);
  process.exit(1);
});
