import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { SimNetwork, type LinkConditions } from '../src/net/simulated.ts';

/**
 * The per-packet decision vector (review G): TS's SimNetwork, the reference, decides every
 * packet of a fixed schedule, and Rust netcore-dst must decide the same (C16 › Per-packet
 * draws). Each row is one datagram: its index, source, destination, length, send time in ms,
 * and its fate, `lost` or each copy's delay in µs (to 0.001 µs, as TS computes it in binary64
 * ms). Rust compares the fate exactly and each delay to within its integer flooring (C16: under
 * 2 µs per hop).
 *
 * `node test/dst-vector.ts write` regenerates the committed file; test/dst-replay.test.ts
 * checks that the committed file is what TS computes.
 */

export const VECTOR_PATH = fileURLToPath(new URL('../../crates/netcore-dst/data/per-packet.tsv', import.meta.url));

/** The nodes and their conditions: every draw kind decides something. */
export const VECTOR_NODES: [string, LinkConditions][] = [
  ['server:40000', { latencyMs: 10, jitterMs: 7, loss: 0.2, duplicate: 0.15 }],
  ['client0:5000', { latencyMs: 15, jitterMs: 3, loss: 0.1, duplicate: 0.05 }],
  ['client1:5000', { latencyMs: 5, jitterMs: 11, loss: 0.3, duplicate: 0.25 }],
];

export const VECTOR_SEED = 3;
const PACKETS = 300;
const STEP_MS = 2;

/** The vector's text, as TS computes it now. */
export function computeVector(): string {
  const net = new SimNetwork(VECTOR_SEED);
  const sockets = VECTOR_NODES.map(([address, c]) => net.createSocket(address, c));
  const pairs: [number, number][] = [];
  for (let a = 0; a < sockets.length; a++) for (let b = 0; b < sockets.length; b++) if (a !== b) pairs.push([a, b]);
  const sends: { src: string; dst: string; len: number; at: number }[] = [];
  const arrivals = new Map<number, number[]>();
  for (const s of sockets) {
    s.onReceive((_from, d) => {
      const i = d[0]! | (d[1]! << 8);
      const list = arrivals.get(i) ?? [];
      list.push(net.now);
      arrivals.set(i, list);
    });
  }
  for (let i = 0; i < PACKETS; i++) {
    const [a, b] = pairs[(i * 7 + (i >> 3)) % pairs.length]!;
    const len = 20 + ((i * 13) % 50);
    const data = new Uint8Array(len);
    data[0] = i & 0xff;
    data[1] = i >> 8;
    sends.push({ src: sockets[a]!.address, dst: sockets[b]!.address, len, at: net.now });
    sockets[a]!.send(sockets[b]!.address, data);
    net.advance(STEP_MS);
  }
  net.advance(1000);
  const rows = ['# index\tsrc\tdst\tlen\tsend_ms\tfate (lost, or each copy delay in us)'];
  sends.forEach((s, i) => {
    const got = arrivals.get(i);
    const fate = got === undefined ? 'lost' : got.map((t) => ((t - s.at) * 1000).toFixed(3)).sort((x, y) => Number(x) - Number(y)).join(',');
    rows.push(`${i}\t${s.src}\t${s.dst}\t${s.len}\t${s.at}\t${fate}`);
  });
  return rows.join('\n') + '\n';
}

export function committedVector(): string {
  return readFileSync(VECTOR_PATH, 'utf8');
}

if (process.argv[1] !== undefined && fileURLToPath(import.meta.url) === process.argv[1] && process.argv[2] === 'write') {
  writeFileSync(VECTOR_PATH, computeVector(), { encoding: 'utf8' });
}
