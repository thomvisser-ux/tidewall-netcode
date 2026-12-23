// Generates tictactoe's hash vectors from the TS reference (docs/m2/CONTRACTS.md C14; M2-WP17
// Done (6)): `ts/examples/tictactoe.ts` run through its own validate, apply and serialize, with
// FNV-1a from `ts/src`. They live beside the runner because a new vectors/v1 category needs a C8
// erratum, and this package has none. Deterministic: a rerun reproduces the file byte for byte.
//
//   node crates/netcore-vectors/tests/tictactoe/generate.mjs           writes tictactoe_hash.jsonl
//   node crates/netcore-vectors/tests/tictactoe/generate.mjs --check   refuses a stale file
//
// A record: `moves` is the command log, [player, cell] in order; `hashes` the state's FNV-1a after
// each command, whether TS's validate accepted it or not; `state` the final serialize, in hex.

import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const ts = join(here, '..', '..', '..', '..', 'ts');
const url = (p) => pathToFileURL(join(ts, p)).href;

const { ticTacToe } = await import(url('examples/tictactoe.ts'));
const { ByteWriter } = await import(url('src/core/bytes.ts'));
const { fnv1a32 } = await import(url('src/core/hash.ts'));

const bytesOf = (s) => {
  const w = new ByteWriter();
  ticTacToe.serialize(s, w);
  return w.finish();
};
const hex = (b) => Buffer.from(b).toString('hex');

function record(name, moves) {
  const s = ticTacToe.initial();
  const hashes = [];
  for (const [player, cell] of moves) {
    if (ticTacToe.validate(s, player, { cell }) === null) ticTacToe.apply(s, player, { cell });
    hashes.push(fnv1a32(bytesOf(s)) >>> 0);
  }
  return { name, moves, hashes, state: hex(bytesOf(s)) };
}

// A small seeded generator of its own (splitmix32), so the logs do not depend on Math.random.
function rng(seed) {
  let x = seed >>> 0;
  return () => {
    x = (x + 0x9e3779b9) >>> 0;
    let z = x;
    z = Math.imul(z ^ (z >>> 16), 0x85ebca6b);
    z = Math.imul(z ^ (z >>> 13), 0xc2b2ae35);
    return (z ^ (z >>> 16)) >>> 0;
  };
}

const alternate = (cells) => cells.map((c, i) => [i % 2, c]);
const records = [
  record('tt-empty-log', []),
  record('tt-x-wins-top-row', alternate([0, 3, 1, 4, 2])),
  record('tt-o-wins-middle-column', alternate([0, 1, 2, 4, 8, 7])),
  record('tt-x-wins-diagonal', alternate([0, 1, 4, 2, 8])),
  record('tt-o-wins-anti-diagonal', alternate([0, 2, 1, 4, 8, 6])),
  record('tt-draw', alternate([0, 1, 2, 4, 3, 5, 7, 6, 8])),
  record('tt-win-on-the-last-cell', alternate([0, 1, 2, 3, 4, 5, 7, 6, 8])),
  record('tt-not-your-turn', [[1, 0], [0, 0], [0, 1], [1, 1]]),
  record('tt-cell-occupied', [[0, 4], [1, 4], [1, 5]]),
  record('tt-game-over', [...alternate([0, 3, 1, 4, 2]), [1, 8], [0, 8]]),
];
for (let seed = 1; seed <= 32; seed++) {
  const next = rng(seed * 0x1000193);
  const moves = [];
  for (let i = 0, n = 5 + (next() % 40); i < n; i++) moves.push([next() % 2, next() % 9]);
  records.push(record(`tt-random-${seed}`, moves));
}

const text = records.map((r) => JSON.stringify(r)).join('\n') + '\n';
const file = join(here, 'tictactoe_hash.jsonl');
if (process.argv[2] === '--check') {
  if (readFileSync(file, 'utf8').replaceAll('\r\n', '\n') !== text) {
    console.error('tictactoe_hash.jsonl is stale against the TS reference');
    process.exit(1);
  }
  console.log(`tictactoe vectors: OK records=${records.length}`);
} else {
  writeFileSync(file, text);
  console.log(`tictactoe vectors: wrote records=${records.length}`);
}
