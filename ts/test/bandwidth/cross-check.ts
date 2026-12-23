/**
 * The TS half of the bandwidth record's cross-check (docs/m2/PLAN.md §2.1 › TS cross-check;
 * docs/m2/CONTRACTS.md C17 › ts_cross_check). Not a test: tools/ci/bandwidth.sh runs it.
 *
 *   node test/bandwidth/cross-check.ts <L32|R32> <seed> [warmupS=10] [durationS=120] [--no-render]
 *
 * `--no-render` (R32 only) stops the harness's clients rendering, so their Inputs carry a view
 * tick of 0: the reference row that measures what the view tick costs (its condition is
 * written `C1-norender`).
 *
 * Runs the TS reference stack (tokens, handshake, AEAD, reliability, model) over SimNetwork
 * with per-link streams at C1 (every client 20 ms one way, the server perfect: RTT 40 ms,
 * clean), and counts the model messages each side submits at its MessageLink in the measured
 * window: clients' sends upstream, the server's downstream, summed over clients. It prints
 * one tab-separated row per direction:
 *
 *   session  condition  seed  direction  payload_bytes  client_seconds
 *
 * and its timing to stderr. The driver matches the Rust record's as closely as TS allows:
 * the lockstep server at tickRate 60 (the plan's override of the harness's 30 Hz default),
 * one harness step per tick (1000/60 ms), and a 16 ms flush interval, so each step flushes
 * once (TS takes whole milliseconds; the Rust record flushes every 16,667 µs). The interval
 * is set through the scheduler's default, because NetServer and NetClient take no flush
 * option; src is untouched.
 */
import { DEFAULT_SCHEDULER_CONFIG } from '../../src/net/reliable.ts';
import { NetClient } from '../../src/net/client.ts';
import { NetServer } from '../../src/net/server.ts';
import { ReplicationClient } from '../../src/replication/client.ts';
import type { ConnId } from '../../src/net/server.ts';
import { createLockstepMatch, createReplicationMatch, runLockstep, runReplication } from '../../examples/harness.ts';

const args = process.argv.slice(2);
const noRender = args.includes('--no-render');
const [sessionArg, seedArg, warmArg, durArg] = args.filter((a) => a !== '--no-render');
const session = sessionArg ?? '';
if (session !== 'L32' && session !== 'R32') throw new Error(`session must be L32 or R32, not ${String(sessionArg)}`);
const seed = Number(seedArg);
if (!Number.isInteger(seed) || seed < 0 || seed > 0xffffffff) throw new Error(`seed must be a u32, not ${String(seedArg)}`);
const warmupS = Number(warmArg ?? '10');
const durationS = Number(durArg ?? '120');
if (!Number.isInteger(warmupS) || warmupS < 0 || !Number.isInteger(durationS) || durationS < 1) throw new Error('warm-up and duration are whole seconds');

if (noRender && session !== 'R32') throw new Error('--no-render is for R32');
const PLAYERS = 32;
const condition = noRender ? 'C1-norender' : 'C1';
const STEP_MS = 1000 / 60;
const FLUSH_MS = 16;
(DEFAULT_SCHEDULER_CONFIG as { flushIntervalMs: number }).flushIntervalMs = FLUSH_MS;

const fromMs = warmupS * 1000;
const toMs = (warmupS + durationS) * 1000;
let now = (): number => 0;
const totals = { up: 0, down: 0, upMessages: 0, downMessages: 0 };
const measured = (): boolean => {
  const t = now();
  return t >= fromMs && t < toMs;
};

// Count each message as the model hands it to its link, after the link took it (a send that
// throws is not counted, as the Rust meter counts only what C7's send accepted).
const serverSend = NetServer.prototype.send;
NetServer.prototype.send = function (this: NetServer, conn: ConnId, payload: Uint8Array, reliable: boolean): void {
  serverSend.call(this, conn, payload, reliable);
  if (measured()) {
    totals.down += payload.length;
    totals.downMessages++;
  }
};
for (const name of ['sendReliable', 'sendUnreliable'] as const) {
  const original = NetClient.prototype[name];
  NetClient.prototype[name] = function (this: NetClient, payload: Uint8Array): void {
    original.call(this, payload);
    if (measured()) {
      totals.up += payload.length;
      totals.upMessages++;
    }
  };
}

const link = { latencyMs: 20 };
const links = Array.from({ length: PLAYERS }, () => ({ ...link }));
// One step past the end, so the last measured window is complete.
const runMs = toMs + STEP_MS;
const t0 = performance.now();
if (session === 'L32') {
  const m = createLockstepMatch({ seed, links, tickRate: 60 });
  now = () => m.stack.net.now;
  runLockstep(m, runMs, STEP_MS);
  const connected = m.stack.clients.filter((c) => c.state === 'connected').length;
  if (connected !== PLAYERS) throw new Error(`only ${connected} of ${PLAYERS} clients connected`);
} else {
  if (noRender) {
    // render() is what sets the view tick an Input carries; without it the tick stays 0.
    ReplicationClient.prototype.render = function (this: ReplicationClient<unknown, unknown>) {
      return new Map();
    } as typeof ReplicationClient.prototype.render;
  }
  const m = createReplicationMatch({ seed, links, game: { pickups: 500 - PLAYERS, movingPickups: true } });
  // The harness keeps every snapshot world for its tests; nothing here reads them, and they
  // would hold the whole run in memory.
  m.serverWorlds.set = function (this: Map<number, Map<number, unknown>>) {
    return this;
  } as typeof m.serverWorlds.set;
  now = () => m.stack.net.now;
  runReplication(m, runMs, undefined, STEP_MS);
  const connected = m.stack.clients.filter((c) => c.state === 'connected').length;
  if (connected !== PLAYERS) throw new Error(`only ${connected} of ${PLAYERS} clients connected`);
}
const cs = PLAYERS * durationS;
process.stdout.write(`${session}\t${condition}\t${seed}\tup\t${totals.up}\t${cs}\n${session}\t${condition}\t${seed}\tdown\t${totals.down}\t${cs}\n`);
process.stderr.write(
  `cross-check ${session} seed ${seed}: ${((performance.now() - t0) / 1000).toFixed(1)} s; up ${totals.upMessages} messages, down ${totals.downMessages}\n`,
);
