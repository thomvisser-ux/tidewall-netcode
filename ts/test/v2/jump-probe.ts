import { parentPort } from 'node:worker_threads';
import { Breaker } from '../../src/net/breaker.ts';
import { ReliableCoreV2, type PacketSchedulerV2, type SchedulerStatsV2 } from '../../src/net/reliable-v2.ts';

/**
 * A breaker polled at 2^52 ms with nothing sent, in its own thread. A spin in the jump's loop never
 * yields, so a test in the same thread could not time out: the test's watchdog terminates this one.
 */

const stats: SchedulerStatsV2 = { rtoMs: 200, rttSamples: 1, timeouts: 0, rttMs: 50, rttVarMs: 0, loss: 0, inFlight: 0, collapsed: false } as unknown as SchedulerStatsV2;
const inner = {
  stats,
  checkNow: () => {},
  onReceive: () => {},
  pollPacket: () => null,
  nextDeadline: () => 1e15,
  noteWritten: () => {},
  owesS7: () => false,
  s7Deadline: () => 1e15,
  heldByBodyLimit: false,
} as unknown as PacketSchedulerV2;
const core = new ReliableCoreV2({ sendWindow: 1024, receiveWindow: 16, sendHistory: 256 }, { sent: 0, remote: 0 });
const breaker = new Breaker(inner, core, 0);
breaker.pollPacket(2 ** 52);
parentPort!.postMessage(breaker.breakerStats);
