/**
 * C8v2's `lockstep_commit_v2` (`lcm2-`) and `lockstep_resync_v2` (`lrs2-`) (S; X5g: commit and resync
 * traces against TS, every divergence kind; M2-WP15's Done (1), whose traces these are, moved here from
 * ts/test/v2 by M2-WP21). A trace is a scripted session on the arena: what each client is sent, in order,
 * the final head, and each player's counters. The Rust server replays the same events
 * (crates/netcore-vectors/tests/lockstep_v2_traces.rs).
 *
 * Scripts stay inside what both servers define the same: one join per head tick (C15v2's one State per
 * tick), and a State's update at the same `now` as the receive that wanted it (TS sends inside `receive`).
 *
 * One State is in flight in both (C15v2, SPEC §7 M2; TS since review C-contract-4), and a retry is that
 * State again, at its own tick, the next epoch (M2-E21), so the retry trace compares every byte. No update
 * lands on exactly 3 s at this step, so it cannot tell `>` from `>=`: the unit tests hold that boundary in
 * each stack. The retry's timing is the same only with no RTT sample: Rust's is max(3 s, srtt + RTO_b +
 * transfer), TS's a flat 3 s, a difference both sides declare.
 */
import { createHash } from 'node:crypto';
import { LockstepServerV2 } from '../../../lockstep/server-v2.ts';
import { encodeInputsV2 } from '../../../lockstep/wire-v2.ts';
import { RecordSet, omitted, type JsonObject } from '../record.ts';
import { arenaInputCodec, arenaSim, type ArenaInput } from './arena.ts';

export const SIM_ID = new Uint8Array(32).fill(7);

const hex = (b: Uint8Array): string => Buffer.from(b).toString('hex');
const STEP = 16_667; // µs: a little over one 60 Hz tick, so no time is on a boundary.

const mv = (dx: -1 | 0 | 1, dy: -1 | 0 | 1, boost = false): ArenaInput => ({ dx, dy, boost });

interface Options {
  playerCount: number;
  hashInterval?: number;
  historyTicks?: number;
  maxLeadTicks?: number;
  tickRate?: number;
}

interface Event {
  event: string;
  now?: number;
  peer?: number;
  bytes?: string;
}

class Script {
  readonly events: Event[] = [];
  readonly log = new Map<number, string[]>();
  closes: unknown[] = [];
  hashAt5: number | undefined;
  nowMs = 1;
  readonly server: LockstepServerV2<never, ArenaInput>;
  readonly o: Required<Options>;

  constructor(options: Options) {
    this.o = { hashInterval: 30, historyTicks: 1024, maxLeadTicks: 120, tickRate: 60, ...options };
    this.server = new LockstepServerV2<never, ArenaInput>({
      sim: arenaSim as never,
      playerCount: this.o.playerCount,
      tickRate: this.o.tickRate,
      seed: 1,
      now: () => this.nowMs,
      simId: SIM_ID,
      hashInterval: this.o.hashInterval,
      historyTicks: this.o.historyTicks,
      maxLeadTicks: this.o.maxLeadTicks,
      maxMessageBytes: 1100,
      onModelClose: (peer, c) => this.closes.push([peer, c]),
    });
  }

  /** Time in µs on the Rust side; TS's ms is the same instant. */
  update(ticks = 1): this {
    for (let i = 0; i < ticks; i++) {
      this.nowMs += STEP / 1000;
      const us = Math.round(this.nowMs * 1000);
      this.events.push({ event: 'update', now: us });
      this.server.update(this.nowMs);
    }
    return this;
  }

  /** An update at the same instant: it commits nothing, and carries a wanted State on the Rust side. */
  settle(): this {
    this.events.push({ event: 'update', now: Math.round(this.nowMs * 1000) });
    this.server.update(this.nowMs);
    return this;
  }

  join(peer: number): this {
    this.events.push({ event: 'join', peer });
    // A rejoin appends: the record is everything the peer is sent, in order, as the Rust replay logs it.
    if (!this.log.has(peer)) this.log.set(peer, []);
    const sink = (b: Uint8Array): void => {
      this.log.get(peer)!.push(hex(b));
    };
    this.server.join(peer, { sendReliable: sink, sendUnreliable: sink });
    return this;
  }

  leave(peer: number): this {
    this.events.push({ event: 'leave', peer });
    this.server.leave(peer);
    return this;
  }

  /** A v2 Inputs from `peer`, at its epoch. */
  inputs(peer: number, start: number, items: ArenaInput[], o: { ack?: number; epoch?: number; hash?: { tick: number; value: number } } = {}): this {
    const m = encodeInputsV2(arenaInputCodec, {
      startLow: start % 65536,
      confirmedLow: o.ack === undefined ? null : o.ack % 65536,
      inputs: items,
      epoch: o.epoch ?? 0,
      hash: o.hash === undefined ? null : { low: o.hash.tick % 65536, value: o.hash.value },
    });
    this.events.push({ event: 'receive', peer, bytes: hex(m) });
    this.server.receive(peer, m);
    return this;
  }

  record(name: string): JsonObject {
    const stats: Record<string, unknown> = {};
    for (const peer of this.log.keys()) {
      const s = this.server.playerStats(peer);
      if (s !== undefined) stats[String(peer)] = { late: s.lateInputs, substituted: s.substitutedTicks, rejected: s.rejectedInputs, mismatches: s.desyncs, resyncs: s.resyncs };
    }
    const sent: Record<string, string[]> = {};
    for (const [peer, l] of this.log) sent[String(peer)] = l;
    return {
      case: name,
      in: { tickRate: this.o.tickRate, playerCount: this.o.playerCount, hashInterval: this.o.hashInterval, historyTicks: this.o.historyTicks, maxLeadTicks: this.o.maxLeadTicks, events: this.events },
      out: { head: this.server.headTick, sent, stats, closes: this.closes.length },
    } as unknown as JsonObject;
  }
}

const n = mv(0, 0);
const r = mv(1, 0);
const l = mv(-1, 0);
const u = mv(0, -1, true);

export function traces(): JsonObject[] {
  const out: JsonObject[] = [];

  // Commit: on time, sticky, a substitution, a late input merged, an input over the lead, an empty slot.
  {
    const s = new Script({ playerCount: 3 }).update().join(1).update().join(2).update();
    s.inputs(1, 1, [r, r, l], { ack: 0 }).inputs(2, 2, [u], {}).update(2);
    s.inputs(1, 4, [n, r], { ack: 0 }).inputs(2, 0, [l, r], {}).update(3);
    out.push(s.record('commit-rule'));
  }
  {
    const s = new Script({ playerCount: 2, maxLeadTicks: 8 }).update().join(1).update(3);
    s.inputs(1, 10, [r, l, u], {});
    s.update(2).inputs(1, 7, [r], {}).update(2);
    out.push(s.record('commit-lead-limit'));
  }
  {
    // Long enough to carry hash ticks; each update moves the head, so no heartbeat fires here.
    const s = new Script({ playerCount: 2, hashInterval: 5 }).update().join(1).update().join(2).update(12);
    s.inputs(1, 15, [u, u, n], { ack: 10 }).inputs(2, 15, [l], { ack: 12 }).update(4);
    s.inputs(1, 19, [r], { ack: 16 }).update(1).leave(2).update(3);
    out.push(s.record('commit-leave-neutral'));
  }

  // Resync, kind 1: a mismatch, with its repeats, and the stale epoch that follows.
  {
    const s = new Script({ playerCount: 2, hashInterval: 5 }).update().join(1).update().join(2).update(13);
    const head = s.server.headTick;
    s.inputs(1, head + 1, [r], { ack: 10, hash: { tick: 10, value: 0xbad } }).settle();
    s.inputs(1, head + 2, [r], { ack: 10, epoch: 0, hash: { tick: 10, value: 0xbad } }).settle();
    s.update(3);
    s.inputs(1, head + 5, [l], { ack: head, epoch: 1 }).update(3);
    out.push(s.record('resync-mismatch'));
  }
  // A report that matches is no divergence.
  {
    const s = new Script({ playerCount: 1, hashInterval: 5 }).update().join(1).update(1);
    while (s.server.headTick < 5) s.update();
    s.hashAt5 = s.server.stateHash();
    s.update(3);
    s.inputs(1, 9, [], { ack: 5, hash: { tick: 5, value: s.hashAt5 ?? 0 } }).update(2);
    out.push(s.record('resync-matching-report'));
  }
  // Resync, kind 2: behind the history.
  {
    const s = new Script({ playerCount: 2, historyTicks: 16, hashInterval: 5 }).update().join(1).update().join(2).update(2);
    s.inputs(1, 3, [], { ack: 2 }).inputs(2, 3, [], { ack: 2 }).update(10);
    s.inputs(2, 4, [], { ack: 11 }).update(10);
    out.push(s.record('resync-behind-history'));
  }
  // Each kind on a slot past the first, with the other client's stream beside it.
  {
    const s = new Script({ playerCount: 3, hashInterval: 4 }).update().join(1).update().join(2).update().join(3).update(10);
    const head = s.server.headTick;
    s.inputs(2, head + 1, [u], { ack: 8, hash: { tick: 8, value: 1 } }).settle();
    s.inputs(1, head + 1, [r], { ack: head }).inputs(3, head + 1, [l], { ack: head }).update(3);
    out.push(s.record('resync-second-slot'));
  }
  // A State after non-neutral commits: its row is the committed one, never neutral.
  {
    const s = new Script({ playerCount: 2 }).update().join(1).update(2);
    s.inputs(1, 3, [r, u, l, r, u, l, r, r], { ack: 0 }).update(4).join(2).update().settle().update(2);
    out.push(s.record('state-after-commits'));
  }
  // Late inputs merge older first, at both sites: two or more late, and one late beside one on time.
  {
    const s = new Script({ playerCount: 2 }).update().join(1).update(6);
    s.inputs(1, 1, [r, l, u, l], { ack: 0 }).update(3);
    out.push(s.record('late-fold'));
  }
  {
    const s = new Script({ playerCount: 2 }).update().join(1).update(6);
    const h = s.server.headTick;
    s.inputs(1, h, [r, l], { ack: 0 }).update(3);
    out.push(s.record('late-straddle'));
  }
  // 10 Hz: the head stands still long enough for the 50 ms Confirm heartbeat to fire.
  {
    const s = new Script({ playerCount: 1, tickRate: 10 }).update().join(1).update(40);
    out.push(s.record('confirm-heartbeat'));
  }
  // A stale Inputs with a new hash tick and a higher ack is ignored but for its inputs.
  {
    const s = new Script({ playerCount: 2, hashInterval: 5 }).update().join(1).update().join(2).update(13);
    const head = s.server.headTick;
    s.inputs(1, head + 1, [r], { ack: 10, hash: { tick: 10, value: 0xbad } }).settle();
    s.update(4);
    s.inputs(1, head + 2, [u], { ack: head + 3, epoch: 0, hash: { tick: 15, value: 0xbad } }).update(3);
    out.push(s.record('resync-stale-new-hash'));
  }
  // A lower ack, and an Inputs with none, move nothing back.
  {
    const s = new Script({ playerCount: 1 }).update().join(1).update(12);
    s.inputs(1, 13, [r], { ack: 8 }).update();
    s.inputs(1, 14, [l], { ack: 3 }).update();
    s.inputs(1, 15, [u], {}).update(2);
    out.push(s.record('lower-ack'));
  }
  // The retry: past 3 s, the same State at its own tick and its next epoch, an older epoch's ack no end to it,
  // and the current one's.
  {
    // update(2): a State at head -1 counts as acknowledged at once in TS (v1's -1 >= -1), so it never
    // retries, where Rust waits for the epoch's echo. A declared difference; this joins past it.
    const s = new Script({ playerCount: 1 }).update(2).join(1).update(182);
    s.inputs(1, s.server.headTick + 1, [], { ack: s.server.headTick, epoch: 0 }).update(182);
    s.inputs(1, s.server.headTick + 1, [], { ack: s.server.headTick, epoch: 2 }).update(200);
    out.push(s.record('retry'));
  }
  // M2-WP21: more of each, so each category holds C8v2's 16 records.
  {
    const s = new Script({ playerCount: 4 }).update().join(1).update().join(2).update();
    s.inputs(1, 1, [r, u], { ack: 0 }).inputs(2, 3, [l], {}).update(4);
    out.push(s.record('commit-rule-four-slots'));
  }
  {
    const s = new Script({ playerCount: 2, maxLeadTicks: 2 }).update().join(1).update(2);
    s.inputs(1, 3, [r, l, u, r], {}).update(3);
    out.push(s.record('commit-lead-limit-two'));
  }
  {
    const s = new Script({ playerCount: 2 }).update().join(1).update().join(2).update(2);
    s.inputs(2, 3, [l, l], {}).update(2).leave(2).update(2).join(2).update().settle().update(2);
    out.push(s.record('commit-leave-rejoin'));
  }
  {
    const s = new Script({ playerCount: 2 }).update().join(1).update().join(2).update(6);
    s.inputs(1, 1, [r, l, u], { ack: 0 }).inputs(2, 2, [u, l, r, n], { ack: 0 }).update(3);
    out.push(s.record('late-fold-both'));
  }
  {
    const s = new Script({ playerCount: 1, tickRate: 20 }).update().join(1).update(30);
    out.push(s.record('confirm-heartbeat-20'));
  }
  {
    const s = new Script({ playerCount: 2 }).update().join(1).update().join(2).update(12);
    s.inputs(1, 15, [r], { ack: 9 }).inputs(2, 15, [l], { ack: 10 }).update();
    s.inputs(1, 16, [l], { ack: 2 }).inputs(2, 16, [r], {}).update(2);
    out.push(s.record('lower-ack-two'));
  }
  {
    // Two steps between the joins: at 30 Hz one step does not move the head, and two joins at one head tick
    // would meet Rust's one State per tick (C15v2), which TS does not model.
    const s = new Script({ playerCount: 2, tickRate: 30, hashInterval: 10 }).update().join(1).update(2).join(2).update(4);
    const h = s.server.headTick;
    s.inputs(1, h + 1, [r, r, u, l, n, r], { ack: h }).inputs(2, h + 2, [l, u], { ack: h }).update(16);
    out.push(s.record('commit-thirty-hz'));
  }
  {
    const s = new Script({ playerCount: 2, hashInterval: 5 }).update().join(1).update().join(2).update(13);
    const head = s.server.headTick;
    s.inputs(2, head + 1, [l], { ack: 10, hash: { tick: 10, value: 0xbad } }).settle();
    s.update(3);
    out.push(s.record('resync-mismatch-second-player'));
  }
  {
    const s = new Script({ playerCount: 2, hashInterval: 10 }).update().join(1).update().join(2).update(23);
    const head = s.server.headTick;
    s.inputs(1, head + 1, [r], { ack: 20, hash: { tick: 20, value: 1 } }).settle();
    s.update(3);
    out.push(s.record('resync-mismatch-interval-ten'));
  }
  {
    const s = new Script({ playerCount: 1, hashInterval: 5 }).update().join(1).update(1);
    while (s.server.headTick < 10) s.update();
    s.hashAt5 = s.server.stateHash();
    s.update(3);
    s.inputs(1, 14, [], { ack: 10, hash: { tick: 10, value: s.hashAt5 ?? 0 } }).update(2);
    out.push(s.record('resync-matching-report-ten'));
  }
  {
    const s = new Script({ playerCount: 2, historyTicks: 32, hashInterval: 5 }).update().join(1).update().join(2).update(2);
    s.inputs(1, 3, [], { ack: 2 }).inputs(2, 3, [], { ack: 2 }).update(20);
    s.inputs(2, 4, [], { ack: 21 }).update(20);
    out.push(s.record('resync-behind-history-32'));
  }
  {
    // A tick apart: two at one head tick would meet Rust's one State per tick (C15v2), which TS does not model.
    const s = new Script({ playerCount: 2, historyTicks: 16, hashInterval: 5 }).update().join(1).update().join(2).update(2);
    s.inputs(1, 3, [], { ack: 2 }).inputs(2, 3, [], { ack: 2 }).update();
    s.inputs(2, 4, [], { ack: 3 }).update(20);
    out.push(s.record('resync-behind-history-both'));
  }
  {
    // Kind 2's limit (review C-contract-4): player 2 never acknowledges its start State, so its next needed
    // tick is the one after it. It gets Confirms until that tick leaves the 16-tick history, then none, and
    // no second State: one State in flight (C15v2, SPEC §7 M2), short of the 3 s retry. Player 1, which
    // acknowledged its State, falls behind too and is resynced: the contrast. update(2) first: a
    // State at head -1 counts as acknowledged at once in TS (the 'retry' trace's declared difference).
    const s = new Script({ playerCount: 2, historyTicks: 16, hashInterval: 5 }).update(2).join(1).update().join(2).update(2);
    s.inputs(1, s.server.headTick + 1, [], { ack: s.server.headTick }).update(30);
    out.push(s.record('resync-behind-history-start-pending'));
  }
  {
    const s = new Script({ playerCount: 4, hashInterval: 4 }).update().join(1).update().join(2).update().join(3).update().join(4).update(10);
    const head = s.server.headTick;
    s.inputs(3, head + 1, [u], { ack: 8, hash: { tick: 8, value: 1 } }).settle();
    s.inputs(1, head + 1, [r], { ack: head }).inputs(2, head + 1, [l], { ack: head }).update(3);
    out.push(s.record('resync-third-slot'));
  }
  {
    const s = new Script({ playerCount: 2, hashInterval: 5 }).update().join(1).update().join(2).update(13);
    const head = s.server.headTick;
    s.inputs(1, head + 1, [r], { ack: 10, hash: { tick: 10, value: 0xbad } }).settle();
    s.update(9);
    s.inputs(1, head + 2, [u], { ack: head + 8, epoch: 0, hash: { tick: 20, value: 0xbad } }).update(3);
    out.push(s.record('resync-stale-later-hash'));
  }
  {
    const s = new Script({ playerCount: 2, hashInterval: 5 }).update().join(1).update().join(2).update(13);
    const head = s.server.headTick;
    s.inputs(1, head + 1, [r], { ack: 10, hash: { tick: 10, value: 0xbad } }).settle();
    s.update(3);
    s.inputs(1, head + 5, [l], { ack: head, epoch: 1 }).update(9);
    const h2 = s.server.headTick;
    s.inputs(1, h2 + 1, [r], { ack: 25, epoch: 1, hash: { tick: 25, value: 0xbad } }).settle();
    s.update(3);
    out.push(s.record('resync-again-next-epoch'));
  }
  {
    const s = new Script({ playerCount: 2, hashInterval: 5 }).update().join(1).update().join(2).update(13);
    const head = s.server.headTick;
    s.inputs(1, head + 1, [r], { ack: 10, hash: { tick: 11, value: 0xbad } }).update(3);
    out.push(s.record('resync-off-interval'));
  }
  {
    // Both kinds in one session: player 1's report mismatches, then player 2 falls behind the history.
    const s = new Script({ playerCount: 2, historyTicks: 16, hashInterval: 5 }).update().join(1).update().join(2).update(2);
    s.inputs(1, 3, [], { ack: 2 }).inputs(2, 3, [], { ack: 2 }).update(4);
    const head = s.server.headTick;
    s.inputs(1, head + 1, [r], { ack: 5, hash: { tick: 5, value: 0xbad } }).settle();
    // Player 1 never acknowledges its resync State and falls behind the history with it in flight: one
    // State in flight, so no second State and no Confirm, and no retry, since the State's tick leaves the
    // 16-tick history before 3 s (review C-contract-4).
    s.update(18);
    s.inputs(2, 4, [], { ack: s.server.headTick }).update(4);
    out.push(s.record('resync-both-kinds'));
  }
  out.push(longTrace());
  return out;
}

/** Input `k`, cycling so that a run of them changes. */
const cycle = (k: number): ArenaInput => [r, l, u, n][k % 4]!;

/**
 * Past tick 2^16 at 1000 Hz, so the 16-bit fields wrap and reconstruct: recorded as a digest of what each
 * client is sent, since the messages themselves run to megabytes. Its script is here and in the replay.
 * One wrong hash past the wrap, so each digest carries a resync: a tick that reconstructs wrong loses it.
 */
const WRONG_HASH_AT = 66_000;

function longTrace(): JsonObject {
  const ticks = 70_000;
  let nowMs = 1;
  const digests = new Map<number, ReturnType<typeof createHash>>();
  const server = new LockstepServerV2<never, ArenaInput>({
    sim: arenaSim as never,
    playerCount: 2,
    tickRate: 1000,
    seed: 1,
    now: () => nowMs,
    simId: SIM_ID,
    hashInterval: 500,
    historyTicks: 1024,
    maxLeadTicks: 2000,
    maxMessageBytes: 1100,
    onModelClose: () => {},
  });
  const join = (peer: number): void => {
    const d = createHash('sha256');
    digests.set(peer, d);
    const sink = (b: Uint8Array): void => void d.update(b);
    server.join(peer, { sendReliable: sink, sendUnreliable: sink });
  };
  server.update(nowMs);
  const epoch = new Map([[1, 0], [2, 0]]);
  for (let k = 1; k <= ticks; k++) {
    nowMs += 1;
    server.update(nowMs);
    if (k === 1) join(1);
    if (k === 2) join(2);
    const head = server.headTick;
    for (const peer of [1, 2]) {
      if (k <= peer) continue;
      if (k % 16 === peer) {
        server.receive(peer, encodeInputsV2(arenaInputCodec, { startLow: (head + 1) % 65536, confirmedLow: head % 65536, inputs: [cycle(k)], epoch: epoch.get(peer)!, hash: null }));
      }
      if (head % 500 === 0) {
        // A tick apart would meet Rust's one State per head tick, so a hash interval apart.
        const wrong = head === WRONG_HASH_AT + (peer - 1) * 500;
        const value = wrong ? (server.stateHash() ^ 1) >>> 0 : server.stateHash();
        server.receive(peer, encodeInputsV2(arenaInputCodec, { startLow: (head + 1) % 65536, confirmedLow: head % 65536, inputs: [], epoch: epoch.get(peer)!, hash: { low: head % 65536, value } }));
        if (wrong) {
          // TS sends the State inside `receive`, and Rust at the next update: both at this head.
          epoch.set(peer, epoch.get(peer)! + 1);
          server.update(nowMs);
        }
      }
    }
  }
  const digest: Record<string, string> = {};
  const stats: Record<string, unknown> = {};
  for (const [peer, d] of digests) {
    digest[String(peer)] = d.digest('hex');
    const s = server.playerStats(peer)!;
    stats[String(peer)] = { late: s.lateInputs, substituted: s.substitutedTicks, rejected: s.rejectedInputs, mismatches: s.desyncs, resyncs: s.resyncs };
  }
  return { case: 'long-past-2-16', in: { ticks }, out: { head: server.headTick, digest, stats } } as unknown as JsonObject;
}

type Stat = 'late' | 'rejected' | 'mismatches' | 'resyncs';
/** What a trace's note claims of each player's counters: the generator refuses a trace that does not show it. */
type Claims = Record<number, Partial<Record<Stat, number>>>;

/**
 * Each trace's C8v2 name, what it shows (the minimum cases are these letters), and the counters that show
 * it. The claims are P.8's (and SPEC §7's for the retry), so a TS change that alters a disposition stops the
 * generator instead of producing new vectors; the bytes themselves are held by the Rust server's replay.
 */
const NAMES: Record<string, [string, string, Claims]> = {
  'commit-rule': ['lcm2-a-1', 'on time, sticky, a substitution, a late input merged, an input over the lead, an empty slot', { 1: { late: 1 } }],
  'commit-lead-limit': ['lcm2-b-1', 'inputs past maxLeadTicks are rejected and counted', { 1: { rejected: 2 } }],
  'commit-leave-neutral': ['lcm2-c-1', 'a leave: the slot commits neutral, across hash ticks', {}],
  'state-after-commits': ['lcm2-d-1', 'a join’s State after non-neutral commits carries the committed row', {}],
  'late-fold': ['lcm2-e-1', 'late inputs merge older first', { 1: { late: 4 } }],
  'late-straddle': ['lcm2-f-1', 'one late input beside one on time', { 1: { late: 1 } }],
  'confirm-heartbeat': ['lcm2-g-1', 'at 10 Hz the head stands still long enough for the 50 ms Confirm heartbeat', {}],
  'lower-ack': ['lcm2-h-1', 'a lower ack, and an Inputs with none, move nothing back', {}],
  'long-past-2-16': ['lcm2-i-1', 'past tick 2^16 at 1000 Hz: the 16-bit fields wrap and reconstruct (a digest of what each client is sent)', { 1: { mismatches: 1, resyncs: 1 }, 2: { mismatches: 1, resyncs: 1 } }],
  'resync-mismatch': ['lrs2-a-1', 'kind 1, a hash mismatch: a resync State, its repeats, and the stale epoch that follows', { 1: { mismatches: 1, resyncs: 1 }, 2: { resyncs: 0 } }],
  'resync-matching-report': ['lrs2-b-1', 'a report that matches is no divergence', { 1: { mismatches: 0, resyncs: 0 } }],
  'resync-behind-history': ['lrs2-c-1', 'kind 2, behind the history: a resync State', { 1: { mismatches: 0, resyncs: 1 }, 2: { resyncs: 0 } }],
  'resync-second-slot': ['lrs2-d-1', 'each kind on a slot past the first, with the other client’s stream beside it', { 1: { resyncs: 0 }, 2: { mismatches: 1, resyncs: 1 }, 3: { resyncs: 0 } }],
  'resync-stale-new-hash': ['lrs2-e-1', 'a stale Inputs with a new hash tick and a higher ack is ignored but for its inputs', { 1: { mismatches: 1, resyncs: 1 } }],
  retry: ['lrs2-f-1', 'the retry past 3 s: the same State at its own tick, the next epoch (a retry is no new resync)', { 1: { mismatches: 0, resyncs: 0 } }],
  'commit-rule-four-slots': ['lcm2-a-2', 'the commit rule with four slots, two of them empty', { 1: { late: 1 } }],
  'commit-lead-limit-two': ['lcm2-b-2', 'a lead limit of 2: the inputs past it rejected', { 1: { rejected: 3 } }],
  'commit-leave-rejoin': ['lcm2-c-2', 'a leave, then the same peer joins again: neutral meanwhile, then a State', {}],
  'late-fold-both': ['lcm2-e-2', 'late inputs from both players merge older first', { 1: { late: 3 }, 2: { late: 4 } }],
  'confirm-heartbeat-20': ['lcm2-g-2', 'the Confirm heartbeat at 20 Hz', {}],
  'lower-ack-two': ['lcm2-h-2', 'a lower ack beside a player with none, two players', {}],
  'commit-thirty-hz': ['lcm2-j-1', 'another tick rate and hash interval: 30 Hz, every 10 ticks', {}],
  'resync-mismatch-second-player': ['lrs2-a-2', 'kind 1 from the second player', { 1: { resyncs: 0 }, 2: { mismatches: 1, resyncs: 1 } }],
  'resync-mismatch-interval-ten': ['lrs2-a-3', 'kind 1 at a hash interval of 10', { 1: { mismatches: 1, resyncs: 1 } }],
  'resync-matching-report-ten': ['lrs2-b-2', 'a matching report at the second hash tick', { 1: { mismatches: 0, resyncs: 0 } }],
  'resync-behind-history-32': ['lrs2-c-2', 'kind 2 with a history of 32 ticks', { 1: { mismatches: 0, resyncs: 1 }, 2: { resyncs: 0 } }],
  'resync-behind-history-both': ['lrs2-c-3', 'kind 2 owed to both players, a head tick apart', { 1: { resyncs: 1 }, 2: { resyncs: 1 } }],
  'resync-behind-history-start-pending': ['lrs2-c-4', 'behind the history with its start State in flight: Confirms until that State’s tick leaves the history, then none, and no second State; beside it a player whose State was acknowledged is resynced', { 1: { mismatches: 0, resyncs: 1 }, 2: { mismatches: 0, resyncs: 0 } }],
  'resync-third-slot': ['lrs2-d-2', 'kind 1 on the third of four slots', { 1: { resyncs: 0 }, 2: { resyncs: 0 }, 3: { mismatches: 1, resyncs: 1 }, 4: { resyncs: 0 } }],
  'resync-stale-later-hash': ['lrs2-e-2', 'a stale epoch’s report of a later hash tick is ignored', { 1: { mismatches: 1, resyncs: 1 } }],
  'resync-again-next-epoch': ['lrs2-g-1', 'a second mismatch, in the epoch the first resync opened, resyncs again', { 1: { mismatches: 2, resyncs: 2 } }],
  'resync-off-interval': ['lrs2-h-1', 'a hash tick off the interval is no divergence', { 1: { mismatches: 0, resyncs: 0 }, 2: { mismatches: 0, resyncs: 0 } }],
  'resync-both-kinds': ['lrs2-i-1', 'both kinds in one session: one player’s mismatch, then the other behind the history; the first behind it too with its State in flight gets no second State', { 1: { mismatches: 1, resyncs: 1 }, 2: { mismatches: 0, resyncs: 1 } }],
};

/** Throws unless the trace closed nothing and its counters are what its note claims. */
function checkClaims(t: JsonObject, claims: Claims): void {
  const out = t['out'] as { closes?: number; stats: Record<string, Record<Stat, number> | undefined> };
  if ((out.closes ?? 0) !== 0) throw new Error(`trace ${String(t['case'])}: ${out.closes} closes`);
  for (const [peer, want] of Object.entries(claims)) {
    for (const [stat, value] of Object.entries(want)) {
      const got = out.stats[peer]?.[stat as Stat];
      if (got !== value) throw new Error(`trace ${String(t['case'])}: player ${peer}'s ${stat} is ${got}, not ${value}`);
    }
  }
}

let built: JsonObject[] | undefined;

function records(prefix: string): RecordSet {
  const set = new RecordSet();
  // Built once: the long trace runs 70,000 ticks, and both categories read the one list.
  built ??= traces();
  for (const t of built) {
    const named = NAMES[String(t['case'])];
    if (named === undefined) throw new Error(`trace ${String(t['case'])} has no C8v2 name`);
    const [name, note, claims] = named;
    checkClaims(t, claims);
    if (!name.startsWith(`${prefix}-`) || omitted(name)) continue;
    set.add({ case: name, in: t['in'] as JsonObject, out: t['out'] as JsonObject, note });
  }
  return set;
}

export const lockstepCommitV2Records = (): RecordSet => records('lcm2');
export const lockstepResyncV2Records = (): RecordSet => records('lrs2');
