import type { LockstepPlayerStats } from '../src/lockstep/server.ts';
import type { LinkConditions, StreamMode } from '../src/net/simulated.ts';
import type { DatagramSocket } from '../src/net/transport.ts';
import { botInput } from '../examples/arena-lockstep.ts';
import type { ArenaGameOptions } from '../examples/arena-replicated.ts';
import {
  SERVER_ADDRESS,
  createLockstepMatch,
  createReplicationMatch,
  runLockstep,
  runReplication,
  type LockstepMatch,
  type ReplicationMatch,
  type SocketTap,
} from '../examples/harness.ts';

/**
 * SPEC §5 R2 projection under paired runs. Two runs share the seed, roster and inputs; in the
 * degraded run one client's link degrades at t₁. What is compared, per fast client, is its R2
 * projection: what that client experiences of its own inputs and its own packets. Content
 * derived from the degraded client (its rows, its entity, the rollbacks they cause, snapshot
 * sizes and deferrals) is excluded, because remote players necessarily see a slow player late.
 *
 * Everything here is read-only instrumentation: a socket tap that records times, the models'
 * observer callbacks, and polled stats. A Plant is the opposite, a deliberate coupling that a
 * negative control injects into the degraded run only.
 */

/** Virtual times, in call order, of every packet a client exchanges with the server. */
export interface PacketTimes {
  clientSend: number[];
  clientReceive: number[];
  serverSend: number[];
  serverReceive: number[];
}

/** Records packet times per client address; the server socket is the one at SERVER_ADDRESS. */
export class PacketRecorder {
  private readonly byClient = new Map<string, PacketTimes>();

  times(address: string): PacketTimes {
    let t = this.byClient.get(address);
    if (t === undefined) {
      t = { clientSend: [], clientReceive: [], serverSend: [], serverReceive: [] };
      this.byClient.set(address, t);
    }
    return t;
  }

  /** Records at the call, before `inner` sees the packet, so a plant below it is still caught downstream. */
  wrap(address: string, inner: DatagramSocket, now: () => number): DatagramSocket {
    const isServer = address === SERVER_ADDRESS;
    return {
      address: inner.address,
      send: (to, d) => {
        if (isServer) this.times(to).serverSend.push(now());
        else if (to === SERVER_ADDRESS) this.times(address).clientSend.push(now());
        inner.send(to, d);
      },
      onReceive: (h) =>
        inner.onReceive((from, d) => {
          if (isServer) this.times(from).serverReceive.push(now());
          else if (from === SERVER_ADDRESS) this.times(address).clientReceive.push(now());
          h(from, d);
        }),
      close: () => inner.close(),
    };
  }
}

/** A deliberate coupling, applied to the degraded run only (negative controls). */
export interface Plant {
  /** Wraps a socket below the recorder. */
  tap?: SocketTap;
  /** Skips the model server's update while this returns true: the server waiting on someone. */
  holdServer?: (now: number, recorder: PacketRecorder, degradedAddress: string) => boolean;
}

export interface PairedScenario {
  seed: number;
  /** Every client starts on its own link; `degraded` names the one that degrades at t₁. */
  links: Partial<LinkConditions>[];
  degraded: number;
  degradeAtMs: number;
  degradeTo: LinkConditions;
  durationMs: number;
  streams?: StreamMode;
}

/** SPEC §5: at t₁ the degraded client moves to 250 ms one-way latency and 10% loss. */
export const SPEC_DEGRADATION: LinkConditions = { latencyMs: 250, jitterMs: 0, loss: 0.1, duplicate: 0 };

/** A server that waits on the degraded client: it holds while that client has been silent over 50 ms. */
export const SERVER_WAITS_ON_SLOW: Plant = {
  holdServer: (now, recorder, degradedAddress) => {
    const heard = recorder.times(degradedAddress).serverReceive;
    const last = heard[heard.length - 1];
    return last !== undefined && now - last > 50;
  },
};

/** Fast client 0 loses the first packet it sends after `atMs`, on the wire (below the recorder). */
export function fastPacketLostAfter(atMs: number): Plant {
  let done = false;
  return {
    tap: (address, socket, now) =>
      address !== 'client0:5000'
        ? socket
        : {
            address: socket.address,
            send: (to, d) => {
              if (!done && now() >= atMs) {
                done = true;
                return;
              }
              socket.send(to, d);
            },
            onReceive: (h) => socket.onReceive(h),
            close: () => socket.close(),
          },
  };
}

function stackOptions(sc: PairedScenario, recorder: PacketRecorder, plant: Plant | undefined): { tap: SocketTap; streams?: StreamMode } {
  const planted = plant?.tap;
  const tap: SocketTap = (address, socket, now) => recorder.wrap(address, planted ? planted(address, socket, now) : socket, now);
  return sc.streams === undefined ? { tap } : { tap, streams: sc.streams };
}

function holdable(update: (now?: number) => void, plant: Plant | undefined, recorder: PacketRecorder, degradedAddress: string): (now?: number) => void {
  const hold = plant?.holdServer;
  if (hold === undefined) return update;
  return (now) => {
    if (now !== undefined && hold(now, recorder, degradedAddress)) return;
    update(now);
  };
}

// ---------------------------------------------------------------- lockstep

export interface LockstepProjection {
  /** [input tick, commit tick, virtual time of the commit] for each of its own inputs. */
  commits: [number, number, number][];
  /** Per step: [now, localTick, predictionDepth, leadErrorTicks]. */
  samples: [number, number, number, number][];
  /** Rollbacks and their depth are excluded: they follow the other players' rows. */
  client: { resyncs: number; catchUpTicks: number; heldTicks: number };
  server: LockstepPlayerStats;
  packets: PacketTimes;
}

const LOCKSTEP_STEP_MS = 5;

export function runLockstepProjection(sc: PairedScenario, degrade: boolean, plant?: Plant): LockstepProjection[] {
  const recorder = new PacketRecorder();
  const commits = sc.links.map((): [number, number, number][] => []);
  let match: LockstepMatch | undefined;
  const m: LockstepMatch = createLockstepMatch({
    seed: sc.seed,
    links: sc.links,
    tickRate: 30,
    onInputCommitted: (clientId, inputTick, commitTick) => commits[clientId - 1]!.push([inputTick, commitTick, match!.stack.net.now]),
    ...stackOptions(sc, recorder, degrade ? plant : undefined),
  });
  match = m;
  const degradedAddress = m.stack.addresses[sc.degraded]!;
  m.server.update = holdable(m.server.update.bind(m.server), degrade ? plant : undefined, recorder, degradedAddress);
  const samples = sc.links.map((): [number, number, number, number][] => []);
  let degraded = false;
  for (let elapsed = 0; elapsed < sc.durationMs; elapsed += LOCKSTEP_STEP_MS) {
    if (degrade && !degraded && m.stack.net.now >= sc.degradeAtMs) {
      m.stack.net.setConditions(degradedAddress, sc.degradeTo);
      degraded = true;
    }
    runLockstep(m, LOCKSTEP_STEP_MS, LOCKSTEP_STEP_MS);
    m.clients.forEach((lc, i) => samples[i]!.push([m.stack.net.now, lc.localTick, lc.stats.predictionDepth, lc.stats.leadErrorTicks]));
  }
  return m.clients.map((lc, i) => ({
    commits: commits[i]!,
    samples: samples[i]!,
    client: { resyncs: lc.stats.resyncs, catchUpTicks: lc.stats.catchUpTicks, heldTicks: lc.stats.heldTicks },
    server: { ...m.server.playerStats(i + 1)! },
    packets: recorder.times(m.stack.addresses[i]!),
  }));
}

// ------------------------------------------------------------- replication

export interface ReplicationProjection {
  /** [input seq, tick that applied it, virtual time] for each of its own inputs. */
  processed: [number, number, number][];
  /**
   * Per frame: [now, latestTick, interpolationDelayTicks, heldFrames, reconciliations,
   * snapshotsReceived, missingBaseline, predictionDepth, ...its predicted avatar's fields].
   */
  samples: number[][];
  /** entitiesDeferred, bytesSent and largestSnapshotBytes are excluded: they follow the other entities. */
  server: { inputsRepeated: number; inputsDropped: number; snapshotsSent: number; fullSnapshots: number };
  packets: PacketTimes;
}

const REPLICATION_STEP_MS = 4;

export function runReplicationProjection(sc: PairedScenario & { game: ArenaGameOptions }, degrade: boolean, plant?: Plant): ReplicationProjection[] {
  const recorder = new PacketRecorder();
  const processed = sc.links.map((): [number, number, number][] => []);
  let match: ReplicationMatch | undefined;
  const m: ReplicationMatch = createReplicationMatch({
    seed: sc.seed,
    links: sc.links,
    game: sc.game,
    onInputProcessed: (clientId, seq, tick) => processed[clientId - 1]!.push([seq, tick, match!.stack.net.now]),
    ...stackOptions(sc, recorder, degrade ? plant : undefined),
  });
  match = m;
  const degradedAddress = m.stack.addresses[sc.degraded]!;
  m.server.update = holdable(m.server.update.bind(m.server), degrade ? plant : undefined, recorder, degradedAddress);
  const samples = sc.links.map((): number[][] => []);
  let degraded = false;
  let frame = 0;
  for (let elapsed = 0; elapsed < sc.durationMs; elapsed += REPLICATION_STEP_MS) {
    if (degrade && !degraded && m.stack.net.now >= sc.degradeAtMs) {
      m.stack.net.setConditions(degradedAddress, sc.degradeTo);
      degraded = true;
    }
    frame++;
    // runReplication restarts its frame count per call, so the inputs follow this loop's.
    runReplication(m, REPLICATION_STEP_MS, (i) => botInput(i, frame), REPLICATION_STEP_MS);
    m.clients.forEach((rc, i) => {
      const s = rc.stats;
      samples[i]!.push([
        m.stack.net.now,
        rc.latestTick,
        s.interpolationDelayTicks,
        s.heldFrames,
        s.reconciliations,
        s.snapshotsReceived,
        s.missingBaseline,
        s.predictionDepth,
        ...(rc.predicted ?? []),
      ]);
    });
  }
  return m.clients.map((_, i) => {
    const s = m.server.clientStats(i + 1)!;
    return {
      processed: processed[i]!,
      samples: samples[i]!,
      server: { inputsRepeated: s.inputsRepeated, inputsDropped: s.inputsDropped, snapshotsSent: s.snapshotsSent, fullSnapshots: s.fullSnapshots },
      packets: recorder.times(m.stack.addresses[i]!),
    };
  });
}

// -------------------------------------------------------------- comparison

/** The path and values of the first difference between two projections (SameValue on leaves), or undefined. */
export function firstDifference(a: unknown, b: unknown, path = '$'): string | undefined {
  if (Object.is(a, b)) return undefined;
  if (typeof a !== 'object' || typeof b !== 'object' || a === null || b === null) return `${path}: ${String(a)} ≠ ${String(b)}`;
  if (Array.isArray(a) !== Array.isArray(b)) return `${path}: array vs non-array`;
  if (Array.isArray(a) && Array.isArray(b)) {
    const n = Math.min(a.length, b.length);
    for (let i = 0; i < n; i++) {
      const d = firstDifference(a[i], b[i], `${path}[${i}]`);
      if (d !== undefined) return d;
    }
    return a.length === b.length ? undefined : `${path}: length ${a.length} ≠ ${b.length}`;
  }
  const ka = Object.keys(a).sort();
  const kb = Object.keys(b).sort();
  if (ka.join() !== kb.join()) return `${path}: keys ${ka.join()} ≠ ${kb.join()}`;
  for (const k of ka) {
    const d = firstDifference((a as Record<string, unknown>)[k], (b as Record<string, unknown>)[k], `${path}.${k}`);
    if (d !== undefined) return d;
  }
  return undefined;
}

/** For each fast client (every index but `degraded`), the first difference between the runs, if any. */
export function fastClientDifferences<P>(baseline: P[], degraded: P[], degradedIndex: number): (string | undefined)[] {
  return baseline.flatMap((p, i) => (i === degradedIndex ? [] : [firstDifference(p, degraded[i])]));
}
