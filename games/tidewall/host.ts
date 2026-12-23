import { createHash, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { ProtocolError } from '../../ts/src/core/bytes.ts';
import type { MessageLink } from '../../ts/src/core/types.ts';
import { LockstepServerV2 } from '../../ts/src/lockstep/server-v2.ts';
import type { Admission } from '../../ts/src/net/policy-v2.ts';
import { NetServerV2, type ConnIdV2 } from '../../ts/src/net/server-v2.ts';
import type { DatagramSocket } from '../../ts/src/net/transport.ts';
import { parseSocketAddress } from '../../ts/src/net/wire-v2.ts';
import type { Entropy } from '../../ts/src/security/entropy.ts';
import { encodeClientToken, issueTokenV2, type IssuerEpochKey } from '../../ts/src/security/token-v2.ts';
import { TICK_RATE, tideSim, type TideInput, type TideState } from './sim.ts';

/** Wire v2 (the low half), Tidewall (the high half). */
export const PROTOCOL_ID = 0x54440002;
/** Over the largest State: the sim's worst-case serialization is under it (test: "the largest state fits"). */
export const MAX_STATE_BYTES = 16_384;
const INVITE_PREFIX = 'tidewall1';
const TOKENS_PER_INVITE = 8;
const INVITE_TTL_MS = 4 * 3_600_000;

/** The rules' identity: builds whose sim.ts differs refuse each other instead of desyncing. */
export const SIM_ID = new Uint8Array(createHash('sha256').update(readFileSync(new URL('./sim.ts', import.meta.url), 'utf8').replaceAll('\r\n', '\n')).digest());

/**
 * netcore gives a joiner the lowest free slot, so two players who drop and return in the other
 * order would swap territories. Here client n always sits at slot n − 1.
 */
class SeatedServer extends LockstepServerV2<TideState, TideInput> {
  override join(clientId: number, link: MessageLink): number | null {
    const seat = clientId - 1;
    if (this.slots[seat] !== undefined) return null;
    const free = this.slots.map((p, i) => (p === undefined && i !== seat ? i : -1)).filter((i) => i >= 0);
    // The lookup needs only a value that is not undefined; no code runs between here and the reset but join.
    for (const i of free) this.slots[i] = { clientId: -1 } as never;
    try {
      return super.join(clientId, link);
    } finally {
      for (const i of free) this.slots[i] = undefined;
    }
  }
}

export interface HostOptions {
  socket: DatagramSocket;
  /** The address players connect to, ip:port. */
  address: string;
  seats: 2 | 4;
  seed: number;
  now: () => number;
  unixNow: () => number;
  entropy: Entropy;
}

export class Host {
  readonly net: NetServerV2;
  readonly game: SeatedServer;
  private readonly o: HostOptions;
  private readonly epoch: IssuerEpochKey = { keyId: 1, key: new Uint8Array(randomBytes(32)), seals: 0 };
  private readonly allocation = new Uint8Array(randomBytes(16));
  private readonly conns = new Map<number, ConnIdV2>();

  constructor(o: HostOptions) {
    this.o = o;
    const same = (a: Uint8Array, b: Uint8Array): boolean => Buffer.from(a).equals(b);
    const admission: Admission = {
      atRequest: (allocation, simId) => {
        if (!same(allocation, this.allocation)) return { admit: false, reason: 'allocation_unknown' };
        return same(simId, SIM_ID) ? { admit: true } : { admit: false, reason: 'incompatible' };
      },
      atResponse: () => 'admit',
      connectionConfig: () => ({ maxServerToClient: MAX_STATE_BYTES, tickRate: TICK_RATE }),
    };
    this.net = new NetServerV2({
      socket: o.socket,
      protocolId: PROTOCOL_ID,
      addressSet: [parseSocketAddress(o.address)],
      epochKeys: [{ keyId: this.epoch.keyId, key: this.epoch.key }],
      admission,
      now: o.now,
      unixNow: o.unixNow,
      protocolEntropy: o.entropy,
      policyEntropy: o.entropy,
      maxTtlMs: INVITE_TTL_MS,
    });
    this.game = new SeatedServer({
      sim: tideSim,
      playerCount: o.seats,
      tickRate: TICK_RATE,
      seed: o.seed,
      now: o.now,
      simId: SIM_ID,
      onFloor: (client) => this.net.onFloor(this.conns.get(client)!),
      onModelClose: (client, close) => this.net.disconnect(this.conns.get(client)!, close),
    });
    const clients = new Map<ConnIdV2, number>();
    this.net.onConnect = (conn, { player }) => {
      const client = player[0]! + 1;
      clients.set(conn, client);
      this.conns.set(client, conn);
      this.game.join(client, this.net.link(conn));
    };
    this.net.onClose = (conn) => {
      const client = clients.get(conn);
      clients.delete(conn);
      if (client === undefined) return;
      this.game.leave(client);
      this.conns.delete(client);
    };
    this.net.onMessage = (conn, payload) => {
      try {
        this.game.receive(clients.get(conn)!, payload);
      } catch (e) {
        if (!(e instanceof ProtocolError)) throw e;
        this.net.disconnect(conn, { reason: 'protocol_violation', cause: 'model' });
      }
    };
  }

  update(): void {
    const now = this.o.now();
    this.game.update(now);
    this.net.update(now);
  }

  /** A seat's invite: a bearer secret holding one single-use token per connection attempt. */
  invite(seat: number): string {
    const player = new Uint8Array(32);
    player[0] = seat;
    const tokens = Array.from({ length: TOKENS_PER_INVITE }, () =>
      encodeClientToken(issueTokenV2({
        protocolId: PROTOCOL_ID,
        epoch: this.epoch,
        suite: 1,
        addrSet: [parseSocketAddress(this.o.address)],
        allocationId: this.allocation,
        playerId: player,
        simId: SIM_ID,
        nowMs: Math.floor(this.o.unixNow()),
        ttlSeconds: INVITE_TTL_MS / 1000 - 1,
        maxTtlMs: INVITE_TTL_MS,
      })),
    );
    return [INVITE_PREFIX, this.o.address, ...tokens.map((t) => Buffer.from(t).toString('base64url'))].join('\n');
  }

  close(): void {
    for (const conn of this.net.connections) this.net.disconnect(conn, { reason: 'server_shutdown' });
    this.net.update(this.o.now());
  }
}

/** The lines of an invite: the server's address, then its tokens. */
export function splitInvite(text: string): { address: string; tokens: Uint8Array[] } | null {
  const [prefix, address, ...tokens] = text.trim().split(/\s+/);
  if (prefix !== INVITE_PREFIX || address === undefined || tokens.length === 0 || tokens.length > 64) return null;
  return { address, tokens: tokens.map((t) => new Uint8Array(Buffer.from(t, 'base64url'))) };
}
