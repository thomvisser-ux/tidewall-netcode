import type { Tick } from '../src/core/types.ts';
import type { PredictionModel } from '../src/replication/client.ts';
import type { AuthoritativeGame } from '../src/replication/server.ts';
import type { EntitySchema, EntityState } from '../src/replication/snapshot.ts';
import { arenaInputCodec, type ArenaInput } from './arena-lockstep.ts';

/**
 * Example authoritative game for the replication model: one avatar per client plus
 * optional pickups. Positions are quantized to millimetres.
 */

export const AVATAR = 1;
export const PICKUP = 2;
/** avatar: x, y, owner, score — pickup: x, y */
export const arenaSchema: EntitySchema = { [AVATAR]: 4, [PICKUP]: 2 };

const ARENA_MM = 100_000;
const SPEED_MM = 60;
const PICKUP_ID_BASE = 1_000_000;

const clamp = (v: number, lo: number, hi: number): number => (v < lo ? lo : v > hi ? hi : v);

/** Shared by server simulation and client prediction; they must match exactly. */
export function moveAvatar(fields: Int32Array, input: ArenaInput): void {
  const speed = input.boost ? SPEED_MM * 2 : SPEED_MM;
  fields[0] = clamp(fields[0]! + input.dx * speed, 0, ARENA_MM);
  fields[1] = clamp(fields[1]! + input.dy * speed, 0, ARENA_MM);
}

export interface ArenaGameOptions {
  pickups?: number;
  movingPickups?: boolean;
  /** Chebyshev distance beyond which entities are not replicated to a client. */
  interestRadiusMm?: number;
}

export class ArenaGame implements AuthoritativeGame<ArenaInput> {
  readonly input = arenaInputCodec;
  readonly neutralInput: ArenaInput = { dx: 0, dy: 0, boost: false };
  readonly schema = arenaSchema;
  private readonly avatars = new Map<number, Int32Array>();
  private readonly pickups = new Map<number, Int32Array>();
  private readonly o: ArenaGameOptions;

  constructor(options: ArenaGameOptions = {}) {
    this.o = options;
    for (let i = 0; i < (options.pickups ?? 0); i++) {
      this.pickups.set(PICKUP_ID_BASE + i, Int32Array.of((i * 7919) % ARENA_MM, (i * 104_729) % ARENA_MM));
    }
  }

  onJoin(clientId: number): void {
    this.avatars.set(clientId, Int32Array.of(ARENA_MM / 2, ARENA_MM / 2, clientId, 0));
  }

  onLeave(clientId: number): void {
    this.avatars.delete(clientId);
  }

  applyInput(clientId: number, input: ArenaInput): void {
    const a = this.avatars.get(clientId);
    if (a) moveAvatar(a, input);
  }

  step(tick: Tick): void {
    if (!this.o.movingPickups) return;
    for (const [id, p] of this.pickups) {
      const i = id - PICKUP_ID_BASE;
      p[0] = (i * 7919 + tick * 37) % ARENA_MM;
      p[1] = (i * 104_729 + tick * 11) % ARENA_MM;
    }
  }

  *entities(): Iterable<readonly [number, EntityState]> {
    for (const [id, fields] of this.avatars) yield [id, { type: AVATAR, fields }];
    for (const [id, fields] of this.pickups) yield [id, { type: PICKUP, fields }];
  }

  priority(clientId: number, entityId: number, entity: EntityState): number {
    if (entityId === clientId) return 1000;
    const radius = this.o.interestRadiusMm;
    const me = this.avatars.get(clientId);
    if (radius === undefined || !me) return 1;
    const d = Math.max(Math.abs(entity.fields[0]! - me[0]!), Math.abs(entity.fields[1]! - me[1]!));
    return d > radius ? 0 : 1 + (10 * (radius - d)) / radius;
  }
}

export function avatarPredictor(clientId: number): PredictionModel<Int32Array, ArenaInput> {
  return {
    fromWorld: (world) => world.get(clientId)?.fields.slice(),
    apply: moveAvatar,
  };
}
