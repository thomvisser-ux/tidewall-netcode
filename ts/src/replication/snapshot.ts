import { ProtocolError, type ByteReader, type ByteWriter } from '../core/bytes.ts';

/**
 * Entity state as quantized integer fields (e.g. position in centimetres, angle in
 * 1/65536 turns). Integers make delta compression exact and let one generic codec serve
 * every game: each changed field costs its zigzag-varint delta, so a slowly moving
 * entity typically costs a few bytes per snapshot.
 *
 * EntityState objects are immutable once captured; worlds share them freely.
 */
export interface EntityState {
  readonly type: number;
  readonly fields: Int32Array;
}

export type World = ReadonlyMap<number, EntityState>;

/** Entity type → field count (1..31). Must be identical on server and clients. */
export type EntitySchema = Readonly<Record<number, number>>;

export const MAX_FIELDS = 31;
export const MAX_ENTITIES_PER_SNAPSHOT = 4096;
export const EMPTY_WORLD: World = new Map();

export const ReplicationMsg = {
  Welcome: 0x20,
  Input: 0x21,
  Snapshot: 0x22,
} as const;

export function validateSchema(schema: EntitySchema): void {
  for (const [type, count] of Object.entries(schema)) {
    if (!Number.isInteger(count) || count < 1 || count > MAX_FIELDS) throw new RangeError(`entity type ${type}: bad field count ${count}`);
  }
}

export function fieldsEqual(a: Int32Array, b: Int32Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/**
 * varU id | varU (changedMask << 1 | isNew) | [varU type if isNew] | varI delta per changed field.
 * New entities (or an id reused with a different type) delta against all-zero fields.
 */
export function encodeEntity(w: ByteWriter, id: number, base: EntityState | undefined, next: EntityState): void {
  const isNew = !base || base.type !== next.type;
  const ref = isNew ? undefined : base.fields;
  let mask = 0;
  for (let i = 0; i < next.fields.length; i++) {
    if (next.fields[i] !== (ref ? ref[i] : 0)) mask = (mask | (1 << i)) >>> 0;
  }
  w.varU(id).varU(mask * 2 + (isNew ? 1 : 0));
  if (isNew) w.varU(next.type);
  for (let i = 0; i < next.fields.length; i++) {
    if ((mask >>> i) & 1) w.varI((next.fields[i]! - (ref ? ref[i]! : 0)) | 0);
  }
}

export function decodeEntity(r: ByteReader, world: Map<number, EntityState>, schema: EntitySchema): void {
  const id = r.varU();
  const flags = r.varU();
  const isNew = (flags & 1) === 1;
  const mask = Math.floor(flags / 2);
  let type: number;
  let fields: Int32Array;
  if (isNew) {
    type = r.varU();
    const count = schema[type];
    if (count === undefined) throw new ProtocolError(`unknown entity type ${type}`);
    fields = new Int32Array(count);
  } else {
    const prev = world.get(id);
    if (!prev) throw new ProtocolError(`delta for unknown entity ${id}`);
    type = prev.type;
    fields = prev.fields.slice();
  }
  if (mask >>> fields.length !== 0) throw new ProtocolError('field mask exceeds schema');
  for (let i = 0; i < fields.length; i++) {
    if ((mask >>> i) & 1) fields[i] = (fields[i]! + r.varI()) | 0;
  }
  world.set(id, { type, fields });
}
