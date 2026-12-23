import type { ByteReader, ByteWriter } from './bytes.ts';

/** Player slot, 0..MAX_PLAYERS-1. */
export type PlayerId = number;
export type Tick = number;

export const MAX_PLAYERS = 32;

export interface Codec<T> {
  encode(w: ByteWriter, value: T): void;
  /** Must throw ProtocolError on malformed or out-of-range input. */
  decode(r: ByteReader): T;
  equals(a: T, b: T): boolean;
}

/**
 * A simulation that produces bit-identical results given identical state and inputs.
 *
 * Rules for implementers (enforced by the desync tests, not the type system):
 *  - integer / fixed-point math only (src/core/fixed.ts); no floats, Math.random, Date, or
 *    Map/Set iteration over keys whose insertion order can differ between peers;
 *  - all state that affects the future, including RNG state, is covered by serialize();
 *  - step() reads nothing but `state`, `inputs`, and `tick`.
 */
export interface DeterministicSimulation<S, I> {
  readonly input: Codec<I>;
  /** Substituted for a player with no input at all (never connected / left). */
  readonly neutralInput: I;
  create(seed: number, playerCount: number): S;
  step(state: S, inputs: readonly I[], tick: Tick): void;
  serialize(state: S, w: ByteWriter): void;
  deserialize(r: ByteReader): S;
  /**
   * Folds several late inputs into one tick so intent is preserved when a slow client's
   * inputs miss their deadline (e.g. keep the newest stick position, OR the button presses).
   * Defaults to keeping the newest input.
   */
  mergeInputs?(older: I, newer: I): I;
}

/** Outbound half of a connection as seen by the game-model layers (lockstep, replication). */
export interface MessageLink {
  sendReliable(payload: Uint8Array): void;
  sendUnreliable(payload: Uint8Array): void;
}

/**
 * A v2 connection's link for a model that sends one unreliable message at a time (C13's `unreliable_queued`):
 * whether its last one is still queued unsent. On the connection's floor (C6v2) it waits for the next floor
 * packet, and a second would make the floor discard the first; off the floor every poll drains it.
 */
export interface MessageLinkV2 extends MessageLink {
  unreliableQueued(): boolean;
}

/** Link quality the timing controllers need; supplied by the transport. */
export interface LinkStats {
  rttMs: number;
  rttVarMs: number;
}

/** Any clock: wall time in production, virtual time in tests. Milliseconds. */
export type Now = () => number;
