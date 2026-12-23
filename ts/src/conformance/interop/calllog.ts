import { createHash } from 'node:crypto';
import { closeSync, openSync, writeSync } from 'node:fs';
import type { Entropy } from '../../security/entropy.ts';

/**
 * The interop driver's call log (CONTRACTS C10 › Logs): every endpoint call in order, with its
 * inputs, as JSON lines, so a failing run replays through the endpoints from it. A received
 * datagram is logged by its digest (SHA-256, hex), which joins it to the relay's decision log. The
 * test keys never appear: no entry carries a token key, a c2sKey or an s2cKey, and datagrams are
 * logged by digest only.
 *
 * Entry kinds (`call`):
 * - `start`: the role, its socket address and the run's fixed parameters;
 * - `connect` (client): the attempt starts;
 * - `handle_datagram`: `now` (and `unix` on the server), `from`, `len`, `digest`, `relay` (the
 *   relay decision id; null, because nothing on the datagram names it, so the digest joins them),
 *   then the returned `disposition`;
 * - `handle_timeout`: `now`; the TS endpoints' `update(now)`, which also does what Rust's
 *   `poll_transmit` does;
 * - `transmit`: a datagram an endpoint sent during the current call: `to`, `len`, `digest`;
 * - `send`: an application submission: `reliable`, `len`, `digest`, `outcome` (`ok` or the SendError code);
 * - `disconnect`: the application closes;
 * - `entropy`: a protocol entropy draw: `len` and its bytes (`hex`), which are counter starts and
 *   challenges, never keys;
 * - `event`: an endpoint event (`connected`, `closed` with its reason);
 * - `deliver`: a delivered message: `reliable`, `len`, `digest`;
 * - `result`: the last line, the run's outcome.
 */

export function digest(data: Uint8Array): string {
  return createHash('sha256').update(data).digest('hex');
}

export type LogEntry = { call: string } & Record<string, string | number | boolean | null>;

/** Writes JSON lines to a file, buffered, flushed every 256 lines and on close. */
export class CallLog {
  private readonly fd: number;
  private pending: string[] = [];
  private seq = 0;
  private closed = false;

  constructor(path: string) {
    this.fd = openSync(path, 'w');
  }

  write(entry: LogEntry): void {
    if (this.closed) return;
    this.pending.push(JSON.stringify({ seq: this.seq++, ...entry }));
    if (this.pending.length >= 256) this.flush();
  }

  flush(): void {
    if (this.pending.length === 0) return;
    writeSync(this.fd, this.pending.join('\n') + '\n');
    this.pending = [];
  }

  close(): void {
    if (this.closed) return;
    this.flush();
    closeSync(this.fd);
    this.closed = true;
  }
}

/** The driver's clock: one reading per endpoint call, shared by the call and its log entry. */
export class DriverClock {
  private readonly origin = performance.now();
  /** Monotonic ms since the driver started, at microsecond resolution. */
  now = 0;
  /** Unix ms, an integer; the server's second input. */
  unix = Date.now();

  /** Takes a fresh reading. */
  tick(): void {
    // Rounded down to whole microseconds: performance.now() never decreases, so neither does this.
    this.now = Math.floor((performance.now() - this.origin) * 1000) / 1000;
    this.unix = Date.now();
  }
}

/** Wraps an entropy source so each protocol draw is logged (C10). A refused draw is logged and rethrown. */
export function loggedEntropy(inner: Entropy, log: CallLog, clock: DriverClock): Entropy {
  return {
    fill(out: Uint8Array): void {
      try {
        inner.fill(out);
      } catch (e) {
        log.write({ call: 'entropy', now: clock.now, len: out.length, refused: true });
        throw e;
      }
      log.write({ call: 'entropy', now: clock.now, len: out.length, hex: Buffer.from(out).toString('hex') });
    },
  };
}
