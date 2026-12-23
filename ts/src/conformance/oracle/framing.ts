import { answer, diagnostic, Verdict, type Answer, type Harness } from './targets.ts';

/**
 * The oracle's framing (CONTRACTS C9 › Oracle): request `u32le n | u8 target | payload[n − 1]`,
 * response `u32le n | u8 verdict | output[n − 1]`, over a byte stream.
 *
 * Two frames carry no target to answer, and each gets oracle_error with a diagnostic, so the
 * stream stays in step and the process keeps running (decided): n = 0, which has no target byte;
 * and n above the frame cap, whose bytes are discarded as they arrive and never buffered, so a
 * hostile length cannot make the process allocate it.
 */

/** The default frame cap: far above any payload a target's domain needs (decided). */
export const DEFAULT_MAX_FRAME = 16 << 20;

export function encodeResponse(a: Answer): Uint8Array {
  const out = new Uint8Array(5 + a.output.length);
  const view = new DataView(out.buffer);
  view.setUint32(0, 1 + a.output.length, true);
  out[4] = a.verdict;
  out.set(a.output, 5);
  return out;
}

/** Splits a request stream into frames and answers each, in order. */
export class FrameDecoder {
  private readonly maxFrame: number;
  private readonly harness: Harness;
  private readonly chunks: Uint8Array[] = [];
  private buffered = 0;
  /** Bytes still to discard from an oversized frame. */
  private discarding = 0;

  constructor(maxFrame = DEFAULT_MAX_FRAME, harness: Harness = 'v1') {
    if (!Number.isSafeInteger(maxFrame) || maxFrame < 1 || maxFrame > 0xffffffff) throw new RangeError(`frame cap ${maxFrame} is not in 1..=2^32 − 1`);
    this.maxFrame = maxFrame;
    this.harness = harness;
  }

  /** True while part of a frame is buffered or being discarded: the stream ended mid-frame if so. */
  get midFrame(): boolean {
    return this.buffered > 0 || this.discarding > 0;
  }

  /** Feeds a chunk and returns the responses to every frame it completed, in order. */
  push(chunk: Uint8Array): Uint8Array[] {
    const responses: Uint8Array[] = [];
    let data = chunk;
    if (this.discarding > 0) {
      const skip = Math.min(this.discarding, data.length);
      this.discarding -= skip;
      data = data.subarray(skip);
    }
    if (data.length > 0) {
      this.chunks.push(data);
      this.buffered += data.length;
    }
    for (;;) {
      if (this.discarding > 0 || this.buffered < 4) break;
      const n = new DataView(this.peek(4).buffer).getUint32(0, true);
      if (n === 0) {
        this.take(4);
        responses.push(encodeResponse({ verdict: Verdict.OracleError, output: diagnostic('frame: n = 0 carries no target byte') }));
        continue;
      }
      if (n > this.maxFrame) {
        this.take(4);
        const skip = Math.min(n, this.buffered);
        this.take(skip);
        this.discarding = n - skip;
        responses.push(encodeResponse({ verdict: Verdict.OracleError, output: diagnostic(`frame: n = ${n} is over the cap of ${this.maxFrame} bytes`) }));
        continue;
      }
      if (this.buffered < 4 + n) break;
      this.take(4);
      const frame = this.take(n);
      responses.push(encodeResponse(answer(frame[0]!, frame.subarray(1), this.harness)));
    }
    return responses;
  }

  /** The first `n` buffered bytes, joined, without consuming them. */
  private peek(n: number): Uint8Array {
    const out = new Uint8Array(n);
    let at = 0;
    for (const c of this.chunks) {
      if (at === n) break;
      const part = c.subarray(0, n - at);
      out.set(part, at);
      at += part.length;
    }
    return out;
  }

  /** Consumes and returns the first `n` buffered bytes. */
  private take(n: number): Uint8Array {
    const out = this.peek(n);
    let left = n;
    while (left > 0) {
      const c = this.chunks[0]!;
      if (c.length <= left) {
        this.chunks.shift();
        left -= c.length;
      } else {
        this.chunks[0] = c.subarray(left);
        left = 0;
      }
    }
    this.buffered -= n;
    return out;
  }
}
