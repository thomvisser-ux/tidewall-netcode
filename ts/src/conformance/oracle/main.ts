import { DEFAULT_MAX_FRAME, FrameDecoder } from './framing.ts';
import type { Harness } from './targets.ts';

/**
 * The TS oracle process (CONTRACTS C9 › Oracle): one long-lived Node process per fuzz worker,
 * framed over stdin and stdout. It answers every request in order, writes nothing else to stdout,
 * and exits 0 when stdin ends. Diagnostics go to stderr only.
 *
 *   node ts/src/conformance/oracle/main.ts [--max-frame <bytes>] [--harness v1|v2]
 *
 * `--harness` picks the target set and the answer to an unknown target byte (CONTRACTS C9v2): v1,
 * the default, is M1's (reject, C-E23); v2 serves v2's targets too, and an unknown byte is
 * oracle_error (ERRATA-REVIEW-P4).
 *
 * Exit codes: 0 stdin ended on a frame boundary; 2 a usage error; 3 stdin ended mid-frame (every
 * complete frame was still answered).
 */

function usage(detail: string): never {
  process.stderr.write(`oracle: ${detail}\nusage: node src/conformance/oracle/main.ts [--max-frame <bytes>]\n`);
  process.exit(2);
}

function parseArgs(argv: readonly string[]): { maxFrame: number; harness: Harness } {
  let maxFrame = DEFAULT_MAX_FRAME;
  let harness: Harness = 'v1';
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--max-frame') {
      const v = argv[++i];
      if (v === undefined || !/^[1-9][0-9]{0,9}$/.test(v) || Number(v) > 0xffffffff) usage(`--max-frame needs an integer in 1..=4294967295, not ${v}`);
      maxFrame = Number(v);
    } else if (a === '--harness') {
      const v = argv[++i];
      if (v !== 'v1' && v !== 'v2') usage(`--harness takes v1 or v2, not ${v}`);
      harness = v;
    } else usage(`unknown argument ${a}`);
  }
  return { maxFrame, harness };
}

const { maxFrame, harness } = parseArgs(process.argv.slice(2));
const decoder = new FrameDecoder(maxFrame, harness);
const stdin = process.stdin;
const stdout = process.stdout;

stdin.on('data', (chunk: Buffer) => {
  const responses = decoder.push(new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength));
  if (responses.length === 0) return;
  // One write per chunk; pause reading until stdout drains, so a slow reader bounds our memory.
  if (!stdout.write(Buffer.concat(responses))) {
    stdin.pause();
    stdout.once('drain', () => stdin.resume());
  }
});

stdin.on('end', () => {
  const code = decoder.midFrame ? 3 : 0;
  if (code === 3) process.stderr.write('oracle: stdin ended mid-frame\n');
  // Exit once everything written has been flushed.
  stdout.write(new Uint8Array(0), () => process.exit(code));
});

stdout.on('error', () => process.exit(1));
