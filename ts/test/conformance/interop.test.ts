import assert from 'node:assert/strict';
import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { createCipheriv, createHash, randomBytes } from 'node:crypto';
import { createSocket } from 'node:dgram';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { DEADLINE_MS, RELIABLE_SIZES, UNRELIABLE_COUNT, reliableMessage, unreliableMessage } from '../../src/conformance/interop/transcript.ts';
import { deserializeConnectToken } from '../../src/security/token.ts';

/**
 * The TS interop entry point (CONTRACTS C10): a TS client and a TS server, each its own process,
 * over real UDP on IPv4 loopback. Both runs pass, and both call logs are valid transcripts: every
 * entry well formed and in order, the C10 sequence visible in them, every datagram the server
 * handled one the client sent, and no test key anywhere. The server also refuses C10's negative
 * cases, sent at it from a raw socket before the client starts.
 */

const MAIN = fileURLToPath(new URL('../../src/conformance/interop/main.ts', import.meta.url));
const PID = 0x4d500001;
const PUBLIC_ADDRESS = new TextEncoder().encode('interop.test:1');

const sha256 = (d: Uint8Array): string => createHash('sha256').update(d).digest('hex');
const hex = (d: Uint8Array): string => Buffer.from(d).toString('hex');

function start(args: string[]): ChildProcessWithoutNullStreams {
  return spawn(process.execPath, [MAIN, ...args], { stdio: ['pipe', 'pipe', 'pipe'] });
}

interface Exited {
  code: number | null;
  stdout: string;
  stderr: string;
}

function exited(child: ChildProcessWithoutNullStreams, onLine?: (line: string) => void): Promise<Exited> {
  return new Promise((resolve, reject) => {
    let stdout = '';
    let stderr = '';
    let partial = '';
    child.stdout.on('data', (c: Buffer) => {
      stdout += c.toString();
      partial += c.toString();
      let i;
      while ((i = partial.indexOf('\n')) >= 0) {
        onLine?.(partial.slice(0, i));
        partial = partial.slice(i + 1);
      }
    });
    child.stderr.on('data', (c: Buffer) => (stderr += c.toString()));
    child.on('error', reject);
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });
}

/** PROTOCOL §Connect token plaintext, with any address count, sealed under `key`, as a ConnectRequest. */
function connectRequest(key: Uint8Array, addresses: Uint8Array[]): Uint8Array {
  const expiresAt = Math.floor(Date.now() / 1000) + 20;
  const nonce = randomBytes(12);
  const varU = (v: number): number[] => (v < 0x80 ? [v] : [(v & 0x7f) | 0x80, v >>> 7]);
  const plain = Buffer.concat([
    Buffer.from(new Uint32Array([7]).buffer),
    Buffer.from(varU(addresses.length)),
    ...addresses.flatMap((a) => [Buffer.from(varU(a.length)), Buffer.from(a)]),
    randomBytes(64),
    Buffer.from([0]),
  ]);
  const aad = Buffer.alloc(8);
  aad.writeUInt32LE(PID, 0);
  aad.writeUInt32LE(expiresAt, 4);
  const c = createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
  c.setAAD(aad, { plaintextLength: plain.length });
  const sealed = Buffer.concat([c.update(plain), c.final(), c.getAuthTag()]);
  const head = Buffer.alloc(9);
  head.writeUInt8(0, 0);
  head.writeUInt32LE(PID, 1);
  head.writeUInt32LE(expiresAt, 5);
  return new Uint8Array(Buffer.concat([head, nonce, Buffer.from(varU(sealed.length)), sealed]));
}

type Entry = { seq: number; call: string; now: number } & Record<string, unknown>;

const CALLS = new Set(['start', 'connect', 'handle_datagram', 'disposition', 'handle_timeout', 'transmit', 'send', 'disconnect', 'entropy', 'event', 'deliver', 'result']);

/** Parses a call log and checks every entry: valid JSON, a known call, seq counting from 0, now non-decreasing. */
function readLog(path: string): Entry[] {
  const lines = readFileSync(path, 'utf8').split('\n');
  assert.equal(lines.pop(), '', 'the log ends with a newline');
  let lastNow = -Infinity;
  return lines.map((line, i) => {
    const e = JSON.parse(line) as Entry;
    assert.equal(e.seq, i, `entry ${i}: seq`);
    assert.ok(CALLS.has(e.call), `entry ${i}: call ${e.call}`);
    assert.equal(typeof e.now, 'number', `entry ${i}: now`);
    assert.ok(e.now >= lastNow, `entry ${i}: now ${e.now} after ${lastNow}`);
    lastNow = e.now;
    return e;
  });
}

describe('interop entry point (C10): TS client and TS server over loopback UDP', () => {
  test('both roles pass, the negative cases are refused, and both call logs are valid transcripts', { timeout: DEADLINE_MS + 60_000 }, async () => {
    const dir = mkdtempSync(join(tmpdir(), 'netcore-interop-'));
    try {
      const keyFile = join(dir, 'key');
      const tokenFile = join(dir, 'token');
      const issued = await exited(start(['issue', '--key-out', keyFile, '--token-out', tokenFile, '--public-address', hex(PUBLIC_ADDRESS), '--client-id', '7']));
      assert.equal(issued.code, 0, issued.stderr);
      assert.equal(issued.stdout, '', 'issue prints nothing');
      const tokenKey = new Uint8Array(readFileSync(keyFile));
      const token = deserializeConnectToken(new Uint8Array(readFileSync(tokenFile)), PID);
      const secrets = [hex(tokenKey), hex(token.clientToServerKey), hex(token.serverToClientKey)];

      // The server, on an ephemeral port, announced on its first stdout line.
      const serverLog = join(dir, 'server.log');
      const server = start(['server', '--bind', '127.0.0.1:0', '--key-file', keyFile, '--public-address', hex(PUBLIC_ADDRESS), '--log', serverLog, '--timeout-ms', String(DEADLINE_MS + 30_000)]);
      let announce: (address: string) => void = () => {};
      const listening = new Promise<string>((resolve) => (announce = resolve));
      const serverDone = exited(server, (line) => {
        const m = JSON.parse(line) as { listening?: string };
        if (m.listening !== undefined) announce(m.listening);
      });
      const serverAddress = await listening;
      assert.match(serverAddress, /^127\.0\.0\.1:\d+$/);
      const port = Number(serverAddress.split(':')[1]);

      // C10's negative cases, from a raw socket: each is refused, and nothing comes back.
      const negatives = [
        connectRequest(randomBytes(32), [PUBLIC_ADDRESS]), // a wrong-key token
        connectRequest(tokenKey, [new TextEncoder().encode('elsewhere:1')]), // a wrong-address token
        connectRequest(tokenKey, [PUBLIC_ADDRESS, PUBLIC_ADDRESS]), // a two-address token
        new Uint8Array(1201).fill(0), // a 1201-byte datagram
      ];
      const probe = createSocket('udp4');
      await new Promise<void>((resolve) => probe.bind(0, '127.0.0.1', resolve));
      const replies: Buffer[] = [];
      probe.on('message', (m) => replies.push(m));
      for (const d of negatives) probe.send(d, port, '127.0.0.1');
      await new Promise((r) => setTimeout(r, 300));
      const probeAddress = `127.0.0.1:${probe.address().port}`;
      probe.close();
      assert.equal(replies.length, 0, 'no reply to a refused ConnectRequest or an oversized datagram');

      // The client.
      const clientLog = join(dir, 'client.log');
      const clientDone = exited(start(['client', '--bind', '127.0.0.1', '--server', serverAddress, '--token-file', tokenFile, '--log', clientLog]));
      const [c, s] = await Promise.all([clientDone, serverDone]);
      assert.equal(c.code, 0, `client: ${c.stdout} ${c.stderr}`);
      assert.equal(s.code, 0, `server: ${s.stdout} ${s.stderr}`);
      const clientResult = JSON.parse(c.stdout.trim()) as Record<string, unknown>;
      assert.deepEqual(clientResult, { result: 'pass', echoesChecked: 4, unreliableSent: UNRELIABLE_COUNT, unreliableBackpressure: clientResult['unreliableBackpressure'] });
      const serverResult = JSON.parse(s.stdout.trim().split('\n').at(-1)!) as Record<string, number | string>;
      assert.equal(serverResult['result'], 'pass');
      assert.equal(serverResult['reliableEchoed'], 4);
      assert.ok((serverResult['unreliableReceived'] as number) <= UNRELIABLE_COUNT);

      const sl = readLog(serverLog);
      const cl = readLog(clientLog);
      // No test key anywhere: not in a log, not on stdout or stderr.
      const everything = [readFileSync(serverLog, 'utf8'), readFileSync(clientLog, 'utf8'), c.stdout, c.stderr, s.stdout, s.stderr, issued.stdout, issued.stderr].join('\n');
      for (const k of secrets) assert.ok(!everything.includes(k), 'a test key was written out');

      // Each log starts with its role and ends with its result.
      assert.equal(sl[0]!.call, 'start');
      assert.equal(sl[0]!['role'], 'server');
      assert.equal(cl[0]!['role'], 'client');
      assert.deepEqual(sl.at(-1), { ...sl.at(-1)!, call: 'result', result: 'pass' });
      assert.deepEqual(cl.at(-1), { ...cl.at(-1)!, call: 'result', result: 'pass' });

      // Every handle_datagram is followed by its disposition, after any transmit it caused.
      for (const log of [sl, cl]) {
        log.forEach((e, i) => {
          if (e.call !== 'handle_datagram') return;
          const next = log.slice(i + 1).find((x) => x.call !== 'transmit' && x.call !== 'entropy' && x.call !== 'event' && x.call !== 'deliver' && x.call !== 'send');
          assert.equal(next?.call, 'disposition', `entry ${i}: no disposition`);
        });
      }

      // The negative cases: each reached the server and was IGNOREd, and nothing went back to the probe.
      for (const d of negatives) {
        const i = sl.findIndex((e) => e.call === 'handle_datagram' && e['digest'] === sha256(d));
        assert.ok(i > 0, 'a negative case never reached the server');
        assert.equal(sl[i]!['from'], probeAddress);
        assert.equal(sl[i + 1]!['disposition'], 'ignore');
      }
      assert.ok(!sl.some((e) => e.call === 'transmit' && e['to'] === probeAddress));

      // Protocol entropy: one 24-byte server draw (C7, erratum C-E5) and one 8-byte client draw.
      assert.deepEqual(sl.filter((e) => e.call === 'entropy').map((e) => e['len']), [24]);
      assert.deepEqual(cl.filter((e) => e.call === 'entropy').map((e) => e['len']), [8]);

      // C10 step 2: four reliable submissions, back to back, then their echoes, byte for byte.
      const sends = cl.filter((e) => e.call === 'send');
      assert.deepEqual(
        sends.slice(0, 4).map((e) => [e['reliable'], e['len'], e['digest'], e['outcome']]),
        RELIABLE_SIZES.map((n, i) => [true, n, sha256(reliableMessage(i)), 'ok']),
      );
      const echoes = cl.filter((e) => e.call === 'deliver');
      assert.deepEqual(echoes.map((e) => [e['reliable'], e['digest']]), RELIABLE_SIZES.map((_, i) => [true, sha256(reliableMessage(i))]));
      const connected = cl.find((e) => e.call === 'event' && e['event'] === 'connected')!;
      assert.equal(sends[0]!.now, connected.now, 'submitted on Connected');

      // C10 step 3: 1,000 messages in order, after the last echo, at most one per 10 ms.
      const unreliable = sends.slice(4).filter((e) => e['outcome'] === 'ok');
      assert.deepEqual(unreliable.map((e) => e['digest']), Array.from({ length: UNRELIABLE_COUNT }, (_, i) => sha256(unreliableMessage(i))));
      assert.ok(sends.slice(4).every((e) => e['reliable'] === false && (e['outcome'] === 'ok' || e['outcome'] === 'backpressure')));
      assert.ok(sends[4]!.now >= echoes.at(-1)!.now, 'step 3 starts after every echo is checked');
      for (let i = 5; i < sends.length; i++) assert.ok(sends[i]!.now - sends[i - 1]!.now >= 10 - 1e-6, `unreliable submissions ${i - 5} and ${i - 4} are under 10 ms apart`);

      // C10 step 4: Disconnect after the last submission, within the deadline; the server observes it.
      const disconnect = cl.find((e) => e.call === 'disconnect')!;
      assert.ok(disconnect.seq > sends.at(-1)!.seq);
      assert.ok(disconnect.now - connected.now <= DEADLINE_MS);
      assert.ok(sl.some((e) => e.call === 'event' && e['event'] === 'closed' && e['reason'] === 'peer_disconnect'));
      // The server's deliveries: four reliable, then intact step-3 messages, none twice.
      const delivered = sl.filter((e) => e.call === 'deliver');
      assert.deepEqual(delivered.slice(0, 4).map((e) => e['digest']), RELIABLE_SIZES.map((_, i) => sha256(reliableMessage(i))));
      const indices = delivered.slice(4).map((e) => {
        assert.equal(e['reliable'], false);
        const i = unreliable.findIndex((u) => u['digest'] === e['digest']);
        assert.ok(i >= 0, 'a delivery the client never submitted');
        return i;
      });
      assert.equal(new Set(indices).size, indices.length, 'an unreliable message delivered twice');
      assert.equal(indices.length, serverResult['unreliableReceived']);

      // Loopback has no relay: every datagram the server handled from the client is one the client
      // sent, and every one the client handled is one the server sent.
      const clientAddress = cl[0]!['address'];
      const sentBy = (log: Entry[]): Set<unknown> => new Set(log.filter((e) => e.call === 'transmit').map((e) => e['digest']));
      const clientSent = sentBy(cl);
      const serverSent = sentBy(sl);
      assert.ok(sl.filter((e) => e.call === 'handle_datagram' && e['from'] === clientAddress).every((e) => clientSent.has(e['digest'])));
      assert.ok(cl.filter((e) => e.call === 'handle_datagram').every((e) => serverSent.has(e['digest'])));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test('usage errors exit 2 without touching the network', async () => {
    for (const args of [[], ['nobody'], ['server', '--bind', '0.0.0.0:0'], ['client', '--bind', '::1'], ['server', '--bind', '127.0.0.1:0', '--key-file']]) {
      const r = await exited(start(args));
      assert.equal(r.code, 2, `${args.join(' ')}: ${r.stderr}`);
      assert.equal(r.stdout, '');
    }
  });
});
