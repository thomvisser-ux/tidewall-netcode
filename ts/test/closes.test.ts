import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { PacketType } from '../src/net/packet.ts';
import { SendError, WriteError, type ReliableCore } from '../src/net/reliable.ts';
import { client, rig, run, tapSend, token, type Rig } from './support.ts';

/**
 * The closes a sender owes (PROTOCOL §Connection lifecycle; CONTRACTS C7 close reasons; review
 * finding C5): at the S2 limit, at the S3 limit, and on a scheduler's invalid plan (internal),
 * on the server and on the client, each with its reason and a Disconnect sent.
 */

interface Setup {
  r: Rig;
  core: ReliableCore;
  /** Sends on the endpoint under test. */
  send: (b: Uint8Array) => void;
  closes: string[];
  /** Disconnect datagrams the endpoint under test sent. */
  disconnects: () => number;
}

function connected(side: 'server' | 'client', seed: number): Setup {
  const r = rig(seed);
  const fromClient: Uint8Array[] = [];
  const c = client(r, tapSend(r.net.createSocket('c:1'), (_, d) => (fromClient.push(d.slice()), d)), token(r, 1));
  const closes: string[] = [];
  r.server.onClose = (_, reason) => side === 'server' && closes.push(reason);
  c.onClose = (reason) => side === 'client' && closes.push(reason);
  c.connect();
  run(r, 300);
  assert.equal(c.state, 'connected');
  const conn = r.server.connections[0]!;
  return side === 'server'
    ? { r, core: r.server.testOnlyCore(conn), send: (b) => r.server.send(conn, b, true), closes, disconnects: () => r.out.filter((s) => s.bytes[0] === PacketType.Disconnect).length }
    : { r, core: c.testOnlyCore(), send: (b) => c.sendReliable(b), closes, disconnects: () => fromClient.filter((d) => d[0] === PacketType.Disconnect).length };
}

describe('connection closes: S2, S3, internal (review C5)', () => {
  for (const side of ['server', 'client'] as const) {
    test(`${side}: the S2 limit closes the connection (send_limit) and sends Disconnect`, () => {
      const s = connected(side, 1);
      // S2 binds only when acknowledgements stop advancing (one-way loss): cut the link, then write
      // packets until the core refuses the next one (2^15 above acked).
      s.r.net.setConditions('c:1', { loss: 1 });
      for (;;) {
        try {
          s.core.writePacket({ fragmentIds: [], tickets: [] });
        } catch (e) {
          if (e instanceof WriteError && e.code === 'send_limit') break;
          throw e;
        }
      }
      run(s.r, 200);
      assert.deepEqual(s.closes, ['send_limit']);
      assert.ok(s.disconnects() >= 1, 'no Disconnect was sent');
    });

    test(`${side}: the S3 limit closes the connection (ids_exhausted) and sends Disconnect`, () => {
      const s = connected(side, 2);
      s.core.testOnlySetNextFragmentId(2 ** 32 - 1);
      assert.throws(() => s.send(new Uint8Array(2 * 1159)), (e) => e instanceof SendError && e.code === 'ids_exhausted');
      assert.deepEqual(s.closes, ['ids_exhausted']);
      assert.ok(s.disconnects() >= 1, 'no Disconnect was sent');
    });

    test(`${side}: a scheduler's invalid plan closes the connection (internal) and sends Disconnect`, () => {
      const s = connected(side, 3);
      s.send(new Uint8Array(10));
      s.core.testOnlyForget(s.core.nextFragmentId - 1); // the scheduler's plan now names a released id
      run(s.r, 50);
      assert.deepEqual(s.closes, ['internal']);
      assert.ok(s.disconnects() >= 1, 'no Disconnect was sent');
    });
  }
});
