import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ByteWriter } from '../src/core/bytes.ts';
import { PacketType, sealPacket } from '../src/net/packet.ts';
import { SendError } from '../src/net/reliable.ts';
import { PROTOCOL_ID } from '../examples/harness.ts';
import { client, connectRequest, counterOf, rig, run, sentOfType, tapSend, token } from './support.ts';

/**
 * The C7 surface (CONTRACTS C7, WP-T 10): connection handles that are never reused, connect and
 * close events with enumerated reasons, unknown-connection and not-connected errors, and every
 * received datagram's disposition returned to the caller.
 */

const code = (fn: () => unknown): string => {
  try {
    fn();
    return 'ok';
  } catch (e) {
    if (e instanceof SendError) return e.code;
    throw e;
  }
};

function dataPlaintext(seq: number, body: Uint8Array = new Uint8Array(0)): Uint8Array {
  return new ByteWriter(16 + body.length).u16(seq).u16(0).u32(0).bytes(body).finish();
}

describe('C7 connection surface (WP-T 10)', () => {
  test('a handle is never reused, and a closed or unknown handle is unknown_connection', () => {
    const r = rig(1);
    const events: string[] = [];
    r.server.onConnect = (conn, clientId) => events.push(`connect ${conn} ${clientId}`);
    r.server.onClose = (conn, reason) => events.push(`close ${conn} ${reason}`);
    const a = client(r, r.net.createSocket('a:1'), token(r, 5));
    a.connect();
    run(r, 300);
    const first = r.server.connections[0]!;
    a.disconnect();
    run(r, 100);
    assert.equal(code(() => r.server.send(first, new Uint8Array(1), true)), 'unknown_connection');
    assert.equal(code(() => r.server.disconnect(first)), 'unknown_connection');
    assert.equal(code(() => r.server.send(999, new Uint8Array(1), false)), 'unknown_connection');
    const again = client(r, r.net.createSocket('a:2'), token(r, 5)); // the same clientId reconnects
    again.connect();
    run(r, 300);
    const second = r.server.connections[0]!;
    assert.notEqual(second, first);
    assert.equal(code(() => r.server.send(first, new Uint8Array(1), true)), 'unknown_connection');
    assert.deepEqual(events, [`connect ${first} 5`, `close ${first} peer_disconnect`, `connect ${second} 5`]);
  });

  test('close reasons: local_disconnect, inactivity, fatal_receive, and the client’s peer_disconnect', () => {
    const r = rig(2);
    const closes: string[] = [];
    r.server.onClose = (_, reason) => closes.push(reason);
    const t = token(r, 1);
    const a = client(r, r.net.createSocket('a:1'), t);
    a.connect();
    run(r, 300);
    r.server.disconnect(r.server.connections[0]!);
    run(r, 100);
    assert.equal(a.closeReason, 'peer_disconnect');

    const b = client(r, r.net.createSocket('b:1'), token(r, 2));
    b.connect();
    run(r, 300);
    r.clients.splice(r.clients.indexOf(b), 1); // b goes silent
    run(r, 5200);

    const sent: Uint8Array[] = [];
    const tc = token(r, 3);
    const c = client(r, tapSend(r.net.createSocket('c:1'), (_, d) => (sent.push(d.slice()), d)), tc);
    c.connect();
    run(r, 300);
    // An authentic Data packet with reserved message kind 255: FATAL at Data step 10.
    const next = counterOf(sent.filter((d) => d[0] === PacketType.Data).at(-1)!) + 1;
    const conn = r.server.connections.at(-1)!;
    const disposition = r.server.handleDatagram('c:1', sealPacket(PacketType.Data, PROTOCOL_ID, next, tc.clientToServerKey, dataPlaintext((c.stats.packetsSent + 1) & 0xffff, new Uint8Array([255]))), r.net.now, r.net.now);
    assert.equal(disposition, 'fatal');
    assert.equal(code(() => r.server.send(conn, new Uint8Array(1), true)), 'unknown_connection');
    assert.deepEqual(closes, ['local_disconnect', 'inactivity', 'fatal_receive']);
  });

  test('the client: not_connected before connecting and after closing; a handshake timeout is its own reason', () => {
    const r = rig(3);
    const c = client(r, r.net.createSocket('c:1'), token(r, 1));
    assert.equal(code(() => c.sendReliable(new Uint8Array(1))), 'not_connected');
    c.connect();
    assert.equal(code(() => c.sendUnreliable(new Uint8Array(1))), 'not_connected');
    run(r, 300);
    assert.equal(code(() => c.sendReliable(new Uint8Array(1))), 'ok');
    c.disconnect();
    assert.equal(c.closeReason, 'local_disconnect');
    assert.equal(code(() => c.sendReliable(new Uint8Array(1))), 'not_connected');
    assert.equal(code(() => c.disconnect()), 'not_connected');

    const lost = client(r, r.net.createSocket('lost:1'), token(r, 2), { serverAddress: 'nowhere:1' });
    lost.connect();
    run(r, 5200);
    assert.equal(lost.closeReason, 'handshake_timeout');
  });

  test('handleDatagram returns each datagram’s disposition, on the server and on the client', () => {
    const r = rig(4);
    const t = token(r, 1);
    const now = (): number => r.net.now;
    assert.equal(r.server.handleDatagram('x:1', new Uint8Array([9, 9]), now(), now()), 'ignore');
    const request = connectRequest(t);
    assert.equal(r.server.handleDatagram('a:1', request, now(), now()), 'accept');
    assert.equal(r.server.handleDatagram('a:1', request, now(), now()), 'accept', 'a retransmit is ACCEPT');
    const c = client(r, r.net.createSocket('c:1'), t);
    const challenge = sentOfType(r, PacketType.Challenge)[0]!.bytes;
    c.connect();
    assert.equal(c.handleDatagram('server:40000', challenge, now()), 'accept');
    assert.equal(c.handleDatagram('server:40000', challenge, now()), 'ignore', 'the state gate: a responding client takes no Challenge');
    assert.equal(c.handleDatagram('elsewhere:1', challenge, now()), 'ignore');
  });

  test('a connection whose counter reaches 2^53 closes with counter_exhausted, sealing nothing at or beyond it', () => {
    const r = rig(5);
    const closes: string[] = [];
    r.server.onClose = (_, reason) => closes.push(reason);
    const sent: Uint8Array[] = [];
    const c = client(r, tapSend(r.net.createSocket('c:1'), (_, d) => (sent.push(d.slice()), d)), token(r, 1));
    c.connect();
    run(r, 300);
    r.server.testOnlySetSendCounter(r.server.connections[0]!, 2 ** 53 - 2);
    c.testOnlySetSendCounter(2 ** 53 - 2);
    run(r, 1000);
    assert.deepEqual(closes, ['counter_exhausted']);
    assert.equal(c.closeReason, 'counter_exhausted');
    const counters = [...r.out.map((s) => s.bytes), ...sent].filter((d) => d[0] !== PacketType.ConnectRequest).map(counterOf);
    assert.ok(counters.every((n) => n < 2 ** 53), 'a datagram was sealed at or beyond 2^53');
    assert.ok(counters.includes(2 ** 53 - 1), 'the last counter was never used');
  });
});
