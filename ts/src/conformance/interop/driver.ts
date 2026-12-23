import { NetClient } from '../../net/client.ts';
import { SendError } from '../../net/reliable.ts';
import { NetServer, type ConnId } from '../../net/server.ts';
import type { DatagramSocket } from '../../net/transport.ts';
import { bindUdp } from '../../net/udp.ts';
import { osEntropy } from '../../security/entropy.ts';
import type { ConnectToken } from '../../security/token.ts';
import { CallLog, DriverClock, digest, loggedEntropy } from './calllog.ts';
import {
  DEADLINE_MS,
  MAX_CLIENT_TO_SERVER,
  PROTOCOL_ID,
  RELIABLE_SIZES,
  UNRELIABLE_COUNT,
  UNRELIABLE_INTERVAL_MS,
  readUnreliable,
  reliableMessage,
  sameBytes,
  unreliableMessage,
} from './transcript.ts';

/**
 * The TS interop driver (CONTRACTS C10): one role, client or server, over real UDP on IPv4 loopback
 * (node:dgram, through the reference's bindUdp), running the C10 sequence and writing the call log.
 * WP11 drives it from Rust; its own test pairs a TS client with a TS server.
 *
 * The driver reads the clocks once per endpoint call and makes every call itself: handleDatagram
 * for each received datagram (so its disposition is logged), then update; and update on a timer.
 * A run ends in a typed outcome, never an exception.
 */

/** Why a run failed. Every predictable failure is one of these. */
export type InteropFailureCode =
  | 'submit_refused' // a reliable submission refused (a Backpressure fails the run, C10), or an unreliable one other than Backpressure
  | 'echo_mismatch' // an echo that differs from what the client sent, or one beyond the four
  | 'unexpected_message' // a message the sequence never sends, or one out of the sequence's order
  | 'unreliable_malformed' // a step-3 message that is not intact
  | 'unreliable_duplicate' // a step-3 message received twice
  | 'second_connection' // the server saw a second connection; the transcript has one client
  | 'closed_early' // the connection or attempt closed before the sequence ended (the reason is in the detail)
  | 'deadline' // the C10 deadline (client) or the server's run timeout passed
  | 'endpoint_fault'; // an endpoint call threw: a clock or entropy fault, or a defect

export type Outcome =
  | { result: 'pass'; summary: Record<string, number> }
  | { result: 'fail'; code: InteropFailureCode; detail: string };

/** What one drive step decided: carry on, or end the run once `lingerMs` has passed. */
type Step = null | { end: Outcome; lingerMs: number };

interface Role {
  /** A received datagram, at the clock reading just taken. */
  receive(from: string, data: Uint8Array): void;
  /** Timers and the application, at the clock reading just taken. */
  step(): Step;
}

/** The driver's timer period. Node's timers are coarser on Windows (about 15 ms); pacing reads the clock. */
const TICK_MS = 1;
/** After the client's Disconnect, how long its socket stays open so the copies leave. */
const LINGER_MS = 100;

/** Every send is logged as a transmit. The endpoint's own receive handler is never installed: the driver calls handleDatagram. */
function driverSocket(inner: DatagramSocket, log: CallLog, clock: DriverClock): DatagramSocket {
  return {
    address: inner.address,
    send(to, data) {
      log.write({ call: 'transmit', now: clock.now, to, len: data.length, digest: digest(data) });
      inner.send(to, data);
    },
    onReceive() {},
    close() {
      inner.close();
    },
  };
}

function faultOutcome(e: unknown): Outcome {
  return { result: 'fail', code: 'endpoint_fault', detail: e instanceof Error ? `${e.name}: ${e.message}` : String(e) };
}

/** Drives a role until it ends the run; writes the result line, closes the log and the socket. */
function runLoop(raw: DatagramSocket, log: CallLog, clock: DriverClock, role: Role): Promise<Outcome> {
  return new Promise((resolve) => {
    let stopped = false;
    let timer: NodeJS.Timeout | undefined;
    const end = (o: Outcome, lingerMs: number): void => {
      stopped = true;
      if (timer !== undefined) clearTimeout(timer);
      setTimeout(() => {
        clock.tick();
        log.write(o.result === 'pass' ? { call: 'result', now: clock.now, result: 'pass', ...o.summary } : { call: 'result', now: clock.now, result: 'fail', code: o.code, detail: o.detail });
        log.close();
        raw.close();
        resolve(o);
      }, lingerMs);
    };
    const drive = (f: () => Step): void => {
      if (stopped) return;
      let s: Step;
      try {
        clock.tick();
        s = f();
      } catch (e) {
        s = { end: faultOutcome(e), lingerMs: 0 };
      }
      if (s !== null) end(s.end, s.lingerMs);
    };
    const tick = (): void => {
      drive(() => role.step());
      if (!stopped) timer = setTimeout(tick, TICK_MS);
    };
    raw.onReceive((from, data) =>
      drive(() => {
        role.receive(from, data);
        return role.step();
      }),
    );
    timer = setTimeout(tick, TICK_MS);
  });
}

/** C10: IPv4 loopback only, since dual-stack sockets report IPv4-mapped addresses. */
export function isIpv4Loopback(host: string): boolean {
  const m = /^127\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  return m !== null && m.slice(1).every((x) => Number(x) <= 255);
}

// ------------------------------------------------------------------ server

export interface ServerRunOptions {
  /** An IPv4 loopback host (C10), and a port: 0 for any. */
  host: string;
  port: number;
  tokenKey: Uint8Array;
  publicAddress: Uint8Array;
  maxTtlMs?: number;
  logPath: string;
  /** The server fails the run after this long without the client's Disconnect. */
  timeoutMs: number;
  /** Called once with the bound socket address, before any datagram is handled. */
  onListening?: (address: string) => void;
}

export async function runServer(o: ServerRunOptions): Promise<Outcome> {
  if (!isIpv4Loopback(o.host)) throw new RangeError(`${o.host} is not an IPv4 loopback address (C10)`);
  const raw = await bindUdp(o.host, o.port);
  const log = new CallLog(o.logPath);
  const clock = new DriverClock();
  clock.tick();
  log.write({ call: 'start', now: clock.now, unix: clock.unix, role: 'server', address: raw.address, maxClientToServer: MAX_CLIENT_TO_SERVER });
  const server = new NetServer({
    socket: driverSocket(raw, log, clock),
    protocolId: PROTOCOL_ID,
    serverKey: o.tokenKey,
    now: () => clock.now,
    unixNow: () => clock.unix,
    ...(o.maxTtlMs === undefined ? {} : { maxTtlMs: o.maxTtlMs }),
    maxClientToServer: MAX_CLIENT_TO_SERVER,
    publicAddress: o.publicAddress,
    protocolEntropy: loggedEntropy(osEntropy, log, clock),
  });
  let conn: ConnId | undefined;
  let reliableDelivered = 0;
  const unreliableSeen = new Set<number>();
  let outcome: Outcome | undefined;
  const fail = (code: InteropFailureCode, detail: string): void => {
    outcome ??= { result: 'fail', code, detail };
  };

  server.onConnect = (c, clientId) => {
    log.write({ call: 'event', now: clock.now, event: 'connected', conn: c, clientId });
    if (conn === undefined) conn = c;
    else fail('second_connection', `connection ${c} after ${conn}`);
  };
  server.onMessage = (c, payload, reliable) => {
    log.write({ call: 'deliver', now: clock.now, conn: c, reliable, len: payload.length, digest: digest(payload) });
    if (c !== conn) return fail('unexpected_message', `a message on connection ${c}`);
    if (reliable) {
      if (reliableDelivered >= RELIABLE_SIZES.length || payload.length !== RELIABLE_SIZES[reliableDelivered]) {
        return fail('unexpected_message', `reliable message ${reliableDelivered} of ${payload.length} bytes`);
      }
      reliableDelivered++;
      // Echo it on the reliable channel as it is delivered (C10 step 2).
      try {
        server.send(c, payload, true);
        log.write({ call: 'send', now: clock.now, conn: c, reliable: true, len: payload.length, digest: digest(payload), outcome: 'ok' });
      } catch (e) {
        if (!(e instanceof SendError)) throw e;
        log.write({ call: 'send', now: clock.now, conn: c, reliable: true, len: payload.length, digest: digest(payload), outcome: e.code });
        fail('submit_refused', `echo ${reliableDelivered - 1}: ${e.code}`);
      }
      return;
    }
    // The client sends step 3 only after checking every echo, so every reliable message came first.
    if (reliableDelivered < RELIABLE_SIZES.length) return fail('unexpected_message', 'an unreliable message before the four reliable ones');
    const u = readUnreliable(payload);
    if ('defect' in u) fail('unreliable_malformed', `defect: ${u.defect}`);
    else if (unreliableSeen.has(u.index)) fail('unreliable_duplicate', `message ${u.index}`);
    else unreliableSeen.add(u.index);
  };
  server.onClose = (c, reason, detail) => {
    log.write({ call: 'event', now: clock.now, event: 'closed', conn: c, reason });
    if (c !== conn) return;
    // The server observes the client's Disconnect (C10 step 4); at most 1,000 unreliable, none twice, each intact.
    if (reason === 'peer_disconnect' && reliableDelivered === RELIABLE_SIZES.length) {
      // postAuthLimited: client packets the production post-authentication rate limit made IGNORE-AFTER-AUTH (Data step 5).
      outcome ??= { result: 'pass', summary: { reliableEchoed: reliableDelivered, unreliableReceived: unreliableSeen.size, postAuthLimited: server.counters.postAuthLimited } };
    } else fail('closed_early', `${reason}: ${detail}`);
  };

  o.onListening?.(raw.address);
  return runLoop(raw, log, clock, {
    receive(from, data) {
      log.write({ call: 'handle_datagram', now: clock.now, unix: clock.unix, from, len: data.length, digest: digest(data), relay: null });
      log.write({ call: 'disposition', now: clock.now, disposition: server.handleDatagram(from, data, clock.now, clock.unix) });
    },
    step() {
      if (outcome === undefined) {
        log.write({ call: 'handle_timeout', now: clock.now });
        server.update(clock.now);
      }
      if (outcome === undefined && clock.now > o.timeoutMs) fail('deadline', `no Disconnect within ${o.timeoutMs} ms`);
      return outcome === undefined ? null : { end: outcome, lingerMs: 0 };
    },
  });
}

// ------------------------------------------------------------------ client

export interface ClientRunOptions {
  /** An IPv4 loopback host to bind (C10), port 0. */
  host: string;
  /** The server's socket address, supplied alongside the token (PROTOCOL §Connect token). */
  server: string;
  token: ConnectToken;
  logPath: string;
}

export async function runClient(o: ClientRunOptions): Promise<Outcome> {
  const serverHost = o.server.slice(0, o.server.lastIndexOf(':'));
  if (!isIpv4Loopback(o.host) || !isIpv4Loopback(serverHost)) throw new RangeError(`${o.host} and ${serverHost} must be IPv4 loopback addresses (C10)`);
  const raw = await bindUdp(o.host, 0);
  const log = new CallLog(o.logPath);
  const clock = new DriverClock();
  clock.tick();
  log.write({ call: 'start', now: clock.now, role: 'client', address: raw.address, server: o.server, maxClientToServer: MAX_CLIENT_TO_SERVER });
  const client = new NetClient({
    socket: driverSocket(raw, log, clock),
    token: o.token,
    now: () => clock.now,
    serverAddress: o.server,
    protocolEntropy: loggedEntropy(osEntropy, log, clock),
    maxClientToServer: MAX_CLIENT_TO_SERVER,
  });
  let connectedAt: number | undefined;
  let echoesChecked = 0;
  let unreliableSent = 0;
  let unreliableBackpressure = 0;
  let nextUnreliableAt = 0;
  let disconnected = false;
  let outcome: Outcome | undefined;
  const fail = (code: InteropFailureCode, detail: string): void => {
    outcome ??= { result: 'fail', code, detail };
  };

  const submit = (reliable: boolean, payload: Uint8Array): 'ok' | SendError => {
    try {
      if (reliable) client.sendReliable(payload);
      else client.sendUnreliable(payload);
    } catch (e) {
      if (!(e instanceof SendError)) throw e;
      log.write({ call: 'send', now: clock.now, reliable, len: payload.length, digest: digest(payload), outcome: e.code });
      return e;
    }
    log.write({ call: 'send', now: clock.now, reliable, len: payload.length, digest: digest(payload), outcome: 'ok' });
    return 'ok';
  };

  client.onConnect = () => {
    connectedAt = clock.now;
    log.write({ call: 'event', now: clock.now, event: 'connected' });
    // C10 step 2: the four reliable messages, back to back, in order.
    for (let i = 0; i < RELIABLE_SIZES.length; i++) {
      const r = submit(true, reliableMessage(i));
      if (r !== 'ok') return fail('submit_refused', `reliable message ${i}: ${r.code}`);
    }
  };
  client.onMessage = (payload, reliable) => {
    log.write({ call: 'deliver', now: clock.now, reliable, len: payload.length, digest: digest(payload) });
    if (!reliable) return fail('unexpected_message', 'an unreliable message from the server');
    if (echoesChecked >= RELIABLE_SIZES.length || !sameBytes(payload, reliableMessage(echoesChecked))) {
      return fail('echo_mismatch', `echo ${echoesChecked} of ${payload.length} bytes`);
    }
    echoesChecked++;
    if (echoesChecked === RELIABLE_SIZES.length) nextUnreliableAt = clock.now;
  };
  client.onClose = (reason, detail) => {
    log.write({ call: 'event', now: clock.now, event: 'closed', reason });
    if (!disconnected) fail('closed_early', `${reason}: ${detail}`);
  };

  log.write({ call: 'connect', now: clock.now });
  client.connect(clock.now);
  return runLoop(raw, log, clock, {
    receive(from, data) {
      log.write({ call: 'handle_datagram', now: clock.now, from, len: data.length, digest: digest(data), relay: null });
      log.write({ call: 'disposition', now: clock.now, disposition: client.handleDatagram(from, data, clock.now) });
    },
    step() {
      if (outcome !== undefined) return { end: outcome, lingerMs: 0 };
      log.write({ call: 'handle_timeout', now: clock.now });
      client.update(clock.now);
      if (connectedAt !== undefined && clock.now - connectedAt > DEADLINE_MS) fail('deadline', `the sequence did not finish within ${DEADLINE_MS} ms of Connected`);
      // C10 step 3, once every echo is checked: at most one per 10 ms of this clock; a Backpressure retried 10 ms later.
      if (outcome === undefined && echoesChecked === RELIABLE_SIZES.length && unreliableSent < UNRELIABLE_COUNT && clock.now >= nextUnreliableAt) {
        const r = submit(false, unreliableMessage(unreliableSent));
        if (r === 'ok') unreliableSent++;
        else if (r.code === 'backpressure') unreliableBackpressure++;
        else fail('submit_refused', `unreliable message ${unreliableSent}: ${r.code}`);
        nextUnreliableAt = clock.now + UNRELIABLE_INTERVAL_MS;
      }
      // C10 step 4: the last one submitted and the unreliable queue empty, then Disconnect.
      if (outcome === undefined && unreliableSent === UNRELIABLE_COUNT && client.stats.unreliableQueuedBytes === 0) {
        disconnected = true;
        log.write({ call: 'disconnect', now: clock.now });
        client.disconnect();
        return { end: { result: 'pass', summary: { echoesChecked, unreliableSent, unreliableBackpressure } }, lingerMs: LINGER_MS };
      }
      return outcome === undefined ? null : { end: outcome, lingerMs: 0 };
    },
  });
}
