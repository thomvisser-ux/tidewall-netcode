import { ProtocolError } from '../../ts/src/core/bytes.ts';
import { NetClientV2 } from '../../ts/src/net/client-v2.ts';
import type { DatagramSocket } from '../../ts/src/net/transport.ts';
import { WireErrorV2, parseSocketAddress, sameAddr, type Addr } from '../../ts/src/net/wire-v2.ts';
import type { Entropy } from '../../ts/src/security/entropy.ts';
import { ClientTokenError, decodeClientToken } from '../../ts/src/security/token-v2.ts';
import { GameError } from './errors.ts';
import { MAX_STATE_BYTES, PROTOCOL_ID, splitInvite } from './host.ts';

const RECONNECT_MS = 1000;

export interface ConnectorOptions {
  /** A fresh socket for every attempt: a closed connection's late packets never reach the next one. */
  openSocket: () => Promise<DatagramSocket>;
  invite: string;
  now: () => number;
  entropy: Entropy;
}

/** A connection to a host that outlives its breaks: each attempt takes the invite's next token. */
export class Connector {
  net: NetClientV2 | undefined;
  status = 'connecting';
  attempts = 0;
  /** It will not connect again: used up, refused, taken over, or closed. */
  stopped = false;
  private readonly o: ConnectorOptions;
  /** Called for each attempt with its connection; returns what to do with a message. */
  private readonly begin: (net: NetClientV2) => (payload: Uint8Array) => void;
  private readonly address: string;
  /** Encoded, because an attempt wipes the keys of the token it decodes. */
  private readonly tokens: Uint8Array[];
  private socket: DatagramSocket | undefined;
  private retryAt: number | undefined;

  constructor(o: ConnectorOptions, purpose: 'play' | 'watch', begin: (net: NetClientV2) => (payload: Uint8Array) => void) {
    [this.o, this.begin] = [o, begin];
    const parts = splitInvite(o.invite);
    if (parts === null) throw new GameError('bad_invite', 'this is not a Tidewall invite');
    if (parts.purpose !== purpose) throw new GameError('bad_invite', `this is an invite to ${parts.purpose}, not to ${purpose}`);
    this.address = parts.address;
    try {
      const address: Addr = parseSocketAddress(parts.address);
      for (const t of parts.tokens) {
        // An attempt uses the first entry, and refuses an all-zero key.
        const entry = decodeClientToken(t, PROTOCOL_ID).entries[0]!;
        if (entry.kTok.every((b) => b === 0)) throw new GameError('bad_invite', 'the invite holds an empty key');
        if (!entry.addrSet.some((a) => sameAddr(a, address))) throw new GameError('bad_invite', 'the invite names an address its tokens do not');
      }
      this.tokens = parts.tokens;
    } catch (e) {
      if (e instanceof WireErrorV2 || e instanceof ProtocolError || e instanceof RangeError) throw new GameError('bad_invite', 'the invite names no usable address');
      if (e instanceof ClientTokenError) throw new GameError('bad_invite', `the invite is damaged (${e.code})`);
      throw e;
    }
  }

  async connect(): Promise<void> {
    this.retryAt = undefined;
    const token = this.tokens[0];
    if (token === undefined) {
      this.stopped = true;
      this.status = 'this invite is used up: ask the host for a new one';
      return;
    }
    this.attempts++;
    this.status = 'connecting';
    let socket: DatagramSocket;
    try {
      socket = await this.o.openSocket();
    } catch {
      this.status = 'this PC could not open a network port: trying again';
      if (!this.stopped) this.retryAt = this.o.now() + RECONNECT_MS;
      return;
    }
    if (this.stopped) return socket.close();
    this.tokens.shift();
    let connected = false;
    const net = new NetClientV2({ socket, token: decodeClientToken(token, PROTOCOL_ID), serverAddress: this.address, now: this.o.now, protocolEntropy: this.o.entropy, maxServerToClient: MAX_STATE_BYTES });
    const receive = this.begin(net);
    net.onConnect = () => {
      connected = true;
      this.status = 'connected';
    };
    net.onMessage = (payload) => {
      try {
        receive(payload);
      } catch (e) {
        if (!(e instanceof ProtocolError)) throw e;
        net.disconnect({ reason: 'protocol_violation', cause: 'model' });
      }
    };
    net.onClose = (reason) => {
      this.status = `disconnected: ${reason.reason}`;
      // Another build of the rules will not become this one by retrying.
      if (reason.reason === 'incompatible' || (reason.reason === 'refused' && reason.refuse === 0)) {
        this.stopped = true;
        this.status = 'the host runs another version of Tidewall';
      } else if (reason.reason === 'superseded') {
        this.stopped = true;
        this.status = 'this seat was taken over by another copy of the game using the same invite';
      } else if (!this.stopped) {
        // No answer: the host may never have seen this token, so it goes to the back, not away.
        if (!connected && reason.reason === 'handshake_timeout') {
          this.tokens.push(token);
          this.status = 'no answer from the host: trying again (if this lasts, ask for a new invite)';
        }
        this.retryAt = this.o.now() + RECONNECT_MS;
      }
    };
    this.socket?.close();
    [this.socket, this.net] = [socket, net];
    net.connect();
  }

  /** Starts a retry that is due. Returns the connection when there is one to run. */
  poll(now: number): NetClientV2 | undefined {
    if (this.retryAt !== undefined && now >= this.retryAt) void this.connect();
    return this.net === undefined || this.net.state === 'disconnected' ? undefined : this.net;
  }

  close(): void {
    this.stopped = true;
    this.retryAt = undefined;
    if (this.net !== undefined && this.net.state !== 'disconnected' && this.net.state !== 'idle') this.net.disconnect();
    this.socket?.close();
  }
}
