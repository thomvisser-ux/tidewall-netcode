import { ProtocolError } from '../../ts/src/core/bytes.ts';
import { LockstepClientV2 } from '../../ts/src/lockstep/client-v2.ts';
import { StateReason, type StateMessage } from '../../ts/src/lockstep/messages.ts';
import { ModelErrorV2 } from '../../ts/src/lockstep/wire-v2.ts';
import { NetClientV2 } from '../../ts/src/net/client-v2.ts';
import type { DatagramSocket } from '../../ts/src/net/transport.ts';
import { WireErrorV2, parseSocketAddress, sameAddr, type Addr } from '../../ts/src/net/wire-v2.ts';
import type { Entropy } from '../../ts/src/security/entropy.ts';
import { ClientTokenError, decodeClientToken } from '../../ts/src/security/token-v2.ts';
import { GameError } from './errors.ts';
import { MAX_STATE_BYTES, PROTOCOL_ID, SIM_ID, splitInvite } from './host.ts';
import { H, W, tideSim, type TideInput, type TideState } from './sim.ts';

const RECONNECT_MS = 1000;
const MAX_QUEUED_PRESSES = 16;

export const PRESSES = ['act', 'rotate', 'mortar', 'again', 'pause'] as const;
export type Press = (typeof PRESSES)[number];
export interface Command { x: number; y: number; press?: Press }

export interface PlayerOptions {
  /** A fresh socket for every attempt: a closed connection's late packets never reach the next one. */
  openSocket: () => Promise<DatagramSocket>;
  invite: string;
  now: () => number;
  entropy: Entropy;
}

/** The sim cannot see the State's header, so the two player counts are compared here. */
class TideClient extends LockstepClientV2<TideState, TideInput> {
  /** The tick this connection's session began at. */
  startTick = Infinity;

  protected override applyState(m: StateMessage<TideState, TideInput>, now: number): void {
    if (m.playerCount !== m.state.players.length) throw new ModelErrorV2('range', `${m.playerCount} players in a ${m.state.players.length}-seat state`);
    if (m.reason === StateReason.Start) this.startTick = m.tick;
    super.applyState(m, now);
  }
}

/** One player: the connection, the predicted game, and a reconnect on the invite's next token. */
export class Player {
  game: TideClient | undefined;
  net: NetClientV2 | undefined;
  status = 'connecting';
  attempts = 0;
  private socket: DatagramSocket | undefined;
  private readonly o: PlayerOptions;
  private readonly address: string;
  /** Encoded, because an attempt wipes the keys of the token it decodes. */
  private readonly tokens: Uint8Array[];
  private readonly input: TideInput = { human: true, x: W >> 1, y: H >> 1, act: 0, rotate: 0, mortar: 0, again: 0, pause: 0 };
  private cursor = { x: W >> 1, y: H >> 1 };
  private readonly queue: Required<Command>[] = [];
  private retryAt: number | undefined;
  private stopped = false;
  /** Whether this connection's press counters have been taken from the match. */
  private synced = false;

  constructor(o: PlayerOptions) {
    this.o = o;
    const parts = splitInvite(o.invite);
    if (parts === null) throw new GameError('bad_invite', 'this is not a Tidewall invite');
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
    this.queue.length = 0;
    this.synced = false;
    let connected = false;
    const net = new NetClientV2({ socket, token: decodeClientToken(token, PROTOCOL_ID), serverAddress: this.address, now: this.o.now, protocolEntropy: this.o.entropy, maxServerToClient: MAX_STATE_BYTES });
    const game = new TideClient({
      sim: tideSim,
      link: net,
      linkStats: () => net.stats ?? { rttMs: 0, rttVarMs: 0 },
      simId: SIM_ID,
      onModelClose: (close) => net.disconnect(close),
    });
    net.onConnect = () => {
      connected = true;
      this.status = 'connected';
    };
    net.onMessage = (payload) => {
      try {
        game.receive(payload, this.o.now());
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
    [this.socket, this.net, this.game] = [socket, net, game];
    net.connect();
  }

  /**
   * The match has this player at its seat; until then a press would only set the counters' start.
   * The Start State itself may still show the seat's last holder.
   */
  private get seated(): boolean {
    const game = this.game;
    return this.net?.state === 'connected' && this.synced && game!.confirmedTick > game!.startTick && game!.confirmedState!.players[game!.slot]!.human;
  }

  command({ x, y, press }: Command): void {
    this.cursor = { x, y };
    if (press !== undefined && this.seated && this.queue.length < MAX_QUEUED_PRESSES) this.queue.push({ x, y, press });
  }

  update(): void {
    const now = this.o.now();
    if (this.retryAt !== undefined && now >= this.retryAt) void this.connect();
    if (this.net === undefined || this.net.state === 'disconnected') return;
    this.game!.update(now, () => this.sample());
    this.net.update(now);
  }

  /** One press per tick, at the place it was made; the live cursor otherwise. */
  private sample(): TideInput {
    if (!this.synced) {
      // Another copy of the program may have played this seat: its counters go on from there.
      const { act, rotate, mortar, again, pause } = this.game!.confirmedState!.players[this.game!.slot]!;
      Object.assign(this.input, { act, rotate, mortar, again, pause });
      this.synced = true;
    }
    const next = this.queue.shift();
    Object.assign(this.input, next === undefined ? this.cursor : { x: next.x, y: next.y });
    if (next !== undefined) this.input[next.press] = (this.input[next.press] + 1) & (next.press === 'act' || next.press === 'mortar' ? 15 : 3);
    return { ...this.input };
  }

  close(): void {
    this.stopped = true;
    this.retryAt = undefined;
    if (this.net !== undefined && this.net.state !== 'disconnected' && this.net.state !== 'idle') this.net.disconnect();
    this.socket?.close();
  }
}
