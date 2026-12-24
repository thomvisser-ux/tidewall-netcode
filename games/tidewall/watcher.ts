import { hashState } from '../../ts/src/lockstep/server.ts';
import { Connector, type ConnectorOptions } from './connect.ts';
import { FeedError, decodeFeed } from './feed.ts';
import { TICK_RATE, tideSim, type TideInput, type TideState } from './sim.ts';

const TICK_MS = 1000 / TICK_RATE;
/** Shown this far behind the newest tick, so a late packet does not stop the picture. */
const BUFFER_TICKS = 12;
/** Further behind than this it hurries. */
const HURRY_TICKS = 30;
const MAX_WAITING = 1200;

/** Somebody watching a match over the network. It receives the feed, sends nothing, and holds no seat. */
export class Watcher {
  readonly link: Connector;
  state: TideState | undefined;
  tick = -1;
  /** Counts the states received: the picture after one need not follow from the one before. */
  jumps = 0;
  private waiting: { row: TideInput[]; hash: number | null }[] = [];
  private flowing = false;
  private at = 0;
  private readonly now: () => number;

  constructor(o: ConnectorOptions) {
    this.now = o.now;
    this.link = new Connector(o, 'watch', (net) => {
      this.state = undefined;
      this.waiting = [];
      return (payload) => {
        try {
          this.receive(payload);
        } catch (e) {
          if (!(e instanceof FeedError)) throw e;
          net.disconnect({ reason: 'protocol_violation', cause: 'model' });
        }
      };
    });
  }

  connect(): Promise<void> {
    return this.link.connect();
  }

  private receive(payload: Uint8Array): void {
    const m = decodeFeed(payload);
    if (m.kind === 'state') {
      [this.state, this.tick, this.waiting, this.flowing] = [m.state, m.tick, [], false];
      this.jumps++;
      return;
    }
    if (this.state === undefined || m.first !== this.tick + 1 + this.waiting.length || m.rows[0]!.length !== this.state.players.length) throw new FeedError('gap', `rows at tick ${m.first} do not follow`);
    if (this.waiting.length > MAX_WAITING) throw new FeedError('too_long', 'more of the match than can be shown');
    m.rows.forEach((row, i) => this.waiting.push({ row, hash: i === m.rows.length - 1 ? m.hash : null }));
  }

  update(): void {
    const now = this.now();
    const net = this.link.poll(now);
    if (net === undefined) return;
    net.update(now);
    if (!this.flowing) {
      if (this.waiting.length < BUFFER_TICKS) return;
      [this.flowing, this.at] = [true, now];
    }
    let due = Math.floor((now - this.at) / TICK_MS);
    if (due <= 0) return;
    this.at += due * TICK_MS;
    if (this.waiting.length > HURRY_TICKS) due = Math.max(due * 2, this.waiting.length - 4 * HURRY_TICKS);
    for (; due > 0; due--) {
      const next = this.waiting.shift();
      if (next === undefined) {
        this.flowing = false; // ran dry: gather a little before going on
        return;
      }
      tideSim.step(this.state!, next.row, ++this.tick);
      if (next.hash === null || next.hash === hashState(tideSim, this.state!)) continue;
      net.disconnect({ reason: 'protocol_violation', cause: 'model' }); // the next connection starts from a fresh state
      return;
    }
  }

  close(): void {
    this.link.close();
  }
}
