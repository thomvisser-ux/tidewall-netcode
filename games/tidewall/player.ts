import { LockstepClientV2 } from '../../ts/src/lockstep/client-v2.ts';
import { StateReason, type StateMessage } from '../../ts/src/lockstep/messages.ts';
import { ModelErrorV2 } from '../../ts/src/lockstep/wire-v2.ts';
import type { NetClientV2 } from '../../ts/src/net/client-v2.ts';
import { Connector, type ConnectorOptions } from './connect.ts';
import { SIM_ID } from './host.ts';
import { H, W, tideSim, type TideInput, type TideState } from './sim.ts';

const MAX_QUEUED_PRESSES = 16;

export const PRESSES = ['act', 'rotate', 'mortar', 'again', 'pause', 'level', 'swap', 'special', 'mode', 'order'] as const;
/** Choosing what to carry is no press: the last choice stands. */
export const PICKS = ['arm1', 'arm2', 'arm3', 'arm4', 'arm5', 'arm6', 'none'] as const;
/** The other choices: which input each sets, and to what. */
const SETS = { chief1: ['chief', 0], chief2: ['chief', 1], chief3: ['chief', 2], chief4: ['chief', 3], chief5: ['chief', 4], form1: ['form', 0], form2: ['form', 1] } as const;
export const CHIEFS = ['chief1', 'chief2', 'chief3', 'chief4', 'chief5'] as const;
export const FORMS = ['form1', 'form2'] as const;
export const CHOICES = [...PICKS, ...CHIEFS, ...FORMS] as const;
export type Choice = (typeof CHOICES)[number];
export type Press = (typeof PRESSES)[number] | Choice;

/** What a choice sets, and to what; undefined for a press. */
function choiceOf(press: Press): readonly ['pick' | 'chief' | 'form', number] | undefined {
  const pick = PICKS.findIndex((p) => p === press);
  return pick >= 0 ? ['pick', pick] : (SETS as Partial<Record<Press, readonly ['chief' | 'form', number]>>)[press];
}

/** An input after one more press, or with another choice made. */
export function pressed(input: TideInput, press: Press): TideInput {
  const choice = choiceOf(press);
  if (choice !== undefined) return { ...input, [choice[0]]: choice[1] };
  const counter = press as (typeof PRESSES)[number];
  return { ...input, [counter]: (input[counter] + 1) & (counter === 'act' || counter === 'mortar' ? 15 : 3) };
}
export interface Command { x: number; y: number; press?: Press }

export interface PlayerOptions extends ConnectorOptions {
  /** Which program plays this seat; a person's is left out. */
  persona?: number;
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

/** One player: the connection, the predicted game, and what this player presses. */
export class Player {
  game: TideClient | undefined;
  private readonly link: Connector;
  private readonly now: () => number;
  private readonly input: TideInput = { human: true, x: W >> 1, y: H >> 1, act: 0, rotate: 0, mortar: 0, again: 0, pause: 0, level: 0, swap: 0, special: 0, pick: 0, mode: 0, chief: 0, form: 0, order: 0, persona: 0 };
  private cursor = { x: W >> 1, y: H >> 1 };
  private readonly queue: Required<Command>[] = [];
  /** Whether this connection's press counters have been taken from the match. */
  private synced = false;
  /** What was chosen here; for the rest the match's word stands, as another copy of the program may have chosen. */
  private readonly chosen = new Set<'pick' | 'chief' | 'form'>();

  constructor(o: PlayerOptions) {
    this.now = o.now;
    this.input.persona = o.persona ?? 0;
    this.link = new Connector(o, 'play', (net) => {
      this.queue.length = 0;
      this.synced = false;
      const game = new TideClient({
        sim: tideSim,
        link: net,
        linkStats: () => net.stats ?? { rttMs: 0, rttVarMs: 0 },
        simId: SIM_ID,
        onModelClose: (close) => net.disconnect(close),
      });
      this.game = game;
      return (payload) => game.receive(payload, this.now());
    });
  }

  get net(): NetClientV2 | undefined {
    return this.link.net;
  }

  get status(): string {
    return this.link.status;
  }

  get attempts(): number {
    return this.link.attempts;
  }

  connect(): Promise<void> {
    return this.link.connect();
  }

  /**
   * The match has this player at its seat; until then a press would only set the counters' start.
   * The Start State itself may still show the seat's last holder.
   */
  private get seated(): boolean {
    const game = this.game;
    return this.net?.state === 'connected' && this.synced && game!.confirmedTick > game!.startTick && game!.confirmedState!.players[game!.slot]!.human;
  }

  /** It will not connect again: used up, refused, or its seat taken over. */
  get finished(): boolean {
    return this.link.stopped;
  }

  set persona(persona: number) {
    this.input.persona = persona;
  }

  command({ x, y, press }: Command): void {
    this.cursor = { x, y };
    if (press === undefined) return;
    // A choice stands whether or not the match has begun to listen; a press has to land in it.
    const choice = choiceOf(press);
    if (choice !== undefined) {
      this.chosen.add(choice[0]);
      Object.assign(this.input, pressed(this.input, press));
    }
    else if (this.seated && this.queue.length < MAX_QUEUED_PRESSES) this.queue.push({ x, y, press });
  }

  update(): void {
    const now = this.now();
    const net = this.link.poll(now);
    if (net === undefined) return;
    this.game!.update(now, () => this.sample());
    net.update(now);
  }

  /** One press per tick, at the place it was made; the live cursor otherwise. */
  private sample(): TideInput {
    if (!this.synced) {
      // Another copy of the program may have played this seat: its counters go on from there.
      const { act, rotate, mortar, again, pause, level, swap, special, mode, order, pick, chief, form } = this.game!.confirmedState!.players[this.game!.slot]!;
      Object.assign(this.input, { act, rotate, mortar, again, pause, level, swap, special, mode, order });
      const theirs = { pick, chief, form };
      for (const k of ['pick', 'chief', 'form'] as const) if (!this.chosen.has(k)) this.input[k] = theirs[k];
      this.synced = true;
    }
    const next = this.queue.shift();
    Object.assign(this.input, next === undefined ? this.cursor : { x: next.x, y: next.y });
    if (next !== undefined) Object.assign(this.input, pressed(this.input, next.press));
    return { ...this.input };
  }

  close(): void {
    this.link.close();
  }
}
