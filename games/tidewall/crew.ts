import type { Host } from './host.ts';
import type { Player, Press } from './player.ts';
import { Rival } from './ai.ts';
import { PERSONAS } from './web/names.ts';

/**
 * The programs at a host's empty seats. Each is an ordinary player: its own invite, its own encrypted
 * connection and its own predicted match, so what it can do is what anybody's client can do.
 */
export class Crew {
  private readonly host: Host;
  private readonly open: (invite: string, persona: number) => Player;
  private readonly hands = new Map<number, { player: Player; rival: Rival; persona: number; tick: number }>();
  /** The seats that were never meant for a person on this PC. */
  private readonly seats: readonly number[];

  /** Nobody else is here: they start their matches themselves. */
  private readonly show: boolean;

  constructor(host: Host, seats: readonly number[], open: (invite: string, persona: number) => Player, show = false) {
    [this.host, this.seats, this.open, this.show] = [host, seats, open, show];
  }

  /** The seats whose player can be chosen now: a person who came with an invite keeps theirs. */
  free(): number[] {
    const { players } = this.host.game.authoritativeState;
    return this.seats.filter((seat) => !players[seat]!.human || players[seat]!.persona !== 0);
  }

  /** Puts a program at a seat, 0 for the bot inside the rules. False when the seat or the program cannot be had. */
  seat(seat: number, persona: number): boolean {
    if (PERSONAS[persona] === undefined || !this.free().includes(seat)) return false;
    const now = this.hands.get(seat);
    if (now !== undefined && persona !== 0) {
      now.player.persona = now.persona = persona;
      now.rival = this.rival(persona);
      return true;
    }
    if (this.show && persona === 0 && now !== undefined && this.hands.size === 1) return false; // somebody has to start the match
    now?.player.close();
    this.hands.delete(seat);
    if (persona === 0) return true;
    const player = this.open(this.host.invite(seat), persona);
    this.hands.set(seat, { player, rival: this.rival(persona), persona, tick: -1 });
    void player.connect();
    return true;
  }

  private rival(persona: number): Rival {
    return new Rival(persona, Math.random, this.show);
  }

  /** Presses a button that is not part of play, by the first program's hand. */
  press(press: Press): void {
    const player = this.hands.values().next().value?.player;
    const at = player?.game?.confirmedState?.players[player.game.slot];
    if (at !== undefined) player!.command({ x: at.x, y: at.y, press });
  }

  update(): void {
    for (const [seat, hand] of this.hands) {
      const { player, rival } = hand;
      if (player.finished) {
        // Somebody came with this seat's invite.
        player.close();
        this.hands.delete(seat);
        continue;
      }
      player.update();
      const { game } = player;
      if (game?.state === undefined || game.localTick === hand.tick) continue;
      hand.tick = game.localTick;
      const command = rival.next(game.state, game.slot, hand.tick);
      if (command !== null) player.command(command);
    }
  }

  close(): void {
    for (const { player } of this.hands.values()) player.close();
    this.hands.clear();
  }
}
