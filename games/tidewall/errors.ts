/** Why a Tidewall command was refused. */
export type GameErrorCode = 'usage' | 'bad_option' | 'bad_address' | 'bad_invite' | 'no_replay';

export class GameError extends Error {
  override name = 'GameError';
  readonly code: GameErrorCode;

  constructor(code: GameErrorCode, detail: string) {
    super(detail);
    this.code = code;
  }
}
