import { ProtocolError } from '../src/core/bytes.ts';
import type { AsyncGame } from '../src/async/chain.ts';

/** Example asynchronous game. Seat 0 is X, seat 1 is O. Its params are empty. */

export interface TicTacToeState {
  board: number[];
  turn: number;
  /** -1 in progress, 0/1 winner, 2 draw */
  winner: number;
}

export interface Move {
  cell: number;
}

const LINES = [
  [0, 1, 2], [3, 4, 5], [6, 7, 8],
  [0, 3, 6], [1, 4, 7], [2, 5, 8],
  [0, 4, 8], [2, 4, 6],
];

export const ticTacToe: AsyncGame<TicTacToeState, Move> = {
  ruleId: new TextEncoder().encode('ttt1'),

  params: {
    encode: () => {},
    decode: () => {},
    equals: () => true,
  },

  command: {
    encode: (w, m) => void w.u8(m.cell),
    decode: (r) => {
      const cell = r.u8();
      if (cell > 8) throw new ProtocolError('bad cell');
      return { cell };
    },
    equals: (a, b) => a.cell === b.cell,
  },

  initial: () => ({ board: new Array<number>(9).fill(0), turn: 0, winner: -1 }),

  validate(s, player, m) {
    if (s.winner !== -1) return 'game over';
    if (player !== s.turn) return 'not your turn';
    if (s.board[m.cell] !== 0) return 'cell occupied';
    return null;
  },

  apply(s, player, m) {
    s.board[m.cell] = player + 1;
    for (const [a, b, c] of LINES) {
      if (s.board[a!] === player + 1 && s.board[b!] === player + 1 && s.board[c!] === player + 1) s.winner = player;
    }
    if (s.winner === -1 && s.board.every((v) => v !== 0)) s.winner = 2;
    s.turn = 1 - s.turn;
  },

  serialize(s, w) {
    for (const v of s.board) w.u8(v);
    w.u8(s.turn).u8(s.winner + 1);
  },

  deserialize(r) {
    const board: number[] = [];
    for (let i = 0; i < 9; i++) {
      const v = r.u8();
      if (v > 2) throw new ProtocolError('bad cell value');
      board.push(v);
    }
    const turn = r.u8();
    if (turn > 1) throw new ProtocolError('bad turn');
    const winner = r.u8() - 1;
    if (winner > 2) throw new ProtocolError('bad winner');
    return { board, turn, winner };
  },

  /** A seat that misses the deadline plays the first free cell. */
  onDeadline(s) {
    if (s.winner !== -1) return null;
    return { seat: s.turn, command: { cell: s.board.indexOf(0) } };
  },
};
