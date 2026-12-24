import type { View } from '../view.ts';
import { Cues } from './cues.ts';
import { ARMS, CHIEFS, ERAS, MODES, PERSONAS } from './names.ts';
import { ARM_ICONS, ORDER_ICONS } from './icons.ts';
import { PORTRAITS } from './portraits.ts';
import { COLOURS, H, MOONS, PHASES, PIECES, Renderer, W, isStone, moonPath, owner, type Cursor } from './render.ts';
import { Sound } from './sound.ts';
import { Trigger } from './trigger.ts';
import { Voices, faceOf, ordersGiven, type Word } from './voices.ts';

const NAMES = ['Coral', 'Teal', 'Lime', 'Violet'];
/** In the order of ARMS. */
const PICKS = ['arm1', 'arm2', 'arm3', 'arm4', 'arm5', 'arm6'] as const;
type Game = NonNullable<View['game']>;
/** The one of MODES with a moon. */
const MOON = 0;
/** The round its second age begins, as in sim.ts. */
const DIKES_FROM = 3;
const LEVELS = ['Calm', 'Rough', 'Storm'];
const HINTS = [
  'Click the board to begin.',
  'Click: lay dike. Right-click or wheel: turn. F: swap for the next piece. E: place a mortar.',
  'Click enemy ground to shell it, or hold to keep firing.',
  'Plug the leaks! Click: lay dike. Right-click or wheel: turn. F: swap for the next piece.',
  'Dry ground with a lit lantern scores, plus 15 per lantern.',
  'N: a rematch. Or wait for the lobby.',
];

const el = (id: string): HTMLElement => document.getElementById(id)!;
const canvas = el('board') as HTMLCanvasElement;
const renderer = new Renderer(canvas, el('water') as HTMLCanvasElement, el('things') as HTMLCanvasElement);
const NO_HELP = 'tidewall-no-hints';
try {
  renderer.help = localStorage.getItem(NO_HELP) !== '1';
} catch {
  // Storage is off: hints stay on.
}
const trigger = new Trigger();
let cues = new Cues();
let voices = new Voices();
const sound = new Sound();
let view: View | undefined;
let cursor: Cursor = { x: W >> 1, y: H >> 1 };
let sent = '';
/** The rules' limit for one player. */
const MOST_MORTARS = 12;
/** Until when a second N starts a new match: one stray key must not end this one. */
let confirmUntil = 0;
const CONFIRM_MS = 4000;

let shown = '';
let scene = '';
/** Something the program refused, in its own words, until when. */
let notice = { text: '', until: 0 };
const SPEEDS = [0.5, 1, 2, 4, 8];
const STEP_TICKS = 100;
/** The seek bar is in the user's hand: the views must not move it. */
let seeking = false;

/** What each seat's commander said last, until it goes. */
const words = new Map<number, Word & { until: number }>();
const WORD_MS = 4200;
const CHIEF_KEYS = ['chief1', 'chief2', 'chief3', 'chief4', 'chief5'] as const;
/** The two commanders whose orders are thrown by engines, by their places in CHIEFS, and the one who turns other people's. */
const [CINDER, MAGPIE, HERON] = [1, 3, 4];
const FORM_KEYS = ['form1', 'form2'] as const;

const events = new EventSource('/events');
events.onmessage = (e: MessageEvent<string>) => {
  const before = view?.game;
  view = JSON.parse(e.data) as View;
  const { game, slot } = view;
  if (view.scene !== scene) {
    if (scene !== '') renderer.reset();
    cues = new Cues();
    voices = new Voices();
    words.clear();
    calls.clear();
    scene = view.scene;
  } else if (game !== null && before != null) call(before, game);
  if (game !== null) {
    renderer.update(game, performance.now());
    const heard = cues.next(game, slot, (x, y) => owner(game.players.length, x, y), performance.now());
    for (const word of voices.next(game)) words.set(word.slot, { ...word, until: performance.now() + WORD_MS });
    if ((view.watch?.speed ?? 1) <= 2) for (const cue of heard) sound.play(cue);
    sound.mood(view.watch?.playing === false ? { ...game, paused: true } : game, performance.now());
  }
  showText(view);
};
events.onerror = () => (el('hint').textContent = 'The game program on this PC has stopped.');

/** When each seat's order was last announced. */
const calls = new Map<number, number>();
/** A corrected prediction can take an order back and give it again: one announcement is enough. */
const CALL_QUIET_MS = 3000;
const CALL_MS = 1900;

/** The commander's face and the name of the order, in over the edge of that player's ground. */
function call(before: Game, game: Game): void {
  for (const slot of ordersGiven(before, game)) {
    const now = performance.now();
    if (now - (calls.get(slot) ?? -1e9) < CALL_QUIET_MS) continue;
    calls.set(slot, now);
    const p = game.players[slot]!;
    const strip = make('div', 'call');
    strip.style.setProperty('--team', COLOURS[slot]!);
    strip.classList.toggle('right', slot % 2 === 1);
    strip.classList.toggle('low', slot >= 2);
    const face = make('span', 'face');
    putFace(face, faceOf(p));
    strip.append(face, picture(ORDER_ICONS[p.chief]!), make('b', '', CHIEFS[p.chief]!.order));
    el('calls').append(strip);
    setTimeout(() => strip.remove(), CALL_MS);
  }
}

function send(press?: 'act' | 'rotate' | 'mortar' | 'again' | 'pause' | 'level' | 'swap' | 'special' | 'mode' | 'order' | 'none' | (typeof PICKS)[number] | (typeof CHIEF_KEYS)[number] | (typeof FORM_KEYS)[number]): void {
  if (view?.watch != null && (view.watch.kind !== 'show' || press === undefined || !['again', 'pause', 'level', 'mode'].includes(press))) return;
  const body = JSON.stringify({ ...cursor, press });
  if ((press === 'rotate' || press === 'swap') && view?.game?.paused === false && (view?.game?.phase === 1 || view?.game?.phase === 3)) sound.turn();
  if (press === undefined && body === sent) return;
  sent = body;
  fetch('/input', { method: 'POST', body }).catch(() => {}); // events.onerror reports a stopped program
}

function watch(body: { do: string; position?: number; speed?: number }): void {
  fetch('/watch', { method: 'POST', body: JSON.stringify(body) }).then(async (r) => {
    if (r.status !== 409) return;
    notice = { text: await r.text(), until: performance.now() + CONFIRM_MS };
    if (view !== undefined) showText(view);
  }).catch(() => {});
}

function changeSpeed(by: number, round = false): void {
  const w = view?.watch;
  if (w?.kind !== 'replay') return;
  const i = SPEEDS.indexOf(w.speed) + by;
  const speed = SPEEDS[round ? i % SPEEDS.length : clamp(i, SPEEDS.length - 1)]!;
  if (speed !== w.speed) watch({ do: 'speed', speed });
}

/** A replay's own keys. Returns whether this was one. */
function watchKey(key: string): boolean {
  const w = view?.watch;
  if (w?.kind !== 'replay') return false;
  const by = key === 'ArrowLeft' ? -STEP_TICKS : key === 'ArrowRight' ? STEP_TICKS : 0;
  if (by !== 0) watch({ do: 'seek', position: clamp(w.position + by, w.length) });
  else if (key === 'ArrowUp' || key === 'ArrowDown') changeSpeed(key === 'ArrowUp' ? 1 : -1);
  else if (isAct(key)) watch({ do: 'toggle' });
  else if (key === 'Escape') {
    if (w.canLeave) watch({ do: 'leave' });
  } else return false;
  return true;
}

function act(): void {
  if (view?.watch != null) {
    if (view.watch.kind === 'replay') watch({ do: 'toggle' });
    return;
  }
  trigger.press(performance.now());
  send('act');
}

const clamp = (v: number, max: number): number => Math.max(0, Math.min(max, v));

function aim(e: PointerEvent): void {
  const r = canvas.getBoundingClientRect();
  cursor = { x: clamp(Math.floor(((e.clientX - r.left) / r.width) * W), W - 1), y: clamp(Math.floor(((e.clientY - r.top) / r.height) * H), H - 1) };
}

canvas.addEventListener('pointermove', aim);
canvas.addEventListener('pointerdown', (e) => {
  aim(e);
  if (e.button === 2) return send('rotate');
  if (e.button !== 0) return;
  if (view?.watch != null) return act();
  canvas.setPointerCapture(e.pointerId); // a release outside the board still ends the burst
  act();
});
for (const name of ['pointerup', 'pointercancel'] as const) {
  canvas.addEventListener(name, (e) => {
    if (e.button !== 2) trigger.release();
  });
}
addEventListener('blur', () => trigger.release());
/** A wheel turns once a notch; a touchpad sends many small steps, which add up to one. */
let wheel = 0;
canvas.addEventListener('wheel', (e) => {
  e.preventDefault();
  wheel += e.deltaMode === 0 ? e.deltaY : e.deltaY * 33;
  if (Math.abs(wheel) < 60) return;
  // The rules only turn one way: three turns are one back.
  for (let i = wheel > 0 ? 1 : 3; i > 0; i--) send('rotate');
  wheel = 0;
}, { passive: false });
canvas.addEventListener('contextmenu', (e) => e.preventDefault());

function newMatch(): void {
  const game = view?.game;
  if (game == null || game.phase === 0) return;
  const mine = game.players[view!.slot]?.wantsNew === true;
  if (!mine && game.phase !== 5 && performance.now() > confirmUntil) confirmUntil = performance.now() + CONFIRM_MS;
  else {
    confirmUntil = 0;
    send('again');
  }
  showText(view!);
}

/** The next program in the list takes the seat. */
function changeRival(seat: number | undefined): void {
  const p = seat === undefined ? undefined : view?.game?.players[seat];
  if (p === undefined || !view!.open.includes(seat!)) return;
  fetch('/seat', { method: 'POST', body: JSON.stringify({ seat, persona: ((p.human ? p.persona : 0) + 1) % PERSONAS.length }) }).catch(() => {});
}

/** The weapons this match has: all six under the moon, one age's three otherwise. */
const armsOf = (game: Game): number[] => ARMS.flatMap((a, i) => (game.mode === MOON || a.era === game.era ? [i] : []));

/** As the rules have it: until the first barrage, or the first order. */
const canChangeChief = (game: Game, me: Game['players'][number]): boolean => game.mode === MOON && (game.phase === 0 || (game.phase === 1 && game.round === 1 && me.orders === 1));

function changeChief(): void {
  const game = view?.game;
  const me = game?.players[view!.slot];
  if (view?.watch == null && game != null && me !== undefined && canChangeChief(game, me)) send(CHIEF_KEYS[(me.chief + 1) % CHIEFS.length]!);
}

function changeForm(): void {
  const game = view?.game;
  const me = game?.players[view!.slot];
  if (view?.watch == null && game?.veteran === true && me !== undefined && !me.sworn) send(FORM_KEYS[1 - me.form]!);
}

/** Takes a weapon along. Under the moon the same one again puts it back, and what cannot be had is not asked for. */
function choose(i: number | undefined): void {
  const game = view?.game;
  const me = game?.players[view!.slot];
  if (i === undefined || game == null || me === undefined) return;
  if (game.mode === MOON) {
    if (game.phase === 2 || game.phase === 3 || isDone(game) || !game.shelf.includes(i)) return;
    if (me.pick === i) return send('none');
  }
  send(PICKS[i]!);
}

function toggleSound(): void {
  sound.toggle();
  showSound();
}

function toggleHelp(): void {
  renderer.help = !renderer.help;
  try {
    localStorage.setItem(NO_HELP, renderer.help ? '0' : '1');
  } catch {
    // Storage is off: the choice lasts until the page closes.
  }
  showSound();
}

function toggleDrums(): void {
  sound.toggleDrums();
  showSound();
}

function showSound(): void {
  el('help').textContent = `Hints ${renderer.help ? 'on' : 'off'} (H)`;
  el('drums').textContent = `Drums ${sound.drums ? 'on' : 'off'} (D)`;
  el('sound').textContent = `Sound ${sound.muted ? 'off' : 'on'} (M)`;
}
showSound();
for (const [id, press] of [['again', newMatch], ['pause', () => send('pause')], ['level', () => send('level')], ['mode', () => send('mode')], ['replay', () => watch({ do: 'open' })], ['toggle', () => watch({ do: 'toggle' })], ['speed', () => changeSpeed(1, true)], ['leave', () => watch({ do: 'leave' })], ['order', () => send('order')], ['chief', changeChief], ['help', toggleHelp], ['drums', toggleDrums], ['sound', toggleSound]] as const) {
  el(id).addEventListener('click', () => {
    press();
    el(id).blur(); // or Space would press it again instead of acting
  });
}
const seek = el('seek') as HTMLInputElement;
seek.addEventListener('input', () => {
  seeking = true;
  watch({ do: 'seek', position: seek.valueAsNumber });
});
seek.addEventListener('change', () => {
  seeking = false;
  seek.blur();
});
for (const name of ['pointerdown', 'keydown'] as const) addEventListener(name, () => sound.unlock(), { capture: true });

const STEPS: Record<string, [number, number]> = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] };
const isAct = (key: string): boolean => key === ' ' || key === 'Enter';
addEventListener('keydown', (e) => {
  if (e.ctrlKey || e.metaKey || e.altKey) return; // the browser's own
  if (isAct(e.key) && e.target instanceof HTMLButtonElement) return; // the button's own press
  if (watchKey(e.key)) return e.preventDefault();
  const step = STEPS[e.key];
  if (step !== undefined) cursor = { x: clamp(cursor.x + step[0], W - 1), y: clamp(cursor.y + step[1], H - 1) };
  else if (isAct(e.key)) {
    if (!e.repeat) act();
  } else if (e.repeat) return;
  else if (e.key === 'r' || e.key === 'R') send('rotate');
  else if (e.key >= '1' && e.key <= '6') choose(view?.game == null ? undefined : armsOf(view.game)[Number(e.key) - 1]);
  else if (e.key === 'a' || e.key === 'A') send('mode');
  else if (e.key === 'c' || e.key === 'C') send('order');
  else if (e.key === 'k' || e.key === 'K') changeChief();
  else if (e.key === 'x' || e.key === 'X') changeForm();
  else if (e.key === 'q' || e.key === 'Q') send('special');
  else if (e.key === 'f' || e.key === 'F') send('swap');
  else if (e.key === 'h' || e.key === 'H') toggleHelp();
  else if (e.key === 'e' || e.key === 'E') send('mortar');
  else if (e.key === 'n' || e.key === 'N') newMatch();
  else if (e.key === 'p' || e.key === 'P') send('pause');
  else if (e.key === 'b' || e.key === 'B') send('level');
  else if (e.key === 'v' || e.key === 'V') changeRival(view?.open[0]);
  else if (e.key === 't' || e.key === 'T') watch({ do: 'open' });
  else if (e.key === 'd' || e.key === 'D') toggleDrums();
  else if (e.key === 'm' || e.key === 'M') toggleSound();
  else return;
  e.preventDefault();
});
addEventListener('keyup', (e) => {
  if (isAct(e.key)) trigger.release();
});

setInterval(() => {
  const loaded = view?.game?.phase === 2 && !view.game.paused && view.game.mortars.some((m) => m.owner === view!.slot && m.reload === 0);
  send(trigger.poll(performance.now(), loaded) ? 'act' : undefined);
}, 25);

function showText(v: View): void {
  const { game, net } = v;
  // The page is touched only when something it writes has changed, not on all 20 views a second.
  const key = JSON.stringify([v.status, v.slot, v.open, v.watch, v.canReplay, performance.now() < notice.until, notice.text, net, performance.now() < confirmUntil, [...words.values()].filter((w) => performance.now() < w.until), game && [game.veteran, game.orderNow, game.order.engines.length, game.phase, game.seconds, game.round, game.level, game.mode, game.era, game.moon, game.shelf, game.paused, game.water.includes('1'), game.mortars.length, game.phase === 2 && game.mortars.filter((m) => m.owner === v.slot && m.reload <= 40).length, game.players.map((p, i) => [p.human, p.persona, p.ready, p.wantsNew, p.stock, p.score, p.pick, p.charges, p.spent, p.chief, p.form, p.orders, p.sworn, p.singles, p.wait > 0, p.gains.length, i === v.slot && [p.piece, p.next]])]]);
  if (key === shown) return;
  shown = key;
  const w = v.watch;
  showWatch(w);
  el('net').hidden = w?.kind === 'replay' || w?.kind === 'show';
  el('replay').hidden = !v.canReplay;
  el('help').hidden = w !== null;
  for (const id of ['again', 'pause']) el(id).hidden = w !== null && w.kind !== 'show';
  el('net').textContent = w?.kind === 'live' ? `${v.status} | round trip ${net.rttMs} ms | loss ${(net.loss * 100).toFixed(0)}% | connections ${net.attempts}` : `${v.status} | round trip ${net.rttMs} ms | loss ${(net.loss * 100).toFixed(0)}% | predicting ${net.predicted} ticks | rollbacks ${net.rollbacks} | resyncs ${net.resyncs} | connections ${net.attempts}`;
  if (game === null) {
    el('level').hidden = el('mode').hidden = el('moons').hidden = true;
    el('phase').textContent = 'Tidewall';
    el('hint').textContent = v.status;
    return;
  }
  const best = Math.max(...game.players.map((p) => p.score));
  const winners = game.players.flatMap((p, i) => (p.score === best ? [NAMES[i]] : []));
  el('phase').textContent = game.phase === 5 ? `${winners.join(' and ')} ${winners.length > 1 ? 'draw' : 'wins'}` : PHASES[game.phase]!;
  const waiting = game.phase === 0 && game.players[v.slot]?.ready === true;
  const rising = game.water.includes('1');
  const mine = game.players[v.slot]?.wantsNew === true;
  const asking = game.players.flatMap((p, i) => (p.wantsNew && i !== v.slot ? [NAMES[i]] : []));
  const about = performance.now() < notice.until ? notice.text
    : w?.kind === 'replay' ? `${game.phase === 5 && !w.playing ? 'The end. ' : ''}Space: ${w.playing ? 'stop' : 'play'}. Left and right: 5 seconds. Up and down: speed.`
    : w?.kind === 'live' ? (game.paused ? 'Watching live. The players have paused.' : 'Watching live.')
    : w?.kind === 'show' && !game.paused && performance.now() >= confirmUntil ? 'The rivals are playing. Pick who plays at the sides, B for how well.'
    : mine ? 'Waiting for the others to agree to a new match. N: take it back.'
    : performance.now() < confirmUntil ? 'Press N again to give up this match and start a new one.'
    : asking.length > 0 ? `${asking.join(' and ')} would like a new match. Press N to agree.`
    : game.paused ? 'Paused. Anyone can press P to go on.' : '';
  el('level').hidden = (w !== null && w.kind !== 'show') || game.players.every((p) => p.human && p.persona === 0);
  const era = ERAS[game.era]!;
  const choosing = game.phase === 0 || game.phase === 5;
  const mode = MODES[game.mode]!;
  el('mode').hidden = (w !== null && w.kind !== 'show') || !choosing;
  el('mode').textContent = `${mode.name} (A)`;
  el('mode').title = `${mode.about} Click for another.`;
  el('level').textContent = `Bots: ${LEVELS[game.level]} (B)`;
  (el('again') as HTMLButtonElement).disabled = game.phase === 0;
  (el('pause') as HTMLButtonElement).disabled = game.phase === 0 || game.phase === 5;
  el('again').classList.toggle('on', mine || asking.length > 0 || performance.now() < confirmUntil);
  el('pause').textContent = `${game.paused ? 'Resume' : 'Pause'} (P)`;
  const other = game.players.length === 2 && w === null ? programAt(game.players[1 - v.slot] ?? { human: true, persona: 0 }) : undefined;
  const meet = other !== undefined ? `Choose your commander, then click the board to begin. ${other.name} ${other.style}.` : HINTS[0]!;
  el('hint').textContent = about !== '' ? about : waiting ? 'Waiting for the other players to be ready.' : game.phase === 3 && !rising ? 'The tide is turning: close your breaches before the water moves.' : game.phase === 0 ? meet : (game.mode === MOON ? moonHint(game, v.slot) : undefined) ?? HINTS[game.phase]!.replace('dike', era.wall).replace('mortar', era.engine);
  const me = w === null ? game.players[v.slot] : undefined;
  document.body.classList.toggle('play', w === null);
  document.body.classList.toggle('replay', w?.kind === 'replay');
  showNext(game, me);
  showCommand(game, me);
  showMuster(game, me);
  showMoons(game);
  // The moons already say which round it is.
  el('clock').textContent = game.phase === 0 ? '' : `${game.mode === MOON ? '' : `Round ${game.round}/${game.rounds}  `}${game.seconds}s`;
  const urgent = game.phase >= 1 && game.phase <= 3 && game.seconds <= 5;
  el('clock').classList.toggle('urgent', urgent);
  showRhythm(game);
  showPodium(game, w);
  showPlayers(v, game);
  showTally(game);
  showArms(v, game);
}

/** What to do now under the moon, by what is in hand; undefined where every mode's words will do. */
function moonHint(game: Game, slot: number): string | undefined {
  const me = game.players[slot];
  if (game.phase === 4) return `Dry ground with a lit lantern, plus 15 a lantern${game.moon > 1 ? `, all times ${game.moon}` : ''}.`;
  if (game.phase === 2 && game.orderNow) return `Click enemy ground to shell it, or hold. C: ${CHIEFS[me!.chief]!.use}.`;
  if (me === undefined || (game.phase !== 1 && game.phase !== 3)) return undefined;
  if (me.singles > 0) return `Click: lay your block, or a loose stone where it does not fit${game.veteran && me.form === 1 ? ', craters too' : ''}. ${me.singles} left.`;
  const stone = isStone(game, me.piece);
  const [mine, other] = stone ? ['stone', 'timber'] : ['timber', 'stone'];
  if (game.phase === 1) return `Click: lay ${mine}. Right-click: turn. F: ${other} instead. E: place a ${ERAS[game.era]!.engine}.`;
  return `Plug the leaks! Click: lay ${mine}, ${stone ? 'even in water' : 'on dry ground only'}. Right-click: turn. F: ${other}.`;
}

/** Seconds of building, barrage and tide in a round: for how wide each is drawn. */
const rhythm = (game: Game): readonly number[] => [30, 15, game.mode === MOON ? 10 : 19];
const beats = ['Build', 'Barrage', 'Tide'].map((name) => {
  const beat = make('div', 'beat');
  beat.append(make('i'), make('span', '', name));
  return beat;
});
el('bar').append(...beats);

/** The round as three stretches of time, the one that runs now filling up. */
function showRhythm(game: Game): void {
  beats.forEach((beat, k) => {
    const phase = k + 1;
    const on = game.phase === phase;
    beat.style.flexGrow = String(rhythm(game)[k]);
    beat.classList.toggle('on', on);
    const part = on ? 1 - game.seconds / game.phaseSeconds : game.phase > phase ? 1 : 0;
    (beat.firstElementChild as HTMLElement).style.transform = `scaleX(${part.toFixed(3)})`;
  });
}

let podiumShown = '';

/** The end of a match: everybody by points, with what each round brought them. */
function showPodium(game: Game, w: View['watch']): void {
  el('podium').hidden = game.phase !== 5;
  if (game.phase !== 5) return;
  const key = JSON.stringify([game.mode, w === null, view!.slot, game.players.map((p) => [p.score, p.gains, p.chief, p.persona, p.human])]);
  if (key === podiumShown) return;
  podiumShown = key;
  const best = Math.max(...game.players.map((p) => p.score));
  const tie = game.players.filter((p) => p.score === best).length > 1;
  const most = Math.max(1, ...game.players.flatMap((p) => p.gains));
  const order = game.players.map((_, i) => i).sort((a, b) => game.players[b]!.score - game.players[a]!.score);
  el('podium').replaceChildren(...order.map((i) => {
    const p = game.players[i]!;
    const won = p.score === best;
    const program = programAt(p);
    const card = make('div', won ? 'place won' : 'place');
    card.style.setProperty('--team', COLOURS[i]!);
    card.classList.toggle('veteran', game.mode === MOON);
    card.classList.toggle('sour', !won);
    const face = make('div', 'face');
    putFace(face, game.mode === MOON || program !== undefined ? faceOf(p) : 0);
    const bars = make('div', 'bars');
    bars.append(...p.gains.map((gain, k) => {
      const bar = make('div');
      const column = make('i');
      column.style.height = `${Math.max(3, (gain / most) * 100)}%`;
      bar.append(column, make('span', '', String(gain)), make('small', '', game.mode === MOON ? `x${game.moons[k]}` : String(k + 1)));
      return bar;
    }));
    const mine = w === null && i === view!.slot;
    card.append(face, make('h2', '', `${program?.name ?? (game.mode === MOON ? CHIEFS[p.chief]!.name : NAMES[i]!)}${!won ? '' : tie ? ' draws' : ' wins'}`), make('div', 'team', `${NAMES[i]}${mine ? ' (you)' : ''}`), make('b', '', String(p.score)), bars, make('p', 'temper', game.mode === MOON ? PERSONAS[faceOf(p)]!.says[won ? 'won' : 'lost'] : ''));
    return card;
  }));
}

const SVG = 'http://www.w3.org/2000/svg';
function shape(name: string, values: Record<string, string | number>): SVGElement {
  const e = document.createElementNS(SVG, name);
  for (const [k, v] of Object.entries(values)) e.setAttribute(k, String(v));
  return e;
}

let moonsShown = '';

/** Every round's moon and what a point is worth under it, with the one that is up now larger. */
function showMoons(game: Game): void {
  const row = el('moons');
  row.hidden = game.mode !== MOON;
  if (row.hidden) return;
  const now = game.phase === 0 ? -1 : game.phase === 5 ? game.moons.length : game.round - 1;
  const key = JSON.stringify([game.moons, now]);
  if (key === moonsShown) return;
  moonsShown = key;
  row.replaceChildren(...game.moons.map((worth, i) => {
    const one = document.createElement('span');
    one.classList.toggle('now', i === now);
    one.classList.toggle('past', i < now);
    const svg = shape('svg', { viewBox: '-11 -11 22 22' });
    svg.append(shape('circle', { r: 10, class: 'dark' }), shape('path', { d: moonPath(worth, 10), class: 'lit' }));
    one.append(svg, `x${worth}`);
    return one;
  }));
  const worths = game.moons.map((m) => `x${m}`).join(', ');
  const up = game.moons[now];
  row.setAttribute('aria-label', up === undefined ? `Points in the five rounds: ${worths}` : `Round ${now + 1} of ${game.moons.length}, ${MOONS[up]!.name.toLowerCase()}, points x${up}. All rounds: ${worths}`);
  row.title = `What a point is worth in each round: ${worths}.`;
}

const STRIP: Record<number, string> = { 1: '#b98f4a', 2: '#c4553a', 3: '#2f7f9c', 4: '#5e8f86' };
const clockOf = (ticks: number): string => `${Math.floor(ticks / 1200)}:${String(Math.floor(ticks / 20) % 60).padStart(2, '0')}`;
let strip: unknown;

/** The replay's bar: where it is, and the phases of the match along it. */
function showWatch(w: View['watch']): void {
  const replay = w?.kind === 'replay' ? w : undefined;
  el('watch').hidden = replay === undefined;
  if (replay === undefined) return;
  el('toggle').textContent = replay.playing ? 'Stop' : replay.position === replay.length ? 'Again' : 'Play';
  el('speed').textContent = `${replay.speed}x`;
  el('speed').title = 'Speed (up and down)';
  el('leave').hidden = !replay.canLeave;
  el('place').textContent = `${clockOf(replay.position)} / ${clockOf(replay.length)}`;
  seek.max = String(replay.length);
  if (!seeking) seek.value = String(replay.position);
  seek.setAttribute('aria-valuetext', clockOf(replay.position));
  const marks = JSON.stringify(replay.marks);
  if (marks === strip) return;
  strip = marks;
  const at = (ticks: number): string => `${((ticks / replay.length) * 100).toFixed(2)}%`;
  el('strip').style.background = `linear-gradient(90deg, ${replay.marks.map((m, i) => `${STRIP[m.phase] ?? '#23414a'} ${at(m.at)} ${at(replay.marks[i + 1]?.at ?? replay.length)}`).join(', ')})`;
}

/** One card a seat, kept and rewritten: a click must find the button it began on. */
interface Card { seat: HTMLElement; face: HTMLElement; name: HTMLElement; team: HTMLElement; change: HTMLButtonElement; score: HTMLElement; facts: HTMLElement; said: HTMLElement }
const cards: Card[] = [];

/** An element with a class and, if it has any, its words. */
function make<K extends keyof HTMLElementTagNameMap>(tag: K, className = '', text = ''): HTMLElementTagNameMap[K] {
  const e = document.createElement(tag);
  [e.className, e.textContent] = [className, text];
  return e;
}

/** One of the small drawings. */
function picture(svg: string): HTMLSpanElement {
  const e = make('span', 'icon');
  e.innerHTML = svg; // fixed drawings of ours
  return e;
}

/** A face, drawn anew only when it is another. */
function putFace(where: HTMLElement, persona: number): void {
  if (where.dataset['of'] === String(persona)) return;
  where.dataset['of'] = String(persona);
  where.innerHTML = PORTRAITS[persona] ?? PORTRAITS[0]!; // fixed drawings of ours
}

/** A button that is a line: its key, its name, and how things stand. */
function setRow(button: HTMLElement, name: string, tag = '', icon?: string): void {
  const mark = button.querySelector<HTMLElement>('.icon');
  if (mark !== null && icon !== undefined && mark.dataset['of'] !== name) [mark.innerHTML, mark.dataset['of']] = [icon, name]; // fixed drawings of ours
  button.querySelector('.name')!.textContent = name;
  const at = button.querySelector('.tag');
  if (at !== null) at.textContent = tag;
}

const forms = [0, 1].map((k) => {
  const button = make('button');
  button.type = 'button';
  button.addEventListener('click', () => {
    send(FORM_KEYS[k]!);
    button.blur();
  });
  return button;
});
el('forms').append(...forms);

/** The commander's order: whether it can be given, what it does, and a veteran's two forms. */
function showCommand(game: Game, me: Game['players'][number] | undefined): void {
  el('command').hidden = me === undefined || game.mode !== MOON || game.phase === 0;
  if (me === undefined || game.mode !== MOON) return;
  const chief = CHIEFS[me.chief]!;
  const last = isDone(game);
  const order = el('order') as HTMLButtonElement;
  // What the order has to work with: a stone from each crew at its place, or the enemy's loaded engines round the cursor.
  const crews = game.mortars.filter((m) => m.owner === view!.slot && m.reload <= 40).length;
  const thrown = me.chief === CINDER || me.chief === HERON;
  const ready = me.chief === CINDER ? `${Math.min(6, crews)} stone${crews === 1 ? '' : 's'}` : me.chief === MAGPIE ? `${game.order.engines.length} in reach` : 'ready';
  const state = me.singles > 0 ? `${me.singles} left` : me.wait > 0 ? 'Now!' : last ? '' : me.orders === 0 ? 'given' : game.orderNow ? ready : chief.when;
  setRow(order, chief.order, state, ORDER_ICONS[me.chief]);
  order.disabled = !game.orderNow || (thrown && crews === 0);
  order.classList.toggle('ready', !order.disabled);
  const form = game.veteran ? chief.forms[me.form]! : undefined;
  el('orderabout').textContent = `${chief.does}${form === undefined ? '' : ` Veteran: ${form.does}.`}`;
  el('forms').hidden = !game.veteran;
  forms.forEach((button, k) => {
    button.textContent = `${chief.forms[k]!.name}${k !== me.form && !me.sworn ? ' (X)' : ''}`;
    button.title = `${chief.forms[k]!.does}. ${me.sworn ? 'It has been used, and stays for this match.' : 'The first order fixes it for the match.'}`;
    button.classList.toggle('on', k === me.form);
    button.setAttribute('aria-pressed', String(k === me.form));
    button.disabled = me.sworn;
  });
  const other = canChangeChief(game, me) ? CHIEFS[(me.chief + 1) % CHIEFS.length] : undefined;
  el('chief').hidden = other === undefined;
  if (other !== undefined) setRow(el('chief'), `${other.name} instead`);
}

const cast = CHIEFS.map((c, i) => {
  const button = make('button');
  button.type = 'button';
  const face = make('span', 'face');
  putFace(face, c.persona);
  face.firstElementChild!.setAttribute('preserveAspectRatio', 'xMidYMin slice'); // fills its card, whatever the card's shape
  const order = make('span', 'order');
  order.append(picture(ORDER_ICONS[i]!), c.order);
  button.append(face, make('h2', '', c.name), order);
  button.addEventListener('click', () => {
    send(CHIEF_KEYS[i]!);
    button.blur();
  });
  return button;
});
el('cast').append(...cast);
let briefed = -1;

/** The five commanders to choose from, and all about the one chosen. */
function showMuster(game: Game, me: Game['players'][number] | undefined): void {
  el('muster').hidden = me === undefined || game.phase !== 0 || game.mode !== MOON;
  if (me === undefined) return;
  cast.forEach((button, i) => {
    button.classList.toggle('on', i === me.chief);
    button.setAttribute('aria-pressed', String(i === me.chief));
  });
  if (briefed === me.chief) return;
  briefed = me.chief;
  const c = CHIEFS[me.chief]!;
  const about = make('div');
  about.append(make('p', 'temper', c.temper), make('p', '', c.does), make('p', 'more', `Beaten by: ${c.beaten[0]!.toLowerCase()}${c.beaten.slice(1)}.`));
  const veteran = make('div', 'veterans');
  veteran.append(make('p', 'label', 'A veteran from round 3: choose one (X)'), ...c.forms.map((f) => {
    const line = make('p');
    line.append(make('em', '', `${f.name}: `), `${f.does}.`);
    return line;
  }));
  el('brief').replaceChildren(about, veteran);
}

const arms = PICKS.map((_, i) => {
  const button = make('button', 'row');
  button.type = 'button';
  button.append(make('kbd'), picture(ARM_ICONS[i]!), make('span', 'name'), make('span', 'tag'));
  button.addEventListener('click', () => {
    choose(i);
    button.blur();
  });
  return button;
});
const armsHint = make('p', 'about');
el('arms').append(make('div', 'label', 'Weapon for the next barrage'), ...arms, armsHint);

/** The special weapons: which one is taken along, and what is left of it. */
function showArms(v: View, game: Game): void {
  const me = v.watch === null ? game.players[v.slot] : undefined;
  el('arms').hidden = me === undefined;
  if (me === undefined) return;
  const moon = game.mode === MOON;
  const here = armsOf(game);
  const settled = game.phase === 2 || game.phase === 3;
  arms.forEach((button, i) => {
    const key = here.indexOf(i) + 1;
    const arm = ARMS[i]!;
    button.hidden = key === 0;
    if (button.hidden) return;
    const on = i === me.pick && !(moon && isDone(game));
    const spent = moon && !on && hasSpent(me.spent, i);
    const later = moon && !on && !spent && arm.era === 0 && game.round < DIKES_FROM;
    button.firstElementChild!.textContent = String(key);
    setRow(button, arm.name, on && game.phase >= 1 && game.phase <= 3 ? `x${me.charges}` : spent ? 'spent' : later ? `round ${DIKES_FROM}` : '');
    button.title = `${arm.name}: ${arm.does}.${spent ? ' Spent: each is carried once a match.' : later ? ` It comes in round ${DIKES_FROM}.` : ''}`;
    button.className = 'row';
    button.classList.toggle('on', on);
    button.classList.toggle('spent', spent);
    button.classList.toggle('later', later);
    button.setAttribute('aria-pressed', String(on));
    button.disabled = settled || spent || later || (moon && isDone(game));
  });
  const mine = ARMS[me.pick];
  armsHint.textContent = moon ? carrying(game, me, mine) : mine === undefined ? '' : me.charges > 0 && game.phase === mine.phase ? `Q: ${mine.use}.` : settled ? '' : `It ${mine.does}.`;
}

/** No barrage is left to carry anything into. */
const isDone = (game: Game): boolean => game.phase === 5 || (game.phase === 4 && game.round === game.rounds);
/** Away as the barrage began: the weapon is still theirs, for another round. */
const missedIt = (p: Game['players'][number]): boolean => p.charges === 0 && !hasSpent(p.spent, p.pick);
const hasSpent = (spent: number, i: number): boolean => ((spent >> i) & 1) === 1;

/** What a player under the moon has with them, and that carrying it uses it up. */
function carrying(game: Game, me: Game['players'][number], mine: (typeof ARMS)[number] | undefined): string {
  if (isDone(game)) return 'Each weapon is carried once a match.';
  if (game.phase === 2 || game.phase === 3) {
    if (mine === undefined || missedIt(me)) return 'You carry nothing this round.';
    if (me.charges === 0) return `${mine.name}: used up.`;
    if (game.phase < mine.phase) return `${mine.name}: for the tide, not yet.`;
    return game.phase > mine.phase ? `${mine.name}: too late now, and spent.` : `Q: ${mine.use}. After this round it is spent.`;
  }
  if (game.shelf.length === 0) return 'Every weapon is spent.';
  if (mine === undefined) return 'You carry nothing. Press a number to take a weapon into the next barrage.';
  return `It ${mine.does}. Carrying it spends it, used or not. ${me.pick + 1} again: carry nothing.`;
}

/** What somebody carries now, for their card. The bot inside the rules never carries anything. */
function carriedBy(game: Game, p: Game['players'][number]): string {
  if (!p.human || isDone(game)) return '';
  const arm = ARMS[p.pick];
  if (arm === undefined || (game.phase >= 2 && game.phase <= 3 && game.mode === MOON && missedIt(p))) return 'carries nothing';
  return `${arm.name}${game.phase === 0 || game.phase === 4 ? '' : p.charges === 0 ? ', used' : ` x${p.charges}`}`;
}

/** What somebody can still carry in this match. */
function leftTo(game: Game, p: Game['players'][number]): string {
  if (game.mode !== MOON || !p.human) return '';
  const left = (era: number): string => ARMS.flatMap((a, i) => (a.era === era && !hasSpent(p.spent, i) ? [a.name.toLowerCase()] : [])).join(', ') || 'none';
  return `Not yet spent: ${left(1)}; ${game.round < DIKES_FROM ? `from round ${DIKES_FROM}: ` : ''}${left(0)}.`;
}

let nextShown = '';

/** The piece that comes after the one in hand. */
function showNext(game: Game, me: Game['players'][number] | undefined): void {
  el('next').hidden = me === undefined || (game.phase !== 1 && game.phase !== 3);
  if (me === undefined) return;
  const piece = me.next;
  el('nextname').textContent = `Swap for ${game.mode !== MOON ? 'this' : isStone(game, piece) ? 'stone' : 'timber'}`;
  const stone = isStone(game, piece);
  const colour = COLOURS[view?.slot ?? 0] ?? '#e9e2cf';
  const key = `${piece} ${stone} ${colour}`;
  if (key === nextShown) return;
  nextShown = key;
  el('next').title = stone ? 'Stone' : 'Timber';
  const cells = PIECES[piece]!;
  const [left, top] = [0, 1].map((k) => Math.min(...cells.map((c) => c[k]!)));
  const [w, h] = [0, 1].map((k) => Math.max(...cells.map((c) => c[k]!)) - [left!, top!][k]! + 1);
  const svg = el('piece');
  svg.setAttribute('viewBox', `${left! - (4 - w!) / 2} ${top! - (3 - h!) / 2} 4 3`);
  // Stone is two courses of blocks, timber four round posts, as on the board.
  svg.replaceChildren(...cells.flatMap(([x, y]) => (stone
    ? [[0, 0, 0.36], [0.4, 0, 0.56], [0, 0.5, 0.56], [0.6, 0.5, 0.36]].map(([dx, dy, w]) => shape('rect', { x: x! + dx! + 0.02, y: y! + dy! + 0.03, width: w!, height: 0.44, rx: 0.08, fill: colour }))
    : [[0.25, 0.25], [0.75, 0.25], [0.25, 0.75], [0.75, 0.75]].map(([dx, dy]) => shape('circle', { cx: x! + dx!, cy: y! + dy!, r: 0.2, fill: '#8a5c33', stroke: colour, 'stroke-width': 0.08 })))));
}

/** The program playing a seat, if one is. */
function programAt(p: { human: boolean; persona: number }): { name: string; style: string } | undefined {
  if (!p.human) return PERSONAS[0];
  return p.persona > 0 ? PERSONAS[p.persona] ?? { name: 'a program', style: '' } : undefined;
}

function addCard(i: number): Card {
  const card: Card = { seat: make('div', 'seat'), face: make('div', 'face'), name: make('h2'), team: make('span', 'team'), change: make('button', 'change', 'Change'), score: make('b'), facts: make('div', 'facts'), said: make('div', 'said') };
  card.seat.style.setProperty('--team', COLOURS[i]!);
  card.change.type = 'button';
  card.change.addEventListener('click', () => {
    changeRival(i);
    card.change.blur();
  });
  const who = make('div');
  who.append(card.team, card.name, card.change);
  card.said.setAttribute('role', 'status');
  card.seat.append(card.face, who, card.score, card.facts, card.said);
  return card;
}

/** This player on the left and everyone else on the right; with nobody playing here, the seats as they lie on the board. */
function showPlayers(v: View, game: Game): void {
  // A replay can have more seats than the game behind it.
  for (const extra of cards.splice(game.players.length)) extra.seat.remove();
  while (cards.length < game.players.length) cards.push(addCard(cards.length));
  const { engine } = ERAS[game.era]!;
  const moon = game.mode === MOON;
  const best = Math.max(...game.players.map((p) => p.score));
  game.players.forEach((p, i) => {
    const card = cards[i]!;
    const mine = v.watch === null && i === v.slot;
    const home = el((v.watch === null ? mine : i % 2 === 0) ? 'seats' : 'players');
    if (card.seat.parentElement !== home) home.append(card.seat);
    const program = programAt(p);
    const word = words.get(i);
    const speaking = word !== undefined && performance.now() < word.until;
    putFace(card.face, moon || program !== undefined ? faceOf(p) : 0);
    card.face.hidden = !moon && program === undefined;
    card.seat.classList.toggle('veteran', moon && game.veteran);
    card.seat.classList.toggle('sour', speaking && word.mood === 'sour');
    if (speaking) card.said.textContent = word.text;
    card.said.classList.toggle('up', speaking);
    card.team.textContent = `${NAMES[i]}${mine ? ' (you)' : ''}`;
    card.name.textContent = program?.name ?? (moon ? CHIEFS[p.chief]!.name : mine ? 'You' : 'Player');
    card.change.hidden = !v.open.includes(i);
    card.change.title = program === undefined ? '' : `${program.name} ${program.style}. Click for another.`;
    card.score.textContent = String(p.score);
    const full = game.mortars.filter((m) => m.owner === i).length >= MOST_MORTARS;
    card.seat.title = leftTo(game, p);
    const facts: [string, string, string?][] = [];
    const lead = best - Math.max(0, ...game.players.filter((_, k) => k !== i).map((o) => o.score));
    if (best > 0) facts.push([p.score < best ? `${best - p.score} behind` : lead > 0 ? `leads by ${lead}` : 'level', '']);
    if (mine) facts.push([full ? `all ${MOST_MORTARS} ${engine}s placed` : p.stock > 0 ? `${p.stock} ${engine}${p.stock === 1 ? '' : 's'} to place (E)` : `no ${engine}s to place`, p.stock > 0 && !full ? 'ready' : 'gone']);
    else {
      const carries = carriedBy(game, p);
      if (carries !== '') facts.push([carries, p.charges === 0 ? 'gone' : '', ARM_ICONS[p.pick]]);
      // The bot inside the rules gives no orders.
      if (moon && p.human && !isDone(game)) facts.push([`${CHIEFS[p.chief]!.order} ${p.orders > 0 ? 'ready' : 'given'}`, p.orders > 0 ? 'ready' : 'gone', ORDER_ICONS[p.chief]]);
    }
    card.facts.replaceChildren(...facts.map(([text, kind, icon]) => {
      const fact = make('span', kind, text);
      if (icon !== undefined) fact.prepend(picture(icon));
      return fact;
    }));
  });
}

/** What every round has brought, a line a player. */
function showTally(game: Game): void {
  el('tally').hidden = game.phase === 0;
  if (game.phase === 0) return;
  const rounds = Array.from({ length: game.rounds }, (_, k) => k);
  const head = make('tr');
  head.append(make('th'), ...rounds.map((k) => make('th', k === game.round - 1 && game.phase !== 5 ? 'now' : '', game.mode === MOON ? `x${game.moons[k]}` : String(k + 1))));
  el('rounds').replaceChildren(head, ...game.players.map((p, i) => {
    const row = make('tr');
    row.style.setProperty('--team', COLOURS[i]!);
    const name = make('td');
    name.setAttribute('aria-label', NAMES[i]!);
    row.append(name, ...rounds.map((k) => {
      const gain = p.gains[k];
      return make('td', gain !== undefined && gain > 0 && gain === Math.max(...game.players.map((o) => o.gains[k] ?? 0)) ? 'top' : '', gain === undefined ? '·' : String(gain));
    }));
    return row;
  }));
}

function frame(now: number): void {
  requestAnimationFrame(frame);
  renderer.draw(view?.slot ?? -1, cursor, now);
}
requestAnimationFrame(frame);
