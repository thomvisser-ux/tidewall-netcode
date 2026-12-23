import type { View } from '../view.ts';
import { COLOURS, H, PHASES, Renderer, W, type Cursor } from './render.ts';
import { Trigger } from './trigger.ts';

const NAMES = ['Coral', 'Teal', 'Lime', 'Violet'];
const HINTS = [
  'Click when you are ready. Empty seats are played by bots.',
  'Click: lay dike. Right-click or R: turn. E: place a mortar. Golden ground will stay dry.',
  'Click enemy ground to shell it, or hold to keep firing.',
  'Plug the leaks! Click: lay dike. Right-click or R: turn.',
  'Dry ground with a lit lantern scores, plus 15 per lantern.',
  'A new match starts soon.',
];

const el = (id: string): HTMLElement => document.getElementById(id)!;
const canvas = el('board') as HTMLCanvasElement;
const renderer = new Renderer(canvas);
const trigger = new Trigger();
let view: View | undefined;
let cursor: Cursor = { x: W >> 1, y: H >> 1 };
let sent = '';

const events = new EventSource('/events');
events.onmessage = (e: MessageEvent<string>) => {
  view = JSON.parse(e.data) as View;
  if (view.game !== null) renderer.update(view.game, performance.now());
  showText(view);
};
events.onerror = () => (el('hint').textContent = 'The game program on this PC has stopped.');

function send(press?: 'act' | 'rotate' | 'mortar'): void {
  const body = JSON.stringify({ ...cursor, press });
  if (press === undefined && body === sent) return;
  sent = body;
  fetch('/input', { method: 'POST', body }).catch(() => {}); // events.onerror reports a stopped program
}

function act(): void {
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
  canvas.setPointerCapture(e.pointerId); // a release outside the board still ends the burst
  act();
});
for (const name of ['pointerup', 'pointercancel'] as const) {
  canvas.addEventListener(name, (e) => {
    if (e.button !== 2) trigger.release();
  });
}
addEventListener('blur', () => trigger.release());
canvas.addEventListener('contextmenu', (e) => e.preventDefault());

const STEPS: Record<string, [number, number]> = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] };
const isAct = (key: string): boolean => key === ' ' || key === 'Enter';
addEventListener('keydown', (e) => {
  const step = STEPS[e.key];
  if (step !== undefined) cursor = { x: clamp(cursor.x + step[0], W - 1), y: clamp(cursor.y + step[1], H - 1) };
  else if (isAct(e.key)) {
    if (!e.repeat) act();
  } else if (e.repeat) return;
  else if (e.key === 'r' || e.key === 'R') send('rotate');
  else if (e.key === 'e' || e.key === 'E') send('mortar');
  else return;
  e.preventDefault();
});
addEventListener('keyup', (e) => {
  if (isAct(e.key)) trigger.release();
});

setInterval(() => {
  const loaded = view?.game?.phase === 2 && view.game.mortars.some((m) => m.owner === view!.slot && m.reload === 0);
  send(trigger.poll(performance.now(), loaded) ? 'act' : undefined);
}, 25);

function showText(v: View): void {
  const { game, net } = v;
  el('net').textContent = `${v.status} | round trip ${net.rttMs} ms | loss ${(net.loss * 100).toFixed(0)}% | predicting ${net.predicted} ticks | rollbacks ${net.rollbacks} | resyncs ${net.resyncs} | connections ${net.attempts}`;
  if (game === null) {
    el('phase').textContent = 'Tidewall';
    el('hint').textContent = v.status;
    return;
  }
  const best = Math.max(...game.players.map((p) => p.score));
  const winners = game.players.flatMap((p, i) => (p.score === best ? [NAMES[i]] : []));
  el('phase').textContent = game.phase === 5 ? `${winners.join(' and ')} ${winners.length > 1 ? 'draw' : 'wins'}` : PHASES[game.phase]!;
  const waiting = game.phase === 0 && game.players[v.slot]?.ready === true;
  const rising = game.water.includes('1');
  el('hint').textContent = waiting ? 'Waiting for the other players to be ready.' : game.phase === 3 && !rising ? 'The tide is turning: close your breaches before the water moves.' : HINTS[game.phase]!;
  el('clock').textContent = game.phase === 0 ? '' : `Round ${game.round}/${game.rounds}  ${game.seconds}s`;
  const urgent = game.phase >= 1 && game.phase <= 3 && game.seconds <= 5;
  el('clock').classList.toggle('urgent', urgent);
  el('fill').style.width = game.phaseSeconds === 0 ? '0' : `${(game.seconds / game.phaseSeconds) * 100}%`;
  el('players').replaceChildren(
    ...game.players.map((p, i) => {
      const card = document.createElement('div');
      card.style.setProperty('--team', COLOURS[i]!);
      const name = document.createElement('span');
      name.textContent = `${NAMES[i]}${i === v.slot ? ' (you)' : p.human ? '' : ' (bot)'}`;
      const score = document.createElement('b');
      score.textContent = String(p.score);
      card.append(name, score);
      if (i === v.slot && p.stock > 0) {
        const stock = document.createElement('span');
        stock.textContent = `${p.stock} mortar${p.stock === 1 ? '' : 's'} to place (E)`;
        card.append(stock);
      }
      return card;
    }),
  );
}

function frame(now: number): void {
  requestAnimationFrame(frame);
  renderer.draw(view?.slot ?? -1, cursor, now);
}
requestAnimationFrame(frame);
