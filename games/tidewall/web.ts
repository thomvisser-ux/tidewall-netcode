import { readFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { stripTypeScriptTypes } from 'node:module';
import { CHOICES, PRESSES, type Command } from './player.ts';
import { parseWatch, type Screen } from './screens.ts';
import { H, W } from './sim.ts';

/** The player's own screen: a page on loopback, fed by the program on this PC. Nothing here faces the network. */

/** The page's modules, served under their own names with the types stripped. */
const SCRIPTS = ['app.ts', 'cues.ts', 'names.ts', 'icons.ts', 'portraits.ts', 'render.ts', 'sound.ts', 'sprites.ts', 'synth.ts', 'trigger.ts', 'voices.ts', 'water.ts'];
const MAX_BODY = 256;
const FRAME_MS = 50;
const HEADERS = {
  'cache-control': 'no-store',
  'x-content-type-options': 'nosniff',
  'content-security-policy': "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; base-uri 'none'; frame-ancestors 'none'",
};

/** A command from the page, or null for anything else. */
export function parseCommand(text: string): Command | null {
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    return null;
  }
  if (typeof v !== 'object' || v === null) return null;
  const { x, y, press } = v as Record<string, unknown>;
  if (!Number.isInteger(x) || !Number.isInteger(y)) return null;
  const cell = { x: x as number, y: y as number };
  if (cell.x < 0 || cell.y < 0 || cell.x >= W || cell.y >= H) return null;
  if (press === undefined) return cell;
  const known = [...PRESSES, ...CHOICES].find((p) => p === press);
  return known === undefined ? null : { ...cell, press: known };
}

/** Who the page wants at which seat, or null for anything else. The crew judges whether it can be. */
export function parseSeating(text: string): { seat: number; persona: number } | null {
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    return null;
  }
  if (typeof v !== 'object' || v === null) return null;
  const { seat, persona } = v as Record<string, unknown>;
  return Number.isInteger(seat) && Number.isInteger(persona) ? { seat: seat as number, persona: persona as number } : null;
}

function readBody(req: IncomingMessage): Promise<string | null> {
  return new Promise((resolve) => {
    let body = '';
    req.setEncoding('utf8');
    req.on('data', (chunk: string) => {
      body += chunk;
      if (body.length > MAX_BODY) {
        resolve(null);
        req.destroy();
      }
    });
    req.on('end', () => resolve(body));
    req.on('error', () => resolve(null));
  });
}

export async function serveScreen(screen: Screen, port: number): Promise<{ url: string; server: Server }> {
  const page = readFileSync(new URL('./web/index.html', import.meta.url));
  const scripts = new Map(SCRIPTS.map((name) => [`/${name}`, stripTypeScriptTypes(readFileSync(new URL(`./web/${name}`, import.meta.url), 'utf8'))]));
  let origin = '';
  const reply = (res: ServerResponse, code: number, type = 'text/plain', body: string | Buffer = ''): void => {
    res.writeHead(code, { ...HEADERS, 'content-type': `${type}; charset=utf-8` }).end(body);
  };
  const server = createServer(async (req, res) => {
    // Another site can reach a loopback port through this browser: only our own page's requests count.
    if (`http://${req.headers.host}` !== origin) return reply(res, 421);
    if (req.method === 'POST') {
      if (req.url !== '/input' && req.url !== '/seat' && req.url !== '/watch') return reply(res, 404);
      if (req.headers.origin !== origin) return reply(res, 403);
      if (req.url === '/seat') {
        const seating = parseSeating((await readBody(req)) ?? '');
        if (seating === null) return reply(res, 400);
        return reply(res, screen.seat(seating.seat, seating.persona) ? 204 : 409);
      }
      if (req.url === '/watch') {
        const wanted = parseWatch((await readBody(req)) ?? '');
        if (wanted === null) return reply(res, 400);
        const refusal = screen.watch(wanted);
        return refusal === null ? reply(res, 204) : reply(res, 409, 'text/plain', refusal);
      }
      const command = parseCommand((await readBody(req)) ?? '');
      if (command === null) return reply(res, 400);
      screen.command(command);
      return reply(res, 204);
    }
    if (req.method !== 'GET') return reply(res, 405);
    if (req.url === '/') return reply(res, 200, 'text/html', page);
    const script = scripts.get(req.url ?? '');
    if (script !== undefined) return reply(res, 200, 'text/javascript', script);
    if (req.url !== '/events') return reply(res, 404);
    res.writeHead(200, { ...HEADERS, 'content-type': 'text/event-stream' });
    const timer = setInterval(() => {
      // A page that stopped reading skips frames instead of filling memory.
      if (!res.writableNeedDrain) res.write(`data: ${JSON.stringify(screen.view())}\n\n`);
    }, FRAME_MS);
    res.on('close', () => clearInterval(timer));
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', resolve);
  });
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return { url: origin, server };
}
