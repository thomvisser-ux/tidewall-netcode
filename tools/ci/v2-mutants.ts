// The v2 mutant sweep (M2-WP12, exit 8's evidence for new modules; docs/review/m2-wp12-exit8.md).
//
// Literal red-first cannot hold for a module that did not exist: a test against the parent tree
// fails on its import and shows nothing. So what a test pins is shown the other way round: every
// mechanical flip of a comparison, an equality or a boolean operator in every v2 module, plus the
// C lens's hand-made mutants, each wipe site deleted, each drop reason renamed and each count removed
// (W12-V1, W12-V3), all run against the v2 tests in a private copy of the tree. A flip a
// test notices is killed. A survivor must be named in tools/ci/v2-mutants-equivalent.json with its
// reason, or this lane fails; an annotation whose site is gone, or that a test now kills, fails too.
//
// One process, about 3.6 s per mutant on the development PC, so a lane and not the pre-push gate. The
// verdict says how each mutant died: a timeout is printed by id, and a mutant that does not parse
// proves nothing, so it is not run and it fails the lane. A timeout is a kill, slow or hung: in the
// together pass, and for an annotated id, only when it repeats (the flake rule below). The count differs
// between machines (a test that takes 130 s here may pass the 120 s limit on a faster one), so nothing
// compares it: it is there to be read.
//
// Each kill records its killer: the test file, and the first failing test in it when the reporter
// (tools/ci/v2-mutants-reporter.ts) saw one, and how the kill was confirmed. A timeout and a kill of an
// annotated id print it.
//
// Flakes. A mutant's tests run in two passes: its first-choice files one at a time, then every other
// v2 test file together, two at a time. The rule (`decide` in tools/ci/v2-mutants-recheck.ts, whose
// tests hold each arm):
// - First pass: a failure kills an unannotated mutant at once. For an annotated id, the failing file
//   runs alone again; a second failure kills, otherwise it is a flake and the pass goes on from the
//   next file.
// - Together pass: a failure is rechecked against the same mutated tree, each file it named alone, or
//   every file of the pass alone when it timed out or did not name every failure. A file that fails
//   alone kills. Otherwise the together pass runs once more, and any failure kills: a mutant can fail
//   only under load, or overrun the pass and no single file. A pass makes it a flake.
// - A flake is printed with what failed, counted under `flaky=`, and does not count as a kill.
// So a one-off failure cannot kill an annotated equivalent, in either pass, nor hide a real survivor
// in the together pass. It can still hide one in the first pass: a first-pass kill of an unannotated
// mutant is not rechecked; `first_kill_wall=` in the verdict, the time of those killing runs, is what
// rechecking them would cost. `unnamed=` counts together-pass assertion failures the reporter did not
// fully name (a timeout widens the recheck anyway), which the flake control requires to be 0.
//
// Usage: node --experimental-vm-modules tools/ci/v2-mutants.ts [--list] [--write-survivors <file>] [--only <substring>]
//        [--only-ids <json file of ids>] [--write-kills <file>]
// --only and --only-ids are for triage: neither can give a whole sweep's verdict on stale annotations.
// --write-kills writes every kill's killer, and every flake's failures and pass, by id, as JSON.
// The last line is the verdict: `v2-mutants: OK ...` or `v2-mutants: FAIL ...`, exit 0 or 1.

import { spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { stripTypeScriptTypes } from 'node:module';
import { fileURLToPath, pathToFileURL } from 'node:url';
import vm from 'node:vm';
import { type Death, type Failed, type Flake, type Hit, type Killer, decide, failuresOf } from './v2-mutants-recheck.ts';

const repo = join(dirname(fileURLToPath(import.meta.url)), '..', '..');

/** Every v2 module, each with the test files most likely to kill its mutants first. */
const MODULES: Record<string, string[]> = {
  'src/net/reference-policy-v2.ts': ['test/v2/conn.test.ts'],
  'src/net/null-scheduler-v2.ts': ['test/v2/conn.test.ts'],
  'src/net/wire-v2.ts': ['test/v2/code-pin.test.ts', 'test/v2/wire-pin.test.ts', 'test/v2/wire.test.ts', 'test/v2/hygiene.test.ts', 'test/v2/keys.test.ts', 'test/v2/conn.test.ts', 'test/v2/floor-trace.test.ts'],
  'src/net/reliable-v2.ts': ['test/v2/reliable.test.ts', 'test/v2/reliable-pin.test.ts', 'test/v2/breaker.test.ts', 'test/exit9v2.test.ts', 'test/v2/conn.test.ts', 'test/v2/path.test.ts', 'test/v2/floor-trace.test.ts'],
  'src/net/breaker.ts': ['test/v2/breaker.test.ts', 'test/exit9v2.test.ts', 'test/v2/floor-trace.test.ts'],
  'src/net/policy-v2.ts': ['test/v2/seam-numbers.test.ts', 'test/v2/budgets.test.ts', 'test/v2/conn.test.ts', 'test/v2/hygiene.test.ts'],
  'src/net/conn-v2.ts': ['test/v2/wipes.test.ts', 'test/v2/keyphase.test.ts', 'test/v2/conn.test.ts', 'test/v2/budgets.test.ts'],
  'src/net/server-v2.ts': ['test/v2/hooks-pin.test.ts', 'test/v2/wipes.test.ts', 'test/v2/reason-pin.test.ts', 'test/v2/reentrancy.test.ts', 'test/v2/conn-pin.test.ts', 'test/v2/verify-pin.test.ts', 'test/v2/seam-numbers.test.ts', 'test/v2/conn.test.ts', 'test/v2/path.test.ts', 'test/v2/budgets.test.ts', 'test/v2/hygiene.test.ts', 'test/v2/session.test.ts'],
  'src/net/client-v2.ts': ['test/v2/hooks-pin.test.ts', 'test/v2/wipes.test.ts', 'test/v2/reason-pin.test.ts', 'test/v2/conn-pin.test.ts', 'test/v2/seam-numbers.test.ts', 'test/v2/client.test.ts', 'test/v2/conn.test.ts', 'test/v2/path.test.ts', 'test/v2/hygiene.test.ts'],
  'src/security/keys-v2.ts': ['test/v2/wipes.test.ts', 'test/v2/verify-pin.test.ts', 'test/v2/wire-pin.test.ts', 'test/v2/keys.test.ts', 'test/v2/hygiene.test.ts', 'test/v2/conn.test.ts'],
  'src/security/token-v2.ts': ['test/v2/wipes.test.ts', 'test/v2/seam-numbers.test.ts', 'test/v2/wire-pin.test.ts', 'test/v2/keys.test.ts', 'test/v2/conn.test.ts'],
  'src/lockstep/wire-v2.ts': ['test/v2/lockstep-wp15.test.ts', 'test/v2/code-pin.test.ts', 'test/v2/verify-pin.test.ts', 'test/v2/model.test.ts', 'test/v2/models-pin.test.ts', 'test/v2/lockstep-traces.test.ts', 'test/v2/replication-simid.test.ts'],
  'src/lockstep/server-v2.ts': ['test/v2/lockstep-wp15.test.ts', 'test/v2/reentrancy.test.ts', 'test/v2/verify-pin.test.ts', 'test/v2/seam-numbers.test.ts', 'test/v2/backpressure.test.ts', 'test/v2/model.test.ts', 'test/v2/models-pin.test.ts', 'test/v2/session.test.ts', 'test/v2/lockstep-traces.test.ts'],
  'src/lockstep/client-v2.ts': ['test/v2/lockstep-wp15.test.ts', 'test/v2/model.test.ts', 'test/v2/models-pin.test.ts', 'test/v2/backpressure.test.ts', 'test/v2/session.test.ts'],
  'src/replication/wire-v2.ts': ['test/v2/code-pin.test.ts', 'test/v2/model.test.ts', 'test/v2/models-pin.test.ts', 'test/v2/replication-simid.test.ts'],
  'src/replication/server-v2.ts': ['test/v2/loss-recovery.test.ts', 'test/v2/reentrancy.test.ts', 'test/v2/verify-pin.test.ts', 'test/v2/seam-numbers.test.ts', 'test/v2/model.test.ts', 'test/v2/models-pin.test.ts', 'test/v2/hygiene.test.ts', 'test/v2/backpressure.test.ts', 'test/v2/floor-replication.test.ts'],
  'src/replication/client-v2.ts': ['test/v2/model.test.ts', 'test/v2/models-pin.test.ts', 'test/v2/hygiene.test.ts', 'test/v2/session.test.ts', 'test/v2/replication-simid.test.ts'],
};

/** The mechanical flips. Each is one text substitution at one site. */
const FLIPS: readonly [string, string][] = [
  [' >= ', ' > '],
  [' <= ', ' < '],
  [' > ', ' >= '],
  [' < ', ' <= '],
  [' === ', ' !== '],
  [' !== ', ' === '],
  [' && ', ' || '],
  [' || ', ' && '],
];

/** Floors on the denominator: an instrument that read nothing reports what a clean tree reports. */
const MIN_FLIPS = 1000;
const MIN_NAMED = 300;
const MIN_ARITHMETIC = 200;
const NAMED_OPS = new Set(['reason', 'count', 'close', 'which', 'code', 'config', 'cause', 'move']);

/**
 * W12-V14, W12-R2-17: every file under src/net, src/security, src/lockstep and src/replication, and
 * src/v2.ts, is swept or named here with why it is not, so a new file fails the lane until it is
 * classified. A list that cannot report being short is no denominator.
 */
const V1 = 'v1: not a v2 module; the v2 classes that run through it are swept, and their hand-made mutants reach it';
const NOT_SWEPT: Record<string, string> = {
  'src/v2.ts': 'the barrel: re-exports only, held by test/barrel.test.ts and its hand-made mutants',
  'src/net/test-hooks-v2.ts': 'the test seam: held by test/barrel.test.ts and test/seam-guard.ts',
  'src/net/test-hooks-read-v2.ts': 'the read-only facade of the test seam: re-exports only, held by test/barrel.test.ts and test/seam-guard.ts',
  'src/security/test-seam.ts': 'the test seam: held by test/seeded-seam.test.ts',
  'src/security/token-issue.ts': `${V1}; held by test/seam-guard.ts`,
  'src/security/wipe.ts': 'one statement, with a hand-made mutant; test/v2/wipes.test.ts asserts every site',
  'src/security/crypto.ts': `${V1}; v2 uses it, and its wipe has a hand-made mutant`,
  'src/security/entropy.ts': V1,
  'src/security/ratelimit.ts': `${V1}; v2's budgets use it, and test/v2/budgets.test.ts holds their numbers`,
  'src/security/token.ts': V1,
  'src/lockstep/client.ts': V1,
  'src/lockstep/messages.ts': V1,
  'src/lockstep/server.ts': `${V1}; its v2 fixes have hand-made mutants`,
  'src/replication/client.ts': V1,
  'src/replication/server.ts': `${V1}; its v2 fixes have hand-made mutants`,
  'src/replication/snapshot.ts': V1,
  'src/net/client.ts': V1,
  'src/net/packet.ts': V1,
  'src/net/policy.ts': V1,
  'src/net/reliable.ts': V1,
  'src/net/server.ts': V1,
  'src/net/simulated.ts': 'the test network',
  'src/net/transport.ts': 'declarations only',
  'src/replication/lagcomp.ts': V1,
  'src/net/udp.ts': 'the UDP driver: no v2 protocol logic, and it holds no comparison the sweep could pin without a socket',
};

/**
 * Every test file under test/v2 is in a MODULES list, or named here with why no mutant can change
 * its outcome. A test in neither is never run against a mutant, so the mutants it would kill read
 * as survivors (M2-WP26's loss-recovery tests: 57 of them). ts/test/lane-paths.test.ts holds this
 * list against the files on disk, with its controls, and the sweep refuses to start without it.
 */
const NOT_RUN: Record<string, string> = {
  'test/v2/rule-table.test.ts': 'imports no source: it reads docs/review/m2-wp12-exit8.md, docs/PROTOCOL.md and the test files the table cites, and no mutant changes any of them',
};

/** A curated mutant in a file MODULES does not sweep: the test most likely to notice goes first. */
const OUTSIDE_MODULES = ['test/v2/wipes.test.ts', 'test/barrel.test.ts', 'test/v2/reentrancy.test.ts', 'test/v2/verify-pin.test.ts'];

/**
 * W12-V3: a reason renamed. `ignore('x')` and `drop: 'x'` are what a drop is counted under, which
 * vectors will carry; a flip cannot change one.
 */
const REASON = /\bignore\('([a-z_0-9]+)'\)|\bdrop: '([a-z_0-9]+)'/g;

/** W12-R2-6: a close reason renamed, and `which: n` moved. */
const CLOSE = /\{ reason: '([a-z_0-9]+)'/g;
const WHICH = /\bwhich: ([0-4])\b/g;

/** W12-R2-7: a thrown typed code renamed; a FATAL cause swapped for another that is valid on the wire. */
const THROWN = /\bnew [A-Z]\w*Error(?:V2)?\('([a-zA-Z_0-9]+)'/g;
const CAUSE = /\bbad\('([a-z_0-9]+)'|\bcause: '([a-z_0-9]+)'/g;

/** W12-R3-6: a ConfigError's reason, its second argument: the `code` class renames only its field. */
const CONFIG_REASON = /\bnew ConfigError\((?:'[^']*'|[\w.]+), '([a-z_0-9]+)'/g;

/** W12-R2-5: an arithmetic flip, in code: never a unary sign, and never a string's. */
const ARITHMETIC: readonly [string, string][] = [
  [' + ', ' - '],
  [' - ', ' + '],
];

/** W12-R2-10: a statement that moves a number and is not in COUNT: `x -= y;`, `x += y;`, `x++;`, `x--;`. */
const MOVE = /(?:(?<=^\s*)|(?<=[;{)] ))[\w.$!\[\]]+(?:\+\+|--| [-+]= [^;]+);/g;

/**
 * W12-V3: a count removed, the whole statement. The names are what a stat or a limit is counted in;
 * a new counter under `counters.` or `stats.` is in the class by its shape.
 */
const COUNT = /(?:[\w.]*\.)?(?:counters(?:\.\w+|\[[^\]]+\])|stats\.\w+|answers\.\w+|unreliableRefused|feedbackRate|congestionCloses|exits|trips|failedVerifications|challengesThisInterval|challenges|seals)(?:\+\+| \+= [^;]+);/g;

interface Site {
  id: string;
  file: string;
  line: number;
  at: number;
  from: string;
  to: string;
  text: string;
  kind: 'flip' | 'named' | 'arithmetic';
}

/** The line with its strings and comments blanked, the same length, so offsets stay true. */
function codeOf(line: string): string {
  let out = '';
  let quote: string | null = null;
  for (let i = 0; i < line.length; i++) {
    const c = line[i]!;
    if (quote !== null) {
      if (c === '\\') {
        out += '  ';
        i++;
        continue;
      }
      if (c === quote) {
        quote = null;
        out += c;
        continue;
      }
      out += ' ';
      continue;
    }
    if (c === "'" || c === '"' || c === '`') {
      quote = c;
      out += c;
      continue;
    }
    if (c === '/' && line[i + 1] === '/') return out + ' '.repeat(line.length - i);
    out += c;
  }
  return out;
}

function isTypeLine(trimmed: string): boolean {
  return /^(export )?(type|interface) /.test(trimmed) || trimmed.startsWith('| ') || /^(readonly )?[a-zA-Z0-9_]+\??: [^=]*;$/.test(trimmed);
}

function sitesOf(file: string): Site[] {
  const src = readFileSync(join(repo, 'ts', file), 'utf8');
  const out: Site[] = [];
  const counts = new Map<string, number>();
  let offset = 0;
  let inBlock = false;
  src.split('\n').forEach((line, index) => {
    const trimmed = line.trim();
    const blockStart = trimmed.startsWith('/*');
    if (blockStart) inBlock = true;
    if (!inBlock && !isTypeLine(trimmed)) {
      const code = codeOf(line);
      const site = (op: string, at: number, from: string, to: string): void => {
        const key = `${file}|${op}|${trimmed}`;
        const n = counts.get(key) ?? 0;
        counts.set(key, n + 1);
        out.push({ id: `${key}|${n}`, file, line: index + 1, at: offset + at, from, to, text: trimmed, kind: NAMED_OPS.has(op) ? 'named' : op === '+' || op === '-' ? 'arithmetic' : 'flip' });
      };
      for (const m of line.matchAll(REASON)) {
        if (code[m.index] === ' ') continue; // inside a comment or a string
        const name = (m[1] ?? m[2])!;
        site('reason', m.index, m[0], m[0].replace(name, name === 'internal' ? 'malformed' : 'internal'));
      }
      const counted: [number, number][] = [];
      for (const m of code.matchAll(COUNT)) {
        site('count', m.index, m[0], ';');
        counted.push([m.index, m.index + m[0].length]);
      }
      if (!trimmed.startsWith('for (')) {
        for (const m of code.matchAll(MOVE)) {
          if (counted.some(([a, b]) => m.index >= a && m.index < b)) continue;
          if (counted.some(([a, b]) => a >= m.index && a < m.index + m[0].length)) continue;
          site('move', m.index, m[0], ';');
        }
      }
      for (const m of line.matchAll(CLOSE)) {
        if (code[m.index] === ' ') continue;
        const name = m[1]!;
        site('close', m.index, m[0], m[0].replace(name, name === 'closed' ? 'inactivity' : 'closed'));
      }
      for (const m of code.matchAll(WHICH)) site('which', m.index, m[0], `which: ${(Number(m[1]) + 1) % 5}`);
      for (const m of line.matchAll(THROWN)) {
        if (code[m.index] === ' ') continue;
        site('code', m.index, m[0], m[0].replace(`'${m[1]!}'`, "'zz_renamed'"));
      }
      for (const m of line.matchAll(CONFIG_REASON)) {
        if (code[m.index] === ' ') continue;
        const at = m[0].lastIndexOf(`'${m[1]!}'`);
        site('config', m.index + at, `'${m[1]!}'`, "'zz_renamed'");
      }
      for (const m of line.matchAll(CAUSE)) {
        if (code[m.index] === ' ') continue;
        const name = (m[1] ?? m[2])!;
        site('cause', m.index, m[0], m[0].replace(`'${name}'`, name === 'truncated' ? "'kind'" : "'truncated'"));
      }
      if (!/^(import|export \{|export \*)/.test(trimmed)) {
        for (const [from, to] of ARITHMETIC) {
          for (let at = code.indexOf(from); at >= 0; at = code.indexOf(from, at + 1)) site(from.trim(), at, from, to);
        }
      }
      for (const [from, to] of FLIPS) {
        for (let at = code.indexOf(from); at >= 0; at = code.indexOf(from, at + 1)) {
          // An arrow, or a generic's closing bracket in a signature, is not a comparison.
          if (from === ' > ' && code[at + 3] === '=' && code[at + 4] === '>') continue;
          const key = `${file}|${from.trim()}|${trimmed}`;
          const n = counts.get(key) ?? 0;
          counts.set(key, n + 1);
          out.push({ id: `${key}|${n}`, file, line: index + 1, at: offset + at, from, to, text: trimmed, kind: 'flip' });
        }
      }
    }
    if (inBlock && trimmed.endsWith('*/')) inBlock = false;
    offset += line.length + 1;
  });
  return out;
}

/** The C lens's hand-made mutants that a flip cannot express: constants, removed statements. */
const CURATED: { id: string; file: string; from: string; to: string }[] = JSON.parse(readFileSync(join(repo, 'tools/ci/v2-mutants-curated.json'), 'utf8')) as { id: string; file: string; from: string; to: string }[];

interface Annotations {
  note: string;
  equivalent: Record<string, string>;
}

// The lane's control: a mutant that cannot parse must fail the lane, under `syntax`.
if (process.env['V2_MUTANTS_SYNTAX_PLANT'] === '1') CURATED.push({ id: 'syntax plant', file: 'src/net/breaker.ts', from: 'export const TRIP_BAD = 10;', to: 'export const TRIP_BAD = = 10;' });

// The lane's flake control: three mutants that only add a comment, and a planted test that fails while
// it sees one. `flake plant: once` fails once in the together pass and must read as a flake and survive;
// `flake plant: every time` fails every time there and must read as a kill; `flake plant: first pass`,
// in a file MODULES does not sweep, fails once in the first pass, where the plant is the last
// first-choice file, and must read as a flake and survive. The two survivors are annotated here, as
// equivalent by construction. The plant passes on the unmutated tree, so the sweep's first run is unchanged.
const FLAKE_PLANT = process.env['V2_MUTANTS_FLAKE_PLANT'] === '1';
const PLANT_TEST = 'test/v2/flake-plant.test.ts';
const PLANT_SURVIVORS = ['flake plant: once', 'flake plant: first pass'];
if (FLAKE_PLANT) {
  for (const id of ['flake plant: once', 'flake plant: every time']) CURATED.push({ id, file: 'src/net/breaker.ts', from: 'export const TRIP_BAD = 10;', to: `export const TRIP_BAD = 10; // ${id}` });
  CURATED.push({ id: 'flake plant: first pass', file: 'src/security/wipe.ts', from: 'export const WIPE_SITES = [', to: 'export const WIPE_SITES = [ // flake plant: first pass' });
}

if (typeof vm.SourceTextModule !== 'function') {
  console.log('v2-mutants: FAIL (run with --experimental-vm-modules: a mutant must be parsed before it runs)');
  process.exit(1);
}

const args = process.argv.slice(2);
const flag = (name: string): string | undefined => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
};
const only = flag('--only');
const writeSurvivors = flag('--write-survivors');
const writeKills = flag('--write-kills');
const onlyIdsFile = flag('--only-ids');
const onlyIds = onlyIdsFile === undefined ? null : new Set(JSON.parse(readFileSync(onlyIdsFile, 'utf8')) as string[]);
const narrowed = only !== undefined || onlyIds !== null;
const chosen = (id: string): boolean => (only === undefined || id.includes(only)) && (onlyIds === null || onlyIds.has(id));

const sites = Object.keys(MODULES).flatMap(sitesOf);
if (args.includes('--list')) {
  for (const s of sites) console.log(`${s.file}:${s.line} ${s.from.trim()} -> ${s.to.trim()} | ${s.text}`);
  console.log(`sites=${sites.length} curated=${CURATED.length} modules=${Object.keys(MODULES).length}`);
  process.exit(0);
}

if (args.includes('--parse-only')) {
  const bad: string[] = [];
  for (const m of sites) {
    const src = readFileSync(join(repo, 'ts', m.file), 'utf8');
    if (!parses(src.slice(0, m.at) + m.to + src.slice(m.at + m.from.length))) bad.push(m.id);
  }
  for (const c of CURATED) {
    const src = readFileSync(join(repo, 'ts', c.file), 'utf8');
    if (!parses(src.replace(c.from, () => c.to))) bad.push(c.id);
  }
  for (const id of bad) console.log(`  syntax: ${id}`);
  console.log(`parse-only: ${sites.length + CURATED.length} mutants, ${bad.length} do not parse`);
  process.exit(bad.length === 0 ? 0 : 1);
}

const fail = (why: string): never => {
  console.log(`v2-mutants: FAIL (${why})`);
  process.exit(1);
};
const flips = sites.filter((s) => s.kind === 'flip').length;
const arithmetic = sites.filter((s) => s.kind === 'arithmetic').length;
const named = sites.length - flips - arithmetic;
if (!narrowed && flips < MIN_FLIPS) fail(`read ${flips} flip sites, under the floor of ${MIN_FLIPS}`);
if (!narrowed && named < MIN_NAMED) fail(`read ${named} named sites, under the floor of ${MIN_NAMED}`);
if (!narrowed && arithmetic < MIN_ARITHMETIC) fail(`read ${arithmetic} arithmetic sites, under the floor of ${MIN_ARITHMETIC}`);
const filesIn = (dir: string): string[] =>
  readdirSync(join(repo, 'ts', dir), { withFileTypes: true }).flatMap((e) => {
    const path = `${dir}/${e.name}`;
    if (e.isDirectory()) return filesIn(path);
    return e.name.endsWith('.ts') ? [path] : [];
  });
const onDisk = ['src/v2.ts', ...['src/net', 'src/security', 'src/lockstep', 'src/replication'].flatMap(filesIn)];
const unswept = onDisk.filter((f) => MODULES[f] === undefined && NOT_SWEPT[f] === undefined);
if (unswept.length > 0) fail(`a file neither swept nor classified: ${unswept.join(', ')}`);
const staleModules = [...Object.keys(MODULES).filter((f) => !existsSync(join(repo, 'ts', f))), ...Object.keys(NOT_SWEPT).filter((f) => !onDisk.includes(f))];
if (staleModules.length > 0) fail(`a listed module that does not exist: ${staleModules.join(', ')}`);
const testsOnDisk = filesIn('test/v2').filter((f) => f.endsWith('.test.ts'));
const listedTests = new Set(Object.values(MODULES).flat());
const unrun = testsOnDisk.filter((f) => !listedTests.has(f) && NOT_RUN[f] === undefined);
if (unrun.length > 0) fail(`a v2 test in no module's list and not in NOT_RUN: ${unrun.join(', ')}`);
const badNotRun = Object.keys(NOT_RUN).filter((f) => !testsOnDisk.includes(f) || listedTests.has(f) || NOT_RUN[f]!.trim() === '');
if (badNotRun.length > 0) fail(`a NOT_RUN entry that is gone, also listed, or has no reason: ${badNotRun.join(', ')}`);
// A golden test told to write its record compares a mutant's output with itself and kills nothing, and
// every test run inherits this environment.
const writing = Object.keys(process.env).filter((k) => /^NETCORE_\w*_WRITE$/.test(k));
if (writing.length > 0) fail(`a golden-record write switch is set, so those tests would pass any mutant: ${writing.sort().join(', ')}`);

// A private copy: the sweep never writes the working tree, so it can run beside other work.
const work = mkdtempSync(join(process.env['V2_MUTANTS_TMP'] ?? tmpdir(), 'v2-mutants-'));
const ts = join(work, 'ts');
for (const dir of ['src', 'test', 'examples']) cpSync(join(repo, 'ts', dir), join(ts, dir), { recursive: true });
cpSync(join(repo, 'ts/package.json'), join(ts, 'package.json'));
// The data the tests read from outside ts/: a file missing here fails the unmutated run, by name.
const DATA = [
  'docs/m1/c6-scenarios.json',
  'docs/m2/c6v2-scenarios.json',
  'crates/netcore-proto/tests/floor_trace/vectors.txt',
  'crates/netcore-proto/tests/floor_trace/vectors-one.txt',
  'vectors/v2/lockstep_commit_v2.jsonl',
  'vectors/v2/lockstep_resync_v2.jsonl',
];
for (const f of DATA) {
  mkdirSync(dirname(join(work, f)), { recursive: true });
  cpSync(join(repo, f), join(work, f));
}

if (FLAKE_PLANT) {
  writeFileSync(
    join(ts, PLANT_TEST),
    [
      "import { test } from 'node:test';",
      "import { existsSync, readFileSync, writeFileSync } from 'node:fs';",
      "const src = ['../../src/net/breaker.ts', '../../src/security/wipe.ts'].map((f) => readFileSync(new URL(f, import.meta.url), 'utf8')).join('');",
      "test('the flake plant', () => {",
      "  if (src.includes('// flake plant: every time')) throw new Error('the flake plant fails every time');",
      "  for (const [mark, name] of [['// flake plant: once', 'once'], ['// flake plant: first pass', 'first-pass']]) {",
      "    const failed = new URL(`../../flake-plant-${name}.failed`, import.meta.url);",
      "    if (src.includes(mark) && !existsSync(failed)) {",
      "      writeFileSync(failed, '');",
      "      throw new Error(`the flake plant fails once: ${mark}`);",
      '    }',
      '  }',
      '});',
      '',
    ].join('\n'),
  );
  OUTSIDE_MODULES.push(PLANT_TEST);
}

function deathOf(r: ReturnType<typeof spawnSync>): Death {
  // A run that could not start, or overran its output buffer, noticed nothing: it must not read as a kill.
  const code = (r.error as NodeJS.ErrnoException | undefined)?.code;
  if (r.error !== undefined && code !== 'ETIMEDOUT') {
    rmSync(work, { recursive: true, force: true });
    fail(`a test run failed to run: ${code ?? r.error.message}`);
  }
  return r.error !== undefined || r.signal !== null ? 'timeout' : 'assertion';
}

const REPORTER = pathToFileURL(join(repo, 'tools/ci/v2-mutants-reporter.ts')).href;
// Under an outer `node --test`, NODE_TEST_CONTEXT makes a runner report to it and exit 0 whatever failed.
const TEST_ENV = { ...process.env };
delete TEST_ENV['NODE_TEST_CONTEXT'];

/** Runs test files, one at a time or two at a time. Null: they all passed. */
function runTests(files: readonly string[], together: boolean): Failed | null {
  const r = spawnSync(process.execPath, ['--test', ...(together ? ['--test-concurrency=2'] : []), `--test-reporter=${REPORTER}`, ...files], {
    cwd: ts,
    env: TEST_ENV,
    timeout: together ? 300_000 : 120_000,
    stdio: 'pipe',
    encoding: 'utf8',
    maxBuffer: 1 << 26,
  });
  if (r.status === 0) return null;
  return { death: deathOf(r), ...failuresOf(r.stdout ?? '', files) };
}

/**
 * Whether a source parses, by the same steps node takes: strip the types, then parse as a module. A
 * mutant that does not parse is never run: a failing import would pass for a kill (W12-R3-1).
 */
function parses(source: string): boolean {
  try {
    new vm.SourceTextModule(stripTypeScriptTypes(source));
    return true;
  } catch {
    return false;
  }
}

/** Runs test files together, two at a time. Null: they all passed. */
function runTogether(files: readonly string[]): Failed | null {
  const present = files.filter((f) => existsSync(join(ts, f)));
  if (present.length === 0) return null;
  return runTests(present, true);
}

/** The first test file that fails alone and how, or null. */
function run(files: readonly string[]): Hit | null {
  for (const f of files) {
    if (!existsSync(join(ts, f))) continue;
    const t0 = Date.now();
    const r = runTests([f], false);
    if (r !== null) return { file: f, test: r.failures[0]?.test ?? null, death: r.death, ms: Date.now() - t0 };
  }
  return null;
}

const where = (f: { file: string | null; test: string | null }): string => (f.file === null ? 'no file named' : f.test === null ? f.file : `${f.file} › ${f.test}`);

// The lane's control: a blinded sweep, with these tests removed, must report its survivors.
const dropped = (process.env['V2_MUTANTS_DROP_TESTS'] ?? '').split(',').filter((t) => t !== '');
for (const t of dropped) rmSync(join(ts, t), { force: true });

const everyTest = [...new Set([...Object.values(MODULES).flat(), ...OUTSIDE_MODULES])];
const base = run(everyTest);
if (base !== null) {
  rmSync(work, { recursive: true, force: true });
  fail(`the unmutated tree fails ${where(base)}: ${base.death}`);
}

const annotations = JSON.parse(readFileSync(join(repo, 'tools/ci/v2-mutants-equivalent.json'), 'utf8')) as Annotations;
if (FLAKE_PLANT) for (const id of PLANT_SURVIVORS) annotations.equivalent[id] = 'a comment added: equivalent by construction';
let killed = 0;
const survivors: string[] = [];
const deaths: Record<Death, string[]> = { assertion: [], timeout: [] };
const unparsable: string[] = [];
const killers = new Map<string, Killer>();
/** A mutant's failures that did not repeat when rechecked, by pass. */
const flakes = new Map<string, Flake[]>();
let rechecked = 0;
let unnamed = 0;
let recheckMs = 0;
let firstKillMs = 0;
const started = Date.now();

function printFlake(id: string, { pass, failed }: Flake): void {
  const what = failed.failures.length > 0 ? failed.failures.map(where).join('; ') : 'no file named';
  const more = failed.unmatched > 0 ? `, and ${failed.unmatched} failure line(s) naming no file of the run` : '';
  console.log(`  flake: ${id} (${pass} pass: ${failed.death}, ${what}${more}; not repeated when rechecked, so not a kill)`);
}

const runners = { alone: run, together: runTogether, now: () => Date.now() };

/** Runs a mutant's tests, in the tree as it is now, by the flake rule: its killer, or null for a survivor. */
function verdictOf(first: readonly string[], id: string): Killer | null {
  const d = decide(first, everyTest.filter((t) => !first.includes(t)), annotations.equivalent[id] !== undefined, runners);
  rechecked += d.rechecked;
  unnamed += d.unnamed;
  recheckMs += d.recheckMs;
  firstKillMs += d.firstKillMs;
  if (d.flakes.length > 0) flakes.set(id, d.flakes);
  for (const f of d.flakes) printFlake(id, f);
  return d.killer;
}

function trial(file: string, mutate: (src: string) => string, id: string): void {
  const path = join(ts, file);
  const src = readFileSync(path, 'utf8');
  const mutated = mutate(src);
  if (!parses(mutated)) {
    unparsable.push(id);
    console.log(`  syntax: ${id}`);
    return;
  }
  writeFileSync(path, mutated);
  try {
    const killer = verdictOf(MODULES[file] ?? OUTSIDE_MODULES, id);
    if (killer === null) survivors.push(id);
    else {
      killed++;
      killers.set(id, killer);
      deaths[killer.death].push(id);
      if (killer.death === 'timeout') console.log(`  timeout: ${id} (${where(killer)}, ${killer.pass} pass, confirmed ${killer.confirmed})`);
    }
  } finally {
    writeFileSync(path, src);
  }
}

let done = 0;
const selected = sites.filter((s) => chosen(s.id));
for (const s of selected) {
  trial(s.file, (src) => src.slice(0, s.at) + s.to + src.slice(s.at + s.from.length), s.id);
  if (++done % 25 === 0) console.log(`  ${done}/${selected.length} killed=${killed} survived=${survivors.length} ${Math.round((Date.now() - started) / 1000)} s`);
}
const curated = CURATED.filter((c) => chosen(c.id));
const notFound: string[] = [];
for (const c of curated) {
  const text = readFileSync(join(ts, c.file), 'utf8');
  if (!text.includes(c.from)) {
    notFound.push(c.id);
    continue;
  }
  trial(c.file, (src) => src.replace(c.from, () => c.to), c.id);
}
rmSync(work, { recursive: true, force: true });

if (writeSurvivors !== undefined) writeFileSync(writeSurvivors, `${JSON.stringify(survivors, null, 1)}\n`);
if (writeKills !== undefined) writeFileSync(writeKills, `${JSON.stringify({ killed: Object.fromEntries(killers), flaky: Object.fromEntries(flakes) }, null, 1)}\n`);

const known = new Set([...sites.map((s) => s.id), ...CURATED.map((c) => c.id)]);
const unexplained = survivors.filter((id) => annotations.equivalent[id] === undefined);
const stale = !narrowed ? Object.keys(annotations.equivalent).filter((id) => !survivors.includes(id)) : [];
const gone = Object.keys(annotations.equivalent).filter((id) => !known.has(id));
for (const id of unexplained) console.log(`  survived, unexplained: ${id}`);
// A kill of an annotated id names its killer, in a narrowed run too, where it is not counted as stale.
for (const [id, k] of killers) if (annotations.equivalent[id] !== undefined) console.log(`  annotated, but killed: ${id} (${where(k)}, ${k.pass} pass, ${k.death}, confirmed ${k.confirmed})`);
for (const id of stale) {
  if (!known.has(id)) console.log(`  annotated, but gone: ${id}`);
  else if (!killers.has(id)) console.log(`  annotated, but not run to a verdict: ${id}`);
}
for (const id of notFound) console.log(`  curated mutant's anchor is gone: ${id}`);
const total = selected.length + curated.length;
const s = (ms: number): number => Math.round(ms / 1000);
const counts = `mutants=${total} (sites=${selected.length} curated=${curated.length}) killed=${killed} (assertion=${deaths.assertion.length} timeout=${deaths.timeout.length} syntax=${unparsable.length}) survived=${survivors.length} equivalent=${survivors.length - unexplained.length} flaky=${flakes.size} rechecked=${rechecked} unnamed=${unnamed} modules=${Object.keys(MODULES).length} wall=${s(Date.now() - started)}s recheck_wall=${s(recheckMs)}s first_kill_wall=${s(firstKillMs)}s`;
if (unparsable.length > 0 || unexplained.length > 0 || stale.length > 0 || notFound.length > 0 || (!narrowed && gone.length > 0)) fail(`${counts} unexplained=${unexplained.length} stale=${stale.length} anchors_gone=${notFound.length}`);
console.log(`v2-mutants: OK ${counts}`);
