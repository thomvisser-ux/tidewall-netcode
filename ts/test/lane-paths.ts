// What the v2 mutant lane depends on (W12-R3-7): the import closure of its modules and tests, the data
// they read, and the lane's own files. .github/workflows/v2-mutants.yml lists exactly this, because a
// firing costs over 2 hours: ts/test/lane-paths.test.ts fails when they differ.
//
// Usage: node ts/test/lane-paths.ts prints the list, for the workflow.

import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join, posix } from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO = join(dirname(fileURLToPath(import.meta.url)), '..', '..');

/** Paths from the repo root, with `/`. Always there, whatever the sources import. */
const LANE = ['tools/ci/v2-mutants*', '.github/workflows/v2-mutants.yml', 'ts/package.json', 'docs/m1/c6-scenarios.json', 'docs/m2/c6v2-scenarios.json'];

/** The sources the lane names: its modules, their tests, the hand-made mutants' files. */
export function laneRoots(lane: string, curated: readonly { file: string }[]): string[] {
  const start = lane.indexOf('const MODULES');
  const end = lane.indexOf('const FLIPS');
  const outside = /const OUTSIDE_MODULES = \[[^\]]*\]/.exec(lane);
  if (start < 0 || end < start || outside === null) throw new Error('v2-mutants.ts: its lists have moved');
  const named = [...`${lane.slice(start, end)}${outside[0]}`.matchAll(/'((?:src|test)\/[\w/.-]+\.ts)'/g)].map((m) => m[1]!);
  return [...new Set([...named, ...curated.map((c) => c.file)])].map((f) => `ts/${f}`);
}

/** How the lane's test lists disagree with the v2 test files on disk; every list empty is agreement. */
export interface TestListing {
  /** On disk, in no MODULES list and not in NOT_RUN: never run against a mutant. */
  unlisted: string[];
  /** In NOT_RUN, but not on disk. */
  gone: string[];
  /** In NOT_RUN and in a MODULES list. */
  both: string[];
  /** In NOT_RUN with no reason, or with one this reader cannot read as a plain string. */
  unreasoned: string[];
}

/**
 * Holds tools/ci/v2-mutants.ts's MODULES and NOT_RUN against `onDisk`, the `test/v2/...` test files.
 * The sweep checks the same at its start, from the objects; this reads the source, so it runs in the
 * pre-push gate rather than two hours into a CI run.
 */
export function testListing(source: string, onDisk: readonly string[]): TestListing {
  const lane = source.replaceAll('\r\n', '\n');
  // MODULES only, as the sweep checks: OUTSIDE_MODULES is for the curated mutants outside it.
  const modulesStart = lane.indexOf('const MODULES');
  const modulesEnd = lane.indexOf('const FLIPS');
  if (modulesStart < 0 || modulesEnd < modulesStart) throw new Error('v2-mutants.ts: its lists have moved');
  const listed = new Set([...lane.slice(modulesStart, modulesEnd).matchAll(/'(test\/v2\/[\w/.-]+\.test\.ts)'/g)].map((m) => m[1]!));
  const start = lane.indexOf('const NOT_RUN');
  const end = start < 0 ? -1 : lane.indexOf('\n};\n', start);
  if (start < 0 || end < 0) throw new Error('v2-mutants.ts: NOT_RUN has moved');
  const block = lane.slice(start, end);
  const keys = [...block.matchAll(/^\s*'(test\/[^']+)':/gm)].map((m) => m[1]!);
  const reasoned = new Set([...block.matchAll(/^\s*'(test\/[^']+)': '([^'\n]*[^\s'][^'\n]*)',$/gm)].map((m) => m[1]!));
  return {
    unlisted: onDisk.filter((f) => !listed.has(f) && !keys.includes(f)),
    gone: keys.filter((f) => !onDisk.includes(f)),
    both: keys.filter((f) => listed.has(f)),
    unreasoned: keys.filter((f) => !reasoned.has(f)),
  };
}

/** tools/ci/v2-mutants.ts's DATA: what its private copy takes from outside ts/, sorted. */
export function laneData(source: string): string[] {
  const block = /const DATA = \[\n((?:\s+'[^']+',\n)+)\];/.exec(source.replaceAll('\r\n', '\n'));
  if (block === null) throw new Error('v2-mutants.ts: DATA has moved');
  return [...block[1]!.matchAll(/'([^']+)'/g)].map((m) => m[1]!).sort();
}

/** What the lane's closure reaches outside ts/ and its own files: what DATA must copy. */
export function dataInClosure(paths: readonly string[]): string[] {
  return paths.filter((p) => !p.startsWith('ts/') && !p.startsWith('tools/') && !p.startsWith('.github/')).sort();
}

/** The `test/v2/...` test files on disk, at any depth. */
export function v2TestsOnDisk(dir = join(REPO, 'ts', 'test', 'v2'), prefix = 'test/v2'): string[] {
  return readdirSync(dir, { withFileTypes: true })
    .flatMap((e) => (e.isDirectory() ? v2TestsOnDisk(join(dir, e.name), `${prefix}/${e.name}`) : e.name.endsWith('.test.ts') ? [`${prefix}/${e.name}`] : []))
    .sort();
}

/** What a source refers to, relative to itself: an import, or a `new URL('...', import.meta.url)`. */
function references(source: string): string[] {
  const out: string[] = [];
  for (const m of source.matchAll(/\bfrom '(\.[^']+)'|\bimport '(\.[^']+)'|\bimport\('(\.[^']+)'\)|\bnew URL\('(\.[^']+)', (?:import\.meta\.url|here)\)/g)) out.push((m[1] ?? m[2] ?? m[3] ?? m[4])!);
  return out;
}

/** Every file reachable from `roots`, by `read` (null: no such file, or a directory). */
export function closure(roots: readonly string[], read: (path: string) => string | null): { files: string[]; missing: string[] } {
  const seen = new Set<string>();
  const missing = new Set<string>();
  const stack = [...roots];
  while (stack.length > 0) {
    const path = stack.pop()!;
    if (seen.has(path)) continue;
    const source = read(path);
    if (source === null) {
      missing.add(path);
      continue;
    }
    seen.add(path);
    if (path.endsWith('.ts')) for (const r of references(source)) if (!r.endsWith('/')) stack.push(posix.normalize(posix.join(posix.dirname(path), r)));
  }
  return { files: [...seen].sort(), missing: [...missing].sort() };
}

export function readFromRepo(path: string): string | null {
  const full = join(REPO, path);
  return existsSync(full) ? readFileSync(full, 'utf8') : null;
}

/** What the workflow's `paths` must be, sorted. */
export function lanePaths(read: (path: string) => string | null = readFromRepo): string[] {
  const curated = JSON.parse(read('tools/ci/v2-mutants-curated.json')!) as { file: string }[];
  const { files, missing } = closure(laneRoots(read('tools/ci/v2-mutants.ts')!, curated), read);
  if (missing.length > 0) throw new Error(`the lane refers to files that do not exist: ${missing.join(', ')}`);
  return [...new Set([...LANE, ...files])].sort();
}

if (process.argv[1] === fileURLToPath(import.meta.url)) for (const p of lanePaths()) console.log(p);
