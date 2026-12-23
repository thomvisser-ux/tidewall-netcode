// The v2 mutant sweep's flake decisions, kept free of I/O so tools/ci/v2-mutants-recheck.test.ts can
// hold them: what a failing run's reporter lines name, and which files a together-pass failure
// rechecks alone. tools/ci/v2-mutants.ts runs the tests; tools/ci/v2-mutants-reporter.ts prints the lines.

/** How a test run noticed a mutant: its assertions failed, or it was killed at the timeout: slow, or a hang. */
export type Death = 'assertion' | 'timeout';

/** A failing test file, relative to ts/, and the first failing test in it, when the reporter saw one. */
export interface Failure {
  file: string;
  test: string | null;
}

/**
 * A failed run: how, every file the reporter saw fail, in order, and how many of its failure lines
 * named no file of the run (a line that does not parse, or a path that matches none of its files).
 */
export interface Failed {
  death: Death;
  failures: Failure[];
  unmatched: number;
}

/** The reporter's line prefix, followed by `{"file":<absolute path or null>,"test":<name>,"leaf":<bool>}`. */
export const FAIL_LINE = 'v2-mutants-fail ';

/**
 * The failing files of a run, from the reporter's lines. A path is matched to the run's own file list
 * by its suffix: the reporter's absolute path can spell the temp directory differently (case, a short
 * name). A test named after the failing file itself is a file that died outside a test. A line that
 * names no file of the run is counted, never dropped: the recheck then widens to every file.
 */
export function failuresOf(stdout: string, files: readonly string[]): { failures: Failure[]; unmatched: number } {
  const failures: Failure[] = [];
  let unmatched = 0;
  for (const line of stdout.split('\n')) {
    if (!line.startsWith(FAIL_LINE)) continue;
    let seen: { file?: unknown; test?: unknown; leaf?: unknown };
    try {
      seen = JSON.parse(line.slice(FAIL_LINE.length)) as typeof seen;
    } catch {
      unmatched++;
      continue;
    }
    const path = typeof seen.file === 'string' ? seen.file.replaceAll('\\', '/').toLowerCase() : null;
    const file = path === null ? undefined : files.find((f) => path === f.toLowerCase() || path.endsWith(`/${f.toLowerCase()}`));
    if (file === undefined) {
      unmatched++;
      continue;
    }
    const test = seen.leaf === true && typeof seen.test === 'string' ? seen.test : null;
    const named = failures.find((f) => f.file === file);
    if (named === undefined) failures.push({ file, test });
    else if (named.test === null) named.test = test;
  }
  return { failures, unmatched };
}

/**
 * Which files a together-pass failure rechecks, each alone: the files it named, or every file of the
 * pass (`rest`) when it timed out (a run killed at its timeout names at most the files that failed
 * before the kill, never the file still running) or when it named no file, or not every failure line.
 */
export function recheckSet(failed: Failed, rest: readonly string[]): { files: readonly string[]; wide: 'timeout' | 'unnamed' | null } {
  if (failed.death === 'timeout') return { files: rest, wide: 'timeout' };
  if (failed.failures.length === 0 || failed.unmatched > 0) return { files: rest, wide: 'unnamed' };
  return { files: failed.failures.map((f) => f.file), wide: null };
}

/** A failing run of one file alone: the file, its first failing test if named, how, and how long it took. */
export interface Hit {
  file: string;
  test: string | null;
  death: Death;
  ms: number;
}

/**
 * What killed a mutant, and how the kill was confirmed: `alone`, its file failed again alone;
 * `together`, the together pass failed again, though each of its files passed alone (no file then,
 * unless the second run named one); `unchecked`, a first-pass kill of an unannotated mutant.
 */
export interface Killer {
  file: string | null;
  test: string | null;
  death: Death;
  pass: 'first' | 'together';
  confirmed: 'alone' | 'together' | 'unchecked';
  ms: number;
}

/** A failure that did not repeat when rechecked. */
export interface Flake {
  pass: 'first' | 'together';
  failed: Failed;
}

/** One mutant's verdict: its killer, or null for a survivor, with its flakes and its recheck counts. */
export interface Decision {
  killer: Killer | null;
  flakes: Flake[];
  rechecked: number;
  unnamed: number;
  recheckMs: number;
  firstKillMs: number;
}

/**
 * How the sweep runs tests against the mutated tree: `alone` runs files one at a time and returns the
 * first that fails; `together` runs them two at a time.
 */
export interface Runners {
  alone(files: readonly string[]): Hit | null;
  together(files: readonly string[]): Failed | null;
  now(): number;
}

/**
 * The flake rule, for one mutant (tools/ci/v2-mutants.ts's header states it):
 * - First pass, its first-choice files alone. A failure kills an unannotated mutant at once. For an
 *   annotated id the file runs alone again: a second failure kills, else it is a flake and the first
 *   pass goes on from the next file.
 * - Together pass, every other file. A failure is rechecked: recheckSet's files, each alone; a file that
 *   fails again kills. Otherwise the together pass runs once more: any failure kills (a mutant can fail
 *   only under load, or overrun the pass and no single file), and a pass makes it a flake.
 */
export function decide(first: readonly string[], rest: readonly string[], annotated: boolean, r: Runners): Decision {
  const d: Decision = { killer: null, flakes: [], rechecked: 0, unnamed: 0, recheckMs: 0, firstKillMs: 0 };
  for (let from = 0; from < first.length; ) {
    const solo = r.alone(first.slice(from));
    if (solo === null) break;
    if (!annotated) {
      // What a recheck of every such kill would cost: its failing run again.
      d.firstKillMs += solo.ms;
      d.killer = { ...solo, pass: 'first', confirmed: 'unchecked' };
      return d;
    }
    const t0 = r.now();
    d.rechecked++;
    const again = r.alone([solo.file]);
    d.recheckMs += r.now() - t0;
    if (again !== null) {
      d.killer = { ...again, pass: 'first', confirmed: 'alone' };
      return d;
    }
    d.flakes.push({ pass: 'first', failed: { death: solo.death, failures: [{ file: solo.file, test: solo.test }], unmatched: 0 } });
    // Past the flaky file, by its place in what was run, so a repeated name cannot step back.
    from += first.slice(from).indexOf(solo.file) + 1;
  }
  const together = r.together(rest);
  if (together === null) return d;
  const t1 = r.now();
  d.rechecked++;
  const { files, wide } = recheckSet(together, rest);
  if (wide === 'unnamed') d.unnamed++;
  const again = r.alone(files);
  if (again !== null) d.killer = { ...again, pass: 'together', confirmed: 'alone' };
  else {
    const twice = r.together(rest);
    if (twice !== null) {
      const named = twice.failures[0];
      d.killer = { file: named?.file ?? null, test: named?.test ?? null, death: twice.death, pass: 'together', confirmed: 'together', ms: r.now() - t1 };
    } else d.flakes.push({ pass: 'together', failed: together });
  }
  d.recheckMs += r.now() - t1;
  return d;
}
