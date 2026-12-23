import { spawnSync } from 'node:child_process';
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { GeneratorError } from './record.ts';
import { TS_ROOT } from './generate.ts';

/**
 * The C8 coverage bar (SPEC M1 exit 1, owned by WP7): 100% branch coverage, over the vector
 * generator's run, of the conformance-relevant code of the listed TS modules. Measured with Node's
 * built-in V8 coverage (NODE_V8_COVERAGE), no third-party tool.
 *
 * A branch is a V8 block-coverage range, as Node's own coverage reporter counts them: every range
 * of every function in scope, the function's own range included; it is covered when its count is
 * above zero. The scope (coverage-scope.json) names whole modules, with any non-conformance code
 * excluded by name and reason, and, for the receive paths, the functions that hold them. An
 * in-scope range left uncovered must be on one of the two allowlists, each entry with its reason:
 * coverage-allow-policy.json (local-policy steps and timers, C8's named class, covered by the WP-T
 * regression tests) and coverage-allow-unreachable.json (reviewed unreachable branches). The gate
 * also fails on a scope anchor that matches no function or more than one, a module the run never
 * loaded, and an allowlist entry whose anchor text does not name exactly one uncovered range (entries
 * are keyed by anchor text, not by line, so editing an allowlisted file elsewhere moves nothing).
 * Every such failure is a CoverageProblem with an enumerated code.
 *
 * The digest worker threads only re-run kernels the main thread's fx rows already cover, so the
 * gate reads the main thread's coverage alone.
 */

interface V8Range {
  startOffset: number;
  endOffset: number;
  count: number;
}

interface V8Function {
  functionName: string;
  ranges: V8Range[];
  isBlockCoverage: boolean;
}

interface V8Script {
  url: string;
  functions: V8Function[];
}

interface ScopeModule {
  file: string;
  /** Whole module, less `exclude`; or only `functions`. */
  whole?: true;
  /**
   * Excluded from either kind of scope: a function by its anchor, a unique piece of source text (the
   * ranges inside it), or the text from one unique anchor up to (not including) another.
   */
  exclude?: ({ function: string; reason: string } | { text: string; reason: string } | { from: string; to: string; reason: string })[];
  functions?: string[];
  reason?: string;
}

/**
 * One allowlisted branch, keyed by anchor text rather than by line, so an edit elsewhere in the file
 * cannot break it. The anchor is a piece of the file's source that occurs exactly once in it, matched
 * with every run of whitespace standing for any run of whitespace (so it may span lines and survives
 * re-indentation); the branch it names is the one uncovered in-scope range whose first non-blank
 * character lies inside the match. An anchor that matches nothing or more than once, or that holds no
 * uncovered branch or more than one, is a problem naming the entry: never a silent skip.
 */
interface AllowEntry {
  file: string;
  anchor: string;
  reason: string;
}

interface AllowList {
  class: string;
  description: string;
  entries: AllowEntry[];
}

const HERE = fileURLToPath(new URL('./', import.meta.url));
export const SCOPE_FILE = join(HERE, 'coverage-scope.json');
export const ALLOW_POLICY_FILE = join(HERE, 'coverage-allow-policy.json');
export const ALLOW_UNREACHABLE_FILE = join(HERE, 'coverage-allow-unreachable.json');

/** One uncovered in-scope branch. */
export interface Uncovered {
  file: string;
  line: number;
  column: number;
  snippet: string;
  key: string;
}

export interface ModuleReport {
  file: string;
  branches: number;
  covered: number;
  allowPolicy: number;
  allowUnreachable: number;
}

/** Why the gate refuses a scope or an allowlist: every problem is one of these. */
export type CoverageProblemCode =
  | 'module_not_loaded' // a scoped module the generator's run never loaded
  | 'scope_anchor_count' // a scope or exclusion function anchor matches no function or more than one
  | 'scope_empty' // a function scope whose anchors resolved to no function
  | 'exclusion_anchor_count' // an exclusion's text anchor does not occur exactly once
  | 'exclusion_inverted' // a from..to exclusion whose end precedes its start
  | 'exclusion_no_reason' // an exclusion without a reason
  | 'exclusion_stale' // an exclusion that holds no in-scope branch
  | 'allow_malformed' // an allowlist entry without a string file or a non-blank anchor
  | 'allow_no_reason' // an allowlist entry without a reason
  | 'allow_anchor_missing' // an allowlist anchor that occurs nowhere in its file
  | 'allow_anchor_ambiguous' // an allowlist anchor that occurs more than once in its file
  | 'allow_branch_ambiguous' // an allowlist anchor that holds more than one uncovered branch
  | 'allow_duplicate' // two allowlist entries name the same uncovered branch
  | 'allow_stale' // an allowlist anchor that holds no uncovered in-scope branch
  | 'allow_file_unmeasured'; // an allowlist entry for a file outside the scope or never loaded

export interface CoverageProblem {
  code: CoverageProblemCode;
  file: string;
  message: string;
}

export interface CoverageReport {
  modules: ModuleReport[];
  /** Uncovered in-scope branches on neither allowlist: the gate fails on any. */
  failures: Uncovered[];
  /** Scope or allowlist problems: the gate fails on any. */
  problems: CoverageProblem[];
}

/**
 * Every match of `anchor` in `src`, each as [start, end), with every whitespace run in the anchor
 * matching any whitespace run in the source.
 */
export function anchorMatches(src: string, anchor: string): [number, number][] {
  const parts = anchor.trim().split(/\s+/).filter((p) => p !== '');
  if (parts.length === 0) return [];
  const re = new RegExp(parts.map((p) => p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('\\s+'), 'g');
  return [...src.matchAll(re)].map((m) => [m.index, m.index + m[0].length]);
}

/** The offset of a range's first non-blank character (its end if it is all blank). */
function visibleStart(src: string, r: V8Range): number {
  for (let i = r.startOffset; i < r.endOffset; i++) if (!/\s/.test(src[i]!)) return i;
  return r.endOffset;
}

function lineCol(src: string, offset: number): { line: number; column: number } {
  let line = 1;
  let last = -1;
  for (let i = src.indexOf('\n'); i !== -1 && i < offset; i = src.indexOf('\n', i + 1)) {
    line++;
    last = i;
  }
  return { line, column: offset - last };
}

/** The first line of a range's text, whitespace collapsed, at most 80 characters. */
function snippetOf(src: string, r: V8Range): string {
  const text = src.slice(r.startOffset, r.endOffset).trim().split('\n')[0]!.replace(/\s+/g, ' ');
  return text.length > 80 ? text.slice(0, 80) : text;
}

const keyOf = (file: string, line: number, column: number): string => `${file}:${line}:${column}`;

/** Reads the main thread's coverage file from a NODE_V8_COVERAGE directory. */
export function readMainCoverage(dir: string): V8Script[] {
  const main = readdirSync(dir).filter((n) => /^coverage-\d+-\d+-0\.json$/.test(n));
  if (main.length !== 1) throw new GeneratorError('coverage', `expected one main-thread coverage file in ${dir}, found ${main.length}`);
  return (JSON.parse(readFileSync(join(dir, main[0]!), 'utf8')) as { result: V8Script[] }).result;
}

/** Reads a scoped module's source by its path under ts/. */
export type SourceReader = (file: string) => string;

const readTsSource: SourceReader = (file) => readFileSync(join(TS_ROOT, file), 'utf8');

/**
 * Applies the scope and allowlists to one run's coverage. `readSource` supplies each module's text
 * (the files under ts/ by default; the tests pass edited copies).
 */
export function evaluate(scripts: readonly V8Script[], scope: readonly ScopeModule[], allow: readonly AllowList[], readSource: SourceReader = readTsSource): CoverageReport {
  const problems: CoverageProblem[] = [];
  const failures: Uncovered[] = [];
  const modules: ModuleReport[] = [];
  const problem = (code: CoverageProblemCode, file: string, message: string): void => {
    problems.push({ code, file, message });
  };
  interface Allowed {
    entry: AllowEntry;
    list: AllowList;
    label: string;
    /** Set once the entry's file has been measured. */
    measured: boolean;
  }
  const allowed: Allowed[] = [];
  for (const list of allow) {
    for (const entry of list.entries) {
      const label = `${String(entry.file)}: the ${list.class} entry "${String(entry.anchor)}"`;
      if (typeof entry.file !== 'string' || typeof entry.anchor !== 'string' || entry.anchor.trim() === '') {
        problem('allow_malformed', String(entry.file), `${label} needs a string file and a non-blank anchor`);
        continue;
      }
      if (typeof entry.reason !== 'string' || entry.reason.trim() === '') problem('allow_no_reason', entry.file, `${label} has no reason`);
      allowed.push({ entry, list, label, measured: false });
    }
  }
  for (const m of scope) {
    const url = pathToFileURL(join(TS_ROOT, m.file)).href;
    const script = scripts.find((s) => s.url === url);
    if (script === undefined) {
      problem('module_not_loaded', m.file, `${m.file} was never loaded by the generator's run`);
      continue;
    }
    const src = readSource(m.file);
    const spanOf = (anchor: string): [number, number] | null => {
      const hits = script.functions.filter((f) => src.startsWith(anchor, f.ranges[0]!.startOffset));
      if (hits.length !== 1) {
        problem('scope_anchor_count', m.file, `${m.file}: the anchor "${anchor}" matches ${hits.length} functions, not 1`);
        return null;
      }
      const r = hits[0]!.ranges[0]!;
      return [r.startOffset, r.endOffset];
    };
    const inSpans = (spans: [number, number][], r: V8Range): boolean => spans.some(([a, b]) => r.startOffset >= a && r.endOffset <= b);
    const unique = (anchor: string): number | null => {
      const at = src.indexOf(anchor);
      if (at < 0 || src.indexOf(anchor, at + 1) >= 0) {
        problem('exclusion_anchor_count', m.file, `${m.file}: the anchor "${anchor}" does not occur exactly once`);
        return null;
      }
      return at;
    };
    const exclusions = (m.exclude ?? []).map((e): { label: string; span: [number, number] | null } => {
      const label = 'function' in e ? e.function : 'text' in e ? e.text : `${e.from} .. ${e.to}`;
      if (typeof e.reason !== 'string' || e.reason.trim() === '') problem('exclusion_no_reason', m.file, `${m.file}: the exclusion "${label}" has no reason`);
      if ('function' in e) return { label, span: spanOf(e.function) };
      if ('text' in e) {
        const a = unique(e.text);
        return { label, span: a === null ? null : [a, a + e.text.length] };
      }
      const a = unique(e.from);
      const b = unique(e.to);
      if (a === null || b === null) return { label, span: null };
      if (b <= a) {
        problem('exclusion_inverted', m.file, `${m.file}: the exclusion "${label}" ends before it starts`);
        return { label, span: null };
      }
      return { label, span: [a, b] };
    });
    const excluded = exclusions.map((x) => x.span).filter((s): s is [number, number] => s !== null);
    let inScope: (r: V8Range) => boolean;
    if (m.whole === true) inScope = () => true;
    else {
      const spans = (m.functions ?? []).map(spanOf).filter((s): s is [number, number] => s !== null);
      if (spans.length === 0) problem('scope_empty', m.file, `${m.file}: no functions in scope`);
      inScope = (r) => inSpans(spans, r);
    }
    const all = script.functions.flatMap((f) => f.ranges).filter(inScope);
    // An exclusion that holds no in-scope branch is stale: it would hide nothing today and anything tomorrow.
    for (const x of exclusions) {
      if (x.span !== null && !all.some((r) => inSpans([x.span!], r))) problem('exclusion_stale', m.file, `${m.file}: the exclusion "${x.label}" holds no in-scope branch: remove it`);
    }
    const include = (r: V8Range): boolean => !inSpans(excluded, r);
    const ranges = all.filter(include);
    const uncovered = ranges.filter((r) => r.count === 0);
    // Report only the outermost uncovered ranges: a range inside another uncovered one adds nothing.
    const outer = uncovered.filter((r) => !uncovered.some((o) => o !== r && o.startOffset <= r.startOffset && o.endOffset >= r.endOffset && (o.startOffset !== r.startOffset || o.endOffset !== r.endOffset)));
    // One branch per start offset: V8 can report the same block twice.
    const branches = new Map<number, V8Range>();
    for (const r of outer) if (!branches.has(r.startOffset)) branches.set(r.startOffset, r);
    // Resolve this file's allowlist anchors to the branches they hold.
    const claimedBy = new Map<number, Allowed>();
    for (const a of allowed) {
      if (a.entry.file !== m.file) continue;
      a.measured = true;
      const hits = anchorMatches(src, a.entry.anchor);
      if (hits.length !== 1) {
        if (hits.length === 0) problem('allow_anchor_missing', m.file, `${a.label} occurs nowhere in the file: re-anchor it to the branch's source, or remove it`);
        else problem('allow_anchor_ambiguous', m.file, `${a.label} occurs ${hits.length} times in the file, not once: lengthen it`);
        continue;
      }
      const [s, e] = hits[0]!;
      const held = [...branches].filter(([, r]) => {
        const v = visibleStart(src, r);
        return v >= s && v < e;
      });
      if (held.length === 0) {
        problem('allow_stale', m.file, `${a.label} holds no uncovered in-scope branch any more: remove it`);
        continue;
      }
      if (held.length > 1) {
        problem('allow_branch_ambiguous', m.file, `${a.label} holds ${held.length} uncovered branches, not 1: narrow it`);
        continue;
      }
      const at = held[0]![0];
      const other = claimedBy.get(at);
      if (other !== undefined) {
        problem('allow_duplicate', m.file, `${a.label} and ${other.label} name the same branch`);
        continue;
      }
      claimedBy.set(at, a);
    }
    const report: ModuleReport = { file: m.file, branches: ranges.length, covered: ranges.length - uncovered.length, allowPolicy: 0, allowUnreachable: 0 };
    for (const [at, r] of branches) {
      const a = claimedBy.get(at);
      if (a === undefined) {
        const { line, column } = lineCol(src, r.startOffset);
        failures.push({ file: m.file, line, column, snippet: snippetOf(src, r), key: keyOf(m.file, line, column) });
        continue;
      }
      if (a.list.class === 'local-policy-or-timer') report.allowPolicy++;
      else report.allowUnreachable++;
    }
    modules.push(report);
  }
  for (const a of allowed) if (!a.measured) problem('allow_file_unmeasured', a.entry.file, `${a.label} names a file the gate did not measure (outside the scope, or never loaded)`);
  return { modules, failures, problems };
}

export function loadScope(): ScopeModule[] {
  return (JSON.parse(readFileSync(SCOPE_FILE, 'utf8')) as { modules: ScopeModule[] }).modules;
}

export function loadAllowLists(): AllowList[] {
  return [ALLOW_POLICY_FILE, ALLOW_UNREACHABLE_FILE].map((f) => JSON.parse(readFileSync(f, 'utf8')) as AllowList);
}

/**
 * Runs the generator under NODE_V8_COVERAGE into a temporary directory and applies the gate.
 * `omit` names generator cases to skip (the negative control). Returns the process exit code.
 */
export function runCoverage(omit: readonly string[], log: (s: string) => void): number {
  const work = mkdtempSync(join(tmpdir(), 'netcore-vectors-cov-'));
  try {
    const covDir = join(work, 'v8');
    const outDir = join(work, 'out');
    const cli = fileURLToPath(new URL('./cli.ts', import.meta.url));
    const args = [cli, 'gen', '--out', outDir, ...omit.flatMap((c) => ['--omit-case', c])];
    const run = spawnSync(process.execPath, args, { cwd: TS_ROOT, env: { ...process.env, NODE_V8_COVERAGE: covDir }, stdio: ['ignore', 'inherit', 'inherit'] });
    if (run.status !== 0) {
      log(`vectors:coverage: the generator's run failed (exit ${String(run.status)})`);
      return 1;
    }
    const report = evaluate(readMainCoverage(covDir), loadScope(), loadAllowLists());
    let total = 0;
    let covered = 0;
    let policy = 0;
    let unreachable = 0;
    for (const m of report.modules) {
      total += m.branches;
      covered += m.covered;
      policy += m.allowPolicy;
      unreachable += m.allowUnreachable;
      log(`  ${m.file.padEnd(28)} branches ${String(m.branches).padStart(4)}  covered ${String(m.covered).padStart(4)}  allowlisted ${m.allowPolicy} policy/timer, ${m.allowUnreachable} unreachable`);
    }
    log(`vectors:coverage: ${covered} of ${total} in-scope branches covered (${((100 * covered) / Math.max(1, total)).toFixed(2)}%); allowlisted ${policy} policy/timer and ${unreachable} unreachable; swept ${report.modules.length} modules`);
    for (const p of report.problems) log(`  problem [${p.code}]: ${p.message}`);
    for (const f of report.failures) log(`  uncovered: ${f.key}  ${f.snippet}`);
    if (report.modules.length === 0 || total === 0) {
      log('vectors:coverage: FAIL (nothing in scope was measured)');
      return 1;
    }
    if (report.failures.length > 0 || report.problems.length > 0) {
      log(`vectors:coverage: FAIL (${report.failures.length} uncovered, ${report.problems.length} problems)`);
      return 1;
    }
    log('vectors:coverage: OK');
    return 0;
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}
