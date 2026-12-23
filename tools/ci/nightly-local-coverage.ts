// The local nightly's coverage of the workflows (tools/ci/nightly-local.sh; CONTRIBUTING.md ›
// CI › Local nightly): every job of nightly.yml and v2-mutants.yml has a leg per runner OS it
// runs on, and every leg of theirs names such a job and OS; every ci.yml leg names a ci.yml
// job. nightly.yml's detect job must list every other job of it, so a job it would skip is
// one this check sees.
//
// Run from the repo root: node tools/ci/nightly-local-coverage.ts. The last line is the
// verdict; the exit status is 0 only for OK. A sweep that reads no job or no leg fails.

import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

export type Os = 'linux' | 'windows';

export type CoverageErrorCode =
  | 'no-jobs-block'
  | 'unknown-runner'
  | 'no-runner'
  | 'no-matrix-os'
  | 'bad-leg-line';

export class CoverageError extends Error {
  readonly code: CoverageErrorCode;
  constructor(code: CoverageErrorCode, message: string) {
    super(`${code}: ${message}`);
    this.code = code;
  }
}

export interface Job {
  id: string;
  oses: Os[];
  /** For a job with `outputs:`, the output names. */
  outputs: string[];
}

export interface Leg {
  id: string;
  job: string;
  os: Os;
  source: string;
  scope: string;
}

function runnerOs(label: string, job: string): Os {
  if (/^ubuntu-[0-9.]+$/.test(label)) return 'linux';
  if (/^windows-[0-9]+$/.test(label)) return 'windows';
  throw new CoverageError('unknown-runner', `job ${job} runs on '${label}', which maps to no leg OS`);
}

/** The jobs of a workflow: ids at two spaces under `jobs:`, each with its runner OSes. */
export function parseJobs(text: string): Job[] {
  const ls = text.split(/\r?\n/);
  const start = ls.findIndex((l) => /^jobs:\s*$/.test(l));
  if (start < 0) throw new CoverageError('no-jobs-block', 'the workflow has no top-level jobs: block');
  const blocks: { id: string; lines: string[] }[] = [];
  for (const l of ls.slice(start + 1)) {
    if (/^\S/.test(l)) break; // the next top-level key
    const m = /^ {2}([A-Za-z0-9_-]+):\s*$/.exec(l);
    if (m !== null) blocks.push({ id: m[1] ?? '', lines: [] });
    else if (!/^\s*#/.test(l)) blocks.at(-1)?.lines.push(l);
  }
  return blocks.map(({ id, lines }) => {
    const runsOn = lines.map((l) => /^ {4}runs-on:\s*(\S.*?)\s*$/.exec(l)?.[1]).find((v) => v !== undefined);
    if (runsOn === undefined) throw new CoverageError('no-runner', `job ${id} has no runs-on`);
    let labels: string[];
    if (/^\$\{\{\s*matrix\.os\s*\}\}$/.test(runsOn)) {
      const list = lines.map((l) => /^\s+os:\s*\[(.*)\]\s*$/.exec(l)?.[1]).find((v) => v !== undefined);
      if (list === undefined) throw new CoverageError('no-matrix-os', `job ${id} runs on matrix.os, but has no os: [...] list`);
      labels = list.split(',').map((s) => s.trim()).filter((s) => s !== '');
    } else labels = [runsOn];
    const outputs: string[] = [];
    let inOutputs = false;
    for (const l of lines) {
      if (/^ {4}outputs:\s*$/.test(l)) inOutputs = true;
      else if (/^ {4}\S/.test(l)) inOutputs = false;
      else if (inOutputs) {
        const m = /^ {6}([A-Za-z0-9_-]+):/.exec(l);
        if (m !== null) outputs.push(m[1] ?? '');
      }
    }
    return { id, oses: [...new Set(labels.map((x) => runnerOs(x, id)))], outputs };
  });
}

/** `nightly-local.sh --list`: `<job>:<os>\t<source>\t<scope>` per line. */
export function parseLegs(text: string): Leg[] {
  return text
    .split(/\r?\n/)
    .filter((l) => l.trim() !== '')
    .map((l) => {
      const m = /^([A-Za-z0-9_.-]+):(linux|windows)\t([a-z0-9-]+)\t([a-z]+)$/.exec(l);
      if (m === null) throw new CoverageError('bad-leg-line', `'${l}' is not <job>:<os><TAB><source><TAB><scope>`);
      return { id: `${m[1]}:${m[2]}`, job: m[1] ?? '', os: m[2] as Os, source: m[3] ?? '', scope: m[4] ?? '' };
    });
}

/**
 * Problems, empty when covered. `exact`: every (job, OS) has a leg and every leg of the source
 * is a (job, OS). `subset` (ci.yml, whose steps tools/check.sh and the WSL leg mostly run): a
 * leg `ci.<job>[.<part>]:<os>` names an existing job.
 */
export function coverage(workflow: string, jobs: Job[], legs: Leg[], source: string, mode: 'exact' | 'subset'): string[] {
  const problems: string[] = [];
  const mine = legs.filter((l) => l.source === source);
  if (jobs.length === 0) problems.push(`${workflow}: no job read (swept=0)`);
  if (mode === 'exact') {
    const want = new Set(jobs.flatMap((j) => j.oses.map((os) => `${j.id}:${os}`)));
    const have = new Set(mine.map((l) => l.id));
    for (const w of want) if (!have.has(w)) problems.push(`${workflow}: job ${w} has no leg in nightly-local.sh`);
    for (const h of have) if (!want.has(h)) problems.push(`nightly-local.sh: leg ${h} (source ${source}) names no job of ${workflow}`);
  } else {
    const ids = new Set(jobs.map((j) => j.id));
    for (const l of mine) {
      const m = /^ci\.([A-Za-z0-9_-]+)(\.[A-Za-z0-9_-]+)?$/.exec(l.job);
      if (m === null || !ids.has(m[1] ?? '')) problems.push(`nightly-local.sh: leg ${l.id} (source ${source}) names no job of ${workflow}`);
    }
  }
  const detect = jobs.find((j) => j.id === 'detect');
  if (detect !== undefined) {
    const others = jobs.filter((j) => j.id !== 'detect').map((j) => j.id).sort();
    const outs = [...detect.outputs].sort();
    if (others.join(' ') !== outs.join(' ')) {
      problems.push(`${workflow}: detect's outputs (${outs.join(' ')}) differ from its other jobs (${others.join(' ')})`);
    }
  }
  return problems;
}

export interface Inputs {
  nightly: string;
  v2Mutants: string;
  ci: string;
  legs: string;
}

/** Every problem across the three workflows; a parse error is a problem too. */
export function check(inputs: Inputs): { problems: string[]; jobs: number; legs: number } {
  const problems: string[] = [];
  let jobs = 0;
  let legs: Leg[] = [];
  try {
    legs = parseLegs(inputs.legs);
  } catch (e) {
    problems.push(e instanceof CoverageError ? e.message : String(e));
  }
  if (legs.length === 0) problems.push('nightly-local.sh --list: no leg read (swept=0)');
  for (const [name, text, source, mode] of [
    ['nightly.yml', inputs.nightly, 'nightly', 'exact'],
    ['v2-mutants.yml', inputs.v2Mutants, 'v2-mutants', 'exact'],
    ['ci.yml', inputs.ci, 'ci', 'subset'],
  ] as const) {
    try {
      const js = parseJobs(text);
      jobs += js.length;
      problems.push(...coverage(name, js, legs, source, mode));
    } catch (e) {
      problems.push(e instanceof CoverageError ? `${name}: ${e.message}` : String(e));
    }
  }
  const known = new Set(['nightly', 'v2-mutants', 'ci']);
  for (const l of legs) if (!known.has(l.source)) problems.push(`nightly-local.sh: leg ${l.id} has an unknown source ${l.source}`);
  return { problems, jobs, legs: legs.length };
}

export function repoInputs(root: string): Inputs {
  const wf = (n: string): string => readFileSync(join(root, '.github', 'workflows', n), 'utf8');
  return {
    nightly: wf('nightly.yml'),
    v2Mutants: wf('v2-mutants.yml'),
    ci: wf('ci.yml'),
    legs: execFileSync('bash', [join(root, 'tools', 'ci', 'nightly-local.sh'), '--list'], { cwd: root, encoding: 'utf8' }),
  };
}

if (import.meta.main) {
  // The root is this file's place in the tree, not git's answer: under a hook GIT_DIR is set and
  // `git rev-parse --show-toplevel` answers the cwd.
  const root = resolve(import.meta.dirname, '..', '..');
  const r = check(repoInputs(root));
  for (const p of r.problems) console.error(`nightly-local-coverage: ${p}`);
  if (r.problems.length > 0) {
    console.log(`nightly-local-coverage: FAIL (${r.problems.length} problems; jobs=${r.jobs} legs=${r.legs})`);
    process.exit(1);
  }
  console.log(`nightly-local-coverage: OK (jobs=${r.jobs} legs=${r.legs})`);
}
