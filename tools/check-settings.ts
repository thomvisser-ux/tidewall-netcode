// The coding-preferences settings checklist (SPEC §7 M1 exit 5): runs every `mechanical`
// item of docs/settings-checklist.md against the tracked files and prints one line per item.
//
// Each check reads the repo through `Repo`, so tools/check-settings.test.ts can feed it
// in-memory fixtures (one violation per item, plus an all-good repo). Two rules hold for
// every item:
// - A sweep that reads nothing FAILS. Each item names its denominator (files or
//   invocations swept), and zero is a failure, never a pass.
// - Detectors anchor on syntax a comment cannot satisfy: comment lines are skipped, shell
//   strings are blanked before looking for a command, and a workflow's commands are read
//   only from its `run:` values.
//
// Run from anywhere in the repo: node tools/check-settings.ts

import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

/** The tracked files of a repo. `mode` is the git index mode, e.g. "100755". */
export interface Repo {
  readonly files: readonly string[];
  mode(path: string): string | undefined;
  read(path: string): string | undefined;
}

export interface Verdict {
  ok: boolean;
  detail: string;
}

export interface Item {
  id: string;
  run(repo: Repo): Verdict;
}

export interface ItemResult extends Verdict {
  id: string;
}

const pass = (detail: string): Verdict => ({ ok: true, detail });
const fail = (detail: string): Verdict => ({ ok: false, detail });

/** Collects problems; fails on any, or when the sweep read nothing. */
function verdict(problems: string[], swept: number, what: string): Verdict {
  if (swept === 0) return fail(`swept=0 ${what}: the sweep read nothing`);
  if (problems.length > 0) return fail(`${problems.join('; ')} (swept=${swept} ${what})`);
  return pass(`swept=${swept} ${what}`);
}

const lines = (text: string): string[] => text.split(/\r?\n/);
const basename = (p: string): string => p.slice(p.lastIndexOf('/') + 1);
const dirname = (p: string): string => (p.includes('/') ? p.slice(0, p.lastIndexOf('/')) : '');
const besides = (dir: string, name: string): string => (dir === '' ? name : `${dir}/${name}`);

// ---------------------------------------------------------------------------------------
// Minimal TOML: sections of `key = raw value`, comments stripped, multi-line arrays joined.
// Enough for Cargo manifests, deny.toml and rust-toolchain.toml; a form it does not know
// reads as absent, which every check below turns into a failure, never a pass.

interface TomlSection {
  header: string;
  isArrayTable: boolean;
  entries: Map<string, string>;
}

function stripTomlComment(line: string): string {
  let quote: string | null = null;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quote !== null) {
      if (c === '\\' && quote === '"') i++;
      else if (c === quote) quote = null;
    } else if (c === '"' || c === "'") quote = c;
    else if (c === '#') return line.slice(0, i);
  }
  return line;
}

function bracketDepth(text: string): number {
  let depth = 0;
  let quote: string | null = null;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quote !== null) {
      if (c === '\\' && quote === '"') i++;
      else if (c === quote) quote = null;
    } else if (c === '"' || c === "'") quote = c;
    else if (c === '[' || c === '{') depth++;
    else if (c === ']' || c === '}') depth--;
  }
  return depth;
}

const normKey = (k: string): string => k.trim().replace(/\s*\.\s*/g, '.').replace(/"/g, '');

/**
 * A `[table]` or `[[array]]` line, its quoted parts free to hold brackets. At the start of a statement
 * a bracket is always a header, so a line that is not a whole one is kept as a section of its own,
 * under its own text, which no reader asks for and a closed list refuses.
 */
function tomlHeader(line: string): TomlSection {
  const isArrayTable = line.startsWith('[[');
  const open = isArrayTable ? 2 : 1;
  const close = isArrayTable ? ']]' : ']';
  let quote: string | null = null;
  for (let i = open; i < line.length; i++) {
    const c = line[i];
    if (quote !== null) {
      if (c === '\\' && quote === '"') i++;
      else if (c === quote) quote = null;
    } else if (c === '"' || c === "'") quote = c;
    else if (c === ']') {
      if (line.slice(i) === close) return { header: normKey(line.slice(open, i)), isArrayTable, entries: new Map() };
      break;
    }
  }
  return { header: line, isArrayTable: false, entries: new Map() };
}

export function parseToml(text: string): TomlSection[] {
  const sections: TomlSection[] = [{ header: '', isArrayTable: false, entries: new Map() }];
  const ls = lines(text);
  for (let i = 0; i < ls.length; i++) {
    const line = stripTomlComment(ls[i] ?? '').trim();
    if (line === '') continue;
    if (line.startsWith('[')) {
      sections.push(tomlHeader(line));
      continue;
    }
    const eq = line.indexOf('=');
    if (eq < 0) continue;
    let value = line.slice(eq + 1).trim();
    while (bracketDepth(value) > 0 && i + 1 < ls.length) {
      i++;
      value += ` ${stripTomlComment(ls[i] ?? '').trim()}`;
    }
    sections[sections.length - 1]?.entries.set(normKey(line.slice(0, eq)), value);
  }
  return sections;
}

function tomlGet(sections: TomlSection[], header: string, key: string): string | undefined {
  return sections.find((s) => s.header === header && !s.isArrayTable)?.entries.get(key);
}

const hasSection = (sections: TomlSection[], header: string): boolean =>
  sections.some((s) => s.header === header);

function tomlString(raw: string | undefined): string | undefined {
  if (raw === undefined) return undefined;
  return /^"((?:[^"\\]|\\.)*)"$/.exec(raw)?.[1] ?? /^'([^']*)'$/.exec(raw)?.[1];
}

/** The string elements of an array value; undefined when the value is not an array. */
function tomlStrings(raw: string | undefined): string[] | undefined {
  if (raw === undefined || !raw.startsWith('[')) return undefined;
  return [...raw.matchAll(/"((?:[^"\\]|\\.)*)"|'([^']*)'/g)].map((m) => m[1] ?? m[2] ?? '');
}

// ---------------------------------------------------------------------------------------
// Cargo manifests.

interface Manifest {
  path: string;
  toml: TomlSection[];
}

function manifests(repo: Repo): Manifest[] {
  return repo.files
    .filter((f) => basename(f) === 'Cargo.toml')
    .map((path) => ({ path, toml: parseToml(repo.read(path) ?? '') }));
}

const packages = (repo: Repo): Manifest[] => manifests(repo).filter((m) => hasSection(m.toml, 'package'));

/** The members of the root workspace, as manifest paths. */
function rootMembers(repo: Repo): string[] {
  const root = parseToml(repo.read('Cargo.toml') ?? '');
  return (tomlStrings(tomlGet(root, 'workspace', 'members')) ?? []).map((d) => `${d}/Cargo.toml`);
}

/** The manifest whose [workspace] a package inherits from, if any. */
function workspaceRoot(repo: Repo, m: Manifest): Manifest | undefined {
  if (hasSection(m.toml, 'workspace')) return m;
  if (rootMembers(repo).includes(m.path)) return { path: 'Cargo.toml', toml: parseToml(repo.read('Cargo.toml') ?? '') };
  return undefined;
}

/** A [package] key, following `key.workspace = true` to [workspace.package]. */
function packageKey(repo: Repo, m: Manifest, key: string): string | undefined {
  if (tomlGet(m.toml, 'package', `${key}.workspace`) === 'true') {
    const ws = workspaceRoot(repo, m);
    return ws === undefined ? undefined : tomlGet(ws.toml, 'workspace.package', key);
  }
  return tomlGet(m.toml, 'package', key);
}

/** A lint level for a package, following `[lints] workspace = true`. */
function lintLevel(repo: Repo, m: Manifest, table: 'rust' | 'clippy', lint: string): string | undefined {
  const raw =
    tomlGet(m.toml, 'lints', 'workspace') === 'true'
      ? (() => {
          const ws = workspaceRoot(repo, m);
          return ws === undefined ? undefined : tomlGet(ws.toml, `workspace.lints.${table}`, lint);
        })()
      : tomlGet(m.toml, `lints.${table}`, lint);
  if (raw === undefined) return undefined;
  return tomlString(raw) ?? tomlString(/\blevel\s*=\s*("[^"]*")/.exec(raw)?.[1]);
}

// ---------------------------------------------------------------------------------------
// Shell: commands from scripts and from workflow `run:` values.

/** Blanks shell strings (keeping a double-quoted one that runs `$(...)`) and cuts comments. */
function stripShell(line: string): string {
  let out = '';
  for (let i = 0; i < line.length; i++) {
    const c = line[i] ?? '';
    if (c === '"') {
      let j = i + 1;
      while (j < line.length && line[j] !== '"') j += line[j] === '\\' ? 2 : 1;
      const body = line.slice(i + 1, j);
      out += body.includes('$(') ? `"${body}"` : '""';
      i = j;
    } else if (c === "'") {
      const j = line.indexOf("'", i + 1);
      out += "''";
      i = j < 0 ? line.length : j;
    } else if (c === '#' && (i === 0 || /\s/.test(line[i - 1] ?? ''))) {
      break;
    } else out += c;
  }
  return out;
}

/** Simple commands: continuation lines joined, comment lines skipped, split at operators. */
export function shellCommands(text: string): string[] {
  const out: string[] = [];
  for (const raw of lines(text.replace(/\\\r?\n/g, ' '))) {
    if (/^\s*#/.test(raw)) continue;
    for (const seg of stripShell(raw).split(/&&|\|\||;|\||\$\(|\(|\)|`/)) {
      const s = seg.trim().replace(/\s+/g, ' ');
      if (s !== '') out.push(s);
    }
  }
  return out;
}

/** The shell text of every `run:` value in a workflow. Other keys are never read as commands. */
export function workflowShell(text: string): string {
  const ls = lines(text);
  const out: string[] = [];
  for (let i = 0; i < ls.length; i++) {
    const line = ls[i] ?? '';
    if (/^\s*#/.test(line)) continue;
    const m = /^(\s*)(-\s+)?run:\s*(.*)$/.exec(line);
    if (m === null) continue;
    const indent = (m[1] ?? '').length + (m[2] ?? '').length;
    const value = m[3] ?? '';
    if (/^[|>][-+]?\s*(#.*)?$/.test(value)) {
      while (i + 1 < ls.length) {
        const next = ls[i + 1] ?? '';
        if (next.trim() !== '' && (/^\s*/.exec(next)?.[0].length ?? 0) <= indent) break;
        out.push(next);
        i++;
      }
    } else if (/^".*"$/.test(value)) out.push(value.slice(1, -1).replace(/\\"/g, '"'));
    else if (/^'.*'$/.test(value)) out.push(value.slice(1, -1).replace(/''/g, "'"));
    else out.push(value.replace(/\s+#.*$/, ''));
  }
  return out.join('\n');
}

const workflows = (repo: Repo): string[] => repo.files.filter((f) => /^\.github\/workflows\/[^/]+\.ya?ml$/.test(f));

/** `cargo <sub> <args>` in a command, or undefined. */
function cargoCall(cmd: string): { sub: string; args: string[] } | undefined {
  const m = /(?:^|\s)cargo(?:\s+\+\S+)?\s+(\S+)(.*)$/.exec(cmd);
  if (m === null) return undefined;
  return { sub: m[1] ?? '', args: (m[2] ?? '').trim().split(' ').filter((a) => a !== '') };
}

interface Source {
  name: string;
  commands: string[];
}

/** tools/check.sh and every workflow's run values, each as its commands. */
function gateSources(repo: Repo): { check: Source | undefined; workflows: Source[] } {
  const text = repo.read('tools/check.sh');
  return {
    check: text === undefined || !repo.files.includes('tools/check.sh') ? undefined : { name: 'tools/check.sh', commands: shellCommands(text) },
    workflows: workflows(repo).map((f) => ({ name: f, commands: shellCommands(workflowShell(repo.read(f) ?? '')) })),
  };
}

// ---------------------------------------------------------------------------------------
// Git pattern files (.gitattributes, .gitignore).

function globRegex(pattern: string): RegExp {
  let re = '';
  for (let i = 0; i < pattern.length; i++) {
    const c = pattern[i] ?? '';
    if (c === '*' && pattern[i + 1] === '*') {
      if (pattern[i + 2] === '/') {
        re += '(?:.*/)?';
        i += 2;
      } else {
        re += '.*';
        i += 1;
      }
    } else if (c === '*') re += '[^/]*';
    else if (c === '?') re += '[^/]';
    else re += c.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(`^${re}$`);
}

/** Git's rule: a pattern with no inner slash matches the basename at any depth. */
function gitPatternMatches(pattern: string, path: string): boolean {
  if (pattern.endsWith('/')) return false; // directory-only; these checks ask about files
  const p = pattern.startsWith('/') ? pattern.slice(1) : pattern;
  return p.includes('/') ? globRegex(p).test(path) : globRegex(p).test(basename(path));
}

const patternLines = (text: string): string[] =>
  lines(text)
    .map((l) => l.trim())
    .filter((l) => l !== '' && !l.startsWith('#'));

// ---------------------------------------------------------------------------------------
// Package-manager commands: every shell text that can run one.

/** Every shell text that can run a package manager: workflow run values, tools/ and hook scripts, package.json scripts. */
function pmShells(repo: Repo): { name: string; text: string }[] {
  const out = [
    ...workflows(repo).map((f) => ({ name: f, text: workflowShell(repo.read(f) ?? '') })),
    ...repo.files
      .filter((f) => f.startsWith('.githooks/') || (f.startsWith('tools/') && f.endsWith('.sh')))
      .map((f) => ({ name: f, text: repo.read(f) ?? '' })),
  ];
  for (const p of repo.files.filter((f) => basename(f) === 'package.json')) {
    try {
      const scripts = (JSON.parse(repo.read(p) ?? '') as { scripts?: Record<string, unknown> }).scripts ?? {};
      for (const [k, v] of Object.entries(scripts)) out.push({ name: `${p} scripts.${k}`, text: typeof v === 'string' ? v : '' });
    } catch {
      out.push({ name: p, text: '' });
    }
  }
  return out;
}

/** npm's install verbs and their aliases (npm 11 `npm help install`, `ci`, `update`, `rebuild`). */
const NPM_INSTALL_VERBS = /^(ci|install|i|in|ins|inst|insta|instal|isnt|isnta|isntal|isntall|add|update|up|upgrade|udpate|install-test|it|install-ci-test|cit|clean-install|ic|rebuild|rb)$/;

// ---------------------------------------------------------------------------------------
// Minimal YAML: the top-level keys of a block mapping, each with its inline value (comment
// cut, quotes kept) and its indented child lines. Enough for pnpm-workspace.yaml and
// dependabot.yml; a form it does not know (flow mapping at the top, anchors) reads as
// absent or as an unknown value, which every check below turns into a failure.

interface YamlKey {
  value: string;
  children: string[];
}

function cutYamlComment(line: string): string {
  let quote: string | null = null;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quote !== null) {
      if (c === quote) quote = null;
    } else if (c === '"' || c === "'") quote = c;
    else if (c === '#' && (i === 0 || /\s/.test(line[i - 1] ?? ''))) return line.slice(0, i);
  }
  return line;
}

/** Top-level keys; a key given twice is reported in `dupes` (YAML forbids it; tools differ on which wins). */
export function yamlTop(text: string): { keys: Map<string, YamlKey>; dupes: string[] } {
  const keys = new Map<string, YamlKey>();
  const dupes: string[] = [];
  let current: YamlKey | undefined;
  for (const raw of lines(text)) {
    const line = cutYamlComment(raw).replace(/\s+$/, '');
    if (line.trim() === '' || /^---\s*$/.test(line)) continue;
    const m = /^(['"]?)([A-Za-z_][\w.-]*)\1:(?:\s+(.*))?$/.exec(line);
    if (m !== null) {
      const k = m[2] ?? '';
      if (keys.has(k)) dupes.push(k);
      current = { value: (m[3] ?? '').trim(), children: [] };
      keys.set(k, current);
    } else if (/^\s/.test(line)) current?.children.push(line);
    else current = undefined;
  }
  return { keys, dupes };
}

const unquote = (v: string): string => v.replace(/^(['"])(.*)\1$/, '$2');

/** The pnpm-workspace.yaml that governs a package.json: the nearest one at or above its directory. */
function pnpmSettingsFor(repo: Repo, pkg: string): string | undefined {
  for (let d = dirname(pkg); ; d = dirname(d)) {
    const f = besides(d, 'pnpm-workspace.yaml');
    if (repo.files.includes(f)) return f;
    if (d === '') return undefined;
  }
}

/**
 * Places other than pnpm-workspace.yaml that could override a pnpm setting: a tracked
 * .npmrc line, a `pnpm_config_*` / `npm_config_*` variable, or a `--<kebab>` /
 * `--no-<kebab>` / `--config.<kebab>` flag on a pnpm command. Each is refused, so the
 * yaml stays the only source.
 */
function pnpmOverrides(repo: Repo, camel: string): string[] {
  const kebab = camel.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`);
  const snake = kebab.replace(/-/g, '_');
  const problems: string[] = [];
  for (const f of repo.files.filter((x) => basename(x) === '.npmrc')) {
    for (const l of lines(repo.read(f) ?? '')) {
      const t = l.trim();
      if (t.startsWith('#') || t.startsWith(';')) continue;
      const k = /^([^=\s]+)\s*=/.exec(t)?.[1];
      if (k === kebab || k === camel) problems.push(`${f} sets ${k}, overriding pnpm-workspace.yaml`);
    }
  }
  const envRe = new RegExp(`\\b(pnpm|npm)_config_${snake}\\b`, 'i');
  const flagRe = new RegExp(`(^|\\s)--(no-)?(config\\.)?(${kebab}|${camel})(=|\\s|$)`);
  const texts = [
    ...pmShells(repo),
    ...workflows(repo).map((f) => ({ name: f, text: lines(repo.read(f) ?? '').filter((l) => !/^\s*#/.test(l)).join('\n') })),
  ];
  for (const s of texts) {
    if (envRe.test(s.text)) problems.push(`${s.name} sets ${envRe.exec(s.text)?.[0] ?? snake}, overriding pnpm-workspace.yaml`);
    for (const cmd of shellCommands(s.text)) {
      if (/(?:^|\s)pnpm\s/.test(cmd) && flagRe.test(cmd)) problems.push(`${s.name}: \`${cmd}\` overrides ${camel} on the command line`);
    }
  }
  return [...new Set(problems)];
}

/** Runs `test` on the governing pnpm-workspace.yaml of every package.json. Sweep: package.json files. */
function pnpmSetting(
  repo: Repo,
  camel: string,
  test: (top: Map<string, YamlKey>, file: string) => string[],
  alsoGuarded: readonly string[] = [],
): Verdict {
  const pkgs = repo.files.filter((f) => basename(f) === 'package.json');
  const problems: string[] = [];
  for (const p of pkgs) {
    const f = pnpmSettingsFor(repo, p);
    if (f === undefined) {
      problems.push(`${p}: no pnpm-workspace.yaml at or above it`);
      continue;
    }
    const { keys, dupes } = yamlTop(repo.read(f) ?? '');
    if (dupes.includes(camel)) problems.push(`${f}: ${camel} is given more than once`);
    problems.push(...test(keys, f));
  }
  for (const k of [camel, ...alsoGuarded]) problems.push(...pnpmOverrides(repo, k));
  return verdict([...new Set(problems)], pkgs.length, 'package.json files');
}

/** `pnpm <verb> <args>` in a command, or undefined. Matches `corepack pnpm ...` and `pnpm ...`. */
function pnpmCall(cmd: string): { verb: string; args: string[] } | undefined {
  const m = /(?:^|\s)pnpm\s+(\S+)(.*)$/.exec(cmd);
  if (m === null) return undefined;
  return { verb: m[1] ?? '', args: (m[2] ?? '').trim().split(' ').filter((a) => a !== '') };
}

/** pnpm verbs that resolve or rewrite the lockfile, which a script must never run. */
const PNPM_RESOLVING_VERBS = /^(add|update|up|upgrade|import|dedupe|remove|rm|uninstall|un|link|ln|unlink|patch-commit|approve-builds|rebuild|rb)$/;

/** pnpm `allowBuilds` entries reviewed to run a build script (none: SPEC §4.9 T2 needs none). */
export const REVIEWED_BUILDS: readonly string[] = [];

/** The packageManager pin: pnpm, an exact version, and the tarball's sha512 (Corepack verifies it). */
const PNPM_PIN = /^pnpm@\d+\.\d+\.\d+\+sha512\.[0-9a-f]{128}$/;

// ---------------------------------------------------------------------------------------
// The items. Order and ids match docs/settings-checklist.md.

/** The SPDX ids the coding preferences allow in shipped code. */
export const PREFERRED_LICENCES = new Set([
  'MIT', 'MIT-0', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', '0BSD', 'ISC', 'Zlib',
  'Unicode-3.0', 'PSF-2.0', 'CDLA-Permissive-2.0',
]);

/**
 * Reviewed per-package licence exceptions, by deny.toml. libfuzzer-sys bundles LLVM's
 * libFuzzer (NCSA); fuzz/ is T2, runs only on our hosts and never ships (SPEC §4.9).
 */
export const REVIEWED_EXCEPTIONS: Readonly<Record<string, readonly string[]>> = {
  'fuzz/deny.toml': ['libfuzzer-sys:NCSA'],
};

/**
 * Crates that parse untrusted input (SPEC §7 M1 exit 5), and the internet-facing edges: netcore-io,
 * which peer addresses and the kernel's receive metadata reach (M2-WP18), and netcore-server, through
 * whose shard every peer's bytes reach the sessions (M2-WP19; docs/m2/PLAN.md §3.1).
 */
export const UNTRUSTED_INPUT_CRATES = ['netcore-base', 'netcore-proto', 'netcore-io', 'netcore-server'] as const;
const NO_PANIC_LINTS = ['unwrap_used', 'expect_used', 'panic', 'indexing_slicing', 'arithmetic_side_effects'];

/**
 * The M2 model crates (docs/m2/PLAN.md §3.1): T0 crates that decode untrusted bytes, each
 * only under its `src/wire/`. netcore-async joins with M2-WP9's stage 2 skeleton.
 */
export const MODEL_CRATES = ['netcore-sim', 'netcore-lockstep', 'netcore-replication', 'netcore-async'] as const;

/** Whether clippy's arguments deny warnings: `-D warnings` after the `--`, and nothing relaxing it. */
export function deniesWarnings(args: string[]): boolean {
  const rest = args.slice(args.indexOf('--') + 1);
  const denied = rest.some((a, i) => a === '-D' && rest[i + 1] === 'warnings');
  return args.includes('--') && denied && !rest.some((a) => /^(-A|--allow|-W|--warn|--cap-lints)/.test(a));
}

/**
 * The one crate that may deny unsafe_code rather than forbid it (item unsafe-forbidden): the
 * kit's wasm guest, which cannot reach its host without an import block. Test only, and held to
 * that block alone, so it is an exception by name and not by level.
 */
const FFI_BOUNDARY = {
  manifest: 'crates/netcore-dst/guest/Cargo.toml',
  source: 'crates/netcore-dst/guest/src/main.rs',
} as const;

/** The sections the FFI boundary's manifest may hold, as [header, is an array table]. */
const FFI_MANIFEST_SECTIONS: ReadonlySet<string> = new Set([
  ':false',
  'package:false',
  'bin:true',
  'dependencies:false',
  'lints.rust:false',
  'lints.clippy:false',
  'profile.release:false',
  'workspace:false',
]);

/**
 * The FFI boundary's manifest, by the TOML reader, not by its text: a quoted key is the same key to
 * cargo. A closed list of sections, so a target of another kind, a build-dependency or a
 * target-specific dependency has nowhere to sit; no build key; its one bin at `src/main.rs`; and its
 * one dependency at the sim's own path, which the lockfile cannot show, since an out-of-tree crate of
 * the same name locks the same.
 */
function ffiManifestProblems(toml: TomlSection[]): string[] {
  const problems: string[] = [];
  const where = FFI_BOUNDARY.manifest;
  // normKey keeps a single quote, which cargo reads as a quoted key.
  const value = (sec: TomlSection, key: string): string | undefined =>
    [...sec.entries].find(([k]) => k.replace(/'/g, '') === key)?.[1];
  for (const sec of toml) {
    // A TOML escape spells any key, and this reader does not decode them.
    for (const k of sec.entries.keys()) {
      if (k.includes('\\')) problems.push(`${where}: an escape in the key ${k}`);
    }
    if (!FFI_MANIFEST_SECTIONS.has(`${sec.header}:${String(sec.isArrayTable)}`)) problems.push(`${where}: a section [${sec.header}]`);
    if (sec.header === '' && sec.entries.size > 0) problems.push(`${where}: a key above its first section`);
    if (sec.header === 'package' && value(sec, 'build') !== undefined) problems.push(`${where}: a build key`);
  }
  const bins = toml.filter((sec) => sec.header === 'bin' && sec.isArrayTable);
  if (bins.length !== 1) problems.push(`${where}: ${String(bins.length)} bins, not its one`);
  for (const bin of bins) {
    if (tomlString(value(bin, 'path')) !== 'src/main.rs') problems.push(`${where}: its [[bin]] path is not src/main.rs`);
  }
  const deps = toml.find((sec) => sec.header === 'dependencies');
  const entries = [...(deps?.entries ?? [])];
  const only = entries[0];
  if (entries.length !== 1 || only?.[0].replace(/'/g, '') !== 'netcore-sim' || only[1].replace(/\s+/g, '') !== '{path="../../netcore-sim"}') {
    problems.push(`${where}: its one dependency is not netcore-sim at ../../netcore-sim`);
  }
  return problems;
}

/**
 * What holds the FFI boundary to its one import block. A closed file list, because a module, a
 * `build.rs` (which runs natively, not under wasmi), a `src/bin` target or a second `[[bin]] path`
 * would each put code past a check of `main.rs` alone. Counted over comment-stripped code.
 */
function ffiBoundaryProblems(repo: Repo): string[] {
  const dir = `${dirname(FFI_BOUNDARY.manifest)}/`;
  const problems: string[] = [];
  const allowed = new Set([FFI_BOUNDARY.manifest, FFI_BOUNDARY.source, `${dir}Cargo.lock`, `${dir}deny.toml`]);
  for (const f of repo.files) {
    if (f.startsWith(dir) && !allowed.has(f)) problems.push(`${f}: the FFI boundary holds only its manifest, lockfile, deny.toml and src/main.rs`);
  }
  problems.push(...ffiManifestProblems(parseToml(repo.read(FFI_BOUNDARY.manifest) ?? '')));
  const code = rustCodeOnly(repo.read(FFI_BOUNDARY.source) ?? '');
  const count = (re: RegExp): number => (code.match(re) ?? []).length;
  const shape = `${FFI_BOUNDARY.source}: the FFI boundary`;
  if (count(/\bunsafe\b/g) !== 1 || count(/\bunsafe\s+extern\b/g) !== 1) problems.push(`${shape} uses the keyword other than for its one import block`);
  // Its deny at the root, and one outer allow on the block: nothing else names the lint.
  if (count(/\bunsafe_code\b/g) !== 2 || count(/^\s*#!\[\s*deny\s*\(\s*unsafe_code\s*\)\s*\]/gm) !== 1) problems.push(`${shape} names unsafe_code other than its deny and its one allow`);
  if (count(/#\s*\[\s*(?:allow|expect)\s*\([^\]]*\bunsafe_code\b[^\]]*\]\s*(?:#\s*\[[^\]]*\]\s*)*unsafe\s+extern\b/g) !== 1) problems.push(`${shape}'s allow is not on its import block`);
  if (count(/\binclude(?:_str|_bytes)?\b/g) > 0) problems.push(`${shape} includes a file`);
  if (count(/#\s*!?\s*\[[^\]]*\bpath\s*=/g) > 0) problems.push(`${shape} has a #[path]`);
  if (count(/^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+[A-Za-z_][A-Za-z0-9_]*\s*;/gm) > 0) problems.push(`${shape} declares an out-of-line module`);
  return problems;
}

/**
 * What a model crate may name only under `src/wire/` (item wire-only-decoding): the bounded
 * reader, the slice decoders that bypass it, and the run and row decoders that take it; and
 * the two ways to reach them without naming them, a glob import and a module alias.
 */
const DECODE_ONLY_IN_WIRE: readonly { what: string; re: RegExp }[] = [
  { what: 'Reader', re: /\bReader\b/g },
  { what: 'a slice varint decoder', re: /\bdecode_var_[iu]32\b/g },
  { what: 'a run or row decoder', re: /\bdecode_(run|row)\b/g },
  { what: 'a glob import of codec or runs', re: /\b(codec|runs)\s*::\s*\*/g },
  { what: 'a glob import of codec or runs inside braces', re: /\b(codec|runs)\s*::\s*\{[^}]*\*/g },
  { what: 'an alias of the codec or runs module', re: /\b(codec|runs)\s+as\s+[A-Za-z_]/g },
  { what: 'a `self as` alias', re: /\bself\s+as\b/g },
];

/** The decoding API's names, which a re-export or a public type alias must not carry out of wire/. */
const DECODING_NAMES = String.raw`(?:codec|runs|Reader|decode_var_[iu]32|decode_run|decode_row)`;

/**
 * What no model-crate file may hold, wire/ included (item wire-only-decoding): the two ways to
 * compile a file the path rule does not see (a `#[path]` module, an `include!`), and a re-export
 * of a codec or runs item, which would let code outside wire/ decode under another name. Matched
 * over the whole comment-stripped file, so a statement split across lines is still one match.
 */
const NEVER_IN_MODEL_CRATES: readonly { what: string; re: RegExp }[] = [
  { what: 'a #[path] attribute', re: /#\s*!?\s*\[\s*path\s*=/g },
  { what: 'a path inside cfg_attr', re: /#\s*!?\s*\[\s*cfg_attr\b[^\]]*\bpath\s*=/g },
  // The bare token, not only `include!`: a macro can be handed the identifier and call it
  // (`$m!(...)`). Banning the token has no false positive in the model crates today, where
  // banning macro_rules! outside wire/ would refuse the tests' pinned! tables.
  { what: 'the include, include_str or include_bytes token', re: /\binclude(?:_str|_bytes)?\b/g },
  { what: 'a pub use of a decoding item', re: new RegExp(String.raw`\bpub\s*(?:\([^)]*\))?\s*use\b[^;]*\b${DECODING_NAMES}\b[^;]*;`, 'g') },
  { what: 'a pub type alias of a decoding item', re: new RegExp(String.raw`\bpub\s*(?:\([^)]*\))?\s*type\b[^;]*\b${DECODING_NAMES}\b[^;]*;`, 'g') },
];

export const CONCURRENCY_GROUP = "${{ github.workflow }}-${{ github.ref == 'refs/heads/main' && github.sha || github.ref }}";
export const CONCURRENCY_CANCEL = "${{ github.ref != 'refs/heads/main' }}";

const LOCKFILE_NAMES = new Set(['Cargo.lock', 'package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'uv.lock']);

/**
 * cargo subcommands that reject --locked, each exempt in one script only, and only while
 * a comment line there says so (measured under WSL 2026-10-16: cargo-fuzz 0.13.2 and
 * Kani 0.68.0 both fail with a usage error, and neither passes cargo arguments through).
 */
const LOCKED_EXEMPT: readonly { file: string; sub: string; comment: RegExp }[] = [
  { file: 'tools/ci/fuzz-smoke.sh', sub: 'fuzz', comment: /^\s*#.*cargo-fuzz.*--locked/ },
  { file: 'tools/ci/kani.sh', sub: 'kani', comment: /^\s*#.*cargo kani.*--locked/ },
];

/**
 * The determinism bans (item sim-bans; SPEC §4.2): every model crate's clippy.toml must ban
 * each of these through clippy's disallowed_types and disallowed_methods. A file may ban more.
 */
export const SIM_BANNED_TYPES: readonly string[] = [
  'f32', 'f64', 'core::time::Duration', 'std::time::Instant', 'std::time::SystemTime',
  'std::collections::HashMap', 'std::collections::HashSet',
  'hashbrown::HashMap', 'hashbrown::HashSet', 'rustc_hash::FxHashMap', 'rustc_hash::FxHashSet',
  'ahash::AHashMap', 'ahash::AHashSet',
];
export const SIM_BANNED_METHODS: readonly string[] = ['std::time::Instant::now', 'std::time::SystemTime::now'];

/**
 * The roots that always resolve in a model crate's build graph: an entry under one of them, or
 * a primitive, must not carry allow-invalid, which would let a mistyped path ban nothing.
 */
const ALWAYS_RESOLVES = /^(core|alloc|std)::|^(f32|f64|bool|char|str|u8|u16|u32|u64|u128|usize|i8|i16|i32|i64|i128|isize)$/;

/**
 * The lints no model-crate file may allow or expect (item sim-bans), with no justification
 * path: the bans themselves, float_arithmetic, and the groups that hold any of them. A bare
 * `#[allow(clippy::disallowed_types)]` on one item silences the bans there, and every
 * compiled check still passes, because the canary plants only at the crate root.
 */
/** The lints each model crate root forbids (item sim-bans), so no allow below it compiles. */
export const FORBIDDEN_AT_ROOT = ['disallowed_types', 'disallowed_methods', 'float_arithmetic'] as const;

// disallowed_type and disallowed_method are the names clippy renamed to these; an allow of
// the old name with renamed_and_removed_lints allowed still silenced the ban.
export const UNSILENCEABLE = ['disallowed_types', 'disallowed_methods', 'disallowed_type', 'disallowed_method', 'float_arithmetic', 'style', 'all', 'restriction'] as const;

/** The allows and expects of model-crate files that name an UNSILENCEABLE lint or rustc's `warnings`. */
function silencedBans(repo: Repo, files: readonly string[]): string[] {
  const problems: string[] = [];
  for (const f of files) {
    for (const a of rustAttributes(rustCodeOnly(repo.read(f) ?? ''))) {
      // Every allow and expect, inner, outer or inside a cfg_attr: the body is the whole attribute.
      // Only the attribute itself: rustAttributes keeps the rest of its last line.
      const open = a.body.indexOf('[');
      let depth = 0;
      let end = a.body.length;
      for (let i = open; i >= 0 && i < a.body.length; i++) {
        if (a.body[i] === '[') depth++;
        else if (a.body[i] === ']' && --depth === 0) {
          end = i + 1;
          break;
        }
      }
      const attr = a.body.slice(0, end);
      // A macro-built attribute (`#[$a]`) can be any allow at all.
      if (/^#!?\[\s*\$/.test(attr)) {
        problems.push(`${f}:${a.start + 1}: an attribute a macro builds, which could be any allow, in a model crate`);
        continue;
      }
      const m = /\b(allow|expect)\s*\(/.exec(attr);
      if (m === null) continue;
      const list = attr.slice(m.index);
      const lints = lintsIn(list);
      const named = UNSILENCEABLE.filter((l) => lints.has(l)).map((l) => `clippy::${l}`);
      if (/\bwarnings\b/.test(list)) named.push('warnings');
      // A bare `$name` lint could be `warnings`; clippy::$name is model-crate-lints' refusal.
      if (/(?<!::\s*)\$/.test(list)) named.push('a lint name a macro builds');
      if (named.length > 0) problems.push(`${f}:${a.start + 1}: ${m[1]} of ${named.join(', ')} in a model crate, which nothing may silence`);
    }
  }
  return problems;
}

/** The determinism-ban canary (item sim-bans): its control, then the check. */
const BANS_CANARY_SCRIPT = 'tools/ci/sim-bans-canary.sh';
const BANS_CANARY_TESTS = 'tools/ci/sim-bans-canary.test.ts';
const BANS_CANARY_COMMANDS = [`node --test ${BANS_CANARY_TESTS}`, `bash ${BANS_CANARY_SCRIPT} --control`, `bash ${BANS_CANARY_SCRIPT}`];

/** One clippy.toml ban list entry: its path and whether it carries allow-invalid = true. */
export function clippyBans(text: string, key: string): { path: string; allowInvalid: boolean }[] | undefined {
  const raw = tomlGet(parseToml(text), '', key);
  if (raw === undefined || !raw.startsWith('[')) return undefined;
  return [...raw.matchAll(/\{([^{}]*)\}/g)].map((m) => {
    const body = m[1] ?? '';
    return { path: /\bpath\s*=\s*"([^"]*)"/.exec(body)?.[1] ?? '', allowInvalid: /\ballow-invalid\s*=\s*true\b/.test(body) };
  });
}

/** The lint canary (item lint-canary-wired): its control, then the check. */
const CANARY_SCRIPT = 'tools/ci/lint-canary.sh';
const CANARY_COMMANDS = [`bash ${CANARY_SCRIPT} --control`, `bash ${CANARY_SCRIPT}`];

/** The node commands the gate must run, so no check here is silently unwired. */
const WIRED_COMMANDS = [
  'node tools/check-dependencies.ts',
  'node --test tools/check-settings.test.ts',
  'node tools/check-settings.ts',
];

const crateDir = (name: string): string => `crates/${name}`;

/** Every attribute (`#[...]` / `#![...]`) of a Rust file, with its start line; comment lines skipped. */
function rustAttributes(text: string): { start: number; inner: boolean; body: string }[] {
  const ls = lines(text);
  const out: { start: number; inner: boolean; body: string }[] = [];
  for (let i = 0; i < ls.length; i++) {
    const line = ls[i] ?? '';
    if (/^\s*\/\//.test(line)) continue;
    const at = /#(!?)\[/.exec(line);
    if (at === null) continue;
    let body = line.slice(at.index);
    let j = i;
    while (bracketDepth(body) > 0 && j + 1 < ls.length) {
      j++;
      const next = ls[j] ?? '';
      if (!/^\s*\/\//.test(next)) body += `\n${next}`;
    }
    out.push({ start: i, inner: at[1] === '!', body });
    i = j;
  }
  return out;
}

// A lint path may name its lint as a raw identifier (`clippy::r#disallowed_types`), which
// rustc reads as the plain name (M2-WP1 verification pass).
const lintsIn = (body: string): Set<string> =>
  new Set([...body.matchAll(/clippy\s*::\s*(?:r#)?([a-z_]+)/g)].map((m) => m[1] ?? ''));

/**
 * The inner attributes at a file's top level (brace depth 0) of comment-stripped code: a crate
 * root's own attributes. One inside an inline `mod { ... }` (even a `#[cfg(any())]` one that never
 * compiles) applies only there, so it does not count.
 */
function rootInnerAttributes(code: string): string[] {
  const out: string[] = [];
  let depth = 0;
  for (let i = 0; i < code.length; i++) {
    const c = code[i];
    if (c === '{') depth++;
    else if (c === '}') depth--;
    else if (c === '#' && depth === 0) {
      const m = /^#\s*!\s*\[/.exec(code.slice(i, i + 64));
      if (m === null) continue;
      let j = i + m[0].length;
      let brackets = 1;
      while (j < code.length && brackets > 0) {
        if (code[j] === '[') brackets++;
        else if (code[j] === ']') brackets--;
        j++;
      }
      out.push(code.slice(i, j).replace(/^#\s*!\s*\[/, '#![').replace(/\s+/g, ' '));
      i = j - 1;
    }
  }
  return out;
}

/** Whether a lint set names a no-panic lint: one of the five, or the `restriction` group holding all five. */
const namesNoPanicLint = (lints: Set<string>): boolean => lints.has('restriction') || NO_PANIC_LINTS.some((l) => lints.has(l));

/**
 * The no-panic lints a crate root does not deny (or forbid) at crate level. Attributes are read
 * from the comment-stripped code, so a deny inside a block comment does not count; denying the
 * `restriction` group covers all five.
 */
function missingRootDenies(text: string): string[] {
  const denied = new Set<string>();
  for (const body of rootInnerAttributes(rustCodeOnly(text))) {
    if (/^#!\[\s*(deny|forbid)\s*\(/.test(body)) for (const l of lintsIn(body)) denied.add(l);
  }
  if (denied.has('restriction')) return [];
  // todo and unimplemented come from the workspace (item todo-unimplemented-denied).
  return NO_PANIC_LINTS.filter((l) => !denied.has(l));
}

/**
 * Allows (or expects) of a no-panic lint, or of the `restriction` group, with neither a reason
 * nor a `//` comment above. Attributes come from the comment-stripped code (rustCodeOnly keeps
 * line numbers); the justifying comment is read from the raw lines.
 */
function unjustifiedAllows(repo: Repo, files: readonly string[]): { problems: string[]; allows: number } {
  const problems: string[] = [];
  let allows = 0;
  for (const f of files) {
    const raw = repo.read(f) ?? '';
    const ls = lines(raw);
    for (const a of rustAttributes(rustCodeOnly(raw))) {
      if (!/\b(allow|expect)\s*\(/.test(a.body)) continue;
      // A lint name built by a macro (`clippy::$l`) cannot be checked, so it is refused.
      if (/clippy\s*::\s*\$/.test(a.body)) {
        problems.push(`${f}:${a.start + 1}: an allow whose clippy lint name a macro builds`);
        continue;
      }
      if (!namesNoPanicLint(lintsIn(a.body))) continue;
      allows++;
      if (/\breason\s*=/.test(a.body)) continue;
      let k = a.start - 1;
      while (k >= 0 && /^\s*#!?\[.*\]\s*$/.test(ls[k] ?? '')) k--;
      // A justifying comment says something: an empty `//` is no reason.
      if (/^\s*\/\/(?![/!])\s*\S/.test(ls[k] ?? '')) continue;
      problems.push(`${f}:${a.start + 1}: allow of a no-panic lint without a reason or a comment above`);
    }
  }
  return { problems, allows };
}

/** A char literal at the start of a string: 'x', '\'', '\n', '\u{1F600}'. A lifetime has no closing quote. */
const CHAR_LITERAL = /^'(?:\\(?:u\{[0-9A-Fa-f]{1,6}\}|x[0-9A-Fa-f]{2}|.)|[^'\\\n])'/;

/**
 * Rust source with every comment (line, block, nested block) and the contents of every
 * string and char literal blanked to spaces, newlines kept, so a detector reads code only:
 * prose that quotes a pattern, in a comment or a string, cannot satisfy it.
 */
export function rustCodeOnly(text: string): string {
  const out: string[] = [];
  const blank = (c: string): string => (c === '\n' ? '\n' : ' ');
  let i = 0;
  while (i < text.length) {
    const c = text[i] ?? '';
    const next = text[i + 1] ?? '';
    if (c === '/' && next === '/') {
      while (i < text.length && text[i] !== '\n') {
        out.push(' ');
        i++;
      }
    } else if (c === '/' && next === '*') {
      let depth = 0;
      while (i < text.length) {
        if (text[i] === '/' && text[i + 1] === '*') {
          depth++;
          out.push('  ');
          i += 2;
        } else if (text[i] === '*' && text[i + 1] === '/') {
          depth--;
          out.push('  ');
          i += 2;
          if (depth === 0) break;
        } else {
          out.push(blank(text[i] ?? ''));
          i++;
        }
      }
    } else if ((c === 'r' || ((c === 'b' || c === 'c') && next === 'r')) && /^[bc]?r#*"/.test(text.slice(i, i + 260)) && !/[A-Za-z0-9_]/.test(text[i - 1] ?? '')) {
      // A raw string: r"", br"" or the C string cr"" (a missed `cr` prefix read `cr#"x\"#`
      // as an unterminated plain string and blanked the code after it).
      const m = /^[bc]?r(#*)"/.exec(text.slice(i, i + 260));
      const open = m?.[0] ?? 'r"';
      const close = `"${m?.[1] ?? ''}`;
      const end = text.indexOf(close, i + open.length);
      const stop = end < 0 ? text.length : end + close.length;
      for (; i < stop; i++) out.push(blank(text[i] ?? ''));
    } else if (c === '"') {
      out.push(' ');
      i++;
      while (i < text.length && text[i] !== '"') {
        if (text[i] === '\\') {
          out.push(' ');
          i++;
        }
        out.push(blank(text[i] ?? ''));
        i++;
      }
      out.push(' ');
      i++;
    } else if (c === "'" && CHAR_LITERAL.test(text.slice(i, i + 14))) {
      const lit = CHAR_LITERAL.exec(text.slice(i, i + 14))?.[0] ?? "'";
      for (let k = 0; k < lit.length; k++) out.push(' ');
      i += lit.length;
    } else {
      out.push(c);
      i++;
    }
  }
  return out.join('');
}

export const ITEMS: readonly Item[] = [
  {
    id: 'rust-edition',
    run(repo) {
      const pkgs = packages(repo);
      const problems = pkgs
        .filter((m) => tomlString(packageKey(repo, m, 'edition')) !== '2024')
        .map((m) => `${m.path}: edition is not "2024"`);
      return verdict(problems, pkgs.length, 'crates');
    },
  },
  {
    id: 'rust-toolchain-stable',
    run(repo) {
      const text = repo.read('rust-toolchain.toml');
      if (text === undefined || !repo.files.includes('rust-toolchain.toml')) return fail('swept=0 files: rust-toolchain.toml is not tracked');
      const channel = tomlString(tomlGet(parseToml(text), 'toolchain', 'channel'));
      if (channel === undefined || !/^\d+\.\d+\.\d+$/.test(channel)) {
        return fail(`rust-toolchain.toml: channel ${channel ?? '(none)'} is not a pinned stable release (swept=1 files)`);
      }
      return pass(`channel ${channel} (swept=1 files)`);
    },
  },
  {
    id: 'unsafe-forbidden',
    run(repo) {
      const pkgs = packages(repo);
      const problems = pkgs
        .filter((m) => m.path !== FFI_BOUNDARY.manifest && lintLevel(repo, m, 'rust', 'unsafe_code') !== 'forbid')
        .map((m) => `${m.path}: unsafe_code is not "forbid"`);
      const boundary = pkgs.find((m) => m.path === FFI_BOUNDARY.manifest);
      if (boundary !== undefined) {
        if (lintLevel(repo, boundary, 'rust', 'unsafe_code') !== 'deny') {
          problems.push(`${boundary.path}: the FFI boundary's unsafe_code is not "deny"`);
        }
        problems.push(...ffiBoundaryProblems(repo));
      }
      return verdict(problems, pkgs.length, 'crates');
    },
  },
  {
    id: 'guest-gated',
    run(repo) {
      const problems: string[] = [];
      const lockPath = `${dirname(FFI_BOUNDARY.manifest)}/Cargo.lock`;
      if (!repo.files.includes(lockPath)) return fail(`swept=0 files: ${lockPath} is not tracked`);
      // No gate reads this lockfile's crates for licences, rows or audits, so it holds none: only
      // the three path packages, and no source. It cannot see an out-of-tree path dependency of the
      // same name, which locks the same; unsafe-forbidden pins that path in the manifest.
      const lock = repo.read(lockPath) ?? '';
      if (/^\s*source\s*=/m.test(lock)) problems.push(`${lockPath}: a package with a source`);
      const names = [...lock.matchAll(/^name\s*=\s*"([^"]*)"/gm)].map((m) => m[1] ?? '').sort();
      if (names.join(',') !== 'netcore-base,netcore-sim,netcore-sim-guest') problems.push(`${lockPath}: packages ${names.join(', ')}`);
      // A clippy deny in a crate outside the workspace does nothing unless a gate runs clippy there.
      const { check, workflows: wfs } = gateSources(repo);
      for (const [name, srcs] of [['tools/check.sh', check === undefined ? [] : [check]], ['the workflows', wfs]] as const) {
        const linted = new Set<string>();
        for (const src of srcs) {
          for (const cmd of src.commands) {
            const c = cargoCall(cmd);
            if (c?.sub !== 'clippy' || !deniesWarnings(c.args)) continue;
            const mp = c.args.indexOf('--manifest-path');
            if (mp >= 0) linted.add(c.args[mp + 1] ?? '');
          }
        }
        for (const m of [FFI_BOUNDARY.manifest, 'fuzz/Cargo.toml']) {
          if (!linted.has(m)) problems.push(`${name} does not run clippy -D warnings over ${m}`);
        }
      }
      return verdict(problems, 1, 'guest lockfiles');
    },
  },
  {
    id: 'untrusted-input-lints',
    run(repo) {
      const problems: string[] = [];
      let swept = 0;
      for (const name of UNTRUSTED_INPUT_CRATES) {
        const lib = `${crateDir(name)}/src/lib.rs`;
        const text = repo.read(lib);
        if (text === undefined || !repo.files.includes(lib)) {
          problems.push(`${lib} is not tracked`);
          continue;
        }
        swept++;
        const missing = missingRootDenies(text);
        if (missing.length > 0) problems.push(`${lib}: no crate-level deny of clippy::${missing.join(', clippy::')}`);
      }
      return verdict(problems, swept, 'crate roots');
    },
  },
  {
    id: 'lint-allows-justified',
    run(repo) {
      const files = repo.files.filter((f) =>
        UNTRUSTED_INPUT_CRATES.some((c) => f.startsWith(`${crateDir(c)}/src/`)) && f.endsWith('.rs'),
      );
      const { problems, allows } = unjustifiedAllows(repo, files);
      return verdict(problems, files.length, `files (${allows} allows)`);
    },
  },
  {
    id: 'todo-unimplemented-denied',
    run(repo) {
      const pkgs = packages(repo);
      const problems: string[] = [];
      for (const m of pkgs) {
        for (const lint of ['todo', 'unimplemented']) {
          if (lintLevel(repo, m, 'clippy', lint) !== 'deny') problems.push(`${m.path}: clippy::${lint} is not "deny"`);
        }
      }
      return verdict(problems, pkgs.length, 'crates');
    },
  },
  {
    id: 'clippy-deny-warnings',
    run(repo) {
      const { check, workflows: wfs } = gateSources(repo);
      const problems: string[] = [];
      let calls = 0;
      const where: Source[] = check === undefined ? wfs : [check, ...wfs];
      if (check === undefined) problems.push('tools/check.sh is not tracked');
      for (const src of where) {
        let here = 0;
        for (const cmd of src.commands) {
          const c = cargoCall(cmd);
          if (c?.sub !== 'clippy') continue;
          here++;
          const dd = c.args.indexOf('--');
          const after = dd < 0 ? '' : c.args.slice(dd + 1).join(' ');
          if (!/(^|\s)(-D\s+warnings|-Dwarnings)(\s|$)/.test(after)) problems.push(`${src.name}: \`${cmd}\` lacks -- -D warnings`);
        }
        calls += here;
        if (src === check && here === 0) problems.push('tools/check.sh runs no cargo clippy');
      }
      if (wfs.length > 0 && wfs.every((w) => !w.commands.some((c) => cargoCall(c)?.sub === 'clippy'))) {
        problems.push('no workflow runs cargo clippy');
      }
      return verdict(problems, calls, 'clippy invocations');
    },
  },
  {
    id: 'cargo-locked',
    run(repo) {
      const { check, workflows: wfs } = gateSources(repo);
      const scripts: Source[] = repo.files
        .filter((f) => /^tools\/ci\/[^/]+\.sh$/.test(f))
        .map((f) => ({ name: f, commands: shellCommands(repo.read(f) ?? '') }));
      const problems: string[] = [];
      let calls = 0;
      if (check === undefined) problems.push('tools/check.sh is not tracked');
      for (const src of [...(check === undefined ? [] : [check]), ...wfs, ...scripts]) {
        let here = 0;
        const exempt = LOCKED_EXEMPT.find((e) => e.file === src.name);
        const exemptOk = exempt !== undefined && lines(repo.read(src.name) ?? '').some((l) => exempt.comment.test(l));
        for (const cmd of src.commands) {
          const c = cargoCall(cmd);
          if (c === undefined) continue;
          here++;
          // fmt resolves no dependency graph; `kani setup` installs Kani's own toolchain.
          if (c.sub === 'fmt' || (c.sub === 'kani' && c.args[0] === 'setup')) continue;
          if (c.args.includes('--locked')) continue;
          if (exempt?.sub === c.sub) {
            if (!exemptOk) problems.push(`${src.name}: \`${cmd}\` is exempt only while a comment there says why it takes no --locked`);
            continue;
          }
          problems.push(`${src.name}: \`${cmd}\` lacks --locked`);
        }
        calls += here;
        if (src === check && here === 0) problems.push('tools/check.sh runs no cargo command');
      }
      if (wfs.length === 0) problems.push('no workflow');
      return verdict(problems, calls, 'cargo invocations');
    },
  },
  {
    id: 'deny-sources',
    run(repo) {
      const files = repo.files.filter((f) => basename(f) === 'deny.toml');
      const problems: string[] = [];
      for (const f of files) {
        const t = parseToml(repo.read(f) ?? '');
        for (const k of ['unknown-registry', 'unknown-git']) {
          if (tomlString(tomlGet(t, 'sources', k)) !== 'deny') problems.push(`${f}: [sources] ${k} is not "deny"`);
        }
        const reg = tomlStrings(tomlGet(t, 'sources', 'allow-registry'));
        if (reg !== undefined && reg.some((r) => r !== 'https://github.com/rust-lang/crates.io-index')) {
          problems.push(`${f}: [sources] allow-registry names a registry other than crates.io`);
        }
        const git = tomlStrings(tomlGet(t, 'sources', 'allow-git')) ?? [];
        for (const g of git) if (!/^https:\/\/[^*\s]+$/.test(g)) problems.push(`${f}: allow-git entry ${g} is not an exact URL`);
        if (tomlGet(t, 'sources', 'allow-org') !== undefined || hasSection(t, 'sources.allow-org')) {
          problems.push(`${f}: [sources] allow-org allows a whole org, not an exact URL`);
        }
      }
      return verdict(problems, files.length, 'deny.toml files');
    },
  },
  {
    id: 'deny-bans',
    run(repo) {
      const files = repo.files.filter((f) => basename(f) === 'deny.toml');
      const problems: string[] = [];
      for (const f of files) {
        const t = parseToml(repo.read(f) ?? '');
        if (tomlString(tomlGet(t, 'bans', 'wildcards')) !== 'deny') problems.push(`${f}: [bans] wildcards is not "deny"`);
        if (tomlString(tomlGet(t, 'bans', 'multiple-versions')) !== 'warn') problems.push(`${f}: [bans] multiple-versions is not "warn"`);
      }
      return verdict(problems, files.length, 'deny.toml files');
    },
  },
  {
    id: 'deny-licences',
    run(repo) {
      const files = repo.files.filter((f) => basename(f) === 'deny.toml');
      const problems: string[] = [];
      for (const f of files) {
        const t = parseToml(repo.read(f) ?? '');
        const allow = tomlStrings(tomlGet(t, 'licenses', 'allow'));
        if (allow === undefined || allow.length === 0) problems.push(`${f}: [licenses] allow is missing or empty`);
        for (const l of allow ?? []) if (!PREFERRED_LICENCES.has(l)) problems.push(`${f}: allows ${l}, not on the preferred list`);
        const found: string[] = [];
        const inline = tomlGet(t, 'licenses', 'exceptions');
        for (const m of (inline ?? '').matchAll(/\{([^}]*)\}/g)) {
          const crate = /\b(?:crate|name)\s*=\s*"([^"]+)"/.exec(m[1] ?? '')?.[1] ?? '?';
          for (const l of tomlStrings(/\ballow\s*=\s*(\[[^\]]*\])/.exec(m[1] ?? '')?.[1]) ?? ['?']) found.push(`${crate}:${l}`);
        }
        for (const s of t.filter((s) => s.header === 'licenses.exceptions' && s.isArrayTable)) {
          const crate = tomlString(s.entries.get('crate') ?? s.entries.get('name')) ?? '?';
          for (const l of tomlStrings(s.entries.get('allow')) ?? ['?']) found.push(`${crate}:${l}`);
        }
        const reviewed = REVIEWED_EXCEPTIONS[f] ?? [];
        for (const e of found) if (!reviewed.includes(e)) problems.push(`${f}: licence exception ${e} is not a reviewed one`);
        if (t.some((s) => s.header.startsWith('licenses.clarify')) || tomlGet(t, 'licenses', 'clarify') !== undefined) {
          problems.push(`${f}: [licenses] clarify relabels a licence and needs review`);
        }
      }
      return verdict(problems, files.length, 'deny.toml files');
    },
  },
  {
    id: 'deny-runs',
    run(repo) {
      const configs = repo.files.filter((f) => basename(f) === 'deny.toml');
      const { check, workflows: wfs } = gateSources(repo);
      const problems: string[] = [];
      const covered = (srcs: Source[]): Set<string> => {
        const dirs = new Set<string>();
        for (const src of srcs) {
          for (const cmd of src.commands) {
            const c = cargoCall(cmd);
            if (c?.sub !== 'deny') continue;
            const mp = c.args.indexOf('--manifest-path');
            const manifest = mp < 0 ? 'Cargo.toml' : (c.args[mp + 1] ?? '');
            const at = c.args.indexOf('check');
            const rest = at < 0 ? ['(no check)'] : c.args.slice(at + 1).filter((a) => !a.startsWith('-'));
            // A positional after `check` limits it to some of advisories, bans, licenses, sources.
            if (rest.length > 0) problems.push(`${src.name}: \`${cmd}\` does not run every cargo-deny check`);
            else dirs.add(dirname(manifest));
          }
        }
        return dirs;
      };
      if (check === undefined) problems.push('tools/check.sh is not tracked');
      const inCheck = covered(check === undefined ? [] : [check]);
      const inCi = covered(wfs);
      for (const cfg of configs) {
        const d = dirname(cfg);
        if (check !== undefined && !inCheck.has(d)) problems.push(`tools/check.sh does not run cargo deny for ${besides(d, 'Cargo.toml')}`);
        if (!inCi.has(d)) problems.push(`no workflow runs cargo deny for ${besides(d, 'Cargo.toml')}`);
      }
      return verdict(problems, configs.length, 'deny.toml files');
    },
  },
  {
    id: 'gha-permissions',
    run(repo) {
      const files = workflows(repo);
      const problems: string[] = [];
      for (const f of files) {
        const ls = lines(repo.read(f) ?? '');
        const tops = ls.flatMap((l, i) => (/^permissions:/.test(l) ? [i] : []));
        if (tops.length !== 1) {
          problems.push(`${f}: ${tops.length} top-level permissions keys`);
          continue;
        }
        const i = tops[0] ?? 0;
        const value = (ls[i] ?? '').replace(/^permissions:/, '').replace(/\s+#.*$/, '').trim();
        if (value === '{}') continue;
        const body: string[] = [];
        for (let k = i + 1; k < ls.length && !/^\S/.test(ls[k] ?? ''); k++) {
          const t = (ls[k] ?? '').replace(/\s+#.*$/, '').trim();
          if (t !== '' && !t.startsWith('#')) body.push(t);
        }
        if (!(value === '' && body.length === 1 && body[0] === 'contents: read')) {
          problems.push(`${f}: top-level permissions are neither {} nor contents: read`);
        }
      }
      return verdict(problems, files.length, 'workflows');
    },
  },
  {
    id: 'gha-concurrency',
    run(repo) {
      const files = workflows(repo);
      const problems: string[] = [];
      for (const f of files) {
        const ls = lines(repo.read(f) ?? '');
        let top = 0;
        for (let i = 0; i < ls.length; i++) {
          const m = /^(\s*)concurrency:(.*)$/.exec(ls[i] ?? '');
          if (m === null) continue;
          const indent = (m[1] ?? '').length;
          if (indent === 0) top++;
          const keys = new Map<string, string>();
          for (let k = i + 1; k < ls.length; k++) {
            const l = ls[k] ?? '';
            if (l.trim() === '' || /^\s*#/.test(l)) continue;
            if ((/^\s*/.exec(l)?.[0].length ?? 0) <= indent) break;
            const kv = /^\s*([a-z-]+):\s*(.*?)\s*$/.exec(l.replace(/\s+#.*$/, ''));
            if (kv !== null) keys.set(kv[1] ?? '', kv[2] ?? '');
          }
          if ((m[2] ?? '').replace(/\s+#.*$/, '').trim() !== '' || keys.get('group') !== CONCURRENCY_GROUP || keys.get('cancel-in-progress') !== CONCURRENCY_CANCEL) {
            problems.push(`${f}:${i + 1}: concurrency is not the required group and cancel-in-progress`);
          }
        }
        if (top !== 1) problems.push(`${f}: ${top} top-level concurrency keys`);
      }
      return verdict(problems, files.length, 'workflows');
    },
  },
  {
    id: 'gha-pinned',
    run(repo) {
      const problems: string[] = [];
      let uses = 0;
      for (const f of workflows(repo)) {
        for (const [i, l] of lines(repo.read(f) ?? '').entries()) {
          if (/^\s*#/.test(l)) continue;
          const m = /^\s*(?:-\s+)?uses:\s*(\S+)/.exec(l);
          if (m === null) continue;
          uses++;
          const ref = (m[1] ?? '').replace(/^["']|["']$/g, '');
          if (!ref.startsWith('./') && !/^[\w.-]+\/[\w./-]+@[0-9a-f]{40}$/.test(ref)) {
            problems.push(`${f}:${i + 1}: ${ref} is not pinned by a commit SHA`);
          }
        }
      }
      return verdict(problems, uses, 'uses: lines');
    },
  },
  {
    id: 'no-npm-installs',
    run(repo) {
      // ts/ installs with pnpm; an npm install would ignore pnpm-lock.yaml and every pnpm
      // setting. The sweep is the texts read, so a repo with no script still fails.
      const shells = pmShells(repo);
      const problems: string[] = [];
      for (const s of shells) {
        for (const cmd of shellCommands(s.text)) {
          const m = /(?:^|\s)npm\s+(\S+)/.exec(cmd);
          if (m !== null && NPM_INSTALL_VERBS.test(m[1] ?? '')) problems.push(`${s.name}: \`${cmd}\` installs with npm, not pnpm`);
        }
      }
      return verdict(problems, shells.length, 'scripts and run blocks');
    },
  },
  {
    id: 'lockfiles-committed',
    run(repo) {
      const problems: string[] = [];
      const roots = manifests(repo).filter((m) => hasSection(m.toml, 'workspace') || (hasSection(m.toml, 'package') && workspaceRoot(repo, m) === undefined));
      const npmPkgs = repo.files.filter((f) => basename(f) === 'package.json');
      for (const m of roots) {
        const lock = besides(dirname(m.path), 'Cargo.lock');
        if (!repo.files.includes(lock)) problems.push(`${lock} is not committed (for ${m.path})`);
      }
      for (const p of npmPkgs) {
        const lock = besides(dirname(p), 'pnpm-lock.yaml');
        if (!repo.files.includes(lock)) problems.push(`${lock} is not committed (for ${p})`);
        // A second package manager's lockfile beside it would be read by that tool and by
        // osv-scanner, and disagree with pnpm's silently.
        for (const other of ['package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock']) {
          const f = besides(dirname(p), other);
          if (repo.files.includes(f)) problems.push(`${f} is committed beside ${p}, which pnpm installs`);
        }
      }
      return verdict(problems, roots.length + npmPkgs.length, 'manifests');
    },
  },
  {
    id: 'osv-every-lockfile',
    run(repo) {
      const locks = repo.files.filter((f) => LOCKFILE_NAMES.has(basename(f)));
      const scanned = new Set<string>();
      let runs = 0;
      for (const f of workflows(repo)) {
        for (const cmd of shellCommands(workflowShell(repo.read(f) ?? ''))) {
          if (!/(^|\s)osv-scanner\s/.test(cmd)) continue;
          runs++;
          const a = cmd.split(' ');
          for (let i = 0; i < a.length; i++) {
            const t = a[i] ?? '';
            if (t === '-L' || t === '--lockfile') scanned.add(a[i + 1] ?? '');
            else if (/^(-L|--lockfile)=/.test(t)) scanned.add(t.replace(/^[^=]*=/, ''));
          }
        }
      }
      const problems = locks.filter((l) => !scanned.has(l)).map((l) => `${l} is not scanned by osv-scanner in any workflow`);
      if (runs === 0) problems.push('no workflow runs osv-scanner');
      return verdict(problems, locks.length, 'lockfiles');
    },
  },
  {
    id: 'hook-lf',
    run(repo) {
      const hooks = repo.files.filter((f) => f.startsWith('.githooks/'));
      const attrs = repo.files.includes('.gitattributes') ? patternLines(repo.read('.gitattributes') ?? '') : [];
      const problems: string[] = [];
      if (attrs.length === 0) problems.push('.gitattributes is missing or empty');
      for (const h of hooks) {
        let eol: string | undefined;
        let text: string | undefined;
        for (const l of attrs) {
          const [pattern, ...as] = l.split(/\s+/);
          if (pattern === undefined || !gitPatternMatches(pattern, h)) continue;
          for (const a of as) {
            if (a.startsWith('eol=')) eol = a.slice(4);
            else if (a === '-eol' || a === '!eol') eol = undefined;
            else if (a === 'binary' || a === '-text') text = 'unset';
            else if (a === 'text' || a.startsWith('text=')) text = a;
            else if (a === '!text') text = undefined;
          }
        }
        if (eol !== 'lf' || text === 'unset') problems.push(`${h}: .gitattributes does not keep it LF (eol=${eol ?? 'unset'}${text === 'unset' ? ', -text' : ''})`);
      }
      return verdict(problems, hooks.length, 'hook files');
    },
  },
  {
    id: 'hook-runs-check',
    run(repo) {
      const hook = '.githooks/pre-push';
      if (!repo.files.includes(hook)) return fail(`swept=0 files: ${hook} is not tracked`);
      const problems: string[] = [];
      if (repo.mode(hook) !== '100755') problems.push(`${hook} is not executable in the index (mode ${repo.mode(hook) ?? '?'})`);
      const runs = lines(repo.read(hook) ?? '').some(
        (l) => !/^\s*#/.test(l) && /^\s*(exec\s+)?((ba)?sh\s+)?"?[^"\s]*(\$\([^)]*\))?[^"\s]*tools\/check\.sh"?\s*$/.test(l),
      );
      if (!runs) problems.push(`${hook} does not run tools/check.sh`);
      return verdict(problems, 1, 'hook files');
    },
  },
  {
    id: 'unwired-clone-refused',
    run(repo) {
      const text = repo.read('tools/check.sh');
      if (text === undefined || !repo.files.includes('tools/check.sh')) return fail('swept=0 files: tools/check.sh is not tracked');
      const ls = lines(text);
      const find = (re: RegExp, from: number): number => {
        for (let i = from; i < ls.length; i++) if (!/^\s*#/.test(ls[i] ?? '') && re.test(ls[i] ?? '')) return i;
        return -1;
      };
      const firstStep = find(/^\s*step\s+"/, 0);
      const ci = find(/^\s*if\s+\[\s+-z\s+"\$\{CI:-\}"\s+\]/, 0);
      const wired = ci < 0 ? -1 : find(/git config core\.hooksPath.*!=\s*"?\.githooks"?/, ci + 1);
      const exit = wired < 0 ? -1 : find(/^\s*exit\s+1\b/, wired + 1);
      if (ci < 0 || wired < 0 || exit < 0) return fail('tools/check.sh has no CI-gated core.hooksPath refusal (swept=1 files)');
      if (firstStep >= 0 && exit > firstStep) return fail('tools/check.sh refuses an unwired clone only after a check step (swept=1 files)');
      return pass('swept=1 files');
    },
  },
  {
    id: 'hook-setup-documented',
    run(repo) {
      const text = repo.files.includes('README.md') ? repo.read('README.md') : undefined;
      if (text === undefined) return fail('swept=0 files: README.md is not tracked');
      const ls = lines(text);
      const setup = ls.findIndex((l) => /^##\s+Setup\s*$/.test(l));
      const step1 = setup < 0 ? -1 : ls.findIndex((l, i) => i > setup && /^1\.\s/.test(l));
      const step2 = step1 < 0 ? -1 : ls.findIndex((l, i) => i > step1 && /^(2\.\s|##\s)/.test(l));
      const body = step1 < 0 ? [] : ls.slice(step1, step2 < 0 ? undefined : step2);
      const fenced = body.some((l, i) => i > 0 && /^\s*git config core\.hooksPath \.githooks\s*$/.test(l) && /^\s*```/.test(body[i - 1] ?? ''));
      return fenced ? pass('swept=1 files') : fail("README.md's first Setup step does not wire core.hooksPath (swept=1 files)");
    },
  },
  {
    id: 'env-gitignored',
    run(repo) {
      if (!repo.files.includes('.gitignore')) return fail('swept=0 files: .gitignore is not tracked');
      let ignored = false;
      for (const l of patternLines(repo.read('.gitignore') ?? '')) {
        const neg = l.startsWith('!');
        if (gitPatternMatches(neg ? l.slice(1) : l, '.env')) ignored = !neg;
      }
      return ignored ? pass('swept=1 files') : fail('.gitignore does not ignore .env (swept=1 files)');
    },
  },
  {
    id: 'ts-strict',
    run(repo) {
      const files = repo.files.filter((f) => /^tsconfig.*\.json$/.test(basename(f)));
      const problems: string[] = [];
      for (const f of files) {
        try {
          const j = JSON.parse(repo.read(f) ?? '') as { compilerOptions?: { strict?: unknown } };
          if (j.compilerOptions?.strict !== true) problems.push(`${f}: compilerOptions.strict is not true`);
        } catch {
          problems.push(`${f}: not plain JSON, so strict cannot be read`);
        }
      }
      return verdict(problems, files.length, 'tsconfig files');
    },
  },
  {
    id: 'not-for-registry',
    run(repo) {
      const pkgs = packages(repo);
      const npm = repo.files.filter((f) => basename(f) === 'package.json');
      const problems = pkgs.filter((m) => packageKey(repo, m, 'publish') !== 'false').map((m) => `${m.path}: publish is not false`);
      for (const p of npm) {
        try {
          if ((JSON.parse(repo.read(p) ?? '') as { private?: unknown }).private !== true) problems.push(`${p}: "private" is not true`);
        } catch {
          problems.push(`${p}: not JSON`);
        }
      }
      return verdict(problems, pkgs.length + npm.length, 'manifests');
    },
  },
  {
    id: 'checks-wired',
    run(repo) {
      const { check, workflows: wfs } = gateSources(repo);
      const problems: string[] = [];
      if (check === undefined) problems.push('tools/check.sh is not tracked');
      for (const want of WIRED_COMMANDS) {
        if (check !== undefined && !check.commands.includes(want)) problems.push(`tools/check.sh does not run \`${want}\``);
        if (!wfs.some((w) => w.commands.includes(want))) problems.push(`no workflow runs \`${want}\``);
        const script = want.split(' ').pop() ?? '';
        if (!repo.files.includes(script)) problems.push(`${script} is not tracked`);
      }
      return verdict(problems, (check === undefined ? 0 : 1) + wfs.length, 'gate files');
    },
  },
  {
    id: 'checklist-matches-script',
    run(repo) {
      const doc = 'docs/settings-checklist.md';
      const text = repo.files.includes(doc) ? repo.read(doc) : undefined;
      if (text === undefined) return fail(`swept=0 files: ${doc} is not tracked`);
      const inDoc = new Set([...text.matchAll(/mechanical, `([a-z0-9-]+)`/g)].map((m) => m[1] ?? ''));
      const inScript = new Set(ITEMS.map((i) => i.id));
      const problems = [
        ...[...inScript].filter((id) => !inDoc.has(id)).map((id) => `${doc} does not list ${id} as mechanical`),
        ...[...inDoc].filter((id) => !inScript.has(id)).map((id) => `${doc} lists ${id}, which this script does not run`),
      ];
      return verdict(problems, inDoc.size, 'mechanical items in the checklist');
    },
  },
  {
    id: 'pnpm-pinned',
    run(repo) {
      const pkgs = repo.files.filter((f) => basename(f) === 'package.json');
      const problems: string[] = [];
      for (const p of pkgs) {
        let pm: unknown;
        try {
          pm = (JSON.parse(repo.read(p) ?? '') as { packageManager?: unknown }).packageManager;
        } catch {
          problems.push(`${p}: not JSON`);
          continue;
        }
        if (typeof pm !== 'string' || !PNPM_PIN.test(pm)) {
          problems.push(`${p}: packageManager ${typeof pm === 'string' ? pm : '(none)'} is not pnpm@<exact version>+sha512.<hex>`);
        }
      }
      return verdict(problems, pkgs.length, 'package.json files');
    },
  },
  {
    id: 'pnpm-frozen-installs',
    run(repo) {
      const problems: string[] = [];
      let installs = 0;
      for (const s of pmShells(repo)) {
        for (const cmd of shellCommands(s.text)) {
          const c = pnpmCall(cmd);
          if (c === undefined) continue;
          if (PNPM_RESOLVING_VERBS.test(c.verb)) {
            problems.push(`${s.name}: \`${cmd}\` resolves or rewrites the lockfile`);
            continue;
          }
          if (c.verb !== 'install' && c.verb !== 'i') continue;
          installs++;
          if (!c.args.includes('--frozen-lockfile') || c.args.some((a) => /^--(no-frozen-lockfile|fix-lockfile|lockfile-only)$/.test(a))) {
            problems.push(`${s.name}: \`${cmd}\` is not a frozen install (pnpm install --frozen-lockfile)`);
          }
        }
      }
      return verdict(problems, installs, 'pnpm installs');
    },
  },
  {
    id: 'pnpm-min-release-age',
    run(repo) {
      return pnpmSetting(repo, 'minimumReleaseAge', (top, f) => {
        const out: string[] = [];
        const v = unquote(top.get('minimumReleaseAge')?.value ?? '');
        if (!/^\d+$/.test(v) || Number(v) < 10080) out.push(`${f}: minimumReleaseAge is ${v === '' ? '(unset)' : v}, not at least 10080 (7 days)`);
        // The named security hatch may list packages, never a pattern that matches everything.
        const ex = top.get('minimumReleaseAgeExclude');
        if (ex !== undefined && [ex.value, ...ex.children].some((l) => /(^|[\s'"[,-])\*(['"\],\s]|$)/.test(l))) {
          out.push(`${f}: minimumReleaseAgeExclude has a wildcard entry, which disables the cooldown`);
        }
        return out;
      });
    },
  },
  {
    id: 'pnpm-strict-dep-builds',
    run(repo) {
      return pnpmSetting(
        repo,
        'strictDepBuilds',
        (top, f) => {
          const out: string[] = [];
          if (unquote(top.get('strictDepBuilds')?.value ?? '') !== 'true') out.push(`${f}: strictDepBuilds is not true`);
          const ab = top.get('allowBuilds');
          if (ab === undefined) out.push(`${f}: allowBuilds is not set explicitly`);
          else if (ab.value !== '{}' && !(ab.value === '' && ab.children.length > 0)) out.push(`${f}: allowBuilds is ${ab.value === '' ? '(empty)' : ab.value}, not a map`);
          else {
            for (const l of ab.children) {
              const m = /^\s+(['"]?)([^'":]+)\1:\s*(.*)$/.exec(l);
              if (m === null) out.push(`${f}: allowBuilds entry \`${l.trim()}\` is not a "package: true|false" line`);
              else if (unquote(m[3] ?? '') !== 'false' && !REVIEWED_BUILDS.includes(m[2] ?? '')) out.push(`${f}: allowBuilds lets ${m[2]} run its build script, and it is not a reviewed one`);
            }
          }
          if (top.has('dangerouslyAllowAllBuilds') && unquote(top.get('dangerouslyAllowAllBuilds')?.value ?? '') !== 'false') out.push(`${f}: dangerouslyAllowAllBuilds is set`);
          return out;
        },
        ['allowBuilds', 'dangerouslyAllowAllBuilds'],
      );
    },
  },
  {
    id: 'pnpm-trust-policy',
    run(repo) {
      return pnpmSetting(repo, 'trustPolicy', (top, f) =>
        unquote(top.get('trustPolicy')?.value ?? '') === 'no-downgrade' ? [] : [`${f}: trustPolicy is not no-downgrade`],
      );
    },
  },
  {
    id: 'pnpm-block-exotic-subdeps',
    run(repo) {
      return pnpmSetting(repo, 'blockExoticSubdeps', (top, f) =>
        unquote(top.get('blockExoticSubdeps')?.value ?? '') === 'true' ? [] : [`${f}: blockExoticSubdeps is not true`],
      );
    },
  },
  {
    id: 'dependabot-cooldown',
    run(repo) {
      const f = '.github/dependabot.yml';
      if (!repo.files.includes(f)) return fail(`swept=0 update entries: ${f} is not tracked`);
      const problems: string[] = [];
      const updates = yamlTop(repo.read(f) ?? '').keys.get('updates')?.children ?? [];
      // Each entry starts at a `- ` line at the list's own indent (a nested list, such as
      // `ignore:`, is deeper); its cooldown block follows.
      const dash = (l: string): number | undefined => /^(\s*)-\s/.exec(l)?.[1]?.length;
      const listIndent = updates.map(dash).find((d) => d !== undefined);
      const entries: string[][] = [];
      for (const l of updates) {
        if (listIndent !== undefined && dash(l) === listIndent) entries.push([l]);
        else entries[entries.length - 1]?.push(l);
      }
      for (const e of entries) {
        const eco = /package-ecosystem:\s*(\S+)/.exec(e.join('\n'))?.[1] ?? '(unnamed)';
        const at = e.findIndex((l) => /^\s*cooldown:\s*$/.test(l));
        const days = at < 0 ? undefined : /^\s*default-days:\s*(\d+)\s*$/.exec(e[at + 1] ?? '')?.[1];
        if (days === undefined || Number(days) < 7) problems.push(`${f}: ${eco} has no cooldown of at least 7 default-days`);
      }
      return verdict(problems, entries.length, 'update entries');
    },
  },
  {
    id: 'runner-images-pinned',
    run(repo) {
      // A `-latest` runner label moves to a new OS image on GitHub's schedule, so a run on the
      // same commit can change OS under us. Every runs-on and matrix os list names an image.
      const problems: string[] = [];
      let labels = 0;
      for (const f of workflows(repo)) {
        for (const [i, l] of lines(repo.read(f) ?? '').entries()) {
          if (/^\s*#/.test(l)) continue;
          const m = /^\s*(?:-\s+)?(?:runs-on|os):\s*(.+)$/.exec(l);
          if (m === null) continue;
          for (const label of (m[1] ?? '').replace(/[[\]"']/g, ' ').split(/[\s,]+/).filter((t) => t !== '' && !t.startsWith('${{') && t !== '}}' && !t.startsWith('matrix.'))) {
            labels++;
            if (/-latest$/.test(label)) problems.push(`${f}:${i + 1}: ${label} is not a pinned runner image`);
          }
        }
      }
      return verdict(problems, labels, 'runner labels');
    },
  },
  {
    id: 'lint-canary-wired',
    run(repo) {
      // The canary compiles the lint profile that items 4, 5 and 41 read as text, so a
      // silencing they miss still fails. It proves something only while it runs: its control
      // and its check in the gate and in a workflow.
      const { check, workflows: wfs } = gateSources(repo);
      const problems: string[] = [];
      if (!repo.files.includes(CANARY_SCRIPT)) problems.push(`${CANARY_SCRIPT} is not tracked`);
      if (check === undefined) problems.push('tools/check.sh is not tracked');
      for (const want of CANARY_COMMANDS) {
        if (check !== undefined && !check.commands.includes(want)) problems.push(`tools/check.sh does not run \`${want}\``);
        if (!wfs.some((w) => w.commands.includes(want))) problems.push(`no workflow runs \`${want}\``);
      }
      return verdict(problems, (check === undefined ? 0 : 1) + wfs.length, 'gate files');
    },
  },
  {
    id: 'model-crate-lints',
    run(repo) {
      // The M2 model crates decode untrusted bytes, so they carry base's and proto's
      // profile: the no-panic lints denied at crate level, and every allow of one justified.
      const problems: string[] = [];
      let roots = 0;
      for (const name of MODEL_CRATES) {
        const lib = `${crateDir(name)}/src/lib.rs`;
        const text = repo.read(lib);
        if (text === undefined || !repo.files.includes(lib)) {
          problems.push(`${lib} is not tracked`);
          continue;
        }
        roots++;
        const missing = missingRootDenies(text);
        if (missing.length > 0) problems.push(`${lib}: no crate-level deny of clippy::${missing.join(', clippy::')}`);
      }
      const files = repo.files.filter((f) => MODEL_CRATES.some((c) => f.startsWith(`${crateDir(c)}/src/`)) && f.endsWith('.rs'));
      const allows = unjustifiedAllows(repo, files);
      problems.push(...allows.problems);
      return verdict(problems, roots === 0 ? 0 : files.length, `files (${roots} crate roots, ${allows.allows} allows)`);
    },
  },
  {
    id: 'wire-only-decoding',
    run(repo) {
      // docs/m2/PLAN.md §3.1: a model crate decodes only under src/wire/. A tripwire, not a
      // proof: it catches naming the decoding API outside wire/ and the ways to hide a file, a
      // re-export or an alias from the rule, but not a hand-rolled decoder (from_le_bytes,
      // split_first), nor a wire/ function or macro that hands a Reader out to the rest of the
      // crate; both are design-review concerns. Comments and string literals are blanked first, so prose quoting a
      // pattern passes; test files are swept too.
      const problems: string[] = [];
      let swept = 0;
      for (const name of MODEL_CRATES) {
        const src = `${crateDir(name)}/src/`;
        const wire = `${src}wire/`;
        const files = repo.files.filter((f) => f.startsWith(src) && f.endsWith('.rs'));
        if (!files.some((f) => f.startsWith(wire))) problems.push(`${name} has no tracked file under ${wire}`);
        for (const f of files) {
          swept++;
          const code = rustCodeOnly(repo.read(f) ?? '');
          for (const d of NEVER_IN_MODEL_CRATES) {
            for (const m of code.matchAll(d.re)) {
              problems.push(`${f}:${code.slice(0, m.index).split('\n').length}: ${d.what} in a model crate`);
            }
          }
          if (f.startsWith(wire)) continue;
          for (const d of DECODE_ONLY_IN_WIRE) {
            for (const m of code.matchAll(d.re)) {
              problems.push(`${f}:${code.slice(0, m.index).split('\n').length}: ${d.what} outside src/wire/`);
            }
          }
        }
      }
      return verdict(problems, swept, 'model-crate files');
    },
  },
  {
    id: 'sim-bans',
    run(repo) {
      // SPEC §4.2's determinism bans, made mechanical (M2-WP1): each model crate's own
      // clippy.toml (clippy reads the one in the crate's directory) bans floats, clock and time
      // types, hash-ordered collections and ambient randomness, and the three files are
      // identical. Read as text here; tools/ci/sim-bans-canary.sh compiles them, because
      // clippy passes a ban whose path does not resolve with at most a warning.
      const problems: string[] = [];
      let swept = 0;
      let first: { file: string; text: string } | undefined;
      for (const name of MODEL_CRATES) {
        const file = `${crateDir(name)}/clippy.toml`;
        const text = repo.files.includes(file) ? repo.read(file) : undefined;
        if (text === undefined) {
          problems.push(`${file} is not tracked`);
          continue;
        }
        swept++;
        const lib = `${crateDir(name)}/src/lib.rs`;
        const root = repo.files.includes(lib) ? repo.read(lib) : undefined;
        const forbidden = new Set<string>();
        for (const body of rootInnerAttributes(rustCodeOnly(root ?? ''))) {
          if (/^#!\[\s*forbid\s*\(/.test(body)) for (const l of lintsIn(body)) forbidden.add(l);
        }
        // Forbidden at the root, so rustc refuses any allow or expect of them below it (E0453).
        // An untracked root is model-crate-lints' finding, not this item's.
        const unforbidden = FORBIDDEN_AT_ROOT.filter((l) => !forbidden.has(l));
        if (root !== undefined && unforbidden.length > 0) problems.push(`${lib}: no crate-level forbid of clippy::${unforbidden.join(', clippy::')}`);
        if (repo.files.includes(`${crateDir(name)}/.clippy.toml`)) problems.push(`${crateDir(name)}/.clippy.toml would shadow ${file}`);
        if (first === undefined) first = { file, text };
        else if (text.replace(/\r\n/g, '\n') !== first.text.replace(/\r\n/g, '\n')) problems.push(`${file} differs from ${first.file}`);
        for (const [key, required] of [['disallowed-types', SIM_BANNED_TYPES], ['disallowed-methods', SIM_BANNED_METHODS]] as const) {
          const bans = clippyBans(text, key);
          if (bans === undefined) {
            problems.push(`${file} has no ${key} array`);
            continue;
          }
          const paths = new Set(bans.map((b) => b.path));
          for (const want of required) if (!paths.has(want)) problems.push(`${file}: ${key} does not ban ${want}`);
          for (const b of bans) {
            if (b.path === '') problems.push(`${file}: a ${key} entry with no path`);
            else if (b.allowInvalid && ALWAYS_RESOLVES.test(b.path)) problems.push(`${file}: ${b.path} always resolves, so allow-invalid could only hide a typo`);
          }
        }
      }
      const rust = repo.files.filter((f) => MODEL_CRATES.some((c) => f.startsWith(`${crateDir(c)}/`)) && f.endsWith('.rs'));
      problems.push(...silencedBans(repo, rust));
      for (const f of repo.files.filter((f) => /^\.cargo\/config(\.toml)?$/.test(f))) {
        if (/CLIPPY_CONF_DIR/.test(repo.read(f) ?? '')) problems.push(`${f} sets CLIPPY_CONF_DIR, which would replace the crates' clippy.toml`);
      }
      const { check, workflows: wfs } = gateSources(repo);
      if (!repo.files.includes(BANS_CANARY_SCRIPT)) problems.push(`${BANS_CANARY_SCRIPT} is not tracked`);
      if (!repo.files.includes(BANS_CANARY_TESTS)) problems.push(`${BANS_CANARY_TESTS} is not tracked`);
      for (const want of BANS_CANARY_COMMANDS) {
        if (check === undefined || !check.commands.includes(want)) problems.push(`tools/check.sh does not run \`${want}\``);
        if (!wfs.some((w) => w.commands.includes(want))) problems.push(`no workflow runs \`${want}\``);
      }
      return verdict(problems, swept, 'model-crate clippy.toml files');
    },
  },
];

export function runAll(repo: Repo): ItemResult[] {
  return ITEMS.map((item) => ({ id: item.id, ...item.run(repo) }));
}

/**
 * The environment for this script's git calls, without git's own GIT_* variables. A hook runs
 * with GIT_DIR exported, and with it set git takes the current directory as the top of the
 * working tree: run from tools/, `rev-parse --show-toplevel` answered tools/, and the checker
 * read the wrong tree and refused the pre-push gate.
 */
export function gitEnv(): Record<string, string | undefined> {
  return Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith('GIT_')));
}

/** The tracked files of the repo at `root`, read from the working tree. */
export function gitRepo(root: string): Repo {
  const out = execFileSync('git', ['ls-files', '-s', '-z'], { cwd: root, env: gitEnv(), encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  const modes = new Map<string, string>();
  for (const rec of out.split('\0')) {
    const m = /^(\d+) [0-9a-f]+ \d+\t(.+)$/s.exec(rec);
    if (m !== null) modes.set(m[2] ?? '', m[1] ?? '');
  }
  return {
    files: [...modes.keys()],
    mode: (p) => modes.get(p),
    read: (p) => {
      try {
        return readFileSync(join(root, p), 'utf8');
      } catch {
        return undefined;
      }
    },
  };
}

const invoked = process.argv[1];
if (invoked !== undefined && resolve(invoked).toLowerCase() === resolve(fileURLToPath(import.meta.url)).toLowerCase()) {
  const root = execFileSync('git', ['rev-parse', '--show-toplevel'], { cwd: import.meta.dirname, env: gitEnv(), encoding: 'utf8' }).trim();
  const results = runAll(gitRepo(root));
  for (const r of results) (r.ok ? console.log : console.error)(`settings: ${r.id} ${r.ok ? 'OK' : 'FAIL'} ${r.detail}`);
  const failed = results.filter((r) => !r.ok).length;
  if (failed > 0) {
    console.error(`settings: FAIL (${failed} of ${results.length} mechanical items)`);
    process.exit(1);
  }
  console.log(`settings: OK (${results.length} mechanical items)`);
}
