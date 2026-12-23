// Compares every manifest's direct dependencies with docs/DEPENDENCIES.md (SPEC §4.9,
// M1 exit 5): each direct dependency has exactly one row, each row names a dependency some
// manifest declares, the row's "Declared in" matches the manifests, and its version is the
// locked one. Also enforces the T0 rules: netcore-base has no dependencies, and the TS
// package has no runtime dependencies.
//
// Run from the repo root: node tools/check-dependencies.ts

import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const root = join(import.meta.dirname, '..');
const problems: string[] = [];

interface CargoDep {
  name: string;
  kind: string | null;
  path?: string;
}
interface CargoPackage {
  name: string;
  dependencies: CargoDep[];
}

function cargoPackages(manifest: string): CargoPackage[] {
  const out = execFileSync(
    'cargo',
    ['metadata', '--format-version', '1', '--no-deps', '--locked', '--manifest-path', manifest],
    { cwd: root, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 },
  );
  return (JSON.parse(out) as { packages: CargoPackage[] }).packages;
}

function lockedVersions(lockfile: string): Map<string, Set<string>> {
  const text = readFileSync(join(root, lockfile), 'utf8');
  const map = new Map<string, Set<string>>();
  for (const m of text.matchAll(/\[\[package\]\]\r?\nname = "([^"]+)"\r?\nversion = "([^"]+)"/g)) {
    const [, name, version] = m;
    if (name === undefined || version === undefined) continue;
    const set = map.get(name) ?? new Set<string>();
    set.add(version);
    map.set(name, set);
  }
  return map;
}

/**
 * The locked devDependency versions of the root importer (`.`) of a pnpm lockfile, which
 * pnpm writes as one or more YAML documents (the first may lock pnpm itself, under
 * `packageManagerDependencies`). Reads only the block form pnpm emits:
 *
 *   importers:
 *     .:
 *       devDependencies:
 *         '@types/node':
 *           specifier: ^24.19.1
 *           version: 24.19.1
 *
 * A form it does not know yields no entry, which the caller turns into a failure.
 */
function pnpmImporterVersions(text: string): Map<string, string> {
  const out = new Map<string, string>();
  for (const doc of text.split(/^---\s*$/m)) {
    const ls = doc.split(/\r?\n/);
    let section = ''; // the top-level key we are under
    let importer = ''; // the importer id under `importers:`
    let group = ''; // e.g. devDependencies
    let name = '';
    for (const line of ls) {
      if (line.trim() === '' || /^\s*#/.test(line)) continue;
      const indent = /^ */.exec(line)?.[0].length ?? 0;
      const key = /^ *('[^']*'|"[^"]*"|[^\s:][^:]*):(?:\s+(.*))?$/.exec(line);
      if (key === null) continue;
      const k = (key[1] ?? '').replace(/^['"]|['"]$/g, '');
      const v = (key[2] ?? '').trim();
      if (indent === 0) {
        section = k;
        importer = group = name = '';
      } else if (section !== 'importers') {
        continue;
      } else if (indent === 2) {
        importer = k;
        group = name = '';
      } else if (indent === 4) {
        group = k;
        name = '';
      } else if (indent === 6) {
        name = k;
      } else if (indent === 8 && k === 'version' && importer === '.' && group === 'devDependencies' && name !== '') {
        const seen = out.get(name);
        if (seen !== undefined && seen !== v) problems.push(`ts/pnpm-lock.yaml: ${name} is locked at both ${seen} and ${v}`);
        out.set(name, v);
      }
    }
  }
  return out;
}

/** Rows of the first table after `heading`, as arrays of trimmed cells. */
function tableRows(doc: string, heading: string): string[][] {
  const start = doc.indexOf(`\n${heading}\n`);
  if (start < 0) {
    problems.push(`docs/DEPENDENCIES.md: no "${heading}" section`);
    return [];
  }
  const rest = doc.slice(start + heading.length + 2);
  const end = rest.search(/\n## /);
  const section = end < 0 ? rest : rest.slice(0, end);
  return section
    .split('\n')
    .filter((l) => l.startsWith('|') && !/^\|\s*-/.test(l))
    .slice(1)
    .map((l) => l.split('|').slice(1, -1).map((c) => c.trim()));
}

function rowName(cell: string | undefined): string {
  return /^`([^`]+)`$/.exec(cell ?? '')?.[1] ?? '';
}

/** "`a` (dev), `b`" -> {"a (dev)", "b"} */
function declaredIn(cell: string | undefined): Set<string> {
  const set = new Set<string>();
  for (const m of (cell ?? '').matchAll(/`([^`]+)`(\s*\(dev\))?/g)) {
    if (m[1] !== undefined && !m[1].includes('/')) set.add(m[1] + (m[2] ? ' (dev)' : ''));
  }
  return set;
}

function sameSet(a: Set<string>, b: Set<string>): boolean {
  return a.size === b.size && [...a].every((x) => b.has(x));
}

const doc = readFileSync(join(root, 'docs/DEPENDENCIES.md'), 'utf8');

// Rust: the workspace and fuzz/, each against its own lockfile.
const declared = new Map<string, Set<string>>();
const locked = new Map<string, Set<string>>();
for (const [manifest, lockfile] of [
  ['Cargo.toml', 'Cargo.lock'],
  ['fuzz/Cargo.toml', 'fuzz/Cargo.lock'],
] as const) {
  const lock = lockedVersions(lockfile);
  for (const pkg of cargoPackages(manifest)) {
    if (manifest === 'Cargo.toml' || pkg.name === 'netcore-fuzz') {
      if (pkg.name === 'netcore-base' && pkg.dependencies.length > 0) {
        problems.push('netcore-base must have no dependencies at all (SPEC §4.9 T0)');
      }
      for (const dep of pkg.dependencies) {
        if (dep.path !== undefined) continue;
        const where = pkg.name + (dep.kind === 'dev' ? ' (dev)' : '');
        const set = declared.get(dep.name) ?? new Set<string>();
        set.add(where);
        declared.set(dep.name, set);
        const versions = locked.get(dep.name) ?? new Set<string>();
        for (const v of lock.get(dep.name) ?? []) versions.add(v);
        locked.set(dep.name, versions);
      }
    }
  }
}

const rustRows = tableRows(doc, '## Rust');
const rowNames = new Set<string>();
for (const row of rustRows) {
  const name = rowName(row[0]);
  if (name === '') {
    problems.push(`docs/DEPENDENCIES.md: Rust row without a crate name: ${row.join(' | ')}`);
    continue;
  }
  if (rowNames.has(name)) problems.push(`docs/DEPENDENCIES.md: two rows for ${name}`);
  rowNames.add(name);
  const where = declared.get(name);
  if (where === undefined) {
    problems.push(`docs/DEPENDENCIES.md: row for ${name}, which no manifest declares`);
    continue;
  }
  if (!sameSet(declaredIn(row[3]), where)) {
    problems.push(`${name}: "Declared in" says ${[...declaredIn(row[3])].join(', ')}; manifests say ${[...where].join(', ')}`);
  }
  const versions = locked.get(name) ?? new Set<string>();
  if (!versions.has(row[1] ?? '')) {
    problems.push(`${name}: row version ${row[1]}, locked ${[...versions].join(', ')}`);
  }
}
for (const name of declared.keys()) {
  if (!rowNames.has(name)) problems.push(`${name}: a direct dependency without a docs/DEPENDENCIES.md row`);
}

// TypeScript.
const pkg = JSON.parse(readFileSync(join(root, 'ts/package.json'), 'utf8')) as {
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
};
if (Object.keys(pkg.dependencies ?? {}).length > 0) {
  problems.push('ts/package.json: T0 takes no third-party runtime package (SPEC §4.9)');
}
const tsLocked = pnpmImporterVersions(readFileSync(join(root, 'ts/pnpm-lock.yaml'), 'utf8'));
if (tsLocked.size === 0) {
  problems.push('ts/pnpm-lock.yaml: no locked version found for any devDependency of the root importer (the parse read nothing)');
}
const tsRows = tableRows(doc, '## TypeScript (`ts/`)');
const tsNames = new Set(tsRows.map((r) => rowName(r[0])));
for (const name of Object.keys(pkg.devDependencies ?? {})) {
  if (!tsNames.has(name)) problems.push(`${name}: a ts/ devDependency without a docs/DEPENDENCIES.md row`);
}
for (const row of tsRows) {
  const name = rowName(row[0]);
  if (!(name in (pkg.devDependencies ?? {}))) {
    problems.push(`docs/DEPENDENCIES.md: row for ${name}, which ts/package.json does not declare`);
    continue;
  }
  const lockedVersion = tsLocked.get(name);
  if (lockedVersion !== row[1]) problems.push(`${name}: row version ${row[1]}, locked ${lockedVersion}`);
}

const total = declared.size + Object.keys(pkg.devDependencies ?? {}).length;
if (problems.length > 0) {
  for (const p of problems) console.error(`check-dependencies: ${p}`);
  console.error(`check-dependencies: FAIL (${problems.length} problems, ${total} direct dependencies)`);
  process.exit(1);
}
console.log(`check-dependencies: OK (${total} direct dependencies, each with its row)`);
